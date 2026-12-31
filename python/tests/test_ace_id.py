"""Comprehensive test suite for the Ace ID Python SDK."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from ace_id import (
    AID,
    AIDAuthenticationError,
    AIDAuthorizationOptions,
    AIDCallbackError,
    AIDConfig,
    AIDConfigurationError,
    AIDDiscoveryError,
    AIDProfileError,
    AIDServer,
    AIDServerConfig,
    AIDTokenError,
    FileStorage,
    MemoryStorage,
    PrefixedStorage,
    aid_error_category,
    aid_error_code,
    aid_error_recovery,
    assert_callback_url,
    create_code_challenge,
    create_code_verifier,
    create_mock_session,
    create_mock_storage,
    normalize_issuer,
    normalize_return_to,
    open_payload,
    redact,
    redact_url,
    resolve_signing_algorithms,
    seal_payload,
    verify_id_token,
)
from ace_id.pkce import base64url_encode


def _b64u_int(value: int, length: int | None = None) -> str:
    size = length if length is not None else max(1, (value.bit_length() + 7) // 8)
    return base64url_encode(value.to_bytes(size, "big"))


def _rsa_jwk(pub: rsa.RSAPublicKey, kid: str, alg: str = "RS256") -> dict[str, Any]:
    nums = pub.public_numbers()
    return {"kty": "RSA", "kid": kid, "alg": alg, "use": "sig", "n": _b64u_int(nums.n), "e": _b64u_int(nums.e)}


def _ec_jwk(pub: ec.EllipticCurvePublicKey, kid: str, crv: str, alg: str, coord_len: int) -> dict[str, Any]:
    nums = pub.public_numbers()
    return {
        "kty": "EC",
        "kid": kid,
        "crv": crv,
        "alg": alg,
        "use": "sig",
        "x": _b64u_int(nums.x, coord_len),
        "y": _b64u_int(nums.y, coord_len),
    }


def _ed_jwk(pub: ed25519.Ed25519PublicKey, kid: str) -> dict[str, Any]:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "use": "sig", "x": base64url_encode(raw)}


def _sign_jwt(header: dict[str, Any], payload: dict[str, Any], key: Any) -> str:
    h_b64 = base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = base64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    alg = header["alg"]
    if alg == "RS256":
        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "PS256":
        sig = key.sign(signing_input, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    elif alg == "ES256":
        der = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == "ES384":
        der = key.sign(signing_input, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    elif alg == "EdDSA":
        sig = key.sign(signing_input)
    elif alg == "HS256":
        sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    elif alg == "none":
        sig = b""
    else:
        raise ValueError(f"Unsupported test alg {alg}")
    return f"{h_b64}.{p_b64}.{base64url_encode(sig)}"


class LocalOidcServer:
    """Real loopback HTTP OIDC provider signing real cryptographic JWTs."""

    def __init__(self, client_id: str = "py-client", client_secret: str = "py-secret") -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec256_key = ec.generate_private_key(ec.SECP256R1())
        self.ec384_key = ec.generate_private_key(ec.SECP384R1())
        self.ed_key = ed25519.Ed25519PrivateKey.generate()
        self.jwks = {
            "keys": [
                _rsa_jwk(self.rsa_key.public_key(), "rsa-1", "RS256"),
                _rsa_jwk(self.rsa_key.public_key(), "pss-1", "PS256"),
                _ec_jwk(self.ec256_key.public_key(), "ec-256", "P-256", "ES256", 32),
                _ec_jwk(self.ec384_key.public_key(), "ec-384", "P-384", "ES384", 48),
                _ed_jwk(self.ed_key.public_key(), "ed-1"),
            ]
        }
        self.codes: dict[str, dict[str, str]] = {}
        self.token_calls = 0
        self.userinfo_calls = 0
        self.jwks_calls = 0
        self.api_calls = 0
        self.api_auth_headers: list[str | None] = []
        self.refresh_delay_s = 0.0
        self.device_poll_errors: list[str] = []
        self.device_token_type = "Bearer"
        self.device_interval = 1
        self.advertise_par = False
        self.par_requests: dict[str, dict[str, str]] = {}
        self.device_polls: dict[str, int] = {}
        self.post_log: list[tuple[str, dict[str, str]]] = []
        self.token_dpop_proofs: list[str | None] = []
        self.revoked_tokens: list[str] = []
        self.userinfo_delay_s = 0.0
        self.userinfo_sub = "user-py-1"
        self.fail_refresh_invalid_grant = False
        self.lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        port = self._server.server_address[1]
        self.issuer = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def sign_id_token(
        self,
        *,
        alg: str = "RS256",
        kid: str = "rsa-1",
        claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        key_map = {
            "RS256": self.rsa_key,
            "PS256": self.rsa_key,
            "ES256": self.ec256_key,
            "ES384": self.ec384_key,
            "EdDSA": self.ed_key,
        }
        payload: dict[str, Any] = {
            "iss": self.issuer,
            "sub": "user-py-1",
            "aud": self.client_id,
            "iat": now,
            "exp": now + 300,
            "auth_time": now - 5,
            "email": "py@example.test",
            "name": "Python Tester",
            **(claims or {}),
        }
        return _sign_jwt({"alg": alg, "kid": kid, "typ": "JWT"}, payload, key_map[alg])

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send(self, payload: Any, status: int = 200) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path == "/.well-known/openid-configuration":
                    self._send(
                        {
                            "issuer": parent.issuer,
                            "authorization_endpoint": f"{parent.issuer}/authorize",
                            "token_endpoint": f"{parent.issuer}/token",
                            "userinfo_endpoint": f"{parent.issuer}/userinfo",
                            "jwks_uri": f"{parent.issuer}/jwks",
                            "revocation_endpoint": f"{parent.issuer}/revoke",
                            "end_session_endpoint": f"{parent.issuer}/logout",
                            "device_authorization_endpoint": f"{parent.issuer}/device/auth",
                            **(
                                {"pushed_authorization_request_endpoint": f"{parent.issuer}/par"}
                                if parent.advertise_par
                                else {}
                            ),
                            "response_types_supported": ["code"],
                            "grant_types_supported": [
                                "authorization_code",
                                "refresh_token",
                                "urn:ietf:params:oauth:grant-type:device_code",
                            ],
                            "code_challenge_methods_supported": ["S256"],
                            "id_token_signing_alg_values_supported": ["RS256", "PS256", "ES256", "ES384", "EdDSA"],
                        }
                    )
                    return
                if path == "/jwks":
                    with parent.lock:
                        parent.jwks_calls += 1
                    self._send(parent.jwks)
                    return
                if path == "/userinfo":
                    if parent.userinfo_delay_s > 0:
                        time.sleep(parent.userinfo_delay_s)
                    with parent.lock:
                        parent.userinfo_calls += 1
                    auth = self.headers.get("Authorization")
                    if not auth or not auth.startswith("Bearer "):
                        self._send({"error": "unauthorized"}, 401)
                        return
                    self._send({"sub": parent.userinfo_sub, "name": "Profile Updated", "email": "updated@example.test"})
                    return
                if path == "/protected":
                    with parent.lock:
                        parent.api_calls += 1
                        call_no = parent.api_calls
                        parent.api_auth_headers.append(self.headers.get("Authorization"))
                    if call_no == 1:
                        self._send({"error": "expired"}, 401)
                    else:
                        self._send({"ok": True})
                    return
                self._send({"error": "not_found"}, 404)

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

                if path == "/revoke":
                    with parent.lock:
                        parent.revoked_tokens.append(form.get("token", ""))
                        parent.post_log.append((path, form))
                    self._send({})
                    return

                if path == "/device/auth":
                    with parent.lock:
                        parent.post_log.append((path, form))
                        parent.device_polls["device-code-1"] = 0
                    self._send(
                        {
                            "device_code": "device-code-1",
                            "user_code": "ABCD1234",
                            "verification_uri": f"{parent.issuer}/device",
                            "verification_uri_complete": f"{parent.issuer}/device?user_code=ABCD-1234",
                            "expires_in": 600,
                            "interval": parent.device_interval,
                        }
                    )
                    return

                if path == "/par":
                    with parent.lock:
                        parent.post_log.append((path, form))
                        request_uri = f"urn:ietf:params:oauth:request_uri:fixture-{len(parent.par_requests) + 1}"
                        parent.par_requests[request_uri] = form
                    self._send({"request_uri": request_uri, "expires_in": 60}, 201)
                    return

                if path == "/token":
                    if parent.refresh_delay_s > 0:
                        time.sleep(parent.refresh_delay_s)
                    with parent.lock:
                        parent.token_calls += 1
                        gen = parent.token_calls
                    grant = form.get("grant_type")
                    with parent.lock:
                        parent.token_dpop_proofs.append(self.headers.get("DPoP"))
                    if grant == "urn:ietf:params:oauth:grant-type:device_code":
                        device_code = form.get("device_code", "device-code-1")
                        with parent.lock:
                            poll_index = parent.device_polls.get(device_code, 0)
                            parent.device_polls[device_code] = poll_index + 1
                        errors = parent.device_poll_errors
                        if poll_index < len(errors):
                            self._send({"error": errors[poll_index]}, 400)
                            return
                        self._send(
                            {
                                "access_token": f"device-access-{gen}",
                                "refresh_token": f"device-refresh-{gen}",
                                "id_token": parent.sign_id_token(),
                                "token_type": parent.device_token_type,
                                "expires_in": 3600,
                                "scope": "openid profile email",
                            }
                        )
                        return
                    if grant == "authorization_code":
                        code = form.get("code", "")
                        expected = parent.codes.get(code)
                        if expected:
                            verifier = form.get("code_verifier", "")
                            if create_code_challenge(verifier) != expected["challenge"]:
                                self._send({"error": "invalid_grant", "error_description": "PKCE mismatch"}, 400)
                                return
                        nonce = expected["nonce"] if expected else "test-nonce"
                        self._send(
                            {
                                "access_token": f"access-{gen}",
                                "refresh_token": f"refresh-{gen}",
                                "id_token": parent.sign_id_token(claims={"nonce": nonce}),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "scope": "openid profile email",
                            }
                        )
                        return
                    if grant == "refresh_token":
                        if parent.fail_refresh_invalid_grant:
                            self._send({"error": "invalid_grant"}, 400)
                            return
                        self._send(
                            {
                                "access_token": f"refreshed-access-{gen}",
                                "refresh_token": f"refreshed-refresh-{gen}",
                                "id_token": parent.sign_id_token(),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                            }
                        )
                        return
                self._send({"error": "bad_request"}, 400)

        return Handler

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture()
def oidc():
    server = LocalOidcServer()
    try:
        yield server
    finally:
        server.close()


def test_pkce_and_redirect_validation() -> None:
    verifier = create_code_verifier(32)
    assert len(verifier) == 43
    challenge = create_code_challenge(verifier)
    assert len(challenge) == 43
    assert challenge != verifier

    assert normalize_issuer("https://id.example.com/") == "https://id.example.com"
    assert normalize_issuer("http://[::1]:8080/") == "http://[::1]:8080"
    with pytest.raises(AIDDiscoveryError):
        normalize_issuer("http://id.example.com")

    assert normalize_return_to("/dashboard", "https://app.example.com/cb") == "https://app.example.com/dashboard"
    with pytest.raises(AIDConfigurationError):
        normalize_return_to("https://evil.example.com/phish", "https://app.example.com/cb")

    with pytest.raises(AIDCallbackError):
        assert_callback_url("https://app.example.com/cb?code=1&code=2&state=s", "https://app.example.com/cb")
    with pytest.raises(AIDCallbackError):
        assert_callback_url("https://app.example.com/wrong?code=1&state=s", "https://app.example.com/cb")
    with pytest.raises(AIDCallbackError):
        assert_callback_url("https://app.example.com/cb?code=1&state=s&redirect_uri=x", "https://app.example.com/cb")


def test_jwt_verification_all_asymmetric_algorithms_and_rejections(oidc: LocalOidcServer) -> None:
    for alg, kid in [("RS256", "rsa-1"), ("PS256", "pss-1"), ("ES256", "ec-256"), ("ES384", "ec-384"), ("EdDSA", "ed-1")]:
        tok = oidc.sign_id_token(alg=alg, kid=kid, claims={"nonce": "n1"})
        claims = verify_id_token(
            id_token=tok,
            jwks_uri=f"{oidc.issuer}/jwks",
            issuer=oidc.issuer,
            audience=oidc.client_id,
            nonce="n1",
            max_age_seconds=60,
        )
        assert claims["sub"] == "user-py-1"

    # Reject alg: none
    unsigned = _sign_jwt({"alg": "none"}, {"iss": oidc.issuer, "aud": oidc.client_id, "sub": "x", "iat": int(time.time()), "exp": int(time.time()) + 300}, None)
    with pytest.raises(AIDTokenError):
        verify_id_token(id_token=unsigned, jwks_uri=f"{oidc.issuer}/jwks", issuer=oidc.issuer, audience=oidc.client_id)

    # Reject HS256
    hs = _sign_jwt({"alg": "HS256"}, {"iss": oidc.issuer, "aud": oidc.client_id, "sub": "x", "iat": int(time.time()), "exp": int(time.time()) + 300}, b"shared-secret-key")
    with pytest.raises(AIDTokenError):
        verify_id_token(id_token=hs, jwks_uri=f"{oidc.issuer}/jwks", issuer=oidc.issuer, audience=oidc.client_id)

    # Reject multi-audience without matching azp
    multi_aud = oidc.sign_id_token(claims={"aud": [oidc.client_id, "other-client"], "nonce": "n1"})
    with pytest.raises(AIDTokenError):
        verify_id_token(id_token=multi_aud, jwks_uri=f"{oidc.issuer}/jwks", issuer=oidc.issuer, audience=oidc.client_id, nonce="n1")

    assert resolve_signing_algorithms(["RS256", "HS256", "none"]) == ["RS256"]
    with pytest.raises(AIDTokenError):
        resolve_signing_algorithms(["HS256"])


def test_full_pkce_flow_introspection_claims_profile_and_authorized_request(oidc: LocalOidcServer) -> None:
    storage = MemoryStorage()
    client = AID(
        AIDConfig(
            issuer=oidc.issuer,
            client_id=oidc.client_id,
            redirect_uri=f"{oidc.issuer}/callback",
            storage=storage,
        )
    )
    states: list[str] = []
    events: list[str] = []
    client.on_auth_state_change(lambda s: states.append(s.status))
    client.on("login", lambda e: events.append(f"login:{e['method']}"))
    client.on("refresh", lambda e: events.append(f"refresh:{e['rotated']}"))
    client.on("logout", lambda e: events.append(f"logout:{e['reason']}"))

    req = client.create_authorization_request(AIDAuthorizationOptions(return_to="/dashboard", max_age=120))
    oidc.codes["good-code"] = {"challenge": req.code_challenge, "nonce": req.nonce}

    res = client.handle_callback(f"{oidc.issuer}/callback?code=good-code&state={req.state}&iss={oidc.issuer}")
    assert res.user.sub == "user-py-1"
    assert res.return_to == f"{oidc.issuer}/dashboard"
    assert client.is_authenticated()

    # Safe session introspection never leaks tokens
    info = client.introspect_session()
    assert info.authenticated is True
    assert info.health == "valid"
    assert info.subject == "user-py-1"
    assert info.scopes == ["openid", "profile", "email"]
    assert "access-1" not in json.dumps(info.__dict__)

    # Verified ID-token claims cached & returned
    claims = client.get_id_token_claims()
    assert claims is not None and claims["sub"] == "user-py-1"

    # Concurrent UserInfo calls collapse into 1 HTTP request
    oidc.userinfo_delay_s = 0.08
    barrier = threading.Barrier(4)

    def fetch_synced(_: int) -> Any:
        barrier.wait()
        return client.fetch_user_profile()

    with ThreadPoolExecutor(max_workers=4) as pool:
        users = list(pool.map(fetch_synced, range(4)))
    oidc.userinfo_delay_s = 0.0
    assert all(u.name == "Profile Updated" for u in users)
    assert oidc.userinfo_calls == 1

    # Authorized request retries once on 401 after refresh
    api_resp = client.authorized_request("GET", f"{oidc.issuer}/protected", allowed_origins=[oidc.issuer])
    assert api_resp.status == 200
    assert oidc.api_calls == 2
    assert oidc.api_auth_headers[0] != oidc.api_auth_headers[1]
    assert "refreshing" in states
    assert "login:redirect" in events
    assert "refresh:True" in events

    # Configuration validation
    report = client.validate_configuration()
    assert report.ok is True

    # Sign out clears local session and returns logout URL
    logout_url = client.sign_out(redirect_to=f"{oidc.issuer}/")
    assert logout_url is not None and "/logout" in logout_url
    assert client.get_session() is None
    assert "logout:local" in events
    client.destroy()


def test_single_flight_refresh_and_logout_race(oidc: LocalOidcServer) -> None:
    oidc.refresh_delay_s = 0.08
    storage = create_mock_storage(session=create_mock_session(sub="user-py-1", expires_in_seconds=-10))
    client = AID(
        AIDConfig(issuer=oidc.issuer, client_id=oidc.client_id, redirect_uri=f"{oidc.issuer}/cb", storage=storage)
    )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: client.refresh(), range(4)))
    assert len({r.tokens.access_token for r in results}) == 1
    assert oidc.token_calls == 1

    # Logout during in-flight refresh prevents session resurrection
    oidc.refresh_delay_s = 0.15
    errors: list[BaseException] = []

    def do_refresh() -> None:
        try:
            client.refresh()
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=do_refresh)
    t.start()
    time.sleep(0.03)
    client.sign_out()
    t.join()
    assert errors and isinstance(errors[0], AIDAuthenticationError)
    assert client.get_session() is None


def test_server_client_sealed_cookies_storage_redaction_and_errors(oidc: LocalOidcServer, tmp_path: Any) -> None:
    server = AIDServer(
        AIDServerConfig(issuer=oidc.issuer, client_id=oidc.client_id, client_secret=oidc.client_secret)
    )
    verifier = create_code_verifier()
    challenge = create_code_challenge(verifier)
    oidc.codes["srv-code"] = {"challenge": challenge, "nonce": "srv-nonce"}

    auth_url = server.authorization_url(
        redirect_uri=f"{oidc.issuer}/cb", state="s1", nonce="srv-nonce", code_challenge=challenge
    )
    assert "code_challenge_method=S256" in auth_url

    tokens = server.exchange_code("srv-code", f"{oidc.issuer}/cb", code_verifier=verifier)
    assert tokens.id_token is not None
    user = server.verify_id_token(tokens.id_token, nonce="srv-nonce")
    assert user.sub == "user-py-1"
    profile = server.user_info(tokens.access_token)
    assert profile.name == "Profile Updated"

    # AES-256-GCM sealed payload round-trip + tamper/expiry rejection
    secret = "a-very-strong-server-session-secret-0123"
    sealed = seal_payload(secret, {"sub": user.sub}, ttl_seconds=60)
    assert open_payload(secret, sealed)["sub"] == "user-py-1"  # type: ignore[index]
    assert open_payload(secret, sealed[:-3] + "AAA") is None
    assert open_payload(secret, seal_payload(secret, {"sub": "u"}, ttl_seconds=-1)) is None

    # FileStorage (0600) and PrefixedStorage
    fstore = FileStorage(tmp_path / "session.json")
    pstore = PrefixedStorage(fstore, "app")
    pstore.set("k", "v")
    assert fstore.get("app:k") == "v"
    assert (tmp_path / "session.json").stat().st_mode & 0o777 == 0o600

    # Logging redaction & typed errors
    redacted = redact({"access_token": "secret", "jwt": "aaaaaaaa.bbbbbbbb.cccccccc", "safe": "ok"})
    assert redacted["access_token"] == "[redacted]"
    assert redacted["jwt"] == "[redacted]"
    assert redacted["safe"] == "ok"
    assert "secret-code" not in redact_url("https://app.example.com/cb?code=secret-code#frag")

    err = AIDProfileError("failed", retryable=True)
    assert aid_error_code(err) == "PROFILE_ERROR"
    assert aid_error_category(err) == "profile"
    assert "UserInfo" in aid_error_recovery(err) or "userinfo_endpoint" in aid_error_recovery(err)


def test_security_regressions_callback_pkce_nonce_max_age_origin_and_invalid_grant(oidc: LocalOidcServer) -> None:
    storage = MemoryStorage()
    client = AID(
        AIDConfig(
            issuer=oidc.issuer,
            client_id=oidc.client_id,
            redirect_uri=f"{oidc.issuer}/callback",
            storage=storage,
        )
    )

    # 1. Callback issuer mismatch rejected
    req = client.create_authorization_request()
    with pytest.raises(AIDCallbackError):
        client.handle_callback(f"{oidc.issuer}/callback?code=c&state={req.state}&iss=https://evil.example.com")

    # 2. State mismatch rejected
    with pytest.raises(AIDCallbackError):
        client.handle_callback(f"{oidc.issuer}/callback?code=c&state=wrong-state")

    # 3. Provider error requires matching state
    with pytest.raises(AIDCallbackError):
        client.handle_callback(f"{oidc.issuer}/callback?error=access_denied&state=wrong")
    with pytest.raises(AIDCallbackError, match="access_denied"):
        client.handle_callback(f"{oidc.issuer}/callback?error=access_denied&state={req.state}")

    # 4. Nonce mismatch rejected during callback
    req2 = client.create_authorization_request()
    oidc.codes["bad-nonce"] = {"challenge": req2.code_challenge, "nonce": "different-nonce"}
    with pytest.raises(AIDTokenError):
        client.handle_callback(f"{oidc.issuer}/callback?code=bad-nonce&state={req2.state}")

    # 5. Stale auth_time rejected when max_age is set
    stale = oidc.sign_id_token(claims={"nonce": "n", "auth_time": int(time.time()) - 500})
    with pytest.raises(AIDTokenError, match="max_age"):
        verify_id_token(
            id_token=stale,
            jwks_uri=f"{oidc.issuer}/jwks",
            issuer=oidc.issuer,
            audience=oidc.client_id,
            nonce="n",
            max_age_seconds=60,
        )

    # 6. Authorized request does NOT leak Bearer token to unallowlisted origins
    req3 = client.create_authorization_request()
    oidc.codes["ok-code"] = {"challenge": req3.code_challenge, "nonce": req3.nonce}
    client.handle_callback(f"{oidc.issuer}/callback?code=ok-code&state={req3.state}")
    oidc.api_calls = 0
    oidc.api_auth_headers.clear()
    resp = client.authorized_request("GET", f"{oidc.issuer}/protected", allowed_origins=["https://other.example.com"])
    assert resp.status == 401
    assert oidc.api_auth_headers == [None]

    # 7. invalid_grant during refresh clears session & sets unauthenticated
    oidc.fail_refresh_invalid_grant = True
    with pytest.raises(AIDTokenError):
        client.refresh()
    assert client.get_session() is None
    assert client.get_auth_state().status == "unauthenticated"

    # 8. Server client rejects reserved extra authorization parameters
    server = AIDServer(
        AIDServerConfig(issuer=oidc.issuer, client_id=oidc.client_id, client_secret=oidc.client_secret)
    )
    with pytest.raises(AIDConfigurationError):
        server.authorization_url(
            redirect_uri=f"{oidc.issuer}/cb",
            state="s",
            extra={"client_id": "hijack"},
        )

