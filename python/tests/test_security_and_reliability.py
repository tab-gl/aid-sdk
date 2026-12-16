"""Security, SSRF, cache-control, tenant-isolation, concurrency, and fuzz tests for Python SDK."""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import pytest

from ace_id import (
    AID,
    AIDConfig,
    AIDError,
    AIDSession,
    AIDTokenError,
    AIDTokens,
    AIDUser,
    DiscoveryCache,
    HttpResponse,
    JwksCache,
    MemoryStorage,
    assert_callback_url,
    fetch_discovery,
    normalize_issuer,
    normalize_return_to,
    redact,
    verify_id_token,
)

SAMPLE_JWT = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyLTEyMyIsImV4cCI6OTk5OTk5OTk5OX0."
    "c2lnbmF0dXJlX3NlY3JldF9ieXRlcw"
)


def _b64u(obj: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).rstrip(b"=").decode("ascii")


def test_secret_safe_errors_scrub_tokens_and_query_params() -> None:
    err = AIDTokenError(
        f"Failed Bearer topSecretBearer99 {SAMPLE_JWT} https://app.example/cb?code=secretCode1&state=st2",
        oauth_error="invalid_grant",
        recovery=f"Do not log {SAMPLE_JWT}",
        details={"access_token": "raw-tok", "msg": "Authorization: Basic dXNlcjpwYXNzMTIzNDU="},
    )
    assert "topSecretBearer99" not in err.message
    assert SAMPLE_JWT not in err.message
    assert "secretCode1" not in err.message
    assert "st2" not in err.message
    assert SAMPLE_JWT not in err.recovery
    assert err.details is not None
    assert err.details["access_token"] == "[redacted]"
    assert "dXNlcjpwYXNzMTIzNDU=" not in str(err.details)


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "https://127.0.0.1/token",
        "http://localhost:8080/token",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/token",
        "https://10.0.0.1/token",
        "https://[::ffff:169.254.169.254]/token",
        "https://[fe80::1]/token",
    ],
)
def test_discovery_blocks_ssrf_and_loopback_pivots(bad_endpoint: str) -> None:
    def transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float, max_b: int) -> HttpResponse:
        doc = {
            "issuer": "https://id.example.com",
            "authorization_endpoint": "https://id.example.com/authorize",
            "token_endpoint": bad_endpoint,
            "jwks_uri": "https://id.example.com/jwks",
        }
        return HttpResponse(status=200, headers={}, body=json.dumps(doc).encode("utf-8"))

    with pytest.raises(AIDError):
        fetch_discovery("https://id.example.com", retry=None, transport=transport)


def test_jwks_ssrf_and_forbidden_jwt_headers_rejected() -> None:
    cache = JwksCache()
    with pytest.raises(AIDTokenError):
        cache.get_keys("https://169.254.169.254/jwks.json")
    with pytest.raises(AIDTokenError):
        cache.get_keys("https://metadata.google.internal/jwks.json")
    with pytest.raises(AIDTokenError):
        cache.get_keys("https://id.example.com/jwks#frag")

    for forbidden in ("jwk", "jku", "x5u", "x5c", "crit"):
        header = {"alg": "RS256", "typ": "JWT", forbidden: "injected"}
        payload = {"iss": "https://id.example.com", "sub": "u1", "aud": "c1", "exp": int(time.time()) + 600, "iat": int(time.time())}
        token = f"{_b64u(header)}.{_b64u(payload)}.c2lnbmF0dXJl"
        with pytest.raises(AIDTokenError, match=forbidden):
            verify_id_token(
                id_token=token,
                jwks_uri="https://id.example.com/jwks.json",
                issuer="https://id.example.com",
                audience="c1",
            )


def test_discovery_cache_control_and_bounded_eviction() -> None:
    now = [1000.0]
    calls = [0]
    cc_header = ["no-store"]

    def transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float, max_b: int) -> HttpResponse:
        calls[0] += 1
        issuer = url.removesuffix("/.well-known/openid-configuration")
        doc = {
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
        }
        return HttpResponse(
            status=200,
            headers={"Cache-Control": cc_header[0]},
            body=json.dumps(doc).encode("utf-8"),
        )

    cache = DiscoveryCache(ttl_s=60.0, max_entries=2, retry=None, transport=transport, now=lambda: now[0])

    # no-store never caches
    cache.get("https://a.example.com")
    cache.get("https://a.example.com")
    assert calls[0] == 2
    assert cache.size == 0

    # max-age=5 clamps 60s TTL
    cc_header[0] = "public, max-age=5"
    cache.get("https://a.example.com")
    assert cache.size == 1
    now[0] += 3.0
    cache.get("https://a.example.com")
    assert calls[0] == 3
    now[0] += 3.0
    cache.get("https://a.example.com")
    assert calls[0] == 4

    # max_entries=2 evicts oldest issuer
    cache.get("https://b.example.com")
    cache.get("https://c.example.com")
    assert cache.size == 2


def test_cross_tenant_isolation_and_concurrent_invalid_grant_adoption() -> None:
    storage = MemoryStorage()
    now_ms = time.time() * 1000.0

    tenant_a = AID(
        AIDConfig(
            issuer="https://tenant-a.example.com",
            client_id="client-a",
            redirect_uri="https://app.example.com/cb",
            storage=storage,
        )
    )
    tenant_b = AID(
        AIDConfig(
            issuer="https://tenant-b.example.com",
            client_id="client-b",
            redirect_uri="https://app.example.com/cb",
            storage=storage,
        )
    )

    sess_a = AIDSession(
        user=AIDUser(sub="alice"),
        tokens=AIDTokens(access_token="tok-a", expires_at=now_ms + 60_000, obtained_at=now_ms),
        issuer="https://tenant-a.example.com",
        client_id="client-a",
    )
    storage.set("aid:session", json.dumps(sess_a.to_dict()))

    assert tenant_a.get_session() is not None
    assert tenant_b.get_session() is None
    assert storage.get("aid:session") is not None  # Tenant B did not delete Tenant A's data

    # Rotation-race invalid_grant adoption
    def race_transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float, max_b: int) -> HttpResponse:
        if url.endswith("/.well-known/openid-configuration"):
            return HttpResponse(
                status=200,
                headers={},
                body=json.dumps(
                    {
                        "issuer": "https://tenant-a.example.com",
                        "authorization_endpoint": "https://tenant-a.example.com/authorize",
                        "token_endpoint": "https://tenant-a.example.com/token",
                    }
                ).encode("utf-8"),
            )
        # Another worker rotated the session while our POST was in flight
        winner = AIDSession(
            user=AIDUser(sub="alice"),
            tokens=AIDTokens(
                access_token="winner-access",
                refresh_token="rt-winner",
                expires_at=now_ms + 3_600_000,
                obtained_at=now_ms + 1000,
            ),
            issuer="https://tenant-a.example.com",
            client_id="client-a",
        )
        storage.set("aid:session", json.dumps(winner.to_dict()))
        return HttpResponse(status=400, headers={}, body=json.dumps({"error": "invalid_grant"}).encode("utf-8"))

    expired_sess = AIDSession(
        user=AIDUser(sub="alice"),
        tokens=AIDTokens(
            access_token="old-access",
            refresh_token="rt-old",
            expires_at=now_ms - 5_000,
            obtained_at=now_ms - 60_000,
        ),
        issuer="https://tenant-a.example.com",
        client_id="client-a",
    )
    storage.set("aid:session", json.dumps(expired_sess.to_dict()))

    racer = AID(
        AIDConfig(
            issuer="https://tenant-a.example.com",
            client_id="client-a",
            redirect_uri="https://app.example.com/cb",
            storage=storage,
        ),
        transport=race_transport,
    )
    adopted = racer.refresh()
    assert adopted.tokens.access_token == "winner-access"
    assert adopted.tokens.refresh_token == "rt-winner"


def test_deterministic_adversarial_fuzzing() -> None:
    seed = 0x12345678
    alphabet = "abc123:/?#[]@!$&'()*+,;=-._~%\r\n\x00 "
    samples = [
        "",
        "http://169.254.169.254",
        "https://[::ffff:169.254.169.254]",
        "javascript:alert(1)",
        "//evil.example/cb",
        f"https://app.example.com/cb?code=a&id_token={SAMPLE_JWT}",
    ]
    for _ in range(150):
        chars: list[str] = []
        seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
        length = (seed % 40) + 1
        for _ in range(length):
            seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
            chars.append(alphabet[seed % len(alphabet)])
        samples.append("".join(chars))

    for s in samples:
        try:
            res = normalize_issuer(s)
            assert res.startswith(("https://", "http://"))
        except AIDError as exc:
            assert SAMPLE_JWT not in exc.message

        try:
            target = normalize_return_to(s, "https://app.example.com/cb")
            if target is not None:
                assert target.startswith("https://app.example.com")
        except AIDError:
            pass

        try:
            assert_callback_url(s, "https://app.example.com/cb")
        except AIDError:
            pass

        red = redact({"token": s, "text": s})
        assert red["token"] == "[redacted]"
        assert SAMPLE_JWT not in json.dumps(red)


def test_server_side_ssrf_redirects_and_dns_rebinding() -> None:
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from ace_id.http import RedirectNotAllowedError, default_http_transport, resolve_and_validate_host

    # 1. Live loopback HTTP server returning 302 -> AWS IMDS metadata endpoint must be blocked
    class RedirectToMetadataHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/iam/security-credentials/")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), RedirectToMetadataHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(RedirectNotAllowedError):
            default_http_transport(
                "GET",
                f"http://127.0.0.1:{port}/.well-known/openid-configuration",
                {"Accept": "application/json"},
                None,
                5.0,
                65536,
            )
    finally:
        server.shutdown()
        server.server_close()

    # 2. Simulated DNS rebinding (public hostname resolving to metadata/private/loopback IPs)
    for evil_ip in [
        "169.254.169.254",
        "10.0.0.1",
        "127.0.0.1",
        "::1",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fe80::1",
    ]:
        family = socket.AF_INET6 if ":" in evil_ip else socket.AF_INET
        fake_resolver = lambda host, p, _f=family, _ip=evil_ip, **kw: [(_f, socket.SOCK_STREAM, 6, "", (_ip, p))]
        with pytest.raises(AIDError):
            resolve_and_validate_host("rebind.example.com", 443, resolver=fake_resolver)

    # 3. Legitimate public DNS resolution passes
    ok_resolver = lambda host, p, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
    _, pinned = resolve_and_validate_host("id.example.com", 443, resolver=ok_resolver)
    assert pinned == "93.184.216.34"

