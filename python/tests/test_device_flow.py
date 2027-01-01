"""Device grant (RFC 8628), DPoP, PAR, import_session, and 0.2.9 lifecycle tests."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import pytest

from ace_id import (
    AID,
    AIDConfig,
    AIDNetworkError,
    AIDServer,
    AIDServerConfig,
    AIDSession,
    AIDTokenError,
    AIDTokens,
    AIDUser,
    MemoryStorage,
)
from ace_id.pkce import base64url_decode

from test_ace_id import LocalOidcServer


@pytest.fixture()
def oidc() -> Any:
    server = LocalOidcServer()
    try:
        yield server
    finally:
        server.close()


def _client(
    oidc_server: LocalOidcServer,
    *,
    storage: MemoryStorage | None = None,
    client_id: str = "py-client",
    dpop: bool = False,
    **config_kwargs: Any,
) -> AID:
    return AID(
        AIDConfig(
            issuer=oidc_server.issuer,
            client_id=client_id,
            redirect_uri="https://app.example.test/cb",
            storage=storage or MemoryStorage(),
            dpop=dpop,
            **config_kwargs,
        )
    )


def _import_tokens(oidc_server: LocalOidcServer, **overrides: Any) -> AIDTokens:
    values: dict[str, Any] = {
        "access_token": "external-access",
        "token_type": "Bearer",
        "id_token": oidc_server.sign_id_token(),
        "refresh_token": "external-refresh",
        "expires_at": time.time() * 1000.0 + 3_600_000,
        "obtained_at": time.time() * 1000.0,
    }
    values.update(overrides)
    return AIDTokens(**values)


def test_request_device_authorization(oidc: LocalOidcServer) -> None:
    client = _client(oidc)
    auth = client.request_device_authorization()
    assert auth.user_code == "ABCD1234"
    assert auth.formatted_user_code == "ABCD-1234"
    assert auth.verification_uri_complete.endswith("user_code=ABCD-1234")
    assert auth.expires_at > time.time() * 1000.0
    assert auth.interval_seconds == 1
    path, form = next(p for p in oidc.post_log if p[0] == "/device/auth")
    assert form["client_id"] == "py-client"
    assert "openid" in form["scope"]


def test_poll_pending_slow_down_approved_and_session_survives_restart(
    oidc: LocalOidcServer,
) -> None:
    oidc.device_poll_errors = ["authorization_pending", "slow_down", "authorization_pending"]
    storage = MemoryStorage()
    client = _client(oidc, storage=storage)
    auth = client.request_device_authorization()

    updates: list[tuple[str, float]] = []
    session = client.poll_device_token(
        auth,
        interval_seconds=0.01,
        on_poll=lambda u: updates.append((u.status, u.interval_seconds)),
    )

    assert session.user.sub == "user-py-1"
    assert session.tokens.access_token.startswith("device-access")
    assert [s for s, _ in updates] == ["Pending", "SlowDown", "ApprovedOnPhone"]
    assert updates[1][1] == pytest.approx(5.01)

    restarted = _client(oidc, storage=storage)
    assert restarted.get_session() is not None
    assert restarted.get_session().user.sub == "user-py-1"
    assert restarted.is_authenticated()


def test_poll_denied_and_expired_are_typed_errors(oidc: LocalOidcServer) -> None:
    client = _client(oidc)
    oidc.device_poll_errors = ["access_denied"]
    auth = client.request_device_authorization()
    with pytest.raises(AIDTokenError) as denied:
        client.poll_device_token(auth, interval_seconds=0.01)
    assert denied.value.error == "access_denied"
    assert client.get_session() is None

    oidc.device_poll_errors = ["expired_token"]
    oidc.device_polls["device-code-1"] = 0
    auth2 = client.request_device_authorization()
    with pytest.raises(AIDTokenError) as expired:
        client.poll_device_token(auth2, interval_seconds=0.01)
    assert expired.value.error == "expired_token"


def test_cancel_device_authorization(oidc: LocalOidcServer) -> None:
    oidc.device_poll_errors = ["authorization_pending"] * 10
    storage = MemoryStorage()
    client = _client(oidc, storage=storage)
    auth = client.request_device_authorization()

    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            client.poll_device_token(auth, interval_seconds=30)
        except BaseException as exc:  # captured for assertion below
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.time() + 5
    while oidc.device_polls.get("device-code-1", 0) < 1 and time.time() < deadline:
        time.sleep(0.02)
    assert oidc.device_polls.get("device-code-1", 0) >= 1

    assert client.cancel_device_authorization() is True
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert isinstance(outcome.get("error"), AIDNetworkError)
    assert client.cancel_device_authorization() is False
    assert client.get_session() is None


def test_import_session_verifies_audience_and_subject(oidc: LocalOidcServer) -> None:
    client = _client(oidc)
    session = client.import_session(_import_tokens(oidc))
    assert session.user.sub == "user-py-1"
    assert client.get_session().tokens.access_token == "external-access"

    with pytest.raises(AIDTokenError):
        client.import_session(
            _import_tokens(oidc), AIDUser(sub="someone-else")
        )


def test_import_session_refuses_wrong_audience() -> None:
    other = LocalOidcServer(client_id="other-client")
    try:
        client = _client(other, client_id="py-client")
        with pytest.raises(Exception):
            client.import_session(_import_tokens(other))
        assert client.get_session() is None
    finally:
        other.close()


def test_par_pushes_request_when_advertised(oidc: LocalOidcServer) -> None:
    oidc.advertise_par = True
    client = _client(oidc)
    request = client.create_authorization_request()
    assert "request_uri=" in request.authorization_url
    assert "code_challenge=" not in request.authorization_url
    pushed = next(iter(oidc.par_requests.values()))
    assert pushed["code_challenge"]
    assert pushed["response_type"] == "code"


def test_dpop_proof_sent_when_enabled(oidc: LocalOidcServer) -> None:
    client = _client(oidc, dpop=True)
    auth = client.request_device_authorization()
    client.poll_device_token(auth, interval_seconds=0.01)

    proof = oidc.token_dpop_proofs[-1]
    assert proof
    header = json.loads(base64url_decode(proof.split(".")[0]))
    assert header["typ"] == "dpop+jwt"
    assert header["alg"] == "ES256"
    assert header["jwk"]["crv"] == "P-256"
    assert "kid" not in header


def test_dpop_scheme_for_bound_token(oidc: LocalOidcServer) -> None:
    client = _client(oidc)
    client.import_session(_import_tokens(oidc, token_type="DPoP", access_token="bound-access"))
    client.authorized_request("GET", f"{oidc.issuer}/protected", allowed_origins=[oidc.issuer])
    assert oidc.api_auth_headers[0] == "DPoP bound-access"


def test_server_client_sends_dpop_proof_when_enabled(oidc: LocalOidcServer) -> None:
    server = AIDServer(
        AIDServerConfig(
            issuer=oidc.issuer,
            client_id="py-client",
            client_secret="py-secret",
            dpop=True,
        )
    )
    server.refresh("some-refresh-token")
    assert oidc.token_dpop_proofs[-1]


def test_session_expiry_observability(oidc: LocalOidcServer) -> None:
    client = _client(oidc, leeway_seconds=5, expiry_warning_seconds=60)
    client.import_session(
        _import_tokens(
            oidc,
            expires_at=time.time() * 1000.0 + 30_000,
        )
    )
    info = client.introspect_session()
    assert info.expires_at is not None
    assert info.seconds_remaining is not None
    assert 29 <= info.seconds_remaining <= 30
    assert info.can_refresh is True
    assert info.expiring_soon is True
    assert info.authenticated is True


def test_proactive_refresh_with_observer(oidc: LocalOidcServer) -> None:
    storage = MemoryStorage()
    seeded = AIDSession(
        user=AIDUser(sub="user-py-1"),
        tokens=AIDTokens(
            access_token="old-access",
            token_type="Bearer",
            refresh_token="old-refresh",
            expires_at=time.time() * 1000.0 + 121_000,
            obtained_at=time.time() * 1000.0 - 1000,
        ),
        issuer=oidc.issuer,
        client_id="py-client",
    )
    storage.set("aid:session", json.dumps(seeded.to_dict()))
    client = _client(oidc, storage=storage)
    unsubscribe = client.on_auth_state_change(lambda s: None)
    try:
        deadline = time.time() + 8
        while oidc.token_calls < 1 and time.time() < deadline:
            time.sleep(0.05)
        assert oidc.token_calls >= 1
    finally:
        unsubscribe()
        client.destroy()


def test_sign_out_revocation_reported_and_skippable(oidc: LocalOidcServer) -> None:
    client = _client(oidc)
    client.import_session(_import_tokens(oidc))
    client.sign_out()
    assert client.last_sign_out_revoked is True
    assert "external-refresh" in oidc.revoked_tokens
    assert client.get_session() is None

    client.import_session(_import_tokens(oidc))
    revoked_before = list(oidc.revoked_tokens)
    client.sign_out(revoke=False)
    assert client.last_sign_out_revoked is False
    assert oidc.revoked_tokens == revoked_before
