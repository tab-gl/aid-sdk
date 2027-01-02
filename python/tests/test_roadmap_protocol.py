"""Behavioral tests for the roadmap protocol additions."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ace_id import (
    AID,
    AIDAuthenticationError,
    AIDConfig,
    AIDStorageError,
    AIDTokenError,
    EncryptedDpopKeyPersistence,
    MemoryStorage,
    create_client_assertion,
    create_dpop_key_pair,
    create_dpop_proof,
    validate_client_assertion,
)
from ace_id.dpop import DpopNonceCache, DpopNonceTransport
from ace_id.http import HttpResponse
from ace_id.pkce import base64url_decode, base64url_encode
from test_ace_id import LocalOidcServer


def _json_response(status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> HttpResponse:
    return HttpResponse(status=status, headers=headers or {}, body=json.dumps(payload).encode())


def test_base64url_decoder_rejects_non_canonical_padding_and_bits() -> None:
    assert base64url_decode("Zg") == b"f"
    assert base64url_decode("Zg==") == b"f"
    assert base64url_decode("Zm8=") == b"fo"
    for value in ("Zh", "Zg=", "Zg===", "Zm9v====", "Zg+"):
        with pytest.raises(ValueError):
            base64url_decode(value)


def test_dpop_nonce_transport_retries_once_with_fresh_proof() -> None:
    calls: list[dict[str, str]] = []

    def transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float, max_bytes: int) -> HttpResponse:
        calls.append(headers)
        if len(calls) == 1:
            return _json_response(400, {"error": "invalid_dpop_proof"}, {"DPoP-Nonce": "provider-nonce"})
        return _json_response(200, {"access_token": "ok"})

    pair = create_dpop_key_pair()
    initial_proof = create_dpop_proof(pair, http_method="POST", http_url="https://identity.example.test/token")
    wrapped = DpopNonceTransport(transport, lambda: pair, DpopNonceCache())
    response = wrapped("POST", "https://identity.example.test/token", {"DPoP": initial_proof}, b"a=b", 1.0, 1024)
    assert response.status == 200
    assert len(calls) == 2
    proof = calls[1]["DPoP"]
    payload = json.loads(base64url_decode(proof.split(".")[1]))
    assert payload["nonce"] == "provider-nonce"
    assert payload["jti"] != json.loads(base64url_decode(calls[0]["DPoP"].split(".")[1]))["jti"]


def test_encrypted_dpop_key_persistence_round_trip_and_tamper() -> None:
    backing = MemoryStorage()
    persistence = EncryptedDpopKeyPersistence(backing, bytes(range(32)))
    pair = create_dpop_key_pair()
    persistence.save("tenant:client", pair)
    restored = persistence.load("tenant:client")
    assert restored is not None
    assert restored.thumbprint == pair.thumbprint
    assert restored.public_jwk == pair.public_jwk
    raw = backing.get("dpop:tenant:client")
    assert raw is not None and pair.private_key.private_bytes is not None
    assert "privateKey" not in raw
    backing.set("dpop:tenant:client", raw[:-1] + ("A" if raw[-1] != "A" else "B"))
    with pytest.raises(AIDStorageError):
        persistence.load("tenant:client")


def test_private_key_jwt_round_trip_and_audience_binding() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assertion = create_client_assertion(
        "client-1", private_key=key, algorithm="RS256",
        audience="https://identity.example.test/token", now_seconds=1700000000,
    )
    payload = validate_client_assertion(
        assertion, public_key=key.public_key(), client_id="client-1",
        audience="https://identity.example.test/token", now_seconds=1700000000,
    )
    assert payload["sub"] == "client-1"
    with pytest.raises(AIDTokenError):
        validate_client_assertion(
            assertion, public_key=key.public_key(), client_id="client-1",
            audience="https://other.example.test/token", now_seconds=1700000000,
        )


def test_export_import_round_trip_requires_token_binding() -> None:
    server = LocalOidcServer()
    try:
        access = "external-access"
        digest = hashlib.sha256(access.encode()).digest()[:16]
        id_token = server.sign_id_token(claims={"at_hash": base64url_encode(digest), "sid": "session-1"})
        from ace_id import AIDTokens
        tokens = AIDTokens(access_token=access, token_type="Bearer", id_token=id_token)
        config = AIDConfig(
            issuer=server.issuer, client_id=server.client_id,
            redirect_uri="https://app.example.test/cb", storage=MemoryStorage(),
        )
        first = AID(config)
        first.import_session(tokens)
        exported = first.export_session()
        second = AID(AIDConfig(
            issuer=server.issuer, client_id=server.client_id,
            redirect_uri="https://app.example.test/cb", storage=MemoryStorage(),
        ))
        restored = second.import_session(exported)
        assert restored.user.sub == "user-py-1"
        assert restored.sid == "session-1"
    finally:
        server.close()


def test_silent_prompt_none_maps_provider_error() -> None:
    server = LocalOidcServer()
    try:
        storage = MemoryStorage()
        client = AID(AIDConfig(
            issuer=server.issuer, client_id=server.client_id,
            redirect_uri="https://app.example.test/cb", storage=storage,
        ))
        request = client.sign_in_silently()
        assert "prompt=none" in request.authorization_url
        with pytest.raises(AIDAuthenticationError) as error:
            client.handle_callback(
                f"https://app.example.test/cb?error=login_required&state={request.state}"
            )
        assert error.value.details["reason"] == "login_required"
    finally:
        server.close()
