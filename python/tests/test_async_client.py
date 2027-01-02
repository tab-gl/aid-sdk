"""Async facade tests; the protocol remains the synchronous implementation."""

from __future__ import annotations

import asyncio
import json

from ace_id import AIDConfig, AsyncAID
from ace_id.http import HttpResponse


def test_async_authorization_request_uses_worker_transport() -> None:
    issuer = "https://identity.example.test"

    def transport(method, url, headers, body, timeout_s, max_bytes):
        assert method == "GET"
        assert url == f"{issuer}/.well-known/openid-configuration"
        return HttpResponse(
            status=200,
            headers={"content-type": "application/json"},
            body=json.dumps({
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "jwks_uri": f"{issuer}/jwks",
            }).encode(),
        )

    async def run() -> None:
        client = AsyncAID(AIDConfig(
            issuer=issuer,
            client_id="client-1",
            redirect_uri="https://app.example.test/callback",
        ), transport=transport)
        request = await client.create_authorization_request()
        assert request.state
        assert "code_challenge=S256" not in request.authorization_url
        assert "code_challenge_method=S256" in request.authorization_url
        assert client.get_session() is None
        client.destroy()

    asyncio.run(run())


def test_async_facade_exposes_the_remaining_sync_getters_and_validation() -> None:
    issuer = "https://identity.example.test"
    calls: list[str] = []

    def transport(method, url, headers, body, timeout_s, max_bytes):
        calls.append(url)
        return HttpResponse(
            status=200,
            headers={"content-type": "application/json"},
            body=json.dumps({
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/authorize",
                "token_endpoint": f"{issuer}/token",
                "jwks_uri": f"{issuer}/jwks",
                "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["ES256"],
            }).encode(),
        )

    async def run() -> None:
        client = AsyncAID(AIDConfig(
            issuer=issuer,
            client_id="client-1",
            redirect_uri="https://app.example.test/callback",
        ), transport=transport)
        report = await client.validate_configuration()
        assert report.ok, report.summary
        assert any(check.name == "discovery" and check.status == "pass" for check in report.checks)
        assert client.get_id_token_claims() is None
        assert await client.get_verified_id_token_claims() is None
        assert client.last_sign_out_revoked is False
        client.clear_discovery_cache()
        client.destroy()

    asyncio.run(run())
    assert calls, "validate_configuration must reach discovery through the transport"
