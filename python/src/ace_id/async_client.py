"""Asyncio-friendly facades over the synchronous Ace ID clients.

The protocol implementation remains shared with :mod:`ace_id.client`; network
and cryptographic work runs in a worker thread so an event loop is never
blocked. No second OIDC implementation or additional HTTP dependency is needed.
"""

from __future__ import annotations

import asyncio
from functools import partial
from typing import Any, Callable, Sequence

from .client import AID, AIDServer
from .device import DeviceAuthorization, DevicePollUpdate
from .jwt import JwksCache
from .http import HttpTransport
from .types import (
    AIDAuthorizationOptions,
    AIDAuthorizationRequest,
    AIDCallbackResult,
    AIDConfig,
    AIDConfigReport,
    AIDServerConfig,
    AIDSession,
    AIDSessionInfo,
    AIDSessionState,
    AIDTokens,
    AIDUser,
)


async def _run(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    return await asyncio.to_thread(partial(function, *args, **kwargs))


class AsyncAID:
    """Async facade for :class:`ace_id.AID` with the same session semantics."""

    def __init__(
        self,
        config: AIDConfig,
        *,
        transport: HttpTransport | None = None,
        jwks_cache: JwksCache | None = None,
    ) -> None:
        self._client = AID(config, transport=transport, jwks_cache=jwks_cache)

    @property
    def sync_client(self) -> AID:
        """Escape hatch for synchronous getters and listener registration."""
        return self._client

    def get_session(self) -> AIDSession | None:
        return self._client.get_session()

    def current_session(self) -> AIDSession | None:
        return self._client.current_session()

    def is_authenticated(self) -> bool:
        return self._client.is_authenticated()

    def get_user(self) -> AIDUser | None:
        return self._client.get_user()

    def get_access_token(self) -> str | None:
        return self._client.get_access_token()

    def get_auth_state(self) -> AIDSessionState:
        return self._client.get_auth_state()

    def introspect_session(self) -> AIDSessionInfo:
        return self._client.introspect_session()

    def on_auth_state_change(self, listener: Callable[[AIDSessionState], None]) -> Callable[[], None]:
        return self._client.on_auth_state_change(listener)

    def on(self, event: str, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        return self._client.on(event, listener)

    def once(self, event: str, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        return self._client.once(event, listener)

    def cancel_device_authorization(self) -> bool:
        return self._client.cancel_device_authorization()

    def clear_discovery_cache(self) -> None:
        self._client.clear_discovery_cache()

    def get_id_token_claims(self) -> dict[str, Any] | None:
        return self._client.get_id_token_claims()

    @property
    def last_sign_out_revoked(self) -> bool:
        return self._client.last_sign_out_revoked

    def destroy(self) -> None:
        self._client.destroy()

    async def create_authorization_request(
        self, options: AIDAuthorizationOptions | None = None
    ) -> AIDAuthorizationRequest:
        return await _run(self._client.create_authorization_request, options)

    async def handle_callback(self, callback_url: str) -> AIDCallbackResult:
        return await _run(self._client.handle_callback, callback_url)

    async def sign_in_silently(self, options: AIDAuthorizationOptions | None = None) -> AIDAuthorizationRequest:
        return await _run(self._client.sign_in_silently, options)

    async def handle_callback_form_post(self, body: str | dict[str, str]) -> AIDCallbackResult:
        return await _run(self._client.handle_callback_form_post, body)

    async def request_device_authorization(self, *, scope: str | None = None) -> DeviceAuthorization:
        return await _run(self._client.request_device_authorization, scope=scope)

    async def poll_device_token(
        self,
        authorization: DeviceAuthorization,
        *,
        on_poll: Callable[[DevicePollUpdate], None] | None = None,
        interval_seconds: float | None = None,
        cancel_event: Any = None,
    ) -> AIDSession:
        return await _run(
            self._client.poll_device_token,
            authorization,
            on_poll=on_poll,
            interval_seconds=interval_seconds,
            cancel_event=cancel_event,
        )

    async def export_session(self) -> str:
        return self._client.export_session()

    async def import_session(self, tokens: AIDTokens | str, user: AIDUser | None = None) -> AIDSession:
        return await _run(self._client.import_session, tokens, user)

    async def refresh(self) -> AIDSession:
        return await _run(self._client.refresh)

    async def refresh_session(self) -> AIDSession:
        return await _run(self._client.refresh_session)

    async def get_valid_access_token(self, leeway_seconds: int | None = None) -> str | None:
        return await _run(self._client.get_valid_access_token, leeway_seconds)

    async def recover_session(self, leeway_seconds: int | None = None) -> AIDSession | None:
        return await _run(self._client.recover_session, leeway_seconds)

    async def get_verified_id_token_claims(self) -> dict[str, Any] | None:
        return await _run(self._client.get_verified_id_token_claims)

    async def validate_configuration(self) -> AIDConfigReport:
        return await _run(self._client.validate_configuration)

    async def fetch_user_profile(self, *, use_cached_session: bool = False) -> AIDUser:
        return await _run(self._client.fetch_user_profile, use_cached_session=use_cached_session)

    async def sign_out(self, *, redirect_to: str | None = None, revoke: bool = True) -> str | None:
        return await _run(self._client.sign_out, redirect_to=redirect_to, revoke=revoke)

    async def logout(self, *, redirect_to: str | None = None, revoke: bool = True) -> str | None:
        return await _run(self._client.logout, redirect_to=redirect_to, revoke=revoke)

    async def authorized_request(
        self,
        method: str,
        url: str,
        *,
        allowed_origins: Sequence[str] | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        retry_on_unauthorized: bool = True,
        timeout_s: float | None = None,
        max_bytes: int = 512 * 1024,
    ) -> Any:
        return await _run(
            self._client.authorized_request,
            method,
            url,
            allowed_origins=allowed_origins,
            headers=headers,
            body=body,
            retry_on_unauthorized=retry_on_unauthorized,
            timeout_s=timeout_s,
            max_bytes=max_bytes,
        )


class AsyncAIDServer:
    """Async facade for the confidential :class:`ace_id.AIDServer`."""

    def __init__(
        self,
        config: AIDServerConfig,
        *,
        transport: HttpTransport | None = None,
        jwks_cache: JwksCache | None = None,
    ) -> None:
        self._client = AIDServer(config, transport=transport, jwks_cache=jwks_cache)

    @property
    def sync_client(self) -> AIDServer:
        return self._client

    def invalidate_discovery(self) -> None:
        self._client.invalidate_discovery()

    async def discovery(self) -> dict[str, Any]:
        return await _run(self._client.discovery)

    async def authorization_url(self, **kwargs: Any) -> str:
        return await _run(self._client.authorization_url, **kwargs)

    async def exchange_code(self, code: str, redirect_uri: str, **kwargs: Any) -> AIDTokens:
        return await _run(self._client.exchange_code, code, redirect_uri, **kwargs)

    async def verify_id_token(self, id_token: str, **kwargs: Any) -> AIDUser:
        return await _run(self._client.verify_id_token, id_token, **kwargs)

    async def refresh(self, refresh_token: str, *, scope: str | None = None) -> AIDTokens:
        return await _run(self._client.refresh, refresh_token, scope=scope)

    async def user_info(self, access_token: str, *, token_type: str | None = None) -> AIDUser:
        return await _run(self._client.user_info, access_token, token_type=token_type)

    async def introspect_token(self, token: str, *, token_type_hint: str | None = None) -> Any:
        return await _run(self._client.introspect_token, token, token_type_hint=token_type_hint)

    async def verify_logout_token(self, logout_token: str) -> dict[str, Any]:
        return await _run(self._client.verify_logout_token, logout_token)

    async def handle_backchannel_logout(self, logout_token: str) -> dict[str, Any]:
        return await _run(self._client.handle_backchannel_logout, logout_token)

    async def revoke_token(self, token: str, *, token_type_hint: str | None = None) -> None:
        return await _run(self._client.revoke_token, token, token_type_hint=token_type_hint)


__all__ = ["AsyncAID", "AsyncAIDServer"]
