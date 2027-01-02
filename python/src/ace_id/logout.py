"""OIDC Back-Channel Logout 1.0 logout-token verification."""

from __future__ import annotations

from typing import Any, Sequence

from .errors import AIDTokenError
from .jwt import DEFAULT_ALLOWED_SIGNING_ALGORITHMS, JwksCache, verify_compact_jws

BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def validate_logout_token_claims(payload: dict[str, Any], header: dict[str, Any] | None = None) -> None:
    """Validate claims after the compact JWS signature has been verified."""
    header = header or {}
    events = payload.get("events")
    if (not isinstance(events, dict) or BACKCHANNEL_LOGOUT_EVENT not in events or
            not isinstance(events[BACKCHANNEL_LOGOUT_EVENT], dict)):
        raise AIDTokenError("Logout token is missing the back-channel logout events claim")
    if "nonce" in payload:
        raise AIDTokenError("Logout token must not contain a nonce claim")
    if not ((isinstance(payload.get("sub"), str) and payload["sub"]) or
            (isinstance(payload.get("sid"), str) and payload["sid"])):
        raise AIDTokenError("Logout token must contain sub or sid")
    if not isinstance(payload.get("jti"), str) or not payload["jti"]:
        raise AIDTokenError("Logout token is missing a jti claim")
    if isinstance(payload.get("iat"), bool) or not isinstance(payload.get("iat"), (int, float)):
        raise AIDTokenError("Logout token is missing a valid iat claim")
    if "exp" in payload and (isinstance(payload["exp"], bool) or not isinstance(payload["exp"], (int, float))):
        raise AIDTokenError("Logout token exp claim must be a valid timestamp")
    if header.get("typ") not in (None, "logout+jwt"):
        raise AIDTokenError("Logout token has an invalid typ header")


def verify_logout_token(
    logout_token: str,
    *,
    jwks_uri: str | None = None,
    jwks_cache: JwksCache | None = None,
    public_key: Any | None = None,
    issuer: str,
    audience: str | Sequence[str],
    algorithms: Sequence[str] = tuple(DEFAULT_ALLOWED_SIGNING_ALGORITHMS),
    clock_tolerance_seconds: int = 60,
    now_seconds: float | None = None,
) -> dict[str, Any]:
    if not logout_token or not issuer or not audience or (isinstance(audience, (list, tuple)) and not audience):
        raise AIDTokenError("Logout token verification requires a token, issuer and audience")
    audiences = [audience] if isinstance(audience, str) else list(audience)
    # Verify the complete audience set explicitly below; this also supports
    # multi-audience logout tokens without requiring a particular array order.
    header, payload = verify_compact_jws(
        token=logout_token,
        jwks_uri=jwks_uri,
        jwks_cache=jwks_cache,
        public_key=public_key,
        issuer=issuer,
        audience=None,
        algorithms=algorithms,
        clock_tolerance_seconds=clock_tolerance_seconds,
        now=now_seconds,
    )
    aud = payload.get("aud")
    aud_values = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if not all(isinstance(item, str) and item for item in aud_values) or not set(audiences).intersection(aud_values):
        raise AIDTokenError("Logout token audience does not match this client")
    validate_logout_token_claims(payload, header)
    return payload


class LogoutTokenReplayCache:
    """Bounded replay cache; callers must use one shared cache per issuer."""

    def __init__(self, max_entries: int = 10_000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._entries: dict[str, float] = {}

    def check_and_record(self, token_id: str, now_seconds: float | None = None) -> None:
        import time
        now = time.time() if now_seconds is None else now_seconds
        if not isinstance(token_id, str) or not token_id:
            raise AIDTokenError("Logout token jti must be a non-empty string")
        self._entries = {key: value for key, value in self._entries.items() if value > now - 86400}
        if token_id in self._entries:
            raise AIDTokenError("Back-channel logout token has already been processed")
        if len(self._entries) >= self._max_entries:
            oldest = min(self._entries, key=self._entries.get)
            del self._entries[oldest]
        self._entries[token_id] = now


__all__ = ["BACKCHANNEL_LOGOUT_EVENT", "LogoutTokenReplayCache", "verify_logout_token"]
