"""Session state derivation, credential-free introspection, and AES-GCM cookie sealing."""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AIDConfigurationError
from .pkce import base64url_decode, base64url_encode
from .types import (
    AIDSession,
    AIDSessionHealth,
    AIDSessionInfo,
    AIDSessionState,
    AIDTokens,
)

DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS = 60_000


def has_known_expiry(tokens: AIDTokens) -> bool:
    return (
        tokens.expires_at is not None
        and math.isfinite(tokens.expires_at)
        and tokens.expires_at > 0
    )


def is_token_expired(
    tokens: AIDTokens,
    *,
    leeway_seconds: int = 60,
    now_ms: float | None = None,
) -> bool:
    if not has_known_expiry(tokens):
        return True
    now = now_ms if now_ms is not None else time.time() * 1000.0
    assert tokens.expires_at is not None
    return now >= tokens.expires_at - leeway_seconds * 1000.0


def should_refresh_token(
    tokens: AIDTokens,
    *,
    leeway_seconds: int = 60,
    unknown_expiry_refresh_interval_ms: int = DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS,
    now_ms: float | None = None,
) -> bool:
    now = now_ms if now_ms is not None else time.time() * 1000.0
    if has_known_expiry(tokens):
        return is_token_expired(tokens, leeway_seconds=leeway_seconds, now_ms=now)
    obtained = tokens.obtained_at if tokens.obtained_at is not None and math.isfinite(tokens.obtained_at) else 0.0
    if obtained <= 0:
        return True
    return (now - obtained) >= unknown_expiry_refresh_interval_ms


def derive_session_state(
    session: AIDSession | None,
    *,
    leeway_seconds: int = 60,
    now_ms: float | None = None,
) -> AIDSessionState:
    if session is None:
        return AIDSessionState(status="unauthenticated")
    if not has_known_expiry(session.tokens):
        return AIDSessionState(status="authenticated", session=session, expiry_unknown=True)
    if is_token_expired(session.tokens, leeway_seconds=leeway_seconds, now_ms=now_ms):
        return AIDSessionState(status="expired", session=session)
    return AIDSessionState(status="authenticated", session=session, expiry_unknown=False)


def derive_session_health(
    state: AIDSessionState,
    *,
    expiry_warning_seconds: int = 60,
    now_ms: float | None = None,
) -> AIDSessionHealth:
    now = now_ms if now_ms is not None else time.time() * 1000.0
    warning_ms = expiry_warning_seconds * 1000.0
    if state.status == "unauthenticated":
        return "unauthenticated"
    if state.status == "refresh-failed":
        return "refresh-failed"
    if state.status == "expired":
        return "expired"
    session = state.session
    if session is None:
        return "unauthenticated"
    if state.expiry_unknown or not has_known_expiry(session.tokens):
        return "unknown"
    assert session.tokens.expires_at is not None
    remaining = session.tokens.expires_at - now
    if remaining <= 0:
        return "expired"
    return "expiring" if remaining <= warning_ms else "valid"


def introspect_session(
    session: AIDSession | None,
    state: AIDSessionState,
    *,
    issuer: str,
    client_id: str,
    expiry_warning_seconds: int = 60,
    now_ms: float | None = None,
) -> AIDSessionInfo:
    now = now_ms if now_ms is not None else time.time() * 1000.0
    health = derive_session_health(
        state, expiry_warning_seconds=expiry_warning_seconds, now_ms=now
    )
    if session is None:
        return AIDSessionInfo(
            status=state.status,
            health=health,
            authenticated=False,
            issuer=issuer,
            client_id=client_id,
            subject=None,
            scopes=[],
            expires_at=None,
            obtained_at=None,
            remaining_ms=None,
            expiry_unknown=False,
            has_refresh_token=False,
            has_id_token=False,
            auth_time=None,
            seconds_remaining=None,
            can_refresh=False,
            expiring_soon=False,
        )
    known = has_known_expiry(session.tokens)
    expires_at = session.tokens.expires_at if known else None
    remaining_ms = max(0.0, expires_at - now) if expires_at is not None else None
    scopes = session.tokens.scope.split() if session.tokens.scope else []
    authenticated = state.status == "authenticated" and known and (expires_at is not None and expires_at > now)
    return AIDSessionInfo(
        status=state.status,
        health=health,
        authenticated=authenticated,
        issuer=issuer,
        client_id=client_id,
        subject=session.user.sub,
        scopes=scopes,
        expires_at=expires_at,
        obtained_at=session.tokens.obtained_at,
        remaining_ms=remaining_ms,
        expiry_unknown=not known,
        has_refresh_token=bool(session.tokens.refresh_token),
        has_id_token=bool(session.tokens.id_token),
        auth_time=session.auth_time,
        seconds_remaining=int(remaining_ms // 1000) if remaining_ms is not None else None,
        can_refresh=bool(session.tokens.refresh_token) and known,
        expiring_soon=remaining_ms is not None and remaining_ms <= expiry_warning_seconds * 1000.0,
    )


def _derive_aes_key(secret: str) -> bytes:
    if not isinstance(secret, str) or len(secret) < 16:
        raise AIDConfigurationError("Session sealing secret must be at least 16 characters")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def seal_payload(
    secret: str,
    payload: dict[str, Any],
    *,
    ttl_seconds: int = 7 * 24 * 60 * 60,
    now_s: float | None = None,
) -> str:
    """Encrypt and authenticate a JSON payload using AES-256-GCM (v1 format)."""
    key = _derive_aes_key(secret)
    current = now_s if now_s is not None else time.time()
    envelope = {**payload, "exp": int(current + ttl_seconds)}
    iv = secrets.token_bytes(12)
    plaintext = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(iv, plaintext, b"v1")
    return f"v1.{base64url_encode(iv)}.{base64url_encode(ciphertext)}"


def open_payload(
    secret: str,
    sealed: str | None,
    *,
    now_s: float | None = None,
) -> dict[str, Any] | None:
    """Decrypt and verify a sealed payload, returning None if invalid or expired."""
    if not sealed or not isinstance(sealed, str):
        return None
    parts = sealed.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        return None
    try:
        key = _derive_aes_key(secret)
        iv = base64url_decode(parts[1])
        ciphertext = base64url_decode(parts[2])
        plaintext = AESGCM(key).decrypt(iv, ciphertext, b"v1")
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        exp = data.get("exp")
        current = now_s if now_s is not None else time.time()
        if not isinstance(exp, (int, float)) or current >= float(exp):
            return None
        return data
    except Exception:
        return None
