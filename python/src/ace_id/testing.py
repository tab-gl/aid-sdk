"""Testing helpers for Ace ID Python consumers."""

from __future__ import annotations

import json
import time
from typing import Any

from .storage import MemoryStorage
from .types import AIDSession, AIDTokens, AIDUser


def create_mock_session(
    *,
    sub: str = "mock-user",
    email: str = "mock@example.test",
    name: str = "Mock User",
    access_token: str = "mock-access-token",
    refresh_token: str | None = "mock-refresh-token",
    id_token: str | None = "mock.id.token",
    expires_in_seconds: float | None = 3600.0,
    scope: str = "openid profile email",
    nonce: str = "mock-nonce",
    auth_time: int | None = None,
    now_ms: float | None = None,
) -> AIDSession:
    now = now_ms if now_ms is not None else time.time() * 1000.0
    expires_at = (now + expires_in_seconds * 1000.0) if expires_in_seconds is not None else None
    reported_lifetime = (
        None
        if expires_in_seconds is None
        else (expires_in_seconds if expires_in_seconds >= 0 else 3600.0)
    )
    obtained_at = (
        (expires_at - 3600.0 * 1000.0)
        if expires_in_seconds is not None and expires_in_seconds < 0 and expires_at is not None
        else now
    )
    return AIDSession(
        user=AIDUser(sub=sub, email=email, name=name),
        tokens=AIDTokens(
            access_token=access_token,
            refresh_token=refresh_token,
            id_token=id_token,
            token_type="Bearer",
            expires_in=reported_lifetime,
            expires_at=expires_at,
            obtained_at=obtained_at,
            scope=scope,
        ),
        nonce=nonce,
        auth_time=auth_time,
    )


def create_mock_storage(
    *,
    session: AIDSession | None = None,
    prefix: str = "aid",
    entries: dict[str, str] | None = None,
) -> MemoryStorage:
    storage = MemoryStorage()
    for k, v in (entries or {}).items():
        storage.set(k, v)
    if session is not None:
        storage.set(f"{prefix}:session", json.dumps(session.to_dict()))
    return storage
