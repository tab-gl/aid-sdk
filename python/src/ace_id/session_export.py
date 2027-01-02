"""Versioned session export/import envelopes.

The envelope is authenticated later by :meth:`AID.import_session`, which verifies
the ID token, tenant, nonce, session identifier and token hashes. The JSON itself
is not a substitute for that verification.
"""

from __future__ import annotations

import json
from typing import Any

from .errors import AIDSessionError
from .types import AIDSession

SESSION_EXPORT_FORMAT = "ace-id-session"
SESSION_EXPORT_VERSION = 1
_MAX_EXPORT_BYTES = 1024 * 1024


def assert_session_export_tenant(session: AIDSession, issuer: str, client_id: str) -> None:
    if session.issuer != issuer or session.client_id != client_id:
        raise AIDSessionError("Exported session belongs to a different issuer or client")


def serialize_session_export(session: AIDSession) -> str:
    if not isinstance(session, AIDSession):
        raise AIDSessionError("export_session requires an AIDSession")
    return json.dumps(
        {
            "format": SESSION_EXPORT_FORMAT,
            "version": SESSION_EXPORT_VERSION,
            "session": session.to_dict(),
        },
        separators=(",", ":"),
    )


def parse_session_export(raw: str) -> AIDSession:
    if not isinstance(raw, str) or not raw or len(raw.encode("utf-8")) > _MAX_EXPORT_BYTES:
        raise AIDSessionError("Exported session is empty or exceeds the accepted size limit")
    try:
        value: Any = json.loads(raw)
    except Exception as exc:
        raise AIDSessionError("Exported session is not valid JSON", cause=exc) from exc
    if not isinstance(value, dict):
        raise AIDSessionError("Exported session must be a JSON object")
    if value.get("format") != SESSION_EXPORT_FORMAT or value.get("version") != SESSION_EXPORT_VERSION:
        raise AIDSessionError("Exported session has an unsupported format or version")
    data = value.get("session")
    if not isinstance(data, dict) or not isinstance(data.get("user"), dict) or not isinstance(data.get("tokens"), dict):
        raise AIDSessionError("Exported session is missing its session payload")
    user = data["user"]
    tokens = data["tokens"]
    if not isinstance(user.get("sub"), str) or not user["sub"]:
        raise AIDSessionError("Exported session has an invalid user payload")
    if not isinstance(tokens.get("accessToken"), str) or not tokens["accessToken"]:
        raise AIDSessionError("Exported session is missing required token fields")
    if not isinstance(tokens.get("tokenType"), str) or not tokens["tokenType"]:
        raise AIDSessionError("Exported session is missing required token fields")
    for field in ("issuer", "clientId", "nonce", "sid"):
        if field in data and (not isinstance(data[field], str) or not data[field]):
            raise AIDSessionError(f"Exported session {field} must be a non-empty string")
    try:
        return AIDSession.from_dict(data)
    except Exception as exc:
        raise AIDSessionError("Exported session payload is invalid", cause=exc) from exc


__all__ = [
    "SESSION_EXPORT_FORMAT",
    "SESSION_EXPORT_VERSION",
    "serialize_session_export",
    "parse_session_export",
]
