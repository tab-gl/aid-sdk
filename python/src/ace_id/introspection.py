"""RFC 7662 token introspection response validation."""

from __future__ import annotations

import math
import time
from typing import Any

from .errors import AIDTokenError
from .types import AIDIntrospectionResult


def parse_introspection_response(
    payload: dict[str, Any], *, client_id: str, now_seconds: float | None = None
) -> AIDIntrospectionResult:
    if not isinstance(payload, dict) or not isinstance(payload.get("active"), bool):
        raise AIDTokenError("Introspection response is missing a boolean active claim")
    result = AIDIntrospectionResult(active=payload["active"])
    for source, target in (("sub", "sub"), ("scope", "scope"), ("iss", "iss"), ("token_type", "token_type"), ("username", "username")):
        value = payload.get(source)
        if value is not None:
            if not isinstance(value, str):
                raise AIDTokenError(f"Introspection {source} claim must be a string")
            setattr(result, target, value)
    if "client_id" in payload:
        value = payload["client_id"]
        if not isinstance(value, str) or not value:
            raise AIDTokenError("Introspection client_id claim must be a non-empty string")
        if value != client_id:
            raise AIDTokenError("Introspection response belongs to a different client")
        result.client_id = value
    if "aud" in payload:
        value = payload["aud"]
        audiences = [value] if isinstance(value, str) else value
        if (not isinstance(audiences, list) or not audiences or
                any(not isinstance(item, str) or not item for item in audiences) or client_id not in audiences):
            raise AIDTokenError("Introspection audience does not match this client")
        result.aud = value
    for field in ("exp", "iat", "nbf"):
        value = payload.get(field)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise AIDTokenError(f"Introspection {field} claim must be a valid timestamp")
        setattr(result, field, value)
    now = time.time() if now_seconds is None else now_seconds
    if result.active and ((result.exp is not None and result.exp <= now) or
                          (result.nbf is not None and result.nbf > now)):
        result.active = False
    return result


__all__ = ["parse_introspection_response"]
