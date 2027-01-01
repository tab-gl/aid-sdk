"""OAuth 2.0 Device Authorization Grant (RFC 8628) models.

A person signs in by typing a short code on any device instead of opening a
browser on the device that is signing in. The provider already enables the
device flow; this module carries the client half: the authorization response
shape, the user-code grouping the provider's page shows, and the polling
state machine the SDK drives.

The polling state is a first-class value, not a bare boolean, so an app can
say "waiting for you to approve on your phone" without treating a pending
poll as an error. ``authorization_pending`` is what that wait looks like on
the wire; ``slow_down`` means the interval grows by five seconds;
``access_denied`` and ``expired_token`` are terminal typed errors.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from .errors import AIDTokenError

DeviceFlowErrorCode = Literal[
    "authorization_pending",
    "slow_down",
    "access_denied",
    "expired_token",
]

#: Stable device-flow error codes, shared by every Ace ID SDK.
DEVICE_FLOW_ERROR_CODES: tuple[DeviceFlowErrorCode, ...] = (
    "authorization_pending",
    "slow_down",
    "access_denied",
    "expired_token",
)

DevicePollStatus = Literal["Pending", "SlowDown", "ApprovedOnPhone"]


@dataclass(frozen=True)
class DeviceAuthorization:
    """Device authorization response (RFC 8628 section 3.2), normalized.

    ``device_code`` is a secret: it is sent only to the token endpoint and
    must never be logged. ``formatted_user_code`` is the human-facing
    grouping (``ABCD-1234``) the provider's page shows; ``user_code`` is the
    raw value. ``expires_at`` is epoch milliseconds derived from the
    reported ``expires_in`` so apps can render a countdown without clock
    math of their own.
    """

    device_code: str
    user_code: str
    formatted_user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_in: float
    expires_at: float
    interval_seconds: float


@dataclass(frozen=True)
class DevicePollUpdate:
    """One polling state transition.

    ``Pending`` covers both browser approval and GitHub-style mobile
    verification (the signed-in Ace ID app confirms with a number match) —
    on the wire both are ``authorization_pending``, so the SDK sees one
    state. ``SlowDown`` means the provider asked for a longer interval; the
    SDK has already added five seconds. ``ApprovedOnPhone`` means the token
    exchange succeeded and a session was stored.
    """

    status: DevicePollStatus
    interval_seconds: float
    expires_at: float


_NON_ALPHANUMERIC = re.compile(r"[^A-Za-z0-9]")


def format_user_code(user_code: str) -> str:
    """Group a user code the way the provider's page shows it (``ABCD-1234``).

    The raw code is uppercased, stripped of existing separators, and chunked
    in groups of four. A code that is already grouped stays grouped; a short
    code is returned as-is rather than padded, because padding would change
    what the person must type.
    """
    cleaned = _NON_ALPHANUMERIC.sub("", user_code).upper()
    if not cleaned:
        return user_code
    return "-".join(cleaned[i : i + 4] for i in range(0, len(cleaned), 4))


def parse_device_authorization(
    payload: dict[str, Any],
    *,
    now_ms: float | None = None,
) -> DeviceAuthorization:
    """Parse and validate a device authorization response (RFC 8628 section 3.2).

    Every required field is checked before a code is shown to the person: a
    malformed response must fail here rather than produce a code that cannot
    be redeemed.
    """
    now = now_ms if now_ms is not None else time.time() * 1000.0

    def _required_str(key: str) -> str:
        value = payload.get(key)
        if not isinstance(value, str) or not value:
            raise AIDTokenError(f'Device authorization response is missing "{key}"')
        return value

    device_code = _required_str("device_code")
    user_code = _required_str("user_code")
    verification_uri = _required_str("verification_uri")
    verification_uri_complete = _required_str("verification_uri_complete")

    expires_in = payload.get("expires_in")
    if (
        not isinstance(expires_in, (int, float))
        or isinstance(expires_in, bool)
        or expires_in <= 0
    ):
        raise AIDTokenError('Device authorization response has an invalid "expires_in"')

    interval = payload.get("interval")
    interval_seconds = (
        float(interval)
        if isinstance(interval, (int, float)) and not isinstance(interval, bool) and interval > 0
        else 5.0
    )

    return DeviceAuthorization(
        device_code=device_code,
        user_code=user_code,
        formatted_user_code=format_user_code(user_code),
        verification_uri=verification_uri,
        verification_uri_complete=verification_uri_complete,
        expires_in=float(expires_in),
        expires_at=now + float(expires_in) * 1000.0,
        interval_seconds=interval_seconds,
    )


def device_error_from_payload(payload: dict[str, Any]) -> DeviceFlowErrorCode | None:
    """Interpret a token-endpoint error body during a device poll.

    Returns the device error code, or ``None`` when the body is not a
    device-flow error the poller understands (the caller then treats it as a
    generic token error). ``authorization_pending`` and ``slow_down`` are not
    failures; the poller handles them as state transitions.
    """
    error = payload.get("error")
    if error in DEVICE_FLOW_ERROR_CODES:
        return error  # type: ignore[return-value]
    return None
