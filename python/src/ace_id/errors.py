"""Typed error hierarchy for the Ace ID Python SDK."""

from __future__ import annotations

from typing import Any, Literal

from .logging import redact, sanitize_message

AIDErrorCode = Literal[
    "DISCOVERY_ERROR",
    "CALLBACK_ERROR",
    "TOKEN_ERROR",
    "AUTHENTICATION_ERROR",
    "CONFIGURATION_ERROR",
    "STORAGE_ERROR",
    "NETWORK_ERROR",
    "SESSION_ERROR",
    "PROFILE_ERROR",
]

AIDErrorCategory = Literal[
    "configuration",
    "discovery",
    "callback",
    "token",
    "authentication",
    "session",
    "profile",
    "network",
    "storage",
]

_CATEGORY_BY_CODE: dict[AIDErrorCode, AIDErrorCategory] = {
    "CONFIGURATION_ERROR": "configuration",
    "DISCOVERY_ERROR": "discovery",
    "CALLBACK_ERROR": "callback",
    "TOKEN_ERROR": "token",
    "AUTHENTICATION_ERROR": "authentication",
    "SESSION_ERROR": "session",
    "PROFILE_ERROR": "profile",
    "NETWORK_ERROR": "network",
    "STORAGE_ERROR": "storage",
}

_RECOVERY_BY_CODE: dict[AIDErrorCode, str] = {
    "CONFIGURATION_ERROR": "Verify issuer, client_id, redirect_uri, and SDK options using validate_configuration().",
    "DISCOVERY_ERROR": "Confirm the issuer URL is reachable and serves a valid /.well-known/openid-configuration document.",
    "CALLBACK_ERROR": "Start a fresh sign-in flow and confirm the registered redirect_uri matches the callback URL.",
    "TOKEN_ERROR": "Re-authenticate if the grant expired or was revoked; retry only when error.retryable is True.",
    "AUTHENTICATION_ERROR": "Prompt the user to sign in again.",
    "SESSION_ERROR": "Clear local session state and ask the user to sign in again.",
    "PROFILE_ERROR": "Retry fetching the profile if retryable, or verify the provider exposes a userinfo_endpoint.",
    "NETWORK_ERROR": "Check connectivity and retry with backoff once the network or provider recovers.",
    "STORAGE_ERROR": "Verify storage permissions or supply a fallback AIDStorage implementation.",
}


class AIDError(Exception):
    """Base error raised by all Ace ID SDK operations."""

    def __init__(
        self,
        code: AIDErrorCode,
        message: str,
        *,
        cause: BaseException | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        safe_message = sanitize_message(message)
        super().__init__(safe_message)
        self.code: AIDErrorCode = code
        self.category: AIDErrorCategory = _CATEGORY_BY_CODE[code]
        self.message: str = safe_message
        self.cause: BaseException | None = cause
        self.retryable: bool = retryable
        self.details: dict[str, Any] | None = (
            redact(details) if details is not None else None
        )
        self.recovery: str = sanitize_message(recovery) if recovery else _RECOVERY_BY_CODE[code]
        if cause is not None:
            self.__cause__ = cause


class AIDConfigurationError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__("CONFIGURATION_ERROR", message, cause=cause, details=details, recovery=recovery)


class AIDDiscoveryError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__(
            "DISCOVERY_ERROR", message, cause=cause, retryable=retryable, details=details, recovery=recovery
        )


class AIDCallbackError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__("CALLBACK_ERROR", message, cause=cause, details=details, recovery=recovery)


class AIDTokenError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        oauth_error: str | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__(
            "TOKEN_ERROR", message, cause=cause, retryable=retryable, details=details, recovery=recovery
        )
        self.error: str | None = oauth_error


class AIDAuthenticationError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__(
            "AUTHENTICATION_ERROR",
            message,
            cause=cause,
            retryable=retryable,
            details=details,
            recovery=recovery,
        )


class AIDStorageError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__("STORAGE_ERROR", message, cause=cause, recovery=recovery)


class AIDNetworkError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__(
            "NETWORK_ERROR", message, cause=cause, retryable=True, details=details, recovery=recovery
        )


class AIDSessionError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__("SESSION_ERROR", message, cause=cause, details=details, recovery=recovery)


class AIDProfileError(AIDError):
    def __init__(
        self,
        message: str,
        *,
        cause: BaseException | None = None,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
        recovery: str | None = None,
    ) -> None:
        super().__init__(
            "PROFILE_ERROR", message, cause=cause, retryable=retryable, details=details, recovery=recovery
        )


def is_aid_error(value: Any) -> bool:
    return isinstance(value, AIDError)


def aid_error_code(value: Any) -> str:
    return value.code if isinstance(value, AIDError) else "UNKNOWN"


def aid_error_category(value: Any) -> str:
    return value.category if isinstance(value, AIDError) else "unknown"


def aid_error_recovery(value: Any) -> str:
    return (
        value.recovery
        if isinstance(value, AIDError)
        else "Retry the operation or prompt the user to sign in again."
    )


def is_retryable_error(value: Any) -> bool:
    return value.retryable if isinstance(value, AIDError) else False
