"""Core data models for the Ace ID Python SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Protocol, Sequence

AIDSessionStatus = Literal[
    "authenticated",
    "unauthenticated",
    "refreshing",
    "expired",
    "refresh-failed",
]

AIDSessionHealth = Literal[
    "valid",
    "expiring",
    "expired",
    "unknown",
    "unauthenticated",
    "refresh-failed",
]

AIDCheckStatus = Literal["pass", "warn", "fail"]


class AIDStorage(Protocol):
    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str) -> None: ...
    def remove(self, key: str) -> None: ...


@dataclass
class AIDTokens:
    access_token: str
    token_type: str = "Bearer"
    id_token: str | None = None
    refresh_token: str | None = None
    expires_in: float | None = None
    expires_at: float | None = None  # epoch milliseconds
    obtained_at: float | None = None  # epoch milliseconds
    scope: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "accessToken": self.access_token,
            "tokenType": self.token_type,
        }
        if self.id_token is not None:
            out["idToken"] = self.id_token
        if self.refresh_token is not None:
            out["refreshToken"] = self.refresh_token
        if self.expires_in is not None:
            out["expiresIn"] = self.expires_in
        if self.expires_at is not None:
            out["expiresAt"] = self.expires_at
        if self.obtained_at is not None:
            out["obtainedAt"] = self.obtained_at
        if self.scope is not None:
            out["scope"] = self.scope
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AIDTokens:
        return cls(
            access_token=str(data["accessToken"]),
            token_type=str(data.get("tokenType", "Bearer")),
            id_token=data.get("idToken"),
            refresh_token=data.get("refreshToken"),
            expires_in=data.get("expiresIn"),
            expires_at=data.get("expiresAt"),
            obtained_at=data.get("obtainedAt"),
            scope=data.get("scope"),
        )


@dataclass
class AIDUser:
    sub: str
    name: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    middle_name: str | None = None
    nickname: str | None = None
    preferred_username: str | None = None
    username: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    picture: str | None = None
    locale: str | None = None
    extra_claims: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"sub": self.sub}
        mapping = [
            ("name", self.name),
            ("givenName", self.given_name),
            ("familyName", self.family_name),
            ("middleName", self.middle_name),
            ("nickname", self.nickname),
            ("preferredUsername", self.preferred_username),
            ("username", self.username),
            ("email", self.email),
            ("emailVerified", self.email_verified),
            ("picture", self.picture),
            ("locale", self.locale),
        ]
        for k, v in mapping:
            if v is not None:
                out[k] = v
        for k, v in self.extra_claims.items():
            if k not in out:
                out[k] = v
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AIDUser:
        known = {
            "sub",
            "name",
            "givenName",
            "familyName",
            "middleName",
            "nickname",
            "preferredUsername",
            "username",
            "email",
            "emailVerified",
            "picture",
            "locale",
        }
        extra = {k: v for k, v in data.items() if k not in known}
        return cls(
            sub=str(data["sub"]),
            name=data.get("name"),
            given_name=data.get("givenName"),
            family_name=data.get("familyName"),
            middle_name=data.get("middleName"),
            nickname=data.get("nickname"),
            preferred_username=data.get("preferredUsername"),
            username=data.get("username"),
            email=data.get("email"),
            email_verified=data.get("emailVerified"),
            picture=data.get("picture"),
            locale=data.get("locale"),
            extra_claims=extra,
        )


@dataclass
class AIDSession:
    user: AIDUser
    tokens: AIDTokens
    nonce: str | None = None
    auth_time: int | None = None
    issuer: str | None = None
    client_id: str | None = None
    sid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "user": self.user.to_dict(),
            "tokens": self.tokens.to_dict(),
        }
        if self.nonce is not None:
            out["nonce"] = self.nonce
        if self.auth_time is not None:
            out["authTime"] = self.auth_time
        if self.issuer is not None:
            out["issuer"] = self.issuer
        if self.client_id is not None:
            out["clientId"] = self.client_id
        if self.sid is not None:
            out["sid"] = self.sid
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AIDSession:
        return cls(
            user=AIDUser.from_dict(data["user"]),
            tokens=AIDTokens.from_dict(data["tokens"]),
            nonce=data.get("nonce"),
            auth_time=data.get("authTime"),
            issuer=data.get("issuer"),
            client_id=data.get("clientId"),
            sid=data.get("sid"),
        )


@dataclass
class AIDCallbackResult:
    session: AIDSession
    return_to: str | None = None

    @property
    def user(self) -> AIDUser:
        return self.session.user

    @property
    def tokens(self) -> AIDTokens:
        return self.session.tokens


@dataclass
class AIDAuthorizationOptions:
    prompt: str | Sequence[str] | None = None
    login_hint: str | None = None
    max_age: int | None = None
    acr_values: Sequence[str] | None = None
    ui_locales: Sequence[str] | None = None
    claims: dict[str, Any] | None = None
    response_mode: Literal["query", "form_post"] | None = None
    additional_parameters: dict[str, str] | None = None
    return_to: str | None = None


@dataclass
class AIDAuthorizationRequest:
    authorization_url: str
    state: str
    nonce: str
    code_verifier: str
    code_challenge: str


@dataclass
class AIDSessionState:
    status: AIDSessionStatus
    session: AIDSession | None = None
    expiry_unknown: bool = False
    error: BaseException | None = None


@dataclass
class AIDSessionInfo:
    """Credential-free session metadata."""

    status: AIDSessionStatus
    health: AIDSessionHealth
    authenticated: bool
    issuer: str
    client_id: str
    subject: str | None
    scopes: list[str]
    expires_at: float | None
    obtained_at: float | None
    remaining_ms: float | None
    expiry_unknown: bool
    has_refresh_token: bool
    has_id_token: bool
    auth_time: int | None
    # Expiry observability (0.2.9): whole seconds until expiry, whether the
    # session can be refreshed, and whether it is inside the warning window.
    seconds_remaining: int | None = None
    can_refresh: bool = False
    expiring_soon: bool = False


@dataclass
class AIDIntrospectionResult:
    active: bool
    sub: str | None = None
    client_id: str | None = None
    scope: str | None = None
    iss: str | None = None
    token_type: str | None = None
    username: str | None = None
    aud: str | list[str] | None = None
    exp: float | None = None
    iat: float | None = None
    nbf: float | None = None


@dataclass
class AIDConfigCheck:
    name: str
    status: AIDCheckStatus
    message: str


@dataclass
class AIDConfigReport:
    ok: bool
    checks: list[AIDConfigCheck]
    summary: str


@dataclass
class AIDConfig:
    issuer: str
    client_id: str
    redirect_uri: str
    scope: str = "openid profile email"
    storage: AIDStorage | None = None
    transaction_ttl_ms: int = 10 * 60 * 1000
    request_timeout_s: float = 10.0
    discovery_cache_ttl_s: float = 300.0
    leeway_seconds: int = 60
    expiry_warning_seconds: int | None = None
    clock_skew_seconds: int = 60
    max_retries: int = 2
    debug: bool = False
    logger: Callable[[Any], None] | None = None
    additional_redirect_origins: Sequence[str] = ()
    allowed_signing_algorithms: Sequence[str] | None = None
    storage_key_prefix: str = "aid"
    unknown_expiry_refresh_interval_ms: int = 60_000
    refresh_ahead_seconds: int = 120
    dpop: bool = False
    persist_dpop_key: bool = False
    dpop_key_persistence: Any | None = None


@dataclass
class AIDServerConfig:
    issuer: str
    client_id: str
    client_secret: str | None = None
    client_assertion: dict[str, Any] | None = None
    scope: str = "openid profile email"
    request_timeout_s: float = 10.0
    max_retries: int = 2
    debug: bool = False
    logger: Callable[[Any], None] | None = None
    allowed_signing_algorithms: Sequence[str] | None = None
    clock_skew_seconds: int = 60
    dpop: bool = False
    persist_dpop_key: bool = False
    dpop_key_persistence: Any | None = None
