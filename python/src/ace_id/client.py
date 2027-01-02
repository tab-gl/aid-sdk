"""Public (PKCE) and confidential (server) Ace ID OIDC clients for Python."""

from __future__ import annotations

import base64
import hmac
import json
import math
import re
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .discovery import DiscoveryCache
from .device import (
    DeviceAuthorization,
    DevicePollUpdate,
    device_error_from_payload,
    parse_device_authorization,
)
from .dpop import (
    DpopKeyPair,
    DpopNonceCache,
    DpopNonceTransport,
    authorization_scheme,
    create_dpop_key_pair,
    create_dpop_proof,
    is_dpop_bound_token,
)
from .errors import (
    AIDAuthenticationError,
    AIDCallbackError,
    AIDConfigurationError,
    AIDDiscoveryError,
    AIDError,
    AIDNetworkError,
    AIDProfileError,
    AIDSessionError,
    AIDStorageError,
    AIDTokenError,
)
from .http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    MAX_TOKEN_RESPONSE_BYTES,
    HttpResponse,
    HttpTransport,
    ResponseSizeError,
    RetryPolicy,
    is_retryable_status,
    request_with_retry,
)
from .client_assertion import CLIENT_ASSERTION_TYPE, create_client_assertion
from .introspection import parse_introspection_response
from .logout import LogoutTokenReplayCache, verify_logout_token
from .jwt import (
    DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
    JwksCache,
    resolve_signing_algorithms,
    verify_id_token,
)
from .logging import create_logger
from .pkce import create_code_challenge, create_code_verifier, random_string
from .redirect import (
    assert_callback_url,
    callback_url_from_form_post,
    is_secure_url,
    normalize_issuer,
    normalize_return_to,
    parse_callback,
    url_origin,
    validate_post_logout_redirect,
)
from .session_export import assert_session_export_tenant, parse_session_export, serialize_session_export
from .session import (
    derive_session_state,
    introspect_session,
    should_refresh_token,
)
from .storage import MemoryStorage
from .types import (
    AIDAuthorizationOptions,
    AIDAuthorizationRequest,
    AIDCallbackResult,
    AIDConfig,
    AIDConfigCheck,
    AIDConfigReport,
    AIDIntrospectionResult,
    AIDServerConfig,
    AIDSession,
    AIDSessionInfo,
    AIDSessionState,
    AIDTokens,
    AIDUser,
)

_RESERVED_CLAIMS = frozenset(
    {"iss", "aud", "exp", "iat", "nbf", "sub", "nonce", "at_hash", "c_hash", "auth_time", "azp", "jti"}
)
_CLAIM_MAP = (
    ("name", "name"),
    ("given_name", "given_name"),
    ("family_name", "family_name"),
    ("middle_name", "middle_name"),
    ("nickname", "nickname"),
    ("preferred_username", "preferred_username"),
    ("username", "username"),
    ("email", "email"),
    ("email_verified", "email_verified"),
    ("picture", "picture"),
    ("locale", "locale"),
)
_RESERVED_AUTH_PARAMS = frozenset(
    {
        "client_id",
        "redirect_uri",
        "response_type",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "code_verifier",
        "grant_type",
        "request",
        "request_uri",
        "prompt",
        "login_hint",
        "max_age",
        "acr_values",
        "ui_locales",
        "claims",
        "response_mode",
    }
)
_ASYMMETRIC_ALG = re.compile(r"^(?:(?:RS|PS|ES)\d{3}|EdDSA)$")
_PREFIX_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,32}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_PARAM_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]*$")


def user_from_claims(claims: dict[str, Any]) -> AIDUser:
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise TypeError('Claims are missing "sub"')
    kwargs: dict[str, Any] = {"sub": sub}
    mapped_sources = set()
    for src, dst in _CLAIM_MAP:
        if src in claims:
            kwargs[dst] = claims[src]
            mapped_sources.add(src)
    extra = {
        k: v for k, v in claims.items() if k not in mapped_sources and k not in _RESERVED_CLAIMS
    }
    return AIDUser(**kwargs, extra_claims=extra)


def normalize_token_response(
    raw: dict[str, Any],
    *,
    previous_refresh_token: str | None = None,
    now_ms: float | None = None,
) -> AIDTokens:
    access_token = raw.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise AIDAuthenticationError("Token response did not contain a valid access_token.")
    now = now_ms if now_ms is not None else time.time() * 1000.0
    raw_exp = raw.get("expires_in")
    expires_in: float | None = None
    if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool) and math.isfinite(raw_exp) and raw_exp >= 0:
        expires_in = float(raw_exp)
    raw_rt = raw.get("refresh_token")
    refresh_token = raw_rt if isinstance(raw_rt, str) and raw_rt else previous_refresh_token
    token_type = raw.get("token_type")
    return AIDTokens(
        access_token=access_token,
        token_type=token_type if isinstance(token_type, str) and token_type else "Bearer",
        id_token=raw.get("id_token") if isinstance(raw.get("id_token"), str) else None,
        refresh_token=refresh_token,
        expires_in=expires_in,
        expires_at=(now + expires_in * 1000.0) if expires_in is not None else None,
        obtained_at=now,
        scope=raw.get("scope") if isinstance(raw.get("scope"), str) else None,
    )


def summarize_checks(checks: list[AIDConfigCheck]) -> AIDConfigReport:
    failures = [c for c in checks if c.status == "fail"]
    warnings = [c for c in checks if c.status == "warn"]
    parts: list[str] = []
    if failures:
        parts.append(f"{len(failures)} failing check(s): {', '.join(c.name for c in failures)}")
    if warnings:
        parts.append(f"{len(warnings)} warning(s): {', '.join(c.name for c in warnings)}")
    return AIDConfigReport(
        ok=len(failures) == 0,
        checks=checks,
        summary="; ".join(parts) if parts else "All configuration checks passed.",
    )


def validate_aid_config(config: AIDConfig) -> AIDConfigReport:
    checks: list[AIDConfigCheck] = []
    if not isinstance(config.issuer, str) or not config.issuer.strip():
        checks.append(AIDConfigCheck("issuer-present", "fail", "issuer is required."))
    else:
        checks.append(AIDConfigCheck("issuer-present", "pass", "issuer is present."))
        try:
            normalized = normalize_issuer(config.issuer)
            checks.append(AIDConfigCheck("issuer-valid", "pass", f"Issuer normalised to {normalized}."))
        except Exception as exc:
            checks.append(AIDConfigCheck("issuer-valid", "fail", f"issuer is invalid: {exc}"))

    cid_ok = isinstance(config.client_id, str) and bool(config.client_id.strip())
    checks.append(
        AIDConfigCheck(
            "client-id",
            "pass" if cid_ok else "fail",
            "client_id is configured." if cid_ok else "client_id is required and must be non-empty.",
        )
    )

    if not isinstance(config.redirect_uri, str) or not config.redirect_uri.strip():
        checks.append(AIDConfigCheck("redirect-uri", "fail", "redirect_uri is required."))
    else:
        parsed = urlsplit(config.redirect_uri)
        safe = (
            bool(parsed.scheme and parsed.netloc)
            and is_secure_url(parsed)
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        )
        checks.append(
            AIDConfigCheck(
                "redirect-uri",
                "pass" if safe else "fail",
                "redirect_uri is valid."
                if safe
                else "redirect_uri must be HTTPS (or HTTP loopback) with no credentials or fragment.",
            )
        )

    if not isinstance(config.scope, str) or not config.scope.strip():
        checks.append(AIDConfigCheck("scope", "fail", "scope must be a non-empty string."))
    else:
        checks.append(AIDConfigCheck("scope", "pass", "scope is valid."))

    if config.request_timeout_s <= 0 or not math.isfinite(config.request_timeout_s):
        checks.append(AIDConfigCheck("request-timeout", "fail", "request_timeout_s must be positive."))
    if config.transaction_ttl_ms <= 0:
        checks.append(AIDConfigCheck("transaction-ttl", "fail", "transaction_ttl_ms must be positive."))
    if config.discovery_cache_ttl_s < 0 or not math.isfinite(config.discovery_cache_ttl_s):
        checks.append(
            AIDConfigCheck("discovery-cache-ttl", "fail", "discovery_cache_ttl_s must be non-negative.")
        )
    if config.leeway_seconds < 0:
        checks.append(AIDConfigCheck("leeway-seconds", "fail", "leeway_seconds must be non-negative."))
    if config.refresh_ahead_seconds < 0:
        checks.append(
            AIDConfigCheck("refresh-ahead-seconds", "fail", "refresh_ahead_seconds must be non-negative.")
        )
    if config.clock_skew_seconds < 0:
        checks.append(
            AIDConfigCheck("clock-skew-seconds", "fail", "clock_skew_seconds must be non-negative.")
        )
    elif config.clock_skew_seconds > 300:
        checks.append(
            AIDConfigCheck(
                "clock-skew-range",
                "warn",
                "clock_skew_seconds above 300 is outside the recommended 0–300 range.",
            )
        )
    if not (0 <= config.max_retries <= 5):
        checks.append(AIDConfigCheck("max-retries", "fail", "max_retries must be between 0 and 5."))
    if not _PREFIX_PATTERN.match(config.storage_key_prefix):
        checks.append(
            AIDConfigCheck(
                "storage-key-prefix",
                "fail",
                "storage_key_prefix must be 1–32 characters of [A-Za-z0-9._:-].",
            )
        )
    if config.allowed_signing_algorithms is not None:
        algs = list(config.allowed_signing_algorithms)
        ok = bool(algs) and all(isinstance(a, str) and bool(_ASYMMETRIC_ALG.match(a)) for a in algs)
        checks.append(
            AIDConfigCheck(
                "signing-algorithms",
                "pass" if ok else "fail",
                "Signing algorithms allowlist contains asymmetric algorithms only."
                if ok
                else "allowed_signing_algorithms must contain asymmetric algorithms only (RS*, PS*, ES*, EdDSA).",
            )
        )
    return summarize_checks(checks)


def _normalize_auth_options(options: AIDAuthorizationOptions | None) -> dict[str, str]:
    if options is None:
        return {}
    out: dict[str, str] = {}

    def add_list(key: str, val: str | Sequence[str] | None) -> None:
        if val is None:
            return
        items = val.strip().split() if isinstance(val, str) else list(val)
        if not items or any(not isinstance(i, str) or not i.strip() or _CONTROL_CHARS.search(i) or any(ch.isspace() for ch in i) for i in items):
            raise AIDConfigurationError(f"{key} must contain non-empty space-free values")
        out[key] = " ".join(items)

    add_list("prompt", options.prompt)
    if options.login_hint is not None:
        if not options.login_hint.strip() or _CONTROL_CHARS.search(options.login_hint):
            raise AIDConfigurationError("login_hint must be non-empty with no control characters")
        out["login_hint"] = options.login_hint
    if options.max_age is not None:
        if not isinstance(options.max_age, int) or isinstance(options.max_age, bool) or options.max_age < 0:
            raise AIDConfigurationError("max_age must be a non-negative integer")
        out["max_age"] = str(options.max_age)
    add_list("acr_values", options.acr_values)
    add_list("ui_locales", options.ui_locales)
    if options.claims is not None:
        if not isinstance(options.claims, dict):
            raise AIDConfigurationError("claims must be a JSON object")
        try:
            encoded = json.dumps(options.claims, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise AIDConfigurationError("claims must be a finite JSON object", cause=exc) from exc
        if len(encoded.encode("utf-8")) > 16 * 1024:
            raise AIDConfigurationError("claims exceeds the 16 KiB authorization-request limit")
        out["claims"] = encoded
    if options.response_mode is not None:
        if options.response_mode not in ("query", "form_post"):
            raise AIDConfigurationError("response_mode must be query or form_post")
        out["response_mode"] = options.response_mode
    if options.additional_parameters:
        for k, v in options.additional_parameters.items():
            if not _PARAM_NAME.match(k) or k.lower() in _RESERVED_AUTH_PARAMS:
                raise AIDConfigurationError(
                    f"additional_parameters cannot override reserved parameter: {k}"
                )
            if not isinstance(v, str) or not v or _CONTROL_CHARS.search(v):
                raise AIDConfigurationError(
                    f"additional_parameters.{k} must be non-empty with no control characters"
                )
            out[k] = v
    return out


def _post_form_json(
    url: str,
    form: dict[str, str],
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float,
    error_message: str,
    transport: HttpTransport | None = None,
) -> tuple[HttpResponse, dict[str, Any]]:
    body = urlencode(form).encode("utf-8")
    req_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        **(headers or {}),
    }
    try:
        resp = request_with_retry(
            "POST",
            url,
            headers=req_headers,
            body=body,
            timeout_s=timeout_s,
            max_bytes=MAX_TOKEN_RESPONSE_BYTES,
            retry=RetryPolicy(max_retries=0),  # Never retry token exchange / refresh.
            transport=transport,
        )
    except ResponseSizeError as exc:
        raise AIDTokenError(
            f"Token endpoint response exceeds the {MAX_TOKEN_RESPONSE_BYTES}-byte limit", cause=exc
        ) from exc
    except Exception as exc:
        raise AIDTokenError(error_message, cause=exc) from exc

    try:
        payload = resp.json_object()
    except Exception as exc:
        raise AIDTokenError(
            f"Token endpoint returned invalid JSON (HTTP {resp.status})", cause=exc
        ) from exc
    return resp, payload


def _parse_token_response(
    resp: HttpResponse,
    payload: dict[str, Any],
    *,
    previous_refresh_token: str | None = None,
) -> AIDTokens:
    if not (200 <= resp.status < 300):
        oauth_err = payload.get("error") if isinstance(payload.get("error"), str) else None
        code = oauth_err or f"HTTP {resp.status}"
        desc = payload.get("error_description")
        suffix = f" — {desc}" if isinstance(desc, str) and desc else ""
        raise AIDTokenError(
            f"Token endpoint error: {code}{suffix}",
            oauth_error=oauth_err,
            retryable=False,
        )
    try:
        return normalize_token_response(payload, previous_refresh_token=previous_refresh_token)
    except AIDError:
        raise
    except Exception as exc:
        raise AIDTokenError("Invalid token response", cause=exc) from exc


class AID:
    """Public OIDC Authorization Code + PKCE (S256) client for Python."""

    def __init__(
        self,
        config: AIDConfig,
        *,
        transport: HttpTransport | None = None,
        jwks_cache: JwksCache | None = None,
    ) -> None:
        self._raw_config = config
        self._issuer = normalize_issuer(config.issuer)
        report = validate_aid_config(config)
        if not report.ok:
            failing = " ".join(f"{c.name}: {c.message}" for c in report.checks if c.status == "fail")
            raise AIDConfigurationError(f"Invalid Ace ID configuration — {failing}")

        self._client_id = config.client_id
        self._redirect_uri = config.redirect_uri
        self._scope = config.scope
        self._storage = config.storage if config.storage is not None else MemoryStorage()
        self._transaction_ttl_ms = config.transaction_ttl_ms
        self._timeout_s = config.request_timeout_s
        self._leeway_seconds = config.leeway_seconds
        self._expiry_warning_seconds = (
            config.expiry_warning_seconds
            if config.expiry_warning_seconds is not None
            else config.leeway_seconds
        )
        self._clock_skew_seconds = config.clock_skew_seconds
        self._max_retries = config.max_retries
        self._additional_origins = tuple(config.additional_redirect_origins)
        self._allowed_algs = tuple(
            config.allowed_signing_algorithms or DEFAULT_ALLOWED_SIGNING_ALGORITHMS
        )
        self._unknown_expiry_interval_ms = config.unknown_expiry_refresh_interval_ms
        self._session_key = f"{config.storage_key_prefix}:session"
        self._transaction_key = f"{config.storage_key_prefix}:transaction"
        self._transport = transport
        self._logger = create_logger(debug=config.debug, logger=config.logger)
        self._discovery = DiscoveryCache(
            ttl_s=config.discovery_cache_ttl_s,
            timeout_s=config.request_timeout_s,
            retry=RetryPolicy(max_retries=config.max_retries),
            transport=transport,
        )
        self._jwks_cache = jwks_cache or JwksCache(
            timeout_s=config.request_timeout_s, transport=transport
        )
        self._lock = threading.RLock()
        self._session_epoch = 0
        self._state: AIDSessionState = AIDSessionState(status="unauthenticated")
        self._state_listeners: list[Callable[[AIDSessionState], None]] = []
        self._event_listeners: dict[str, list[Callable[[dict[str, Any]], None]]] = {}
        self._verified_claims_cache: tuple[str, dict[str, Any]] | None = None
        self._refresh_event: threading.Event | None = None
        self._refresh_result: tuple[AIDSession | None, BaseException | None] = (None, None)
        self._profile_event: threading.Event | None = None
        self._profile_result: tuple[AIDUser | None, BaseException | None] = (None, None)
        self._refresh_ahead_seconds = config.refresh_ahead_seconds
        self._dpop = config.dpop
        self._dpop_key_pair: DpopKeyPair | None = None
        self._dpop_key_persistence = config.dpop_key_persistence
        self._persist_dpop_key = config.persist_dpop_key or config.dpop_key_persistence is not None
        self._dpop_nonces = DpopNonceCache()
        self._dpop_storage_key = f"{config.storage_key_prefix}:dpop:{self._issuer}:{self._client_id}"
        if config.persist_dpop_key and self._dpop_key_persistence is None:
            raise AIDConfigurationError("persist_dpop_key requires dpop_key_persistence")
        if self._dpop:
            self._transport = DpopNonceTransport(transport, self._get_dpop_key_pair, self._dpop_nonces)
        self._device_poll_active = False
        self._device_poll_cancel = threading.Event()
        self._proactive_timer: threading.Timer | None = None
        self._destroyed = False
        self._last_sign_out_revoked = False

        self._update_state_from_session(self.get_session())

    def clear_discovery_cache(self) -> None:
        self._discovery.clear()

    def create_authorization_request(
        self, options: AIDAuthorizationOptions | None = None
    ) -> AIDAuthorizationRequest:
        """Build an Authorization Code + PKCE S256 URL and persist the transaction."""
        auth_params = _normalize_auth_options(options)
        return_to = normalize_return_to(
            options.return_to if options else None,
            self._redirect_uri,
            self._additional_origins,
        )
        discovery = self._discovery.get(self._issuer)
        state = random_string(32)
        nonce = random_string(32)
        code_verifier = create_code_verifier(32)
        code_challenge = create_code_challenge(code_verifier)

        tx: dict[str, Any] = {
            "state": state,
            "nonce": nonce,
            "codeVerifier": code_verifier,
            "redirectUri": self._redirect_uri,
            "createdAt": int(time.time() * 1000),
        }
        if options and options.max_age is not None:
            tx["maxAgeSeconds"] = options.max_age
        if return_to is not None:
            tx["returnTo"] = return_to
        prompt_values = [options.prompt] if options and isinstance(options.prompt, str) else list(options.prompt or ()) if options else []
        if "none" in prompt_values:
            tx["silent"] = True

        parsed_auth = urlsplit(discovery["authorization_endpoint"])
        query_items = dict(parse_qsl(parsed_auth.query, keep_blank_values=True))
        query_items.update(
            {
                "response_type": "code",
                "client_id": self._client_id,
                "redirect_uri": self._redirect_uri,
                "scope": self._scope,
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                **auth_params,
            }
        )
        # PAR (RFC 9126): when discovery advertises a pushed endpoint, push the
        # request there and open authorization_endpoint?request_uri=... instead
        # of putting every parameter in the URL. The pushed parameters are
        # identical; only the transport changes.
        par_endpoint = discovery.get("pushed_authorization_request_endpoint")
        if isinstance(par_endpoint, str) and par_endpoint:
            resp, payload = _post_form_json(
                par_endpoint,
                query_items,
                timeout_s=self._timeout_s,
                error_message="Pushed authorization request failed",
                transport=self._transport,
            )
            if not (200 <= resp.status < 300):
                oauth_err = payload.get("error") if isinstance(payload.get("error"), str) else None
                raise AIDTokenError(
                    f"Pushed authorization request failed: HTTP {resp.status}", oauth_error=oauth_err
                )
            request_uri = payload.get("request_uri")
            if not isinstance(request_uri, str) or not request_uri:
                raise AIDTokenError('Pushed authorization response is missing "request_uri"')
            par_query = dict(parse_qsl(parsed_auth.query, keep_blank_values=True))
            par_query.update({"client_id": self._client_id, "request_uri": request_uri})
            auth_url = urlunsplit(
                (parsed_auth.scheme, parsed_auth.netloc, parsed_auth.path, urlencode(par_query), "")
            )
        else:
            auth_url = urlunsplit(
                (parsed_auth.scheme, parsed_auth.netloc, parsed_auth.path, urlencode(query_items), "")
            )
        try:
            self._storage.set(self._transaction_key, json.dumps(tx))
        except Exception as exc:
            raise AIDStorageError("Failed to persist authorization transaction", cause=exc) from exc

        self._logger.info("signin.start", "Starting authorization code flow with PKCE", {"issuer": self._issuer})
        return AIDAuthorizationRequest(
            authorization_url=auth_url,
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            code_challenge=code_challenge,
        )

    def sign_in_silently(self, options: AIDAuthorizationOptions | None = None) -> AIDAuthorizationRequest:
        """Start prompt=none re-authentication with typed interaction errors."""
        if options is not None and options.prompt is not None:
            raise AIDConfigurationError("sign_in_silently manages prompt=none itself")
        silent_options = AIDAuthorizationOptions(
            prompt="none",
            login_hint=options.login_hint if options else None,
            max_age=options.max_age if options else None,
            acr_values=options.acr_values if options else None,
            ui_locales=options.ui_locales if options else None,
            claims=options.claims if options else None,
            response_mode=options.response_mode if options else None,
            additional_parameters=options.additional_parameters if options else None,
            return_to=options.return_to if options else None,
        )
        return self.create_authorization_request(silent_options)

    def handle_callback_form_post(self, body: str | dict[str, str]) -> AIDCallbackResult:
        """Validate and process an application/x-www-form-urlencoded callback."""
        return self.handle_callback(callback_url_from_form_post(body, self._redirect_uri))

    def handle_callback(self, callback_url: str) -> AIDCallbackResult:
        """Validate callback, exchange code with PKCE verifier, verify ID token, store session."""
        assert_callback_url(
            callback_url,
            self._redirect_uri,
            additional_origins=self._additional_origins,
        )
        params = parse_callback(callback_url)
        if params.iss is not None:
            try:
                if normalize_issuer(params.iss) != self._issuer:
                    raise AIDCallbackError("Callback issuer does not match the configured issuer")
            except AIDError:
                raise
            except Exception as exc:
                raise AIDCallbackError("Callback issuer does not match the configured issuer", cause=exc) from exc

        if params.error and params.code:
            raise AIDCallbackError('Callback contains both an "error" and a "code" parameter')

        tx = self._load_transaction()
        if params.error:
            if not tx:
                raise AIDCallbackError("No authorization transaction found for the provider error response")
            if not params.state or not hmac.compare_digest(tx["state"], params.state):
                raise AIDCallbackError("OAuth state mismatch in the provider error response")
            self._clear_transaction_for_state(tx["state"])
            suffix = f" — {params.error_description}" if params.error_description else ""
            if tx.get("silent") is True and params.error in {
                "login_required", "interaction_required", "account_selection_required", "consent_required",
                "request_uri_not_supported", "request_not_supported", "invalid_request_object",
            }:
                err = AIDAuthenticationError(
                    f"Silent authorization failed: {params.error}{suffix}",
                    details={"reason": params.error, "oauthError": params.error},
                )
            else:
                err = AIDCallbackError(f"Authorization error: {params.error}{suffix}")
            self._emit_event("error", {"operation": "callback", "error": err})
            raise err

        if not params.code or not params.state:
            raise AIDCallbackError('Callback is missing "code" or "state" parameter')
        if not tx:
            raise AIDCallbackError(
                "No authorization transaction found — the flow may have expired or been tampered with"
            )
        now_ms = int(time.time() * 1000)
        created_at = tx["createdAt"]
        if created_at > now_ms or (now_ms - created_at) > self._transaction_ttl_ms:
            self._clear_transaction_for_state(tx["state"])
            raise AIDCallbackError("Authorization transaction has expired or is invalid")
        if not hmac.compare_digest(tx["state"], params.state):
            raise AIDCallbackError("OAuth state mismatch or invalid authorization transaction")
        if tx["redirectUri"] != self._redirect_uri:
            self._clear_transaction_for_state(tx["state"])
            raise AIDCallbackError("Authorization transaction redirect URI does not match this client")

        return_to = tx.get("returnTo")
        with self._lock:
            epoch = self._session_epoch

        try:
            discovery = self._discovery.get(self._issuer)
            resp, payload = _post_form_json(
                discovery["token_endpoint"],
                {
                    "grant_type": "authorization_code",
                    "code": params.code,
                    "redirect_uri": tx["redirectUri"],
                    "client_id": self._client_id,
                    "code_verifier": tx["codeVerifier"],
                },
                headers=self._dpop_headers("POST", discovery["token_endpoint"]),
                timeout_s=self._timeout_s,
                error_message="Token endpoint request failed",
                transport=self._transport,
            )
            tokens = _parse_token_response(resp, payload)
            if not tokens.id_token:
                raise AIDTokenError('Token response is missing "id_token"')
            jwks_uri = discovery.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri:
                raise AIDDiscoveryError(
                    'Discovery document is missing "jwks_uri" (required to verify the ID token)'
                )

            claims = verify_id_token(
                id_token=tokens.id_token,
                access_token=tokens.access_token,
                authorization_code=params.code,
                jwks_uri=jwks_uri,
                issuer=discovery["issuer"],
                audience=self._client_id,
                nonce=tx["nonce"],
                nonce_required=True,
                clock_tolerance_seconds=self._clock_skew_seconds,
                max_age_seconds=tx.get("maxAgeSeconds"),
                algorithms=resolve_signing_algorithms(
                    discovery.get("id_token_signing_alg_values_supported"), self._allowed_algs
                ),
                jwks_cache=self._jwks_cache,
            )
            with self._lock:
                if self._session_epoch != epoch:
                    raise AIDCallbackError("Sign-out occurred while the callback was being processed")
                auth_time = claims.get("auth_time")
                session = AIDSession(
                    user=user_from_claims(claims),
                    tokens=tokens,
                    nonce=tx["nonce"],
                    auth_time=int(auth_time) if isinstance(auth_time, (int, float)) and not isinstance(auth_time, bool) else None,
                    issuer=self._issuer,
                    client_id=self._client_id,
                    sid=claims.get("sid") if isinstance(claims.get("sid"), str) else None,
                )
                self._verified_claims_cache = (tokens.id_token, dict(claims))
            self._save_session(session, force=True)
            self._emit_event("login", {"session": session, "method": "redirect"})
            self._logger.info("callback.completed", "Authorization code exchanged and ID token verified", {"subject": session.user.sub})
            return AIDCallbackResult(session=session, return_to=return_to)
        except Exception as exc:
            self._emit_event("error", {"operation": "callback", "error": exc})
            self._logger.warn("callback.failed", "Authorization callback failed", {"error": exc})
            raise
        finally:
            self._clear_transaction_for_state(params.state)

    def request_device_authorization(
        self, *, scope: str | None = None
    ) -> DeviceAuthorization:
        """Request a device authorization (RFC 8628 section 3.1).

        The person types ``formatted_user_code`` at ``verification_uri`` on
        any device. The returned ``device_code`` is a secret: send it only to
        :meth:`poll_device_token` and never log it. There is no client secret
        in this grant — this is a public client.
        """
        discovery = self._discovery.get(self._issuer)
        endpoint = discovery.get("device_authorization_endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            endpoint = f"{self._issuer}/device/auth"
        resp, payload = _post_form_json(
            endpoint,
            {"client_id": self._client_id, "scope": scope or self._scope},
            headers=self._dpop_headers("POST", endpoint),
            timeout_s=self._timeout_s,
            error_message="Device authorization request failed",
            transport=self._transport,
        )
        if not (200 <= resp.status < 300):
            oauth_err = payload.get("error") if isinstance(payload.get("error"), str) else None
            raise AIDTokenError(
                f"Device authorization request failed: HTTP {resp.status}", oauth_error=oauth_err
            )
        authorization = parse_device_authorization(payload)
        self._logger.info(
            "device.requested",
            "Device authorization requested",
            {"expiresIn": authorization.expires_in, "intervalSeconds": authorization.interval_seconds},
        )
        return authorization

    def poll_device_token(
        self,
        authorization: DeviceAuthorization,
        *,
        on_poll: Callable[[DevicePollUpdate], None] | None = None,
        interval_seconds: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> AIDSession:
        """Poll the token endpoint until the person approves (RFC 8628 section 3.4).

        ``authorization_pending`` keeps polling at the current interval;
        ``slow_down`` adds five seconds and keeps polling; ``access_denied``
        and ``expired_token`` stop with a typed error. On success the ID
        token is verified (issuer, audience, expiry — there is no nonce in
        this grant), the session is built exactly as the code flow does,
        stored, and emitted as authenticated. The session survives a restart
        through the existing restore path.

        Cancellation (via :meth:`cancel_device_authorization` or
        ``cancel_event``) stops the in-flight poll and leaves no timer
        behind; a late response after cancel never creates a session.
        """
        if not isinstance(authorization, DeviceAuthorization) or not authorization.device_code:
            raise AIDConfigurationError("poll_device_token requires a DeviceAuthorization")
        with self._lock:
            if self._device_poll_active:
                raise AIDAuthenticationError(
                    "A device authorization poll is already in progress for this client"
                )
            if self._destroyed:
                raise AIDAuthenticationError("AID client has been destroyed")
            self._device_poll_active = True
            internal_cancel = threading.Event()
            self._device_poll_cancel = internal_cancel
            epoch = self._session_epoch

        def is_cancelled() -> bool:
            return internal_cancel.is_set() or (cancel_event is not None and cancel_event.is_set())

        def notify(status: str, interval: float) -> None:
            if on_poll is None:
                return
            try:
                on_poll(
                    DevicePollUpdate(
                        status=status,  # type: ignore[arg-type]
                        interval_seconds=interval,
                        expires_at=authorization.expires_at,
                    )
                )
            except Exception:
                # A poll observer must never break the poll.
                pass

        def sleep_cancellable(seconds: float) -> None:
            deadline = time.monotonic() + max(0.0, seconds)
            while True:
                if is_cancelled():
                    raise AIDNetworkError("Device authorization poll was cancelled")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                time.sleep(min(0.05, remaining))

        interval = float(
            interval_seconds if interval_seconds is not None else authorization.interval_seconds
        )
        try:
            discovery = self._discovery.get(self._issuer)
            jwks_uri = discovery.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri:
                raise AIDDiscoveryError(
                    'Discovery document is missing "jwks_uri" (required to verify the ID token)'
                )
            notify("Pending", interval)
            while True:
                if is_cancelled():
                    raise AIDNetworkError("Device authorization poll was cancelled")
                if time.time() * 1000.0 >= authorization.expires_at:
                    raise AIDTokenError(
                        "Device authorization expired before approval; request a new code",
                        oauth_error="expired_token",
                    )
                with self._lock:
                    if self._session_epoch != epoch or self._destroyed:
                        raise AIDAuthenticationError(
                            "Session ended while the device authorization poll was in progress"
                        )
                resp, payload = _post_form_json(
                    discovery["token_endpoint"],
                    {
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                        "device_code": authorization.device_code,
                        "client_id": self._client_id,
                    },
                    headers=self._dpop_headers("POST", discovery["token_endpoint"]),
                    timeout_s=self._timeout_s,
                    error_message="Device token request failed",
                    transport=self._transport,
                )
                if 200 <= resp.status < 300:
                    if is_cancelled():
                        raise AIDAuthenticationError(
                            "Device authorization poll was cancelled before the session could be saved"
                        )
                    tokens = _parse_token_response(resp, payload)
                    if not tokens.id_token:
                        raise AIDTokenError('Token response is missing "id_token"')
                    claims = verify_id_token(
                        id_token=tokens.id_token,
                        access_token=tokens.access_token,
                        jwks_uri=jwks_uri,
                        issuer=discovery["issuer"],
                        audience=self._client_id,
                        nonce=None,
                        nonce_required=False,
                        clock_tolerance_seconds=self._clock_skew_seconds,
                        algorithms=resolve_signing_algorithms(
                            discovery.get("id_token_signing_alg_values_supported"), self._allowed_algs
                        ),
                        jwks_cache=self._jwks_cache,
                    )
                    with self._lock:
                        if self._session_epoch != epoch or self._destroyed or is_cancelled():
                            raise AIDAuthenticationError(
                                "Device authorization poll was cancelled before the session could be saved"
                            )
                        auth_time = claims.get("auth_time")
                        session = AIDSession(
                            user=user_from_claims(claims),
                            tokens=tokens,
                            auth_time=int(auth_time)
                            if isinstance(auth_time, (int, float)) and not isinstance(auth_time, bool)
                            else None,
                            issuer=self._issuer,
                            client_id=self._client_id,
                            sid=claims.get("sid") if isinstance(claims.get("sid"), str) else None,
                        )
                        self._verified_claims_cache = (tokens.id_token, dict(claims))
                    self._save_session(session, force=True)
                    notify("ApprovedOnPhone", interval)
                    self._emit_event("login", {"session": session, "method": "device"})
                    self._logger.info(
                        "device.completed", "Device authorization completed", {"subject": session.user.sub}
                    )
                    return session
                device_error = device_error_from_payload(payload)
                if device_error == "authorization_pending":
                    sleep_cancellable(interval)
                    continue
                if device_error == "slow_down":
                    interval += 5.0
                    notify("SlowDown", interval)
                    sleep_cancellable(interval)
                    continue
                if device_error == "access_denied":
                    raise AIDTokenError(
                        "Device authorization was denied by the user", oauth_error="access_denied"
                    )
                if device_error == "expired_token":
                    raise AIDTokenError(
                        "Device authorization expired before approval; request a new code",
                        oauth_error="expired_token",
                    )
                oauth_err = payload.get("error") if isinstance(payload.get("error"), str) else None
                raise AIDTokenError(
                    f"Device token request failed: HTTP {resp.status}", oauth_error=oauth_err
                )
        finally:
            with self._lock:
                self._device_poll_active = False
                if self._device_poll_cancel is internal_cancel:
                    self._device_poll_cancel = threading.Event()

    def cancel_device_authorization(self) -> bool:
        """Cancel an in-flight device authorization poll.

        Stops the in-flight poll and leaves no timer behind. Returns ``True``
        when a poll was cancelled, ``False`` when none was in flight. A late
        response after cancel never creates a session.
        """
        with self._lock:
            if not self._device_poll_active:
                return False
            self._device_poll_cancel.set()
            return True

    def export_session(self) -> str:
        """Export the current session in a versioned, credential-bearing envelope."""
        session = self.get_session()
        if session is None:
            raise AIDSessionError("No session is available to export")
        return serialize_session_export(session)

    def import_session(
        self, tokens: AIDTokens | str, user: AIDUser | None = None
    ) -> AIDSession:
        """Verify and adopt raw tokens or an exported session envelope.

        Raw tokens retain the legacy compatibility behavior. Exported envelopes
        additionally require ``at_hash`` and bind nonce, sid and tenant fields.
        """
        imported_nonce: str | None = None
        imported_sid: str | None = None
        require_hashes = isinstance(tokens, str)
        if isinstance(tokens, str):
            imported = parse_session_export(tokens)
            assert_session_export_tenant(imported, self._issuer, self._client_id)
            tokens = imported.tokens
            user = imported.user
            imported_nonce = imported.nonce
            imported_sid = imported.sid
        if not isinstance(tokens, AIDTokens) or not tokens.access_token:
            raise AIDConfigurationError("import_session requires tokens with an access_token")
        if not tokens.id_token:
            raise AIDTokenError('import_session requires an "id_token" to verify')
        discovery = self._discovery.get(self._issuer)
        jwks_uri = discovery.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise AIDDiscoveryError(
                'Discovery document is missing "jwks_uri" (required to verify the ID token)'
            )
        claims = verify_id_token(
            id_token=tokens.id_token,
            access_token=tokens.access_token,
            require_token_hashes=require_hashes,
            jwks_uri=jwks_uri,
            issuer=discovery["issuer"],
            audience=self._client_id,
            nonce=imported_nonce,
            nonce_required=False,
            clock_tolerance_seconds=self._clock_skew_seconds,
            algorithms=resolve_signing_algorithms(
                discovery.get("id_token_signing_alg_values_supported"), self._allowed_algs
            ),
            jwks_cache=self._jwks_cache,
        )
        if user is not None and user.sub != claims.get("sub"):
            raise AIDTokenError("Imported user subject does not match the ID token subject")
        if imported_nonce is not None and claims.get("nonce") != imported_nonce:
            raise AIDTokenError("Exported session nonce does not match the ID token")
        if imported_sid is not None and claims.get("sid") != imported_sid:
            raise AIDTokenError("Exported session identifier does not match the ID token")
        auth_time = claims.get("auth_time")
        session = AIDSession(
            user=user_from_claims(claims),
            tokens=tokens,
            nonce=imported_nonce,
            auth_time=int(auth_time)
            if isinstance(auth_time, (int, float)) and not isinstance(auth_time, bool)
            else None,
            issuer=self._issuer,
            client_id=self._client_id,
            sid=claims.get("sid") if isinstance(claims.get("sid"), str) else imported_sid,
        )
        with self._lock:
            self._verified_claims_cache = (tokens.id_token, dict(claims))
        self._save_session(session, force=True)
        self._emit_event("login", {"session": session, "method": "import"})
        self._logger.info(
            "session.imported", "Session imported from external tokens", {"subject": session.user.sub}
        )
        return session

    def _get_dpop_key_pair(self) -> DpopKeyPair:
        with self._lock:
            if self._dpop_key_pair is not None:
                return self._dpop_key_pair
            if self._dpop_key_persistence is not None and self._persist_dpop_key:
                persisted = self._dpop_key_persistence.load(self._dpop_storage_key)
                if persisted is not None:
                    self._dpop_key_pair = persisted
                    return persisted
            created = create_dpop_key_pair()
            if self._dpop_key_persistence is not None and self._persist_dpop_key:
                self._dpop_key_persistence.save(self._dpop_storage_key, created)
            self._dpop_key_pair = created
            return created

    def _dpop_proof(self, http_method: str, http_url: str, nonce: str | None = None) -> str:
        effective_nonce = nonce or self._dpop_nonces.get(http_url)
        return create_dpop_proof(
            self._get_dpop_key_pair(), http_method=http_method, http_url=http_url,
            nonce=effective_nonce,
        )

    def _dpop_headers(self, http_method: str, http_url: str) -> dict[str, str]:
        if not self._dpop:
            return {}
        return {"DPoP": self._dpop_proof(http_method, http_url)}

    def get_session(self) -> AIDSession | None:
        try:
            raw = self._storage.get(self._session_key)
        except Exception as exc:
            self._logger.warn("session.storage_unavailable", "Failed to read session from storage", {"error": exc})
            return None
        if not raw:
            return None
        try:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("user"), dict) or not isinstance(parsed.get("tokens"), dict):
                raise ValueError("invalid session shape")
            if not isinstance(parsed["user"].get("sub"), str) or not parsed["user"]["sub"]:
                raise ValueError("missing sub")
            if not isinstance(parsed["tokens"].get("accessToken"), str) or not parsed["tokens"]["accessToken"]:
                raise ValueError("missing accessToken")
            stored_issuer = parsed.get("issuer")
            stored_client_id = parsed.get("clientId")
            if stored_issuer is not None and (not isinstance(stored_issuer, str) or stored_issuer != self._issuer):
                self._logger.warn("session.tenant_mismatch", "Stored session belongs to another issuer and was ignored")
                return None
            if stored_client_id is not None and (not isinstance(stored_client_id, str) or stored_client_id != self._client_id):
                self._logger.warn("session.tenant_mismatch", "Stored session belongs to another client_id and was ignored")
                return None
            return AIDSession.from_dict(parsed)
        except Exception:
            try:
                self._storage.remove(self._session_key)
            except Exception:
                pass
            self._logger.warn("session.corrupt", "Stored session was invalid and was discarded")
            return None

    def current_session(self) -> AIDSession | None:
        return self.get_session()

    def is_authenticated(self) -> bool:
        session = self.get_session()
        if not session or session.tokens.expires_at is None:
            return False
        return math.isfinite(session.tokens.expires_at) and time.time() * 1000.0 < session.tokens.expires_at

    def get_user(self) -> AIDUser | None:
        session = self.get_session()
        return session.user if session else None

    def get_access_token(self) -> str | None:
        session = self.get_session()
        return session.tokens.access_token if session else None

    def get_auth_state(self) -> AIDSessionState:
        with self._lock:
            if self._refresh_event is not None and self._state.status == "refreshing":
                return self._state
            session = self.get_session()
            if (
                self._state.status == "refresh-failed"
                and session is not None
                and self._state.session is not None
                and self._state.session.tokens.access_token == session.tokens.access_token
                and self._state.session.tokens.expires_at == session.tokens.expires_at
            ):
                return self._state
        return self._update_state_from_session(session)

    def on_auth_state_change(self, listener: Callable[[AIDSessionState], None]) -> Callable[[], None]:
        with self._lock:
            self._state_listeners.append(listener)
        # A foreground observer arms proactive refresh (expiresAt - ahead).
        self._schedule_proactive_refresh()
        try:
            listener(self.get_auth_state())
        except Exception:
            pass

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._state_listeners:
                    self._state_listeners.remove(listener)
            self._schedule_proactive_refresh()

        return unsubscribe

    def on(self, event: str, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        with self._lock:
            self._event_listeners.setdefault(event, []).append(listener)

        def unsubscribe() -> None:
            with self._lock:
                bucket = self._event_listeners.get(event)
                if bucket and listener in bucket:
                    bucket.remove(listener)

        return unsubscribe

    def once(self, event: str, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        unsub_ref: list[Callable[[], None]] = []

        def wrapper(payload: dict[str, Any]) -> None:
            if unsub_ref:
                unsub_ref[0]()
            listener(payload)

        unsub = self.on(event, wrapper)
        unsub_ref.append(unsub)
        return unsub

    def introspect_session(self) -> AIDSessionInfo:
        session = self.get_session()
        state = self.get_auth_state()
        return introspect_session(
            session,
            state,
            issuer=self._issuer,
            client_id=self._client_id,
            expiry_warning_seconds=self._expiry_warning_seconds,
        )

    def get_id_token_claims(self) -> dict[str, Any] | None:
        session = self.get_session()
        if not session or not session.tokens.id_token:
            return None
        with self._lock:
            if self._verified_claims_cache and self._verified_claims_cache[0] == session.tokens.id_token:
                return dict(self._verified_claims_cache[1])
        return None

    def get_verified_id_token_claims(self) -> dict[str, Any] | None:
        session = self.get_session()
        if not session or not session.tokens.id_token:
            return None
        cached = self.get_id_token_claims()
        if cached is not None:
            return cached
        discovery = self._discovery.get(self._issuer)
        jwks_uri = discovery.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise AIDDiscoveryError('Discovery document is missing "jwks_uri"')
        claims = verify_id_token(
            id_token=session.tokens.id_token,
            access_token=session.tokens.access_token,
            jwks_uri=jwks_uri,
            issuer=discovery["issuer"],
            audience=self._client_id,
            nonce=session.nonce,
            nonce_required=False,
            clock_tolerance_seconds=self._clock_skew_seconds,
            algorithms=resolve_signing_algorithms(
                discovery.get("id_token_signing_alg_values_supported"), self._allowed_algs
            ),
            jwks_cache=self._jwks_cache,
        )
        if claims.get("sub") != session.user.sub:
            raise AIDTokenError("ID token subject does not match the current session")
        with self._lock:
            self._verified_claims_cache = (session.tokens.id_token, dict(claims))
        return dict(claims)

    def refresh(self) -> AIDSession:
        """Refresh tokens with single-flight deduplication and logout-epoch protection."""
        with self._lock:
            if self._refresh_event is not None:
                is_leader = False
                ev = self._refresh_event
            else:
                is_leader = True
                ev = threading.Event()
                self._refresh_event = ev
                self._refresh_result = (None, None)

        if not is_leader:
            ev.wait()
            with self._lock:
                sess, err = self._refresh_result
            if err is not None:
                raise err
            assert sess is not None
            return sess

        try:
            refreshed = self._perform_refresh()
            with self._lock:
                self._refresh_result = (refreshed, None)
            return refreshed
        except BaseException as exc:
            with self._lock:
                self._refresh_result = (None, exc)
            raise
        finally:
            with self._lock:
                if self._refresh_event is ev:
                    self._refresh_event = None
            ev.set()

    def refresh_session(self) -> AIDSession:
        return self.refresh()

    def get_valid_access_token(self, leeway_seconds: int | None = None) -> str | None:
        leeway = self._leeway_seconds if leeway_seconds is None else leeway_seconds
        if leeway < 0:
            raise AIDConfigurationError("leeway_seconds must be non-negative")
        session = self.get_session()
        if not session:
            return None
        if not should_refresh_token(
            session.tokens,
            leeway_seconds=leeway,
            unknown_expiry_refresh_interval_ms=self._unknown_expiry_interval_ms,
        ):
            return session.tokens.access_token
        if not session.tokens.refresh_token:
            self._clear_session("local")
            return None
        return self.refresh().tokens.access_token

    def recover_session(self, leeway_seconds: int | None = None) -> AIDSession | None:
        leeway = self._leeway_seconds if leeway_seconds is None else leeway_seconds
        session = self.get_session()
        if not session:
            self._set_state(AIDSessionState(status="unauthenticated"))
            return None
        if not should_refresh_token(
            session.tokens,
            leeway_seconds=leeway,
            unknown_expiry_refresh_interval_ms=self._unknown_expiry_interval_ms,
        ):
            self._update_state_from_session(session)
            return session
        if not session.tokens.refresh_token:
            self._update_state_from_session(session)
            return None
        try:
            return self.refresh()
        except Exception as exc:
            self._emit_event("error", {"operation": "recovery", "error": exc})
            return None

    def fetch_user_profile(self, *, use_cached_session: bool = False) -> AIDUser:
        session = self.get_session()
        if not session:
            raise AIDAuthenticationError("No authenticated session exists")
        if use_cached_session:
            return session.user

        with self._lock:
            if self._profile_event is not None:
                is_leader = False
                ev = self._profile_event
            else:
                is_leader = True
                ev = threading.Event()
                self._profile_event = ev
                self._profile_result = (None, None)

        if not is_leader:
            ev.wait()
            with self._lock:
                user, err = self._profile_result
            if err is not None:
                raise err
            assert user is not None
            return user

        try:
            user = self._perform_fetch_profile(session)
            with self._lock:
                self._profile_result = (user, None)
            return user
        except BaseException as exc:
            with self._lock:
                self._profile_result = (None, exc)
            raise
        finally:
            with self._lock:
                if self._profile_event is ev:
                    self._profile_event = None
            ev.set()

    @property
    def last_sign_out_revoked(self) -> bool:
        """Whether the most recent :meth:`sign_out` revocation succeeded.

        ``sign_out`` historically returns the provider logout URL, so the
        revocation outcome is reported here instead of changing that return
        type. ``False`` when revocation was skipped (``revoke=False``, no
        refresh token, or no revocation endpoint) or failed.
        """
        return self._last_sign_out_revoked

    def sign_out(
        self, *, redirect_to: str | None = None, revoke: bool = True
    ) -> str | None:
        """Clear local session, best-effort revoke refresh token, and return logout URL if applicable.

        ``revoke`` defaults to ``True``: the refresh token (and any in-flight
        device grant) is revoked at the revocation endpoint before storage is
        cleared. Whether revocation succeeded is reported by
        :attr:`last_sign_out_revoked`. Local sign-out always completes even
        when revocation fails.
        """
        session = self.get_session()
        self.cancel_device_authorization()
        self._clear_session("local")
        self._storage.remove(self._transaction_key)
        safe_redirect = (
            validate_post_logout_redirect(redirect_to, self._redirect_uri, self._additional_origins)
            if redirect_to
            else None
        )
        end_session: str | None = None
        try:
            discovery = self._discovery.get(self._issuer)
            revocation_ep = discovery.get("revocation_endpoint")
            self._last_sign_out_revoked = False
            if (
                revoke
                and isinstance(revocation_ep, str)
                and session
                and session.tokens.refresh_token
            ):
                try:
                    resp, _payload = _post_form_json(
                        revocation_ep,
                        {
                            "token": session.tokens.refresh_token,
                            "client_id": self._client_id,
                            "token_type_hint": "refresh_token",
                        },
                        headers=self._dpop_headers("POST", revocation_ep),
                        timeout_s=self._timeout_s,
                        error_message="Token revocation failed",
                        transport=self._transport,
                    )
                    self._last_sign_out_revoked = 200 <= resp.status < 300
                    if not self._last_sign_out_revoked:
                        self._logger.warn(
                            "logout.revoke_failed", "Token revocation failed; local session cleared"
                        )
                except Exception:
                    self._logger.warn("logout.revoke_failed", "Token revocation failed; local session cleared")
            ep = discovery.get("end_session_endpoint")
            end_session = ep if isinstance(ep, str) else None
        except Exception:
            end_session = None

        self._logger.info("logout.completed", "Local session cleared", {"providerLogout": bool(end_session)})
        if end_session:
            parsed = urlsplit(end_session)
            q = dict(parse_qsl(parsed.query, keep_blank_values=True))
            if session and session.tokens.id_token:
                q["id_token_hint"] = session.tokens.id_token
            if safe_redirect:
                q["post_logout_redirect_uri"] = safe_redirect
            return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(q), ""))
        return safe_redirect

    def logout(
        self, *, redirect_to: str | None = None, revoke: bool = True
    ) -> str | None:
        return self.sign_out(redirect_to=redirect_to, revoke=revoke)

    def authorized_request(
        self,
        method: str,
        url: str,
        *,
        allowed_origins: Sequence[str] | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        retry_on_unauthorized: bool = True,
        timeout_s: float | None = None,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> HttpResponse:
        """Attach the access token ONLY to allowlisted origins, retrying once on 401.

        A DPoP-bound token is sent with the ``DPoP`` scheme (plus a fresh
        proof when DPoP is enabled); other tokens use ``Bearer``.
        """
        origins = {
            url_origin(urlsplit(o))
            for o in (allowed_origins if allowed_origins is not None else [self._redirect_uri])
        }
        parsed = urlsplit(url)
        permitted = bool(parsed.scheme in ("https", "http") and url_origin(parsed) in origins)
        req_headers = dict(headers or {})
        effective_timeout = timeout_s if timeout_s is not None else self._timeout_s

        if not permitted:
            return request_with_retry(
                method, url, headers=req_headers, body=body, timeout_s=effective_timeout,
                max_bytes=max_bytes, transport=self._transport,
            )

        token = self.get_valid_access_token()
        if not token:
            return request_with_retry(
                method, url, headers=req_headers, body=body, timeout_s=effective_timeout,
                max_bytes=max_bytes, transport=self._transport,
            )

        def auth_headers(access_token: str) -> dict[str, str]:
            current = self.get_session()
            scheme = authorization_scheme(current.tokens.token_type if current else None)
            return {
                **req_headers,
                "Authorization": f"{scheme} {access_token}",
                **self._dpop_headers(method.upper(), url),
            }

        first = request_with_retry(
            method,
            url,
            headers=auth_headers(token),
            body=body,
            timeout_s=effective_timeout,
            max_bytes=max_bytes,
            transport=self._transport,
        )
        if first.status != 401 or not retry_on_unauthorized:
            return first
        try:
            refreshed = self.refresh().tokens.access_token
        except Exception:
            return first
        if not refreshed or refreshed == token:
            return first
        return request_with_retry(
            method,
            url,
            headers=auth_headers(refreshed),
            body=body,
            timeout_s=effective_timeout,
            max_bytes=max_bytes,
            transport=self._transport,
        )

    def validate_configuration(self) -> AIDConfigReport:
        base = validate_aid_config(self._raw_config)
        checks = list(base.checks)
        try:
            doc = self._discovery.get(self._issuer, force_refresh=True)
            checks.append(AIDConfigCheck("discovery", "pass", f"Discovery succeeded for {doc['issuer']}."))
            methods = doc.get("code_challenge_methods_supported")
            pkce_ok = methods is None or (isinstance(methods, list) and "S256" in methods)
            checks.append(
                AIDConfigCheck(
                    "pkce-s256",
                    "pass" if pkce_ok else "fail",
                    "S256 PKCE supported." if pkce_ok else "Provider does not advertise S256 PKCE.",
                )
            )
            checks.append(
                AIDConfigCheck(
                    "jwks",
                    "pass" if doc.get("jwks_uri") else "fail",
                    "JWKS endpoint present." if doc.get("jwks_uri") else "jwks_uri is missing.",
                )
            )
            try:
                resolve_signing_algorithms(doc.get("id_token_signing_alg_values_supported"), self._allowed_algs)
                checks.append(AIDConfigCheck("signing-algorithm", "pass", "Accepted asymmetric algorithm advertised."))
            except Exception as exc:
                checks.append(AIDConfigCheck("signing-algorithm", "fail", str(exc)))
        except Exception as exc:
            checks.append(AIDConfigCheck("discovery", "fail", f"Discovery failed: {exc}"))
        return summarize_checks(checks)

    def destroy(self) -> None:
        with self._lock:
            self._destroyed = True
            self._state_listeners.clear()
            self._event_listeners.clear()
            self._verified_claims_cache = None
            timer = self._proactive_timer
            self._proactive_timer = None
        if timer is not None:
            timer.cancel()
        self.cancel_device_authorization()

    def _perform_refresh(self) -> AIDSession:
        session = self.get_session()
        if not session:
            raise AIDAuthenticationError("No authenticated session exists")
        with self._lock:
            epoch = self._session_epoch
        prev_rt = session.tokens.refresh_token
        if not prev_rt:
            self._clear_session("local")
            raise AIDAuthenticationError("The current session does not contain a refresh token")

        discovery = self._discovery.get(self._issuer)
        grants = discovery.get("grant_types_supported")
        if isinstance(grants, list) and "refresh_token" not in grants:
            raise AIDAuthenticationError("The identity provider does not advertise refresh_token support")

        self._set_state(AIDSessionState(status="refreshing", session=session))
        form: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": prev_rt,
            "client_id": self._client_id,
        }
        if session.tokens.scope:
            form["scope"] = session.tokens.scope

        try:
            resp, payload = _post_form_json(
                discovery["token_endpoint"],
                form,
                headers=self._dpop_headers("POST", discovery["token_endpoint"]),
                timeout_s=self._timeout_s,
                error_message="Token refresh request failed",
                transport=self._transport,
            )
            tokens = _parse_token_response(resp, payload, previous_refresh_token=prev_rt)
        except Exception as exc:
            if isinstance(exc, AIDTokenError) and exc.error == "invalid_grant":
                concurrent = self.get_session()
                if (
                    concurrent is not None
                    and concurrent.user.sub == session.user.sub
                    and (
                        concurrent.tokens.refresh_token != prev_rt
                        or concurrent.tokens.access_token != session.tokens.access_token
                    )
                ):
                    self._update_state_from_session(concurrent)
                    return concurrent
            self._emit_event("error", {"operation": "refresh", "error": exc})
            if isinstance(exc, AIDTokenError) and exc.error == "invalid_grant":
                self._clear_session("invalid-grant")
            else:
                self._set_state(AIDSessionState(status="refresh-failed", session=self.get_session(), error=exc))
            raise

        user = session.user
        auth_time = session.auth_time
        if tokens.id_token:
            jwks_uri = discovery.get("jwks_uri")
            if not isinstance(jwks_uri, str) or not jwks_uri:
                raise AIDDiscoveryError('Discovery document is missing "jwks_uri"')
            claims = verify_id_token(
                id_token=tokens.id_token,
                access_token=tokens.access_token,
                jwks_uri=jwks_uri,
                issuer=discovery["issuer"],
                audience=self._client_id,
                nonce=session.nonce,
                nonce_required=False,
                clock_tolerance_seconds=self._clock_skew_seconds,
                algorithms=resolve_signing_algorithms(
                    discovery.get("id_token_signing_alg_values_supported"), self._allowed_algs
                ),
                jwks_cache=self._jwks_cache,
            )
            if claims.get("sub") != session.user.sub:
                raise AIDTokenError("Refreshed ID token subject does not match the current session")
            user = user_from_claims(claims)
            if isinstance(claims.get("auth_time"), (int, float)) and not isinstance(claims.get("auth_time"), bool):
                auth_time = int(claims["auth_time"])
            with self._lock:
                self._verified_claims_cache = (tokens.id_token, dict(claims))
        elif session.tokens.id_token:
            tokens.id_token = session.tokens.id_token

        with self._lock:
            if self._session_epoch != epoch:
                raise AIDAuthenticationError("Session ended while the token refresh was in progress")

        refreshed = AIDSession(
            user=user, tokens=tokens, nonce=session.nonce, auth_time=auth_time, sid=session.sid
        )
        self._save_session(refreshed)
        rotated = bool(tokens.refresh_token and tokens.refresh_token != prev_rt)
        self._emit_event("refresh", {"session": refreshed, "rotated": rotated})
        return refreshed

    def _perform_fetch_profile(self, session: AIDSession) -> AIDUser:
        discovery = self._discovery.get(self._issuer)
        ep = discovery.get("userinfo_endpoint")
        if not isinstance(ep, str) or not ep:
            raise AIDProfileError("The identity provider does not advertise a userinfo_endpoint")
        access_token = self.get_valid_access_token()
        if not access_token:
            raise AIDAuthenticationError("No usable access token for the profile request")
        current = self.get_session() or session
        profile_headers = {
            "Authorization": f"{authorization_scheme(current.tokens.token_type)} {access_token}",
            "Accept": "application/json",
            **self._dpop_headers("GET", ep),
        }
        try:
            resp = request_with_retry(
                "GET",
                ep,
                headers=profile_headers,
                timeout_s=self._timeout_s,
                max_bytes=DEFAULT_MAX_RESPONSE_BYTES,
                retry=RetryPolicy(max_retries=self._max_retries),
                transport=self._transport,
            )
        except Exception as exc:
            raise AIDProfileError("UserInfo request failed", cause=exc, retryable=True) from exc

        if resp.status in (401, 403):
            raise AIDAuthenticationError(f"UserInfo rejected the access token (HTTP {resp.status})")
        if not (200 <= resp.status < 300):
            raise AIDProfileError(
                f"UserInfo request failed: HTTP {resp.status}",
                retryable=is_retryable_status(resp.status),
            )
        try:
            payload = resp.json_object()
        except Exception as exc:
            raise AIDProfileError("UserInfo response was not valid JSON", cause=exc) from exc

        if not isinstance(payload.get("sub"), str) or not payload["sub"]:
            raise AIDProfileError('UserInfo response is missing "sub"')
        if payload["sub"] != session.user.sub:
            raise AIDAuthenticationError("UserInfo subject does not match the current session")
        user = user_from_claims(payload)
        latest = self.get_session() or session
        if latest.user.sub != user.sub:
            raise AIDProfileError("Profile subject changed while the request was in flight")
        self._save_session(AIDSession(user=user, tokens=latest.tokens, nonce=latest.nonce, auth_time=latest.auth_time))
        return user

    def _save_session(self, session: AIDSession, *, force: bool = False) -> None:
        stamped = AIDSession(
            user=session.user,
            tokens=session.tokens,
            nonce=session.nonce,
            auth_time=session.auth_time,
            issuer=self._issuer,
            client_id=self._client_id,
            sid=session.sid,
        )
        if not force:
            existing = self.get_session()
            if existing is not None and existing.user.sub == stamped.user.sub:
                cand_obt = stamped.tokens.obtained_at
                ex_obt = existing.tokens.obtained_at
                if cand_obt is not None and ex_obt is not None and cand_obt < ex_obt:
                    self._update_state_from_session(existing)
                    return
        try:
            self._storage.set(self._session_key, json.dumps(stamped.to_dict()))
        except Exception as exc:
            raise AIDStorageError("Failed to persist session", cause=exc) from exc
        self._update_state_from_session(stamped)

    def _clear_session(self, reason: str) -> None:
        with self._lock:
            self._session_epoch += 1
            self._verified_claims_cache = None
        self._storage.remove(self._session_key)
        self._set_state(AIDSessionState(status="unauthenticated"))
        self._emit_event("logout", {"reason": reason})

    def _update_state_from_session(self, session: AIDSession | None) -> AIDSessionState:
        next_state = derive_session_state(session, leeway_seconds=self._leeway_seconds)
        return self._set_state(next_state)

    def _set_state(self, next_state: AIDSessionState) -> AIDSessionState:
        with self._lock:
            prev = self._state
            same = (
                prev.status == next_state.status
                and (prev.session.tokens.access_token if prev.session else None)
                == (next_state.session.tokens.access_token if next_state.session else None)
                and (prev.session.user.sub if prev.session else None)
                == (next_state.session.user.sub if next_state.session else None)
            )
            if same:
                return prev
            self._state = next_state
            listeners = list(self._state_listeners)
        for fn in listeners:
            try:
                fn(next_state)
            except Exception:
                pass
        self._schedule_proactive_refresh()
        return next_state

    def _schedule_proactive_refresh(self) -> None:
        """(Re)arm the single proactive-refresh timer for the current session.

        When a foreground observer is attached, refresh at
        ``expires_at - refresh_ahead_seconds`` through the same single-flight
        refresh lock, so calls never block on a refresh. This extends the
        existing state-change path rather than adding a second scheduler;
        the timer is a daemon so it never keeps a process alive.
        """
        with self._lock:
            timer = self._proactive_timer
            self._proactive_timer = None
            listener_count = len(self._state_listeners)
            destroyed = self._destroyed
            status = self._state.status
        if timer is not None:
            timer.cancel()
        if (
            destroyed
            or listener_count == 0
            or self._refresh_ahead_seconds <= 0
            or status == "refresh-failed"
        ):
            return
        session = self.get_session()
        if not session or not session.tokens.refresh_token:
            return
        expires_at = session.tokens.expires_at
        if expires_at is None or not math.isfinite(expires_at) or expires_at <= 0:
            return
        delay = expires_at / 1000.0 - self._refresh_ahead_seconds - time.time()
        new_timer = threading.Timer(max(0.0, delay), self._run_proactive_refresh)
        new_timer.daemon = True
        with self._lock:
            if self._destroyed:
                return
            self._proactive_timer = new_timer
        new_timer.start()

    def _run_proactive_refresh(self) -> None:
        with self._lock:
            self._proactive_timer = None
            listener_count = len(self._state_listeners)
        if self._destroyed or listener_count == 0:
            return
        try:
            self.refresh()
        except Exception as exc:
            # _perform_refresh already emitted the error event and recorded
            # the refresh-failed state; log one line for operators.
            self._logger.warn("proactive_refresh.failed", "Proactive token refresh failed", {"error": exc})

    def _emit_event(self, event: str, payload: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._event_listeners.get(event, ()))
        for fn in listeners:
            try:
                fn(payload)
            except Exception:
                pass

    def _load_transaction(self) -> dict[str, Any] | None:
        raw = self._storage.get(self._transaction_key)
        if not raw:
            return None
        try:
            tx = json.loads(raw)
            if (
                not isinstance(tx, dict)
                or not isinstance(tx.get("state"), str)
                or not tx["state"]
                or not isinstance(tx.get("nonce"), str)
                or not tx["nonce"]
                or not isinstance(tx.get("codeVerifier"), str)
                or not tx["codeVerifier"]
                or not isinstance(tx.get("redirectUri"), str)
                or not tx["redirectUri"]
                or not isinstance(tx.get("createdAt"), (int, float))
            ):
                self._storage.remove(self._transaction_key)
                return None
            if tx.get("returnTo") is not None:
                normalize_return_to(tx["returnTo"], tx["redirectUri"], self._additional_origins)
            return tx
        except Exception:
            self._storage.remove(self._transaction_key)
            return None

    def _clear_transaction_for_state(self, state: str) -> None:
        tx = self._load_transaction()
        if tx and hmac.compare_digest(tx["state"], state):
            self._storage.remove(self._transaction_key)


class AIDServer:
    """Confidential OIDC server client using HTTP Basic client authentication."""

    _DISCOVERY_TTL_S = 3600.0

    def __init__(
        self,
        config: AIDServerConfig,
        *,
        transport: HttpTransport | None = None,
        jwks_cache: JwksCache | None = None,
    ) -> None:
        if not isinstance(config.client_id, str) or not config.client_id.strip():
            raise AIDConfigurationError("config.client_id is required")
        if not config.client_assertion and (not isinstance(config.client_secret, str) or not config.client_secret):
            raise AIDConfigurationError("config.client_secret or config.client_assertion is required")
        if config.client_assertion is not None and not isinstance(config.client_assertion, dict):
            raise AIDConfigurationError("config.client_assertion must be a configuration object")
        if config.client_assertion is not None and not {"private_key", "algorithm"}.issubset(config.client_assertion):
            raise AIDConfigurationError("config.client_assertion requires private_key and algorithm")
        if config.request_timeout_s <= 0:
            raise AIDConfigurationError("request_timeout_s must be positive")
        if not (0 <= config.max_retries <= 5):
            raise AIDConfigurationError("max_retries must be between 0 and 5")

        self._issuer = normalize_issuer(config.issuer)
        self._client_id = config.client_id
        self._client_secret = config.client_secret
        self._client_assertion = config.client_assertion
        self._clock_skew_seconds = config.clock_skew_seconds
        self._scope = config.scope
        self._timeout_s = config.request_timeout_s
        self._allowed_algs = tuple(
            config.allowed_signing_algorithms or DEFAULT_ALLOWED_SIGNING_ALGORITHMS
        )
        self._transport = transport
        self._logger = create_logger(debug=config.debug, logger=config.logger)
        self._discovery = DiscoveryCache(
            ttl_s=self._DISCOVERY_TTL_S,
            timeout_s=config.request_timeout_s,
            retry=RetryPolicy(max_retries=config.max_retries),
            transport=transport,
        )
        self._jwks_cache = jwks_cache or JwksCache(
            timeout_s=config.request_timeout_s, transport=transport
        )
        self._dpop = config.dpop
        self._dpop_key_pair: DpopKeyPair | None = None
        self._dpop_key_persistence = config.dpop_key_persistence
        self._persist_dpop_key = config.persist_dpop_key or config.dpop_key_persistence is not None
        self._dpop_nonces = DpopNonceCache()
        self._dpop_storage_key = f"dpop:{self._issuer}:{self._client_id}"
        if config.persist_dpop_key and self._dpop_key_persistence is None:
            raise AIDConfigurationError("persist_dpop_key requires dpop_key_persistence")
        if self._dpop:
            self._transport = DpopNonceTransport(transport, self._get_dpop_key_pair, self._dpop_nonces)
        self._logout_replay = LogoutTokenReplayCache()

    def _get_dpop_key_pair(self) -> DpopKeyPair:
        if self._dpop_key_pair is not None:
            return self._dpop_key_pair
        if self._dpop_key_persistence is not None and self._persist_dpop_key:
            persisted = self._dpop_key_persistence.load(self._dpop_storage_key)
            if persisted is not None:
                self._dpop_key_pair = persisted
                return persisted
        created = create_dpop_key_pair()
        if self._dpop_key_persistence is not None and self._persist_dpop_key:
            self._dpop_key_persistence.save(self._dpop_storage_key, created)
        self._dpop_key_pair = created
        return created

    def _dpop_headers(self, http_method: str, http_url: str) -> dict[str, str]:
        if not self._dpop:
            return {}
        nonce = self._dpop_nonces.get(http_url)
        return {
            "DPoP": create_dpop_proof(
                self._get_dpop_key_pair(), http_method=http_method, http_url=http_url, nonce=nonce
            )
        }

    def _basic_header(self, endpoint: str | None = None) -> str:
        if self._client_assertion or not isinstance(self._client_secret, str) or not self._client_secret:
            raise AIDConfigurationError("HTTP Basic client authentication requires client_secret")
        raw = f"{self._client_id}:{self._client_secret}".encode("utf-8")
        return f"Basic {base64.b64encode(raw).decode('ascii')}"

    def _apply_client_auth(self, form: dict[str, str], endpoint: str) -> dict[str, str]:
        """Apply Basic or private_key_jwt credentials to one token request."""
        if not self._client_assertion:
            return {"Authorization": self._basic_header(endpoint)}
        assertion = create_client_assertion(
            self._client_id,
            private_key=self._client_assertion["private_key"],
            algorithm=self._client_assertion["algorithm"],
            audience=endpoint,
            key_id=self._client_assertion.get("key_id"),
            lifetime_seconds=self._client_assertion.get("lifetime_seconds", 300),
        )
        form.update({
            "client_id": self._client_id,
            "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": assertion,
        })
        return {}

    def discovery(self) -> dict[str, Any]:
        return self._discovery.get(self._issuer)

    def invalidate_discovery(self) -> None:
        self._discovery.clear()

    def authorization_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        nonce: str | None = None,
        code_challenge: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> str:
        doc = self.discovery()
        parsed = urlsplit(doc["authorization_endpoint"])
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        params.update(
            {
                "response_type": "code",
                "client_id": self._client_id,
                "redirect_uri": redirect_uri,
                "scope": self._scope,
                "state": state,
            }
        )
        if nonce:
            params["nonce"] = nonce
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        for k, v in (extra or {}).items():
            if k.lower() in _RESERVED_AUTH_PARAMS:
                raise AIDConfigurationError(f'Authorization parameter "{k}" is reserved')
            params[k] = v
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(params), ""))

    def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        *,
        code_verifier: str | None = None,
    ) -> AIDTokens:
        if not code:
            raise AIDConfigurationError("authorization code is required")
        parsed_redirect = urlsplit(redirect_uri)
        if not is_secure_url(parsed_redirect) or parsed_redirect.username or parsed_redirect.password:
            raise AIDConfigurationError("redirect_uri must use HTTPS (or HTTP loopback) without credentials")
        doc = self.discovery()
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri}
        if code_verifier:
            form["code_verifier"] = code_verifier
        auth_headers = self._apply_client_auth(form, doc["token_endpoint"])
        resp, payload = _post_form_json(
            doc["token_endpoint"],
            form,
            headers={**auth_headers, **self._dpop_headers("POST", doc["token_endpoint"])},
            timeout_s=self._timeout_s,
            error_message="Token endpoint request failed",
            transport=self._transport,
        )
        return _parse_token_response(resp, payload)

    def verify_id_token(
        self,
        id_token: str,
        *,
        nonce: str | None = None,
        nonce_required: bool = True,
        clock_tolerance_seconds: int = 60,
        max_age_seconds: int | None = None,
        access_token: str | None = None,
        authorization_code: str | None = None,
        require_token_hashes: bool = False,
    ) -> AIDUser:
        if not isinstance(id_token, str) or not id_token:
            raise AIDTokenError("An id_token is required for verification")
        doc = self.discovery()
        jwks_uri = doc.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise AIDDiscoveryError('Discovery document is missing "jwks_uri"')
        claims = verify_id_token(
            id_token=id_token,
            access_token=access_token,
            authorization_code=authorization_code,
            require_token_hashes=require_token_hashes,
            jwks_uri=jwks_uri,
            issuer=doc["issuer"],
            audience=self._client_id,
            nonce=nonce,
            nonce_required=nonce_required,
            clock_tolerance_seconds=clock_tolerance_seconds,
            max_age_seconds=max_age_seconds,
            algorithms=resolve_signing_algorithms(
                doc.get("id_token_signing_alg_values_supported"), self._allowed_algs
            ),
            jwks_cache=self._jwks_cache,
        )
        return user_from_claims(claims)

    def refresh(self, refresh_token: str, *, scope: str | None = None) -> AIDTokens:
        if not isinstance(refresh_token, str) or not refresh_token:
            raise AIDConfigurationError("refresh_token is required")
        doc = self.discovery()
        grants = doc.get("grant_types_supported")
        if isinstance(grants, list) and "refresh_token" not in grants:
            raise AIDAuthenticationError("The identity provider does not advertise refresh_token support")
        form = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        if scope:
            form["scope"] = scope
        auth_headers = self._apply_client_auth(form, doc["token_endpoint"])
        resp, payload = _post_form_json(
            doc["token_endpoint"],
            form,
            headers={**auth_headers, **self._dpop_headers("POST", doc["token_endpoint"])},
            timeout_s=self._timeout_s,
            error_message="Token refresh request failed",
            transport=self._transport,
        )
        return _parse_token_response(resp, payload, previous_refresh_token=refresh_token)

    def user_info(self, access_token: str, *, token_type: str | None = None) -> AIDUser:
        """Fetch UserInfo; a DPoP-bound token uses the ``DPoP`` scheme/proof."""
        if not access_token:
            raise AIDAuthenticationError("access_token is required")
        doc = self.discovery()
        ep = doc.get("userinfo_endpoint")
        if not isinstance(ep, str) or not ep:
            raise AIDDiscoveryError('Discovery document is missing "userinfo_endpoint"')
        try:
            resp = request_with_retry(
                "GET",
                ep,
                headers={
                    "Authorization": f"{authorization_scheme(token_type)} {access_token}",
                    "Accept": "application/json",
                    **self._dpop_headers("GET", ep),
                },
                timeout_s=self._timeout_s,
                max_bytes=DEFAULT_MAX_RESPONSE_BYTES,
                retry=RetryPolicy(max_retries=1),
                transport=self._transport,
            )
        except Exception as exc:
            raise AIDAuthenticationError("UserInfo request failed", cause=exc) from exc
        if not (200 <= resp.status < 300):
            raise AIDAuthenticationError(f"UserInfo request failed: HTTP {resp.status}")
        try:
            payload = resp.json_object()
        except Exception as exc:
            raise AIDAuthenticationError("UserInfo response was invalid JSON", cause=exc) from exc
        if not isinstance(payload.get("sub"), str) or not payload["sub"]:
            raise AIDAuthenticationError('UserInfo response is missing "sub"')
        return user_from_claims(payload)

    def introspect_token(
        self, token: str, *, token_type_hint: str | None = None
    ) -> AIDIntrospectionResult:
        """Introspect a token using RFC 7662 and this client's credentials."""
        if not isinstance(token, str) or not token:
            raise AIDConfigurationError("token is required for introspection")
        doc = self.discovery()
        endpoint = doc.get("introspection_endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            raise AIDDiscoveryError('Discovery document is missing "introspection_endpoint"')
        form = {"token": token}
        if token_type_hint:
            form["token_type_hint"] = token_type_hint
        auth_headers = self._apply_client_auth(form, endpoint)
        resp, payload = _post_form_json(
            endpoint,
            form,
            headers={**auth_headers, **self._dpop_headers("POST", endpoint)},
            timeout_s=self._timeout_s,
            error_message="Token introspection request failed",
            transport=self._transport,
        )
        return parse_introspection_response(payload, client_id=self._client_id)

    def verify_logout_token(self, logout_token: str) -> dict[str, Any]:
        """Verify an OIDC back-channel logout token and record its replay id."""
        doc = self.discovery()
        jwks_uri = doc.get("jwks_uri")
        if not isinstance(jwks_uri, str) or not jwks_uri:
            raise AIDDiscoveryError('Discovery document is missing "jwks_uri"')
        payload = verify_logout_token(
            logout_token,
            jwks_uri=jwks_uri,
            jwks_cache=self._jwks_cache,
            issuer=doc["issuer"],
            audience=self._client_id,
            algorithms=resolve_signing_algorithms(
                doc.get("id_token_signing_alg_values_supported"), self._allowed_algs
            ),
            clock_tolerance_seconds=self._clock_skew_seconds,
        )
        self._logout_replay.check_and_record(payload["jti"])
        return payload

    def handle_backchannel_logout(self, logout_token: str) -> dict[str, Any]:
        return self.verify_logout_token(logout_token)

    def revoke_token(self, token: str, *, token_type_hint: str | None = None) -> None:
        """Revoke a token when the issuer advertises RFC 7009 support."""
        if not isinstance(token, str) or not token:
            raise AIDConfigurationError("token is required for revocation")
        doc = self.discovery()
        endpoint = doc.get("revocation_endpoint")
        if not isinstance(endpoint, str) or not endpoint:
            raise AIDDiscoveryError('Discovery document is missing "revocation_endpoint"')
        form = {"token": token}
        if token_type_hint:
            form["token_type_hint"] = token_type_hint
        auth_headers = self._apply_client_auth(form, endpoint)
        resp, _ = _post_form_json(
            endpoint,
            form,
            headers={**auth_headers, **self._dpop_headers("POST", endpoint)},
            timeout_s=self._timeout_s,
            error_message="Token revocation request failed",
            transport=self._transport,
        )
        if not 200 <= resp.status < 300:
            raise AIDTokenError(f"Token revocation failed: HTTP {resp.status}")
