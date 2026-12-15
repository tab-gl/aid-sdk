"""OIDC Discovery fetching and thread-safe TTL + single-flight caching."""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from .errors import AIDDiscoveryError
from .http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_S,
    HttpTransport,
    ResponseSizeError,
    RetryPolicy,
    is_retryable_status,
    request_with_retry,
)
from .redirect import (
    CONTROL_CHARS,
    has_obfuscated_host_syntax,
    is_local_host,
    is_prohibited_internal_host,
    normalize_issuer,
)

DEFAULT_DISCOVERY_CACHE_TTL_S = 300.0
DEFAULT_MAX_DISCOVERY_ENTRIES = 64


def _parse_cache_control_max_age_s(headers: dict[str, str]) -> tuple[bool, float | None]:
    raw = None
    for k, v in headers.items():
        if k.lower() == "cache-control":
            raw = v
            break
    if not raw:
        return (False, None)
    lower = raw.lower()
    if re.search(r"\bno-store\b", lower) or re.search(r"\bno-cache\b", lower):
        return (True, None)
    match = re.search(r"\bmax-age=(\d+)\b", lower)
    if not match:
        return (False, None)
    secs = int(match.group(1))
    if secs <= 0:
        return (True, None)
    return (False, float(secs))


def _validate_endpoint(endpoint: Any, name: str, issuer: str) -> str:
    if not isinstance(endpoint, str) or not endpoint:
        raise AIDDiscoveryError(f'OIDC discovery document is missing "{name}"')
    if CONTROL_CHARS.search(endpoint):
        raise AIDDiscoveryError(f'OIDC discovery "{name}" must not contain control characters')
    if has_obfuscated_host_syntax(endpoint):
        raise AIDDiscoveryError(
            f'OIDC discovery "{name}" contains an obfuscated, non-canonical, or prohibited host'
        )
    parsed = urlsplit(endpoint)
    if not parsed.scheme or not parsed.netloc:
        raise AIDDiscoveryError(f'OIDC discovery "{name}" is not a valid URL')
    if is_prohibited_internal_host(parsed.hostname):
        raise AIDDiscoveryError(
            f'OIDC discovery "{name}" must not point to a prohibited private, link-local, or metadata host'
        )
    issuer_parsed = urlsplit(issuer)
    issuer_is_loopback = is_local_host(issuer_parsed.hostname)
    endpoint_is_loopback = is_local_host(parsed.hostname)
    if endpoint_is_loopback and not issuer_is_loopback:
        raise AIDDiscoveryError(
            f'OIDC discovery "{name}" must not target a loopback host for a non-loopback issuer'
        )
    if parsed.scheme.lower() != "https" and not (
        issuer_is_loopback and parsed.scheme.lower() == "http" and endpoint_is_loopback
    ):
        raise AIDDiscoveryError(f'OIDC discovery "{name}" must use HTTPS')
    if parsed.username is not None or parsed.password is not None:
        raise AIDDiscoveryError(f'OIDC discovery "{name}" must not contain user information')
    if "#" in endpoint or parsed.fragment:
        raise AIDDiscoveryError(f'OIDC discovery "{name}" must not contain a fragment')
    return endpoint


def _fetch_discovery_with_headers(
    issuer: str,
    *,
    timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    retry: RetryPolicy | None = RetryPolicy(),
    transport: HttpTransport | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    normalized = normalize_issuer(issuer)
    url = f"{normalized}/.well-known/openid-configuration"
    try:
        resp = request_with_retry(
            "GET",
            url,
            headers={"Accept": "application/json"},
            timeout_s=timeout_s,
            max_bytes=max_bytes,
            retry=retry,
            transport=transport,
        )
    except ResponseSizeError as exc:
        raise AIDDiscoveryError(
            f"OIDC discovery document exceeds the {max_bytes}-byte limit", cause=exc
        ) from exc
    except Exception as exc:
        raise AIDDiscoveryError(
            f"Failed to fetch OIDC discovery document from {url}", cause=exc, retryable=True
        ) from exc

    if not (200 <= resp.status < 300):
        raise AIDDiscoveryError(
            f"OIDC discovery request failed: HTTP {resp.status}",
            retryable=is_retryable_status(resp.status),
        )

    try:
        doc = json.loads(resp.text())
    except Exception as exc:
        raise AIDDiscoveryError("OIDC discovery document is not valid JSON", cause=exc) from exc

    if not isinstance(doc, dict):
        raise AIDDiscoveryError("OIDC discovery document must be a JSON object")
    if not isinstance(doc.get("issuer"), str) or not doc["issuer"]:
        raise AIDDiscoveryError('OIDC discovery document is missing "issuer"')
    if normalize_issuer(doc["issuer"]) != normalized:
        raise AIDDiscoveryError(
            f"OIDC issuer mismatch: expected {normalized}, received {doc['issuer']}"
        )

    _validate_endpoint(doc.get("authorization_endpoint"), "authorization_endpoint", normalized)
    _validate_endpoint(doc.get("token_endpoint"), "token_endpoint", normalized)
    for optional in ("userinfo_endpoint", "jwks_uri", "revocation_endpoint", "end_session_endpoint"):
        if doc.get(optional) is not None:
            _validate_endpoint(doc[optional], optional, normalized)

    return doc, resp.headers


def fetch_discovery(
    issuer: str,
    *,
    timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    retry: RetryPolicy | None = RetryPolicy(),
    transport: HttpTransport | None = None,
) -> dict[str, Any]:
    doc, _ = _fetch_discovery_with_headers(
        issuer, timeout_s=timeout_s, max_bytes=max_bytes, retry=retry, transport=transport
    )
    return doc


class DiscoveryCache:
    """Thread-safe, bounded, issuer-isolated discovery cache with Cache-Control clamping."""

    def __init__(
        self,
        *,
        ttl_s: float = DEFAULT_DISCOVERY_CACHE_TTL_S,
        max_entries: int = DEFAULT_MAX_DISCOVERY_ENTRIES,
        timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
        retry: RetryPolicy | None = RetryPolicy(),
        transport: HttpTransport | None = None,
        now: Callable[[], float] | None = None,
    ) -> None:
        if ttl_s < 0:
            raise AIDDiscoveryError("discovery_cache_ttl_s must be non-negative")
        if max_entries < 1:
            raise AIDDiscoveryError("max_entries must be at least 1")
        self._ttl_s = ttl_s
        self._max_entries = max_entries
        self._timeout_s = timeout_s
        self._retry = retry
        self._transport = transport
        self._now = now or time.monotonic
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[dict[str, Any], float]] = {}
        self._flights: dict[str, threading.Event] = {}
        self._flight_results: dict[str, tuple[dict[str, Any] | None, BaseException | None]] = {}

    def get(self, issuer: str, *, force_refresh: bool = False) -> dict[str, Any]:
        normalized = normalize_issuer(issuer)
        with self._lock:
            cached = self._entries.get(normalized)
            if not force_refresh and cached is not None and cached[1] > self._now():
                return dict(cached[0])
            existing = self._flights.get(normalized)
            if existing is not None:
                is_leader = False
                event = existing
            else:
                is_leader = True
                event = threading.Event()
                self._flights[normalized] = event
                self._flight_results.pop(normalized, None)

        if not is_leader:
            event.wait()
            with self._lock:
                doc, err = self._flight_results.get(normalized, (None, None))
            if err is not None:
                raise err
            if doc is not None:
                return dict(doc)
            return self.get(normalized, force_refresh=force_refresh)

        try:
            doc, headers = _fetch_discovery_with_headers(
                normalized,
                timeout_s=self._timeout_s,
                retry=self._retry,
                transport=self._transport,
            )
            no_store, max_age_s = _parse_cache_control_max_age_s(headers)
            with self._lock:
                if self._ttl_s > 0 and not no_store:
                    effective_ttl = min(self._ttl_s, max_age_s) if max_age_s is not None else self._ttl_s
                    if effective_ttl > 0:
                        if normalized not in self._entries and len(self._entries) >= self._max_entries:
                            oldest = next(iter(self._entries))
                            self._entries.pop(oldest, None)
                        self._entries[normalized] = (doc, self._now() + effective_ttl)
                self._flight_results[normalized] = (doc, None)
            return dict(doc)
        except BaseException as exc:
            with self._lock:
                self._flight_results[normalized] = (None, exc)
            raise
        finally:
            with self._lock:
                if self._flights.get(normalized) is event:
                    self._flights.pop(normalized, None)
            event.set()

    def clear(self, issuer: str | None = None) -> None:
        with self._lock:
            if issuer is None:
                self._entries.clear()
            else:
                self._entries.pop(normalize_issuer(issuer), None)

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)
