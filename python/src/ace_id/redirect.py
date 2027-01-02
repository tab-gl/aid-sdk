"""Issuer, redirect URI, return_to, and callback URL validation."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Sequence
from urllib.parse import SplitResult, parse_qs, parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .errors import AIDCallbackError, AIDConfigurationError, AIDDiscoveryError

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
PROHIBITED_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.internal", "instance-data"}
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_UNICODE_DOT_CONFUSABLES = re.compile(r"[\u3002\uff0e\uff61]")
_RAW_AUTHORITY_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)")
_NUMERIC_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9]\d{0,2})$")


def _extract_raw_authority_host(raw_url: str) -> str | None:
    match = _RAW_AUTHORITY_RE.match(raw_url)
    if not match:
        return None
    authority = match.group(1)
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        close = authority.find("]")
        return authority[: close + 1] if close >= 0 else authority
    if ":" in authority:
        return authority.split(":", 1)[0]
    return authority


def has_obfuscated_host_syntax(raw_url: str) -> bool:
    """Reject non-canonical IPv4 literals (octal, hex, single-int, <4-part), IPv6 zone IDs, and Unicode dots."""
    raw_host = _extract_raw_authority_host(raw_url)
    if not raw_host:
        return False
    if _UNICODE_DOT_CONFUSABLES.search(raw_host) or "%" in raw_host:
        return True
    if raw_host.startswith("["):
        return False
    stripped = raw_host.rstrip(".")
    if not stripped:
        return True
    parts = stripped.split(".")
    last = parts[-1]
    if not _NUMERIC_IPV4_PART_RE.match(last):
        return False
    if len(parts) != 4:
        return True
    return any(not _CANONICAL_OCTET_RE.match(p) or int(p) > 255 for p in parts)


def is_local_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    lower = hostname.lower().strip("[]").rstrip(".")
    if lower in LOCAL_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(lower)
        return ip.is_loopback
    except ValueError:
        return False


def is_prohibited_internal_host(hostname: str | None) -> bool:
    """Block private, link-local, CGNAT, NAT64, multicast, unspecified, and cloud metadata hosts."""
    if not hostname:
        return True
    raw = hostname.lower().strip("[]")
    if not raw or "%" in raw or _UNICODE_DOT_CONFUSABLES.search(raw):
        return True
    lower = raw.rstrip(".")
    if not lower or lower in PROHIBITED_METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(lower)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            mapped = ip.ipv4_mapped
            return (
                mapped.is_loopback
                or mapped.is_private
                or mapped.is_link_local
                or mapped.is_multicast
                or mapped.is_unspecified
                or mapped.is_reserved
                or mapped in _CGNAT_NET
            )
        if ip in _NAT64_NET:
            mapped = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            return (
                mapped.is_loopback
                or mapped.is_private
                or mapped.is_link_local
                or mapped.is_multicast
                or mapped.is_unspecified
                or mapped.is_reserved
                or mapped in _CGNAT_NET
            )
    if ip.is_loopback:
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return (
        ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def validate_resolved_host_addresses(hostname: str, addresses: Sequence[str]) -> None:
    """Validate DNS-resolved IP addresses to defeat server-side DNS-rebinding SSRF."""
    host_is_loopback = is_local_host(hostname)
    for addr in addresses:
        if is_prohibited_internal_host(addr):
            raise AIDDiscoveryError(
                f'Resolved IP address for "{hostname}" is a prohibited private, link-local, or metadata address'
            )
        if not host_is_loopback and is_local_host(addr):
            raise AIDDiscoveryError(
                f'Non-loopback host "{hostname}" resolved to a loopback address'
            )


def is_secure_url(parsed: SplitResult) -> bool:
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return bool(parsed.hostname)
    if scheme == "http":
        return is_local_host(parsed.hostname)
    return False


def url_origin(parsed: SplitResult) -> str:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    if port is not None and not default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def normalize_issuer(issuer: str) -> str:
    if not isinstance(issuer, str) or not issuer.strip():
        raise AIDDiscoveryError("Issuer must be a non-empty string")
    if CONTROL_CHARS.search(issuer):
        raise AIDDiscoveryError("Issuer URL must not contain control characters")
    if has_obfuscated_host_syntax(issuer):
        raise AIDDiscoveryError("Issuer URL contains an obfuscated, non-canonical, or prohibited host")
    try:
        parsed = urlsplit(issuer)
        _ = parsed.port
    except ValueError as exc:
        raise AIDDiscoveryError("Issuer is not a valid URL", cause=exc) from exc
    if not parsed.scheme or not parsed.netloc:
        raise AIDDiscoveryError("Issuer is not a valid URL")
    if parsed.username is not None or parsed.password is not None:
        raise AIDDiscoveryError("Issuer URL must not contain user information")
    if parsed.query or parsed.fragment:
        raise AIDDiscoveryError("Issuer URL must not contain a query string or fragment")
    if is_prohibited_internal_host(parsed.hostname):
        raise AIDDiscoveryError(
            "Issuer URL must not point to a prohibited private, link-local, or metadata host"
        )
    if not is_secure_url(parsed):
        raise AIDDiscoveryError(
            "Issuer must use HTTPS (HTTP localhost/127.0.0.1/::1 exempt for development)"
        )
    clean_path = parsed.path.rstrip("/")
    origin = url_origin(parsed)
    return f"{origin}{clean_path}" if clean_path else origin


def normalize_return_to(
    return_to: str | None,
    redirect_uri: str,
    additional_origins: Sequence[str] = (),
) -> str | None:
    if return_to is None:
        return None
    if not isinstance(return_to, str) or not return_to.strip():
        raise AIDConfigurationError("return_to must be a non-empty string")
    if CONTROL_CHARS.search(return_to):
        raise AIDConfigurationError("return_to must not contain control characters")
    callback = urlsplit(redirect_uri)
    resolved = urlsplit(urljoin(redirect_uri, return_to))
    if not resolved.scheme or not resolved.netloc:
        raise AIDConfigurationError("return_to must be an absolute URL or relative path")
    if resolved.username is not None or resolved.password is not None:
        raise AIDConfigurationError("return_to must not contain credentials")
    if not is_secure_url(resolved):
        raise AIDConfigurationError("return_to must use HTTPS")
    allowed = {url_origin(callback), *{url_origin(urlsplit(o)) for o in additional_origins}}
    if url_origin(resolved) not in allowed:
        raise AIDConfigurationError("return_to must share the registered redirect URI origin")
    return urlunsplit(resolved)


def validate_post_logout_redirect(
    target: str,
    redirect_uri: str,
    additional_origins: Sequence[str] = (),
) -> str:
    if not isinstance(target, str) or not target.strip() or CONTROL_CHARS.search(target):
        raise AIDConfigurationError(
            "sign_out redirect_to must be a valid absolute URL without control characters"
        )
    parsed = urlsplit(target)
    if not parsed.scheme or not parsed.netloc:
        raise AIDConfigurationError("sign_out redirect_to must be an absolute URL")
    if not is_secure_url(parsed):
        raise AIDConfigurationError("sign_out redirect_to must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise AIDConfigurationError("sign_out redirect_to must not contain credentials")
    callback = urlsplit(redirect_uri)
    allowed = {url_origin(callback), *{url_origin(urlsplit(o)) for o in additional_origins}}
    if url_origin(parsed) not in allowed:
        raise AIDConfigurationError(
            "sign_out redirect_to must share the registered redirect URI origin"
        )
    return urlunsplit(parsed)


@dataclass
class CallbackParams:
    code: str | None = None
    state: str | None = None
    error: str | None = None
    error_description: str | None = None
    iss: str | None = None


def assert_callback_url(
    raw_url: str,
    redirect_uri: str,
    *,
    additional_origins: Sequence[str] = (),
    strict_path: bool = True,
) -> SplitResult:
    if not isinstance(raw_url, str) or not raw_url.strip() or CONTROL_CHARS.search(raw_url):
        raise AIDCallbackError("Callback URL is not a valid URL")
    parsed = urlsplit(raw_url)
    if not parsed.scheme or not parsed.netloc:
        raise AIDCallbackError("Callback URL is not a valid URL")
    registered = urlsplit(redirect_uri)
    if not is_secure_url(parsed):
        raise AIDCallbackError(
            "Callback URL must use HTTPS (HTTP localhost is allowed for development)"
        )
    if parsed.username is not None or parsed.password is not None:
        raise AIDCallbackError("Callback URL must not contain credentials")
    allowed = {url_origin(registered), *{url_origin(urlsplit(o)) for o in additional_origins}}
    if url_origin(parsed) not in allowed:
        raise AIDCallbackError("Callback URL origin does not match the registered redirect URI")
    if strict_path:
        expected_path = registered.path.rstrip("/") or "/"
        actual_path = parsed.path.rstrip("/") or "/"
        if expected_path != actual_path:
            raise AIDCallbackError("Callback URL path does not match the registered redirect URI")
    query = parse_qs(parsed.query, keep_blank_values=True)
    if "redirect_uri" in query:
        raise AIDCallbackError("Callback URL must not contain a redirect_uri parameter")
    for param in ("code", "state", "error", "error_description", "iss"):
        if len(query.get(param, [])) > 1:
            raise AIDCallbackError(f'Callback URL contains duplicate "{param}" parameters')
    return parsed


def callback_url_from_form_post(body: str | dict[str, str], redirect_uri: str) -> str:
    """Convert a form_post response to a callback URL with strict pollution checks."""
    if isinstance(body, str):
        if len(body.encode("utf-8")) > 16 * 1024:
            raise AIDCallbackError("form_post callback body exceeds the accepted size limit")
        pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=False)
    elif isinstance(body, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in body.items()):
        pairs = list(body.items())
    else:
        raise AIDCallbackError("form_post callback body must be form-encoded data")
    if len(pairs) > 100 or len(urlencode(pairs).encode("utf-8")) > 16 * 1024:
        raise AIDCallbackError("form_post callback body exceeds the accepted size or field limit")
    names = [key for key, _ in pairs]
    if len(names) != len(set(names)):
        raise AIDCallbackError("form_post callback body contains duplicate parameters")
    if any(key.lower() == "redirect_uri" for key in names):
        raise AIDCallbackError("form_post must not contain a redirect_uri parameter")
    registered = urlsplit(redirect_uri)
    existing = {key for key, _ in parse_qsl(registered.query, keep_blank_values=True)}
    if existing.intersection(names):
        raise AIDCallbackError("form_post parameter collides with the redirect URI")
    query = urlencode([*parse_qsl(registered.query, keep_blank_values=True), *pairs])
    return urlunsplit((registered.scheme, registered.netloc, registered.path, query, ""))


def parse_callback(url: str) -> CallbackParams:
    parsed = urlsplit(url)
    if not parsed.scheme or not parsed.netloc:
        raise AIDCallbackError("Callback URL is not a valid URL")
    query = parse_qs(parsed.query, keep_blank_values=True)

    def first(key: str) -> str | None:
        vals = query.get(key)
        return vals[0] if vals else None

    return CallbackParams(
        code=first("code"),
        state=first("state"),
        error=first("error"),
        error_description=first("error_description"),
        iss=first("iss"),
    )
