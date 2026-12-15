"""Bounded HTTP helpers with safe retry/backoff for idempotent requests."""

from __future__ import annotations

import email.utils
import http.client
import json
import math
import random
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from .redirect import has_obfuscated_host_syntax, validate_resolved_host_addresses

DEFAULT_REQUEST_TIMEOUT_S = 10.0
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
MAX_TOKEN_RESPONSE_BYTES = 1024 * 1024
_DELTA_SECONDS_RE = re.compile(r"^\d+(?:\.\d+)?$")


class ResponseSizeError(Exception):
    def __init__(self, max_bytes: int) -> None:
        super().__init__(f"Response body exceeds the {max_bytes}-byte limit")
        self.max_bytes = max_bytes


class RedirectNotAllowedError(Exception):
    """Raised when an OIDC back-channel endpoint attempts an HTTP 3xx redirect."""

    def __init__(self, status: int) -> None:
        super().__init__(
            f"Unexpected HTTP redirect ({status}) from OIDC endpoint; redirects are disabled for SSRF protection"
        )
        self.status = status


@dataclass(frozen=True)
class RetryPolicy:
    max_retries: int = 2
    base_delay_s: float = 0.2
    max_delay_s: float = 2.0
    jitter: bool = True


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json_object(self) -> dict[str, Any]:
        raw = self.text().strip()
        if not raw:
            return {}
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise TypeError("Response body must be a JSON object")
        return value


HttpTransport = Callable[[str, str, dict[str, str], bytes | None, float, int], HttpResponse]


def is_retryable_status(status: int) -> bool:
    return status in (408, 425, 429) or (500 <= status <= 599 and status not in (501, 505))


def parse_retry_after_ms(raw: str | None, *, now_ms: float | None = None) -> int | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    if _DELTA_SECONDS_RE.match(trimmed):
        try:
            secs = float(trimmed)
        except ValueError:
            return None
        if math.isfinite(secs) and secs >= 0:
            return round(secs * 1000)
        return None
    try:
        dt = email.utils.parsedate_to_datetime(trimmed)
        current_ms = (time.time() * 1000.0) if now_ms is None else now_ms
        delta = round(dt.timestamp() * 1000.0 - current_ms)
        return delta if delta > 0 else 0
    except Exception:
        return None


def retry_after_seconds(headers: dict[str, str]) -> float | None:
    lower = {k.lower(): v for k, v in headers.items()}
    ms = parse_retry_after_ms(lower.get("retry-after"))
    return (ms / 1000.0) if ms is not None else None


def _read_bounded_stream(stream: Any, max_bytes: int, content_length: str | None) -> bytes:
    if content_length is not None:
        try:
            declared = int(content_length)
            if declared > max_bytes:
                raise ResponseSizeError(max_bytes)
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(16384, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseSizeError(max_bytes)
        chunks.append(chunk)
    return b"".join(chunks)


def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[int, str]:
    """Resolve `hostname` and verify every returned IP against SSRF / DNS-rebinding rules."""
    lookup = resolver or socket.getaddrinfo
    infos = lookup(hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f'Failed to resolve host "{hostname}"')
    addresses = [str(info[4][0]) for info in infos]
    validate_resolved_host_addresses(hostname, addresses)
    return int(infos[0][0]), addresses[0]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise RedirectNotAllowedError(int(code))


def _make_pinned_opener(pinned_ip: str, sni_host: str) -> urllib.request.OpenerDirector:
    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection((pinned_ip, self.port), self.timeout, self.source_address)

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection((pinned_ip, self.port), self.timeout, self.source_address)
            self.sock = self._context.wrap_socket(raw, server_hostname=sni_host)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_PinnedHTTPConnection, req)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def __init__(self) -> None:
            super().__init__(context=ssl.create_default_context())

        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_PinnedHTTPSConnection, req, context=self._context)

    return urllib.request.build_opener(_PinnedHTTPHandler(), _PinnedHTTPSHandler(), _NoRedirectHandler())


def default_http_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: float,
    max_bytes: int,
) -> HttpResponse:
    if has_obfuscated_host_syntax(url):
        raise ValueError("Request URL contains an obfuscated, non-canonical, or prohibited host")
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Request URL is missing a hostname")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    _, pinned_ip = resolve_and_validate_host(hostname, port)
    opener = _make_pinned_opener(pinned_ip, hostname)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(resp.status)
            if 300 <= status <= 399:
                raise RedirectNotAllowedError(status)
            resp_headers = dict(resp.headers.items())
            data = _read_bounded_stream(resp, max_bytes, resp.headers.get("Content-Length"))
            return HttpResponse(status=status, headers=resp_headers, body=data)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        if 300 <= status <= 399:
            raise RedirectNotAllowedError(status) from exc
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        data = _read_bounded_stream(
            exc, max_bytes, exc.headers.get("Content-Length") if exc.headers else None
        )
        return HttpResponse(status=status, headers=resp_headers, body=data)


def _backoff(attempt: int, policy: RetryPolicy) -> float:
    exp = min(policy.base_delay_s * (2**attempt), policy.max_delay_s)
    if not policy.jitter:
        return exp
    return exp * (0.5 + random.random() * 0.5)


def request_with_retry(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    retry: RetryPolicy | None = None,
    transport: HttpTransport | None = None,
) -> HttpResponse:
    """Execute an HTTP request with bounded body reads and optional retries."""
    policy = retry if retry is not None else RetryPolicy(max_retries=0)
    send = transport or default_http_transport
    req_headers = {"Cache-Control": "no-store", **(headers or {})}
    last_exc: BaseException | None = None

    for attempt in range(policy.max_retries + 1):
        try:
            resp = send(method, url, req_headers, body, timeout_s, max_bytes)
            if 300 <= resp.status <= 399:
                raise RedirectNotAllowedError(resp.status)
            if not is_retryable_status(resp.status) or attempt == policy.max_retries:
                return resp
            hinted = retry_after_seconds(resp.headers)
            delay = min(hinted, policy.max_delay_s) if hinted is not None else _backoff(attempt, policy)
            if delay > 0:
                time.sleep(delay)
        except (ResponseSizeError, RedirectNotAllowedError):
            raise
        except Exception as exc:
            last_exc = exc
            if attempt == policy.max_retries:
                raise
            delay = _backoff(attempt, policy)
            if delay > 0:
                time.sleep(delay)

    assert last_exc is not None
    raise last_exc
