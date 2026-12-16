"""Structured, redacted logging for the Ace ID Python SDK."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

AIDLogLevel = Literal["debug", "info", "warn", "error"]

_SENSITIVE_KEY = re.compile(
    r"(?:^|[_.-])(?:access_?token|refresh_?token|id_?token|token|secret|password|passwd|"
    r"authorization|auth_?code|code_?verifier|code_?challenge|assertion|assertion_?jwt|"
    r"client_?secret|nonce|cookie|set-?cookie|session_?id|private_?key|api_?key|jwt|state)"
    r"(?:$|[_.-])",
    re.IGNORECASE,
)
_JWT_SHAPED = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_EMBEDDED_JWT = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_BEARER_OR_BASIC = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_SENSITIVE_QUERY_PARAM = re.compile(
    r"([?&](?:code|state|nonce|id_token|access_token|refresh_token|client_secret|code_verifier|token|assertion)=)[^&\s#]+",
    re.IGNORECASE,
)
_MAX_DEPTH = 4
_MAX_ITEMS = 20
_MAX_STRING = 512


def sanitize_message(text: str) -> str:
    """Scrub JWTs, Bearer/Basic credentials, and sensitive query params from free-form text."""
    if _JWT_SHAPED.match(text):
        return "[redacted-token]"
    cleaned = _EMBEDDED_JWT.sub("[redacted-token]", text)
    cleaned = _BEARER_OR_BASIC.sub(r"\1 [redacted]", cleaned)
    cleaned = _SENSITIVE_QUERY_PARAM.sub(r"\1[redacted]", cleaned)
    return cleaned if len(cleaned) <= _MAX_STRING else f"{cleaned[:_MAX_STRING]}…"


@dataclass(frozen=True)
class AIDLogEntry:
    level: AIDLogLevel
    event: str
    message: str
    timestamp: int
    context: dict[str, Any] | None = None


AIDLogSink = Callable[[AIDLogEntry], None]


def redact(value: Any, depth: int = 0) -> Any:
    """Deep-copy a value with sensitive keys, JWTs, and embedded secrets redacted."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= _MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, str):
        return sanitize_message(value)
    if isinstance(value, BaseException):
        out: dict[str, Any] = {"name": type(value).__name__, "message": sanitize_message(str(value))}
        code = getattr(value, "code", None)
        if isinstance(code, str):
            out["code"] = code
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item, depth + 1) for item in value[:_MAX_ITEMS]]
    if isinstance(value, dict):
        return {
            str(k): "[redacted]" if _SENSITIVE_KEY.search(str(k)) else redact(v, depth + 1)
            for k, v in value.items()
        }
    return "[object]"


def redact_url(raw_url: str) -> str:
    try:
        parsed = urlsplit(raw_url)
        if not parsed.scheme or not parsed.netloc:
            return "[unparseable-url]"
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parsed.port}" if parsed.port else host
        if parsed.username or parsed.password:
            netloc = f"[redacted]@{netloc}"
        redacted_query = urlencode([(k, "[redacted]") for k, _ in parse_qsl(parsed.query, keep_blank_values=True)])
        redacted_fragment = "[redacted]" if parsed.fragment else ""
        return urlunsplit((parsed.scheme, netloc, parsed.path, redacted_query, redacted_fragment))
    except Exception:
        return "[unparseable-url]"


class AIDLogger:
    def __init__(self, *, debug: bool = False, sink: AIDLogSink | None = None) -> None:
        self._debug = debug
        self._sink = sink
        self.enabled = sink is not None

    def _emit(
        self, level: AIDLogLevel, event: str, message: str, context: dict[str, Any] | None = None
    ) -> None:
        if self._sink is None:
            return
        if level == "debug" and not self._debug:
            return
        entry = AIDLogEntry(
            level=level,
            event=event,
            message=message,
            timestamp=int(time.time() * 1000),
            context=redact(context) if context is not None else None,
        )
        try:
            self._sink(entry)
        except Exception:
            pass

    def debug(self, event: str, message: str, context: dict[str, Any] | None = None) -> None:
        self._emit("debug", event, message, context)

    def info(self, event: str, message: str, context: dict[str, Any] | None = None) -> None:
        self._emit("info", event, message, context)

    def warn(self, event: str, message: str, context: dict[str, Any] | None = None) -> None:
        self._emit("warn", event, message, context)

    def error(self, event: str, message: str, context: dict[str, Any] | None = None) -> None:
        self._emit("error", event, message, context)


def create_logger(*, debug: bool = False, logger: AIDLogSink | None = None) -> AIDLogger:
    sink = logger
    if sink is None and debug:
        def _console(entry: AIDLogEntry) -> None:
            if entry.context:
                print(f"[ace-id] {entry.event}: {entry.message} {entry.context}")
            else:
                print(f"[ace-id] {entry.event}: {entry.message}")
        sink = _console
    return AIDLogger(debug=debug, sink=sink)
