"""Storage adapters for the Ace ID Python SDK."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .errors import AIDConfigurationError, AIDStorageError
from .types import AIDStorage


class MemoryStorage:
    """Thread-safe in-memory storage adapter."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._data: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._data[key] = value

    def remove(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)


class PrefixedStorage:
    """Namespaces every key of an underlying AIDStorage under `<prefix>:`."""

    def __init__(self, backing: AIDStorage, prefix: str) -> None:
        if not isinstance(prefix, str) or not prefix.strip():
            raise AIDConfigurationError("PrefixedStorage requires a non-empty prefix")
        self._backing = backing
        self._prefix = prefix.rstrip(":")

    def _qualify(self, key: str) -> str:
        return f"{self._prefix}:{key}"

    def get(self, key: str) -> str | None:
        return self._backing.get(self._qualify(key))

    def set(self, key: str, value: str) -> None:
        self._backing.set(self._qualify(key), value)

    def remove(self, key: str) -> None:
        self._backing.remove(self._qualify(key))


class FileStorage:
    """Owner-only (0600) JSON file storage suitable for CLI and desktop apps."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.RLock()

    def _read_all(self) -> dict[str, str]:
        if not self._path.exists():
            return {}
        try:
            raw = self._path.read_text(encoding="utf-8")
            parsed = json.loads(raw) if raw.strip() else {}
            if not isinstance(parsed, dict):
                return {}
            return {str(k): str(v) for k, v in parsed.items() if isinstance(v, str)}
        except Exception as exc:
            raise AIDStorageError(f"Failed to read storage file {self._path}", cause=exc) from exc

    def _write_all(self, data: dict[str, str]) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(data).encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp, self._path)
            os.chmod(self._path, 0o600)
        except Exception as exc:
            raise AIDStorageError(f"Failed to write storage file {self._path}", cause=exc) from exc

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._read_all().get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            data = self._read_all()
            data[key] = value
            self._write_all(data)

    def remove(self, key: str) -> None:
        with self._lock:
            data = self._read_all()
            if key in data:
                del data[key]
                self._write_all(data)
