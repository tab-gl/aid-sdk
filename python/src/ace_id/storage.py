"""Storage adapters for the Ace ID Python SDK."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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


def generate_storage_key() -> bytes:
    """Generate a 256-bit key for EncryptedFileStorage; keep it in a KMS/keychain."""
    return AESGCM.generate_key(bit_length=256)


class EncryptedFileStorage:
    """FileStorage with AES-256-GCM encryption at rest.

    The key is supplied by the application and is never written to the file.
    Each value has a fresh nonce and the key name as associated data, so values
    cannot be swapped between storage keys without authentication failing.
    """

    def __init__(self, path: str | os.PathLike[str], key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise AIDConfigurationError("EncryptedFileStorage requires a 32-byte AES-256 key")
        self._backing = FileStorage(path)
        self._key = key

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    @staticmethod
    def _decode(value: str) -> bytes:
        if not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("invalid base64url value")
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        # Reject non-canonical trailing bits as well as bad characters. Python's
        # decoder otherwise accepts some altered ciphertext encodings.
        if EncryptedFileStorage._encode(decoded) != value:
            raise ValueError("non-canonical base64url value")
        return decoded

    def _aad(self, key: str) -> bytes:
        return f"ace-id-storage:v1:{key}".encode("utf-8")

    def get(self, key: str) -> str | None:
        raw = self._backing.get(key)
        if raw is None:
            return None
        try:
            version, nonce_text, ciphertext_text = raw.split(".")
            if version != "v1":
                raise ValueError("unsupported encrypted value")
            nonce = self._decode(nonce_text)
            if len(nonce) != 12:
                raise ValueError("invalid nonce")
            plaintext = AESGCM(self._key).decrypt(
                nonce, self._decode(ciphertext_text), self._aad(key)
            )
            return plaintext.decode("utf-8")
        except Exception as exc:
            raise AIDStorageError(
                f"Encrypted storage value for {key!r} could not be authenticated", cause=exc
            ) from exc

    def set(self, key: str, value: str) -> None:
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, value.encode("utf-8"), self._aad(key))
        self._backing.set(key, f"v1.{self._encode(nonce)}.{self._encode(ciphertext)}")

    def remove(self, key: str) -> None:
        self._backing.remove(key)
