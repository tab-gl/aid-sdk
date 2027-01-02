from __future__ import annotations

import pytest

from ace_id import EncryptedFileStorage, generate_storage_key
from ace_id.errors import AIDStorageError


def test_encrypted_file_storage_round_trip_and_tamper_detection(tmp_path) -> None:
    path = tmp_path / "session.json"
    storage = EncryptedFileStorage(path, generate_storage_key())
    storage.set("session", "plaintext-secret")
    assert "plaintext-secret" not in path.read_text()
    assert storage.get("session") == "plaintext-secret"

    raw = storage._backing.get("session")
    assert raw is not None
    storage._backing.set("session", raw[:-1] + ("A" if raw[-1] != "A" else "B"))
    with pytest.raises(AIDStorageError):
        storage.get("session")
