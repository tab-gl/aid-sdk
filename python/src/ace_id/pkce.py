"""RFC 7636 PKCE S256 and CSPRNG helpers."""

from __future__ import annotations

import base64
import hashlib
import secrets

VERIFIER_MIN = 43
VERIFIER_MAX = 128


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def random_string(byte_length: int = 32) -> str:
    if byte_length < 16:
        raise ValueError("byte_length must be >= 16")
    return base64url_encode(secrets.token_bytes(byte_length))


def create_code_verifier(byte_length: int = 32) -> str:
    """Generate an RFC 7636 §4.1 code_verifier (43..128 base64url characters)."""
    if byte_length < 32 or byte_length > 96:
        raise ValueError("byte_length must be between 32 and 96 bytes")
    verifier = base64url_encode(secrets.token_bytes(byte_length))
    if not (VERIFIER_MIN <= len(verifier) <= VERIFIER_MAX):
        raise RuntimeError("Generated code_verifier length is outside RFC 7636 bounds")
    return verifier


def create_code_challenge(verifier: str) -> str:
    """Compute RFC 7636 §4.2 S256 code_challenge. No plain fallback exists."""
    if not isinstance(verifier, str) or not (VERIFIER_MIN <= len(verifier) <= VERIFIER_MAX):
        raise ValueError("code_verifier must be between 43 and 128 characters")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64url_encode(digest)
