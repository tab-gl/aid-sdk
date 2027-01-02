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
    """Decode canonical base64url without accepting altered unused bits.

    Python's decoder otherwise accepts non-canonical final characters. That is
    unsafe for authenticated envelopes: changing only those bits can produce a
    different string with the same decoded bytes. Padding is accepted only in
    its canonical position and quantity.
    """
    if not isinstance(value, str):
        raise ValueError("base64url value must be a string")
    if "=" in value:
        if len(value) % 4 or not value.endswith("=") or "=" in value.rstrip("="):
            raise ValueError("invalid base64url padding")
        unpadded = value.rstrip("=")
        required_padding = (-len(unpadded)) % 4
        if required_padding == 0 or len(value) - len(unpadded) != required_padding:
            raise ValueError("invalid base64url padding")
    else:
        unpadded = value
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if any(char not in alphabet for char in unpadded) or len(unpadded) % 4 == 1:
        raise ValueError("invalid base64url value")
    decoded = base64.b64decode(
        unpadded + "=" * (-len(unpadded) % 4), altchars=b"-_", validate=True
    )
    if base64url_encode(decoded) != unpadded:
        raise ValueError("non-canonical base64url value")
    return decoded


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
