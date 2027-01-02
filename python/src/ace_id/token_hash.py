"""OIDC `at_hash` and `c_hash` verification."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from .errors import AIDTokenError
from .pkce import base64url_encode

_HASH_BY_ALGORITHM = {
    "RS256": "sha256", "PS256": "sha256", "ES256": "sha256",
    "RS384": "sha384", "PS384": "sha384", "ES384": "sha384",
    "RS512": "sha512", "PS512": "sha512", "ES512": "sha512",
    "EdDSA": "sha512",
}


def _token_hash(value: str, algorithm: str) -> str:
    name = _HASH_BY_ALGORITHM.get(algorithm)
    if name is None:
        raise AIDTokenError(f"Unsupported ID token signing algorithm for token hash verification: {algorithm}")
    digest = hashlib.new(name, value.encode("utf-8")).digest()
    return base64url_encode(digest[: len(digest) // 2])


def _expected_length(algorithm: str) -> int:
    name = _HASH_BY_ALGORITHM.get(algorithm)
    if name == "sha256":
        return 22
    if name == "sha384":
        return 32
    if name == "sha512":
        return 43
    raise AIDTokenError(f"Unsupported ID token signing algorithm for token hash verification: {algorithm}")


def _verify_one(
    claim: str,
    claim_value: Any,
    value: str | None,
    algorithm: str,
    required: bool,
) -> None:
    if claim_value is None:
        if required and value is not None:
            raise AIDTokenError(f'ID token is missing the required "{claim}" claim')
        return
    if not isinstance(claim_value, str) or len(claim_value) != _expected_length(algorithm):
        raise AIDTokenError(f'ID token "{claim}" claim has an invalid encoding or length')
    try:
        # Decode as a shape check as well as a length check.
        from .pkce import base64url_decode
        base64url_decode(claim_value)
    except Exception as exc:
        raise AIDTokenError(f'ID token "{claim}" claim has an invalid encoding') from exc
    if value is None:
        return
    expected = _token_hash(value, algorithm)
    if not hmac.compare_digest(claim_value, expected):
        target = "access token" if claim == "at_hash" else "authorization code"
        raise AIDTokenError(f'ID token "{claim}" does not match the {target}')


def validate_token_hashes(
    payload: dict[str, Any],
    header: dict[str, Any],
    *,
    access_token: str | None = None,
    authorization_code: str | None = None,
    require_token_hashes: bool = False,
) -> None:
    """Verify hashes using the ID token's JWS algorithm and left-half digest."""
    algorithm = header.get("alg")
    if not isinstance(algorithm, str):
        raise AIDTokenError("Verified ID token is missing its signing algorithm")
    _verify_one("at_hash", payload.get("at_hash"), access_token, algorithm, require_token_hashes)
    _verify_one("c_hash", payload.get("c_hash"), authorization_code, algorithm, require_token_hashes)


__all__ = ["validate_token_hashes"]
