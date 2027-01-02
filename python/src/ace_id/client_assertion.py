"""RFC 7523 ``private_key_jwt`` client assertions."""

from __future__ import annotations

import json
import math
import secrets
import time
from typing import Any, Sequence

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .errors import AIDConfigurationError, AIDTokenError
from .jwt import DEFAULT_ALLOWED_SIGNING_ALGORITHMS, verify_compact_jws
from .pkce import base64url_encode

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASYMMETRIC_ALGORITHMS = frozenset({
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "EdDSA",
})
_HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}


def _hash(algorithm: str) -> hashes.HashAlgorithm:
    return _HASHES[algorithm[-3:]]()


def create_client_assertion(
    client_id: str,
    *,
    private_key: Any,
    algorithm: str,
    audience: str,
    key_id: str | None = None,
    lifetime_seconds: int = 300,
    now_seconds: int | None = None,
) -> str:
    if not client_id or not audience or algorithm not in ASYMMETRIC_ALGORITHMS:
        raise AIDConfigurationError("private_key_jwt requires a client ID, audience and asymmetric algorithm")
    if not isinstance(lifetime_seconds, int) or isinstance(lifetime_seconds, bool) or not 1 <= lifetime_seconds <= 600:
        raise AIDConfigurationError("client assertion lifetime must be between 1 and 600 seconds")
    now = int(time.time()) if now_seconds is None else now_seconds
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise AIDConfigurationError("client assertion issue time must be a non-negative integer")
    header: dict[str, str] = {"alg": algorithm, "typ": "JWT"}
    if key_id is not None:
        header["kid"] = key_id
    payload = {
        "iss": client_id, "sub": client_id, "aud": audience,
        "jti": base64url_encode(secrets.token_bytes(16)), "iat": now, "exp": now + lifetime_seconds,
    }
    signing_input = ".".join(
        base64url_encode(json.dumps(value, separators=(",", ":")).encode("utf-8"))
        for value in (header, payload)
    )
    try:
        if algorithm.startswith(("RS", "PS")):
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise AIDConfigurationError("RSA client assertion requires an RSA private key")
            if algorithm.startswith("RS"):
                signature = private_key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), _hash(algorithm))
            else:
                hash_algorithm = _hash(algorithm)
                signature = private_key.sign(
                    signing_input.encode("ascii"), padding.PSS(mgf=padding.MGF1(hash_algorithm), salt_length=hash_algorithm.digest_size), hash_algorithm
                )
        elif algorithm.startswith("ES"):
            if not isinstance(private_key, ec.EllipticCurvePrivateKey):
                raise AIDConfigurationError("EC client assertion requires an EC private key")
            expected_curve = {"ES256": "secp256r1", "ES384": "secp384r1", "ES512": "secp521r1"}.get(algorithm)
            if private_key.curve.name != expected_curve:
                raise AIDConfigurationError("EC client assertion key curve does not match algorithm")
            coordinate_length = {"ES256": 32, "ES384": 48, "ES512": 66}[algorithm]
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
            der = private_key.sign(signing_input.encode("ascii"), ec.ECDSA(_hash(algorithm)))
            r, s = decode_dss_signature(der)
            signature = r.to_bytes(coordinate_length, "big") + s.to_bytes(coordinate_length, "big")
        else:
            if not isinstance(private_key, ed25519.Ed25519PrivateKey):
                raise AIDConfigurationError("EdDSA client assertion requires an Ed25519 private key")
            signature = private_key.sign(signing_input.encode("ascii"))
    except AIDConfigurationError:
        raise
    except Exception as exc:
        raise AIDConfigurationError("Could not sign the private_key_jwt client assertion", cause=exc) from exc
    return f"{signing_input}.{base64url_encode(signature)}"


def validate_client_assertion(
    assertion: str,
    *,
    public_key: Any,
    client_id: str,
    audience: str,
    algorithms: Sequence[str] = tuple(DEFAULT_ALLOWED_SIGNING_ALGORITHMS),
    clock_tolerance_seconds: int = 60,
    now_seconds: float | None = None,
) -> dict[str, Any]:
    if not assertion or public_key is None or not client_id or not audience:
        raise AIDTokenError("Client assertion verification requires token, key, client ID and audience")
    if any(algorithm not in ASYMMETRIC_ALGORITHMS for algorithm in algorithms):
        raise AIDTokenError("Client assertion algorithm allowlist contains an unsupported algorithm")
    try:
        header, payload = verify_compact_jws(
            token=assertion,
            public_key=public_key,
            issuer=client_id,
            audience=audience,
            algorithms=algorithms,
            clock_tolerance_seconds=clock_tolerance_seconds,
            now=now_seconds,
            issuer_is_url=False,
        )
    except AIDTokenError:
        raise
    except Exception as exc:
        raise AIDTokenError("Client assertion verification failed", cause=exc) from exc
    if any(field in header for field in ("jwk", "jku", "x5u", "x5c", "crit")):
        raise AIDTokenError("Client assertion contains a forbidden header")
    if payload.get("sub") != client_id or not isinstance(payload.get("jti"), str) or not payload["jti"]:
        raise AIDTokenError("Client assertion is missing valid sub or jti claims")
    iat, exp = payload.get("iat"), payload.get("exp")
    if (isinstance(iat, bool) or isinstance(exp, bool) or
            not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)) or
            not math.isfinite(iat) or not math.isfinite(exp)):
        raise AIDTokenError("Client assertion is missing valid iat or exp claims")
    if not 1 <= exp - iat <= 600:
        raise AIDTokenError("Client assertion lifetime must be between 1 and 600 seconds")
    return payload


__all__ = ["CLIENT_ASSERTION_TYPE", "create_client_assertion", "validate_client_assertion"]
