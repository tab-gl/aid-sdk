"""DPoP (RFC 9449) proof generation for the Python SDK.

DPoP binds access and refresh tokens to a key pair the client generates, so
a stolen token cannot be replayed from another machine. The key is an EC
P-256 pair from ``cryptography``; the private key is held only in process
memory — never serialized, persisted to disk, or logged — because the
in-process public client has no OS keystore of its own. (Platform SDKs with
a Keystore/Keychain use those; a Python process embedding a long-lived key
file would be strictly weaker.) The proof is a short-lived JWT
(``typ: dpop+jwt``) sent in the ``DPoP`` header on token and refresh
requests, and a DPoP-bound token is presented with the ``DPoP``
authorization scheme instead of ``Bearer``.

DPoP is opt-in (``dpop=True`` in the client config) and off by default: the
provider must advertise DPoP support, and existing deployments keep working
without it. Proofs and keys are never logged.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .errors import AIDConfigurationError
from .pkce import base64url_encode

DPOP_TYP = "dpop+jwt"

#: DPoP proof lifetime in seconds; proofs older than this are rejected.
DPOP_PROOF_TTL_SECONDS = 60


@dataclass(frozen=True)
class DpopKeyPair:
    """An EC P-256 key pair plus its public JWK and RFC 7638 thumbprint."""

    private_key: ec.EllipticCurvePrivateKey
    public_jwk: dict[str, str]
    thumbprint: str


def _coordinate(value: int) -> str:
    return base64url_encode(value.to_bytes(32, "big"))


def jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url) of a public EC key.

    The thumbprint is the ``jkt`` value the authorization server uses to bind
    a token to this key (``cnf.jkt`` in the ID token). It is computed over
    the canonical member order the RFC requires, so every SDK agrees on it.
    """
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return base64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())


def create_dpop_key_pair() -> DpopKeyPair:
    """Generate an EC P-256 key pair for DPoP.

    The private key stays in process memory only: it is never exported,
    written to storage, or logged, so it cannot leak through session storage
    or log pipelines.
    """
    try:
        private_key = ec.generate_private_key(ec.SECP256R1())
    except Exception as exc:  # pragma: no cover - cryptography unavailable
        raise AIDConfigurationError("DPoP requires the cryptography EC backend", cause=exc) from exc
    numbers = private_key.public_key().public_numbers()
    public_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": _coordinate(numbers.x),
        "y": _coordinate(numbers.y),
    }
    return DpopKeyPair(
        private_key=private_key,
        public_jwk=public_jwk,
        thumbprint=jwk_thumbprint(public_jwk),
    )


def create_dpop_proof(
    key_pair: DpopKeyPair,
    *,
    http_method: str,
    http_url: str,
    nonce: str | None = None,
    now_seconds: int | None = None,
) -> str:
    """Build a DPoP proof JWT for one HTTP request (RFC 9449 section 4.2).

    The proof binds the method, URL, issue time and a unique ``jti`` to the
    key. It is valid for one minute and must never be reused: each request
    gets a fresh proof. The proof itself is a bearer credential for this
    request only and is never logged.
    """
    header = {"typ": DPOP_TYP, "alg": "ES256", "jwk": key_pair.public_jwk}
    payload: dict[str, object] = {
        "jti": base64url_encode(secrets.token_bytes(16)),
        "htm": http_method.upper(),
        "htu": http_url,
        "iat": now_seconds if now_seconds is not None else int(time.time()),
    }
    if nonce:
        payload["nonce"] = nonce
    signing_input = (
        f"{base64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}"
        f".{base64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    der = key_pair.private_key.sign(
        signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())
    )
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{base64url_encode(signature)}"


def is_dpop_bound_token(token_type: str | None) -> bool:
    """Whether a token response carries a DPoP-bound access token."""
    return isinstance(token_type, str) and token_type.lower() == "dpop"


def authorization_scheme(token_type: str | None) -> str:
    """Authorization scheme for a token type: ``DPoP`` when bound, else ``Bearer``."""
    return "DPoP" if is_dpop_bound_token(token_type) else "Bearer"
