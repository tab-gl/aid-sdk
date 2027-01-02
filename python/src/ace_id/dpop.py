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
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AIDConfigurationError, AIDStorageError, AIDTokenError
from .pkce import base64url_encode, base64url_decode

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


class DpopKeyPersistence(Protocol):
    """Secure persistence boundary for a DPoP private key."""

    def load(self, key: str) -> DpopKeyPair | None: ...
    def save(self, key: str, key_pair: DpopKeyPair) -> None: ...


class EncryptedDpopKeyPersistence:
    """Persist a DPoP key only as authenticated, encrypted PKCS#8 data.

    The caller supplies the 256-bit sealing key (for example from a keychain or
    KMS). Private key bytes are never written to ordinary storage or logs.
    """

    def __init__(self, backing: Any, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise AIDConfigurationError("DPoP key persistence requires a 32-byte AES-256 key")
        self._backing = backing
        self._key = key

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64url_encode(value)

    @staticmethod
    def _decode(value: str) -> bytes:
        return base64url_decode(value)

    def _aad(self, key: str) -> bytes:
        return f"ace-id-dpop:v1:{key}".encode("utf-8")

    def save(self, key: str, key_pair: DpopKeyPair) -> None:
        if not isinstance(key_pair.private_key, ec.EllipticCurvePrivateKey) or key_pair.private_key.curve.name != "secp256r1":
            raise AIDConfigurationError("Only P-256 DPoP private keys can be persisted")
        payload = json.dumps({
            "privateKey": self._encode(key_pair.private_key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )),
            "publicJwk": key_pair.public_jwk,
            "thumbprint": key_pair.thumbprint,
        }, separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, self._aad(key))
        self._backing.set(f"dpop:{key}", f"v1.{self._encode(nonce)}.{self._encode(ciphertext)}")

    def load(self, key: str) -> DpopKeyPair | None:
        raw = self._backing.get(f"dpop:{key}")
        if raw is None:
            return None
        try:
            version, nonce_text, ciphertext_text = raw.split(".")
            if version != "v1":
                raise ValueError("unsupported DPoP key version")
            payload = json.loads(AESGCM(self._key).decrypt(
                self._decode(nonce_text), self._decode(ciphertext_text), self._aad(key)
            ).decode("utf-8"))
            private_key = serialization.load_der_private_key(
                self._decode(payload["privateKey"]), password=None
            )
            if not isinstance(private_key, ec.EllipticCurvePrivateKey) or private_key.curve.name != "secp256r1":
                raise ValueError("invalid persisted DPoP key")
            numbers = private_key.public_key().public_numbers()
            public_jwk = {"kty": "EC", "crv": "P-256", "x": _coordinate(numbers.x), "y": _coordinate(numbers.y)}
            thumbprint = jwk_thumbprint(public_jwk)
            if public_jwk != payload["publicJwk"] or thumbprint != payload["thumbprint"]:
                raise ValueError("persisted DPoP key metadata does not match")
            return DpopKeyPair(private_key=private_key, public_jwk=public_jwk, thumbprint=thumbprint)
        except Exception as exc:
            raise AIDStorageError(f"Persisted DPoP key {key!r} could not be authenticated", cause=exc) from exc


class DpopNonceCache:
    """Thread-safe nonce cache keyed by issuer origin."""

    def __init__(self) -> None:
        self._values: dict[str, str] = {}
        self._lock = threading.RLock()

    @staticmethod
    def key(url: str) -> str:
        try:
            parsed = urlsplit(url)
            return f"{parsed.scheme}://{parsed.hostname or ''}" + (f":{parsed.port}" if parsed.port else "")
        except Exception:
            return url

    def get(self, url: str) -> str | None:
        with self._lock:
            return self._values.get(self.key(url))

    def set(self, url: str, nonce: str) -> None:
        with self._lock:
            self._values[self.key(url)] = nonce

    def clear(self, url: str) -> None:
        with self._lock:
            self._values.pop(self.key(url), None)


class DpopNonceTransport:
    """HTTP transport wrapper implementing RFC 9449 nonce recovery once."""

    def __init__(
        self,
        transport: Callable[..., Any] | None,
        key_pair_provider: Callable[[], DpopKeyPair],
        cache: DpopNonceCache,
    ) -> None:
        self._transport = transport
        self._key_pair_provider = key_pair_provider
        self._cache = cache

    @staticmethod
    def _header(headers: dict[str, str], name: str) -> str | None:
        lower = name.lower()
        for key, value in headers.items():
            if key.lower() == lower:
                return value
        return None

    def __call__(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None,
        timeout_s: float, max_bytes: int,
    ) -> Any:
        send = self._transport
        if send is None:
            from .http import default_http_transport
            send = default_http_transport
        response = send(method, url, headers, body, timeout_s, max_bytes)
        response_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
        nonce = response_headers.get("dpop-nonce")
        has_proof = self._header(headers, "DPoP") is not None
        if nonce and len(nonce) <= 2048 and not any(ord(ch) < 32 or ord(ch) == 127 for ch in nonce):
            self._cache.set(url, nonce)
        if not has_proof or not nonce:
            return response
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except Exception:
            return response
        error = payload.get("error") if isinstance(payload, dict) else None
        if response.status < 400 or error not in ("invalid_dpop_proof", "use_dpop_nonce"):
            return response
        retry_headers = dict(headers)
        retry_headers["DPoP"] = create_dpop_proof(
            self._key_pair_provider(), http_method=method, http_url=url, nonce=nonce
        )
        retry = send(method, url, retry_headers, body, timeout_s, max_bytes)
        # A second nonce failure is terminal for this request. Clear the cached
        # value so a later request starts cleanly instead of looping.
        retry_headers_lower = {str(k).lower(): str(v) for k, v in retry.headers.items()}
        try:
            retry_payload = json.loads(retry.body.decode("utf-8"))
        except Exception:
            retry_payload = {}
        if (retry.status >= 400 and isinstance(retry_payload, dict) and
                retry_payload.get("error") in ("invalid_dpop_proof", "use_dpop_nonce")):
            self._cache.clear(url)
        return retry


def is_dpop_bound_token(token_type: str | None) -> bool:
    """Whether a token response carries a DPoP-bound access token."""
    return isinstance(token_type, str) and token_type.lower() == "dpop"


def authorization_scheme(token_type: str | None) -> str:
    """Authorization scheme for a token type: ``DPoP`` when bound, else ``Bearer``."""
    return "DPoP" if is_dpop_bound_token(token_type) else "Bearer"
