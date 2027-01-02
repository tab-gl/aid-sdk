"""Cryptographic OIDC ID-token verification against remote JWKS."""

from __future__ import annotations

import hmac
import json
import math
import re
import threading
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .errors import AIDTokenError
from .http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT_S,
    HttpTransport,
    RetryPolicy,
    request_with_retry,
)
from .pkce import base64url_decode
from .redirect import has_obfuscated_host_syntax, is_prohibited_internal_host, normalize_issuer
from .token_hash import validate_token_hashes

DEFAULT_ALLOWED_SIGNING_ALGORITHMS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)

_ASYMMETRIC_ALG = re.compile(r"^(?:(?:RS|PS|ES)\d{3}|EdDSA)$")
DEFAULT_JWKS_COOLDOWN_S = 5.0
MAX_CACHED_JWKS = 16


def resolve_signing_algorithms(
    advertised: Any,
    allowed: Sequence[str] = DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
) -> list[str]:
    """Intersect provider-advertised algorithms with the asymmetric allowlist."""
    allowlist = [alg for alg in allowed if isinstance(alg, str) and _ASYMMETRIC_ALG.match(alg)]
    if not allowlist:
        raise AIDTokenError(
            "No acceptable ID token signing algorithm is configured; only asymmetric algorithms are supported"
        )
    if not isinstance(advertised, list) or not advertised:
        return allowlist
    intersection = [alg for alg in advertised if isinstance(alg, str) and alg in allowlist]
    if not intersection:
        raise AIDTokenError(
            "The identity provider does not advertise an ID token signing algorithm this SDK accepts"
        )
    return intersection


class JwksCache:
    """Thread-safe, URI-keyed JWKS cache with rotation cooldown."""

    def __init__(
        self,
        *,
        cooldown_s: float = DEFAULT_JWKS_COOLDOWN_S,
        timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
        transport: HttpTransport | None = None,
    ) -> None:
        self._cooldown_s = cooldown_s
        self._timeout_s = timeout_s
        self._transport = transport
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[list[dict[str, Any]], float]] = {}

    def get_keys(self, jwks_uri: str, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        if has_obfuscated_host_syntax(jwks_uri):
            raise AIDTokenError("JWKS URI contains an obfuscated, non-canonical, or prohibited host")
        parsed = urlsplit(jwks_uri)
        if not parsed.scheme or not parsed.netloc:
            raise AIDTokenError("JWKS URI is not a valid URL")
        if is_prohibited_internal_host(parsed.hostname):
            raise AIDTokenError(
                "JWKS URI must not point to a prohibited private, link-local, or metadata host"
            )
        if parsed.username is not None or parsed.password is not None or "#" in jwks_uri or parsed.fragment:
            raise AIDTokenError("JWKS URI must not contain user information or a fragment")

        now = time.monotonic()
        with self._lock:
            cached = self._entries.get(jwks_uri)
            if cached is not None:
                keys, fetched_at = cached
                if not force_refresh or (now - fetched_at) < self._cooldown_s:
                    return list(keys)

        try:
            resp = request_with_retry(
                "GET",
                jwks_uri,
                headers={"Accept": "application/json"},
                timeout_s=self._timeout_s,
                max_bytes=DEFAULT_MAX_RESPONSE_BYTES,
                retry=RetryPolicy(max_retries=1),
                transport=self._transport,
            )
        except Exception as exc:
            raise AIDTokenError(
                f"Failed to fetch JWKS from {jwks_uri}", cause=exc, retryable=True
            ) from exc

        if not (200 <= resp.status < 300):
            raise AIDTokenError(
                f"JWKS request failed: HTTP {resp.status}",
                retryable=resp.status >= 500 or resp.status == 429,
            )
        try:
            payload = json.loads(resp.text())
        except Exception as exc:
            raise AIDTokenError("JWKS response is not valid JSON", cause=exc) from exc

        keys_raw = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(keys_raw, list):
            raise AIDTokenError('JWKS response is missing a "keys" array')
        keys = [k for k in keys_raw if isinstance(k, dict)]

        with self._lock:
            if jwks_uri not in self._entries and len(self._entries) >= MAX_CACHED_JWKS:
                oldest_key = next(iter(self._entries))
                self._entries.pop(oldest_key, None)
            self._entries[jwks_uri] = (keys, time.monotonic())
        return list(keys)

    def clear(self, jwks_uri: str | None = None) -> None:
        with self._lock:
            if jwks_uri is None:
                self._entries.clear()
            else:
                self._entries.pop(jwks_uri, None)

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)


_default_jwks_cache = JwksCache()


def clear_jwks_cache(jwks_uri: str | None = None) -> None:
    _default_jwks_cache.clear(jwks_uri)


def _int_from_b64u(value: str) -> int:
    raw = base64url_decode(value)
    return int.from_bytes(raw, "big")


def _load_public_key(jwk: dict[str, Any]) -> Any:
    kty = jwk.get("kty")
    if kty == "RSA":
        n = _int_from_b64u(str(jwk["n"]))
        e = _int_from_b64u(str(jwk["e"]))
        return rsa.RSAPublicNumbers(e=e, n=n).public_key()
    if kty == "EC":
        crv = jwk.get("crv")
        curve_map = {
            "P-256": ec.SECP256R1(),
            "P-384": ec.SECP384R1(),
            "P-521": ec.SECP521R1(),
        }
        if crv not in curve_map:
            raise AIDTokenError(f"Unsupported EC curve: {crv}")
        x = _int_from_b64u(str(jwk["x"]))
        y = _int_from_b64u(str(jwk["y"]))
        return ec.EllipticCurvePublicNumbers(x=x, y=y, curve=curve_map[crv]).public_key()
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        x_bytes = base64url_decode(str(jwk["x"]))
        return ed25519.Ed25519PublicKey.from_public_bytes(x_bytes)
    raise AIDTokenError(f"Unsupported JWK key type: {kty}")


def _verify_signature_with_key(key: Any, alg: str, signing_input: bytes, signature: bytes) -> None:
    if alg in ("RS256", "RS384", "RS512"):
        if not isinstance(key, rsa.RSAPublicKey):
            raise InvalidSignature("Expected RSA key")
        hash_alg = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(), "RS512": hashes.SHA512()}[alg]
        key.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
        return
    if alg in ("PS256", "PS384", "PS512"):
        if not isinstance(key, rsa.RSAPublicKey):
            raise InvalidSignature("Expected RSA key")
        hash_alg = {"PS256": hashes.SHA256(), "PS384": hashes.SHA384(), "PS512": hashes.SHA512()}[alg]
        key.verify(
            signature,
            signing_input,
            padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size),
            hash_alg,
        )
        return
    if alg in ("ES256", "ES384", "ES512"):
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise InvalidSignature("Expected EC key")
        spec = {
            "ES256": (hashes.SHA256(), 32, "secp256r1"),
            "ES384": (hashes.SHA384(), 48, "secp384r1"),
            "ES512": (hashes.SHA512(), 66, "secp521r1"),
        }[alg]
        hash_alg, coord_len, expected_curve = spec
        if key.curve.name != expected_curve:
            raise InvalidSignature("EC key curve does not match JWS alg")
        if len(signature) != 2 * coord_len:
            raise InvalidSignature("Invalid ECDSA signature length")
        r = int.from_bytes(signature[:coord_len], "big")
        s = int.from_bytes(signature[coord_len:], "big")
        der_sig = encode_dss_signature(r, s)
        key.verify(der_sig, signing_input, ec.ECDSA(hash_alg))
        return
    if alg == "EdDSA":
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise InvalidSignature("Expected Ed25519 key")
        key.verify(signature, signing_input)
        return
    raise AIDTokenError(f"Unsupported signing algorithm: {alg}")


def _verify_signature(jwk: dict[str, Any], alg: str, signing_input: bytes, signature: bytes) -> None:
    _verify_signature_with_key(_load_public_key(jwk), alg, signing_input, signature)


def _candidate_keys(keys: list[dict[str, Any]], kid: str | None, alg: str) -> list[dict[str, Any]]:
    expected_kty = "RSA" if alg.startswith(("RS", "PS")) else "EC" if alg.startswith("ES") else "OKP"
    matched: list[dict[str, Any]] = []
    for k in keys:
        if k.get("kty") != expected_kty:
            continue
        if k.get("use") not in (None, "sig"):
            continue
        if k.get("alg") is not None and k.get("alg") != alg:
            continue
        if kid is not None and k.get("kid") != kid:
            continue
        matched.append(k)
    return matched


def verify_compact_jws(
    *,
    token: str,
    jwks_uri: str | None = None,
    jwks_cache: JwksCache | None = None,
    public_key: Any | None = None,
    issuer: str | None = None,
    audience: str | None = None,
    algorithms: Sequence[str] = DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
    clock_tolerance_seconds: int = 60,
    now: float | None = None,
    issuer_is_url: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify a compact JWS without imposing ID-token-specific claims.

    This is the shared primitive for client assertions and back-channel logout
    tokens, whose required claim sets differ from an ID token.
    """
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 1024 * 1024:
        raise AIDTokenError("Token is not a valid compact JWS")
    header_b64, payload_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(base64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(base64url_decode(payload_b64).decode("utf-8"))
        signature = base64url_decode(sig_b64)
    except Exception as exc:
        raise AIDTokenError("Token header or payload could not be decoded", cause=exc) from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise AIDTokenError("Token header and payload must be JSON objects")
    for forbidden in ("jwk", "jku", "x5u", "x5c", "crit"):
        if forbidden in header:
            raise AIDTokenError(f'Token header contains unsupported "{forbidden}" parameter')
    alg = header.get("alg")
    allowed = resolve_signing_algorithms(None, algorithms)
    if not isinstance(alg, str) or alg not in allowed:
        raise AIDTokenError(f"Token signing algorithm {alg!r} is not allowed")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None

    if public_key is not None:
        try:
            _verify_signature_with_key(public_key, alg, signing_input, signature)
        except Exception as exc:
            raise AIDTokenError("Token signature verification failed", cause=exc) from exc
    else:
        if not jwks_uri:
            raise AIDTokenError("A JWKS URI or public key is required")
        cache = jwks_cache or _default_jwks_cache

        def try_verify(keys: list[dict[str, Any]]) -> bool:
            for jwk in _candidate_keys(keys, kid, alg):
                try:
                    _verify_signature(jwk, alg, signing_input, signature)
                    return True
                except (InvalidSignature, KeyError, ValueError, TypeError):
                    continue
            return False

        keys = cache.get_keys(jwks_uri, force_refresh=False)
        verified = try_verify(keys)
        if not verified:
            verified = try_verify(cache.get_keys(jwks_uri, force_refresh=True))
        if not verified:
            raise AIDTokenError("Token signature verification failed")

    current = now if now is not None else time.time()
    tolerance = clock_tolerance_seconds
    if issuer is not None:
        token_issuer = payload.get("iss")
        if not isinstance(token_issuer, str):
            raise AIDTokenError("Token issuer does not match the configured issuer")
        if issuer_is_url:
            matches = normalize_issuer(token_issuer) == normalize_issuer(issuer)
        else:
            # RFC 7523 client assertions use an OAuth client identifier here,
            # not necessarily an issuer URL. Logout tokens retain URL
            # normalization through the default above.
            matches = token_issuer == issuer
        if not matches:
            raise AIDTokenError("Token issuer does not match the configured issuer")
    if audience is not None:
        aud = payload.get("aud")
        aud_list = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if not all(isinstance(item, str) for item in aud_list) or audience not in aud_list:
            raise AIDTokenError("Token audience does not include this client")
    for field in ("iat", "exp", "nbf"):
        value = payload.get(field)
        if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value)):
            raise AIDTokenError(f'Token "{field}" claim must be a valid numeric date')
    if payload.get("exp") is not None and current > payload["exp"] + tolerance:
        raise AIDTokenError("Token has expired")
    if payload.get("nbf") is not None and payload["nbf"] > current + tolerance:
        raise AIDTokenError("Token is not yet valid")
    if payload.get("iat") is not None and payload["iat"] > current + tolerance:
        raise AIDTokenError("Token was issued in the future")
    return header, payload


def verify_id_token(
    *,
    id_token: str,
    jwks_uri: str,
    issuer: str,
    audience: str,
    nonce: str | None = None,
    nonce_required: bool = True,
    clock_tolerance_seconds: int = 60,
    max_age_seconds: int | None = None,
    algorithms: Sequence[str] = DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
    jwks_cache: JwksCache | None = None,
    now: float | None = None,
    access_token: str | None = None,
    authorization_code: str | None = None,
    require_token_hashes: bool = False,
) -> dict[str, Any]:
    """Cryptographically verify an OIDC ID token and validate all standard claims."""
    if not isinstance(id_token, str) or id_token.count(".") != 2:
        raise AIDTokenError("ID token is not a valid compact JWS")
    header_b64, payload_b64, sig_b64 = id_token.split(".")
    try:
        header = json.loads(base64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(base64url_decode(payload_b64).decode("utf-8"))
        signature = base64url_decode(sig_b64)
    except Exception as exc:
        raise AIDTokenError("ID token header or payload could not be decoded", cause=exc) from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise AIDTokenError("ID token header and payload must be JSON objects")

    for forbidden in ("jwk", "jku", "x5u", "x5c", "crit"):
        if forbidden in header:
            raise AIDTokenError(f'ID token header contains unsupported "{forbidden}" parameter')

    alg = header.get("alg")
    allowed = resolve_signing_algorithms(None, algorithms)
    if not isinstance(alg, str) or alg not in allowed:
        raise AIDTokenError(f"ID token signing algorithm {alg!r} is not allowed")

    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    cache = jwks_cache or _default_jwks_cache

    def try_verify(keys: list[dict[str, Any]]) -> bool:
        for jwk in _candidate_keys(keys, kid, alg):
            try:
                _verify_signature(jwk, alg, signing_input, signature)
                return True
            except (InvalidSignature, KeyError, ValueError, TypeError):
                continue
        return False

    keys = cache.get_keys(jwks_uri, force_refresh=False)
    verified = try_verify(keys)
    if not verified:
        refreshed_keys = cache.get_keys(jwks_uri, force_refresh=True)
        verified = try_verify(refreshed_keys)
    if not verified:
        raise AIDTokenError("ID token signature verification failed")

    validate_token_hashes(
        payload,
        header,
        access_token=access_token,
        authorization_code=authorization_code,
        require_token_hashes=require_token_hashes,
    )
    validate_verified_id_token_claims(
        payload,
        issuer=issuer,
        audience=audience,
        nonce=nonce,
        nonce_required=nonce_required,
        clock_tolerance_seconds=clock_tolerance_seconds,
        max_age_seconds=max_age_seconds,
        now=now,
    )
    return payload


def validate_verified_id_token_claims(
    payload: dict[str, Any],
    *,
    issuer: str,
    audience: str,
    nonce: str | None = None,
    nonce_required: bool = True,
    clock_tolerance_seconds: int = 60,
    max_age_seconds: int | None = None,
    now: float | None = None,
) -> None:
    current = now if now is not None else time.time()
    tol = clock_tolerance_seconds

    tok_iss = payload.get("iss")
    if not isinstance(tok_iss, str) or normalize_issuer(tok_iss) != normalize_issuer(issuer):
        raise AIDTokenError("ID token issuer does not match the configured issuer")

    aud = payload.get("aud")
    if isinstance(aud, str):
        aud_list = [aud]
    elif isinstance(aud, list) and all(isinstance(a, str) for a in aud):
        aud_list = aud
    else:
        raise AIDTokenError('ID token is missing a valid "aud" claim')
    if audience not in aud_list:
        raise AIDTokenError("ID token audience does not include this client")

    azp = payload.get("azp")
    if azp is not None and azp != audience:
        raise AIDTokenError("ID token authorized party does not match this client")
    if len(aud_list) > 1 and azp != audience:
        raise AIDTokenError(
            "ID token with multiple audiences must identify this client as authorized party"
        )

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise AIDTokenError('ID token is missing "sub" claim')

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) or not math.isfinite(float(exp)):
        raise AIDTokenError('ID token is missing "exp" claim')
    if current >= float(exp) + tol:
        raise AIDTokenError("ID token has expired")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, (int, float)) or isinstance(nbf, bool) or not math.isfinite(float(nbf)):
            raise AIDTokenError('ID token "nbf" claim is invalid')
        if current + tol < float(nbf):
            raise AIDTokenError("ID token is not yet valid")

    iat = payload.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool) or not math.isfinite(float(iat)):
        raise AIDTokenError('ID token is missing a valid "iat" claim')
    if float(iat) > current + tol:
        raise AIDTokenError('ID token "iat" claim is in the future')

    if max_age_seconds is not None:
        if not isinstance(max_age_seconds, int) or isinstance(max_age_seconds, bool) or max_age_seconds < 0:
            raise AIDTokenError("Requested max_age must be a non-negative integer")
        auth_time = payload.get("auth_time")
        if (
            not isinstance(auth_time, (int, float))
            or isinstance(auth_time, bool)
            or not math.isfinite(auth_time)
        ):
            raise AIDTokenError('ID token is missing a valid "auth_time" claim required by max_age')
        if float(auth_time) > current + tol or (current - float(auth_time)) > max_age_seconds + tol:
            raise AIDTokenError("ID token authentication time exceeds the requested max_age")

    if nonce is not None:
        tok_nonce = payload.get("nonce")
        if tok_nonce is None:
            if nonce_required:
                raise AIDTokenError("ID token nonce mismatch")
        elif not isinstance(tok_nonce, str) or not hmac.compare_digest(tok_nonce, nonce):
            raise AIDTokenError("ID token nonce mismatch")
