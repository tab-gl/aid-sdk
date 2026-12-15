"""Shared cross-language OIDC conformance suite for the Ace ID Python SDK."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from ace_id import (
    AIDError,
    AIDTokens,
    aid_error_category,
    assert_callback_url,
    create_code_challenge,
    is_retryable_status,
    normalize_issuer,
    normalize_return_to,
    redact,
    redact_url,
    resolve_signing_algorithms,
    should_refresh_token,
    validate_verified_id_token_claims,
)

from ace_id.http import parse_retry_after_ms
from ace_id.redirect import validate_resolved_host_addresses

VECTORS_PATH = Path(__file__).resolve().parents[2] / "conformance" / "oidc-vectors.json"
VECTORS: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _materialize_claims(raw: dict[str, Any], now_sec: float) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if k == "expOffset":
            out["exp"] = now_sec + v
        elif k == "iatOffset":
            out["iat"] = now_sec + v
        elif k == "nbfOffset":
            out["nbf"] = now_sec + v
        elif k == "authTimeOffset":
            out["auth_time"] = now_sec + v
        else:
            out[k] = v
    return out


@pytest.mark.parametrize("tc", VECTORS["pkce_s256"], ids=lambda tc: tc["id"])
def test_conformance_pkce_s256(tc: dict[str, Any]) -> None:
    assert create_code_challenge(tc["verifier"]) == tc["expectedChallenge"]


@pytest.mark.parametrize("tc", VECTORS["issuer_normalization"], ids=lambda tc: tc["id"])
def test_conformance_issuer_normalization(tc: dict[str, Any]) -> None:
    if tc["valid"]:
        assert normalize_issuer(tc["input"]) == tc["expected"]
    else:
        with pytest.raises(AIDError):
            normalize_issuer(tc["input"])


@pytest.mark.parametrize("tc", VECTORS["signing_algorithms"], ids=lambda tc: tc["id"])
def test_conformance_signing_algorithms(tc: dict[str, Any]) -> None:
    allowed = tc["allowed"]
    if tc["valid"]:
        if allowed is None:
            assert resolve_signing_algorithms(tc["advertised"]) == tc["expected"]
        else:
            assert resolve_signing_algorithms(tc["advertised"], allowed) == tc["expected"]
    else:
        with pytest.raises(AIDError):
            if allowed is None:
                resolve_signing_algorithms(tc["advertised"])
            else:
                resolve_signing_algorithms(tc["advertised"], allowed)


@pytest.mark.parametrize("tc", VECTORS["return_to_validation"], ids=lambda tc: tc["id"])
def test_conformance_return_to(tc: dict[str, Any]) -> None:
    if tc["valid"]:
        assert (
            normalize_return_to(tc["returnTo"], tc["redirectUri"], tc["additionalOrigins"])
            == tc["expected"]
        )
    else:
        with pytest.raises(AIDError):
            normalize_return_to(tc["returnTo"], tc["redirectUri"], tc["additionalOrigins"])


@pytest.mark.parametrize("tc", VECTORS["callback_url_validation"], ids=lambda tc: tc["id"])
def test_conformance_callback_url(tc: dict[str, Any]) -> None:
    if tc["valid"]:
        assert_callback_url(
            tc["callbackUrl"], tc["redirectUri"], additional_origins=tc["additionalOrigins"]
        )
    else:
        with pytest.raises(AIDError):
            assert_callback_url(
                tc["callbackUrl"], tc["redirectUri"], additional_origins=tc["additionalOrigins"]
            )


@pytest.mark.parametrize("tc", VECTORS["id_token_claims"]["cases"], ids=lambda tc: tc["id"])
def test_conformance_id_token_claims(tc: dict[str, Any]) -> None:
    spec = VECTORS["id_token_claims"]
    now_sec = time.time()
    payload = _materialize_claims(tc["claims"], now_sec)
    kwargs: dict[str, Any] = {
        "issuer": spec["issuer"],
        "audience": spec["audience"],
        "clock_tolerance_seconds": spec["clockToleranceSeconds"],
        "now": now_sec,
    }
    if "nonce" in tc:
        kwargs["nonce"] = tc["nonce"]
    if "nonceRequired" in tc:
        kwargs["nonce_required"] = tc["nonceRequired"]
    if "maxAgeSeconds" in tc:
        kwargs["max_age_seconds"] = tc["maxAgeSeconds"]

    if tc["valid"]:
        validate_verified_id_token_claims(payload, **kwargs)
    else:
        with pytest.raises(AIDError):
            validate_verified_id_token_claims(payload, **kwargs)


@pytest.mark.parametrize("tc", VECTORS["retryable_http_status"], ids=lambda tc: f"http-{tc['status']}")
def test_conformance_retryable_status(tc: dict[str, Any]) -> None:
    assert is_retryable_status(tc["status"]) is tc["retryable"]


@pytest.mark.parametrize("tc", VECTORS["error_categories"], ids=lambda tc: tc["code"])
def test_conformance_error_categories_and_secret_safety(tc: dict[str, Any]) -> None:
    jwt = VECTORS["redaction"]["sampleJwt"]
    err = AIDError(tc["code"], f"failed for {jwt}")
    assert aid_error_category(err) == tc["category"]
    assert err.category == tc["category"]
    assert jwt not in err.message


def test_conformance_redaction() -> None:
    spec = VECTORS["redaction"]
    payload: dict[str, Any] = {
        "safe": "visible",
        "embedded": f"token={spec['sampleJwt']}",
    }
    for key in spec["sensitiveKeys"]:
        payload[key] = "super-secret-value"
    red = redact(payload)
    assert red["safe"] == "visible"
    assert spec["sampleJwt"] not in red["embedded"]
    for key in spec["sensitiveKeys"]:
        assert red[key] == "[redacted]"
    assert redact(spec["sampleJwt"]) == "[redacted-token]"
    assert "supersecretvalue123" not in str(redact("Authorization: Bearer supersecretvalue123"))

    safe_url = redact_url(spec["sensitiveUrl"])
    for forbidden in spec["forbiddenSubstrings"]:
        assert forbidden not in safe_url


@pytest.mark.parametrize("tc", VECTORS["session_refresh_policy"], ids=lambda tc: tc["id"])
def test_conformance_session_refresh_policy(tc: dict[str, Any]) -> None:
    now_ms = 1_750_000_000_000.0
    expires_at = now_ms + tc["expiresInMsFromNow"] if tc["expiresInMsFromNow"] is not None else None
    tokens = AIDTokens(
        access_token="tok",
        token_type="Bearer",
        obtained_at=now_ms - tc["obtainedMsAgo"],
        expires_at=expires_at,
    )
    assert (
        should_refresh_token(
            tokens,
            leeway_seconds=tc["leewaySeconds"],
            unknown_expiry_refresh_interval_ms=tc["unknownIntervalMs"],
            now_ms=now_ms,
        )
        is tc["expectedShouldRefresh"]
    )


@pytest.mark.parametrize(
    "tc",
    VECTORS["retry_after_parsing"]["cases"],
    ids=lambda tc: tc["id"],
)
def test_retry_after_parsing(tc: dict[str, Any]) -> None:
    ref_now = VECTORS["retry_after_parsing"]["referenceNowMs"]
    assert parse_retry_after_ms(tc["header"], now_ms=ref_now) == tc["expectedMs"]


@pytest.mark.parametrize(
    "tc",
    VECTORS["dns_rebinding_validation"],
    ids=lambda tc: tc["id"],
)
def test_dns_rebinding_validation(tc: dict[str, Any]) -> None:
    if tc["valid"]:
        validate_resolved_host_addresses(tc["hostname"], tc["addresses"])
    else:
        with pytest.raises(AIDError):
            validate_resolved_host_addresses(tc["hostname"], tc["addresses"])

