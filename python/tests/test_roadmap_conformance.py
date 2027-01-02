"""Execute the shared roadmap vectors against the Python implementation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ace_id import (
    AIDTokenError,
    assert_session_export_tenant,
    create_dpop_key_pair,
    create_dpop_proof,
    parse_introspection_response,
    parse_session_export,
    validate_logout_token_claims,
    validate_token_hashes,
)
from ace_id.http import is_retryable_status, parse_retry_after_ms
from ace_id.pkce import base64url_decode
from ace_id.redirect import callback_url_from_form_post

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "conformance" / "roadmap-vectors.json").read_text(encoding="utf-8")
)


def _payload(part: str) -> dict[str, Any]:
    return json.loads(base64url_decode(part))


def test_shared_token_hash_vectors() -> None:
    spec = VECTORS["token_hashes"]
    for tc in spec["cases"]:
        validate_token_hashes(
            {"at_hash": tc["atHash"], "c_hash": tc["cHash"]},
            {"alg": tc["alg"]},
            access_token=spec["accessToken"],
            authorization_code=spec["authorizationCode"],
            require_token_hashes=True,
        )
    for tc in spec["invalid"]:
        payload = {"at_hash": spec["cases"][0]["atHash"], "c_hash": spec["cases"][0]["cHash"]}
        access_token = spec["accessToken"]
        code = spec["authorizationCode"]
        if tc["id"] == "wrong-access-token":
            access_token = tc["value"]
        if tc["id"] == "wrong-code":
            code = tc["value"]
        if tc["value"] is None:
            payload.pop(tc["claim"])
        else:
            payload[tc["claim"]] = tc["value"]
        with pytest.raises(AIDTokenError):
            validate_token_hashes(
                payload, {"alg": "RS256"}, access_token=access_token,
                authorization_code=code, require_token_hashes=True,
            )


def test_shared_par_retry_and_dpop_vectors() -> None:
    spec = VECTORS["par"]
    for tc in spec["retry_cases"]:
        allowed = is_retryable_status(tc["status"]) and parse_retry_after_ms(tc["retryAfter"]) is not None
        assert allowed is tc["retry"]
    proof = create_dpop_proof(
        create_dpop_key_pair(), http_method=spec["dpop"]["method"],
        http_url=spec["dpop"]["htu"], now_seconds=1700000000,
    )
    header_b64, payload_b64, _ = proof.split(".")
    header, payload = _payload(header_b64), _payload(payload_b64)
    for field in spec["dpop"]["requiredPayload"]:
        assert field in payload
    for field in spec["dpop"]["forbiddenPayload"]:
        assert field not in payload
    assert header["typ"] == "dpop+jwt"


def test_shared_form_post_vectors() -> None:
    spec = VECTORS["form_post"]
    for tc in spec["cases"]:
        if not tc["valid"]:
            with pytest.raises(Exception):
                callback_url_from_form_post(tc["body"], tc.get("redirectUri", spec["redirectUri"]))
            continue
        from urllib.parse import parse_qs, urlsplit
        query = parse_qs(urlsplit(callback_url_from_form_post(tc["body"], spec["redirectUri"])).query)
        for key, value in tc["expectedQuery"].items():
            assert query[key] == [value]


def test_shared_dpop_nonce_vector() -> None:
    spec = VECTORS["dpop_nonce"]
    proof = create_dpop_proof(
        create_dpop_key_pair(), http_method=spec["method"], http_url=spec["url"],
        nonce=spec["nonce"], now_seconds=1700000000,
    )
    payload = _payload(proof.split(".")[1])
    for field in spec["requiredPayload"]:
        assert field in payload
    assert payload["nonce"] == spec["nonce"]
    assert "ath" not in payload


def test_shared_session_export_vectors() -> None:
    spec = VECTORS["session_export"]
    session = spec["validSession"]
    envelope = json.dumps({"format": spec["format"], "version": spec["version"], "session": session})
    parsed = parse_session_export(envelope)
    assert_session_export_tenant(parsed, session["issuer"], session["clientId"])
    with pytest.raises(Exception):
        assert_session_export_tenant(parsed, "https://other.example.test", session["clientId"])
    for tc in spec["invalid"]:
        value = json.loads(envelope)
        if tc["id"] == "wrong-format":
            value["format"] = tc["patch"]["format"]
        elif tc["id"] == "wrong-version":
            value["version"] = tc["patch"]["version"]
        elif tc["id"] in ("missing-user", "missing-access-token"):
            value["session"] = tc["patch"]["session"]
        else:
            value["session"]["issuer"] = tc["patch"]["session"]["issuer"]
        with pytest.raises(Exception):
            assert_session_export_tenant(parse_session_export(json.dumps(value)), session["issuer"], session["clientId"])


def test_shared_logout_and_introspection_vectors() -> None:
    logout = VECTORS["backchannel_logout"]
    validate_logout_token_claims(logout["validPayload"])
    for tc in logout["invalidPayloads"]:
        payload = json.loads(json.dumps(logout["validPayload"]))
        for field in tc.get("remove", []):
            payload.pop(field, None)
        payload.update(tc.get("set", {}))
        with pytest.raises(AIDTokenError):
            validate_logout_token_claims(payload)
    introspection = VECTORS["introspection"]
    for tc in introspection["cases"]:
        if tc.get("expectedError"):
            with pytest.raises(AIDTokenError):
                parse_introspection_response(tc["payload"], client_id=introspection["clientId"], now_seconds=introspection["nowSeconds"])
        else:
            result = parse_introspection_response(tc["payload"], client_id=introspection["clientId"], now_seconds=introspection["nowSeconds"])
            assert result.active is tc["expectedActive"]
