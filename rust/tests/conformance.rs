use ace_id::http::parse_retry_after_ms;
use ace_id::redirect::validate_resolved_ips;
use ace_id::{
    assert_callback_url, create_code_challenge, create_dpop_key_pair, device_error_from_payload,
    format_user_code, is_retryable_status, jwk_thumbprint, normalize_issuer, normalize_return_to,
    normalize_token_response, parse_device_authorization, redact_json, redact_url,
    resolve_signing_algorithms, should_refresh_token, validate_verified_id_token_claims, AidError,
    AidErrorCategory, AidErrorCode, AidTokens, DevicePollStatus, VerifyIdTokenOptions,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
struct ConformanceVectors {
    pkce_s256: Vec<PkceCase>,
    issuer_normalization: Vec<IssuerCase>,
    signing_algorithms: Vec<AlgCase>,
    return_to_validation: Vec<ReturnToCase>,
    callback_url_validation: Vec<CallbackCase>,
    id_token_claims: ClaimsSpec,
    retryable_http_status: Vec<RetryCase>,
    error_categories: Vec<ErrorCategoryCase>,
    redaction: RedactionSpec,
    session_refresh_policy: Vec<RefreshPolicyCase>,
    retry_after_parsing: RetryAfterSpec,
    dns_rebinding_validation: Vec<DnsRebindingCase>,
    device_flow: DeviceFlowSpec,
}

#[derive(Deserialize)]
struct DeviceFlowSpec {
    request_parse: Vec<DeviceRequestParseCase>,
    user_code_formatting: Vec<UserCodeCase>,
    poll_sequence: Vec<PollSequenceCase>,
    terminal_errors: Vec<TerminalErrorCase>,
    id_token_audience: Vec<AudienceCase>,
    dpop_proof_shape: DpopShapeSpec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRequestParseCase {
    id: String,
    payload: Map<String, Value>,
    expected: Option<DeviceRequestExpected>,
    expected_valid: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRequestExpected {
    user_code: String,
    formatted_user_code: String,
    verification_uri: Option<String>,
    verification_uri_complete: Option<String>,
    expires_in: f64,
    interval_seconds: f64,
}

#[derive(Deserialize)]
struct UserCodeCase {
    id: String,
    input: String,
    expected: String,
}

#[derive(Deserialize)]
struct PollSequenceCase {
    id: String,
    steps: Vec<PollStepCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PollStepCase {
    http_status: u16,
    body: Map<String, Value>,
    expected_state: String,
    delay_seconds: Option<f64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalErrorCase {
    id: String,
    error: String,
    http_status: u16,
    retryable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AudienceCase {
    id: String,
    aud: String,
    client_id: String,
    expected_valid: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DpopShapeSpec {
    typ: String,
    alg: String,
    htm: String,
    htu: String,
    header_fields: Vec<String>,
    jwk_fields: Vec<String>,
    jwk_crv: String,
    payload_fields: Vec<String>,
    forbidden_header_fields: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetryAfterSpec {
    reference_now_ms: i64,
    cases: Vec<RetryAfterCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetryAfterCase {
    id: String,
    header: String,
    expected_ms: Option<u64>,
}

#[derive(Deserialize)]
struct DnsRebindingCase {
    id: String,
    hostname: String,
    addresses: Vec<String>,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PkceCase {
    id: String,
    verifier: String,
    expected_challenge: String,
}

#[derive(Deserialize)]
struct IssuerCase {
    id: String,
    input: String,
    valid: bool,
    expected: Option<String>,
}

#[derive(Deserialize)]
struct AlgCase {
    id: String,
    advertised: Vec<String>,
    allowed: Option<Vec<String>>,
    valid: bool,
    expected: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReturnToCase {
    id: String,
    return_to: String,
    redirect_uri: String,
    additional_origins: Vec<String>,
    valid: bool,
    expected: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CallbackCase {
    id: String,
    callback_url: String,
    redirect_uri: String,
    additional_origins: Vec<String>,
    valid: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimsSpec {
    issuer: String,
    audience: String,
    clock_tolerance_seconds: i64,
    cases: Vec<ClaimsCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimsCase {
    id: String,
    claims: Map<String, Value>,
    nonce: Option<String>,
    #[serde(default)]
    nonce_required: bool,
    max_age_seconds: Option<u64>,
    valid: bool,
}

#[derive(Deserialize)]
struct RetryCase {
    status: u16,
    retryable: bool,
}

#[derive(Deserialize)]
struct ErrorCategoryCase {
    code: String,
    category: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedactionSpec {
    sample_jwt: String,
    sensitive_keys: Vec<String>,
    sensitive_url: String,
    forbidden_substrings: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshPolicyCase {
    id: String,
    expires_in_ms_from_now: Option<i64>,
    obtained_ms_ago: i64,
    leeway_seconds: i64,
    unknown_interval_ms: u64,
    expected_should_refresh: bool,
}

fn load_vectors() -> ConformanceVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("conformance")
        .join("oidc-vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid conformance JSON")
}

fn materialize_claims(raw: &Map<String, Value>, now_sec: i64) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in raw {
        match k.as_str() {
            "expOffset" => {
                if let Some(off) = v.as_i64() {
                    out.insert("exp".to_string(), json!(now_sec + off));
                }
            }
            "iatOffset" => {
                if let Some(off) = v.as_i64() {
                    out.insert("iat".to_string(), json!(now_sec + off));
                }
            }
            "nbfOffset" => {
                if let Some(off) = v.as_i64() {
                    out.insert("nbf".to_string(), json!(now_sec + off));
                }
            }
            "authTimeOffset" => {
                if let Some(off) = v.as_i64() {
                    out.insert("auth_time".to_string(), json!(now_sec + off));
                }
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

fn parse_error_code(code: &str) -> AidErrorCode {
    match code {
        "CONFIGURATION_ERROR" => AidErrorCode::ConfigurationError,
        "DISCOVERY_ERROR" => AidErrorCode::DiscoveryError,
        "CALLBACK_ERROR" => AidErrorCode::CallbackError,
        "TOKEN_ERROR" => AidErrorCode::TokenError,
        "AUTHENTICATION_ERROR" => AidErrorCode::AuthenticationError,
        "SESSION_ERROR" => AidErrorCode::SessionError,
        "PROFILE_ERROR" => AidErrorCode::ProfileError,
        "NETWORK_ERROR" => AidErrorCode::NetworkError,
        "STORAGE_ERROR" => AidErrorCode::StorageError,
        other => panic!("unknown error code {other}"),
    }
}

#[test]
fn shared_oidc_conformance_vectors() {
    let v = load_vectors();

    for tc in &v.pkce_s256 {
        assert_eq!(
            create_code_challenge(&tc.verifier).unwrap(),
            tc.expected_challenge,
            "pkce {}",
            tc.id
        );
    }

    for tc in &v.issuer_normalization {
        let res = normalize_issuer(&tc.input);
        if tc.valid {
            assert_eq!(res.unwrap(), tc.expected.clone().unwrap(), "issuer {}", tc.id);
        } else {
            assert!(res.is_err(), "issuer {} should fail for {}", tc.id, tc.input);
        }
    }

    for tc in &v.signing_algorithms {
        let res = resolve_signing_algorithms(&tc.advertised, tc.allowed.as_deref());
        if tc.valid {
            assert_eq!(res.unwrap(), tc.expected.clone().unwrap(), "alg {}", tc.id);
        } else {
            assert!(res.is_err(), "alg {} should fail", tc.id);
        }
    }

    for tc in &v.return_to_validation {
        let res = normalize_return_to(Some(&tc.return_to), &tc.redirect_uri, &tc.additional_origins);
        if tc.valid {
            assert_eq!(res.unwrap(), tc.expected, "return_to {}", tc.id);
        } else {
            assert!(res.is_err(), "return_to {} should fail", tc.id);
        }
    }

    for tc in &v.callback_url_validation {
        let res = assert_callback_url(&tc.callback_url, &tc.redirect_uri, &tc.additional_origins);
        if tc.valid {
            assert!(res.is_ok(), "callback {} should pass: {:?}", tc.id, res);
        } else {
            assert!(res.is_err(), "callback {} should fail", tc.id);
        }
    }

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for tc in &v.id_token_claims.cases {
        let claims = materialize_claims(&tc.claims, now_sec);
        let res = validate_verified_id_token_claims(
            &claims,
            &VerifyIdTokenOptions {
                id_token: "",
                jwks_uri: "",
                issuer: &v.id_token_claims.issuer,
                audience: &v.id_token_claims.audience,
                nonce: tc.nonce.as_deref(),
                nonce_required: tc.nonce_required,
                clock_tolerance_seconds: v.id_token_claims.clock_tolerance_seconds,
                max_age_seconds: tc.max_age_seconds,
                algorithms: &[],
            },
            now_sec,
        );
        if tc.valid {
            assert!(res.is_ok(), "claims {} should pass: {:?}", tc.id, res);
        } else {
            assert!(res.is_err(), "claims {} should fail", tc.id);
        }
    }

    for tc in &v.retryable_http_status {
        assert_eq!(
            is_retryable_status(tc.status),
            tc.retryable,
            "http status {}",
            tc.status
        );
    }

    for tc in &v.error_categories {
        let err = AidError::new(
            parse_error_code(&tc.code),
            format!("failed with {}", v.redaction.sample_jwt),
        );
        assert_eq!(err.category.as_str(), tc.category, "category {}", tc.code);
        assert!(
            !err.message.contains(&v.redaction.sample_jwt),
            "error {} leaked JWT",
            tc.code
        );
    }

    let mut sample = Map::new();
    sample.insert("safe".to_string(), json!("visible"));
    sample.insert(
        "embedded".to_string(),
        json!(format!("token {}", v.redaction.sample_jwt)),
    );
    for key in &v.redaction.sensitive_keys {
        sample.insert(key.clone(), json!("super-secret-value"));
    }
    let redacted = redact_json(&Value::Object(sample));
    assert_eq!(redacted["safe"], "visible");
    assert!(!redacted["embedded"]
        .as_str()
        .unwrap()
        .contains(&v.redaction.sample_jwt));
    for key in &v.redaction.sensitive_keys {
        assert_eq!(redacted[key], "[redacted]", "key {key}");
    }
    assert_eq!(
        redact_json(&json!(v.redaction.sample_jwt)),
        "[redacted-token]"
    );
    let safe_url = redact_url(&v.redaction.sensitive_url);
    for forbidden in &v.redaction.forbidden_substrings {
        assert!(
            !safe_url.contains(forbidden),
            "redact_url leaked {forbidden} in {safe_url}"
        );
    }

    let now_ms: i64 = 1_750_000_000_000;
    for tc in &v.session_refresh_policy {
        let tokens = AidTokens {
            access_token: "tok".to_string(),
            token_type: "Bearer".to_string(),
            id_token: None,
            refresh_token: None,
            expires_in: None,
            expires_at: tc.expires_in_ms_from_now.map(|off| now_ms + off),
            obtained_at: now_ms - tc.obtained_ms_ago,
            scope: None,
        };
        assert_eq!(
            should_refresh_token(
                &tokens,
                tc.leeway_seconds,
                Duration::from_millis(tc.unknown_interval_ms),
                now_ms
            ),
            tc.expected_should_refresh,
            "refresh policy {}",
            tc.id
        );
    }

    for tc in &v.retry_after_parsing.cases {
        assert_eq!(
            parse_retry_after_ms(&tc.header, v.retry_after_parsing.reference_now_ms),
            tc.expected_ms,
            "retry_after {}",
            tc.id
        );
    }

    let device_now_ms = 1_750_000_000_000i64;
    for tc in &v.device_flow.request_parse {
        let valid = tc.expected_valid.unwrap_or(true);
        let res = parse_device_authorization(&tc.payload, device_now_ms);
        if valid {
            let auth = res.unwrap_or_else(|e| panic!("device parse {} should pass: {e:?}", tc.id));
            let expected = tc.expected.as_ref().expect("valid case has expected");
            assert_eq!(auth.user_code, expected.user_code, "device user_code {}", tc.id);
            assert_eq!(
                auth.formatted_user_code, expected.formatted_user_code,
                "device formatted {}", tc.id
            );
            if let Some(uri) = &expected.verification_uri {
                assert_eq!(auth.verification_uri.as_str(), uri.as_str(), "device uri {}", tc.id);
            }
            if let Some(uri) = &expected.verification_uri_complete {
                assert_eq!(
                    auth.verification_uri_complete.as_str(), uri.as_str(),
                    "device complete uri {}", tc.id
                );
            }
            assert_eq!(auth.expires_in_seconds, expected.expires_in, "device expires {}", tc.id);
            assert_eq!(auth.interval_seconds, expected.interval_seconds, "device interval {}", tc.id);
            assert_eq!(
                auth.expires_at,
                device_now_ms + (expected.expires_in * 1000.0) as i64,
                "device expires_at {}",
                tc.id
            );
            assert_eq!(
                auth.device_code.as_str(),
                tc.payload["device_code"].as_str().unwrap(),
                "device code {}",
                tc.id
            );
        } else {
            assert!(res.is_err(), "device parse {} should fail", tc.id);
        }
    }

    for tc in &v.device_flow.user_code_formatting {
        assert_eq!(format_user_code(&tc.input), tc.expected, "user code {}", tc.id);
    }

    for seq in &v.device_flow.poll_sequence {
        let mut interval = 5.0f64;
        for step in &seq.steps {
            match step.expected_state.as_str() {
                "Pending" => {
                    assert_eq!(
                        device_error_from_payload(&step.body),
                        Some("authorization_pending"),
                        "poll {} pending",
                        seq.id
                    );
                }
                "SlowDown" => {
                    interval += 5.0;
                    assert_eq!(
                        device_error_from_payload(&step.body),
                        Some("slow_down"),
                        "poll {} slow_down",
                        seq.id
                    );
                    if let Some(delay) = step.delay_seconds {
                        assert_eq!(interval, delay, "poll {} delay", seq.id);
                    }
                    assert_eq!(DevicePollStatus::SlowDown.as_str(), "SlowDown");
                }
                "ApprovedOnPhone" => {
                    assert_eq!(step.http_status, 200, "poll {} approved status", seq.id);
                    let tokens = normalize_token_response(&step.body, None, device_now_ms)
                        .unwrap_or_else(|e| panic!("poll {} approved tokens: {e:?}", seq.id));
                    assert_eq!(tokens.access_token, "device-access-token");
                }
                other => panic!("poll {} unknown expectedState {other}", seq.id),
            }
        }
    }

    for tc in &v.device_flow.terminal_errors {
        assert_eq!(tc.http_status, 400, "terminal {} status", tc.id);
        let err = AidError::token("device flow failed").with_oauth_error(tc.error.clone());
        assert_eq!(err.oauth_error.as_deref(), Some(tc.error.as_str()), "terminal {}", tc.id);
        assert_eq!(err.category, AidErrorCategory::Token, "terminal {} category", tc.id);
        assert_eq!(err.retryable, tc.retryable, "terminal {} retryable", tc.id);
        let payload = json!({ "error": &tc.error });
        assert_eq!(device_error_from_payload(payload.as_object().unwrap()), Some(tc.error.as_str()), "terminal {} payload", tc.id);
    }

    for tc in &v.device_flow.id_token_audience {
        let claims = json!({
            "iss": v.id_token_claims.issuer,
            "sub": "user-1",
            "aud": tc.aud,
            "exp": now_sec + 600,
            "iat": now_sec - 10,
        })
        .as_object()
        .unwrap()
        .clone();
        let res = validate_verified_id_token_claims(
            &claims,
            &VerifyIdTokenOptions {
                id_token: "",
                jwks_uri: "",
                issuer: &v.id_token_claims.issuer,
                audience: &tc.client_id,
                nonce: None,
                nonce_required: false,
                clock_tolerance_seconds: v.id_token_claims.clock_tolerance_seconds,
                max_age_seconds: None,
                algorithms: &[],
            },
            now_sec,
        );
        assert_eq!(res.is_ok(), tc.expected_valid, "audience {}", tc.id);
    }

    {
        let shape = &v.device_flow.dpop_proof_shape;
        let key_pair = create_dpop_key_pair().expect("create dpop key pair");
        let proof = key_pair
            .create_dpop_proof(shape.htm.as_str(), shape.htu.as_str(), "", device_now_ms)
            .expect("create dpop proof");
        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3, "dpop proof segments");
        let decode = |segment: &str| -> Map<String, Value> {
            let raw = URL_SAFE_NO_PAD.decode(segment).expect("b64url segment");
            serde_json::from_slice(&raw).expect("json segment")
        };
        let header = decode(parts[0]);
        assert_eq!(header["typ"], shape.typ, "dpop typ");
        assert_eq!(header["alg"], shape.alg, "dpop alg");
        for field in &shape.header_fields {
            assert!(header.contains_key(field), "dpop header field {field}");
        }
        for field in &shape.forbidden_header_fields {
            assert!(!header.contains_key(field), "dpop header must not contain {field}");
        }
        let jwk = header["jwk"].as_object().expect("dpop jwk object");
        for field in &shape.jwk_fields {
            assert!(jwk.contains_key(field), "dpop jwk field {field}");
        }
        assert_eq!(jwk["crv"], shape.jwk_crv, "dpop jwk crv");
        assert!(!jwk.contains_key("d"), "dpop jwk must not contain private key");
        assert_eq!(jwk_thumbprint(jwk), key_pair.thumbprint(), "dpop thumbprint");
        let claims = decode(parts[1]);
        for field in &shape.payload_fields {
            assert!(claims.contains_key(field), "dpop payload field {field}");
        }
        assert_eq!(claims["htm"], shape.htm, "dpop htm");
        assert_eq!(claims["htu"], shape.htu, "dpop htu");
        assert_eq!(claims["iat"].as_i64(), Some(device_now_ms / 1000), "dpop iat");
        assert!(claims["jti"].as_str().is_some_and(|s| !s.is_empty()), "dpop jti");
    }

    for tc in &v.dns_rebinding_validation {
        let ips: Vec<IpAddr> = tc
            .addresses
            .iter()
            .map(|a| a.parse::<IpAddr>().expect("valid test IP"))
            .collect();
        let res = validate_resolved_ips(&tc.hostname, &ips);
        if tc.valid {
            assert!(res.is_ok(), "dns {} should pass: {:?}", tc.id, res);
        } else {
            assert!(res.is_err(), "dns {} should fail", tc.id);
        }
    }
}
