use ace_id::http::parse_retry_after_ms;
use ace_id::redirect::validate_resolved_ips;
use ace_id::{
    assert_callback_url, create_code_challenge, is_retryable_status, normalize_issuer,
    normalize_return_to, redact_json, redact_url, resolve_signing_algorithms,
    should_refresh_token, validate_verified_id_token_claims, AidError, AidErrorCode, AidTokens,
    VerifyIdTokenOptions,
};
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
