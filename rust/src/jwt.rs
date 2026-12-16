use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::{Client, Method};
use serde_json::{Map, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use url::Url;

use crate::errors::{AidError, AidResult};
use crate::http::{is_retryable_status, request_with_retry, RetryPolicy, DEFAULT_MAX_RESPONSE_BYTES};
use crate::redirect::{has_obfuscated_host_syntax, is_prohibited_internal_host, normalize_issuer};

/// Asymmetric JWS algorithms accepted by default. Symmetric (`HS*`) and `none` are always rejected.
pub const DEFAULT_ALLOWED_SIGNING_ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

fn parse_asymmetric_alg(name: &str) -> Option<Algorithm> {
    match name {
        "RS256" => Some(Algorithm::RS256),
        "RS384" => Some(Algorithm::RS384),
        "RS512" => Some(Algorithm::RS512),
        "PS256" => Some(Algorithm::PS256),
        "PS384" => Some(Algorithm::PS384),
        "PS512" => Some(Algorithm::PS512),
        "ES256" => Some(Algorithm::ES256),
        "ES384" => Some(Algorithm::ES384),
        "EdDSA" => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::PS256 => "PS256",
        Algorithm::PS384 => "PS384",
        Algorithm::PS512 => "PS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        Algorithm::EdDSA => "EdDSA",
        Algorithm::HS256 => "HS256",
        Algorithm::HS384 => "HS384",
        Algorithm::HS512 => "HS512",
    }
}

/// Intersect provider-advertised algorithms with the asymmetric allowlist.
pub fn resolve_signing_algorithms(
    advertised: &[String],
    allowed: Option<&[String]>,
) -> AidResult<Vec<String>> {
    let allow_list: Vec<String> = match allowed {
        Some(list) if !list.is_empty() => {
            for a in list {
                if parse_asymmetric_alg(a).is_none() {
                    return Err(AidError::configuration(format!(
                        "Unsupported or non-asymmetric signing algorithm \"{a}\""
                    )));
                }
            }
            list.to_vec()
        }
        _ => DEFAULT_ALLOWED_SIGNING_ALGORITHMS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };

    if advertised.is_empty() {
        return Ok(allow_list);
    }

    let mut resolved = Vec::new();
    for alg in advertised {
        if allow_list.iter().any(|a| a == alg) && !resolved.contains(alg) {
            resolved.push(alg.clone());
        }
    }
    if resolved.is_empty() {
        return Err(AidError::token(
            "Identity provider does not advertise any accepted asymmetric ID token signing algorithm",
        ));
    }
    Ok(resolved)
}

const MAX_CACHED_JWKS_ENTRIES: usize = 16;

struct JwksEntry {
    jwks: JwkSet,
    fetched_at: Instant,
    expires_at: Instant,
}

struct JwksStore {
    entries: HashMap<String, JwksEntry>,
    order: VecDeque<String>,
}

/// Async thread-safe bounded JWKS cache with 10-minute TTL and 5-second rotation cooldown.
pub struct JwksCache {
    ttl: Duration,
    rotation_cooldown: Duration,
    timeout: Duration,
    client: Client,
    store: Mutex<JwksStore>,
}

impl JwksCache {
    pub fn new(timeout: Duration, client: Client) -> Self {
        Self {
            ttl: Duration::from_secs(600),
            rotation_cooldown: Duration::from_secs(5),
            timeout,
            client,
            store: Mutex::new(JwksStore {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub async fn clear(&self) {
        let mut guard = self.store.lock().await;
        guard.entries.clear();
        guard.order.clear();
    }

    pub(crate) async fn get(&self, jwks_uri: &str, force_refresh: bool) -> AidResult<JwkSet> {
        if has_obfuscated_host_syntax(jwks_uri) {
            return Err(AidError::token(
                "JWKS URI contains an obfuscated, non-canonical, or prohibited host",
            ));
        }
        let parsed = Url::parse(jwks_uri)
            .map_err(|e| AidError::token("JWKS URI is not a valid URL").with_detail(e))?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
            || jwks_uri.contains('#')
        {
            return Err(AidError::token(
                "JWKS URI must not contain user information or a fragment",
            ));
        }
        if is_prohibited_internal_host(&parsed) {
            return Err(AidError::token(
                "JWKS URI must not point to a prohibited private, link-local, or metadata host",
            ));
        }
        let now = Instant::now();
        {
            let guard = self.store.lock().await;
            if let Some(entry) = guard.entries.get(jwks_uri) {
                if !force_refresh && now < entry.expires_at {
                    return Ok(entry.jwks.clone());
                }
                if force_refresh && now.duration_since(entry.fetched_at) < self.rotation_cooldown {
                    return Ok(entry.jwks.clone());
                }
            }
        }

        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let resp = request_with_retry(
            &self.client,
            Method::GET,
            jwks_uri,
            &headers,
            None,
            self.timeout,
            DEFAULT_MAX_RESPONSE_BYTES,
            RetryPolicy {
                max_retries: 1,
                ..RetryPolicy::default()
            },
        )
        .await
        .map_err(|e| {
            AidError::discovery("Failed to fetch JWKS")
                .with_detail(e)
                .with_retryable(true)
        })?;

        if !(200..300).contains(&resp.status) {
            return Err(
                AidError::discovery(format!("JWKS endpoint returned HTTP {}", resp.status))
                    .with_retryable(is_retryable_status(resp.status)),
            );
        }

        let jwks: JwkSet = serde_json::from_slice(&resp.body)
            .map_err(|e| AidError::token("JWKS response was not valid JSON").with_detail(e))?;

        let fetched_at = Instant::now();
        let mut guard = self.store.lock().await;
        if !guard.entries.contains_key(jwks_uri) {
            if guard.entries.len() >= MAX_CACHED_JWKS_ENTRIES {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                }
            }
            guard.order.push_back(jwks_uri.to_string());
        }
        guard.entries.insert(
            jwks_uri.to_string(),
            JwksEntry {
                jwks: jwks.clone(),
                fetched_at,
                expires_at: fetched_at + self.ttl,
            },
        );
        Ok(jwks)
    }
}

/// Parameters controlling cryptographic ID token verification.
pub struct VerifyIdTokenOptions<'a> {
    pub id_token: &'a str,
    pub jwks_uri: &'a str,
    pub issuer: &'a str,
    pub audience: &'a str,
    pub nonce: Option<&'a str>,
    pub nonce_required: bool,
    pub clock_tolerance_seconds: i64,
    pub max_age_seconds: Option<u64>,
    pub algorithms: &'a [String],
}

/// Verify an OIDC ID token's JWS signature against remote JWKS and enforce OIDC Core §3.1.3.7 claims.
pub async fn verify_id_token(
    opts: &VerifyIdTokenOptions<'_>,
    jwks_cache: &JwksCache,
) -> AidResult<Map<String, Value>> {
    if opts.id_token.is_empty() {
        return Err(AidError::token("ID token is empty"));
    }
    let header_segment = opts
        .id_token
        .split('.')
        .next()
        .ok_or_else(|| AidError::token("ID token must be a compact JWS"))?;
    let raw_header_bytes = URL_SAFE_NO_PAD
        .decode(header_segment)
        .map_err(|e| AidError::token("Failed to decode ID token header").with_detail(e))?;
    let raw_header: Map<String, Value> = serde_json::from_slice(&raw_header_bytes)
        .map_err(|e| AidError::token("ID token header is not valid JSON").with_detail(e))?;
    for forbidden in ["jwk", "jku", "x5u", "x5c", "crit"] {
        if raw_header.contains_key(forbidden) {
            return Err(AidError::token(format!(
                "ID token header contains unsupported \"{forbidden}\" parameter"
            )));
        }
    }
    let header = decode_header(opts.id_token)
        .map_err(|e| AidError::token("Failed to decode ID token header").with_detail(e))?;

    let header_alg = alg_name(header.alg);
    if parse_asymmetric_alg(header_alg).is_none()
        || !opts.algorithms.iter().any(|a| a == header_alg)
    {
        return Err(AidError::token(format!(
            "Disallowed or unsupported ID token signing algorithm \"{header_alg}\""
        )));
    }

    let mut validation = Validation::new(header.alg);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.validate_nbf = false;
    validation.required_spec_claims.clear();

    let try_decode = |jwks: &JwkSet| -> Option<Map<String, Value>> {
        let candidates: Vec<_> = match &header.kid {
            Some(kid) => {
                if let Some(k) = jwks.find(kid) {
                    vec![k]
                } else {
                    jwks.keys
                        .iter()
                        .filter(|k| k.common.key_id.is_none())
                        .collect()
                }
            }
            None => jwks.keys.iter().collect(),
        };
        for jwk in candidates {
            if let Ok(key) = DecodingKey::from_jwk(jwk) {
                if let Ok(token_data) = decode::<Map<String, Value>>(opts.id_token, &key, &validation)
                {
                    return Some(token_data.claims);
                }
            }
        }
        None
    };

    let jwks = jwks_cache.get(opts.jwks_uri, false).await?;
    let claims = match try_decode(&jwks) {
        Some(c) => c,
        None => {
            let refreshed = jwks_cache.get(opts.jwks_uri, true).await?;
            try_decode(&refreshed)
                .ok_or_else(|| AidError::token("ID token signature verification failed"))?
        }
    };

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    validate_verified_id_token_claims(&claims, opts, now_sec)?;
    Ok(claims)
}

fn claim_f64(claims: &Map<String, Value>, key: &str) -> Option<f64> {
    claims
        .get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
}

/// Enforce OIDC Core §3.1.3.7 claim checks on an already-verified JWT payload.
pub fn validate_verified_id_token_claims(
    claims: &Map<String, Value>,
    opts: &VerifyIdTokenOptions<'_>,
    now_sec: i64,
) -> AidResult<()> {
    let raw_iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| AidError::token("ID token is missing \"iss\""))?;
    let claim_iss = normalize_issuer(raw_iss)
        .map_err(|_| AidError::token("ID token has an invalid issuer claim"))?;
    let expected_iss = normalize_issuer(opts.issuer)
        .map_err(|_| AidError::token("Configured issuer is invalid"))?;
    if claim_iss != expected_iss {
        return Err(AidError::token(
            "ID token issuer does not match the configured issuer",
        ));
    }

    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or("");
    if sub.is_empty() {
        return Err(AidError::token("ID token is missing \"sub\""));
    }

    match claims.get("aud") {
        Some(Value::String(aud)) => {
            if aud != opts.audience {
                return Err(AidError::token(
                    "ID token audience does not match client_id",
                ));
            }
        }
        Some(Value::Array(auds)) => {
            let found = auds
                .iter()
                .any(|v| v.as_str() == Some(opts.audience));
            if !found {
                return Err(AidError::token(
                    "ID token audience does not include client_id",
                ));
            }
            if auds.len() > 1 {
                let azp = claims.get("azp").and_then(Value::as_str);
                if azp != Some(opts.audience) {
                    return Err(AidError::token(
                        "Multi-audience ID token must have matching \"azp\" claim",
                    ));
                }
            }
        }
        _ => return Err(AidError::token("ID token is missing a valid \"aud\" claim")),
    }

    if let Some(azp_val) = claims.get("azp") {
        if azp_val.as_str() != Some(opts.audience) {
            return Err(AidError::token("ID token \"azp\" does not match client_id"));
        }
    }

    let skew = opts.clock_tolerance_seconds.max(0) as f64;
    let now = now_sec as f64;

    let exp = claim_f64(claims, "exp")
        .ok_or_else(|| AidError::token("ID token is missing numeric \"exp\""))?;
    if now - skew >= exp {
        return Err(AidError::token("ID token has expired"));
    }

    let iat = claim_f64(claims, "iat")
        .ok_or_else(|| AidError::token("ID token is missing numeric \"iat\""))?;
    if iat > now + skew {
        return Err(AidError::token("ID token \"iat\" is in the future"));
    }

    if claims.contains_key("nbf") {
        let nbf = claim_f64(claims, "nbf")
            .ok_or_else(|| AidError::token("ID token \"nbf\" claim must be a finite number"))?;
        if now + skew < nbf {
            return Err(AidError::token("ID token is not yet valid (nbf)"));
        }
    }

    let claim_nonce = claims.get("nonce").and_then(Value::as_str);
    if let Some(expected_nonce) = opts.nonce {
        match claim_nonce {
            None | Some("") if opts.nonce_required => {
                return Err(AidError::token("ID token is missing expected \"nonce\""));
            }
            Some(actual) => {
                let eq: bool = actual.as_bytes().ct_eq(expected_nonce.as_bytes()).into();
                if !eq {
                    return Err(AidError::token("ID token \"nonce\" mismatch"));
                }
            }
            None => {}
        }
    } else if opts.nonce_required {
        return Err(AidError::token(
            "Expected nonce is required for ID token verification",
        ));
    }

    if let Some(max_age) = opts.max_age_seconds {
        let auth_time = claim_f64(claims, "auth_time")
            .ok_or_else(|| AidError::token("ID token is missing \"auth_time\" required by max_age"))?;
        if auth_time > now + skew {
            return Err(AidError::token("ID token \"auth_time\" is in the future"));
        }
        if now - auth_time > (max_age as f64) + skew {
            return Err(AidError::token(
                "ID token \"auth_time\" exceeds requested max_age",
            ));
        }
    }

    Ok(())
}
