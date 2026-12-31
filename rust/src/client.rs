use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Deref;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use url::Url;

use crate::device::{device_error_from_payload, parse_device_authorization};
use crate::discovery::{DiscoveryCache, DEFAULT_DISCOVERY_CACHE_TTL};
use crate::dpop::{
    authorization_scheme, create_dpop_key_pair, is_dpop_bound_token, DpopKeyPair,
};
use crate::errors::{AidError, AidErrorCode, AidResult};
use crate::http::{
    default_http_client, is_retryable_status, request_with_retry, HttpResponse, RetryPolicy,
    DEFAULT_MAX_RESPONSE_BYTES, MAX_TOKEN_RESPONSE_BYTES,
};
use crate::jwt::{
    resolve_signing_algorithms, verify_id_token, JwksCache, VerifyIdTokenOptions,
    DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
};
use crate::logging::SdkLogger;
use crate::pkce::{create_code_challenge, create_code_verifier, random_string};
use crate::redirect::{
    assert_callback_url, is_secure_url, normalize_issuer, normalize_return_to, parse_callback,
    url_origin, validate_post_logout_redirect,
};
use crate::session::{
    derive_session_state, introspect_session, now_ms, should_refresh_token,
};
use crate::storage::MemoryStorage;
use crate::types::{
    AidAuthorizationOptions, AidAuthorizationRequest, AidCallbackResult, AidConfig, AidConfigCheck,
    AidConfigReport, AidEvent, AidServerConfig, AidSession, AidSessionInfo, AidSessionState,
    AidSessionStatus, AidSignOutOptions, AidStorage, AidTokens, AidUser, DeviceAuthorization,
    DevicePollOptions, DevicePollStatus, DevicePollUpdate, DiscoveryDocument,
};

const RESERVED_CLAIMS: &[&str] = &[
    "iss", "aud", "exp", "iat", "nbf", "sub", "nonce", "at_hash", "c_hash", "auth_time", "azp",
    "jti",
];

const RESERVED_AUTH_PARAMS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "grant_type",
    "request",
    "request_uri",
    "prompt",
    "login_hint",
    "max_age",
    "acr_values",
    "ui_locales",
];

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut dummy = Url::parse("https://example.invalid/").expect("valid static URL");
    {
        let mut qp = dummy.query_pairs_mut();
        for (k, v) in pairs {
            qp.append_pair(k, v);
        }
    }
    dummy.query().unwrap_or("").to_string()
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_prefix(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_param_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() => bytes
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')),
        _ => false,
    }
}

/// Convert verified OIDC claims into a normalized `AidUser`.
pub fn user_from_claims(claims: &Map<String, Value>) -> AidResult<AidUser> {
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AidError::token("Claims are missing \"sub\""))?
        .to_string();

    let str_claim = |k: &str| claims.get(k).and_then(Value::as_str).map(ToString::to_string);
    let known = [
        "sub",
        "name",
        "given_name",
        "family_name",
        "middle_name",
        "nickname",
        "preferred_username",
        "username",
        "email",
        "email_verified",
        "picture",
        "locale",
    ];

    let mut extra_claims = Map::new();
    for (k, v) in claims {
        if !known.contains(&k.as_str()) && !RESERVED_CLAIMS.contains(&k.as_str()) {
            extra_claims.insert(k.clone(), v.clone());
        }
    }

    Ok(AidUser {
        sub,
        name: str_claim("name"),
        given_name: str_claim("given_name"),
        family_name: str_claim("family_name"),
        middle_name: str_claim("middle_name"),
        nickname: str_claim("nickname"),
        preferred_username: str_claim("preferred_username"),
        username: str_claim("username"),
        email: str_claim("email"),
        email_verified: claims.get("email_verified").and_then(Value::as_bool),
        picture: str_claim("picture"),
        locale: str_claim("locale"),
        extra_claims,
    })
}

/// Normalize a raw OAuth 2.0 token endpoint JSON object into `AidTokens`.
pub fn normalize_token_response(
    raw: &Map<String, Value>,
    previous_refresh_token: Option<&str>,
    current_ms: i64,
) -> AidResult<AidTokens> {
    let access_token = raw
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AidError::authentication("Token response did not contain a valid access_token"))?
        .to_string();

    let token_type = raw
        .get("token_type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Bearer")
        .to_string();

    let id_token = raw
        .get("id_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let refresh_token = raw
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| previous_refresh_token.map(ToString::to_string));

    let scope = raw
        .get("scope")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let expires_in = raw
        .get("expires_in")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0);

    let expires_at = expires_in.map(|secs| current_ms + (secs * 1000.0) as i64);

    Ok(AidTokens {
        access_token,
        token_type,
        id_token,
        refresh_token,
        expires_in,
        expires_at,
        obtained_at: current_ms,
        scope,
    })
}

fn summarize_checks(checks: Vec<AidConfigCheck>) -> AidConfigReport {
    let fails: Vec<&str> = checks
        .iter()
        .filter(|c| c.status == "fail")
        .map(|c| c.name.as_str())
        .collect();
    let warns: Vec<&str> = checks
        .iter()
        .filter(|c| c.status == "warn")
        .map(|c| c.name.as_str())
        .collect();

    let mut parts = Vec::new();
    if !fails.is_empty() {
        parts.push(format!("{} failing check(s): {}", fails.len(), fails.join(", ")));
    }
    if !warns.is_empty() {
        parts.push(format!("{} warning(s): {}", warns.len(), warns.join(", ")));
    }
    let summary = if parts.is_empty() {
        "All configuration checks passed.".to_string()
    } else {
        parts.join("; ")
    };

    AidConfigReport {
        ok: fails.is_empty(),
        checks,
        summary,
    }
}

/// Statically validate an `AidConfig` without making network requests.
pub fn validate_aid_config(cfg: &AidConfig) -> AidConfigReport {
    let mut checks = Vec::new();
    if cfg.issuer.trim().is_empty() {
        checks.push(AidConfigCheck {
            name: "issuer-present".to_string(),
            status: "fail",
            message: "issuer is required.".to_string(),
        });
    } else {
        checks.push(AidConfigCheck {
            name: "issuer-present".to_string(),
            status: "pass",
            message: "issuer is present.".to_string(),
        });
        match normalize_issuer(&cfg.issuer) {
            Ok(norm) => checks.push(AidConfigCheck {
                name: "issuer-valid".to_string(),
                status: "pass",
                message: format!("Issuer normalized to {norm}."),
            }),
            Err(e) => checks.push(AidConfigCheck {
                name: "issuer-valid".to_string(),
                status: "fail",
                message: e.to_string(),
            }),
        }
    }

    if cfg.client_id.trim().is_empty() {
        checks.push(AidConfigCheck {
            name: "client-id".to_string(),
            status: "fail",
            message: "client_id is required.".to_string(),
        });
    } else {
        checks.push(AidConfigCheck {
            name: "client-id".to_string(),
            status: "pass",
            message: "client_id is configured.".to_string(),
        });
    }

    match Url::parse(cfg.redirect_uri.trim()) {
        Ok(u)
            if is_secure_url(&u)
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none() =>
        {
            checks.push(AidConfigCheck {
                name: "redirect-uri".to_string(),
                status: "pass",
                message: "redirect_uri is valid.".to_string(),
            });
        }
        _ => checks.push(AidConfigCheck {
            name: "redirect-uri".to_string(),
            status: "fail",
            message: "redirect_uri must use HTTPS (or HTTP loopback) without credentials or fragment."
                .to_string(),
        }),
    }

    if cfg.scope.trim().is_empty() {
        checks.push(AidConfigCheck {
            name: "scope".to_string(),
            status: "fail",
            message: "scope must be non-empty.".to_string(),
        });
    }
    if cfg.request_timeout.is_zero() {
        checks.push(AidConfigCheck {
            name: "request-timeout".to_string(),
            status: "fail",
            message: "request_timeout must be greater than zero.".to_string(),
        });
    }
    if cfg.transaction_ttl.is_zero() {
        checks.push(AidConfigCheck {
            name: "transaction-ttl".to_string(),
            status: "fail",
            message: "transaction_ttl must be greater than zero.".to_string(),
        });
    }
    if cfg.refresh_ahead_seconds < 0 {
        checks.push(AidConfigCheck {
            name: "refresh-ahead-seconds".to_string(),
            status: "fail",
            message: "refresh_ahead_seconds must be non-negative.".to_string(),
        });
    }
    if cfg.leeway_seconds < 0 {
        checks.push(AidConfigCheck {
            name: "leeway-seconds".to_string(),
            status: "fail",
            message: "leeway_seconds must be non-negative.".to_string(),
        });
    }
    if cfg.clock_skew_seconds < 0 {
        checks.push(AidConfigCheck {
            name: "clock-skew-seconds".to_string(),
            status: "fail",
            message: "clock_skew_seconds must be non-negative.".to_string(),
        });
    } else if cfg.clock_skew_seconds > 300 {
        checks.push(AidConfigCheck {
            name: "clock-skew-range".to_string(),
            status: "warn",
            message: "clock_skew_seconds above 300 exceeds the recommended 0–300 range.".to_string(),
        });
    }
    if cfg.max_retries > 5 {
        checks.push(AidConfigCheck {
            name: "max-retries".to_string(),
            status: "fail",
            message: "max_retries must be between 0 and 5.".to_string(),
        });
    }
    if !is_valid_prefix(&cfg.storage_key_prefix) {
        checks.push(AidConfigCheck {
            name: "storage-key-prefix".to_string(),
            status: "fail",
            message: "storage_key_prefix must be 1–32 chars of [A-Za-z0-9._:-].".to_string(),
        });
    }
    if let Some(algs) = &cfg.allowed_signing_algorithms {
        match resolve_signing_algorithms(&[], Some(algs)) {
            Ok(_) => checks.push(AidConfigCheck {
                name: "signing-algorithms".to_string(),
                status: "pass",
                message: "Signing algorithms allowlist is valid.".to_string(),
            }),
            Err(e) => checks.push(AidConfigCheck {
                name: "signing-algorithms".to_string(),
                status: "fail",
                message: e.to_string(),
            }),
        }
    }

    summarize_checks(checks)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthTransaction {
    state: String,
    nonce: String,
    code_verifier: String,
    redirect_uri: String,
    created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    return_to: Option<String>,
}

type StateListener = Arc<dyn Fn(AidSessionState) + Send + Sync>;
type EventListener = Arc<dyn Fn(AidEvent) + Send + Sync>;

struct ClientMutableState {
    session_epoch: u64,
    state: AidSessionState,
    next_listener_id: u64,
    state_listeners: HashMap<u64, StateListener>,
    event_listeners: HashMap<u64, EventListener>,
    verified_claims: Option<(String, Map<String, Value>)>,
    in_flight_refresh: Option<watch::Receiver<Option<AidResult<AidSession>>>>,
    in_flight_profile: Option<watch::Receiver<Option<AidResult<AidUser>>>>,
    dpop_key: Option<DpopKeyPair>,
    dpop_key_error: Option<AidError>,
    proactive_task: Option<JoinHandle<()>>,
    proactive_generation: u64,
    device_polling: bool,
    device_epoch: u64,
    device_cancel: Option<watch::Sender<bool>>,
    last_sign_out_revoked: bool,
    closed: bool,
}

/// Shared state behind [`AidClient`]. Behavior methods live here and are
/// reached through `Deref`; the fields stay private.
pub struct AidClientInner {
    raw_config: AidConfig,
    issuer: String,
    client_id: String,
    redirect_uri: String,
    scope: String,
    storage: Arc<dyn AidStorage>,
    session_key: String,
    transaction_key: String,
    transaction_ttl: Duration,
    request_timeout: Duration,
    leeway_seconds: i64,
    expiry_warning_seconds: i64,
    clock_skew_seconds: i64,
    max_retries: u32,
    additional_origins: Vec<String>,
    allowed_algs: Vec<String>,
    unknown_expiry_interval: Duration,
    refresh_ahead_seconds: i64,
    dpop_enabled: bool,
    http_client: Client,
    logger: SdkLogger,
    discovery: DiscoveryCache,
    jwks: JwksCache,
    inner: Mutex<ClientMutableState>,
    self_weak: std::sync::OnceLock<Weak<AidClientInner>>,
}

/// Async public OIDC Authorization Code + PKCE (`S256`) client.
///
/// The client is cheap to clone: every clone shares the same session,
/// single-flight refresh, device poll, and proactive-refresh timer. The
/// proactive timer holds only a weak reference, so dropping the last clone
/// still releases the client.
#[derive(Clone)]
pub struct AidClient {
    shared: Arc<AidClientInner>,
}

impl Deref for AidClient {
    type Target = AidClientInner;

    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}

impl AidClient {
    /// Validate `config` and construct a new `AidClient`.
    pub fn new(config: AidConfig) -> AidResult<Self> {
        let report = validate_aid_config(&config);
        if !report.ok {
            return Err(AidError::configuration(format!(
                "Invalid Ace ID configuration: {}",
                report.summary
            )));
        }
        let issuer = normalize_issuer(&config.issuer)?;
        let storage: Arc<dyn AidStorage> = config
            .storage
            .clone()
            .unwrap_or_else(|| Arc::new(MemoryStorage::new()));
        let http_client = config
            .http_client
            .clone()
            .unwrap_or_else(default_http_client);
        let allowed_algs = config.allowed_signing_algorithms.clone().unwrap_or_else(|| {
            DEFAULT_ALLOWED_SIGNING_ALGORITHMS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        let expiry_warning_seconds = config
            .expiry_warning_seconds
            .unwrap_or(config.leeway_seconds);

        let discovery = DiscoveryCache::new(
            config.discovery_cache_ttl,
            config.request_timeout,
            RetryPolicy {
                max_retries: config.max_retries,
                ..RetryPolicy::default()
            },
            http_client.clone(),
        );
        let jwks = JwksCache::new(config.request_timeout, http_client.clone());
        let logger = SdkLogger::new(config.debug, config.logger.clone());

        let client = AidClientInner {
            session_key: format!("{}:session", config.storage_key_prefix),
            transaction_key: format!("{}:transaction", config.storage_key_prefix),
            issuer,
            client_id: config.client_id.clone(),
            redirect_uri: config.redirect_uri.clone(),
            scope: config.scope.clone(),
            storage,
            transaction_ttl: config.transaction_ttl,
            request_timeout: config.request_timeout,
            leeway_seconds: config.leeway_seconds,
            expiry_warning_seconds,
            clock_skew_seconds: config.clock_skew_seconds,
            max_retries: config.max_retries,
            additional_origins: config.additional_redirect_origins.clone(),
            allowed_algs,
            unknown_expiry_interval: config.unknown_expiry_refresh_interval,
            refresh_ahead_seconds: config.refresh_ahead_seconds,
            dpop_enabled: config.dpop,
            http_client,
            logger,
            discovery,
            jwks,
            raw_config: config,
            inner: Mutex::new(ClientMutableState {
                session_epoch: 0,
                state: AidSessionState {
                    status: AidSessionStatus::Unauthenticated,
                    session: None,
                    error: None,
                },
                next_listener_id: 0,
                state_listeners: HashMap::new(),
                event_listeners: HashMap::new(),
                verified_claims: None,
                in_flight_refresh: None,
                in_flight_profile: None,
                dpop_key: None,
                dpop_key_error: None,
                proactive_task: None,
                proactive_generation: 0,
                device_polling: false,
                device_epoch: 0,
                device_cancel: None,
                last_sign_out_revoked: false,
                closed: false,
            }),
            self_weak: std::sync::OnceLock::new(),
        };

        let initial = client.get_session();
        client.update_state_from_session(initial.as_ref());
        let shared = Arc::new(client);
        let _ = shared.self_weak.set(Arc::downgrade(&shared));
        Ok(Self { shared })
    }
}

impl AidClientInner {

    pub async fn clear_discovery_cache(&self) {
        self.discovery.clear().await;
    }

    /// Generate a PKCE S256 authorization URL and persist the authorization transaction.
    pub async fn create_authorization_request(
        &self,
        options: Option<&AidAuthorizationOptions>,
    ) -> AidResult<AidAuthorizationRequest> {
        let (extra_params, return_to, max_age) =
            normalize_auth_options(options, &self.redirect_uri, &self.additional_origins)?;
        let doc = self.discovery.get(&self.issuer, false).await?;

        let state = random_string(32)?;
        let nonce = random_string(32)?;
        let code_verifier = create_code_verifier(32)?;
        let code_challenge = create_code_challenge(&code_verifier)?;

        let tx = AuthTransaction {
            state: state.clone(),
            nonce: nonce.clone(),
            code_verifier: code_verifier.clone(),
            redirect_uri: self.redirect_uri.clone(),
            created_at: now_ms(),
            max_age_seconds: max_age,
            return_to,
        };
        let tx_json = serde_json::to_string(&tx)
            .map_err(|e| AidError::storage("Failed to serialize transaction").with_detail(e))?;
        self.storage.set(&self.transaction_key, &tx_json)?;

        let mut params: Vec<(String, String)> = vec![
            ("response_type".to_string(), "code".to_string()),
            ("client_id".to_string(), self.client_id.clone()),
            ("redirect_uri".to_string(), self.redirect_uri.clone()),
            ("scope".to_string(), self.scope.clone()),
            ("state".to_string(), state.clone()),
            ("nonce".to_string(), nonce.clone()),
            ("code_challenge".to_string(), code_challenge.clone()),
            ("code_challenge_method".to_string(), "S256".to_string()),
        ];
        for (k, v) in &extra_params {
            params.push((k.clone(), v.clone()));
        }

        let mut auth_url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| AidError::discovery("Invalid authorization_endpoint").with_detail(e))?;
        // Pushed Authorization Requests (RFC 9126): when discovery
        // advertises a PAR endpoint the parameters are posted there and the
        // browser URL carries only client_id + request_uri, so nothing
        // sensitive rides in the redirect. Otherwise the legacy query URL
        // is used unchanged.
        if let Some(par_endpoint) = doc
            .pushed_authorization_request_endpoint
            .as_deref()
            .filter(|endpoint| !endpoint.is_empty())
        {
            let request_uri = push_authorization_request(
                &self.http_client,
                par_endpoint,
                &params,
                self.request_timeout,
            )
            .await?;
            let mut qp = auth_url.query_pairs_mut();
            qp.append_pair("client_id", &self.client_id);
            qp.append_pair("request_uri", &request_uri);
        } else {
            let mut qp = auth_url.query_pairs_mut();
            for (k, v) in &params {
                qp.append_pair(k, v);
            }
        }

        self.logger.info(
            "signin.start",
            "Starting authorization code flow with PKCE",
            Some(json!({ "issuer": self.issuer })),
        );

        Ok(AidAuthorizationRequest {
            authorization_url: auth_url.to_string(),
            state,
            nonce,
            code_verifier,
            code_challenge,
        })
    }

    /// Validate callback, exchange authorization code with PKCE verifier, verify ID token, and persist session.
    pub async fn handle_callback(&self, callback_url: &str) -> AidResult<AidCallbackResult> {
        assert_callback_url(callback_url, &self.redirect_uri, &self.additional_origins)?;
        let params = parse_callback(callback_url)?;

        if let Some(iss) = &params.iss {
            let norm = normalize_issuer(iss)
                .map_err(|_| AidError::callback("Callback issuer does not match configured issuer"))?;
            if norm != self.issuer {
                return Err(AidError::callback(
                    "Callback issuer does not match the configured issuer",
                ));
            }
        }
        if params.error.is_some() && params.code.is_some() {
            return Err(AidError::callback(
                "Callback contains both \"error\" and \"code\"",
            ));
        }

        let tx = self.load_transaction();
        if let Some(err_code) = &params.error {
            let Some(tx) = tx else {
                return Err(AidError::callback(
                    "No authorization transaction found for provider error response",
                ));
            };
            let state_ok: bool = params
                .state
                .as_deref()
                .map(|s| s.as_bytes().ct_eq(tx.state.as_bytes()).into())
                .unwrap_or(false);
            if !state_ok {
                return Err(AidError::callback(
                    "OAuth state mismatch in provider error response",
                ));
            }
            self.clear_transaction_for_state(&tx.state);
            let mut msg = format!("Authorization error: {err_code}");
            if let Some(desc) = &params.error_description {
                msg.push_str(&format!(" — {desc}"));
            }
            let err = AidError::callback(msg).with_oauth_error(err_code.clone());
            self.emit_event(AidEvent::Error {
                operation: "callback",
                message: err.to_string(),
            });
            return Err(err);
        }

        let (Some(code), Some(state)) = (params.code.as_deref(), params.state.as_deref()) else {
            return Err(AidError::callback(
                "Callback is missing \"code\" or \"state\"",
            ));
        };
        let Some(tx) = tx else {
            return Err(AidError::callback(
                "No authorization transaction found — the flow may have expired or been tampered with",
            ));
        };

        let now = now_ms();
        if tx.created_at > now || (now - tx.created_at) > self.transaction_ttl.as_millis() as i64 {
            self.clear_transaction_for_state(&tx.state);
            return Err(AidError::callback(
                "Authorization transaction has expired or is invalid",
            ));
        }
        let state_match: bool = tx.state.as_bytes().ct_eq(state.as_bytes()).into();
        if !state_match {
            return Err(AidError::callback(
                "OAuth state mismatch or invalid authorization transaction",
            ));
        }
        if tx.redirect_uri != self.redirect_uri {
            self.clear_transaction_for_state(&tx.state);
            return Err(AidError::callback(
                "Authorization transaction redirect_uri does not match this client",
            ));
        }

        let epoch = self.inner.lock().map(|g| g.session_epoch).unwrap_or(0);
        let outcome: AidResult<AidCallbackResult> = async {
            let doc = self.discovery.get(&self.issuer, false).await?;
            let exchange_headers =
                self.dpop_headers(Method::POST.as_str(), &doc.token_endpoint, "")?;
            let tokens = post_token_form(
                &self.http_client,
                &doc.token_endpoint,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", &tx.redirect_uri),
                    ("client_id", &self.client_id),
                    ("code_verifier", &tx.code_verifier),
                ],
                &exchange_headers,
                self.request_timeout,
                None,
            )
            .await?;

            let id_token = tokens
                .id_token
                .as_deref()
                .ok_or_else(|| AidError::token("Token response is missing \"id_token\""))?;
            let jwks_uri = doc.jwks_uri.as_deref().ok_or_else(|| {
                AidError::discovery("Discovery document is missing \"jwks_uri\"")
            })?;
            let algs = resolve_signing_algorithms(
                &doc.id_token_signing_alg_values_supported,
                Some(&self.allowed_algs),
            )?;

            let claims = verify_id_token(
                &VerifyIdTokenOptions {
                    id_token,
                    jwks_uri,
                    issuer: &doc.issuer,
                    audience: &self.client_id,
                    nonce: Some(&tx.nonce),
                    nonce_required: true,
                    clock_tolerance_seconds: self.clock_skew_seconds,
                    max_age_seconds: tx.max_age_seconds,
                    algorithms: &algs,
                },
                &self.jwks,
            )
            .await?;

            let user = user_from_claims(&claims)?;
            let auth_time = claims
                .get("auth_time")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map(|v| v as i64);

            {
                let mut guard = self
                    .inner
                    .lock()
                    .map_err(|_| AidError::session("Client lock poisoned"))?;
                if guard.session_epoch != epoch {
                    return Err(AidError::callback(
                        "Sign-out occurred while the callback was being processed",
                    ));
                }
                guard.verified_claims = Some((id_token.to_string(), claims));
            }

            let session = AidSession {
                user,
                tokens,
                nonce: Some(tx.nonce.clone()),
                auth_time,
                issuer: Some(self.issuer.clone()),
                client_id: Some(self.client_id.clone()),
            };
            self.save_session_with_force(&session, true)?;
            self.emit_event(AidEvent::Login {
                session: session.clone(),
                method: "redirect",
            });
            self.logger.info(
                "callback.completed",
                "Authorization code exchanged and ID token verified",
                Some(json!({ "subject": session.user.sub })),
            );
            Ok(AidCallbackResult {
                session,
                return_to: tx.return_to.clone(),
            })
        }
        .await;

        self.clear_transaction_for_state(state);
        if let Err(err) = &outcome {
            self.emit_event(AidEvent::Error {
                operation: "callback",
                message: err.to_string(),
            });
            self.logger.warn(
                "callback.failed",
                "Authorization callback failed",
                Some(json!({ "error": err.to_string() })),
            );
        }
        outcome
    }

    /// Return the currently persisted session, discarding corrupt entries and isolating tenants.
    pub fn get_session(&self) -> Option<AidSession> {
        let raw = self.storage.get(&self.session_key).ok().flatten()?;
        match serde_json::from_str::<AidSession>(&raw) {
            Ok(s) if !s.user.sub.is_empty() && !s.tokens.access_token.is_empty() => {
                if s.issuer.as_deref().is_some_and(|iss| iss != self.issuer)
                    || s.client_id.as_deref().is_some_and(|cid| cid != self.client_id)
                {
                    self.logger.warn(
                        "session.tenant_mismatch",
                        "Stored session belongs to another issuer or client_id and was ignored",
                        None,
                    );
                    return None;
                }
                Some(s)
            }
            _ => {
                let _ = self.storage.remove(&self.session_key);
                self.logger.warn(
                    "session.corrupt",
                    "Stored session was invalid and was discarded",
                    None,
                );
                None
            }
        }
    }

    pub fn is_authenticated(&self) -> bool {
        match self.get_session() {
            Some(s) => s.tokens.expires_at.map(|exp| now_ms() < exp).unwrap_or(false),
            None => false,
        }
    }

    pub fn get_auth_state(&self) -> AidSessionState {
        let session = self.get_session();
        if let Ok(guard) = self.inner.lock() {
            if guard.in_flight_refresh.is_some()
                && guard.state.status == AidSessionStatus::Refreshing
            {
                return guard.state.clone();
            }
            if guard.state.status == AidSessionStatus::RefreshFailed {
                if let (Some(prev), Some(curr)) = (&guard.state.session, &session) {
                    if prev.tokens.access_token == curr.tokens.access_token
                        && prev.tokens.expires_at == curr.tokens.expires_at
                    {
                        return guard.state.clone();
                    }
                }
            }
        }
        self.update_state_from_session(session.as_ref())
    }

    /// Subscribe to auth state transitions; returns a listener ID for `unsubscribe_state`.
    pub fn on_auth_state_change<F>(&self, listener: F) -> u64
    where
        F: Fn(AidSessionState) + Send + Sync + 'static,
    {
        let cb: StateListener = Arc::new(listener);
        let id = if let Ok(mut guard) = self.inner.lock() {
            guard.next_listener_id += 1;
            let id = guard.next_listener_id;
            guard.state_listeners.insert(id, cb.clone());
            id
        } else {
            0
        };
        cb(self.get_auth_state());
        self.schedule_proactive_refresh();
        id
    }

    pub fn unsubscribe_state(&self, id: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.state_listeners.remove(&id);
        }
        self.schedule_proactive_refresh();
    }

    /// Subscribe to lifecycle events; returns a listener ID for `unsubscribe_event`.
    pub fn on_event<F>(&self, listener: F) -> u64
    where
        F: Fn(AidEvent) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.inner.lock() {
            guard.next_listener_id += 1;
            let id = guard.next_listener_id;
            guard.event_listeners.insert(id, Arc::new(listener));
            id
        } else {
            0
        }
    }

    pub fn unsubscribe_event(&self, id: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.event_listeners.remove(&id);
        }
    }

    /// Return a token-free `AidSessionInfo` snapshot.
    pub fn introspect_session(&self) -> AidSessionInfo {
        let session = self.get_session();
        let state = self.get_auth_state();
        introspect_session(
            session.as_ref(),
            &state,
            &self.issuer,
            &self.client_id,
            self.expiry_warning_seconds,
            now_ms(),
        )
    }

    /// Return cached verified ID token claims if available.
    pub fn get_id_token_claims(&self) -> Option<Map<String, Value>> {
        let session = self.get_session()?;
        let id_token = session.tokens.id_token.as_deref()?;
        let guard = self.inner.lock().ok()?;
        match &guard.verified_claims {
            Some((tok, claims)) if tok == id_token => Some(claims.clone()),
            _ => None,
        }
    }

    /// Return verified ID token claims, verifying against JWKS if not yet cached.
    pub async fn get_verified_id_token_claims(&self) -> AidResult<Option<Map<String, Value>>> {
        let Some(session) = self.get_session() else {
            return Ok(None);
        };
        let Some(id_token) = session.tokens.id_token.as_deref() else {
            return Ok(None);
        };
        if let Some(cached) = self.get_id_token_claims() {
            return Ok(Some(cached));
        }
        let doc = self.discovery.get(&self.issuer, false).await?;
        let jwks_uri = doc
            .jwks_uri
            .as_deref()
            .ok_or_else(|| AidError::discovery("Discovery document is missing \"jwks_uri\""))?;
        let algs = resolve_signing_algorithms(
            &doc.id_token_signing_alg_values_supported,
            Some(&self.allowed_algs),
        )?;
        let claims = verify_id_token(
            &VerifyIdTokenOptions {
                id_token,
                jwks_uri,
                issuer: &doc.issuer,
                audience: &self.client_id,
                nonce: session.nonce.as_deref(),
                nonce_required: false,
                clock_tolerance_seconds: self.clock_skew_seconds,
                max_age_seconds: None,
                algorithms: &algs,
            },
            &self.jwks,
        )
        .await?;

        if claims.get("sub").and_then(Value::as_str) != Some(session.user.sub.as_str()) {
            return Err(AidError::token(
                "ID token subject does not match the current session",
            ));
        }
        if let Ok(mut guard) = self.inner.lock() {
            guard.verified_claims = Some((id_token.to_string(), claims.clone()));
        }
        Ok(Some(claims))
    }

    /// Refresh tokens with single-flight deduplication and logout-epoch race protection.
    pub async fn refresh(&self) -> AidResult<AidSession> {
        let existing = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AidError::session("Client lock poisoned"))?;
            if let Some(rx) = &guard.in_flight_refresh {
                Err(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.in_flight_refresh = Some(rx);
                Ok(tx)
            }
        };

        let tx = match existing {
            Ok(tx) => tx,
            Err(mut rx) => loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Err(AidError::network("In-flight token refresh aborted"));
                }
            },
        };

        let res = self.perform_refresh().await;
        let _ = tx.send(Some(res.clone()));
        if let Ok(mut guard) = self.inner.lock() {
            guard.in_flight_refresh = None;
        }
        res
    }

    async fn perform_refresh(&self) -> AidResult<AidSession> {
        let session = self
            .get_session()
            .ok_or_else(|| AidError::authentication("No authenticated session exists"))?;
        let epoch = self.inner.lock().map(|g| g.session_epoch).unwrap_or(0);

        let Some(prev_rt) = session.tokens.refresh_token.clone() else {
            self.clear_session("local");
            return Err(AidError::authentication(
                "The current session does not contain a refresh token",
            ));
        };

        let doc = self.discovery.get(&self.issuer, false).await?;
        if !doc.grant_types_supported.is_empty()
            && !doc.grant_types_supported.iter().any(|g| g == "refresh_token")
        {
            return Err(AidError::authentication(
                "The identity provider does not advertise refresh_token support",
            ));
        }

        self.set_state(AidSessionState {
            status: AidSessionStatus::Refreshing,
            session: Some(session.clone()),
            error: None,
        });

        let scope_owned = session.tokens.scope.clone();
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", prev_rt.as_str()),
            ("client_id", self.client_id.as_str()),
        ];
        if let Some(sc) = scope_owned.as_deref() {
            form.push(("scope", sc));
        }

        let refresh_headers =
            self.dpop_headers(Method::POST.as_str(), &doc.token_endpoint, "")?;
        let mut tokens = match post_token_form(
            &self.http_client,
            &doc.token_endpoint,
            &form,
            &refresh_headers,
            self.request_timeout,
            Some(&prev_rt),
        )
        .await
        {
            Ok(t) => t,
            Err(err) => {
                if err.code == AidErrorCode::TokenError
                    && err.oauth_error.as_deref() == Some("invalid_grant")
                {
                    if let Some(concurrent) = self.get_session() {
                        if concurrent.user.sub == session.user.sub
                            && (concurrent.tokens.refresh_token.as_deref() != Some(prev_rt.as_str())
                                || concurrent.tokens.access_token != session.tokens.access_token)
                        {
                            self.update_state_from_session(Some(&concurrent));
                            return Ok(concurrent);
                        }
                    }
                    self.emit_event(AidEvent::Error {
                        operation: "refresh",
                        message: err.to_string(),
                    });
                    self.clear_session("invalid-grant");
                } else {
                    self.emit_event(AidEvent::Error {
                        operation: "refresh",
                        message: err.to_string(),
                    });
                    self.set_state(AidSessionState {
                        status: AidSessionStatus::RefreshFailed,
                        session: self.get_session(),
                        error: Some(err.to_string()),
                    });
                }
                return Err(err);
            }
        };

        let mut user = session.user.clone();
        let mut auth_time = session.auth_time;
        let refreshed_id_token = tokens.id_token.clone();
        if let Some(id_token) = refreshed_id_token.as_deref() {
            let jwks_uri = doc
                .jwks_uri
                .as_deref()
                .ok_or_else(|| AidError::discovery("Discovery document is missing \"jwks_uri\""))?;
            let algs = resolve_signing_algorithms(
                &doc.id_token_signing_alg_values_supported,
                Some(&self.allowed_algs),
            )?;
            let claims = verify_id_token(
                &VerifyIdTokenOptions {
                    id_token,
                    jwks_uri,
                    issuer: &doc.issuer,
                    audience: &self.client_id,
                    nonce: session.nonce.as_deref(),
                    nonce_required: false,
                    clock_tolerance_seconds: self.clock_skew_seconds,
                    max_age_seconds: None,
                    algorithms: &algs,
                },
                &self.jwks,
            )
            .await?;

            if claims.get("sub").and_then(Value::as_str) != Some(session.user.sub.as_str()) {
                return Err(AidError::token(
                    "Refreshed ID token subject does not match the current session",
                ));
            }
            user = user_from_claims(&claims)?;
            if let Some(at) = claims
                .get("auth_time")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
            {
                auth_time = Some(at as i64);
            }
            if let Ok(mut guard) = self.inner.lock() {
                guard.verified_claims = Some((id_token.to_string(), claims));
            }
        } else if session.tokens.id_token.is_some() {
            tokens.id_token = session.tokens.id_token.clone();
        }

        if let Ok(guard) = self.inner.lock() {
            if guard.session_epoch != epoch {
                return Err(AidError::authentication(
                    "Session ended while token refresh was in progress",
                ));
            }
        }

        let rotated = tokens
            .refresh_token
            .as_deref()
            .map(|rt| rt != prev_rt)
            .unwrap_or(false);
        let refreshed = AidSession {
            user,
            tokens,
            nonce: session.nonce,
            auth_time,
            issuer: Some(self.issuer.clone()),
            client_id: Some(self.client_id.clone()),
        };
        self.save_session(&refreshed)?;
        self.emit_event(AidEvent::Refresh {
            session: refreshed.clone(),
            rotated,
        });
        Ok(refreshed)
    }

    /// Return a fresh access token, refreshing proactively when within leeway.
    pub async fn get_valid_access_token(&self, leeway_seconds: Option<i64>) -> AidResult<Option<String>> {
        let leeway = leeway_seconds.unwrap_or(self.leeway_seconds);
        if leeway < 0 {
            return Err(AidError::configuration("leeway_seconds must be non-negative"));
        }
        let Some(session) = self.get_session() else {
            return Ok(None);
        };
        if !should_refresh_token(&session.tokens, leeway, self.unknown_expiry_interval, now_ms()) {
            return Ok(Some(session.tokens.access_token));
        }
        if session.tokens.refresh_token.is_none() {
            self.clear_session("local");
            return Ok(None);
        }
        Ok(Some(self.refresh().await?.tokens.access_token))
    }

    /// Silently recover an existing session, refreshing if expiring and a refresh token exists.
    pub async fn recover_session(&self) -> Option<AidSession> {
        let Some(session) = self.get_session() else {
            self.set_state(AidSessionState {
                status: AidSessionStatus::Unauthenticated,
                session: None,
                error: None,
            });
            return None;
        };
        if !should_refresh_token(
            &session.tokens,
            self.leeway_seconds,
            self.unknown_expiry_interval,
            now_ms(),
        ) {
            self.update_state_from_session(Some(&session));
            return Some(session);
        }
        if session.tokens.refresh_token.is_none() {
            self.update_state_from_session(Some(&session));
            return None;
        }
        match self.refresh().await {
            Ok(s) => Some(s),
            Err(e) => {
                self.emit_event(AidEvent::Error {
                    operation: "recovery",
                    message: e.to_string(),
                });
                None
            }
        }
    }

    /// Fetch the OIDC UserInfo endpoint with single-flight deduplication and subject validation.
    pub async fn fetch_user_profile(&self, use_cached_session: bool) -> AidResult<AidUser> {
        let session = self
            .get_session()
            .ok_or_else(|| AidError::authentication("No authenticated session exists"))?;
        if use_cached_session {
            return Ok(session.user);
        }

        let existing = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AidError::session("Client lock poisoned"))?;
            if let Some(rx) = &guard.in_flight_profile {
                Err(rx.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                guard.in_flight_profile = Some(rx);
                Ok(tx)
            }
        };

        let tx = match existing {
            Ok(tx) => tx,
            Err(mut rx) => loop {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                if rx.changed().await.is_err() {
                    return Err(AidError::profile("In-flight profile fetch aborted"));
                }
            },
        };

        let res = self.perform_fetch_profile(&session).await;
        let _ = tx.send(Some(res.clone()));
        if let Ok(mut guard) = self.inner.lock() {
            guard.in_flight_profile = None;
        }
        res
    }

    async fn perform_fetch_profile(&self, session: &AidSession) -> AidResult<AidUser> {
        let doc = self.discovery.get(&self.issuer, false).await?;
        let ep = doc.userinfo_endpoint.as_deref().ok_or_else(|| {
            AidError::profile("The identity provider does not advertise userinfo_endpoint")
        })?;
        let token = self
            .get_valid_access_token(None)
            .await?
            .ok_or_else(|| AidError::authentication("No usable access token for UserInfo"))?;

        let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
        headers.extend(self.authorization_headers(Method::GET.as_str(), ep, &token)?);
        let resp = request_with_retry(
            &self.http_client,
            Method::GET,
            ep,
            &headers,
            None,
            self.request_timeout,
            DEFAULT_MAX_RESPONSE_BYTES,
            RetryPolicy {
                max_retries: self.max_retries,
                ..RetryPolicy::default()
            },
        )
        .await
        .map_err(|e| {
            AidError::profile("UserInfo request failed")
                .with_detail(e)
                .with_retryable(true)
        })?;

        if resp.status == 401 || resp.status == 403 {
            return Err(AidError::authentication(format!(
                "UserInfo rejected access token (HTTP {})",
                resp.status
            )));
        }
        if !(200..300).contains(&resp.status) {
            return Err(
                AidError::profile(format!("UserInfo failed: HTTP {}", resp.status))
                    .with_retryable(is_retryable_status(resp.status)),
            );
        }

        let payload: Map<String, Value> = serde_json::from_slice(&resp.body)
            .map_err(|e| AidError::profile("UserInfo response was invalid JSON").with_detail(e))?;
        let sub = payload
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AidError::profile("UserInfo response is missing \"sub\""))?;
        if sub != session.user.sub {
            return Err(AidError::authentication(
                "UserInfo subject does not match the current session",
            ));
        }

        let user = user_from_claims(&payload)?;
        let latest = self.get_session().unwrap_or_else(|| session.clone());
        if latest.user.sub != user.sub {
            return Err(AidError::profile(
                "Session subject changed while profile request was in flight",
            ));
        }
        self.save_session(&AidSession {
            user: user.clone(),
            tokens: latest.tokens,
            nonce: latest.nonce,
            auth_time: latest.auth_time,
            issuer: Some(self.issuer.clone()),
            client_id: Some(self.client_id.clone()),
        })?;
        Ok(user)
    }

    /// Start a device authorization (RFC 8628 §3.1) and return the code the
    /// person must enter (`formatted_user_code`) plus the verification URI
    /// they enter it at. The device code inside the result is a secret and
    /// must never be logged.
    pub async fn request_device_authorization(&self) -> AidResult<DeviceAuthorization> {
        self.require_open()?;
        let doc = self.discovery.get(&self.issuer, false).await?;
        let endpoint = doc
            .device_authorization_endpoint
            .as_deref()
            .filter(|endpoint| !endpoint.is_empty())
            .ok_or_else(|| {
                AidError::discovery(
                    "Discovery document is missing \"device_authorization_endpoint\"",
                )
            })?;

        let form = encode_form(&[
            ("client_id", self.client_id.as_str()),
            ("scope", self.scope.as_str()),
        ]);
        let mut headers = vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        headers.extend(self.dpop_headers(Method::POST.as_str(), endpoint, "")?);

        let resp = request_with_retry(
            &self.http_client,
            Method::POST,
            endpoint,
            &headers,
            Some(form.as_bytes()),
            self.request_timeout,
            MAX_TOKEN_RESPONSE_BYTES,
            RetryPolicy::default(), // Never retry token-endpoint POSTs.
        )
        .await
        .map_err(|e| AidError::token("Device authorization request failed").with_detail(e))?;

        let payload: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(|e| {
            AidError::token("Device authorization response was not valid JSON").with_detail(e)
        })?;
        if !(200..300).contains(&resp.status) {
            let oauth_err = payload
                .get("error")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let mut msg = "Device authorization error".to_string();
            if let Some(code) = oauth_err.as_deref() {
                msg.push_str(&format!(": {code}"));
            }
            if let Some(desc) = payload
                .get("error_description")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                msg.push_str(&format!(" — {desc}"));
            }
            let mut err = AidError::token(msg);
            if let Some(code) = oauth_err {
                err = err.with_oauth_error(code);
            }
            return Err(err);
        }
        parse_device_authorization(&payload, now_ms())
    }

    /// Poll the token endpoint with the device grant until the person
    /// approves (session saved via the normal path, login method
    /// `"device"`), denies, the code expires, [`Self::cancel_device_authorization`]
    /// is called, or the client is closed. `authorization_pending` keeps
    /// polling; `slow_down` adds five seconds and reports
    /// [`DevicePollStatus::SlowDown`]. A poll already in flight is not
    /// duplicated: concurrent callers get an authentication error.
    pub async fn poll_device_token(
        &self,
        authorization: &DeviceAuthorization,
        options: Option<&DevicePollOptions>,
    ) -> AidResult<AidSession> {
        self.require_open()?;
        if authorization.device_code.is_empty() {
            return Err(AidError::configuration(
                "Device authorization is missing its device code",
            ));
        }

        let (epoch, mut cancel_rx) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AidError::session("Client lock poisoned"))?;
            if guard.closed {
                return Err(AidError::configuration("Client has been closed"));
            }
            if guard.device_polling {
                return Err(AidError::authentication(
                    "A device authorization poll is already in progress",
                ));
            }
            guard.device_polling = true;
            guard.device_epoch += 1;
            let epoch = guard.device_epoch;
            let (tx, rx) = watch::channel(false);
            guard.device_cancel = Some(tx);
            (epoch, rx)
        };

        let result = self
            .poll_device_token_inner(authorization, options, &mut cancel_rx, epoch)
            .await;

        if let Ok(mut guard) = self.inner.lock() {
            if guard.device_epoch == epoch {
                guard.device_polling = false;
                guard.device_cancel = None;
                guard.device_epoch += 1;
            }
        }
        result
    }

    async fn poll_device_token_inner(
        &self,
        authorization: &DeviceAuthorization,
        options: Option<&DevicePollOptions>,
        cancel_rx: &mut watch::Receiver<bool>,
        epoch: u64,
    ) -> AidResult<AidSession> {
        let cancelled_error = || AidError::network("Device poll cancelled");
        let mut interval_seconds = options
            .and_then(|o| o.interval_seconds)
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(authorization.interval_seconds);
        if !interval_seconds.is_finite() || interval_seconds <= 0.0 {
            interval_seconds = 5.0;
        }
        let expires_at = authorization.expires_at;
        let on_poll = options.and_then(|o| o.on_poll.clone());
        let emit = |status: DevicePollStatus, interval: f64| {
            if let Some(cb) = on_poll.as_ref() {
                let update = DevicePollUpdate {
                    status,
                    interval_seconds: interval,
                    expires_at,
                };
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(update)));
            }
        };
        let is_current = |client: &AidClientInner| {
            client
                .inner
                .lock()
                .map(|g| g.device_epoch == epoch && g.device_polling && !g.closed)
                .unwrap_or(false)
        };

        let doc = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => return Err(cancelled_error()),
            result = self.discovery.get(&self.issuer, false) => result?,
        };
        let token_endpoint = doc.token_endpoint.clone();

        loop {
            if *cancel_rx.borrow() || !is_current(self) {
                return Err(cancelled_error());
            }
            if expires_at > 0 && now_ms() >= expires_at {
                return Err(
                    AidError::token("Device code expired before approval")
                        .with_oauth_error("expired_token"),
                );
            }
            emit(DevicePollStatus::Pending, interval_seconds);

            let form = encode_form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", authorization.device_code.as_str()),
                ("client_id", self.client_id.as_str()),
            ]);
            let mut headers = vec![
                (
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                ),
                ("Accept".to_string(), "application/json".to_string()),
            ];
            headers.extend(self.dpop_headers(
                Method::POST.as_str(),
                &token_endpoint,
                "",
            )?);

            let resp = tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|cancelled| *cancelled) => return Err(cancelled_error()),
                result = request_with_retry(
                    &self.http_client,
                    Method::POST,
                    &token_endpoint,
                    &headers,
                    Some(form.as_bytes()),
                    self.request_timeout,
                    MAX_TOKEN_RESPONSE_BYTES,
                    RetryPolicy::default(),
                ) => result.map_err(|e| AidError::token("Device token poll failed").with_detail(e))?,
            };

            let payload: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(|e| {
                AidError::token("Device token response was not valid JSON").with_detail(e)
            })?;

            if (200..300).contains(&resp.status) {
                let tokens = normalize_token_response(&payload, None, now_ms())?;
                let id_token = tokens
                    .id_token
                    .as_deref()
                    .ok_or_else(|| AidError::token("Token response is missing \"id_token\""))?;
                let jwks_uri = doc.jwks_uri.as_deref().ok_or_else(|| {
                    AidError::discovery("Discovery document is missing \"jwks_uri\"")
                })?;
                let algs = resolve_signing_algorithms(
                    &doc.id_token_signing_alg_values_supported,
                    Some(&self.allowed_algs),
                )?;
                let claims = verify_id_token(
                    &VerifyIdTokenOptions {
                        id_token,
                        jwks_uri,
                        issuer: &doc.issuer,
                        audience: &self.client_id,
                        nonce: None,
                        nonce_required: false,
                        clock_tolerance_seconds: self.clock_skew_seconds,
                        max_age_seconds: None,
                        algorithms: &algs,
                    },
                    &self.jwks,
                )
                .await?;
                let user = user_from_claims(&claims)?;
                let auth_time = claims
                    .get("auth_time")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite())
                    .map(|v| v as i64);

                if *cancel_rx.borrow() || !is_current(self) {
                    return Err(AidError::authentication(
                        "Device poll was cancelled before approval completed",
                    ));
                }
                emit(DevicePollStatus::ApprovedOnPhone, interval_seconds);
                // An observer may have cancelled synchronously during the
                // approval emission; a cancelled poll never saves a session.
                if *cancel_rx.borrow() || !is_current(self) {
                    return Err(AidError::authentication(
                        "Device poll was cancelled before approval completed",
                    ));
                }

                if let Ok(mut guard) = self.inner.lock() {
                    guard.verified_claims = Some((id_token.to_string(), claims));
                }
                let session = AidSession {
                    user,
                    tokens,
                    nonce: None,
                    auth_time,
                    issuer: Some(self.issuer.clone()),
                    client_id: Some(self.client_id.clone()),
                };
                self.save_session_with_force(&session, true)?;
                self.emit_event(AidEvent::Login {
                    session: session.clone(),
                    method: "device",
                });
                self.logger.info(
                    "device.approved",
                    "Device authorization approved; session established",
                    Some(json!({ "subject": session.user.sub })),
                );
                return Ok(session);
            }

            let Some(code) = device_error_from_payload(&payload) else {
                let oauth_err = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let mut msg = format!("Device token error (HTTP {})", resp.status);
                if let Some(code) = oauth_err.as_deref() {
                    msg.push_str(&format!(": {code}"));
                }
                if let Some(desc) = payload
                    .get("error_description")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    msg.push_str(&format!(" — {desc}"));
                }
                let mut err = AidError::token(msg);
                if let Some(code) = oauth_err {
                    err = err.with_oauth_error(code);
                }
                return Err(err);
            };

            match code {
                "authorization_pending" => {
                    // Approved on another device (e.g. the signed-in Ace ID
                    // app with a number match) is indistinguishable on the
                    // wire; the observer already received Pending.
                }
                "slow_down" => {
                    interval_seconds += 5.0;
                    emit(DevicePollStatus::SlowDown, interval_seconds);
                }
                "access_denied" => {
                    return Err(AidError::token(
                        "The person denied the device authorization",
                    )
                    .with_oauth_error(code));
                }
                "expired_token" => {
                    return Err(
                        AidError::token("The device code expired before approval")
                            .with_oauth_error(code),
                    );
                }
                _ => unreachable!("device_error_from_payload only returns known codes"),
            }

            tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|cancelled| *cancelled) => return Err(cancelled_error()),
                _ = tokio::time::sleep(Duration::from_secs_f64(interval_seconds)) => {}
            }
        }
    }

    /// Cancel an in-flight device poll, reporting whether one was active.
    /// Cancellation also drops a just-arrived approval: a cancelled poll
    /// never creates a session.
    pub fn cancel_device_authorization(&self) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if !guard.device_polling {
            return false;
        }
        guard.device_polling = false;
        guard.device_epoch += 1;
        if let Some(tx) = guard.device_cancel.as_ref() {
            let _ = tx.send(true);
        }
        true
    }

    /// Adopt externally obtained tokens after verifying the ID token
    /// (issuer, audience, expiry). When `user` is supplied, its subject
    /// must match the verified ID token. The login is reported with
    /// method `"import"`.
    pub async fn import_session(
        &self,
        mut tokens: AidTokens,
        user: Option<&AidUser>,
    ) -> AidResult<AidSession> {
        let id_token = tokens.id_token.as_deref().ok_or_else(|| {
            AidError::configuration("Import requires both an access token and an ID token")
        })?;
        if tokens.access_token.is_empty() {
            return Err(AidError::configuration(
                "Import requires both an access token and an ID token",
            ));
        }

        let doc = self.discovery.get(&self.issuer, false).await?;
        let jwks_uri = doc.jwks_uri.as_deref().ok_or_else(|| {
            AidError::discovery("Discovery document is missing \"jwks_uri\"")
        })?;
        let algs = resolve_signing_algorithms(
            &doc.id_token_signing_alg_values_supported,
            Some(&self.allowed_algs),
        )?;
        let claims = verify_id_token(
            &VerifyIdTokenOptions {
                id_token,
                jwks_uri,
                issuer: &doc.issuer,
                audience: &self.client_id,
                nonce: None,
                nonce_required: false,
                clock_tolerance_seconds: self.clock_skew_seconds,
                max_age_seconds: None,
                algorithms: &algs,
            },
            &self.jwks,
        )
        .await?;
        let verified_user = user_from_claims(&claims)?;
        if let Some(expected) = user {
            if !expected.sub.is_empty() && expected.sub != verified_user.sub {
                return Err(AidError::token(
                    "Imported user subject does not match the ID token",
                ));
            }
        }

        if tokens.token_type.trim().is_empty() {
            tokens.token_type = "Bearer".to_string();
        }
        if tokens.obtained_at <= 0 {
            tokens.obtained_at = now_ms();
        }
        if tokens.expires_at.is_none() {
            if let Some(expires_in) = tokens
                .expires_in
                .filter(|v| v.is_finite() && *v >= 0.0)
            {
                tokens.expires_at =
                    Some(tokens.obtained_at + (expires_in * 1000.0) as i64);
            } else if let Some(exp) = claims
                .get("exp")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
            {
                tokens.expires_at = Some((exp * 1000.0) as i64);
            }
        }
        let auth_time = claims
            .get("auth_time")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .map(|v| v as i64);

        if let Ok(mut guard) = self.inner.lock() {
            guard.verified_claims = Some((id_token.to_string(), claims));
        }
        let session = AidSession {
            user: verified_user,
            tokens,
            nonce: None,
            auth_time,
            issuer: Some(self.issuer.clone()),
            client_id: Some(self.client_id.clone()),
        };
        self.save_session_with_force(&session, true)?;
        self.emit_event(AidEvent::Login {
            session: session.clone(),
            method: "import",
        });
        Ok(session)
    }

    /// Execute an HTTP request attaching Bearer token ONLY to allowlisted origins, retrying once on 401.
    pub async fn authorized_request(
        &self,
        method: Method,
        url: &str,
        allowed_origins: Option<&[String]>,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        retry_on_unauthorized: bool,
    ) -> AidResult<HttpResponse> {
        let mut allowed = HashSet::new();
        match allowed_origins {
            Some(list) => {
                for raw in list {
                    if let Ok(u) = Url::parse(raw) {
                        allowed.insert(url_origin(&u));
                    }
                }
            }
            None => {
                if let Ok(u) = Url::parse(&self.redirect_uri) {
                    allowed.insert(url_origin(&u));
                }
            }
        }

        let permitted = Url::parse(url)
            .ok()
            .map(|u| allowed.contains(&url_origin(&u)))
            .unwrap_or(false);

        if !permitted {
            return request_with_retry(
                &self.http_client,
                method,
                url,
                headers,
                body,
                self.request_timeout,
                DEFAULT_MAX_RESPONSE_BYTES,
                RetryPolicy::default(),
            )
            .await;
        }

        let Some(token) = self.get_valid_access_token(None).await? else {
            return request_with_retry(
                &self.http_client,
                method,
                url,
                headers,
                body,
                self.request_timeout,
                DEFAULT_MAX_RESPONSE_BYTES,
                RetryPolicy::default(),
            )
            .await;
        };

        let mut first_headers = headers.to_vec();
        first_headers.extend(self.authorization_headers(method.as_str(), url, &token)?);
        let first = request_with_retry(
            &self.http_client,
            method.clone(),
            url,
            &first_headers,
            body,
            self.request_timeout,
            DEFAULT_MAX_RESPONSE_BYTES,
            RetryPolicy::default(),
        )
        .await?;

        if first.status != 401 || !retry_on_unauthorized {
            return Ok(first);
        }

        let Ok(refreshed) = self.refresh().await else {
            return Ok(first);
        };
        if refreshed.tokens.access_token.is_empty() || refreshed.tokens.access_token == token {
            return Ok(first);
        }

        let mut retry_headers = headers.to_vec();
        retry_headers.extend(self.authorization_headers(
            method.as_str(),
            url,
            &refreshed.tokens.access_token,
        )?);
        request_with_retry(
            &self.http_client,
            method,
            url,
            &retry_headers,
            body,
            self.request_timeout,
            DEFAULT_MAX_RESPONSE_BYTES,
            RetryPolicy::default(),
        )
        .await
    }

    /// Clear local session, best-effort revoke refresh token, and return end-session URL if advertised.
    pub async fn sign_out(&self, redirect_to: Option<&str>) -> AidResult<Option<String>> {
        self.sign_out_with_options(&AidSignOutOptions {
            redirect_to,
            revoke: true,
        })
        .await
    }

    /// Sign out with options. Any in-flight device poll is cancelled first;
    /// local sign-out proceeds even when revocation was skipped or failed.
    /// The outcome is reported by `last_sign_out_revoked`.
    pub async fn sign_out_with_options(
        &self,
        options: &AidSignOutOptions<'_>,
    ) -> AidResult<Option<String>> {
        let redirect_to = options.redirect_to;
        self.cancel_device_authorization();
        let session = self.get_session();
        self.clear_session("local");
        let _ = self.storage.remove(&self.transaction_key);

        let safe_redirect = match redirect_to {
            Some(r) if !r.trim().is_empty() => Some(validate_post_logout_redirect(
                r,
                &self.redirect_uri,
                &self.additional_origins,
            )?),
            _ => None,
        };

        let mut end_session: Option<String> = None;
        self.set_last_sign_out_revoked(false);
        if let Ok(doc) = self.discovery.get(&self.issuer, false).await {
            if options.revoke {
                if let (Some(rev_ep), Some(rt)) = (
                    doc.revocation_endpoint.as_deref(),
                    session
                        .as_ref()
                        .and_then(|s| s.tokens.refresh_token.as_deref()),
                ) {
                    let form = encode_form(&[
                        ("token", rt),
                        ("client_id", &self.client_id),
                        ("token_type_hint", "refresh_token"),
                    ]);
                    let mut hdrs = vec![(
                        "Content-Type".to_string(),
                        "application/x-www-form-urlencoded".to_string(),
                    )];
                    if let Ok(proof_headers) =
                        self.dpop_headers(Method::POST.as_str(), rev_ep, "")
                    {
                        hdrs.extend(proof_headers);
                    }
                    if let Ok(resp) = request_with_retry(
                        &self.http_client,
                        Method::POST,
                        rev_ep,
                        &hdrs,
                        Some(form.as_bytes()),
                        self.request_timeout,
                        MAX_TOKEN_RESPONSE_BYTES,
                        RetryPolicy::default(),
                    )
                    .await
                    {
                        if (200..300).contains(&resp.status) {
                            self.set_last_sign_out_revoked(true);
                        }
                    }
                }
            }
            end_session = doc.end_session_endpoint;
        }

        if let Some(ep) = end_session {
            if let Ok(mut u) = Url::parse(&ep) {
                {
                    let mut qp = u.query_pairs_mut();
                    if let Some(id_tok) = session.as_ref().and_then(|s| s.tokens.id_token.as_deref()) {
                        qp.append_pair("id_token_hint", id_tok);
                    }
                    if let Some(redir) = safe_redirect.as_deref() {
                        qp.append_pair("post_logout_redirect_uri", redir);
                    }
                }
                return Ok(Some(u.to_string()));
            }
        }
        Ok(safe_redirect)
    }

    /// Run static configuration checks plus live OIDC discovery checks.
    pub async fn validate_configuration(&self) -> AidConfigReport {
        let mut checks = validate_aid_config(&self.raw_config).checks;
        match self.discovery.get(&self.issuer, true).await {
            Ok(doc) => {
                checks.push(AidConfigCheck {
                    name: "discovery".to_string(),
                    status: "pass",
                    message: format!("Discovery succeeded for {}.", doc.issuer),
                });
                let pkce_ok = doc.code_challenge_methods_supported.is_empty()
                    || doc
                        .code_challenge_methods_supported
                        .iter()
                        .any(|m| m == "S256");
                checks.push(AidConfigCheck {
                    name: "pkce-s256".to_string(),
                    status: if pkce_ok { "pass" } else { "fail" },
                    message: if pkce_ok {
                        "S256 PKCE supported.".to_string()
                    } else {
                        "Provider does not advertise S256 PKCE.".to_string()
                    },
                });
                checks.push(AidConfigCheck {
                    name: "jwks".to_string(),
                    status: if doc.jwks_uri.is_some() { "pass" } else { "fail" },
                    message: if doc.jwks_uri.is_some() {
                        "JWKS endpoint present.".to_string()
                    } else {
                        "Discovery document is missing jwks_uri.".to_string()
                    },
                });
                match resolve_signing_algorithms(
                    &doc.id_token_signing_alg_values_supported,
                    Some(&self.allowed_algs),
                ) {
                    Ok(_) => checks.push(AidConfigCheck {
                        name: "signing-algorithm".to_string(),
                        status: "pass",
                        message: "Accepted asymmetric signing algorithm advertised.".to_string(),
                    }),
                    Err(e) => checks.push(AidConfigCheck {
                        name: "signing-algorithm".to_string(),
                        status: "fail",
                        message: e.to_string(),
                    }),
                }
            }
            Err(e) => checks.push(AidConfigCheck {
                name: "discovery".to_string(),
                status: "fail",
                message: e.to_string(),
            }),
        }
        summarize_checks(checks)
    }

    pub fn close(&self) {
        self.cancel_device_authorization();
        self.stop_proactive_refresh();
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
            guard.state_listeners.clear();
            guard.event_listeners.clear();
            guard.verified_claims = None;
        }
    }

    fn is_closed(&self) -> bool {
        self.inner.lock().map(|g| g.closed).unwrap_or(false)
    }

    fn require_open(&self) -> AidResult<()> {
        if self.is_closed() {
            return Err(AidError::configuration("Client has been closed"));
        }
        Ok(())
    }

    /// Whether the most recent sign-out revoked the refresh token at the
    /// revocation endpoint (HTTP 2xx).
    pub fn last_sign_out_revoked(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.last_sign_out_revoked)
            .unwrap_or(false)
    }

    fn set_last_sign_out_revoked(&self, revoked: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_sign_out_revoked = revoked;
        }
    }

    /// Mint a DPoP proof when enabled. The key pair is generated lazily,
    /// kept in memory only, and never persisted or logged.
    fn dpop_proof(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
    ) -> AidResult<Option<String>> {
        if !self.dpop_enabled {
            return Ok(None);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AidError::session("Client lock poisoned"))?;
        if guard.dpop_key.is_none() && guard.dpop_key_error.is_none() {
            match create_dpop_key_pair() {
                Ok(key) => guard.dpop_key = Some(key),
                Err(err) => guard.dpop_key_error = Some(err),
            }
        }
        if let Some(err) = &guard.dpop_key_error {
            return Err(err.clone());
        }
        let key = guard
            .dpop_key
            .as_ref()
            .ok_or_else(|| AidError::token("DPoP key is unavailable"))?;
        Ok(Some(key.create_dpop_proof(method, url, access_token, now_ms())?))
    }

    fn dpop_headers(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
    ) -> AidResult<Vec<(String, String)>> {
        match self.dpop_proof(method, url, access_token)? {
            Some(proof) => Ok(vec![("DPoP".to_string(), proof)]),
            None => Ok(Vec::new()),
        }
    }

    /// Authorization (+ DPoP proof) headers for a stored-session token.
    fn authorization_headers(
        &self,
        method: &str,
        url: &str,
        token: &str,
    ) -> AidResult<Vec<(String, String)>> {
        let token_type = self
            .get_session()
            .map(|s| s.tokens.token_type)
            .unwrap_or_else(|| "Bearer".to_string());
        let mut headers = vec![(
            "Authorization".to_string(),
            format!("{} {token}", authorization_scheme(&token_type)),
        )];
        if self.dpop_enabled && is_dpop_bound_token(&token_type) {
            headers.extend(self.dpop_headers(method, url, token)?);
        }
        Ok(headers)
    }

    fn stop_proactive_refresh(&self) {
        let task = match self.inner.lock() {
            Ok(mut guard) => {
                guard.proactive_generation += 1;
                guard.proactive_task.take()
            }
            Err(_) => None,
        };
        drop(task);
    }

    /// (Re)arm the single proactive-refresh timer. It arms only while a
    /// state observer is attached, at `expires_at - refresh_ahead_seconds`,
    /// and fires the existing single-flight `refresh`. Superseded timers are
    /// invalidated by generation rather than aborted, so a timer that is
    /// currently executing a refresh can never cancel itself.
    fn schedule_proactive_refresh(&self) {
        let (closed, has_listeners, status) = match self.inner.lock() {
            Ok(guard) => (
                guard.closed,
                !guard.state_listeners.is_empty(),
                guard.state.status,
            ),
            Err(_) => return,
        };
        if closed
            || !has_listeners
            || status == AidSessionStatus::RefreshFailed
            || status == AidSessionStatus::Expired
        {
            self.stop_proactive_refresh();
            return;
        }
        let Some(session) = self.get_session() else {
            self.stop_proactive_refresh();
            return;
        };
        let (Some(_refresh_token), Some(expires_at)) = (
            session.tokens.refresh_token.as_deref(),
            session.tokens.expires_at,
        ) else {
            self.stop_proactive_refresh();
            return;
        };
        let Some(weak) = self.self_weak.get().cloned() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let delay_ms = (expires_at - now_ms() - self.refresh_ahead_seconds * 1000).max(0);
        let generation = match self.inner.lock() {
            Ok(mut guard) => {
                guard.proactive_generation += 1;
                guard.proactive_generation
            }
            Err(_) => return,
        };
        let task = handle.spawn(async move {
            tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
            let Some(client) = weak.upgrade() else {
                return;
            };
            let stale = client
                .inner
                .lock()
                .map(|g| g.closed || g.proactive_generation != generation)
                .unwrap_or(true);
            if stale {
                return;
            }
            let _ = client.refresh().await;
        });
        if let Ok(mut guard) = self.inner.lock() {
            if guard.proactive_generation == generation {
                guard.proactive_task = Some(task);
            }
        }
    }

    fn save_session(&self, session: &AidSession) -> AidResult<()> {
        self.save_session_with_force(session, false)
    }

    fn save_session_with_force(&self, session: &AidSession, force: bool) -> AidResult<()> {
        let mut stamped = session.clone();
        stamped.issuer = Some(self.issuer.clone());
        stamped.client_id = Some(self.client_id.clone());
        if !force {
            if let Some(existing) = self.get_session() {
                if existing.user.sub == stamped.user.sub
                    && stamped.tokens.obtained_at > 0
                    && existing.tokens.obtained_at > 0
                    && stamped.tokens.obtained_at < existing.tokens.obtained_at
                {
                    self.update_state_from_session(Some(&existing));
                    return Ok(());
                }
            }
        }
        let encoded = serde_json::to_string(&stamped)
            .map_err(|e| AidError::storage("Failed to serialize session").with_detail(e))?;
        self.storage.set(&self.session_key, &encoded)?;
        self.update_state_from_session(Some(&stamped));
        Ok(())
    }

    fn clear_session(&self, reason: &'static str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.session_epoch += 1;
            guard.verified_claims = None;
        }
        let _ = self.storage.remove(&self.session_key);
        self.set_state(AidSessionState {
            status: AidSessionStatus::Unauthenticated,
            session: None,
            error: None,
        });
        self.emit_event(AidEvent::Logout { reason });
    }

    fn update_state_from_session(&self, session: Option<&AidSession>) -> AidSessionState {
        let next = derive_session_state(session, self.leeway_seconds, now_ms());
        self.set_state(next)
    }

    fn set_state(&self, next: AidSessionState) -> AidSessionState {
        let listeners: Vec<StateListener> = {
            let Ok(mut guard) = self.inner.lock() else {
                return next;
            };
            let same = guard.state.status == next.status
                && guard
                    .state
                    .session
                    .as_ref()
                    .map(|s| (&s.tokens.access_token, &s.user.sub))
                    == next
                        .session
                        .as_ref()
                        .map(|s| (&s.tokens.access_token, &s.user.sub));
            if same {
                return guard.state.clone();
            }
            guard.state = next.clone();
            guard.state_listeners.values().cloned().collect()
        };
        for cb in listeners {
            cb(next.clone());
        }
        self.schedule_proactive_refresh();
        next
    }

    fn emit_event(&self, event: AidEvent) {
        let listeners: Vec<EventListener> = self
            .inner
            .lock()
            .map(|g| g.event_listeners.values().cloned().collect())
            .unwrap_or_default();
        for cb in listeners {
            cb(event.clone());
        }
    }

    fn load_transaction(&self) -> Option<AuthTransaction> {
        let raw = self.storage.get(&self.transaction_key).ok().flatten()?;
        let Ok(tx) = serde_json::from_str::<AuthTransaction>(&raw) else {
            let _ = self.storage.remove(&self.transaction_key);
            return None;
        };
        if tx.state.is_empty()
            || tx.nonce.is_empty()
            || tx.code_verifier.is_empty()
            || tx.redirect_uri.is_empty()
            || tx.created_at <= 0
        {
            let _ = self.storage.remove(&self.transaction_key);
            return None;
        }
        if let Some(rt) = tx.return_to.as_deref() {
            if normalize_return_to(Some(rt), &tx.redirect_uri, &self.additional_origins).is_err() {
                let _ = self.storage.remove(&self.transaction_key);
                return None;
            }
        }
        Some(tx)
    }

    fn clear_transaction_for_state(&self, state: &str) {
        if let Some(tx) = self.load_transaction() {
            let eq: bool = tx.state.as_bytes().ct_eq(state.as_bytes()).into();
            if eq {
                let _ = self.storage.remove(&self.transaction_key);
            }
        }
    }
}

/// Confidential OIDC server client using HTTP Basic client authentication.
pub struct AidServerClient {
    issuer: String,
    client_id: String,
    client_secret: String,
    scope: String,
    request_timeout: Duration,
    allowed_algs: Vec<String>,
    http_client: Client,
    discovery: DiscoveryCache,
    jwks: JwksCache,
    dpop_enabled: bool,
    dpop_key: Mutex<Option<DpopKeyPair>>,
    dpop_key_error: Mutex<Option<AidError>>,
}

impl AidServerClient {
    pub fn new(config: AidServerConfig) -> AidResult<Self> {
        if config.client_id.trim().is_empty() {
            return Err(AidError::configuration("client_id is required"));
        }
        if config.client_secret.is_empty() {
            return Err(AidError::configuration("client_secret is required"));
        }
        if config.request_timeout.is_zero() {
            return Err(AidError::configuration("request_timeout must be greater than zero"));
        }
        if config.max_retries > 5 {
            return Err(AidError::configuration("max_retries must be between 0 and 5"));
        }
        let issuer = normalize_issuer(&config.issuer)?;
        let http_client = config.http_client.unwrap_or_else(default_http_client);
        let allowed_algs = config.allowed_signing_algorithms.unwrap_or_else(|| {
            DEFAULT_ALLOWED_SIGNING_ALGORITHMS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });
        let discovery = DiscoveryCache::new(
            DEFAULT_DISCOVERY_CACHE_TTL,
            config.request_timeout,
            RetryPolicy {
                max_retries: config.max_retries,
                ..RetryPolicy::default()
            },
            http_client.clone(),
        );
        let jwks = JwksCache::new(config.request_timeout, http_client.clone());

        Ok(Self {
            issuer,
            client_id: config.client_id,
            client_secret: config.client_secret,
            scope: config.scope,
            request_timeout: config.request_timeout,
            allowed_algs,
            http_client,
            discovery,
            jwks,
            dpop_enabled: config.dpop,
            dpop_key: Mutex::new(None),
            dpop_key_error: Mutex::new(None),
        })
    }

    fn dpop_proof(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
    ) -> AidResult<Option<String>> {
        if !self.dpop_enabled {
            return Ok(None);
        }
        let mut guard = self
            .dpop_key
            .lock()
            .map_err(|_| AidError::session("Client lock poisoned"))?;
        if guard.is_none() {
            let mut err_guard = self
                .dpop_key_error
                .lock()
                .map_err(|_| AidError::session("Client lock poisoned"))?;
            if let Some(err) = err_guard.as_ref() {
                return Err(err.clone());
            }
            match create_dpop_key_pair() {
                Ok(key) => *guard = Some(key),
                Err(err) => {
                    *err_guard = Some(err.clone());
                    return Err(err);
                }
            }
        }
        let key = guard
            .as_ref()
            .ok_or_else(|| AidError::token("DPoP key is unavailable"))?;
        Ok(Some(key.create_dpop_proof(method, url, access_token, now_ms())?))
    }

    fn token_headers(&self, endpoint: &str) -> AidResult<Vec<(String, String)>> {
        let mut headers = vec![("Authorization".to_string(), self.basic_auth_header())];
        if let Some(proof) = self.dpop_proof(Method::POST.as_str(), endpoint, "")? {
            headers.push(("DPoP".to_string(), proof));
        }
        Ok(headers)
    }

    fn basic_auth_header(&self) -> String {
        let encoded = STANDARD.encode(format!("{}:{}", self.client_id, self.client_secret));
        format!("Basic {encoded}")
    }

    pub async fn discovery(&self) -> AidResult<DiscoveryDocument> {
        self.discovery.get(&self.issuer, false).await
    }

    pub async fn invalidate_discovery(&self) {
        self.discovery.clear().await;
    }

    pub async fn authorization_url(
        &self,
        redirect_uri: &str,
        state: &str,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        extra: Option<&BTreeMap<String, String>>,
    ) -> AidResult<String> {
        let doc = self.discovery().await?;
        let mut url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| AidError::discovery("Invalid authorization_endpoint").with_detail(e))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("response_type", "code");
            qp.append_pair("client_id", &self.client_id);
            qp.append_pair("redirect_uri", redirect_uri);
            qp.append_pair("scope", &self.scope);
            qp.append_pair("state", state);
            if let Some(n) = nonce {
                qp.append_pair("nonce", n);
            }
            if let Some(ch) = code_challenge {
                qp.append_pair("code_challenge", ch);
                qp.append_pair("code_challenge_method", "S256");
            }
            if let Some(map) = extra {
                for (k, v) in map {
                    if RESERVED_AUTH_PARAMS.contains(&k.to_ascii_lowercase().as_str()) {
                        return Err(AidError::configuration(format!(
                            "Authorization parameter \"{k}\" is reserved"
                        )));
                    }
                    qp.append_pair(k, v);
                }
            }
        }
        Ok(url.to_string())
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> AidResult<AidTokens> {
        if code.is_empty() {
            return Err(AidError::configuration("Authorization code is required"));
        }
        let parsed = Url::parse(redirect_uri)
            .map_err(|e| AidError::configuration("Invalid redirect_uri").with_detail(e))?;
        if !is_secure_url(&parsed) || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AidError::configuration(
                "redirect_uri must use HTTPS (or HTTP loopback) without credentials",
            ));
        }
        let doc = self.discovery().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(v) = code_verifier {
            form.push(("code_verifier", v));
        }
        let hdrs = self.token_headers(&doc.token_endpoint)?;
        post_token_form(
            &self.http_client,
            &doc.token_endpoint,
            &form,
            &hdrs,
            self.request_timeout,
            None,
        )
        .await
    }

    pub async fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
        nonce_required: bool,
        clock_tolerance_seconds: i64,
        max_age_seconds: Option<u64>,
    ) -> AidResult<AidUser> {
        if id_token.is_empty() {
            return Err(AidError::token("id_token is required"));
        }
        let doc = self.discovery().await?;
        let jwks_uri = doc
            .jwks_uri
            .as_deref()
            .ok_or_else(|| AidError::discovery("Discovery document is missing \"jwks_uri\""))?;
        let algs = resolve_signing_algorithms(
            &doc.id_token_signing_alg_values_supported,
            Some(&self.allowed_algs),
        )?;
        let claims = verify_id_token(
            &VerifyIdTokenOptions {
                id_token,
                jwks_uri,
                issuer: &doc.issuer,
                audience: &self.client_id,
                nonce,
                nonce_required,
                clock_tolerance_seconds,
                max_age_seconds,
                algorithms: &algs,
            },
            &self.jwks,
        )
        .await?;
        user_from_claims(&claims)
    }

    pub async fn refresh(&self, refresh_token: &str, scope: Option<&str>) -> AidResult<AidTokens> {
        if refresh_token.is_empty() {
            return Err(AidError::configuration("refresh_token is required"));
        }
        let doc = self.discovery().await?;
        if !doc.grant_types_supported.is_empty()
            && !doc.grant_types_supported.iter().any(|g| g == "refresh_token")
        {
            return Err(AidError::authentication(
                "The identity provider does not advertise refresh_token support",
            ));
        }
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        if let Some(sc) = scope {
            form.push(("scope", sc));
        }
        let hdrs = self.token_headers(&doc.token_endpoint)?;
        post_token_form(
            &self.http_client,
            &doc.token_endpoint,
            &form,
            &hdrs,
            self.request_timeout,
            Some(refresh_token),
        )
        .await
    }

    pub async fn user_info(&self, access_token: &str) -> AidResult<AidUser> {
        self.user_info_with_token_type(access_token, None).await
    }

    /// Fetch UserInfo with an explicit token type. `DPoP` selects the
    /// proof-of-possession scheme (with a proof when DPoP is enabled);
    /// anything else uses `Bearer`.
    pub async fn user_info_with_token_type(
        &self,
        access_token: &str,
        token_type: Option<&str>,
    ) -> AidResult<AidUser> {
        if access_token.is_empty() {
            return Err(AidError::authentication("access_token is required"));
        }
        let doc = self.discovery().await?;
        let ep = doc.userinfo_endpoint.as_deref().ok_or_else(|| {
            AidError::discovery("Discovery document is missing \"userinfo_endpoint\"")
        })?;
        let token_type = token_type.filter(|t| !t.trim().is_empty()).unwrap_or("Bearer");
        let mut hdrs = vec![
            (
                "Authorization".to_string(),
                format!("{} {access_token}", authorization_scheme(token_type)),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        if is_dpop_bound_token(token_type) {
            if let Some(proof) =
                self.dpop_proof(Method::GET.as_str(), ep, access_token)?
            {
                hdrs.push(("DPoP".to_string(), proof));
            }
        }
        let resp = request_with_retry(
            &self.http_client,
            Method::GET,
            ep,
            &hdrs,
            None,
            self.request_timeout,
            DEFAULT_MAX_RESPONSE_BYTES,
            RetryPolicy {
                max_retries: 1,
                ..RetryPolicy::default()
            },
        )
        .await
        .map_err(|e| AidError::authentication("UserInfo request failed").with_detail(e))?;

        if !(200..300).contains(&resp.status) {
            return Err(AidError::authentication(format!(
                "UserInfo request failed: HTTP {}",
                resp.status
            )));
        }
        let payload: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(|e| {
            AidError::authentication("UserInfo response was invalid JSON").with_detail(e)
        })?;
        user_from_claims(&payload)
    }
}

/// Post authorization parameters to the PAR endpoint (RFC 9126 §2) and
/// return the `request_uri`. Never retried: a push is not idempotent-safe
/// to replay blindly, and failures surface as typed token errors.
async fn push_authorization_request(
    client: &Client,
    par_endpoint: &str,
    params: &[(String, String)],
    timeout: Duration,
) -> AidResult<String> {
    let pairs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let encoded = encode_form(&pairs);
    let headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let resp = request_with_retry(
        client,
        Method::POST,
        par_endpoint,
        &headers,
        Some(encoded.as_bytes()),
        timeout,
        MAX_TOKEN_RESPONSE_BYTES,
        RetryPolicy::default(),
    )
    .await
    .map_err(|e| AidError::token("Pushed authorization request failed").with_detail(e))?;

    let payload: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(|e| {
        AidError::token("Pushed authorization request returned invalid JSON").with_detail(e)
    })?;
    if !(200..300).contains(&resp.status) {
        let oauth_err = payload
            .get("error")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let mut msg = "Pushed authorization request error".to_string();
        if let Some(code) = oauth_err.as_deref() {
            msg.push_str(&format!(": {code}"));
        }
        if let Some(desc) = payload
            .get("error_description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            msg.push_str(&format!(" — {desc}"));
        }
        let mut err = AidError::token(msg);
        if let Some(code) = oauth_err {
            err = err.with_oauth_error(code);
        }
        return Err(err);
    }
    payload
        .get("request_uri")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            AidError::token("Pushed authorization request response is missing \"request_uri\"")
        })
}

async fn post_token_form(
    client: &Client,
    token_endpoint: &str,
    form: &[(&str, &str)],
    extra_headers: &[(String, String)],
    timeout: Duration,
    previous_refresh_token: Option<&str>,
) -> AidResult<AidTokens> {
    let encoded = encode_form(form);
    let mut headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    headers.extend(extra_headers.iter().cloned());

    let resp = request_with_retry(
        client,
        Method::POST,
        token_endpoint,
        &headers,
        Some(encoded.as_bytes()),
        timeout,
        MAX_TOKEN_RESPONSE_BYTES,
        RetryPolicy::default(), // Never retry token exchange / refresh.
    )
    .await
    .map_err(|e| AidError::token("Token endpoint request failed").with_detail(e))?;

    let payload: Map<String, Value> = serde_json::from_slice(&resp.body).map_err(|e| {
        AidError::token(format!(
            "Token endpoint returned invalid JSON (HTTP {})",
            resp.status
        ))
        .with_detail(e)
    })?;

    if !(200..300).contains(&resp.status) {
        let oauth_err = payload
            .get("error")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let code = oauth_err
            .clone()
            .unwrap_or_else(|| format!("HTTP {}", resp.status));
        let mut msg = format!("Token endpoint error: {code}");
        if let Some(desc) = payload
            .get("error_description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            msg.push_str(&format!(" — {desc}"));
        }
        let mut err = AidError::token(msg);
        if let Some(o) = oauth_err {
            err = err.with_oauth_error(o);
        }
        return Err(err);
    }

    normalize_token_response(&payload, previous_refresh_token, now_ms())
}

fn normalize_auth_options(
    options: Option<&AidAuthorizationOptions>,
    redirect_uri: &str,
    additional_origins: &[String],
) -> AidResult<(BTreeMap<String, String>, Option<String>, Option<u64>)> {
    let mut out = BTreeMap::new();
    let Some(opts) = options else {
        return Ok((out, None, None));
    };

    let return_to = normalize_return_to(
        opts.return_to.as_deref(),
        redirect_uri,
        additional_origins,
    )?;

    let mut join_list = |name: &str, vals: &[String]| -> AidResult<()> {
        if vals.is_empty() {
            return Ok(());
        }
        for v in vals {
            if v.trim().is_empty() || has_control_chars(v) || v.chars().any(char::is_whitespace) {
                return Err(AidError::configuration(format!(
                    "{name} must contain non-empty space-free values"
                )));
            }
        }
        out.insert(name.to_string(), vals.join(" "));
        Ok(())
    };

    join_list("prompt", &opts.prompt)?;
    join_list("acr_values", &opts.acr_values)?;
    join_list("ui_locales", &opts.ui_locales)?;

    if let Some(hint) = &opts.login_hint {
        if hint.trim().is_empty() || has_control_chars(hint) {
            return Err(AidError::configuration(
                "login_hint must be non-empty with no control characters",
            ));
        }
        out.insert("login_hint".to_string(), hint.clone());
    }

    if let Some(ma) = opts.max_age {
        out.insert("max_age".to_string(), ma.to_string());
    }

    for (k, v) in &opts.additional_parameters {
        if !is_valid_param_name(k)
            || RESERVED_AUTH_PARAMS.contains(&k.to_ascii_lowercase().as_str())
        {
            return Err(AidError::configuration(format!(
                "additional_parameters cannot override reserved parameter \"{k}\""
            )));
        }
        if v.is_empty() || has_control_chars(v) {
            return Err(AidError::configuration(format!(
                "additional_parameters.{k} must be non-empty with no control characters"
            )));
        }
        out.insert(k.clone(), v.clone());
    }

    Ok((out, return_to, opts.max_age))
}
