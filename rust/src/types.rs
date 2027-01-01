use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::errors::AidResult;

/// Storage trait for persisting Ace ID sessions and temporary OAuth transactions.
pub trait AidStorage: Send + Sync {
    fn get(&self, key: &str) -> AidResult<Option<String>>;
    fn set(&self, key: &str, value: &str) -> AidResult<()>;
    fn remove(&self, key: &str) -> AidResult<()>;
}

/// Structured, redacted log entry emitted by the SDK.
#[derive(Debug, Clone)]
pub struct AidLogEntry {
    pub level: &'static str,
    pub event: String,
    pub message: String,
    pub timestamp_ms: i64,
    pub context: Option<Value>,
}

/// Logger trait for observing redacted SDK events.
pub trait AidLogger: Send + Sync {
    fn log(&self, entry: AidLogEntry);
}

/// Normalized OIDC user profile claims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AidUser {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, rename = "extraClaims", skip_serializing_if = "Map::is_empty")]
    pub extra_claims: Map<String, Value>,
}

/// Normalized OAuth 2.0 / OIDC token set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidTokens {
    pub access_token: String,
    pub token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub obtained_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Persisted Ace ID session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidSession {
    pub user: AidUser,
    pub tokens: AidTokens,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Observable lifecycle state of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AidSessionStatus {
    Unauthenticated,
    Authenticated,
    Expiring,
    Expired,
    Refreshing,
    RefreshFailed,
}

/// Current observable authentication state.
#[derive(Debug, Clone)]
pub struct AidSessionState {
    pub status: AidSessionStatus,
    pub session: Option<AidSession>,
    pub error: Option<String>,
}

/// Coarse session health summary safe for telemetry and UI badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AidSessionHealth {
    Unauthenticated,
    Valid,
    ExpiringSoon,
    Expired,
    Degraded,
}

/// Token-free session introspection snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AidSessionInfo {
    pub status: AidSessionStatus,
    pub health: AidSessionHealth,
    pub authenticated: bool,
    pub subject: Option<String>,
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub expires_in_seconds: Option<i64>,
    pub seconds_remaining: Option<i64>,
    pub can_refresh: bool,
    pub expiring_soon: bool,
    pub is_expiring_soon: bool,
    pub is_expired: bool,
    pub has_refresh_token: bool,
    pub has_id_token: bool,
    pub auth_time: Option<i64>,
    pub session_age_seconds: Option<i64>,
}

/// Options customizing an authorization request.
#[derive(Debug, Clone, Default)]
pub struct AidAuthorizationOptions {
    pub return_to: Option<String>,
    pub prompt: Vec<String>,
    pub login_hint: Option<String>,
    pub max_age: Option<u64>,
    pub acr_values: Vec<String>,
    pub ui_locales: Vec<String>,
    pub additional_parameters: BTreeMap<String, String>,
}

/// Generated authorization URL and PKCE transaction parameters.
#[derive(Debug, Clone)]
pub struct AidAuthorizationRequest {
    pub authorization_url: String,
    pub state: String,
    pub nonce: String,
    pub code_verifier: String,
    pub code_challenge: String,
}

/// First-class waiting state of a device authorization poll.
///
/// `Pending` covers both browser approval and GitHub-style mobile
/// verification (the signed-in Ace ID app confirms with a number match):
/// on the wire both are `authorization_pending`, and the SDK must not
/// treat a pending poll as an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DevicePollStatus {
    Pending,
    SlowDown,
    ApprovedOnPhone,
}

impl DevicePollStatus {
    /// Stable string form shared by every Ace ID SDK.
    pub fn as_str(&self) -> &'static str {
        match self {
            DevicePollStatus::Pending => "Pending",
            DevicePollStatus::SlowDown => "SlowDown",
            DevicePollStatus::ApprovedOnPhone => "ApprovedOnPhone",
        }
    }
}

/// Normalized RFC 8628 §3.2 device authorization response.
///
/// `device_code` is a secret: it is sent only to the token endpoint and
/// must never be logged. `formatted_user_code` is the human-facing
/// grouping (ABCD-1234) the provider's page shows; `expires_at` is Unix
/// milliseconds derived from the reported `expires_in`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub formatted_user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in_seconds: f64,
    pub expires_at: i64,
    pub interval_seconds: f64,
}

/// One polling state transition delivered to the poll observer.
#[derive(Debug, Clone, PartialEq)]
pub struct DevicePollUpdate {
    pub status: DevicePollStatus,
    pub interval_seconds: f64,
    pub expires_at: i64,
}

/// Options customizing a device token poll.
#[derive(Clone, Default)]
pub struct DevicePollOptions {
    /// Observer invoked on every poll transition. A panicking observer
    /// must not break the poll; observers should be cheap and non-blocking.
    pub on_poll: Option<Arc<dyn Fn(DevicePollUpdate) + Send + Sync>>,
    /// Overrides the provider-advertised poll interval.
    pub interval_seconds: Option<f64>,
}

/// Options customizing sign-out. `revoke` defaults to `true`.
#[derive(Debug, Clone, Copy)]
pub struct AidSignOutOptions<'a> {
    pub redirect_to: Option<&'a str>,
    pub revoke: bool,
}

impl<'a> Default for AidSignOutOptions<'a> {
    fn default() -> Self {
        Self {
            redirect_to: None,
            revoke: true,
        }
    }
}

/// Result of exchanging an OAuth authorization callback.
#[derive(Debug, Clone)]
pub struct AidCallbackResult {
    pub session: AidSession,
    pub return_to: Option<String>,
}

/// Single configuration validation check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AidConfigCheck {
    pub name: String,
    pub status: &'static str, // "pass" | "warn" | "fail"
    pub message: String,
}

/// Aggregated configuration validation report.
#[derive(Debug, Clone)]
pub struct AidConfigReport {
    pub ok: bool,
    pub checks: Vec<AidConfigCheck>,
    pub summary: String,
}

/// Observable auth lifecycle event.
#[derive(Debug, Clone)]
pub enum AidEvent {
    Login { session: AidSession, method: &'static str },
    Logout { reason: &'static str },
    Refresh { session: AidSession, rotated: bool },
    Error { operation: &'static str, message: String },
}

/// OpenID Connect discovery document (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default)]
    pub pushed_authorization_request_endpoint: Option<String>,
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

/// Configuration for the public PKCE `AidClient`.
#[derive(Clone)]
pub struct AidConfig {
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub storage: Option<Arc<dyn AidStorage>>,
    pub storage_key_prefix: String,
    pub transaction_ttl: Duration,
    pub request_timeout: Duration,
    pub discovery_cache_ttl: Duration,
    pub leeway_seconds: i64,
    pub expiry_warning_seconds: Option<i64>,
    pub clock_skew_seconds: i64,
    pub max_retries: u32,
    pub additional_redirect_origins: Vec<String>,
    pub allowed_signing_algorithms: Option<Vec<String>>,
    pub unknown_expiry_refresh_interval: Duration,
    pub refresh_ahead_seconds: i64,
    pub dpop: bool,
    pub debug: bool,
    pub logger: Option<Arc<dyn AidLogger>>,
    pub http_client: Option<reqwest::Client>,
}

impl AidConfig {
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scope: "openid profile email".to_string(),
            storage: None,
            storage_key_prefix: "aid".to_string(),
            transaction_ttl: Duration::from_secs(600),
            request_timeout: Duration::from_secs(10),
            discovery_cache_ttl: Duration::from_secs(3600),
            leeway_seconds: 60,
            expiry_warning_seconds: None,
            clock_skew_seconds: 60,
            max_retries: 1,
            additional_redirect_origins: Vec::new(),
            allowed_signing_algorithms: None,
            unknown_expiry_refresh_interval: Duration::from_secs(300),
            refresh_ahead_seconds: 120,
            dpop: false,
            debug: false,
            logger: None,
            http_client: None,
        }
    }
}

/// Configuration for the confidential `AidServerClient`.
#[derive(Clone)]
pub struct AidServerConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scope: String,
    pub request_timeout: Duration,
    pub max_retries: u32,
    pub allowed_signing_algorithms: Option<Vec<String>>,
    pub dpop: bool,
    pub debug: bool,
    pub logger: Option<Arc<dyn AidLogger>>,
    pub http_client: Option<reqwest::Client>,
}

impl AidServerConfig {
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scope: "openid profile email".to_string(),
            request_timeout: Duration::from_secs(10),
            max_retries: 1,
            allowed_signing_algorithms: None,
            dpop: false,
            debug: false,
            logger: None,
            http_client: None,
        }
    }
}
