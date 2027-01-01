//! Official Rust SDK for Ace ID (OpenID Connect Authorization Code + PKCE).

pub mod client;
pub mod device;
pub mod discovery;
pub mod dpop;
pub mod errors;
pub mod http;
pub mod jwt;
pub mod logging;
pub mod pkce;
pub mod redirect;
pub mod session;
pub mod storage;
pub mod testing;
pub mod types;

pub const VERSION: &str = "0.2.8";

pub use client::{
    normalize_token_response, user_from_claims, validate_aid_config, AidClient, AidServerClient,
};
pub use device::{
    device_error_from_payload, format_user_code, parse_device_authorization,
    DEVICE_FLOW_ERROR_CODES,
};
pub use discovery::{fetch_discovery, DiscoveryCache, DEFAULT_DISCOVERY_CACHE_TTL};
pub use dpop::{
    authorization_scheme, create_dpop_key_pair, is_dpop_bound_token, jwk_thumbprint, DpopKeyPair,
    DPOP_PROOF_TTL_SECONDS, DPOP_TYP,
};
pub use errors::{AidError, AidErrorCategory, AidErrorCode, AidResult};
pub use http::{is_retryable_status, HttpResponse, RetryPolicy};
pub use jwt::{
    resolve_signing_algorithms, validate_verified_id_token_claims, verify_id_token, JwksCache,
    VerifyIdTokenOptions, DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
};
pub use logging::{redact_json, redact_url};
pub use pkce::{create_code_challenge, create_code_verifier, random_string};
pub use redirect::{
    assert_callback_url, normalize_issuer, normalize_return_to, parse_callback,
    validate_post_logout_redirect, CallbackParams,
};
pub use session::{
    derive_session_health, derive_session_state, introspect_session, open_payload, seal_payload,
    should_refresh_token, DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL,
};
pub use storage::{FileStorage, MemoryStorage, PrefixedStorage};
pub use testing::{create_mock_session, create_mock_storage};
pub use types::{
    AidAuthorizationOptions, AidAuthorizationRequest, AidCallbackResult, AidConfig, AidConfigCheck,
    AidConfigReport, AidEvent, AidLogEntry, AidLogger, AidServerConfig, AidSession,
    AidSessionHealth, AidSessionInfo, AidSessionState, AidSessionStatus, AidStorage, AidTokens,
    AidUser, AidSignOutOptions, DeviceAuthorization, DevicePollOptions, DevicePollStatus,
    DevicePollUpdate, DiscoveryDocument,
};
