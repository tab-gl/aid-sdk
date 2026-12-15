use serde_json::Map;
use std::sync::Arc;

use crate::session::now_ms;
use crate::storage::MemoryStorage;
use crate::types::{AidSession, AidStorage, AidTokens, AidUser};

/// Build a realistic `AidSession` fixture for unit tests.
pub fn create_mock_session(sub: &str, expires_in_seconds: Option<i64>) -> AidSession {
    let now = now_ms();
    let (expires_in, expires_at, obtained_at) = match expires_in_seconds {
        None => (None, None, now),
        Some(secs) if secs >= 0 => (Some(secs as f64), Some(now + secs * 1000), now),
        Some(secs) => {
            let exp_at = now + secs * 1000;
            (Some(3600.0), Some(exp_at), exp_at - 3600 * 1000)
        }
    };

    AidSession {
        user: AidUser {
            sub: sub.to_string(),
            name: Some("Mock User".to_string()),
            given_name: None,
            family_name: None,
            middle_name: None,
            nickname: None,
            preferred_username: None,
            username: None,
            email: Some("mock@example.test".to_string()),
            email_verified: Some(true),
            picture: None,
            locale: None,
            extra_claims: Map::new(),
        },
        tokens: AidTokens {
            access_token: "mock-access-token".to_string(),
            token_type: "Bearer".to_string(),
            id_token: Some("mock.id.token".to_string()),
            refresh_token: Some("mock-refresh-token".to_string()),
            expires_in,
            expires_at,
            obtained_at,
            scope: Some("openid profile email".to_string()),
        },
        nonce: Some("mock-nonce".to_string()),
        auth_time: None,
        issuer: None,
        client_id: None,
    }
}

/// Build a `MemoryStorage` optionally pre-populated with a serialized `AidSession`.
pub fn create_mock_storage(session: Option<&AidSession>, prefix: &str) -> Arc<MemoryStorage> {
    let storage = Arc::new(MemoryStorage::new());
    if let Some(s) = session {
        if let Ok(encoded) = serde_json::to_string(s) {
            let _ = storage.set(&format!("{prefix}:session"), &encoded);
        }
    }
    storage
}
