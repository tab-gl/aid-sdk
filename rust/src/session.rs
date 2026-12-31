use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::errors::{AidError, AidResult};
use crate::types::{
    AidSession, AidSessionHealth, AidSessionInfo, AidSessionState, AidSessionStatus, AidTokens,
};

pub const DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL: Duration = Duration::from_secs(300);

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn now_sec() -> i64 {
    now_ms() / 1000
}

/// Reports whether tokens should be proactively refreshed.
pub fn should_refresh_token(
    tokens: &AidTokens,
    leeway_seconds: i64,
    unknown_expiry_interval: Duration,
    current_ms: i64,
) -> bool {
    if let Some(exp) = tokens.expires_at {
        return current_ms >= exp - leeway_seconds * 1000;
    }
    let interval_ms = if unknown_expiry_interval.is_zero() {
        DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL.as_millis() as i64
    } else {
        unknown_expiry_interval.as_millis() as i64
    };
    current_ms >= tokens.obtained_at + interval_ms
}

/// Derive `AidSessionState` from a stored session and leeway window.
pub fn derive_session_state(
    session: Option<&AidSession>,
    leeway_seconds: i64,
    current_ms: i64,
) -> AidSessionState {
    let Some(sess) = session else {
        return AidSessionState {
            status: AidSessionStatus::Unauthenticated,
            session: None,
            error: None,
        };
    };
    let status = match sess.tokens.expires_at {
        None => AidSessionStatus::Authenticated,
        Some(exp) if current_ms >= exp => AidSessionStatus::Expired,
        Some(exp) if current_ms >= exp - leeway_seconds * 1000 => AidSessionStatus::Expiring,
        Some(_) => AidSessionStatus::Authenticated,
    };
    AidSessionState {
        status,
        session: Some(sess.clone()),
        error: None,
    }
}

/// Map `AidSessionState` to a coarse health indicator.
pub fn derive_session_health(state: &AidSessionState) -> AidSessionHealth {
    match state.status {
        AidSessionStatus::Unauthenticated => AidSessionHealth::Unauthenticated,
        AidSessionStatus::Expired => AidSessionHealth::Expired,
        AidSessionStatus::RefreshFailed => AidSessionHealth::Degraded,
        AidSessionStatus::Expiring => AidSessionHealth::ExpiringSoon,
        AidSessionStatus::Authenticated | AidSessionStatus::Refreshing => AidSessionHealth::Valid,
    }
}

/// Build a token-free `AidSessionInfo` snapshot suitable for UI, logs, and telemetry.
pub fn introspect_session(
    session: Option<&AidSession>,
    state: &AidSessionState,
    issuer: &str,
    client_id: &str,
    expiry_warning_seconds: i64,
    current_ms: i64,
) -> AidSessionInfo {
    let Some(sess) = session else {
        return AidSessionInfo {
            status: AidSessionStatus::Unauthenticated,
            health: AidSessionHealth::Unauthenticated,
            authenticated: false,
            subject: None,
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            scopes: Vec::new(),
            issued_at: None,
            expires_at: None,
            expires_in_seconds: None,
            seconds_remaining: None,
            can_refresh: false,
            expiring_soon: false,
            is_expiring_soon: false,
            is_expired: false,
            has_refresh_token: false,
            has_id_token: false,
            auth_time: None,
            session_age_seconds: None,
        };
    };

    let scopes = sess
        .tokens
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(ToString::to_string).collect())
        .unwrap_or_default();

    let (expires_in_seconds, is_expired, is_expiring_soon) = match sess.tokens.expires_at {
        Some(exp) => {
            let diff = (exp - current_ms).div_euclid(1000).max(0);
            let expired = current_ms >= exp;
            let soon = !expired && current_ms >= exp - expiry_warning_seconds * 1000;
            (Some(diff), expired, soon)
        }
        None => (None, false, false),
    };

    let session_age_seconds = Some(match sess.auth_time {
        Some(at) => ((current_ms / 1000) - at).max(0),
        None => ((current_ms - sess.tokens.obtained_at) / 1000).max(0),
    });

    let mut health = derive_session_health(state);
    if is_expired && health == AidSessionHealth::Valid {
        health = AidSessionHealth::Expired;
    } else if is_expiring_soon && health == AidSessionHealth::Valid {
        health = AidSessionHealth::ExpiringSoon;
    }

    AidSessionInfo {
        status: state.status,
        health,
        authenticated: !is_expired,
        subject: Some(sess.user.sub.clone()),
        issuer: issuer.to_string(),
        client_id: client_id.to_string(),
        scopes,
        issued_at: Some(sess.tokens.obtained_at),
        expires_at: sess.tokens.expires_at,
        expires_in_seconds,
        seconds_remaining: expires_in_seconds,
        can_refresh: sess.tokens.refresh_token.is_some() && sess.tokens.expires_at.is_some(),
        expiring_soon: is_expiring_soon,
        is_expiring_soon,
        is_expired,
        has_refresh_token: sess.tokens.refresh_token.is_some(),
        has_id_token: sess.tokens.id_token.is_some(),
        auth_time: sess.auth_time,
        session_age_seconds,
    }
}

#[derive(Serialize, Deserialize)]
struct SealedEnvelope<T> {
    exp: i64,
    data: T,
}

/// Encrypt a JSON-serializable payload with AES-256-GCM for server session cookies.
pub fn seal_payload<T: Serialize>(secret: &str, payload: &T, ttl: Duration) -> AidResult<String> {
    if secret.len() < 16 {
        return Err(AidError::configuration(
            "Session secret must be at least 16 characters",
        ));
    }
    let env = SealedEnvelope {
        exp: now_sec() + ttl.as_secs() as i64,
        data: payload,
    };
    let plaintext = serde_json::to_vec(&env)
        .map_err(|e| AidError::session("Failed to encode payload").with_detail(e))?;

    let key_bytes = Sha256::digest(secret.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| AidError::session("Failed to initialize AES-256-GCM").with_detail(e))?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|e| AidError::session("Failed to encrypt payload").with_detail(e))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// Decrypt and verify an AES-256-GCM token produced by `seal_payload`.
/// Returns `Ok(None)` if the token is malformed, tampered with, or expired.
pub fn open_payload<T: DeserializeOwned>(secret: &str, token: &str) -> AidResult<Option<T>> {
    if secret.len() < 16 || token.is_empty() {
        return Ok(None);
    }
    let Ok(raw) = URL_SAFE_NO_PAD.decode(token) else {
        return Ok(None);
    };
    if raw.len() < 28 {
        return Ok(None);
    }
    let key_bytes = Sha256::digest(secret.as_bytes());
    let Ok(cipher) = Aes256Gcm::new_from_slice(&key_bytes) else {
        return Ok(None);
    };
    let nonce = Nonce::from_slice(&raw[..12]);
    let Ok(plaintext) = cipher.decrypt(nonce, &raw[12..]) else {
        return Ok(None);
    };
    let Ok(env) = serde_json::from_slice::<SealedEnvelope<T>>(&plaintext) else {
        return Ok(None);
    };
    if now_sec() > env.exp {
        return Ok(None);
    }
    Ok(Some(env.data))
}
