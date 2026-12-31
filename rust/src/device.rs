//! OAuth 2.0 Device Authorization Grant (RFC 8628) models and parsing.

use serde_json::{Map, Value};

use crate::errors::{AidError, AidResult};
use crate::types::DeviceAuthorization;

/// Every stable device-flow error code, shared by every Ace ID SDK.
/// `authorization_pending` and `slow_down` are poll states, not failures.
pub const DEVICE_FLOW_ERROR_CODES: &[&str] = &[
    "authorization_pending",
    "slow_down",
    "access_denied",
    "expired_token",
];

/// Groups a user code the way the provider's page shows it (`ABCD-1234`).
///
/// The raw code is uppercased, stripped of existing separators, and
/// chunked in groups of four. A short code is returned as-is rather than
/// padded, because padding would change what the person must type.
pub fn format_user_code(user_code: &str) -> String {
    let cleaned: String = user_code
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_uppercase())
            } else {
                None
            }
        })
        .collect();
    if cleaned.is_empty() {
        return user_code.to_string();
    }
    let mut out = String::with_capacity(cleaned.len() + cleaned.len() / 4);
    for (i, chunk) in cleaned.as_bytes().chunks(4).enumerate() {
        if i > 0 {
            out.push('-');
        }
        // `cleaned` is ASCII-only, so byte chunks land on char boundaries.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
    }
    out
}

fn payload_str<'a>(payload: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn payload_seconds(payload: &Map<String, Value>, key: &str) -> Option<f64> {
    payload
        .get(key)
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
}

/// Parse and validate a device authorization response (RFC 8628 §3.2).
///
/// Every required field is checked before a code is shown to the person:
/// a malformed response must fail here rather than produce a code that
/// cannot be redeemed. `now_ms` anchors `expires_at`.
pub fn parse_device_authorization(
    payload: &Map<String, Value>,
    now_ms: i64,
) -> AidResult<DeviceAuthorization> {
    let device_code = payload_str(payload, "device_code").ok_or_else(|| {
        AidError::token("Device authorization response is missing \"device_code\"")
    })?;
    let user_code = payload_str(payload, "user_code").ok_or_else(|| {
        AidError::token("Device authorization response is missing \"user_code\"")
    })?;
    let verification_uri = payload_str(payload, "verification_uri").ok_or_else(|| {
        AidError::token("Device authorization response is missing \"verification_uri\"")
    })?;
    let verification_uri_complete =
        payload_str(payload, "verification_uri_complete").ok_or_else(|| {
            AidError::token(
                "Device authorization response is missing \"verification_uri_complete\"",
            )
        })?;
    let expires_in = payload_seconds(payload, "expires_in")
        .filter(|v| *v > 0.0)
        .ok_or_else(|| {
            AidError::token("Device authorization response has an invalid \"expires_in\"")
        })?;
    let interval_seconds = payload_seconds(payload, "interval")
        .filter(|v| *v > 0.0)
        .unwrap_or(5.0);

    Ok(DeviceAuthorization {
        device_code: device_code.to_string(),
        user_code: user_code.to_string(),
        formatted_user_code: format_user_code(user_code),
        verification_uri: verification_uri.to_string(),
        verification_uri_complete: verification_uri_complete.to_string(),
        expires_in_seconds: expires_in,
        expires_at: now_ms + (expires_in * 1000.0) as i64,
        interval_seconds,
    })
}

/// Interpret a token-endpoint error body during a device poll. Returns the
/// device error code, or `None` when the body is not a device-flow error
/// the poller understands (the caller treats it as a generic token error).
pub fn device_error_from_payload(payload: &Map<String, Value>) -> Option<&'static str> {
    let code = payload.get("error").and_then(Value::as_str)?;
    DEVICE_FLOW_ERROR_CODES.iter().find(|known| **known == code).copied()
}
