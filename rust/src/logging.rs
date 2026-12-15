use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

use crate::types::{AidLogEntry, AidLogger};

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "password",
    "verifier",
    "authorization",
    "cookie",
    "credential",
    "code",
    "nonce",
    "state",
    "session",
    "jwt",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn looks_like_jwt(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts[0].len() >= 8
        && parts[1].len() >= 8
        && parts[2].len() >= 8
        && parts.iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "code=",
    "state=",
    "nonce=",
    "id_token=",
    "access_token=",
    "refresh_token=",
    "client_secret=",
    "code_verifier=",
    "token=",
    "assertion=",
];

/// Scrub standalone/embedded JWTs, Bearer/Basic credentials, and sensitive query parameters.
pub(crate) fn sanitize_message(input: &str) -> String {
    if looks_like_jwt(input) {
        return "[redacted-token]".to_string();
    }
    // Pass 1: redact whitespace-separated JWTs and Bearer/Basic tokens.
    let mut tokens: Vec<String> = Vec::new();
    let mut prev_auth_scheme = false;
    for part in input.split_whitespace() {
        if prev_auth_scheme {
            tokens.push("[redacted]".to_string());
            prev_auth_scheme = false;
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            tokens.push(part.to_string());
            prev_auth_scheme = true;
            continue;
        }
        let trimmed = part.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
        if looks_like_jwt(trimmed) {
            tokens.push(part.replace(trimmed, "[redacted-token]"));
        } else if let Some((lhs, rhs)) = part.split_once('=') {
            let rhs_trim = rhs.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
            if looks_like_jwt(rhs_trim) {
                tokens.push(format!("{lhs}={}", rhs.replace(rhs_trim, "[redacted-token]")));
            } else {
                tokens.push(redact_sensitive_query_in_token(part));
            }
        } else {
            tokens.push(redact_sensitive_query_in_token(part));
        }
    }
    if tokens.is_empty() {
        input.to_string()
    } else {
        tokens.join(" ")
    }
}

fn redact_sensitive_query_in_token(token: &str) -> String {
    let Some(q_idx) = token.find('?') else {
        return token.to_string();
    };
    let (prefix, rest) = token.split_at(q_idx + 1);
    let (query, frag) = match rest.find('#') {
        Some(f_idx) => (&rest[..f_idx], Some(&rest[f_idx..])),
        None => (rest, None),
    };
    let redacted_pairs: Vec<String> = query
        .split('&')
        .map(|pair| {
            let lower = pair.to_ascii_lowercase();
            for key in SENSITIVE_QUERY_KEYS {
                if lower.starts_with(key) {
                    return format!("{}[redacted]", &pair[..key.len()]);
                }
            }
            pair.to_string()
        })
        .collect();
    let mut out = format!("{prefix}{}", redacted_pairs.join("&"));
    if let Some(f) = frag {
        if !f.is_empty() {
            out.push_str("#[redacted]");
        }
    }
    out
}

/// Recursively scrub tokens, secrets, JWTs, and sensitive fields from structured JSON values.
pub fn redact_json(value: &Value) -> Value {
    redact_depth(value, 0)
}

fn redact_depth(value: &Value, depth: usize) -> Value {
    if depth > 8 {
        return Value::String("[truncated]".to_string());
    }
    match value {
        Value::String(s) => Value::String(sanitize_message(s)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|i| redact_depth(i, depth + 1)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("[redacted]".to_string()));
                } else {
                    out.insert(k.clone(), redact_depth(v, depth + 1));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Strip query strings, fragments, and credentials from a URL for safe logging.
pub fn redact_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(u) if u.host().is_some() => format!("{}{}", u.origin().ascii_serialization(), u.path()),
        _ => "[redacted-url]".to_string(),
    }
}

#[derive(Clone)]
pub(crate) struct SdkLogger {
    debug: bool,
    logger: Option<Arc<dyn AidLogger>>,
}

impl SdkLogger {
    pub(crate) fn new(debug: bool, logger: Option<Arc<dyn AidLogger>>) -> Self {
        Self { debug, logger }
    }

    pub(crate) fn emit(&self, level: &'static str, event: &str, message: &str, ctx: Option<Value>) {
        if !self.debug && self.logger.is_none() {
            return;
        }
        if level == "debug" && !self.debug {
            return;
        }
        let Some(logger) = &self.logger else {
            return;
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        logger.log(AidLogEntry {
            level,
            event: event.to_string(),
            message: message.to_string(),
            timestamp_ms: ts,
            context: ctx.as_ref().map(redact_json),
        });
    }

    pub(crate) fn info(&self, event: &str, message: &str, ctx: Option<Value>) {
        self.emit("info", event, message, ctx);
    }

    pub(crate) fn warn(&self, event: &str, message: &str, ctx: Option<Value>) {
        self.emit("warn", event, message, ctx);
    }
}
