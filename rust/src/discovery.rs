use reqwest::{Client, Method};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::Url;

use crate::errors::{AidError, AidResult};
use crate::http::{is_retryable_status, request_with_retry, RetryPolicy, DEFAULT_MAX_RESPONSE_BYTES};
use crate::redirect::{
    has_control_chars, has_obfuscated_host_syntax, is_loopback_url, is_prohibited_internal_host,
    normalize_issuer,
};
use crate::types::DiscoveryDocument;

pub const DEFAULT_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(3600);
const DEFAULT_MAX_DISCOVERY_ENTRIES: usize = 64;

fn parse_cache_control(header: Option<&str>) -> (bool, Option<Duration>) {
    let Some(raw) = header else {
        return (false, None);
    };
    let lower = raw.to_ascii_lowercase();
    for part in lower.split(',') {
        let token = part.trim();
        if token == "no-store" || token == "no-cache" {
            return (true, None);
        }
        if let Some(val) = token.strip_prefix("max-age=") {
            if let Ok(secs) = val.trim().parse::<u64>() {
                if secs == 0 {
                    return (true, None);
                }
                return (false, Some(Duration::from_secs(secs)));
            }
        }
    }
    (false, None)
}

struct CacheEntry {
    doc: DiscoveryDocument,
    expires_at: Instant,
}

struct DiscoveryStore {
    entries: HashMap<String, CacheEntry>,
    order: VecDeque<String>,
}

/// Async thread-safe bounded OIDC discovery document cache with per-issuer TTL and Cache-Control clamping.
pub struct DiscoveryCache {
    ttl: Duration,
    max_entries: usize,
    timeout: Duration,
    retry: RetryPolicy,
    client: Client,
    store: Mutex<DiscoveryStore>,
}

impl DiscoveryCache {
    pub fn new(ttl: Duration, timeout: Duration, retry: RetryPolicy, client: Client) -> Self {
        Self {
            ttl,
            max_entries: DEFAULT_MAX_DISCOVERY_ENTRIES,
            timeout,
            retry,
            client,
            store: Mutex::new(DiscoveryStore {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub async fn get(&self, issuer: &str, force_refresh: bool) -> AidResult<DiscoveryDocument> {
        let normalized = normalize_issuer(issuer)?;
        if !force_refresh && !self.ttl.is_zero() {
            let guard = self.store.lock().await;
            if let Some(entry) = guard.entries.get(&normalized) {
                if Instant::now() < entry.expires_at {
                    return Ok(entry.doc.clone());
                }
            }
        }

        let (doc, cache_control) =
            fetch_discovery_with_meta(&normalized, self.timeout, self.retry, &self.client).await?;
        if !self.ttl.is_zero() {
            let (no_store, max_age) = parse_cache_control(cache_control.as_deref());
            if !no_store {
                let effective_ttl = match max_age {
                    Some(ma) if ma < self.ttl => ma,
                    _ => self.ttl,
                };
                if !effective_ttl.is_zero() {
                    let mut guard = self.store.lock().await;
                    if !guard.entries.contains_key(&normalized) {
                        if guard.entries.len() >= self.max_entries {
                            if let Some(oldest) = guard.order.pop_front() {
                                guard.entries.remove(&oldest);
                            }
                        }
                        guard.order.push_back(normalized.clone());
                    }
                    guard.entries.insert(
                        normalized,
                        CacheEntry {
                            doc: doc.clone(),
                            expires_at: Instant::now() + effective_ttl,
                        },
                    );
                }
            }
        }
        Ok(doc)
    }

    pub async fn clear(&self) {
        let mut guard = self.store.lock().await;
        guard.entries.clear();
        guard.order.clear();
    }
}

fn validate_endpoint(name: &str, raw: &str, issuer: &str) -> AidResult<()> {
    if raw.is_empty() || has_control_chars(raw) || raw.contains('#') {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" must not be empty or contain fragments or control characters"
        )));
    }
    if has_obfuscated_host_syntax(raw) {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" contains an obfuscated, non-canonical, or prohibited host"
        )));
    }
    let parsed = Url::parse(raw).map_err(|e| {
        AidError::discovery(format!("Discovery endpoint \"{name}\" is invalid")).with_detail(e)
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" must not contain credentials or fragments"
        )));
    }
    if is_prohibited_internal_host(&parsed) {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" must not point to a prohibited private, link-local, or metadata host"
        )));
    }
    let issuer_url = Url::parse(issuer)
        .map_err(|e| AidError::discovery("Invalid issuer URL").with_detail(e))?;
    let issuer_loopback = is_loopback_url(&issuer_url);
    let endpoint_loopback = is_loopback_url(&parsed);
    if endpoint_loopback && !issuer_loopback {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" must not target a loopback host for a non-loopback issuer"
        )));
    }
    if parsed.scheme() != "https" && !(issuer_loopback && parsed.scheme() == "http" && endpoint_loopback) {
        return Err(AidError::discovery(format!(
            "Discovery endpoint \"{name}\" must use HTTPS"
        )));
    }
    Ok(())
}

async fn fetch_discovery_with_meta(
    issuer: &str,
    timeout: Duration,
    retry: RetryPolicy,
    client: &Client,
) -> AidResult<(DiscoveryDocument, Option<String>)> {
    let normalized = normalize_issuer(issuer)?;
    let target = format!("{normalized}/.well-known/openid-configuration");
    let headers = vec![("Accept".to_string(), "application/json".to_string())];
    let resp = request_with_retry(
        client,
        Method::GET,
        &target,
        &headers,
        None,
        timeout,
        DEFAULT_MAX_RESPONSE_BYTES,
        retry,
    )
    .await
    .map_err(|e| {
        AidError::discovery("Failed to fetch OIDC discovery document")
            .with_detail(e)
            .with_retryable(true)
    })?;

    if !(200..300).contains(&resp.status) {
        return Err(
            AidError::discovery(format!("OIDC discovery returned HTTP {}", resp.status))
                .with_retryable(is_retryable_status(resp.status)),
        );
    }

    let cache_control = resp
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut doc: DiscoveryDocument = serde_json::from_slice(&resp.body).map_err(|e| {
        AidError::discovery("OIDC discovery response was not valid JSON").with_detail(e)
    })?;

    let doc_issuer = normalize_issuer(&doc.issuer)?;
    if doc_issuer != normalized {
        return Err(AidError::discovery(
            "OIDC discovery issuer does not match the configured issuer",
        ));
    }
    doc.issuer = doc_issuer;

    validate_endpoint("authorization_endpoint", &doc.authorization_endpoint, &normalized)?;
    validate_endpoint("token_endpoint", &doc.token_endpoint, &normalized)?;
    if let Some(ep) = &doc.jwks_uri {
        validate_endpoint("jwks_uri", ep, &normalized)?;
    }
    if let Some(ep) = &doc.userinfo_endpoint {
        validate_endpoint("userinfo_endpoint", ep, &normalized)?;
    }
    if let Some(ep) = &doc.revocation_endpoint {
        validate_endpoint("revocation_endpoint", ep, &normalized)?;
    }
    if let Some(ep) = &doc.end_session_endpoint {
        validate_endpoint("end_session_endpoint", ep, &normalized)?;
    }

    Ok((doc, cache_control))
}

/// Fetch and validate `/.well-known/openid-configuration` for `issuer`.
pub async fn fetch_discovery(
    issuer: &str,
    timeout: Duration,
    retry: RetryPolicy,
    client: &Client,
) -> AidResult<DiscoveryDocument> {
    let (doc, _) = fetch_discovery_with_meta(issuer, timeout, retry, client).await?;
    Ok(doc)
}
