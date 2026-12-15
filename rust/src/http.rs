use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderMap;
use reqwest::{redirect, Client, Method};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::errors::{AidError, AidResult};
use crate::redirect::validate_resolved_ips;

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 128 * 1024;

/// Custom reqwest DNS resolver that validates every resolved IP against SSRF and
/// DNS-rebinding rules before reqwest opens the TCP connection.
#[derive(Debug, Default)]
pub struct SsrfSafeDnsResolver;

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .collect();
            let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
            validate_resolved_ips(&host, &ips)?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Construct the hardened default HTTP client (redirects disabled + SSRF-safe DNS).
pub fn default_http_client() -> Client {
    Client::builder()
        .redirect(redirect::Policy::none())
        .dns_resolver(Arc::new(SsrfSafeDnsResolver))
        .build()
        .unwrap_or_else(|_| Client::new())
}

/// Exponential backoff policy for transient HTTP failures.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 0,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(3),
        }
    }
}

/// Reports whether an HTTP status code represents a transient retryable error.
pub fn is_retryable_status(status: u16) -> bool {
    status == 408
        || status == 425
        || status == 429
        || ((500..=599).contains(&status) && status != 501 && status != 505)
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

fn is_delta_seconds(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut parts = s.split('.');
    let Some(int_part) = parts.next() else {
        return false;
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(frac) => {
            parts.next().is_none()
                && !frac.is_empty()
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

/// Parse RFC 7231 IMF-fixdate (e.g. `Wed, 21 Oct 2026 07:28:00 GMT`) into Unix epoch seconds.
fn parse_http_date_unix_secs(raw: &str) -> Option<i64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" || !parts[0].ends_with(',') {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let time_parts: Vec<&str> = parts[4].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: i64 = time_parts[0].parse().ok()?;
    let minute: i64 = time_parts[1].parse().ok()?;
    let second: i64 = time_parts[2].parse().ok()?;
    if !(1..=31).contains(&day)
        || !(1970..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Howard Hinnant civil-from-days inverse algorithm (proleptic Gregorian calendar).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Parse a `Retry-After` header value (delta-seconds or IMF-fixdate HTTP-date) into milliseconds.
pub fn parse_retry_after_ms(raw: &str, now_ms: i64) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_delta_seconds(trimmed) {
        if let Ok(secs) = trimmed.parse::<f64>() {
            if secs.is_finite() && secs >= 0.0 {
                return Some((secs * 1000.0).round() as u64);
            }
        }
        return None;
    }
    if let Some(target_secs) = parse_http_date_unix_secs(trimmed) {
        let delta = target_secs.saturating_mul(1000).saturating_sub(now_ms);
        return Some(if delta > 0 { delta as u64 } else { 0 });
    }
    None
}

fn compute_backoff(attempt: u32, retry_after: Option<&str>, policy: RetryPolicy) -> Duration {
    if let Some(raw) = retry_after {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        if let Some(ms) = parse_retry_after_ms(raw, now_ms) {
            return Duration::from_millis(ms).min(policy.max_delay);
        }
    }
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    let base = policy
        .base_delay
        .saturating_mul(factor)
        .min(policy.max_delay);
    // Apply 50%-100% jitter to avoid synchronized retry thundering herds.
    let jitter: f64 = rand::thread_rng().gen_range(0.5..=1.0);
    Duration::from_secs_f64(base.as_secs_f64() * jitter)
}

pub(crate) async fn request_with_retry(
    client: &Client,
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
    policy: RetryPolicy,
) -> AidResult<HttpResponse> {
    let mut attempt: u32 = 0;
    loop {
        let mut req = client.request(method.clone(), url).timeout(timeout);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(bytes) = body {
            req = req.body(bytes.to_vec());
        }

        match req.send().await {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let resp_headers = resp.headers().clone();

                if (300..=399).contains(&status) {
                    return Err(AidError::network(format!(
                        "Unexpected HTTP redirect ({status}) from OIDC endpoint; redirects are disabled for SSRF protection"
                    )));
                }

                if let Some(len) = resp.content_length() {
                    if len as usize > max_bytes {
                        return Err(AidError::network(format!(
                            "Response exceeded maximum allowed size of {max_bytes} bytes"
                        )));
                    }
                }

                let mut data = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|e| {
                    AidError::network("Failed to read HTTP response body")
                        .with_detail(e)
                        .with_retryable(true)
                })? {
                    if data.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(AidError::network(format!(
                            "Response exceeded maximum allowed size of {max_bytes} bytes"
                        )));
                    }
                    data.extend_from_slice(&chunk);
                }

                if is_retryable_status(status) && attempt < policy.max_retries {
                    let retry_after = resp_headers
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok());
                    tokio::time::sleep(compute_backoff(attempt, retry_after, policy)).await;
                    attempt += 1;
                    continue;
                }

                return Ok(HttpResponse {
                    status,
                    headers: resp_headers,
                    body: data,
                });
            }
            Err(err) => {
                if attempt < policy.max_retries {
                    tokio::time::sleep(compute_backoff(attempt, None, policy)).await;
                    attempt += 1;
                    continue;
                }
                return Err(AidError::network("HTTP request failed")
                    .with_detail(err)
                    .with_retryable(true));
            }
        }
    }
}
