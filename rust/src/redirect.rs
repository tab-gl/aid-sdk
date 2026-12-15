use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use url::{Host, Url};

use crate::errors::{AidError, AidResult};

const ALLOWED_CALLBACK_PARAMS: &[&str] = &[
    "code",
    "state",
    "error",
    "error_description",
    "error_uri",
    "iss",
    "session_state",
];

const PROHIBITED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
];

pub(crate) fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_unicode_dot_confusable(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{3002}' | '\u{ff0e}' | '\u{ff61}'))
}

fn extract_raw_authority_host(raw_url: &str) -> Option<&str> {
    let scheme_end = raw_url.find("://")?;
    let rest = &raw_url[scheme_end + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..end];
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
    }
    if authority.starts_with('[') {
        return match authority.find(']') {
            Some(close) => Some(&authority[..=close]),
            None => Some(authority),
        };
    }
    Some(match authority.find(':') {
        Some(colon) => &authority[..colon],
        None => authority,
    })
}

fn is_numeric_ipv4_part(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if part.starts_with('0') {
        return part.bytes().all(|b| (b'0'..=b'7').contains(&b));
    }
    part.bytes().all(|b| b.is_ascii_digit())
}

fn is_canonical_octet(part: &str) -> bool {
    if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if part.len() > 1 && part.starts_with('0') {
        return false;
    }
    part.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
}

/// Reject obfuscated/non-canonical IPv4 literals (octal, hex, single-int, <4-part),
/// IPv6 zone IDs (`%`), and Unicode dot confusables before `Url::parse` normalizes them.
pub(crate) fn has_obfuscated_host_syntax(raw_url: &str) -> bool {
    let Some(raw_host) = extract_raw_authority_host(raw_url) else {
        return false;
    };
    if has_unicode_dot_confusable(raw_host) || raw_host.contains('%') {
        return true;
    }
    if raw_host.starts_with('[') {
        return false;
    }
    let stripped = raw_host.trim_end_matches('.');
    if stripped.is_empty() {
        return true;
    }
    let parts: Vec<&str> = stripped.split('.').collect();
    let Some(last) = parts.last() else {
        return true;
    };
    if !is_numeric_ipv4_part(last) {
        return false;
    }
    if parts.len() != 4 {
        return true;
    }
    parts.iter().any(|p| !is_canonical_octet(p))
}

fn is_prohibited_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    if a == 0 {
        return true; // 0.0.0.0/8 unspecified
    }
    if a == 10 {
        return true; // 10.0.0.0/8 private
    }
    if a == 100 && (64..=127).contains(&b) {
        return true; // 100.64.0.0/10 CGNAT
    }
    if a == 169 && b == 254 {
        return true; // 169.254.0.0/16 link-local / cloud metadata
    }
    if a == 172 && (16..=31).contains(&b) {
        return true; // 172.16.0.0/12 private
    }
    if a == 192 && b == 168 {
        return true; // 192.168.0.0/16 private
    }
    a >= 224 // multicast + reserved
}

pub(crate) fn is_prohibited_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && is_prohibited_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false;
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let octets = v6.octets();
            // ::ffff:0:0/96 IPv4-mapped IPv6
            if octets[0..10] == [0u8; 10] && octets[10] == 0xff && octets[11] == 0xff {
                let mapped = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
                return mapped.is_loopback() || is_prohibited_ipv4(mapped);
            }
            // 64:ff9b::/96 NAT64 well-known prefix (RFC 6052)
            if octets[0] == 0x00
                && octets[1] == 0x64
                && octets[2] == 0xff
                && octets[3] == 0x9b
                && octets[4..12] == [0u8; 8]
            {
                let mapped = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
                return mapped.is_loopback() || is_prohibited_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return true; // fc00::/7 unique local
            }
            if (seg0 & 0xffc0) == 0xfe80 {
                return true; // fe80::/10 link-local
            }
            false
        }
    }
}

pub(crate) fn is_loopback_hostname(hostname: &str) -> bool {
    let trimmed = hostname
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Validate DNS-resolved IP addresses for server-side SSRF / DNS-rebinding defense.
pub fn validate_resolved_ips(hostname: &str, ips: &[IpAddr]) -> AidResult<()> {
    let host_loopback = is_loopback_hostname(hostname);
    for ip in ips {
        if is_prohibited_ip(*ip) {
            return Err(AidError::discovery(format!(
                "Resolved IP address for \"{hostname}\" is a prohibited private, link-local, or metadata address"
            )));
        }
        if !host_loopback && ip.is_loopback() {
            return Err(AidError::discovery(format!(
                "Non-loopback host \"{hostname}\" resolved to a loopback address"
            )));
        }
    }
    Ok(())
}

/// Reject private, link-local, CGNAT, NAT64, multicast, unspecified, IPv4-mapped IPv6, and metadata hosts.
pub(crate) fn is_prohibited_internal_host(url: &Url) -> bool {
    match url.host() {
        None => true,
        Some(Host::Domain(domain)) => {
            if domain.contains('%') || has_unicode_dot_confusable(domain) {
                return true;
            }
            let lower = domain.to_ascii_lowercase();
            let canonical = lower.trim_end_matches('.');
            canonical.is_empty() || PROHIBITED_METADATA_HOSTS.contains(&canonical)
        }
        Some(Host::Ipv4(ip)) => is_prohibited_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_prohibited_ip(IpAddr::V6(ip)),
    }
}

pub(crate) fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        None => false,
    }
}

pub(crate) fn is_secure_url(url: &Url) -> bool {
    if url.host().is_none() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => is_loopback_url(url),
        _ => false,
    }
}

pub(crate) fn url_origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn normalize_path(path: &str) -> &str {
    if path.is_empty() {
        return "/";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/"
    } else {
        trimmed
    }
}

/// Validate and normalize an OIDC issuer URL (HTTPS or HTTP loopback, no credentials/query/fragment).
pub fn normalize_issuer(raw: &str) -> AidResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_control_chars(trimmed) {
        return Err(AidError::discovery(
            "Issuer URL must be a non-empty string without control characters",
        ));
    }
    if has_obfuscated_host_syntax(trimmed) {
        return Err(AidError::discovery(
            "Issuer URL contains an obfuscated, non-canonical, or prohibited host",
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| AidError::discovery("Invalid issuer URL").with_detail(e))?;
    if is_prohibited_internal_host(&parsed) {
        return Err(AidError::discovery(
            "Issuer URL must not point to a prohibited private, link-local, or metadata host",
        ));
    }
    if !is_secure_url(&parsed) {
        return Err(AidError::discovery(
            "Issuer URL must use HTTPS (or HTTP loopback)",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AidError::discovery("Issuer URL must not contain credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AidError::discovery(
            "Issuer URL must not contain a query string or fragment",
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    Ok(format!("{}{}", url_origin(&parsed), path))
}

fn allowed_origin_set(redirect_uri: &str, additional: &[String]) -> AidResult<HashSet<String>> {
    let base = Url::parse(redirect_uri)
        .map_err(|e| AidError::configuration("Invalid redirect_uri").with_detail(e))?;
    if !is_secure_url(&base) {
        return Err(AidError::configuration(
            "redirect_uri must use HTTPS (or HTTP loopback)",
        ));
    }
    let mut set = HashSet::new();
    set.insert(url_origin(&base));
    for raw in additional {
        let u = Url::parse(raw).map_err(|e| {
            AidError::configuration(format!("Invalid additional_redirect_origin: {raw}"))
                .with_detail(e)
        })?;
        if !is_secure_url(&u) {
            return Err(AidError::configuration(format!(
                "additional_redirect_origin must use HTTPS (or HTTP loopback): {raw}"
            )));
        }
        set.insert(url_origin(&u));
    }
    Ok(set)
}

/// Validate a post-login `return_to` URL against the client's allowed origins.
pub fn normalize_return_to(
    return_to: Option<&str>,
    redirect_uri: &str,
    additional_origins: &[String],
) -> AidResult<Option<String>> {
    let Some(raw) = return_to else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if has_control_chars(trimmed) || trimmed.starts_with("//") || trimmed.contains('\\') {
        return Err(AidError::configuration(
            "return_to must not contain control characters, backslashes, or be protocol-relative",
        ));
    }
    let base = Url::parse(redirect_uri)
        .map_err(|e| AidError::configuration("Invalid redirect_uri").with_detail(e))?;
    let resolved = base
        .join(trimmed)
        .map_err(|e| AidError::configuration("Invalid return_to URL").with_detail(e))?;
    if !is_secure_url(&resolved) {
        return Err(AidError::configuration(
            "return_to must resolve to an HTTPS (or HTTP loopback) URL",
        ));
    }
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return Err(AidError::configuration("return_to must not contain credentials"));
    }
    let origins = allowed_origin_set(redirect_uri, additional_origins)?;
    if !origins.contains(&url_origin(&resolved)) {
        return Err(AidError::configuration(
            "return_to origin is not permitted for this client",
        ));
    }
    Ok(Some(resolved.to_string()))
}

/// Validate a post-logout redirect URL against the client's allowed origins.
pub fn validate_post_logout_redirect(
    target: &str,
    redirect_uri: &str,
    additional_origins: &[String],
) -> AidResult<String> {
    normalize_return_to(Some(target), redirect_uri, additional_origins)?
        .ok_or_else(|| AidError::configuration("Post-logout redirect URL must be non-empty"))
}

/// Parsed OAuth 2.0 callback query parameters.
#[derive(Debug, Clone, Default)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub error_uri: Option<String>,
    pub iss: Option<String>,
}

/// Validate callback URL origin, path, parameter uniqueness, and absence of unexpected parameters.
pub fn assert_callback_url(
    callback_url: &str,
    redirect_uri: &str,
    additional_origins: &[String],
) -> AidResult<()> {
    if has_control_chars(callback_url) {
        return Err(AidError::callback(
            "Callback URL must not contain control characters",
        ));
    }
    let cb = Url::parse(callback_url)
        .map_err(|e| AidError::callback("Callback URL is invalid").with_detail(e))?;
    if !is_secure_url(&cb) || !cb.username().is_empty() || cb.password().is_some() {
        return Err(AidError::callback(
            "Callback URL must use HTTPS (or HTTP loopback) without credentials",
        ));
    }
    let expected = Url::parse(redirect_uri)
        .map_err(|e| AidError::configuration("Invalid redirect_uri").with_detail(e))?;
    let origins = allowed_origin_set(redirect_uri, additional_origins)?;
    if !origins.contains(&url_origin(&cb)) {
        return Err(AidError::callback(
            "Callback URL origin does not match configured redirect_uri",
        ));
    }
    if normalize_path(cb.path()) != normalize_path(expected.path()) {
        return Err(AidError::callback(
            "Callback URL path does not match configured redirect_uri",
        ));
    }
    let mut seen: HashSet<String> = HashSet::new();
    for (k, _) in cb.query_pairs() {
        let key = k.into_owned();
        if !seen.insert(key.clone()) {
            return Err(AidError::callback(format!(
                "Callback URL contains duplicate parameter \"{key}\""
            )));
        }
        if !ALLOWED_CALLBACK_PARAMS.contains(&key.as_str()) {
            return Err(AidError::callback(format!(
                "Callback URL contains unexpected parameter \"{key}\""
            )));
        }
    }
    Ok(())
}

/// Parse standard OAuth 2.0 callback query parameters from a URL.
pub fn parse_callback(callback_url: &str) -> AidResult<CallbackParams> {
    let cb = Url::parse(callback_url)
        .map_err(|e| AidError::callback("Invalid callback URL").with_detail(e))?;
    let map: HashMap<String, String> = cb
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let non_empty = |k: &str| map.get(k).filter(|v| !v.is_empty()).cloned();
    Ok(CallbackParams {
        code: non_empty("code"),
        state: non_empty("state"),
        error: non_empty("error"),
        error_description: non_empty("error_description"),
        error_uri: non_empty("error_uri"),
        iss: non_empty("iss"),
    })
}
