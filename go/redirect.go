package aceid

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	rawAuthorityRe   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)`)
	numericIPv4PartRe = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$`)
	canonicalOctetRe = regexp.MustCompile(`^(?:0|[1-9]\d{0,2})$`)
)

func hasUnicodeDotConfusable(s string) bool {
	for _, r := range s {
		if r == '\u3002' || r == '\uff0e' || r == '\uff61' {
			return true
		}
	}
	return false
}

func extractRawAuthorityHost(rawURL string) string {
	m := rawAuthorityRe.FindStringSubmatch(rawURL)
	if len(m) < 2 {
		return ""
	}
	authority := m[1]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if strings.HasPrefix(authority, "[") {
		if closeIdx := strings.Index(authority, "]"); closeIdx >= 0 {
			return authority[:closeIdx+1]
		}
		return authority
	}
	if colon := strings.Index(authority, ":"); colon >= 0 {
		return authority[:colon]
	}
	return authority
}

func hasObfuscatedHostSyntax(rawURL string) bool {
	rawHost := extractRawAuthorityHost(rawURL)
	if rawHost == "" {
		return false
	}
	if hasUnicodeDotConfusable(rawHost) || strings.Contains(rawHost, "%") {
		return true
	}
	if strings.HasPrefix(rawHost, "[") {
		return false
	}
	stripped := strings.TrimRight(rawHost, ".")
	if stripped == "" {
		return true
	}
	parts := strings.Split(stripped, ".")
	last := parts[len(parts)-1]
	if !numericIPv4PartRe.MatchString(last) {
		return false
	}
	if len(parts) != 4 {
		return true
	}
	for _, p := range parts {
		if !canonicalOctetRe.MatchString(p) {
			return true
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return true
		}
	}
	return false
}

var allowedCallbackParams = map[string]bool{
	"code":              true,
	"state":             true,
	"error":             true,
	"error_description": true,
	"error_uri":         true,
	"iss":               true,
	"session_state":     true,
}

var prohibitedMetadataHosts = map[string]bool{
	"metadata.google.internal": true,
	"metadata.internal":        true,
	"instance-data":            true,
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isProhibitedIPv4(ip4 net.IP) bool {
	a, b := ip4[0], ip4[1]
	if a == 0 {
		return true // 0.0.0.0/8 unspecified
	}
	if a == 10 {
		return true // 10.0.0.0/8 private
	}
	if a == 100 && b >= 64 && b <= 127 {
		return true // 100.64.0.0/10 CGNAT
	}
	if a == 169 && b == 254 {
		return true // 169.254.0.0/16 link-local / cloud metadata
	}
	if a == 172 && b >= 16 && b <= 31 {
		return true // 172.16.0.0/12 private
	}
	if a == 192 && b == 168 {
		return true // 192.168.0.0/16 private
	}
	return a >= 224 // multicast + reserved
}

// isProhibitedInternalHost blocks private, link-local, CGNAT, NAT64, multicast,
// unspecified, IPv4-mapped IPv6, and cloud-metadata hosts to prevent SSRF.
func isProhibitedInternalHost(host string) bool {
	raw := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "]"), "[")
	if raw == "" || strings.Contains(raw, "%") || hasUnicodeDotConfusable(raw) {
		return true
	}
	h := strings.TrimRight(raw, ".")
	if h == "" || prohibitedMetadataHosts[h] {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Reject IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) as well as prohibited IPv4 ranges.
		if strings.Contains(h, ":") && ip4[0] == 127 {
			return true
		}
		if ip4[0] == 127 {
			return false
		}
		return isProhibitedIPv4(ip4)
	}
	if ip16 := ip.To16(); ip16 != nil {
		// 64:ff9b::/96 NAT64 well-known prefix (RFC 6052)
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			zeroMid := true
			for i := 4; i < 12; i++ {
				if ip16[i] != 0 {
					zeroMid = false
					break
				}
			}
			if zeroMid {
				mapped := ip16[12:16]
				return mapped[0] == 127 || isProhibitedIPv4(mapped)
			}
		}
	}
	if ip.IsLoopback() {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func isLoopbackHost(host string) bool {
	h := strings.TrimRight(strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "]"), "["), ".")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// validateResolvedIPs enforces server-side SSRF / DNS-rebinding protection on resolved IP addresses.
func validateResolvedIPs(hostname string, ips []net.IP) error {
	hostLoopback := isLoopbackHost(hostname)
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		addr := ip.String()
		if isProhibitedInternalHost(addr) {
			return NewError(ErrCodeDiscovery, fmt.Sprintf("Resolved IP address for %q is a prohibited private, link-local, or metadata address", hostname))
		}
		if !hostLoopback && ip.IsLoopback() {
			return NewError(ErrCodeDiscovery, fmt.Sprintf("Non-loopback host %q resolved to a loopback address", hostname))
		}
	}
	return nil
}

func isSecureURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return true
	}
	if scheme == "http" && isLoopbackHost(u.Hostname()) {
		return true
	}
	return false
}

func urlOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return fmt.Sprintf("%s://%s:%s", scheme, host, port)
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/"
		}
	}
	return p
}

// NormalizeIssuer validates and normalizes an OIDC issuer URL.
func NormalizeIssuer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", NewError(ErrCodeDiscovery, "Issuer URL must be a non-empty string without control characters")
	}
	if hasObfuscatedHostSyntax(trimmed) {
		return "", NewError(ErrCodeDiscovery, "Issuer URL contains an obfuscated, non-canonical, or prohibited host")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", NewError(ErrCodeDiscovery, "Invalid issuer URL", WithCause(err))
	}
	if isProhibitedInternalHost(u.Hostname()) {
		return "", NewError(ErrCodeDiscovery, "Issuer URL must not point to a prohibited private, link-local, or metadata host")
	}
	if !isSecureURL(u) {
		return "", NewError(ErrCodeDiscovery, "Issuer URL must use HTTPS (or HTTP loopback)")
	}
	if u.User != nil {
		return "", NewError(ErrCodeDiscovery, "Issuer URL must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", NewError(ErrCodeDiscovery, "Issuer URL must not contain a query string or fragment")
	}
	path := strings.TrimRight(u.Path, "/")
	return urlOrigin(u) + path, nil
}

func allowedOriginSet(redirectURI string, additional []string) (map[string]bool, error) {
	u, err := url.Parse(redirectURI)
	if err != nil || !isSecureURL(u) {
		return nil, NewError(ErrCodeConfiguration, fmt.Sprintf("Invalid redirectURI: %q", redirectURI), WithCause(err))
	}
	set := map[string]bool{urlOrigin(u): true}
	for _, raw := range additional {
		au, err := url.Parse(raw)
		if err != nil || !isSecureURL(au) {
			return nil, NewError(ErrCodeConfiguration, fmt.Sprintf("Invalid additionalRedirectOrigin: %q", raw), WithCause(err))
		}
		set[urlOrigin(au)] = true
	}
	return set, nil
}

// NormalizeReturnTo validates a post-login returnTo URL against the client's allowed origins.
func NormalizeReturnTo(returnTo, redirectURI string, additionalOrigins []string) (string, error) {
	trimmed := strings.TrimSpace(returnTo)
	if trimmed == "" {
		return "", nil
	}
	if hasControlChars(trimmed) || strings.HasPrefix(trimmed, "//") || strings.Contains(trimmed, "\\") {
		return "", NewError(ErrCodeConfiguration, "returnTo must not contain control characters, backslashes, or be protocol-relative")
	}
	base, err := url.Parse(redirectURI)
	if err != nil || !isSecureURL(base) {
		return "", NewError(ErrCodeConfiguration, "Invalid redirectURI", WithCause(err))
	}
	resolved, err := base.Parse(trimmed)
	if err != nil || !isSecureURL(resolved) {
		return "", NewError(ErrCodeConfiguration, fmt.Sprintf("returnTo must be a valid HTTPS (or loopback) URL: %q", returnTo), WithCause(err))
	}
	if resolved.User != nil {
		return "", NewError(ErrCodeConfiguration, "returnTo must not contain credentials")
	}
	origins, err := allowedOriginSet(redirectURI, additionalOrigins)
	if err != nil {
		return "", err
	}
	if !origins[urlOrigin(resolved)] {
		return "", NewError(ErrCodeConfiguration, "returnTo origin is not permitted for this client")
	}
	return resolved.String(), nil
}

// ValidatePostLogoutRedirect validates a post-logout redirect URL.
func ValidatePostLogoutRedirect(target, redirectURI string, additionalOrigins []string) (string, error) {
	return NormalizeReturnTo(target, redirectURI, additionalOrigins)
}

// CallbackParams holds parsed OAuth callback query parameters.
type CallbackParams struct {
	Code             string
	State            string
	Error            string
	ErrorDescription string
	ErrorURI         string
	Iss              string
}

// AssertCallbackURL verifies origin, path, parameter uniqueness, and disallowed extras.
func AssertCallbackURL(callbackURL, redirectURI string, additionalOrigins []string) error {
	if hasControlChars(callbackURL) {
		return NewError(ErrCodeCallback, "Callback URL must not contain control characters")
	}
	cb, err := url.Parse(callbackURL)
	if err != nil || cb.Scheme == "" || cb.Host == "" {
		return NewError(ErrCodeCallback, "Callback URL is invalid", WithCause(err))
	}
	if !isSecureURL(cb) || cb.User != nil {
		return NewError(ErrCodeCallback, "Callback URL must use HTTPS (or HTTP loopback) without credentials")
	}
	expected, err := url.Parse(redirectURI)
	if err != nil {
		return NewError(ErrCodeConfiguration, "Invalid redirectURI", WithCause(err))
	}
	origins, err := allowedOriginSet(redirectURI, additionalOrigins)
	if err != nil {
		return err
	}
	if !origins[urlOrigin(cb)] {
		return NewError(ErrCodeCallback, "Callback URL origin does not match configured redirectURI")
	}
	if normalizePath(cb.Path) != normalizePath(expected.Path) {
		return NewError(ErrCodeCallback, "Callback URL path does not match configured redirectURI")
	}
	values, err := url.ParseQuery(cb.RawQuery)
	if err != nil {
		return NewError(ErrCodeCallback, "Callback URL has malformed query parameters", WithCause(err))
	}
	for k, vals := range values {
		if len(vals) > 1 {
			return NewError(ErrCodeCallback, fmt.Sprintf("Callback URL contains duplicate parameter %q", k))
		}
		if !allowedCallbackParams[k] {
			return NewError(ErrCodeCallback, fmt.Sprintf("Callback URL contains unexpected parameter %q", k))
		}
	}
	return nil
}

// ParseCallback extracts standard OAuth callback query parameters.
func ParseCallback(callbackURL string) (CallbackParams, error) {
	cb, err := url.Parse(callbackURL)
	if err != nil {
		return CallbackParams{}, NewError(ErrCodeCallback, "Invalid callback URL", WithCause(err))
	}
	q := cb.Query()
	return CallbackParams{
		Code:             q.Get("code"),
		State:            q.Get("state"),
		Error:            q.Get("error"),
		ErrorDescription: q.Get("error_description"),
		ErrorURI:         q.Get("error_uri"),
		Iss:              q.Get("iss"),
	}, nil
}
