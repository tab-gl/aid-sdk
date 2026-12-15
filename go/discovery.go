package aceid

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultDiscoveryCacheTTL is the default discovery cache lifetime (1 hour).
const DefaultDiscoveryCacheTTL = time.Hour

const defaultMaxDiscoveryCacheEntries = 64

var cacheControlMaxAgeRe = regexp.MustCompile(`\bmax-age=(\d+)\b`)

func parseCacheControlTTL(header string) (noStore bool, maxAge time.Duration, hasMaxAge bool) {
	if header == "" {
		return false, 0, false
	}
	lower := strings.ToLower(header)
	if strings.Contains(lower, "no-store") || strings.Contains(lower, "no-cache") {
		return true, 0, false
	}
	match := cacheControlMaxAgeRe.FindStringSubmatch(lower)
	if len(match) < 2 {
		return false, 0, false
	}
	secs, err := strconv.Atoi(match[1])
	if err != nil || secs <= 0 {
		return true, 0, false
	}
	return false, time.Duration(secs) * time.Second, true
}

// DiscoveryCache caches OIDC discovery documents per issuer with bounded size and TTL.
type DiscoveryCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	timeout    time.Duration
	retry      RetryPolicy
	client     *http.Client
	entries    map[string]discoveryEntry
	order      []string
}

type discoveryEntry struct {
	doc       DiscoveryDocument
	expiresAt time.Time
}

// NewDiscoveryCache creates a thread-safe bounded OIDC discovery cache.
func NewDiscoveryCache(ttl, timeout time.Duration, retry RetryPolicy, client *http.Client) *DiscoveryCache {
	if ttl < 0 {
		ttl = DefaultDiscoveryCacheTTL
	}
	return &DiscoveryCache{
		ttl:        ttl,
		maxEntries: defaultMaxDiscoveryCacheEntries,
		timeout:    timeout,
		retry:      retry,
		client:     client,
		entries:    make(map[string]discoveryEntry),
	}
}

// Get returns a cached discovery document or fetches it from /.well-known/openid-configuration.
func (c *DiscoveryCache) Get(ctx context.Context, issuer string, forceRefresh bool) (DiscoveryDocument, error) {
	normalized, err := NormalizeIssuer(issuer)
	if err != nil {
		return DiscoveryDocument{}, err
	}
	if !forceRefresh && c.ttl > 0 {
		c.mu.Lock()
		entry, ok := c.entries[normalized]
		c.mu.Unlock()
		if ok && time.Now().Before(entry.expiresAt) {
			return entry.doc, nil
		}
	}

	doc, cacheControl, err := fetchDiscoveryWithMeta(ctx, normalized, c.timeout, c.retry, c.client)
	if err != nil {
		return DiscoveryDocument{}, err
	}
	if c.ttl > 0 {
		noStore, maxAge, hasMaxAge := parseCacheControlTTL(cacheControl)
		if !noStore {
			effectiveTTL := c.ttl
			if hasMaxAge && maxAge < effectiveTTL {
				effectiveTTL = maxAge
			}
			if effectiveTTL > 0 {
				c.mu.Lock()
				if _, exists := c.entries[normalized]; !exists {
					if c.maxEntries > 0 && len(c.entries) >= c.maxEntries && len(c.order) > 0 {
						oldest := c.order[0]
						c.order = c.order[1:]
						delete(c.entries, oldest)
					}
					c.order = append(c.order, normalized)
				}
				c.entries[normalized] = discoveryEntry{
					doc:       doc,
					expiresAt: time.Now().Add(effectiveTTL),
				}
				c.mu.Unlock()
			}
		}
	}
	return doc, nil
}

// Clear evicts all cached discovery documents.
func (c *DiscoveryCache) Clear() {
	c.mu.Lock()
	c.entries = make(map[string]discoveryEntry)
	c.order = nil
	c.mu.Unlock()
}

func validateEndpointURL(name, raw, issuer string) error {
	if raw == "" {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery document is missing %q", name))
	}
	if hasControlChars(raw) || strings.Contains(raw, "#") {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q must not contain fragments or control characters", name))
	}
	if hasObfuscatedHostSyntax(raw) {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q contains an obfuscated, non-canonical, or prohibited host", name))
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q must be a valid URL without credentials or fragments", name))
	}
	if isProhibitedInternalHost(u.Hostname()) {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q must not point to a prohibited private, link-local, or metadata host", name))
	}
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return NewError(ErrCodeDiscovery, "Invalid issuer URL", WithCause(err))
	}
	issuerLoopback := isLoopbackHost(issuerURL.Hostname())
	endpointLoopback := isLoopbackHost(u.Hostname())
	if endpointLoopback && !issuerLoopback {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q must not target a loopback host for a non-loopback issuer", name))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(issuerLoopback && scheme == "http" && endpointLoopback) {
		return NewError(ErrCodeDiscovery, fmt.Sprintf("Discovery endpoint %q must use HTTPS", name))
	}
	return nil
}

func fetchDiscoveryWithMeta(
	ctx context.Context,
	issuer string,
	timeout time.Duration,
	retry RetryPolicy,
	client *http.Client,
) (DiscoveryDocument, string, error) {
	normalized, err := NormalizeIssuer(issuer)
	if err != nil {
		return DiscoveryDocument{}, "", err
	}
	target := normalized + "/.well-known/openid-configuration"
	resp, err := doRequestWithRetry(
		ctx,
		client,
		http.MethodGet,
		target,
		map[string]string{"Accept": "application/json"},
		nil,
		timeout,
		DefaultMaxResponseBytes,
		retry,
	)
	if err != nil {
		return DiscoveryDocument{}, "", NewError(ErrCodeDiscovery, "Failed to fetch OIDC discovery document", WithCause(err), WithRetryable(true))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return DiscoveryDocument{}, "", NewError(
			ErrCodeDiscovery,
			fmt.Sprintf("OIDC discovery endpoint returned HTTP %d", resp.Status),
			WithRetryable(IsRetryableStatus(resp.Status)),
		)
	}
	var doc DiscoveryDocument
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return DiscoveryDocument{}, "", NewError(ErrCodeDiscovery, "OIDC discovery document was not valid JSON", WithCause(err))
	}
	docIssuer, err := NormalizeIssuer(doc.Issuer)
	if err != nil || docIssuer != normalized {
		return DiscoveryDocument{}, "", NewError(ErrCodeDiscovery, "OIDC discovery issuer does not match the configured issuer")
	}
	doc.Issuer = docIssuer

	if err := validateEndpointURL("authorization_endpoint", doc.AuthorizationEndpoint, normalized); err != nil {
		return DiscoveryDocument{}, "", err
	}
	if err := validateEndpointURL("token_endpoint", doc.TokenEndpoint, normalized); err != nil {
		return DiscoveryDocument{}, "", err
	}
	for name, val := range map[string]string{
		"jwks_uri":             doc.JWKSURI,
		"userinfo_endpoint":    doc.UserInfoEndpoint,
		"revocation_endpoint":  doc.RevocationEndpoint,
		"end_session_endpoint": doc.EndSessionEndpoint,
	} {
		if val != "" {
			if err := validateEndpointURL(name, val, normalized); err != nil {
				return DiscoveryDocument{}, "", err
			}
		}
	}
	return doc, resp.Headers.Get("Cache-Control"), nil
}

// FetchDiscovery fetches and validates /.well-known/openid-configuration.
func FetchDiscovery(
	ctx context.Context,
	issuer string,
	timeout time.Duration,
	retry RetryPolicy,
	client *http.Client,
) (DiscoveryDocument, error) {
	doc, _, err := fetchDiscoveryWithMeta(ctx, issuer, timeout, retry, client)
	return doc, err
}
