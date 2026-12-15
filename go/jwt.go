package aceid

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultAllowedSigningAlgorithms lists the asymmetric JWS algorithms accepted by default.
// Symmetric algorithms (HS*) and "none" are unconditionally rejected.
var DefaultAllowedSigningAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// ResolveSigningAlgorithms intersects provider-advertised algorithms with the asymmetric allowlist.
func ResolveSigningAlgorithms(advertised, allowed []string) ([]string, error) {
	allow := allowed
	if len(allow) == 0 {
		allow = DefaultAllowedSigningAlgorithms
	}
	allowSet := make(map[string]bool, len(allow))
	for _, a := range allow {
		if !slices.Contains(DefaultAllowedSigningAlgorithms, a) {
			return nil, NewError(ErrCodeConfiguration, fmt.Sprintf("Unsupported or non-asymmetric signing algorithm %q", a))
		}
		allowSet[a] = true
	}
	if len(advertised) == 0 {
		out := make([]string, len(allow))
		copy(out, allow)
		return out, nil
	}
	var resolved []string
	for _, alg := range advertised {
		if allowSet[alg] && !slices.Contains(resolved, alg) {
			resolved = append(resolved, alg)
		}
	}
	if len(resolved) == 0 {
		return nil, NewError(ErrCodeToken, "Identity provider does not advertise any accepted asymmetric ID token signing algorithm")
	}
	return resolved, nil
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

const maxCachedJWKSEntries = 16

// JWKSCache caches remote JWKS documents with bounded size and a rotation cooldown.
type JWKSCache struct {
	mu               sync.Mutex
	ttl              time.Duration
	rotationCooldown time.Duration
	timeout          time.Duration
	client           *http.Client
	entries          map[string]jwksEntry
	order            []string
}

type jwksEntry struct {
	keys      []jwkKey
	fetchedAt time.Time
	expiresAt time.Time
}

// NewJWKSCache constructs a thread-safe JWKS cache with 10-minute TTL and 5-second rotation cooldown.
func NewJWKSCache(timeout time.Duration, client *http.Client) *JWKSCache {
	return &JWKSCache{
		ttl:              10 * time.Minute,
		rotationCooldown: 5 * time.Second,
		timeout:          timeout,
		client:           client,
		entries:          make(map[string]jwksEntry),
	}
}

// Clear removes all cached JWKS entries.
func (c *JWKSCache) Clear() {
	c.mu.Lock()
	c.entries = make(map[string]jwksEntry)
	c.order = nil
	c.mu.Unlock()
}

func (c *JWKSCache) getKeys(ctx context.Context, jwksURI string, forceRefresh bool) ([]jwkKey, error) {
	if hasObfuscatedHostSyntax(jwksURI) {
		return nil, NewError(ErrCodeToken, "JWKS URI contains an obfuscated, non-canonical, or prohibited host")
	}
	parsedJWKS, err := url.Parse(jwksURI)
	if err != nil || parsedJWKS.Scheme == "" || parsedJWKS.Host == "" || parsedJWKS.User != nil || parsedJWKS.Fragment != "" || strings.Contains(jwksURI, "#") {
		return nil, NewError(ErrCodeToken, "JWKS URI is invalid or contains credentials/fragments")
	}
	if isProhibitedInternalHost(parsedJWKS.Hostname()) {
		return nil, NewError(ErrCodeToken, "JWKS URI must not point to a prohibited private, link-local, or metadata host")
	}
	now := time.Now()
	c.mu.Lock()
	entry, exists := c.entries[jwksURI]
	c.mu.Unlock()

	if exists {
		if !forceRefresh && now.Before(entry.expiresAt) {
			return entry.keys, nil
		}
		if forceRefresh && now.Sub(entry.fetchedAt) < c.rotationCooldown {
			return entry.keys, nil
		}
	}

	resp, err := doRequestWithRetry(
		ctx,
		c.client,
		http.MethodGet,
		jwksURI,
		map[string]string{"Accept": "application/json"},
		nil,
		c.timeout,
		DefaultMaxResponseBytes,
		RetryPolicy{MaxRetries: 1},
	)
	if err != nil {
		return nil, NewError(ErrCodeDiscovery, "Failed to fetch JWKS", WithCause(err), WithRetryable(true))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, NewError(ErrCodeDiscovery, fmt.Sprintf("JWKS endpoint returned HTTP %d", resp.Status), WithRetryable(IsRetryableStatus(resp.Status)))
	}
	var doc jwksDocument
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return nil, NewError(ErrCodeToken, "JWKS response was not valid JSON", WithCause(err))
	}

	fetchedAt := time.Now()
	c.mu.Lock()
	if _, exists := c.entries[jwksURI]; !exists {
		if len(c.entries) >= maxCachedJWKSEntries && len(c.order) > 0 {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.entries, oldest)
		}
		c.order = append(c.order, jwksURI)
	}
	c.entries[jwksURI] = jwksEntry{
		keys:      doc.Keys,
		fetchedAt: fetchedAt,
		expiresAt: fetchedAt.Add(c.ttl),
	}
	c.mu.Unlock()
	return doc.Keys, nil
}

func jwkToPublicKey(k jwkKey, alg string) (any, error) {
	if k.Use != "" && k.Use != "sig" {
		return nil, fmt.Errorf("jwk use is not sig")
	}
	if k.Alg != "" && k.Alg != alg {
		return nil, fmt.Errorf("jwk alg mismatch")
	}
	switch {
	case strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS"):
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			return nil, fmt.Errorf("invalid RSA JWK")
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nBytes)
		e := new(big.Int).SetBytes(eBytes)
		if !e.IsInt64() || e.Int64() < 3 || n.BitLen() < 2048 {
			return nil, fmt.Errorf("weak or invalid RSA public key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil

	case strings.HasPrefix(alg, "ES"):
		if k.Kty != "EC" || k.X == "" || k.Y == "" {
			return nil, fmt.Errorf("invalid EC JWK")
		}
		var curve elliptic.Curve
		var expectedCrv string
		switch alg {
		case "ES256":
			curve, expectedCrv = elliptic.P256(), "P-256"
		case "ES384":
			curve, expectedCrv = elliptic.P384(), "P-384"
		case "ES512":
			curve, expectedCrv = elliptic.P521(), "P-521"
		default:
			return nil, fmt.Errorf("unsupported EC alg %q", alg)
		}
		if k.Crv != expectedCrv {
			return nil, fmt.Errorf("EC curve mismatch")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		pub := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		if _, err := pub.ECDH(); err != nil {
			return nil, fmt.Errorf("EC point is not on curve: %w", err)
		}
		return pub, nil

	case alg == "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.X == "" {
			return nil, fmt.Errorf("invalid Ed25519 JWK")
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func hashForAlg(alg string, input []byte) ([]byte, crypto.Hash, error) {
	switch alg {
	case "RS256", "PS256", "ES256":
		s := sha256.Sum256(input)
		return s[:], crypto.SHA256, nil
	case "RS384", "PS384", "ES384":
		s := sha512.Sum384(input)
		return s[:], crypto.SHA384, nil
	case "RS512", "PS512", "ES512":
		s := sha512.Sum512(input)
		return s[:], crypto.SHA512, nil
	default:
		return nil, 0, fmt.Errorf("unsupported hash algorithm %q", alg)
	}
}

func verifySignature(alg string, pub any, signingInput, sig []byte) bool {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		digest, hashAlg, err := hashForAlg(alg, signingInput)
		if err != nil {
			return false
		}
		return rsa.VerifyPKCS1v15(rsaPub, hashAlg, digest, sig) == nil

	case "PS256", "PS384", "PS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		digest, hashAlg, err := hashForAlg(alg, signingInput)
		if err != nil {
			return false
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hashAlg}
		return rsa.VerifyPSS(rsaPub, hashAlg, digest, sig, opts) == nil

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		var coordLen int
		switch alg {
		case "ES256":
			coordLen = 32
		case "ES384":
			coordLen = 48
		case "ES512":
			coordLen = 66
		}
		if len(sig) != coordLen*2 {
			return false
		}
		digest, _, err := hashForAlg(alg, signingInput)
		if err != nil {
			return false
		}
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		return ecdsa.Verify(ecPub, digest, r, s)

	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return false
		}
		return ed25519.Verify(edPub, signingInput, sig)

	default:
		return false
	}
}

// VerifyIDTokenOptions configures ID token verification.
type VerifyIDTokenOptions struct {
	IDToken               string
	JWKSURI               string
	Issuer                string
	Audience              string
	Nonce                 string
	NonceRequired         bool
	ClockToleranceSeconds int64
	MaxAgeSeconds         *int
	Algorithms            []string
	JWKSCache             *JWKSCache
}

// VerifyIDToken cryptographically verifies an OIDC ID token against remote JWKS and enforces all OIDC Core claims.
func VerifyIDToken(ctx context.Context, opts VerifyIDTokenOptions) (map[string]any, error) {
	if opts.IDToken == "" {
		return nil, NewError(ErrCodeToken, "ID token is empty")
	}
	parts := strings.Split(opts.IDToken, ".")
	if len(parts) != 3 {
		return nil, NewError(ErrCodeToken, "ID token must be a compact 3-part JWS")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, NewError(ErrCodeToken, "Failed to decode ID token header", WithCause(err))
	}
	var rawHeader map[string]any
	if err := json.Unmarshal(headerRaw, &rawHeader); err != nil {
		return nil, NewError(ErrCodeToken, "ID token header is not valid JSON", WithCause(err))
	}
	for _, forbidden := range []string{"jwk", "jku", "x5u", "x5c", "crit"} {
		if _, present := rawHeader[forbidden]; present {
			return nil, NewError(ErrCodeToken, fmt.Sprintf("ID token header contains unsupported %q parameter", forbidden))
		}
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil, NewError(ErrCodeToken, "ID token header is not valid JSON", WithCause(err))
	}

	allowed := opts.Algorithms
	if len(allowed) == 0 {
		allowed = DefaultAllowedSigningAlgorithms
	}
	if header.Alg == "" || header.Alg == "none" || strings.HasPrefix(header.Alg, "HS") || !slices.Contains(allowed, header.Alg) {
		return nil, NewError(ErrCodeToken, fmt.Sprintf("Disallowed or unsupported ID token signing algorithm %q", header.Alg))
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, NewError(ErrCodeToken, "Failed to decode ID token payload", WithCause(err))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, NewError(ErrCodeToken, "ID token signature is invalid or missing", WithCause(err))
	}

	var claims map[string]any
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return nil, NewError(ErrCodeToken, "ID token payload is not a JSON object", WithCause(err))
	}

	cache := opts.JWKSCache
	if cache == nil {
		cache = NewJWKSCache(DefaultRequestTimeout, nil)
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	tryVerify := func(keys []jwkKey) bool {
		for _, k := range keys {
			if header.Kid != "" && k.Kid != "" && k.Kid != header.Kid {
				continue
			}
			pub, err := jwkToPublicKey(k, header.Alg)
			if err != nil {
				continue
			}
			if verifySignature(header.Alg, pub, signingInput, sig) {
				return true
			}
		}
		return false
	}

	keys, err := cache.getKeys(ctx, opts.JWKSURI, false)
	if err != nil {
		return nil, err
	}
	verified := tryVerify(keys)
	if !verified {
		refreshedKeys, err := cache.getKeys(ctx, opts.JWKSURI, true)
		if err != nil {
			return nil, err
		}
		verified = tryVerify(refreshedKeys)
	}
	if !verified {
		return nil, NewError(ErrCodeToken, "ID token signature verification failed")
	}

	if err := ValidateVerifiedIDTokenClaims(claims, opts, time.Now().Unix()); err != nil {
		return nil, err
	}
	return claims, nil
}

func claimFloat(claims map[string]any, name string) (float64, bool) {
	v, ok := claims[name]
	if !ok {
		return 0, false
	}
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// ValidateVerifiedIDTokenClaims checks standard OIDC Core §3.1.3.7 claims.
func ValidateVerifiedIDTokenClaims(claims map[string]any, opts VerifyIDTokenOptions, nowSec int64) error {
	iss, _ := claims["iss"].(string)
	normClaimIss, err := NormalizeIssuer(iss)
	if err != nil {
		return NewError(ErrCodeToken, "ID token has an invalid issuer claim")
	}
	normExpectedIss, err := NormalizeIssuer(opts.Issuer)
	if err != nil || normClaimIss != normExpectedIss {
		return NewError(ErrCodeToken, "ID token issuer does not match the configured issuer")
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		return NewError(ErrCodeToken, "ID token is missing \"sub\"")
	}

	switch aud := claims["aud"].(type) {
	case string:
		if aud != opts.Audience {
			return NewError(ErrCodeToken, "ID token audience does not match clientID")
		}
	case []any:
		found := false
		for _, item := range aud {
			if s, ok := item.(string); ok && s == opts.Audience {
				found = true
				break
			}
		}
		if !found {
			return NewError(ErrCodeToken, "ID token audience does not include clientID")
		}
		if len(aud) > 1 {
			azp, _ := claims["azp"].(string)
			if azp != opts.Audience {
				return NewError(ErrCodeToken, "Multi-audience ID token must have matching \"azp\" claim")
			}
		}
	default:
		return NewError(ErrCodeToken, "ID token is missing a valid \"aud\" claim")
	}
	if azpRaw, exists := claims["azp"]; exists {
		if azp, ok := azpRaw.(string); !ok || azp != opts.Audience {
			return NewError(ErrCodeToken, "ID token \"azp\" does not match clientID")
		}
	}

	skew := float64(opts.ClockToleranceSeconds)
	if skew < 0 {
		skew = 0
	}
	now := float64(nowSec)

	exp, ok := claimFloat(claims, "exp")
	if !ok {
		return NewError(ErrCodeToken, "ID token is missing numeric \"exp\"")
	}
	if now-skew >= exp {
		return NewError(ErrCodeToken, "ID token has expired")
	}

	iat, ok := claimFloat(claims, "iat")
	if !ok {
		return NewError(ErrCodeToken, "ID token is missing numeric \"iat\"")
	}
	if iat > now+skew {
		return NewError(ErrCodeToken, "ID token \"iat\" is in the future")
	}

	if _, hasNbf := claims["nbf"]; hasNbf {
		nbf, ok := claimFloat(claims, "nbf")
		if !ok {
			return NewError(ErrCodeToken, "ID token \"nbf\" claim must be a finite number")
		}
		if now+skew < nbf {
			return NewError(ErrCodeToken, "ID token is not yet valid (nbf)")
		}
	}

	claimNonce, hasNonce := claims["nonce"].(string)
	if opts.Nonce != "" {
		if opts.NonceRequired && (!hasNonce || claimNonce == "") {
			return NewError(ErrCodeToken, "ID token is missing expected \"nonce\"")
		}
		if hasNonce && subtle.ConstantTimeCompare([]byte(claimNonce), []byte(opts.Nonce)) != 1 {
			return NewError(ErrCodeToken, "ID token \"nonce\" mismatch")
		}
	} else if opts.NonceRequired {
		return NewError(ErrCodeToken, "Expected nonce is required for ID token verification")
	}

	if opts.MaxAgeSeconds != nil {
		authTime, ok := claimFloat(claims, "auth_time")
		if !ok {
			return NewError(ErrCodeToken, "ID token is missing \"auth_time\" required by max_age")
		}
		if authTime > now+skew {
			return NewError(ErrCodeToken, "ID token \"auth_time\" is in the future")
		}
		if now-authTime > float64(*opts.MaxAgeSeconds)+skew {
			return NewError(ErrCodeToken, "ID token \"auth_time\" exceeds requested max_age")
		}
	}

	return nil
}
