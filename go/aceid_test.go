package aceid

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type testOIDCProvider struct {
	server        *httptest.Server
	clientID      string
	clientSecret  string
	rsaKey        *rsa.PrivateKey
	ec256Key      *ecdsa.PrivateKey
	ec384Key      *ecdsa.PrivateKey
	edPriv        ed25519.PrivateKey
	edPub         ed25519.PublicKey
	mu            sync.Mutex
	codes         map[string]struct{ challenge, nonce string }
	tokenCalls    int
	userinfoCalls int
	apiCalls      int
	apiAuths      []string
	refreshDelay  time.Duration
	userinfoDelay time.Duration
	failRefreshIG bool
	devicePollErrors []string
	deviceTokenType  string
	advertisePAR     bool
	parRequests      map[string]map[string]string
	tokenDPoPProofs  []string
	revokeTokens     []string
	devicePolls      map[string]int
}

func newTestOIDCProvider(t *testing.T) *testOIDCProvider {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	ec256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ec256 keygen: %v", err)
	}
	ec384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ec384 keygen: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}

	p := &testOIDCProvider{
		clientID:       "go-client",
		clientSecret:   "go-secret",
		rsaKey:         rsaKey,
		ec256Key:       ec256Key,
		ec384Key:       ec384Key,
		edPriv:         edPriv,
		edPub:          edPub,
		codes:          make(map[string]struct{ challenge, nonce string }),
		deviceTokenType: "Bearer",
		parRequests:    make(map[string]map[string]string),
		devicePolls:    make(map[string]int),
	}
	p.server = httptest.NewServer(http.HandlerFunc(p.serveHTTP))
	t.Cleanup(p.server.Close)
	return p
}

func bigIntB64(n *big.Int, size int) string {
	b := n.Bytes()
	if size > 0 && len(b) < size {
		padded := make([]byte, size)
		copy(padded[size-len(b):], b)
		b = padded
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (p *testOIDCProvider) signJWT(alg, kid string, claims map[string]any) (string, error) {
	headerBytes, err := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)

	var sig []byte
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.rsaKey, crypto.SHA256, sum[:])
	case "PS256":
		sum := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPSS(rand.Reader, p.rsaKey, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	case "ES256":
		sum := sha256.Sum256([]byte(input))
		r, s, signErr := ecdsa.Sign(rand.Reader, p.ec256Key, sum[:])
		err = signErr
		sig = append(padBytes(r.Bytes(), 32), padBytes(s.Bytes(), 32)...)
	case "ES384":
		sum := sha512.Sum384([]byte(input))
		r, s, signErr := ecdsa.Sign(rand.Reader, p.ec384Key, sum[:])
		err = signErr
		sig = append(padBytes(r.Bytes(), 48), padBytes(s.Bytes(), 48)...)
	case "EdDSA":
		sig = ed25519.Sign(p.edPriv, []byte(input))
	case "HS256":
		mac := hmac.New(sha256.New, []byte("shared-secret"))
		_, _ = mac.Write([]byte(input))
		sig = mac.Sum(nil)
	case "none":
		sig = nil
	default:
		return "", NewError(ErrCodeToken, "unsupported test alg "+alg)
	}
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func padBytes(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

func (p *testOIDCProvider) defaultClaims(extra map[string]any) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{
		"iss":       p.server.URL,
		"sub":       "user-go-1",
		"aud":       p.clientID,
		"iat":       now,
		"exp":       now + 300,
		"auth_time": now - 5,
		"email":     "go@example.test",
		"name":      "Go Tester",
	}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func (p *testOIDCProvider) serveHTTP(w http.ResponseWriter, r *http.Request) {
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		doc := DiscoveryDocument{
			Issuer:                           p.server.URL,
			AuthorizationEndpoint:            p.server.URL + "/authorize",
			TokenEndpoint:                    p.server.URL + "/token",
			UserInfoEndpoint:                 p.server.URL + "/userinfo",
			JWKSURI:                          p.server.URL + "/jwks",
			RevocationEndpoint:               p.server.URL + "/revoke",
			EndSessionEndpoint:               p.server.URL + "/logout",
			DeviceAuthorizationEndpoint:      p.server.URL + "/device/auth",
			ResponseTypesSupported:           []string{"code"},
			GrantTypesSupported:              []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
			CodeChallengeMethodsSupported:    []string{"S256"},
			IDTokenSigningAlgValuesSupported: []string{"RS256", "PS256", "ES256", "ES384", "EdDSA"},
		}
		if p.advertisePAR {
			doc.PushedAuthorizationRequestEndpoint = p.server.URL + "/par"
		}
		writeJSON(200, doc)
	case "/jwks":
		writeJSON(200, map[string]any{
			"keys": []map[string]string{
				{"kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig", "n": bigIntB64(p.rsaKey.N, 0), "e": bigIntB64(big.NewInt(int64(p.rsaKey.E)), 0)},
				{"kty": "RSA", "kid": "pss-1", "alg": "PS256", "use": "sig", "n": bigIntB64(p.rsaKey.N, 0), "e": bigIntB64(big.NewInt(int64(p.rsaKey.E)), 0)},
				{"kty": "EC", "kid": "ec-256", "crv": "P-256", "alg": "ES256", "use": "sig", "x": bigIntB64(p.ec256Key.X, 32), "y": bigIntB64(p.ec256Key.Y, 32)},
				{"kty": "EC", "kid": "ec-384", "crv": "P-384", "alg": "ES384", "use": "sig", "x": bigIntB64(p.ec384Key.X, 48), "y": bigIntB64(p.ec384Key.Y, 48)},
				{"kty": "OKP", "kid": "ed-1", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "x": base64.RawURLEncoding.EncodeToString(p.edPub)},
			},
		})
	case "/token":
		_ = r.ParseForm()
		p.mu.Lock()
		delay := p.refreshDelay
		failIG := p.failRefreshIG
		p.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		p.mu.Lock()
		p.tokenCalls++
		gen := p.tokenCalls
		p.mu.Unlock()

		p.mu.Lock()
		p.tokenDPoPProofs = append(p.tokenDPoPProofs, r.Header.Get("DPoP"))
		p.mu.Unlock()

		switch r.Form.Get("grant_type") {
		case "urn:ietf:params:oauth:grant-type:device_code":
			deviceCode := r.Form.Get("device_code")
			p.mu.Lock()
			idx := p.devicePolls[deviceCode]
			p.devicePolls[deviceCode] = idx + 1
			errs := p.devicePollErrors
			tokenType := p.deviceTokenType
			p.mu.Unlock()
			if idx < len(errs) {
				writeJSON(400, map[string]string{"error": errs[idx]})
				return
			}
			idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(nil))
			if err != nil {
				writeJSON(500, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(200, map[string]any{
				"access_token":  "device-access-" + strconv.Itoa(gen),
				"refresh_token": "device-refresh-" + strconv.Itoa(gen),
				"id_token":      idTok,
				"token_type":    tokenType,
				"expires_in":    3600,
				"scope":         "openid profile email",
			})
		case "authorization_code":
			code := r.Form.Get("code")
			p.mu.Lock()
			entry, ok := p.codes[code]
			p.mu.Unlock()
			if ok {
				ch, err := CreateCodeChallenge(r.Form.Get("code_verifier"))
				if err != nil || ch != entry.challenge {
					writeJSON(400, map[string]string{"error": "invalid_grant"})
					return
				}
			}
			nonce := entry.nonce
			if nonce == "" {
				nonce = "default-nonce"
			}
			idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(map[string]any{"nonce": nonce}))
			if err != nil {
				writeJSON(500, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(200, map[string]any{
				"access_token":  "access-" + strconv.Itoa(gen),
				"refresh_token": "refresh-" + strconv.Itoa(gen),
				"id_token":      idTok,
				"token_type":    "Bearer",
				"expires_in":    3600,
				"scope":         "openid profile email",
			})
		case "refresh_token":
			if failIG {
				writeJSON(400, map[string]string{"error": "invalid_grant"})
				return
			}
			idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(nil))
			if err != nil {
				writeJSON(500, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(200, map[string]any{
				"access_token":  "refreshed-access-" + strconv.Itoa(gen),
				"refresh_token": "refreshed-refresh-" + strconv.Itoa(gen),
				"id_token":      idTok,
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		default:
			writeJSON(400, map[string]string{"error": "unsupported_grant_type"})
		}
	case "/userinfo":
		p.mu.Lock()
		uiDelay := p.userinfoDelay
		p.mu.Unlock()
		if uiDelay > 0 {
			time.Sleep(uiDelay)
		}
		p.mu.Lock()
		p.userinfoCalls++
		p.mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			writeJSON(401, map[string]string{"error": "unauthorized"})
			return
		}
		writeJSON(200, map[string]any{"sub": "user-go-1", "name": "Updated Go User", "email": "updated@example.test"})
	case "/protected":
		p.mu.Lock()
		p.apiCalls++
		callNo := p.apiCalls
		p.apiAuths = append(p.apiAuths, r.Header.Get("Authorization"))
		p.mu.Unlock()
		if callNo == 1 {
			writeJSON(401, map[string]string{"error": "expired"})
			return
		}
		writeJSON(200, map[string]bool{"ok": true})
	case "/device/auth":
		_ = r.ParseForm()
		p.mu.Lock()
		p.devicePolls["device-code-1"] = 0
		p.mu.Unlock()
		writeJSON(200, map[string]any{
			"device_code":               "device-code-1",
			"user_code":                 "ABCD1234",
			"verification_uri":          p.server.URL + "/device",
			"verification_uri_complete": p.server.URL + "/device?user_code=ABCD-1234",
			"expires_in":                600,
			"interval":                  1,
		})
	case "/par":
		_ = r.ParseForm()
		form := map[string]string{}
		for k := range r.Form {
			form[k] = r.Form.Get(k)
		}
		p.mu.Lock()
		uri := "urn:ietf:params:oauth:request_uri:fixture"
		p.parRequests[uri] = form
		p.mu.Unlock()
		writeJSON(201, map[string]any{"request_uri": uri, "expires_in": 60})
	case "/revoke":
		_ = r.ParseForm()
		p.mu.Lock()
		p.revokeTokens = append(p.revokeTokens, r.Form.Get("token"))
		p.mu.Unlock()
		writeJSON(200, map[string]any{})
	default:
		writeJSON(404, map[string]string{"error": "not_found"})
	}
}

func TestPKCEAndRedirectValidation(t *testing.T) {
	verifier, err := CreateCodeVerifier(32)
	if err != nil || len(verifier) != 43 {
		t.Fatalf("unexpected verifier: len=%d err=%v", len(verifier), err)
	}
	challenge, err := CreateCodeChallenge(verifier)
	if err != nil || len(challenge) != 43 || challenge == verifier {
		t.Fatalf("unexpected challenge: %q err=%v", challenge, err)
	}
	if got, err := NormalizeIssuer("https://id.example.com/"); err != nil || got != "https://id.example.com" {
		t.Fatalf("NormalizeIssuer failed: got=%q err=%v", got, err)
	}
	if _, err := NormalizeIssuer("http://id.example.com"); err == nil {
		t.Fatal("expected HTTP non-loopback issuer to fail")
	}
	if _, err := NormalizeReturnTo("https://evil.example.com", "https://app.example.com/cb", nil); err == nil {
		t.Fatal("expected cross-origin returnTo to fail")
	}
	if err := AssertCallbackURL("https://app.example.com/cb?code=1&code=2&state=s", "https://app.example.com/cb", nil); err == nil {
		t.Fatal("expected duplicate callback parameter to fail")
	}
}

func TestJWTVerificationAndAlgorithmRestrictions(t *testing.T) {
	p := newTestOIDCProvider(t)
	ctx := context.Background()
	cache := NewJWKSCache(5*time.Second, p.server.Client())
	maxAge := 60

	for _, tc := range []struct{ alg, kid string }{
		{"RS256", "rsa-1"},
		{"PS256", "pss-1"},
		{"ES256", "ec-256"},
		{"ES384", "ec-384"},
		{"EdDSA", "ed-1"},
	} {
		tok, err := p.signJWT(tc.alg, tc.kid, p.defaultClaims(map[string]any{"nonce": "n1"}))
		if err != nil {
			t.Fatalf("sign %s: %v", tc.alg, err)
		}
		claims, err := VerifyIDToken(ctx, VerifyIDTokenOptions{
			IDToken:               tok,
			JWKSURI:               p.server.URL + "/jwks",
			Issuer:                p.server.URL,
			Audience:              p.clientID,
			Nonce:                 "n1",
			NonceRequired:         true,
			ClockToleranceSeconds: 60,
			MaxAgeSeconds:         &maxAge,
			JWKSCache:             cache,
		})
		if err != nil || claims["sub"] != "user-go-1" {
			t.Fatalf("verify %s failed: claims=%v err=%v", tc.alg, claims, err)
		}
	}

	// Reject alg: none and HS256
	noneTok, err := p.signJWT("none", "", p.defaultClaims(nil))
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	if _, err := VerifyIDToken(ctx, VerifyIDTokenOptions{IDToken: noneTok, JWKSURI: p.server.URL + "/jwks", Issuer: p.server.URL, Audience: p.clientID, JWKSCache: cache}); err == nil {
		t.Fatal("expected alg=none to be rejected")
	}
	hsTok, err := p.signJWT("HS256", "", p.defaultClaims(nil))
	if err != nil {
		t.Fatalf("sign HS256: %v", err)
	}
	if _, err := VerifyIDToken(ctx, VerifyIDTokenOptions{IDToken: hsTok, JWKSURI: p.server.URL + "/jwks", Issuer: p.server.URL, Audience: p.clientID, JWKSCache: cache}); err == nil {
		t.Fatal("expected HS256 to be rejected")
	}
}

func TestFullPKCEFlowSingleFlightAndAuthorizedTransport(t *testing.T) {
	p := newTestOIDCProvider(t)
	ctx := context.Background()
	client, err := NewClient(Config{
		Issuer:      p.server.URL,
		ClientID:    p.clientID,
		RedirectURI: p.server.URL + "/callback",
		Storage:     NewMemoryStorage(),
		HTTPClient:  p.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	maxAge := 120
	req, err := client.CreateAuthorizationRequest(ctx, &AuthorizationOptions{ReturnTo: "/dashboard", MaxAge: &maxAge})
	if err != nil {
		t.Fatalf("CreateAuthorizationRequest: %v", err)
	}
	p.mu.Lock()
	p.codes["good-code"] = struct{ challenge, nonce string }{req.CodeChallenge, req.Nonce}
	p.mu.Unlock()

	res, err := client.HandleCallback(ctx, p.server.URL+"/callback?code=good-code&state="+req.State+"&iss="+p.server.URL)
	if err != nil || res.Session.User.Sub != "user-go-1" {
		t.Fatalf("HandleCallback failed: res=%+v err=%v", res, err)
	}

	info := client.IntrospectSession()
	if !info.Authenticated || info.Health != HealthValid || info.Subject != "user-go-1" {
		t.Fatalf("unexpected introspection: %+v", info)
	}
	if claims := client.GetIDTokenClaims(); claims == nil || claims["sub"] != "user-go-1" {
		t.Fatalf("unexpected cached claims: %v", claims)
	}

	// Single-flight profile fetch
	p.mu.Lock()
	p.userinfoDelay = 60 * time.Millisecond
	p.mu.Unlock()
	startCh := make(chan struct{})
	var readyWg sync.WaitGroup
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		readyWg.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			readyWg.Done()
			<-startCh
			if _, err := client.FetchUserProfile(ctx, false); err != nil {
				t.Errorf("FetchUserProfile: %v", err)
			}
		}()
	}
	readyWg.Wait()
	close(startCh)
	wg.Wait()
	p.mu.Lock()
	p.userinfoDelay = 0
	uiCalls := p.userinfoCalls
	p.mu.Unlock()
	if uiCalls != 1 {
		t.Fatalf("expected 1 single-flight userinfo call, got %d", uiCalls)
	}

	// AuthorizedTransport retries once on 401
	apiClient := &http.Client{Transport: client.AuthorizedTransport(p.server.Client().Transport, []string{p.server.URL})}
	resp, err := apiClient.Get(p.server.URL + "/protected")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("AuthorizedTransport GET failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	p.mu.Lock()
	apiCalls := p.apiCalls
	apiAuths := append([]string(nil), p.apiAuths...)
	p.mu.Unlock()
	if apiCalls != 2 || len(apiAuths) != 2 || apiAuths[0] == apiAuths[1] {
		t.Fatalf("expected 401 retry with refreshed token, calls=%d auths=%v", apiCalls, apiAuths)
	}

	report := client.ValidateConfiguration(ctx)
	if !report.OK {
		t.Fatalf("ValidateConfiguration failed: %+v", report)
	}

	logoutURL, err := client.SignOut(ctx, p.server.URL+"/")
	if err != nil || !strings.Contains(logoutURL, "/logout") || client.GetSession() != nil {
		t.Fatalf("SignOut failed: url=%q err=%v", logoutURL, err)
	}
}

func TestServerClientSealedPayloadStorageAndRedaction(t *testing.T) {
	p := newTestOIDCProvider(t)
	ctx := context.Background()
	srv, err := NewServerClient(ServerConfig{
		Issuer:       p.server.URL,
		ClientID:     p.clientID,
		ClientSecret: p.clientSecret,
		HTTPClient:   p.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewServerClient: %v", err)
	}
	verifier, _ := CreateCodeVerifier(32)
	challenge, _ := CreateCodeChallenge(verifier)
	p.mu.Lock()
	p.codes["srv-code"] = struct{ challenge, nonce string }{challenge, "srv-nonce"}
	p.mu.Unlock()

	tokens, err := srv.ExchangeCode(ctx, "srv-code", p.server.URL+"/cb", verifier)
	if err != nil || tokens.IDToken == "" {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	user, err := srv.VerifyIDToken(ctx, tokens.IDToken, "srv-nonce", true, 60, nil)
	if err != nil || user.Sub != "user-go-1" {
		t.Fatalf("VerifyIDToken failed: %+v %v", user, err)
	}

	// Sealed AES-256-GCM cookie round-trip & tamper rejection
	secret := "super-secret-go-session-key-1234"
	sealed, err := SealPayload(secret, map[string]string{"sub": user.Sub}, time.Minute)
	if err != nil {
		t.Fatalf("SealPayload: %v", err)
	}
	var decoded map[string]string
	ok, err := OpenPayload(secret, sealed, &decoded)
	if err != nil || !ok || decoded["sub"] != "user-go-1" {
		t.Fatalf("OpenPayload failed: ok=%v decoded=%v err=%v", ok, decoded, err)
	}
	if ok, _ := OpenPayload(secret, sealed[:len(sealed)-2]+"AA", &decoded); ok {
		t.Fatal("expected tampered sealed payload to be rejected")
	}

	// FileStorage + PrefixedStorage
	fstore := NewFileStorage(filepath.Join(t.TempDir(), "session.json"))
	pstore := NewPrefixedStorage(fstore, "app")
	if err := pstore.Set("k", "v"); err != nil {
		t.Fatalf("PrefixedStorage.Set: %v", err)
	}
	if v, ok, _ := fstore.Get("app:k"); !ok || v != "v" {
		t.Fatalf("unexpected stored value: %q %v", v, ok)
	}

	// Redaction + typed error helpers
	red := Redact(map[string]any{"access_token": "s", "jwt": "aaaaaaaa.bbbbbbbb.cccccccc", "safe": "ok"}).(map[string]any)
	if red["access_token"] != "[redacted]" || red["jwt"] != "[redacted]" || red["safe"] != "ok" {
		t.Fatalf("unexpected redaction output: %v", red)
	}
	if strings.Contains(RedactURL("https://app.example.com/cb?code=secret#frag"), "secret") {
		t.Fatal("RedactURL leaked query parameter")
	}
	errObj := NewError(ErrCodeProfile, "failed", WithRetryable(true))
	if ErrorCodeOf(errObj) != ErrCodeProfile || ErrorCategoryOf(errObj) != CategoryProfile || !IsRetryableError(errObj) || ErrorRecoveryOf(errObj) == "" {
		t.Fatalf("unexpected error metadata: %+v", errObj)
	}
}
