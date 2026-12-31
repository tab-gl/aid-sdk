package aceid

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	reservedClaims = map[string]bool{
		"iss": true, "aud": true, "exp": true, "iat": true, "nbf": true,
		"sub": true, "nonce": true, "at_hash": true, "c_hash": true,
		"auth_time": true, "azp": true, "jti": true,
	}
	reservedAuthParams = map[string]bool{
		"client_id": true, "redirect_uri": true, "response_type": true,
		"scope": true, "state": true, "nonce": true,
		"code_challenge": true, "code_challenge_method": true, "code_verifier": true,
		"grant_type": true, "request": true, "request_uri": true,
		"prompt": true, "login_hint": true, "max_age": true,
		"acr_values": true, "ui_locales": true,
	}
	prefixRe       = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,32}$`)
	paramNameRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]*$`)
	controlCharsRe = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// UserFromClaims normalizes verified OIDC claims into a User struct.
func UserFromClaims(claims map[string]any) (User, error) {
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return User{}, NewError(ErrCodeToken, "Claims are missing \"sub\"")
	}
	u := User{Sub: sub}
	mapped := map[string]bool{"sub": true}
	setStr := func(k string, dst *string) {
		if v, ok := claims[k].(string); ok {
			*dst = v
			mapped[k] = true
		}
	}
	setStr("name", &u.Name)
	setStr("given_name", &u.GivenName)
	setStr("family_name", &u.FamilyName)
	setStr("middle_name", &u.MiddleName)
	setStr("nickname", &u.Nickname)
	setStr("preferred_username", &u.PreferredUsername)
	setStr("username", &u.Username)
	setStr("email", &u.Email)
	setStr("picture", &u.Picture)
	setStr("locale", &u.Locale)
	if ev, ok := claims["email_verified"].(bool); ok {
		u.EmailVerified = &ev
		mapped["email_verified"] = true
	}
	extra := make(map[string]any)
	for k, v := range claims {
		if !mapped[k] && !reservedClaims[k] {
			extra[k] = v
		}
	}
	if len(extra) > 0 {
		u.ExtraClaims = extra
	}
	return u, nil
}

// NormalizeTokenResponse validates and normalizes a raw OAuth 2.0 token endpoint JSON map.
func NormalizeTokenResponse(raw map[string]any, previousRefreshToken string, nowMs int64) (Tokens, error) {
	accessToken, ok := raw["access_token"].(string)
	if !ok || accessToken == "" {
		return Tokens{}, NewError(ErrCodeAuthentication, "Token response did not contain a valid access_token")
	}
	if nowMs == 0 {
		nowMs = time.Now().UnixMilli()
	}
	tokenType, _ := raw["token_type"].(string)
	if tokenType == "" {
		tokenType = "Bearer"
	}
	idToken, _ := raw["id_token"].(string)
	refreshToken, _ := raw["refresh_token"].(string)
	if refreshToken == "" {
		refreshToken = previousRefreshToken
	}
	scope, _ := raw["scope"].(string)

	var expiresIn *float64
	var expiresAt *int64
	if rawExp, ok := raw["expires_in"].(float64); ok && !math.IsNaN(rawExp) && !math.IsInf(rawExp, 0) && rawExp >= 0 {
		expVal := rawExp
		expiresIn = &expVal
		at := nowMs + int64(rawExp*1000)
		expiresAt = &at
	}

	return Tokens{
		AccessToken:  accessToken,
		TokenType:    tokenType,
		IDToken:      idToken,
		RefreshToken: refreshToken,
		ExpiresIn:    expiresIn,
		ExpiresAt:    expiresAt,
		ObtainedAt:   nowMs,
		Scope:        scope,
	}, nil
}

func summarizeChecks(checks []ConfigCheck) ConfigReport {
	var fails, warns []string
	for _, c := range checks {
		switch c.Status {
		case "fail":
			fails = append(fails, c.Name)
		case "warn":
			warns = append(warns, c.Name)
		}
	}
	var parts []string
	if len(fails) > 0 {
		parts = append(parts, fmt.Sprintf("%d failing check(s): %s", len(fails), strings.Join(fails, ", ")))
	}
	if len(warns) > 0 {
		parts = append(parts, fmt.Sprintf("%d warning(s): %s", len(warns), strings.Join(warns, ", ")))
	}
	summary := "All configuration checks passed."
	if len(parts) > 0 {
		summary = strings.Join(parts, "; ")
	}
	return ConfigReport{OK: len(fails) == 0, Checks: checks, Summary: summary}
}

// ValidateConfig checks static Client configuration without making network requests.
func ValidateConfig(cfg Config) ConfigReport {
	var checks []ConfigCheck
	if strings.TrimSpace(cfg.Issuer) == "" {
		checks = append(checks, ConfigCheck{Name: "issuer-present", Status: "fail", Message: "Issuer is required."})
	} else {
		checks = append(checks, ConfigCheck{Name: "issuer-present", Status: "pass", Message: "Issuer is present."})
		if norm, err := NormalizeIssuer(cfg.Issuer); err != nil {
			checks = append(checks, ConfigCheck{Name: "issuer-valid", Status: "fail", Message: err.Error()})
		} else {
			checks = append(checks, ConfigCheck{Name: "issuer-valid", Status: "pass", Message: "Issuer normalized to " + norm})
		}
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		checks = append(checks, ConfigCheck{Name: "client-id", Status: "fail", Message: "ClientID is required."})
	} else {
		checks = append(checks, ConfigCheck{Name: "client-id", Status: "pass", Message: "ClientID is configured."})
	}
	if strings.TrimSpace(cfg.RedirectURI) == "" {
		checks = append(checks, ConfigCheck{Name: "redirect-uri", Status: "fail", Message: "RedirectURI is required."})
	} else {
		u, err := url.Parse(cfg.RedirectURI)
		if err != nil || !isSecureURL(u) || u.User != nil || u.Fragment != "" {
			checks = append(checks, ConfigCheck{Name: "redirect-uri", Status: "fail", Message: "RedirectURI must be HTTPS (or HTTP loopback) without credentials or fragment."})
		} else {
			checks = append(checks, ConfigCheck{Name: "redirect-uri", Status: "pass", Message: "RedirectURI is valid."})
		}
	}
	prefix := cfg.StorageKeyPrefix
	if prefix == "" {
		prefix = "aid"
	}
	if !prefixRe.MatchString(prefix) {
		checks = append(checks, ConfigCheck{Name: "storage-key-prefix", Status: "fail", Message: "StorageKeyPrefix must be 1–32 chars of [A-Za-z0-9._:-]."})
	}
	if cfg.MaxRetries < 0 || cfg.MaxRetries > 5 {
		checks = append(checks, ConfigCheck{Name: "max-retries", Status: "fail", Message: "MaxRetries must be between 0 and 5."})
	}
	if cfg.RefreshAheadSeconds < 0 {
		checks = append(checks, ConfigCheck{Name: "refresh-ahead-seconds", Status: "fail", Message: "RefreshAheadSeconds must be non-negative."})
	}
	if cfg.ClockSkewSeconds < 0 {
		checks = append(checks, ConfigCheck{Name: "clock-skew-seconds", Status: "fail", Message: "ClockSkewSeconds must be non-negative."})
	} else if cfg.ClockSkewSeconds > 300 {
		checks = append(checks, ConfigCheck{Name: "clock-skew-range", Status: "warn", Message: "ClockSkewSeconds above 300 exceeds the recommended 0–300 range."})
	}
	if len(cfg.AllowedSigningAlgorithms) > 0 {
		if _, err := ResolveSigningAlgorithms(nil, cfg.AllowedSigningAlgorithms); err != nil {
			checks = append(checks, ConfigCheck{Name: "signing-algorithms", Status: "fail", Message: err.Error()})
		} else {
			checks = append(checks, ConfigCheck{Name: "signing-algorithms", Status: "pass", Message: "Signing algorithms allowlist is valid."})
		}
	}
	return summarizeChecks(checks)
}

type authTransaction struct {
	State         string `json:"state"`
	Nonce         string `json:"nonce"`
	CodeVerifier  string `json:"codeVerifier"`
	RedirectURI   string `json:"redirectUri"`
	CreatedAt     int64  `json:"createdAt"`
	MaxAgeSeconds *int   `json:"maxAgeSeconds,omitempty"`
	ReturnTo      string `json:"returnTo,omitempty"`
}

type refreshCall struct {
	done    chan struct{}
	session Session
	err     error
}

type profileCall struct {
	done chan struct{}
	user User
	err  error
}

// Client is a public OIDC Authorization Code + PKCE (S256) client.
type Client struct {
	rawConfig               Config
	issuer                  string
	clientID                string
	redirectURI             string
	scope                   string
	storage                 Storage
	sessionKey              string
	transactionKey          string
	transactionTTL          time.Duration
	requestTimeout          time.Duration
	leewaySeconds           int64
	expiryWarningSeconds    int64
	clockSkewSeconds        int64
	maxRetries              int
	additionalOrigins       []string
	allowedAlgs             []string
	unknownExpiryInterval   time.Duration
	httpClient              *http.Client
	logger                  *sdkLogger
	discovery               *DiscoveryCache
	jwks                    *JWKSCache

	mu               sync.Mutex
	sessionEpoch     uint64
	state            SessionState
	stateListeners   map[uint64]func(SessionState)
	eventListeners   map[string]map[uint64]func(Event)
	nextListenerID   uint64
	verifiedIDToken  string
	verifiedClaims   map[string]any
	inFlightRefresh  *refreshCall
	inFlightProfile  *profileCall

	refreshAheadSeconds int64
	dpopEnabled         bool
	dpopOnce            sync.Once
	dpopKey             DPoPKeyPair
	dpopKeyErr          error
	dpopKeyMu           sync.Mutex

	deviceMu       sync.Mutex
	devicePolling  bool
	deviceCancel   context.CancelFunc
	deviceEpoch    uint64
	closed         bool

	proactiveMu    sync.Mutex
	proactiveTimer *time.Timer
	lastSignOutRevoked bool
}

// NewClient validates cfg and returns a configured public Ace ID Client.
func NewClient(cfg Config) (*Client, error) {
	report := ValidateConfig(cfg)
	if !report.OK {
		return nil, NewError(ErrCodeConfiguration, "Invalid Ace ID configuration: "+report.Summary)
	}
	issuer, err := NormalizeIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	scope := cfg.Scope
	if strings.TrimSpace(scope) == "" {
		scope = "openid profile email"
	}
	prefix := cfg.StorageKeyPrefix
	if prefix == "" {
		prefix = "aid"
	}
	storage := cfg.Storage
	if storage == nil {
		storage = NewMemoryStorage()
	}
	txTTL := cfg.TransactionTTL
	if txTTL <= 0 {
		txTTL = 10 * time.Minute
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = DefaultRequestTimeout
	}
	discTTL := cfg.DiscoveryCacheTTL
	if discTTL == 0 {
		discTTL = DefaultDiscoveryCacheTTL
	}
	leeway := cfg.LeewaySeconds
	if leeway <= 0 {
		leeway = 60
	}
	warnSec := cfg.ExpiryWarningSeconds
	if warnSec <= 0 {
		warnSec = leeway
	}
	skew := cfg.ClockSkewSeconds
	if skew == 0 {
		skew = 60
	}
	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = 1
	}
	allowedAlgs := cfg.AllowedSigningAlgorithms
	if len(allowedAlgs) == 0 {
		allowedAlgs = DefaultAllowedSigningAlgorithms
	}
	unknownInt := cfg.UnknownExpiryRefreshInterval
	if unknownInt <= 0 {
		unknownInt = DefaultUnknownExpiryRefreshInterval
	}
	refreshAhead := cfg.RefreshAheadSeconds
	if refreshAhead == 0 {
		refreshAhead = 120
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	c := &Client{
		rawConfig:             cfg,
		issuer:                issuer,
		clientID:              cfg.ClientID,
		redirectURI:           cfg.RedirectURI,
		scope:                 scope,
		storage:               storage,
		sessionKey:            prefix + ":session",
		transactionKey:        prefix + ":transaction",
		transactionTTL:        txTTL,
		requestTimeout:        reqTimeout,
		leewaySeconds:         leeway,
		expiryWarningSeconds:  warnSec,
		clockSkewSeconds:      skew,
		maxRetries:            maxRetries,
		additionalOrigins:     append([]string(nil), cfg.AdditionalRedirectOrigins...),
		allowedAlgs:           append([]string(nil), allowedAlgs...),
		unknownExpiryInterval: unknownInt,
		refreshAheadSeconds:   refreshAhead,
		dpopEnabled:           cfg.DPoP,
		httpClient:            httpClient,
		logger:                newSDKLogger(cfg.Debug, cfg.Logger),
		discovery:             NewDiscoveryCache(discTTL, reqTimeout, RetryPolicy{MaxRetries: maxRetries}, httpClient),
		jwks:                  NewJWKSCache(reqTimeout, httpClient),
		state:                 SessionState{Status: StatusUnauthenticated},
		stateListeners:        make(map[uint64]func(SessionState)),
		eventListeners:        make(map[string]map[uint64]func(Event)),
	}
	c.updateStateFromSession(c.GetSession())
	return c, nil
}

// ClearDiscoveryCache evicts cached discovery metadata.
func (c *Client) ClearDiscoveryCache() { c.discovery.Clear() }

// CreateAuthorizationRequest generates a PKCE S256 authorization URL and stores the transaction.
func (c *Client) CreateAuthorizationRequest(ctx context.Context, opts *AuthorizationOptions) (AuthorizationRequest, error) {
	extraParams, returnTo, maxAge, err := normalizeAuthOptions(opts, c.redirectURI, c.additionalOrigins)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	state, err := RandomString(32)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	nonce, err := RandomString(32)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	verifier, err := CreateCodeVerifier(32)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	challenge, err := CreateCodeChallenge(verifier)
	if err != nil {
		return AuthorizationRequest{}, err
	}

	tx := authTransaction{
		State:         state,
		Nonce:         nonce,
		CodeVerifier:  verifier,
		RedirectURI:   c.redirectURI,
		CreatedAt:     time.Now().UnixMilli(),
		MaxAgeSeconds: maxAge,
		ReturnTo:      returnTo,
	}
	txRaw, err := json.Marshal(tx)
	if err != nil {
		return AuthorizationRequest{}, NewError(ErrCodeStorage, "Failed to encode transaction", WithCause(err))
	}
	if err := c.storage.Set(c.transactionKey, string(txRaw)); err != nil {
		return AuthorizationRequest{}, NewError(ErrCodeStorage, "Failed to persist authorization transaction", WithCause(err))
	}

	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return AuthorizationRequest{}, NewError(ErrCodeDiscovery, "Invalid authorization_endpoint", WithCause(err))
	}
	params := url.Values{}
	params.Set("response_type", "code")
	params.Set("client_id", c.clientID)
	params.Set("redirect_uri", c.redirectURI)
	params.Set("scope", c.scope)
	params.Set("state", state)
	params.Set("nonce", nonce)
	params.Set("code_challenge", challenge)
	params.Set("code_challenge_method", "S256")
	for k, v := range extraParams {
		params.Set(k, v)
	}
	// Pushed Authorization Requests (RFC 9126): when discovery advertises a
	// PAR endpoint the parameters are posted there and the browser URL
	// carries only client_id + request_uri, so nothing sensitive rides in
	// the redirect. Without PAR the legacy query URL is used unchanged.
	if doc.PushedAuthorizationRequestEndpoint != "" {
		requestURI, parErr := c.pushAuthorizationRequest(ctx, doc.PushedAuthorizationRequestEndpoint, params)
		if parErr != nil {
			return AuthorizationRequest{}, parErr
		}
		q := authURL.Query()
		q.Set("client_id", c.clientID)
		q.Set("request_uri", requestURI)
		authURL.RawQuery = q.Encode()
	} else {
		authURL.RawQuery = params.Encode()
	}

	c.logger.infof("signin.start", "Starting authorization code flow with PKCE", map[string]any{"issuer": c.issuer})
	return AuthorizationRequest{
		AuthorizationURL: authURL.String(),
		State:            state,
		Nonce:            nonce,
		CodeVerifier:     verifier,
		CodeChallenge:    challenge,
	}, nil
}

// HandleCallback validates the callback, exchanges the code with PKCE verifier, verifies the ID token, and persists the session.
func (c *Client) HandleCallback(ctx context.Context, callbackURL string) (CallbackResult, error) {
	if err := AssertCallbackURL(callbackURL, c.redirectURI, c.additionalOrigins); err != nil {
		return CallbackResult{}, err
	}
	params, err := ParseCallback(callbackURL)
	if err != nil {
		return CallbackResult{}, err
	}
	if params.Iss != "" {
		normIss, err := NormalizeIssuer(params.Iss)
		if err != nil || normIss != c.issuer {
			return CallbackResult{}, NewError(ErrCodeCallback, "Callback issuer does not match the configured issuer")
		}
	}
	if params.Error != "" && params.Code != "" {
		return CallbackResult{}, NewError(ErrCodeCallback, "Callback contains both \"error\" and \"code\"")
	}

	tx := c.loadTransaction()
	if params.Error != "" {
		if tx == nil {
			return CallbackResult{}, NewError(ErrCodeCallback, "No authorization transaction found for provider error response")
		}
		if params.State == "" || subtle.ConstantTimeCompare([]byte(tx.State), []byte(params.State)) != 1 {
			return CallbackResult{}, NewError(ErrCodeCallback, "OAuth state mismatch in provider error response")
		}
		c.clearTransactionForState(tx.State)
		msg := "Authorization error: " + params.Error
		if params.ErrorDescription != "" {
			msg += " — " + params.ErrorDescription
		}
		cbErr := NewError(ErrCodeCallback, msg, WithOAuthError(params.Error))
		c.emitEvent(Event{Name: "error", Reason: "callback", Error: cbErr})
		return CallbackResult{}, cbErr
	}

	if params.Code == "" || params.State == "" {
		return CallbackResult{}, NewError(ErrCodeCallback, "Callback is missing \"code\" or \"state\"")
	}
	if tx == nil {
		return CallbackResult{}, NewError(ErrCodeCallback, "No authorization transaction found — the flow may have expired or been tampered with")
	}
	nowMs := time.Now().UnixMilli()
	if tx.CreatedAt > nowMs || (nowMs-tx.CreatedAt) > c.transactionTTL.Milliseconds() {
		c.clearTransactionForState(tx.State)
		return CallbackResult{}, NewError(ErrCodeCallback, "Authorization transaction has expired or is invalid")
	}
	if subtle.ConstantTimeCompare([]byte(tx.State), []byte(params.State)) != 1 {
		return CallbackResult{}, NewError(ErrCodeCallback, "OAuth state mismatch or invalid authorization transaction")
	}
	if tx.RedirectURI != c.redirectURI {
		c.clearTransactionForState(tx.State)
		return CallbackResult{}, NewError(ErrCodeCallback, "Authorization transaction redirectURI does not match this client")
	}
	defer c.clearTransactionForState(params.State)

	c.mu.Lock()
	epoch := c.sessionEpoch
	c.mu.Unlock()

	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		c.emitEvent(Event{Name: "error", Reason: "callback", Error: err})
		return CallbackResult{}, err
	}
	var exchangeHeaders map[string]string
	if proof, pErr := c.dpopProof(ctx, http.MethodPost, doc.TokenEndpoint, ""); pErr == nil && proof != "" {
		exchangeHeaders = map[string]string{"DPoP": proof}
	}
	tokens, err := postTokenForm(ctx, c.httpClient, doc.TokenEndpoint, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {params.Code},
		"redirect_uri":  {tx.RedirectURI},
		"client_id":     {c.clientID},
		"code_verifier": {tx.CodeVerifier},
	}, exchangeHeaders, c.requestTimeout, "")
	if err != nil {
		c.emitEvent(Event{Name: "error", Reason: "callback", Error: err})
		return CallbackResult{}, err
	}
	if tokens.IDToken == "" {
		err := NewError(ErrCodeToken, "Token response is missing \"id_token\"")
		c.emitEvent(Event{Name: "error", Reason: "callback", Error: err})
		return CallbackResult{}, err
	}
	if doc.JWKSURI == "" {
		return CallbackResult{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"jwks_uri\"")
	}
	algs, err := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, c.allowedAlgs)
	if err != nil {
		return CallbackResult{}, err
	}
	claims, err := VerifyIDToken(ctx, VerifyIDTokenOptions{
		IDToken:               tokens.IDToken,
		JWKSURI:               doc.JWKSURI,
		Issuer:                doc.Issuer,
		Audience:              c.clientID,
		Nonce:                 tx.Nonce,
		NonceRequired:         true,
		ClockToleranceSeconds: c.clockSkewSeconds,
		MaxAgeSeconds:         tx.MaxAgeSeconds,
		Algorithms:            algs,
		JWKSCache:             c.jwks,
	})
	if err != nil {
		c.emitEvent(Event{Name: "error", Reason: "callback", Error: err})
		return CallbackResult{}, err
	}
	user, err := UserFromClaims(claims)
	if err != nil {
		return CallbackResult{}, err
	}
	var authTime *int64
	if at, ok := claimFloat(claims, "auth_time"); ok {
		v := int64(at)
		authTime = &v
	}

	c.mu.Lock()
	if c.sessionEpoch != epoch {
		c.mu.Unlock()
		return CallbackResult{}, NewError(ErrCodeCallback, "Sign-out occurred while the callback was being processed")
	}
	c.verifiedIDToken = tokens.IDToken
	c.verifiedClaims = cloneMap(claims)
	c.mu.Unlock()

	session := Session{User: user, Tokens: tokens, Nonce: tx.Nonce, AuthTime: authTime, Issuer: c.issuer, ClientID: c.clientID}
	if err := c.saveSessionForce(session, true); err != nil {
		return CallbackResult{}, err
	}
	sCopy := session
	c.emitEvent(Event{Name: "login", Session: &sCopy, Method: "redirect"})
	c.logger.infof("callback.completed", "Authorization code exchanged and ID token verified", map[string]any{"subject": user.Sub})
	return CallbackResult{Session: session, ReturnTo: tx.ReturnTo}, nil
}

// GetSession returns the stored Session or nil if none exists, is corrupt, or belongs to another tenant/client.
func (c *Client) GetSession() *Session {
	raw, ok, err := c.storage.Get(c.sessionKey)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var s Session
	if err := json.Unmarshal([]byte(raw), &s); err != nil || s.User.Sub == "" || s.Tokens.AccessToken == "" {
		_ = c.storage.Remove(c.sessionKey)
		c.logger.warnf("session.corrupt", "Stored session was invalid and was discarded", nil)
		return nil
	}
	if (s.Issuer != "" && s.Issuer != c.issuer) || (s.ClientID != "" && s.ClientID != c.clientID) {
		c.logger.warnf("session.tenant_mismatch", "Stored session belongs to another issuer or clientId and was ignored", nil)
		return nil
	}
	return &s
}

// IsAuthenticated reports whether a stored session has a non-expired access token.
func (c *Client) IsAuthenticated() bool {
	s := c.GetSession()
	if s == nil || s.Tokens.ExpiresAt == nil {
		return false
	}
	return time.Now().UnixMilli() < *s.Tokens.ExpiresAt
}

// GetAuthState returns the current observable SessionState.
func (c *Client) GetAuthState() SessionState {
	c.mu.Lock()
	if c.inFlightRefresh != nil && c.state.Status == StatusRefreshing {
		st := c.state
		c.mu.Unlock()
		return st
	}
	session := c.GetSession()
	if c.state.Status == StatusRefreshFailed &&
		session != nil &&
		c.state.Session != nil &&
		c.state.Session.Tokens.AccessToken == session.Tokens.AccessToken &&
		equalInt64Ptr(c.state.Session.Tokens.ExpiresAt, session.Tokens.ExpiresAt) {
		st := c.state
		c.mu.Unlock()
		return st
	}
	c.mu.Unlock()
	return c.updateStateFromSession(session)
}

// OnAuthStateChange subscribes to auth state transitions and immediately delivers the current state.
func (c *Client) OnAuthStateChange(listener func(SessionState)) func() {
	c.mu.Lock()
	c.nextListenerID++
	id := c.nextListenerID
	c.stateListeners[id] = listener
	c.mu.Unlock()

	func() {
		defer func() { _ = recover() }()
		listener(c.GetAuthState())
	}()

	unsub := func() {
		c.mu.Lock()
		delete(c.stateListeners, id)
		c.mu.Unlock()
		c.scheduleProactiveRefresh()
	}
	c.scheduleProactiveRefresh()
	return unsub
}

// On subscribes to lifecycle events ("login", "logout", "refresh", "error").
func (c *Client) On(eventName string, listener func(Event)) func() {
	c.mu.Lock()
	c.nextListenerID++
	id := c.nextListenerID
	if c.eventListeners[eventName] == nil {
		c.eventListeners[eventName] = make(map[uint64]func(Event))
	}
	c.eventListeners[eventName][id] = listener
	c.mu.Unlock()

	return func() {
		c.mu.Lock()
		delete(c.eventListeners[eventName], id)
		c.mu.Unlock()
	}
}

// IntrospectSession returns a token-free SessionInfo snapshot.
func (c *Client) IntrospectSession() SessionInfo {
	session := c.GetSession()
	state := c.GetAuthState()
	return IntrospectSession(session, state, c.issuer, c.clientID, c.expiryWarningSeconds, time.Now().UnixMilli())
}

// GetIDTokenClaims returns cached verified ID-token claims if available.
func (c *Client) GetIDTokenClaims() map[string]any {
	session := c.GetSession()
	if session == nil || session.Tokens.IDToken == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifiedIDToken == session.Tokens.IDToken && c.verifiedClaims != nil {
		return cloneMap(c.verifiedClaims)
	}
	return nil
}

// GetVerifiedIDTokenClaims returns verified ID-token claims, verifying against JWKS if not cached.
func (c *Client) GetVerifiedIDTokenClaims(ctx context.Context) (map[string]any, error) {
	session := c.GetSession()
	if session == nil || session.Tokens.IDToken == "" {
		return nil, nil
	}
	if cached := c.GetIDTokenClaims(); cached != nil {
		return cached, nil
	}
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return nil, err
	}
	if doc.JWKSURI == "" {
		return nil, NewError(ErrCodeDiscovery, "Discovery document is missing \"jwks_uri\"")
	}
	algs, err := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, c.allowedAlgs)
	if err != nil {
		return nil, err
	}
	claims, err := VerifyIDToken(ctx, VerifyIDTokenOptions{
		IDToken:               session.Tokens.IDToken,
		JWKSURI:               doc.JWKSURI,
		Issuer:                doc.Issuer,
		Audience:              c.clientID,
		Nonce:                 session.Nonce,
		NonceRequired:         false,
		ClockToleranceSeconds: c.clockSkewSeconds,
		Algorithms:            algs,
		JWKSCache:             c.jwks,
	})
	if err != nil {
		return nil, err
	}
	if claims["sub"] != session.User.Sub {
		return nil, NewError(ErrCodeToken, "ID token subject does not match the current session")
	}
	c.mu.Lock()
	c.verifiedIDToken = session.Tokens.IDToken
	c.verifiedClaims = cloneMap(claims)
	c.mu.Unlock()
	return cloneMap(claims), nil
}

// Refresh refreshes tokens using single-flight deduplication and logout-epoch race protection.
func (c *Client) Refresh(ctx context.Context) (Session, error) {
	c.mu.Lock()
	if call := c.inFlightRefresh; call != nil {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.session, call.err
		case <-ctx.Done():
			return Session{}, NewError(ErrCodeNetwork, "Refresh cancelled while waiting on single-flight request", WithCause(ctx.Err()))
		}
	}
	call := &refreshCall{done: make(chan struct{})}
	c.inFlightRefresh = call
	c.mu.Unlock()

	session, err := c.performRefresh(ctx)
	call.session = session
	call.err = err

	c.mu.Lock()
	if c.inFlightRefresh == call {
		c.inFlightRefresh = nil
	}
	c.mu.Unlock()
	close(call.done)
	return session, err
}

func (c *Client) performRefresh(ctx context.Context) (Session, error) {
	session := c.GetSession()
	if session == nil {
		return Session{}, NewError(ErrCodeAuthentication, "No authenticated session exists")
	}
	c.mu.Lock()
	epoch := c.sessionEpoch
	c.mu.Unlock()

	prevRT := session.Tokens.RefreshToken
	if prevRT == "" {
		c.clearSession("local")
		return Session{}, NewError(ErrCodeAuthentication, "The current session does not contain a refresh token")
	}
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return Session{}, err
	}
	if len(doc.GrantTypesSupported) > 0 && !containsStr(doc.GrantTypesSupported, "refresh_token") {
		return Session{}, NewError(ErrCodeAuthentication, "The identity provider does not advertise refresh_token support")
	}

	c.setState(SessionState{Status: StatusRefreshing, Session: session})
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {prevRT},
		"client_id":     {c.clientID},
	}
	if session.Tokens.Scope != "" {
		form.Set("scope", session.Tokens.Scope)
	}

	var refreshHeaders map[string]string
	if proof, pErr := c.dpopProof(ctx, http.MethodPost, doc.TokenEndpoint, ""); pErr == nil && proof != "" {
		refreshHeaders = map[string]string{"DPoP": proof}
	}
	tokens, err := postTokenForm(ctx, c.httpClient, doc.TokenEndpoint, form, refreshHeaders, c.requestTimeout, prevRT)
	if err != nil {
		var ae *Error
		if errors.As(err, &ae) && ae.OAuthError == "invalid_grant" {
			if concurrent := c.GetSession(); concurrent != nil && concurrent.User.Sub == session.User.Sub &&
				(concurrent.Tokens.RefreshToken != prevRT || concurrent.Tokens.AccessToken != session.Tokens.AccessToken) {
				c.updateStateFromSession(concurrent)
				return *concurrent, nil
			}
			c.emitEvent(Event{Name: "error", Reason: "refresh", Error: err})
			c.clearSession("invalid-grant")
		} else {
			c.emitEvent(Event{Name: "error", Reason: "refresh", Error: err})
			c.setState(SessionState{Status: StatusRefreshFailed, Session: c.GetSession(), Error: err})
		}
		return Session{}, err
	}

	user := session.User
	authTime := session.AuthTime
	if tokens.IDToken != "" {
		if doc.JWKSURI == "" {
			return Session{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"jwks_uri\"")
		}
		algs, err := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, c.allowedAlgs)
		if err != nil {
			return Session{}, err
		}
		claims, err := VerifyIDToken(ctx, VerifyIDTokenOptions{
			IDToken:               tokens.IDToken,
			JWKSURI:               doc.JWKSURI,
			Issuer:                doc.Issuer,
			Audience:              c.clientID,
			Nonce:                 session.Nonce,
			NonceRequired:         false,
			ClockToleranceSeconds: c.clockSkewSeconds,
			Algorithms:            algs,
			JWKSCache:             c.jwks,
		})
		if err != nil {
			return Session{}, err
		}
		if claims["sub"] != session.User.Sub {
			return Session{}, NewError(ErrCodeToken, "Refreshed ID token subject does not match the current session")
		}
		user, err = UserFromClaims(claims)
		if err != nil {
			return Session{}, err
		}
		if at, ok := claimFloat(claims, "auth_time"); ok {
			v := int64(at)
			authTime = &v
		}
		c.mu.Lock()
		c.verifiedIDToken = tokens.IDToken
		c.verifiedClaims = cloneMap(claims)
		c.mu.Unlock()
	} else if session.Tokens.IDToken != "" {
		tokens.IDToken = session.Tokens.IDToken
	}

	c.mu.Lock()
	if c.sessionEpoch != epoch {
		c.mu.Unlock()
		return Session{}, NewError(ErrCodeAuthentication, "Session ended while token refresh was in progress")
	}
	c.mu.Unlock()

	refreshed := Session{User: user, Tokens: tokens, Nonce: session.Nonce, AuthTime: authTime}
	if err := c.saveSession(refreshed); err != nil {
		return Session{}, err
	}
	sCopy := refreshed
	c.emitEvent(Event{Name: "refresh", Session: &sCopy, Rotated: tokens.RefreshToken != "" && tokens.RefreshToken != prevRT})
	return refreshed, nil
}

// GetValidAccessToken returns a fresh access token, refreshing proactively when within leeway.
func (c *Client) GetValidAccessToken(ctx context.Context, leewaySeconds *int64) (string, error) {
	leeway := c.leewaySeconds
	if leewaySeconds != nil {
		if *leewaySeconds < 0 {
			return "", NewError(ErrCodeConfiguration, "leewaySeconds must be non-negative")
		}
		leeway = *leewaySeconds
	}
	session := c.GetSession()
	if session == nil {
		return "", nil
	}
	if !ShouldRefreshToken(session.Tokens, leeway, c.unknownExpiryInterval, time.Now().UnixMilli()) {
		return session.Tokens.AccessToken, nil
	}
	if session.Tokens.RefreshToken == "" {
		c.clearSession("local")
		return "", nil
	}
	refreshed, err := c.Refresh(ctx)
	if err != nil {
		return "", err
	}
	return refreshed.Tokens.AccessToken, nil
}

// RecoverSession silently restores a stored session, refreshing if expiring and a refresh token is present.
func (c *Client) RecoverSession(ctx context.Context) *Session {
	session := c.GetSession()
	if session == nil {
		c.setState(SessionState{Status: StatusUnauthenticated})
		return nil
	}
	if !ShouldRefreshToken(session.Tokens, c.leewaySeconds, c.unknownExpiryInterval, time.Now().UnixMilli()) {
		c.updateStateFromSession(session)
		return session
	}
	if session.Tokens.RefreshToken == "" {
		c.updateStateFromSession(session)
		return nil
	}
	refreshed, err := c.Refresh(ctx)
	if err != nil {
		c.emitEvent(Event{Name: "error", Reason: "recovery", Error: err})
		return nil
	}
	return &refreshed
}

// FetchUserProfile fetches the OIDC UserInfo endpoint with single-flight deduplication and subject validation.
func (c *Client) FetchUserProfile(ctx context.Context, useCachedSession bool) (User, error) {
	session := c.GetSession()
	if session == nil {
		return User{}, NewError(ErrCodeAuthentication, "No authenticated session exists")
	}
	if useCachedSession {
		return session.User, nil
	}

	c.mu.Lock()
	if call := c.inFlightProfile; call != nil {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.user, call.err
		case <-ctx.Done():
			return User{}, NewError(ErrCodeProfile, "Profile fetch cancelled", WithCause(ctx.Err()))
		}
	}
	call := &profileCall{done: make(chan struct{})}
	c.inFlightProfile = call
	c.mu.Unlock()

	user, err := c.performFetchProfile(ctx, *session)
	call.user = user
	call.err = err

	c.mu.Lock()
	if c.inFlightProfile == call {
		c.inFlightProfile = nil
	}
	c.mu.Unlock()
	close(call.done)
	return user, err
}

func (c *Client) performFetchProfile(ctx context.Context, session Session) (User, error) {
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return User{}, err
	}
	if doc.UserInfoEndpoint == "" {
		return User{}, NewError(ErrCodeProfile, "The identity provider does not advertise userinfo_endpoint")
	}
	token, err := c.GetValidAccessToken(ctx, nil)
	if err != nil || token == "" {
		if err != nil {
			return User{}, err
		}
		return User{}, NewError(ErrCodeAuthentication, "No usable access token for UserInfo request")
	}
	authFor := func(tok string) (string, string) {
		if IsDPoPBoundToken(currentTokenType(c.GetSession())) && c.dpopEnabled {
			if proof, pErr := c.dpopProof(ctx, http.MethodGet, doc.UserInfoEndpoint, tok); pErr == nil && proof != "" {
				return "DPoP " + tok, proof
			}
		}
		return AuthorizationScheme(currentTokenType(c.GetSession())) + " " + tok, ""
	}
	authHeader, proof := authFor(token)
	profileHeaders := map[string]string{"Authorization": authHeader, "Accept": "application/json"}
	if proof != "" {
		profileHeaders["DPoP"] = proof
	}
	resp, err := doRequestWithRetry(
		ctx,
		c.httpClient,
		http.MethodGet,
		doc.UserInfoEndpoint,
		profileHeaders,
		nil,
		c.requestTimeout,
		DefaultMaxResponseBytes,
		RetryPolicy{MaxRetries: c.maxRetries},
	)
	if err != nil {
		return User{}, NewError(ErrCodeProfile, "UserInfo request failed", WithCause(err), WithRetryable(true))
	}
	if resp.Status == 401 || resp.Status == 403 {
		return User{}, NewError(ErrCodeAuthentication, fmt.Sprintf("UserInfo rejected the access token (HTTP %d)", resp.Status))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return User{}, NewError(ErrCodeProfile, fmt.Sprintf("UserInfo failed: HTTP %d", resp.Status), WithRetryable(IsRetryableStatus(resp.Status)))
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return User{}, NewError(ErrCodeProfile, "UserInfo response was not valid JSON", WithCause(err))
	}
	sub, _ := payload["sub"].(string)
	if sub == "" {
		return User{}, NewError(ErrCodeProfile, "UserInfo response is missing \"sub\"")
	}
	if sub != session.User.Sub {
		return User{}, NewError(ErrCodeAuthentication, "UserInfo subject does not match the current session")
	}
	user, err := UserFromClaims(payload)
	if err != nil {
		return User{}, err
	}
	latest := c.GetSession()
	if latest == nil {
		latest = &session
	}
	if latest.User.Sub != user.Sub {
		return User{}, NewError(ErrCodeProfile, "Session subject changed while profile request was in flight")
	}
	if err := c.saveSession(Session{User: user, Tokens: latest.Tokens, Nonce: latest.Nonce, AuthTime: latest.AuthTime}); err != nil {
		return User{}, err
	}
	return user, nil
}

// SignOutOptions customizes SignOut. Revoke defaults to true; when false
// the refresh token is not sent to the revocation endpoint.
type SignOutOptions struct {
	RedirectTo string
	Revoke     *bool
}

// SignOut clears local session state, best-effort revokes the refresh token, and returns an end-session URL if advertised.
func (c *Client) SignOut(ctx context.Context, redirectTo string) (string, error) {
	url, err := c.SignOutWithOptions(ctx, SignOutOptions{RedirectTo: redirectTo})
	return url, err
}

// SignOutWithOptions signs out with options (revoke default true). The
// revocation outcome is reported by LastSignOutRevoked.
func (c *Client) SignOutWithOptions(ctx context.Context, opts SignOutOptions) (string, error) {
	redirectTo := opts.RedirectTo
	revoke := true
	if opts.Revoke != nil {
		revoke = *opts.Revoke
	}
	c.CancelDeviceAuthorization()
	session := c.GetSession()
	c.clearSession("local")
	_ = c.storage.Remove(c.transactionKey)

	var safeRedirect string
	if redirectTo != "" {
		var err error
		safeRedirect, err = ValidatePostLogoutRedirect(redirectTo, c.redirectURI, c.additionalOrigins)
		if err != nil {
			return "", err
		}
	}

	var endSession string
	c.setLastSignOutRevoked(false)
	if doc, err := c.discovery.Get(ctx, c.issuer, false); err == nil {
		if revoke && doc.RevocationEndpoint != "" && session != nil && session.Tokens.RefreshToken != "" {
			revokeHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
			if proof, pErr := c.dpopProof(ctx, http.MethodPost, doc.RevocationEndpoint, ""); pErr == nil && proof != "" {
				revokeHeaders["DPoP"] = proof
			}
			resp, rErr := doRequestWithRetry(
				ctx,
				c.httpClient,
				http.MethodPost,
				doc.RevocationEndpoint,
				revokeHeaders,
				[]byte(url.Values{
					"token":           {session.Tokens.RefreshToken},
					"client_id":       {c.clientID},
					"token_type_hint": {"refresh_token"},
				}.Encode()),
				c.requestTimeout,
				MaxTokenResponseBytes,
				RetryPolicy{MaxRetries: 0},
			)
			if rErr == nil && resp.Status >= 200 && resp.Status < 300 {
				c.setLastSignOutRevoked(true)
			}
		}
		endSession = doc.EndSessionEndpoint
	}
	if endSession != "" {
		u, err := url.Parse(endSession)
		if err == nil {
			q := u.Query()
			if session != nil && session.Tokens.IDToken != "" {
				q.Set("id_token_hint", session.Tokens.IDToken)
			}
			if safeRedirect != "" {
				q.Set("post_logout_redirect_uri", safeRedirect)
			}
			u.RawQuery = q.Encode()
			return u.String(), nil
		}
	}
	return safeRedirect, nil
}

// ValidateConfiguration runs static checks plus live OIDC discovery checks.
func (c *Client) ValidateConfiguration(ctx context.Context) ConfigReport {
	base := ValidateConfig(c.rawConfig)
	checks := append([]ConfigCheck(nil), base.Checks...)
	doc, err := c.discovery.Get(ctx, c.issuer, true)
	if err != nil {
		checks = append(checks, ConfigCheck{Name: "discovery", Status: "fail", Message: err.Error()})
		return summarizeChecks(checks)
	}
	checks = append(checks, ConfigCheck{Name: "discovery", Status: "pass", Message: "Discovery succeeded for " + doc.Issuer})
	if len(doc.CodeChallengeMethodsSupported) == 0 || containsStr(doc.CodeChallengeMethodsSupported, "S256") {
		checks = append(checks, ConfigCheck{Name: "pkce-s256", Status: "pass", Message: "S256 PKCE supported."})
	} else {
		checks = append(checks, ConfigCheck{Name: "pkce-s256", Status: "fail", Message: "Provider does not advertise S256 PKCE."})
	}
	if doc.JWKSURI != "" {
		checks = append(checks, ConfigCheck{Name: "jwks", Status: "pass", Message: "JWKS endpoint present."})
	} else {
		checks = append(checks, ConfigCheck{Name: "jwks", Status: "fail", Message: "Discovery document is missing jwks_uri."})
	}
	if _, err := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, c.allowedAlgs); err != nil {
		checks = append(checks, ConfigCheck{Name: "signing-algorithm", Status: "fail", Message: err.Error()})
	} else {
		checks = append(checks, ConfigCheck{Name: "signing-algorithm", Status: "pass", Message: "Accepted asymmetric signing algorithm advertised."})
	}
	return summarizeChecks(checks)
}

// AuthorizedTransport returns an http.RoundTripper that attaches Bearer tokens ONLY to allowlisted origins and retries once on 401.
func (c *Client) AuthorizedTransport(base http.RoundTripper, allowedOrigins []string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	origins := make(map[string]bool)
	if len(allowedOrigins) == 0 {
		if u, err := url.Parse(c.redirectURI); err == nil {
			origins[urlOrigin(u)] = true
		}
	} else {
		for _, raw := range allowedOrigins {
			if u, err := url.Parse(raw); err == nil {
				origins[urlOrigin(u)] = true
			}
		}
	}
	return &authorizedRoundTripper{
		client:         c,
		base:           base,
		allowedOrigins: origins,
	}
}

type authorizedRoundTripper struct {
	client         *Client
	base           http.RoundTripper
	allowedOrigins map[string]bool
}

func (a *authorizedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !a.allowedOrigins[urlOrigin(req.URL)] {
		return a.base.RoundTrip(req)
	}
	token, err := a.client.GetValidAccessToken(req.Context(), nil)
	if err != nil || token == "" {
		return a.base.RoundTrip(req)
	}
	firstReq := req.Clone(req.Context())
	firstReq.Header.Set("Authorization", a.client.authorizationHeader(req.Context(), firstReq, token))
	resp, err := a.base.RoundTrip(firstReq)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	if req.Body != nil && req.GetBody == nil {
		return resp, nil
	}
	refreshed, rErr := a.client.Refresh(req.Context())
	if rErr != nil || refreshed.Tokens.AccessToken == "" || refreshed.Tokens.AccessToken == token {
		return resp, nil
	}
	_ = resp.Body.Close()

	retryReq := req.Clone(req.Context())
	if req.GetBody != nil {
		body, bErr := req.GetBody()
		if bErr != nil {
			return nil, bErr
		}
		retryReq.Body = body
	}
	retryReq.Header.Set("Authorization", a.client.authorizationHeader(req.Context(), retryReq, refreshed.Tokens.AccessToken))
	return a.base.RoundTrip(retryReq)
}

// Close clears all listeners, cancels any in-flight device poll and the
// proactive-refresh timer, and clears cached verified claims.
func (c *Client) Close() {
	c.CancelDeviceAuthorization()
	c.stopProactiveTimer()
	c.deviceMu.Lock()
	c.closed = true
	c.deviceMu.Unlock()
	c.mu.Lock()
	c.stateListeners = make(map[uint64]func(SessionState))
	c.eventListeners = make(map[string]map[uint64]func(Event))
	c.verifiedIDToken = ""
	c.verifiedClaims = nil
	c.mu.Unlock()
}

func (c *Client) setLastSignOutRevoked(v bool) {
	c.mu.Lock()
	c.lastSignOutRevoked = v
	c.mu.Unlock()
}

// LastSignOutRevoked reports whether the most recent SignOut revoked the
// refresh token at the revocation endpoint (2xx).
func (c *Client) LastSignOutRevoked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastSignOutRevoked
}

func (c *Client) isClosed() bool {
	c.deviceMu.Lock()
	defer c.deviceMu.Unlock()
	return c.closed
}

// scheduleProactiveRefresh (re)arms the single proactive-refresh timer.
// It arms only while a state observer is attached, mirroring the browser
// SDK: without an observer the app polls via GetValidAccessToken anyway,
// and a background timer in a server process would be surprising.
func (c *Client) scheduleProactiveRefresh() {
	if c.isClosed() {
		return
	}
	c.mu.Lock()
	hasListeners := len(c.stateListeners) > 0
	status := c.state.Status
	c.mu.Unlock()
	if !hasListeners || status == StatusRefreshFailed {
		return
	}
	session := c.GetSession()
	if session == nil || session.Tokens.RefreshToken == "" || session.Tokens.ExpiresAt == nil {
		return
	}
	delayMs := *session.Tokens.ExpiresAt - time.Now().UnixMilli() - c.refreshAheadSeconds*1000
	if delayMs < 0 {
		delayMs = 0
	}
	c.proactiveMu.Lock()
	defer c.proactiveMu.Unlock()
	if c.proactiveTimer != nil {
		c.proactiveTimer.Stop()
	}
	c.proactiveTimer = time.AfterFunc(time.Duration(delayMs)*time.Millisecond, func() {
		if c.isClosed() {
			return
		}
		c.proactiveMu.Lock()
		c.proactiveTimer = nil
		c.proactiveMu.Unlock()
		_, _ = c.Refresh(context.Background())
	})
}

func (c *Client) stopProactiveTimer() {
	c.proactiveMu.Lock()
	defer c.proactiveMu.Unlock()
	if c.proactiveTimer != nil {
		c.proactiveTimer.Stop()
		c.proactiveTimer = nil
	}
}

// currentTokenType returns the stored session's token type, or "Bearer".
func currentTokenType(session *Session) string {
	if session != nil && session.Tokens.TokenType != "" {
		return session.Tokens.TokenType
	}
	return "Bearer"
}

// authorizationHeader builds the Authorization header value for a
// transport-level request, attaching a DPoP proof for bound tokens.
func (c *Client) authorizationHeader(ctx context.Context, req *http.Request, token string) string {
	if token == "" {
		return ""
	}
	session := c.GetSession()
	if IsDPoPBoundToken(currentTokenType(session)) && c.dpopEnabled && req != nil && req.URL != nil {
		if proof, err := c.dpopProof(ctx, req.Method, req.URL.String(), token); err == nil && proof != "" {
			req.Header.Set("DPoP", proof)
		}
	}
	return AuthorizationScheme(currentTokenType(session)) + " " + token
}

// dpopProof mints a DPoP proof when enabled; otherwise returns "". The
// key pair is generated lazily once and kept in memory only.
func (c *Client) dpopProof(ctx context.Context, method, url, accessToken string) (string, error) {
	if !c.dpopEnabled {
		return "", nil
	}
	c.dpopKeyMu.Lock()
	if c.dpopKey.private == nil && c.dpopKeyErr == nil {
		c.dpopKey, c.dpopKeyErr = CreateDPoPKeyPair()
	}
	kp := c.dpopKey
	err := c.dpopKeyErr
	c.dpopKeyMu.Unlock()
	if err != nil {
		return "", err
	}
	return kp.CreateDPoPProof(method, url, accessToken, time.Now())
}

// pushAuthorizationRequest posts the authorization parameters to the PAR
// endpoint (RFC 9126 §2) and returns the request_uri.
func (c *Client) pushAuthorizationRequest(ctx context.Context, parEndpoint string, params url.Values) (string, error) {
	resp, err := doRequestWithRetry(
		ctx,
		c.httpClient,
		http.MethodPost,
		parEndpoint,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
		[]byte(params.Encode()),
		c.requestTimeout,
		MaxTokenResponseBytes,
		RetryPolicy{MaxRetries: 0},
	)
	if err != nil {
		return "", NewError(ErrCodeToken, "Pushed authorization request failed", WithCause(err))
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return "", NewError(ErrCodeToken, "Pushed authorization request returned invalid JSON", WithCause(err))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		oauthErr, _ := payload["error"].(string)
		msg := "Pushed authorization request error"
		if oauthErr != "" {
			msg += ": " + oauthErr
		}
		if desc, ok := payload["error_description"].(string); ok && desc != "" {
			msg += " — " + desc
		}
		return "", NewError(ErrCodeToken, msg, WithOAuthError(oauthErr))
	}
	requestURI, _ := payload["request_uri"].(string)
	if requestURI == "" {
		return "", NewError(ErrCodeToken, "Pushed authorization request response is missing \"request_uri\"")
	}
	return requestURI, nil
}

func (c *Client) saveSession(session Session) error {
	return c.saveSessionForce(session, false)
}

func (c *Client) saveSessionForce(session Session, force bool) error {
	session.Issuer = c.issuer
	session.ClientID = c.clientID
	if !force {
		if existing := c.GetSession(); existing != nil && existing.User.Sub == session.User.Sub &&
			session.Tokens.ObtainedAt > 0 && existing.Tokens.ObtainedAt > 0 &&
			session.Tokens.ObtainedAt < existing.Tokens.ObtainedAt {
			c.updateStateFromSession(existing)
			return nil
		}
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return NewError(ErrCodeStorage, "Failed to serialize session", WithCause(err))
	}
	if err := c.storage.Set(c.sessionKey, string(raw)); err != nil {
		return NewError(ErrCodeStorage, "Failed to persist session", WithCause(err))
	}
	sCopy := session
	c.updateStateFromSession(&sCopy)
	return nil
}

func (c *Client) clearSession(reason string) {
	c.mu.Lock()
	c.sessionEpoch++
	c.verifiedIDToken = ""
	c.verifiedClaims = nil
	c.mu.Unlock()
	_ = c.storage.Remove(c.sessionKey)
	c.setState(SessionState{Status: StatusUnauthenticated})
	c.emitEvent(Event{Name: "logout", Reason: reason})
}

func (c *Client) updateStateFromSession(session *Session) SessionState {
	return c.setState(DeriveSessionState(session, c.leewaySeconds, time.Now().UnixMilli()))
}

func (c *Client) setState(next SessionState) SessionState {
	c.mu.Lock()
	prev := c.state
	same := prev.Status == next.Status &&
		sessionAccessToken(prev.Session) == sessionAccessToken(next.Session) &&
		sessionSub(prev.Session) == sessionSub(next.Session)
	if same {
		c.mu.Unlock()
		return prev
	}
	c.state = next
	listeners := make([]func(SessionState), 0, len(c.stateListeners))
	for _, fn := range c.stateListeners {
		listeners = append(listeners, fn)
	}
	c.mu.Unlock()

	for _, fn := range listeners {
		func(f func(SessionState)) {
			defer func() { _ = recover() }()
			f(next)
		}(fn)
	}
	c.scheduleProactiveRefresh()
	return next
}

func (c *Client) emitEvent(ev Event) {
	c.mu.Lock()
	bucket := c.eventListeners[ev.Name]
	listeners := make([]func(Event), 0, len(bucket))
	for _, fn := range bucket {
		listeners = append(listeners, fn)
	}
	c.mu.Unlock()
	for _, fn := range listeners {
		func(f func(Event)) {
			defer func() { _ = recover() }()
			f(ev)
		}(fn)
	}
}

func (c *Client) loadTransaction() *authTransaction {
	raw, ok, err := c.storage.Get(c.transactionKey)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var tx authTransaction
	if err := json.Unmarshal([]byte(raw), &tx); err != nil ||
		tx.State == "" || tx.Nonce == "" || tx.CodeVerifier == "" || tx.RedirectURI == "" || tx.CreatedAt <= 0 {
		_ = c.storage.Remove(c.transactionKey)
		return nil
	}
	if tx.ReturnTo != "" {
		if _, err := NormalizeReturnTo(tx.ReturnTo, tx.RedirectURI, c.additionalOrigins); err != nil {
			_ = c.storage.Remove(c.transactionKey)
			return nil
		}
	}
	return &tx
}

func (c *Client) clearTransactionForState(state string) {
	tx := c.loadTransaction()
	if tx != nil && subtle.ConstantTimeCompare([]byte(tx.State), []byte(state)) == 1 {
		_ = c.storage.Remove(c.transactionKey)
	}
}

// ServerClient is a confidential OIDC server client using HTTP Basic client authentication.
type ServerClient struct {
	issuer         string
	clientID       string
	clientSecret   string
	scope          string
	requestTimeout time.Duration
	allowedAlgs    []string
	httpClient     *http.Client
	discovery      *DiscoveryCache
	jwks           *JWKSCache

	dpopEnabled bool
	dpopKey     DPoPKeyPair
	dpopKeyErr  error
	dpopKeyMu   sync.Mutex
}

// NewServerClient constructs a confidential Ace ID ServerClient.
func NewServerClient(cfg ServerConfig) (*ServerClient, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, NewError(ErrCodeConfiguration, "ServerConfig.ClientID is required")
	}
	if cfg.ClientSecret == "" {
		return nil, NewError(ErrCodeConfiguration, "ServerConfig.ClientSecret is required")
	}
	if cfg.MaxRetries < 0 || cfg.MaxRetries > 5 {
		return nil, NewError(ErrCodeConfiguration, "ServerConfig.MaxRetries must be between 0 and 5")
	}
	issuer, err := NormalizeIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	scope := cfg.Scope
	if strings.TrimSpace(scope) == "" {
		scope = "openid profile email"
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	retries := cfg.MaxRetries
	if retries == 0 {
		retries = 1
	}
	algs := cfg.AllowedSigningAlgorithms
	if len(algs) == 0 {
		algs = DefaultAllowedSigningAlgorithms
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return &ServerClient{
		issuer:         issuer,
		clientID:       cfg.ClientID,
		clientSecret:   cfg.ClientSecret,
		scope:          scope,
		requestTimeout: timeout,
		allowedAlgs:    append([]string(nil), algs...),
		httpClient:     hc,
		discovery:      NewDiscoveryCache(DefaultDiscoveryCacheTTL, timeout, RetryPolicy{MaxRetries: retries}, hc),
		jwks:           NewJWKSCache(timeout, hc),
		dpopEnabled:    cfg.DPoP,
	}, nil
}

// dpopProof mints a server-side DPoP proof when enabled.
func (s *ServerClient) dpopProof(method, url, accessToken string) (string, error) {
	if !s.dpopEnabled {
		return "", nil
	}
	s.dpopKeyMu.Lock()
	if s.dpopKey.private == nil && s.dpopKeyErr == nil {
		s.dpopKey, s.dpopKeyErr = CreateDPoPKeyPair()
	}
	kp := s.dpopKey
	err := s.dpopKeyErr
	s.dpopKeyMu.Unlock()
	if err != nil {
		return "", err
	}
	return kp.CreateDPoPProof(method, url, accessToken, time.Now())
}

func (s *ServerClient) tokenHeaders(endpoint string) map[string]string {
	headers := map[string]string{"Authorization": s.basicAuthHeader()}
	if proof, err := s.dpopProof(http.MethodPost, endpoint, ""); err == nil && proof != "" {
		headers["DPoP"] = proof
	}
	return headers
}

func (s *ServerClient) basicAuthHeader() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(s.clientID+":"+s.clientSecret))
}

// Discovery fetches or returns cached OIDC provider metadata.
func (s *ServerClient) Discovery(ctx context.Context) (DiscoveryDocument, error) {
	return s.discovery.Get(ctx, s.issuer, false)
}

// InvalidateDiscovery clears the cached discovery document.
func (s *ServerClient) InvalidateDiscovery() { s.discovery.Clear() }

// AuthorizationURL constructs an authorization URL for a confidential server-side flow.
func (s *ServerClient) AuthorizationURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string, extra map[string]string) (string, error) {
	doc, err := s.Discovery(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", NewError(ErrCodeDiscovery, "Invalid authorization_endpoint", WithCause(err))
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", s.scope)
	q.Set("state", state)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	for k, v := range extra {
		if reservedAuthParams[strings.ToLower(k)] {
			return "", NewError(ErrCodeConfiguration, fmt.Sprintf("Authorization parameter %q is reserved", k))
		}
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an authorization code using HTTP Basic client authentication.
func (s *ServerClient) ExchangeCode(ctx context.Context, code, redirectURI, codeVerifier string) (Tokens, error) {
	if code == "" {
		return Tokens{}, NewError(ErrCodeConfiguration, "Authorization code is required")
	}
	u, err := url.Parse(redirectURI)
	if err != nil || !isSecureURL(u) || u.User != nil {
		return Tokens{}, NewError(ErrCodeConfiguration, "redirectURI must use HTTPS (or HTTP loopback) without credentials")
	}
	doc, err := s.Discovery(ctx)
	if err != nil {
		return Tokens{}, err
	}
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	return postTokenForm(ctx, s.httpClient, doc.TokenEndpoint, form, s.tokenHeaders(doc.TokenEndpoint), s.requestTimeout, "")
}

// VerifyIDToken cryptographically verifies an ID token and returns the normalized User.
func (s *ServerClient) VerifyIDToken(ctx context.Context, idToken, nonce string, nonceRequired bool, clockToleranceSec int64, maxAgeSec *int) (User, error) {
	if idToken == "" {
		return User{}, NewError(ErrCodeToken, "idToken is required")
	}
	doc, err := s.Discovery(ctx)
	if err != nil {
		return User{}, err
	}
	if doc.JWKSURI == "" {
		return User{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"jwks_uri\"")
	}
	algs, err := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, s.allowedAlgs)
	if err != nil {
		return User{}, err
	}
	claims, err := VerifyIDToken(ctx, VerifyIDTokenOptions{
		IDToken:               idToken,
		JWKSURI:               doc.JWKSURI,
		Issuer:                doc.Issuer,
		Audience:              s.clientID,
		Nonce:                 nonce,
		NonceRequired:         nonceRequired,
		ClockToleranceSeconds: clockToleranceSec,
		MaxAgeSeconds:         maxAgeSec,
		Algorithms:            algs,
		JWKSCache:             s.jwks,
	})
	if err != nil {
		return User{}, err
	}
	return UserFromClaims(claims)
}

// Refresh exchanges a refresh token using HTTP Basic client authentication.
func (s *ServerClient) Refresh(ctx context.Context, refreshToken, scope string) (Tokens, error) {
	if refreshToken == "" {
		return Tokens{}, NewError(ErrCodeConfiguration, "refreshToken is required")
	}
	doc, err := s.Discovery(ctx)
	if err != nil {
		return Tokens{}, err
	}
	if len(doc.GrantTypesSupported) > 0 && !containsStr(doc.GrantTypesSupported, "refresh_token") {
		return Tokens{}, NewError(ErrCodeAuthentication, "Provider does not advertise refresh_token support")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if scope != "" {
		form.Set("scope", scope)
	}
	return postTokenForm(ctx, s.httpClient, doc.TokenEndpoint, form, s.tokenHeaders(doc.TokenEndpoint), s.requestTimeout, refreshToken)
}

// UserInfo fetches the UserInfo endpoint with an access token. tokenType
// selects the Authorization scheme ("DPoP" for proof-bound tokens, Bearer
// otherwise); a proof is attached when DPoP is enabled.
func (s *ServerClient) UserInfo(ctx context.Context, accessToken string, tokenType ...string) (User, error) {
	if accessToken == "" {
		return User{}, NewError(ErrCodeAuthentication, "accessToken is required")
	}
	doc, err := s.Discovery(ctx)
	if err != nil {
		return User{}, err
	}
	if doc.UserInfoEndpoint == "" {
		return User{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"userinfo_endpoint\"")
	}
	tt := "Bearer"
	if len(tokenType) > 0 && tokenType[0] != "" {
		tt = tokenType[0]
	}
	userinfoHeaders := map[string]string{"Authorization": AuthorizationScheme(tt) + " " + accessToken, "Accept": "application/json"}
	if IsDPoPBoundToken(tt) {
		if proof, pErr := s.dpopProof(http.MethodGet, doc.UserInfoEndpoint, accessToken); pErr == nil && proof != "" {
			userinfoHeaders["DPoP"] = proof
		}
	}
	resp, err := doRequestWithRetry(
		ctx,
		s.httpClient,
		http.MethodGet,
		doc.UserInfoEndpoint,
		userinfoHeaders,
		nil,
		s.requestTimeout,
		DefaultMaxResponseBytes,
		RetryPolicy{MaxRetries: 1},
	)
	if err != nil {
		return User{}, NewError(ErrCodeAuthentication, "UserInfo request failed", WithCause(err))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return User{}, NewError(ErrCodeAuthentication, fmt.Sprintf("UserInfo request failed: HTTP %d", resp.Status))
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return User{}, NewError(ErrCodeAuthentication, "UserInfo response was invalid JSON", WithCause(err))
	}
	return UserFromClaims(payload)
}

func postTokenForm(
	ctx context.Context,
	client *http.Client,
	tokenEndpoint string,
	form url.Values,
	extraHeaders map[string]string,
	timeout time.Duration,
	previousRefreshToken string,
) (Tokens, error) {
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	resp, err := doRequestWithRetry(
		ctx,
		client,
		http.MethodPost,
		tokenEndpoint,
		headers,
		[]byte(form.Encode()),
		timeout,
		MaxTokenResponseBytes,
		RetryPolicy{MaxRetries: 0}, // Never retry token exchange / refresh.
	)
	if err != nil {
		return Tokens{}, NewError(ErrCodeToken, "Token endpoint request failed", WithCause(err))
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return Tokens{}, NewError(ErrCodeToken, fmt.Sprintf("Token endpoint returned invalid JSON (HTTP %d)", resp.Status), WithCause(err))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		oauthErr, _ := payload["error"].(string)
		code := oauthErr
		if code == "" {
			code = fmt.Sprintf("HTTP %d", resp.Status)
		}
		msg := "Token endpoint error: " + code
		if desc, ok := payload["error_description"].(string); ok && desc != "" {
			msg += " — " + desc
		}
		return Tokens{}, NewError(ErrCodeToken, msg, WithOAuthError(oauthErr))
	}
	return NormalizeTokenResponse(payload, previousRefreshToken, time.Now().UnixMilli())
}

func normalizeAuthOptions(opts *AuthorizationOptions, redirectURI string, additionalOrigins []string) (map[string]string, string, *int, error) {
	out := make(map[string]string)
	if opts == nil {
		return out, "", nil, nil
	}
	var returnTo string
	if opts.ReturnTo != "" {
		var err error
		returnTo, err = NormalizeReturnTo(opts.ReturnTo, redirectURI, additionalOrigins)
		if err != nil {
			return nil, "", nil, err
		}
	}
	joinList := func(name string, vals []string) error {
		if len(vals) == 0 {
			return nil
		}
		for _, v := range vals {
			if strings.TrimSpace(v) == "" || controlCharsRe.MatchString(v) || strings.ContainsAny(v, " \t\r\n") {
				return NewError(ErrCodeConfiguration, fmt.Sprintf("%s must contain non-empty space-free values", name))
			}
		}
		out[name] = strings.Join(vals, " ")
		return nil
	}
	if err := joinList("prompt", opts.Prompt); err != nil {
		return nil, "", nil, err
	}
	if err := joinList("acr_values", opts.ACRValues); err != nil {
		return nil, "", nil, err
	}
	if err := joinList("ui_locales", opts.UILocales); err != nil {
		return nil, "", nil, err
	}
	if opts.LoginHint != "" {
		if strings.TrimSpace(opts.LoginHint) == "" || controlCharsRe.MatchString(opts.LoginHint) {
			return nil, "", nil, NewError(ErrCodeConfiguration, "LoginHint must not contain control characters")
		}
		out["login_hint"] = opts.LoginHint
	}
	var maxAge *int
	if opts.MaxAge != nil {
		if *opts.MaxAge < 0 {
			return nil, "", nil, NewError(ErrCodeConfiguration, "MaxAge must be non-negative")
		}
		v := *opts.MaxAge
		maxAge = &v
		out["max_age"] = strconv.Itoa(v)
	}
	for k, v := range opts.AdditionalParameters {
		if !paramNameRe.MatchString(k) || reservedAuthParams[strings.ToLower(k)] {
			return nil, "", nil, NewError(ErrCodeConfiguration, fmt.Sprintf("AdditionalParameters cannot override reserved parameter %q", k))
		}
		if v == "" || controlCharsRe.MatchString(v) {
			return nil, "", nil, NewError(ErrCodeConfiguration, fmt.Sprintf("AdditionalParameters[%q] must be non-empty without control characters", k))
		}
		out[k] = v
	}
	return out, returnTo, maxAge, nil
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func sessionAccessToken(s *Session) string {
	if s == nil {
		return ""
	}
	return s.Tokens.AccessToken
}

func sessionSub(s *Session) string {
	if s == nil {
		return ""
	}
	return s.User.Sub
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
