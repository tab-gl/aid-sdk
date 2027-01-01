package aceid

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// deviceGrantType is the RFC 8628 grant type sent to the token endpoint.
const deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"

// RequestDeviceAuthorization starts a device authorization (RFC 8628 §3.1)
// and returns the code the person must enter (FormattedUserCode) plus the
// verification URI they enter it at. The device code inside the result is
// a secret and is never logged.
func (c *Client) RequestDeviceAuthorization(ctx context.Context) (DeviceAuthorization, error) {
	if err := c.requireOpen(); err != nil {
		return DeviceAuthorization{}, err
	}
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return DeviceAuthorization{}, err
	}
	if doc.DeviceAuthorizationEndpoint == "" {
		return DeviceAuthorization{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"device_authorization_endpoint\"")
	}
	form := url.Values{
		"client_id": {c.clientID},
		"scope":     {c.scope},
	}
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if proof, pErr := c.dpopProof(ctx, http.MethodPost, doc.DeviceAuthorizationEndpoint, ""); pErr == nil && proof != "" {
		headers["DPoP"] = proof
	}
	resp, err := doRequestWithRetry(
		ctx,
		c.httpClient,
		http.MethodPost,
		doc.DeviceAuthorizationEndpoint,
		headers,
		[]byte(form.Encode()),
		c.requestTimeout,
		MaxTokenResponseBytes,
		RetryPolicy{MaxRetries: 0},
	)
	if err != nil {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization request failed", WithCause(err))
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return DeviceAuthorization{}, NewError(ErrCodeToken, "Device authorization response was not valid JSON", WithCause(err))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		oauthErr, _ := payload["error"].(string)
		msg := "Device authorization error"
		if oauthErr != "" {
			msg += ": " + oauthErr
		}
		if desc, ok := payload["error_description"].(string); ok && desc != "" {
			msg += " — " + desc
		}
		return DeviceAuthorization{}, NewError(ErrCodeToken, msg, WithOAuthError(oauthErr))
	}
	return ParseDeviceAuthorization(payload, time.Now().UnixMilli())
}

// PollDeviceToken polls the token endpoint with the device grant until the
// person approves (session saved via the normal path, login method
// "device"), denies, the code expires, the context is cancelled, or
// CancelDeviceAuthorization is called. authorization_pending keeps
// polling; slow_down adds five seconds and reports DevicePollSlowDown.
// A poll already in flight is deduplicated: concurrent callers share its
// epoch and cannot start a second one.
func (c *Client) PollDeviceToken(ctx context.Context, auth DeviceAuthorization, opts *DevicePollOptions) (Session, error) {
	if err := c.requireOpen(); err != nil {
		return Session{}, err
	}
	if auth.DeviceCode == "" {
		return Session{}, NewError(ErrCodeConfiguration, "Device authorization is missing its device code")
	}
	if err := ctx.Err(); err != nil {
		return Session{}, NewError(ErrCodeNetwork, "Device poll cancelled before it started", WithCause(err))
	}

	c.deviceMu.Lock()
	if c.devicePolling {
		c.deviceMu.Unlock()
		return Session{}, NewError(ErrCodeAuthentication, "A device authorization poll is already in progress")
	}
	c.devicePolling = true
	c.deviceEpoch++
	epoch := c.deviceEpoch
	pollCtx, cancel := context.WithCancel(ctx)
	defer cancel() // vet lostcancel: cancel is also invoked via deviceCancel
	c.deviceCancel = cancel
	c.deviceMu.Unlock()
	defer func() {
		c.CancelDeviceAuthorization()
		c.deviceMu.Lock()
		c.deviceEpoch++
		c.devicePolling = false
		c.deviceMu.Unlock()
	}()

	intervalSeconds := auth.IntervalSeconds
	if opts != nil && opts.IntervalSeconds > 0 {
		intervalSeconds = opts.IntervalSeconds
	}
	if intervalSeconds <= 0 {
		intervalSeconds = 5
	}
	expiresAt := auth.ExpiresAt
	var onPoll func(DevicePollUpdate)
	if opts != nil {
		onPoll = opts.OnPoll
	}
	emit := func(status DevicePollStatus) {
		if onPoll == nil {
			return
		}
		func() {
			defer func() { _ = recover() }()
			onPoll(DevicePollUpdate{Status: status, IntervalSeconds: intervalSeconds, ExpiresAt: expiresAt})
		}()
	}
	isCurrent := func() bool {
		c.deviceMu.Lock()
		defer c.deviceMu.Unlock()
		return c.deviceEpoch == epoch && c.devicePolling && !c.closed
	}

	doc, err := c.discovery.Get(pollCtx, c.issuer, false)
	if err != nil {
		return Session{}, err
	}
	if doc.TokenEndpoint == "" {
		return Session{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"token_endpoint\"")
	}

	for {
		if pollCtx.Err() != nil {
			return Session{}, NewError(ErrCodeNetwork, "Device poll cancelled", WithCause(pollCtx.Err()))
		}
		if expiresAt > 0 && time.Now().UnixMilli() >= expiresAt {
			return Session{}, NewError(ErrCodeToken, "Device code expired before approval", WithOAuthError("expired_token"))
		}
		emit(DevicePollPending)

		form := url.Values{
			"grant_type":  {deviceGrantType},
			"device_code": {auth.DeviceCode},
			"client_id":   {c.clientID},
		}
		headers := map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"Accept":       "application/json",
		}
		if proof, pErr := c.dpopProof(pollCtx, http.MethodPost, doc.TokenEndpoint, ""); pErr == nil && proof != "" {
			headers["DPoP"] = proof
		}
		resp, reqErr := doRequestWithRetry(
			pollCtx,
			c.httpClient,
			http.MethodPost,
			doc.TokenEndpoint,
			headers,
			[]byte(form.Encode()),
			c.requestTimeout,
			MaxTokenResponseBytes,
			RetryPolicy{MaxRetries: 0},
		)
		if reqErr != nil {
			return Session{}, NewError(ErrCodeToken, "Device token poll failed", WithCause(reqErr))
		}
		var payload map[string]any
		if err := json.Unmarshal(resp.Body, &payload); err != nil {
			return Session{}, NewError(ErrCodeToken, "Device token response was not valid JSON", WithCause(err))
		}

		if resp.Status >= 200 && resp.Status < 300 {
			tokens, nErr := NormalizeTokenResponse(payload, "", time.Now().UnixMilli())
			if nErr != nil {
				return Session{}, nErr
			}
			if tokens.IDToken == "" {
				return Session{}, NewError(ErrCodeToken, "Token response is missing \"id_token\"")
			}
			if doc.JWKSURI == "" {
				return Session{}, NewError(ErrCodeDiscovery, "Discovery document is missing \"jwks_uri\"")
			}
			algs, aErr := ResolveSigningAlgorithms(doc.IDTokenSigningAlgValuesSupported, c.allowedAlgs)
			if aErr != nil {
				return Session{}, aErr
			}
			claims, vErr := VerifyIDToken(pollCtx, VerifyIDTokenOptions{
				IDToken:               tokens.IDToken,
				JWKSURI:               doc.JWKSURI,
				Issuer:                doc.Issuer,
				Audience:              c.clientID,
				NonceRequired:         false,
				ClockToleranceSeconds: c.clockSkewSeconds,
				Algorithms:            algs,
				JWKSCache:             c.jwks,
			})
			if vErr != nil {
				return Session{}, vErr
			}
			user, uErr := UserFromClaims(claims)
			if uErr != nil {
				return Session{}, uErr
			}
			var authTime *int64
			if at, ok := claimFloat(claims, "auth_time"); ok {
				v := int64(at)
				authTime = &v
			}
			if !isCurrent() {
				return Session{}, NewError(ErrCodeAuthentication, "Device poll was cancelled before approval completed")
			}
			emit(DevicePollApprovedOnPhone)
			c.mu.Lock()
			c.verifiedIDToken = tokens.IDToken
			c.verifiedClaims = cloneMap(claims)
			c.mu.Unlock()
			session := Session{User: user, Tokens: tokens, AuthTime: authTime, Issuer: c.issuer, ClientID: c.clientID}
			if err := c.saveSessionForce(session, true); err != nil {
				return Session{}, err
			}
			sCopy := session
			c.emitEvent(Event{Name: "login", Session: &sCopy, Method: "device"})
			c.logger.infof("device.approved", "Device authorization approved; session established", map[string]any{"subject": user.Sub})
			return session, nil
		}

		code, known := DeviceErrorFromPayload(payload)
		if !known {
			oauthErr, _ := payload["error"].(string)
			msg := fmt.Sprintf("Device token error (HTTP %d)", resp.Status)
			if oauthErr != "" {
				msg += ": " + oauthErr
			}
			if desc, ok := payload["error_description"].(string); ok && desc != "" {
				msg += " — " + desc
			}
			return Session{}, NewError(ErrCodeToken, msg, WithOAuthError(oauthErr))
		}
		switch code {
		case DeviceAuthorizationPending:
			// Approved on another device (e.g. the signed-in Ace ID app
			// with a number match) is indistinguishable on the wire; the
			// observer already received Pending. Keep polling.
		case DeviceSlowDown:
			intervalSeconds += 5
			emit(DevicePollSlowDown)
		case DeviceAccessDenied:
			return Session{}, NewError(ErrCodeToken, "The person denied the device authorization", WithOAuthError(string(code)))
		case DeviceExpiredToken:
			return Session{}, NewError(ErrCodeToken, "The device code expired before approval", WithOAuthError(string(code)))
		}

		timer := time.NewTimer(time.Duration(intervalSeconds * float64(time.Second)))
		select {
		case <-pollCtx.Done():
			timer.Stop()
			return Session{}, NewError(ErrCodeNetwork, "Device poll cancelled", WithCause(pollCtx.Err()))
		case <-timer.C:
		}
	}
}

// CancelDeviceAuthorization cancels an in-flight device poll. It reports
// whether a poll was active. Cancellation also drops a just-arrived
// approval: a cancelled poll never creates a session.
func (c *Client) CancelDeviceAuthorization() bool {
	c.deviceMu.Lock()
	defer c.deviceMu.Unlock()
	if !c.devicePolling {
		return false
	}
	c.devicePolling = false
	c.deviceEpoch++
	if c.deviceCancel != nil {
		c.deviceCancel()
	}
	return true
}

// ImportSession adopts externally obtained tokens after verifying the ID
// token (issuer, audience, expiry) and, when a user is supplied, matching
// its subject. The login is reported with method "import".
func (c *Client) ImportSession(ctx context.Context, tokens Tokens, user *User) (Session, error) {
	if tokens.AccessToken == "" || tokens.IDToken == "" {
		return Session{}, NewError(ErrCodeConfiguration, "Import requires both an access token and an ID token")
	}
	doc, err := c.discovery.Get(ctx, c.issuer, false)
	if err != nil {
		return Session{}, err
	}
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
		NonceRequired:         false,
		ClockToleranceSeconds: c.clockSkewSeconds,
		Algorithms:            algs,
		JWKSCache:             c.jwks,
	})
	if err != nil {
		return Session{}, err
	}
	verifiedUser, err := UserFromClaims(claims)
	if err != nil {
		return Session{}, err
	}
	if user != nil && user.Sub != "" && user.Sub != verifiedUser.Sub {
		return Session{}, NewError(ErrCodeToken, "Imported user subject does not match the ID token")
	}
	if tokens.TokenType == "" {
		tokens.TokenType = "Bearer"
	}
	if tokens.ExpiresAt == nil {
		if exp, ok := claimFloat(claims, "exp"); ok {
			expMs := int64(exp * 1000)
			tokens.ExpiresAt = &expMs
		}
	}
	if tokens.ObtainedAt == 0 {
		tokens.ObtainedAt = time.Now().UnixMilli()
	}
	var authTime *int64
	if at, ok := claimFloat(claims, "auth_time"); ok {
		v := int64(at)
		authTime = &v
	}
	c.mu.Lock()
	c.verifiedIDToken = tokens.IDToken
	c.verifiedClaims = cloneMap(claims)
	c.mu.Unlock()
	session := Session{User: verifiedUser, Tokens: tokens, AuthTime: authTime, Issuer: c.issuer, ClientID: c.clientID}
	if err := c.saveSessionForce(session, true); err != nil {
		return Session{}, err
	}
	sCopy := session
	c.emitEvent(Event{Name: "login", Session: &sCopy, Method: "import"})
	return session, nil
}

func (c *Client) requireOpen() error {
	if c.isClosed() {
		return NewError(ErrCodeConfiguration, "Client has been closed")
	}
	return nil
}
