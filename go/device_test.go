package aceid

import (
	"context"
	"errors"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func newDeviceTestClient(t *testing.T, p *testOIDCProvider, configure func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		Issuer:      p.server.URL,
		ClientID:    p.clientID,
		RedirectURI: p.server.URL + "/callback",
		Storage:     NewMemoryStorage(),
		HTTPClient:  p.server.Client(),
	}
	if configure != nil {
		configure(&cfg)
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestDeviceAuthorizationPollAndSession(t *testing.T) {
	p := newTestOIDCProvider(t)
	p.devicePollErrors = []string{"authorization_pending", "slow_down", "authorization_pending"}
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	auth, err := client.RequestDeviceAuthorization(ctx)
	if err != nil {
		t.Fatalf("RequestDeviceAuthorization: %v", err)
	}
	if auth.FormattedUserCode != "ABCD-1234" || auth.UserCode != "ABCD1234" {
		t.Fatalf("codes: %+v", auth)
	}
	if !strings.HasSuffix(auth.VerificationURIComplete, "user_code=ABCD-1234") {
		t.Fatalf("verification uri complete: %s", auth.VerificationURIComplete)
	}

	var statuses []DevicePollStatus
	session, err := client.PollDeviceToken(ctx, auth, &DevicePollOptions{
		IntervalSeconds: 0.01,
		OnPoll: func(u DevicePollUpdate) {
			statuses = append(statuses, u.Status)
			if u.Status == DevicePollSlowDown && u.IntervalSeconds < 5.01 {
				t.Errorf("slow_down interval = %v, want >= 5.01", u.IntervalSeconds)
			}
		},
	})
	if err != nil {
		t.Fatalf("PollDeviceToken: %v", err)
	}
	if session.User.Sub != "user-go-1" {
		t.Fatalf("session user: %+v", session.User)
	}
	// One Pending emission per loop iteration (emitted before each poll),
	// a SlowDown emission when the provider asks for +5s, then approval.
	want := []DevicePollStatus{
		DevicePollPending, DevicePollPending, DevicePollSlowDown,
		DevicePollPending, DevicePollPending, DevicePollApprovedOnPhone,
	}
	if strings.Join(statusStrings(statuses), ",") != strings.Join(statusStrings(want), ",") {
		t.Fatalf("statuses: got %v want %v", statuses, want)
	}
	if got := client.GetSession(); got == nil || got.User.Sub != "user-go-1" {
		t.Fatalf("stored session: %+v", got)
	}
}

func statusStrings(statuses []DevicePollStatus) []string {
	out := make([]string, len(statuses))
	for i, s := range statuses {
		out[i] = string(s)
	}
	return out
}

func TestDevicePollTerminalErrors(t *testing.T) {
	p := newTestOIDCProvider(t)
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	p.devicePollErrors = []string{"access_denied"}
	auth, err := client.RequestDeviceAuthorization(ctx)
	if err != nil {
		t.Fatalf("RequestDeviceAuthorization: %v", err)
	}
	_, err = client.PollDeviceToken(ctx, auth, &DevicePollOptions{IntervalSeconds: 0.01})
	var ae *Error
	if err == nil || !errorAs(err, &ae) || ae.OAuthError != "access_denied" {
		t.Fatalf("denied: got %v", err)
	}
	if client.GetSession() != nil {
		t.Fatal("session must not exist after denial")
	}

	p.devicePollErrors = []string{"expired_token"}
	p.mu.Lock()
	p.devicePolls["device-code-1"] = 0
	p.mu.Unlock()
	auth2, err := client.RequestDeviceAuthorization(ctx)
	if err != nil {
		t.Fatalf("RequestDeviceAuthorization (2): %v", err)
	}
	_, err = client.PollDeviceToken(ctx, auth2, &DevicePollOptions{IntervalSeconds: 0.01})
	if err == nil || !errorAs(err, &ae) || ae.OAuthError != "expired_token" {
		t.Fatalf("expired: got %v", err)
	}
}

func errorAs(err error, target **Error) bool {
	var ae *Error
	if errors.As(err, &ae) {
		*target = ae
		return true
	}
	return false
}

func TestCancelDeviceAuthorization(t *testing.T) {
	p := newTestOIDCProvider(t)
	p.devicePollErrors = []string{
		"authorization_pending", "authorization_pending", "authorization_pending",
		"authorization_pending", "authorization_pending", "authorization_pending",
		"authorization_pending", "authorization_pending", "authorization_pending",
		"authorization_pending",
	}
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	auth, err := client.RequestDeviceAuthorization(ctx)
	if err != nil {
		t.Fatalf("RequestDeviceAuthorization: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, pollErr := client.PollDeviceToken(ctx, auth, &DevicePollOptions{IntervalSeconds: 30})
		done <- pollErr
	}()

	// Wait until the first poll actually executed; the loop is then in
	// its 30s wait, which cancellation must interrupt promptly.
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		polls := p.devicePolls["device-code-1"]
		p.mu.Unlock()
		if polls >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first device poll never executed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !client.CancelDeviceAuthorization() {
		t.Fatal("CancelDeviceAuthorization should report an active poll")
	}
	select {
	case pollErr := <-done:
		if pollErr == nil {
			t.Fatal("cancelled poll must return an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poll did not exit after cancel")
	}
	if client.CancelDeviceAuthorization() {
		t.Fatal("second cancel must report no active poll")
	}
	if client.GetSession() != nil {
		t.Fatal("cancelled poll must not create a session")
	}
}

func TestImportSessionAudienceAndSubject(t *testing.T) {
	p := newTestOIDCProvider(t)
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(nil))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tokens := Tokens{
		AccessToken:  "external-access",
		TokenType:    "Bearer",
		IDToken:      idTok,
		RefreshToken: "external-refresh",
		ExpiresAt:    ptrInt64(time.Now().UnixMilli() + 3600*1000),
		ObtainedAt:   time.Now().UnixMilli(),
	}
	session, err := client.ImportSession(ctx, tokens, nil)
	if err != nil {
		t.Fatalf("ImportSession: %v", err)
	}
	if session.User.Sub != "user-go-1" {
		t.Fatalf("imported user: %+v", session.User)
	}

	// Wrong audience must be rejected and leave the existing session alone.
	other := p.defaultClaims(map[string]any{"aud": "other-client"})
	otherTok, err := p.signJWT("RS256", "rsa-1", other)
	if err != nil {
		t.Fatalf("sign other: %v", err)
	}
	bad := tokens
	bad.IDToken = otherTok
	if _, err := client.ImportSession(ctx, bad, nil); err == nil {
		t.Fatal("wrong-audience import must fail")
	}

	// Subject mismatch with a supplied user must fail.
	if _, err := client.ImportSession(ctx, tokens, &User{Sub: "someone-else"}); err == nil {
		t.Fatal("subject-mismatched import must fail")
	}
}

func ptrInt64(v int64) *int64 { return &v }

func TestPushedAuthorizationRequest(t *testing.T) {
	p := newTestOIDCProvider(t)
	p.advertisePAR = true
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	req, err := client.CreateAuthorizationRequest(ctx, nil)
	if err != nil {
		t.Fatalf("CreateAuthorizationRequest: %v", err)
	}
	if !strings.Contains(req.AuthorizationURL, "request_uri=") {
		t.Fatalf("PAR url: %s", req.AuthorizationURL)
	}
	if strings.Contains(req.AuthorizationURL, "code_challenge=") {
		t.Fatalf("PAR url must not carry params directly: %s", req.AuthorizationURL)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.parRequests) != 1 {
		t.Fatalf("PAR requests: %v", p.parRequests)
	}
	for _, form := range p.parRequests {
		if form["code_challenge"] == "" {
			t.Fatal("pushed params missing code_challenge")
		}
	}
}

func TestDPoPProofsSentWhenEnabled(t *testing.T) {
	p := newTestOIDCProvider(t)
	client := newDeviceTestClient(t, p, func(cfg *Config) { cfg.DPoP = true })
	ctx := context.Background()

	auth, err := client.RequestDeviceAuthorization(ctx)
	if err != nil {
		t.Fatalf("RequestDeviceAuthorization: %v", err)
	}
	if _, err := client.PollDeviceToken(ctx, auth, &DevicePollOptions{IntervalSeconds: 0.01}); err != nil {
		t.Fatalf("PollDeviceToken: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.tokenDPoPProofs) == 0 || p.tokenDPoPProofs[len(p.tokenDPoPProofs)-1] == "" {
		t.Fatalf("expected a DPoP proof on the device token poll: %v", p.tokenDPoPProofs)
	}
	proof := p.tokenDPoPProofs[len(p.tokenDPoPProofs)-1]
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof segments: %d", len(parts))
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("header decode: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		t.Fatalf("header json: %v", err)
	}
	if header["typ"] != "dpop+jwt" || header["alg"] != "ES256" {
		t.Fatalf("header: %v", header)
	}
	if _, hasKid := header["kid"]; hasKid {
		t.Fatal("proof header must not contain kid")
	}
}

func TestSessionExpiryObservability(t *testing.T) {
	p := newTestOIDCProvider(t)
	client := newDeviceTestClient(t, p, func(cfg *Config) {
		cfg.LeewaySeconds = 5
		cfg.ExpiryWarningSeconds = 60
	})
	ctx := context.Background()

	idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(nil))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tokens := Tokens{
		AccessToken:  "soon-access",
		TokenType:    "Bearer",
		IDToken:      idTok,
		RefreshToken: "soon-refresh",
		ExpiresAt:    ptrInt64(time.Now().UnixMilli() + 30_000),
		ObtainedAt:   time.Now().UnixMilli(),
	}
	if _, err := client.ImportSession(ctx, tokens, nil); err != nil {
		t.Fatalf("ImportSession: %v", err)
	}
	info := client.IntrospectSession()
	if info.SecondsRemaining == nil || *info.SecondsRemaining < 29 || *info.SecondsRemaining > 30 {
		t.Fatalf("secondsRemaining: %v", info.SecondsRemaining)
	}
	if !info.CanRefresh {
		t.Fatal("canRefresh must be true with refresh token and known expiry")
	}
	if !info.ExpiringSoon {
		t.Fatal("expiringSoon must be true within the warning window")
	}
}

func TestSignOutRevocationReporting(t *testing.T) {
	p := newTestOIDCProvider(t)
	client := newDeviceTestClient(t, p, nil)
	ctx := context.Background()

	idTok, err := p.signJWT("RS256", "rsa-1", p.defaultClaims(nil))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tokens := Tokens{
		AccessToken:  "revoke-access",
		TokenType:    "Bearer",
		IDToken:      idTok,
		RefreshToken: "revoke-refresh",
		ExpiresAt:    ptrInt64(time.Now().UnixMilli() + 3600*1000),
		ObtainedAt:   time.Now().UnixMilli(),
	}
	if _, err := client.ImportSession(ctx, tokens, nil); err != nil {
		t.Fatalf("ImportSession: %v", err)
	}
	if _, err := client.SignOut(ctx, ""); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if !client.LastSignOutRevoked() {
		t.Fatal("LastSignOutRevoked should be true after a 2xx revocation")
	}

	if _, err := client.ImportSession(ctx, tokens, nil); err != nil {
		t.Fatalf("re-import: %v", err)
	}
	falseVal := false
	if _, err := client.SignOutWithOptions(ctx, SignOutOptions{Revoke: &falseVal}); err != nil {
		t.Fatalf("SignOutWithOptions: %v", err)
	}
	if client.LastSignOutRevoked() {
		t.Fatal("LastSignOutRevoked should be false when revocation was skipped")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, tok := range p.revokeTokens {
		if tok == "revoke-refresh" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("revocation calls for token: %d want 1 (%v)", count, p.revokeTokens)
	}
}

func TestProactiveRefreshWithObserver(t *testing.T) {
	p := newTestOIDCProvider(t)
	storage := NewMemoryStorage()
	now := time.Now().UnixMilli()
	seeded := Session{
		User: User{Sub: "user-go-1"},
		Tokens: Tokens{
			AccessToken:  "old-access",
			TokenType:    "Bearer",
			RefreshToken: "old-refresh",
			ExpiresAt:    ptrInt64(now + 121_000),
			ObtainedAt:   now - 1000,
		},
		Issuer:   p.server.URL,
		ClientID: p.clientID,
	}
	raw, err := json.Marshal(seeded)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	if err := storage.Set("aid:session", string(raw)); err != nil {
		t.Fatalf("seed storage: %v", err)
	}
	client := newDeviceTestClient(t, p, func(cfg *Config) { cfg.Storage = storage })

	unsubscribe := client.OnAuthStateChange(func(SessionState) {})
	defer unsubscribe()

	deadline := time.Now().Add(8 * time.Second)
	for {
		p.mu.Lock()
		calls := p.tokenCalls
		p.mu.Unlock()
		if calls >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proactive refresh did not fire within 8s")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
