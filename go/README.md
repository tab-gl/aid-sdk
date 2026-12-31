# Ace ID Go SDK (`github.com/tab-gl/aid-sdk/go`)

Official **zero-dependency** Go 1.22+ SDK for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```bash
go get github.com/tab-gl/aid-sdk/go@v0.2.8
```

## Public client (CLI / desktop / mobile backend)

```go
package main

import (
	"context"
	"fmt"
	"net/http"

	aceid "github.com/tab-gl/aid-sdk/go"
)

func main() {
	ctx := context.Background()
	client, err := aceid.NewClient(aceid.Config{
		Issuer:      "https://identity.ace-base.cc",
		ClientID:    "your-public-client-id",
		RedirectURI: "http://127.0.0.1:8080/callback",
		Storage:     aceid.NewFileStorage("./ace-id-session.json"),
	})
	if err != nil {
		panic(err)
	}
	defer client.Close()

	req, err := client.CreateAuthorizationRequest(ctx, &aceid.AuthorizationOptions{
		ReturnTo: "/dashboard",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("Open in browser:", req.AuthorizationURL)

	// Authorized http.Client attaching Bearer tokens ONLY to allowlisted origins,
	// automatically refreshing & retrying once on HTTP 401:
	apiClient := &http.Client{
		Transport: client.AuthorizedTransport(nil, []string{"https://api.example.com"}),
	}
	_ = apiClient
}
```

## Device sign-in (TVs, CLI, second screens)

For devices without a convenient browser, use the OAuth 2.0 Device Authorization Grant (RFC 8628). The polling state is a first-class value (`Pending` / `SlowDown` / `ApprovedOnPhone`), and approval may also happen in the signed-in Ace ID app with a number match — on the wire both are `authorization_pending`. See [../docs/DEVICE-FLOW.md](../docs/DEVICE-FLOW.md) for the full exchange.

```go
device, err := client.RequestDeviceAuthorization(ctx)
fmt.Println(device.FormattedUserCode)       // ABCD-1234 — what the person types
fmt.Println(device.VerificationURIComplete) // link/QR target

session, err := client.PollDeviceToken(ctx, device, &aceid.DevicePollOptions{
	OnPoll: func(u aceid.DevicePollUpdate) { fmt.Println(u.Status) },
})
_ = session

// Background polls can be cancelled:
client.CancelDeviceAuthorization() // true if a poll was in flight
client.Close()                     // also cancels poll + proactive timer
```

`access_denied` and `expired_token` arrive as typed `*aceid.Error`s with `OAuthError` set. Optional extras: `DPoP: true` on `Config`/`ServerConfig` sends RFC 9449 proofs (and uses the `DPoP` scheme for bound tokens); `ImportSession(ctx, tokens, user)` adopts externally obtained tokens after ID-token/audience verification; `SignOutWithOptions(ctx, aceid.SignOutOptions{Revoke: &falseVal})` skips revocation, with the outcome on `client.LastSignOutRevoked()`; `IntrospectSession()` exposes `SecondsRemaining`, `CanRefresh`, and `ExpiringSoon`; attaching an `OnAuthStateChange` observer arms proactive refresh at `expires_at - RefreshAheadSeconds` (default 120 s).

## Confidential server client

```go
server, err := aceid.NewServerClient(aceid.ServerConfig{
	Issuer:       "https://identity.ace-base.cc",
	ClientID:     "your-confidential-client-id",
	ClientSecret: "your-client-secret",
})
tokens, err := server.ExchangeCode(ctx, code, redirectURI, verifier)
user, err := server.VerifyIDToken(ctx, tokens.IDToken, expectedNonce, true, 60, nil)
cookie, err := aceid.SealPayload(sessionSecret, user, 24*time.Hour)
```

## Security parity with JavaScript/TypeScript v0.2.8

- **Zero external dependencies** — built exclusively on Go's `crypto/*` and `net/http` standard library
- PKCE `S256` only, strict callback URL validation, constant-time `state` / `nonce` comparison
- Asymmetric-only JWKS + ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` rejected
- Single-flight token refresh and UserInfo profile fetching with logout-epoch protection
- AES-256-GCM sealed server payloads, `0600` atomic `FileStorage`, and redacted structured logs
