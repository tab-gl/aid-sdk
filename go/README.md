# Ace ID Go SDK (`github.com/tab-gl/aid-sdk/go`)

Official **zero-dependency** Go 1.22+ SDK for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```bash
go get github.com/tab-gl/aid-sdk/go@v0.2.6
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

## Security parity with JavaScript/TypeScript v0.2.6

- **Zero external dependencies** — built exclusively on Go's `crypto/*` and `net/http` standard library
- PKCE `S256` only, strict callback URL validation, constant-time `state` / `nonce` comparison
- Asymmetric-only JWKS + ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` rejected
- Single-flight token refresh and UserInfo profile fetching with logout-epoch protection
- AES-256-GCM sealed server payloads, `0600` atomic `FileStorage`, and redacted structured logs
