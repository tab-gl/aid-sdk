# Ace ID SDK for Blood

Authorization Code flow with PKCE (S256), Pushed Authorization Requests
(PAR), optional DPoP proof-of-possession (RFC 9449), the device
authorization grant (RFC 8628), session persistence, single-flight refresh,
sign-out revocation, session import, and a confidential server client —
with the same validation rules, error taxonomy, and SSRF hardening as the
other Ace ID SDKs.

> **EARLY PRE-ALPHA:** Blood, `pkg/http`, and Blood's cryptography are
> unaudited and their APIs will change. Do not use this SDK in production
> yet.

Version 0.2.8 pins the Blood toolchain at 0.0.28 (see `toolchain:` in
`package.blood`).

## Install

Add this package to your workspace `deps` (the manifest lives in
`blood/package.blood`, package name `ace_id`):

```blood
Dep { name: "ace_id", source: .Git { url: "https://github.com/tab-gl/aid-sdk.git", tag: "blood/v0.2.8", path: "blood" } }
```

## Browser-style client

The client talks to the provider through the `http.Client` service and to
the clock/randomness through `std.sys.Clock` / `std.sys.Random`, so a
binary provides the live layers while tests substitute deterministic ones:

```blood
let client: Client = Client.new(Config {
    issuer: "https://identity.example.test",
    client_id: "my-client",
    redirect_uri: "https://app.example.com/auth/callback",
    dpop: true, // opt-in DPoP proofs
})?

// 1. Build the authorization URL (PKCE verifier + transaction persisted).
let request: AuthorizationRequest = client.create_authorization_request([])?

// 2. After the provider redirects back with ?code=…&state=…:
let session: Session = client.handle_callback(callback_url)?

// 3. Refresh when needed; get_valid_access_token refreshes automatically.
let access_token: str = client.get_valid_access_token()?
```

Sessions and authorization transactions are stored under
`<storage_key_prefix>:session` / `:transaction` (default prefix `aid`) in
the client's in-memory storage. When `transaction_secret` is 16+ bytes,
transactions are sealed with AES-256-GCM (key derived from the secret via
SHA-256).

## Device authorization flow

```blood
let auth: DeviceAuthorization = client.request_device_authorization()?
// Show auth.formatted_user_code and auth.verification_uri_complete, then:
let session: Session = client.poll_device_token(auth)?
```

## Server client

`ServerClient` is stateless and authenticates with HTTP Basic:

```blood
let server: ServerClient = ServerClient.new(ServerConfig {
    issuer: "https://identity.example.test",
    client_id: "my-client",
    client_secret: "…",
    redirect_uri: "https://app.example.com/auth/callback",
})?
let claims: std.json.Value = server.verify_id_token(id_token)?
let tokens: Tokens = server.exchange_code(code, "")?
```

Signature verification (RS256/384/512, PS256/384/512, ES256/384/512,
EdDSA) is pure Blood over `std.bigint` / `std.crypto`, plugged into
`pkg/jwt`'s external-verifier callback, since `pkg/jwt`'s built-in
verifier is HMAC/EdDSA-only.

## Tests

```sh
cd blood && blood test
```

Tests run fully offline against `http.Client.Stub` with
`std.sys.Clock.Test` / `std.sys.Random.Fixed`, and the shared conformance
vectors from `conformance/oidc-vectors.json` are mirrored as generated
cases in `src/conformance_tests.blood`.
