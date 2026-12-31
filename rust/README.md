# Ace ID Rust SDK (`ace-id`)

Official async Rust SDK (`rustls`, Tokio) for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```toml
[dependencies]
ace-id = "0.2.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Public client (CLI / desktop / backend)

```rust
use ace_id::{AidAuthorizationOptions, AidClient, AidConfig, FileStorage};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = AidConfig::new(
        "https://identity.ace-base.cc",
        "your-public-client-id",
        "http://127.0.0.1:8080/callback",
    );
    cfg.storage = Some(Arc::new(FileStorage::new("./ace-id-session.json")));

    let client = AidClient::new(cfg)?;
    let req = client
        .create_authorization_request(Some(&AidAuthorizationOptions {
            return_to: Some("/dashboard".to_string()),
            max_age: Some(300),
            ..Default::default()
        }))
        .await?;
    println!("Open in browser: {}", req.authorization_url);
    Ok(())
}
```

## Device sign-in (TVs, CLI, second screens)

For devices without a convenient browser, use the OAuth 2.0 Device Authorization Grant (RFC 8628). The polling state is a first-class value (`Pending` / `SlowDown` / `ApprovedOnPhone`), and approval may also happen in the signed-in Ace ID app with a number match — on the wire both are `authorization_pending`. See [../docs/DEVICE-FLOW.md](../docs/DEVICE-FLOW.md) for the full exchange.

```rust
use ace_id::{DevicePollOptions, DevicePollUpdate};
use std::sync::Arc;

let device = client.request_device_authorization().await?;
println!("{}", device.formatted_user_code); // ABCD-1234 — what the person types
println!("{}", device.verification_uri_complete); // link/QR target

let options = DevicePollOptions {
    on_poll: Some(Arc::new(|u: DevicePollUpdate| println!("{}", u.status.as_str()))),
    ..Default::default()
};
let session = client.poll_device_token(&device, Some(&options)).await?;
println!("{}", session.user.sub);

// Background polls are cancellable (the client is cheap to clone):
client.cancel_device_authorization(); // true if a poll was in flight
```

`access_denied` and `expired_token` arrive as typed `AidError::token(...)` with `oauth_error` set. Optional extras: `cfg.dpop = true` sends RFC 9449 proofs (and uses the `DPoP` scheme for bound tokens); `import_session(tokens, user)` adopts externally obtained tokens after ID-token/audience verification; `sign_out_with_options(&AidSignOutOptions { revoke: false, ..Default::default() })` skips revocation, with the outcome on `client.last_sign_out_revoked()`; `introspect_session()` exposes `seconds_remaining`, `can_refresh`, and `expiring_soon`; attaching an `on_auth_state_change` observer arms proactive refresh at `expires_at - refresh_ahead_seconds` (default 120 s).

## Confidential server client

```rust
use ace_id::{seal_payload, AidServerClient, AidServerConfig};
use std::time::Duration;

let server = AidServerClient::new(AidServerConfig::new(
    "https://identity.ace-base.cc",
    "your-confidential-client-id",
    "your-client-secret",
))?;

let tokens = server.exchange_code(code, redirect_uri, Some(verifier)).await?;
let user = server
    .verify_id_token(tokens.id_token.as_deref().unwrap(), Some(expected_nonce), true, 60, None)
    .await?;
let cookie = seal_payload(session_secret, &user, Duration::from_secs(86400))?;
```

## Security parity with JavaScript/TypeScript v0.2.8

- PKCE `S256` only, CSPRNG (`OsRng`), strict callback URL validation, constant-time `state` / `nonce` (`subtle`)
- Asymmetric-only JWKS + ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`); `HS*` and `none` rejected
- Single-flight async refresh and UserInfo profile fetching via `tokio::sync::watch` with logout-epoch protection
- AES-256-GCM sealed server payloads, `0600` atomic `FileStorage`, and redacted structured logs
