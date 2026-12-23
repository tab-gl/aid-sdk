# Ace ID Rust SDK (`ace-id`)

Official async Rust SDK (`rustls`, Tokio) for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```toml
[dependencies]
ace-id = "0.2.7"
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

## Security parity with JavaScript/TypeScript v0.2.7

- PKCE `S256` only, CSPRNG (`OsRng`), strict callback URL validation, constant-time `state` / `nonce` (`subtle`)
- Asymmetric-only JWKS + ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`); `HS*` and `none` rejected
- Single-flight async refresh and UserInfo profile fetching via `tokio::sync::watch` with logout-epoch protection
- AES-256-GCM sealed server payloads, `0600` atomic `FileStorage`, and redacted structured logs
