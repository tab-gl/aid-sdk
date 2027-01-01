# Ace ID Python SDK (`ace-id`)

Official Python 3.10+ SDK for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```bash
pip install ace-id
```

## Public client (CLI / desktop / SPA backend)

```python
from ace_id import AID, AIDAuthorizationOptions, AIDConfig, FileStorage

client = AID(
    AIDConfig(
        issuer="https://identity.ace-base.cc",
        client_id="your-public-client-id",
        redirect_uri="http://127.0.0.1:8080/callback",
        storage=FileStorage("~/.config/myapp/ace-id.json"),
    )
)

req = client.create_authorization_request(
    AIDAuthorizationOptions(return_to="/dashboard", max_age=300)
)
print("Open in browser:", req.authorization_url)

# After receiving the callback URL:
result = client.handle_callback(callback_url)
print(result.user.sub, client.introspect_session().health)
print(client.get_id_token_claims())

# Authorized API call (only attaches Bearer token to allowlisted origins, retries once on 401):
resp = client.authorized_request(
    "GET",
    "https://api.example.com/me",
    allowed_origins=["https://api.example.com"],
)
```

## Device sign-in (TVs, CLI, second screens)

For devices without a convenient browser, use the OAuth 2.0 Device Authorization Grant (RFC 8628). The polling state is a first-class value (`Pending` / `SlowDown` / `ApprovedOnPhone`), and approval may also happen in the signed-in Ace ID app with a number match — on the wire both are `authorization_pending`. See [../docs/DEVICE-FLOW.md](../docs/DEVICE-FLOW.md) for the full exchange.

```python
device = client.request_device_authorization()
print(device.formatted_user_code)            # ABCD-1234 — what the person types
print(device.verification_uri_complete)      # link/QR target

def show(update):
    print(update.status)                     # Pending → SlowDown → ApprovedOnPhone

session = client.poll_device_token(device, on_poll=show)
print(session.user.sub)                      # stored; survives a restart

# Background/threaded polls can be cancelled:
client.cancel_device_authorization()         # True if a poll was in flight
```

`access_denied` and `expired_token` arrive as typed `AIDTokenError`s. Optional extras: `dpop=True` on `AIDConfig` sends RFC 9449 proofs (and uses the `DPoP` scheme for bound tokens); `import_session(tokens, user=None)` adopts externally obtained tokens after ID-token/audience verification; `sign_out(revoke=False)` skips revocation, with the outcome on `client.last_sign_out_revoked`; `introspect_session()` exposes `seconds_remaining`, `can_refresh`, and `expiring_soon`; attaching an `on_auth_state_change` observer arms proactive refresh at `expires_at - refresh_ahead_seconds` (default 120 s).

## Confidential server client

```python
from ace_id import AIDServer, AIDServerConfig, seal_payload, open_payload

server = AIDServer(
    AIDServerConfig(
        issuer="https://identity.ace-base.cc",
        client_id="your-confidential-client-id",
        client_secret="your-client-secret",
    )
)

tokens = server.exchange_code(code, redirect_uri, code_verifier=verifier)
user = server.verify_id_token(tokens.id_token, nonce=expected_nonce)
cookie = seal_payload(session_secret, {"sub": user.sub, "access_token": tokens.access_token})
```

## Security parity with JavaScript/TypeScript v0.2.8

- PKCE `S256` only (43–128 char verifier, CSPRNG `secrets.token_bytes`)
- Asymmetric-only ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` always rejected
- JWKS caching with 5-second rotation cooldown
- Strict callback URL validation (origin, path, duplicate parameter rejection, constant-time `state`/`nonce` check, optional `iss`)
- Single-flight token refresh & UserInfo profile fetching with logout-epoch race protection
- Redacted structured logging and AES-256-GCM sealed server session payloads
