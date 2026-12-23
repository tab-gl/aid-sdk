# Ace ID Cross-Language Error Specification (`v0.3.0`)

All Tier-1 Ace ID SDKs (**TypeScript/JS**, **Python**, **Go**, **Rust**, **Dart**, and **PHP**) enforce an identical **9-code / 9-category** error contract verified by `conformance/oidc-vectors.json`.

Every SDK error guarantees:
1. **Machine-readable `code`** (one of 9 stable strings).
2. **Canonical `category`** (1:1 lowercase classification for telemetry, alerting, and UI routing).
3. **`retryable` boolean** (safe-to-retry signal — never `true` for single-use auth codes, `invalid_grant`, or `4xx` client rejections).
4. **Actionable `recovery` hint** for operators and application developers.
5. **Secret-safe sanitization**: `message`, `recovery`, and structured `details` automatically scrub standalone & embedded JWTs, `Bearer`/`Basic` credentials, sensitive keys, and sensitive URL query parameters before the error is constructed or logged.

## 1. Canonical Code & Category Matrix

| Error Code | Category | Typical Root Causes | Default `retryable` | Recommended Recovery |
| --- | --- | --- | --- | --- |
| `CONFIGURATION_ERROR` | `configuration` | Invalid `issuer`, `clientId`, `redirectUri`, non-asymmetric algorithm allowlist, invalid `returnTo`, or missing browser globals (`window.location`). | `false` | Run `validateConfiguration()` / `diagnoseAID()` and fix startup config before deploying. |
| `DISCOVERY_ERROR` | `discovery` | Unreachable `/.well-known/openid-configuration`, issuer mismatch, SSRF/prohibited host, HTTP endpoint for non-loopback issuer, missing `jwks_uri`, oversized payload. | `true` on `408/425/429/5xx` (excl. `501/505`) or network error; `false` on validation/SSRF failure | Retry with backoff if `retryable`; otherwise verify issuer URL and provider OIDC metadata. |
| `CALLBACK_ERROR` | `callback` | Missing/expired PKCE transaction, state mismatch, wrong callback origin/path, duplicate `code`/`state`/`error`/`iss`, injected `redirect_uri`, provider returned `?error=...`. | `false` | Discard callback parameters and initiate a fresh `signIn()` flow. |
| `TOKEN_ERROR` | `token` | OAuth token endpoint error (`invalid_grant`, `invalid_client`), malformed token JSON, failed ID token signature/JWKS verification, invalid claims (`iss`/`aud`/`azp`/`exp`/`nbf`/`iat`/`nonce`/`max_age`), disallowed `alg` or forbidden JWS header (`jwk`/`jku`/`crit`). | `true` only on transient JWKS key-fetch failure; `false` on OAuth errors or claim failures | If `oauthError === 'invalid_grant'`, local session is cleared (unless another tab already rotated it) — prompt user to sign in again. |
| `AUTHENTICATION_ERROR` | `authentication` | Operation requires an authenticated session (`refresh`, `fetchUserProfile`), missing refresh token, popup blocked/closed/timed out, session ended during in-flight operation, UserInfo `401`/`403` or `sub` mismatch. | `false` | Prompt user to sign in again (or fall back from popup to redirect flow if `details.reason === 'popup_blocked'`). |
| `SESSION_ERROR` | `session` | Corrupted or unreadable session envelope, invalid sealed server cookie payload, or internal session lock error. | `false` | Clear local/server session state and start a new sign-in flow. |
| `PROFILE_ERROR` | `profile` | Provider does not advertise `userinfo_endpoint`, UserInfo returned non-JSON or missing `sub`, or transient UserInfo `5xx` error. | `true` on transient `408/425/429/5xx` (excl. `501/505`) or transport error | Retry with backoff if `retryable`, or read cached ID-token claims via `getUser()` / `fetchUserProfile({ useCachedSession: true })`. |
| `NETWORK_ERROR` | `network` | Request timeout, caller `AbortSignal` cancellation, browser offline during `recoverSession()`, oversized response body, or TCP/TLS transport failure. | `true` on timeout/transport failure; `false` on explicit abort or size-limit violation | Preserve stored session while offline; retry once connectivity returns (`window.online` reconciles automatically in browsers). |
| `STORAGE_ERROR` | `storage` | Browser `sessionStorage`/`localStorage` quota exceeded, private-mode `SecurityError`, or file-storage write failure. | `false` | Use `createSafeBrowserStorage()` / `FallbackStorage` in browsers or verify filesystem permissions on servers. |

## 2. Retryable HTTP Status Rules (Identical Across All 6 SDKs)

Retries are applied **only to idempotent reads** (`GET` discovery, `GET` JWKS, `GET` UserInfo) using bounded exponential backoff with **50%–100% jitter** and honoring HTTP `Retry-After`.
Authorization-code exchanges and refresh-token `POST` requests are **never automatically retried** because authorization codes and rotating refresh tokens are single-use.

- **Retryable (`true`)**: `408`, `425`, `429`, `500`, `502`, `503`, `504` (and other `5xx` except `501` and `505`).
- **Non-retryable (`false`)**: `2xx`, `3xx`, `400`, `401`, `403`, `404`, `501` (Not Implemented), `505` (HTTP Version Not Supported).

## 3. Language Handling Examples

### TypeScript / JavaScript
```ts
import { aidErrorCategory, aidErrorCode, aidErrorRecovery, isAIDError, isRetryableError } from 'ace-id';

try {
  const token = await aid.getValidAccessToken();
} catch (err) {
  if (isAIDError(err)) {
    console.warn(aidErrorCode(err), aidErrorCategory(err), aidErrorRecovery(err));
    if (isRetryableError(err)) {
      // Safe to schedule retry
    } else if (aidErrorCategory(err) === 'authentication' || aidErrorCategory(err) === 'token') {
      await aid.signIn();
    }
  }
}
```

### Python
```python
from ace_id import AIDError, aid_error_category, is_retryable_error

try:
    token = aid.get_valid_access_token()
except AIDError as err:
    if is_retryable_error(err):
        ...  # schedule backoff retry
    elif aid_error_category(err) in ("authentication", "token"):
        req = aid.create_authorization_request()
```

### Go
```go
token, err := client.GetValidAccessToken(ctx, nil)
if err != nil {
    if aceid.IsRetryableError(err) {
        // retry with backoff
    } else if cat := aceid.ErrorCategoryOf(err); cat == aceid.CategoryAuthentication || cat == aceid.CategoryToken {
        // re-authenticate
    }
}
```

### Rust
```rust
match client.get_valid_access_token(None).await {
    Ok(Some(token)) => { /* use token */ }
    Err(err) if err.retryable => { /* schedule retry */ }
    Err(err) if matches!(err.category, AidErrorCategory::Authentication | AidErrorCategory::Token) => {
        // start fresh sign-in
    }
    Err(err) => return Err(err),
}
```
