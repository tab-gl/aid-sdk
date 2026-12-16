# Ace ID Security Architecture & Production Guide (`v0.2.6`)

This document describes the security architecture, protocol flows, concurrency model, storage guidance, framework presets, and production deployment checklist for Ace ID SDKs.

## 1. Protocol & Lifecycle Sequence Diagrams

### 1.1 Authorization Code + PKCE (`S256`) Flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant App as App / Ace ID SDK
    participant Store as Storage (Tenant-Isolated)
    participant OP as Identity Provider (OIDC)

    App->>OP: GET /.well-known/openid-configuration (SSRF-checked, Cache-Control clamped)
    OP-->>App: Discovery document (endpoints validated, no private/metadata/loopback pivots)
    App->>App: Generate CSPRNG state, nonce, PKCE verifier + SHA-256 challenge
    App->>Store: Persist transaction (TTL-bounded, validated returnTo)
    App->>User: Redirect to authorization_endpoint (response_type=code, S256)
    User->>OP: Authenticate & consent
    OP-->>App: Redirect to redirect_uri?code=...&state=...
    App->>App: assertCallbackUrl() (strict origin+path, no duplicate params, no credentials)
    App->>Store: Load & constant-time compare state; consume transaction
    App->>OP: POST token_endpoint (grant_type=authorization_code, code_verifier; NO retry)
    OP-->>App: access_token, id_token, refresh_token
    App->>OP: GET jwks_uri (bounded cache, SSRF-checked, rotation cooldown)
    App->>App: Verify asymmetric JWS + claims (iss, aud, azp, sub, exp, nbf, iat, nonce, max_age)
    App->>Store: Persist session stamped with (issuer, clientId)
    App-->>User: Authenticated session + validated returnTo
```

### 1.2 Single-Flight + Cross-Tab Refresh Token Rotation

```mermaid
sequenceDiagram
    autonumber
    participant Tab1 as Browser Tab 1
    participant Tab2 as Browser Tab 2
    participant Lock as Web Lock (navigator.locks)
    participant Store as Shared Storage
    participant OP as Identity Provider

    par Concurrent refresh attempts
        Tab1->>Lock: Request exclusive lock (ace-id:refresh:prefix:issuer:clientId)
        Tab2->>Lock: Request exclusive lock (queued)
    end
    Lock-->>Tab1: Granted
    Tab1->>Store: Re-read session (still expired, RT=rt-1)
    Tab1->>OP: POST token_endpoint (grant_type=refresh_token, rt-1; NO retry)
    OP-->>Tab1: new access_token, rotated RT=rt-2, optional id_token
    Tab1->>Tab1: Verify refreshed ID token & subject match + check logout epoch
    Tab1->>Store: Save session (stale-tab guard + tenant stamp) & broadcast 'updated'
    Tab1->>Lock: Release
    Lock-->>Tab2: Granted
    Tab2->>Store: Re-read session -> sees rotated RT=rt-2 & fresh access_token!
    Tab2-->>Tab2: Adopt fresh session immediately (0 duplicate network requests)
    Tab2->>Lock: Release
```

> **Fallback when Web Locks is unavailable**: If two tabs still race against a rotating refresh token, the losing tab receives `invalid_grant`, inspects shared storage before clearing, and adopts the winning tab's newer session if the refresh token or access token rotated for the same `sub`. Genuine revocations (where storage still holds the rejected refresh token) still clear the session immediately.

### 1.3 Cross-Tab Sync & Logout Propagation

```mermaid
sequenceDiagram
    autonumber
    participant Tab1 as Tab 1 (Initiator)
    participant Store as Storage
    participant Sync as BroadcastChannel + window.storage
    participant Tab2 as Tab 2 (Follower)
    participant OP as Identity Provider

    Tab1->>Tab1: Increment sessionEpoch (cancels any in-flight refresh writes)
    Tab1->>Store: Remove session & transaction keys
    Tab1->>Sync: Broadcast metadata-only { action: "cleared" } (zero tokens on wire)
    Sync-->>Tab2: Receive "cleared"
    Tab2->>Tab2: Increment sessionEpoch, cancel timers, set status="unauthenticated", emit logout(tab-sync)
    Tab1->>OP: Best-effort POST revocation_endpoint (refresh_token)
    Tab1->>OP: Redirect to end_session_endpoint (with validated post_logout_redirect_uri)
```

### 1.4 Confidential Server BFF Flow (`AIDServer` + Sealed Cookies)

```mermaid
sequenceDiagram
    autonumber
    participant Browser
    participant BFF as App Server (AIDServer)
    participant OP as Identity Provider

    Browser->>BFF: GET /auth/login
    BFF->>BFF: Generate PKCE + state + nonce; AES-256-GCM seal tx cookie (HttpOnly, SameSite=Lax, Secure)
    BFF-->>Browser: 302 -> OP authorization_endpoint
    Browser->>OP: Sign in
    OP-->>Browser: 302 -> /auth/callback?code=...&state=...
    Browser->>BFF: GET /auth/callback (with sealed tx cookie)
    BFF->>BFF: Unseal & authenticate tx cookie; verify state
    BFF->>OP: POST token_endpoint (client_secret_basic / client_secret_post + PKCE verifier)
    OP-->>BFF: Tokens
    BFF->>BFF: Verify ID token against JWKS; AES-256-GCM seal session cookie (HKDF-derived key)
    BFF-->>Browser: 302 -> returnTo (HttpOnly session cookie set; raw tokens never reach JS)
```

## 2. Threat Model & Implemented Defenses

| Threat | Defense in Ace ID `v0.2.6` |
| --- | --- |
| **Token leakage in logs/errors/URLs** | `AIDError` constructor and `redact()` scrub standalone/embedded JWTs, `Bearer`/`Basic` creds, sensitive keys, `URL` objects, and query/fragment secrets across TS, Python, Go, and Rust. |
| **SSRF via OIDC discovery or JWKS** | Blocks RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local/cloud metadata (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`, `metadata.internal`, `instance-data`), IPv6 ULA (`fc00::/7`), unspecified/multicast, IPv4-mapped IPv6 (`::ffff:...`), URL credentials/fragments, and non-loopback HTTPS issuers pivoting to loopback endpoints. |
| **JWT algorithm confusion & header injection** | Strict asymmetric allowlist (`RS*`, `PS*`, `ES*`, `EdDSA`); unconditionally rejects `none`, `HS*`, `jwk`, `jku`, `x5u`, `x5c`, and `crit` headers. Enforces `iss`, `aud`, `azp` (mandatory on multi-`aud`), `sub`, `exp`, `nbf`, `iat`, `nonce`, and `max_age`/`auth_time`. |
| **Open redirect & callback pollution** | `normalizeReturnTo` and `validatePostLogoutRedirect` pin targets to registered origin + explicit `additionalRedirectOrigins`, blocking `//`, `\`, `javascript:`, `data:`, credentials, HTTP downgrades, and control chars. `assertCallbackUrl` enforces exact origin + path and rejects duplicate `code`/`state`/`error`/`error_description`/`iss` or injected `redirect_uri`. |
| **Cross-tenant / cross-client storage bleed** | Persisted sessions carry `(issuer, clientId)`; mismatched clients ignore the foreign session without deleting it, and `AIDMultiProvider` isolates prefixes automatically. |
| **Stale tab clobbering / logout resurrection** | `sessionEpoch` invalidates late refresh writes after logout/destroy; `saveSession()` refuses to overwrite a strictly newer `obtainedAt` session for the same subject unless forced by a fresh sign-in. |
| **Browser sleep/wake desync & timer leaks** | `visibilitychange`, `window.focus`, and `window.online` reconcile expired/expiring state and resume refresh after connectivity returns; `destroy()` aborts all in-flight work (`AbortController`) and detaches all timers, channels, and listeners. |
| **Memory exhaustion / unbounded caches** | Bounded HTTP body reads (`readBoundedText` / `LimitReader`), bounded `DiscoveryCache` (max 64 entries + HTTP `Cache-Control` `no-store`/`max-age` clamping), bounded `JwksCache` (max 16 entries + 5s rotation cooldown). |

## 3. Storage & Server Session Guidance

| Architecture | Recommended Pattern | Security Profile |
| --- | --- | --- |
| **High-security web apps / Next.js / Astro / Server-rendered apps** | **`ace-id/server` (`AIDServer` + `createAuthHandlers`)** with `HttpOnly`, `Secure`, `SameSite=Lax` AES-256-GCM sealed cookies or server-side Redis/DB session store. | **Strongest**: access & refresh tokens never enter browser JS memory, eliminating XSS token exfiltration. |
| **Pure SPA (no BFF) — default** | `SessionStorage` (default) or `createSafeBrowserStorage()` (`SessionStorage` → `MemoryStorage` fallback) + strict CSP + short-lived rotating refresh tokens. | **Balanced**: tab-scoped persistence survives reloads without persisting across browser restarts. |
| **Pure SPA — strictest** | `MemoryStorage` (in-memory only). | **High XSS containment**: nothing written to Web Storage; reload requires re-auth or silent BFF restore. |
| **Pure SPA — multi-tab UX** | `LocalStorage` + `syncTabs: true` + short access tokens + refresh-token rotation + strict CSP/SRI. | **Convenience trade-off**: review [docs/STORAGE-SECURITY.md](./STORAGE-SECURITY.md) before enabling. |

## 4. Framework Compatibility & Recommended Configuration Presets

| Runtime / Framework | Verified Entry Point | Recommended Configuration Preset |
| --- | --- | --- |
| **React 18/19 (Vite / CRA)** | `ace-id` + `ace-id/react` (`AIDProvider`, `useAuth`, `useAccessToken`, `useUser`) | `{ autoRefresh: true, syncTabs: true, storage: createSafeBrowserStorage() }` |
| **Next.js App Router & Pages Router** | `ace-id/server` (`createAuthHandlers`, `getServerSession`) | Confidential `AIDServer` with `cookieSecret` (>=32 random bytes from env), `SameSite=Lax`, `HttpOnly`, `Secure` |
| **Astro / Remix / Cloudflare Workers** | `ace-id/server` (Web Fetch `Request`/`Response` handlers) | Same Web Fetch `createAuthHandlers` + runtime Web Crypto AES-256-GCM |
| **Node.js backend / CLI / Worker** | `ace-id/server` (`AIDServer`) or `ace-id` (`MemoryStorage`, `syncTabs: false`) | `{ storage: new MemoryStorage(), syncTabs: false, autoRefresh: false }` |
| **Mobile (Android / iOS)** | `android/` (Custom Tabs) / `Sources/AceID/` (`ASWebAuthenticationSession`) | Native PKCE `S256` with EncryptedSharedPreferences / Keychain storage |
| **Automated Testing (Vitest / pytest / Go / Rust)** | `ace-id/testing` / `create_mock_session` / `NewMockSession` | `{ storage: new MemoryStorage(), syncTabs: false, autoRefresh: false, maxRetries: 0 }` |

## 5. OIDC Provider Compatibility Matrix

| Provider | PKCE `S256` | Discovery & JWKS | Rotating Refresh Tokens | `end_session_endpoint` | Notes |
| --- | :---: | :---: | :---: | :---: | --- |
| **Ace ID** | Yes | Yes | Yes | Yes | Reference provider; full feature support |
| **Auth0** | Yes | Yes | Yes | Yes (`/v2/logout` or OIDC RP-initiated) | Include `offline_access` scope for refresh tokens |
| **Okta** | Yes | Yes | Yes | Yes | Use full custom authorization server issuer URL (`https://{domain}/oauth2/default`) |
| **Keycloak** | Yes | Yes | Yes | Yes | Issuer format: `https://{host}/realms/{realm}` |
| **Microsoft Entra ID** | Yes | Yes | Yes | Yes | Use v2.0 issuer (`https://login.microsoftonline.com/{tenant}/v2.0`); include `offline_access` |
| **Google Identity** | Yes | Yes | Yes (server/offline) | Not advertised | Local logout clears session cleanly when `end_session_endpoint` is absent |
| **Amazon Cognito** | Yes | Yes | Yes | Custom domain | Standard OIDC discovery + JWKS; use `signOut({ redirectTo })` for local logout |
| **Authentik** | Yes | Yes | Yes | Yes | Standard OIDC discovery with `RS256`/`ES256` |

## 6. Production Deployment Checklist

- [ ] **HTTPS everywhere**: Issuer, `redirectUri`, and all `additionalRedirectOrigins` use `https://` (loopback HTTP is strictly for local dev).
- [ ] **Run diagnostics before deploy**: Execute `node scripts/diagnose.mjs --issuer ... --client-id ... --redirect-uri ...` and confirm all checks pass.
- [ ] **Prefer server-side BFF where possible**: Use `ace-id/server` with a high-entropy `cookieSecret` (>= 32 bytes) rotated via environment secrets rather than exposing tokens to browser storage.
- [ ] **Enable refresh-token rotation + reuse detection** on your OIDC provider.
- [ ] **Pin `allowedSigningAlgorithms`** if your provider only uses one algorithm (e.g. `['ES256']` or `['RS256']`).
- [ ] **Scope `createAuthorizedFetch({ allowedOrigins })`** strictly to your own first-party API origins — never wildcard third-party hosts.
- [ ] **Isolate multi-tenant SPAs** with distinct `storageKeyPrefix` values or `AIDMultiProvider`.
- [ ] **Call `aid.destroy()`** (or unmount `<AIDProvider>`) on teardown to release timers, `BroadcastChannel`, and browser listeners.
- [ ] **Deploy a strict Content Security Policy (CSP)** without `unsafe-inline` / `unsafe-eval` on all pages hosting browser sessions.
- [ ] **Subscribe to `on('error', ...)`** and log only `aidErrorCode(err)` / `aidErrorCategory(err)` (already scrubbed by Ace ID).
