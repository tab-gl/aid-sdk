# Migration Guide: `v0.2.5` → `v0.2.6`

`ace-id` `v0.2.6` is designed as a **drop-in upgrade** from `v0.2.5` for standard OIDC configurations, while closing security, concurrency, and cross-language parity gaps audited directly from the source code.

## 1. Backwards Compatibility Summary

- **Existing persisted browser sessions**: Legacy `aid:session` records written by `v0.2.5` (which do not yet contain `issuer` / `clientId` stamps) continue to load cleanly and are automatically stamped on the next refresh or sign-in.
- **Public TypeScript / React / Server / UI entry points**: All `v0.2.5` exports, subpath imports (`ace-id`, `ace-id/react`, `ace-id/server`, `ace-id/ui`, `ace-id/testing`, `ace-id/diagnostics`), and default `storageKeyPrefix` (`"aid"`) are preserved.
- **Single runtime dependency**: `jose` remains the sole production dependency of the npm package.

## 2. Stricter Security Defaults to Check Before Upgrading

Review these hardened defaults if you run custom test harnesses or private-network environments:

1. **SSRF host blocking on OIDC issuer, discovery endpoints, and JWKS URIs**
   - Private IPv4/IPv6 ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), CGNAT (`100.64/10`), link-local & cloud metadata hosts (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`), IPv4-mapped IPv6 addresses (`::ffff:...`), unspecified/multicast addresses, and non-loopback HTTPS issuers advertising loopback endpoints are now **rejected**.
   - **Local development**: `http://localhost`, `http://127.0.0.1`, and `http://[::1]` remain explicitly supported when the issuer itself is loopback.
   - **Action**: If local integration tests previously pointed at a raw RFC 1918 IP (e.g., `https://192.168.x.x`), switch test fixtures to `localhost` / `127.0.0.1` or an HTTPS hostname.

2. **Secret-safe error sanitization**
   - `AIDError` now automatically scrubs standalone/embedded JWTs, `Bearer`/`Basic` tokens, sensitive keys, and sensitive URL query parameters from `message`, `recovery`, and `details`.
   - **Action**: If any test asserted that a raw JWT or query secret appeared inside an `AIDError.message`, update the test — raw secrets are no longer echoed.

3. **Direct `verifyIdToken` algorithm allowlist enforcement**
   - Calling `verifyIdToken({ ..., algorithms: ['HS256'] })` directly now throws an `AIDTokenError` (previously only `resolveSigningAlgorithms` filtered non-asymmetric algorithms).
   - **Action**: Use asymmetric JWS algorithms (`RS256`, `ES256`, `PS256`, `EdDSA`).

4. **Cross-tenant storage isolation**
   - Sessions persisted by `v0.2.6` include `issuer` and `clientId`. An `AID` client configured for a different issuer or `clientId` on the same storage prefix ignores foreign sessions (returning `null`) without deleting them.
   - **Action**: For multi-tenant apps, prefer distinct `storageKeyPrefix` values or `AIDMultiProvider`.

5. **Canonical 9-category error taxonomy (Go & Rust)**
   - Go and Rust now emit the exact same 9 error categories as TypeScript and Python (`configuration`, `discovery`, `callback`, `token`, `authentication`, `session`, `profile`, `network`, `storage`) instead of collapsing `discovery`/`callback`/`token`/`session` into `network`/`validation`/`authentication`.
   - **Action (Go/Rust)**: Replace any references to `CategoryValidation` / `AidErrorCategory::Validation` with `CategoryCallback` / `AidErrorCategory::Callback`.

## 3. New Capabilities Available in `v0.2.6`

- **Request cancellation (`AbortSignal`)**: `aid.refresh({ signal })`, `aid.getValidAccessToken(leeway, { signal })`, `aid.recoverSession({ signal })`, `aid.fetchUserProfile({ signal })`, and `aid.validateConfiguration({ signal })`. Calling `aid.destroy()` also aborts all in-flight operations and removes `visibilitychange`, `focus`, and `online` listeners.
- **Cross-tab refresh coordination**: Automatic exclusive locking via Web Locks (`navigator.locks`) plus `invalid_grant` concurrent-rotation recovery and stale-tab overwrite protection.
- **HTTP `Cache-Control` & bounded discovery cache**: `DiscoveryCache` honors `no-store`/`no-cache`, clamps TTL to `max-age`, and bounds memory (`maxEntries: 64`).
- **Session introspection, events, hooks & multi-provider**: `introspectSession()`, `on`/`once`/`onSessionExpiring`/`onSessionExpired`, `recoverSession()`, `createAuthorizedFetch()`, `AIDMultiProvider`, and React hooks (`useAuth`, `useAccessToken`, `useUser`).
- **Official Python, Go, and Rust SDKs** sharing the 98-vector OIDC conformance suite (`conformance/oidc-vectors.json`) and automated API-surface parity report (`docs/API-PARITY.md`).
- **Diagnostics & benchmarks**: `npm run diagnose` (secret-safe CLI) and `npm run benchmark`.
