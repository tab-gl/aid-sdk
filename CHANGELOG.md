# Changelog

## [0.2.9] - 2027-01-02

### Compatibility

Additions only. No public API of an existing SDK was removed or changed, and sessions
stored by 0.2.7 or 0.2.8 stay valid. Ruby, Kotlin Multiplatform and the JVM SDK join the
coordinated release at the same version.

### Added

- **Android `prepareAuthorization(context, configuration, options)`**: builds the
  authorization request and stores its PKCE transaction **without opening a browser**, for
  a sign-in completed inside the app (a passkey sheet, a native approval). The returned
  `AuthorizationRequest` carries `url`, `state`, `nonce`, `codeVerifier` and `redirectUri`;
  once the app has the code it calls `handleCallbackAsync` with
  `redirectUri?code=…&state=…` — the same callback a browser redirect would deliver.
  `startAuthorization` is now `prepareAuthorization` plus the Custom Tab launch.
- **Three new SDKs at the same version**: **Ruby** (`ruby/`, gem `ace-id`, Ruby 3.2+,
  OpenSSL and `Net::HTTP` stdlib, `AceID::Client` / `AceID::ServerClient`), **Kotlin
  Multiplatform** (`kmp/`, `cc.ace-base:ace-id-kmp`, shared `commonMain` protocol core
  with a verified JVM target) and **JVM** (`jvm/`, `cc.ace-base:ace-id-jvm`, Java 17+,
  zero required runtime dependencies, `AceIdClient.newBuilder()`). Each ships its own CI
  workflow (`ruby.yml`, `kmp.yml`, `jvm.yml`) and a shared-vector harness.
- **DPoP nonce round-trip (RFC 9449 §8)**: on `use_dpop_nonce` / `invalid_dpop_proof` the
  client caches the `DPoP-Nonce` header per issuer, re-mints the proof carrying `nonce`
  and retries the request once. Shared by token, PAR, device, refresh and UserInfo
  requests.
- **Opt-in persisted DPoP key**: `persistDpopKey` (default `false`) keeps the P-256 key
  through a `dpopKeyPersistence` adapter (IndexedDB structured clone by default), so a
  DPoP-bound refresh token survives a restart. No plaintext JWK fallback.
- **`response_mode=form_post`**: `responseMode: 'form_post'` sends the response mode and
  `handleCallbackFormPost()` accepts the POSTed form body.
- **PAR retry policy**: a pushed authorization request is retried once on `503`/`429`
  with `Retry-After` and jitter, never after a `2xx` and never with a different body.
- **`at_hash` / `c_hash` verification**: `validateTokenHashes` hashes the access or code
  token with the ID token's `alg` and rejects a wrong-length or mismatched value.
- **`exportSession()`** beside `importSession()` (TypeScript and Python), with the
  `serializeSessionExport` / `parseSessionExport` / `assertSessionExportTenant` helpers
  and a versioned `AIDSessionExport` format.
- **DNS pinning (Node.js)**: `pinDns` and `createPinnedFetch` pin the socket to the IP
  that was validated, closing the check-then-connect window.
- **`private_key_jwt` client assertions (RFC 7523)**: `clientAssertion` on the server
  client with `createClientAssertion` / `validateClientAssertion` (RS*/PS*/ES*/EdDSA,
  `kid`, 300 s default lifetime).
- **Token introspection (RFC 7662)**: `introspect()` / `introspectToken()` on the server
  client, `parseIntrospectionResponse`, `AIDIntrospectionResult`.
- **Back-channel logout (OIDC Back-Channel Logout 1.0)**: `handleBackChannelLogout()`,
  `verifyLogoutToken()`, `validateLogoutTokenClaims()` and the `backchannel` event.
- **OIDC `claims` request parameter** and the `prompt=none` helpers `signInSilently()`,
  `silentSignIn()` and `signInWithPopupSilently()`, which map `login_required` /
  `interaction_required` to a typed error.
- **Encrypted storage at rest**: `EncryptedStorage` with
  `generateEncryptedStorageKey`, `encodeEncryptedStorageKey` and
  `decodeEncryptedStorageKey`.
- **Pluggable HTTP transport**: a `fetch` option in TypeScript and injectable transport
  or HTTP client in every SDK.
- **Async Python client**: `AsyncAID` / `AsyncAIDServer` (asyncio over the same protocol
  implementation, no extra dependency).
- **Python async facade parity**: `AsyncAID` now exposes `validate_configuration()`,
  `get_verified_id_token_claims()`, `get_id_token_claims()`, `clear_discovery_cache()` and
  `last_sign_out_revoked` beside the sync client.
- **Conformance and release gates**: `conformance/roadmap-vectors.json` and
  `conformance/fuzz-corpus.json` with a redirect/callback fuzz suite, the
  `npm run release:prepare <version>` bump for every version carrier, and
  `docs/ci/check-install-constraints.mjs` for README install constraints. Version
  carriers: 39 → 49.

### Fixed

- **Android: the pushed authorization request URL now carries `client_id`.** RFC 9126 §4
  sends `client_id` and `request_uri` together, and oidc-provider resolves the client from
  the request parameters *before* it loads the pushed request — so a URL with only
  `request_uri` was answered with `invalid_request` ("the request is missing something Ace
  ID requires, such as PKCE"), which names the wrong parameter. Sign-in on any provider
  that advertises `pushed_authorization_request_endpoint` failed at the browser step on
  0.2.8; the other SDKs already sent both. Covered by `ParAuthorizationUrlTest`.
- **Sign-in no longer fails when the provider omits `at_hash`/`c_hash`.** Both claims are
  optional in token-endpoint ID tokens (OIDC Core §3.1.3.6), but the TypeScript, Ruby, KMP
  and JVM clients required them on callback, device or import paths (TypeScript also on
  refresh; Python on importing an exported session). They are now verified whenever
  present and never demanded by the SDK flows.

## [0.2.8] - 2026-12-31

### Compatibility

All nine SDKs move together to `0.2.8`, and this release also adds C, Zig, and Blood SDKs at the same version. This release is additions only: no public API of an existing SDK was removed or changed, and sessions stored by `0.2.7` stay valid — the new device grant saves sessions through the same storage path as a browser sign-in. Consumers with an exact pin stay on their version until they change it, as before.

### Added

- **Device authorization grant (RFC 8628) in every SDK**: `requestDeviceAuthorization()` / `pollDeviceToken()` / `cancelDeviceAuthorization()` (idiomatic names per language: `request_device_authorization()` in Rust and Python, `RequestDeviceAuthorization`/`PollDeviceToken` in Go, `AceID.requestDeviceAuthorization` on Android, and the same names on iOS) for sign-in on a second screen. The poll is a first-class state machine — Pending, SlowDown, ApprovedOnPhone — where `authorization_pending` keeps waiting, `slow_down` adds five seconds and is never swallowed, and `access_denied`/`expired_token` surface as typed token errors carrying the OAuth code. The ID token is verified without a nonce, the session is stored through the normal path with login method `device`, and cancelling stops the wait without signing in. Flutter forwards the three methods to the Dart client.
- **Pushed authorization requests (RFC 9126)**: when discovery advertises `pushed_authorization_request_endpoint`, the authorize parameters are pushed there first and the browser URL carries only `request_uri`; otherwise the legacy query URL is used. PAR posts are never retried.
- **Opt-in DPoP (RFC 9449)**: a `dpop` flag (off by default) makes the SDK mint ES256 proofs from an ephemeral in-memory P-256 key — public JWK only, no `kid`, 60-second TTL — on token, device, refresh and UserInfo requests, and address bound tokens with the `DPoP` scheme. Private keys are never persisted or logged.
- **`importSession()`**: adopt tokens obtained elsewhere (for example by a companion surface) as the local session. The ID token is verified exactly like a browser sign-in's, without a nonce, and an expected user can be checked by subject.
- **Expiry observability and proactive refresh**: token expiry details (access-token expiry and lifetime, refresh-token and ID-token expiry when the tokens carry an `exp` claim, seconds remaining) are exposed without credentials, and `refreshAheadSeconds` (default 120) refreshes shortly before expiry when an observer/listener is attached, through the existing single-flight path.
- **Sign-out revocation control**: `signOut` revokes the refresh token by default (`revoke: false` to skip), local sign-out proceeds when revocation fails, device polls are cancelled, and the outcome is reported (`lastSignOutRevoked` in most SDKs, the boolean return in TypeScript).
- **New SDKs**: the **C SDK** (pure C11 with optional libcurl transport), the **Zig SDK**, and the **Blood SDK** (package `ace_id`, toolchain pinned in `blood/package.blood`) implement the same flows and validation rules as the other SDKs, each with its own CI workflow and conformance runner.
- **Conformance suite**: 139 → 154 shared vectors with a `device_flow` category (request parsing, user-code formatting, the poll sequence, terminal errors, ID-token audience, DPoP proof shape). The API parity report now spans 14 capabilities including `device_flow`, with no blank cells.

## [0.2.7] - 2026-12-23

### Compatibility

This release adds three SDKs but keeps the `0.2` line, so that consumers of `0.2.6` can take it without changing their requirement. No public API of an existing SDK was removed or changed, and stored sessions stay valid. The TypeScript, Python, Go, Rust and Swift SDKs differ from `0.2.6` only in their version number. Consumers with an exact pin (Gradle, `=0.2.6` in Cargo) stay on their version until they change it.

### Added

- **PHP SDK (`php/`, `tab-gl/ace-id`)**: public client `AidClient` and confidential client `AidServerClient` for PHP 8.2+, with `RS*`/`PS*`/`ES*`/`EdDSA` ID token verification, sealed cookies that the other SDKs can read, a refresh lock shared between processes, all 139 conformance vectors, and a command-line example in `examples/php-cli/`.
- **Dart and Flutter SDKs (`dart/`, `ace_id`; `flutter/`, `ace_id_flutter`)**: the same two clients for Dart 3.4+ with all 139 conformance vectors, and a Flutter package that adds the system browser session, Keychain/Keystore storage and observable session state. A sign-in can be completed after Android ended the application.
- **Java API for the Android SDK**: callback and `CompletableFuture` forms of every suspend function, `AceID.Builder`, `AidAuthorizationOptions.Builder`, `String` overloads for callback URLs, `observeSession()`/`observeAccount()` and `AidSessionStatus`. Existing Kotlin and Java code compiles unchanged.
- **Release gates**: one check for every place that carries the version, sign-in on an Android emulator including an ended process, and a mutation test of the signature checks in Dart and PHP.

### Fixed

- **Android Java interoperability**: Java code could not call the suspend functions, observe the session without coroutine types, or skip constructor parameters. The Java example created its views before the activity had a context and now uses the new API.

## [0.2.6] - 2026-12-15

### Added

- **Shared cross-language OIDC conformance suite (`conformance/oidc-vectors.json`) & automated API-surface parity report (`docs/API-PARITY.md`)**: 98 shared vectors across 10 security & protocol categories executed natively by TypeScript (`test/conformance.test.ts`), Python (`python/tests/test_conformance.py`), Go (`go/conformance_test.go`), and Rust (`rust/tests/conformance.rs`), plus source-extracted drift detection via `npm run check:parity`.
- **Cross-tab session synchronization & refresh rotation coordination**: token-free `BroadcastChannel` notifications with `storage`-event fallback (`syncTabs`, default `true` in browsers), exclusive cross-tab refresh coordination via Web Locks (`navigator.locks`), concurrent-rotation `invalid_grant` adoption, and stale-tab overwrite protection (`obtainedAt` + `sessionEpoch`).
- **Session expiry lifecycle events, sleep/wake reconciliation & cancellation**: `aid.on(event, listener)`, `aid.once(event, listener)`, and config `hooks` covering `login`, `logout`, `refresh`, `expiring`, `expired`, `tabSync`, and `error`; `visibilitychange`/`focus`/`online` wake reconciliation; caller `AbortSignal` support (`AIDRequestOptions`) on `refresh()`, `getValidAccessToken()`, `recoverSession()`, `fetchUserProfile()`, and `validateConfiguration()`; and full `aid.destroy()` abort + listener cleanup.
- **Safe session introspection & health**: `aid.introspectSession()`, `deriveSessionHealth()`, and `'refreshing'` session status provide token-free metadata (`status`, `health`, `authenticated`, `subject`, `issuer`, `clientId`, `scopes`, `expiresAt`, `obtainedAt`, `remainingMs`, `expiryUnknown`, `hasRefreshToken`, `hasIdToken`, `authTime`).
- **Verified ID-token claims access**: `aid.getIdTokenClaims()` (synchronous cached verified claims) and `aid.getVerifiedIdTokenClaims()` (JWKS-verified with subject matching, never returning unverified payloads).
- **Offline-aware silent session recovery**: `aid.recoverSession()` restores or proactively refreshes sessions on startup without destroying recoverable state when offline (`navigator.onLine === false`) or encountering transient network errors.
- **Origin-allowlisted authorized fetch wrapper**: `createAuthorizedFetch()` / `aid.createAuthorizedFetch()` attaches Bearer tokens strictly to allowlisted origins (defaulting to the redirect origin) and retries once after a single-flight refresh on HTTP `401`.
- **Multi-provider manager**: `AIDMultiProvider` / `createMultiProviderAID()` coordinates multiple named OIDC providers with isolated prefixed storage (`PrefixedStorage`, `FallbackStorage`, `createSafeBrowserStorage`).
- **Canonical 9-category error contract across all SDKs**: `AIDError.category` (`AIDErrorCategory`), `AIDError.recovery`, `aidErrorCategory()`, and `aidErrorRecovery()` unified across TypeScript, Python, Go, and Rust (documented in `docs/ERROR-SPECIFICATION.md`).
- **React v0.2.6 hooks**: `useAceIDSessionInfo()`, `useAceIDClaims()`, plus `isRefreshing`, `sessionInfo`, `claims`, and `recoverSession` on `useAuth()` / `useAceIDState()` / `useAceIDActions()`.
- **Testing fixtures, diagnostics CLI & benchmarks**: `createMockSession()`, `createMockStorage()`, and `createMockAuthState()` in `ace-id/testing`; secret-safe `npm run diagnose` (`scripts/diagnose.mjs`); and reproducible `npm run benchmark` (`scripts/benchmark.mjs`).
- **Production documentation & policies**: `docs/SECURITY-ARCHITECTURE.md` (with Mermaid sequence diagrams, threat model, framework presets, provider matrix, and production checklist), `docs/ERROR-SPECIFICATION.md`, `docs/API-PARITY.md`, `docs/MIGRATION-0.2.5-TO-0.2.6.md`, `docs/STORAGE-SECURITY.md`, `SECURITY.md`, `SUPPORT.md`, and `examples/vite-react/main.tsx`.
- **Multi-language SDKs**:
  - **Python SDK** (`python/`, package `ace-id` / module `ace_id`, Python 3.10+, `cryptography`, public PKCE + confidential server clients, AES-256-GCM sealed payloads, `FileStorage` with `0600` permissions, CI in `.github/workflows/python.yml`).
  - **Go SDK** (`go/`, module `github.com/tab-gl/aid-sdk/go`, package `aceid`, Go 1.22+, **zero external dependencies**, `AuthorizedTransport` `http.RoundTripper`, public PKCE + confidential server clients, CI in `.github/workflows/go.yml`).
  - **Rust SDK** (`rust/`, crate `ace-id` / `ace_id`, Rust 1.75+, async Tokio + `rustls`, public PKCE + confidential server clients, CI in `.github/workflows/rust.yml`).

### Security

- **SSRF & metadata protection across TS, Python, Go, and Rust**: blocks RFC 1918 private networks, CGNAT (`100.64.0.0/10`), link-local and cloud metadata hosts (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`, `metadata.internal`, `instance-data`), IPv6 ULA (`fc00::/7`), unspecified/multicast ranges, IPv4-mapped IPv6 bypasses (`::ffff:...`), URL credentials/fragments, ASCII control characters, and non-loopback HTTPS issuers pivoting to loopback endpoints across discovery, authorization, token, UserInfo, revocation, logout, and JWKS URIs.
- **Secret-safe error & log sanitization**: `AIDError` constructors and structured redaction scrub standalone & embedded JWTs, `Bearer`/`Basic` credentials, sensitive keys, `URL` objects, and query/fragment secrets across all 4 SDKs.
- **Hardened JWT verification**: enforces strict asymmetric algorithm allowlists even on direct `verifyIdToken()` calls, rejects forbidden JWS headers (`jwk`, `jku`, `x5u`, `x5c`, `crit`), and rejects non-finite (`NaN`/`Infinity`) numeric date claims (`exp`, `nbf`, `iat`, `auth_time`).
- **Tenant & client storage isolation**: persisted sessions are stamped with `(issuer, clientId)` so misconfigured or multi-tenant clients ignore foreign sessions without destroying them (backwards-compatible with v0.2.5 sessions).
- **Security & reliability regression suites**: dedicated adversarial, concurrency, SSRF, fuzzing, and lifecycle suites in `test/security-and-reliability.test.ts` and `python/tests/test_security_and_reliability.py`.

### Improved

- `DiscoveryCache` honors HTTP `Cache-Control` (`no-store`/`no-cache`/`max-age` clamping) and enforces bounded capacity (`maxEntries: 64`); JWKS caches bound capacity (`16` entries) with rotation cooldowns.
- Bounded HTTP retries apply 50%–100% jitter, honor HTTP-date and delta-seconds `Retry-After`, exclude `501`/`505`, and never retry single-use authorization-code or refresh-token exchanges.
- In-memory session snapshot caching reduces redundant browser storage reads and JSON parses while staying fresh across external writes and cross-tab updates.
- Concurrent `fetchUserProfile()` calls are deduplicated via `SingleFlight`, preventing duplicate UserInfo network requests across simultaneous consumers.
- `getAuthState()` preserves `'refresh-failed'` status while the underlying stored session remains unchanged instead of immediately resetting to `'expired'`/`'expiring'`.
- `TabSyncManager` isolates browser-only globals (`window`, `BroadcastChannel`) and recovers gracefully from throwing or unavailable browser storage/channel APIs.

## [0.2.5] - 2026-11-29

### Added

- A framework-agnostic browser sign-in sheet at `ace-id/ui`, with provider buttons, branding and theme options, loading/success/cancellation/error states, keyboard focus management, and mobile redirect defaults.
- A runnable extension of the existing `examples/popup` demo covering popup and full-page redirect sign-in, callback recovery, session restoration, and sign-out.
- Conditional ESM and CommonJS declaration targets for every public package subpath.

### Improved

- Popup sign-in opens synchronously from a user gesture, validates callback origin/path/state and optional OIDC `iss`, and exchanges the authorization code only in the opener after a source- and origin-checked handshake.
- Popup closure, opener loss, provider cancellation, refresh/navigation, timeout, and late callback races now have explicit cleanup and recovery behavior.
- Package checks cover standalone ESM/CommonJS entry points, SSR imports, NodeNext declarations, installed-tarball behavior, and tree-shaking.
- The Vitest test runner was updated to 4.1.12, and the declared Node.js runtime floor is now 20+ for the global Web Crypto API. The release workflow verifies the packed npm artifact rather than relying only on repository imports and a dry run.

### Fixed

- The HTTP timeout now covers reading the response body, not just the headers.
- React `useAuth().refresh()` refreshes tokens instead of re-reading local state. It now returns a `Promise<void>`.
- The server discovery cache expires after one hour; added `invalidateDiscovery()`.
- The server `refresh` handler no longer clears the session on transient errors; only a `401` does.
- Signing-algorithm validation uses the same strict pattern as the JWT verifier (`RS256`, `PS512`, `ES384`, `EdDSA`).
- Swift issuer comparison ignores a trailing slash.
- IPv6 loopback (`http://[::1]`) is accepted in discovery validation.

### Security

- Updated the development bundler dependency to esbuild 0.28.2 across tsup, Vite, and the tarball checker, clearing the low-severity Windows development-server advisory.
- Reject duplicate OAuth response parameters and callback-supplied `redirect_uri` values; unknown query parameters are not treated as token/session inputs.
- Do not relay tokens between the popup and opener. A popup with a missing/severed opener reports recovery guidance and does not exchange its callback code.
- Cancellation, timeout, sign-out, and superseding-flow checks prevent late token responses from creating a session or clearing newer transaction state.
