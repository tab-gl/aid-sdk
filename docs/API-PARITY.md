# Ace ID SDK API-Surface & Conformance Parity Report

> **Auto-generated** by `node scripts/generate-api-parity-report.mjs` from actual source exports and `conformance/oidc-vectors.json`.
> Do not edit manually — run `npm run check:parity` in CI to verify zero drift.

## 1. Exported Surface Summary (Source-Verified)

| SDK | Entry Point(s) Audited | Public Exports | Client Methods | Server Client Methods | Shared Conformance Runner |
| --- | --- | ---: | ---: | ---: | --- |
| **TypeScript / JS** | `src/index.ts`, `src/react/index.ts`, `src/server/index.ts`, `src/testing/oidc-mock.ts`, `src/diagnostics.ts` | 217 | 46 | 10 | `test/conformance.test.ts` |
| **Python** | `python/src/ace_id/__init__.py`, `python/src/ace_id/client.py` | 117 | 33 | 11 | `python/tests/test_conformance.py` |
| **Go** | `go/*.go` (excluding `*_test.go`) | 159 | 25 | 7 | `go/conformance_test.go` |
| **Rust** | `rust/src/lib.rs`, `rust/src/client.rs` | 80 | 26 | 9 | `rust/tests/conformance.rs` |
| **Dart** | `dart/lib/ace_id.dart` and the libraries it exports | 106 | 33 | 7 | `dart/test/conformance_test.dart` |
| **PHP** | `php/src/` (PSR-4 classes, excluding `Internal`) | 62 | 31 | 7 | `php/tests/ConformanceTest.php` |
| **Zig** | `zig/src/*.zig` (module `ace_id`) | 255 | 22 | 8 | `zig/tests/conformance.zig` |
| **C** | `c/include/ace_id.h` | 155 | 28 | 9 | `c/tests/sdk_test.c` |
| **Blood** | `blood/src/*.blood` (package `ace_id`) | 232 | 16 | 7 | `blood/src/conformance_tests.blood` |
| **Ruby** | `ruby/lib/ace_id.rb` and `ruby/lib/ace_id/` | 194 | 43 | 5 | `ruby/test/protocol_test.rb` |
| **KMP** | `kmp/shared/src/commonMain/` and `kmp/jvm/src/jvmMain/` | 115 | 28 | 8 | `kmp/jvm/src/jvmTest/kotlin/cc/acebase/aceid/ProtocolTest.kt` |
| **JVM** | `jvm/src/main/java/` | 130 | 37 | 12 | `jvm/src/test/java/cc/acebase/aceid/ProtocolTest.java` |

_Note on mobile SDKs:_ Android/Kotlin and Java (`android/`) and iOS/Swift (`Sources/AceID/`) are released on coordinated version `0.2.9` with native browser-session OIDC flows and dedicated CI workflows (`.github/workflows/android.yml`, `.github/workflows/ios.yml`), and are intentionally tracked separately from the server/web shared-vector suite above. The Flutter package (`flutter/`) contains no protocol code: it calls the Dart SDK, so the Dart row covers it, and its own tests (`.github/workflows/flutter.yml`) cover the browser session, links and secure storage.

### New SDK source surface and runner coverage

| SDK | Source symbols | Client methods | Server methods | Shared-vector runner | CI |
| --- | ---: | ---: | ---: | --- | --- |
| Ruby | 194 | 43 | 5 | `ruby/test/protocol_test.rb` | `.github/workflows/ruby.yml` |
| KMP (JVM target) | 115 | 28 | 8 | `kmp/jvm/src/jvmTest/kotlin/cc/acebase/aceid/ProtocolTest.kt` | `.github/workflows/kmp.yml` |
| JVM | 130 | 37 | 12 | `jvm/src/test/java/cc/acebase/aceid/ProtocolTest.java` | `.github/workflows/jvm.yml` |

These rows verify source surface and shared-vector execution only. They do **not** claim full baseline or roadmap parity: capabilities absent from a new SDK remain release-blocking gaps in `docs/ROADMAP.md`.

## 2. Shared OIDC Conformance Vector Coverage (`conformance/oidc-vectors.json`)

Every SDK in the original nine-SDK matrix executes the exact same **154 protocol and security test vectors** from `conformance/oidc-vectors.json` (version `0.2.9`). The new SDK rows above run their shared roadmap harnesses; full 154-vector coverage remains a release gate for those SDKs:

| Conformance Category | Vector Count | What It Proves |
| --- | ---: | --- |
| PKCE S256 | 2 | RFC 7636 Appendix B SHA-256 base64url challenge parity |
| Issuer Normalization & SSRF | 40 | HTTPS enforcement, loopback dev exemption, RFC 1918 / CGNAT / link-local / cloud metadata / IPv4-mapped IPv6 / NAT64 / obfuscated IPv4 / trailing-dot / Unicode-dot / zone-ID / control-char rejection |
| ID Token Signing Algorithms | 5 | Asymmetric-only intersection; unconditional `none` and `HS*` rejection |
| `returnTo` Open-Redirect Protection | 10 | Relative path & allowlisted-origin resolution; blocks cross-origin, `//`, `javascript:`, `data:`, credentials, HTTP downgrade, CRLF |
| Callback URL & Parameter Pollution | 12 | Strict origin/path match; blocks duplicate `code`/`state`/`error`/`iss`, injected `redirect_uri`, credentials, control chars |
| ID Token Claim Enforcement | 20 | `sub`, `exp`, `iat`, `nbf`, `aud`, multi-aud `azp`, `nonce`, `max_age` / `auth_time`, non-numeric/boolean/null type rejections |
| Retryable HTTP Status Matrix | 14 | Retries `408/425/429/500/502/503/504`; never retries `4xx` or `501/505` |
| Canonical Error Categories | 9 | Exact 1:1 mapping of all 9 error codes to the 9 canonical categories + secret-safe error messages |
| Secret-Safe Redaction | 1 | Sensitive keys, standalone & embedded JWTs, Bearer headers, and URL query/fragment scrubbing |
| Session Refresh Policy | 5 | Known-expiry leeway + unknown-expiry refresh interval gating |
| `Retry-After` Differential Parsing | 11 | Identical delta-seconds & RFC 7231 IMF-fixdate parsing; rejects negative, NaN, Infinity, whitespace, malformed |
| Device Authorization Grant (RFC 8628) | 15 | Device response parse, grouped user code, pending → slow_down → approved polling, denied/expired terminal errors, ID-token audience check, DPoP proof shape |
| DNS-Rebinding / Resolved-IP SSRF | 10 | Rejects resolved metadata, RFC 1918, loopback-on-non-loopback, IPv4-mapped IPv6, NAT64, link-local, and dual-record private IPs |

## 3. Verified Capability Matrix (Symbol-Backed)

| Capability | TypeScript / JS | Python | Go | Rust | Dart | PHP | Zig | C | Blood |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **PKCE (S256)** | Verified (`createCodeVerifier`, `createCodeChallenge`) | Verified (`create_code_verifier`, `create_code_challenge`) | Verified (`CreateCodeVerifier`, `CreateCodeChallenge`) | Verified (`create_code_verifier`, `create_code_challenge`) | Verified (`createCodeVerifier`, `createCodeChallenge`) | Verified (`Pkce.createCodeVerifier`, `Pkce.createCodeChallenge`) | Verified (`createCodeVerifier`, `pkceChallenge`) | Verified (`aid_create_code_verifier`, `aid_create_code_challenge`) | Verified (`create_code_verifier`, `pkce_challenge`) |
| **OIDC Discovery + SSRF + Bounded Cache** | Verified (`DiscoveryCache`, `clearDiscoveryCache`, `AID.clearDiscoveryCache`) | Verified (`fetch_discovery`, `DiscoveryCache`, `AID.clear_discovery_cache`) | Verified (`FetchDiscovery`, `DiscoveryCache`, `Client.ClearDiscoveryCache`) | Verified (`fetch_discovery`, `DiscoveryCache`, `AidClient.clear_discovery_cache`) | Verified (`fetchDiscovery`, `DiscoveryCache`, `AidClient.clearDiscoveryCache`) | Verified (`Discovery.fetchDiscovery`, `DiscoveryCache`, `AidClient.clearDiscoveryCache`) | Verified (`fetchDiscovery`, `DiscoveryCache`, `Client.invalidateDiscovery`) | Verified (`aid_fetch_discovery`, `aid_client_clear_discovery_cache`) | Verified (`fetch_discovery`, `discovery_ttl_from_headers`, `Client.discovery`) |
| **Asymmetric JWT / JWKS Verification** | Verified (`clearJwksCache`, `jwksCacheSize`, `AID.getVerifiedIdTokenClaims`) | Verified (`verify_id_token`, `resolve_signing_algorithms`, `JwksCache`, `AID.get_verified_id_token_claims`) | Verified (`VerifyIDToken`, `ResolveSigningAlgorithms`, `JWKSCache`, `Client.GetVerifiedIDTokenClaims`) | Verified (`verify_id_token`, `resolve_signing_algorithms`, `JwksCache`, `AidClient.get_verified_id_token_claims`) | Verified (`verifyIdToken`, `resolveSigningAlgorithms`, `JwksCache`, `AidClient.getVerifiedIdTokenClaims`) | Verified (`IdToken.verifyIdToken`, `IdToken.resolveSigningAlgorithms`, `JwksCache`, `AidClient.getVerifiedIdTokenClaims`) | Verified (`verifyIdToken`, `resolveSigningAlgorithms`, `JwksCache`) | Verified (`aid_verify_id_token`, `aid_resolve_signing_algorithms`) | Verified (`verify_id_token_with_jwks`, `resolve_signing_algorithms`, `ServerClient.verify_id_token`) |
| **Callback & Open-Redirect Hardening** | Verified (`AID.handleCallback`, `AID.signIn`) | Verified (`assert_callback_url`, `normalize_return_to`, `validate_post_logout_redirect`, `AID.handle_callback`) | Verified (`AssertCallbackURL`, `NormalizeReturnTo`, `ValidatePostLogoutRedirect`, `Client.HandleCallback`) | Verified (`assert_callback_url`, `normalize_return_to`, `validate_post_logout_redirect`, `AidClient.handle_callback`) | Verified (`assertCallbackUrl`, `normalizeReturnTo`, `validatePostLogoutRedirect`, `AidClient.handleCallback`) | Verified (`Redirect.assertCallbackUrl`, `Redirect.normalizeReturnTo`, `Redirect.validatePostLogoutRedirect`, `AidClient.handleCallback`) | Verified (`assertCallbackUrl`, `normalizeReturnTo`, `validatePostLogoutRedirect`, `Client.handleCallback`) | Verified (`aid_assert_callback_url`, `aid_normalize_return_to`, `aid_validate_post_logout_redirect`, `aid_client_handle_callback`) | Verified (`parse_callback`, `normalize_return_to`, `Client.handle_callback`) |
| **Single-Flight Refresh & Rotation Safety** | Verified (`AID.refresh`, `AID.getValidAccessToken`, `AID.recoverSession`) | Verified (`AID.refresh`, `AID.get_valid_access_token`, `AID.recover_session`) | Verified (`Client.Refresh`, `Client.GetValidAccessToken`, `Client.RecoverSession`) | Verified (`AidClient.refresh`, `AidClient.get_valid_access_token`, `AidClient.recover_session`) | Verified (`AidClient.refresh`, `AidClient.getValidAccessToken`, `AidClient.recoverSession`) | Verified (`AidClient.refresh`, `AidClient.getValidAccessToken`, `AidClient.recoverSession`) | Verified (`Client.refreshSession`, `Client.getValidAccessToken`, `Client.recoverSession`) | Verified (`aid_client_refresh`, `aid_client_get_valid_access_token`, `aid_client_recover_session`) | Verified (`Client.refresh_session`, `Client.get_valid_access_token`, `Client.recover_session`) |
| **Session State & Health Introspection** | Verified (`deriveSessionState`, `deriveSessionHealth`, `introspectSessionData`, `AID.introspectSession`) | Verified (`derive_session_state`, `derive_session_health`, `introspect_session`, `AID.introspect_session`) | Verified (`DeriveSessionState`, `DeriveSessionHealth`, `IntrospectSession`, `Client.IntrospectSession`) | Verified (`derive_session_state`, `derive_session_health`, `introspect_session`, `AidClient.introspect_session`) | Verified (`deriveSessionState`, `deriveSessionHealth`, `introspectSession`, `AidClient.introspectSession`) | Verified (`Session.deriveSessionState`, `Session.deriveSessionHealth`, `Session.introspectSession`, `AidClient.introspectSession`) | Verified (`deriveSessionState`, `introspectSession`, `Client.introspectSession`) | Verified (`aid_derive_session_state`, `aid_derive_session_health`, `aid_introspect_session`, `aid_client_introspect_session`) | Verified (`derive_session_state`, `introspect_session`, `SessionInfo`) |
| **Authorized HTTP Transport / Fetch** | Verified (`createAuthorizedFetch`, `AID.createAuthorizedFetch`) | Verified (`AID.authorized_request`) | Verified (`Client.AuthorizedTransport`) | Verified (`AidClient.authorized_request`) | Verified (`AidClient.authorizedRequest`) | Verified (`AidClient.authorizedRequest`) | Verified (`Client.authorizedRequest`) | Verified (`aid_client_authorized_request`) | Verified (`Client.authorized_request`) |
| **Confidential Server Client + AES-GCM Sealing** | Verified (`AIDServer`, `sealPayload`, `openPayload`, `createAuthHandlers`) | Verified (`AIDServer`, `seal_payload`, `open_payload`) | Verified (`ServerClient`, `SealPayload`, `OpenPayload`) | Verified (`AidServerClient`, `seal_payload`, `open_payload`) | Verified (`AidServerClient`, `sealPayload`, `openPayload`) | Verified (`AidServerClient`, `Session.sealPayload`, `Session.openPayload`) | Verified (`ServerClient`, `sealPayload`, `openPayload`) | Verified (`AidServerClient`, `aid_seal_payload`, `aid_open_payload`) | Verified (`ServerClient`, `seal_payload`, `open_payload`) |
| **Storage Adapters & Tenant Isolation** | Verified (`MemoryStorage`, `SessionStorage`, `LocalStorage`, `PrefixedStorage`, `FallbackStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) | Verified (`MemoryStorage`, `FileStorage`, `PrefixedStorage`) | Verified (`AidMemoryStorage`, `AidFileStorage`, `AidPrefixedStorage`) | Verified (`MemoryStorage`, `PrefixedStorage`, `FileStorage`) |
| **Canonical 9-Category Error Spec** | Verified (`AIDError`, `aidErrorCode`, `aidErrorCategory`, `aidErrorRecovery`, `isRetryableError`) | Verified (`AIDError`, `aid_error_code`, `aid_error_category`, `aid_error_recovery`, `is_retryable_error`) | Verified (`Error`, `ErrorCodeOf`, `ErrorCategoryOf`, `ErrorRecoveryOf`, `IsRetryableError`) | Verified (`AidError`, `AidErrorCode`, `AidErrorCategory`) | Verified (`AidError`, `AidErrorCode`, `AidErrorCategory`, `aidErrorRecovery`, `isRetryableError`) | Verified (`AidError`, `AidErrorCode`, `AidErrorCategory`, `AidError.recovery`, `AidError.isRetryable`) | Verified (`AidError`, `Code`, `recoveryHint`) | Verified (`AidError`, `aid_error_code_string`, `aid_error_category`, `aid_error_recovery`) | Verified (`AidError`, `Code`, `code_from_name`, `recovery_hint`) |
| **Secret-Safe Logging & Redaction** | Verified (`createLogger`, `redact`, `redactUrl`) | Verified (`create_logger`, `redact`, `redact_url`) | Verified (`Redact`, `RedactURL`, `Logger`) | Verified (`redact_json`, `redact_url`, `AidLogger`) | Verified (`redact`, `redactUrl`, `AidLogger`) | Verified (`Redactor.redact`, `Redactor.redactUrl`, `AidLogger`) | Verified (`sanitizeMessage`, `redactUrl`, `redactJson`) | Verified (`aid_redact_json`, `aid_redact_url`) | Verified (`sanitize_message`) |
| **Configuration Diagnostics** | Verified (`validateAIDConfig`, `diagnoseAID`, `AID.validateConfiguration`) | Verified (`validate_aid_config`, `AID.validate_configuration`) | Verified (`ValidateConfig`, `Client.ValidateConfiguration`) | Verified (`validate_aid_config`, `AidClient.validate_configuration`) | Verified (`validateAidConfig`, `AidClient.validateConfiguration`) | Verified (`Oidc.validateConfig`, `AidClient.validateConfiguration`) | Verified (`Client.validateConfiguration`, `ConfigReport`) | Verified (`aid_validate_config`, `aid_client_validate_configuration`) | Verified (`check_config`, `ConfigReport`) |
| **Testing Fixtures** | Verified (`createMockOIDCIssuer`, `createMockSession`, `createMockStorage`, `createMockAuthState`) | Verified (`create_mock_session`, `create_mock_storage`) | Verified (`NewMockSession`, `NewMockStorage`) | Verified (`create_mock_session`, `create_mock_storage`) | Verified (`createMockSession`, `createMockStorage`) | Verified (`Testing.createMockSession`, `Testing.createMockStorage`) | Verified (`createMockSession`, `createMockStorage`) | Verified (`TestEnv`, `Stub`) | Verified (`mock_session`, `mock_storage`) |
| **Retryable HTTP Policy + Jitter** | Verified (`isRetryableStatus`, `DEFAULT_RETRY_POLICY`) | Verified (`is_retryable_status`, `RetryPolicy`) | Verified (`IsRetryableStatus`, `RetryPolicy`) | Verified (`is_retryable_status`, `RetryPolicy`) | Verified (`isRetryableStatus`, `RetryPolicy`) | Verified (`Http.isRetryableStatus`, `RetryPolicy`) | Verified (`isRetryableStatus`, `parseRetryAfterMs`) | Verified (`aid_is_retryable_status`, `aid_parse_retry_after_ms`) | Verified (`is_retryable_status`, `parse_retry_after_ms`) |

## 4. Platform-Specific Capabilities (By Design)

| Capability | Applies To | Notes |
| --- | --- | --- |
| Browser Popup Auth (`signInWithPopup`) | TypeScript / JS | Browser `window.open` + origin-pinned `postMessage` handshake |
| Cross-Tab Sync (`BroadcastChannel` + `storage` + Web Locks) | TypeScript / JS | Browser multi-tab refresh coordination & logout propagation |
| Browser Sleep/Wake & Online Reconciliation | TypeScript / JS | `visibilitychange`, `window.focus`, `window.online` lifecycle hooks |
| React Adapter (`ace-id/react`) & Prebuilt UI (`ace-id/ui`) | TypeScript / JS | Framework hooks (`useAuth`, `useAccessToken`, `useUser`) and auth sheet |
| Browser Multi-Provider Registry (`AIDMultiProvider`) | TypeScript / JS | Isolated storage namespaces per provider in multi-tenant SPAs |
| Web Fetch Handlers (`createAuthHandlers`, `getServerSession`) | TypeScript / JS | Next.js / Astro / Cloudflare / Node HTTP request/response handlers |
| Browser Session Sign-In (`AceIdFlutter`, `SystemBrowser`) | Flutter | `ASWebAuthenticationSession` and Custom Tabs exist only in applications; the Dart core takes a callback URL instead, and the shared vectors do not cover it |
| Keychain / Keystore Session Storage (`SecureStorage`) | Flutter | Uses platform channels, which plain Dart does not have |
| Callback and `CompletableFuture` API (`AceID.Builder`, `AidSessionCallback`) | Android (Java) | Java cannot call Kotlin coroutines conveniently; both forms run the same Kotlin client |
| Cross-Process Refresh Lock (`LockingStorageInterface`) | PHP | PHP requests run in separate processes, so sharing one refresh needs a lock in the storage |
