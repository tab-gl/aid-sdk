# Ace ID SDK Roadmap — Protocol Hardening & Platform Expansion

> **Status (2027-01-02, v0.2.9):** the prioritized backlog in §1 and the Ruby, KMP and JVM SDKs in §3 shipped in v0.2.9 (PR #28). The remaining open items are the React Native wrapper, Dart web transport, OS keychain adapters for the Rust and Go SDKs, and full 154-vector coverage for the new SDKs.
>
> **Baseline:** `v0.2.9` — 12 SDK implementations (TypeScript/JS, Python, Go, Rust, Dart, Flutter, PHP, Android, iOS/Swift, C, Zig, Blood), **154 shared OIDC conformance vectors** across 13 categories in `conformance/oidc-vectors.json`, **14 verified capability rows** in `docs/API-PARITY.md`, **39 version carriers** enforced by `npm run check:versions`, and 17 GitHub Actions workflows.
>
> **Scope of this document:** the prioritized protocol/security backlog, plus three new first-class SDK additions — **Ruby**, **Kotlin Multiplatform (KMP)**, and **JVM (Java-first server)** — each shipping with the complete existing `v0.2.9` feature set *and* the roadmap features. This is a planning document; nothing here changes the `v0.2.9` API or compatibility contract.
>
> **Effort key:** `S` ≈ 1–2 days · `M` ≈ 3–6 days · `L` ≈ 1–3 weeks, per SDK family, including tests, docs, CI and parity updates. **Impact:** `High` = blocks provider compatibility, security, or new-platform adoption; `Medium` = parity, ergonomics, or release reliability.

---

## 1. Prioritized backlog (proposed items)

The 25 items below are preserved as proposed, ordered by impact and dependency. Baseline corrections and exact scope notes follow in [§2](#2-baseline-corrections--scope-notes).

| Impact | Item | Why it matters | Effort |
|---|---|---|---:|
| High | DPoP nonce round-trip: `DPoP-Nonce` → re-mint → retry once | sign-in fails against any provider that requires nonces; no nonce code in the tree | M |
| High | *new* Opt-in persisted DPoP key | `CHANGELOG.md:30` says the P-256 key is ephemeral and never persisted, so a DPoP-bound refresh token dies when the process restarts | M |
| High | *new* `response_mode=form_post` | nothing in `src/` mentions `response_mode`; a provider that only answers `form_post` cannot be used | M |
| High | PAR retry policy and DPoP binding on the PAR POST | 0.2.8 never retries PAR, so one 503 at that endpoint ends sign-in | S |
| High | `at_hash` / `c_hash` verification in `verifyIdToken` | token-substitution defence, one function and one vector | S |
| High | `exportSession()` beside `importSession()` | import exists in TS, Dart, Go, Swift; export exists nowhere, so the round trip is impossible | S |
| High | Pin the socket to the resolved IP checked at `src/core/discovery.ts:201` | closes the check-then-connect window | M |
| High | PAR conformance vectors | 0.2.8's biggest addition has no shared vector category | M |
| High | Mock OIDC issuer for the eight non-TS SDKs | the others hand-roll providers; unblocks everything else | M |
| High | *new* `private_key_jwt` client assertion for the server clients | `clientSecret` is the only credential in `src/core/types.ts:99`; there is no client-assertion path | M |
| High | Async Python client (httpx/aiohttp) | `python/src/ace_id` has zero `async def` | L |
| High | React Native / Expo wrapper over the Android and iOS SDKs | no RN package exists | L |
| Medium | Token introspection, RFC 7662, on server clients | `introspectSession` is local, not the provider endpoint | M |
| Medium | Back-channel logout, OIDC Back-Channel Logout 1.0 | no `backchannel` code; the redirect half already ships | M |
| Medium | `acr_values` and OIDC `claims` in the authorize URL | neither parameter is built | S |
| Medium | `prompt=none` silent re-auth helper | no `prompt` handling | S |
| Medium | Dart web transport (`package:web`) | `dart/README.md:11` says web is unsupported | M |
| Medium | Pluggable HTTP transport in every SDK | blocks proxies, custom agents and hermetic tests | M |
| Medium | OS keychain adapter (`keyring`) for the Rust, Go and Python CLIs | `FileStorage` writes tokens to disk in clear | M |
| Medium | *new* FileStorage encryption at rest | the same gap one level up: the key from the keychain should seal the file, not just sit beside it | M |
| Medium | *new* Session event-bus parity | `AuthEventBus` is TS-only (`src/core/events.ts:51`); Rust, Dart and C have event names, Python, Go, PHP, Zig and Blood have none | M |
| Medium | *new* Cancellation parity | `AbortSignal` is threaded through `src/core/*.ts`; no equivalent signal or context in the other SDKs | M |
| Medium | Property/fuzz tests for `handleCallback` and `normalizeReturnTo` | the security-critical path is table-tested only | M |
| Medium | Docs CI check: README install constraint resolves on pub.dev / Packagist | would have caught the `^0.2.9` vs 0.2.8 drift fixed by hand in #24 | S |
| Medium | `npm run release:prepare <version>` for the 39 version carriers | a cut is 39 hand edits; one miss fails CI | S |

### New platform-addition rows

| Impact | Item | Why it matters | Effort |
|---|---|---|---:|
| High | **Ruby SDK** (`ruby/`, gem `ace-id`): full `v0.2.9` feature set + all roadmap features | Ruby/Rails has no Ace ID SDK; 15th language, largest server-side gap | L |
| High | **Kotlin Multiplatform SDK** (`kmp/`, `cc.ace-base:ace-id-kmp`): shared core + `commonMain` API across JVM, Android, Apple, JS/Wasm with platform adapters | one protocol implementation for mobile/desktop instead of N hand-rolled ports; unblocks Compose Multiplatform and Ktor apps | L |
| High | **JVM SDK** (`jvm/`, `cc.ace-base:ace-id-jvm`): pure Java 17+ server SDK with a Java-first API | Spring/Quarkus/Jakarta server consumers cannot use the Android AAR; distinct from KMP's multiplatform API | L |
| High | Shared conformance vectors for PAR, `form_post`, DPoP nonce, `private_key_jwt`, `at_hash`/`c_hash`, `exportSession`, back-channel logout, introspection | the new SDKs and the existing 12 must be held to one differential spec, not per-language ad-hoc tests | M |
| High | Expand `scripts/generate-api-parity-report.mjs`, `scripts/check-versions.mjs`, `docs/API-PARITY.md`, `SUPPORT.md`, `RELEASE-CHECKLIST.md` to 15 SDKs | unverified parity and unguarded version carriers are how releases drift | M |
| Medium | CI workflows + publishing for Ruby (RubyGems), KMP (Maven Central), JVM (Maven Central) + docs/examples for all three | shipping discipline equal to the existing 12 SDKs | M |

---

## 2. Baseline corrections & scope notes

Grounding the proposed items in the current tree avoids re-building what already exists and sharpens acceptance criteria:

- **`acr_values` and `prompt`:** `AIDAuthorizationOptions` (`src/core/types.ts:87-92`) already declares `prompt`, `acrValues`, `uiLocales`, and `maxAge`, and `src/browser/client.ts:2819-2833` serializes `prompt` and `acr_values` into the authorize URL. The real gaps are: (1) the OIDC **`claims`** parameter (per-claim essentiality / `id_token` vs `userinfo` placement) is not built anywhere, (2) cross-SDK parity for `acr_values`/`claims`, and (3) a dedicated `prompt=none` silent re-auth helper that maps `login_required` / `interaction_required` to a typed error instead of surfacing a generic callback error.
- **`at_hash` / `c_hash`:** declared in `AIDIdTokenClaims` (`src/core/claims.ts:20-21`) and reserved-claim sets across 9 SDKs, but **not verified** in `verifyIdToken`. Implementation must hash the access/code token with the ID token's `alg` (left-most half of SHA-256/384/512, base64url), require `at_hash` when an access token is returned in the same response and `c_hash` when a code is present, and reject wrong-length or mismatched values.
- **PAR retry:** `CHANGELOG.md` records "PAR posts are never retried" as an intentional 0.2.8 rule (to avoid duplicate `request_uri` side effects). The retry policy must preserve that safety property: retry only on `503`/`429` with `Retry-After` and jitter, with the *same* client-generated `request_uri`-equivalent request body, and never after a `2xx` or after the authorization code has been issued. DPoP proofs on the PAR POST must use `htm=POST`, `htu=<par_endpoint>`, and `ath` is not applicable (no access token yet).
- **DPoP nonce:** RFC 9449 §8 — on `use_dpop_nonce` / `invalid_dpop_proof` with a `DPoP-Nonce` header, cache the nonce per issuer, re-mint a proof carrying `nonce`, and retry the request **once**. Nonce caching must be shared by token, PAR, device, refresh, and UserInfo requests, and cleared on issuer rotation or `invalid_dpop_proof` loops.
- **Persisted DPoP key:** opt-in (`persistDpopKey: true`, default `false` to keep 0.2.9's "never persisted" guarantee). Store the P-256 private key in the platform secure store (Keychain/Keystore/DPAPI/secret-service) or sealed with the same key as `FileStorage` encryption; never in plaintext logs or clear storage; rebind `jkt` if the key is rotated.
- **Version carriers:** `scripts/check-versions.mjs` currently enforces **39 carriers** and fails on stale earlier release numbers in tracked files. Adding Ruby, KMP and JVM adds ~9–12 new carriers (gemspec, `ruby/lib/ace_id/version.rb`, `kmp/gradle.properties`, `jvm/gradle.properties`, READMEs, changelogs, CI defaults, `SUPPORT.md`), so `release:prepare` should be landed **before** the new SDKs to avoid multiplying hand edits.

---

## 3. New platform additions: Ruby, KMP, JVM

### 3.1 Overview

| | **Ruby** | **Kotlin Multiplatform** | **JVM (Java-first)** |
|---|---|---|---|
| Path / package | `ruby/` · gem `ace-id`, module `AceID` | `kmp/` · `cc.ace-base:ace-id-kmp` | `jvm/` · `cc.ace-base:ace-id-jvm` |
| Minimum runtime | Ruby 3.2+, OpenSSL 3 | Kotlin 2.0+ / Gradle 8.x; JVM 17, Android API 23+, iOS 15+, JS/Wasm | Java 17+ (JDK 17, 21, 25) |
| Dependencies | `openssl` + `net/http` (stdlib); optional `keyring` gem for keychain | `kotlinx-coroutines-core`, `kotlinx-serialization-json`, `kotlinx-io`, platform `expect/actual` crypto & secure storage | Zero required third-party runtime deps (`java.net.http`, `java.security`); optional keychain adapter |
| Public API style | `AceID::Client`, `AceID::ServerClient`, keyword options, `AceID::Errors::*` | `AceIDClient` / `AceIDServerClient`, `suspend` functions, sealed `AceIDError`, `AceIDConfig` builder | `AceIdClient.newBuilder()...build()`, `AceIdServerClient`, checked `AceIdException`, Java records/interfaces |
| Conformance runner | `ruby/spec/conformance_spec.rb` (RSpec, 154+ shared vectors) | `kmp/shared/src/commonTest/kotlin/...` (`kotlin-test`, run on JVM + iOS simulator + JS) | `jvm/src/test/java/...` (JUnit 5, 154+ shared vectors) |
| CI workflow | `.github/workflows/ruby.yml` (Ruby 3.2, 3.3, 3.4 + RuboCop) | `.github/workflows/kmp.yml` (JDK 17, Xcode macOS job, Node for JS target) | `.github/workflows/jvm.yml` (JDK 17, 21, 25) |
| Publish | RubyGems `ace-id` | Maven Central (`cc.ace-base:ace-id-kmp`) | Maven Central (`cc.ace-base:ace-id-jvm`) |
| Example | `examples/ruby-cli/` | `examples/kmp-compose/` | `examples/jvm-spring/` |

**Relationship between the three and the existing Android SDK:** `kmp/` owns the shared Kotlin protocol core (`commonMain`) and platform `expect/actual` adapters (HTTP, secure storage, browser session, DPoP key persistence, cancellation). `androidMain` exposes an Android-targeted facade; the existing `android/` SDK is **unchanged in the 0.x line**, and a future minor can delegate `android/` to `kmp/androidMain` once parity and a migration guide are in place. `jvm/` is a separate Java-17-first artifact with a pure Java API, implemented over `kmp/`'s `jvmMain` core so there is one protocol implementation but two idiomatic surfaces (Kotlin `suspend` vs Java builder/futures). `ruby/` is standalone, consuming the same `conformance/oidc-vectors.json` and `docs/ERROR-SPECIFICATION.md` contracts as all other SDKs.

### 3.2 Baseline feature contract — "existing features" (day-one requirement for Ruby, KMP, JVM)

Each new SDK **must** ship all of the following `v0.2.9` capabilities before it is announced, verified by executing the shared conformance suite and by symbol-backed entries in `docs/API-PARITY.md`:

1. **PKCE (S256)** — `create_code_verifier` / `create_code_challenge` (or idiomatic equivalent), RFC 7636 Appendix B vectors.
2. **OIDC discovery + SSRF + DNS-rebinding + bounded cache** — HTTPS enforcement, loopback dev exemption, RFC 1918/CGNAT/link-local/cloud-metadata/IPv4-mapped IPv6/NAT64/obfuscated-IPv4/control-char rejection, resolved-IP validation, `Cache-Control`-aware bounded cache.
3. **Asymmetric JWT / JWKS verification** — `RS*`, `PS*`, `ES*`, `EdDSA` intersection with discovery, unconditional `none` and `HS*` rejection, forbidden JWS headers (`jwk`, `jku`, `x5u`, `x5c`, `crit`), finite numeric dates, bounded JWKS cache with rotation cooldown.
4. **ID token claim enforcement** — `iss`, `aud`/`azp`, `exp`, `nbf`, `iat`, `nonce`, `max_age`/`auth_time`, strict types, clock skew.
5. **Callback & open-redirect hardening** — strict origin/path match, duplicate-parameter rejection, injected `redirect_uri` rejection, `normalizeReturnTo` allowlist, `validatePostLogoutRedirect`.
6. **Canonical 9-category error spec + secret-safe logging/redaction** — exact code→category mapping, JWT/Bearer/URL-query scrubbing, no secret in errors or logs.
7. **Retryable HTTP policy + jitter + `Retry-After`** — status matrix, 50–100% jitter, IMF-fixdate and delta-seconds parsing, never retry code/refresh exchanges.
8. **Single-flight refresh & rotation safety** — refresh lock, reuse detection, `getValidAccessToken`, `recoverSession`.
9. **Session state, health & expiry observability** — `deriveSessionState`, `deriveSessionHealth`, `introspectSession`, `refreshAheadSeconds`, proactive refresh without fabricated expiry.
10. **Authorized HTTP transport** — bearer/DPoP-aware request decorator.
11. **Confidential server client + AES-256-GCM sealing** — `ServerClient`, `sealPayload`/`openPayload`, cross-SDK-compatible sealed cookie format.
12. **Storage adapters & tenant isolation** — in-memory, file/encrypted, platform secure store, `(issuer, clientId)` stamping, `importSession`.
13. **Configuration diagnostics & testing fixtures** — `validateConfig`, `diagnose`, mock session/storage helpers.
14. **Device authorization grant (RFC 8628)** — request, grouped user code, Pending/SlowDown/ApprovedOnPhone state machine, cancel, terminal typed errors.
15. **Pushed authorization requests (RFC 9126)** — PAR POST with `client_id` alongside `request_uri`, fallback to legacy query URL.
16. **Opt-in DPoP (RFC 9449)** — ES256 proofs from P-256 key, no `kid`, 60s TTL, `Authorization: DPoP`.
17. **Sign-out revocation control + RP-initiated logout + UserInfo** — revoke-by-default with `revoke: false`, `fetchUserProfile`, end-session URL.
18. **Shared conformance suite** — all 154 vectors in `conformance/oidc-vectors.json`, plus every vector category added by this roadmap.

### 3.3 Ruby design sketch

```ruby
require "ace_id"

client = AceID::Client.new(
  issuer: "https://identity.example.com",
  client_id: "public-client",
  redirect_uri: "https://app.example.com/callback",
  dpop: true,                      # opt-in RFC 9449
  dpop_nonce: true,                # RFC 9449 §8 round-trip
  response_mode: :form_post,       # explicit opt-in
  storage: AceID::Storage::FileStorage.new("~/.ace-id", encrypt: true),
  event_bus: AceID::EventBus.new,
)

url = client.sign_in(accr_values: ["urn:mace:incommon:iap:silver"],
                     claims: { id_token: { auth_time: { essential: true } } })
session = client.handle_callback(request_uri: callback_url)
server = AceID::ServerClient.new(issuer: ..., client_id: ...,
                                 client_assertion: { private_key_jwt: ... })
```

- `ruby/lib/ace_id.rb` exports `Client`, `ServerClient`, `Config`, `Session`, `Tokens`, `User`, `PKCE`, `Discovery`, `DiscoveryCache`, `Jwt`, `JwksCache`, `Dpop`, `Device`, `Par`, `Redirect`, `SessionState`, `Errors`, `Logging`, `Storage`, `Http`, `EventBus`, `Diagnostics`, `Testing`, `VERSION`.
- HTTP via `Net::HTTP` behind an injectable `Http::Transport` (roadmap item 18) with TLS verification on; `OpenSSL::PKey` handles RSA/P-256/Ed25519 and AES-256-GCM sealing; keychain optional via `keyring` gem.
- Cancellation via a `Cancellation::Token` (roadmap item 22); async via Ruby fibers/Async gem is optional follow-up, not a day-one requirement.

### 3.4 KMP design sketch

```kotlin
val client = AceIDClient(
    AceIDConfig(
        issuer = "https://identity.example.com",
        clientId = "public-client",
        redirectUri = "https://app.example.com/callback",
        dpop = true,
        httpTransport = KtorTransport(engine), // pluggable transport
        secureStorage = PlatformSecureStorage(), // expect/actual
    )
)
val url = client.prepareAuthorization(accrValues = listOf("level2"))
val session = client.handleCallback(callbackUrl)
```

- `kmp/shared/src/commonMain/kotlin/cc/acebase/aceid/`: `AceIDClient`, `AceIDServerClient`, `AceIDConfig`, `AceIDError`, `Pkce`, `Discovery`, `JwtVerifier`, `Dpop`, `Par`, `DeviceFlow`, `Session`, `Storage`, `EventBus`, `Cancellation`.
- `expect/actual` surface: `PlatformHttp` (OkHttp/JVM+Android, `NSURLSession`/Apple, `fetch`/JS), `PlatformSecureStorage` (Keystore, Keychain, WebCrypto+IndexedDB), `PlatformRandom`, `PlatformClock`, `PlatformBrowserSession` (Custom Tabs / ASWebAuthenticationSession / `window.location`).
- `commonTest` loads `conformance/oidc-vectors.json` from resources and runs identically on `jvmTest`, `iosX64Test`/`iosSimulatorArm64Test`, and `jsNodeTest`; platform tests cover secure storage and browser session hand-off.
- Cancellation uses `kotlinx.coroutines` `CancellationToken`/`Job` (roadmap item 22); event bus uses `SharedFlow` (roadmap item 21).

### 3.5 JVM design sketch

```java
AceIdClient client = AceIdClient.newBuilder()
    .issuer("https://identity.example.com")
    .clientId("public-client")
    .redirectUri("https://app.example.com/callback")
    .dpop(true)
    .httpTransport(new ProxyTransport(proxy))   // pluggable transport
    .eventBus(eventBus)
    .build();

String authorizationUrl = client.signIn(AuthorizationOptions.builder()
    .acrValues(List.of("level2"))
    .claims("{\"id_token\":{\"auth_time\":{\"essential\":true}}}")
    .build());
AceIdSession session = client.handleCallback(callbackUrl);
```

- `jvm/src/main/java/cc/acebase/aceid/`: `AceIdClient`, `AceIdServerClient`, `AceIdConfig`, `AceIdSession`, `AceIdTokens`, `AceIdUser`, `Pkce`, `Discovery`, `JwtVerifier`, `DpopKeyPair`, `DpopProof`, `DeviceAuthorization`, `Par`, `Redirect`, `SessionState`, `Storage` (`MemoryStorage`, `FileStorage`, `KeychainStorage`), `HttpTransport`, `EventBus`, `Cancellation`, `AceIdException`, `Diagnostics`, `Testing`.
- `java.net.http.HttpClient` with a pinned `SSLParameters`/custom `SocketFactory` where supported for the resolved-IP check (roadmap item 7); `KeyStore`-backed persisted DPoP key on JDK 17+ (roadmap item 2); `java.security` for asymmetric verification, with EdDSA support on JDK 15+.
- `jvm/src/test/java/` runs all shared vectors via JUnit 5 `@ParameterizedTest`, plus integration coverage against the mock OIDC issuer (roadmap item 9).

### 3.6 Roadmap feature obligations for Ruby, KMP and JVM

All three new SDKs inherit the roadmap items as **day-one features** where they are protocol-level, and as **fast-follow** where they depend on a platform wrapper outside the SDK's scope. Legend: `D1` = ship with the SDK's first release · `F1` = next minor after the SDK's first release · `—` = owned by another platform.

| # | Roadmap item | Ruby | KMP | JVM |
|---:|---|:---:|:---:|:---:|
| 1 | DPoP nonce round-trip | D1 | D1 | D1 |
| 2 | Opt-in persisted DPoP key | D1 | D1 | D1 |
| 3 | `response_mode=form_post` | D1 | D1 | D1 |
| 4 | PAR retry policy + DPoP-bound PAR POST | D1 | D1 | D1 |
| 5 | `at_hash` / `c_hash` verification | D1 | D1 | D1 |
| 6 | `exportSession()` | D1 | D1 | D1 |
| 7 | Socket pinned to resolved IP | D1 | D1 | D1 |
| 8 | PAR conformance vectors | D1 | D1 | D1 |
| 9 | Mock OIDC issuer | D1 (harness) | D1 (harness) | D1 (harness) |
| 10 | `private_key_jwt` client assertion | D1 | D1 | D1 |
| 11 | Async Python client | — | — | — |
| 12 | React Native / Expo wrapper | — | — | — |
| 13 | RFC 7662 token introspection | D1 | D1 | D1 |
| 14 | OIDC Back-Channel Logout 1.0 | D1 | D1 | D1 |
| 15 | `acr_values` + OIDC `claims` | D1 | D1 | D1 |
| 16 | `prompt=none` silent re-auth helper | D1 | D1 | D1 |
| 17 | Dart web transport | — | — | — |
| 18 | Pluggable HTTP transport | D1 | D1 | D1 |
| 19 | OS keychain adapter | D1 (`keyring`) | D1 (Keystore/Keychain) | D1 (KeyStore + secret-service) |
| 20 | FileStorage encryption at rest | D1 | D1 | D1 |
| 21 | Session event-bus parity | D1 | D1 | D1 |
| 22 | Cancellation parity | D1 | D1 | D1 |
| 23 | Property/fuzz tests | F1 | F1 | F1 |
| 24 | Docs CI install-constraint check | D1 (RubyGems) | D1 (Maven Central) | D1 (Maven Central) |
| 25 | `release:prepare` version automation | D1 (carriers) | D1 (carriers) | D1 (carriers) |

This is why **Phase 0 and Phase 1 must land before the new SDKs are written**: it lets Ruby, KMP and JVM implement the final protocol surface once instead of back-porting 10 security changes into three new codebases.

---

## 4. Phased delivery plan

| Phase | Contents | Dependencies | Exit criteria | Rough effort |
|---|---|---|---|---:|
| **0 — Foundations** | Items 9 (mock OIDC issuer), 18 (pluggable transport), 21 (event bus), 22 (cancellation), 25 (`release:prepare`), 24 (docs CI check) | none | One reusable mock issuer used by ≥6 SDKs; transport/event/cancellation interfaces agreed in `docs/API-PARITY.md`; `release:prepare` updates every carrier and `check:versions` passes | ~6–8 w |
| **1 — Protocol hardening** | Items 1, 2, 3, 4, 5, 6, 7, 8, 10, 13, 14, 15, 16, 19, 20, 23 | Phase 0 | All High items closed across the 12 existing SDKs; ≥25 new shared vectors; `at_hash`/`c_hash`, PAR, DPoP nonce and `private_key_jwt` have differential vectors | ~10–14 w |
| **2 — New SDKs (existing + roadmap features)** | Ruby, JVM, KMP bootstrap: all 18 baseline features + Day-1 roadmap features, conformance runners, CI, examples, docs, version carriers | Phase 1 (protocol surface frozen) | 15 SDKs all pass the shared vector suite; `docs/API-PARITY.md` and `SUPPORT.md` cover 15 SDKs with zero blank cells; 3 new CI workflows green | ~18–24 w |
| **3 — Platform-specific exclusions** | Items 11 (async Python), 12 (RN/Expo), 17 (Dart web) | Phase 2 | Async Python client has full parity with the sync client; RN/Expo package wraps Android + iOS with E2E; Dart web passes PKCE + callback + discovery vectors in a browser | ~10–16 w |
| **4 — Release** | Coordinated minor release: changelogs, migration guide, `RELEASE-CHECKLIST.md`, package publication (RubyGems, Maven Central ×2), parity + conformance + fuzz gates | Phase 3 | `npm run verify`, all 19 CI workflows, and all publish dry-runs pass on the release commit | ~2 w |

**Sequencing notes**
- Item 7 (resolved-IP socket pinning) is a prerequisite for claiming DNS-rebinding protection on server SDKs; keep the 10 `dns_rebinding_validation` vectors and add a live rebinding integration test to the mock issuer.
- Item 20 (FileStorage encryption) depends on item 19 (keychain); ship them as one atomic storage change so no release leaves cleartext files with a key sitting beside them.
- Item 6 (`exportSession`) should reuse each SDK's existing session serializer and `(issuer, clientId)` tenant stamp; `importSession` must accept `exportSession` output with no extra transformation.
- Item 14 (back-channel logout) reuses the RFC 7662 / logout token JWT verification path from item 13, including `events` claim and `sub`/`sid`/`iss`/`aud` checks.

---

## 5. Feature × SDK parity matrix

### 5.1 Existing `v0.2.9` feature set (compressed view)

`●` shipped · `◻` planned for the new SDK's first release (all 18 baseline groups are day-one requirements). Full symbol-level detail for the first 9 SDKs is in `docs/API-PARITY.md`.

| Baseline group | TS | Py | Go | Rust | Dart | PHP | Zig | C | Blood | Android | iOS | Flutter | **Ruby** | **KMP** | **JVM** |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| PKCE S256 | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Discovery + SSRF + cache | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| JWT/JWKS verification | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Callback & redirect hardening | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Canonical errors + redaction | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Retry policy + `Retry-After` | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Single-flight refresh | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Session state / health / expiry | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Authorized HTTP transport | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Confidential server + sealing | ● | ● | ● | ● | ● | ● | ● | ● | ● | — | — | — | ◻ | ◻ | ◻ |
| Storage + tenant isolation | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Diagnostics + testing fixtures | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Device grant (RFC 8628) | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| PAR (RFC 9126) | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Opt-in DPoP (RFC 9449) | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| Sign-out revocation + logout | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ● | ◻ | ◻ | ◻ |
| 154 shared vectors | ● | ● | ● | ● | ● | ● | ● | ● | ● | — | — | via Dart | ◻ | ◻ | ◻ |

### 5.2 Roadmap features (target state across all 15 SDKs)

`P1` = Phase 1 (existing SDKs) · `P2` = Phase 2 (new SDKs day one, existing SDKs if not in P1) · `P3` = Phase 3 platform-specific · `—` = not applicable.

| Roadmap capability | TS | Py | Go | Rust | Dart | PHP | Zig | C | Blood | Android | iOS | Flutter | Ruby | KMP | JVM |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| DPoP nonce round-trip | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| Persisted DPoP key (opt-in) | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `response_mode=form_post` | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| PAR retry + DPoP-bound PAR | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `at_hash` / `c_hash` | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `exportSession()` | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| Resolved-IP socket pinning | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `private_key_jwt` assertion | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | — | — | — | P2 | P2 | P2 |
| RFC 7662 introspection | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | — | — | — | P2 | P2 | P2 |
| Back-channel logout | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `acr_values` + `claims` | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| `prompt=none` helper | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P1 | P2 | P2 | P2 |
| Pluggable HTTP transport | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P2 | P2 | P2 |
| OS keychain adapter | — | P1 | P1 | P1 | — | — | — | — | — | ● | ● | ● | P2 | P2 | P2 |
| FileStorage encryption | — | P1 | P1 | P1 | — | — | — | — | — | ● | ● | ● | P2 | P2 | P2 |
| Session event bus | P0 | P0 | P0 | ● | ● | P0 | P0 | ● | P0 | ● | P0 | P0 | P2 | P2 | P2 |
| Cancellation token/context | ● | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P0 | P2 | P2 | P2 |
| Async client | — | P3 | — | ● | — | — | — | — | — | — | — | — | — | P2 (coroutines) | — |
| React Native / Expo wrapper | P3 | — | — | — | — | — | — | — | — | P3 | P3 | — | — | — | — |
| Dart web transport | — | — | — | — | P3 | — | — | — | — | — | — | P3 | — | — | — |

---

## 6. Conformance, parity & release gates

### 6.1 Vector categories to add to `conformance/oidc-vectors.json`

Current: **154 vectors** in 13 categories. Target: **≥190 vectors** in 23 categories, all executed by every Tier-1 SDK (now including Ruby, KMP, JVM):

| New category | Coverage | Est. vectors |
|---|---|---:|
| `par_request` | endpoint selection, `client_id` + `request_uri` authorize URL, form encoding, `expires_in`, fallback when absent | 8 |
| `par_retry_and_dpop` | 503/429 retry once, `Retry-After`, no retry after 2xx/4xx, `htm=POST`/`htu=<par_endpoint>` proof shape | 8 |
| `dpop_nonce` | `use_dpop_nonce` header, proof `nonce` claim, single retry, nonce cache, no infinite loop | 8 |
| `response_mode_form_post` | authorize param, POST body parsing, CSRF `state` check, duplicate-param rejection, JSON vs form response | 8 |
| `id_token_token_hashes` | `at_hash`/`c_hash` for RS256/ES256/PS512/EdDSA, missing/incorrect/wrong-length rejection | 8 |
| `session_export_import` | round-trip fidelity, tenant stamp preservation, tampered payload rejection | 6 |
| `client_assertion` | `private_key_jwt` header/claims, `aud` = token or PAR endpoint, expiry bounds, algorithm allowlist | 8 |
| `token_introspection` | RFC 7662 active/inactive, `aud`/`client_id` check, expired/malformed response | 6 |
| `backchannel_logout` | logout token `events`, `sub`/`sid`/`iss`/`aud`, replay/jti, signature algorithm allowlist | 8 |

Plus property/fuzz corpus generation (item 23) targeting `handleCallback` and `normalizeReturnTo`, shared as a deterministic seed corpus in `conformance/fuzz-corpus.json`.

### 6.2 Tooling, CI and documentation updates

- `scripts/generate-api-parity-report.mjs`: add Ruby, KMP, JVM symbol extractors and expand the capability matrix from 14 to the full baseline + roadmap rows; `--check` fails CI on any blank cell.
- `scripts/check-versions.mjs`: add carriers for `ruby/lib/ace_id/version.rb`, `ruby/ace-id.gemspec`, `ruby/CHANGELOG.md`, `kmp/gradle.properties`, `kmp/README.md`, `kmp/CHANGELOG.md`, `jvm/gradle.properties`, `jvm/README.md`, `jvm/CHANGELOG.md`, and new workflow version defaults; add `docs/ROADMAP.md` to `HISTORICAL` so roadmap prose may reference past releases.
- `scripts/release-prepare.mjs` (new): `npm run release:prepare <version>` updates all carriers atomically and runs `check:versions`.
- `docs/ci/check-install-constraints.mjs` (new): resolves README install constraints against RubyGems, Maven Central, pub.dev and Packagist on every docs PR.
- New workflows: `ruby.yml`, `kmp.yml`, `jvm.yml`; extend `conformance.yml`, `ci.yml` (parity check), `release.yml` (pack/publish dry-runs for gem + 2 Maven artifacts), and `RELEASE-CHECKLIST.md`.
- Update `README.md`, `SUPPORT.md`, `docs/API-PARITY.md`, `docs/CONFORMANCE-REPORT.md`, `docs/SECURITY-ARCHITECTURE.md`, `docs/ERROR-SPECIFICATION.md`, `docs/STORAGE-SECURITY.md`, and `CHANGELOG.md` to include the three new SDKs and the new security features; add `examples/ruby-cli/`, `examples/kmp-compose/`, `examples/jvm-spring/`.

### 6.3 Compatibility contract

- **Additions only in the `0.x` line:** no existing public symbol removed or changed; `dpop`, `persistDpopKey`, `response_mode`, `claims`, `eventBus`, `cancellation` and `clientAssertion` are opt-in.
- **Stored sessions:** sessions written by `v0.2.9` remain readable; `exportSession()` output is a superset of the existing serialized format and `importSession()` stays backwards-compatible.
- **Security-hardening exceptions:** algorithm allowlists, `at_hash`/`c_hash`, resolved-IP pinning and DPoP nonce loops may reject previously accepted unsafe inputs immediately, documented in `CHANGELOG.md` and `SECURITY.md` as required by `SUPPORT.md`.
- **Coordinated versioning:** all 15 SDKs ship on the same tag; `check:versions` and `check:parity` are required release gates.
