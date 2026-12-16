# Security Audit Report — Ace ID SDK v0.2.6

**Audit date:** 2026-12-15  
**Scope:** Feature-frozen `v0.2.6` release candidate across TypeScript (`ace-id`), Python (`python/`), Go (`go/`), Rust (`rust/`), Android (`android/`), and Swift/iOS (`Sources/AceID/`).  
**Verification basis:** Automated static analysis (`tsc --noEmit`, `go vet`, `cargo clippy --all-targets`, `npm audit`), live server-side SSRF regression suites across all 4 server SDKs, 139-vector cross-language OIDC conformance & differential suite, and real multi-tab Chromium Playwright concurrency tests executed natively in GitHub Actions CI.

---

## 1. Executive Summary

| Security Domain | TS / JS | Python | Go | Rust | Verification Status |
| --- | --- | --- | --- | --- | --- |
| PKCE S256 & callback state/nonce binding | Enforced | Enforced | Enforced | Enforced | Verified in CI (all 4 SDKs) |
| Asymmetric-only JWT verification (no `none`/`HS*`) | Enforced | Enforced | Enforced | Enforced | Verified in CI (all 4 SDKs) |
| Strict numeric JWT claims (`exp`, `iat`, `nbf`, `auth_time`) | Enforced | Enforced | Enforced | Enforced | Verified in CI (caught & fixed Go/Rust `nbf: false` bug) |
| SSRF hostname & obfuscated IP blocking (hex/octal/decimal/mapped IPv6/NAT64/zone ID/Unicode dot/trailing dot) | Enforced | Enforced | Enforced | Enforced | Verified in CI (139 shared vectors + 4 SSRF suites) |
| HTTP 3xx redirect blocking on back-channel OIDC endpoints | Enforced | Enforced | Enforced | Enforced | Verified in CI (live HTTP 302 servers in TS, Python, Go, Rust) |
| Socket-level DNS-rebinding IP pinning | Pre-flight helper (`validateResolvedHostAddresses`)* | Enforced (`_PinnedHTTPSConnection`) | Enforced (`ssrfSafeDialContext`) | Enforced (`SsrfSafeDnsResolver`) | Verified in CI (live DNS-rebinding tests in Python, Go, Rust + validator tests in TS) |
| Multi-tab single-flight refresh & rotation safety | Enforced (Web Locks + storage re-check + `BroadcastChannel` epoch fence) | Single-flight mutex | Single-flight mutex | Single-flight Tokio mutex | Verified in real headless Chromium (6/6 Playwright E2E scenarios) |
| Secret & PII redaction in logs / errors / URLs | Enforced | Enforced | Enforced | Enforced | Verified in CI across all 4 SDKs |
| Dependency vulnerability posture | `0` vulns (`jose` sole runtime dep) | `cryptography` only | `0` external deps | `rustls` + vetted Rust crates | Verified (`npm audit`, `npm audit --omit=dev`) |

\* **Runtime boundary note (TypeScript / Web Fetch):** Standard Web Fetch (`globalThis.fetch` on Node.js and Edge runtimes) does not expose a portable socket-level IP-pinning hook without runtime-specific custom dispatchers. TypeScript enforces HTTPS-only endpoints, strict hostname/IP/obfuscation validation, discovery/JWKS/token endpoint validation, bounded response sizes, and `redirect: 'manual'` 3xx rejection, and exposes `validateResolvedHostAddresses()` for server pre-flight checks. High-security Node.js server deployments connecting to dynamic or untrusted issuers should pair `ace-id/server` with egress firewalling or a custom `undici` dispatcher that validates resolved socket addresses. Python, Go, and Rust enforce socket-level IP pinning directly inside their default transports.

---

## 2. Threats Audited & Controls Verified

### 2.1 Server-Side Request Forgery (SSRF) & Endpoint Substitution
- **Threat:** Malicious or compromised discovery documents substituting `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, or `end_session_endpoint` with cloud metadata services (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), RFC 1918 / RFC 6598 private networks, loopback aliases, or obfuscated address forms.
- **Controls implemented across TS, Python, Go, and Rust:**
  - Rejects non-HTTPS endpoints except explicit loopback (`localhost`, `127.0.0.1`, `[::1]`) for local development.
  - Rejects obfuscated IPv4 literals (hex `0x7f000001`, octal `0177.0.0.1`, single-integer `2130706433` / `2852039166`, shorthand `127.1`), trailing-dot bypasses (`metadata.google.internal.`), IPv6 zone IDs (`[fe80::1%25eth0]`), Unicode dot confusables (`\u3002`, `\uff0e`, `\uff61`), embedded credentials (`user:pass@host`), fragments, and ASCII control characters (`\r`, `\n`, `\t`, `\0`).
  - Rejects IPv4-mapped IPv6 addresses (`[::ffff:169.254.169.254]`, `[::ffff:a9fe:a9fe]`, `[0:0:0:0:0:ffff:a9fe:a9fe]`, `[::ffff:127.0.0.1]`), IPv4-compatible IPv6 (`[::a9fe:a9fe]`), NAT64 well-known prefix (`[64:ff9b::a9fe:a9fe]`), link-local (`fe80::/10`), and ULA (`fc00::/7`).
  - Blocks all HTTP `3xx` redirects on discovery, JWKS, token, UserInfo, and revocation requests (`redirect: 'manual'` in TS; `_SafeRedirectHandler` in Python; `CheckRedirect` returning `ErrUseLastResponse` in Go; `redirect::Policy::none()` in Rust).
  - Enforces runtime DNS-rebinding rejection in Python, Go, and Rust by validating every resolved IP before opening the TCP socket and pinning the connection to the validated address.
- **Executable evidence:**
  - `test/security-and-reliability.test.ts` (17/17 passing)
  - `python/tests/test_security_and_reliability.py` (13/13 passing, including live HTTP 302 redirect and DNS-rebinding tests)
  - `go/ssrf_test.go` (passing under `go test -race` on Go 1.22 & 1.23)
  - `rust/tests/ssrf.rs` (passing under `cargo test` & `cargo clippy --all-targets`)

### 2.2 JWT Verification & Numeric Claim Integrity
- **Threat:** Algorithm confusion (`alg: "none"`, `HS256`/`HS384`/`HS512` signed with an RSA/EC public key), missing/mismatched `iss`/`aud`/`azp`/`nonce`/`auth_time`, or type-confused claims (`exp: "9999999999"`, `exp: true`, `exp: null`, `iat: "1700000000"`, `nbf: false`).
- **Controls verified:**
  - Strict asymmetric allowlist (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` rejected unconditionally.
  - Constant-time `nonce` comparison (`timingSafeEqual` / `hmac.compare_digest` / `subtle.ConstantTimeCompare` / `subtle::ConstantTimeEq`).
  - Strict finite-number validation for `exp`, `iat`, `nbf`, and `auth_time`.
  - Bounded JWKS & token response sizes (512 KiB discovery/JWKS, 1 MiB token responses) and strict request timeouts covering body reads.

### 2.3 Browser Multi-Tab Concurrency, Refresh-Token Rotation & Storage Safety
- **Threat:** Two browser tabs simultaneously refreshing an expired access token and double-redeeming a single-use rotating refresh token (triggering IdP revocation of the entire session family), late refresh responses resurrecting a session after logout in a sibling tab, or deadlocked Web Locks when a tab crashes/closes mid-refresh.
- **Controls verified in real headless Chromium (`e2e/multi-tab.mjs`):**
  - Web Locks (`navigator.locks.request`) serialize cross-tab refreshes; waiting tabs re-read storage inside the lock and adopt the rotated session without sending a duplicate `/token` POST (**1 POST across 2 concurrent tabs, 0 reuse violations**).
  - Cross-tab logout via `BroadcastChannel` + `storage` events increments `sessionEpoch`; late refresh responses verify `this.sessionEpoch === epoch` before persisting and reject rather than resurrecting the session.
  - Abruptly closing a tab holding a Web Lock causes Chromium to release the lock automatically; the waiting sibling tab acquires the lock and completes without deadlock.
  - `visibilitychange` wake events reconcile expiring/expired session state cleanly.
  - `createSafeBrowserStorage()` falls back to `MemoryStorage` when `localStorage`/`sessionStorage` throws `QuotaExceededError`.

### 2.4 Secret & Credential Redaction
- **Controls verified:** All 4 SDKs scrub standalone JWTs (`[redacted-token]`), embedded JWTs, `Bearer`/`Basic` credentials, sensitive query parameters (`code`, `state`, `nonce`, `id_token`, `access_token`, `refresh_token`, `client_secret`, `code_verifier`, `token`, `assertion`), and sensitive structured keys (`token`, `secret`, `password`, `verifier`, `authorization`, `cookie`, `credential`, `code`, `nonce`, `state`, `session`, `jwt`) before data reaches any log sink or error context.

---

## 3. Defects Caught & Fixed by Executable Verification

Running native cross-language differential tests and real Chromium E2E tests directly uncovered and fixed **3 real defects** prior to release:

1. **Go & Rust non-numeric `nbf` claim bypass (`go/jwt.go`, `rust/src/jwt.rs`)** — **Severity: Medium**  
   *Found by:* Shared conformance vector `reject-boolean-nbf-claim` (`nbf: false`) executing natively in GitHub Actions Go (`1.22`/`1.23`) and Rust CI.  
   *Root cause:* `claimFloat` / `claim_f64` returned `false`/`None` for non-numeric values, causing an `if nbf, ok := ...` guard to silently skip validation when `nbf` was present as a boolean or string instead of rejecting the malformed token.  
   *Fix:* Explicitly check key presence (`_, hasNbf := claims["nbf"]` / `claims.contains_key("nbf")`) and reject any non-numeric `nbf` claim with `TOKEN_ERROR`. Verified green in Go & Rust CI.

2. **TypeScript V8 `Date.parse("-5")` negative `Retry-After` bug (`src/core/http.ts`)** — **Severity: Low**  
   *Found by:* Shared conformance vector `retry_after_parsing/reject-negative` (`"-5"`).  
   *Root cause:* V8's `Date.parse("-5")` parses `"-5"` as `2001-05-01T00:00:00Z` instead of `NaN`, causing `parseRetryAfterMs("-5")` to return `0` instead of `undefined`.  
   *Fix:* Require an ASCII month/weekday letter (`/[a-zA-Z]/`) before invoking `Date.parse()`. Verified green across all 4 SDKs.

3. **Multi-tab E2E mock server `req.destroyed` check (`e2e/multi-tab.mjs`)** — **Severity: Test harness**  
   *Found by:* Real Chromium Playwright CI run.  
   *Root cause:* Draining `req` via `for await (const c of req)` transitions Node.js `req.destroyed` to `true` at EOF, dropping responses before `res.end()`.  
   *Fix:* Track client socket aborts via `res.on('close', ...)` + `res.destroyed`. All 6 real Chromium multi-tab scenarios subsequently passed cleanly.

---

## 4. Residual Manual Pre-GA Gates

Before promoting `v0.2.6-rc.1` to stable `v0.2.6`:
- Execute one end-to-end interactive authorization-code login against a non-production live OIDC issuer across headed Chrome, Firefox, Safari, and Edge.
- Verify Android / iOS interactive sign-in on physical devices and assistive-technology screen-reader pass for `ace-id/ui`.
- Re-confirm 0 vulnerabilities from `npm audit` on the exact merged `main` release commit SHA.
