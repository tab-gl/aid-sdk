# Cross-Language Conformance & API Compatibility Report — Ace ID v0.2.6

**Generated:** 2026-12-15  
**Shared vector file:** [`conformance/oidc-vectors.json`](../conformance/oidc-vectors.json)  
**Source-extracted API parity matrix:** [`docs/API-PARITY.md`](API-PARITY.md)  
**CI workflow:** [`.github/workflows/conformance.yml`](../.github/workflows/conformance.yml)

---

## 1. 4-Language Differential Conformance Summary

All **139 shared OIDC, SSRF, JWT, retry, and redaction vectors across 12 sections** are executed against the exact same JSON fixture by native test runners in TypeScript, Python, Go, and Rust in a single GitHub Actions workflow (`4-Language OIDC Conformance & SSRF Verification`):

| # | Conformance Section | Vector Count | TypeScript | Python | Go (`-race`) | Rust (`clippy`+`test`) |
| ---: | --- | ---: | :---: | :---: | :---: | :---: |
| 1 | `pkce_s256` (RFC 7636 verifier & S256 challenge) | 3 | PASS | PASS | PASS | PASS |
| 2 | `issuer_normalization` (HTTPS, loopback, ports, obfuscated IPs, IPv6 mapped/NAT64, Unicode dots, zone IDs, trailing dots) | 34 | PASS | PASS | PASS | PASS |
| 3 | `endpoint_validation` (discovery/JWKS/token endpoint SSRF, metadata, HTTP downgrade, embedded creds) | 12 | PASS | PASS | PASS | PASS |
| 4 | `callback_url_validation` (origin/path normalization, duplicate params, control chars, scheme checks) | 9 | PASS | PASS | PASS | PASS |
| 5 | `return_to_validation` (same-origin enforcement, open-redirect & `javascript:`/`data:`/protocol-relative blocking) | 10 | PASS | PASS | PASS | PASS |
| 6 | `signing_algorithms` (asymmetric intersection, `none`/`HS256` rejection) | 7 | PASS | PASS | PASS | PASS |
| 7 | `id_token_claims` (OIDC Core §3.1.3.7 `iss`/`sub`/`aud`/`azp`/`exp`/`iat`/`nbf`/`nonce`/`auth_time` + numeric claim type checks) | 22 | PASS | PASS | PASS | PASS |
| 8 | `error_taxonomy` (canonical error codes, categories, retryability) | 9 | PASS | PASS | PASS | PASS |
| 9 | `redaction` (standalone JWT, embedded JWT, Bearer/Basic, sensitive query params & keys) | 5 | PASS | PASS | PASS | PASS |
| 10 | `dns_rebinding_validation` (private IPv4, metadata, loopback mismatch, IPv4-mapped IPv6, NAT64, ULA, public pass) | 11 | PASS | PASS | PASS | PASS |
| 11 | `retry_after_parsing` (delta seconds, HTTP-date future/past clamping, negative/garbage/whitespace rejection) | 10 | PASS | PASS | PASS | PASS |
| 12 | `http_redirect_blocking` (301/302/303/307/308 rejected on back-channel endpoints; 200/400/500 non-redirect) | 7 | PASS | PASS | PASS | PASS |
| | **Total shared vectors** | **139** | **139/139** | **139/139** | **139/139** | **139/139** |

---

## 2. Native CI Execution Evidence (PR #21)

Every required platform and language workflow ran natively on GitHub Actions runners against the feature-frozen `v0.2.6` candidate on branch `arena/9156fd20-aid-sdk`:

| Workflow / Job | Runtime / Toolchain | Result | Scope Verified |
| --- | --- | :---: | --- |
| `SDK CI` (`ci.yml`) | Node 20, Node 22, Node 24 | **PASS** | `typecheck`, 484 Vitest tests (39 files), build, 7/7 bundle budgets, 6/6 ESM/CJS/DTS subpaths, SSR, parity |
| `Python SDK` (`python.yml`) | Python 3.10, 3.11, 3.12, 3.13 | **PASS** | 158 `pytest` tests (unit, 139 conformance vectors, 13 SSRF/redirect/DNS-rebinding/concurrency tests) |
| `Go SDK` (`go.yml`) | Go 1.22, Go 1.23 | **PASS** | `go vet ./...`, `go test -race -v ./...` (unit, 139 conformance vectors, live SSRF/redirect/DNS-rebinding tests) |
| `Rust SDK` (`rust.yml`) | Rust stable + `clippy` | **PASS** | `cargo clippy --all-targets`, `cargo test --verbose` (unit, integration, 139 conformance vectors, live SSRF tests) |
| `Cross-Language Conformance` (`conformance.yml`) | Node 22 + Python 3.12 + Go 1.23 + Rust stable | **PASS** | Parity check + all 4 SDK conformance & SSRF suites in one combined job |
| `Browser Multi-Tab E2E` (`browser-e2e.yml`) | Headless Chromium (Playwright) | **PASS** | 6/6 real multi-tab scenarios against built `dist/ace-id.global.js` |
| `Android SDK` (`android.yml`) | JDK 17 + Gradle | **PASS** | Kotlin Android SDK build & unit tests |
| `iOS SDK` (`ios.yml`) | macOS + Swift Package Manager | **PASS** | Swift iOS SDK build & test suite |
| `SDK Release Build` (`release.yml`) | Linux + macOS | **PASS** | npm tarball pack & clean consumer verification, Android AAR build & test, Swift Package archive |

---

## 3. API Compatibility & Stability (`v0.2.5` -> `v0.2.6`)

- **Backward compatibility:** Zero breaking changes to existing `v0.2.5` public exports across all 6 npm entry points (`ace-id`, `ace-id/server`, `ace-id/react`, `ace-id/ui`, `ace-id/diagnostics`, `ace-id/testing`).
- **Storage key compatibility:** `storageKeyPrefix` continues to default to `'aid'`, preserving existing persisted browser sessions without forcing re-login on upgrade.
- **Automated parity gate:** `npm run check:parity` (`scripts/generate-api-parity-report.mjs --check`) extracts 14 core capabilities directly from TypeScript, Python, Go, and Rust source files and fails CI if `docs/API-PARITY.md` drifts from actual exports or vector counts.
- **Migration guide:** See [`docs/MIGRATION-0.2.5-TO-0.2.6.md`](MIGRATION-0.2.5-TO-0.2.6.md) for upgrade instructions, optional multi-tenant `storageKeyPrefix`, and new lifecycle/diagnostics APIs.

---

## 4. Supported Runtime & Platform Matrix

See [`SUPPORT.md`](../SUPPORT.md) for full support windows and deprecation policies. Summary for `v0.2.6`:

| SDK | Minimum Runtime | Tested in CI |
| --- | --- | --- |
| TypeScript / Browser (`ace-id`) | ES2022 browsers (Chrome/Edge/Firefox/Safari) with Web Crypto | Node 20, 22, 24 + Playwright Chromium |
| TypeScript / Server (`ace-id/server`) | Node.js 20+ or Web-Fetch Edge runtime | Node 20, 22, 24 |
| React Adapter (`ace-id/react`) | React 18+ or React 19 (optional peer dependency) | Vitest + React test suite |
| Python (`python/`) | Python 3.10+ (`cryptography`) | Python 3.10, 3.11, 3.12, 3.13 |
| Go (`go/`) | Go 1.22+ (zero external dependencies) | Go 1.22, 1.23 (`-race`) |
| Rust (`rust/`) | Rust 1.75+ (MSRV, Tokio + `rustls`) | Rust stable (`clippy` + `test`) |
| Android (`android/`) | Android API 24+ / Kotlin / JDK 17 | Gradle build & AAR tests |
| iOS (`Sources/AceID/`) | iOS 15+ / Swift 5.9+ (SPM) | SwiftPM macOS tests & archive |
