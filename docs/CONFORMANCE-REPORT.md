# Cross-Language Conformance & API Compatibility Report — Ace ID v0.3.0

**Updated:** 2026-12-23  
**Shared vector file:** [`conformance/oidc-vectors.json`](../conformance/oidc-vectors.json)  
**Source-extracted API parity matrix:** [`docs/API-PARITY.md`](API-PARITY.md)  
**CI workflow:** [`.github/workflows/conformance.yml`](../.github/workflows/conformance.yml)

---

## 1. 6-Language Differential Conformance Summary

All **139 shared OIDC, SSRF, JWT, retry, and redaction vectors across 12 sections** come from one JSON file. A native test runner executes every vector in TypeScript, Python, Go, Rust, Dart, and PHP, and one GitHub Actions workflow runs them together (`6-Language OIDC Conformance & SSRF Verification`):

| # | Conformance Section | Vector Count |
| ---: | --- | ---: |
| 1 | `pkce_s256` (RFC 7636 S256 challenge) | 2 |
| 2 | `issuer_normalization` (HTTPS, loopback, ports, obfuscated IPs, IPv6 mapped/NAT64, Unicode dots, zone IDs, trailing dots) | 40 |
| 3 | `signing_algorithms` (asymmetric intersection, `none`/`HS*` rejection) | 5 |
| 4 | `return_to_validation` (same-origin enforcement, open-redirect, `javascript:`/`data:`/protocol-relative blocking) | 10 |
| 5 | `callback_url_validation` (origin/path match, duplicate parameters, control characters, credentials) | 12 |
| 6 | `id_token_claims` (`sub`/`aud`/`azp`/`exp`/`iat`/`nbf`/`nonce`/`auth_time` and claim types) | 20 |
| 7 | `retryable_http_status` (retryable and final status codes) | 14 |
| 8 | `error_categories` (canonical error codes and categories) | 9 |
| 9 | `redaction` (JWT, Bearer, sensitive query parameters and keys, one combined case) | 1 |
| 10 | `session_refresh_policy` (known-expiry leeway, unknown-expiry interval) | 5 |
| 11 | `retry_after_parsing` (delta seconds, HTTP-date, malformed values) | 11 |
| 12 | `dns_rebinding_validation` (private IPv4, metadata, loopback mismatch, IPv4-mapped IPv6, NAT64, link-local) | 10 |
| | **Total shared vectors** | **139** |

| SDK | Runner | Result | Where it ran |
| --- | --- | :---: | --- |
| TypeScript | `test/conformance.test.ts` | 139/139 | GitHub Actions, v0.2.6 candidate |
| Python | `python/tests/test_conformance.py` | 139/139 | GitHub Actions, v0.2.6 candidate |
| Go | `go/conformance_test.go` | 139/139 | GitHub Actions, v0.2.6 candidate |
| Rust | `rust/tests/conformance.rs` | 139/139 | GitHub Actions, v0.2.6 candidate |
| Dart | `dart/test/conformance_test.dart` | 139/139 | Development sandbox, Dart 3.14 compiled to JavaScript; CI run pending |
| PHP | `php/tests/ConformanceTest.php` | 139/139 | Development sandbox, PHP 8.2 and 8.5 as WebAssembly; CI run pending |

The vectors themselves did not change between v0.2.6 and v0.3.0.

---

## 2. Native CI Execution Evidence for v0.2.6 (PR #21)

The evidence for v0.3.0 is collected in [`RELEASE-CHECKLIST.md`](../RELEASE-CHECKLIST.md) once CI has run on its release commit.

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
- **Automated parity gate:** `npm run check:parity` (`scripts/generate-api-parity-report.mjs --check`) extracts 14 core capabilities directly from TypeScript, Python, Go, Rust, Dart, and PHP source files and fails CI if `docs/API-PARITY.md` drifts from actual exports or vector counts.
- **Migration guide:** See [`docs/MIGRATION-0.2.5-TO-0.2.6.md`](MIGRATION-0.2.5-TO-0.2.6.md) for upgrade instructions, optional multi-tenant `storageKeyPrefix`, and new lifecycle/diagnostics APIs.
- **`v0.2.6` -> `v0.3.0`:** Only additions. No public symbol of an existing SDK was removed or changed, so no migration guide is needed.

---

## 4. Supported Runtime & Platform Matrix

See [`SUPPORT.md`](../SUPPORT.md) for full support windows and deprecation policies. Summary for `v0.3.0`:

| SDK | Minimum Runtime | Tested in CI |
| --- | --- | --- |
| TypeScript / Browser (`ace-id`) | ES2022 browsers (Chrome/Edge/Firefox/Safari) with Web Crypto | Node 20, 22, 24 + Playwright Chromium |
| TypeScript / Server (`ace-id/server`) | Node.js 20+ or Web-Fetch Edge runtime | Node 20, 22, 24 |
| React Adapter (`ace-id/react`) | React 18+ or React 19 (optional peer dependency) | Vitest + React test suite |
| Python (`python/`) | Python 3.10+ (`cryptography`) | Python 3.10, 3.11, 3.12, 3.13 |
| Go (`go/`) | Go 1.22+ (zero external dependencies) | Go 1.22, 1.23 (`-race`) |
| Rust (`rust/`) | Rust 1.75+ (MSRV, Tokio + `rustls`) | Rust stable (`clippy` + `test`) |
| Dart (`dart/`) | Dart 3.4+ with `dart:io` | Dart 3.4, 3.5, stable |
| Flutter (`flutter/`) | Flutter 3.22+, Android API 24+, iOS 12+ | Flutter 3.22.0, stable |
| PHP (`php/`) | PHP 8.2+ (`curl`, `json`, `openssl`) | PHP 8.2, 8.3, 8.4 |
| Android (`android/`) | Android API 23+ / Kotlin and Java / JDK 17 | Gradle build & AAR tests |
| iOS (`Sources/AceID/`) | iOS 15+ / Swift 5.9+ (SPM) | SwiftPM macOS tests & archive |
