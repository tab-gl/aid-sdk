# SDK Support, Compatibility & Deprecation Policy

## Supported SDKs & Minimum Runtime Matrix (`v0.2.9`)

| SDK | Package / Module | Minimum Runtime | Conformance Suite | CI Status |
| --- | --- | --- | --- | --- |
| **TypeScript / JavaScript** | `ace-id` (npm) | Node.js `>= 20`, modern ES2022 browsers | `test/conformance.test.ts` (154 shared vectors) | `.github/workflows/ci.yml` (Node 20, 22, 24) |
| **Python** | `ace-id` (PyPI / `python/`) | Python `>= 3.10`, `cryptography >= 41.0.0` | `python/tests/test_conformance.py` (154 shared vectors) | `.github/workflows/python.yml` (Python 3.10–3.13) |
| **Go** | `github.com/tab-gl/aid-sdk/go` | Go `>= 1.22` (zero third-party dependencies) | `go/conformance_test.go` (154 shared vectors) | `.github/workflows/go.yml` (Go 1.22, 1.23) |
| **Rust** | `ace-id` (`rust/`) | Rust `>= 1.75` (edition 2021, Tokio async) | `rust/tests/conformance.rs` (154 shared vectors) | `.github/workflows/rust.yml` |
| **Dart** | `ace_id` (`dart/`) | Dart `>= 3.4` with `dart:io` (no web) | `dart/test/conformance_test.dart` (154 shared vectors) | `.github/workflows/dart.yml` (Dart 3.4.0, 3.5, stable) |
| **Flutter** | `ace_id_flutter` (`flutter/`) | Flutter `>= 3.22`, Android API 24+, iOS 12+ | Uses the Dart SDK; own tests, and sign-in on an Android emulator | `.github/workflows/flutter.yml` (Flutter 3.22.0, stable) |
| **PHP** | `tab-gl/ace-id` (`php/`) | PHP `>= 8.2` with `curl`, `json`, `openssl` | `php/tests/ConformanceTest.php` (154 shared vectors) | `.github/workflows/php.yml` (PHP 8.2–8.5) |
| **Ruby** | `ace-id` (`ruby/`) | Ruby `>= 3.2`, OpenSSL 3 | `ruby/test/protocol_test.rb` (shared roadmap vectors) | `.github/workflows/ruby.yml` (Ruby 3.2, 3.3, 3.4) |
| **Kotlin Multiplatform** | `cc.ace-base:ace-id-kmp` (`kmp/`) | Kotlin 2.0+, JVM 17 (JVM target verified) | `kmp/jvm/src/jvmTest/.../ProtocolTest.kt` (shared roadmap vectors) | `.github/workflows/kmp.yml` (JDK 17) |
| **JVM (Java 17+)** | `cc.ace-base:ace-id-jvm` (`jvm/`) | Java 17+, zero required runtime dependencies | `jvm/src/test/java/.../ProtocolTest.java` (shared roadmap vectors) | `.github/workflows/jvm.yml` (JDK 17, 21, 25) |
| **Android (Kotlin/Java)** | `cc.ace-base:ace-id-android` (`android/`) | Android API 23+ (`CompletableFuture` methods: API 24+) / JDK 17 | Native Android unit tests in Kotlin and Java | `.github/workflows/android.yml` |
| **iOS / macOS (Swift)** | `AceID` (`Package.swift`) | iOS 15+ / macOS 12+ / Swift 5.9+ | Native XCTest suite | `.github/workflows/ios.yml` |

## Versioning & Deprecation Policy

- **Coordinated versioning**: All official SDKs in this repository ship on the same version tag (e.g., `0.2.9`).
- **Pre-1.0 semantics (`0.x.y`)**:
  - Patch releases (`0.2.x`) deliver security fixes, bug fixes, and backwards-compatible hardening without breaking existing public APIs.
  - Minor releases (`0.x.0`) may introduce new capabilities or deprecate legacy APIs with at least one minor release of deprecation notice and a written migration guide (`docs/MIGRATION-*.md`).
- **Deprecation guarantees**:
  - Deprecated methods remain functional for at least one full minor cycle before removal.
  - Security-critical changes (such as rejecting unsafe algorithms or SSRF hosts) take effect immediately and are documented in `CHANGELOG.md` and `SECURITY.md`.

## Deliberate Scope Boundaries

Ace ID SDKs are focused, minimal OpenID Connect client libraries. The following concerns are intentionally out of scope so the SDK remains small, auditable, and zero-bloat:

- SAML 2.0 authentication
- Social-login provider configuration or user-directory administration
- Device fingerprinting or behavioral anti-fraud
- Authorization-server / identity-provider implementation
- Complex RBAC/ABAC policy engines
- Automatic cross-provider account linking

## Getting Help

- Configuration & live-issuer diagnostics: `node scripts/diagnose.mjs --issuer ... --client-id ... --redirect-uri ...`
- Error codes & recovery guidance: [docs/ERROR-SPECIFICATION.md](./docs/ERROR-SPECIFICATION.md)
- API parity report: [docs/API-PARITY.md](./docs/API-PARITY.md)
- Bugs & feature requests: GitHub Issues on `tab-gl/aid-sdk`
- Security issues: see [SECURITY.md](./SECURITY.md)
