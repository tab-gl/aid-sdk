# v0.2.9 release checklist

**Release state:** `0.2.9` is cut from `main` after the merge of PR #28 (2027-01-02) and the
`at_hash`/`c_hash` fix on top. v0.2.9 adds three new SDKs (Ruby, Kotlin Multiplatform, JVM),
the roadmap protocol and storage hardening (DPoP nonce round-trip, opt-in persisted DPoP
key, `response_mode=form_post`, PAR retry, `at_hash`/`c_hash` verification, `exportSession`,
DNS pinning, `private_key_jwt`, RFC 7662 introspection, back-channel logout, OIDC `claims`
and `prompt=none` helpers, encrypted storage, pluggable transport, async Python client), the
Android `prepareAuthorization()` API and the PAR `client_id` fix. It is additions only: no
public API of an existing SDK was removed or changed, and sessions stored by v0.2.7 or
v0.2.8 stay valid.

## v0.2.9 CI gates

- [x] **SDK CI** (`ci.yml`): typecheck, 597 tests, build, bundle and package checks, `check:parity`, `check:versions` (49 carriers).
- [x] **Python SDK CI** (`python.yml`): 200 tests including the async client, roadmap protocol and conformance suites.
- [x] **Go SDK CI** (`go.yml`), **Rust SDK CI** (`rust.yml`), **Dart SDK CI** (`dart.yml`), **Flutter SDK CI** (`flutter.yml`), **PHP SDK CI** (`php.yml`), **C SDK CI** (`c.yml`), **Zig SDK CI** (`zig.yml`), **Blood SDK CI** (`blood.yml`).
- [x] **Ruby SDK CI** (`ruby.yml`), **Kotlin Multiplatform SDK CI** (`kmp.yml`, JVM target), **Java JVM SDK CI** (`jvm.yml`).
- [x] **Cross-Language Conformance & Differential Matrix** (`conformance.yml`), including the fuzz corpus.
- [x] **Android SDK CI** (`android.yml`, last green on main 2027-01-02), **iOS SDK CI** (`ios.yml`, 2027-01-02), **Browser Multi-Tab E2E** (`browser-e2e.yml`), **docs CI** (`docs.yml`).
- [x] `npm run check:install-constraints` (hermetic) and `npm run release:prepare` dry run.

## v0.2.9 manual gates

- [ ] Sign-in against a non-production issuer with the Android SDK's `prepareAuthorization()` + `handleCallbackAsync()` path.
- [ ] Sign in with `examples/android-java` and `examples/php-cli` against a non-production issuer.
- [ ] Review of the new DPoP nonce, persisted-key and `private_key_jwt` code paths by a second maintainer.
- [x] Set the release date in `CHANGELOG.md` (2027-01-02).

## Consumers with exact pins

- [ ] `tab-gl/AceID`: `gradle/libs.versions.toml` pins `cc.ace-base:ace-id-sdk-android` at `0.2.8`. Change it together with `ACE_ID_SDK_VERSION` in `tools/fetch-ace-id-sdk.sh` and the checksum file in `gradle/`, after the GitHub release exists.

## Publishing the new packages

- [ ] GitHub release `0.2.9`: dispatch **SDK Release Build** (`release.yml`) from `main` with version `0.2.9`, `publish_release: true` and `publish_npm: true`. It attaches `ace-id-0.2.9.tgz`, `ace-id-sdk-android-0.2.9.aar`, the Swift source archive and `SHA256SUMS`.
- [ ] crates.io: dispatch `crates-io.yml` with `0.2.9`.
- [ ] Go: tag `go/v0.2.9`.
- [ ] Packagist: versions come from the release tags.
- [ ] `ace_id` / `ace_id_flutter`: the `dart.yml` / `flutter.yml` publish jobs on the tag.
- [ ] PyPI: dispatch the `python.yml` publish job with `0.2.9`.
- [ ] Android Maven Central: dispatch **Android Maven Central** with `0.2.9` and press Publish in the Sonatype portal (user-managed).
- [ ] RubyGems (`ace-id`), Maven Central (`cc.ace-base:ace-id-kmp`, `cc.ace-base:ace-id-jvm`): no publish workflow yet; first publication is manual.
- [ ] iOS: tag `0.2.9`; Swift Package Index picks the tag up.

---

# v0.2.8 release checklist

**Release state:** Released as `0.2.8` from the merge of PR #26 (2026-12-31). All CI gates below passed on that pull request (37 checks green). The manual gates remain open. v0.2.8 adds the RFC 8628 device authorization grant to every SDK, pushed authorization requests (RFC 9126), opt-in DPoP (RFC 9449), `importSession()`, expiry observability with proactive refresh, and sign-out revocation control. It is additions only: no public API was removed or changed, and sessions stored by v0.2.7 stay valid. The record of v0.2.7 follows further down.

## v0.2.8 CI gates

- [x] **TypeScript CI** (`ci.yml`): typecheck, tests, build, bundle and package checks, `check:parity` (14 capabilities, 154 vectors), `check:versions`.
- [x] **Python SDK CI** (`python.yml`): tests including the device-flow and conformance suites.
- [x] **Go SDK CI** (`go.yml`): tests including device flow conformance.
- [x] **Rust SDK CI** (`rust.yml`): tests including device flow conformance.
- [x] **Dart SDK CI** (`dart.yml`): analyze and test on Dart 3.4.0 (the declared minimum), 3.5 and stable, with the oldest and the newest dependencies; device-flow tests.
- [x] **Flutter SDK CI** (`flutter.yml`): analyze and test on Flutter 3.22.0 (the declared minimum) and stable; device-flow tests with the fake provider.
- [x] **PHP SDK CI** (`php.yml`): validate, syntax check, PHPStan level 8 and PHPUnit on PHP 8.2 to 8.5; device-flow tests against a local provider.
- [x] **6-Language Conformance & SSRF Matrix** (`conformance.yml`).
- [x] **Android SDK CI** (`android.yml`), including the Java tests and the device/DPoP unit tests.
- [x] **iOS SDK CI** (`ios.yml`): compile and test on the iOS Simulator, including the device-flow tests.
- [x] **Browser e2e** (`browser-e2e.yml`) and a dry run of `release.yml`.

## v0.2.8 manual gates

- [ ] Device sign-in against a non-production issuer in at least the TypeScript, Android and iOS SDKs: request a code, approve on the phone, deny once, let one expire.
- [ ] Sign in with `flutter/example` on a physical Android device and an iPhone: complete, cancel, and restart the application.
- [ ] Sign in with `examples/android-java` and `examples/php-cli` against a non-production issuer.
- [ ] Review of the new token-endpoint code paths by a second maintainer, in particular the Android and iOS DPoP/device implementations, which have no local toolchain in the release environment.
- [x] Set the release date in `CHANGELOG.md`.

## Consumers with exact pins

- [ ] `tab-gl/AceID`: `gradle/libs.versions.toml` pins `cc.ace-base:ace-id-sdk-android` at `0.2.5`. Change it together with `ACE_ID_SDK_VERSION` in `tools/fetch-ace-id-sdk.sh` and the checksum file in `gradle/`, after the GitHub release exists.
- [ ] AIDC backend: pins the Rust crate at `0.2.6`. A normal Cargo requirement (`"0.2.6"`) accepts `0.2.8`, so `cargo update -p ace-id` is enough; an exact one (`"=0.2.6"`) has to be edited.

## Publishing the new packages

No workflow publishes them. Each step needs a maintainer account:

- [ ] GitHub release `0.2.8`: dispatch **Android** (`.github/workflows/android.yml`) with `0.2.8` after the merge to `main`; it builds `ace-id-sdk-android-0.2.8.aar` and publishes the release with `SHA256SUMS`.
- [ ] npm: dispatch `release.yml` with `0.2.8` (provenance publication).
- [ ] crates.io: dispatch `crates-io.yml` with `0.2.8`.
- [ ] Go: tag `go/v0.2.8` (the module version comes from the tag).
- [ ] Packagist: submit once; versions come from the release tags (see v0.2.7 below).
- [x] `ace_id`: `dart pub publish` in `dart/`. `ace_id_flutter`: `flutter pub publish` in `flutter/`, after `ace_id` — or the `dart.yml`/`flutter.yml` publish jobs if configured. (published 2027-01-01: `ace_id` 0.2.8 at 03:10 UTC, `ace_id_flutter` 0.2.8 at 03:41 UTC)
- [ ] PyPI: dispatch `python.yml` publish (or `python -m build` + upload) with `0.2.8`.
- [ ] Android Maven Central: dispatch **Android Maven Central** with `0.2.8` and press Publish in the Sonatype portal (user-managed).
- [ ] iOS: tag `0.2.8`; Swift Package Index picks the tag up.

---

# v0.2.7 release checklist

**Release state:** Released from the merge of PR #22. v0.2.7 adds the PHP, Dart and Flutter SDKs and the Java API of the Android SDK. The CI gates passed on that pull request. The manual gates that are still open, including the second review, were not done before the release; the maintainer decided so. The record of v0.2.6 follows further down.

## v0.2.7 CI gates

- [x] **Dart SDK CI** (`.github/workflows/dart.yml`): analyze and test on Dart 3.4.0 (the declared minimum), 3.5 and stable, with the oldest and the newest dependencies; mutation test of the signature checks.
- [x] **Flutter SDK CI** (`.github/workflows/flutter.yml`): analyze and test on Flutter 3.22.0 (the declared minimum) and stable; sign-in through Chrome on an Android emulator with its negative control; iOS simulator build.
- [x] **PHP SDK CI** (`.github/workflows/php.yml`): validate, syntax check, PHPStan and PHPUnit on PHP 8.2 to 8.5; mutation test of the signature checks; installation of the package as Packagist serves it.
- [x] **6-Language Conformance & SSRF Matrix** (`.github/workflows/conformance.yml`).
- [x] **Android SDK CI** (`.github/workflows/android.yml`), including the Java tests.
- [x] All other workflows: `ci.yml`, `python.yml`, `go.yml`, `rust.yml`, `ios.yml`, `browser-e2e.yml`, and a dry run of `release.yml`.

## v0.2.7 manual gates

- [ ] Sign in with `flutter/example` on a physical Android device and an iPhone: complete, cancel, and restart the application. On Android, also end the process while the browser is open (`adb shell am kill`).
- [ ] Sign in with `examples/android-java` and `examples/php-cli` against a non-production issuer.
- [ ] Review of the ID token verification in Dart and PHP by a second maintainer: `dart/lib/src/jwt.dart`, `dart/lib/src/internal/signature.dart`, `php/src/Jwt/`.
- [x] Set the release date in `CHANGELOG.md`.

## Consumers with exact pins

- [ ] `tab-gl/AceID`: `gradle/libs.versions.toml` pins `cc.ace-base:ace-id-sdk-android` at `0.2.5`. Change it together with `ACE_ID_SDK_VERSION` in `tools/fetch-ace-id-sdk.sh` and the checksum file in `gradle/`, after the GitHub release exists.
- [ ] AIDC backend: pins the Rust crate at `0.2.6`. A normal Cargo requirement (`"0.2.6"`) accepts `0.2.7`, so `cargo update -p ace-id` is enough; an exact one (`"=0.2.6"`) has to be edited.

## Publishing the new packages

No workflow publishes them. Each step needs a maintainer account:

- [x] `ace_id`: `dart pub publish` in `dart/`. (0.2.7 is on pub.dev)
- [x] `ace_id_flutter`: `flutter pub publish` in `flutter/`, after `ace_id`, which it depends on. (first published as 0.2.8, 2027-01-01)
- [ ] `tab-gl/ace-id`: submit `https://github.com/tab-gl/aid-sdk` on Packagist once. It reads the `composer.json` at the root of this repository, which maps to `php/src/`, and takes the versions from the release tags. No mirror repository is needed.

---

# v0.2.6 release checklist

**Release state:** Feature-frozen `v0.2.6-rc.1` candidate verified across all automated CI gates on PR #21 (branch `arena/9156fd20-aid-sdk`). Ready to cut `v0.2.6-rc.1` after review; promote to stable `v0.2.6` only after the exact-release-commit and manual live-provider gates below are completed on `main`.

## Release Deliverables

- [Security Audit Report](docs/SECURITY-AUDIT-REPORT.md)
- [Cross-Language Conformance & Compatibility Report](docs/CONFORMANCE-REPORT.md)
- [Performance Benchmark & Package Verification Report](docs/BENCHMARK-REPORT.md)
- [Source-Extracted API Parity Matrix](docs/API-PARITY.md)
- [Error Specification](docs/ERROR-SPECIFICATION.md)
- [Security Architecture](docs/SECURITY-ARCHITECTURE.md)
- [Storage Security Guide](docs/STORAGE-SECURITY.md)
- [Migration Guide (0.2.5 -> 0.2.6)](docs/MIGRATION-0.2.5-TO-0.2.6.md)
- [Security Policy](SECURITY.md) · [Support Policy](SUPPORT.md)

## Automated Verification Record — 2026-12-15

### Local verification (`ace-id@0.2.6`, Node 22.22.3, Python 3.11.2)
- [x] `npm run typecheck`: 0 TypeScript errors (`tsc --noEmit`).
- [x] `npm test`: **484 passed, 1 skipped** across **39 test files** (including **139/139** shared OIDC/SSRF/differential conformance vectors in `test/conformance.test.ts` and **17/17** security/SSRF/concurrency/lifecycle cases in `test/security-and-reliability.test.ts`; optional live-issuer test skipped without env config).
- [x] `npm run verify`: all 6 ESM/CJS/DTS subpaths verified (`ace-id` 50, `ace-id/server` 22, `ace-id/react` 9, `ace-id/ui` 1, `ace-id/testing` 4, `ace-id/diagnostics` 1), SSR-safe construction passed, `check:parity` verified **14 capabilities across 4 SDKs + 139 shared vectors**, and all 7 gzip bundle budgets passed (`index.js` **36.2/45 kB**, `index.cjs` **36.4/45 kB**, `react/index.js` **3.4/4 kB**, `ui/index.js` **40.9/50 kB**, `server/index.js` **16.7/30 kB**, `diagnostics.js` **9.8/15 kB**, `testing/oidc-mock.js` **2.1/6 kB**).
- [x] Installed tarball verification (`npm pack` + `scripts/verify-installed-tarball.mjs` on `ace-id-0.2.6.tgz`): ESM/CJS/NodeNext `.d.ts`/`.d.cts`, SSR, PKCE, and tree-shaking (**16,022 B** named vs **114,201 B** namespace) all passed.
- [x] `npm audit` and `npm audit --omit=dev`: **0 vulnerabilities** (`jose` sole runtime dependency).
- [x] `npm run benchmark` & `scripts/diagnose.mjs --offline --json`: PKCE S256 **0.0974 ms**, ES256 verify **0.2203 ms**, `getSession()` **0.0008 ms**, `redact()` **0.0124 ms**, concurrent refresh coalescing **1:20**; offline diagnostics 5/5 passing.
- [x] Python SDK (`python/`): **158/158** `pytest` tests passed (`test_ace_id.py`, `test_conformance.py` 139/139, `test_security_and_reliability.py` 13/13 including live HTTP 302 redirect and DNS-rebinding tests).

### Native GitHub Actions CI verification (PR #21 — `arena/9156fd20-aid-sdk`)
- [x] **Node SDK CI** (`.github/workflows/ci.yml`): **PASS** across Node **20, 22, and 24**.
- [x] **Python SDK CI** (`.github/workflows/python.yml`): **PASS** across Python **3.10, 3.11, 3.12, and 3.13**.
- [x] **Go SDK CI** (`.github/workflows/go.yml`): **PASS** (`go vet ./...` + `go test -race -v ./...`, including 139 conformance vectors and live SSRF/redirect/DNS-rebinding tests) on Go **1.22 and 1.23**. *(Caught & fixed real `nbf: false` claim bug in `go/jwt.go`.)*
- [x] **Rust SDK CI** (`.github/workflows/rust.yml`): **PASS** (`cargo clippy --all-targets` + `cargo test --verbose`, including 139 conformance vectors and live SSRF/redirect/DNS-rebinding tests) on Rust **stable**. *(Caught & fixed real `nbf: false` claim bug in `rust/src/jwt.rs`.)*
- [x] **4-Language Conformance & SSRF Matrix** (`.github/workflows/conformance.yml`): **PASS** (TypeScript + Python + Go `-race` + Rust `clippy`/`test` executing all 139 shared vectors and SSRF suites together).
- [x] **Real Multi-Tab Chromium Playwright E2E** (`.github/workflows/browser-e2e.yml`): **PASS** (6/6 real multi-tab scenarios against built `dist/ace-id.global.js`: simultaneous refresh, single-use refresh-token rotation, cross-tab logout during slow refresh, browser sleep/wake `visibilitychange`, storage `QuotaExceededError` fallback, and tab closure while holding a Web Lock).
- [x] **Android SDK CI** (`.github/workflows/android.yml`): **PASS**.
- [x] **iOS SDK CI** (`.github/workflows/ios.yml`): **PASS**.
- [x] **Release dry-run build** (`.github/workflows/release.yml`): npm pack & consumer verification + Android AAR build & test **PASS** (Swift Package archive runs on macOS runner).

## Pre-GA Manual & Exact-Release-Commit Gates

- [ ] Run an interactive authorization-code sign-in against a non-production live OIDC issuer in headed Chrome, Edge, Firefox, and Safari, plus physical mobile and assistive-technology checks for `ace-id/ui`.
- [ ] Merge PR #21 into `main` and confirm all workflows (`ci.yml`, `python.yml`, `go.yml`, `rust.yml`, `android.yml`, `ios.yml`, `conformance.yml`, `browser-e2e.yml`, `release.yml`) pass on the exact merged `main` commit SHA.
- [ ] Re-run `npm audit` and `npm audit --omit=dev` on the exact release commit; require **0 vulnerabilities** or record explicit maintainer approval for any newly disclosed advisory.
- [ ] Publish `v0.2.6-rc.1` pre-release tag first if conducting external staging validation, then dispatch `.github/workflows/release.yml` from `main` for stable `v0.2.6` (confirming npm Trusted Publishing, signed Android v0.2.6 Central staging bundle if publishing Android, `SHA256SUMS`, and Swift Package archive).

Do not retarget or overwrite an existing version tag, reuse an npm version, or publish from a feature branch.
