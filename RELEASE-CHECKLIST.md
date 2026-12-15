# v0.2.6 release checklist

**Release state:** v0.2.6 stable-hardened candidate ready for PR review and CI validation on `main`. Do not publish until the exact-release-commit and manual gates below are satisfied.

## Verification record — 2026-12-15

- [x] `npm test` on Node 22.22.3 with Vitest 4.1.12: **440 passed, 1 skipped** across **39 test files** (including **98/98** shared OIDC conformance vectors in `test/conformance.test.ts` and **14/14** security/concurrency/lifecycle/fuzz cases in `test/security-and-reliability.test.ts`; the optional live-issuer test is skipped without configuration).
- [x] `npm run typecheck` passed cleanly (`tsc --noEmit`).
- [x] `npm run verify` passed: ESM and CommonJS entry points (`ace-id` 50 exports, `ace-id/server` 22, `ace-id/react` 9, `ace-id/ui` 1, `ace-id/testing` 4, `ace-id/diagnostics` 1), NodeNext `.d.ts`/`.d.cts` declarations, SSR import/construction with explicit storage, automated cross-language parity (`npm run check:parity`: **14 capabilities across 4 SDKs + 98 shared vectors**), and all 7 bundle budgets (`index.js` **35.0 kB / 45 kB**, `index.cjs` **35.2 kB / 45 kB**, `react/index.js` **3.4 kB / 4 kB**, `ui/index.js` **40.9 kB / 50 kB**, `server/index.js` **15.5 kB / 30 kB**, `diagnostics.js` **8.7 kB / 15 kB**, `testing/oidc-mock.js` **2.1 kB / 6 kB**).
- [x] Clean-consumer installed tarball check (`npm pack` + `scripts/verify-installed-tarball.mjs` on `ace-id-0.2.6.tgz`): all 6 public subpaths loaded in ESM and CommonJS; explicit-storage SSR construction and Web Crypto PKCE generation passed in both; NodeNext resolved `.d.ts`/`.d.cts` declarations for every subpath; tree-shaking produced a **13,853 B** named `createCodeVerifier` bundle versus a **111,774 B** namespace bundle.
- [x] Full `npm audit` and `npm audit --omit=dev`: **0 vulnerabilities**; sole runtime dependency remains `jose`.
- [x] `npm run benchmark` & `node scripts/diagnose.mjs --offline --json` verified: PKCE S256 **0.11 ms** (9,023 ops/s), ES256 ID token verify **0.28 ms** (3,626 ops/s), cached `getSession()` **0.0011 ms** (883,414 ops/s), `redact()` **0.0129 ms** (77,278 ops/s), single-flight refresh coalescing verified **1:20** (70 POSTs for 1,400 concurrent callers).
- [x] Python SDK (`python/`): installed editable in Python 3.11.2 with `cryptography` and `pytest`; **116/116** tests passed (`test_ace_id.py` 6/6, `test_conformance.py` 98/98 shared vectors, `test_security_and_reliability.py` 12/12 security/SSRF/concurrency/fuzz cases).
- [ ] Go SDK (`go/`): run `go vet ./...` and `go test -race -v ./...` (including `go/conformance_test.go`) in `.github/workflows/go.yml` (Go toolchain is not installed in the local sandbox; static signature & syntax audit passed with 0 issues).
- [ ] Rust SDK (`rust/`): run `cargo clippy --all-targets` and `cargo test --verbose` (including `rust/tests/conformance.rs`) in `.github/workflows/rust.yml` (Rust toolchain is not installed in the local sandbox; static signature, export, MSRV-1.75 & syntax audit passed with 0 issues).
- [ ] Run an authorization-code sign-in against a non-production live issuer/client and headed Chrome/Edge/Firefox/Safari + real mobile/assistive-technology checks.

## Exact release commit gates

- [ ] Run the Node CI matrix, Python CI, Go CI, Rust CI, Android CI, iOS CI, and `release.yml` on the exact merged `main` commit SHA.
- [ ] Re-run `npm audit` and `npm audit --omit=dev` on the exact release commit; require **0 vulnerabilities** or record maintainer approval for any newly disclosed advisory.
- [ ] Inspect the exact `ace-id-0.2.6.tgz` contents and verify clean-consumer install, ESM/CJS, types, SSR, and tree-shaking.
- [ ] Confirm npm Trusted Publishing is configured for `ace-id` (`tab-gl/aid-sdk` / `release.yml`), upload the signed Android v0.2.6 Central staging bundle if releasing Android, and dispatch `.github/workflows/release.yml` from `main` after all checks pass.
- [ ] Verify the `0.2.6` tag, release assets, `SHA256SUMS`, and iOS workflow run.

Do not retarget or overwrite an existing version tag, reuse an npm version, or publish from a feature branch.
