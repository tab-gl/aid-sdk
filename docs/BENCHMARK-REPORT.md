# Performance Benchmark & Package Verification Report — Ace ID v0.2.6

**Measured on:** 2026-12-15  
**Runtime:** Node.js `v22.22.3` (Linux x86_64)  
**Reproduce locally:** `npm run verify && npm run benchmark`

---

## 1. Core Operation Benchmarks (`scripts/benchmark.mjs`)

| Operation | Iterations | Avg Latency (ms) | Throughput (ops/sec) |
| --- | ---: | ---: | ---: |
| PKCE `S256` (`createCodeVerifier` + Web Crypto SHA-256 challenge) | 500 | `0.0974` | `10,265` |
| ID token `ES256` signature & claim verification (warm JWKS) | 500 | `0.2203` | `4,539` |
| `AID.getSession()` (cached storage hit) | 5,000 | `0.0008` | `1,243,506` |
| `redact()` (structured object + embedded JWT scrubbing) | 2,000 | `0.0124` | `80,747` |
| Concurrent refresh coalescing (20 callers -> 1 `/token` POST) | 50 | `0.1797` | `5,565` |

- **Single-flight refresh verification:** `70` outbound `/token` POST requests for `1,400` concurrent refresh callers (**exact `1:20` coalescing ratio**, zero duplicate token redemptions).
- **Architecture takeaway (TypeScript vs. Rust/WASM for browser core):** Every cryptographic and session hot path already executes in **0.0008 ms – 0.22 ms** using native browser Web Crypto APIs (`SubtleCrypto`) and zero-copy JS objects. Replacing the TypeScript browser core with Rust/WASM would add WASM binary download/compilation overhead and JS-WASM boundary serialization cost without improving end-user latency, since real OIDC latency is dominated by network RTT to the identity provider.

---

## 2. Bundle-Size Budget Verification (`scripts/check-bundle-size.mjs`)

All 7 ESM/CJS subpath budgets pass with comfortable headroom:

| Artifact | Gzip Size | CI Budget | Raw Size | Headroom |
| --- | ---: | ---: | ---: | ---: |
| `dist/index.js` (`ace-id` ESM) | `36.2 kB` | `45 kB` | `158.3 kB` | `8.8 kB` |
| `dist/index.cjs` (`ace-id` CJS) | `36.4 kB` | `45 kB` | `159.6 kB` | `8.6 kB` |
| `dist/react/index.js` (`ace-id/react`) | `3.4 kB` | `4 kB` | `11.8 kB` | `0.6 kB` |
| `dist/ui/index.js` (`ace-id/ui`) | `40.9 kB` | `50 kB` | `77.9 kB` | `9.1 kB` |
| `dist/server/index.js` (`ace-id/server`) | `16.7 kB` | `30 kB` | `66.8 kB` | `13.3 kB` |
| `dist/diagnostics.js` (`ace-id/diagnostics`) | `9.8 kB` | `15 kB` | `34.8 kB` | `5.2 kB` |
| `dist/testing/oidc-mock.js` (`ace-id/testing`) | `2.1 kB` | `6 kB` | `6.7 kB` | `3.9 kB` |
| `dist/ace-id.global.js` (IIFE CDN build) | — | — | `213.3 kB` | — |

---

## 3. Reproducible Package & Tree-Shaking Verification

Verified from a freshly packed npm tarball installed into an isolated consumer directory (`npm pack` + `scripts/verify-installed-tarball.mjs`):

- **Tarball:** `ace-id-0.2.6.tgz`
- **Export surface verified (ESM & CommonJS + NodeNext `.d.ts`/`.d.cts`):**
  - `ace-id`: 50 exports
  - `ace-id/server`: 22 exports
  - `ace-id/react`: 9 exports
  - `ace-id/ui`: 1 export
  - `ace-id/testing`: 4 exports
  - `ace-id/diagnostics`: 1 export
- **SSR safety:** Root ESM and CJS entries import and construct `AID` cleanly in Node.js with an explicit `MemoryStorage` adapter without touching browser globals or leaking open handles.
- **Tree-shaking measurement:** Named import (`createCodeVerifier`) bundles to **`16,022 B`** versus **`114,201 B`** for a full namespace import (**86.0% reduction**).
- **Runtime dependency audit:** Sole runtime dependency is `jose`; `npm audit` and `npm audit --omit=dev` both report **`0 vulnerabilities`**.
- **Diagnostics CLI:** `node scripts/diagnose.mjs --issuer https://id.example.com --client-id demo --redirect-uri https://app.example.com/callback --offline --json` exits `0` with `5/5` checks passing and zero secret output.
