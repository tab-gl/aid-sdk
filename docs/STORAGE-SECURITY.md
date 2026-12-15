# Browser Storage Threat Model & Recommendations

`ace-id` separates token storage from authentication logic via the `AIDStorage` interface so applications can choose the right trade-off between user experience and XSS blast radius.

## Storage options compared

| Storage strategy | Persists across reload | Persists across tabs | Readable by injected JS (XSS) | Recommended use |
| --- | --- | --- | --- | --- |
| **`ace-id/server` HttpOnly encrypted cookie (BFF)** | Yes | Yes | **No** (HttpOnly) | Highest-security web apps, Next.js App Router, Remix, Hono, Node/Go/Python/Rust servers |
| **`MemoryStorage`** | No (re-auth / silent recovery needed) | No | Only inside closure / runtime memory | High-sensitivity SPAs that prefer shortest credential lifetime |
| **`SessionStorage`** *(browser default)* | Yes (same tab) | No | Yes | General-purpose SPAs where each tab is isolated |
| **`LocalStorage`** | Yes | Yes | Yes | Multi-tab SPAs that explicitly need shared persistence across browser restarts |
| **`createSafeBrowserStorage()`** | Best-effort | Depends on preference | Depends on backend | Embedded views, Safari private mode, or SSR-rendered apps where Web Storage may throw |

## XSS & browser storage risks

1. **Any JavaScript executing in your origin can read `localStorage` and `sessionStorage`.**
   If your application suffers a Cross-Site Scripting (XSS) vulnerability, an attacker can exfiltrate stored access tokens or refresh tokens from Web Storage.
2. **Defense in depth is mandatory for browser SPAs:**
   - Enforce a strict **Content Security Policy (CSP)** without `'unsafe-inline'` or untrusted script origins.
   - Use **short-lived access tokens** and **rotating refresh tokens** with reuse detection on the identity provider.
   - Keep `ace-id` cross-tab sync metadata-only: `BroadcastChannel` never transmits tokens or secrets; tabs only notify peers to re-read from shared storage.
   - Restrict Bearer token attachment to allowlisted API origins using `client.createAuthorizedFetch({ allowedOrigins: ['https://api.example.com'] })` so tokens are never sent to third-party origins.
   - Prefer **`ace-id/server`** (or the Go/Python/Rust server SDKs) with AES-256-GCM sealed, `HttpOnly`, `Secure`, `SameSite=Lax` cookies whenever you control a backend.

## Never expose client secrets in browser or mobile code

Public clients (SPAs, mobile apps, desktop apps) must use Authorization Code + PKCE (`S256`) without a client secret. Confidential client credentials (`clientSecret`) belong strictly in trusted server environments (`ace-id/server`, Python `AIDServer`, Go `ServerClient`, Rust `AidServer`).
