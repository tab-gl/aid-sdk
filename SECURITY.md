# Security Policy

## Supported Versions

Security fixes are released for the latest stable minor line across all official Ace ID SDKs (TypeScript/JavaScript, Python, Go, Rust, Dart, Flutter, PHP, Android/Kotlin, iOS/Swift).

| Version | Status | Security Fixes |
| --- | --- | --- |
| `0.2.x` (`0.2.7`+) | Active stable | Yes |
| `< 0.2.7` | Superseded | Upgrade to `0.2.7` |

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via one of:

1. **GitHub Security Advisories**: Use the repository's **Security → Advisories → Report a vulnerability** workflow on `tab-gl/aid-sdk`.
2. **Direct security contact**: Email `security@ace-base.cc` with:
   - Affected SDK language(s) and exact version(s)
   - Minimal reproduction steps or proof-of-concept
   - Impact assessment (e.g., token exposure, SSRF, open redirect, JWT bypass, session fixation)

### Response Targets

- **Acknowledgement**: within 48 hours
- **Initial triage & severity rating**: within 5 business days
- **Coordinated disclosure**: we work with reporters to ship a patched release and publish a GitHub Security Advisory once fixes are verified across all affected SDK languages

## Security Design Guarantees

Every Tier-1 Ace ID SDK (TypeScript/JS, Python, Go, Rust, Dart, PHP) is independently tested against the shared conformance suite (`conformance/oidc-vectors.json`) and enforces:

- **Authorization Code + PKCE (`S256`) only**: implicit and password grants are never used.
- **Asymmetric JWS allowlist only**: `alg: "none"`, `HS*`, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), and `crit` extensions are unconditionally rejected.
- **SSRF protection on OIDC metadata & JWKS**: rejects private IPv4/IPv6 ranges (RFC 1918, ULA `fc00::/7`), CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.169.254`, `fe80::/10`, `metadata.google.internal`), unspecified/multicast addresses, IPv4-mapped IPv6 bypasses, URL credentials/fragments, and non-loopback HTTPS issuers pivoting to loopback endpoints.
- **Open-redirect & callback parameter-pollution defenses**: strict origin/path validation, duplicate OAuth parameter rejection, control-character rejection, and injected `redirect_uri` rejection.
- **Secret-safe errors & logs**: `AIDError` messages/details/recovery hints and structured logs scrub standalone/embedded JWTs, `Bearer`/`Basic` tokens, sensitive keys, and URL query/fragment secrets.
- **Tenant/client session isolation & rotation-safe refresh**: persisted sessions are stamped with `(issuer, clientId)` and refreshed through single-flight + Web Locks coordination.
- **Server-side BFF encryption**: `sealPayload` / `openPayload` use authenticated AES-256-GCM with HKDF-SHA-256 key derivation and random nonces.

See [docs/SECURITY-ARCHITECTURE.md](./docs/SECURITY-ARCHITECTURE.md) and [docs/STORAGE-SECURITY.md](./docs/STORAGE-SECURITY.md) for threat-model details and deployment guidance.
