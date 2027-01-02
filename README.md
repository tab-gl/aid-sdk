# Ace ID SDK

JavaScript/TypeScript, Python, Go, Rust, Dart, Flutter, PHP, Ruby, Kotlin Multiplatform, JVM, Android, and iOS SDKs for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE.

**Documentation:** [docs.ace-base.cc/projects/ace-id-sdk](https://docs.ace-base.cc/projects/ace-id-sdk)  
**Source:** [tab-gl/aid-sdk](https://github.com/tab-gl/aid-sdk)

## Release target: v0.2.9

The coordinated v0.2.9 artifacts are built and validated by CI, a shared **154-vector cross-language OIDC conformance suite** (`conformance/oidc-vectors.json`), an automated source-verified [API Parity Report](docs/API-PARITY.md), and the main-only release workflow. npm publication uses provenance; Android Maven Central publication is user-managed after staging; the iOS deliverable is a tagged Swift source archive (not a binary framework). Python, Go, Rust, Dart, Flutter, and PHP SDKs live in `python/`, `go/`, `rust/`, `dart/`, `flutter/`, and `php/` with dedicated CI workflows.

**Key documentation:**
- [Security Architecture & Production Guide](docs/SECURITY-ARCHITECTURE.md) (Mermaid sequence diagrams, threat model, framework presets, provider compatibility matrix, deployment checklist)
- [Cross-Language Error Specification](docs/ERROR-SPECIFICATION.md)
- [API-Surface & Conformance Parity Report](docs/API-PARITY.md)
- [Migration Guide: v0.2.5 → v0.2.6](docs/MIGRATION-0.2.5-TO-0.2.6.md) (v0.2.9 adds the device grant and related features with no breaking changes)
- [Browser Storage Security](docs/STORAGE-SECURITY.md)
- [Roadmap: Protocol Hardening & Ruby / KMP / JVM Expansion](docs/ROADMAP.md)
- [Security Policy](SECURITY.md) · [SDK Support Policy](SUPPORT.md) · [Release Checklist](RELEASE-CHECKLIST.md)

| Platform | v0.2.9 artifact / path |
| --- | --- |
| JavaScript / TypeScript | `ace-id@0.2.9` on [npm](https://www.npmjs.com/package/ace-id) |
| Python (3.10+) | [`python/`](python/README.md) (`pip install ace-id`) |
| Go (1.22+, zero external deps) | [`go/`](go/README.md) (`github.com/tab-gl/aid-sdk/go`) |
| Rust (1.75+, async Tokio) | [`rust/`](rust/README.md) (crate `ace-id`) |
| Dart (3.4+) | [`dart/`](dart/README.md) (package `ace_id`) |
| Flutter (3.22+, Android and iOS) | [`flutter/`](flutter/README.md) (package `ace_id_flutter`) |
| PHP (8.2+) | [`php/`](php/README.md) (package `tab-gl/ace-id`) |
| Ruby (3.2+) | [`ruby/`](ruby/README.md) (gem `ace-id`) |
| Kotlin Multiplatform (JVM target) | [`kmp/`](kmp/README.md) (`cc.ace-base:ace-id-kmp`) |
| JVM (Java 17+) | [`jvm/`](jvm/README.md) (`cc.ace-base:ace-id-jvm`) |
| Android (Kotlin and Java) | `ace-id-sdk-android-0.2.9.aar`; Maven Central staging/publish workflow |
| iOS (Swift Package) | [Swift Package Index](https://swiftpackageindex.com/tab-gl/aid-sdk) · `0.2.9` source tag and archive; no binary framework |

## JavaScript / TypeScript

```bash
npm install ace-id@0.2.9
```

Node.js runtimes require Node 20 or newer for the global Web Crypto API. Browser use requires Web Crypto in a secure context (HTTPS or localhost).

Basic browser setup:

```ts
import { AID } from "ace-id";

const aid = new AID({
  issuer: "https://identity.ace-base.cc",
  clientId: "your-public-client-id",
  redirectUri: "https://app.example.com/callback",
});

await aid.signIn();

// Call on the registered callback route.
const session = await aid.handleCallback();
console.log(session.user);
```

### Popup sign-in

`signInWithPopup()` uses the same Authorization Code + PKCE flow while leaving the current page open. It opens a blank popup synchronously (call it directly from a user click), then navigates it to the issuer. Keep popup relay and top-level redirect exchange on separate callback routes. Because each `AID` client has one `redirectUri`, configure one client per route:

```ts
const common = { issuer: "https://identity.example.com", clientId: "your-public-client-id" };
const popupClient = new AID({
  ...common,
  redirectUri: "https://app.example.com/auth/popup-callback",
});
const redirectClient = new AID({
  ...common,
  redirectUri: "https://app.example.com/auth/redirect-callback",
});

// In the app's sign-in button:
const session = await popupClient.signInWithPopup({ prompt: "select_account" });
console.log(session.user);

// On the popup-only callback route:
await popupClient.handlePopupCallback();

// If popups are blocked, offer this explicit redirect fallback instead:
await redirectClient.signIn({ returnTo: "/dashboard" });

// On the redirect-only callback route:
const redirectedSession = await redirectClient.handleCallback();
```

Use the same storage configuration for both clients so the app reads the session produced by either flow. The opener validates the callback origin/path, state and optional OIDC `iss` response parameter, exchanges the code once, verifies the ID token, and stores the session. The popup relays only the callback URL through a source- and origin-checked `postMessage` handshake; tokens are never sent between windows. `handlePopupCallback()` closes the popup after the opener reports completion. Keep each callback page on its registered origin/path and avoid stripping its query before the SDK handles it. Closing the popup cancels the attempt, and a late token response cannot create a session. Call `cancelPopupSignIn()` to cancel an in-progress popup from the host UI; it returns `false` when no popup flow is active. Refreshing or navigating the opener while a popup is pending also cancels the attempt and closes the popup. Popups are not a good mobile default, and browser `Cross-Origin-Opener-Policy` settings can sever the opener connection. A runnable static [popup demo, setup guide and browser test record](examples/popup/README.md) are included.

### Device sign-in (TVs, CLI, second screens)

`requestDeviceAuthorization()` / `pollDeviceToken()` / `cancelDeviceAuthorization()` implement the OAuth 2.0 Device Authorization Grant (RFC 8628): show the grouped `formattedUserCode` (`ABCD-1234`), poll with first-class `Pending` / `SlowDown` / `ApprovedOnPhone` states, and land in the same stored, verified session as the browser flows — including GitHub-style approval where the signed-in Ace ID app confirms with a number match. See [docs/DEVICE-FLOW.md](docs/DEVICE-FLOW.md) for the exact HTTP exchange, and `examples/browser-typescript/device.ts` for a runnable screen.

```ts
const device = await aid.requestDeviceAuthorization();
showCode(device.formattedUserCode, device.verificationUriComplete);
const session = await aid.pollDeviceToken(device, {
  onPoll: (update) => renderWaiting(update.status),
});
```

The SDK's optional `ace-id/ui` subpath provides a framework-agnostic sign-in sheet with configurable provider buttons; the issuer still controls account selection and consent. Pass supported OIDC hints such as `prompt` or `loginHint` through authorization options. If your issuer documents a provider-selection parameter, pass it with `additionalParameters` (there is no universal OIDC `provider` parameter). The React adapter also exposes `signInWithPopup()` and `handlePopupCallback()` through `useAceIDActions()`.

### Framework-agnostic authentication sheet

`createAuthSheet()` mounts a responsive, accessible sheet without React, a CSS import, a font CDN, or a provider-specific authentication dependency. It uses Figtree, stepped pixel corners, and square provider buttons. Desktop sign-in starts with the SDK popup flow; if the browser blocks the popup, the sheet automatically falls back to the redirect client. Narrow mobile viewports use redirect by default (`mobileAuth: "popup"` opts back into popup mode).

Configure separate clients for the popup relay and top-level redirect callback routes, and share their storage. The SDK remains responsible for PKCE, state, nonce, callback validation, code exchange, token verification, and session storage; provider passwords are never entered into the sheet.

```ts
import { AID } from "ace-id";
import { createAuthSheet } from "ace-id/ui";

const common = {
  issuer: "https://identity.example.com",
  clientId: "your-public-client-id",
};
const popupClient = new AID({
  ...common,
  redirectUri: "https://app.example.com/auth/popup-callback",
});
const redirectClient = new AID({
  ...common,
  redirectUri: "https://app.example.com/auth/redirect-callback",
});

const sheet = createAuthSheet({
  client: popupClient,
  redirectClient,
  returnTo: "/dashboard",
  brand: { name: "Northstar", eyebrow: "NORTHSTAR WORKSPACE", logoUrl: "/brand-mark.svg" },
  theme: { accent: "#c9f36b", border: "#202833", colorScheme: "light" },
  providers: [
    {
      id: "google",
      label: "Continue with Google",
      icon: "google",
      // Use the provider-selection hint documented by your issuer.
      authorizationOptions: { additionalParameters: { kc_idp_hint: "google" } },
    },
    {
      id: "company-sso",
      label: "Continue with company SSO",
      icon: { text: "SSO" },
      authorizationOptions: { additionalParameters: { connection: "company" } },
    },
  ],
  onSuccess: ({ user }) => renderSignedIn(user),
  onCancel: (reason) => reportSignInCancelled(reason),
  onError: (error) => reportSignInError(error),
});

document.querySelector("#sign-in")?.addEventListener("click", () => sheet.open());
// When the host application no longer needs it: sheet.destroy();
```

`client` must use the popup-only callback route (call `handlePopupCallback()` there); `redirectClient` must use the top-level callback route (call `handleCallback()` there). Configure both with the same storage so either successful flow updates the same session. Use the provider hints supported by your issuer—provider IDs are not standardized by OIDC. Built-in icons are `google`, `apple`, `microsoft`, `github`, `email`, and `key`; custom providers can use `{ text: "SSO" }` or `{ src: "/provider.svg" }`. `theme` accepts light/dark palettes and color overrides; `brand` accepts a name, eyebrow, and HTTPS or same-origin logo. The bundled Figtree font is licensed under OFL-1.1 (see `FONT-LICENSE.txt`). Closing the sheet during a popup attempt cancels it; closing the sign-in popup or declining at the provider displays the cancellation state. The sheet's success, error, loading, and cancellation states are exposed to assistive technology and through the controller's `state` property.

Session state, expiry events, introspection, authorized fetch, refresh and profile:

```ts
const stop = aid.onAuthStateChange((state) => {
  switch (state.status) {
    case "authenticated": return renderDashboard(state.session.user);
    case "refreshing": return showRefreshingBadge();
    case "expiring": return warnExpiring();
    case "expired": return refreshOrPrompt();
    case "refresh-failed": return showRetry(state.error);
    case "unauthenticated": return renderSignIn();
  }
});

aid.on("expiring", ({ expiresInSeconds }) => notify(`Expiring in ${expiresInSeconds}s`));
aid.on("tabSync", ({ event }) => console.log("Synced across tabs:", event));

const info = aid.introspectSession();           // token-free session health & metadata
const claims = await aid.getVerifiedIdTokenClaims();
const session = await aid.recoverSession();     // offline-aware silent recovery
const apiFetch = aid.createAuthorizedFetch({ allowedOrigins: ["https://api.example.com"] });
const res = await apiFetch("https://api.example.com/me");

const token = await aid.getValidAccessToken();  // refreshes when needed
const user = await aid.fetchUserProfile();      // UserInfo, single-flight + subject-checked
```

See also: [Storage Security Guide](docs/STORAGE-SECURITY.md) · [Security Audit Report](docs/SECURITY-AUDIT-REPORT.md) · [Conformance Report](docs/CONFORMANCE-REPORT.md) · [Benchmark Report](docs/BENCHMARK-REPORT.md) · [API Parity Matrix](docs/API-PARITY.md) · [Migration 0.2.5 -> 0.2.6](docs/MIGRATION-0.2.5-TO-0.2.6.md) · [Vite + React example](examples/vite-react/main.tsx)

## Python, Go, and Rust SDKs

All three server/CLI SDKs implement the same OIDC Authorization Code + PKCE (`S256`) public client (`AID` / `Client` / `AidClient`), confidential HTTP Basic server client (`AIDServer` / `ServerClient` / `AidServerClient`), asymmetric-only JWKS verification, single-flight refresh and profile deduplication, AES-256-GCM sealed session payloads, and redacted logging:

- **Python (`python/`)**: `pip install ace-id` — see [`python/README.md`](python/README.md)
- **Go (`go/`)**: `go get github.com/tab-gl/aid-sdk/go@v0.2.9` (zero external dependencies) — see [`go/README.md`](go/README.md)
- **Rust (`rust/`)**: `ace-id = "0.2.9"` (async Tokio + `rustls`) — see [`rust/README.md`](rust/README.md)

## Dart, Flutter and PHP

The Dart and PHP SDKs have the same public client (`AidClient`) and confidential server client (`AidServerClient`) as the SDKs above, and run the same conformance vectors. Each is published under its own registry:

- **PHP (`php/`)** — command-line tools and web backends: `composer require tab-gl/ace-id` ([Packagist](https://packagist.org/packages/tab-gl/ace-id)) · see [`php/README.md`](php/README.md)
- **Dart (`dart/`)** — servers, command-line tools and desktop applications: `dart pub add ace_id` (pub.dev) · see [`dart/README.md`](dart/README.md)
- **Flutter (`flutter/`)** — adds the system browser session, Keychain/Keystore storage and an observable session state to the Dart SDK: `flutter pub add ace_id_flutter` (pub.dev) · see [`flutter/README.md`](flutter/README.md)

```dart
final aceId = AceIdFlutter(const AidConfig(
  issuer: 'https://identity.ace-base.cc',
  clientId: 'your-public-client-id',
  redirectUri: 'com.example.app:/callback',
));

await aceId.restoreSession();
final result = await aceId.signIn();
```

```php
$client = new AidClient(new AidConfig(
    issuer: 'https://identity.ace-base.cc',
    clientId: 'your-public-client-id',
    redirectUri: 'http://127.0.0.1:8080/callback',
));

$request = $client->createAuthorizationRequest();
// Open $request->authorizationUrl, then pass on the URL that the browser returns to:
$result = $client->handleCallback($callbackUrl);
```

## JavaScript entry points

Entry points: `ace-id` (browser/Node), `ace-id/ui` (framework-agnostic browser sheet), `ace-id/react`,
`ace-id/server`, `ace-id/diagnostics`, `ace-id/testing`. Each is
independently tree-shakeable with a size budget enforced in CI. Use
`ace-id/server` only in trusted server runtimes. Never expose a client secret
in browser or mobile code.

More: [API reference](https://docs.ace-base.cc/projects/ace-id-sdk-api) · [React](https://docs.ace-base.cc/projects/ace-id-sdk-react) ·
[Server and SSR](https://docs.ace-base.cc/projects/ace-id-sdk-server) · [Errors](https://docs.ace-base.cc/projects/ace-id-sdk-errors) ·
[Examples](https://docs.ace-base.cc/projects/ace-id-sdk-examples) · [Changelog](CHANGELOG.md) · [Online changelog](https://docs.ace-base.cc/projects/ace-id-sdk-changelog) ·
[Migrating to 0.2.4](https://docs.ace-base.cc/projects/ace-id-sdk-migration)

## Post-login redirects

`signIn({ returnTo })` accepts a path (`/dashboard`) or an absolute URL on the registered redirect URI origin. The SDK validates the value before redirecting to the provider, keeps it in the authorization transaction, and returns it from `handleCallback()` — also exposed as `useAuth().returnTo` by the React adapter. The SDK never navigates after the callback: routing stays with the host application. Off-origin, protocol-relative, credentialed or non-HTTP values are rejected with a `CONFIGURATION_ERROR`.

## Token and session behaviour

`expires_in` is only RECOMMENDED by RFC 6749 §5.1, so the SDK never invents a lifetime. A token response without `expires_in` keeps `expiresAt` undefined and records `obtainedAt` instead. `getValidAccessToken()` then reuses that token for `unknownExpiryRefreshIntervalMs` (default 60 seconds) before requesting a new one, which bounds refreshes to one per interval instead of one per call and keeps refresh-token rotation intact. `isAuthenticated()` stays conservative and reports `false` when the expiry is unknown.

ID token verification keeps one remote JWK set per `jwks_uri` for the life of the process, so repeated verifications no longer re-fetch the issuer's keys. Rotated signing keys are picked up after a 5-second refetch cooldown; call `clearJwksCache()` to drop the cache explicitly.

Discovery documents (512 KiB) and token responses (1 MiB) are read with a size limit and rejected when exceeded. A refresh or callback that completes after `signOut()` does not recreate the session. The request timeout also covers reading the response body, so a stalled body aborts instead of hanging.

`useAuth().refresh()` (React) now refreshes tokens through the client and returns a promise; it no longer only re-reads local state. The server `refresh` handler clears the session cookie only on a definitive `401`; a network error, timeout or provider outage keeps the user signed in so they can retry.

Discovery documents are cached per client for five minutes with issuer isolation and single-flight misses. The server client caches its discovery document for one hour and re-reads it afterwards; call `invalidateDiscovery()` to force a re-fetch. Retries with exponential backoff apply to idempotent requests only — never to an authorization-code exchange or a refresh, where a retry can burn a single-use code or invalidate a rotating token. Callback URLs must match the registered origin **and** path, and duplicated authorization parameters are refused.

## Diagnostics and logging

```ts
const report = await aid.validateConfiguration();
if (!report.ok) console.table(report.checks.filter((c) => c.status !== "pass"));

const aid = new AID({ ...config, logger: (entry) => telemetry(entry.event, entry.context) });
```

`validateConfiguration()` checks the issuer, redirect URI, PKCE, JWKS, signing
algorithms, refresh grant, UserInfo and logout, without throwing. Log entries are
redacted: tokens, codes, secrets, nonces and JWT-shaped strings never reach a
sink. Without a `logger` or `debug: true`, the SDK logs nothing.

## Android (Maven Central)

Use after the v0.2.9 Maven Central publication has completed:

```kotlin
dependencies {
    implementation("cc.ace-base:ace-id-android:0.2.9")
}
```

## Android quick start

```kotlin
val aceID = AceID(
    issuer = "https://identity.ace-base.cc",
    clientId = "your-public-client-id",
    redirectUri = "com.example.app:/oauth/callback",
)

aceID.authState.collect { state ->
    when (state) {
        is AidSessionState.Authenticated -> showDashboard(state.account)
        AidSessionState.Unauthenticated -> showSignIn()
        AidSessionState.Expired -> refreshOrPrompt()
        is AidSessionState.RefreshFailed -> showRetry(state.error)
    }
}
```

`login()` suspends until the callback returns, the transaction survives process
death (`hasPendingAuthorization()`), refreshes are single-flight, and
`AidNetworkPolicy` bounds timeouts and retries. Optional biometric session unlock
is available through `androidx.biometric`. Full guide:
[Android guide](https://docs.ace-base.cc/projects/ace-id-sdk-android).

For a second screen, request a device code, show it, and poll until the person
approves it on their phone — the session then behaves like any other sign-in.
`signOut()` revokes the refresh token by default (`revoke = false` to skip) and
reports the provider's answer through `lastSignOutRevoked`. Opt-in DPoP
(`dpop = true`), PAR when the provider advertises it, `importSession()`,
expiry observability (`sessionInfo`) and observer-armed proactive refresh
(`refreshAheadSeconds`) match the other SDKs:

```kotlin
val authorization = aceID.requestDeviceAuthorization()
statusText.text = authorization.formattedUserCode
val session = aceID.pollDeviceToken(context, authorization, onPoll = { update ->
    if (update.status == AidDevicePollStatus.SLOW_DOWN) showWaitingLonger()
})
showDashboard(session.user)
```

### Java

Every suspend function has a form that takes a callback, delivered on the main
thread, and a `...Future` form that returns a `CompletableFuture` (API 24+).
`AceID.Builder` replaces named arguments, and `observeSession()` replaces
`StateFlow`:

```java
AceID aceID = new AceID.Builder(
        "https://identity.ace-base.cc",
        "your-public-client-id",
        "com.example.app:/oauth/callback")
        .build();

aceID.handleCallback(this, callbackUrl, new AidResultCallback<AidSession>() {
    @Override
    public void onSuccess(@NonNull AidSession session) {
        showDashboard(session.getUser());
    }

    @Override
    public void onError(@NonNull Throwable error) {
        showRetry(error);
    }
});
```

Complete activity: [`examples/android-java/LoginActivity.java`](examples/android-java/LoginActivity.java).

## Native SDKs

- [Android SDK guide](https://docs.ace-base.cc/projects/ace-id-sdk-android)
- [iOS Swift Package](https://docs.ace-base.cc/projects/ace-id-sdk#install) · [Swift Package Index](https://swiftpackageindex.com/tab-gl/aid-sdk)
- [React guide](https://docs.ace-base.cc/projects/ace-id-sdk-react)
- [Server, Next.js, and SSR guide](https://docs.ace-base.cc/projects/ace-id-sdk-server)

## Security

The SDK uses Authorization Code with PKCE S256 and validates the authorization transaction. Accepted ID-token signing algorithms are `RS`/`PS`/`ES` with a three-digit size (for example `RS256`, `ES384`) and `EdDSA`; configuration validation rejects anything else. Issuer comparison ignores a trailing slash on every platform, and `http://[::1]` is accepted alongside `localhost` and `127.0.0.1` for local development only. Step-up parameters are requests to the identity provider, not proof of MFA or a risk decision. Enforce permissions and sensitive actions on the server.

### Step-up authentication

Request stronger or fresher authentication by passing OIDC parameters to `signIn()`:

```ts
await aid.signIn({ maxAge: 0, returnTo: "/settings/security" }); // force re-authentication
// On the callback route:
const { returnTo } = await aid.handleCallback();
```

What the SDK does and does not do:

- `maxAge` and `acrValues` are sent to the identity provider as `max_age` and `acr_values`. The provider performs the authentication.
- When `maxAge` is set, `handleCallback()` additionally rejects an ID token whose `auth_time` is missing or older than `maxAge` (plus clock skew) with an `AIDTokenError`. This is the only step-up check the SDK enforces locally.
- `acr_values` is a request. The SDK does not verify an `acr` or `amr` claim, and whether a given Ace ID deployment honors `acr_values` is not verified by this SDK.
- Android accepts `maxAgeSeconds` and `acrValues` on its authorization request. Swift accepts `max_age` through `additionalParameters` and enforces `auth_time` the same way.
- A successful step-up is not authorization. Your backend must authorize every sensitive operation (security settings, payments, privileged actions) itself; never rely on client state.

For installation, API details, AIDC configuration, token refresh, logout, troubleshooting, and release status, use the [full SDK documentation](https://docs.ace-base.cc/projects/ace-id-sdk).

## License

MIT
