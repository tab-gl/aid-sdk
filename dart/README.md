# Ace ID Dart SDK (`ace_id`)

Dart 3.4+ SDK for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`). For Flutter applications use [`ace_id_flutter`](../flutter), which adds the browser session and secure storage.

## Install

```bash
dart pub add ace_id
```

Until the package is on pub.dev, install it from the repository:

```bash
dart pub add ace_id --git-url=https://github.com/tab-gl/aid-sdk --git-path=dart
```

The SDK runs wherever `dart:io` exists: servers, command-line tools, desktop, Android and iOS. It does not support the web. Browser applications can use the TypeScript SDK.

Two pure Dart packages do the cryptography. `pointycastle` (MIT) verifies `RS*`, `PS*` and `ES*` signatures. `cryptography` (Apache-2.0) verifies `EdDSA` and encrypts sealed payloads.

## Public client (CLI / desktop / mobile)

```dart
import 'package:ace_id/ace_id.dart';

final client = AidClient(AidConfig(
  issuer: 'https://identity.ace-base.cc',
  clientId: 'your-public-client-id',
  redirectUri: 'http://127.0.0.1:8080/callback',
  storage: FileStorage('/home/me/.config/myapp/ace-id.json'),
));

Future<void> signIn(Future<String> Function(String url) openBrowser) async {
  final request = await client.createAuthorizationRequest(
    const AidAuthorizationOptions(maxAge: 300, returnTo: '/dashboard'),
  );
  final callbackUrl = await openBrowser(request.authorizationUrl);

  final result = await client.handleCallback(callbackUrl);
  print('${result.user.sub} ${(await client.introspectSession()).health.value}');

  // Attaches the token only to an allowed origin, and retries once on 401:
  final response = await client.authorizedRequest(
    'GET',
    'https://api.example.com/me',
    allowedOrigins: ['https://api.example.com'],
  );
  print(response.status);
}
```

Call `recoverSession()` at startup to restore a stored session, and use `getValidAccessToken()` whenever you need a token: it refreshes an expiring one, and concurrent calls share one refresh. Keep one client per user session, because that sharing works inside one instance.

### Redirect URIs

`redirectUri` is HTTPS, HTTP on a loopback host, or a reverse-domain scheme of a native app in the form `com.example.app:/callback` (RFC 8252). Other custom schemes, such as `myapp:/callback` or `com.example.app://callback`, are rejected.

## Device sign-in (TVs, CLI, second screens)

Sign-in for a device with no browser (RFC 8628): show a short code, let the person approve it on their phone, and poll until the session lands.

```dart
final auth = await client.requestDeviceAuthorization();
// Show auth.formattedUserCode at auth.verificationUri (or open
// auth.verificationUriComplete, which already carries the code).
final session = await client.pollDeviceToken(
  auth,
  onPoll: (update) => print('${update.status.value}'), // pending / slowDown / approvedOnPhone
);
// client.cancelDeviceAuthorization(); // stop waiting
```

`authorization_pending` keeps polling and `slow_down` adds five seconds; `access_denied` and `expired_token` arrive as typed `AidTokenError`s. A completed poll verifies the ID token and stores the session like any other sign-in, so it survives a restart.

Related 0.2.8 additions, all opt-in or backwards-compatible:

- `AidConfig(dpop: true)` sends RFC 9449 DPoP proofs (in-memory EC P-256 keys, never persisted) on token, device-poll, refresh and authorized requests; bound tokens are presented with the `DPoP` scheme. The server client accepts the same flag plus `userInfo(token, tokenType: 'DPoP')`.
- When discovery advertises a pushed authorization request endpoint (RFC 9126 PAR), `createAuthorizationRequest` posts the parameters there and the browser URL carries only `request_uri`.
- `client.importSession(tokens)` adopts tokens obtained elsewhere after verifying the ID token for this client.
- `introspectSession()` also reports `secondsRemaining`, `canRefresh` and `expiringSoon`.
- While a state listener is attached, an expiring session refreshes itself `refreshAheadSeconds` (default 120) before expiry.
- `signOut(revoke: false)` skips revocation; after any sign-out, `client.lastSignOutRevoked` says whether the provider accepted the revocation.

## Confidential server client

```dart
import 'dart:io';

import 'package:ace_id/ace_id.dart';

final server = AidServerClient(AidServerConfig(
  issuer: 'https://identity.ace-base.cc',
  clientId: 'your-confidential-client-id',
  clientSecret: Platform.environment['AID_CLIENT_SECRET']!,
));

/// Keep `state`, `nonce` and `verifier` in the user's own session.
Future<String> start(Map<String, String> session, String redirectUri) {
  session['state'] = randomString();
  session['nonce'] = randomString();
  session['verifier'] = createCodeVerifier();
  return server.authorizationUrl(
    redirectUri: redirectUri,
    state: session['state']!,
    nonce: session['nonce'],
    codeChallenge: createCodeChallenge(session['verifier']!),
  );
}

/// Call this once the callback's `state` equals `session['state']`.
Future<String> finish(Map<String, String> session, String redirectUri,
    String code, String sessionSecret) async {
  final tokens = await server.exchangeCode(
    code: code,
    redirectUri: redirectUri,
    codeVerifier: session.remove('verifier'),
  );
  final user = await server.verifyIdToken(tokens.idToken!,
      nonce: session.remove('nonce'));
  return sealPayload(sessionSecret, {'sub': user.sub});
}
```

`sealPayload()` uses the same AES-256-GCM envelope as the other Ace ID SDKs, so services in different languages can read each other's cookies when they share the secret.

## Errors

Every failure is an `AidError` with `code`, `category`, `recovery` and `retryable`. Its message has tokens, credentials and callback parameters removed. `cause` comes from other code and is not cleaned, so do not log it.

## Security parity

- PKCE `S256` only (43-128 character verifier from `Random.secure()`)
- Asymmetric-only ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` are always rejected
- `PS*` signatures must use a salt as long as the hash, as RFC 7518 requires
- JWKS caching with a 5-second rotation cooldown
- Strict callback URL validation (origin, path, duplicate parameter rejection, constant-time `state` and `nonce` checks, optional `iss`)
- Every resolved address is checked, and the connection is pinned to the checked address to stop DNS rebinding; redirects are refused
- Response size limits, and a timeout that covers the body
- Authorization code and refresh token requests are never retried
- Single-flight token refresh and profile requests; a sign-out during either one wins
- Redacted structured logging and AES-256-GCM sealed server session payloads

`FileStorage` restricts its file to its owner (`0600`) on Linux and macOS. On Windows the file inherits the access list of its directory.

## Development

```bash
dart pub get
dart analyze
dart test
```
