# Ace ID PHP SDK (`tab-gl/ace-id`)

PHP 8.2+ SDK for authenticating users with Ace ID through OpenID Connect (OIDC) Authorization Code + PKCE (`S256`).

## Install

```bash
composer require tab-gl/ace-id
```

Until the package is on Packagist, clone this repository and add it as a [path repository](https://getcomposer.org/doc/05-repositories.md#path) first:

```bash
composer config repositories.ace-id path ../aid-sdk
composer require tab-gl/ace-id:@dev
```

The SDK needs `ext-curl`, `ext-json` and `ext-openssl`. Its one Composer dependency is `phpseclib/phpseclib` (MIT), which verifies ID token signatures: `openssl_verify()` cannot verify `PS256/384/512`, and Ed25519 would otherwise require `ext-sodium`. Installing `ext-gmp` and `ext-sodium` is optional and makes verification faster.

## Public client (CLI / desktop / browser-facing backend)

```php
use AceId\AidClient;
use AceId\Storage\FileStorage;
use AceId\Types\AidAuthorizationOptions;
use AceId\Types\AidConfig;

$client = new AidClient(new AidConfig(
    issuer: 'https://identity.ace-base.cc',
    clientId: 'your-public-client-id',
    redirectUri: 'http://127.0.0.1:8080/callback',
    storage: new FileStorage(getenv('HOME') . '/.config/myapp/ace-id.json'),
));

$request = $client->createAuthorizationRequest(
    new AidAuthorizationOptions(maxAge: 300, returnTo: '/dashboard'),
);
echo "Open in browser: {$request->authorizationUrl}\n";

// After receiving the callback URL:
$result = $client->handleCallback($callbackUrl);
echo $result->user->sub, ' ', $client->introspectSession()->health->value, "\n";

// Attaches the token only to an allowed origin, and retries once on 401:
$response = $client->authorizedRequest(
    'GET',
    'https://api.example.com/me',
    allowedOrigins: ['https://api.example.com'],
);
```

A complete program is in [`examples/php-cli/login.php`](../examples/php-cli/login.php).

### Storage in web applications

`MemoryStorage`, the default, ends with the process. In a web application the callback is a separate request, so pass a storage that persists **and belongs to one user**, for example one backed by `$_SESSION`. A `FileStorage` file holds a single session and must never be shared between users.

PHP processes share no memory. If one user can cause parallel requests, implement `LockingStorageInterface` (as `FileStorage` does) so that they share one token refresh instead of replaying a rotated refresh token.

## Device sign-in (TVs, CLI, second screens)

Sign-in for a device with no browser (RFC 8628): show a short code, let the person approve it on their phone, and poll until the session lands.

```php
$auth = $client->requestDeviceAuthorization();
// Show $auth->formattedUserCode at $auth->verificationUri (or open
// $auth->verificationUriComplete, which already carries the code).
$session = $client->pollDeviceToken($auth, function (AidDevicePollUpdate $update): void {
    echo $update->status->value, "\n"; // Pending / SlowDown / ApprovedOnPhone
});
// $client->cancelDeviceAuthorization(); // cooperative: from the callback or a signal handler
```

`authorization_pending` keeps polling and `slow_down` adds five seconds; `access_denied` and `expired_token` arrive as typed `AidTokenError`s. A completed poll verifies the ID token and stores the session like any other sign-in, so it survives a restart.

Related 0.2.8 additions, all opt-in or backwards-compatible:

- `dpop: true` in either config sends RFC 9449 DPoP proofs (in-memory EC P-256 keys, never persisted) on token, device-poll, refresh and authorized requests; bound tokens are presented with the `DPoP` scheme. The server client accepts the same flag plus `userInfo($token, 'DPoP')`.
- When discovery advertises a pushed authorization request endpoint (RFC 9126 PAR), `createAuthorizationRequest()` posts the parameters there and the browser URL carries only `request_uri`.
- `importSession($tokens)` adopts tokens obtained elsewhere after verifying the ID token for this client.
- `introspectSession()` also reports `secondsRemaining`, `canRefresh` and `expiringSoon`.
- PHP is synchronous, so there is no background timer: while a state listener is attached, reading the state refreshes a session that expires within `refreshAheadSeconds` (default 120).
- `signOut(revoke: false)` skips revocation; after any sign-out, `$client->lastSignOutRevoked()` says whether the provider accepted it.

## Confidential server client

```php
use AceId\AidServerClient;
use AceId\Pkce;
use AceId\Session;
use AceId\Types\AidServerConfig;

$server = new AidServerClient(new AidServerConfig(
    issuer: 'https://identity.ace-base.cc',
    clientId: 'your-confidential-client-id',
    clientSecret: getenv('AID_CLIENT_SECRET'),
));

$_SESSION['oidc'] = [
    'state' => Pkce::randomString(),
    'nonce' => Pkce::randomString(),
    'verifier' => Pkce::createCodeVerifier(),
];
header('Location: ' . $server->authorizationUrl(
    $redirectUri,
    $_SESSION['oidc']['state'],
    $_SESSION['oidc']['nonce'],
    Pkce::createCodeChallenge($_SESSION['oidc']['verifier']),
));

// In the callback:
$pending = $_SESSION['oidc'] ?? null;
unset($_SESSION['oidc']);
if ($pending === null || !hash_equals($pending['state'], (string) ($_GET['state'] ?? ''))) {
    http_response_code(400);
    exit;
}
$tokens = $server->exchangeCode((string) ($_GET['code'] ?? ''), $redirectUri, $pending['verifier']);
$user = $server->verifyIdToken((string) $tokens->idToken, $pending['nonce']);
$cookie = Session::sealPayload($sessionSecret, ['sub' => $user->sub]);
```

`Session::sealPayload()` uses the same AES-256-GCM envelope as the other Ace ID SDKs, so services in different languages can read each other's cookies when they share the secret.

## Errors

Every failure is an `AceId\Errors\AidError` with `code()`, `category()`, `recovery()` and `isRetryable()`. Messages have tokens, codes and credentials removed.

## Security parity

- PKCE `S256` only (43-128 character verifier from `random_bytes()`)
- Asymmetric-only ID token verification (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`); `none` and `HS*` are always rejected
- `PS*` signatures must use a salt as long as the hash, as RFC 7518 requires
- JWKS caching with a 5-second rotation cooldown
- Strict callback URL validation (origin, path, duplicate parameter rejection, constant-time `state` and `nonce` checks, optional `iss`)
- Every resolved address is checked, and the connection is pinned to the checked address to stop DNS rebinding; redirects are refused
- Authorization code and refresh token requests are never retried
- Redacted structured logging and AES-256-GCM sealed server session payloads

## Development

```bash
composer install
composer test
composer analyse
```
