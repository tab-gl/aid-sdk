# Ace ID Flutter SDK (`ace_id_flutter`)

Flutter 3.22+ SDK for signing users in with Ace ID on Android and iOS. It adds the system browser, secure storage and observable session state to the [`ace_id`](../dart) Dart SDK, which does the OpenID Connect work.

The user signs in through `ASWebAuthenticationSession` on iOS, and an Auth Tab or Custom Tab on Android. The SDK never uses an embedded WebView: there the application could read the password, and the browser's existing sign-in would not be available (RFC 8252, section 8.12).

## Install

```yaml
dependencies:
  ace_id_flutter:
    git:
      url: https://github.com/tab-gl/aid-sdk
      path: flutter
```

Android needs `minSdk` 24. iOS needs version 12, or 17.4 for an `https` redirect. The web and desktop are not supported.

| Dependency | Purpose |
| --- | --- |
| `ace_id` | OpenID Connect client |
| `flutter_web_auth_2` | system browser session |
| `app_links` | receives the callback on Android |
| `flutter_secure_storage` | Keychain and Android Keystore |

## Usage

```dart
import 'package:ace_id_flutter/ace_id_flutter.dart';

final aceId = AceIdFlutter(const AidConfig(
  issuer: 'https://identity.ace-base.cc',
  clientId: 'your-public-client-id',
  redirectUri: 'com.example.app:/callback',
));
```

Create one instance for the lifetime of the application and restore the session when it starts:

```dart
await aceId.restoreSession();
```

Sign in, and show the result:

```dart
Future<void> onSignInPressed() async {
  try {
    await aceId.signIn();
  } on AidSignInCancelledError {
    // The user closed the browser.
  } on AidError catch (error) {
    showMessage(error.message);
  }
}

ValueListenableBuilder(
  valueListenable: aceId.state,
  builder: (context, state, _) => state.session == null
      ? const SignInButton()
      : Text(state.session!.user.email ?? state.session!.user.sub),
);
```

Call an API with a token that is refreshed when needed:

```dart
final profile = await aceId.withAccessToken((token) => api.profile(token));
```

`signOut()` clears the stored session, revokes the refresh token when the provider supports it, and returns the logout page of the provider. The browser keeps its own session until that page is opened.

`aceId.client` is the underlying `AidClient`, for everything else. [`example/`](example) is a complete application.

## Platform setup

Use a redirect URI with a reverse-domain scheme, in the form `com.example.app:/callback`, and register it for a public client.

### Android

In `android/app/src/main/AndroidManifest.xml`, add the permission above `<application>`:

```xml
<uses-permission android:name="android.permission.INTERNET" />
```

Change `MainActivity` like this:

```xml
<activity
    android:name=".MainActivity"
    android:launchMode="singleTask"
    ...>
    <meta-data
        android:name="flutter_deeplinking_enabled"
        android:value="false" />
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="com.example.app" />
    </intent-filter>
</activity>
```

- `singleTask` makes the callback return to the running activity. With `singleTop` it can start a second one. Remove `android:taskAffinity=""` if the template added it.
- Do not add the `CallbackActivity` that `flutter_web_auth_2` documents. It loses the callback when Android ended the application in the meantime.
- Set `android:allowBackup="false"` on `<application>`, because the key that encrypts the tokens is not part of a backup.

### iOS

A custom scheme needs no setup.

### `https` redirects

Declare the host and path in an `android:autoVerify="true"` intent filter and publish `assetlinks.json` for Android. For iOS, add a `webcredentials:` entry to the Associated Domains and publish `apple-app-site-association`.

## When the application is ended during a sign-in

The pending sign-in, with its PKCE verifier, is in the secure storage. When a callback link starts the application, `restoreSession()` completes the sign-in. An Auth Tab hands its result to the running application instead of opening a link, so if Android ended the application in the meantime the user has to sign in again. The same applies on iOS.

`hasPendingAuthorization()` tells whether a sign-in is unfinished, and `cancelPendingAuthorization()` forgets it.

## Security

- PKCE `S256`, `state`, `nonce` and ID token verification come from the Dart SDK and pass its shared conformance suite
- `http` redirect URIs are rejected
- A link is used only when it matches the redirect URI and belongs to the pending sign-in; links from other applications cannot end or replace it
- On iOS the tokens stay on the device: they are readable while it is unlocked, and are not restored to another one
- One callback is exchanged once, also when the browser and the link both deliver it

## Development

```bash
flutter pub get
flutter analyze
flutter test
```

In tests, pass an `AidBrowser` and an `AidHttpTransport` to `AceIdFlutter`.

`ace_id` is a path dependency, and pub refuses to publish a package that has one. Replace it with a version constraint once `ace_id` is on pub.dev.
