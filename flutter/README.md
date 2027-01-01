# Ace ID Flutter SDK (`ace_id_flutter`)

Flutter 3.22+ SDK for signing users in with Ace ID on Android and iOS. It adds the system browser, secure storage and observable session state to the [`ace_id`](../dart) Dart SDK, which does the OpenID Connect work.

The user signs in through `ASWebAuthenticationSession` on iOS, and a Custom Tab on Android. The SDK never uses an embedded WebView: there the application could read the password, and the browser's existing sign-in would not be available (RFC 8252, section 8.12).

## Install

```yaml
dependencies:
  ace_id_flutter: ^0.2.9
```

Until the packages are on pub.dev, install both from the repository:

```yaml
dependencies:
  ace_id_flutter:
    git:
      url: https://github.com/tab-gl/aid-sdk
      path: flutter

dependency_overrides:
  ace_id:
    git:
      url: https://github.com/tab-gl/aid-sdk
      path: dart
```

Android needs `minSdk` 24 and `compileSdk` 36, which requires the Android Gradle Plugin 8.9.1 and Gradle 8.11.1 or newer. A project created with an older Flutter has to raise them. iOS needs version 12, or 17.4 for an `https` redirect. The web and desktop are not supported.

| Dependency | Purpose |
| --- | --- |
| `ace_id` | OpenID Connect client |
| `flutter_web_auth_2` | system browser session on iOS |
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

For a second screen (a TV, a tablet companion) use the device flow instead of the browser: request a code, show it, and poll until the person approves it on their phone. The session then behaves like any other sign-in.

```dart
final auth = await aceId.requestDeviceAuthorization();
// Show auth.formattedUserCode at auth.verificationUri.
final session = await aceId.pollDeviceToken(auth,
    onPoll: (update) => print(update.status.value));
// aceId.cancelDeviceAuthorization() stops the wait.
```

`signOut()` also accepts `revoke: false` to skip revocation, and `aceId.lastSignOutRevoked` reports whether the provider accepted the last revocation. The underlying client adds opt-in DPoP (`dpop: true`), PAR, `importSession`, expiry observability and proactive refresh; see the Dart SDK documentation.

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
- Do not add the `CallbackActivity` that `flutter_web_auth_2` documents. This package does not use it, and it would keep the callback from the SDK.
- Because of `singleTask`, opening the application from its launcher icon during a sign-in closes the browser page, and `signIn()` reports a cancellation. A user who switches to another application for a code has to come back through the recent applications.
- Set `android:allowBackup="false"` on `<application>`, because the key that encrypts the tokens is not part of a backup.

### iOS

A custom scheme needs no setup.

### `https` redirects

Declare the host and path in an `android:autoVerify="true"` intent filter and publish `assetlinks.json` for Android. For iOS, add a `webcredentials:` entry to the Associated Domains and publish `apple-app-site-association`.

## When the application is ended during a sign-in

The pending sign-in, with its PKCE verifier, is in the secure storage. On Android the callback is always a link: Android starts the application with it, and `restoreSession()` completes the sign-in. The SDK does not use an Auth Tab, because its result is lost when the application is gone. The page of an ended application on iOS closes with it, so the user has to sign in again there.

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

`pubspec_overrides.yaml` takes `ace_id` from this repository. Pub ignores that file in the published package.

[`e2e/flutter-android`](../e2e/flutter-android) signs in with the example on an Android emulator through Chrome, and ends the process during the sign-in. CI runs it on the oldest supported and the newest Flutter.
