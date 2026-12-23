# Ace ID Flutter example

Signs in through the system browser, shows the email address, restores the session at the next start and signs out.

The repository holds the Dart code and the Android manifest. Generate the rest of the platform projects once; existing files are kept:

```bash
cd flutter/example
flutter create --platforms=android,ios --org com.example .
```

Set `minSdk = 24` in `android/app/build.gradle` (or `build.gradle.kts`). iOS needs no changes.

Register `com.example.aceidexample:/callback` as a redirect URI of a public client, then run:

```bash
flutter run --dart-define=AID_CLIENT_ID=your-public-client-id
```

`AID_ISSUER` selects another issuer.
