## 0.2.9

- Android only: the pushed authorization request URL now carries `client_id` (RFC 9126 §4); the Flutter package inherits the Dart client, which already sent both.

## 0.2.8

- Device sign-in wrappers: `requestDeviceAuthorization()`, `pollDeviceToken()` and `cancelDeviceAuthorization()` forward to the Dart client, and `signOut()` accepts `revoke:` and reports `lastSignOutRevoked`. The Dart client's new DPoP, PAR, `importSession()`, expiry observability and proactive refresh are available through `aceId.client`. See the [changelog of all Ace ID SDKs](https://github.com/tab-gl/aid-sdk/blob/main/CHANGELOG.md).

## 0.2.7

- First release. See the [changelog of all Ace ID SDKs](https://github.com/tab-gl/aid-sdk/blob/main/CHANGELOG.md).
