## 0.2.9

- Android only: the pushed authorization request URL now carries `client_id` (RFC 9126 §4); the Dart client already sent both.

## 0.2.8

- Device authorization grant: `requestDeviceAuthorization()`, `pollDeviceToken()` and `cancelDeviceAuthorization()` with Pending/SlowDown/ApprovedOnPhone poll updates; opt-in DPoP (`dpop` in `AidConfig`), pushed authorization requests when advertised, `importSession()`, expiry observability with proactive refresh (`refreshAheadSeconds`), and `signOut(revoke:)` with `lastSignOutRevoked`. See the [changelog of all Ace ID SDKs](https://github.com/tab-gl/aid-sdk/blob/main/CHANGELOG.md).

## 0.2.7

- First release. See the [changelog of all Ace ID SDKs](https://github.com/tab-gl/aid-sdk/blob/main/CHANGELOG.md).
