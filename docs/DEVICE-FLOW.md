# Device sign-in (OAuth 2.0 Device Authorization Grant, RFC 8628)

A person signs in by typing a short code on any device instead of opening a
browser on the device that is signing in. This is the flow for TVs, CLI tools,
headless devices, and second screens — and for the GitHub-style mobile
verification where the signed-in Ace ID app confirms the request with a number
match. Every Ace ID SDK implements the same client half; this page is the one
reference for the wire exchange and the polling state machine.

## The exchange

### 1. Request a code — `POST {issuer}/device/auth`

```
Content-Type: application/x-www-form-urlencoded

client_id=…&scope=openid profile email
```

```
200 {
  "device_code": "…",                // secret: token endpoint only, never log
  "user_code": "ABCD1234",
  "verification_uri": "https://identity.example/device",
  "verification_uri_complete": "https://identity.example/device?user_code=ABCD-1234",
  "expires_in": 600,
  "interval": 5
}
```

The SDK exposes this as a normalized model: `userCode`, `formattedUserCode`
(`ABCD-1234`, grouped the way the provider's page shows it),
`verificationUri`, `verificationUriComplete`, `expiresAt` (derived from
`expires_in`), and `intervalSeconds`. Show the person the formatted code and
the verification URI (or a link/QR to `verificationUriComplete`).

### 2. Poll for the token — `POST {issuer}/token`

```
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:device_code
device_code=…&client_id=…
```

There is no client secret in this grant: the device client is a public client.
Poll at most once per `interval`, and react to the response:

| Response | Meaning | SDK behaviour |
| --- | --- | --- |
| `400 { "error": "authorization_pending" }` | The person has not approved yet (browser approval or mobile number match — the same state on the wire). | Keep polling at the current interval. |
| `400 { "error": "slow_down" }` | You are polling too often. | Add 5 s to the interval and keep polling. |
| `400 { "error": "access_denied" }` | The person said no. | Stop with a typed `access_denied` error. |
| `400 { "error": "expired_token" }` | The code lapsed before approval. | Stop with a typed `expired_token` error; offer a new code. |
| `200 { access_token, token_type, expires_in, refresh_token?, id_token, scope }` | Approved. | Verify the ID token, store the session, emit authenticated. |

### Polling state machine

The waiting state is a first-class value, not a boolean, so an app can render
"waiting for you to approve on your phone" without treating a pending poll as
an error:

```
Pending ──authorization_pending──▶ Pending
   │
   └──slow_down──▶ SlowDown ──▶ Pending ──▶ ApprovedOnPhone
   │
   ├──access_denied──▶ (typed error, stop)
   └──expired_token──▶ (typed error, stop; offer a new code)
```

Cancellation (`cancelDeviceAuthorization()` and its equivalents) stops the
in-flight poll and leaves no timer behind; a late response after cancel never
creates a session.

### On success

The SDK verifies the `id_token` with its existing verifier (issuer, audience,
expiry — there is no nonce in this grant), builds the session exactly as the
code flow does, stores it through the SDK's existing storage, and emits the
normal authenticated state. The session survives a restart through the
existing restore path.

## Per-SDK API

| SDK | Request | Poll | Cancel | Code model |
| --- | --- | --- | --- | --- |
| TypeScript | `requestDeviceAuthorization()` | `pollDeviceToken()` | `cancelDeviceAuthorization()` | `AidDeviceAuthorization` |
| Python | `request_device_authorization()` | `poll_device_token()` | `cancel_device_authorization()` | `DeviceAuthorization` |
| Go | `RequestDeviceAuthorization(ctx)` | `PollDeviceToken(ctx, …)` | `CancelDeviceAuthorization()` | `DeviceAuthorization` |
| Rust | `request_device_authorization().await` | `poll_device_token().await` | `cancel_device_authorization()` | `DeviceAuthorization` |
| Dart | `requestDeviceAuthorization()` | `pollDeviceToken()` | `cancelDeviceAuthorization()` | `DeviceAuthorization` |
| Flutter | same as Dart, plus a `DeviceCodeSheet` widget | | | |
| PHP | `requestDeviceAuthorization()` | `pollDeviceToken()` | `cancelDeviceAuthorization()` | `DeviceAuthorization` |
| Android | `AceID.requestDeviceAuthorization(context)` | `AceID.pollDeviceToken(context, …)` | `AceID.cancelDeviceAuthorization()` | `AidDeviceAuthorization` |
| Swift | `requestDeviceAuthorization()` | `pollDeviceToken()` | `cancelDeviceAuthorization()` | `AidDeviceAuthorization` |

TypeScript example:

```ts
import { AID } from "ace-id";

const aid = new AID({
  issuer: "https://identity.ace-base.cc",
  clientId: "your-public-client-id",
  redirectUri: "https://app.example.com/callback",
});

const device = await aid.requestDeviceAuthorization();
showCode(device.formattedUserCode, device.verificationUriComplete);

const session = await aid.pollDeviceToken(device, {
  onPoll: (update) => {
    // update.status is 'Pending' | 'SlowDown' | 'ApprovedOnPhone'
    renderWaiting(update.status);
  },
});
// session is stored and emitted as authenticated; it survives a restart.
```

Poll callbacks receive `Pending`/`SlowDown`/`ApprovedOnPhone` updates. Handle
`access_denied` and `expired_token` as typed `AIDTokenError`s. Call
`cancelDeviceAuthorization()` when the person backs out.

## Related 0.2.9 behaviour

- **DPoP (RFC 9449)** — opt-in per SDK (`dpop: true` in TypeScript). When
  enabled, token, refresh and device requests carry a `DPoP` proof from an
  EC P-256 key held in platform secure storage, and DPoP-bound tokens are used
  with the `DPoP` authorization scheme.
- **PAR (RFC 9126)** — when discovery advertises
  `pushed_authorization_request_endpoint`, browser flows push the request and
  open `authorization_endpoint?request_uri=…`.
- **`importSession(tokens, user?)`** — adopt tokens obtained outside the SDK
  (for example by a companion device flow) after ID-token and audience
  verification.
- **Expiry observability** — `introspectSession()` exposes `expiresAt`,
  `secondsRemaining`, `canRefresh` and an expiring-soon state.
- **Proactive refresh** — with a foreground observer attached, the SDK
  refreshes at `expiresAt - refreshAheadSeconds` (default 120 s),
  single-flight with the existing refresh lock.
- **`signOut(revoke = true)`** — revokes the refresh token (and any in-flight
  device grant) best-effort before clearing storage and reports whether
  revocation succeeded.

## Security notes

- `device_code` is a secret. Send it only to the token endpoint; never log it
  or a `DPoP` proof.
- Never poll faster than the advertised interval; a `slow_down` is mandatory
  backpressure, not a hint.
- The ID token is verified exactly as in the code flow. A token whose `aud`
  is not this client is refused, including for `importSession`.
- Earlier sessions remain valid: the device grant stores sessions through the
  same storage and restore path, and no stored format changed.

## Conformance

`device_flow` vectors in `conformance/oidc-vectors.json` cover the request
parse, user-code grouping, pending → slow_down → approved polling,
denied/expired terminal errors, the ID-token audience check, and the DPoP
proof shape. Every SDK's suite runs them.
