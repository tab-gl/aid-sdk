/**
 * OAuth 2.0 Device Authorization Grant (RFC 8628) models.
 *
 * A person signs in by typing a short code on any device instead of opening a
 * browser on the device that is signing in. The provider already enables the
 * device flow; this module carries the client half: the authorization response
 * shape, the user-code grouping the provider's page shows, and the polling
 * state machine the SDK drives.
 *
 * The polling state is a first-class value, not a bare boolean, so an app can
 * say "waiting for you to approve on your phone" without treating a pending
 * poll as an error. `authorization_pending` is what that wait looks like on the
 * wire; `slow_down` means the interval grows by five seconds; `access_denied`
 * and `expired_token` are terminal typed errors.
 */

import { AIDTokenError } from './errors.js';

/** OAuth device-flow error codes returned by the token endpoint (RFC 8628 §3.5). */
export type DeviceFlowErrorCode =
  | 'authorization_pending'
  | 'slow_down'
  | 'access_denied'
  | 'expired_token';

/** Stable device-flow error codes, shared by every Ace ID SDK. */
export const DEVICE_FLOW_ERROR_CODES: readonly DeviceFlowErrorCode[] = [
  'authorization_pending',
  'slow_down',
  'access_denied',
  'expired_token',
] as const;

/**
 * Device authorization response (RFC 8628 §3.2), normalized for the app.
 *
 * `deviceCode` is a secret: it is sent only to the token endpoint and must
 * never be logged. `formattedUserCode` is the human-facing grouping
 * (`ABCD-1234`) the provider's page shows; `userCode` is the raw value.
 */
export interface AidDeviceAuthorization {
  deviceCode: string;
  userCode: string;
  formattedUserCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  expiresAt: number;
  intervalSeconds: number;
}

/**
 * Polling state machine: Pending → (SlowDown) → Pending → ApprovedOnPhone.
 *
 * `Pending` covers both browser approval and GitHub-style mobile verification
 * (the signed-in Ace ID app confirms with a number match) — on the wire both
 * are `authorization_pending`, so the SDK sees one state. `SlowDown` means the
 * provider asked for a longer interval; the SDK has already added five seconds.
 * `ApprovedOnPhone` means the token exchange succeeded and a session was stored.
 */
export type DevicePollStatus = 'Pending' | 'SlowDown' | 'ApprovedOnPhone';

/** First-class waiting state emitted while a device poll is in flight. */
export interface DevicePollUpdate {
  status: DevicePollStatus;
  intervalSeconds: number;
  expiresAt: number;
}

/** Options for {@link AID#requestDeviceAuthorization}. */
export interface DeviceAuthorizationOptions {
  /** Requested scope; defaults to the client's configured scope. */
  scope?: string;
  /** Optional signal to cancel the in-flight request. */
  signal?: AbortSignal;
}

/** Options for {@link AID#pollDeviceToken}. */
export interface PollDeviceTokenOptions {
  /** Optional signal to cancel the in-flight poll. */
  signal?: AbortSignal;
  /** Called on every poll transition (pending, slow_down, approved). */
  onPoll?: (update: DevicePollUpdate) => void;
  /** Override the provider-advertised interval (seconds). */
  intervalSeconds?: number;
}

/**
 * Group a user code the way the provider's page shows it (`ABCD-1234`).
 *
 * The raw code is uppercased, stripped of existing separators, and chunked in
 * groups of four. A code that is already grouped is returned grouped; a short
 * code is returned as-is rather than padded, because padding would change what
 * the person must type.
 */
export function formatUserCode(userCode: string): string {
  const cleaned = userCode.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  if (cleaned.length === 0) return userCode;
  const groups: string[] = [];
  for (let i = 0; i < cleaned.length; i += 4) groups.push(cleaned.slice(i, i + 4));
  return groups.join('-');
}

/**
 * Parse and validate a device authorization response (RFC 8628 §3.2).
 *
 * Every required field is checked before a code is shown to the person: a
 * malformed response must fail here rather than produce a code that cannot be
 * redeemed. `expiresAt` is derived from the reported `expires_in` so the app
 * can render a countdown without doing its own clock math.
 */
export function parseDeviceAuthorization(
  payload: Record<string, unknown>,
  now = Date.now(),
): AidDeviceAuthorization {
  const deviceCode = payload['device_code'];
  const userCode = payload['user_code'];
  const verificationUri = payload['verification_uri'];
  const verificationUriComplete = payload['verification_uri_complete'];
  const expiresIn = payload['expires_in'];
  const interval = payload['interval'];

  if (typeof deviceCode !== 'string' || deviceCode.length === 0) {
    throw new AIDTokenError('Device authorization response is missing "device_code"');
  }
  if (typeof userCode !== 'string' || userCode.length === 0) {
    throw new AIDTokenError('Device authorization response is missing "user_code"');
  }
  if (typeof verificationUri !== 'string' || verificationUri.length === 0) {
    throw new AIDTokenError('Device authorization response is missing "verification_uri"');
  }
  if (typeof verificationUriComplete !== 'string' || verificationUriComplete.length === 0) {
    throw new AIDTokenError('Device authorization response is missing "verification_uri_complete"');
  }
  if (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new AIDTokenError('Device authorization response has an invalid "expires_in"');
  }
  const intervalSeconds =
    typeof interval === 'number' && Number.isFinite(interval) && interval > 0 ? interval : 5;

  return {
    deviceCode,
    userCode,
    formattedUserCode: formatUserCode(userCode),
    verificationUri,
    verificationUriComplete,
    expiresIn,
    expiresAt: now + expiresIn * 1000,
    intervalSeconds,
  };
}

/**
 * Interpret a token-endpoint error body during a device poll.
 *
 * Returns the device error code, or `null` when the body is not a device-flow
 * error the poller understands (the caller then treats it as a generic token
 * error). `authorization_pending` and `slow_down` are not failures; the poller
 * handles them as state transitions.
 */
export function deviceErrorFromPayload(payload: Record<string, unknown>): DeviceFlowErrorCode | null {
  const error = payload['error'];
  if (
    error === 'authorization_pending' ||
    error === 'slow_down' ||
    error === 'access_denied' ||
    error === 'expired_token'
  ) {
    return error;
  }
  return null;
}
