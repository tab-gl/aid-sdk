/**
 * Error model.
 *
 * Every failure the SDK raises is an {@link AIDError} carrying a stable `code`.
 * These codes are specific to the JavaScript/TypeScript SDK. The Android
 * (`AidException` subclasses) and Swift (`AceIDError` cases) SDKs use their own
 * platform-native error types and do not expose these string codes:
 *
 * | code                  | meaning                                                        |
 * | --------------------- | -------------------------------------------------------------- |
 * | `CONFIGURATION_ERROR` | the SDK was constructed or called with unusable input           |
 * | `DISCOVERY_ERROR`     | the issuer's discovery document was missing, invalid or unreachable |
 * | `CALLBACK_ERROR`      | the authorization response was malformed, replayed or rejected  |
 * | `TOKEN_ERROR`         | the token endpoint failed or returned an unusable response      |
 * | `AUTHENTICATION_ERROR`| no usable session, or the provider rejected the credentials     |
 * | `SESSION_ERROR`       | the stored session was corrupt or ended during an operation     |
 * | `PROFILE_ERROR`       | the UserInfo request failed or returned the wrong subject       |
 * | `NETWORK_ERROR`       | the request did not complete (offline, DNS, timeout, abort)     |
 * | `STORAGE_ERROR`       | the configured storage rejected a read or write                 |
 *
 * `retryable` says whether repeating the same operation could succeed. The SDK
 * sets it for transport failures and 5xx/429 responses, and never for
 * authorization-code exchanges, where a blind retry can burn a single-use code.
 */

import { redact, sanitizeMessage } from './logging.js';

export type AIDErrorCode =
  | 'DISCOVERY_ERROR'
  | 'CALLBACK_ERROR'
  | 'TOKEN_ERROR'
  | 'AUTHENTICATION_ERROR'
  | 'CONFIGURATION_ERROR'
  | 'STORAGE_ERROR'
  | 'NETWORK_ERROR'
  | 'SESSION_ERROR'
  | 'PROFILE_ERROR';

export type AIDErrorCategory =
  | 'configuration'
  | 'discovery'
  | 'callback'
  | 'token'
  | 'authentication'
  | 'session'
  | 'profile'
  | 'network'
  | 'storage';

const ERROR_CATEGORY_BY_CODE: Record<AIDErrorCode, AIDErrorCategory> = {
  CONFIGURATION_ERROR: 'configuration',
  DISCOVERY_ERROR: 'discovery',
  CALLBACK_ERROR: 'callback',
  TOKEN_ERROR: 'token',
  AUTHENTICATION_ERROR: 'authentication',
  SESSION_ERROR: 'session',
  PROFILE_ERROR: 'profile',
  NETWORK_ERROR: 'network',
  STORAGE_ERROR: 'storage',
};

const DEFAULT_RECOVERY_BY_CODE: Record<AIDErrorCode, string> = {
  CONFIGURATION_ERROR: 'Verify issuer, clientId, redirectUri, and SDK options using validateConfiguration().',
  DISCOVERY_ERROR: 'Confirm the issuer URL is reachable and serves a valid /.well-known/openid-configuration document.',
  CALLBACK_ERROR: 'Start a fresh sign-in flow and confirm the registered redirectUri matches the callback route.',
  TOKEN_ERROR: 'Re-authenticate if the grant expired or was revoked; retry only when error.retryable is true.',
  AUTHENTICATION_ERROR: 'Prompt the user to sign in again.',
  SESSION_ERROR: 'Clear local session state and ask the user to sign in again.',
  PROFILE_ERROR: 'Retry fetching the profile if retryable, or verify the provider exposes a userinfo_endpoint.',
  NETWORK_ERROR: 'Check connectivity and retry with backoff once the network or provider recovers.',
  STORAGE_ERROR: 'Verify browser storage permissions or provide a fallback storage adapter (e.g. createSafeBrowserStorage()).',
};

export interface AIDErrorOptions {
  cause?: unknown;
  /** Whether repeating the operation could plausibly succeed. */
  retryable?: boolean;
  /** Structured, non-secret context for logs and support. */
  details?: Record<string, unknown>;
  /** Actionable recovery hint for developers or UX handling. */
  recovery?: string;
}

export class AIDError extends Error {
  readonly code: AIDErrorCode;
  readonly category: AIDErrorCategory;
  readonly recovery: string;
  override readonly cause?: unknown;
  /** True when the same call could succeed if repeated. */
  readonly retryable: boolean;
  /** Redaction-safe context; never contains tokens or codes. */
  readonly details?: Record<string, unknown>;

  constructor(
    code: AIDErrorCode,
    message: string,
    causeOrOptions?: unknown,
    extra?: { retryable?: boolean; details?: Record<string, unknown>; recovery?: string },
  ) {
    super(sanitizeMessage(message));
    this.name = 'AIDError';
    this.code = code;
    this.category = ERROR_CATEGORY_BY_CODE[code];

    // Historically the third argument was a bare `cause`. Accept both shapes so
    // existing call sites keep working while new ones can pass options.
    let options: AIDErrorOptions = {};
    if (causeOrOptions !== undefined) {
      if (
        typeof causeOrOptions === 'object' &&
        causeOrOptions !== null &&
        ('cause' in causeOrOptions || 'retryable' in causeOrOptions || 'details' in causeOrOptions || 'recovery' in causeOrOptions) &&
        !(causeOrOptions instanceof Error)
      ) {
        options = causeOrOptions as AIDErrorOptions;
      } else {
        options = { cause: causeOrOptions };
      }
    }
    const merged = { ...options, ...(extra ?? {}) };
    if (merged.cause !== undefined) this.cause = merged.cause;
    this.retryable = merged.retryable ?? false;
    this.recovery = sanitizeMessage(merged.recovery ?? DEFAULT_RECOVERY_BY_CODE[code]);
    if (merged.details !== undefined) {
      const safeDetails = redact(merged.details);
      this.details = (safeDetails && typeof safeDetails === 'object' && !Array.isArray(safeDetails))
        ? safeDetails as Record<string, unknown>
        : undefined;
    }
  }
}

export class AIDDiscoveryError extends AIDError {
  constructor(message: string, cause?: unknown, extra?: { retryable?: boolean }) {
    super('DISCOVERY_ERROR', message, cause, extra);
    this.name = 'AIDDiscoveryError';
  }
}

export class AIDCallbackError extends AIDError {
  constructor(message: string, cause?: unknown, extra?: { retryable?: boolean; details?: Record<string, unknown> }) {
    super('CALLBACK_ERROR', message, cause, extra);
    this.name = 'AIDCallbackError';
  }
}

export class AIDTokenError extends AIDError {
  readonly error?: string;

  constructor(
    message: string,
    cause?: unknown,
    error?: string,
    extra?: { retryable?: boolean; details?: Record<string, unknown> },
  ) {
    super('TOKEN_ERROR', message, cause, extra);
    this.name = 'AIDTokenError';
    this.error = error;
  }
}

export class AIDAuthenticationError extends AIDError {
  constructor(message: string, cause?: unknown, extra?: { retryable?: boolean; details?: Record<string, unknown> }) {
    super('AUTHENTICATION_ERROR', message, cause, extra);
    this.name = 'AIDAuthenticationError';
  }
}

export class AIDStorageError extends AIDError {
  constructor(message: string, cause?: unknown) {
    super('STORAGE_ERROR', message, cause);
    this.name = 'AIDStorageError';
  }
}

export class AIDNetworkError extends AIDError {
  constructor(message: string, cause?: unknown, details?: Record<string, unknown>) {
    super('NETWORK_ERROR', message, cause, { retryable: true, details });
    this.name = 'AIDNetworkError';
  }
}

export class AIDSessionError extends AIDError {
  constructor(message: string, cause?: unknown, details?: Record<string, unknown>) {
    super('SESSION_ERROR', message, cause, { details });
    this.name = 'AIDSessionError';
  }
}

export class AIDProfileError extends AIDError {
  constructor(message: string, cause?: unknown, extra?: { retryable?: boolean; details?: Record<string, unknown> }) {
    super('PROFILE_ERROR', message, cause, extra);
    this.name = 'AIDProfileError';
  }
}

/** Narrow an unknown thrown value to an SDK error. */
export function isAIDError(value: unknown): value is AIDError {
  return value instanceof AIDError;
}

/** Stable code for any thrown value, so callers can branch without instanceof. */
export function aidErrorCode(value: unknown): AIDErrorCode | 'UNKNOWN' {
  return value instanceof AIDError ? value.code : 'UNKNOWN';
}

/** Whether repeating the operation that produced this error could succeed. */
export function isRetryableError(value: unknown): boolean {
  return value instanceof AIDError ? value.retryable : false;
}

/** Stable category for any thrown value, useful for grouping telemetry or UX handling. */
export function aidErrorCategory(value: unknown): AIDErrorCategory | 'unknown' {
  return value instanceof AIDError ? value.category : 'unknown';
}

/** Actionable recovery hint for an SDK error, or a generic fallback for unknown errors. */
export function aidErrorRecovery(value: unknown): string {
  return value instanceof AIDError
    ? value.recovery
    : 'Retry the operation or prompt the user to sign in again.';
}
