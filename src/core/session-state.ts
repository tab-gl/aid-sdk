import type { AIDSession, AIDTokens } from './types.js';
import { hasKnownExpiry, isTokenExpired } from './tokens.js';

/**
 * Explicit session states.
 *
 * Applications should not have to infer "am I signed in?" from a nullable
 * session plus an expiry timestamp. These four states are the ones an
 * application actually branches on, and they distinguish "no session" from
 * "session present but expired" from "refresh failed" — three situations that
 * call for three different UX responses.
 */
export type AIDSessionStatus =
  | 'authenticated'
  | 'unauthenticated'
  | 'refreshing'
  | 'expired'
  | 'refresh-failed';

export type AIDSessionHealth =
  | 'valid'
  | 'expiring'
  | 'expired'
  | 'unknown'
  | 'unauthenticated'
  | 'refresh-failed';

export interface AIDSessionStateAuthenticated {
  status: 'authenticated';
  session: AIDSession;
  /** True when the provider never reported `expires_in` for the current token. */
  expiryUnknown: boolean;
}

export interface AIDSessionStateUnauthenticated {
  status: 'unauthenticated';
}

export interface AIDSessionStateRefreshing {
  status: 'refreshing';
  /** The current session while token refresh is in flight. */
  session?: AIDSession;
}

export interface AIDSessionStateExpired {
  status: 'expired';
  session: AIDSession;
}

export interface AIDSessionStateRefreshFailed {
  status: 'refresh-failed';
  error: Error;
  /** The last known session, which the SDK did not discard. */
  session?: AIDSession;
}

export type AIDSessionState =
  | AIDSessionStateAuthenticated
  | AIDSessionStateUnauthenticated
  | AIDSessionStateRefreshing
  | AIDSessionStateExpired
  | AIDSessionStateRefreshFailed;

/**
 * Credential-free session metadata returned by {@link AID#introspectSession}.
 *
 * Never contains raw access tokens, refresh tokens, ID tokens, or nonces.
 */
export interface AIDSessionInfo {
  status: AIDSessionStatus;
  health: AIDSessionHealth;
  authenticated: boolean;
  issuer: string;
  clientId: string;
  subject: string | null;
  scopes: string[];
  expiresAt: number | null;
  obtainedAt: number | null;
  remainingMs: number | null;
  /** Whole seconds until expiry (`remainingMs / 1000`), or `null` when unknown. */
  secondsRemaining: number | null;
  /** Whether the session can be refreshed (has a refresh token and known expiry). */
  canRefresh: boolean;
  /** Whether the session is inside the expiry-warning window. */
  expiringSoon: boolean;
  expiryUnknown: boolean;
  hasRefreshToken: boolean;
  hasIdToken: boolean;
  authTime: number | null;
}

export type AIDSessionListener = (state: AIDSessionState) => void;

export interface DeriveSessionStateOptions {
  /** Seconds of clock skew tolerated before a token counts as expired. */
  leewaySeconds?: number;
  now?: number;
}

export interface IntrospectSessionOptions {
  issuer: string;
  clientId: string;
  expiryWarningSeconds?: number;
  now?: number;
}

/**
 * Classify a stored session.
 *
 * An unreported expiry is *not* treated as expired: the SDK does not invent a
 * lifetime, and refusing to use such a session would break providers that omit
 * `expires_in`. It is surfaced as `expiryUnknown` so the application can decide
 * how aggressive to be.
 */
export function deriveSessionState(
  session: AIDSession | null | undefined,
  options: DeriveSessionStateOptions = {},
): AIDSessionState {
  if (!session) return { status: 'unauthenticated' };
  if (!hasKnownExpiry(session.tokens)) {
    return { status: 'authenticated', session, expiryUnknown: true };
  }
  if (isTokenExpired(session.tokens, options.leewaySeconds ?? 60, options.now ?? Date.now())) {
    return { status: 'expired', session };
  }
  return { status: 'authenticated', session, expiryUnknown: false };
}

function tokenFingerprint(tokens: AIDTokens | undefined): string {
  if (!tokens) return '';
  return `${tokens.accessToken}:${tokens.expiresAt ?? 'none'}:${tokens.obtainedAt ?? 'none'}`;
}

function isSameState(a: AIDSessionState, b: AIDSessionState): boolean {
  if (a.status !== b.status) return false;
  switch (a.status) {
    case 'unauthenticated':
      return true;
    case 'refreshing':
      return b.status === 'refreshing' &&
        tokenFingerprint(a.session?.tokens) === tokenFingerprint(b.session?.tokens);
    case 'refresh-failed':
      return b.status === 'refresh-failed' && a.error.message === b.error.message;
    case 'expired':
      return b.status === 'expired' && tokenFingerprint(a.session.tokens) === tokenFingerprint(b.session.tokens);
    case 'authenticated':
      return b.status === 'authenticated' &&
        tokenFingerprint(a.session.tokens) === tokenFingerprint(b.session.tokens) &&
        a.session.user.sub === b.session.user.sub;
    default:
      return false;
  }
}

/**
 * Derive coarse-grained session health from a session state and warning window.
 */
export function deriveSessionHealth(
  state: AIDSessionState,
  options: { expiryWarningSeconds?: number; now?: number } = {},
): AIDSessionHealth {
  const now = options.now ?? Date.now();
  const warningMs = (options.expiryWarningSeconds ?? 60) * 1000;
  switch (state.status) {
    case 'unauthenticated':
      return 'unauthenticated';
    case 'refresh-failed':
      return 'refresh-failed';
    case 'expired':
      return 'expired';
    case 'refreshing': {
      const session = state.session;
      if (!session) return 'unauthenticated';
      if (!hasKnownExpiry(session.tokens)) return 'unknown';
      const remaining = (session.tokens.expiresAt as number) - now;
      if (remaining <= 0) return 'expired';
      return remaining <= warningMs ? 'expiring' : 'valid';
    }
    case 'authenticated': {
      if (state.expiryUnknown || !hasKnownExpiry(state.session.tokens)) return 'unknown';
      const remaining = (state.session.tokens.expiresAt as number) - now;
      if (remaining <= 0) return 'expired';
      return remaining <= warningMs ? 'expiring' : 'valid';
    }
    default:
      return 'unauthenticated';
  }
}

/**
 * Build safe, credential-free session introspection metadata.
 */
export function introspectSessionData(
  session: AIDSession | null | undefined,
  state: AIDSessionState,
  options: IntrospectSessionOptions,
): AIDSessionInfo {
  const now = options.now ?? Date.now();
  const health = deriveSessionHealth(state, {
    expiryWarningSeconds: options.expiryWarningSeconds,
    now,
  });
  if (!session) {
    return {
      status: state.status,
      health,
      authenticated: false,
      issuer: options.issuer,
      clientId: options.clientId,
      subject: null,
      scopes: [],
      expiresAt: null,
      obtainedAt: null,
      remainingMs: null,
      secondsRemaining: null,
      canRefresh: false,
      expiringSoon: false,
      expiryUnknown: false,
      hasRefreshToken: false,
      hasIdToken: false,
      authTime: null,
    };
  }
  const knownExpiry = hasKnownExpiry(session.tokens);
  const expiresAt = knownExpiry ? (session.tokens.expiresAt as number) : null;
  const remainingMs = expiresAt !== null ? Math.max(0, expiresAt - now) : null;
  const scopes = typeof session.tokens.scope === 'string' && session.tokens.scope.trim().length > 0
    ? session.tokens.scope.trim().split(/\s+/)
    : [];
  const authenticated = state.status === 'authenticated'
    ? (!knownExpiry ? false : (expiresAt as number) > now)
    : false;
  const warningMs = (options.expiryWarningSeconds ?? 60) * 1000;
  return {
    status: state.status,
    health,
    authenticated,
    issuer: options.issuer,
    clientId: options.clientId,
    subject: session.user.sub,
    scopes,
    expiresAt,
    obtainedAt: typeof session.tokens.obtainedAt === 'number' ? session.tokens.obtainedAt : null,
    remainingMs,
    secondsRemaining: remainingMs !== null ? Math.floor(remainingMs / 1000) : null,
    canRefresh: Boolean(session.tokens.refreshToken) && knownExpiry,
    expiringSoon: remainingMs !== null && remainingMs <= warningMs,
    expiryUnknown: !knownExpiry,
    hasRefreshToken: Boolean(session.tokens.refreshToken),
    hasIdToken: Boolean(session.tokens.idToken),
    authTime: typeof session.authTime === 'number' && Number.isFinite(session.authTime) ? session.authTime : null,
  };
}

/**
 * Holds the latest state and fans it out to subscribers.
 *
 * Subscribers are notified only on a real change: a re-read of the same session
 * must not wake every React component in the tree. A throwing subscriber is
 * isolated so one bad listener cannot stop the others or break a sign-in.
 */
export class SessionStateEmitter {
  private state: AIDSessionState = { status: 'unauthenticated' };
  private readonly listeners = new Set<AIDSessionListener>();

  get current(): AIDSessionState {
    return this.state;
  }

  get listenerCount(): number {
    return this.listeners.size;
  }

  /** Replace the state, notifying subscribers when it actually changed. */
  set(next: AIDSessionState): AIDSessionState {
    if (isSameState(this.state, next)) return this.state;
    this.state = next;
    for (const listener of [...this.listeners]) {
      try {
        listener(next);
      } catch {
        // A listener must never break authentication or other listeners.
      }
    }
    return next;
  }

  /** Re-derive from a session without forcing a notification when nothing changed. */
  update(session: AIDSession | null | undefined, options: DeriveSessionStateOptions = {}): AIDSessionState {
    return this.set(deriveSessionState(session, options));
  }

  subscribe(listener: AIDSessionListener): () => void {
    if (typeof listener !== 'function') {
      throw new TypeError('onAuthStateChange requires a function listener');
    }
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  clear(): void {
    this.listeners.clear();
  }
}
