import { createLocalJWKSet, jwtVerify, type JWTPayload } from 'jose';
import { AIDTokenError } from './errors.js';
import { fetchJwks, jwksFor } from './jwks.js';
import { resolveSigningAlgorithms } from './jwt.js';

export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

export interface VerifyLogoutTokenOptions {
  /** Compact JWS logout token. `token` is accepted as an alias for convenience. */
  logoutToken?: string;
  token?: string;
  jwksUri: string;
  issuer: string;
  audience?: string;
  audiences?: string | readonly string[];
  algorithms?: readonly string[];
  clockToleranceSeconds?: number;
  /** Optional transport for JWKS retrieval; useful for proxies and tests. */
  fetch?: typeof fetch;
  /** An already retrieved key set, primarily for hermetic verification. */
  jwks?: import('jose').JSONWebKeySet;
}

/** Validate logout-token claims after its signature has been verified. */
export function validateLogoutTokenClaims(
  payload: JWTPayload,
  protectedHeader: { typ?: string } = {},
): void {
  const events = payload.events as Record<string, unknown> | undefined;
  if (!events || typeof events !== 'object' || Array.isArray(events) ||
      !Object.prototype.hasOwnProperty.call(events, BACKCHANNEL_LOGOUT_EVENT) ||
      !events[BACKCHANNEL_LOGOUT_EVENT] || typeof events[BACKCHANNEL_LOGOUT_EVENT] !== 'object' ||
      Array.isArray(events[BACKCHANNEL_LOGOUT_EVENT])) {
    throw new AIDTokenError('Logout token is missing the back-channel logout events claim');
  }
  if (payload.nonce !== undefined) {
    throw new AIDTokenError('Logout token must not contain a nonce claim');
  }
  if ((typeof payload.sub !== 'string' || !payload.sub) &&
      (typeof payload.sid !== 'string' || !payload.sid)) {
    throw new AIDTokenError('Logout token must contain sub or sid');
  }
  if (typeof payload.jti !== 'string' || !payload.jti) {
    throw new AIDTokenError('Logout token is missing a jti claim');
  }
  if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
    throw new AIDTokenError('Logout token is missing a valid iat claim');
  }
  if (payload.exp !== undefined && (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp))) {
    throw new AIDTokenError('Logout token exp claim must be a valid timestamp');
  }
  if (protectedHeader.typ !== undefined && protectedHeader.typ !== 'logout+jwt') {
    throw new AIDTokenError('Logout token has an invalid typ header');
  }
}

/**
 * Verify an OIDC Back-Channel Logout 1.0 logout token. This is deliberately
 * separate from ID-token verification: logout tokens need `sub` or `sid`, a
 * `jti`, and the back-channel events member, and do not require an ID-token
 * `exp` claim. The caller remains responsible for replaying `jti` values and
 * applying the resulting session logout.
 */
export async function verifyLogoutToken(
  opts: VerifyLogoutTokenOptions,
): Promise<JWTPayload> {
  const logoutToken = opts.logoutToken ?? opts.token;
  if (!logoutToken || typeof logoutToken !== 'string') {
    throw new AIDTokenError('A logout_token is required for verification');
  }
  const audience = opts.audience ?? opts.audiences;
  if (!audience || (Array.isArray(audience) && audience.length === 0)) {
    throw new AIDTokenError('A logout token audience is required');
  }

  let payload: JWTPayload;
  let protectedHeader: { typ?: string };
  try {
    const keySet = opts.jwks
      ? createLocalJWKSet(opts.jwks)
      : opts.fetch
        ? createLocalJWKSet(await fetchJwks(opts.jwksUri, { fetch: opts.fetch }))
        : jwksFor(opts.jwksUri);
    const result = await jwtVerify(logoutToken, keySet, {
      issuer: opts.issuer,
      audience: audience as string | string[],
      clockTolerance: opts.clockToleranceSeconds ?? 60,
      algorithms: [...resolveSigningAlgorithms(undefined, opts.algorithms)],
    });
    payload = result.payload;
    protectedHeader = result.protectedHeader;
  } catch (err) {
    if (err instanceof AIDTokenError) throw err;
    throw new AIDTokenError('Logout token verification failed', err);
  }

  validateLogoutTokenClaims(payload, protectedHeader);
  return payload;
}
