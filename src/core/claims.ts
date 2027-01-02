import type { AIDTokens, AIDUser } from './types.js';

/**
 * Typed view of verified OpenID Connect ID-token claims.
 *
 * Only claims verified against the issuer's JWKS are exposed through this type.
 */
export interface AIDIdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nbf?: number;
  auth_time?: number;
  nonce?: string;
  sid?: string;
  acr?: string;
  amr?: string[];
  azp?: string;
  at_hash?: string;
  c_hash?: string;
  jti?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  middle_name?: string;
  nickname?: string;
  preferred_username?: string;
  username?: string;
  email?: string;
  email_verified?: boolean;
  picture?: string;
  locale?: string;
  [key: string]: unknown;
}

/** Return a defensive shallow copy of verified claims so callers cannot mutate SDK state. */
export function cloneClaims<T extends AIDIdTokenClaims = AIDIdTokenClaims>(
  claims: AIDIdTokenClaims,
): T {
  const copy: Record<string, unknown> = { ...claims };
  if (Array.isArray(claims.aud)) copy.aud = [...claims.aud];
  if (Array.isArray(claims.amr)) copy.amr = [...claims.amr];
  return copy as T;
}

const RESERVED_CLAIMS = new Set([
  'iss', 'aud', 'exp', 'iat', 'nbf', 'sub',
  'nonce', 'sid', 'at_hash', 'c_hash', 'auth_time', 'azp', 'jti',
]);

const CLAIM_MAP: Array<[string, string]> = [
  ['name', 'name'],
  ['given_name', 'givenName'],
  ['family_name', 'familyName'],
  ['middle_name', 'middleName'],
  ['nickname', 'nickname'],
  ['preferred_username', 'preferredUsername'],
  ['username', 'username'],
  ['email', 'email'],
  ['email_verified', 'emailVerified'],
  ['picture', 'picture'],
  ['locale', 'locale'],
];

export function userFromClaims(claims: Record<string, unknown>): AIDUser {
  if (typeof claims.sub !== 'string') {
    throw new TypeError('Claims are missing "sub"');
  }
  const user: AIDUser = { sub: claims.sub };
  for (const [src, dst] of CLAIM_MAP) {
    if (src in claims) (user as Record<string, unknown>)[dst] = claims[src];
  }
  for (const [k, v] of Object.entries(claims)) {
    if (!(k in user) && !RESERVED_CLAIMS.has(k)) {
      (user as Record<string, unknown>)[k] = v;
    }
  }
  return user;
}

export function normalizeTokens(raw: Record<string, unknown>): AIDTokens {
  if (typeof raw.access_token !== 'string') {
    throw new TypeError('Token response is missing "access_token"');
  }
  const tokens: AIDTokens = {
    accessToken: raw.access_token,
    tokenType: typeof raw.token_type === 'string' ? raw.token_type : 'Bearer',
    obtainedAt: Date.now(),
  };
  if (typeof raw.id_token === 'string') tokens.idToken = raw.id_token;
  if (typeof raw.refresh_token === 'string') tokens.refreshToken = raw.refresh_token;
  if (typeof raw.scope === 'string') tokens.scope = raw.scope;
  if (typeof raw.expires_in === 'number' && Number.isFinite(raw.expires_in)) {
    tokens.expiresIn = raw.expires_in;
    tokens.expiresAt = Date.now() + raw.expires_in * 1000;
  }
  return tokens;
}