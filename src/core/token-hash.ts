import { AIDTokenError } from './errors.js';

/** Values returned alongside an ID token which can be bound to its claims. */
export interface TokenHashOptions {
  /** Access token returned in the same OAuth response, when available. */
  accessToken?: string;
  /** Authorization code returned in the same OAuth response, when available. */
  authorizationCode?: string;
  /**
   * Require the corresponding hash claim when a value is supplied.
   * Defaults to false for compatibility with Token Endpoint responses, which
   * commonly omit c_hash. A supplied hash is always verified when present.
   */
  requireTokenHashes?: boolean;
}

const HASH_BY_ALGORITHM: Readonly<Record<string, string>> = {
  RS256: 'SHA-256', PS256: 'SHA-256', ES256: 'SHA-256',
  RS384: 'SHA-384', PS384: 'SHA-384', ES384: 'SHA-384',
  RS512: 'SHA-512', PS512: 'SHA-512', ES512: 'SHA-512',
  // OIDC's EdDSA profile uses SHA-512 for token hashes.
  EdDSA: 'SHA-512',
};

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function tokenHash(value: string, algorithm: string): Promise<string> {
  const hash = HASH_BY_ALGORITHM[algorithm];
  if (!hash) throw new AIDTokenError(`Unsupported ID token signing algorithm for token hash verification: ${algorithm}`);
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new AIDTokenError('Token hash verification requires WebCrypto');
  }
  const digest = new Uint8Array(await crypto.subtle.digest(
    hash,
    new TextEncoder().encode(value) as BufferSource,
  ));
  return base64Url(digest.slice(0, digest.byteLength / 2));
}

function expectedLength(algorithm: string): number {
  const hash = HASH_BY_ALGORITHM[algorithm];
  if (hash === 'SHA-256') return 22;
  if (hash === 'SHA-384') return 32;
  if (hash === 'SHA-512') return 43;
  throw new AIDTokenError(`Unsupported ID token signing algorithm for token hash verification: ${algorithm}`);
}

function equalConstantTime(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

async function verifyOne(
  claimName: 'at_hash' | 'c_hash',
  claimValue: unknown,
  value: string | undefined,
  algorithm: string,
  required: boolean,
): Promise<void> {
  if (claimValue === undefined) {
    if (required && value !== undefined) {
      throw new AIDTokenError(`ID token is missing the required "${claimName}" claim`);
    }
    return;
  }
  if (typeof claimValue !== 'string' || !/^[A-Za-z0-9_-]+$/.test(claimValue) ||
      claimValue.length !== expectedLength(algorithm)) {
    throw new AIDTokenError(`ID token "${claimName}" claim has an invalid encoding or length`);
  }
  // A hash without its corresponding value can be shape-checked but cannot be
  // cryptographically compared. Callers should supply the value whenever the
  // SDK has it (authorization code and token exchange paths do).
  if (value === undefined) return;
  const expected = await tokenHash(value, algorithm);
  if (!equalConstantTime(claimValue, expected)) {
    throw new AIDTokenError(`ID token "${claimName}" does not match the ${claimName === 'at_hash' ? 'access token' : 'authorization code'}`);
  }
}

/**
 * Verify OIDC `at_hash` and `c_hash` against values from the same response.
 * The hash is the left-most half of the digest selected by the ID token's
 * signing algorithm, encoded as unpadded base64url (OIDC Core §15.2/§15.3).
 */
export async function validateTokenHashes(
  payload: Record<string, unknown>,
  protectedHeader: { alg?: string },
  options: TokenHashOptions = {},
): Promise<void> {
  const algorithm = protectedHeader.alg;
  if (!algorithm) throw new AIDTokenError('Verified ID token is missing its signing algorithm');
  const require = options.requireTokenHashes === true;
  await verifyOne('at_hash', payload['at_hash'], options.accessToken, algorithm, require);
  await verifyOne('c_hash', payload['c_hash'], options.authorizationCode, algorithm, require);
}
