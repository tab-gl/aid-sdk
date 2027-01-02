import { jwtVerify, SignJWT, type JWTPayload } from 'jose';
import { AIDError, AIDTokenError } from './errors.js';
import type { AIDClientAssertionAlgorithm, AIDClientAssertionConfig } from './types.js';

const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
export { ASSERTION_TYPE as CLIENT_ASSERTION_TYPE };

const ASYMMETRIC_ALGORITHMS: ReadonlySet<string> = new Set([
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512', 'EdDSA',
]);

function randomId(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) {
    throw new AIDError('CONFIGURATION_ERROR', 'private_key_jwt requires a cryptographic random generator');
  }
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Create a fresh RFC 7523 private_key_jwt client assertion. */
export async function createClientAssertion(
  clientId: string,
  config: AIDClientAssertionConfig,
  audience: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  if (!clientId || !audience) {
    throw new AIDError('CONFIGURATION_ERROR', 'Client assertion requires a client ID and audience');
  }
  if (!config || !config.privateKey || typeof config.algorithm !== 'string' ||
      !ASYMMETRIC_ALGORITHMS.has(config.algorithm)) {
    throw new AIDError('CONFIGURATION_ERROR', 'clientAssertion requires an asymmetric privateKey and algorithm');
  }
  const lifetime = config.lifetimeSeconds ?? 300;
  if (!Number.isSafeInteger(lifetime) || lifetime < 1 || lifetime > 600) {
    throw new AIDError('CONFIGURATION_ERROR', 'clientAssertion.lifetimeSeconds must be between 1 and 600');
  }
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    throw new AIDError('CONFIGURATION_ERROR', 'Client assertion issue time must be a non-negative integer');
  }
  try {
    return await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: audience,
      jti: randomId(),
      iat: nowSeconds,
      exp: nowSeconds + lifetime,
    })
      .setProtectedHeader({
        alg: config.algorithm,
        typ: 'JWT',
        ...(config.keyId ? { kid: config.keyId } : {}),
      })
      .sign(config.privateKey);
  } catch (err) {
    if (err instanceof AIDError) throw err;
    throw new AIDError('CONFIGURATION_ERROR', 'Could not sign the private_key_jwt client assertion', err);
  }
}

export interface ValidateClientAssertionOptions {
  assertion: string;
  publicKey: CryptoKey;
  clientId: string;
  audience: string;
  algorithms?: readonly AIDClientAssertionAlgorithm[];
  clockToleranceSeconds?: number;
}

/** Verify a client assertion and its RFC 7523 claims before trusting it. */
export async function validateClientAssertion(
  opts: ValidateClientAssertionOptions,
): Promise<JWTPayload> {
  if (!opts.assertion || !opts.publicKey || !opts.clientId || !opts.audience) {
    throw new AIDTokenError('Client assertion verification requires a token, public key, client ID and audience');
  }
  const allowed = opts.algorithms ?? [...ASYMMETRIC_ALGORITHMS] as AIDClientAssertionAlgorithm[];
  if (allowed.some((algorithm) => !ASYMMETRIC_ALGORITHMS.has(algorithm))) {
    throw new AIDTokenError('Client assertion algorithm allowlist contains an unsupported algorithm');
  }
  let payload: JWTPayload;
  try {
    const result = await jwtVerify(opts.assertion, opts.publicKey, {
      issuer: opts.clientId,
      audience: opts.audience,
      algorithms: [...allowed],
      clockTolerance: opts.clockToleranceSeconds ?? 60,
    });
    payload = result.payload;
    for (const header of ['jwk', 'jku', 'x5u', 'x5c', 'crit'] as const) {
      if (header in result.protectedHeader) {
        throw new AIDTokenError(`Client assertion contains forbidden header ${header}`);
      }
    }
  } catch (err) {
    if (err instanceof AIDTokenError) throw err;
    throw new AIDTokenError('Client assertion verification failed', err);
  }
  if (payload.sub !== opts.clientId || typeof payload.jti !== 'string' || !payload.jti ||
      typeof payload.iat !== 'number' || !Number.isFinite(payload.iat) ||
      typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw new AIDTokenError('Client assertion is missing valid sub, jti, iat or exp claims');
  }
  const lifetime = payload.exp - payload.iat;
  if (lifetime < 1 || lifetime > 600) {
    throw new AIDTokenError('Client assertion lifetime must be between 1 and 600 seconds');
  }
  const now = Math.floor(Date.now() / 1000);
  const tolerance = opts.clockToleranceSeconds ?? 60;
  if (payload.iat > now + tolerance) throw new AIDTokenError('Client assertion was issued in the future');
  return payload;
}
