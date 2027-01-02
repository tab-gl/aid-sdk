import { AIDTokenError } from './errors.js';
import type { AIDIntrospectionResult } from './types.js';

export interface ParseIntrospectionOptions {
  clientId: string;
  /** Epoch seconds; injectable for deterministic conformance tests. */
  nowSeconds?: number;
}

/** Parse and validate an RFC 7662 introspection response. */
export function parseIntrospectionResponse(
  payload: Record<string, unknown>,
  options: ParseIntrospectionOptions,
): AIDIntrospectionResult {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) ||
      typeof payload.active !== 'boolean') {
    throw new AIDTokenError('Introspection response is missing a boolean active claim');
  }
  const result: AIDIntrospectionResult = { active: payload.active };
  const stringClaim = (source: string, target: string): void => {
    const value = payload[source];
    if (value === undefined) return;
    if (typeof value !== 'string') throw new AIDTokenError(`Introspection ${source} claim must be a string`);
    result[target] = value;
  };
  stringClaim('sub', 'sub');
  stringClaim('scope', 'scope');
  stringClaim('iss', 'iss');
  stringClaim('token_type', 'tokenType');
  stringClaim('username', 'username');

  if (payload.client_id !== undefined) {
    if (typeof payload.client_id !== 'string' || !payload.client_id) {
      throw new AIDTokenError('Introspection client_id claim must be a non-empty string');
    }
    if (payload.client_id !== options.clientId) {
      throw new AIDTokenError('Introspection response belongs to a different client');
    }
    result.clientId = payload.client_id;
  }
  if (payload.aud !== undefined) {
    const audiences = typeof payload.aud === 'string' ? [payload.aud] : payload.aud;
    if (!Array.isArray(audiences) || audiences.length === 0 ||
        audiences.some((item) => typeof item !== 'string' || !item) ||
        !audiences.includes(options.clientId)) {
      throw new AIDTokenError('Introspection audience does not match this client');
    }
    result.aud = payload.aud as string | string[];
  }
  for (const field of ['exp', 'iat', 'nbf'] as const) {
    const value = payload[field];
    if (value === undefined) continue;
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new AIDTokenError(`Introspection ${field} claim must be a valid timestamp`);
    }
    result[field] = value;
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  // RFC 7662 defines expired and not-yet-valid tokens as inactive. Preserve
  // the other claims for diagnostics while ensuring callers cannot treat one
  // as active because of a stale or inconsistent provider response.
  if (result.active && ((result.exp !== undefined && result.exp <= now) ||
      (result.nbf !== undefined && result.nbf > now))) {
    result.active = false;
  }
  return result;
}
