import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { createCodeChallenge } from '../src/browser/pkce.js';
import { normalizeIssuer, validateResolvedHostAddresses } from '../src/core/discovery.js';
import { AIDError, aidErrorCategory, type AIDErrorCode } from '../src/core/errors.js';
import { isRetryableStatus, parseRetryAfterMs } from '../src/core/http.js';
import {
  resolveSigningAlgorithms,
  validateVerifiedIdTokenClaims,
} from '../src/core/jwt.js';
import { redact, redactUrl } from '../src/core/logging.js';
import { assertCallbackUrl, normalizeReturnTo } from '../src/core/redirect.js';
import { shouldRefreshToken } from '../src/core/tokens.js';

interface ConformanceVectors {
  version: string;
  pkce_s256: Array<{ id: string; verifier: string; expectedChallenge: string }>;
  issuer_normalization: Array<{ id: string; input: string; valid: boolean; expected?: string }>;
  signing_algorithms: Array<{
    id: string;
    advertised: string[];
    allowed: string[] | null;
    valid: boolean;
    expected?: string[];
  }>;
  return_to_validation: Array<{
    id: string;
    returnTo: string;
    redirectUri: string;
    additionalOrigins: string[];
    valid: boolean;
    expected?: string;
  }>;
  callback_url_validation: Array<{
    id: string;
    callbackUrl: string;
    redirectUri: string;
    additionalOrigins: string[];
    valid: boolean;
  }>;
  id_token_claims: {
    issuer: string;
    audience: string;
    clockToleranceSeconds: number;
    cases: Array<{
      id: string;
      claims: Record<string, unknown>;
      nonce?: string;
      nonceRequired?: boolean;
      maxAgeSeconds?: number;
      valid: boolean;
    }>;
  };
  retryable_http_status: Array<{ status: number; retryable: boolean }>;
  error_categories: Array<{ code: AIDErrorCode; category: string }>;
  redaction: {
    sampleJwt: string;
    sensitiveKeys: string[];
    sensitiveUrl: string;
    forbiddenSubstrings: string[];
  };
  session_refresh_policy: Array<{
    id: string;
    expiresInMsFromNow: number | null;
    obtainedMsAgo: number;
    leewaySeconds: number;
    unknownIntervalMs: number;
    expectedShouldRefresh: boolean;
  }>;
  retry_after_parsing: {
    referenceNowMs: number;
    cases: Array<{ id: string; header: string; expectedMs: number | null }>;
  };
  dns_rebinding_validation: Array<{
    id: string;
    hostname: string;
    addresses: string[];
    valid: boolean;
  }>;
}

const vectors: ConformanceVectors = JSON.parse(
  readFileSync(new URL('../conformance/oidc-vectors.json', import.meta.url), 'utf8'),
);

function materializeClaims(raw: Record<string, unknown>, nowSec: number): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (k === 'expOffset' && typeof v === 'number') out.exp = nowSec + v;
    else if (k === 'iatOffset' && typeof v === 'number') out.iat = nowSec + v;
    else if (k === 'nbfOffset' && typeof v === 'number') out.nbf = nowSec + v;
    else if (k === 'authTimeOffset' && typeof v === 'number') out.auth_time = nowSec + v;
    else out[k] = v;
  }
  return out;
}

describe(`cross-language OIDC conformance vectors (v${vectors.version})`, () => {
  describe('PKCE S256', () => {
    for (const tc of vectors.pkce_s256) {
      it(tc.id, async () => {
        expect(await createCodeChallenge(tc.verifier)).toBe(tc.expectedChallenge);
      });
    }
  });

  describe('issuer normalization & SSRF protection', () => {
    for (const tc of vectors.issuer_normalization) {
      it(tc.id, () => {
        if (tc.valid) {
          expect(normalizeIssuer(tc.input)).toBe(tc.expected);
        } else {
          expect(() => normalizeIssuer(tc.input)).toThrow();
        }
      });
    }
  });

  describe('ID token signing algorithm resolution', () => {
    for (const tc of vectors.signing_algorithms) {
      it(tc.id, () => {
        if (tc.valid) {
          expect(resolveSigningAlgorithms(tc.advertised, tc.allowed ?? undefined)).toEqual(
            tc.expected,
          );
        } else {
          expect(() => resolveSigningAlgorithms(tc.advertised, tc.allowed ?? undefined)).toThrow();
        }
      });
    }
  });

  describe('returnTo open-redirect protection', () => {
    for (const tc of vectors.return_to_validation) {
      it(tc.id, () => {
        if (tc.valid) {
          expect(normalizeReturnTo(tc.returnTo, tc.redirectUri, tc.additionalOrigins)).toBe(
            tc.expected,
          );
        } else {
          expect(() =>
            normalizeReturnTo(tc.returnTo, tc.redirectUri, tc.additionalOrigins),
          ).toThrow();
        }
      });
    }
  });

  describe('callback URL validation & parameter pollution', () => {
    for (const tc of vectors.callback_url_validation) {
      it(tc.id, () => {
        if (tc.valid) {
          expect(() =>
            assertCallbackUrl(tc.callbackUrl, tc.redirectUri, {
              additionalOrigins: tc.additionalOrigins,
            }),
          ).not.toThrow();
        } else {
          expect(() =>
            assertCallbackUrl(tc.callbackUrl, tc.redirectUri, {
              additionalOrigins: tc.additionalOrigins,
            }),
          ).toThrow();
        }
      });
    }
  });

  describe('ID token claim enforcement', () => {
    const spec = vectors.id_token_claims;
    for (const tc of spec.cases) {
      it(tc.id, () => {
        const nowSec = Math.floor(Date.now() / 1000);
        const payload = materializeClaims(tc.claims, nowSec);
        const run = () =>
          validateVerifiedIdTokenClaims(payload, {
            issuer: spec.issuer,
            audience: spec.audience,
            clockToleranceSeconds: spec.clockToleranceSeconds,
            ...(tc.nonce !== undefined ? { nonce: tc.nonce } : {}),
            ...(tc.nonceRequired !== undefined ? { nonceRequired: tc.nonceRequired } : {}),
            ...(tc.maxAgeSeconds !== undefined ? { maxAgeSeconds: tc.maxAgeSeconds } : {}),
          });
        if (tc.valid) {
          expect(run).not.toThrow();
        } else {
          expect(run).toThrow();
        }
      });
    }
  });

  describe('retryable HTTP status matrix', () => {
    for (const tc of vectors.retryable_http_status) {
      it(`HTTP ${tc.status} -> retryable=${String(tc.retryable)}`, () => {
        expect(isRetryableStatus(tc.status)).toBe(tc.retryable);
      });
    }
  });

  describe('canonical error code -> category specification', () => {
    for (const tc of vectors.error_categories) {
      it(`${tc.code} -> ${tc.category}`, () => {
        const err = new AIDError(tc.code, `test ${vectors.redaction.sampleJwt}`);
        expect(aidErrorCategory(err)).toBe(tc.category);
        expect(err.category).toBe(tc.category);
        expect(err.message).not.toContain(vectors.redaction.sampleJwt);
      });
    }
  });

  describe('secret-safe redaction', () => {
    it('redacts sensitive keys, JWTs, Bearer headers, and sensitive URLs', () => {
      const sample: Record<string, unknown> = { safe: 'visible', jwt_in_text: `Failed token=${vectors.redaction.sampleJwt}` };
      for (const key of vectors.redaction.sensitiveKeys) {
        sample[key] = 'super-secret-value';
      }
      const redacted = redact(sample) as Record<string, unknown>;
      expect(redacted.safe).toBe('visible');
      expect(String(redacted.jwt_in_text)).not.toContain(vectors.redaction.sampleJwt);
      for (const key of vectors.redaction.sensitiveKeys) {
        expect(redacted[key]).toBe('[redacted]');
      }
      expect(redact(vectors.redaction.sampleJwt)).toBe('[redacted-token]');
      expect(String(redact('Authorization: Bearer supersecretvalue123'))).not.toContain(
        'supersecretvalue123',
      );
      const safeUrl = redactUrl(vectors.redaction.sensitiveUrl);
      for (const forbidden of vectors.redaction.forbiddenSubstrings) {
        expect(safeUrl).not.toContain(forbidden);
      }
    });
  });

  describe('session refresh policy', () => {
    const now = 1_750_000_000_000;
    for (const tc of vectors.session_refresh_policy) {
      it(tc.id, () => {
        const result = shouldRefreshToken(
          {
            accessToken: 'tok',
            tokenType: 'Bearer',
            obtainedAt: now - tc.obtainedMsAgo,
            ...(tc.expiresInMsFromNow !== null ? { expiresAt: now + tc.expiresInMsFromNow } : {}),
          },
          {
            leewaySeconds: tc.leewaySeconds,
            unknownExpiryRefreshIntervalMs: tc.unknownIntervalMs,
            now,
          },
        );
        expect(result).toBe(tc.expectedShouldRefresh);
      });
    }
  });

  describe('Retry-After differential parsing', () => {
    const refNow = vectors.retry_after_parsing.referenceNowMs;
    for (const tc of vectors.retry_after_parsing.cases) {
      it(tc.id, () => {
        const parsed = parseRetryAfterMs(tc.header, refNow);
        expect(parsed ?? null).toBe(tc.expectedMs);
      });
    }
  });

  describe('DNS-rebinding / resolved-IP SSRF validation', () => {
    for (const tc of vectors.dns_rebinding_validation) {
      it(tc.id, () => {
        if (tc.valid) {
          expect(() => validateResolvedHostAddresses(tc.hostname, tc.addresses)).not.toThrow();
        } else {
          expect(() => validateResolvedHostAddresses(tc.hostname, tc.addresses)).toThrow();
        }
      });
    }
  });
});
