import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { callbackUrlFromFormPost } from '../src/browser/callback.js';
import { createDpopProof, createDpopKeyPair } from '../src/core/dpop.js';
import { isRetryableStatus, retryAfterMs } from '../src/core/http.js';
import { parseIntrospectionResponse } from '../src/core/introspection.js';
import { validateLogoutTokenClaims } from '../src/core/logout.js';
import { assertSessionExportTenant, parseSessionExport } from '../src/core/session-export.js';
import { validateTokenHashes } from '../src/core/token-hash.js';

const vectors = JSON.parse(readFileSync(new URL('../conformance/roadmap-vectors.json', import.meta.url), 'utf8')) as any;

function decodePart(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;
}

describe('shared roadmap differential vectors', () => {
  it('verifies the shared at_hash and c_hash vectors', async () => {
    for (const tc of vectors.token_hashes.cases) {
      await expect(validateTokenHashes(
        { at_hash: tc.atHash, c_hash: tc.cHash },
        { alg: tc.alg },
        {
          accessToken: vectors.token_hashes.accessToken,
          authorizationCode: vectors.token_hashes.authorizationCode,
          requireTokenHashes: true,
        },
      )).resolves.toBeUndefined();
    }
    for (const tc of vectors.token_hashes.invalid) {
      const payload: Record<string, unknown> = {
        at_hash: vectors.token_hashes.cases[0].atHash,
        c_hash: vectors.token_hashes.cases[0].cHash,
      };
      let accessToken = vectors.token_hashes.accessToken;
      let authorizationCode = vectors.token_hashes.authorizationCode;
      if (tc.id === 'wrong-access-token') accessToken = tc.value;
      if (tc.id === 'wrong-code') authorizationCode = tc.value;
      if (tc.value === null) delete payload[tc.claim];
      else payload[tc.claim] = tc.value;
      await expect(validateTokenHashes(payload, { alg: 'RS256' }, {
        accessToken, authorizationCode, requireTokenHashes: true,
      })).rejects.toThrow();
    }
  });

  it('applies the shared PAR retry policy and DPoP shape', async () => {
    for (const tc of vectors.par.retry_cases) {
      const response = new Response('{}', { status: tc.status, headers: tc.retryAfter ? { 'Retry-After': tc.retryAfter } : {} });
      const allowed = isRetryableStatus(tc.status) && retryAfterMs(response) !== undefined;
      expect(allowed).toBe(tc.retry);
    }
    const keyPair = await createDpopKeyPair();
    const proof = await createDpopProof(keyPair, {
      httpMethod: vectors.par.dpop.method,
      httpUrl: vectors.par.dpop.htu,
      nowSeconds: 1700000000,
    });
    const parts = proof.split('.');
    const header = decodePart(parts[0]!);
    const payload = decodePart(parts[1]!);
    for (const field of vectors.par.dpop.requiredPayload) expect(payload).toHaveProperty(field);
    for (const field of vectors.par.dpop.forbiddenPayload) expect(payload).not.toHaveProperty(field);
    expect(header.typ).toBe('dpop+jwt');
  });

  it('converts only safe form_post callbacks', () => {
    for (const tc of vectors.form_post.cases) {
      const run = () => callbackUrlFromFormPost(tc.body, tc.redirectUri ?? vectors.form_post.redirectUri);
      if (!tc.valid) {
        expect(run).toThrow();
        continue;
      }
      const url = new URL(run());
      for (const [key, value] of Object.entries(tc.expectedQuery)) expect(url.searchParams.get(key)).toBe(value);
    }
  });

  it('carries a fresh nonce in DPoP proofs', async () => {
    const keyPair = await createDpopKeyPair();
    const proof = await createDpopProof(keyPair, {
      httpMethod: vectors.dpop_nonce.method,
      httpUrl: vectors.dpop_nonce.url,
      nonce: vectors.dpop_nonce.nonce,
      nowSeconds: 1700000000,
    });
    const payload = decodePart(proof.split('.')[1]!);
    for (const field of vectors.dpop_nonce.requiredPayload) expect(payload).toHaveProperty(field);
    expect(payload.nonce).toBe(vectors.dpop_nonce.nonce);
    expect(payload).not.toHaveProperty('ath');
  });

  it('validates session envelopes and tenant stamps', () => {
    const session = vectors.session_export.validSession;
    const envelope = JSON.stringify({ format: vectors.session_export.format, version: vectors.session_export.version, session });
    const parsed = parseSessionExport(envelope);
    expect(() => assertSessionExportTenant(parsed, session.issuer, session.clientId)).not.toThrow();
    expect(() => assertSessionExportTenant(parsed, 'https://other.example.test', session.clientId)).toThrow();
    for (const tc of vectors.session_export.invalid) {
      const value: any = JSON.parse(envelope);
      if (tc.id === 'wrong-format') value.format = tc.patch.format;
      else if (tc.id === 'wrong-version') value.version = tc.patch.version;
      else if (tc.id === 'missing-user') value.session = tc.patch.session;
      else if (tc.id === 'missing-access-token') value.session = tc.patch.session;
      else if (tc.id === 'cross-tenant') value.session.issuer = tc.patch.session.issuer;
      expect(() => {
        const parsedValue = parseSessionExport(JSON.stringify(value));
        assertSessionExportTenant(parsedValue, session.issuer, session.clientId);
      }).toThrow();
    }
  });

  it('validates back-channel logout claim shapes', () => {
    const spec = vectors.backchannel_logout;
    expect(() => validateLogoutTokenClaims(spec.validPayload)).not.toThrow();
    for (const tc of spec.invalidPayloads) {
      const payload: any = structuredClone(spec.validPayload);
      for (const field of tc.remove ?? []) delete payload[field];
      Object.assign(payload, tc.set ?? {});
      expect(() => validateLogoutTokenClaims(payload)).toThrow();
    }
  });

  it('parses the shared RFC 7662 introspection cases', () => {
    const spec = vectors.introspection;
    for (const tc of spec.cases) {
      const run = () => parseIntrospectionResponse(tc.payload, { clientId: spec.clientId, nowSeconds: spec.nowSeconds });
      if (tc.expectedError) expect(run).toThrow();
      else expect(run().active).toBe(tc.expectedActive);
    }
  });
});
