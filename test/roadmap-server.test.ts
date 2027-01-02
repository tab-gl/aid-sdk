import { afterEach, describe, expect, it, vi } from 'vitest';
import { jwtVerify } from 'jose';
import { AIDServer } from '../src/server/client.js';
import { BACKCHANNEL_LOGOUT_EVENT } from '../src/core/logout.js';
import { startOidcFixture, type OidcFixture } from './helpers/oidc-fixture.js';

const ISSUER = 'https://identity.example.test';
const REDIRECT = 'https://app.example.test/callback';
const originalFetch = globalThis.fetch;
let fixture: OidcFixture | undefined;

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
}

function discovery(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    jwks_uri: `${ISSUER}/jwks`,
    introspection_endpoint: `${ISSUER}/introspect`,
    ...overrides,
  };
}

afterEach(async () => {
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
  await fixture?.close();
  fixture = undefined;
});

describe('confidential server roadmap features', () => {
  it('uses private_key_jwt without requiring a client secret', async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    );
    let tokenBody = '';
    let authorization: string | null = null;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return json(discovery());
      if (url.endsWith('/token')) {
        tokenBody = String(init?.body);
        authorization = new Headers(init?.headers).get('authorization');
        return json({ access_token: 'access', token_type: 'Bearer', expires_in: 60 });
      }
      return json({ error: 'not_found' }, 404);
    }) as unknown as typeof fetch;
    const server = new AIDServer({
      issuer: ISSUER,
      clientId: 'client-1',
      clientAssertion: { privateKey: pair.privateKey, algorithm: 'RS256', keyId: 'client-key' },
    });
    await server.exchangeCode('code', REDIRECT);
    const body = new URLSearchParams(tokenBody);
    expect(body.get('client_id')).toBe('client-1');
    expect(body.get('client_assertion_type')).toBe('urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    expect(authorization).toBeNull();
    const assertion = body.get('client_assertion')!;
    const verified = await jwtVerify(assertion, pair.publicKey, {
      issuer: 'client-1', audience: `${ISSUER}/token`, algorithms: ['RS256'],
    });
    expect(verified.payload).toMatchObject({ iss: 'client-1', sub: 'client-1', aud: `${ISSUER}/token` });
    expect(verified.protectedHeader.kid).toBe('client-key');
  });

  it('introspects a token and rejects a response for another client', async () => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return json(discovery());
      if (url.endsWith('/introspect')) {
        return json({ active: true, sub: 'user-1', client_id: 'client-1', scope: 'openid', exp: 4_000_000_000 });
      }
      return json({ error: 'not_found' }, 404);
    }) as unknown as typeof fetch;
    const server = new AIDServer({ issuer: ISSUER, clientId: 'client-1', clientSecret: 'secret' });
    await expect(server.introspect('token')).resolves.toMatchObject({ active: true, sub: 'user-1', clientId: 'client-1' });

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return json(discovery());
      if (url.endsWith('/introspect')) return json({ active: true, sub: 'user-1', client_id: 'other-client' });
      return json({ error: 'not_found' }, 404);
    }) as unknown as typeof fetch;
    const other = new AIDServer({ issuer: ISSUER, clientId: 'client-1', clientSecret: 'secret' });
    await expect(other.introspect('token')).rejects.toThrow(/different client/);
  });

  it('verifies back-channel logout tokens and requires the logout event', async () => {
    fixture = await startOidcFixture();
    const server = new AIDServer({ issuer: fixture.issuer, clientId: 'client-1', clientSecret: 'secret' });
    const logoutToken = await fixture.signIdToken({
      nonce: undefined, sid: 'session-1', jti: 'logout-1', events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
    });
    await expect(server.verifyLogoutToken(logoutToken)).resolves.toMatchObject({ sid: 'session-1', jti: 'logout-1' });
    const invalid = await fixture.signIdToken({ sub: 'user-1', jti: 'logout-2' });
    await expect(server.verifyLogoutToken(invalid)).rejects.toThrow(/events/);
  });
});
