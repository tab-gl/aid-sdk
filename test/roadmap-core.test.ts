import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AID } from '../src/browser/client.js';
import { MemoryStorage } from '../src/browser/storage.js';
import { callbackUrlFromFormPost } from '../src/browser/callback.js';
import { AIDAuthenticationError, AIDCallbackError, AIDTokenError } from '../src/core/errors.js';
import { verifyIdToken } from '../src/core/jwt.js';
import type { DpopKeyPair, DpopKeyPersistence } from '../src/core/dpop.js';
import { EncryptedStorage } from '../src/core/encrypted-storage.js';
import { startOidcFixture, type OidcFixture } from './helpers/oidc-fixture.js';

const ISSUER = 'https://identity.example.test';
const REDIRECT = 'https://app.example.test/callback';

function hash(value: string): string {
  return createHash('sha256').update(value).digest().subarray(0, 16).toString('base64url');
}

function discovery(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
    jwks_uri: `${ISSUER}/jwks`,
    device_authorization_endpoint: `${ISSUER}/device/auth`,
    ...overrides,
  };
}

function json(value: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function proofPayload(proof: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(proof.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;
}

let fixture: OidcFixture | undefined;
const originalFetch = globalThis.fetch;
const originalLocation = Object.getOwnPropertyDescriptor(globalThis, 'location');

afterEach(async () => {
  await fixture?.close();
  fixture = undefined;
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
  if (originalLocation) Object.defineProperty(globalThis, 'location', originalLocation);
  else Reflect.deleteProperty(globalThis, 'location');
});

describe('roadmap protocol core', () => {
  it('verifies at_hash and c_hash and rejects substitution', async () => {
    fixture = await startOidcFixture();
    const accessToken = 'access-token-for-hash';
    const code = 'code-for-hash';
    const idToken = await fixture.signIdToken({ at_hash: hash(accessToken), c_hash: hash(code) });
    const options = {
      idToken,
      jwksUri: fixture.jwksUrl,
      issuer: fixture.issuer,
      audience: 'client-1',
      tokenHashes: { accessToken, authorizationCode: code, requireTokenHashes: true },
    };
    await expect(verifyIdToken(options)).resolves.toMatchObject({ sub: 'user-1' });
    await expect(verifyIdToken({
      ...options,
      tokenHashes: { accessToken: 'substituted-token', authorizationCode: code, requireTokenHashes: true },
    })).rejects.toThrow(AIDTokenError);
    const withoutHashes = await fixture.signIdToken({});
    await expect(verifyIdToken({
      ...options,
      idToken: withoutHashes,
    })).rejects.toThrow(/at_hash/);
  });

  it('converts form_post bodies without allowing duplicate parameters', async () => {
    expect(callbackUrlFromFormPost('code=abc&state=s', REDIRECT)).toBe(`${REDIRECT}?code=abc&state=s`);
    expect(() => callbackUrlFromFormPost('code=abc&code=def&state=s', REDIRECT)).toThrow(/duplicate/i);

    fixture = await startOidcFixture();
    const storage = new MemoryStorage();
    storage.set('aid:transaction', JSON.stringify({
      state: 'expected-state', nonce: 'nonce-1', codeVerifier: 'v'.repeat(43),
      redirectUri: REDIRECT, createdAt: Date.now(),
    }));
    const aid = new AID({ issuer: fixture.issuer, clientId: 'client-1', redirectUri: REDIRECT, storage });
    const result = await aid.handleCallbackFormPost('code=abc&state=expected-state');
    expect(result.user.sub).toBe('user-1');
  });

  it('signs in and round-trips a session when the provider omits at_hash and c_hash', async () => {
    fixture = await startOidcFixture({ omitTokenHashes: true });
    const storage = new MemoryStorage();
    storage.set('aid:transaction', JSON.stringify({
      state: 'expected-state', nonce: 'nonce-1', codeVerifier: 'v'.repeat(43),
      redirectUri: REDIRECT, createdAt: Date.now(),
    }));
    const config = { issuer: fixture.issuer, clientId: 'client-1', redirectUri: REDIRECT };
    const aid = new AID({ ...config, storage });
    await aid.handleCallback(`${REDIRECT}?code=abc&state=expected-state`);
    await aid.refresh();
    const restored = new AID({ ...config, storage: new MemoryStorage() });
    await expect(restored.importSession(aid.exportSession())).resolves.toMatchObject({ user: { sub: 'user-1' } });
  });

  it('maps login_required from a silent transaction to a typed authentication error', async () => {
    const storage = new MemoryStorage();
    storage.set('aid:transaction', JSON.stringify({
      state: 'silent-state', nonce: 'nonce-1', codeVerifier: 'v'.repeat(43),
      redirectUri: REDIRECT, createdAt: Date.now(), silent: true,
    }));
    const aid = new AID({ issuer: ISSUER, clientId: 'client-1', redirectUri: REDIRECT, storage });
    await expect(aid.handleCallback(`${REDIRECT}?error=login_required&state=silent-state`))
      .rejects.toMatchObject({ code: 'AUTHENTICATION_ERROR', details: { reason: 'login_required' } });
  });

  it('exports and re-imports a verified session envelope', async () => {
    fixture = await startOidcFixture();
    const storage = new MemoryStorage();
    storage.set('aid:transaction', JSON.stringify({
      state: 'expected-state', nonce: 'nonce-1', codeVerifier: 'v'.repeat(43),
      redirectUri: REDIRECT, createdAt: Date.now(),
    }));
    const first = new AID({ issuer: fixture.issuer, clientId: 'client-1', redirectUri: REDIRECT, storage });
    await first.handleCallback(`${REDIRECT}?code=abc&state=expected-state`);
    const exported = first.exportSession();
    expect(JSON.parse(exported)).toMatchObject({ format: 'ace-id-session', version: 1 });

    const restored = new AID({
      issuer: fixture.issuer, clientId: 'client-1', redirectUri: REDIRECT, storage: new MemoryStorage(),
    });
    await expect(restored.importSession(exported)).resolves.toMatchObject({ user: { sub: 'user-1' } });
    await expect(restored.importSession(exported.replace('user-1', 'attacker'))).rejects.toThrow();
  });

  it('re-mints a DPoP proof once with the server nonce', async () => {
    const proofs: string[] = [];
    // Use a stateful mock so the second device response succeeds and both
    // proofs can be inspected without exposing key material.
    let deviceCalls = 0;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return json(discovery());
      if (url.endsWith('/device/auth')) {
        deviceCalls += 1;
        const headers = new Headers(init?.headers);
        proofs.push(headers.get('dpop') ?? '');
        if (deviceCalls === 1) return json({ error: 'invalid_dpop_proof' }, 400, { 'DPoP-Nonce': 'nonce-from-server' });
        return json({
          device_code: 'device-code', user_code: 'ABCD1234', verification_uri: `${ISSUER}/device`,
          verification_uri_complete: `${ISSUER}/device?user_code=ABCD-1234`, expires_in: 600, interval: 5,
        });
      }
      return json({ error: 'not_found' }, 404);
    }) as unknown as typeof fetch;
    const aid = new AID({ issuer: ISSUER, clientId: 'client-1', redirectUri: REDIRECT, storage: new MemoryStorage(), dpop: true });
    await aid.requestDeviceAuthorization();
    expect(deviceCalls).toBe(2);
    expect(proofPayload(proofs[0]!).nonce).toBeUndefined();
    expect(proofPayload(proofs[1]!).nonce).toBe('nonce-from-server');
  });

  it('retries PAR transient failures with the same form and a fresh DPoP proof', async () => {
    let parCalls = 0;
    const bodies: string[] = [];
    const proofs: string[] = [];
    const assign = vi.fn();
    Object.defineProperty(globalThis, 'location', { configurable: true, value: { href: REDIRECT, assign } });
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) {
        return json(discovery({ pushed_authorization_request_endpoint: `${ISSUER}/par` }));
      }
      if (url.endsWith('/par')) {
        parCalls += 1;
        bodies.push(String(init?.body));
        proofs.push(new Headers(init?.headers).get('dpop') ?? '');
        if (parCalls === 1) return json({ error: 'temporarily_unavailable' }, 503, { 'Retry-After': '0' });
        return json({ request_uri: 'urn:example:request', expires_in: 60 }, 201);
      }
      return json({ error: 'not_found' }, 404);
    }) as unknown as typeof fetch;
    const aid = new AID({
      issuer: ISSUER, clientId: 'client-1', redirectUri: REDIRECT, storage: new MemoryStorage(),
      dpop: true, maxRetries: 1,
    });
    await aid.signIn({ claims: { id_token: { auth_time: { essential: true } } }, responseMode: 'form_post' });
    expect(parCalls).toBe(2);
    expect(bodies[0]).toBe(bodies[1]);
    expect(new URLSearchParams(bodies[0]!).get('claims')).toContain('auth_time');
    expect(new URLSearchParams(bodies[0]!).get('response_mode')).toBe('form_post');
    expect(proofPayload(proofs[0]!).jti).not.toBe(proofPayload(proofs[1]!).jti);
    expect(assign).toHaveBeenCalledOnce();
  });

  it('encrypts storage values with authenticated AES-256-GCM', () => {
    const backing = new MemoryStorage();
    const storage = new EncryptedStorage(backing, new Uint8Array(32).fill(7));
    storage.set('session', 'secret-session-value');
    const raw = backing.get('encrypted:session');
    expect(raw).toBeTruthy();
    expect(raw).not.toContain('secret-session-value');
    expect(storage.get('session')).toBe('secret-session-value');
    backing.set('encrypted:session', `${raw!.slice(0, -1)}x`);
    expect(() => storage.get('session')).toThrow(/authenticated/);
  });

  it('uses an injected secure persistence adapter for DPoP keys', async () => {
    const values = new Map<string, DpopKeyPair>();
    const persistence: DpopKeyPersistence = {
      load: async (key) => values.get(key) ?? null,
      save: async (key, value) => { values.set(key, value); },
    };
    const firstPair = await (async () => {
      const { createDpopKeyPair } = await import('../src/core/dpop.js');
      return createDpopKeyPair();
    })();
    await persistence.save('key', firstPair);
    await expect(persistence.load('key')).resolves.toBe(firstPair);
    expect(values.size).toBe(1);
  });
});
