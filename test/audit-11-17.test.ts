import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchWithRetry, readBoundedText } from '../src/core/http.js';
import { fetchDiscovery } from '../src/core/discovery.js';
import { validateAIDConfig } from '../src/core/config.js';

afterEach(() => vi.unstubAllGlobals());

describe('audit #11: timeout covers the response body', () => {
  it('aborts a body that stalls after headers', async () => {
    vi.stubGlobal('fetch', (_url: string, init: RequestInit) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          init.signal!.addEventListener('abort', () => controller.error(init.signal!.reason));
        },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    });
    const res = await fetchWithRetry('https://x.test/', {}, { timeoutMs: 50, retry: { maxRetries: 0 } });
    await expect(readBoundedText(res)).rejects.toBeDefined();
  });
});

describe('audit #15: algorithm allowlist matches the runtime', () => {
  it('still accepts valid algorithms', () => {
    const r = validateAIDConfig({ issuer: 'https://i.test', clientId: 'c', redirectUri: 'https://a.test/cb', allowedSigningAlgorithms: ['RS256', 'ES384', 'PS512', 'EdDSA'] } as never);
    expect(JSON.stringify(r)).toMatch(/"signing-algorithms","status":"pass"/);
  });
  it.each(['RS', 'ES', 'RS1', 'EdDSA1'])('rejects %s', (alg) => {
    const issues = JSON.stringify(
      validateAIDConfig({ issuer: 'https://i.test', clientId: 'c', redirectUri: 'https://a.test/cb', allowedSigningAlgorithms: [alg] } as never),
    );
    expect(issues).toMatch(/"signing-algorithms","status":"fail"/);
  });
});

describe('audit #17: IPv6 loopback issuer', () => {
  it('accepts http://[::1] endpoints from an http://[::1] issuer', async () => {
    const issuer = 'http://[::1]:3000';
    vi.stubGlobal('fetch', () => Promise.resolve(new Response(JSON.stringify({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      jwks_uri: `${issuer}/jwks`,
      userinfo_endpoint: `${issuer}/userinfo`,
    }), { status: 200, headers: { 'content-type': 'application/json' } })));
    await expect(fetchDiscovery(issuer)).resolves.toMatchObject({ issuer });
  });
});
