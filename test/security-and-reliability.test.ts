import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AID } from '../src/browser/client.js';
import { MemoryStorage } from '../src/browser/storage.js';
import { DiscoveryCache, fetchDiscovery, normalizeIssuer, validateResolvedHostAddresses } from '../src/core/discovery.js';
import { AIDError, AIDTokenError } from '../src/core/errors.js';
import { jwksFor } from '../src/core/jwks.js';
import { validateVerifiedIdTokenClaims, verifyIdToken } from '../src/core/jwt.js';
import { redact } from '../src/core/logging.js';
import { assertCallbackUrl, normalizeReturnTo } from '../src/core/redirect.js';
import { AIDServer } from '../src/server/client.js';
import type { AIDSession, AIDStorage } from '../src/core/types.js';
import { createMockOIDCIssuer } from '../src/testing/oidc-mock.js';

const SAMPLE_JWT =
  'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsImV4cCI6OTk5OTk5OTk5OX0.c2lnbmF0dXJlX3NlY3JldF9ieXRlcw';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('security & reliability hardening (v0.2.6)', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.unstubAllGlobals();
  });

  describe('secret-safe errors & logging', () => {
    it('scrubs JWTs, Bearer/Basic credentials, and sensitive query params from AIDError', () => {
      const err = new AIDTokenError(
        `Refresh failed for Bearer superSecretToken99 with ${SAMPLE_JWT} at https://app.example/cb?code=authcode99&state=st88`,
        undefined,
        'invalid_grant',
        {
          details: {
            access_token: 'raw-access-token',
            nestedUrl: new URL('https://u:p@app.example/cb?code=secret123#id_token=tok999'),
            embedded: `Authorization: Basic dXNlcjpwYXNzMTIzNDU=`,
          },
        },
      );
      const recoveryErr = new AIDError('TOKEN_ERROR', 'scrub check', {
        recovery: `Retry without ${SAMPLE_JWT}`,
      });

      expect(err.message).not.toContain('superSecretToken99');
      expect(err.message).not.toContain(SAMPLE_JWT);
      expect(err.message).not.toContain('authcode99');
      expect(err.message).not.toContain('st88');
      expect(recoveryErr.recovery).not.toContain(SAMPLE_JWT);
      const serializedDetails = JSON.stringify(err.details);
      expect(serializedDetails).not.toContain('raw-access-token');
      expect(serializedDetails).not.toContain('secret123');
      expect(serializedDetails).not.toContain('tok999');
      expect(serializedDetails).not.toContain('dXNlcjpwYXNzMTIzNDU=');
    });

    it('redacts URL objects and Error.message containing embedded secrets', () => {
      const out = redact({
        url: new URL('https://alice:pw@app.example/cb?code=abc123#frag'),
        err: new Error(`Boom Bearer myVerySecretBearerToken ${SAMPLE_JWT}`),
      }) as Record<string, unknown>;

      expect(String(out.url)).not.toContain('abc123');
      expect(String(out.url)).not.toContain('alice');
      expect(JSON.stringify(out.err)).not.toContain('myVerySecretBearerToken');
      expect(JSON.stringify(out.err)).not.toContain(SAMPLE_JWT);
    });
  });

  describe('SSRF protection & JWT algorithm guards', () => {
    it('blocks non-loopback HTTPS issuers from pivoting discovery endpoints to loopback or metadata hosts', async () => {
      const maliciousEndpoints = [
        'https://127.0.0.1/token',
        'http://localhost:8080/token',
        'https://169.254.169.254/latest/meta-data/iam',
        'https://metadata.google.internal/token',
        'https://10.0.0.1/token',
        'https://[::ffff:169.254.169.254]/token',
        'https://[fe80::1]/token',
      ];

      for (const badTokenEndpoint of maliciousEndpoints) {
        globalThis.fetch = vi.fn(async () =>
          jsonResponse({
            issuer: 'https://id.example.com',
            authorization_endpoint: 'https://id.example.com/authorize',
            token_endpoint: badTokenEndpoint,
            jwks_uri: 'https://id.example.com/jwks',
          }),
        );

        await expect(
          fetchDiscovery('https://id.example.com', 2000, undefined, { retry: false }),
        ).rejects.toThrow();
      }
    });

    it('blocks SSRF targets on direct jwksFor calls and non-asymmetric algorithms on direct verifyIdToken calls', async () => {
      expect(() => jwksFor('https://169.254.169.254/jwks.json')).toThrow(/prohibited/i);
      expect(() => jwksFor('https://metadata.google.internal/jwks.json')).toThrow(/prohibited/i);
      expect(() => jwksFor('https://[::ffff:a9fe:a9fe]/jwks.json')).toThrow(/prohibited/i);
      expect(() => jwksFor('https://id.example.com/jwks#frag')).toThrow(/fragment/i);

      await expect(
        verifyIdToken({
          idToken: SAMPLE_JWT,
          jwksUri: 'https://id.example.com/jwks.json',
          issuer: 'https://id.example.com',
          audience: 'client-1',
          algorithms: ['HS256'],
        }),
      ).rejects.toThrow(/asymmetric/i);
    });
  });

  describe('DiscoveryCache HTTP Cache-Control & bounded eviction', () => {
    it('honors Cache-Control no-store, clamps TTL to max-age, and evicts oldest entry past maxEntries', async () => {
      let now = 1_000_000;
      let calls = 0;
      let cacheControl = 'no-store';

      globalThis.fetch = vi.fn(async (input) => {
        calls += 1;
        const url = String(input);
        const issuer = url.replace('/.well-known/openid-configuration', '');
        return jsonResponse(
          {
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
          },
          200,
          { 'cache-control': cacheControl },
        );
      });

      const cache = new DiscoveryCache({ ttlMs: 60_000, maxEntries: 2, now: () => now, retry: false });

      // no-store must never cache
      await cache.get('https://a.example.com');
      await cache.get('https://a.example.com');
      expect(calls).toBe(2);
      expect(cache.size).toBe(0);

      // max-age=5 clamps 60s TTL to 5s
      cacheControl = 'public, max-age=5';
      await cache.get('https://a.example.com');
      expect(cache.size).toBe(1);
      now += 3_000;
      await cache.get('https://a.example.com');
      expect(calls).toBe(3);
      now += 3_000; // 6s > 5s max-age
      await cache.get('https://a.example.com');
      expect(calls).toBe(4);

      // maxEntries=2 bounds memory by evicting oldest issuer
      await cache.get('https://b.example.com');
      await cache.get('https://c.example.com');
      expect(cache.size).toBe(2);
    });
  });

  describe('cross-tenant storage isolation & stale-tab overwrite guard', () => {
    it('isolates sessions across issuers and clientIds sharing the same storage without deleting other tenants', () => {
      const storage = new MemoryStorage();
      const tenantA = new AID({
        issuer: 'https://tenant-a.example.com',
        clientId: 'client-a',
        redirectUri: 'https://app.example.com/cb',
        storage,
        syncTabs: false,
      });
      const tenantB = new AID({
        issuer: 'https://tenant-b.example.com',
        clientId: 'client-b',
        redirectUri: 'https://app.example.com/cb',
        storage,
        syncTabs: false,
      });

      const sessionA: AIDSession = {
        user: { sub: 'alice' },
        tokens: {
          accessToken: 'tok-a',
          tokenType: 'Bearer',
          expiresAt: Date.now() + 60_000,
          obtainedAt: Date.now(),
        },
        issuer: 'https://tenant-a.example.com',
        clientId: 'client-a',
      };
      storage.set('aid:session', JSON.stringify(sessionA));

      // Tenant A sees its session; Tenant B ignores it WITHOUT wiping Tenant A's data!
      expect(tenantA.getSession()?.user.sub).toBe('alice');
      expect(tenantB.getSession()).toBeNull();
      expect(storage.get('aid:session')).not.toBeNull();
      expect(tenantA.getSession()?.tokens.accessToken).toBe('tok-a');

      // Legacy unstamped sessions remain backwards-compatible.
      const legacySession: AIDSession = {
        user: { sub: 'legacy-user' },
        tokens: { accessToken: 'tok-legacy', tokenType: 'Bearer', expiresAt: Date.now() + 60_000 },
      };
      storage.set('aid:session', JSON.stringify(legacySession));
      expect(tenantA.getSession()?.user.sub).toBe('legacy-user');

      tenantA.destroy();
      tenantB.destroy();
    });

    it('prevents a stale tab from overwriting a strictly newer session in shared storage', async () => {
      const mock = await createMockOIDCIssuer();
      const storage = new MemoryStorage();
      const now = Date.now();

      const freshSession: AIDSession = {
        user: { sub: 'user-1', name: 'Old Name' },
        tokens: {
          accessToken: 'fresh-access-token',
          refreshToken: 'rt-new',
          tokenType: 'Bearer',
          expiresAt: now + 3_600_000,
          obtainedAt: now + 5_000,
        },
        issuer: mock.issuer,
        clientId: 'app-1',
      };
      const staleSession: AIDSession = {
        user: { sub: 'user-1', name: 'Old Name' },
        tokens: {
          accessToken: 'stale-access-token',
          refreshToken: 'rt-old',
          tokenType: 'Bearer',
          expiresAt: now + 3_000_000,
          obtainedAt: now - 10_000,
        },
        issuer: mock.issuer,
        clientId: 'app-1',
      };

      storage.set('aid:session', JSON.stringify(staleSession));
      const aid = new AID({
        issuer: mock.issuer,
        clientId: 'app-1',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });

      // Intercept UserInfo: while profile fetch is in flight, another tab persists freshSession.
      globalThis.fetch = vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith('/userinfo')) {
          storage.set('aid:session', JSON.stringify(freshSession));
          return jsonResponse({ sub: 'user-1', name: 'Updated Profile Name' });
        }
        return mock.fetch(input, init);
      });

      const user = await aid.fetchUserProfile();
      expect(user.name).toBe('Updated Profile Name');
      // Must preserve the fresher tab's access/refresh tokens rather than overwriting with stale tokens.
      expect(aid.getSession()?.tokens.accessToken).toBe('fresh-access-token');
      expect(aid.getSession()?.tokens.refreshToken).toBe('rt-new');

      aid.destroy();
    });
  });

  describe('cross-tab refresh coordination & rotation-race recovery', () => {
    it('coordinates concurrent tabs via Web Locks so only one tab calls the token endpoint', async () => {
      const mock = await createMockOIDCIssuer();
      const storage = new MemoryStorage();
      let tokenPosts = 0;

      // Minimal exclusive Web Lock queue simulating browser navigator.locks.
      let lockTail = Promise.resolve();
      const mockLocks = {
        request: async <T,>(_name: string, _opts: unknown, fn: () => Promise<T>): Promise<T> => {
          const prev = lockTail;
          let release!: () => void;
          lockTail = new Promise<void>((r) => {
            release = r;
          });
          await prev;
          try {
            return await fn();
          } finally {
            release();
          }
        },
      };
      vi.stubGlobal('navigator', { ...globalThis.navigator, locks: mockLocks, onLine: true });

      const initialSession: AIDSession = {
        user: { sub: 'user-lock' },
        tokens: {
          accessToken: 'old-access',
          refreshToken: 'rt-1',
          tokenType: 'Bearer',
          expiresAt: Date.now() - 10_000,
          obtainedAt: Date.now() - 3_600_000,
        },
        issuer: mock.issuer,
        clientId: 'client-lock',
      };
      storage.set('aid:session', JSON.stringify(initialSession));

      globalThis.fetch = vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith('/token')) {
          tokenPosts += 1;
          await new Promise((r) => setTimeout(r, 35));
          return jsonResponse({
            access_token: `rotated-access-${tokenPosts}`,
            refresh_token: `rt-${tokenPosts + 1}`,
            token_type: 'Bearer',
            expires_in: 3600,
          });
        }
        return mock.fetch(input, init);
      });

      const tab1 = new AID({
        issuer: mock.issuer,
        clientId: 'client-lock',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });
      const tab2 = new AID({
        issuer: mock.issuer,
        clientId: 'client-lock',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });

      const [s1, s2] = await Promise.all([tab1.refresh(), tab2.refresh()]);
      expect(tokenPosts).toBe(1);
      expect(s1.tokens.accessToken).toBe('rotated-access-1');
      expect(s2.tokens.accessToken).toBe('rotated-access-1');
      expect(s2.tokens.refreshToken).toBe('rt-2');

      tab1.destroy();
      tab2.destroy();
    });

    it('adopts a concurrently rotated session on invalid_grant instead of logging the user out', async () => {
      const mock = await createMockOIDCIssuer();
      const storage = new MemoryStorage();

      const oldSession: AIDSession = {
        user: { sub: 'user-race' },
        tokens: {
          accessToken: 'old-access',
          refreshToken: 'rt-consumed',
          tokenType: 'Bearer',
          expiresAt: Date.now() - 1_000,
          obtainedAt: Date.now() - 60_000,
        },
        issuer: mock.issuer,
        clientId: 'client-race',
      };
      storage.set('aid:session', JSON.stringify(oldSession));

      globalThis.fetch = vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith('/token')) {
          // Simulate another tab winning the rotation race while our POST is in flight.
          storage.set(
            'aid:session',
            JSON.stringify({
              ...oldSession,
              tokens: {
                accessToken: 'winner-access',
                refreshToken: 'rt-winner',
                tokenType: 'Bearer',
                expiresAt: Date.now() + 3_600_000,
                obtainedAt: Date.now(),
              },
            }),
          );
          return jsonResponse(
            { error: 'invalid_grant', error_description: 'refresh token already rotated' },
            400,
          );
        }
        return mock.fetch(input, init);
      });

      const aid = new AID({
        issuer: mock.issuer,
        clientId: 'client-race',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });

      const recovered = await aid.refresh();
      expect(recovered.tokens.accessToken).toBe('winner-access');
      expect(recovered.tokens.refreshToken).toBe('rt-winner');
      expect(aid.isAuthenticated()).toBe(true);

      aid.destroy();
    });

    it('still clears the session on genuine invalid_grant when no other tab rotated it', async () => {
      const mock = await createMockOIDCIssuer();
      const storage = new MemoryStorage();
      const oldSession: AIDSession = {
        user: { sub: 'user-revoked' },
        tokens: {
          accessToken: 'old-access',
          refreshToken: 'rt-revoked',
          tokenType: 'Bearer',
          expiresAt: Date.now() - 1_000,
          obtainedAt: Date.now() - 60_000,
        },
        issuer: mock.issuer,
        clientId: 'client-revoked',
      };
      storage.set('aid:session', JSON.stringify(oldSession));

      globalThis.fetch = vi.fn(async (input, init) => {
        if (String(input).endsWith('/token')) {
          return jsonResponse({ error: 'invalid_grant' }, 400);
        }
        return mock.fetch(input, init);
      });

      const aid = new AID({
        issuer: mock.issuer,
        clientId: 'client-revoked',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });

      await expect(aid.refresh()).rejects.toThrow(/invalid_grant/);
      expect(aid.getSession()).toBeNull();
      aid.destroy();
    });
  });

  describe('AbortSignal cancellation, destroy() cleanup, wake/online lifecycle & resilience', () => {
    it('supports caller AbortSignal cancellation and aborts in-flight work on destroy()', async () => {
      const mock = await createMockOIDCIssuer();
      const storage = new MemoryStorage();
      storage.set(
        'aid:session',
        JSON.stringify({
          user: { sub: 'user-abort' },
          tokens: {
            accessToken: 'tok-1',
            refreshToken: 'rt-1',
            tokenType: 'Bearer',
            expiresAt: Date.now() - 1_000,
            obtainedAt: Date.now() - 60_000,
          },
          issuer: mock.issuer,
          clientId: 'client-abort',
        }),
      );

      globalThis.fetch = vi.fn(async (input, init) => {
        if (String(input).endsWith('/token')) {
          return new Promise<Response>((_resolve, reject) => {
            if (init?.signal?.aborted) {
              reject(new DOMException('Aborted', 'AbortError'));
              return;
            }
            init?.signal?.addEventListener('abort', () => {
              reject(new DOMException('Aborted', 'AbortError'));
            });
          });
        }
        return mock.fetch(input, init);
      });

      const aid = new AID({
        issuer: mock.issuer,
        clientId: 'client-abort',
        redirectUri: 'https://app.example.test/cb',
        storage,
        syncTabs: false,
      });

      // Caller abort
      const controller = new AbortController();
      const pending = aid.refresh({ signal: controller.signal });
      controller.abort();
      await expect(pending).rejects.toThrow(/aborted/i);

      // Lifecycle abort via destroy()
      const pending2 = aid.refresh();
      aid.destroy();
      await expect(pending2).rejects.toThrow();
      await expect(aid.refresh()).rejects.toThrow(/destroyed/i);
    });

    it('reconciles expiring/expired state on visibilitychange wake and removes listeners on destroy()', () => {
      const docListeners = new Map<string, Set<() => void>>();
      const winListeners = new Map<string, Set<() => void>>();
      let visibilityState: 'visible' | 'hidden' = 'visible';

      vi.stubGlobal('document', {
        get visibilityState() {
          return visibilityState;
        },
        addEventListener: (ev: string, fn: () => void) => {
          if (!docListeners.has(ev)) docListeners.set(ev, new Set());
          docListeners.get(ev)!.add(fn);
        },
        removeEventListener: (ev: string, fn: () => void) => {
          docListeners.get(ev)?.delete(fn);
        },
      });
      vi.stubGlobal('window', {
        addEventListener: (ev: string, fn: () => void) => {
          if (!winListeners.has(ev)) winListeners.set(ev, new Set());
          winListeners.get(ev)!.add(fn);
        },
        removeEventListener: (ev: string, fn: () => void) => {
          winListeners.get(ev)?.delete(fn);
        },
      });

      const storage = new MemoryStorage();
      storage.set(
        'aid:session',
        JSON.stringify({
          user: { sub: 'user-wake' },
          tokens: {
            accessToken: 'tok-wake',
            tokenType: 'Bearer',
            expiresAt: Date.now() + 20_000, // inside 60s expiryWarningSeconds
            obtainedAt: Date.now() - 10_000,
          },
        }),
      );

      const aid = new AID({
        issuer: 'https://id.example.com',
        clientId: 'client-wake',
        redirectUri: 'https://app.example.com/cb',
        storage,
        expiryWarningSeconds: 60,
        syncTabs: false,
      });

      const expiringEvents: number[] = [];
      aid.on('expiring', (e) => expiringEvents.push(e.remainingMs));

      // Simulate sleep -> wake
      visibilityState = 'hidden';
      docListeners.get('visibilitychange')?.forEach((fn) => fn());
      visibilityState = 'visible';
      docListeners.get('visibilitychange')?.forEach((fn) => fn());

      expect(expiringEvents.length).toBeGreaterThanOrEqual(1);

      // destroy() removes every browser listener cleanly
      aid.destroy();
      expect(docListeners.get('visibilitychange')?.size ?? 0).toBe(0);
      expect(winListeners.get('focus')?.size ?? 0).toBe(0);
      expect(winListeners.get('online')?.size ?? 0).toBe(0);
    });

    it('degrades gracefully when BroadcastChannel throws or storage.get fails transiently', () => {
      vi.stubGlobal('window', {
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      });
      vi.stubGlobal(
        'BroadcastChannel',
        class BrokenBroadcastChannel {
          constructor() {
            throw new DOMException('Blocked in sandboxed iframe', 'SecurityError');
          }
        },
      );

      const brokenStorage: AIDStorage = {
        get: () => {
          throw new Error('Quota / security error');
        },
        set: () => {
          throw new Error('Quota / security error');
        },
        remove: () => undefined,
      };

      const aid = new AID({
        issuer: 'https://id.example.com',
        clientId: 'client-resilient',
        redirectUri: 'https://app.example.com/cb',
        storage: brokenStorage,
        syncTabs: true,
      });

      expect(aid.getSession()).toBeNull();
      expect(aid.isAuthenticated()).toBe(false);
      expect(aid.getAuthState().status).toBe('unauthenticated');
      aid.destroy();
    });
  });

  describe('deterministic adversarial fuzzing', () => {
    it('safely handles 200+ malformed URLs, payloads, and claims without unhandled throws or leaks', () => {
      const payloads = [
        '',
        ' ',
        'null',
        'http://169.254.169.254',
        'https://[::ffff:10.0.0.1]',
        'https://[::ffff:7f00:0001]',
        'https://127.0.0.1.evil.com',
        'javascript:void(0)',
        'vbscript:msgbox(1)',
        'data:text/html;base64,PHNjcmlwdD4=',
        '//evil.com/callback',
        '/\\evil.com/callback',
        'https://app.example.com/cb?code=a&code=b',
        'https://app.example.com/cb?redirect_uri=https://evil.com',
        `https://app.example.com/cb?code=secret&id_token=${SAMPLE_JWT}`,
        'https://a:b@app.example.com/cb',
        'https://app.example.com/cb\u0000evil',
        'https://app.example.com/cb\r\nX-Injected: 1',
      ];

      // Expand with deterministic PRNG-generated adversarial strings
      let seed = 0x12345678;
      const nextRand = () => {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        return seed;
      };
      const alphabet = 'abc123:/?#[]@!$&\\\'()*+,;=-._~%\r\n\0 ';
      for (let i = 0; i < 200; i += 1) {
        let s = '';
        const len = (nextRand() % 48) + 1;
        for (let j = 0; j < len; j += 1) {
          s += alphabet[nextRand() % alphabet.length];
        }
        payloads.push(s);
      }

      for (const p of payloads) {
        try {
          const norm = normalizeIssuer(p);
          expect(norm.startsWith('https://') || norm.startsWith('http://')).toBe(true);
        } catch (err) {
          expect(err).toBeInstanceOf(AIDError);
          expect((err as AIDError).message).not.toContain(SAMPLE_JWT);
        }

        try {
          const target = normalizeReturnTo(p, 'https://app.example.com/cb');
          if (target !== undefined) {
            expect(new URL(target).origin).toBe('https://app.example.com');
          }
        } catch (err) {
          expect(err).toBeInstanceOf(AIDError);
        }

        try {
          const cb = assertCallbackUrl(p, 'https://app.example.com/cb');
          expect(cb.origin).toBe('https://app.example.com');
        } catch (err) {
          expect(err).toBeInstanceOf(AIDError);
        }

        const red = redact({ text: p, token: p });
        expect((red as Record<string, unknown>).token).toBe('[redacted]');
        expect(JSON.stringify(red)).not.toContain(SAMPLE_JWT);
      }

      // Fuzz non-finite numeric claims
      for (const badNum of [NaN, Infinity, -Infinity, '12345', null, true]) {
        expect(() =>
          validateVerifiedIdTokenClaims(
            {
              sub: 'u1',
              exp: badNum as number,
              iat: Math.floor(Date.now() / 1000),
            },
            { issuer: 'https://id.example.com', audience: 'c1' },
          ),
        ).toThrow();
      }
    });
  });

  describe('server-side SSRF regression (redirects, DNS rebinding, obfuscated hosts)', () => {
    it('blocks HTTP 302 redirects to cloud metadata and private endpoints in discovery and AIDServer', async () => {
      let fetchCalls = 0;
      let sawManualRedirect = false;
      globalThis.fetch = vi.fn(async (_input, init) => {
        fetchCalls += 1;
        if (init?.redirect === 'manual') sawManualRedirect = true;
        return new Response(null, {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
        });
      });

      await expect(fetchDiscovery('https://id.example.com', 5000, undefined, { retry: false })).rejects.toThrow(
        /redirect|Failed to fetch OIDC discovery/i,
      );
      expect(sawManualRedirect).toBe(true);
      expect(fetchCalls).toBe(1); // Must NOT retry a malicious 302 redirect

      // Also verify AIDServer token endpoint rejects 302 redirects to private metadata
      globalThis.fetch = vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith('/.well-known/openid-configuration')) {
          return jsonResponse({
            issuer: 'https://id.example.com',
            authorization_endpoint: 'https://id.example.com/authorize',
            token_endpoint: 'https://id.example.com/token',
            jwks_uri: 'https://id.example.com/jwks',
          });
        }
        expect(init?.redirect).toBe('manual');
        return new Response(null, {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data/' },
        });
      });

      const server = new AIDServer({
        issuer: 'https://id.example.com',
        clientId: 'srv-client',
        clientSecret: 'srv-secret',
      });
      await expect(server.refresh('rt-1')).rejects.toThrow(/redirect|Token refresh/i);
    });

    it('rejects DNS rebinding to metadata, RFC 1918, loopback, IPv4-mapped IPv6, and NAT64 addresses', () => {
      expect(() => validateResolvedHostAddresses('id.example.com', ['93.184.216.34'])).not.toThrow();
      expect(() => validateResolvedHostAddresses('localhost', ['127.0.0.1', '::1'])).not.toThrow();

      for (const badIps of [
        ['169.254.169.254'],
        ['10.0.0.1'],
        ['172.16.0.5'],
        ['192.168.1.1'],
        ['127.0.0.1'],
        ['::1'],
        ['::ffff:169.254.169.254'],
        ['64:ff9b::169.254.169.254'],
        ['fe80::1'],
        ['93.184.216.34', '169.254.169.254'],
      ]) {
        expect(() => validateResolvedHostAddresses('rebind.example.com', badIps)).toThrow();
      }
    });

    it('blocks obfuscated IPv4, trailing-dot metadata, NAT64, and Unicode dot hosts across discovery and JWKS', () => {
      for (const bad of [
        'https://0177.0.0.1',
        'https://2130706433',
        'https://0x7f000001',
        'https://0xa9fea9fe',
        'https://169.254.43518',
        'https://metadata.google.internal.',
        'https://[64:ff9b::a9fe:a9fe]',
        'https://[fe80::1%25eth0]',
        'https://169\u3002254\u3002169\u3002254',
      ]) {
        expect(() => normalizeIssuer(bad)).toThrow();
        expect(() => jwksFor(`${bad}/jwks`)).toThrow();
      }
    });
  });
});
