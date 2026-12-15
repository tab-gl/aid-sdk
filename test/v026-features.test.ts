import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { parseHTML } from 'linkedom';
import {
  AID,
  AIDAuthenticationError,
  AIDCallbackError,
  AIDDiscoveryError,
  AIDError,
  AIDMultiProvider,
  AIDNetworkError,
  AIDTokenError,
  FallbackStorage,
  MemoryStorage,
  PrefixedStorage,
  aidErrorCategory,
  aidErrorRecovery,
  createAuthorizedFetch,
  createCodeChallenge,
  createCodeVerifier,
  createMultiProviderAID,
  createSafeBrowserStorage,
  validateAIDConfig,
} from '../src/index.js';
import {
  AceIDProvider,
  useAceID,
  useAceIDClaims,
  useAceIDSession,
  useAceIDSessionInfo,
} from '../src/react/index.js';
import {
  createMockAuthState,
  createMockOIDCIssuer,
  createMockSession,
  createMockStorage,
} from '../src/testing/oidc-mock.js';
import { startOidcFixture } from './helpers/oidc-fixture.js';

const ISSUER = 'https://identity.example.test';
const REDIRECT = 'https://app.example.test/callback';

function discoveryJson(issuer = ISSUER): Response {
  return new Response(
    JSON.stringify({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      id_token_signing_alg_values_supported: ['RS256'],
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

/** Deterministic in-process BroadcastChannel fake for cross-tab tests. */
class FakeBroadcastChannel {
  static channels = new Map<string, Set<FakeBroadcastChannel>>();
  static sentPayloads: unknown[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  private closed = false;

  constructor(readonly name: string) {
    let set = FakeBroadcastChannel.channels.get(name);
    if (!set) {
      set = new Set();
      FakeBroadcastChannel.channels.set(name, set);
    }
    set.add(this);
  }

  postMessage(data: unknown): void {
    if (this.closed) return;
    FakeBroadcastChannel.sentPayloads.push(data);
    const peers = FakeBroadcastChannel.channels.get(this.name);
    if (!peers) return;
    for (const peer of peers) {
      if (peer === this || peer.closed) continue;
      peer.onmessage?.({ data } as MessageEvent);
    }
  }

  close(): void {
    this.closed = true;
    FakeBroadcastChannel.channels.get(this.name)?.delete(this);
  }

  static reset(): void {
    FakeBroadcastChannel.channels.clear();
    FakeBroadcastChannel.sentPayloads = [];
  }
}

describe('v0.2.6 cross-tab session sync', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    FakeBroadcastChannel.reset();
    globalThis.fetch = originalFetch;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('syncs login and logout across tabs via BroadcastChannel without leaking tokens', async () => {
    const { window } = parseHTML('<html><body></body></html>');
    vi.stubGlobal('window', window);
    vi.stubGlobal('BroadcastChannel', FakeBroadcastChannel);

    const sharedStorage = new MemoryStorage();
    const tabA = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage: sharedStorage });
    const tabB = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage: sharedStorage });

    const tabBStates: string[] = [];
    const tabBEvents: string[] = [];
    tabB.onAuthStateChange((s) => tabBStates.push(s.status));
    tabB.on('login', ({ method }) => tabBEvents.push(`login:${method}`));
    tabB.on('logout', ({ reason }) => tabBEvents.push(`logout:${reason}`));
    tabB.on('tab-sync', ({ action }) => tabBEvents.push(`sync:${action}`));

    // Tab A writes a refreshed session via refresh().
    const initial = createMockSession({ expiresInSeconds: -10 });
    sharedStorage.set('aid:session', JSON.stringify(initial));
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return discoveryJson();
      if (url.endsWith('/token')) {
        return new Response(
          JSON.stringify({
            access_token: 'super-secret-access-token',
            refresh_token: 'super-secret-refresh-token',
            token_type: 'Bearer',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;

    await tabA.refresh();
    expect(tabB.getAccessToken()).toBe('super-secret-access-token');
    expect(tabBStates).toContain('authenticated');
    expect(tabBEvents).toContain('login:tab-sync');
    expect(tabBEvents).toContain('sync:updated');

    // Verify BroadcastChannel messages NEVER contain tokens or secrets.
    const serializedPayloads = JSON.stringify(FakeBroadcastChannel.sentPayloads);
    expect(serializedPayloads).not.toContain('super-secret-access-token');
    expect(serializedPayloads).not.toContain('super-secret-refresh-token');

    // Tab A signs out -> Tab B transitions to unauthenticated immediately.
    vi.stubGlobal('location', { href: REDIRECT, assign: vi.fn() });
    await tabA.signOut();
    expect(tabB.getSession()).toBeNull();
    expect(tabB.getAuthState().status).toBe('unauthenticated');
    expect(tabBEvents).toContain('logout:tab-sync');
    expect(tabBEvents).toContain('sync:cleared');

    tabA.destroy();
    tabB.destroy();
  });

  it('prevents an in-flight refresh in Tab B from resurrecting a session signed out in Tab A', async () => {
    const { window } = parseHTML('<html><body></body></html>');
    vi.stubGlobal('window', window);
    vi.stubGlobal('BroadcastChannel', FakeBroadcastChannel);

    const sharedStorage = new MemoryStorage();
    sharedStorage.set('aid:session', JSON.stringify(createMockSession({ expiresInSeconds: -10 })));

    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((resolve) => { releaseRefresh = resolve; });

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/.well-known/openid-configuration')) return discoveryJson();
      if (url.endsWith('/token')) {
        await refreshGate;
        return new Response(
          JSON.stringify({ access_token: 'late-token', token_type: 'Bearer', expires_in: 3600 }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;

    const tabA = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage: sharedStorage });
    const tabB = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage: sharedStorage });

    const refreshPromise = tabB.refresh();
    // Wait a tick for Tab B to reach /token.
    await new Promise((r) => setTimeout(r, 20));

    // Tab A logs out while Tab B's refresh is in flight.
    vi.stubGlobal('location', { href: REDIRECT, assign: vi.fn() });
    await tabA.signOut();
    releaseRefresh();

    await expect(refreshPromise).rejects.toThrow(/Session ended/);
    expect(sharedStorage.get('aid:session')).toBeNull();

    tabA.destroy();
    tabB.destroy();
  });

  it('responds to window storage events for the matching session key only', () => {
    const listeners = new Map<string, Set<(event: unknown) => void>>();
    const fakeWindow = {
      addEventListener: (type: string, fn: (event: unknown) => void) => {
        let set = listeners.get(type);
        if (!set) { set = new Set(); listeners.set(type, set); }
        set.add(fn);
      },
      removeEventListener: (type: string, fn: (event: unknown) => void) => {
        listeners.get(type)?.delete(fn);
      },
    };
    vi.stubGlobal('window', fakeWindow);
    vi.stubGlobal('BroadcastChannel', undefined);

    const storage = createMockStorage({ session: createMockSession() });
    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });
    const states: string[] = [];
    client.onAuthStateChange((s) => states.push(s.status));

    // Unrelated key must be ignored.
    for (const fn of listeners.get('storage') ?? []) {
      fn({ key: 'other:key', newValue: null });
    }
    expect(client.getAuthState().status).toBe('authenticated');

    // Session key removal clears state.
    storage.remove('aid:session');
    for (const fn of listeners.get('storage') ?? []) {
      fn({ key: 'aid:session', newValue: null });
    }
    expect(states).toEqual(['authenticated', 'unauthenticated']);
    client.destroy();
  });
});

describe('v0.2.6 expiry events, refreshing state, introspection & hooks', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('fires expiring and expired events and transitions auth state automatically', async () => {
    vi.useFakeTimers();
    const now = Date.now();
    const storage = createMockStorage({
      session: createMockSession({ expiresInSeconds: 120, now }),
    });

    const hookEvents: string[] = [];
    const client = new AID({
      issuer: ISSUER,
      clientId: 'c1',
      redirectUri: REDIRECT,
      storage,
      expiryWarningSeconds: 30,
      hooks: {
        onExpiring: ({ remainingMs }) => hookEvents.push(`hook:expiring:${remainingMs <= 30_000}`),
        onExpired: () => hookEvents.push('hook:expired'),
      },
    });

    const states: string[] = [];
    const expiringCalls: number[] = [];
    const expiredCalls: number[] = [];
    client.onAuthStateChange((s) => states.push(s.status));
    client.onSessionExpiring((e) => expiringCalls.push(e.remainingMs));
    client.onSessionExpired((e) => expiredCalls.push(e.expiresAt));

    // At +90s (30s left), expiring fires.
    await vi.advanceTimersByTimeAsync(90_000);
    expect(expiringCalls).toHaveLength(1);
    expect(expiredCalls).toHaveLength(0);
    expect(hookEvents).toContain('hook:expiring:true');

    // At +120s, expired fires and state becomes expired.
    await vi.advanceTimersByTimeAsync(30_000);
    expect(expiredCalls).toHaveLength(1);
    expect(hookEvents).toContain('hook:expired');
    expect(states[states.length - 1]).toBe('expired');

    client.destroy();
  });

  it('emits refreshing state during token refresh and fires refresh hook', async () => {
    const storage = createMockStorage({
      session: createMockSession({ expiresInSeconds: -5 }),
    });
    const mock = createMockOIDCIssuer({ issuer: ISSUER, rotateRefreshTokens: true });
    globalThis.fetch = mock.fetch;

    const states: string[] = [];
    const refreshEvents: Array<{ rotated: boolean }> = [];
    const client = new AID({
      issuer: ISSUER,
      clientId: 'c1',
      redirectUri: REDIRECT,
      storage,
      hooks: {
        onRefresh: ({ rotated }) => refreshEvents.push({ rotated }),
      },
    });
    client.onAuthStateChange((s) => states.push(s.status));

    await client.refresh();
    expect(states).toEqual(['expired', 'refreshing', 'authenticated']);
    expect(refreshEvents).toEqual([{ rotated: true }]);
    client.destroy();
  });

  it('introspectSession returns safe metadata without exposing raw tokens', () => {
    const now = Date.now();
    const storage = createMockStorage({
      session: createMockSession({
        expiresInSeconds: 300,
        authTime: Math.floor(now / 1000) - 60,
        now,
        tokens: {
          accessToken: 'secret-access-xyz',
          refreshToken: 'secret-refresh-xyz',
          idToken: 'secret-id-xyz',
          scope: 'openid profile email',
        },
      }),
    });
    const client = new AID({
      issuer: ISSUER,
      clientId: 'my-client',
      redirectUri: REDIRECT,
      storage,
      expiryWarningSeconds: 60,
    });

    const info = client.introspectSession();
    expect(info.authenticated).toBe(true);
    expect(info.status).toBe('authenticated');
    expect(info.health).toBe('valid');
    expect(info.issuer).toBe(ISSUER);
    expect(info.clientId).toBe('my-client');
    expect(info.subject).toBe('mock-user');
    expect(info.scopes).toEqual(['openid', 'profile', 'email']);
    expect(info.hasRefreshToken).toBe(true);
    expect(info.hasIdToken).toBe(true);
    expect(info.expiryUnknown).toBe(false);
    expect(info.authTime).toBe(Math.floor(now / 1000) - 60);

    // Ensure no raw credential leaks into introspected metadata.
    const raw = JSON.stringify(info);
    expect(raw).not.toContain('secret-access-xyz');
    expect(raw).not.toContain('secret-refresh-xyz');
    expect(raw).not.toContain('secret-id-xyz');

    client.destroy();
  });

  it('reports expiring and unauthenticated health states accurately', () => {
    const expiringStorage = createMockStorage({
      session: createMockSession({ expiresInSeconds: 30 }),
    });
    const expiringClient = new AID({
      issuer: ISSUER,
      clientId: 'c1',
      redirectUri: REDIRECT,
      storage: expiringStorage,
      leewaySeconds: 10,
      expiryWarningSeconds: 60,
    });
    expect(expiringClient.introspectSession().health).toBe('expiring');
    expiringClient.destroy();

    const emptyClient = new AID({
      issuer: ISSUER,
      clientId: 'c1',
      redirectUri: REDIRECT,
      storage: new MemoryStorage(),
    });
    const emptyInfo = emptyClient.introspectSession();
    expect(emptyInfo.health).toBe('unauthenticated');
    expect(emptyInfo.authenticated).toBe(false);
    expect(emptyInfo.subject).toBeNull();
    emptyClient.destroy();
  });

  it('isolates throwing event hooks and supports once()', () => {
    const storage = createMockStorage({ session: createMockSession() });
    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });

    const seen: string[] = [];
    client.on('logout', () => { throw new Error('boom'); });
    client.once('logout', ({ reason }) => seen.push(reason));

    vi.stubGlobal('location', { href: REDIRECT, assign: vi.fn() });
    globalThis.fetch = vi.fn(async () => discoveryJson()) as unknown as typeof fetch;

    return client.signOut().then(() => {
      expect(seen).toEqual(['local']);
      client.destroy();
    });
  });
});

describe('v0.2.6 verified ID-token claims access & OIDC security regressions', () => {
  it('caches verified ID-token claims after callback and verifies hydrated tokens on demand', async () => {
    const fixture = await startOidcFixture({ clientId: 'claims-client', nonce: 'claims-nonce' });
    try {
      const storage = new MemoryStorage();
      const verifier = createCodeVerifier();
      const challenge = await createCodeChallenge(verifier);
      fixture.setCodeChallenge(challenge);

      storage.set(
        'aid:transaction',
        JSON.stringify({
          state: 'state-claims',
          nonce: 'claims-nonce',
          codeVerifier: verifier,
          redirectUri: REDIRECT,
          createdAt: Date.now(),
        }),
      );

      const client = new AID({
        issuer: fixture.issuer,
        clientId: 'claims-client',
        redirectUri: REDIRECT,
        storage,
      });
      const loginMethods: string[] = [];
      client.on('login', ({ method }) => loginMethods.push(method));

      await client.handleCallback(`${REDIRECT}?code=code-1&state=state-claims`);
      expect(loginMethods).toEqual(['redirect']);

      // Verified claims are immediately cached synchronously.
      const claims = client.getIdTokenClaims();
      expect(claims).not.toBeNull();
      expect(claims?.sub).toBe('user-1');
      expect(claims?.iss).toBe(fixture.issuer);
      expect(claims?.aud).toBe('claims-client');

      // Defensive copy prevents external mutation of SDK cache.
      if (claims) claims.sub = 'tampered';
      expect(client.getIdTokenClaims()?.sub).toBe('user-1');

      // A second client hydrating from storage verifies once via JWKS, then caches.
      const hydrated = new AID({
        issuer: fixture.issuer,
        clientId: 'claims-client',
        redirectUri: REDIRECT,
        storage,
      });
      expect(hydrated.getIdTokenClaims()).toBeNull();
      const verified = await hydrated.getVerifiedIdTokenClaims();
      expect(verified?.sub).toBe('user-1');
      expect(hydrated.getIdTokenClaims()?.sub).toBe('user-1');

      client.destroy();
      hydrated.destroy();
    } finally {
      await fixture.close();
    }
  });

  it('rejects PKCE verifier mismatch at the token endpoint', async () => {
    const fixture = await startOidcFixture({ clientId: 'pkce-client', nonce: 'n-pkce' });
    try {
      const expectedVerifier = createCodeVerifier();
      const wrongVerifier = createCodeVerifier();
      fixture.setCodeChallenge(await createCodeChallenge(expectedVerifier));

      const storage = new MemoryStorage();
      storage.set(
        'aid:transaction',
        JSON.stringify({
          state: 'state-pkce',
          nonce: 'n-pkce',
          codeVerifier: wrongVerifier,
          redirectUri: REDIRECT,
          createdAt: Date.now(),
        }),
      );

      const client = new AID({
        issuer: fixture.issuer,
        clientId: 'pkce-client',
        redirectUri: REDIRECT,
        storage,
      });
      await expect(
        client.handleCallback(`${REDIRECT}?code=c-pkce&state=state-pkce`),
      ).rejects.toThrow(AIDTokenError);
      expect(client.getSession()).toBeNull();
      client.destroy();
    } finally {
      await fixture.close();
    }
  });
});

describe('v0.2.6 silent session recovery & offline-aware auth', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('recovers an expired session silently and preserves session when offline', async () => {
    const storage = createMockStorage({
      session: createMockSession({ expiresInSeconds: -30 }),
    });
    const mock = createMockOIDCIssuer({ issuer: ISSUER });
    globalThis.fetch = mock.fetch;

    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });

    // Simulate offline browser: must NOT clear session or call network.
    vi.stubGlobal('navigator', { onLine: false });
    const offlineResult = await client.recoverSession();
    expect(offlineResult).toBeNull();
    expect(client.getSession()).not.toBeNull();
    expect(client.getAuthState().status).toBe('refresh-failed');
    expect(mock.requests).toHaveLength(0);

    // Back online: recovers cleanly.
    vi.stubGlobal('navigator', { onLine: true });
    const recovered = await client.recoverSession();
    expect(recovered?.tokens.accessToken).toBe('mock-access-token-1');
    expect(client.isAuthenticated()).toBe(true);
    client.destroy();
  });

  it('reuses a valid session without network calls during recoverSession()', async () => {
    const storage = createMockStorage({ session: createMockSession({ expiresInSeconds: 3600 }) });
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof fetch;

    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });
    const session = await client.recoverSession();
    expect(session?.user.sub).toBe('mock-user');
    expect(fetchSpy).not.toHaveBeenCalled();
    client.destroy();
  });
});

describe('v0.2.6 performance: single-flight profile, session read cache, write dedup', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('deduplicates concurrent fetchUserProfile() requests across consumers', async () => {
    const storage = createMockStorage({ session: createMockSession() });
    const mock = createMockOIDCIssuer({
      issuer: ISSUER,
      user: { sub: 'mock-user', name: 'Updated Name', email: 'updated@example.test' },
    });
    globalThis.fetch = mock.fetch;

    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });
    const profiles = await Promise.all([
      client.fetchUserProfile(),
      client.fetchUserProfile(),
      client.fetchUserProfile(),
      client.fetchUserProfile(),
    ]);

    expect(profiles.every((u) => u.name === 'Updated Name')).toBe(true);
    const userinfoCalls = mock.requests.filter((r) => r.url.endsWith('/userinfo'));
    expect(userinfoCalls).toHaveLength(1);
    client.destroy();
  });

  it('caches parsed session reads when storage value has not changed', () => {
    const storage = createMockStorage({ session: createMockSession() });
    const parseSpy = vi.spyOn(JSON, 'parse');
    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });
    const initialParses = parseSpy.mock.calls.length;

    client.getSession();
    client.getUser();
    client.isAuthenticated();
    client.introspectSession();

    // Zero additional JSON.parse calls when storage raw string is unchanged.
    expect(parseSpy.mock.calls.length).toBe(initialParses);
    client.destroy();
  });
});

describe('v0.2.6 multi-provider, storage adapters, authorized fetch & typed errors', () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('isolates sessions across multiple identity providers without recreating clients', () => {
    const shared = new MemoryStorage();
    const multi = createMultiProviderAID({
      corporate: {
        issuer: 'https://corp.example.test',
        clientId: 'corp-client',
        redirectUri: 'https://app.example.test/cb/corp',
        storage: shared,
      },
      personal: {
        issuer: 'https://personal.example.test',
        clientId: 'personal-client',
        redirectUri: 'https://app.example.test/cb/personal',
        storage: shared,
      },
    });

    shared.set('aid:corporate:session', JSON.stringify(createMockSession({ user: { sub: 'corp-user' } })));
    shared.set('aid:personal:session', JSON.stringify(createMockSession({ user: { sub: 'personal-user' } })));

    expect(multi.list()).toEqual(['corporate', 'personal']);
    expect(multi.getActiveSession()?.user.sub).toBe('corp-user');

    multi.setActiveProvider('personal');
    expect(multi.getActiveSession()?.user.sub).toBe('personal-user');
    expect(multi instanceof AIDMultiProvider).toBe(true);

    multi.destroy();
  });

  it('supports PrefixedStorage, FallbackStorage, and createSafeBrowserStorage', () => {
    const base = new MemoryStorage();
    const prefixed = new PrefixedStorage(base, 'tenant-a');
    prefixed.set('session', 'v1');
    expect(base.get('tenant-a:session')).toBe('v1');
    expect(prefixed.get('session')).toBe('v1');
    prefixed.remove('session');
    expect(base.get('tenant-a:session')).toBeNull();

    const broken: MemoryStorage = {
      get: () => { throw new Error('blocked'); },
      set: () => { throw new Error('blocked'); },
      remove: () => { throw new Error('blocked'); },
    } as unknown as MemoryStorage;
    const fallback = new FallbackStorage([broken, base]);
    fallback.set('k', 'ok');
    expect(fallback.get('k')).toBe('ok');

    const safe = createSafeBrowserStorage('local');
    safe.set('probe', 'yes');
    expect(safe.get('probe')).toBe('yes');
  });

  it('attaches Bearer token only to allowlisted origins and retries once on 401', async () => {
    const storage = createMockStorage({
      session: createMockSession({ tokens: { accessToken: 'token-v1', refreshToken: 'rt-1' } }),
    });
    const mock = createMockOIDCIssuer({ issuer: ISSUER });
    globalThis.fetch = mock.fetch;

    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });

    const seenAuthHeaders: Array<{ url: string; auth: string | null }> = [];
    let apiAttempt = 0;
    const apiFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('authorization');
      seenAuthHeaders.push({ url, auth });
      if (url === 'https://api.example.test/orders') {
        apiAttempt += 1;
        if (apiAttempt === 1) return new Response('unauthorized', { status: 401 });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response('ok', { status: 200 });
    });

    const authedFetch = createAuthorizedFetch(client, {
      allowedOrigins: ['https://api.example.test'],
      fetch: apiFetch as unknown as typeof fetch,
    });

    // Untrusted third-party origin MUST NOT receive Bearer token.
    await authedFetch('https://thirdparty.evil.test/track');
    // Protocol-relative URL MUST NOT receive Bearer token.
    await authedFetch('//thirdparty.evil.test/track');
    // Relative path IS allowed.
    await authedFetch('/api/me');
    // Allowlisted API gets 401 -> refreshes once -> retries with fresh token.
    const res = await authedFetch('https://api.example.test/orders');

    expect(res.status).toBe(200);
    expect(seenAuthHeaders[0]).toEqual({ url: 'https://thirdparty.evil.test/track', auth: null });
    expect(seenAuthHeaders[1]).toEqual({ url: '//thirdparty.evil.test/track', auth: null });
    expect(seenAuthHeaders[2]).toEqual({ url: '/api/me', auth: 'Bearer token-v1' });
    expect(seenAuthHeaders[3]).toEqual({ url: 'https://api.example.test/orders', auth: 'Bearer token-v1' });
    expect(seenAuthHeaders[4]).toEqual({ url: 'https://api.example.test/orders', auth: 'Bearer mock-access-token-1' });
    client.destroy();
  });

  it('populates category and recovery suggestions on all typed AIDError classes', () => {
    const net = new AIDNetworkError('Timeout');
    expect(net.category).toBe('network');
    expect(net.retryable).toBe(true);
    expect(net.recovery).toContain('retry');
    expect(aidErrorCategory(net)).toBe('network');
    expect(aidErrorRecovery(net)).toBe(net.recovery);

    const cfg = new AIDError('CONFIGURATION_ERROR', 'bad config', { recovery: 'Fix redirectUri.' });
    expect(cfg.category).toBe('configuration');
    expect(cfg.recovery).toBe('Fix redirectUri.');

    expect(new AIDDiscoveryError('d').category).toBe('discovery');
    expect(new AIDCallbackError('c').category).toBe('callback');
    expect(new AIDAuthenticationError('a').category).toBe('authentication');
    expect(aidErrorCategory(new Error('plain'))).toBe('unknown');

    // validateAIDConfig checks new v0.2.6 options.
    const badReport = validateAIDConfig({
      issuer: ISSUER,
      clientId: 'c1',
      redirectUri: REDIRECT,
      expiryWarningSeconds: -5,
      syncTabs: 'yes' as unknown as boolean,
      hooks: { onLogin: 'not-a-fn' } as never,
    });
    expect(badReport.ok).toBe(false);
    expect(badReport.checks.filter((c) => c.status === 'fail').map((c) => c.name))
      .toEqual(expect.arrayContaining(['expiryWarningSeconds', 'sync-tabs', 'hooks']));
  });

  it('exposes mock helpers from ace-id/testing and new React hooks', async () => {
    expect(createMockAuthState('unauthenticated').status).toBe('unauthenticated');
    expect(createMockAuthState('refreshing').status).toBe('refreshing');
    expect(createMockAuthState('expired').status).toBe('expired');
    expect(createMockAuthState('refresh-failed').status).toBe('refresh-failed');

    const { window } = parseHTML('<html><body><div id="root"></div></body></html>');
    vi.stubGlobal('window', window);
    vi.stubGlobal('document', window.document);
    vi.stubGlobal('navigator', window.navigator);
    vi.stubGlobal('HTMLElement', window.HTMLElement);
    vi.stubGlobal('Node', window.Node);
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);

    const storage = createMockStorage({ session: createMockSession() });
    const client = new AID({ issuer: ISSUER, clientId: 'c1', redirectUri: REDIRECT, storage });

    let capturedInfoHealth = '';
    let capturedClaims: unknown = 'unset';
    let capturedRefreshing = true;

    function Probe() {
      const info = useAceIDSessionInfo();
      const claims = useAceIDClaims();
      const { isRefreshing } = useAceIDSession();
      const { recoverSession } = useAceID();
      capturedInfoHealth = info.health;
      capturedClaims = claims;
      capturedRefreshing = isRefreshing;
      return createElement('div', null, `${info.health}|${typeof recoverSession}`);
    }

    const container = window.document.getElementById('root')!;
    const root: Root = createRoot(container);
    await act(async () => {
      root.render(createElement(AceIDProvider, { client }, createElement(Probe)));
    });
    expect(capturedInfoHealth).toBe('valid');
    expect(capturedClaims).toBeNull();
    expect(capturedRefreshing).toBe(false);
    expect(container.textContent).toBe('valid|function');

    await act(async () => root.unmount());
    client.destroy();
    vi.unstubAllGlobals();
  });
});
