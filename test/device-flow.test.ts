import { afterEach, describe, expect, it, vi } from 'vitest';
import { AID } from '../src/browser/client.js';
import { createAuthorizedFetch } from '../src/browser/authorized-fetch.js';
import { MemoryStorage } from '../src/browser/storage.js';
import { AIDTokenError } from '../src/core/errors.js';
import type { DevicePollUpdate } from '../src/core/device.js';
import { startOidcFixture, type OidcFixture } from './helpers/oidc-fixture.js';

let fixture: OidcFixture | undefined;
const clients: AID[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const client of clients.splice(0)) client.destroy();
  await fixture?.close();
  fixture = undefined;
});

function makeClient(overrides: {
  clientId?: string;
  storage?: MemoryStorage;
  dpop?: boolean;
  refreshAheadSeconds?: number;
  leewaySeconds?: number;
  expiryWarningSeconds?: number;
} = {}): AID {
  const aid = new AID({
    issuer: fixture!.issuer,
    clientId: overrides.clientId ?? 'client-1',
    redirectUri: 'https://app.example.test/cb',
    storage: overrides.storage ?? new MemoryStorage(),
    ...(overrides.dpop !== undefined ? { dpop: overrides.dpop } : {}),
    ...(overrides.refreshAheadSeconds !== undefined
      ? { refreshAheadSeconds: overrides.refreshAheadSeconds }
      : {}),
    ...(overrides.leewaySeconds !== undefined ? { leewaySeconds: overrides.leewaySeconds } : {}),
    ...(overrides.expiryWarningSeconds !== undefined
      ? { expiryWarningSeconds: overrides.expiryWarningSeconds }
      : {}),
  });
  clients.push(aid);
  return aid;
}

function seedSession(storage: MemoryStorage, expiresAt: number): void {
  storage.set('aid:session', JSON.stringify({
    user: { sub: 'user-1', email: 'user@example.com' },
    tokens: {
      accessToken: 'old-access',
      refreshToken: 'old-refresh',
      tokenType: 'Bearer',
      expiresAt,
      obtainedAt: Date.now() - 1000,
      scope: 'openid profile email',
    },
    issuer: fixture!.issuer,
    clientId: 'client-1',
  }));
}

describe('device authorization grant (RFC 8628)', () => {
  it('requests a device authorization with a grouped user code', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient();

    const auth = await aid.requestDeviceAuthorization();

    expect(auth.userCode).toBe('ABCD1234');
    expect(auth.formattedUserCode).toBe('ABCD-1234');
    expect(auth.verificationUriComplete).toContain('user_code=ABCD-1234');
    expect(auth.expiresAt).toBeGreaterThan(Date.now());
    expect(auth.intervalSeconds).toBe(1);
    const request = fixture.requests.find((r) => r.path === '/device/auth');
    expect(request?.body).toContain('client_id=client-1');
    expect(request?.body).toContain('scope=');
  });

  it('polls pending → slow_down → pending → approved and stores a durable session', async () => {
    fixture = await startOidcFixture({
      devicePollErrors: ['authorization_pending', 'slow_down', 'authorization_pending'],
    });
    const storage = new MemoryStorage();
    const aid = makeClient({ storage });
    const auth = await aid.requestDeviceAuthorization();

    const updates: DevicePollUpdate[] = [];
    const session = await aid.pollDeviceToken(auth, {
      intervalSeconds: 0.01,
      onPoll: (update) => updates.push(update),
    });

    expect(session.user.sub).toBe('user-1');
    expect(session.tokens.accessToken).toContain('device-access');
    expect(updates.map((u) => u.status)).toEqual(['Pending', 'SlowDown', 'ApprovedOnPhone']);
    expect(updates[1]?.intervalSeconds).toBeCloseTo(5.01, 2);
    expect(storage.get('aid:session')).toContain('device-access');

    // The session survives a restart through the existing restore path.
    const restarted = makeClient({ storage });
    expect(restarted.getSession()?.user.sub).toBe('user-1');
    expect(restarted.isAuthenticated()).toBe(true);
  }, 20_000);

  it('stops with a typed error when the user denies the device authorization', async () => {
    fixture = await startOidcFixture({ devicePollErrors: ['access_denied'] });
    const storage = new MemoryStorage();
    const aid = makeClient({ storage });
    const auth = await aid.requestDeviceAuthorization();

    await expect(aid.pollDeviceToken(auth, { intervalSeconds: 0.01 })).rejects.toMatchObject({
      name: 'AIDTokenError',
      error: 'access_denied',
    });
    expect(storage.get('aid:session')).toBeNull();
  });

  it('stops with a typed error when the device authorization expires', async () => {
    fixture = await startOidcFixture({ devicePollErrors: ['expired_token'] });
    const aid = makeClient();
    const auth = await aid.requestDeviceAuthorization();

    await expect(aid.pollDeviceToken(auth, { intervalSeconds: 0.01 })).rejects.toBeInstanceOf(AIDTokenError);
    await expect(
      aid.pollDeviceToken({ ...auth, expiresAt: Date.now() - 1 }, { intervalSeconds: 0.01 }),
    ).rejects.toMatchObject({ error: 'expired_token' });
  });

  it('cancels an in-flight poll, leaves no session, and reports cancellation once', async () => {
    fixture = await startOidcFixture({
      devicePollErrors: ['authorization_pending', 'authorization_pending', 'authorization_pending'],
    });
    const storage = new MemoryStorage();
    const aid = makeClient({ storage });
    const auth = await aid.requestDeviceAuthorization();

    const poll = aid.pollDeviceToken(auth, { intervalSeconds: 60 });
    const rejection = expect(poll).rejects.toThrow();
    await vi.waitFor(() => expect(fixture!.tokenRequests()).toBeGreaterThanOrEqual(1));

    expect(aid.cancelDeviceAuthorization()).toBe(true);
    await rejection;
    expect(aid.cancelDeviceAuthorization()).toBe(false);
    expect(storage.get('aid:session')).toBeNull();
  });
});

describe('importSession', () => {
  it('adopts externally obtained tokens after verifying the ID token', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient();
    const idToken = await fixture.signIdToken({ nonce: 'unused-in-device-grant' });

    const session = await aid.importSession({
      accessToken: 'external-access',
      idToken,
      refreshToken: 'external-refresh',
      tokenType: 'Bearer',
      expiresAt: Date.now() + 3_600_000,
      obtainedAt: Date.now(),
    });

    expect(session.user.sub).toBe('user-1');
    expect(aid.getSession()?.tokens.accessToken).toBe('external-access');
  });

  it('refuses an ID token issued for a different audience', async () => {
    fixture = await startOidcFixture({ clientId: 'other-client' });
    const aid = makeClient({ clientId: 'client-1' });
    const idToken = await fixture.signIdToken({});

    await expect(aid.importSession({
      accessToken: 'external-access',
      idToken,
      tokenType: 'Bearer',
      expiresAt: Date.now() + 3_600_000,
      obtainedAt: Date.now(),
    })).rejects.toThrow();
    expect(aid.getSession()).toBeNull();
  });

  it('refuses an imported user whose subject does not match the ID token', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient();
    const idToken = await fixture.signIdToken({});

    await expect(aid.importSession({
      accessToken: 'external-access',
      idToken,
      tokenType: 'Bearer',
      expiresAt: Date.now() + 3_600_000,
      obtainedAt: Date.now(),
    }, { sub: 'someone-else' })).rejects.toThrow();
  });
});

describe('PAR (RFC 9126)', () => {
  it('pushes the authorization request and opens request_uri when advertised', async () => {
    fixture = await startOidcFixture({ advertisePar: true });
    const assign = vi.fn();
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { href: 'https://app.example.test/cb', assign },
    });
    const aid = makeClient();

    await aid.signIn();

    const target = String(assign.mock.calls[0]?.[0]);
    expect(target).toContain('request_uri=');
    expect(target).not.toContain('code_challenge=');
    const par = fixture.requests.find((r) => r.path === '/par');
    expect(par?.body).toContain('code_challenge=');
    expect(par?.body).toContain('response_type=code');
  });
});

describe('DPoP (RFC 9449)', () => {
  it('sends a DPoP proof header on device token polls when enabled', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient({ dpop: true });
    const auth = await aid.requestDeviceAuthorization();

    await aid.pollDeviceToken(auth, { intervalSeconds: 0.01 });

    const tokenRequest = fixture.requests.filter((r) => r.path === '/token').at(-1);
    const proof = tokenRequest?.headers?.['dpop'];
    expect(typeof proof).toBe('string');
    const [headerB64] = String(proof).split('.');
    const header = JSON.parse(Buffer.from(headerB64 as string, 'base64url').toString('utf8')) as Record<string, unknown>;
    expect(header['typ']).toBe('dpop+jwt');
    expect(header['alg']).toBe('ES256');
    expect((header['jwk'] as Record<string, unknown>)['crv']).toBe('P-256');
    expect(header).not.toHaveProperty('kid');
  });

  it('uses the DPoP authorization scheme for a DPoP-bound token', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient();
    await aid.importSession({
      accessToken: 'bound-access',
      idToken: await fixture.signIdToken({}),
      tokenType: 'DPoP',
      expiresAt: Date.now() + 3_600_000,
      obtainedAt: Date.now(),
    });

    let seenAuthorization: string | null = null;
    const authorizedFetch = createAuthorizedFetch(aid, {
      fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
        seenAuthorization = new Headers(init?.headers).get('authorization');
        return new Response('{}', { status: 200 });
      }) as typeof fetch,
    });
    await authorizedFetch('https://app.example.test/api/me', {
      headers: { accept: 'application/json' },
    });

    // Relative-path allowance only covers same-origin paths; absolute URLs need an allowlist.
    if (seenAuthorization === null) {
      await authorizedFetch('/api/me');
    }
    expect(seenAuthorization).toBe('DPoP bound-access');
  });
});

describe('session expiry observability and proactive refresh', () => {
  it('exposes secondsRemaining, canRefresh and expiringSoon via introspectSession', async () => {
    fixture = await startOidcFixture();
    const aid = makeClient({ leewaySeconds: 5, expiryWarningSeconds: 60 });
    await aid.importSession({
      accessToken: 'external-access',
      idToken: await fixture.signIdToken({}),
      refreshToken: 'external-refresh',
      tokenType: 'Bearer',
      expiresAt: Date.now() + 30_000,
      obtainedAt: Date.now(),
    });

    const info = aid.introspectSession();
    expect(info.expiresAt).toBeGreaterThan(Date.now());
    expect(info.secondsRemaining).toBeGreaterThanOrEqual(29);
    expect(info.secondsRemaining).toBeLessThanOrEqual(30);
    expect(info.canRefresh).toBe(true);
    expect(info.expiringSoon).toBe(true);
    expect(info.authenticated).toBe(true);
  });

  it('proactively refreshes at expiresAt - refreshAheadSeconds when an observer is attached', async () => {
    fixture = await startOidcFixture();
    const storage = new MemoryStorage();
    // ~121 s of validity with the default 120 s ahead window fires after ~1 s.
    seedSession(storage, Date.now() + 121_000);
    const aid = makeClient({ storage });
    const unsubscribe = aid.onAuthStateChange(() => undefined);

    await vi.waitFor(
      () => expect(fixture!.tokenRequests()).toBeGreaterThanOrEqual(1),
      { timeout: 8_000, interval: 50 },
    );
    unsubscribe();
  }, 15_000);
});
