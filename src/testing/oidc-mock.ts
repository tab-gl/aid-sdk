import type { OIDCDiscoveryDocument } from '../core/discovery.js';
import type { AIDSessionState } from '../core/session-state.js';
import type { AIDSession, AIDStorage, AIDTokens, AIDUser } from '../core/types.js';

export interface MockOIDCOptions {
  issuer?: string;
  user?: Record<string, unknown>;
  accessTokenExpiresIn?: number;
  refreshToken?: string;
  rotateRefreshTokens?: boolean;
  failTokenExchange?: boolean;
  failRefresh?: boolean;
  clock?: () => number;
}

export interface MockOIDCIssuer {
  issuer: string;
  discovery: OIDCDiscoveryDocument;
  fetch: typeof fetch;
  requests: Array<{ url: string; method: string; body?: string }>;
  setFailures(failures: { tokenExchange?: boolean; refresh?: boolean; userInfo?: boolean }): void;
  /** Replace the UserInfo payload returned for an authorised request. */
  setUser(user: Record<string, unknown>): void;
}

/** Deterministic fetch-compatible issuer for SDK tests. Tokens are test fixtures, never cryptographically valid ID tokens. */
export function createMockOIDCIssuer(options: MockOIDCOptions = {}): MockOIDCIssuer {
  const issuer = (options.issuer ?? 'https://issuer.test').replace(/\/+$/, '');
  const requests: MockOIDCIssuer['requests'] = [];
  let tokenExchangeFailure = options.failTokenExchange ?? false;
  let refreshFailure = options.failRefresh ?? false;
  let userInfoFailure = false;
  let user = options.user ?? { sub: 'mock-user', email: 'mock@example.test' };
  let refreshGeneration = 0;
  const now = options.clock ?? Date.now;
  const discovery: OIDCDiscoveryDocument = {
    issuer,
    authorization_endpoint: issuer + '/authorize',
    token_endpoint: issuer + '/token',
    userinfo_endpoint: issuer + '/userinfo',
    jwks_uri: issuer + '/jwks',
    end_session_endpoint: issuer + '/logout',
    revocation_endpoint: issuer + '/revoke',
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['RS256'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
  };

  const fetchMock: typeof fetch = async (input, init = {}) => {
    const request = input instanceof Request ? input : undefined;
    const url = request ? request.url : String(input);
    const method = (init.method ?? request?.method ?? 'GET').toUpperCase();
    const signal = init.signal === undefined ? request?.signal : init.signal;
    if (signal?.aborted) {
      throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
    }
    // Fetch init.headers replaces Request headers entirely when supplied.
    const headers = init.headers !== undefined
      ? new Headers(init.headers)
      : new Headers(request?.headers);
    const requestBody = init.body !== undefined
      ? init.body
      : request && method !== 'GET' && method !== 'HEAD' ? await request.clone().text() : undefined;
    const body = typeof requestBody === 'string'
      ? requestBody
      : requestBody instanceof URLSearchParams ? requestBody.toString() : undefined;
    requests.push({ url, method, body });
    const json = (payload: unknown, status = 200) => new Response(JSON.stringify(payload), {
      status,
      headers: { 'content-type': 'application/json' },
    });
    if (url === issuer + '/.well-known/openid-configuration') return json(discovery);
    if (url === issuer + '/token' && method === 'POST') {
      const form = new URLSearchParams(body ?? '');
      if (form.get('grant_type') === 'authorization_code') {
        if (tokenExchangeFailure) return json({ error: 'invalid_grant' }, 400);
        return json({
          access_token: 'mock-access-token',
          id_token: 'mock.id.token',
          refresh_token: options.refreshToken ?? 'mock-refresh-token',
          token_type: 'Bearer',
          expires_in: options.accessTokenExpiresIn ?? 3600,
          scope: 'openid profile email',
        });
      }
      if (form.get('grant_type') === 'refresh_token') {
        if (refreshFailure) return json({ error: 'invalid_grant' }, 400);
        refreshGeneration += 1;
        return json({
          access_token: 'mock-access-token-' + refreshGeneration,
          refresh_token: options.rotateRefreshTokens === false
            ? (options.refreshToken ?? 'mock-refresh-token')
            : 'mock-refresh-token-' + refreshGeneration,
          token_type: 'Bearer',
          expires_in: options.accessTokenExpiresIn ?? 3600,
        });
      }
    }
    if (url === issuer + '/userinfo') {
      const auth = headers.get('authorization');
      if (!auth?.startsWith('Bearer ')) return json({ error: 'unauthorized' }, 401);
      if (userInfoFailure) return json({ error: 'temporarily_unavailable' }, 503);
      return json(user);
    }
    if (url === issuer + '/revoke' && method === 'POST') return new Response(null, { status: 200 });
    if (url === issuer + '/logout') return new Response(null, { status: 204 });
    if (url === issuer + '/jwks') return json({ keys: [] });
    return json({ error: 'not_found', now: now() }, 404);
  };

  return {
    issuer,
    discovery,
    fetch: fetchMock,
    requests,
    setFailures: (failures) => {
      if (failures.tokenExchange !== undefined) tokenExchangeFailure = failures.tokenExchange;
      if (failures.refresh !== undefined) refreshFailure = failures.refresh;
      if (failures.userInfo !== undefined) userInfoFailure = failures.userInfo;
    },
    setUser: (next) => {
      user = next;
    },
  };
}

export interface MockSessionOptions {
  user?: Partial<AIDUser>;
  tokens?: Partial<AIDTokens>;
  /** Relative expiry from `now` in seconds. Pass `null` for an unknown-expiry token. Defaults to 3600. */
  expiresInSeconds?: number | null;
  nonce?: string;
  authTime?: number;
  now?: number;
}

/**
 * Create a deterministic {@link AIDSession} fixture for unit and component tests
 * without calling a real identity provider.
 */
export function createMockSession(options: MockSessionOptions = {}): AIDSession {
  const now = options.now ?? Date.now();
  const expiresIn = options.expiresInSeconds === undefined ? 3600 : options.expiresInSeconds;
  const user: AIDUser = {
    sub: 'mock-user',
    email: 'mock@example.test',
    name: 'Mock User',
    ...options.user,
  };
  const reportedLifetime = expiresIn === null ? undefined : (expiresIn >= 0 ? expiresIn : 3600);
  const expiresAt = expiresIn === null ? undefined : now + expiresIn * 1000;
  const obtainedAt = expiresIn !== null && expiresIn < 0 && expiresAt !== undefined
    ? expiresAt - 3600 * 1000
    : now;
  const tokens: AIDTokens = {
    accessToken: 'mock-access-token',
    refreshToken: 'mock-refresh-token',
    idToken: 'mock.id.token',
    tokenType: 'Bearer',
    obtainedAt,
    scope: 'openid profile email',
    ...(reportedLifetime !== undefined ? { expiresIn: reportedLifetime } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...options.tokens,
  };
  return {
    user,
    tokens,
    nonce: options.nonce ?? 'mock-nonce',
    ...(options.authTime !== undefined ? { authTime: options.authTime } : {}),
  };
}

export interface MockStorage extends AIDStorage {
  snapshot(): Record<string, string>;
  keys(): string[];
  clear(): void;
  readonly reads: number;
  readonly writes: number;
}

/**
 * Inspectable in-memory {@link AIDStorage} adapter for tests and SSR stories.
 * Optionally seeds an initial session under `${prefix}:session`.
 */
export function createMockStorage(
  initial: { session?: AIDSession; prefix?: string; entries?: Record<string, string> } = {},
): MockStorage {
  const map = new Map<string, string>(Object.entries(initial.entries ?? {}));
  if (initial.session) {
    map.set(`${initial.prefix ?? 'aid'}:session`, JSON.stringify(initial.session));
  }
  let reads = 0;
  let writes = 0;
  return {
    get(key) {
      reads += 1;
      return map.has(key) ? (map.get(key) as string) : null;
    },
    set(key, value) {
      writes += 1;
      map.set(key, value);
    },
    remove(key) {
      writes += 1;
      map.delete(key);
    },
    snapshot: () => Object.fromEntries(map.entries()),
    keys: () => [...map.keys()],
    clear: () => {
      map.clear();
    },
    get reads() {
      return reads;
    },
    get writes() {
      return writes;
    },
  };
}

/** Build any {@link AIDSessionState} snapshot for UI component tests. */
export function createMockAuthState(
  status: AIDSessionState['status'],
  options: MockSessionOptions & { error?: Error } = {},
): AIDSessionState {
  if (status === 'unauthenticated') return { status: 'unauthenticated' };
  const session = createMockSession(
    status === 'expired' && options.expiresInSeconds === undefined
      ? { ...options, expiresInSeconds: -60 }
      : options,
  );
  if (status === 'expired') return { status: 'expired', session };
  if (status === 'refreshing') return { status: 'refreshing', session };
  if (status === 'refresh-failed') {
    return {
      status: 'refresh-failed',
      error: options.error ?? new Error('Mock refresh failed'),
      session,
    };
  }
  return {
    status: 'authenticated',
    session,
    expiryUnknown: session.tokens.expiresAt === undefined,
  };
}
