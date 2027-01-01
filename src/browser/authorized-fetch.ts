import { isDpopBoundToken } from '../core/dpop.js';
import { AIDError } from '../core/errors.js';
import type { AID } from './client.js';

export interface AuthorizedFetchOptions {
  /**
   * Origins permitted to receive the Bearer access token (e.g. `['https://api.example.com']`).
   * Relative paths such as `/api/me` are allowed by default. Requests to any
   * other origin are sent *without* an Authorization header so tokens are never
   * leaked to third-party hosts.
   */
  allowedOrigins?: string[];
  /** Allow relative same-origin paths like `/api/items`. Defaults to `true`. */
  allowRelativeUrls?: boolean;
  /** Retry once after refreshing tokens when a permitted origin responds 401. Defaults to `true`. */
  retryOnUnauthorized?: boolean;
  /** Underlying fetch implementation. Defaults to `globalThis.fetch`. */
  fetch?: typeof fetch;
  /** Optional leeway passed to `client.getValidAccessToken()`. */
  leewaySeconds?: number;
}

function normalizeAllowedOrigins(origins: readonly string[] | undefined): Set<string> {
  const result = new Set<string>();
  for (const origin of origins ?? []) {
    try {
      result.add(new URL(origin).origin);
    } catch {
      throw new AIDError(
        'CONFIGURATION_ERROR',
        `authorizedFetch allowedOrigins contains an invalid origin: "${origin}"`,
      );
    }
  }
  return result;
}

function isRelativePath(url: string): boolean {
  return url.startsWith('/') && !url.startsWith('//');
}

function isOriginAllowed(
  inputUrl: string,
  allowedOrigins: ReadonlySet<string>,
  allowRelativeUrls: boolean,
): boolean {
  if (isRelativePath(inputUrl)) {
    return allowRelativeUrls;
  }
  try {
    const base = typeof globalThis.location?.origin === 'string'
      ? globalThis.location.origin
      : undefined;
    const parsed = base ? new URL(inputUrl, base) : new URL(inputUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    return allowedOrigins.has(parsed.origin);
  } catch {
    return false;
  }
}

function canReplayBody(input: RequestInfo | URL, init?: RequestInit): boolean {
  const body = init?.body;
  if (body !== undefined && body !== null) {
    if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
      return false;
    }
    return true;
  }
  if (input instanceof Request) {
    const method = (init?.method ?? input.method).toUpperCase();
    return method === 'GET' || method === 'HEAD' || method === 'DELETE' || method === 'OPTIONS';
  }
  return true;
}

function buildHeaders(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  token: string,
  scheme = 'Bearer',
): Headers {
  const headers = new Headers(
    init?.headers !== undefined
      ? init.headers
      : input instanceof Request
        ? input.headers
        : undefined,
  );
  headers.set('Authorization', `${scheme} ${token}`);
  return headers;
}

/**
 * Authorization scheme for the client's current token: `DPoP` when the
 * provider bound the token to a DPoP key, otherwise `Bearer`. Read through
 * `getSession()` when the client exposes it so plain token-provider stubs
 * keep the historical Bearer behaviour.
 */
function authorizationScheme(
  client: Pick<AID, 'getValidAccessToken' | 'refresh'>,
): string {
  const maybeSession = (client as Partial<Pick<AID, 'getSession'>>).getSession;
  if (typeof maybeSession !== 'function') return 'Bearer';
  try {
    const tokenType = maybeSession.call(client)?.tokens.tokenType;
    return isDpopBoundToken(tokenType) ? 'DPoP' : 'Bearer';
  } catch {
    return 'Bearer';
  }
}

/**
 * Create a `fetch`-compatible wrapper that attaches the SDK's access token to
 * allowlisted origins and performs at most one single-flight refresh + retry on 401.
 */
export function createAuthorizedFetch(
  client: Pick<AID, 'getValidAccessToken' | 'refresh'>,
  options: AuthorizedFetchOptions = {},
): typeof fetch {
  const allowedOrigins = normalizeAllowedOrigins(options.allowedOrigins);
  const allowRelativeUrls = options.allowRelativeUrls !== false;
  const retryOnUnauthorized = options.retryOnUnauthorized !== false;
  const fetchImpl = options.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = input instanceof Request ? input.url : String(input);
    const permitted = isOriginAllowed(url, allowedOrigins, allowRelativeUrls);

    if (!permitted) {
      return fetchImpl(input, init);
    }

    const token = await client.getValidAccessToken(options.leewaySeconds);
    if (!token) {
      return fetchImpl(input, init);
    }

    const scheme = authorizationScheme(client);
    const firstResponse = await fetchImpl(input, {
      ...init,
      headers: buildHeaders(input, init, token, scheme),
    });

    if (
      firstResponse.status !== 401 ||
      !retryOnUnauthorized ||
      !canReplayBody(input, init)
    ) {
      return firstResponse;
    }

    let refreshedToken: string | undefined;
    try {
      const refreshed = await client.refresh();
      refreshedToken = refreshed.tokens.accessToken;
    } catch {
      return firstResponse;
    }

    if (!refreshedToken || refreshedToken === token) {
      return firstResponse;
    }

    return fetchImpl(input, {
      ...init,
      headers: buildHeaders(input, init, refreshedToken),
    });
  };
}
