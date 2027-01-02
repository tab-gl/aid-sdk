import { normalizeTokens, userFromClaims } from '../core/claims.js';
import {
  fetchDiscovery,
  normalizeIssuer,
  type OIDCDiscoveryDocument,
} from '../core/discovery.js';
import {
  AIDAuthenticationError,
  AIDError,
  AIDDiscoveryError,
  AIDTokenError,
} from '../core/errors.js';
import { withRequestTimeout, readBoundedText, DEFAULT_REQUEST_TIMEOUT_MS } from '../core/http.js';
import {
  DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
  resolveSigningAlgorithms,
  verifyIdToken,
  type VerifyIdTokenOptions,
} from '../core/jwt.js';
import { createClientAssertion, CLIENT_ASSERTION_TYPE } from '../core/client-assertion.js';
import { verifyLogoutToken as verifyLogoutTokenJwt } from '../core/logout.js';
import { createPinnedFetch } from '../core/pinned-fetch.js';
import { parseIntrospectionResponse } from '../core/introspection.js';
import { createLogger, type AIDLogger } from '../core/logging.js';

/** How long a fetched discovery document is trusted before it is re-read. */
const DISCOVERY_TTL_MS = 60 * 60 * 1000;
import type {
  AIDClientAssertionConfig,
  AIDIntrospectionResult,
  AIDServerConfig,
  AIDTokens,
  AIDUser,
} from '../core/types.js';

interface ResolvedServerConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  clientAssertion?: AIDClientAssertionConfig;
  scope: string;
  requestTimeoutMs: number;
  maxRetries: number;
  allowedSigningAlgorithms: readonly string[];
  clockSkewSeconds: number;
}

export class AIDServer {
  private readonly config: ResolvedServerConfig;
  private readonly logger: AIDLogger;
  private readonly fetch: typeof fetch;
  private readonly jwksFetch?: typeof fetch;
  private discoveryPromise?: Promise<OIDCDiscoveryDocument>;
  private discoveryFetchedAt = 0;
  private readonly seenLogoutTokens = new Set<string>();

  constructor(config: AIDServerConfig) {
    if (!config || typeof config !== 'object') {
      throw new AIDError('CONFIGURATION_ERROR', 'AIDServer requires a configuration object');
    }
    if (typeof config.issuer !== 'string' || !config.issuer.trim()) {
      throw new AIDError('CONFIGURATION_ERROR', 'config.issuer is required');
    }
    if (typeof config.clientId !== 'string' || !config.clientId.trim()) {
      throw new AIDError('CONFIGURATION_ERROR', 'config.clientId is required');
    }
    if (config.clientSecret !== undefined && (typeof config.clientSecret !== 'string' || !config.clientSecret)) {
      throw new AIDError('CONFIGURATION_ERROR', 'config.clientSecret must be a non-empty string');
    }
    if (!config.clientSecret && !config.clientAssertion) {
      throw new AIDError('CONFIGURATION_ERROR', 'config.clientSecret or config.clientAssertion is required');
    }
    if (config.clientAssertion && (!config.clientAssertion.privateKey || !config.clientAssertion.algorithm)) {
      throw new AIDError('CONFIGURATION_ERROR', 'config.clientAssertion requires privateKey and algorithm');
    }

    const requestTimeoutMs = config.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    if (!Number.isFinite(requestTimeoutMs) || requestTimeoutMs <= 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'requestTimeoutMs must be a positive finite number');
    }
    const maxRetries = config.maxRetries ?? 2;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new AIDError('CONFIGURATION_ERROR', 'maxRetries must be an integer between 0 and 5');
    }
    if (config.pinDns && config.fetch) {
      throw new AIDError('CONFIGURATION_ERROR', 'pinDns cannot be combined with a custom fetch transport');
    }
    this.fetch = config.fetch ?? (config.pinDns === true
      ? createPinnedFetch()
      : (input, init) => globalThis.fetch(input, init));
    this.jwksFetch = config.fetch ?? (config.pinDns === true ? this.fetch : undefined);
    this.logger = createLogger({
      debug: config.debug === true,
      ...(config.logger ? { logger: config.logger } : {}),
    });
    this.config = {
      issuer: normalizeIssuer(config.issuer),
      clientId: config.clientId,
      ...(config.clientSecret !== undefined ? { clientSecret: config.clientSecret } : {}),
      ...(config.clientAssertion ? { clientAssertion: config.clientAssertion } : {}),
      scope: config.scope ?? 'openid profile email',
      requestTimeoutMs,
      maxRetries,
      allowedSigningAlgorithms: config.allowedSigningAlgorithms ?? DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
      clockSkewSeconds: config.clockSkewSeconds ?? 60,
    };
  }

  private getDiscovery(): Promise<OIDCDiscoveryDocument> {
    if (this.discoveryPromise && Date.now() - this.discoveryFetchedAt > DISCOVERY_TTL_MS) {
      this.discoveryPromise = undefined;
    }
    if (!this.discoveryPromise) {
      this.discoveryFetchedAt = Date.now();
      this.discoveryPromise = fetchDiscovery(
        this.config.issuer,
        this.config.requestTimeoutMs,
        undefined,
        { fetch: this.fetch },
      ).catch((err) => {
          this.discoveryPromise = undefined;
          throw err;
        });
    }
    return this.discoveryPromise;
  }

  /** Drop the cached discovery document so the next call re-fetches it. */
  invalidateDiscovery(): void {
    this.discoveryPromise = undefined;
  }

  async discovery(): Promise<OIDCDiscoveryDocument> {
    return this.getDiscovery();
  }

  private async clientAuthentication(endpoint: string, body: URLSearchParams): Promise<Record<string, string>> {
    if (this.config.clientAssertion) {
      const assertion = await createClientAssertion(
        this.config.clientId,
        this.config.clientAssertion,
        endpoint,
      );
      body.set('client_id', this.config.clientId);
      body.set('client_assertion_type', CLIENT_ASSERTION_TYPE);
      body.set('client_assertion', assertion);
      return {};
    }
    if (this.config.clientSecret !== undefined) {
      return { Authorization: `Basic ${base64Basic(this.config.clientId, this.config.clientSecret)}` };
    }
    throw new AIDError('CONFIGURATION_ERROR', 'No confidential client credential is configured');
  }

  async exchangeCode(
    code: string,
    redirectUri: string,
    opts: { codeVerifier?: string } = {},
  ): Promise<AIDTokens> {
    if (!code) throw new AIDError('CONFIGURATION_ERROR', 'authorization code is required');
    validateRedirectUri(redirectUri);

    const discovery = await this.getDiscovery();
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
    });
    if (opts.codeVerifier) body.set('code_verifier', opts.codeVerifier);

    const authentication = await this.clientAuthentication(discovery.token_endpoint, body);
    const { response, payload } = await requestJson(
      discovery.token_endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...authentication,
        },
        body: body.toString(),
      },
      this.config.requestTimeoutMs,
      'Token endpoint request failed',
      false,
      this.fetch,
    );

    if (!response.ok) {
      const code_ = typeof payload.error === 'string' ? payload.error : `HTTP ${response.status}`;
      const desc = typeof payload.error_description === 'string' ? ` (${payload.error_description})` : '';
      throw new AIDTokenError(
        `Token endpoint error: ${code_}${desc}`,
        undefined,
        typeof payload.error === 'string' ? payload.error : undefined,
      );
    }
    try {
      return normalizeTokens(payload);
    } catch (err) {
      throw new AIDTokenError('Invalid token response', err);
    }
  }

  async userInfo(accessToken: string): Promise<AIDUser> {
    if (!accessToken) throw new AIDAuthenticationError('accessToken is required');
    const discovery = await this.getDiscovery();
    if (!discovery.userinfo_endpoint) {
      throw new AIDDiscoveryError('Discovery document is missing "userinfo_endpoint"');
    }

    const { response, payload } = await requestJson(
      discovery.userinfo_endpoint,
      {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: 'application/json',
        },
      },
      this.config.requestTimeoutMs,
      'UserInfo request failed',
      true,
      this.fetch,
    );
    if (!response.ok) {
      throw new AIDAuthenticationError(`UserInfo request failed: HTTP ${response.status}`);
    }
    if (typeof payload.sub !== 'string' || !payload.sub) {
      throw new AIDAuthenticationError('UserInfo response is missing "sub"');
    }
    return userFromClaims(payload);
  }

  /**
   * Verify an ID token against the issuer's JWKS.
   *
   * Server-side flows must verify before trusting any claim; decoding a JWT is
   * not verification. `nonce` is optional because a refresh response may omit it.
   */
  async verifyIdToken(
    idToken: string,
    opts: {
      nonce?: string;
      nonceRequired?: boolean;
      clockToleranceSeconds?: number;
      accessToken?: string;
      authorizationCode?: string;
      requireTokenHashes?: boolean;
    } = {},
  ): Promise<AIDUser> {
    if (typeof idToken !== 'string' || !idToken) {
      throw new AIDTokenError('An id_token is required for verification');
    }
    const discovery = await this.getDiscovery();
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" required to verify the ID token');
    }
    const options: VerifyIdTokenOptions = {
      idToken,
      jwksUri: discovery.jwks_uri,
      issuer: discovery.issuer,
      audience: this.config.clientId,
      algorithms: resolveSigningAlgorithms(
        discovery.id_token_signing_alg_values_supported,
        this.config.allowedSigningAlgorithms,
      ),
      ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
      ...(opts.nonce !== undefined ? { nonce: opts.nonce } : {}),
      ...(opts.nonceRequired !== undefined ? { nonceRequired: opts.nonceRequired } : {}),
      clockToleranceSeconds: opts.clockToleranceSeconds ?? this.config.clockSkewSeconds,
      tokenHashes: {
        ...(opts.accessToken !== undefined ? { accessToken: opts.accessToken } : {}),
        ...(opts.authorizationCode !== undefined ? { authorizationCode: opts.authorizationCode } : {}),
        ...(opts.requireTokenHashes !== undefined ? { requireTokenHashes: opts.requireTokenHashes } : {}),
      },
    };
    const claims = await verifyIdToken(options);
    return userFromClaims(claims as Record<string, unknown>);
  }

  /** Redeem a refresh token using the client's confidential credentials. */
  async refresh(refreshToken: string, scope?: string): Promise<AIDTokens> {
    if (typeof refreshToken !== 'string' || !refreshToken) {
      throw new AIDError('CONFIGURATION_ERROR', 'refreshToken is required');
    }
    const discovery = await this.getDiscovery();
    if (discovery.grant_types_supported && !discovery.grant_types_supported.includes('refresh_token')) {
      throw new AIDAuthenticationError('The identity provider does not advertise refresh_token support');
    }
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken });
    if (scope) body.set('scope', scope);
    const authentication = await this.clientAuthentication(discovery.token_endpoint, body);
    const { response, payload } = await requestJson(
      discovery.token_endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...authentication,
        },
        body: body.toString(),
      },
      this.config.requestTimeoutMs,
      'Token refresh request failed',
      false,
      this.fetch,
    );
    if (!response.ok) {
      const code = typeof payload.error === 'string' ? payload.error : `HTTP ${response.status}`;
      throw new AIDTokenError(
        `Token endpoint error: ${code}`,
        undefined,
        typeof payload.error === 'string' ? payload.error : undefined,
      );
    }
    try {
      return normalizeTokens({ ...payload, refresh_token: payload.refresh_token ?? refreshToken });
    } catch (err) {
      throw new AIDTokenError('Invalid token response', err);
    }
  }

  /** RFC 7662 token introspection using the configured confidential client. */
  async introspect(accessToken: string): Promise<AIDIntrospectionResult> {
    if (typeof accessToken !== 'string' || !accessToken) {
      throw new AIDError('CONFIGURATION_ERROR', 'accessToken is required for introspection');
    }
    const discovery = await this.getDiscovery();
    const endpoint = discovery.introspection_endpoint;
    if (typeof endpoint !== 'string' || !endpoint) {
      throw new AIDDiscoveryError('Discovery document is missing "introspection_endpoint"');
    }
    const body = new URLSearchParams({ token: accessToken, token_type_hint: 'access_token' });
    const authentication = await this.clientAuthentication(endpoint, body);
    const { response, payload } = await requestJson(
      endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...authentication,
        },
        body: body.toString(),
      },
      this.config.requestTimeoutMs,
      'Token introspection request failed',
      false,
      this.fetch,
    );
    if (!response.ok) throw new AIDTokenError(`Token introspection failed: HTTP ${response.status}`);
    return parseIntrospectionResponse(payload, { clientId: this.config.clientId });
  }

  /** Alias using the RFC 7662 operation name. */
  async introspectToken(accessToken: string): Promise<AIDIntrospectionResult> {
    return this.introspect(accessToken);
  }

  /** Verify an OIDC Back-Channel Logout 1.0 logout token. */
  async verifyLogoutToken(logoutToken: string): Promise<Record<string, unknown>> {
    if (typeof logoutToken !== 'string' || !logoutToken) {
      throw new AIDTokenError('A logout_token is required for verification');
    }
    if (this.seenLogoutTokens.has(logoutToken)) {
      throw new AIDTokenError('Logout token has already been processed');
    }
    const discovery = await this.getDiscovery();
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" required to verify the logout token');
    }
    const payload = await verifyLogoutTokenJwt({
      logoutToken,
      jwksUri: discovery.jwks_uri,
      issuer: discovery.issuer,
      audience: this.config.clientId,
      algorithms: resolveSigningAlgorithms(
        discovery.id_token_signing_alg_values_supported,
        this.config.allowedSigningAlgorithms,
      ),
      ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
    });
    this.seenLogoutTokens.add(logoutToken);
    if (this.seenLogoutTokens.size > 1024) {
      const oldest = this.seenLogoutTokens.values().next();
      if (!oldest.done) this.seenLogoutTokens.delete(oldest.value);
    }
    return payload as Record<string, unknown>;
  }

  /** Build an authorization URL for a server-side flow that owns its own state and PKCE pair. */
  async authorizationUrl(params: {
    redirectUri: string;
    state: string;
    nonce?: string;
    codeChallenge?: string;
    extra?: Record<string, string>;
  }): Promise<string> {
    const discovery = await this.getDiscovery();
    const url = new URL(discovery.authorization_endpoint);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', this.config.clientId);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('scope', this.config.scope);
    url.searchParams.set('state', params.state);
    if (params.nonce) url.searchParams.set('nonce', params.nonce);
    if (params.codeChallenge) {
      url.searchParams.set('code_challenge', params.codeChallenge);
      url.searchParams.set('code_challenge_method', 'S256');
    }
    for (const [key, value] of Object.entries(params.extra ?? {})) {
      if (RESERVED_AUTHORIZATION_PARAMS.has(key.toLowerCase())) {
        throw new TypeError(`Authorization parameter "${key}" is reserved and cannot be overridden`);
      }
      url.searchParams.set(key, value);
    }
    return url.toString();
  }
}

/** Protocol parameters the SDK owns; extra parameters may never replace them. */
const RESERVED_AUTHORIZATION_PARAMS: ReadonlySet<string> = new Set([
  'response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce',
  'code_challenge', 'code_challenge_method', 'request', 'request_uri',
]);

async function requestJson(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  errorMessage: string,
  authenticationError = false,
  fetcher: typeof fetch = globalThis.fetch,
): Promise<{ response: Response; payload: Record<string, unknown> }> {
  const timeout = withRequestTimeout(timeoutMs);
  try {
    const response = await fetcher(url, {
      ...init,
      signal: timeout.signal,
      cache: 'no-store',
      redirect: 'manual',
    });
    if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status <= 399)) {
      const msg = `Unexpected HTTP redirect (${response.status || 302}) from OIDC endpoint`;
      if (authenticationError) throw new AIDAuthenticationError(msg);
      throw new AIDTokenError(msg);
    }

    const text = await readBoundedText(response);
    let value: unknown = {};
    if (text.trim()) {
      try {
        value = JSON.parse(text) as unknown;
      } catch (err) {
        if (authenticationError) {
          throw new AIDAuthenticationError(`${errorMessage}: invalid JSON response`, err);
        }
        throw new AIDTokenError(`${errorMessage}: invalid JSON response`, err);
      }
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      if (authenticationError) throw new AIDAuthenticationError('UserInfo response must be a JSON object');
      throw new AIDTokenError('Token endpoint response must be a JSON object');
    }
    return { response, payload: value as Record<string, unknown> };
  } catch (err) {
    if (err instanceof AIDTokenError || err instanceof AIDAuthenticationError) throw err;
    if (authenticationError) throw new AIDAuthenticationError(errorMessage, err);
    throw new AIDTokenError(errorMessage, err);
  } finally {
    timeout.dispose();
  }
}

function validateRedirectUri(value: string): void {
  let uri: URL;
  try {
    uri = new URL(value);
  } catch (err) {
    throw new AIDError('CONFIGURATION_ERROR', 'redirectUri must be an absolute URL', err);
  }
  const local = uri.hostname === 'localhost' || uri.hostname === '127.0.0.1';
  if ((uri.protocol !== 'https:' && !(local && uri.protocol === 'http:')) ||
      uri.username || uri.password) {
    throw new AIDError(
      'CONFIGURATION_ERROR',
      'redirectUri must use HTTPS (HTTP localhost is allowed for development) and must not contain credentials',
    );
  }
}

function base64Basic(clientId: string, clientSecret: string): string {
  const raw = `${clientId}:${clientSecret}`;
  if (typeof btoa === 'function') return btoa(raw);
  const buffer = (globalThis as typeof globalThis & {
    Buffer?: { from(input: string, encoding: string): { toString(encoding: string): string } };
  }).Buffer;
  if (!buffer) throw new AIDError('CONFIGURATION_ERROR', 'Base64 encoding is unavailable');
  return buffer.from(raw, 'utf8').toString('base64');
}
