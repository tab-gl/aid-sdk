import type { AIDEventHooks } from './events.js';
import type { AIDLogSink } from './logging.js';
import type { DpopKeyPersistence } from './dpop.js';

export interface AIDStorage {
  get(key: string): string | null;
  set(key: string, value: string): void;
  remove(key: string): void;
}

export interface AIDConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  scope?: string;
  storage?: AIDStorage;
  /** Injectable fetch implementation for proxies, agents and hermetic tests. */
  fetch?: typeof fetch;
  /** Lifetime of an in-flight authorization transaction. Defaults to 10 minutes. */
  transactionTtlMs?: number;
  /** Network request timeout in milliseconds. Defaults to 10 seconds. */
  requestTimeoutMs?: number;
  /**
   * How long a fetched discovery document is reused. Defaults to 5 minutes;
   * `0` disables caching and refetches on every flow.
   */
  discoveryCacheTtlMs?: number;
  /**
   * Refresh the access token shortly before it expires and emit the resulting
   * session state. Defaults to `false`; `getValidAccessToken()` refreshes on
   * demand regardless.
   */
  autoRefresh?: boolean;
  /** Seconds before expiry at which a token counts as expiring. Defaults to 60. */
  leewaySeconds?: number;
  /** Seconds before expiry at which the `expiring` event fires. Defaults to `leewaySeconds`. */
  expiryWarningSeconds?: number;
  /** Clock skew tolerated when verifying ID token times, in seconds. Defaults to 60. */
  clockSkewSeconds?: number;
  /** Additional attempts for retry-safe requests. Defaults to 2; `0` disables. */
  maxRetries?: number;
  /** Emit debug-level log entries. Defaults to false. */
  debug?: boolean;
  /** Receives redacted log entries. Without one, the SDK logs nothing. */
  logger?: AIDLogSink;
  /** Extra origins a `returnTo` target may use, e.g. `['https://app.example.com']`. */
  additionalRedirectOrigins?: string[];
  /** Narrow the accepted ID token signing algorithms (asymmetric only). */
  allowedSigningAlgorithms?: string[];
  /** Prefix for storage keys. Defaults to `aid`, giving keys such as `aid:session`. */
  storageKeyPrefix?: string;
  /**
   * Synchronize login, logout, and token updates across browser tabs using
   * storage events and BroadcastChannel (metadata only; tokens are never
   * broadcast). Defaults to `true` in browsers; inert on servers.
   */
  syncTabs?: boolean;
  /** Optional lifecycle event callbacks (login, logout, refresh, expiry, errors). */
  hooks?: AIDEventHooks;
  /**
   * Minimum interval between token refreshes that happen only because the token
   * endpoint omitted `expires_in`. Defaults to 60 seconds.
   *
   * The SDK never invents an expiry for such a token; this bounds how often it
   * re-requests one so an unreported lifetime cannot cause a refresh storm or
   * invalidate a rotating refresh token.
   */
  unknownExpiryRefreshIntervalMs?: number;
  /**
   * Seconds before expiry at which a foreground observer triggers a proactive
   * refresh. Defaults to 120. When a session observer is attached
   * (`onAuthStateChange`), the SDK refreshes at `expiresAt - refreshAheadSeconds`
   * through the same single-flight refresh lock, so calls never block on a
   * refresh. Set to `0` to disable proactive refresh.
   */
  refreshAheadSeconds?: number;
  /**
   * Enable DPoP (RFC 9449) token binding. Defaults to `false`.
   *
   * When enabled, the SDK generates an EC P-256 key with WebCrypto (the private
   * key is non-extractable), sends a `DPoP` proof header on token, refresh and
   * device requests, and uses `Authorization: DPoP <token>` when the provider
   * returns a DPoP-bound token. Opt-in because it requires provider support.
   */
  dpop?: boolean;
  /**
   * Persist the DPoP key pair across SDK instances. Defaults to false. When
   * true, IndexedDB structured-clone storage is used where available; supply
   * `dpopKeyPersistence` for a native secure store. No plaintext JWK fallback
   * is used.
   */
  persistDpopKey?: boolean;
  /** Optional secure persistence adapter for the DPoP key pair. */
  dpopKeyPersistence?: DpopKeyPersistence;
}

/** Optional OIDC hints for step-up and risk-based authorization. */
export interface AIDAuthorizationOptions {
  prompt?: string | string[];
  loginHint?: string;
  /** Maximum authentication age in seconds; zero requests fresh authentication. */
  maxAge?: number;
  acrValues?: string[];
  uiLocales?: string[];
  /** OIDC claims request parameter, serialized as a JSON object. */
  claims?: Record<string, unknown>;
  /** Authorization response mode. `form_post` requires handleCallbackFormPost. */
  responseMode?: 'query' | 'form_post';
  additionalParameters?: Record<string, string>;
}

export type AIDClientAssertionAlgorithm =
  | 'RS256' | 'RS384' | 'RS512'
  | 'PS256' | 'PS384' | 'PS512'
  | 'ES256' | 'ES384' | 'ES512'
  | 'EdDSA';

export interface AIDClientAssertionConfig {
  /** WebCrypto private key; public key material is never required by the client. */
  privateKey: CryptoKey;
  algorithm: AIDClientAssertionAlgorithm;
  keyId?: string;
  /** Assertion lifetime in seconds; defaults to 300 and is capped at 600. */
  lifetimeSeconds?: number;
}

export interface AIDServerConfig {
  issuer: string;
  clientId: string;
  /** Confidential client secret. May be omitted when clientAssertion is used. */
  clientSecret?: string;
  /** RFC 7523 private_key_jwt credentials, used instead of HTTP Basic. */
  clientAssertion?: AIDClientAssertionConfig;
  /** Injectable fetch implementation for proxies, agents and hermetic tests. */
  fetch?: typeof fetch;
  /** Resolve and pin server sockets to validated IPs (Node.js only). */
  pinDns?: boolean;
  scope?: string;
  /** Network request timeout in milliseconds. Defaults to 10 seconds. */
  requestTimeoutMs?: number;
  /** Additional attempts for retry-safe requests. Defaults to 2; `0` disables. */
  maxRetries?: number;
  /** Asymmetric algorithms accepted for ID and logout tokens. */
  allowedSigningAlgorithms?: readonly string[];
  /** Clock skew tolerance in seconds. Defaults to 60. */
  clockSkewSeconds?: number;
  /** Emit debug-level log entries. Defaults to false. */
  debug?: boolean;
  /** Receives redacted log entries. Without one, the SDK logs nothing. */
  logger?: AIDLogSink;
}

export interface AIDUser {
  sub: string;
  name?: string;
  givenName?: string;
  familyName?: string;
  middleName?: string;
  nickname?: string;
  preferredUsername?: string;
  username?: string;
  email?: string;
  emailVerified?: boolean;
  picture?: string;
  locale?: string;
  [key: string]: unknown;
}

export interface AIDTokens {
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenType: string;
  expiresIn?: number;
  /**
   * Absolute expiry, set only when the provider reported `expires_in`.
   *
   * Left undefined when the token endpoint omitted `expires_in`: the SDK does not
   * fabricate a lifetime. Use `obtainedAt` plus the refresh policy instead.
   */
  expiresAt?: number;
  /** When the SDK received this token (epoch milliseconds). */
  obtainedAt?: number;
  scope?: string;
}

export interface AIDIntrospectionResult {
  active: boolean;
  sub?: string;
  clientId?: string;
  scope?: string;
  exp?: number;
  iat?: number;
  nbf?: number;
  iss?: string;
  aud?: string | string[];
  tokenType?: string;
  [key: string]: unknown;
}

export interface AIDSession {
  user: AIDUser;
  tokens: AIDTokens;
  /** Nonce from the original OIDC authentication; refresh ID tokens may omit it. */
  nonce?: string;
  /** Verified `auth_time` claim from the ID token (epoch seconds), when present. */
  authTime?: number;
  /** Normalized issuer that produced this session; prevents cross-tenant leakage. */
  issuer?: string;
  /** Client ID that produced this session; prevents cross-client leakage. */
  clientId?: string;
  /** OIDC session identifier used by back-channel logout, when supplied. */
  sid?: string;
}

/**
 * Result of a successful authorization callback.
 *
 * `returnTo` echoes the same-origin target supplied to `signIn({ returnTo })`.
 * Navigating there remains the host application's responsibility; the SDK never
 * redirects on its own after a callback.
 */
export interface AIDCallbackResult extends AIDSession {
  returnTo?: string;
}

export interface AuthTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  createdAt: number;
  /** Requested maximum authentication age, enforced against the verified ID token's auth_time. */
  maxAgeSeconds?: number;
  /**
   * Validated, same-origin target supplied to `signIn({ returnTo })`.
   *
   * Consumed by `handleCallback()` and returned on its result. The SDK never
   * navigates to it automatically; the host application decides when to.
   */
  returnTo?: string;
  /** True when this transaction requested prompt=none silent authentication. */
  silent?: boolean;
}

export interface AIDProjectConfig {
  issuer: string;
  app_id: string;
  client_id: string;
  redirect_uri: string;
  scopes: string[];
  project_type?: string;
  framework?: string;
  sdk?: string;
}
