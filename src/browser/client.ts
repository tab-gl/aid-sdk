import { cloneClaims, userFromClaims, type AIDIdTokenClaims } from '../core/claims.js';
import {
  summarizeAIDChecks,
  validateAIDConfig,
  type AIDConfigCheck,
  type AIDConfigReport,
} from '../core/config.js';
import {
  DEFAULT_DISCOVERY_CACHE_TTL_MS,
  DiscoveryCache,
  normalizeIssuer,
  type OIDCDiscoveryDocument,
} from '../core/discovery.js';
import {
  AIDAuthenticationError,
  AIDCallbackError,
  AIDDiscoveryError,
  AIDError,
  AIDNetworkError,
  AIDProfileError,
  AIDSessionError,
  AIDTokenError,
} from '../core/errors.js';
import {
  AuthEventBus,
  type AIDEventListener,
  type AIDEventName,
} from '../core/events.js';
import {
  combineSignals,
  withRequestTimeout,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DEFAULT_RETRY_POLICY,
  ResponseSizeError,
  readBoundedText,
  isRetryableStatus,
  retryAfterMs,
  type RetryPolicy,
} from '../core/http.js';
import {
  DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
  resolveSigningAlgorithms,
  verifyIdToken,
} from '../core/jwt.js';
import { createLogger, type AIDLogger } from '../core/logging.js';
import { fetchUserProfile as requestUserProfile } from '../core/profile.js';
import {
  assertCallbackUrl,
  isSecureUrl,
  normalizeReturnTo,
  validatePostLogoutRedirect,
} from '../core/redirect.js';
import {
  introspectSessionData,
  SessionStateEmitter,
  type AIDSessionInfo,
  type AIDSessionListener,
  type AIDSessionState,
} from '../core/session-state.js';
import {
  deviceErrorFromPayload,
  parseDeviceAuthorization,
  type AidDeviceAuthorization,
  type DeviceAuthorizationOptions,
  type DevicePollUpdate,
  type PollDeviceTokenOptions,
} from '../core/device.js';
import {
  createDpopKeyPair,
  createDpopProof,
  IndexedDBDpopKeyPersistence,
  type DpopKeyPair,
  type DpopKeyPersistence,
} from '../core/dpop.js';
import { assertSessionExportTenant, parseSessionExport, serializeSessionExport } from '../core/session-export.js';
import { verifyLogoutToken as verifyLogoutTokenJwt } from '../core/logout.js';
import { SingleFlight } from '../core/single-flight.js';
import {
  DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS,
  normalizeTokenResponse,
  shouldRefreshToken,
  type TokenResponse,
} from '../core/tokens.js';
import type {
  AIDConfig,
  AIDCallbackResult,
  AIDSession,
  AIDStorage,
  AIDTokens,
  AIDUser,
  AuthTransaction,
  AIDAuthorizationOptions,
} from '../core/types.js';
import { createAuthorizedFetch, type AuthorizedFetchOptions } from './authorized-fetch.js';
import { callbackUrlFromFormPost, parseCallback } from './callback.js';
import { createCodeChallenge, createCodeVerifier, randomString } from './pkce.js';
import { SessionStorage } from './storage.js';
import { TabSyncManager, type TabSyncAction } from './tab-sync.js';

const DEFAULT_SCOPE = 'openid profile email';
const DEFAULT_TRANSACTION_TTL_MS = 10 * 60 * 1000;
const DEFAULT_TOKEN_LEEWAY_SECONDS = 60;
const DEFAULT_CLOCK_SKEW_SECONDS = 60;
const DEFAULT_STORAGE_PREFIX = 'aid';
const MAX_TOKEN_RESPONSE_BYTES = 1024 * 1024;
const SILENT_AUTH_ERRORS: ReadonlySet<string> = new Set([
  'login_required', 'interaction_required', 'consent_required', 'account_selection_required',
]);
/**
 * Smallest delay an automatic refresh may use. Zero-delay timers would spin the
 * event loop when a provider reports an already-expired token.
 */
const MIN_AUTO_REFRESH_DELAY_MS = 1_000;
const MAX_POPUP_CALLBACK_URL_LENGTH = 8 * 1024;
const POPUP_CLOSE_POLL_MS = 200;
const POPUP_MESSAGE_PROTOCOL = 'ace-id-popup-v1';
const POPUP_MESSAGE_TYPES = new Set(['hello', 'challenge', 'callback', 'complete']);
const MAX_TIMER_DELAY_MS = 2_147_483_647;

interface PopupWaitHandle {
  promise: Promise<AIDCallbackResult>;
  cancel(error: unknown): void;
}

interface PopupWireMessage {
  protocol: string;
  type: string;
  state: string;
  url?: unknown;
  ok?: unknown;
}

interface AuthorizationFlowLock {
  id: string;
  createdAt: number;
}

interface DpopRequestHooks {
  headers(method: string, url: string, nonce?: string): Promise<Record<string, string>>;
  onResponse(response: Response, payload: Record<string, unknown>, url: string): void;
  shouldRetry(response: Response, payload: Record<string, unknown>): boolean;
  clearNonce?(url: string): void;
}

interface ResolvedAIDConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  storage: AIDStorage;
  transactionTtlMs: number;
  requestTimeoutMs: number;
  unknownExpiryRefreshIntervalMs: number;
  discoveryCacheTtlMs: number;
  autoRefresh: boolean;
  leewaySeconds: number;
  expiryWarningSeconds: number;
  clockSkewSeconds: number;
  maxRetries: number;
  additionalRedirectOrigins: string[];
  allowedSigningAlgorithms: readonly string[];
  storageKeyPrefix: string;
  syncTabs: boolean;
  refreshAheadSeconds: number;
  dpop: boolean;
  persistDpopKey: boolean;
  dpopKeyPersistence?: DpopKeyPersistence;
}

export interface AIDProfileOptions {
  /** Reuse the claims already in the session instead of calling UserInfo. */
  useCachedSession?: boolean;
  /** Optional signal to cancel the in-flight UserInfo request. */
  signal?: AbortSignal;
}

export interface AIDRefreshOptions {
  /** Seconds before expiry at which a token counts as expiring. */
  leewaySeconds?: number;
  /** Optional signal to cancel the in-flight refresh or discovery request. */
  signal?: AbortSignal;
}

export interface AIDRequestOptions {
  /** Optional signal to cancel the in-flight network request. */
  signal?: AbortSignal;
}

/**
 * Browser and Node entry point for the Ace ID SDK.
 *
 * Session handling is deliberately explicit: {@link AID#getAuthState} reports one
 * of five states, {@link AID#onAuthStateChange} streams changes, and
 * {@link AID#getValidAccessToken} refreshes on demand. Concurrent refreshes are
 * collapsed into one request, because a rotating refresh token can only be
 * redeemed once.
 */
export class AID {
  private readonly config: ResolvedAIDConfig;
  private readonly rawConfig: AIDConfig;
  private readonly discoveryCache: DiscoveryCache;
  private readonly logger: AIDLogger;
  private readonly fetch: typeof fetch;
  private readonly jwksFetch?: typeof fetch;
  private readonly state = new SessionStateEmitter();
  private readonly events = new AuthEventBus();
  private readonly profileFlight = new SingleFlight();
  private readonly tabSync: TabSyncManager;
  private readonly transactionKey: string;
  private readonly authorizationFlowLockKey: string;
  private readonly sessionKey: string;
  private readonly refreshLockName: string;
  private readonly lifecycleAbort = new AbortController();
  private refreshPromise?: Promise<AIDSession>;
  private refreshTimer?: ReturnType<typeof setTimeout>;
  private expiringTimer?: ReturnType<typeof setTimeout>;
  private expiredTimer?: ReturnType<typeof setTimeout>;
  private autoRefreshActive: boolean;
  private visibilityListener?: () => void;
  private focusListener?: () => void;
  private onlineListener?: () => void;
  private cachedSessionRaw?: string;
  private cachedSessionValue?: AIDSession;
  private verifiedClaimsCache?: { idToken: string; claims: AIDIdTokenClaims };
  private readonly processingCallbackStates = new Set<string>();
  private popupSignInActive = false;
  private cancelActivePopupSignIn?: (error: unknown) => boolean;
  private destroyed = false;
  /**
   * Bumped whenever the session is cleared. An in-flight refresh compares it
   * after its network round trip so a logout cannot be undone by a late write.
   */
  private sessionEpoch = 0;
  private dpopKeyPair?: DpopKeyPair;
  private dpopKeyPromise?: Promise<DpopKeyPair>;
  private readonly dpopKeyPersistence?: DpopKeyPersistence;
  private readonly dpopKeyStorageKey: string;
  private readonly dpopNonces = new Map<string, string>();
  private readonly seenLogoutTokens = new Set<string>();
  private devicePollAbort?: AbortController;
  private devicePollActive = false;

  constructor(config: AIDConfig) {
    if (!config || typeof config !== 'object') {
      throw new AIDError('CONFIGURATION_ERROR', 'AID constructor requires a configuration object');
    }
    // Issuer validity is reported as a discovery error so the failure names the
    // actual problem instead of a generic configuration complaint.
    const issuer = normalizeIssuer(config.issuer);
    // Everything else is checked in one pass so a developer fixes all problems
    // at once rather than one per restart.
    const report = validateAIDConfig(config);
    if (!report.ok) {
      const failures = report.checks.filter((item) => item.status === 'fail');
      throw new AIDError(
        'CONFIGURATION_ERROR',
        `Invalid Ace ID configuration — ${failures.map((item) => `${item.name}: ${item.message}`).join(' ')}`,
      );
    }

    const redirectUri = new URL(config.redirectUri).toString();
    const transactionTtlMs = config.transactionTtlMs ?? DEFAULT_TRANSACTION_TTL_MS;
    const requestTimeoutMs = config.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const unknownExpiryRefreshIntervalMs =
      config.unknownExpiryRefreshIntervalMs ?? DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS;
    const discoveryCacheTtlMs = config.discoveryCacheTtlMs ?? DEFAULT_DISCOVERY_CACHE_TTL_MS;
    const leewaySeconds = config.leewaySeconds ?? DEFAULT_TOKEN_LEEWAY_SECONDS;
    const expiryWarningSeconds = config.expiryWarningSeconds ?? leewaySeconds;
    const clockSkewSeconds = config.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
    const maxRetries = config.maxRetries ?? 2;
    const refreshAheadSeconds = config.refreshAheadSeconds ?? 120;
    const dpop = config.dpop === true;
    const persistDpopKey = config.persistDpopKey === true || config.dpopKeyPersistence !== undefined;
    let dpopKeyPersistence = config.dpopKeyPersistence;
    if (persistDpopKey && !dpopKeyPersistence) {
      if (typeof globalThis.indexedDB === 'undefined') {
        throw new AIDError(
          'CONFIGURATION_ERROR',
          'persistDpopKey requires IndexedDB or a dpopKeyPersistence secure-storage adapter',
        );
      }
      dpopKeyPersistence = new IndexedDBDpopKeyPersistence();
    }

    this.config = {
      issuer,
      clientId: config.clientId,
      redirectUri,
      scope: config.scope ?? DEFAULT_SCOPE,
      storage: config.storage ?? new SessionStorage(),
      transactionTtlMs,
      requestTimeoutMs,
      unknownExpiryRefreshIntervalMs,
      discoveryCacheTtlMs,
      autoRefresh: config.autoRefresh === true,
      leewaySeconds,
      expiryWarningSeconds,
      clockSkewSeconds,
      maxRetries,
      additionalRedirectOrigins: (config.additionalRedirectOrigins ?? []).map(
        (origin) => new URL(origin).origin,
      ),
      allowedSigningAlgorithms: config.allowedSigningAlgorithms ?? DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
      storageKeyPrefix: config.storageKeyPrefix ?? DEFAULT_STORAGE_PREFIX,
      syncTabs: config.syncTabs !== false,
      refreshAheadSeconds,
      dpop,
      persistDpopKey,
      ...(dpopKeyPersistence ? { dpopKeyPersistence } : {}),
    };
    this.dpopKeyPersistence = dpopKeyPersistence;
    this.dpopKeyStorageKey = `${this.config.storageKeyPrefix}:dpop-key:${this.config.issuer}:${this.config.clientId}`;
    this.rawConfig = config;
    this.fetch = config.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.jwksFetch = config.fetch;
    this.logger = createLogger({
      debug: config.debug === true,
      ...(config.logger ? { logger: config.logger } : {}),
    });
    this.discoveryCache = new DiscoveryCache({
      ttlMs: discoveryCacheTtlMs,
      timeoutMs: requestTimeoutMs,
      retry: { maxRetries },
      fetch: this.fetch,
    });
    this.transactionKey = `${this.config.storageKeyPrefix}:transaction`;
    this.authorizationFlowLockKey = `${this.config.storageKeyPrefix}:authorization-flow-lock`;
    this.sessionKey = `${this.config.storageKeyPrefix}:session`;
    this.refreshLockName = `ace-id:refresh:${this.config.storageKeyPrefix}:${this.config.issuer}:${this.config.clientId}`;
    this.autoRefreshActive = this.config.autoRefresh;
    this.events.registerHooks(config.hooks);
    this.tabSync = new TabSyncManager({
      channelName: `ace-id:${this.config.storageKeyPrefix}:sync`,
      sessionKey: this.sessionKey,
      onRemoteChange: (action) => this.handleRemoteTabSync(action),
    });
    if (this.config.syncTabs) {
      this.tabSync.start();
    }
    this.attachVisibilityListener();
    // Hydrate the observable state so a listener attached immediately after
    // construction already sees the persisted session.
    this.state.update(this.getSession(), { leewaySeconds: this.config.leewaySeconds });
    this.scheduleExpiryTimers();
  }

  private getDiscovery(options: { forceRefresh?: boolean; signal?: AbortSignal } = {}): Promise<OIDCDiscoveryDocument> {
    const signal = combineSignals(this.lifecycleAbort.signal, options.signal);
    return this.discoveryCache.get(this.config.issuer, {
      ...(options.forceRefresh !== undefined ? { forceRefresh: options.forceRefresh } : {}),
      signal,
    });
  }

  /** Drop the cached discovery document, forcing a refetch on the next call. */
  clearDiscoveryCache(): void {
    this.discoveryCache.clear();
  }

  private async createAuthorizationRequest(
    authorizationOptions: Record<string, string>,
    returnTo?: string,
    maxAgeSeconds?: number,
  ): Promise<{ authorizationUrl: string; state: string }> {
    const discovery = await this.getDiscovery();
    const state = randomString(32);
    const nonce = randomString(32);
    const codeVerifier = createCodeVerifier();
    const codeChallenge = await createCodeChallenge(codeVerifier);
    const silent = typeof authorizationOptions.prompt === 'string' &&
      authorizationOptions.prompt.split(/\s+/).includes('none');
    const transaction: AuthTransaction = {
      state,
      nonce,
      codeVerifier,
      redirectUri: this.config.redirectUri,
      createdAt: Date.now(),
      ...(maxAgeSeconds !== undefined ? { maxAgeSeconds } : {}),
      ...(returnTo !== undefined ? { returnTo } : {}),
      ...(silent ? { silent: true } : {}),
    };

    const authorizationUrl = new URL(discovery.authorization_endpoint);
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      scope: this.config.scope,
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    for (const [key, value] of Object.entries(authorizationOptions)) params.set(key, value);
    // PAR (RFC 9126): when discovery advertises a pushed endpoint, push the
    // request there and open `authorization_endpoint?request_uri=…` instead of
    // putting every parameter in the URL. The pushed parameters are identical;
    // only the transport changes.
    const parEndpoint = discovery.pushed_authorization_request_endpoint;
    if (typeof parEndpoint === 'string' && parEndpoint.length > 0) {
      const { response, payload } = await postFormJson({
        url: parEndpoint,
        body: params,
        errorMessage: 'Pushed authorization request failed',
        timeoutMs: this.config.requestTimeoutMs,
        fetch: this.fetch,
        ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
        retry: { maxRetries: this.config.maxRetries },
        retryResponse: (response) =>
          (response.status === 503 || response.status === 429) && retryAfterMs(response) !== undefined,
      });
      if (!response.ok) {
        const err = typeof payload['error'] === 'string' ? payload['error'] : undefined;
        throw new AIDTokenError(`Pushed authorization request failed: HTTP ${response.status}`, undefined, err);
      }
      const requestUri = payload['request_uri'];
      if (typeof requestUri !== 'string' || requestUri.length === 0) {
        throw new AIDTokenError('Pushed authorization response is missing "request_uri"');
      }
      authorizationUrl.searchParams.set('client_id', this.config.clientId);
      authorizationUrl.searchParams.set('request_uri', requestUri);
    } else {
      // Preserve issuer-specific query parameters, but replace collisions with the
      // SDK-owned values and never append parameters after a URL fragment.
      for (const [key, value] of params) authorizationUrl.searchParams.set(key, value);
    }

    try {
      this.config.storage.set(this.transactionKey, JSON.stringify(transaction));
    } catch (err) {
      throw new AIDError('STORAGE_ERROR', 'Failed to persist authorization transaction', err);
    }
    return { authorizationUrl: authorizationUrl.toString(), state };
  }

  async signIn(options: AIDAuthorizationOptions & { returnTo?: string } = {}): Promise<void> {
    if (this.popupSignInActive) {
      throw new AIDAuthenticationError('A popup sign-in is already in progress for this client');
    }
    const flowLockId = randomString(16);
    this.acquireAuthorizationFlowLock(flowLockId);
    try {
      const authorizationOptions = normalizeAuthorizationOptions(options);
      // Validate before navigating: an off-origin or malformed target must fail
      // here rather than be handed to the host app after a successful login.
      const returnTo = normalizeReturnTo(
        options.returnTo,
        this.config.redirectUri,
        this.config.additionalRedirectOrigins,
      );
      const request = await this.createAuthorizationRequest(
        authorizationOptions,
        returnTo,
        options.maxAge,
      );
      this.logger.info('signin.start', 'Starting authorization code flow with PKCE', {
        issuer: this.config.issuer,
        prompt: authorizationOptions.prompt,
        mode: 'redirect',
      });
      redirectTo(request.authorizationUrl);
    } finally {
      this.releaseAuthorizationFlowLock(flowLockId);
    }
  }

  /**
   * Start Authorization Code + PKCE in a separate browser window.
   *
   * The blank popup is opened synchronously, before discovery or Web Crypto work,
   * so browsers can associate it with the user's click. The registered callback
   * page must call {@link AID#handlePopupCallback}; the opener validates and
   * exchanges the callback itself, so tokens never cross the window boundary.
   */
  async signInWithPopup(
    options: AIDAuthorizationOptions & { returnTo?: string } = {},
  ): Promise<AIDCallbackResult> {
    if (this.popupSignInActive) {
      throw new AIDAuthenticationError('A popup sign-in is already in progress for this client');
    }
    const authorizationOptions = normalizeAuthorizationOptions(options);
    const returnTo = normalizeReturnTo(
      options.returnTo,
      this.config.redirectUri,
      this.config.additionalRedirectOrigins,
    );

    // This must happen before the first await or the browser may block the popup.
    const browserWindow = getBrowserWindow();
    const flowLockId = randomString(16);
    this.acquireAuthorizationFlowLock(flowLockId);
    let popup: Window;
    try {
      popup = openAuthenticationPopup(browserWindow);
    } catch (err) {
      this.releaseAuthorizationFlowLock(flowLockId);
      throw err;
    }
    const sessionEpoch = this.sessionEpoch;
    this.popupSignInActive = true;
    let state: string | undefined;
    let waitingForCallback = false;
    let pageHidden = false;
    let completion: PopupWaitHandle | undefined;
    let cancellationError: unknown;
    this.cancelActivePopupSignIn = (error) => {
      if (cancellationError !== undefined) return false;
      cancellationError = error;
      completion?.cancel(error);
      closePopup(popup);
      return true;
    };
    const pageHideError = new AIDAuthenticationError(
      'Page was navigated or refreshed while popup sign-in was pending',
    );
    const onPageHide = (): void => {
      if (pageHidden) return;
      pageHidden = true;
      completion?.cancel(pageHideError);
      if (state) {
        try { this.clearTransactionForState(state); } catch { /* page teardown cleanup is best-effort */ }
      }
      closePopup(popup);
      // Do this synchronously; the old document may not reach its promise finally
      // block before a reload creates the next SDK instance in this tab.
      this.releaseAuthorizationFlowLock(flowLockId);
    };
    try {
      browserWindow.addEventListener('pagehide', onPageHide);
      const request = await this.createAuthorizationRequest(
        authorizationOptions,
        returnTo,
        options.maxAge,
      );
      state = request.state;
      if (cancellationError !== undefined) throw cancellationError;
      if (pageHidden) throw pageHideError;
      if (this.sessionEpoch !== sessionEpoch) {
        throw new AIDAuthenticationError('Sign-out occurred while popup sign-in was being prepared');
      }
      this.logger.info('signin.start', 'Starting authorization code flow with PKCE', {
        issuer: this.config.issuer,
        prompt: authorizationOptions.prompt,
        mode: 'popup',
      });

      completion = this.waitForPopupCallback(popup, request.state, sessionEpoch);
      waitingForCallback = true;
      try {
        // Setting the cross-origin Location is allowed by the browser and keeps
        // the initially opened window handle available for the message handshake.
        popup.location.href = request.authorizationUrl;
      } catch (err) {
        completion.cancel(new AIDAuthenticationError(
          'Could not navigate the sign-in popup to the identity provider',
          err,
        ));
      }
      return await completion.promise;
    } catch (err) {
      if (state) {
        try { this.clearTransactionForState(state); } catch { /* preserve the original failure */ }
      }
      if (!waitingForCallback) closePopup(popup);
      throw err;
    } finally {
      try { browserWindow.removeEventListener('pagehide', onPageHide); } catch { /* best-effort listener cleanup */ }
      this.releaseAuthorizationFlowLock(flowLockId);
      this.cancelActivePopupSignIn = undefined;
      this.popupSignInActive = false;
    }
  }

  /**
   * Cancel the active popup sign-in, closing its popup and clearing the pending
   * authorization transaction. Returns `false` when no popup flow is active.
   */
  cancelPopupSignIn(): boolean {
    // Popup and sheet cancel paths cancel the device poll too, so a dismissed
    // UI never leaves a poll running in the background.
    this.cancelDeviceAuthorization();
    if (!this.cancelActivePopupSignIn) return false;
    return this.cancelActivePopupSignIn(new AIDAuthenticationError(
      'Popup sign-in was cancelled by the user',
      undefined,
      { details: { reason: 'user_cancelled' } },
    ));
  }

  /**
   * Relay the current popup callback URL to the window that started
   * {@link AID#signInWithPopup}. Call this on the registered callback route in
   * the popup instead of {@link AID#handleCallback}.
   */
  async handlePopupCallback(url?: string): Promise<void> {
    const current = url ?? getCurrentUrl();
    if (current.length > MAX_POPUP_CALLBACK_URL_LENGTH) {
      throw new AIDCallbackError('Popup callback URL exceeds the accepted size limit');
    }
    const validated = assertCallbackUrl(current, this.config.redirectUri, {
      additionalOrigins: this.config.additionalRedirectOrigins,
    });
    const params = parseCallback(validated.toString());
    if (!params.state || (!params.code && !params.error)) {
      throw new AIDCallbackError('Popup callback is missing "state" or an authorization response');
    }

    const browserWindow = getBrowserWindow();
    const opener = browserWindow.opener;
    if (!opener || opener.closed) {
      throw new AIDAuthenticationError(
        'No live opener is available for this popup callback; use handleCallback() for redirect sign-in',
      );
    }
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      let challenged = false;
      let openerOrigin: string | undefined;
      const timeout = setTimeout(
        () => finish(new AIDAuthenticationError('Timed out waiting for the sign-in popup to finish')),
        cappedTimerDelay(this.config.transactionTtlMs),
      );

      const cleanup = (): void => {
        clearTimeout(timeout);
        try { browserWindow.removeEventListener('message', onMessage); } catch { /* best-effort listener cleanup */ }
      };
      const finish = (error?: unknown): void => {
        if (settled) return;
        settled = true;
        cleanup();
        closePopup(browserWindow);
        if (error !== undefined) reject(error);
        else resolve();
      };
      const onMessage = (event: MessageEvent): void => {
        if (event.source !== opener) return;
        const message = readPopupMessage(event.data);
        if (!message || !params.state || !timingSafeEqual(message.state, params.state)) return;

        if (message.type === 'challenge') {
          if (challenged || !this.isAllowedPopupCallbackOrigin(event.origin)) return;
          challenged = true;
          openerOrigin = event.origin;
          try {
            opener.postMessage({
              protocol: POPUP_MESSAGE_PROTOCOL,
              type: 'callback',
              state: params.state,
              url: validated.toString(),
            }, openerOrigin);
          } catch (err) {
            finish(new AIDAuthenticationError('Could not send the popup callback to its opener', err));
          }
          return;
        }

        if (message.type === 'complete') {
          if (!this.isAllowedPopupCallbackOrigin(event.origin)) return;
          if (!challenged) {
            // A validated opener may reject an early state mismatch before it
            // sends the challenge; only a negative result is trusted pre-challenge.
            if (message.ok === false) {
              finish(new AIDCallbackError('Popup authentication failed in the opener'));
            }
            return;
          }
          if (event.origin !== openerOrigin) return;
          finish(message.ok === true
            ? undefined
            : new AIDCallbackError('Popup authentication failed in the opener'));
        }
      };

      try {
        browserWindow.addEventListener('message', onMessage);
      } catch (err) {
        finish(new AIDAuthenticationError('Could not listen for a response from the popup opener', err));
        return;
      }
      try {
        // The first message contains only state. The callback URL (and its
        // single-use code) is sent only after the opener answers this challenge
        // using an exact target origin.
        opener.postMessage({
          protocol: POPUP_MESSAGE_PROTOCOL,
          type: 'hello',
          state: params.state,
        }, '*');
      } catch (err) {
        finish(new AIDAuthenticationError('Could not contact the popup opener', err));
      }
    });
  }

  async handleCallback(url?: string): Promise<AIDCallbackResult> {
    return this.processCallback(url ?? getCurrentUrl(), undefined, 'redirect');
  }

  /**
   * Handle an OAuth `response_mode=form_post` response. The host application
   * must invoke this only after accepting an application/x-www-form-urlencoded
   * POST at the registered redirect URI; the body is then checked by the same
   * origin, duplicate-parameter, state and nonce logic as a query callback.
   */
  async handleCallbackFormPost(
    body: string | URLSearchParams | FormData | Record<string, string>,
  ): Promise<AIDCallbackResult> {
    return this.processCallback(
      callbackUrlFromFormPost(body, this.config.redirectUri),
      undefined,
      'redirect',
    );
  }

  /** Start an OIDC silent authentication flow using prompt=none. */
  async signInSilently(
    options: Omit<AIDAuthorizationOptions, 'prompt'> & { prompt?: never; returnTo?: string } = {},
  ): Promise<void> {
    if (options.prompt !== undefined) {
      throw new AIDError('CONFIGURATION_ERROR', 'signInSilently manages prompt=none itself');
    }
    return this.signIn({ ...options, prompt: 'none' });
  }

  /** Alias for applications that use the verb-first naming convention. */
  async silentSignIn(
    options: Omit<AIDAuthorizationOptions, 'prompt'> & { prompt?: never; returnTo?: string } = {},
  ): Promise<void> {
    return this.signInSilently(options);
  }

  /** Silent popup variant; provider interaction errors remain typed. */
  async signInWithPopupSilently(
    options: Omit<AIDAuthorizationOptions, 'prompt'> & { prompt?: never; returnTo?: string } = {},
  ): Promise<AIDCallbackResult> {
    if (options.prompt !== undefined) {
      throw new AIDError('CONFIGURATION_ERROR', 'signInWithPopupSilently manages prompt=none itself');
    }
    return this.signInWithPopup({ ...options, prompt: 'none' });
  }

  /**
   * Export the current session as a versioned JSON envelope. The envelope
   * contains credentials and must be stored or transmitted only through a
   * secure channel. Use importSession() to verify and restore it.
   */
  exportSession(): string {
    const session = this.getSession();
    if (!session) throw new AIDSessionError('No session is available to export');
    return serializeSessionExport(session);
  }

  /**
   * Request a device authorization (RFC 8628 §3.1).
   *
   * The person types `formattedUserCode` at `verificationUri` on any device.
   * The returned `deviceCode` is a secret: send it only to
   * {@link AID#pollDeviceToken} and never log it. There is no client secret in
   * this grant — this is a public client.
   */
  async requestDeviceAuthorization(options: DeviceAuthorizationOptions = {}): Promise<AidDeviceAuthorization> {
    const discovery = await this.getDiscovery(
      options.signal ? { signal: options.signal } : {},
    );
    const endpoint =
      typeof discovery.device_authorization_endpoint === 'string' && discovery.device_authorization_endpoint.length > 0
        ? discovery.device_authorization_endpoint
        : `${this.config.issuer}/device/auth`;
    const body = new URLSearchParams({
      client_id: this.config.clientId,
      scope: options.scope ?? this.config.scope,
    });
    const { response, payload } = await postFormJson({
      url: endpoint,
      body,
      errorMessage: 'Device authorization request failed',
      timeoutMs: this.config.requestTimeoutMs,
      fetch: this.fetch,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
    });
    if (!response.ok) {
      const err = typeof payload['error'] === 'string' ? payload['error'] : undefined;
      throw new AIDTokenError(`Device authorization request failed: HTTP ${response.status}`, undefined, err);
    }
    const auth = parseDeviceAuthorization(payload);
    this.logger.info('device.requested', 'Device authorization requested', {
      expiresIn: auth.expiresIn,
      intervalSeconds: auth.intervalSeconds,
    });
    return auth;
  }

  /**
   * Poll the token endpoint until the person approves (RFC 8628 §3.4).
   *
   * `authorization_pending` keeps polling at the current interval; `slow_down`
   * adds five seconds and keeps polling; `access_denied` and `expired_token`
   * stop with a typed error. On success the ID token is verified (issuer,
   * audience, expiry — there is no nonce in this grant), the session is built
   * exactly as the code flow does, stored, and emitted as authenticated. The
   * session survives a restart through the existing restore path.
   *
   * Cancellation stops the in-flight poll and leaves no timer behind; a late
   * response after cancel never creates a session.
   */
  async pollDeviceToken(
    authorization: AidDeviceAuthorization,
    options: PollDeviceTokenOptions = {},
  ): Promise<AIDSession> {
    if (!authorization || typeof authorization.deviceCode !== 'string' || !authorization.deviceCode) {
      throw new AIDError('CONFIGURATION_ERROR', 'pollDeviceToken requires a device authorization');
    }
    if (this.devicePollActive) {
      throw new AIDAuthenticationError('A device authorization poll is already in progress for this client');
    }
    const discovery = await this.getDiscovery(
      options.signal ? { signal: options.signal } : {},
    );
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" (required to verify the ID token)');
    }
    const epoch = this.sessionEpoch;
    const abort = new AbortController();
    this.devicePollAbort = abort;
    this.devicePollActive = true;
    const callerSignal = options.signal;
    const combined = callerSignal ? combineSignals(abort.signal, callerSignal) : abort.signal;
    let intervalSeconds = options.intervalSeconds ?? authorization.intervalSeconds;
    const notify = (status: DevicePollUpdate['status']): void => {
      try {
        options.onPoll?.({ status, intervalSeconds, expiresAt: authorization.expiresAt });
      } catch {
        // A poll observer must never break the poll.
      }
    };
    try {
      notify('Pending');
      for (;;) {
        if (combined.aborted) {
          throw new AIDNetworkError('Device authorization poll was cancelled', combined.reason);
        }
        if (Date.now() >= authorization.expiresAt) {
          throw new AIDTokenError(
            'Device authorization expired before approval; request a new code',
            undefined,
            'expired_token',
          );
        }
        if (this.sessionEpoch !== epoch || this.destroyed) {
          throw new AIDAuthenticationError('Session ended while the device authorization poll was in progress');
        }
        const body = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: authorization.deviceCode,
          client_id: this.config.clientId,
        });
        const { response, payload } = await postFormJson({
          url: discovery.token_endpoint,
          body,
          errorMessage: 'Device token request failed',
          timeoutMs: this.config.requestTimeoutMs,
          signal: combined,
          fetch: this.fetch,
          ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
        });
        if (response.ok) {
          if (combined.aborted || this.sessionEpoch !== epoch || this.destroyed) {
            throw new AIDAuthenticationError('Device authorization poll was cancelled before the session could be saved');
          }
          const tokens = parseTokenResponse(response, payload);
          if (!tokens.idToken) throw new AIDTokenError('Token response is missing "id_token"');
          const claims = await verifyIdToken({
            idToken: tokens.idToken,
            jwksUri: discovery.jwks_uri,
            issuer: discovery.issuer,
            audience: this.config.clientId,
            clockToleranceSeconds: this.config.clockSkewSeconds,
            ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
            algorithms: resolveSigningAlgorithms(
              discovery.id_token_signing_alg_values_supported,
              this.config.allowedSigningAlgorithms,
            ),
            tokenHashes: { accessToken: tokens.accessToken, requireTokenHashes: true },
          });
          if (combined.aborted || this.sessionEpoch !== epoch || this.destroyed) {
            throw new AIDAuthenticationError('Device authorization poll was cancelled before the session could be saved');
          }
          const verifiedClaims = claims as AIDIdTokenClaims;
          const authTime =
            typeof verifiedClaims.auth_time === 'number' && Number.isFinite(verifiedClaims.auth_time)
              ? verifiedClaims.auth_time
              : undefined;
          const session: AIDSession = {
            user: userFromClaims(verifiedClaims),
            tokens,
            ...(authTime !== undefined ? { authTime } : {}),
            ...(typeof verifiedClaims.sid === 'string' ? { sid: verifiedClaims.sid } : {}),
          };
          this.verifiedClaimsCache = { idToken: tokens.idToken, claims: cloneClaims(verifiedClaims) };
          const persisted = this.saveSession(session, { force: true });
          notify('ApprovedOnPhone');
          this.events.emit('login', { session: cloneSession(persisted), method: 'device' });
          this.logger.info('device.completed', 'Device authorization completed', {
            subject: persisted.user.sub,
          });
          return persisted;
        }
        const deviceError = deviceErrorFromPayload(payload);
        if (deviceError === 'authorization_pending') {
          await sleepAbortable(intervalSeconds * 1000, combined);
          continue;
        }
        if (deviceError === 'slow_down') {
          intervalSeconds += 5;
          notify('SlowDown');
          await sleepAbortable(intervalSeconds * 1000, combined);
          continue;
        }
        if (deviceError === 'access_denied') {
          throw new AIDTokenError('Device authorization was denied by the user', undefined, 'access_denied');
        }
        if (deviceError === 'expired_token') {
          throw new AIDTokenError(
            'Device authorization expired before approval; request a new code',
            undefined,
            'expired_token',
          );
        }
        const err = typeof payload['error'] === 'string' ? payload['error'] : undefined;
        throw new AIDTokenError(`Device token request failed: HTTP ${response.status}`, undefined, err);
      }
    } finally {
      this.devicePollActive = false;
      if (this.devicePollAbort === abort) this.devicePollAbort = undefined;
    }
  }

  /**
   * Cancel an in-flight device authorization poll.
   *
   * Stops the in-flight request and leaves no timer behind. Returns `true`
   * when a poll was cancelled, `false` when none was in flight. A late
   * response after cancel never creates a session.
   */
  cancelDeviceAuthorization(): boolean {
    if (!this.devicePollAbort) return false;
    this.devicePollAbort.abort(new AIDNetworkError('Device authorization poll was cancelled'));
    return true;
  }

  /**
   * Verify and apply an OIDC back-channel logout token. Returns false for an
   * unsupported or already-expired event rather than disrupting the login.
   */
  async handleBackChannelLogout(token: string): Promise<boolean> {
    if (this.destroyed) return false;
    if (this.seenLogoutTokens.has(token)) {
      throw new AIDTokenError('Back-channel logout token has already been processed');
    }
    const discovery = await this.getDiscovery();
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" required to verify the logout token');
    }
    const payload = await verifyLogoutTokenJwt({
      logoutToken: token,
      issuer: discovery.issuer,
      audience: this.config.clientId,
      jwksUri: discovery.jwks_uri,
      algorithms: resolveSigningAlgorithms(
        discovery.id_token_signing_alg_values_supported,
        this.config.allowedSigningAlgorithms,
      ),
      clockToleranceSeconds: this.config.clockSkewSeconds,
      ...(this.rawConfig.fetch ? { fetch: this.rawConfig.fetch } : {}),
    });
    this.rememberLogoutToken(token);
    const sid = typeof payload.sid === 'string' ? payload.sid : undefined;
    const subject = typeof payload.sub === 'string' ? payload.sub : undefined;
    const session = this.getSession();
    const matches = sid !== undefined
      ? session?.sid === sid
      : subject !== undefined && session?.user.sub === subject;
    if (!session || !matches) return false;
    this.clearSession('provider-logout');
    this.events.emit('backchannel', {
      ...(sid !== undefined ? { sid } : {}),
      ...(subject !== undefined ? { sub: subject } : {}),
    });
    return true;
  }

  /**
   * Adopt tokens obtained outside the SDK (device grant, native SSO, migration).
   *
   * The `id_token` is verified against the issuer JWKS and refused when its
   * `aud` is not this client. The session is stored through the normal path so
   * it survives a restart. When `user` is omitted, the user is derived from the
   * verified claims.
   */
  async importSession(input: AIDTokens | string, user?: AIDUser): Promise<AIDSession> {
    let tokens: AIDTokens;
    let importedNonce: string | undefined;
    let importedSid: string | undefined;
    if (typeof input === 'string') {
      const imported = parseSessionExport(input);
      if (!isValidSession(imported)) throw new AIDSessionError('Exported session failed validation');
      assertSessionExportTenant(imported, this.config.issuer, this.config.clientId);
      tokens = imported.tokens;
      user = imported.user;
      importedNonce = imported.nonce;
      importedSid = imported.sid;
    } else {
      tokens = input;
    }
    if (!tokens || typeof tokens.accessToken !== 'string' || !tokens.accessToken) {
      throw new AIDError('CONFIGURATION_ERROR', 'importSession requires tokens with an accessToken');
    }
    if (!tokens.idToken) {
      throw new AIDTokenError('importSession requires an id_token to verify');
    }
    const discovery = await this.getDiscovery();
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" (required to verify the ID token)');
    }
    const claims = await verifyIdToken({
      idToken: tokens.idToken,
      jwksUri: discovery.jwks_uri,
      issuer: discovery.issuer,
      audience: this.config.clientId,
      clockToleranceSeconds: this.config.clockSkewSeconds,
      ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
      algorithms: resolveSigningAlgorithms(
        discovery.id_token_signing_alg_values_supported,
        this.config.allowedSigningAlgorithms,
      ),
      ...(importedNonce !== undefined ? { nonce: importedNonce, nonceRequired: false } : {}),
      tokenHashes: {
        accessToken: tokens.accessToken,
        // Raw externally obtained tokens predate exportSession and may not have
        // an at_hash. Exported envelopes are new in this version and require the
        // binding so their access token cannot be substituted.
        requireTokenHashes: typeof input === 'string',
      },
    });
    const verifiedClaims = claims as AIDIdTokenClaims;
    if (user && user.sub !== verifiedClaims.sub) {
      throw new AIDTokenError('Imported user subject does not match the ID token subject');
    }
    // Never trust profile fields from the exported envelope: the ID token is
    // the authenticated source of identity and profile claims.
    const verifiedUser = userFromClaims(verifiedClaims);
    if (importedNonce !== undefined && verifiedClaims.nonce !== importedNonce) {
      throw new AIDTokenError('Exported session nonce does not match the ID token');
    }
    if (typeof verifiedClaims.sid === 'string' && importedSid !== undefined && verifiedClaims.sid !== importedSid) {
      throw new AIDTokenError('Exported session identifier does not match the ID token');
    }
    const authTime =
      typeof verifiedClaims.auth_time === 'number' && Number.isFinite(verifiedClaims.auth_time)
        ? verifiedClaims.auth_time
        : undefined;
    const session: AIDSession = {
      user: verifiedUser,
      tokens,
      ...(authTime !== undefined ? { authTime } : {}),
      ...(importedNonce !== undefined ? { nonce: importedNonce } : {}),
      ...(typeof verifiedClaims.sid === 'string' ? { sid: verifiedClaims.sid } : {}),
    };
    this.verifiedClaimsCache = { idToken: tokens.idToken, claims: cloneClaims(verifiedClaims) };
    const persisted = this.saveSession(session, { force: true });
    this.events.emit('login', { session: cloneSession(persisted), method: 'import' });
    this.logger.info('session.imported', 'Session imported from external tokens', {
      subject: persisted.user.sub,
    });
    return persisted;
  }

  private async getDpopKeyPair(): Promise<DpopKeyPair> {
    if (this.dpopKeyPair) return this.dpopKeyPair;
    if (!this.dpopKeyPromise) {
      this.dpopKeyPromise = (async () => {
        if (this.config.persistDpopKey && this.dpopKeyPersistence) {
          const persisted = await this.dpopKeyPersistence.load(this.dpopKeyStorageKey);
          if (persisted) {
            this.dpopKeyPair = persisted;
            return persisted;
          }
          const created = await createDpopKeyPair();
          // Do not silently fall back to an ephemeral key when the caller
          // explicitly requested persistence: a failed write would invalidate
          // every DPoP-bound token issued with this key.
          await this.dpopKeyPersistence.save(this.dpopKeyStorageKey, created);
          this.dpopKeyPair = created;
          return created;
        }
        const created = await createDpopKeyPair();
        this.dpopKeyPair = created;
        return created;
      })().catch((err) => {
        this.dpopKeyPromise = undefined;
        throw err;
      });
    }
    return this.dpopKeyPromise;
  }

  private async dpopProofFor(method: string, url: string, nonce?: string): Promise<string> {
    const keyPair = await this.getDpopKeyPair();
    const effectiveNonce = nonce ?? this.dpopNonces.get(dpopNonceKey(url));
    return createDpopProof(keyPair, {
      httpMethod: method,
      httpUrl: url,
      ...(effectiveNonce !== undefined ? { nonce: effectiveNonce } : {}),
    });
  }

  private async dpopHeaders(method: string, url: string, nonce?: string): Promise<Record<string, string>> {
    if (!this.config.dpop) return {};
    return { DPoP: await this.dpopProofFor(method, url, nonce) };
  }

  /** Hooks shared by token, PAR, device and revocation form POSTs. */
  private dpopRequestHooks(): DpopRequestHooks {
    return {
      headers: (method, url) => this.dpopHeaders(method, url),
      onResponse: (response, _payload, url) => {
        const nonce = response.headers.get('dpop-nonce');
        if (nonce && nonce.length <= 2048 && !/[\u0000-\u001f\u007f]/.test(nonce)) {
          this.dpopNonces.set(dpopNonceKey(url), nonce);
        }
      },
      shouldRetry: (response, payload) => {
        const nonce = response.headers.get('dpop-nonce');
        const error = typeof payload.error === 'string' ? payload.error : undefined;
        return !response.ok && !!nonce &&
          (error === 'invalid_dpop_proof' || error === 'use_dpop_nonce');
      },
      clearNonce: (url) => this.dpopNonces.delete(dpopNonceKey(url)),
    };
  }

  private async processCallback(
    current: string,
    isCancelled?: () => boolean,
    method: 'redirect' | 'popup' = 'redirect',
  ): Promise<AIDCallbackResult> {
    // Reject a code that arrived on the wrong origin or path before anything
    // else happens: exchanging it would send a foreign code to our token endpoint.
    const validated = assertCallbackUrl(current, this.config.redirectUri, {
      additionalOrigins: this.config.additionalRedirectOrigins,
    });
    const callbackIssuer = validated.searchParams.get('iss');
    if (callbackIssuer !== null) {
      let normalizedCallbackIssuer: string;
      try { normalizedCallbackIssuer = normalizeIssuer(callbackIssuer); }
      catch { throw new AIDCallbackError('Callback issuer does not match the configured issuer'); }
      if (normalizedCallbackIssuer !== this.config.issuer) {
        throw new AIDCallbackError('Callback issuer does not match the configured issuer');
      }
    }
    const params = parseCallback(validated.toString());
    if (params.error && params.code) {
      throw new AIDCallbackError('Callback contains both an "error" and a "code" parameter');
    }
    if (params.error) {
      const transaction = this.loadTransaction();
      if (!transaction) {
        throw new AIDCallbackError('No authorization transaction found for the provider error response');
      }
      if (!params.state || !timingSafeEqual(transaction.state, params.state)) {
        throw new AIDCallbackError('OAuth state mismatch in the provider error response');
      }
      this.clearTransactionForState(transaction.state);
      this.logger.warn('callback.provider_error', 'Authorization server returned an error', {
        error: params.error,
      });
      const silentReason = transaction.silent && SILENT_AUTH_ERRORS.has(params.error)
        ? params.error
        : undefined;
      const providerErr = silentReason
        ? new AIDAuthenticationError(
          `Silent authorization failed: ${silentReason}`,
          undefined,
          { details: { reason: silentReason } },
        )
        : new AIDCallbackError(
          `Authorization error: ${params.error}` +
            (params.errorDescription ? ` — ${params.errorDescription}` : ''),
          undefined,
          params.error === 'access_denied' ? { details: { reason: 'provider_cancelled' } } : undefined,
        );
      this.events.emit('error', { operation: 'callback', error: providerErr });
      throw providerErr;
    }
    if (!params.code || !params.state) {
      throw new AIDCallbackError('Callback is missing "code" or "state" parameter');
    }

    const transaction = this.loadTransaction();
    if (!transaction) {
      throw new AIDCallbackError(
        'No authorization transaction found — the flow may have expired or been tampered with',
      );
    }
    if (!Number.isFinite(transaction.createdAt) || transaction.createdAt > Date.now() ||
        Date.now() - transaction.createdAt > this.config.transactionTtlMs) {
      this.clearTransactionForState(transaction.state);
      throw new AIDCallbackError('Authorization transaction has expired or is invalid');
    }
    if (!transaction.state || !transaction.nonce || !transaction.codeVerifier || !transaction.redirectUri) {
      this.clearTransactionForState(transaction.state);
      throw new AIDCallbackError('OAuth state mismatch or invalid authorization transaction');
    }
    // A stale callback must never erase a different, newer transaction from
    // storage. Leave a state mismatch untouched so its active flow can finish.
    if (!timingSafeEqual(transaction.state, params.state)) {
      throw new AIDCallbackError('OAuth state mismatch or invalid authorization transaction');
    }
    // The transaction lives in application storage, which the SDK cannot sign.
    // Re-check that it still names this client's redirect URI before the code is
    // sent anywhere: a rewritten transaction must not redirect the exchange.
    if (transaction.redirectUri !== this.config.redirectUri) {
      this.clearTransactionForState(transaction.state);
      throw new AIDCallbackError('Authorization transaction redirect URI does not match this client');
    }
    if (this.processingCallbackStates.has(params.state)) {
      throw new AIDCallbackError('Authorization callback is already being processed');
    }
    this.processingCallbackStates.add(params.state);

    // The transaction is cleared below, so read the return target before the exchange.
    const returnTo = transaction.returnTo;
    const epoch = this.sessionEpoch;

    try {
      const discovery = await this.getDiscovery();
      const tokens = await exchangeCodeForTokens({
        tokenEndpoint: discovery.token_endpoint, clientId: this.config.clientId,
        code: params.code, redirectUri: transaction.redirectUri,
        codeVerifier: transaction.codeVerifier, timeoutMs: this.config.requestTimeoutMs,
        fetch: this.fetch,
        ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
      });
      if (!tokens.idToken) throw new AIDTokenError('Token response is missing "id_token"');
      if (!discovery.jwks_uri) {
        throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" (required to verify the ID token)');
      }

      const claims = await verifyIdToken({
        idToken: tokens.idToken, jwksUri: discovery.jwks_uri,
        issuer: discovery.issuer, audience: this.config.clientId, nonce: transaction.nonce,
        clockToleranceSeconds: this.config.clockSkewSeconds,
        ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
        algorithms: resolveSigningAlgorithms(
          discovery.id_token_signing_alg_values_supported,
          this.config.allowedSigningAlgorithms,
        ),
        ...(transaction.maxAgeSeconds !== undefined ? { maxAgeSeconds: transaction.maxAgeSeconds } : {}),
        tokenHashes: { accessToken: tokens.accessToken, authorizationCode: params.code, requireTokenHashes: true },
      });
      // A timeout/cancel can settle the popup while its network exchange is
      // still pending. Never let that late callback create a session afterward.
      if (isCancelled?.() === true) {
        throw new AIDCallbackError('Popup sign-in was cancelled before the session could be saved');
      }
      // A sign-out that happened while the code exchange was in flight wins:
      // completing the callback must not create a session the user just ended.
      if (this.sessionEpoch !== epoch) {
        throw new AIDCallbackError('Sign-out occurred while the callback was being processed');
      }
      const verifiedClaims = claims as AIDIdTokenClaims;
      const authTime = typeof verifiedClaims.auth_time === 'number' && Number.isFinite(verifiedClaims.auth_time)
        ? verifiedClaims.auth_time
        : undefined;
      const session: AIDSession = {
        user: userFromClaims(verifiedClaims),
        tokens,
        nonce: transaction.nonce,
        ...(authTime !== undefined ? { authTime } : {}),
        ...(typeof verifiedClaims.sid === 'string' ? { sid: verifiedClaims.sid } : {}),
      };
      this.verifiedClaimsCache = { idToken: tokens.idToken, claims: cloneClaims(verifiedClaims) };
      // Persist the session without the navigation hint: returnTo belongs to
      // this one callback, not to the stored session lifetime.
      const persistedSession = this.saveSession(session, { force: true });
      this.events.emit('login', { session: cloneSession(persistedSession), method });
      this.logger.info('callback.completed', 'Authorization code exchanged and ID token verified', {
        subject: persistedSession.user.sub,
      });
      return returnTo === undefined ? persistedSession : { ...persistedSession, returnTo };
    } catch (err) {
      this.events.emit('error', {
        operation: 'callback',
        error: err instanceof Error ? err : new Error('Authorization callback failed'),
      });
      this.logger.warn('callback.failed', 'Authorization callback failed', { error: err });
      throw err;
    } finally {
      this.processingCallbackStates.delete(params.state);
      this.clearTransactionForState(params.state);
    }
  }

  getSession(): AIDSession | null {
    let raw: string | null;
    try {
      raw = this.config.storage.get(this.sessionKey);
    } catch (err) {
      this.cachedSessionRaw = undefined;
      this.cachedSessionValue = undefined;
      this.logger.warn('session.storage_unavailable', 'Failed to read session from storage', { error: err });
      return null;
    }
    if (!raw) {
      this.cachedSessionRaw = undefined;
      this.cachedSessionValue = undefined;
      return null;
    }
    if (raw === this.cachedSessionRaw && this.cachedSessionValue) {
      return cloneSession(this.cachedSessionValue);
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isValidSession(parsed)) {
        this.cachedSessionRaw = undefined;
        this.cachedSessionValue = undefined;
        try { this.config.storage.remove(this.sessionKey); } catch { /* best-effort cleanup */ }
        this.logger.warn('session.corrupt', 'Stored session failed validation and was discarded');
        return null;
      }
      // Tenant & client isolation: if a stored session carries an issuer or
      // clientId belonging to another tenant/client sharing the same storage
      // key prefix, never adopt it and never delete the other tenant's data.
      if (
        (parsed.issuer !== undefined && parsed.issuer !== this.config.issuer) ||
        (parsed.clientId !== undefined && parsed.clientId !== this.config.clientId)
      ) {
        this.cachedSessionRaw = undefined;
        this.cachedSessionValue = undefined;
        this.logger.warn(
          'session.tenant_mismatch',
          'Stored session belongs to a different issuer or clientId and was ignored',
        );
        return null;
      }
      this.cachedSessionRaw = raw;
      this.cachedSessionValue = cloneSession(parsed);
      return cloneSession(parsed);
    } catch {
      this.cachedSessionRaw = undefined;
      this.cachedSessionValue = undefined;
      try { this.config.storage.remove(this.sessionKey); } catch { /* best-effort cleanup */ }
      this.logger.warn('session.corrupt', 'Stored session was not valid JSON and was discarded');
      return null;
    }
  }

  /** Alias of {@link AID#getSession} matching the cross-platform API name. */
  currentSession(): AIDSession | null {
    return this.getSession();
  }

  /** Current session state, re-derived from storage before it is returned. */
  getAuthState(): AIDSessionState {
    if (this.refreshPromise && this.state.current.status === 'refreshing') {
      return this.state.current;
    }
    const session = this.getSession();
    if (
      this.state.current.status === 'refresh-failed' &&
      session &&
      this.state.current.session?.tokens.accessToken === session.tokens.accessToken &&
      this.state.current.session?.tokens.expiresAt === session.tokens.expiresAt
    ) {
      return this.state.current;
    }
    return this.state.update(session, { leewaySeconds: this.config.leewaySeconds });
  }

  /**
   * Subscribe to session-state changes.
   *
   * The listener is invoked once immediately with the current state, then on
   * every real change (sign-in, refresh, refreshing, expiry, sign-out, failed refresh).
   * Returns an unsubscribe function.
   */
  onAuthStateChange(listener: AIDSessionListener): () => void {
    const unsubscribe = this.state.subscribe(listener);
    this.scheduleExpiryTimers();
    // A foreground observer arms proactive refresh (expiresAt - refreshAheadSeconds).
    this.scheduleAutoRefresh();
    try {
      listener(this.getAuthState());
    } catch {
      // The initial synchronous call is best-effort, like later notifications.
    }
    return () => {
      unsubscribe();
      this.reconcileExpiryTimerNeed();
      this.scheduleAutoRefresh();
    };
  }

  /** Subscribe to a discrete authentication lifecycle event. */
  on<K extends AIDEventName>(event: K, listener: AIDEventListener<K>): () => void {
    const unsubscribe = this.events.on(event, listener);
    if (event === 'expiring' || event === 'expired') {
      this.scheduleExpiryTimers();
    }
    return () => {
      unsubscribe();
      if (event === 'expiring' || event === 'expired') {
        this.reconcileExpiryTimerNeed();
      }
    };
  }

  /** Subscribe to a single occurrence of a lifecycle event. */
  once<K extends AIDEventName>(event: K, listener: AIDEventListener<K>): () => void {
    const unsubscribe = this.events.once(event, listener);
    if (event === 'expiring' || event === 'expired') {
      this.scheduleExpiryTimers();
    }
    return () => {
      unsubscribe();
      if (event === 'expiring' || event === 'expired') {
        this.reconcileExpiryTimerNeed();
      }
    };
  }

  /** Notify before the current session expires (controlled by `expiryWarningSeconds`). */
  onSessionExpiring(listener: AIDEventListener<'expiring'>): () => void {
    return this.on('expiring', listener);
  }

  /** Notify when the current session expires. */
  onSessionExpired(listener: AIDEventListener<'expired'>): () => void {
    return this.on('expired', listener);
  }

  /**
   * Return credential-free metadata describing the current session (issuer,
   * subject, scopes, expiry, health) without exposing raw tokens.
   */
  introspectSession(): AIDSessionInfo {
    const session = this.getSession();
    const state = this.getAuthState();
    return introspectSessionData(session, state, {
      issuer: this.config.issuer,
      clientId: this.config.clientId,
      expiryWarningSeconds: this.config.expiryWarningSeconds,
    });
  }

  /**
   * Return verified ID-token claims cached for the active session, or `null` if
   * no verified claims are cached yet. Use {@link AID#getVerifiedIdTokenClaims}
   * to verify a hydrated session's ID token against the issuer JWKS on demand.
   */
  getIdTokenClaims<T extends AIDIdTokenClaims = AIDIdTokenClaims>(): T | null {
    const session = this.getSession();
    if (!session?.tokens.idToken) return null;
    if (this.verifiedClaimsCache?.idToken === session.tokens.idToken) {
      return cloneClaims<T>(this.verifiedClaimsCache.claims);
    }
    return null;
  }

  /**
   * Return verified ID-token claims for the active session. Reuses the cached
   * verification result when the ID token has not changed; otherwise verifies
   * the token against the issuer's JWKS before returning claims.
   */
  async getVerifiedIdTokenClaims<T extends AIDIdTokenClaims = AIDIdTokenClaims>(): Promise<T | null> {
    const session = this.getSession();
    if (!session?.tokens.idToken) return null;
    if (this.verifiedClaimsCache?.idToken === session.tokens.idToken) {
      return cloneClaims<T>(this.verifiedClaimsCache.claims);
    }
    const discovery = await this.getDiscovery();
    if (!discovery.jwks_uri) {
      throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" required to verify the ID token');
    }
    const claims = await verifyIdToken({
      idToken: session.tokens.idToken,
      jwksUri: discovery.jwks_uri,
      issuer: discovery.issuer,
      audience: this.config.clientId,
      nonce: session.nonce,
      nonceRequired: false,
      clockToleranceSeconds: this.config.clockSkewSeconds,
      ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
      algorithms: resolveSigningAlgorithms(
        discovery.id_token_signing_alg_values_supported,
        this.config.allowedSigningAlgorithms,
      ),
      tokenHashes: { accessToken: session.tokens.accessToken },
    });
    const verified = claims as AIDIdTokenClaims;
    if (verified.sub !== session.user.sub) {
      throw new AIDTokenError('ID token subject does not match the current session');
    }
    this.verifiedClaimsCache = { idToken: session.tokens.idToken, claims: cloneClaims(verified) };
    return cloneClaims<T>(verified);
  }

  /**
   * Attempt to restore a usable session without prompting the user.
   *
   * - If the session is already valid, returns it with no network calls.
   * - If expired/near-expiry and a refresh token is present, refreshes once.
   * - Offline-aware: if the browser reports offline or a transient network error
   *   occurs, the stored session is preserved instead of being cleared.
   */
  async recoverSession(options: AIDRefreshOptions = {}): Promise<AIDSession | null> {
    const leewaySeconds = options.leewaySeconds ?? this.config.leewaySeconds;
    if (!Number.isFinite(leewaySeconds) || leewaySeconds < 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'leewaySeconds must be a non-negative finite number');
    }
    const session = this.getSession();
    if (!session) {
      this.state.set({ status: 'unauthenticated' });
      return null;
    }
    const needsRefresh = shouldRefreshToken(session.tokens, {
      leewaySeconds,
      unknownExpiryRefreshIntervalMs: this.config.unknownExpiryRefreshIntervalMs,
    });
    if (!needsRefresh) {
      this.state.update(session, { leewaySeconds: this.config.leewaySeconds });
      return session;
    }
    if (!session.tokens.refreshToken) {
      this.state.update(session, { leewaySeconds: this.config.leewaySeconds });
      return null;
    }
    if (isOfflineBrowser()) {
      const offlineError = new AIDNetworkError(
        'Cannot recover session while offline; preserving stored session until connectivity returns',
      );
      this.reportRefreshFailure(offlineError);
      this.events.emit('error', { operation: 'recovery', error: offlineError });
      return null;
    }
    try {
      return await this.refresh(options.signal ? { signal: options.signal } : undefined);
    } catch (err) {
      const error = err instanceof Error ? err : new Error('Session recovery failed');
      this.events.emit('error', { operation: 'recovery', error });
      if (this.getSession()) {
        this.reportRefreshFailure(error);
      }
      return null;
    }
  }

  /**
   * Create a `fetch` wrapper that automatically attaches Bearer tokens to
   * allowlisted origins and retries once after a single-flight refresh on 401.
   */
  createAuthorizedFetch(options: AuthorizedFetchOptions = {}): typeof fetch {
    const defaultOrigin = new URL(this.config.redirectUri).origin;
    return createAuthorizedFetch(this, {
      ...options,
      fetch: options.fetch ?? this.fetch,
      allowedOrigins: options.allowedOrigins ?? [defaultOrigin],
    });
  }

  /** Start synchronizing session updates across browser tabs. */
  startTabSync(): void {
    if (this.destroyed) return;
    this.tabSync.start();
  }

  /** Stop synchronizing session updates across browser tabs. */
  stopTabSync(): void {
    this.tabSync.stop();
  }

  /**
   * Release all timers, browser listeners, cross-tab channels, in-flight
   * requests, and subscribers. Safe to call multiple times.
   */
  destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.sessionEpoch += 1;
    this.lifecycleAbort.abort(new AIDAuthenticationError('AID client has been destroyed'));
    this.cancelDeviceAuthorization();
    this.cancelActivePopupSignIn?.(new AIDAuthenticationError(
      'Popup sign-in was cancelled because the AID client was destroyed',
      undefined,
      { details: { reason: 'client_destroyed' } },
    ));
    this.stopAutoRefresh();
    this.cancelExpiryTimers();
    this.tabSync.stop();
    this.detachVisibilityListener();
    this.state.clear();
    this.events.clear();
    this.profileFlight.clear();
    this.discoveryCache.clear();
    this.cachedSessionRaw = undefined;
    this.cachedSessionValue = undefined;
    this.verifiedClaimsCache = undefined;
  }

  isAuthenticated(): boolean {
    const session = this.getSession();
    if (!session) return false;
    const expiresAt = session.tokens.expiresAt;
    return typeof expiresAt === 'number' && Number.isFinite(expiresAt) &&
      expiresAt > 0 && Date.now() < expiresAt;
  }

  getUser(): AIDUser | null { return this.getSession()?.user ?? null; }

  /** Synchronous getter; does not perform a network request. */
  getAccessToken(): string | null { return this.getSession()?.tokens.accessToken ?? null; }

  /** Concurrent calls share the same refresh operation. */
  async refresh(options: AIDRequestOptions = {}): Promise<AIDSession> {
    if (this.destroyed) {
      throw new AIDAuthenticationError('AID client has been destroyed');
    }
    if (options.signal?.aborted) {
      throw new AIDNetworkError('Token refresh was aborted', options.signal.reason);
    }
    if (this.refreshPromise) {
      return raceWithAbort(this.refreshPromise, options.signal, 'Token refresh was aborted');
    }
    this.refreshPromise = this.performRefresh(options.signal);
    try { return await raceWithAbort(this.refreshPromise, options.signal, 'Token refresh was aborted'); }
    finally { this.refreshPromise = undefined; }
  }

  /** Alias of {@link AID#refresh} matching the cross-platform API name. */
  async refreshSession(options: AIDRequestOptions = {}): Promise<AIDSession> {
    return this.refresh(options);
  }

  /**
   * Return a usable access token and refresh it when expired or near expiry.
   *
   * When the provider never reported `expires_in`, the token is not assumed to
   * be valid, but a token obtained within `unknownExpiryRefreshIntervalMs` is
   * reused instead of re-requested, so an unreported lifetime cannot trigger a
   * refresh on every call (which also breaks refresh-token rotation).
   */
  async getValidAccessToken(
    leewaySeconds = this.config.leewaySeconds,
    options: AIDRequestOptions = {},
  ): Promise<string | null> {
    if (!Number.isFinite(leewaySeconds) || leewaySeconds < 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'leewaySeconds must be a non-negative finite number');
    }
    if (options.signal?.aborted) {
      throw new AIDNetworkError('Access token retrieval was aborted', options.signal.reason);
    }
    const session = this.getSession();
    if (!session) return null;
    const needsRefresh = shouldRefreshToken(session.tokens, {
      leewaySeconds,
      unknownExpiryRefreshIntervalMs: this.config.unknownExpiryRefreshIntervalMs,
    });
    if (!needsRefresh) return session.tokens.accessToken;
    if (!session.tokens.refreshToken) { this.clearSession(); return null; }
    try {
      return (await this.refresh(options)).tokens.accessToken;
    } catch (err) {
      this.reportRefreshFailure(err);
      throw err;
    }
  }

  /**
   * Fetch the account profile from the UserInfo endpoint.
   *
   * Concurrent profile requests for the same subject collapse into a single
   * HTTP request. Pass `useCachedSession: true` to skip the network call and
   * return the claims already held in the session. The returned user is
   * persisted in the session so `getUser()` reflects it.
   */
  async fetchUserProfile(options: AIDProfileOptions = {}): Promise<AIDUser> {
    if (this.destroyed) {
      throw new AIDAuthenticationError('AID client has been destroyed');
    }
    if (options.signal?.aborted) {
      throw new AIDNetworkError('Profile request was aborted', options.signal.reason);
    }
    const session = this.getSession();
    if (!session) throw new AIDAuthenticationError('No authenticated session exists');
    if (options.useCachedSession === true) return session.user;

    const signal = combineSignals(this.lifecycleAbort.signal, options.signal);
    const flightPromise = this.profileFlight.run(session.user.sub, async () => {
      try {
        const discovery = await this.getDiscovery(signal ? { signal } : {});
        if (!discovery.userinfo_endpoint) {
          throw new AIDProfileError('The identity provider does not advertise a userinfo_endpoint');
        }
        const accessToken = await this.getValidAccessToken(
          this.config.leewaySeconds,
          signal ? { signal } : {},
        );
        if (!accessToken) throw new AIDAuthenticationError('No usable access token for the profile request');

        const profile = await requestUserProfile({
          userinfoEndpoint: discovery.userinfo_endpoint,
          accessToken,
          expectedSubject: session.user.sub,
          timeoutMs: this.config.requestTimeoutMs,
          retry: { maxRetries: this.config.maxRetries },
          fetch: this.fetch,
          ...(signal ? { signal } : {}),
        });

        // Re-read the session: a concurrent refresh may have replaced it while the
        // profile request was in flight, and that newer session must win.
        if (this.destroyed) {
          throw new AIDAuthenticationError('AID client was destroyed while the profile request was in flight');
        }
        const latest = this.getSession() ?? session;
        if (latest.user.sub !== profile.user.sub) {
          throw new AIDProfileError('Profile subject changed while the request was in flight');
        }
        this.saveSession({ ...latest, user: profile.user });
        this.logger.debug('profile.updated', 'Session user refreshed from UserInfo', {
          subject: profile.user.sub,
        });
        return profile.user;
      } catch (err) {
        this.events.emit('error', {
          operation: 'profile',
          error: err instanceof Error ? err : new Error('Profile request failed'),
        });
        throw err;
      }
    });
    return raceWithAbort(flightPromise, options.signal, 'Profile request was aborted');
  }

  /**
   * Sign out, revoking the refresh token first (best effort).
   *
   * `revoke` defaults to `true`: the refresh token (and the device grant, when
   * one is in flight) is revoked at the revocation endpoint before storage is
   * cleared. Returns whether revocation succeeded. Local sign-out always
   * completes even when revocation fails.
   */
  async signOut(options: { redirectTo?: string; revoke?: boolean } = {}): Promise<boolean> {
    const session = this.getSession();
    const revoke = options.revoke !== false;
    // clearSession() also advances the epoch, so a refresh already in flight
    // cannot re-persist the session after logout.
    this.clearSession();
    this.cancelDeviceAuthorization();
    this.cancelActivePopupSignIn?.(new AIDAuthenticationError(
      'Popup sign-in was cancelled by sign-out',
      undefined,
      { details: { reason: 'sign_out' } },
    ));
    this.config.storage.remove(this.transactionKey);
    const safeRedirect = options.redirectTo
      ? validatePostLogoutRedirect(
        options.redirectTo,
        this.config.redirectUri,
        this.config.additionalRedirectOrigins,
      )
      : undefined;
    let endSession: string | undefined;
    let revoked = false;

    try {
      const discovery = await this.getDiscovery();
      if (revoke && discovery.revocation_endpoint && session?.tokens.refreshToken) {
        try {
          await revokeToken({
            revocationEndpoint: discovery.revocation_endpoint,
            clientId: this.config.clientId, token: session.tokens.refreshToken,
            tokenTypeHint: 'refresh_token', timeoutMs: this.config.requestTimeoutMs,
            fetch: this.fetch,
            ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
          });
          revoked = true;
        } catch {
          // Local logout must not depend on remote revocation.
          this.logger.warn('logout.revoke_failed', 'Token revocation failed; local session already cleared');
        }
      }
      endSession = discovery.end_session_endpoint;
    } catch { endSession = undefined; }

    this.logger.info('logout.completed', 'Local session cleared', {
      providerLogout: Boolean(endSession),
      revoked,
    });

    if (endSession) {
      // Use URL API so an end_session_endpoint that already has a query string
      // keeps its parameters instead of getting a second '?' that swallows them.
      const url = new URL(endSession);
      if (session?.tokens.idToken) url.searchParams.set('id_token_hint', session.tokens.idToken);
      if (safeRedirect) url.searchParams.set('post_logout_redirect_uri', safeRedirect);
      redirectTo(url.toString());
      return revoked;
    }
    if (safeRedirect) redirectTo(safeRedirect);
    return revoked;
  }

  /** Alias of {@link AID#signOut} matching the cross-platform API name. */
  async logout(options: { redirectTo?: string; revoke?: boolean } = {}): Promise<boolean> {
    return this.signOut(options);
  }

  /**
   * Start refreshing the access token shortly before it expires.
   *
   * Automatic refresh is opt-in (`autoRefresh: true` or this method) because a
   * timer in a server or test process is a side effect the host did not ask for.
   */
  startAutoRefresh(): void {
    this.autoRefreshActive = true;
    this.scheduleAutoRefresh();
  }

  /** Stop the automatic refresh timer. The session itself is untouched. */
  stopAutoRefresh(): void {
    this.autoRefreshActive = false;
    this.cancelAutoRefresh();
  }

  /**
   * Check configuration offline, then against the live issuer.
   *
   * Never throws: every problem is reported as a named check so the caller can
   * render it or log it.
   */
  async validateConfiguration(options: AIDRequestOptions = {}): Promise<AIDConfigReport> {
    const base = validateAIDConfig(this.rawConfig);
    const checks: AIDConfigCheck[] = [...base.checks];
    try {
      const discovery = await this.getDiscovery({
        forceRefresh: true,
        ...(options.signal ? { signal: options.signal } : {}),
      });
      checks.push({ name: 'discovery', status: 'pass', message: `Discovery succeeded for ${discovery.issuer}.` });
      const methods = Array.isArray(discovery.code_challenge_methods_supported)
        ? discovery.code_challenge_methods_supported
        : undefined;
      const pkceOk = methods === undefined || methods.includes('S256');
      checks.push({
        name: 'pkce-s256',
        status: pkceOk ? 'pass' : 'fail',
        message: pkceOk
          ? 'The provider supports the required S256 PKCE method (or does not restrict it).'
          : 'The provider does not advertise S256 PKCE, which this SDK requires.',
      });
      checks.push({
        name: 'jwks',
        status: discovery.jwks_uri ? 'pass' : 'fail',
        message: discovery.jwks_uri
          ? 'A JWKS endpoint is advertised, so ID tokens can be verified.'
          : 'No jwks_uri is advertised; ID tokens cannot be verified.',
      });
      try {
        resolveSigningAlgorithms(discovery.id_token_signing_alg_values_supported, this.config.allowedSigningAlgorithms);
        checks.push({ name: 'signing-algorithm', status: 'pass', message: 'The provider advertises an accepted asymmetric signing algorithm.' });
      } catch (err) {
        checks.push({ name: 'signing-algorithm', status: 'fail', message: (err as Error).message });
      }
      const grants = Array.isArray(discovery.grant_types_supported) ? discovery.grant_types_supported : undefined;
      const refreshOk = grants === undefined || grants.includes('refresh_token');
      checks.push({
        name: 'refresh-grant',
        status: refreshOk ? 'pass' : 'warn',
        message: refreshOk
          ? 'The provider advertises the refresh_token grant.'
          : 'The provider does not advertise the refresh_token grant; sessions will end at access-token expiry.',
      });
      checks.push({
        name: 'userinfo',
        status: discovery.userinfo_endpoint ? 'pass' : 'warn',
        message: discovery.userinfo_endpoint
          ? 'A UserInfo endpoint is advertised for profile retrieval.'
          : 'No UserInfo endpoint is advertised; fetchUserProfile() will fail.',
      });
      checks.push({
        name: 'provider-logout',
        status: discovery.end_session_endpoint ? 'pass' : 'warn',
        message: discovery.end_session_endpoint
          ? 'Provider logout is advertised; signOut() will also end the provider session.'
          : 'No end_session_endpoint is advertised; signOut() clears local state only.',
      });
    } catch (err) {
      checks.push({
        name: 'discovery',
        status: 'fail',
        message: `Discovery failed: ${(err as Error).message}`,
      });
    }
    return summarizeAIDChecks(checks);
  }

  private async performRefresh(callerSignal?: AbortSignal): Promise<AIDSession> {
    const initialSession = this.getSession();
    if (!initialSession) throw new AIDAuthenticationError('No authenticated session exists');
    const epoch = this.sessionEpoch;
    const signal = combineSignals(this.lifecycleAbort.signal, callerSignal);

    return withCrossTabRefreshLock(this.refreshLockName, async () => {
      if (this.destroyed || this.sessionEpoch !== epoch) {
        throw new AIDAuthenticationError('Session ended while the token refresh was waiting');
      }
      if (signal?.aborted) {
        throw new AIDNetworkError('Token refresh was aborted', signal.reason);
      }

      // Re-read storage inside the lock: another tab may already have rotated
      // the refresh token while we were waiting. Adopting the fresher session
      // prevents double-redeeming a single-use rotating refresh token.
      const latest = this.getSession();
      if (!latest) {
        throw new AIDAuthenticationError('No authenticated session exists');
      }
      if (
        latest.user.sub === initialSession.user.sub &&
        (
          (latest.tokens.refreshToken && latest.tokens.refreshToken !== initialSession.tokens.refreshToken) ||
          (latest.tokens.accessToken !== initialSession.tokens.accessToken &&
            !shouldRefreshToken(latest.tokens, {
              leewaySeconds: this.config.leewaySeconds,
              unknownExpiryRefreshIntervalMs: this.config.unknownExpiryRefreshIntervalMs,
            }))
        )
      ) {
        this.state.update(latest, { leewaySeconds: this.config.leewaySeconds });
        this.scheduleAutoRefresh();
        this.scheduleExpiryTimers();
        return latest;
      }

      const session = latest;
      const previousRefreshToken = session.tokens.refreshToken;
      if (!previousRefreshToken) {
        this.clearSession('local');
        throw new AIDAuthenticationError('The current session does not contain a refresh token');
      }
      const discovery = await this.getDiscovery(signal ? { signal } : {});
      if (this.destroyed || this.sessionEpoch !== epoch) {
        throw new AIDAuthenticationError('Session ended while the token refresh was in progress');
      }
      if (signal?.aborted) {
        throw new AIDNetworkError('Token refresh was aborted', signal.reason);
      }
      // grant_types_supported is optional in OIDC Discovery / RFC 8414. Only reject
      // when the provider advertises the field and omits refresh_token.
      if (discovery.grant_types_supported && !discovery.grant_types_supported.includes('refresh_token')) {
        throw new AIDAuthenticationError('The identity provider does not advertise refresh_token support');
      }

      this.state.set({ status: 'refreshing', session });

      let tokens: AIDTokens;
      try {
        tokens = await refreshTokens({
          tokenEndpoint: discovery.token_endpoint,
          clientId: this.config.clientId,
          refreshToken: previousRefreshToken,
          scope: session.tokens.scope,
          timeoutMs: this.config.requestTimeoutMs,
          fetch: this.fetch,
          ...(signal ? { signal } : {}),
          ...(this.config.dpop ? { dpop: this.dpopRequestHooks() } : {}),
        });
      } catch (err) {
        // Cross-tab rotation race recovery: if another tab rotated the refresh
        // token in parallel (e.g. when Web Locks is unavailable) and persisted
        // a valid newer session, adopt it rather than wiping the user out.
        if (isInvalidRefreshTokenError(err) && !this.destroyed && this.sessionEpoch === epoch) {
          const concurrent = this.getSession();
          if (
            concurrent &&
            concurrent.user.sub === session.user.sub &&
            (concurrent.tokens.refreshToken !== previousRefreshToken ||
              concurrent.tokens.accessToken !== session.tokens.accessToken)
          ) {
            this.state.update(concurrent, { leewaySeconds: this.config.leewaySeconds });
            this.scheduleAutoRefresh();
            this.scheduleExpiryTimers();
            this.logger.info(
              'token.refresh_adopted_concurrent',
              'Adopted fresher session rotated by another tab after invalid_grant',
            );
            return concurrent;
          }
        }
        const error = err instanceof Error ? err : new Error('Token refresh failed');
        this.events.emit('error', { operation: 'refresh', error });
        if (isInvalidRefreshTokenError(err)) {
          this.clearSession('invalid-grant');
        } else {
          this.reportRefreshFailure(error);
        }
        throw err;
      }

      let user = session.user;
      let authTime = session.authTime;
      try {
        if (tokens.idToken) {
          if (!discovery.jwks_uri) {
            throw new AIDDiscoveryError('Discovery document is missing "jwks_uri" required to verify the refreshed ID token');
          }
          const claims = await verifyIdToken({
            idToken: tokens.idToken,
            jwksUri: discovery.jwks_uri,
            issuer: discovery.issuer,
            audience: this.config.clientId,
            nonce: session.nonce,
            nonceRequired: false,
            clockToleranceSeconds: this.config.clockSkewSeconds,
            ...(this.jwksFetch ? { fetch: this.jwksFetch } : {}),
            algorithms: resolveSigningAlgorithms(
              discovery.id_token_signing_alg_values_supported,
              this.config.allowedSigningAlgorithms,
            ),
            tokenHashes: { accessToken: tokens.accessToken, requireTokenHashes: true },
          });
          if (typeof claims.sub !== 'string' || claims.sub !== session.user.sub) {
            throw new AIDTokenError('Refreshed ID token subject does not match the current session');
          }
          const verifiedClaims = claims as AIDIdTokenClaims;
          this.verifiedClaimsCache = { idToken: tokens.idToken, claims: cloneClaims(verifiedClaims) };
          if (typeof verifiedClaims.auth_time === 'number' && Number.isFinite(verifiedClaims.auth_time)) {
            authTime = verifiedClaims.auth_time;
          }
          user = userFromClaims(verifiedClaims);
        } else if (session.tokens.idToken) {
          tokens.idToken = session.tokens.idToken;
        }
      } catch (err) {
        const error = err instanceof Error ? err : new Error('Refreshed ID token verification failed');
        this.events.emit('error', { operation: 'refresh', error });
        this.reportRefreshFailure(error);
        throw err;
      }
      // Logout (or a callback that replaced the session, or destroy()) wins over
      // this refresh: never resurrect a session that was ended while in flight.
      if (this.destroyed || this.sessionEpoch !== epoch) {
        throw new AIDAuthenticationError('Session ended while the token refresh was in progress');
      }
      const refreshedSession: AIDSession = {
        user,
        tokens,
        nonce: session.nonce,
        ...(authTime !== undefined ? { authTime } : {}),
        issuer: this.config.issuer,
        clientId: this.config.clientId,
        sid: session.sid,
      };
      const persisted = this.saveSession(refreshedSession);
      const rotated = Boolean(
        persisted.tokens.refreshToken && persisted.tokens.refreshToken !== previousRefreshToken,
      );
      this.events.emit('refresh', { session: cloneSession(persisted), rotated });
      this.logger.debug('token.refreshed', 'Access token refreshed', {
        expiresAt: persisted.tokens.expiresAt,
        rotated,
      });
      return persisted;
    });
  }

  /** Emit a refresh failure without changing what is stored. */
  private reportRefreshFailure(err: unknown): void {
    if (this.destroyed) return;
    const session = this.getSession();
    this.state.set({
      status: 'refresh-failed',
      error: err instanceof Error ? err : new Error('Token refresh failed'),
      ...(session ? { session } : {}),
    });
    // A failed automatic refresh stops the timer rather than retrying in a loop
    // against a provider that is rejecting us. The next explicit call restarts it.
    this.cancelAutoRefresh();
  }

  private saveSession(session: AIDSession, options: { force?: boolean } = {}): AIDSession {
    const stamped: AIDSession = {
      ...session,
      issuer: this.config.issuer,
      clientId: this.config.clientId,
    };
    if (this.destroyed) return cloneSession(stamped);

    // Prevent a stale tab from overwriting a strictly newer session persisted by
    // another tab for the same subject unless this is an explicit new sign-in.
    if (!options.force) {
      const existing = this.getSession();
      if (existing && existing.user.sub === stamped.user.sub && isStaleComparedTo(stamped, existing)) {
        const adopted: AIDSession = {
          ...existing,
          user: { ...existing.user, ...stamped.user },
        };
        if (adopted.tokens.accessToken === existing.tokens.accessToken &&
            JSON.stringify(adopted.user) === JSON.stringify(existing.user)) {
          this.state.update(existing, { leewaySeconds: this.config.leewaySeconds });
          this.scheduleAutoRefresh();
          this.scheduleExpiryTimers();
          return existing;
        }
        return this.saveSession(adopted, { force: true });
      }
    }

    const serialized = JSON.stringify(stamped);
    let currentRaw: string | null = null;
    try {
      currentRaw = this.config.storage.get(this.sessionKey);
    } catch {
      currentRaw = null;
    }
    if (serialized !== this.cachedSessionRaw || currentRaw !== serialized) {
      try { this.config.storage.set(this.sessionKey, serialized); }
      catch (err) { throw new AIDError('STORAGE_ERROR', 'Failed to persist session', err); }
    }
    this.cachedSessionRaw = serialized;
    this.cachedSessionValue = cloneSession(stamped);
    this.state.update(stamped, { leewaySeconds: this.config.leewaySeconds });
    this.scheduleAutoRefresh();
    this.scheduleExpiryTimers();
    this.tabSync.broadcast('updated');
    return cloneSession(stamped);
  }

  private rememberLogoutToken(token: string): void {
    this.seenLogoutTokens.add(token);
    // Bound replay state for long-lived browser clients; never log this set.
    if (this.seenLogoutTokens.size > 1024) {
      const oldest = this.seenLogoutTokens.values().next();
      if (!oldest.done) this.seenLogoutTokens.delete(oldest.value);
    }
  }

  private clearSession(reason: 'local' | 'tab-sync' | 'invalid-grant' | 'provider-logout' = 'local'): void {
    const hadSession = this.cachedSessionValue !== undefined || this.state.current.status !== 'unauthenticated';
    this.sessionEpoch += 1;
    this.cachedSessionRaw = undefined;
    this.cachedSessionValue = undefined;
    this.verifiedClaimsCache = undefined;
    if (reason !== 'tab-sync') {
      this.config.storage.remove(this.sessionKey);
      this.tabSync.broadcast('cleared');
    }
    this.cancelAutoRefresh();
    this.cancelExpiryTimers();
    this.state.set({ status: 'unauthenticated' });
    if (hadSession || reason === 'local') {
      this.events.emit('logout', { reason });
    }
  }

  private handleRemoteTabSync(action: TabSyncAction): void {
    if (this.destroyed) return;
    if (action === 'cleared') {
      this.clearSession('tab-sync');
      this.events.emit('tab-sync', { action: 'cleared', session: null });
      this.logger.debug('tabsync.cleared', 'Session cleared from another tab');
      return;
    }
    const previousStatus = this.state.current.status;
    this.cachedSessionRaw = undefined;
    this.cachedSessionValue = undefined;
    const session = this.getSession();
    if (!session) {
      this.clearSession('tab-sync');
      this.events.emit('tab-sync', { action: 'cleared', session: null });
      return;
    }
    if (this.verifiedClaimsCache && this.verifiedClaimsCache.idToken !== session.tokens.idToken) {
      this.verifiedClaimsCache = undefined;
    }
    this.state.update(session, { leewaySeconds: this.config.leewaySeconds });
    this.scheduleAutoRefresh();
    this.scheduleExpiryTimers();
    if (previousStatus === 'unauthenticated') {
      this.events.emit('login', { session: cloneSession(session), method: 'tab-sync' });
    }
    this.events.emit('tab-sync', { action: 'updated', session: cloneSession(session) });
    this.logger.debug('tabsync.updated', 'Session synchronized from another tab', {
      subject: session.user.sub,
    });
  }

  private scheduleAutoRefresh(): void {
    if (this.destroyed) return;
    // Proactive refresh: when a foreground observer is attached, refresh at
    // `expiresAt - refreshAheadSeconds` through the same single-flight lock, so
    // calls never block on a refresh. This extends the existing timer rather
    // than adding a second one; `autoRefresh` alone keeps the leeway schedule.
    const proactive = this.state.listenerCount > 0 && this.config.refreshAheadSeconds > 0;
    if (!this.autoRefreshActive && !proactive) return;
    this.cancelAutoRefresh();
    const session = this.getSession();
    if (!session || !session.tokens.refreshToken) return;
    const expiresAt = session.tokens.expiresAt;
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= 0) return;

    const aheadSeconds = proactive
      ? Math.max(this.config.refreshAheadSeconds, this.config.leewaySeconds)
      : this.config.leewaySeconds;
    const rawDelay = expiresAt - aheadSeconds * 1000 - Date.now();
    const clamped = Math.max(rawDelay, MIN_AUTO_REFRESH_DELAY_MS);
    const delay = cappedTimerDelay(clamped);
    const needsReschedule = clamped > MAX_TIMER_DELAY_MS;
    const timer = setTimeout(() => {
      this.refreshTimer = undefined;
      if (needsReschedule) {
        this.scheduleAutoRefresh();
        return;
      }
      void this.runScheduledRefresh();
    }, delay);
    // A pending refresh must not keep a Node process alive on its own.
    (timer as { unref?: () => void }).unref?.();
    this.refreshTimer = timer;
  }

  private async runScheduledRefresh(): Promise<void> {
    const proactive = this.state.listenerCount > 0 && this.config.refreshAheadSeconds > 0;
    if ((!this.autoRefreshActive && !proactive) || this.destroyed) return;
    const session = this.getSession();
    if (!session?.tokens.refreshToken) return;
    try {
      await this.refresh();
    } catch (err) {
      this.reportRefreshFailure(err);
    }
  }

  private cancelAutoRefresh(): void {
    if (this.refreshTimer !== undefined) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = undefined;
    }
  }

  private needsExpiryTimers(): boolean {
    return (
      this.state.listenerCount > 0 ||
      this.events.hasListeners('expiring') ||
      this.events.hasListeners('expired')
    );
  }

  private reconcileExpiryTimerNeed(): void {
    if (!this.needsExpiryTimers()) {
      this.cancelExpiryTimers();
    }
  }

  private scheduleExpiryTimers(): void {
    if (this.destroyed || !this.needsExpiryTimers() || isDocumentHidden()) {
      this.cancelExpiryTimers();
      return;
    }
    this.cancelExpiryTimers();
    const session = this.getSession();
    if (!session) return;
    const expiresAt = session.tokens.expiresAt;
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || expiresAt <= 0) return;

    const now = Date.now();
    const remainingMs = expiresAt - now;
    if (remainingMs <= 0) {
      this.state.update(session, { leewaySeconds: this.config.leewaySeconds, now });
      return;
    }

    const warningMs = this.config.expiryWarningSeconds * 1000;
    const expiringDelay = remainingMs - warningMs;
    if (this.events.hasListeners('expiring') && warningMs > 0) {
      if (expiringDelay > 0) {
        const delay = cappedTimerDelay(expiringDelay);
        const needsReschedule = expiringDelay > MAX_TIMER_DELAY_MS;
        const timer = setTimeout(() => {
          this.expiringTimer = undefined;
          if (needsReschedule) {
            this.scheduleExpiryTimers();
            return;
          }
          const latest = this.getSession();
          if (!latest || latest.tokens.expiresAt !== expiresAt) return;
          const left = Math.max(0, expiresAt - Date.now());
          this.events.emit('expiring', { session: latest, expiresAt, remainingMs: left });
        }, delay);
        (timer as { unref?: () => void }).unref?.();
        this.expiringTimer = timer;
      }
    }

    const expiredDelay = cappedTimerDelay(remainingMs);
    const expiredNeedsReschedule = remainingMs > MAX_TIMER_DELAY_MS;
    const expiredTimer = setTimeout(() => {
      this.expiredTimer = undefined;
      if (expiredNeedsReschedule) {
        this.scheduleExpiryTimers();
        return;
      }
      const latest = this.getSession();
      if (!latest || latest.tokens.expiresAt !== expiresAt) return;
      this.state.update(latest, { leewaySeconds: this.config.leewaySeconds });
      this.events.emit('expired', { session: latest, expiresAt });
    }, expiredDelay);
    (expiredTimer as { unref?: () => void }).unref?.();
    this.expiredTimer = expiredTimer;
  }

  private cancelExpiryTimers(): void {
    if (this.expiringTimer !== undefined) {
      clearTimeout(this.expiringTimer);
      this.expiringTimer = undefined;
    }
    if (this.expiredTimer !== undefined) {
      clearTimeout(this.expiredTimer);
      this.expiredTimer = undefined;
    }
  }

  private reconcileOnWake(triggerRefreshIfNeeded: boolean): void {
    if (this.destroyed) return;
    if (isDocumentHidden()) {
      this.cancelExpiryTimers();
      return;
    }
    const prev = this.state.current;
    const next = this.getAuthState();
    const activeSession = next.status === 'authenticated' || next.status === 'expired' ? next.session : undefined;
    const expiresAt = activeSession?.tokens.expiresAt;
    const now = Date.now();
    if (next.status === 'expired' && prev.status !== 'expired' && typeof expiresAt === 'number' && expiresAt <= now) {
      this.events.emit('expired', { session: next.session, expiresAt });
    } else if (activeSession && typeof expiresAt === 'number') {
      const warningMs = this.config.expiryWarningSeconds * 1000;
      const remainingMs = expiresAt - now;
      if (remainingMs <= 0 && prev.status !== 'expired') {
        this.events.emit('expired', { session: activeSession, expiresAt });
      } else if (warningMs > 0 && remainingMs > 0 && remainingMs <= warningMs && this.events.hasListeners('expiring')) {
        this.events.emit('expiring', { session: activeSession, expiresAt, remainingMs });
      }
    }
    this.scheduleAutoRefresh();
    this.scheduleExpiryTimers();
    if (triggerRefreshIfNeeded && !isOfflineBrowser()) {
      const session = this.getSession();
      if (
        session?.tokens.refreshToken &&
        shouldRefreshToken(session.tokens, {
          leewaySeconds: this.config.leewaySeconds,
          unknownExpiryRefreshIntervalMs: this.config.unknownExpiryRefreshIntervalMs,
        })
      ) {
        void this.runScheduledRefresh();
      }
    }
  }

  private attachVisibilityListener(): void {
    if (typeof globalThis.document !== 'undefined' && typeof globalThis.document.addEventListener === 'function') {
      this.visibilityListener = () => {
        this.reconcileOnWake(this.autoRefreshActive);
      };
      try {
        globalThis.document.addEventListener('visibilitychange', this.visibilityListener);
      } catch {
        this.visibilityListener = undefined;
      }
    }

    if (typeof globalThis.window !== 'undefined' && typeof globalThis.window.addEventListener === 'function') {
      this.focusListener = () => {
        this.reconcileOnWake(false);
      };
      this.onlineListener = () => {
        if (this.destroyed) return;
        const wasRefreshFailed = this.state.current.status === 'refresh-failed';
        this.reconcileOnWake(this.autoRefreshActive || wasRefreshFailed);
      };
      try {
        globalThis.window.addEventListener('focus', this.focusListener);
        globalThis.window.addEventListener('online', this.onlineListener);
      } catch {
        this.focusListener = undefined;
        this.onlineListener = undefined;
      }
    }
  }

  private detachVisibilityListener(): void {
    if (
      this.visibilityListener &&
      typeof globalThis.document !== 'undefined' &&
      typeof globalThis.document.removeEventListener === 'function'
    ) {
      try {
        globalThis.document.removeEventListener('visibilitychange', this.visibilityListener);
      } catch {
        // Best-effort cleanup.
      }
    }
    this.visibilityListener = undefined;

    if (typeof globalThis.window !== 'undefined' && typeof globalThis.window.removeEventListener === 'function') {
      if (this.focusListener) {
        try { globalThis.window.removeEventListener('focus', this.focusListener); } catch { /* ignore */ }
      }
      if (this.onlineListener) {
        try { globalThis.window.removeEventListener('online', this.onlineListener); } catch { /* ignore */ }
      }
    }
    this.focusListener = undefined;
    this.onlineListener = undefined;
  }

  private acquireAuthorizationFlowLock(id: string): void {
    if (this.readActiveAuthorizationFlowLock()) {
      throw new AIDAuthenticationError('An authorization flow is already active for this storage');
    }
    try {
      this.config.storage.set(this.authorizationFlowLockKey, JSON.stringify({ id, createdAt: Date.now() }));
    } catch (err) {
      throw new AIDError('STORAGE_ERROR', 'Failed to claim the authorization-flow lock', err);
    }
  }

  private readActiveAuthorizationFlowLock(): AuthorizationFlowLock | null {
    let raw: string | null;
    try {
      raw = this.config.storage.get(this.authorizationFlowLockKey);
    } catch (err) {
      throw new AIDError('STORAGE_ERROR', 'Failed to read the authorization-flow lock', err);
    }
    if (!raw) return null;

    let lock: unknown;
    try { lock = JSON.parse(raw) as unknown; } catch { lock = null; }
    if (lock && typeof lock === 'object' && !Array.isArray(lock)) {
      const value = lock as Record<string, unknown>;
      const age = typeof value.createdAt === 'number' ? Date.now() - value.createdAt : Number.NaN;
      if (typeof value.id === 'string' && value.id.length > 0 && Number.isFinite(age) &&
          age >= 0 && age <= this.config.transactionTtlMs) {
        return { id: value.id, createdAt: value.createdAt as number };
      }
    }

    try { this.config.storage.remove(this.authorizationFlowLockKey); }
    catch (err) { throw new AIDError('STORAGE_ERROR', 'Failed to clear a stale authorization-flow lock', err); }
    return null;
  }

  private releaseAuthorizationFlowLock(id: string): void {
    try {
      const raw = this.config.storage.get(this.authorizationFlowLockKey);
      if (!raw) return;
      const lock: unknown = JSON.parse(raw);
      if (lock && typeof lock === 'object' && !Array.isArray(lock) &&
          (lock as Record<string, unknown>).id === id) {
        this.config.storage.remove(this.authorizationFlowLockKey);
      }
    } catch {
      // Lock cleanup is best-effort and must not mask the sign-in outcome.
    }
  }

  private waitForPopupCallback(popup: Window, state: string, sessionEpoch: number): PopupWaitHandle {
    const browserWindow = getBrowserWindow();
    let resolvePromise!: (result: AIDCallbackResult) => void;
    let rejectPromise!: (error: unknown) => void;
    const promise = new Promise<AIDCallbackResult>((resolve, reject) => {
      resolvePromise = resolve;
      rejectPromise = reject;
    });

    let callbackOrigin: string | undefined;
    let callbackStarted = false;
    let callbackCancelled = false;
    let callbackProcessingSettled = false;
    let settled = false;
    let timeout: ReturnType<typeof setTimeout> | undefined;
    let closePoll: ReturnType<typeof setInterval> | undefined;

    const cleanup = (): void => {
      if (timeout !== undefined) clearTimeout(timeout);
      if (closePoll !== undefined) clearInterval(closePoll);
      try { browserWindow.removeEventListener('message', onMessage); } catch { /* best-effort listener cleanup */ }
    };
    const sendCompletion = (ok: boolean, completionState = state): void => {
      if (!callbackOrigin) return;
      try {
        popup.postMessage({
          protocol: POPUP_MESSAGE_PROTOCOL,
          type: 'complete',
          state: completionState,
          ok,
        }, callbackOrigin);
      } catch {
        // A popup that has navigated or closed cannot receive its completion.
      }
    };
    const finish = (
      error?: unknown,
      result?: AIDCallbackResult,
      completionState = state,
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      if (error !== undefined) {
        if (callbackStarted && !callbackProcessingSettled) {
          callbackCancelled = true;
        }
        sendCompletion(false, completionState);
        try { this.clearTransactionForState(state); } catch { /* preserve the original error */ }
        // Close from the opener even if the callback page has navigated away and
        // can no longer receive the completion message.
        closePopup(popup);
        rejectPromise(error);
        return;
      }
      sendCompletion(true);
      resolvePromise(result as AIDCallbackResult);
    };
    const onMessage = (event: MessageEvent): void => {
      if (event.source !== popup) return;
      const message = readPopupMessage(event.data);
      if (!message) return;

      if (message.type === 'hello') {
        if (!this.isAllowedPopupCallbackOrigin(event.origin) ||
            (callbackOrigin !== undefined && callbackOrigin !== event.origin)) return;
        callbackOrigin = event.origin;
        if (!timingSafeEqual(message.state, state)) {
          finish(
            new AIDCallbackError('Popup callback state does not match the active transaction'),
            undefined,
            message.state,
          );
          return;
        }
        if (this.sessionEpoch !== sessionEpoch) {
          finish(new AIDAuthenticationError('Sign-out occurred while popup sign-in was in progress'));
          return;
        }
        const transaction = this.loadTransaction();
        if (!transaction || !timingSafeEqual(transaction.state, state)) {
          finish(new AIDCallbackError('No matching popup authorization transaction was found'));
          return;
        }
        try {
          // This challenge is sent only to the callback page's exact origin.
          popup.postMessage({
            protocol: POPUP_MESSAGE_PROTOCOL,
            type: 'challenge',
            state,
          }, callbackOrigin);
        } catch (err) {
          finish(new AIDAuthenticationError('Could not challenge the sign-in popup', err));
        }
        return;
      }

      if (!timingSafeEqual(message.state, state)) return;
      if (this.sessionEpoch !== sessionEpoch) {
        finish(new AIDAuthenticationError('Sign-out occurred while popup sign-in was in progress'));
        return;
      }
      if (message.type !== 'callback' || callbackStarted ||
          !callbackOrigin || event.origin !== callbackOrigin ||
          typeof message.url !== 'string') return;
      if (message.url.length > MAX_POPUP_CALLBACK_URL_LENGTH) {
        finish(new AIDCallbackError('Popup callback URL exceeds the accepted size limit'));
        return;
      }

      let callbackUrl: URL;
      try {
        callbackUrl = assertCallbackUrl(message.url, this.config.redirectUri, {
          additionalOrigins: this.config.additionalRedirectOrigins,
        });
        const params = parseCallback(callbackUrl.toString());
        if (!params.state || !timingSafeEqual(params.state, state)) {
          throw new AIDCallbackError('Popup callback state does not match the active transaction');
        }
        if (callbackUrl.origin !== event.origin) {
          throw new AIDCallbackError('Popup callback origin does not match the sending window');
        }
      } catch (err) {
        finish(err);
        return;
      }

      callbackStarted = true;
      void this.processCallback(callbackUrl.toString(), () => callbackCancelled, 'popup').then(
        (result) => {
          callbackProcessingSettled = true;
          finish(undefined, result);
        },
        (err: unknown) => {
          callbackProcessingSettled = true;
          finish(err);
        },
      );
    };

    browserWindow.addEventListener('message', onMessage);
    timeout = setTimeout(
      () => finish(new AIDAuthenticationError('Sign-in popup timed out')),
      cappedTimerDelay(this.config.transactionTtlMs),
    );
    closePoll = setInterval(() => {
      try {
        if (popup.closed) {
          finish(new AIDAuthenticationError(
            'Sign-in popup was closed before authentication completed',
            undefined,
            { details: { reason: 'popup_closed' } },
          ));
        }
      } catch {
        // Window.closed is cross-origin readable, but a broken proxy should not
        // cause a failed check; the transaction timeout remains the fallback.
      }
    }, POPUP_CLOSE_POLL_MS);

    return {
      promise,
      cancel: (error) => finish(error),
    };
  }

  private isAllowedPopupCallbackOrigin(origin: string): boolean {
    try {
      const parsed = new URL(origin);
      const registeredOrigin = new URL(this.config.redirectUri).origin;
      return parsed.origin === origin && isSecureUrl(parsed) &&
        (origin === registeredOrigin || this.config.additionalRedirectOrigins.includes(origin));
    } catch {
      return false;
    }
  }

  private loadTransaction(): AuthTransaction | null {
    let raw: string | null;
    try {
      raw = this.config.storage.get(this.transactionKey);
    } catch (err) {
      // A storage that throws (sandboxed iframe, disabled cookies, quota) must
      // read as "no transaction", the same as a corrupt one — never a crash.
      this.logger.warn('transaction.storage_unavailable', 'Failed to read the authorization transaction from storage', { error: err });
      return null;
    }
    if (!raw) return null;
    try {
      const value: unknown = JSON.parse(raw);
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        this.clearTransaction(); return null;
      }
      const transaction = value as Record<string, unknown>;
      if (typeof transaction.state !== 'string' || !transaction.state ||
          typeof transaction.nonce !== 'string' || !transaction.nonce ||
          typeof transaction.codeVerifier !== 'string' || !transaction.codeVerifier ||
          typeof transaction.redirectUri !== 'string' || !transaction.redirectUri ||
          typeof transaction.createdAt !== 'number' || !Number.isFinite(transaction.createdAt) ||
            (transaction.maxAgeSeconds !== undefined &&
            (typeof transaction.maxAgeSeconds !== 'number' || !Number.isSafeInteger(transaction.maxAgeSeconds) || transaction.maxAgeSeconds < 0)) ||
            (transaction.silent !== undefined && typeof transaction.silent !== 'boolean')) {
        this.clearTransaction(); return null;
      }
      // Re-validate a persisted return target: a poisoned transaction must not
      // become an open redirect handed back to the host application.
      if (transaction.returnTo !== undefined) {
        try {
          normalizeReturnTo(
            transaction.returnTo,
            transaction.redirectUri,
            this.config.additionalRedirectOrigins,
          );
        } catch {
          this.clearTransaction(); return null;
        }
      }
      return transaction as unknown as AuthTransaction;
    } catch { this.clearTransaction(); return null; }
  }

  private clearTransactionForState(state: string): void {
    const transaction = this.loadTransaction();
    if (transaction && timingSafeEqual(transaction.state, state)) this.clearTransaction();
  }

  private clearTransaction(): void {
    // Best-effort: clearing runs from error paths too, and a throwing storage
    // must not mask the failure that led here.
    try { this.config.storage.remove(this.transactionKey); }
    catch { /* the transaction is unusable either way */ }
  }
}

interface ExchangeOpts {
  tokenEndpoint: string; clientId: string; code: string;
  redirectUri: string; codeVerifier: string; timeoutMs: number;
  dpop?: DpopRequestHooks;
  fetch?: typeof fetch;
}

async function exchangeCodeForTokens(opts: ExchangeOpts): Promise<AIDTokens> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code', code: opts.code,
    redirect_uri: opts.redirectUri, client_id: opts.clientId,
    code_verifier: opts.codeVerifier,
  });
  // An authorization code is single-use: never retried, even on a 503.
  const { response, payload } = await postFormJson({
    url: opts.tokenEndpoint,
    body,
    errorMessage: 'Token endpoint request failed',
    timeoutMs: opts.timeoutMs,
    ...(opts.dpop ? { dpop: opts.dpop } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });
  return parseTokenResponse(response, payload);
}

interface RefreshOpts {
  tokenEndpoint: string; clientId: string; refreshToken: string;
  scope?: string; timeoutMs: number; signal?: AbortSignal;
  dpop?: DpopRequestHooks;
  fetch?: typeof fetch;
}

async function refreshTokens(opts: RefreshOpts): Promise<AIDTokens> {
  const body = new URLSearchParams({
    grant_type: 'refresh_token', refresh_token: opts.refreshToken, client_id: opts.clientId,
  });
  if (opts.scope) body.set('scope', opts.scope);
  // A rotating refresh token may already have been redeemed by the failed
  // attempt, so a retry could invalidate the whole session. No retries here.
  const { response, payload } = await postFormJson({
    url: opts.tokenEndpoint,
    body,
    errorMessage: 'Token refresh request failed',
    timeoutMs: opts.timeoutMs,
    ...(opts.signal ? { signal: opts.signal } : {}),
    ...(opts.dpop ? { dpop: opts.dpop } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });
  return parseTokenResponse(response, payload, opts.refreshToken);
}

interface RevokeTokenOpts {
  revocationEndpoint: string; clientId: string; token: string;
  tokenTypeHint?: 'access_token' | 'refresh_token'; timeoutMs: number;
  dpop?: DpopRequestHooks;
  fetch?: typeof fetch;
}

async function revokeToken(opts: RevokeTokenOpts): Promise<void> {
  const body = new URLSearchParams({ token: opts.token, client_id: opts.clientId });
  if (opts.tokenTypeHint) body.set('token_type_hint', opts.tokenTypeHint);
  const { response } = await postFormJson({
    url: opts.revocationEndpoint,
    body,
    errorMessage: 'Token revocation request failed',
    timeoutMs: opts.timeoutMs,
    ...(opts.dpop ? { dpop: opts.dpop } : {}),
    ...(opts.fetch ? { fetch: opts.fetch } : {}),
  });
  if (!response.ok) throw new AIDTokenError(`Token revocation request failed: HTTP ${response.status}`);
}

interface PostFormJsonOptions {
  url: string;
  body: URLSearchParams;
  errorMessage: string;
  timeoutMs: number;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  dpop?: DpopRequestHooks;
  /** Retry only idempotent requests such as PAR; token/code requests omit this. */
  retry?: Partial<RetryPolicy> | false;
  /** PAR retries require Retry-After and 503/429 by default. */
  retryResponse?: (response: Response) => boolean;
  /** Network retries are opt-in because the request may have been received. */
  retryNetwork?: boolean;
  fetch?: typeof fetch;
}

async function postFormJson(
  opts: PostFormJsonOptions,
): Promise<{ response: Response; payload: Record<string, unknown> }> {
  const fetcher = opts.fetch ?? globalThis.fetch;
  if (typeof fetcher !== 'function') throw new AIDTokenError('fetch is not available in this environment');
  const policy: RetryPolicy = opts.retry === false
    ? { ...DEFAULT_RETRY_POLICY, maxRetries: 0 }
    : { ...DEFAULT_RETRY_POLICY, ...(opts.retry ?? {}) };
  const retriesEnabled = opts.retry !== undefined && opts.retry !== false;
  const canRetryResponse = (response: Response): boolean =>
    retriesEnabled && isRetryableStatus(response.status) &&
    (opts.retryResponse ? opts.retryResponse(response) : retryAfterMs(response) !== undefined);
  let retryAttempt = 0;
  let dpopRetryUsed = false;

  for (;;) {
    const timeout = withRequestTimeout(opts.timeoutMs);
    const signal = combineSignals(timeout.signal, opts.signal);
    try {
      const extraHeaders = opts.dpop
        ? await opts.dpop.headers('POST', opts.url)
        : opts.headers;
      const response = await fetcher(opts.url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...(extraHeaders ?? {}),
        },
        body: opts.body.toString(), signal, cache: 'no-store', redirect: 'manual',
      });
      if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status <= 399)) {
        throw new AIDTokenError(`Unexpected HTTP redirect (${response.status || 302}) from token endpoint`);
      }

      let payload: Record<string, unknown>;
      try {
        payload = await readResponseJson(response);
      } catch (err) {
        if (canRetryResponse(response) && retryAttempt < policy.maxRetries) {
          retryAttempt += 1;
          await retryDelay(response, retryAttempt - 1, policy, opts.signal);
          continue;
        }
        throw err;
      }
      opts.dpop?.onResponse(response, payload, opts.url);

      // RFC 9449 nonce recovery is a single, explicit retry with a freshly
      // minted proof. It is independent of the PAR transient-status policy.
      if (opts.dpop && !dpopRetryUsed && opts.dpop.shouldRetry(response, payload)) {
        dpopRetryUsed = true;
        continue;
      }
      if (opts.dpop && dpopRetryUsed && opts.dpop.shouldRetry(response, payload)) {
        opts.dpop.clearNonce?.(opts.url);
      }
      if (canRetryResponse(response) && retryAttempt < policy.maxRetries) {
        retryAttempt += 1;
        await retryDelay(response, retryAttempt - 1, policy, opts.signal);
        continue;
      }
      return { response, payload };
    } catch (err) {
      if (err instanceof AIDTokenError) throw err;
      if (opts.retryNetwork === true && retryAttempt < policy.maxRetries && !opts.signal?.aborted) {
        retryAttempt += 1;
        await retryDelay(undefined, retryAttempt - 1, policy, opts.signal);
        continue;
      }
      throw new AIDTokenError(opts.errorMessage, err);
    } finally {
      timeout.dispose();
    }
  }
}

async function retryDelay(
  response: Response | undefined,
  attempt: number,
  policy: RetryPolicy,
  signal?: AbortSignal,
): Promise<void> {
  const hinted = response ? retryAfterMs(response) : undefined;
  const exponential = Math.min(policy.baseDelayMs * 2 ** attempt, policy.maxDelayMs);
  const delay = hinted !== undefined
    ? Math.min(hinted, policy.maxDelayMs)
    : policy.jitter ? Math.round(exponential * (0.5 + Math.random() * 0.5)) : exponential;
  await sleepAbortable(delay, signal ?? new AbortController().signal);
}

async function readResponseJson(res: Response): Promise<Record<string, unknown>> {
  let text: string;
  try {
    text = await readBoundedText(res, MAX_TOKEN_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof ResponseSizeError) {
      throw new AIDTokenError(
        `Token endpoint response exceeds the ${MAX_TOKEN_RESPONSE_BYTES}-byte limit`,
      );
    }
    throw err;
  }
  let value: unknown = {};
  if (text.trim()) {
    try { value = JSON.parse(text) as unknown; }
    catch (err) {
      throw new AIDTokenError(`Token endpoint returned non-JSON response (HTTP ${res.status})`, err);
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AIDTokenError('Token endpoint response must be a JSON object');
  }
  return value as Record<string, unknown>;
}

function isValidSession(value: unknown): value is AIDSession {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const session = value as Record<string, unknown>;
  if (!session.user || typeof session.user !== 'object' || Array.isArray(session.user)) return false;
  const user = session.user as Record<string, unknown>;
  if (typeof user.sub !== 'string' || !user.sub) return false;
  if (!session.tokens || typeof session.tokens !== 'object' || Array.isArray(session.tokens)) return false;
  const tokens = session.tokens as Record<string, unknown>;
  if (typeof tokens.accessToken !== 'string' || !tokens.accessToken) return false;
  if (typeof tokens.tokenType !== 'string' || !tokens.tokenType) return false;
  if (tokens.expiresIn !== undefined && (
    typeof tokens.expiresIn !== 'number' || !Number.isFinite(tokens.expiresIn) || tokens.expiresIn < 0
  )) return false;
  if (tokens.expiresAt !== undefined && (
    typeof tokens.expiresAt !== 'number' || !Number.isFinite(tokens.expiresAt)
  )) return false;
  if (tokens.obtainedAt !== undefined && (
    typeof tokens.obtainedAt !== 'number' || !Number.isFinite(tokens.obtainedAt)
  )) return false;
  if (tokens.refreshToken !== undefined && (
    typeof tokens.refreshToken !== 'string' || !tokens.refreshToken
  )) return false;
  if (tokens.idToken !== undefined && typeof tokens.idToken !== 'string') return false;
  if (tokens.scope !== undefined && typeof tokens.scope !== 'string') return false;
  if (session.authTime !== undefined && (
    typeof session.authTime !== 'number' || !Number.isFinite(session.authTime)
  )) return false;
  if (session.issuer !== undefined && (typeof session.issuer !== 'string' || !session.issuer)) return false;
  if (session.clientId !== undefined && (typeof session.clientId !== 'string' || !session.clientId)) return false;
  if (session.sid !== undefined && (typeof session.sid !== 'string' || !session.sid)) return false;
  if (session.nonce !== undefined && (typeof session.nonce !== 'string' || !session.nonce)) return false;
  return true;
}

function isStaleComparedTo(candidate: AIDSession, existing: AIDSession): boolean {
  const candObtained = candidate.tokens.obtainedAt;
  const existObtained = existing.tokens.obtainedAt;
  if (typeof candObtained === 'number' && typeof existObtained === 'number') {
    if (candObtained < existObtained) return true;
    if (candObtained > existObtained) return false;
  }
  const candExp = candidate.tokens.expiresAt;
  const existExp = existing.tokens.expiresAt;
  if (
    typeof candExp === 'number' &&
    typeof existExp === 'number' &&
    candidate.tokens.accessToken !== existing.tokens.accessToken &&
    candExp < existExp
  ) {
    return true;
  }
  return false;
}

interface NavigatorLocksLike {
  request<T>(name: string, options: { mode: 'exclusive' }, callback: () => Promise<T>): Promise<T>;
}

async function withCrossTabRefreshLock<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const locks = (globalThis.navigator as { locks?: NavigatorLocksLike } | undefined)?.locks;
  if (locks && typeof locks.request === 'function') {
    let entered = false;
    try {
      return await locks.request(name, { mode: 'exclusive' }, async () => {
        entered = true;
        return fn();
      });
    } catch (err) {
      if (entered) throw err;
      // Web Locks can reject with SecurityError in opaque origins or sandboxed
      // iframes before entering the callback; fall back to local execution.
    }
  }
  return fn();
}

async function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined, message: string): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    throw new AIDNetworkError(message, signal.reason);
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(new AIDNetworkError(message, signal.reason));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function cloneSession(session: AIDSession): AIDSession {
  return {
    ...session,
    user: { ...session.user },
    tokens: { ...session.tokens },
  };
}

function isDocumentHidden(): boolean {
  try {
    return typeof globalThis.document !== 'undefined' && globalThis.document.visibilityState === 'hidden';
  } catch {
    return false;
  }
}

function isOfflineBrowser(): boolean {
  try {
    return typeof globalThis.navigator !== 'undefined' && globalThis.navigator.onLine === false;
  } catch {
    return false;
  }
}

function isInvalidRefreshTokenError(err: unknown): boolean {
  return err instanceof AIDTokenError && err.error === 'invalid_grant';
}

function parseTokenResponse(
  res: Response, json: Record<string, unknown>, previousRefreshToken?: string,
): AIDTokens {
  if (!res.ok) {
    const code = typeof json.error === 'string' ? json.error : `HTTP ${res.status}`;
    const desc = typeof json.error_description === 'string' ? ` — ${json.error_description}` : '';
    throw new AIDTokenError(
      `Token endpoint error: ${code}${desc}`, undefined,
      typeof json.error === 'string' ? json.error : undefined,
      { retryable: false },
    );
  }
  if (typeof json.access_token !== 'string' || !json.access_token) {
    throw new AIDTokenError('Token response did not contain a valid access_token');
  }
  try { return normalizeTokenResponse(json as unknown as TokenResponse, previousRefreshToken); }
  catch (err) {
    if (err instanceof AIDError) throw err;
    throw new AIDTokenError('Invalid token response', err);
  }
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function dpopNonceKey(url: string): string {
  try { return new URL(url).origin; }
  catch { return url; }
}

function getCurrentUrl(): string {
  if (typeof globalThis.location === 'undefined') {
    throw new AIDCallbackError('handleCallback requires an explicit URL argument in non-browser environments');
  }
  return globalThis.location.href;
}

function redirectTo(url: string): void {
  if (typeof globalThis.location === 'undefined') {
    throw new AIDError('CONFIGURATION_ERROR', 'signIn/signOut require a browser environment (window.location)');
  }
  globalThis.location.assign(url);
}

function getBrowserWindow(): Window {
  if (typeof globalThis.window === 'undefined') {
    throw new AIDError('CONFIGURATION_ERROR', 'Popup authentication requires a browser window');
  }
  return globalThis.window;
}

function openAuthenticationPopup(browserWindow: Window = getBrowserWindow()): Window {
  if (typeof browserWindow.open !== 'function') {
    throw new AIDError(
      'CONFIGURATION_ERROR',
      'Popup authentication is not available in this browser',
      undefined,
      { details: { reason: 'popup_unavailable' } },
    );
  }
  const width = 520;
  const height = 680;
  const left = Math.max(0, Math.round(browserWindow.screenX + (browserWindow.outerWidth - width) / 2));
  const top = Math.max(0, Math.round(browserWindow.screenY + (browserWindow.outerHeight - height) / 2));
  let popup: Window | null;
  try {
    // Do not use noopener: the callback needs a narrowly validated opener channel.
    popup = browserWindow.open(
      'about:blank',
      '_blank',
      `popup=yes,width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`,
    );
  } catch (err) {
    throw new AIDAuthenticationError(
      'Could not open the sign-in popup',
      err,
      { details: { reason: 'popup_blocked' } },
    );
  }
  if (!popup) {
    throw new AIDAuthenticationError(
      'Sign-in popup was blocked; allow popups for this site or use signIn() for redirect authentication',
      undefined,
      { details: { reason: 'popup_blocked' } },
    );
  }
  return popup;
}

function closePopup(popup: Window): void {
  try { popup.close(); } catch { /* best-effort cleanup */ }
}

function readPopupMessage(value: unknown): PopupWireMessage | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const message = value as Record<string, unknown>;
  if (message.protocol !== POPUP_MESSAGE_PROTOCOL ||
      typeof message.type !== 'string' || !POPUP_MESSAGE_TYPES.has(message.type) ||
      typeof message.state !== 'string') return null;
  return message as unknown as PopupWireMessage;
}

function cappedTimerDelay(delayMs: number): number {
  return Math.min(delayMs, MAX_TIMER_DELAY_MS);
}

/**
 * Sleep until the next device poll, waking immediately if the signal aborts.
 * Rejects with the abort reason so a cancellation stops polling promptly and
 * never schedules another timer.
 */
function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.reject(signal.reason ?? new AIDNetworkError('Operation cancelled'));
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal.reason ?? new AIDNetworkError('Operation cancelled'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

const RESERVED_AUTHORIZATION_PARAMETERS = new Set([
  'client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'nonce',
  'code_challenge', 'code_challenge_method', 'code_verifier', 'grant_type',
  'request', 'request_uri', 'prompt', 'login_hint', 'max_age', 'acr_values', 'ui_locales',
  'claims', 'response_mode',
]);

function normalizeAuthorizationOptions(options: AIDAuthorizationOptions): Record<string, string> {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new AIDError('CONFIGURATION_ERROR', 'signIn options must be an object');
  }
  const normalized: Record<string, string> = {};
  const addTokenList = (key: string, value: string | string[] | undefined): void => {
    if (value === undefined) return;
    if (typeof value !== 'string' && !Array.isArray(value)) {
      throw new AIDError('CONFIGURATION_ERROR', `${key} must be a string or array of strings`);
    }
    const values = Array.isArray(value) ? value : value.trim().split(/\s+/);
    if (values.length === 0 || values.some(item =>
      typeof item !== 'string' || !item.trim() || /[\s\u0000-\u001f\u007f]/.test(item)
    )) {
      throw new AIDError('CONFIGURATION_ERROR', `${key} must contain non-empty space-free values`);
    }
    normalized[key] = values.join(' ');
  };
  addTokenList('prompt', options.prompt);
  const prompts = normalized.prompt?.split(/\s+/) ?? [];
  if (prompts.includes('none') && prompts.length > 1) {
    throw new AIDError('CONFIGURATION_ERROR', 'prompt=none cannot be combined with other prompt values');
  }
  if (options.loginHint !== undefined) {
    if (typeof options.loginHint !== 'string' || !options.loginHint.trim() ||
        /[\u0000-\u001f\u007f]/.test(options.loginHint)) {
      throw new AIDError('CONFIGURATION_ERROR', 'loginHint must be non-empty and contain no control characters');
    }
    normalized.login_hint = options.loginHint;
  }
  if (options.maxAge !== undefined) {
    if (!Number.isSafeInteger(options.maxAge) || options.maxAge < 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'maxAge must be a non-negative safe integer in seconds');
    }
    normalized.max_age = String(options.maxAge);
  }
  addTokenList('acr_values', options.acrValues);
  addTokenList('ui_locales', options.uiLocales);
  if (options.claims !== undefined) {
    if (!options.claims || typeof options.claims !== 'object' || Array.isArray(options.claims)) {
      throw new AIDError('CONFIGURATION_ERROR', 'claims must be a JSON object');
    }
    for (const section of Object.keys(options.claims)) {
      if (section !== 'id_token' && section !== 'userinfo') {
        throw new AIDError('CONFIGURATION_ERROR', 'claims may contain only id_token and userinfo sections');
      }
      const value = options.claims[section];
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new AIDError('CONFIGURATION_ERROR', `claims.${section} must be a JSON object`);
      }
    }
    let serialized: string | undefined;
    try { serialized = JSON.stringify(options.claims); }
    catch (err) { throw new AIDError('CONFIGURATION_ERROR', 'claims must be JSON-serializable', err); }
    if (!serialized || serialized.length > 8 * 1024) {
      throw new AIDError('CONFIGURATION_ERROR', 'claims must be a non-empty JSON object of at most 8 KiB');
    }
    normalized.claims = serialized;
  }
  if (options.responseMode !== undefined) {
    if (options.responseMode !== 'query' && options.responseMode !== 'form_post') {
      throw new AIDError('CONFIGURATION_ERROR', 'responseMode must be query or form_post');
    }
    normalized.response_mode = options.responseMode;
  }
  if (options.additionalParameters !== undefined) {
    if (!options.additionalParameters || typeof options.additionalParameters !== 'object' || Array.isArray(options.additionalParameters)) {
      throw new AIDError('CONFIGURATION_ERROR', 'additionalParameters must be a string map');
    }
    for (const [key, value] of Object.entries(options.additionalParameters)) {
      if (!/^[a-z][a-z0-9_.:-]*$/i.test(key) || RESERVED_AUTHORIZATION_PARAMETERS.has(key.toLowerCase())) {
        throw new AIDError('CONFIGURATION_ERROR', `additionalParameters cannot override reserved parameter: ${key}`);
      }
      if (typeof value !== 'string' || !value.length || /[\u0000-\u001f\u007f]/.test(value)) {
        throw new AIDError('CONFIGURATION_ERROR', `additionalParameters.${key} must be non-empty and contain no control characters`);
      }
      normalized[key] = value;
    }
  }
  return normalized;
}
