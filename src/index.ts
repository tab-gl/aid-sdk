export { AID } from './browser/client.js';
export type { AIDProfileOptions, AIDRefreshOptions, AIDRequestOptions } from './browser/client.js';
export {
  MemoryStorage,
  SessionStorage,
  LocalStorage,
  PrefixedStorage,
  FallbackStorage,
  createSafeBrowserStorage,
} from './browser/storage.js';
export {
  EncryptedStorage,
  generateEncryptedStorageKey,
  encodeEncryptedStorageKey,
  decodeEncryptedStorageKey,
} from './core/encrypted-storage.js';
export { createAuthorizedFetch } from './browser/authorized-fetch.js';
export type { AuthorizedFetchOptions } from './browser/authorized-fetch.js';
export { AIDMultiProvider, createMultiProviderAID } from './browser/multi-provider.js';
export type { MultiProviderOptions, MultiProviderStateChange } from './browser/multi-provider.js';
export { createCodeVerifier, createCodeChallenge } from './browser/pkce.js';
export {
  AIDError,
  AIDDiscoveryError,
  AIDCallbackError,
  AIDTokenError,
  AIDAuthenticationError,
  AIDStorageError,
  AIDNetworkError,
  AIDSessionError,
  AIDProfileError,
  aidErrorCode,
  aidErrorCategory,
  aidErrorRecovery,
  isAIDError,
  isRetryableError,
} from './core/errors.js';
export type { AIDErrorCode, AIDErrorCategory } from './core/errors.js';
export type {
  AIDConfig,
  AIDAuthorizationOptions,
  AIDCallbackResult,
  AIDSession,
  AIDStorage,
  AIDTokens,
  AIDUser,
  AIDProjectConfig,
  AIDIntrospectionResult,
} from './core/types.js';
export type { AIDIdTokenClaims } from './core/claims.js';
export {
  DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS,
  hasKnownExpiry,
  isTokenExpired,
  shouldRefreshToken,
} from './core/tokens.js';
export type { TokenRefreshPolicy } from './core/tokens.js';
export { clearJwksCache, jwksCacheSize } from './core/jwt.js';
export { validateTokenHashes } from './core/token-hash.js';
export { parseIntrospectionResponse } from './core/introspection.js';
export type { ParseIntrospectionOptions } from './core/introspection.js';
export type { TokenHashOptions } from './core/token-hash.js';

// Session state & introspection
export { deriveSessionState, deriveSessionHealth, introspectSessionData } from './core/session-state.js';
export type {
  AIDSessionState,
  AIDSessionStatus,
  AIDSessionHealth,
  AIDSessionInfo,
  AIDSessionListener,
  AIDSessionStateAuthenticated,
  AIDSessionStateUnauthenticated,
  AIDSessionStateRefreshing,
  AIDSessionStateExpired,
  AIDSessionStateRefreshFailed,
} from './core/session-state.js';

// Lifecycle event hooks
export { AuthEventBus } from './core/events.js';
export type {
  AIDErrorOperation,
  AIDEventHooks,
  AIDEventListener,
  AIDEventMap,
  AIDEventName,
} from './core/events.js';

// Device Authorization Grant (RFC 8628)
export {
  DEVICE_FLOW_ERROR_CODES,
  deviceErrorFromPayload,
  formatUserCode,
  parseDeviceAuthorization,
} from './core/device.js';
export type {
  AidDeviceAuthorization,
  DeviceAuthorizationOptions,
  DeviceFlowErrorCode,
  DevicePollStatus,
  DevicePollUpdate,
  PollDeviceTokenOptions,
} from './core/device.js';

// DPoP (RFC 9449)
export {
  createDpopKeyPair,
  createDpopProof,
  DPOP_PROOF_TTL_SECONDS,
  isDpopBoundToken,
  jwkThumbprint,
} from './core/dpop.js';
export { IndexedDBDpopKeyPersistence } from './core/dpop.js';
export type { DpopKeyPair, DpopProofOptions, DpopKeyPersistence } from './core/dpop.js';
export { createClientAssertion, validateClientAssertion, CLIENT_ASSERTION_TYPE } from './core/client-assertion.js';
export type { ValidateClientAssertionOptions } from './core/client-assertion.js';
export type { AIDClientAssertionConfig, AIDClientAssertionAlgorithm } from './core/types.js';
export { verifyLogoutToken, validateLogoutTokenClaims, BACKCHANNEL_LOGOUT_EVENT } from './core/logout.js';
export type { VerifyLogoutTokenOptions } from './core/logout.js';
export { assertSessionExportTenant, parseSessionExport, serializeSessionExport, SESSION_EXPORT_FORMAT, SESSION_EXPORT_VERSION } from './core/session-export.js';
export type { AIDSessionExport } from './core/session-export.js';

// Configuration diagnostics
export { validateAIDConfig, summarizeAIDChecks } from './core/config.js';
export type { AIDConfigCheck, AIDConfigReport, AIDCheckStatus } from './core/config.js';

// Discovery caching
export { DiscoveryCache, clearDiscoveryCache } from './core/discovery.js';
export type { DiscoveryCacheOptions, OIDCDiscoveryDocument } from './core/discovery.js';

// Logging
export { createLogger, redact, redactUrl, silentLogger } from './core/logging.js';
export type { AIDLogger, AIDLogEntry, AIDLogLevel, AIDLogSink, AIDLoggingOptions } from './core/logging.js';

// Network policy
export {
  DEFAULT_RETRY_POLICY,
  isRetryableStatus,
  isRetryableNetworkError,
  retryAfterMs,
} from './core/http.js';
export type { RetryPolicy, RequestOptions } from './core/http.js';

// Profile
export { fetchUserProfile } from './core/profile.js';
export type { FetchProfileOptions, ProfileResult } from './core/profile.js';

export { createAIDFromProjectConfig } from './browser/project-config.js';
