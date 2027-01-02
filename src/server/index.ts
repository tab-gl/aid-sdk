export { AIDServer } from './client.js';
export { createAuthHandlers, getServerSession } from './handlers.js';
export type { AuthHandlers, ServerAuthOptions, ServerSession } from './handlers.js';
export {
  clearCookie,
  openPayload,
  parseCookies,
  sealPayload,
  serializeCookie,
} from './session.js';
export type { CookieOptions, SealedPayloadOptions } from './session.js';
export {
  AIDError,
  AIDDiscoveryError,
  AIDTokenError,
  AIDAuthenticationError,
  AIDNetworkError,
  AIDSessionError,
  AIDProfileError,
  aidErrorCode,
  aidErrorCategory,
  aidErrorRecovery,
  isAIDError,
  isRetryableError,
} from '../core/errors.js';
export type { AIDErrorCode, AIDErrorCategory } from '../core/errors.js';
export type {
  AIDServerConfig,
  AIDClientAssertionConfig,
  AIDClientAssertionAlgorithm,
  AIDIntrospectionResult,
  AIDTokens,
  AIDUser,
} from '../core/types.js';
export type { AIDIdTokenClaims } from '../core/claims.js';
export type { OIDCDiscoveryDocument } from '../core/discovery.js';
export { verifyLogoutToken, validateLogoutTokenClaims, BACKCHANNEL_LOGOUT_EVENT } from '../core/logout.js';
export type { VerifyLogoutTokenOptions } from '../core/logout.js';
export { createClientAssertion, validateClientAssertion, CLIENT_ASSERTION_TYPE } from '../core/client-assertion.js';
export type { ValidateClientAssertionOptions } from '../core/client-assertion.js';
export { createPinnedFetch } from '../core/pinned-fetch.js';
export { parseIntrospectionResponse } from '../core/introspection.js';
export type { ParseIntrospectionOptions } from '../core/introspection.js';
export type { PinnedFetchOptions } from '../core/pinned-fetch.js';
export { createLogger, redact } from '../core/logging.js';
export type { AIDLogger, AIDLogEntry, AIDLogSink } from '../core/logging.js';
