import { AID } from '../browser/client.js';
import {
  MemoryStorage,
  SessionStorage,
  LocalStorage,
  PrefixedStorage,
  FallbackStorage,
  createSafeBrowserStorage,
} from '../browser/storage.js';
import { createAuthorizedFetch } from '../browser/authorized-fetch.js';
import { AIDMultiProvider, createMultiProviderAID } from '../browser/multi-provider.js';
import {
  createCodeVerifier,
  createCodeChallenge,
} from '../browser/pkce.js';
import { createAIDFromProjectConfig } from '../browser/project-config.js';
import type { AIDProjectConfig, AIDConfig, AIDAuthorizationOptions } from '../core/types.js';
import {
  AIDError,
  AIDDiscoveryError,
  AIDCallbackError,
  AIDTokenError,
  AIDAuthenticationError,
  AIDNetworkError,
  AIDProfileError,
  AIDStorageError,
  AIDSessionError,
  aidErrorCode,
  aidErrorCategory,
  aidErrorRecovery,
  isAIDError,
  isRetryableError,
} from '../core/errors.js';
import { deriveSessionState, deriveSessionHealth, introspectSessionData } from '../core/session-state.js';
import { validateAIDConfig } from '../core/config.js';
import { createLogger, redact } from '../core/logging.js';
import { isRetryableStatus, retryAfterMs } from '../core/http.js';

/**
 * Script-tag build.
 *
 * The IIFE exposes the same surface as the ESM entry point so a page that cannot
 * use a bundler still gets session state, cross-tab sync, configuration
 * diagnostics, authorized fetch, and the redacting logger, not just the client.
 */
const AceID = {
  AID,
  MemoryStorage,
  SessionStorage,
  LocalStorage,
  PrefixedStorage,
  FallbackStorage,
  createSafeBrowserStorage,
  createAuthorizedFetch,
  AIDMultiProvider,
  createMultiProviderAID,
  createCodeVerifier,
  createCodeChallenge,
  createAIDFromProjectConfig,
  deriveSessionState,
  deriveSessionHealth,
  introspectSessionData,
  validateAIDConfig,
  createLogger,
  redact,
  isRetryableStatus,
  retryAfterMs,
  aidErrorCode,
  aidErrorCategory,
  aidErrorRecovery,
  isAIDError,
  isRetryableError,
  AIDError,
  AIDDiscoveryError,
  AIDCallbackError,
  AIDTokenError,
  AIDAuthenticationError,
  AIDNetworkError,
  AIDProfileError,
  AIDStorageError,
  AIDSessionError,
};

export {
  AID,
  MemoryStorage,
  SessionStorage,
  LocalStorage,
  PrefixedStorage,
  FallbackStorage,
  createSafeBrowserStorage,
  createAuthorizedFetch,
  AIDMultiProvider,
  createMultiProviderAID,
  createCodeVerifier,
  createCodeChallenge,
  createAIDFromProjectConfig,
  deriveSessionState,
  deriveSessionHealth,
  introspectSessionData,
  validateAIDConfig,
  createLogger,
  redact,
  aidErrorCode,
  aidErrorCategory,
  aidErrorRecovery,
  isAIDError,
  isRetryableError,
  AIDError,
  AIDDiscoveryError,
  AIDTokenError,
  AIDCallbackError,
  AIDAuthenticationError,
  AIDNetworkError,
  AIDProfileError,
  AIDStorageError,
  AIDSessionError,
};
export type { AIDProjectConfig, AIDConfig, AIDAuthorizationOptions };

export default AceID;
