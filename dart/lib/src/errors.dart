/// Typed errors shared by every Ace ID SDK.
library;

import 'logging.dart';

/// Error families, for applications that react by kind rather than by type.
enum AidErrorCategory {
  configuration,
  discovery,
  callback,
  token,
  authentication,
  session,
  profile,
  network,
  storage;

  /// The name used by every Ace ID SDK.
  String get value => name;
}

/// Stable error codes, shared by every Ace ID SDK.
enum AidErrorCode {
  configuration(
    'CONFIGURATION_ERROR',
    AidErrorCategory.configuration,
    'Verify issuer, clientId, redirectUri, and SDK options using validateConfiguration().',
  ),
  discovery(
    'DISCOVERY_ERROR',
    AidErrorCategory.discovery,
    'Confirm the issuer URL is reachable and serves a valid /.well-known/openid-configuration document.',
  ),
  callback(
    'CALLBACK_ERROR',
    AidErrorCategory.callback,
    'Start a fresh sign-in flow and confirm the registered redirect URI matches the callback URL.',
  ),
  token(
    'TOKEN_ERROR',
    AidErrorCategory.token,
    'Re-authenticate if the grant expired or was revoked; retry only when retryable is true.',
  ),
  authentication(
    'AUTHENTICATION_ERROR',
    AidErrorCategory.authentication,
    'Prompt the user to sign in again.',
  ),
  session(
    'SESSION_ERROR',
    AidErrorCategory.session,
    'Clear local session state and ask the user to sign in again.',
  ),
  profile(
    'PROFILE_ERROR',
    AidErrorCategory.profile,
    'Retry fetching the profile if retryable, or verify the provider exposes a userinfo_endpoint.',
  ),
  network(
    'NETWORK_ERROR',
    AidErrorCategory.network,
    'Check connectivity and retry with backoff once the network or provider recovers.',
  ),
  storage(
    'STORAGE_ERROR',
    AidErrorCategory.storage,
    'Verify storage permissions or supply another AidStorage implementation.',
  );

  const AidErrorCode(this.value, this.category, this.recovery);

  final String value;
  final AidErrorCategory category;

  /// What an application or its operator can do about the error.
  final String recovery;
}

/// Base error thrown by every Ace ID SDK operation.
///
/// Tokens, credentials and sensitive query parameters are removed from
/// [message] and [details], so an error can be logged as it is. [cause] comes
/// from other code and is not cleaned.
class AidError implements Exception {
  AidError(
    this.code,
    String message, {
    this.cause,
    this.retryable = false,
    Map<String, Object?>? details,
    String? recovery,
  })  : message = sanitizeMessage(message),
        details = details == null ? null : redactMap(details),
        recovery = recovery == null ? code.recovery : sanitizeMessage(recovery);

  final AidErrorCode code;
  final String message;
  final Object? cause;

  /// Whether the same call may succeed later without user action.
  final bool retryable;
  final Map<String, Object?>? details;
  final String recovery;

  AidErrorCategory get category => code.category;

  @override
  String toString() => '${code.value}: $message';
}

/// Invalid SDK configuration or arguments.
class AidConfigurationError extends AidError {
  AidConfigurationError(String message,
      {super.cause, super.details, super.recovery})
      : super(AidErrorCode.configuration, message);
}

/// The provider's discovery document is unreachable, invalid or unsafe.
class AidDiscoveryError extends AidError {
  AidDiscoveryError(String message,
      {super.cause, super.retryable, super.details, super.recovery})
      : super(AidErrorCode.discovery, message);
}

/// The authorization callback was rejected.
class AidCallbackError extends AidError {
  AidCallbackError(String message, {super.cause, super.details, super.recovery})
      : super(AidErrorCode.callback, message);
}

/// A token request or ID token verification failed.
class AidTokenError extends AidError {
  AidTokenError(String message,
      {super.cause,
      this.oauthError,
      super.retryable,
      super.details,
      super.recovery})
      : super(AidErrorCode.token, message);

  /// The OAuth `error` code of the token endpoint, such as `invalid_grant`.
  final String? oauthError;
}

/// The user must sign in, or the provider rejected a credential.
class AidAuthenticationError extends AidError {
  AidAuthenticationError(String message,
      {super.cause, super.retryable, super.details, super.recovery})
      : super(AidErrorCode.authentication, message);
}

/// The local session is unusable.
class AidSessionError extends AidError {
  AidSessionError(String message, {super.cause, super.details, super.recovery})
      : super(AidErrorCode.session, message);
}

/// The profile could not be fetched.
class AidProfileError extends AidError {
  AidProfileError(String message,
      {super.cause, super.retryable, super.details, super.recovery})
      : super(AidErrorCode.profile, message);
}

/// An HTTP request failed before a response was received.
class AidNetworkError extends AidError {
  AidNetworkError(String message,
      {super.cause, super.retryable = true, super.details, super.recovery})
      : super(AidErrorCode.network, message);
}

/// The storage adapter failed to read or write.
class AidStorageError extends AidError {
  AidStorageError(String message, {super.cause, super.details, super.recovery})
      : super(AidErrorCode.storage, message);
}

/// The error's code, or `UNKNOWN` for an error from outside the SDK.
String aidErrorCode(Object? error) =>
    error is AidError ? error.code.value : 'UNKNOWN';

/// The error's category, or `unknown` for an error from outside the SDK.
String aidErrorCategory(Object? error) =>
    error is AidError ? error.category.value : 'unknown';

String aidErrorRecovery(Object? error) => error is AidError
    ? error.recovery
    : 'Retry the operation or prompt the user to sign in again.';

bool isAidError(Object? error) => error is AidError;

bool isRetryableError(Object? error) => error is AidError && error.retryable;
