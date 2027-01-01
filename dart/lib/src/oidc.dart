/// Protocol rules shared by the public and the confidential client.
library;

import 'discovery.dart';
import 'errors.dart';
import 'http.dart';
import 'internal/url.dart';
import 'jwt.dart';
import 'redirect.dart';
import 'types.dart';

/// Parameters the SDK sets itself; extra parameters must not replace them.
const reservedParameters = {
  'client_id',
  'redirect_uri',
  'response_type',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
  'code_verifier',
  'grant_type',
  'request',
  'request_uri',
  'prompt',
  'login_hint',
  'max_age',
  'acr_values',
  'ui_locales',
};

/// Claims about the token, not about the user.
const _protocolClaims = {
  'iss',
  'aud',
  'exp',
  'iat',
  'nbf',
  'nonce',
  'at_hash',
  'c_hash',
  'auth_time',
  'azp',
  'jti',
};

const _claimFields = {
  'given_name': 'givenName',
  'family_name': 'familyName',
  'middle_name': 'middleName',
  'preferred_username': 'preferredUsername',
  'email_verified': 'emailVerified',
};

final _keyPrefix = RegExp(r'^[A-Za-z0-9._:-]{1,32}$');

/// Map ID token or UserInfo claims to a user.
///
/// Throws [FormatException] when `sub` is missing.
AidUser userFromClaims(Map<String, Object?> claims) => AidUser.fromJson({
      for (final MapEntry(:key, :value) in claims.entries)
        if (!_protocolClaims.contains(key)) _claimFields[key] ?? key: value,
    });

/// Validate a token response.
///
/// [previousRefreshToken] is kept when the provider does not rotate refresh
/// tokens. [nowMs] is epoch milliseconds.
AidTokens normalizeTokenResponse(Map<String, Object?> raw,
    {String? previousRefreshToken, int? nowMs}) {
  String? text(String key) => switch (raw[key]) {
        final String value when value.isNotEmpty => value,
        _ => null,
      };
  final accessToken = text('access_token');
  if (accessToken == null) {
    throw AidAuthenticationError(
        'Token response did not contain a valid access_token.');
  }
  final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
  final expiresIn = switch (raw['expires_in']) {
    final num value when value.isFinite && value >= 0 => value,
    _ => null,
  };
  return AidTokens(
    accessToken: accessToken,
    tokenType: text('token_type') ?? 'Bearer',
    idToken: text('id_token'),
    refreshToken: text('refresh_token') ?? previousRefreshToken,
    expiresIn: expiresIn?.toInt(),
    expiresAt: expiresIn == null ? null : now + (expiresIn * 1000).toInt(),
    obtainedAt: now,
    scope: text('scope'),
  );
}

/// Check a configuration without any network request.
AidConfigReport validateAidConfig(AidConfig config) {
  final checks = <AidConfigCheck>[];
  void add(String name, bool ok, String pass, String fail) =>
      checks.add(AidConfigCheck(name,
          ok ? AidCheckStatus.pass : AidCheckStatus.fail, ok ? pass : fail));
  void require(String name, bool ok, String fail) {
    if (!ok) {
      add(name, false, '', fail);
    }
  }

  final hasIssuer = config.issuer.trim().isNotEmpty;
  add('issuer-present', hasIssuer, 'issuer is present.', 'issuer is required.');
  if (hasIssuer) {
    try {
      final issuer = normalizeIssuer(config.issuer);
      add('issuer-valid', true, 'Issuer normalised to $issuer.', '');
    } on AidError catch (error) {
      add('issuer-valid', false, '', 'issuer is invalid: ${error.message}');
    }
  }
  add('client-id', config.clientId.trim().isNotEmpty, 'clientId is configured.',
      'clientId is required and must be non-empty.');
  add(
    'redirect-uri',
    isPrivateUseRedirect(config.redirectUri) ||
        isWebRedirect(config.redirectUri),
    'redirectUri is valid.',
    'redirectUri must be HTTPS, HTTP loopback, or a reverse-domain scheme, with no credentials or fragment.',
  );
  add('scope', config.scope.trim().isNotEmpty, 'scope is valid.',
      'scope must be a non-empty string.');

  require(
      'request-timeout',
      config.requestTimeoutSeconds > 0 && config.requestTimeoutSeconds.isFinite,
      'requestTimeoutSeconds must be positive.');
  require('transaction-ttl', config.transactionTtlMs > 0,
      'transactionTtlMs must be positive.');
  require(
      'discovery-cache-ttl',
      config.discoveryCacheTtlSeconds >= 0 &&
          config.discoveryCacheTtlSeconds.isFinite,
      'discoveryCacheTtlSeconds must be non-negative.');
  require('leeway-seconds', config.leewaySeconds >= 0,
      'leewaySeconds must be non-negative.');
  require('refresh-ahead-seconds', config.refreshAheadSeconds >= 0,
      'refreshAheadSeconds must be non-negative.');
  require('clock-skew-seconds', config.clockSkewSeconds >= 0,
      'clockSkewSeconds must be non-negative.');
  require('max-retries', config.maxRetries >= 0 && config.maxRetries <= 5,
      'maxRetries must be between 0 and 5.');
  require('storage-key-prefix', _keyPrefix.hasMatch(config.storageKeyPrefix),
      'storageKeyPrefix must be 1-32 characters of [A-Za-z0-9._:-].');
  if (config.clockSkewSeconds > 300) {
    checks.add(const AidConfigCheck('clock-skew-range', AidCheckStatus.warn,
        'clockSkewSeconds above 300 is outside the recommended 0-300 range.'));
  }
  final algorithms = config.allowedSigningAlgorithms;
  if (algorithms != null) {
    add(
      'signing-algorithms',
      algorithms.isNotEmpty &&
          algorithms.every(defaultAllowedSigningAlgorithms.contains),
      'Signing algorithm allowlist contains asymmetric algorithms only.',
      'allowedSigningAlgorithms must contain asymmetric algorithms only (RS*, PS*, ES*, EdDSA).',
    );
  }
  return AidConfigReport(checks);
}

/// Whether [redirectUri] is HTTPS or HTTP loopback, without credentials or a
/// fragment.
bool isWebRedirect(String redirectUri) {
  final url = AidUrl.parse(redirectUri);
  return url != null &&
      url.isSecure &&
      url.userInfo == null &&
      url.fragment == null;
}

DiscoveryCache createDiscoveryCache(AidHttpTransport transport,
        {required num ttlSeconds,
        required num timeoutSeconds,
        required int maxRetries}) =>
    DiscoveryCache(
      ttlSeconds: ttlSeconds,
      timeoutSeconds: timeoutSeconds,
      retry: RetryPolicy(maxRetries: maxRetries),
      transport: transport,
    );

String requireEndpoint(Map<String, Object?> discovery, String name) =>
    switch (discovery[name]) {
      final String value => value,
      _ => throw AidDiscoveryError('Discovery document is missing "$name"'),
    };

void assertRefreshSupported(Map<String, Object?> discovery) {
  final grants = discovery['grant_types_supported'];
  if (grants is List<Object?> && !grants.contains('refresh_token')) {
    throw AidAuthenticationError(
        'The identity provider does not advertise refresh_token support');
  }
}

/// Send a token request once.
///
/// Authorization codes and refresh tokens are single-use, and a lost response
/// may mean the provider already consumed one, so there is no retry.
Future<AidTokens> requestTokens(
  AidHttpTransport transport,
  String url,
  Map<String, String> form, {
  required num timeoutSeconds,
  required String failureMessage,
  String? previousRefreshToken,
  Map<String, String> headers = const {},
  int? nowMs,
}) async {
  final HttpResponse response;
  try {
    response =
        await postForm(transport, url, form, timeoutSeconds, headers: headers);
  } on ResponseSizeException catch (error) {
    throw AidTokenError(
        'Token endpoint response exceeds the ${error.maxBytes}-byte limit',
        cause: error);
  } on Exception catch (error) {
    throw AidTokenError(failureMessage, cause: error);
  }
  final Map<String, Object?> payload;
  try {
    payload = response.jsonObject();
  } on FormatException catch (error) {
    throw AidTokenError(
        'Token endpoint returned invalid JSON (HTTP ${response.status})',
        cause: error);
  }
  if (!response.isSuccess) {
    final code = switch (payload['error']) {
      final String value => value,
      _ => null,
    };
    final description = switch (payload['error_description']) {
      final String value when value.isNotEmpty => ' - $value',
      _ => '',
    };
    throw AidTokenError(
      'Token endpoint error: ${code ?? 'HTTP ${response.status}'}$description',
      oauthError: code,
    );
  }
  return normalizeTokenResponse(payload,
      previousRefreshToken: previousRefreshToken, nowMs: nowMs);
}

/// Send a form once. A POST is never retried.
Future<HttpResponse> postForm(AidHttpTransport transport, String url,
        Map<String, String> form, num timeoutSeconds,
        {Map<String, String> headers = const {}}) =>
    requestWithRetry(
      transport,
      AidHttpRequest(
        'POST',
        url,
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Accept': 'application/json',
          ...headers,
        },
        body: AidUrl.encodePairs(
            [for (final e in form.entries) (e.key, e.value)]),
        timeout: secondsToDuration(timeoutSeconds),
        maxBytes: maxTokenResponseBytes,
      ),
      retry: RetryPolicy.none,
    );
