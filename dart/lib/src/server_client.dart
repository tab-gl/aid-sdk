/// The confidential OpenID Connect client.
library;

import 'dart:convert';

import 'discovery.dart';
import 'dpop.dart';
import 'errors.dart';
import 'http.dart';
import 'internal/url.dart';
import 'jwt.dart' as jwt;
import 'logging.dart';
import 'oidc.dart';
import 'redirect.dart';
import 'types.dart';

/// Confidential OIDC client using HTTP Basic client authentication.
///
/// It is stateless: keep `state`, `nonce` and the code verifier in the user's
/// session between [authorizationUrl] and [exchangeCode]. Never put the client
/// secret in an application that users install.
final class AidServerClient {
  /// Throws an [AidError] when the configuration is invalid.
  AidServerClient(
    this.config, {
    AidHttpTransport? transport,
    jwt.JwksCache? jwksCache,
  })  : _issuer = normalizeIssuer(config.issuer),
        _transport = transport ?? IoHttpTransport(),
        _logger = createLogger(debug: config.debug, logger: config.logger) {
    if (config.clientId.trim().isEmpty) {
      throw AidConfigurationError('clientId is required');
    }
    if (config.clientSecret.isEmpty) {
      throw AidConfigurationError('clientSecret is required');
    }
    if (config.requestTimeoutSeconds <= 0 ||
        !config.requestTimeoutSeconds.isFinite) {
      throw AidConfigurationError('requestTimeoutSeconds must be positive');
    }
    if (config.maxRetries < 0 || config.maxRetries > 5) {
      throw AidConfigurationError('maxRetries must be between 0 and 5');
    }
    _discovery = createDiscoveryCache(
      _transport,
      ttlSeconds: 3600,
      timeoutSeconds: config.requestTimeoutSeconds,
      maxRetries: config.maxRetries,
    );
    _jwksCache = jwksCache ??
        jwt.JwksCache(
            timeoutSeconds: config.requestTimeoutSeconds,
            transport: _transport);
  }

  final AidServerConfig config;
  final String _issuer;
  final AidHttpTransport _transport;
  final AidLogger _logger;
  AidDpopKeyPair? _dpopKey;
  Object? _dpopError;
  late final DiscoveryCache _discovery;
  late final jwt.JwksCache _jwksCache;

  Future<Map<String, Object?>> discovery() => _discovery.get(_issuer);

  void invalidateDiscovery() => _discovery.clear();

  /// Build the URL that starts a sign-in.
  ///
  /// [extra] must not name a protocol parameter.
  Future<String> authorizationUrl({
    required String redirectUri,
    required String state,
    String? nonce,
    String? codeChallenge,
    Map<String, String> extra = const {},
  }) async {
    for (final name in extra.keys) {
      if (reservedParameters.contains(name.toLowerCase())) {
        throw AidConfigurationError(
            'Authorization parameter "$name" is reserved');
      }
    }
    final endpoint = AidUrl.parse(
        requireEndpoint(await discovery(), 'authorization_endpoint'))!;
    return endpoint.withQuery({
      ...extra,
      'response_type': 'code',
      'client_id': config.clientId,
      'redirect_uri': redirectUri,
      'scope': config.scope,
      'state': state,
      if (nonce != null) 'nonce': nonce,
      if (codeChallenge != null) ...{
        'code_challenge': codeChallenge,
        'code_challenge_method': 'S256',
      },
    });
  }

  /// Exchange an authorization code. Validate the callback's `state` first.
  Future<AidTokens> exchangeCode({
    required String code,
    required String redirectUri,
    String? codeVerifier,
  }) async {
    if (code.isEmpty) {
      throw AidConfigurationError('authorization code is required');
    }
    if (!isWebRedirect(redirectUri)) {
      throw AidConfigurationError(
          'redirectUri must use HTTPS (or HTTP loopback) without credentials');
    }
    return _requestTokens(
      await discovery(),
      {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': redirectUri,
        if (codeVerifier != null) 'code_verifier': codeVerifier,
      },
      'Token endpoint request failed',
    );
  }

  /// Verify an ID token and return its user.
  ///
  /// [now] is epoch seconds.
  Future<AidUser> verifyIdToken(
    String idToken, {
    String? nonce,
    bool nonceRequired = true,
    int clockToleranceSeconds = 60,
    int? maxAgeSeconds,
    num? now,
  }) async {
    if (idToken.isEmpty) {
      throw AidTokenError('An id_token is required for verification');
    }
    final document = await discovery();
    return userFromClaims(await jwt.verifyIdToken(
      idToken: idToken,
      jwksUri: requireEndpoint(document, 'jwks_uri'),
      issuer: _issuer,
      audience: config.clientId,
      nonce: nonce,
      nonceRequired: nonceRequired,
      clockToleranceSeconds: clockToleranceSeconds,
      maxAgeSeconds: maxAgeSeconds,
      algorithms: jwt.resolveSigningAlgorithms(
          document['id_token_signing_alg_values_supported'],
          config.allowedSigningAlgorithms),
      jwksCache: _jwksCache,
      now: now,
    ));
  }

  /// Exchange a refresh token. Store the returned refresh token: the old one
  /// may no longer work.
  Future<AidTokens> refresh(String refreshToken, {String? scope}) async {
    if (refreshToken.isEmpty) {
      throw AidConfigurationError('refreshToken is required');
    }
    final document = await discovery();
    assertRefreshSupported(document);
    return _requestTokens(
      document,
      {
        'grant_type': 'refresh_token',
        'refresh_token': refreshToken,
        if (scope != null) 'scope': scope,
      },
      'Token refresh request failed',
      previousRefreshToken: refreshToken,
    );
  }

  /// Fetch the UserInfo profile. Compare its `sub` with the verified ID token.
  ///
  /// A DPoP-bound token is presented with the `DPoP` scheme when [tokenType]
  /// says so; the scheme defaults to `Bearer`.
  Future<AidUser> userInfo(String accessToken, {String? tokenType}) async {
    if (accessToken.isEmpty) {
      throw AidAuthenticationError('accessToken is required');
    }
    final endpoint = requireEndpoint(await discovery(), 'userinfo_endpoint');
    final scheme =
        tokenType?.toLowerCase() == 'dpop' ? 'DPoP' : 'Bearer';
    final HttpResponse response;
    try {
      response = await requestWithRetry(
        _transport,
        AidHttpRequest(
          'GET',
          endpoint,
          headers: {
            ..._dpopHeaders('GET', endpoint, accessToken: accessToken),
            'Authorization': '$scheme $accessToken',
            'Accept': 'application/json',
          },
          timeout: secondsToDuration(config.requestTimeoutSeconds),
        ),
        retry: const RetryPolicy(maxRetries: 1),
      );
    } on Exception catch (error) {
      throw AidAuthenticationError('UserInfo request failed',
          cause: error, retryable: true);
    }
    if (!response.isSuccess) {
      throw AidAuthenticationError(
          'UserInfo request failed: HTTP ${response.status}',
          retryable: isRetryableStatus(response.status));
    }
    try {
      return userFromClaims(response.jsonObject());
    } on FormatException catch (error) {
      throw AidAuthenticationError(
          'UserInfo response was not a valid JSON object with "sub"',
          cause: error);
    }
  }

  Future<AidTokens> _requestTokens(Map<String, Object?> document,
      Map<String, String> form, String failureMessage,
      {String? previousRefreshToken}) async {
    final credentials =
        base64.encode(utf8.encode('${config.clientId}:${config.clientSecret}'));
    try {
      return await requestTokens(
        _transport,
        requireEndpoint(document, 'token_endpoint'),
        form,
        timeoutSeconds: config.requestTimeoutSeconds,
        failureMessage: failureMessage,
        previousRefreshToken: previousRefreshToken,
        headers: {
          'Authorization': 'Basic $credentials',
          ..._dpopHeaders(
              'POST', requireEndpoint(document, 'token_endpoint')),
        },
      );
    } on AidError catch (error) {
      _logger.warn('token.failed', failureMessage, {'error': error});
      rethrow;
    }
  }

  /// DPoP proof headers for one request, or none when DPoP is disabled.
  ///
  /// Keys are created lazily and kept only in memory; a creation failure is
  /// remembered and rethrown as a token error on every use.
  Map<String, String> _dpopHeaders(String method, String url,
      {String? accessToken}) {
    if (!config.dpop) {
      return const {};
    }
    final error = _dpopError;
    if (error != null) {
      throw AidTokenError('Failed to create a DPoP proof', cause: error);
    }
    try {
      final key = _dpopKey ??= createDpopKeyPair();
      return {
        'DPoP': key.createDpopProof(method, url, accessToken: accessToken),
      };
    } on AidError {
      rethrow;
    } catch (error) {
      _dpopError = error;
      throw AidTokenError('Failed to create a DPoP proof', cause: error);
    }
  }
}
