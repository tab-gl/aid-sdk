/// The public OpenID Connect client.
library;

import 'dart:async';
import 'dart:convert';

import 'discovery.dart';
import 'errors.dart';
import 'http.dart';
import 'internal/encoding.dart';
import 'internal/mutex.dart';
import 'internal/url.dart';
import 'jwt.dart';
import 'logging.dart';
import 'oidc.dart';
import 'pkce.dart';
import 'redirect.dart';
import 'session.dart' as rules;
import 'storage.dart';
import 'types.dart';

final _controlCharacter = RegExp(r'[\x00-\x1f\x7f]');
final _listValue = RegExp(r'^[^\x00-\x20\x7f]+$');
final _parameterName = RegExp(r'^[A-Za-z][A-Za-z0-9_.:-]*$');

typedef AidStateListener = void Function(AidSessionState state);
typedef AidEventListener = void Function(Map<String, Object?> payload);

/// A sign-in that was started and not completed.
final class _Transaction {
  const _Transaction({
    required this.state,
    required this.nonce,
    required this.codeVerifier,
    required this.redirectUri,
    required this.createdAt,
    this.maxAgeSeconds,
    this.returnTo,
  });

  factory _Transaction.fromJson(
      Map<String, Object?> data, List<String> additionalOrigins) {
    String text(String name) => switch (data[name]) {
          final String value when value.isNotEmpty => value,
          _ => throw FormatException('Transaction is missing "$name"'),
        };
    final createdAt = data['createdAt'];
    if (createdAt is! num || !createdAt.isFinite) {
      throw const FormatException('Transaction is missing "createdAt"');
    }
    final maxAge = data['maxAgeSeconds'];
    final returnTo = data['returnTo'];
    final redirectUri = text('redirectUri');
    return _Transaction(
      state: text('state'),
      nonce: text('nonce'),
      codeVerifier: text('codeVerifier'),
      redirectUri: redirectUri,
      createdAt: createdAt.toInt(),
      maxAgeSeconds: maxAge is num && maxAge.isFinite ? maxAge.toInt() : null,
      // Storage may be writable by others, so the destination is checked again.
      returnTo: returnTo is String
          ? normalizeReturnTo(returnTo, redirectUri, additionalOrigins)
          : null,
    );
  }

  final String state;
  final String nonce;
  final String codeVerifier;
  final String redirectUri;
  final int createdAt;
  final int? maxAgeSeconds;
  final String? returnTo;

  Map<String, Object?> toJson() => {
        'state': state,
        'nonce': nonce,
        'codeVerifier': codeVerifier,
        'redirectUri': redirectUri,
        'createdAt': createdAt,
        if (maxAgeSeconds != null) 'maxAgeSeconds': maxAgeSeconds,
        if (returnTo != null) 'returnTo': returnTo,
      };
}

/// Public OIDC client: Authorization Code + PKCE (S256).
///
/// Create one per user session and keep it: concurrent refreshes are combined
/// inside one instance. Storage is asynchronous, so a new client reports
/// `unauthenticated` until [recoverSession] or another call has read it.
final class AidClient {
  /// Throws an [AidError] when the configuration is invalid.
  ///
  /// [nowMs] returns epoch milliseconds, the system clock by default.
  AidClient(
    this.config, {
    AidHttpTransport? transport,
    JwksCache? jwksCache,
    int Function()? nowMs,
  })  : _issuer = normalizeIssuer(config.issuer),
        _storage = config.storage ?? MemoryStorage(),
        _transport = transport ?? IoHttpTransport(),
        _nowMs = nowMs ?? _systemClock,
        _logger = createLogger(debug: config.debug, logger: config.logger),
        _sessionKey = '${config.storageKeyPrefix}:session',
        _transactionKey = '${config.storageKeyPrefix}:transaction' {
    final failures = [
      for (final check in validateAidConfig(config).checks)
        if (check.status == AidCheckStatus.fail)
          '${check.name}: ${check.message}',
    ];
    if (failures.isNotEmpty) {
      throw AidConfigurationError(
          'Invalid Ace ID configuration - ${failures.join(' ')}');
    }
    _discovery = createDiscoveryCache(
      _transport,
      ttlSeconds: config.discoveryCacheTtlSeconds,
      timeoutSeconds: config.requestTimeoutSeconds,
      maxRetries: config.maxRetries,
    );
    _jwksCache = jwksCache ??
        JwksCache(
            timeoutSeconds: config.requestTimeoutSeconds,
            transport: _transport);
  }

  final AidConfig config;
  final String _issuer;
  final AidStorage _storage;
  final AidHttpTransport _transport;
  final int Function() _nowMs;
  final AidLogger _logger;
  final String _sessionKey;
  final String _transactionKey;
  late final DiscoveryCache _discovery;
  late final JwksCache _jwksCache;

  /// Orders every write. Storage is asynchronous, and without it the write of a
  /// finished refresh could land after the removal of a later sign-out.
  final Mutex _writes = Mutex();
  final List<AidStateListener> _stateListeners = [];
  final Map<String, List<AidEventListener>> _eventListeners = {};

  AidSessionState _state =
      const AidSessionState(AidSessionStatus.unauthenticated);

  /// Incremented by every sign-in and sign-out, so work that started earlier
  /// cannot overwrite the result.
  int _sessionEpoch = 0;
  (String, Map<String, Object?>)? _verifiedClaims;
  Future<AidSession>? _refreshing;
  Future<AidUser>? _fetchingProfile;

  static int _systemClock() => DateTime.now().millisecondsSinceEpoch;

  void clearDiscoveryCache() => _discovery.clear();

  /// Build an authorization URL and store the pending transaction.
  Future<AidAuthorizationRequest> createAuthorizationRequest(
      [AidAuthorizationOptions options =
          const AidAuthorizationOptions()]) async {
    final extra = _normalizeOptions(options);
    final returnTo = normalizeReturnTo(
        options.returnTo, config.redirectUri, config.additionalRedirectOrigins);
    final endpoint = AidUrl.parse(requireEndpoint(
        await _discovery.get(_issuer), 'authorization_endpoint'))!;
    final verifier = createCodeVerifier();
    final challenge = createCodeChallenge(verifier);
    final transaction = _Transaction(
      state: randomString(),
      nonce: randomString(),
      codeVerifier: verifier,
      redirectUri: config.redirectUri,
      createdAt: _nowMs(),
      maxAgeSeconds: options.maxAge,
      returnTo: returnTo,
    );
    await _writes.run(() => _store(_transactionKey, transaction.toJson(),
        'Failed to persist authorization transaction'));

    _logger.info('signin.start', 'Starting authorization code flow with PKCE',
        {'issuer': _issuer});
    return AidAuthorizationRequest(
      authorizationUrl: endpoint.withQuery({
        ...extra,
        'response_type': 'code',
        'client_id': config.clientId,
        'redirect_uri': config.redirectUri,
        'scope': config.scope,
        'state': transaction.state,
        'nonce': transaction.nonce,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
      }),
      state: transaction.state,
      nonce: transaction.nonce,
      codeVerifier: verifier,
      codeChallenge: challenge,
    );
  }

  /// Whether a sign-in was started and its callback has not been handled.
  Future<bool> hasPendingAuthorization() async {
    final transaction = await _writes.run(_loadTransaction);
    return transaction != null && !_isExpired(transaction);
  }

  /// Forget a sign-in that the user abandoned.
  Future<void> cancelPendingAuthorization() =>
      _writes.run(() => _remove(_transactionKey));

  /// Complete a sign-in: validate the callback, exchange the code, verify the
  /// ID token and store the session.
  Future<AidCallbackResult> handleCallback(String callbackUrl) async {
    assertCallbackUrl(callbackUrl, config.redirectUri,
        additionalOrigins: config.additionalRedirectOrigins);
    final params = parseCallback(callbackUrl);
    if (params.iss case final iss? when !_isConfiguredIssuer(iss)) {
      throw AidCallbackError(
          'Callback issuer does not match the configured issuer');
    }
    final error = params.error ?? '';
    final code = params.code ?? '';
    final state = params.state ?? '';
    if (error.isNotEmpty && code.isNotEmpty) {
      throw AidCallbackError(
          'Callback contains both an "error" and a "code" parameter');
    }
    if (error.isEmpty && (code.isEmpty || state.isEmpty)) {
      throw AidCallbackError('Callback is missing "code" or "state" parameter');
    }
    final epoch = _sessionEpoch;
    // Matching and removing in one section makes the callback single-use, even
    // when the platform delivers it twice at once.
    final transaction = await _writes.run(() => _takeTransaction(state));
    final AidSession session;
    try {
      if (error.isNotEmpty) {
        final description = params.errorDescription ?? '';
        throw AidCallbackError('Authorization error: $error'
            '${description.isEmpty ? '' : ' - $description'}');
      }
      if (_isExpired(transaction)) {
        throw AidCallbackError(
            'Authorization transaction has expired or is invalid');
      }
      if (transaction.redirectUri != config.redirectUri) {
        throw AidCallbackError(
            'Authorization transaction redirect URI does not match this client');
      }
      session = await _exchangeCode(code, transaction, epoch);
    } on Exception catch (failure) {
      _emit('error', {'operation': 'callback', 'error': failure});
      _logger.warn('callback.failed', 'Authorization callback failed',
          {'error': failure});
      rethrow;
    }
    _updateState(session);
    _emit('login', {'session': session, 'method': 'redirect'});
    _logger.info(
        'callback.completed',
        'Authorization code exchanged and ID token verified',
        {'subject': session.user.sub});
    return AidCallbackResult(session: session, returnTo: transaction.returnTo);
  }

  /// The stored session, or null.
  ///
  /// A corrupt entry is removed. An entry of another issuer or client is
  /// ignored but kept, because it may belong to a client sharing the storage.
  Future<AidSession?> getSession() async {
    final String? raw;
    try {
      raw = await _storage.get(_sessionKey);
    } catch (error) {
      _logger.warn('session.storage_unavailable',
          'Failed to read session from storage', {'error': error});
      return null;
    }
    if (raw == null || raw.isEmpty) {
      return null;
    }
    final AidSession session;
    try {
      session = AidSession.fromJson(decodeJsonObject(raw));
    } on FormatException {
      await _discardCorruptSession(raw);
      return null;
    }
    if ((session.issuer ?? _issuer) != _issuer ||
        (session.clientId ?? config.clientId) != config.clientId) {
      _logger.warn('session.tenant_mismatch',
          'Stored session belongs to another issuer or client and was ignored');
      return null;
    }
    return session;
  }

  Future<AidSession?> currentSession() => getSession();

  /// Whether a session is stored and its access token is known to be unexpired.
  Future<bool> isAuthenticated() async {
    final session = await getSession();
    return session != null &&
        rules.hasKnownExpiry(session.tokens) &&
        _nowMs() < session.tokens.expiresAt!;
  }

  Future<AidUser?> getUser() async => (await getSession())?.user;

  /// The stored access token, even if expired. Prefer [getValidAccessToken].
  Future<String?> getAccessToken() async =>
      (await getSession())?.tokens.accessToken;

  /// The last known state, without reading the storage.
  AidSessionState get state => _state;

  Future<AidSessionState> getAuthState() async {
    if (_state.status == AidSessionStatus.refreshing) {
      return _state;
    }
    final session = await getSession();
    if (_state.status == AidSessionStatus.refreshFailed &&
        session != null &&
        _state.session?.tokens.accessToken == session.tokens.accessToken) {
      return _state;
    }
    return _updateState(session);
  }

  /// Call [listener] with the current state, then on every change.
  ///
  /// Returns a function that removes the listener.
  void Function() onAuthStateChange(AidStateListener listener) {
    // A closure of its own, so one function can be registered twice.
    void entry(AidSessionState state) => listener(state);
    _stateListeners.add(entry);
    _notify([entry], _state);
    return () => _stateListeners.remove(entry);
  }

  /// Subscribe to `login`, `logout`, `refresh` or `error`.
  ///
  /// Returns a function that removes the listener.
  void Function() on(String event, AidEventListener listener) {
    void entry(Map<String, Object?> payload) => listener(payload);
    final listeners = _eventListeners.putIfAbsent(event, () => [])..add(entry);
    return () => listeners.remove(entry);
  }

  /// Subscribe to the next occurrence of an event.
  void Function() once(String event, AidEventListener listener) {
    late final void Function() remove;
    return remove = on(event, (payload) {
      remove();
      listener(payload);
    });
  }

  /// Session metadata without credentials.
  Future<AidSessionInfo> introspectSession() async {
    final state = await getAuthState();
    return rules.introspectSession(
      await getSession(),
      state,
      issuer: _issuer,
      clientId: config.clientId,
      expiryWarningSeconds: config.expiryWarningSeconds ?? config.leewaySeconds,
      nowMs: _nowMs(),
    );
  }

  /// ID token claims this instance has verified, or null. Never unverified
  /// claims.
  Future<Map<String, Object?>?> getIdTokenClaims() async {
    final idToken = (await getSession())?.tokens.idToken;
    final verified = _verifiedClaims;
    return idToken != null && verified != null && verified.$1 == idToken
        ? verified.$2
        : null;
  }

  /// ID token claims, verified against the provider's keys if needed.
  ///
  /// Null when no ID token is stored.
  Future<Map<String, Object?>?> getVerifiedIdTokenClaims() async {
    final session = await getSession();
    final idToken = session?.tokens.idToken;
    if (session == null || idToken == null) {
      return null;
    }
    return await getIdTokenClaims() ??
        await _verifySessionIdToken(await _discovery.get(_issuer), idToken,
            nonce: session.nonce, sub: session.user.sub);
  }

  /// Refresh the tokens. Concurrent calls share one request, and a sign-out
  /// during the refresh wins.
  Future<AidSession> refresh() {
    final running = _refreshing;
    if (running != null) {
      return running;
    }
    late final Future<AidSession> started;
    started = _refresh().whenComplete(() {
      // A sign-out may already have made room for a refresh of a new session.
      if (identical(_refreshing, started)) {
        _refreshing = null;
      }
    });
    return _refreshing = started;
  }

  Future<AidSession> refreshSession() => refresh();

  /// An access token that is valid for at least the leeway, refreshed if needed.
  ///
  /// Null when there is no session, or it expired and cannot be refreshed.
  Future<String?> getValidAccessToken({int? leewaySeconds}) async {
    final epoch = _sessionEpoch;
    final session = await getSession();
    if (session == null || !_needsRefresh(session, leewaySeconds)) {
      return session?.tokens.accessToken;
    }
    if (session.tokens.refreshToken == null) {
      if (_sessionEpoch == epoch) {
        await _clearSession('local');
      }
      return null;
    }
    return (await refresh()).tokens.accessToken;
  }

  /// Restore the session at startup, refreshing it if needed.
  ///
  /// A failed refresh returns null but keeps the session, so an offline start
  /// does not sign the user out.
  Future<AidSession?> recoverSession({int? leewaySeconds}) async {
    final session = await getSession();
    if (session == null || !_needsRefresh(session, leewaySeconds)) {
      _updateState(session);
      return session;
    }
    if (session.tokens.refreshToken == null) {
      _updateState(session);
      return null;
    }
    try {
      return await refresh();
    } on AidError catch (error) {
      _emit('error', {'operation': 'recovery', 'error': error});
      return null;
    }
  }

  /// Fetch the profile from the UserInfo endpoint and store it. Concurrent
  /// calls share one request.
  Future<AidUser> fetchUserProfile({bool useCachedSession = false}) async {
    if (useCachedSession) {
      return (await _requireSession()).user;
    }
    final running = _fetchingProfile;
    if (running != null) {
      return running;
    }
    late final Future<AidUser> started;
    started = _fetchUserProfile().whenComplete(() {
      if (identical(_fetchingProfile, started)) {
        _fetchingProfile = null;
      }
    });
    return _fetchingProfile = started;
  }

  /// Clear the local session, revoke the refresh token if possible, and return
  /// where to send the browser: the provider's logout page, or [redirectTo].
  ///
  /// The local session is cleared even when the provider cannot be reached.
  Future<String?> signOut({String? redirectTo}) async {
    final session = await getSession();
    await _clearSession('local');
    await cancelPendingAuthorization();
    final redirect = redirectTo == null
        ? null
        : validatePostLogoutRedirect(
            redirectTo, config.redirectUri, config.additionalRedirectOrigins);
    final Map<String, Object?> discovery;
    try {
      discovery = await _discovery.get(_issuer);
    } on AidError {
      return redirect;
    }
    final refreshToken = session?.tokens.refreshToken;
    if (discovery['revocation_endpoint'] case final String endpoint
        when refreshToken != null) {
      await _revoke(endpoint, refreshToken);
    }
    final logoutUrl = switch (discovery['end_session_endpoint']) {
      final String endpoint => AidUrl.parse(endpoint),
      _ => null,
    };
    _logger.info('logout.completed', 'Local session cleared',
        {'providerLogout': logoutUrl != null});
    final idToken = session?.tokens.idToken;
    return logoutUrl == null
        ? redirect
        : logoutUrl.withQuery({
            if (idToken != null) 'id_token_hint': idToken,
            if (redirect != null) 'post_logout_redirect_uri': redirect,
          });
  }

  Future<String?> logout({String? redirectTo}) =>
      signOut(redirectTo: redirectTo);

  /// Send a request, attaching the access token only to an allowed origin.
  ///
  /// The redirect URI's origin is allowed by default; a private-use redirect
  /// has none. On HTTP 401 the token is refreshed and the request sent once
  /// more, unless [retryOnUnauthorized] is false.
  Future<HttpResponse> authorizedRequest(
    String method,
    String url, {
    List<String>? allowedOrigins,
    Map<String, String> headers = const {},
    String? body,
    bool retryOnUnauthorized = true,
    num? timeoutSeconds,
    int maxBytes = defaultMaxResponseBytes,
  }) async {
    Future<HttpResponse> send(String? token) => requestWithRetry(
          _transport,
          AidHttpRequest(
            method,
            url,
            headers: token == null
                ? headers
                : {
                    for (final e in headers.entries)
                      if (e.key.toLowerCase() != 'authorization')
                        e.key: e.value,
                    'Authorization': 'Bearer $token',
                  },
            body: body,
            timeout: secondsToDuration(
                timeoutSeconds ?? config.requestTimeoutSeconds),
            maxBytes: maxBytes,
          ),
          retry: RetryPolicy.none,
        );
    final origins = {
      for (final origin in allowedOrigins ?? [config.redirectUri])
        if (AidUrl.parse(origin) case final url?) url.origin,
    };
    final target = AidUrl.parse(url);
    final permitted =
        target != null && target.isSecure && origins.contains(target.origin);
    final token = permitted ? await getValidAccessToken() : null;
    final response = await send(token);
    if (token == null || response.status != 401 || !retryOnUnauthorized) {
      return response;
    }
    final String refreshed;
    try {
      // Another request may have refreshed the token since this one was sent.
      final current = await getAccessToken();
      refreshed = current != null && current != token
          ? current
          : (await refresh()).tokens.accessToken;
    } on AidError {
      return response;
    }
    return refreshed == token ? response : send(refreshed);
  }

  /// Check the configuration against the live provider.
  Future<AidConfigReport> validateConfiguration() async {
    final checks = [...validateAidConfig(config).checks];
    void add(String name, bool ok, String pass, String fail) =>
        checks.add(AidConfigCheck(name,
            ok ? AidCheckStatus.pass : AidCheckStatus.fail, ok ? pass : fail));
    final Map<String, Object?> document;
    try {
      document = await _discovery.get(_issuer, forceRefresh: true);
    } on AidError catch (error) {
      add('discovery', false, '', 'Discovery failed: ${error.message}');
      return AidConfigReport(checks);
    }
    add('discovery', true, 'Discovery succeeded for $_issuer.', '');
    final methods = document['code_challenge_methods_supported'];
    add(
      'pkce-s256',
      methods == null || (methods is List<Object?> && methods.contains('S256')),
      'PKCE S256 is supported.',
      'The identity provider does not advertise PKCE S256.',
    );
    add('jwks', document['jwks_uri'] is String, 'JWKS endpoint present.',
        'jwks_uri is missing.');
    try {
      _signingAlgorithms(document);
      add('signing-algorithm', true,
          'Accepted asymmetric algorithm advertised.', '');
    } on AidError catch (error) {
      add('signing-algorithm', false, '', error.message);
    }
    return AidConfigReport(checks);
  }

  /// Remove every listener and cached claim. The stored session is kept.
  void destroy() {
    _stateListeners.clear();
    _eventListeners.clear();
    _verifiedClaims = null;
  }

  Future<AidSession> _requireSession() async =>
      await getSession() ??
      (throw AidAuthenticationError('No authenticated session exists'));

  Future<AidSession> _exchangeCode(
      String code, _Transaction transaction, int epoch) async {
    final discovery = await _discovery.get(_issuer);
    final tokens = await requestTokens(
      _transport,
      requireEndpoint(discovery, 'token_endpoint'),
      {
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': transaction.redirectUri,
        'client_id': config.clientId,
        'code_verifier': transaction.codeVerifier,
      },
      timeoutSeconds: config.requestTimeoutSeconds,
      failureMessage: 'Token endpoint request failed',
      nowMs: _nowMs(),
    );
    final idToken = tokens.idToken;
    if (idToken == null) {
      throw AidTokenError('Token response is missing "id_token"');
    }
    final claims = await _verifyClaims(discovery, idToken,
        nonce: transaction.nonce, maxAgeSeconds: transaction.maxAgeSeconds);
    return _writes.run(() async {
      if (_sessionEpoch != epoch) {
        throw AidCallbackError(
            'Another sign-in or sign-out finished while the callback was being processed');
      }
      final session = await _write(AidSession(
        user: userFromClaims(claims),
        tokens: tokens,
        nonce: transaction.nonce,
        authTime: _authTime(claims),
      ));
      // A sign-out during the write removes the session next, so it wins.
      if (_sessionEpoch != epoch) {
        throw AidCallbackError(
            'Sign-out occurred while the callback was being processed');
      }
      _startNewEpoch();
      _verifiedClaims = (idToken, claims);
      return session;
    });
  }

  Future<AidSession> _refresh() async {
    final epoch = _sessionEpoch;
    final session = await _requireSession();
    final refreshToken = session.tokens.refreshToken;
    if (refreshToken == null) {
      if (_sessionEpoch == epoch) {
        await _clearSession('local');
      }
      throw AidAuthenticationError(
          'The current session does not contain a refresh token');
    }
    if (_sessionEpoch == epoch) {
      _setState(AidSessionState(AidSessionStatus.refreshing, session: session));
    }
    final AidSession refreshed;
    try {
      refreshed = await _requestRefresh(session, refreshToken);
    } on AidError catch (error) {
      return _recoverFromFailedRefresh(session, epoch, error);
    }
    final AidSession saved;
    try {
      saved = await _replaceSession(refreshed, epoch);
    } on AidError {
      await _settleState();
      rethrow;
    }
    _updateState(saved);
    _emit('refresh', {
      'session': saved,
      'rotated': saved.tokens.refreshToken != refreshToken,
    });
    return saved;
  }

  Future<AidSession> _requestRefresh(
      AidSession session, String refreshToken) async {
    final discovery = await _discovery.get(_issuer);
    assertRefreshSupported(discovery);
    final scope = session.tokens.scope;
    final tokens = await requestTokens(
      _transport,
      requireEndpoint(discovery, 'token_endpoint'),
      {
        'grant_type': 'refresh_token',
        'refresh_token': refreshToken,
        'client_id': config.clientId,
        if (scope != null) 'scope': scope,
      },
      timeoutSeconds: config.requestTimeoutSeconds,
      failureMessage: 'Token refresh request failed',
      previousRefreshToken: refreshToken,
      nowMs: _nowMs(),
    );
    final idToken = tokens.idToken;
    if (idToken == null) {
      return AidSession(
        user: session.user,
        tokens: tokens.withIdToken(session.tokens.idToken),
        nonce: session.nonce,
        authTime: session.authTime,
      );
    }
    final claims = await _verifySessionIdToken(discovery, idToken,
        nonce: session.nonce, sub: session.user.sub);
    return AidSession(
      user: userFromClaims(claims),
      tokens: tokens,
      nonce: session.nonce,
      authTime: _authTime(claims) ?? session.authTime,
    );
  }

  Future<AidSession> _recoverFromFailedRefresh(
      AidSession session, int epoch, AidError error) async {
    final current = _sessionEpoch == epoch ? await getSession() : null;
    if (current == null || _sessionEpoch != epoch) {
      // The session ended or was replaced, so this failure is not about it.
      await _settleState();
      throw error;
    }
    final rejected =
        error is AidTokenError && error.oauthError == 'invalid_grant';
    if (rejected && _isRotationOf(current, session)) {
      // Another process rotated the token first. Its session is the valid one.
      _updateState(current);
      return current;
    }
    _emit('error', {'operation': 'refresh', 'error': error});
    if (rejected) {
      await _clearSession('invalid-grant');
    } else {
      _setState(AidSessionState(AidSessionStatus.refreshFailed,
          session: current, error: error));
    }
    throw error;
  }

  /// Whether [current] is the same user's session with newer tokens.
  static bool _isRotationOf(AidSession current, AidSession previous) =>
      current.user.sub == previous.user.sub &&
      (current.tokens.refreshToken != previous.tokens.refreshToken ||
          current.tokens.accessToken != previous.tokens.accessToken);

  Future<AidUser> _fetchUserProfile() async {
    final epoch = _sessionEpoch;
    final session = await _requireSession();
    final endpoint = (await _discovery.get(_issuer))['userinfo_endpoint'];
    if (endpoint is! String) {
      throw AidProfileError(
          'The identity provider does not advertise a userinfo_endpoint');
    }
    final accessToken = await getValidAccessToken();
    if (accessToken == null) {
      throw AidAuthenticationError(
          'No usable access token for the profile request');
    }
    final HttpResponse response;
    try {
      response = await requestWithRetry(
        _transport,
        AidHttpRequest(
          'GET',
          endpoint,
          headers: {
            'Authorization': 'Bearer $accessToken',
            'Accept': 'application/json',
          },
          timeout: secondsToDuration(config.requestTimeoutSeconds),
        ),
        retry: RetryPolicy(maxRetries: config.maxRetries),
      );
    } on Exception catch (error) {
      throw AidProfileError('UserInfo request failed',
          cause: error, retryable: true);
    }
    if (response.status == 401 || response.status == 403) {
      throw AidAuthenticationError(
          'UserInfo rejected the access token (HTTP ${response.status})');
    }
    if (!response.isSuccess) {
      throw AidProfileError('UserInfo request failed: HTTP ${response.status}',
          retryable: isRetryableStatus(response.status));
    }
    final AidUser user;
    try {
      user = userFromClaims(response.jsonObject());
    } on FormatException catch (error) {
      throw AidProfileError(
          'UserInfo response was not a valid JSON object with "sub"',
          cause: error);
    }
    // OpenID Connect Core 5.3.2: a different subject may be a substituted
    // response and must not be used.
    if (user.sub != session.user.sub) {
      throw AidAuthenticationError(
          'UserInfo subject does not match the current session');
    }
    final saved = await _writes.run(() async {
      // The tokens may have been refreshed meanwhile; only the user changes.
      final latest = await _sessionSince(epoch);
      return _write(AidSession(
        user: user,
        tokens: latest.tokens,
        nonce: latest.nonce,
        authTime: latest.authTime,
      ));
    });
    if (_sessionEpoch == epoch) {
      _updateState(saved);
    }
    return user;
  }

  /// Verify an ID token that must belong to the current user.
  ///
  /// The nonce is optional here: OpenID Connect Core 12.2 lets a refreshed ID
  /// token omit it.
  Future<Map<String, Object?>> _verifySessionIdToken(
      Map<String, Object?> discovery, String idToken,
      {required String? nonce, required String sub}) async {
    final claims = await _verifyClaims(discovery, idToken,
        nonce: nonce, nonceRequired: false);
    if (claims['sub'] != sub) {
      throw AidTokenError(
          'ID token subject does not match the current session');
    }
    _verifiedClaims = (idToken, claims);
    return claims;
  }

  Future<Map<String, Object?>> _verifyClaims(
    Map<String, Object?> discovery,
    String idToken, {
    required String? nonce,
    bool nonceRequired = true,
    int? maxAgeSeconds,
  }) async =>
      Map.unmodifiable(await verifyIdToken(
        idToken: idToken,
        jwksUri: requireEndpoint(discovery, 'jwks_uri'),
        issuer: _issuer,
        audience: config.clientId,
        nonce: nonce,
        nonceRequired: nonceRequired,
        clockToleranceSeconds: config.clockSkewSeconds,
        maxAgeSeconds: maxAgeSeconds,
        algorithms: _signingAlgorithms(discovery),
        jwksCache: _jwksCache,
        now: _nowMs() / 1000,
      ));

  List<String> _signingAlgorithms(Map<String, Object?> discovery) =>
      resolveSigningAlgorithms(
          discovery['id_token_signing_alg_values_supported'],
          config.allowedSigningAlgorithms);

  static int? _authTime(Map<String, Object?> claims) =>
      switch (claims['auth_time']) {
        final num value when value.isFinite => value.toInt(),
        _ => null,
      };

  bool _needsRefresh(AidSession session, int? leewaySeconds) {
    final leeway = leewaySeconds ?? config.leewaySeconds;
    if (leeway < 0) {
      throw AidConfigurationError('leewaySeconds must be non-negative');
    }
    return rules.shouldRefreshToken(
      session.tokens,
      leewaySeconds: leeway,
      unknownExpiryRefreshIntervalMs: config.unknownExpiryRefreshIntervalMs,
      nowMs: _nowMs(),
    );
  }

  Future<void> _revoke(String endpoint, String refreshToken) async {
    try {
      await postForm(
        _transport,
        endpoint,
        {
          'token': refreshToken,
          'client_id': config.clientId,
          'token_type_hint': 'refresh_token',
        },
        config.requestTimeoutSeconds,
      );
    } on Exception {
      _logger.warn('logout.revoke_failed',
          'Token revocation failed; local session cleared');
    }
  }

  /// Save refreshed tokens, unless the session they came from is gone.
  Future<AidSession> _replaceSession(AidSession next, int epoch) =>
      _writes.run(() async {
        final existing = await _sessionSince(epoch);
        if (existing.user.sub == next.user.sub &&
            (existing.tokens.obtainedAt ?? 0) > (next.tokens.obtainedAt ?? 0)) {
          // Slow work must not replace tokens that were issued after it started.
          return existing;
        }
        final saved = await _write(next);
        // A sign-out during the write removes the session next, so it wins.
        if (_sessionEpoch != epoch) {
          throw _sessionEnded();
        }
        return saved;
      });

  /// The stored session, if it is still the one that work started from. Call it
  /// inside [_writes].
  Future<AidSession> _sessionSince(int epoch) async {
    // Another process may have signed out; writing now would undo that.
    final session = await getSession();
    if (session == null || _sessionEpoch != epoch) {
      throw _sessionEnded();
    }
    return session;
  }

  static AidError _sessionEnded() => AidAuthenticationError(
      'Session ended or was replaced while the request was in progress');

  /// Write a session stamped with its issuer and client. Call it inside
  /// [_writes].
  Future<AidSession> _write(AidSession session) async {
    final stamped = AidSession(
      user: session.user,
      tokens: session.tokens,
      nonce: session.nonce,
      authTime: session.authTime,
      issuer: _issuer,
      clientId: config.clientId,
    );
    await _store(_sessionKey, stamped.toJson(), 'Failed to persist session');
    return stamped;
  }

  Future<void> _store(
      String key, Map<String, Object?> value, String failureMessage) async {
    try {
      await _storage.set(key, jsonEncode(value));
    } catch (error) {
      throw AidStorageError(failureMessage, cause: error);
    }
  }

  Future<void> _remove(String key) async {
    try {
      await _storage.remove(key);
    } catch (error) {
      throw AidStorageError('Failed to remove an entry from storage',
          cause: error);
    }
  }

  void _startNewEpoch() {
    _sessionEpoch++;
    // Later callers must not join work that belongs to the previous session.
    _refreshing = null;
    _fetchingProfile = null;
  }

  Future<void> _clearSession(String reason) async {
    _startNewEpoch();
    _verifiedClaims = null;
    try {
      await _writes.run(() => _remove(_sessionKey));
    } finally {
      _setState(const AidSessionState(AidSessionStatus.unauthenticated));
      _emit('logout', {'reason': reason});
    }
  }

  Future<void> _discardCorruptSession(String raw) async {
    try {
      // Another call may have replaced the entry since it was read.
      if (await _storage.get(_sessionKey) == raw) {
        await _storage.remove(_sessionKey);
      }
      _logger.warn(
          'session.corrupt', 'Stored session was invalid and was discarded');
    } catch (error) {
      _logger.warn('session.storage_unavailable',
          'Failed to remove a corrupt session', {'error': error});
    }
  }

  /// Leave the `refreshing` state after work that was overtaken.
  Future<void> _settleState() async => _updateState(await getSession());

  AidSessionState _updateState(AidSession? session) =>
      _setState(rules.deriveSessionState(session,
          leewaySeconds: config.leewaySeconds, nowMs: _nowMs()));

  AidSessionState _setState(AidSessionState next) {
    final previous = _state;
    if (previous.status == next.status &&
        previous.session?.tokens.accessToken ==
            next.session?.tokens.accessToken &&
        jsonEncode(previous.session?.user.toJson()) ==
            jsonEncode(next.session?.user.toJson())) {
      return previous;
    }
    _state = next;
    _notify([..._stateListeners], next);
    return next;
  }

  void _emit(String event, Map<String, Object?> payload) =>
      _notify([...?_eventListeners[event]], payload);

  static void _notify<T>(List<void Function(T)> listeners, T payload) {
    for (final listener in listeners) {
      try {
        listener(payload);
      } catch (_) {
        // An application listener must not break the authentication flow.
      }
    }
  }

  /// Match and remove the pending transaction. Call it inside [_writes].
  Future<_Transaction> _takeTransaction(String state) async {
    final transaction = await _loadTransaction();
    if (transaction == null) {
      throw AidCallbackError(
          'No authorization transaction found - the flow may have expired or been tampered with');
    }
    // A mismatch leaves the transaction in place, so a forged callback cannot
    // cancel a real sign-in.
    if (!constantTimeEquals(transaction.state, state)) {
      throw AidCallbackError(
          'OAuth state mismatch or invalid authorization transaction');
    }
    await _remove(_transactionKey);
    return transaction;
  }

  Future<_Transaction?> _loadTransaction() async {
    final String? raw;
    try {
      raw = await _storage.get(_transactionKey);
    } catch (error) {
      throw AidStorageError('Failed to read authorization transaction',
          cause: error);
    }
    if (raw == null || raw.isEmpty) {
      return null;
    }
    try {
      return _Transaction.fromJson(
          decodeJsonObject(raw), config.additionalRedirectOrigins);
    } on Exception {
      await _remove(_transactionKey);
      return null;
    }
  }

  bool _isExpired(_Transaction transaction) {
    final age = _nowMs() - transaction.createdAt;
    return age < 0 || age > config.transactionTtlMs;
  }

  bool _isConfiguredIssuer(String issuer) {
    try {
      return normalizeIssuer(issuer) == _issuer;
    } on AidError {
      return false;
    }
  }

  static Map<String, String> _normalizeOptions(
      AidAuthorizationOptions options) {
    final out = <String, String>{};
    final lists = {
      'prompt': options.prompt,
      'acr_values': options.acrValues,
      'ui_locales': options.uiLocales,
    };
    for (final MapEntry(key: name, value: values) in lists.entries) {
      if (values == null) {
        continue;
      }
      if (values.isEmpty || !values.every(_listValue.hasMatch)) {
        throw AidConfigurationError(
            '$name must contain non-empty space-free values');
      }
      out[name] = values.join(' ');
    }
    if (options.loginHint case final hint?) {
      if (hint.trim().isEmpty || _controlCharacter.hasMatch(hint)) {
        throw AidConfigurationError(
            'loginHint must be non-empty with no control characters');
      }
      out['login_hint'] = hint;
    }
    if (options.maxAge case final maxAge?) {
      if (maxAge < 0) {
        throw AidConfigurationError('maxAge must be a non-negative integer');
      }
      out['max_age'] = '$maxAge';
    }
    for (final MapEntry(key: name, :value)
        in options.additionalParameters.entries) {
      if (!_parameterName.hasMatch(name) ||
          reservedParameters.contains(name.toLowerCase())) {
        throw AidConfigurationError(
            'additionalParameters cannot override reserved parameter: $name');
      }
      if (value.isEmpty || _controlCharacter.hasMatch(value)) {
        throw AidConfigurationError(
            'additionalParameters.$name must be non-empty with no control characters');
      }
      out[name] = value;
    }
    return out;
  }
}
