/// The public OpenID Connect client.
library;

import 'dart:async';
import 'dart:convert';

import 'device.dart';
import 'discovery.dart';
import 'dpop.dart';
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

  AidDpopKeyPair? _dpopKey;
  Object? _dpopError;

  /// At most one device poll runs at a time; the epoch and completer let
  /// [cancelDeviceAuthorization] interrupt the wait between polls.
  bool _devicePolling = false;
  int _deviceEpoch = 0;
  Completer<void>? _deviceCancelCompleter;

  Timer? _proactiveTimer;
  int _proactiveGeneration = 0;

  bool _lastSignOutRevoked = false;
  bool _destroyed = false;

  static int _systemClock() => DateTime.now().millisecondsSinceEpoch;

  void clearDiscoveryCache() => _discovery.clear();

  /// Build an authorization URL and store the pending transaction.
  Future<AidAuthorizationRequest> createAuthorizationRequest(
      [AidAuthorizationOptions options =
          const AidAuthorizationOptions()]) async {
    final extra = _normalizeOptions(options);
    final returnTo = normalizeReturnTo(
        options.returnTo, config.redirectUri, config.additionalRedirectOrigins);
    final document = await _discovery.get(_issuer);
    final endpoint = AidUrl.parse(
        requireEndpoint(document, 'authorization_endpoint'))!;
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

    final params = {
      ...extra,
      'response_type': 'code',
      'client_id': config.clientId,
      'redirect_uri': config.redirectUri,
      'scope': config.scope,
      'state': transaction.state,
      'nonce': transaction.nonce,
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
    };
    // RFC 9126: when the provider advertises PAR, the parameters travel in a
    // POST and the browser URL carries only the returned request reference.
    final pushedEndpoint = document['pushed_authorization_request_endpoint'];
    final authorizationUrl = pushedEndpoint is String &&
            pushedEndpoint.isNotEmpty
        ? endpoint.withQuery({
            'client_id': config.clientId,
            'request_uri': await _pushAuthorizationRequest(pushedEndpoint, params),
          })
        : endpoint.withQuery(params);

    _logger.info('signin.start', 'Starting authorization code flow with PKCE',
        {'issuer': _issuer});
    return AidAuthorizationRequest(
      authorizationUrl: authorizationUrl,
      state: transaction.state,
      nonce: transaction.nonce,
      codeVerifier: verifier,
      codeChallenge: challenge,
    );
  }

  /// Push the authorization parameters (RFC 9126) and return the request URI.
  ///
  /// A PAR POST is never retried: the pushed request is single-purpose state,
  /// and a lost response cannot be told apart from a consumed one.
  Future<String> _pushAuthorizationRequest(
      String parEndpoint, Map<String, String> params) async {
    final HttpResponse response;
    try {
      response = await postForm(
          _transport, parEndpoint, params, config.requestTimeoutSeconds);
    } on Exception catch (error) {
      throw AidTokenError('Pushed authorization request failed',
          cause: error, retryable: true);
    }
    final Map<String, Object?> payload;
    try {
      payload = response.jsonObject();
    } on FormatException catch (error) {
      throw AidTokenError(
          'Pushed authorization endpoint returned invalid JSON (HTTP ${response.status})',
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
        'Pushed authorization endpoint error: ${code ?? 'HTTP ${response.status}'}$description',
        oauthError: code,
      );
    }
    final requestUri = payload['request_uri'];
    if (requestUri is! String || requestUri.isEmpty) {
      throw AidTokenError(
          'Pushed authorization response is missing "request_uri"');
    }
    return requestUri;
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
    // An attached observer arms proactive refresh; with no session loaded
    // yet, the load arms it once the stored state is known.
    _armProactiveRefresh();
    if (_state.session == null) {
      unawaited(_armProactiveFromStorage());
    }
    return () {
      _stateListeners.remove(entry);
      if (_stateListeners.isEmpty) {
        _cancelProactiveRefresh();
      }
    };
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
  Future<String?> signOut({String? redirectTo, bool revoke = true}) async {
    _lastSignOutRevoked = false;
    final session = await getSession();
    await _clearSession('local');
    await cancelPendingAuthorization();
    _cancelDevicePoll();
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
    final revocationEndpoint = discovery['revocation_endpoint'];
    if (revoke && revocationEndpoint is String && refreshToken != null) {
      final endpoint = revocationEndpoint;
      _lastSignOutRevoked = await _revoke(endpoint, refreshToken);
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

  Future<String?> logout({String? redirectTo, bool revoke = true}) =>
      signOut(redirectTo: redirectTo, revoke: revoke);

  /// Whether the last sign-out actually revoked the refresh token.
  bool get lastSignOutRevoked => _lastSignOutRevoked;

  /// Start a device sign-in (RFC 8628).
  ///
  /// Show the person [AidDeviceAuthorization.formattedUserCode] at
  /// [AidDeviceAuthorization.verificationUri] (or the complete URI, which
  /// already carries the code), then wait with [pollDeviceToken].
  Future<AidDeviceAuthorization> requestDeviceAuthorization() async {
    _ensureOpen();
    final discovery = await _discovery.get(_issuer);
    final endpoint =
        requireEndpoint(discovery, 'device_authorization_endpoint');
    final HttpResponse response;
    try {
      response = await postForm(
        _transport,
        endpoint,
        {'client_id': config.clientId, 'scope': config.scope},
        config.requestTimeoutSeconds,
      );
    } on Exception catch (error) {
      throw AidTokenError('Device authorization request failed',
          cause: error, retryable: true);
    }
    final Map<String, Object?> payload;
    try {
      payload = response.jsonObject();
    } on FormatException catch (error) {
      throw AidTokenError(
          'Device authorization endpoint returned invalid JSON (HTTP ${response.status})',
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
        'Device authorization endpoint error: ${code ?? 'HTTP ${response.status}'}$description',
        oauthError: code,
        retryable: isRetryableStatus(response.status),
      );
    }
    return parseDeviceAuthorization(payload, nowMs: _nowMs());
  }

  /// Poll tokens for a device authorization until approval, denial, expiry or
  /// [cancelDeviceAuthorization].
  ///
  /// `authorization_pending` keeps waiting, `slow_down` adds five seconds to
  /// the interval (RFC 8628 section 3.5), and `access_denied` /
  /// `expired_token` are terminal typed token errors carrying the OAuth code.
  /// [onPoll] reports every transition. [intervalSeconds] overrides the
  /// provider's interval, mainly for tests.
  Future<AidSession> pollDeviceToken(
    AidDeviceAuthorization authorization, {
    void Function(AidDevicePollUpdate update)? onPoll,
    num? intervalSeconds,
  }) async {
    _ensureOpen();
    if (_devicePolling) {
      throw AidAuthenticationError(
          'Device authorization polling is already in progress');
    }
    var interval =
        (intervalSeconds ?? authorization.intervalSeconds).toDouble();
    if (!interval.isFinite || interval <= 0) {
      throw AidConfigurationError('intervalSeconds must be positive');
    }
    _devicePolling = true;
    final epoch = ++_deviceEpoch;
    final completer = Completer<void>();
    _deviceCancelCompleter = completer;
    final sessionEpoch = _sessionEpoch;
    try {
      final discovery = await _discovery.get(_issuer);
      final tokenUrl = requireEndpoint(discovery, 'token_endpoint');
      while (true) {
        _throwIfDeviceCancelled(epoch);
        if (_nowMs() >= authorization.expiresAt) {
          throw AidTokenError('Device authorization expired',
              oauthError: 'expired_token');
        }
        final HttpResponse response;
        try {
          response = await postForm(
            _transport,
            tokenUrl,
            {
              'grant_type':
                  'urn:ietf:params:oauth:grant-type:device_code',
              'device_code': authorization.deviceCode,
              'client_id': config.clientId,
            },
            config.requestTimeoutSeconds,
            headers: _dpopHeaders('POST', tokenUrl),
          );
        } on Exception catch (error) {
          throw AidTokenError('Device token polling request failed',
              cause: error, retryable: true);
        }
        _throwIfDeviceCancelled(epoch);
        final Map<String, Object?> payload;
        try {
          payload = response.jsonObject();
        } on FormatException catch (error) {
          if (!response.isSuccess) {
            throw AidTokenError(
                'Token endpoint error: HTTP ${response.status}',
                retryable: isRetryableStatus(response.status));
          }
          throw AidTokenError(
              'Token endpoint returned invalid JSON (HTTP ${response.status})',
              cause: error);
        }
        if (!response.isSuccess) {
          final code = deviceErrorFromPayload(payload);
          if (code == 'authorization_pending' || code == 'slow_down') {
            if (code == 'slow_down') {
              interval += 5;
            }
            _notifyDevicePoll(
                onPoll,
                AidDevicePollUpdate(
                  status: code == 'slow_down'
                      ? AidDevicePollStatus.slowDown
                      : AidDevicePollStatus.pending,
                  intervalSeconds: interval,
                  expiresAt: authorization.expiresAt,
                ));
            _throwIfDeviceCancelled(epoch);
            if (_nowMs() >= authorization.expiresAt) {
              throw AidTokenError('Device authorization expired',
                  oauthError: 'expired_token');
            }
            if (await _deviceWait(
                Duration(milliseconds: (interval * 1000).round()), epoch)) {
              throw _deviceCancelledError();
            }
            continue;
          }
          final errorField = switch (payload['error']) {
            final String value => value,
            _ => null,
          };
          final description = switch (payload['error_description']) {
            final String value when value.isNotEmpty => ' - $value',
            _ => '',
          };
          throw AidTokenError(
            'Token endpoint error: ${errorField ?? 'HTTP ${response.status}'}$description',
            oauthError: errorField,
            retryable: isRetryableStatus(response.status),
          );
        }
        final tokens = normalizeTokenResponse(payload, nowMs: _nowMs());
        final idToken = tokens.idToken;
        if (idToken == null) {
          throw AidTokenError('Token response is missing "id_token"');
        }
        final claims = await _verifyClaims(discovery, idToken,
            nonce: null, nonceRequired: false);
        _throwIfDeviceCancelled(epoch);
        final session = await _writes.run(() async {
          if (_deviceEpoch != epoch || _sessionEpoch != sessionEpoch) {
            throw _deviceCancelledError();
          }
          final saved = await _write(AidSession(
            user: userFromClaims(claims),
            tokens: tokens,
            authTime: _authTime(claims),
          ));
          // A sign-out during the write removes the session next, so it wins.
          if (_deviceEpoch != epoch || _sessionEpoch != sessionEpoch) {
            throw _deviceCancelledError();
          }
          _startNewEpoch();
          _verifiedClaims = (idToken, claims);
          return saved;
        });
        _notifyDevicePoll(
            onPoll,
            AidDevicePollUpdate(
              status: AidDevicePollStatus.approvedOnPhone,
              intervalSeconds: interval,
              expiresAt: authorization.expiresAt,
            ));
        _updateState(session);
        _emit('login', {'session': session, 'method': 'device'});
        _logger.info(
            'device.completed',
            'Device authorization approved and ID token verified',
            {'subject': session.user.sub});
        return session;
      }
    } finally {
      if (_deviceEpoch == epoch) {
        _devicePolling = false;
        if (identical(_deviceCancelCompleter, completer)) {
          _deviceCancelCompleter = null;
        }
      }
    }
  }

  /// Stop an in-flight device poll. Returns whether one was running.
  bool cancelDeviceAuthorization() => _cancelDevicePoll();

  bool _cancelDevicePoll() {
    if (!_devicePolling) {
      return false;
    }
    _deviceEpoch++;
    _devicePolling = false;
    final completer = _deviceCancelCompleter;
    _deviceCancelCompleter = null;
    if (completer != null && !completer.isCompleted) {
      completer.complete();
    }
    return true;
  }

  static AidNetworkError _deviceCancelledError() => AidNetworkError(
      'Device authorization polling was cancelled',
      retryable: false);

  void _throwIfDeviceCancelled(int epoch) {
    if (epoch != _deviceEpoch) {
      throw _deviceCancelledError();
    }
  }

  /// Wait [delay] unless cancelled. Returns true when cancelled.
  Future<bool> _deviceWait(Duration delay, int epoch) async {
    final completer = _deviceCancelCompleter;
    if (completer == null) {
      await Future<void>.delayed(delay);
      return epoch != _deviceEpoch;
    }
    await Future.any<void>([Future<void>.delayed(delay), completer.future]);
    return epoch != _deviceEpoch || completer.isCompleted;
  }

  static void _notifyDevicePoll(
      void Function(AidDevicePollUpdate)? onPoll,
      AidDevicePollUpdate update) {
    if (onPoll == null) {
      return;
    }
    try {
      onPoll(update);
    } catch (_) {
      // An application callback must not break the authentication flow.
    }
  }

  void _ensureOpen() {
    if (_destroyed) {
      throw AidAuthenticationError('AidClient has been destroyed');
    }
  }

  /// Adopt tokens obtained elsewhere (a native browser, a backend).
  ///
  /// The ID token is verified against this client's issuer, audience and
  /// keys before anything is stored, so a token minted for another client is
  /// rejected. When [expectedUser] is given, its `sub` must match the token.
  Future<AidSession> importSession(AidTokens tokens,
      {AidUser? expectedUser}) async {
    _ensureOpen();
    if (tokens.accessToken.isEmpty) {
      throw AidTokenError('Imported tokens do not contain an access_token');
    }
    final idToken = tokens.idToken;
    if (idToken == null || idToken.isEmpty) {
      throw AidTokenError('Imported tokens do not contain an id_token');
    }
    final epoch = _sessionEpoch;
    final discovery = await _discovery.get(_issuer);
    final claims = await _verifyClaims(discovery, idToken,
        nonce: null, nonceRequired: false);
    if (expectedUser != null && claims['sub'] != expectedUser.sub) {
      throw AidTokenError(
          'Imported ID token subject does not match the expected user');
    }
    final stored = tokens.expiresAt == null && tokens.expiresIn != null
        ? AidTokens(
            accessToken: tokens.accessToken,
            tokenType: tokens.tokenType,
            idToken: tokens.idToken,
            refreshToken: tokens.refreshToken,
            expiresIn: tokens.expiresIn,
            expiresAt: _nowMs() + tokens.expiresIn! * 1000,
            obtainedAt: tokens.obtainedAt ?? _nowMs(),
            scope: tokens.scope,
          )
        : tokens;
    final session = await _writes.run(() async {
      if (_sessionEpoch != epoch) {
        throw _sessionEnded();
      }
      final saved = await _write(AidSession(
        user: userFromClaims(claims),
        tokens: stored,
        authTime: _authTime(claims),
      ));
      // A sign-out during the write removes the session next, so it wins.
      if (_sessionEpoch != epoch) {
        throw _sessionEnded();
      }
      _startNewEpoch();
      _verifiedClaims = (idToken, claims);
      return saved;
    });
    _updateState(session);
    _emit('login', {'session': session, 'method': 'import'});
    return session;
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
        'DPoP': key.createDpopProof(method, url,
            accessToken: accessToken, nowMs: _nowMs()),
      };
    } on AidError {
      rethrow;
    } catch (error) {
      _dpopError = error;
      throw AidTokenError('Failed to create a DPoP proof', cause: error);
    }
  }

  /// Load the stored session after subscribing so proactive refresh can be
  /// armed, without emitting a derived state: the subscriber already
  /// received the current state above, and replaying a derived 'expired'
  /// state here would change the established emission sequence. A later
  /// explicit load or state change emits normally (and re-arms in _setState).
  Future<void> _armProactiveFromStorage() async {
    final session = await getSession();
    if (session == null || _destroyed) {
      return;
    }
    final derived = rules.deriveSessionState(
      session,
      leewaySeconds: config.leewaySeconds,
      nowMs: _nowMs(),
    );
    if (derived.status != AidSessionStatus.authenticated) {
      return;
    }
    // Arm from the loaded session only: _state and its emission sequence
    // stay untouched, so a later explicit load still notifies subscribers.
    _proactiveGeneration++;
    _proactiveTimer?.cancel();
    _proactiveTimer = null;
    if (_destroyed || _stateListeners.isEmpty) {
      return;
    }
    _scheduleProactiveTimer(session);
  }

  /// Arm the proactive refresh timer for the current session.
  ///
  /// Fires only while a state listener is attached, so a headless client
  /// never keeps timers (or refresh loops) alive unobserved. The timer calls
  /// the single-flight [refresh]; a failure is already reported through the
  /// state, and the tick retries after a backoff instead of spinning.
  void _armProactiveRefresh() {
    _proactiveGeneration++;
    _proactiveTimer?.cancel();
    _proactiveTimer = null;
    if (_destroyed || _stateListeners.isEmpty) {
      return;
    }
    final session = _state.session;
    if (session == null || _state.status != AidSessionStatus.authenticated) {
      return;
    }
    _scheduleProactiveTimer(session);
  }

  void _scheduleProactiveTimer(AidSession session) {
    final expiresAt = session.tokens.expiresAt;
    if (expiresAt == null || expiresAt <= 0) {
      return;
    }
    final delayMs = expiresAt - config.refreshAheadSeconds * 1000 - _nowMs();
    final generation = _proactiveGeneration;
    _proactiveTimer = Timer(
      Duration(milliseconds: delayMs <= 0 ? 1000 : delayMs),
      () => unawaited(_proactiveTick(generation)),
    );
  }

  void _cancelProactiveRefresh() {
    _proactiveGeneration++;
    _proactiveTimer?.cancel();
    _proactiveTimer = null;
  }

  Future<void> _proactiveTick(int generation) async {
    if (generation != _proactiveGeneration || _stateListeners.isEmpty) {
      return;
    }
    try {
      await refresh();
    } catch (_) {
      if (generation != _proactiveGeneration || _stateListeners.isEmpty) {
        return;
      }
      _proactiveTimer = Timer(
        const Duration(seconds: 30),
        () => unawaited(_proactiveTick(generation)),
      );
    }
  }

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
    Future<HttpResponse> send(String? token, String tokenType) =>
        requestWithRetry(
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
                    ..._dpopHeaders(method.toUpperCase(), url,
                        accessToken: token),
                    'Authorization':
                        '${tokenType.toLowerCase() == 'dpop' ? 'DPoP' : 'Bearer'} $token',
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
    final tokenType = token == null
        ? 'Bearer'
        : (await getSession())?.tokens.tokenType ?? 'Bearer';
    final response = await send(token, tokenType);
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
    if (refreshed == token) {
      return response;
    }
    final refreshedType =
        (await getSession())?.tokens.tokenType ?? tokenType;
    return send(refreshed, refreshedType);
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

  /// Remove every listener and cached claim, stop timers and any device
  /// poll. The stored session is kept.
  void destroy() {
    _destroyed = true;
    _cancelProactiveRefresh();
    _cancelDevicePoll();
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
    final tokenUrl = requireEndpoint(discovery, 'token_endpoint');
    final tokens = await requestTokens(
      _transport,
      tokenUrl,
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
      headers: _dpopHeaders('POST', tokenUrl),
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
    final tokenUrl = requireEndpoint(discovery, 'token_endpoint');
    final tokens = await requestTokens(
      _transport,
      tokenUrl,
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
      headers: _dpopHeaders('POST', tokenUrl),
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
            ..._dpopHeaders('GET', endpoint, accessToken: accessToken),
            'Authorization':
                '${session.tokens.tokenType.toLowerCase() == 'dpop' ? 'DPoP' : 'Bearer'} $accessToken',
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

  /// Revoke one refresh token. Returns whether the provider accepted it;
  /// failures are logged, never thrown, because the local session is already
  /// cleared by the time this runs.
  Future<bool> _revoke(String endpoint, String refreshToken) async {
    try {
      final response = await postForm(
        _transport,
        endpoint,
        {
          'token': refreshToken,
          'client_id': config.clientId,
          'token_type_hint': 'refresh_token',
        },
        config.requestTimeoutSeconds,
        headers: _dpopHeaders('POST', endpoint),
      );
      if (!response.isSuccess) {
        _logger.warn('logout.revoke_failed',
            'Token revocation failed; local session cleared');
        return false;
      }
      return true;
    } on Exception {
      _logger.warn('logout.revoke_failed',
          'Token revocation failed; local session cleared');
      return false;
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
    _armProactiveRefresh();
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
