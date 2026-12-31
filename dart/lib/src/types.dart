/// Data types shared by the clients. Times are epoch milliseconds unless noted.
library;

import 'logging.dart';
import 'storage.dart';

String? _string(Map<String, Object?> data, String key) =>
    switch (data[key]) { final String value => value, _ => null };

int? _integer(Map<String, Object?> data, String key) => switch (data[key]) {
      final num value when value.isFinite => value.toInt(),
      _ => null,
    };

/// Tokens issued by the provider.
final class AidTokens {
  const AidTokens({
    required this.accessToken,
    this.tokenType = 'Bearer',
    this.idToken,
    this.refreshToken,
    this.expiresIn,
    this.expiresAt,
    this.obtainedAt,
    this.scope,
  });

  /// Throws [FormatException] when the data is not a stored token set.
  factory AidTokens.fromJson(Map<String, Object?> data) {
    final accessToken = _string(data, 'accessToken') ?? '';
    if (accessToken.isEmpty) {
      throw const FormatException('Stored tokens are missing "accessToken"');
    }
    return AidTokens(
      accessToken: accessToken,
      tokenType: _string(data, 'tokenType') ?? 'Bearer',
      idToken: _string(data, 'idToken'),
      refreshToken: _string(data, 'refreshToken'),
      expiresIn: _integer(data, 'expiresIn'),
      expiresAt: _integer(data, 'expiresAt'),
      obtainedAt: _integer(data, 'obtainedAt'),
      scope: _string(data, 'scope'),
    );
  }

  final String accessToken;
  final String tokenType;
  final String? idToken;
  final String? refreshToken;

  /// Seconds, as the provider reported them.
  final int? expiresIn;
  final int? expiresAt;
  final int? obtainedAt;
  final String? scope;

  AidTokens withIdToken(String? idToken) => AidTokens(
        accessToken: accessToken,
        tokenType: tokenType,
        idToken: idToken,
        refreshToken: refreshToken,
        expiresIn: expiresIn,
        expiresAt: expiresAt,
        obtainedAt: obtainedAt,
        scope: scope,
      );

  /// The storage shape shared by every Ace ID SDK. It contains credentials.
  Map<String, Object?> toJson() => {
        'accessToken': accessToken,
        'tokenType': tokenType,
        if (idToken != null) 'idToken': idToken,
        if (refreshToken != null) 'refreshToken': refreshToken,
        if (expiresIn != null) 'expiresIn': expiresIn,
        if (expiresAt != null) 'expiresAt': expiresAt,
        if (obtainedAt != null) 'obtainedAt': obtainedAt,
        if (scope != null) 'scope': scope,
      };
}

/// The signed-in user.
final class AidUser {
  const AidUser({
    required this.sub,
    this.name,
    this.givenName,
    this.familyName,
    this.middleName,
    this.nickname,
    this.preferredUsername,
    this.username,
    this.email,
    this.emailVerified,
    this.picture,
    this.locale,
    this.extraClaims = const {},
  });

  /// Throws [FormatException] when `sub` is missing.
  factory AidUser.fromJson(Map<String, Object?> data) {
    final sub = _string(data, 'sub') ?? '';
    if (sub.isEmpty) {
      throw const FormatException('User is missing "sub"');
    }
    final verified = data['emailVerified'];
    final user = AidUser(
      sub: sub,
      name: _string(data, 'name'),
      givenName: _string(data, 'givenName'),
      familyName: _string(data, 'familyName'),
      middleName: _string(data, 'middleName'),
      nickname: _string(data, 'nickname'),
      preferredUsername: _string(data, 'preferredUsername'),
      username: _string(data, 'username'),
      email: _string(data, 'email'),
      emailVerified: verified is bool ? verified : null,
      picture: _string(data, 'picture'),
      locale: _string(data, 'locale'),
    );
    final known = user.toJson();
    return AidUser(
      sub: sub,
      name: user.name,
      givenName: user.givenName,
      familyName: user.familyName,
      middleName: user.middleName,
      nickname: user.nickname,
      preferredUsername: user.preferredUsername,
      username: user.username,
      email: user.email,
      emailVerified: user.emailVerified,
      picture: user.picture,
      locale: user.locale,
      // A value of an unexpected type stays available as an extra claim.
      extraClaims: Map.unmodifiable({
        for (final MapEntry(:key, :value) in data.entries)
          if (!known.containsKey(key)) key: value,
      }),
    );
  }

  final String sub;
  final String? name;
  final String? givenName;
  final String? familyName;
  final String? middleName;
  final String? nickname;
  final String? preferredUsername;
  final String? username;
  final String? email;
  final bool? emailVerified;
  final String? picture;
  final String? locale;

  /// Claims without a property of their own.
  final Map<String, Object?> extraClaims;

  /// The storage shape shared by every Ace ID SDK.
  Map<String, Object?> toJson() => {
        ...extraClaims,
        'sub': sub,
        if (name != null) 'name': name,
        if (givenName != null) 'givenName': givenName,
        if (familyName != null) 'familyName': familyName,
        if (middleName != null) 'middleName': middleName,
        if (nickname != null) 'nickname': nickname,
        if (preferredUsername != null) 'preferredUsername': preferredUsername,
        if (username != null) 'username': username,
        if (email != null) 'email': email,
        if (emailVerified != null) 'emailVerified': emailVerified,
        if (picture != null) 'picture': picture,
        if (locale != null) 'locale': locale,
      };
}

/// A verified user with the tokens issued to them.
final class AidSession {
  const AidSession({
    required this.user,
    required this.tokens,
    this.nonce,
    this.authTime,
    this.issuer,
    this.clientId,
  });

  /// Throws [FormatException] when the data is not a stored session.
  factory AidSession.fromJson(Map<String, Object?> data) {
    final user = data['user'];
    final tokens = data['tokens'];
    if (user is! Map<String, Object?> || tokens is! Map<String, Object?>) {
      throw const FormatException('Stored session is malformed');
    }
    return AidSession(
      user: AidUser.fromJson(user),
      tokens: AidTokens.fromJson(tokens),
      nonce: _string(data, 'nonce'),
      authTime: _integer(data, 'authTime'),
      issuer: _string(data, 'issuer'),
      clientId: _string(data, 'clientId'),
    );
  }

  final AidUser user;
  final AidTokens tokens;
  final String? nonce;

  /// Epoch seconds at which the user last signed in at the provider.
  final int? authTime;
  final String? issuer;
  final String? clientId;

  /// The storage shape shared by every Ace ID SDK. It contains credentials.
  Map<String, Object?> toJson() => {
        'user': user.toJson(),
        'tokens': tokens.toJson(),
        if (nonce != null) 'nonce': nonce,
        if (authTime != null) 'authTime': authTime,
        if (issuer != null) 'issuer': issuer,
        if (clientId != null) 'clientId': clientId,
      };
}

enum AidSessionStatus {
  authenticated('authenticated'),
  unauthenticated('unauthenticated'),
  refreshing('refreshing'),
  expired('expired'),
  refreshFailed('refresh-failed');

  const AidSessionStatus(this.value);

  /// The name used by every Ace ID SDK.
  final String value;
}

enum AidSessionHealth {
  valid('valid'),
  expiring('expiring'),
  expired('expired'),
  unknown('unknown'),
  unauthenticated('unauthenticated'),
  refreshFailed('refresh-failed');

  const AidSessionHealth(this.value);

  /// The name used by every Ace ID SDK.
  final String value;
}

/// The authentication state at one moment.
final class AidSessionState {
  const AidSessionState(
    this.status, {
    this.session,
    this.expiryUnknown = false,
    this.error,
  });

  final AidSessionStatus status;
  final AidSession? session;

  /// Whether the provider did not say when the access token expires.
  final bool expiryUnknown;

  /// Why the last refresh failed, when [status] is `refreshFailed`.
  final Object? error;
}

/// Session metadata without credentials.
final class AidSessionInfo {
  const AidSessionInfo({
    required this.status,
    required this.health,
    required this.authenticated,
    required this.issuer,
    required this.clientId,
    this.subject,
    this.scopes = const [],
    this.expiresAt,
    this.obtainedAt,
    this.remainingMs,
    this.expiryUnknown = false,
    this.hasRefreshToken = false,
    this.hasIdToken = false,
    this.authTime,
    this.secondsRemaining,
    this.canRefresh = false,
    this.expiringSoon = false,
  });

  final AidSessionStatus status;
  final AidSessionHealth health;
  final bool authenticated;
  final String issuer;
  final String clientId;
  final String? subject;
  final List<String> scopes;
  final int? expiresAt;
  final int? obtainedAt;
  final int? remainingMs;
  final bool expiryUnknown;
  final bool hasRefreshToken;
  final bool hasIdToken;

  /// Epoch seconds.
  final int? authTime;

  /// Whole seconds until the access token expires, or null when the expiry
  /// is unknown. Zero once the token has expired.
  final int? secondsRemaining;

  /// Whether a refresh token can renew the session without signing in again.
  final bool canRefresh;

  /// Whether the access token expires within the configured warning window.
  final bool expiringSoon;

  Map<String, Object?> toJson() => {
        'status': status.value,
        'health': health.value,
        'authenticated': authenticated,
        'issuer': issuer,
        'clientId': clientId,
        'subject': subject,
        'scopes': scopes,
        'expiresAt': expiresAt,
        'obtainedAt': obtainedAt,
        'remainingMs': remainingMs,
        'expiryUnknown': expiryUnknown,
        'hasRefreshToken': hasRefreshToken,
        'hasIdToken': hasIdToken,
        'authTime': authTime,
        'secondsRemaining': secondsRemaining,
        'canRefresh': canRefresh,
        'expiringSoon': expiringSoon,
      };
}

/// Options for one authorization request.
final class AidAuthorizationOptions {
  const AidAuthorizationOptions({
    this.prompt,
    this.loginHint,
    this.maxAge,
    this.acrValues,
    this.uiLocales,
    this.additionalParameters = const {},
    this.returnTo,
  });

  /// `login`, `consent`, `select_account` or `none`.
  final List<String>? prompt;
  final String? loginHint;

  /// Seconds. The ID token's `auth_time` is checked against it.
  final int? maxAge;
  final List<String>? acrValues;
  final List<String>? uiLocales;

  /// Must not name a parameter that the SDK sets itself.
  final Map<String, String> additionalParameters;

  /// Where the application continues after sign-in.
  final String? returnTo;
}

/// A prepared authorization request. Only [authorizationUrl] may leave the app.
final class AidAuthorizationRequest {
  const AidAuthorizationRequest({
    required this.authorizationUrl,
    required this.state,
    required this.nonce,
    required this.codeVerifier,
    required this.codeChallenge,
  });

  final String authorizationUrl;
  final String state;
  final String nonce;
  final String codeVerifier;
  final String codeChallenge;
}

/// Protocol parameters read from a callback URL.
final class AidCallbackParams {
  const AidCallbackParams(
      {this.code, this.state, this.error, this.errorDescription, this.iss});

  final String? code;
  final String? state;
  final String? error;
  final String? errorDescription;
  final String? iss;
}

final class AidCallbackResult {
  const AidCallbackResult({required this.session, this.returnTo});

  final AidSession session;
  final String? returnTo;

  AidUser get user => session.user;
  AidTokens get tokens => session.tokens;
}

enum AidCheckStatus { pass, warn, fail }

/// The outcome of one configuration check.
final class AidConfigCheck {
  const AidConfigCheck(this.name, this.status, this.message);

  final String name;
  final AidCheckStatus status;
  final String message;
}

/// The outcome of every configuration check.
final class AidConfigReport {
  AidConfigReport(List<AidConfigCheck> checks)
      : checks = List.unmodifiable(checks);

  final List<AidConfigCheck> checks;

  bool get ok => _named(AidCheckStatus.fail).isEmpty;

  String get summary {
    final failures = _named(AidCheckStatus.fail);
    final warnings = _named(AidCheckStatus.warn);
    if (failures.isEmpty && warnings.isEmpty) {
      return 'All configuration checks passed.';
    }
    return [
      if (failures.isNotEmpty)
        '${failures.length} failing check(s): ${failures.join(', ')}',
      if (warnings.isNotEmpty)
        '${warnings.length} warning(s): ${warnings.join(', ')}',
    ].join('; ');
  }

  List<String> _named(AidCheckStatus status) => [
        for (final check in checks)
          if (check.status == status) check.name
      ];
}

/// Configuration of the public client.
final class AidConfig {
  const AidConfig({
    required this.issuer,
    required this.clientId,
    required this.redirectUri,
    this.scope = 'openid profile email',
    this.storage,
    this.transactionTtlMs = 10 * 60 * 1000,
    this.requestTimeoutSeconds = 10,
    this.discoveryCacheTtlSeconds = 300,
    this.leewaySeconds = 60,
    this.expiryWarningSeconds,
    this.clockSkewSeconds = 60,
    this.maxRetries = 2,
    this.debug = false,
    this.logger,
    this.additionalRedirectOrigins = const [],
    this.allowedSigningAlgorithms,
    this.storageKeyPrefix = 'aid',
    this.unknownExpiryRefreshIntervalMs = 60000,
    this.refreshAheadSeconds = 120,
    this.dpop = false,
  });

  final String issuer;
  final String clientId;

  /// HTTPS, HTTP on a loopback host, or a reverse-domain scheme such as
  /// `com.example.app:/callback`.
  final String redirectUri;
  final String scope;

  /// `MemoryStorage` when null, which does not survive a restart.
  final AidStorage? storage;
  final int transactionTtlMs;
  final num requestTimeoutSeconds;
  final num discoveryCacheTtlSeconds;

  /// How long before its expiry an access token is refreshed.
  final int leewaySeconds;

  /// How long before expiry a session counts as `expiring`; [leewaySeconds]
  /// when null.
  final int? expiryWarningSeconds;
  final int clockSkewSeconds;
  final int maxRetries;
  final bool debug;
  final AidLogSink? logger;
  final List<String> additionalRedirectOrigins;
  final List<String>? allowedSigningAlgorithms;
  final String storageKeyPrefix;
  final int unknownExpiryRefreshIntervalMs;

  /// Refresh this long before the access token expires when a state listener
  /// is attached. Zero keeps the eager behavior off for sessions that expire
  /// immediately; negative values are rejected.
  final int refreshAheadSeconds;

  /// Send RFC 9449 DPoP proofs on token and authorized requests.
  final bool dpop;

  /// The same configuration with another storage.
  AidConfig withStorage(AidStorage storage) => AidConfig(
        issuer: issuer,
        clientId: clientId,
        redirectUri: redirectUri,
        scope: scope,
        storage: storage,
        transactionTtlMs: transactionTtlMs,
        requestTimeoutSeconds: requestTimeoutSeconds,
        discoveryCacheTtlSeconds: discoveryCacheTtlSeconds,
        leewaySeconds: leewaySeconds,
        expiryWarningSeconds: expiryWarningSeconds,
        clockSkewSeconds: clockSkewSeconds,
        maxRetries: maxRetries,
        debug: debug,
        logger: logger,
        additionalRedirectOrigins: additionalRedirectOrigins,
        allowedSigningAlgorithms: allowedSigningAlgorithms,
        storageKeyPrefix: storageKeyPrefix,
        unknownExpiryRefreshIntervalMs: unknownExpiryRefreshIntervalMs,
        refreshAheadSeconds: refreshAheadSeconds,
        dpop: dpop,
      );
}

/// Configuration of the confidential client.
final class AidServerConfig {
  const AidServerConfig({
    required this.issuer,
    required this.clientId,
    required this.clientSecret,
    this.scope = 'openid profile email',
    this.requestTimeoutSeconds = 10,
    this.maxRetries = 2,
    this.debug = false,
    this.logger,
    this.allowedSigningAlgorithms,
    this.dpop = false,
  });

  final String issuer;
  final String clientId;
  final String clientSecret;
  final String scope;
  final num requestTimeoutSeconds;
  final int maxRetries;
  final bool debug;
  final AidLogSink? logger;
  final List<String>? allowedSigningAlgorithms;

  /// Send RFC 9449 DPoP proofs on token requests.
  final bool dpop;
}
