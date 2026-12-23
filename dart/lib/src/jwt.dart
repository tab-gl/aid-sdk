/// ID token verification against the provider's key set.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'errors.dart';
import 'http.dart';
import 'internal/encoding.dart';
import 'internal/host_policy.dart';
import 'internal/signature.dart';
import 'internal/url.dart';
import 'redirect.dart';

/// Asymmetric algorithms only. `none` and `HS*` are never accepted.
const defaultAllowedSigningAlgorithms = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
];

/// Headers that let a token choose its own key or change its own processing.
const _forbiddenHeaders = ['jwk', 'jku', 'x5u', 'x5c', 'crit'];

/// Intersect the algorithms a provider advertises with the allowlist.
///
/// Symmetric algorithms and `none` are dropped even when the caller lists them.
List<String> resolveSigningAlgorithms(Object? advertised,
    [List<String>? allowed]) {
  final allowlist = [
    for (final algorithm in allowed ?? defaultAllowedSigningAlgorithms)
      if (defaultAllowedSigningAlgorithms.contains(algorithm)) algorithm,
  ];
  if (allowlist.isEmpty) {
    throw AidTokenError(
        'No acceptable ID token signing algorithm is configured; only asymmetric algorithms are supported');
  }
  if (advertised is! List<Object?> || advertised.isEmpty) {
    return allowlist;
  }
  final accepted = [
    for (final algorithm in advertised)
      if (algorithm is String && allowlist.contains(algorithm)) algorithm,
  ];
  if (accepted.isEmpty) {
    throw AidTokenError(
        'The identity provider does not advertise an ID token signing algorithm this SDK accepts');
  }
  return accepted;
}

typedef _JwksEntry = ({List<Map<String, Object?>> keys, Duration fetchedAt});

/// Bounded JWKS cache, keyed by URI.
///
/// A forced refresh within the cooldown returns the cached keys, so forged
/// tokens cannot turn the client into a load generator.
final class JwksCache {
  JwksCache({
    this.cooldownSeconds = 5,
    this.timeoutSeconds = 10,
    AidHttpTransport? transport,
    Duration Function()? elapsed,
  })  : _transport = transport ?? IoHttpTransport(),
        _elapsed = elapsed ?? _monotonic();

  static const maxEntries = 16;

  final num cooldownSeconds;
  final num timeoutSeconds;
  final AidHttpTransport _transport;
  final Duration Function() _elapsed;
  final Map<String, _JwksEntry> _entries = {};
  final Map<String, Future<List<Map<String, Object?>>>> _inFlight = {};

  static Duration Function() _monotonic() {
    final watch = Stopwatch()..start();
    return () => watch.elapsed;
  }

  int get size => _entries.length;

  Future<List<Map<String, Object?>>> getKeys(String jwksUri,
      {bool forceRefresh = false}) async {
    _assertSafeUri(jwksUri);
    final cached = _entries[jwksUri];
    if (cached != null) {
      final age = _elapsed() - cached.fetchedAt;
      if (!forceRefresh || age.inMilliseconds < cooldownSeconds * 1000) {
        return cached.keys;
      }
    }
    return _inFlight[jwksUri] ??= _refresh(jwksUri).whenComplete(() {
      _inFlight.remove(jwksUri);
    });
  }

  void clear([String? jwksUri]) =>
      jwksUri == null ? _entries.clear() : _entries.remove(jwksUri);

  Future<List<Map<String, Object?>>> _refresh(String jwksUri) async {
    final keys = await _fetch(jwksUri);
    _entries.remove(jwksUri);
    if (_entries.length >= maxEntries) {
      _entries.remove(_entries.keys.first);
    }
    _entries[jwksUri] = (keys: keys, fetchedAt: _elapsed());
    return keys;
  }

  Future<List<Map<String, Object?>>> _fetch(String jwksUri) async {
    final HttpResponse response;
    try {
      response = await requestWithRetry(
        _transport,
        AidHttpRequest(
          'GET',
          jwksUri,
          headers: const {'Accept': 'application/json'},
          timeout: secondsToDuration(timeoutSeconds),
        ),
        retry: const RetryPolicy(maxRetries: 1),
      );
    } on Exception catch (error) {
      throw AidTokenError('Failed to fetch JWKS from $jwksUri',
          cause: error, retryable: true);
    }
    if (!response.isSuccess) {
      throw AidTokenError('JWKS request failed: HTTP ${response.status}',
          retryable: isRetryableStatus(response.status));
    }
    final Object? keys;
    try {
      keys = response.jsonObject()['keys'];
    } on FormatException catch (error) {
      throw AidTokenError('JWKS response is not a valid JSON object',
          cause: error);
    }
    if (keys is! List<Object?>) {
      throw AidTokenError('JWKS response is missing a "keys" array');
    }
    return List.unmodifiable(keys.whereType<Map<String, Object?>>());
  }

  static void _assertSafeUri(String jwksUri) {
    if (hasObfuscatedHost(jwksUri)) {
      throw AidTokenError(
          'JWKS URI contains an obfuscated, non-canonical, or prohibited host');
    }
    final url = AidUrl.parse(jwksUri);
    if (url == null || !url.isSecure) {
      throw AidTokenError('JWKS URI is not a valid HTTPS URL');
    }
    if (isProhibitedHost(url.host)) {
      throw AidTokenError(
          'JWKS URI must not point to a prohibited private, link-local, or metadata host');
    }
    if (url.userInfo != null || url.fragment != null) {
      throw AidTokenError(
          'JWKS URI must not contain user information or a fragment');
    }
  }
}

final _defaultJwksCache = JwksCache();

/// Clear the cache that [verifyIdToken] uses when it is given none.
void clearJwksCache([String? jwksUri]) => _defaultJwksCache.clear(jwksUri);

/// Verify the signature of an ID token and validate its claims.
///
/// Returns the verified claims. [now] is epoch seconds, the current time by
/// default.
Future<Map<String, Object?>> verifyIdToken({
  required String idToken,
  required String jwksUri,
  required String issuer,
  required String audience,
  String? nonce,
  bool nonceRequired = true,
  int clockToleranceSeconds = 60,
  int? maxAgeSeconds,
  List<String>? algorithms,
  JwksCache? jwksCache,
  num? now,
}) async {
  final parts = idToken.split('.');
  if (parts.length != 3) {
    throw AidTokenError('ID token is not a valid compact JWS');
  }
  final Map<String, Object?> header;
  final Map<String, Object?> payload;
  final Uint8List signature;
  try {
    header = decodeJsonObject(utf8.decode(base64UrlDecode(parts[0])));
    payload = decodeJsonObject(utf8.decode(base64UrlDecode(parts[1])));
    signature = base64UrlDecode(parts[2]);
  } on FormatException {
    // The parser error quotes the token, so it is not kept as the cause.
    throw AidTokenError('ID token header or payload could not be decoded');
  }
  for (final name in _forbiddenHeaders) {
    if (header.containsKey(name)) {
      throw AidTokenError(
          'ID token header contains unsupported "$name" parameter');
    }
  }
  final algorithm = header['alg'];
  if (algorithm is! String ||
      !resolveSigningAlgorithms(null, algorithms).contains(algorithm)) {
    throw AidTokenError('ID token signing algorithm is not allowed');
  }
  final keyId = header['kid'];
  final signingInput =
      Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}'));
  final cache = jwksCache ?? _defaultJwksCache;

  Future<bool> matchesAnyKey(List<Map<String, Object?>> keys) => _matchesAnyKey(
      keys, keyId is String ? keyId : null, algorithm, signingInput, signature);

  // An unknown key usually means the provider rotated its keys, so refetch once.
  final cached = await cache.getKeys(jwksUri);
  if (!await matchesAnyKey(cached)) {
    final fresh = await cache.getKeys(jwksUri, forceRefresh: true);
    if (identical(fresh, cached) || !await matchesAnyKey(fresh)) {
      throw AidTokenError('ID token signature verification failed');
    }
  }
  validateVerifiedIdTokenClaims(
    payload,
    issuer: issuer,
    audience: audience,
    nonce: nonce,
    nonceRequired: nonceRequired,
    clockToleranceSeconds: clockToleranceSeconds,
    maxAgeSeconds: maxAgeSeconds,
    now: now,
  );
  return payload;
}

/// Validate the claims of a token whose signature was already verified.
///
/// [now] is epoch seconds, the current time by default.
void validateVerifiedIdTokenClaims(
  Map<String, Object?> payload, {
  required String issuer,
  required String audience,
  String? nonce,
  bool nonceRequired = true,
  int clockToleranceSeconds = 60,
  int? maxAgeSeconds,
  num? now,
}) {
  final current = now ?? DateTime.now().millisecondsSinceEpoch / 1000;

  final tokenIssuer = payload['iss'];
  if (tokenIssuer is! String ||
      normalizeIssuer(tokenIssuer) != normalizeIssuer(issuer)) {
    throw AidTokenError('ID token issuer does not match the configured issuer');
  }

  final aud = payload['aud'];
  final audiences = aud is String ? [aud] : aud;
  if (audiences is! List<Object?> || !audiences.every((a) => a is String)) {
    throw AidTokenError('ID token is missing a valid "aud" claim');
  }
  if (!audiences.contains(audience)) {
    throw AidTokenError('ID token audience does not include this client');
  }
  final authorizedParty = payload['azp'];
  if (authorizedParty != null && authorizedParty != audience) {
    throw AidTokenError('ID token authorized party does not match this client');
  }
  if (audiences.length > 1 && authorizedParty == null) {
    throw AidTokenError(
        'ID token with multiple audiences must identify this client as authorized party');
  }
  final sub = payload['sub'];
  if (sub is! String || sub.isEmpty) {
    throw AidTokenError('ID token is missing "sub" claim');
  }

  final expires = _numericDate(payload, 'exp');
  if (expires == null) {
    throw AidTokenError('ID token is missing "exp" claim');
  }
  if (current >= expires + clockToleranceSeconds) {
    throw AidTokenError('ID token has expired');
  }
  final notBefore = _numericDate(payload, 'nbf');
  if (notBefore == null && payload['nbf'] != null) {
    throw AidTokenError('ID token "nbf" claim is invalid');
  }
  if (notBefore != null && current + clockToleranceSeconds < notBefore) {
    throw AidTokenError('ID token is not yet valid');
  }
  final issuedAt = _numericDate(payload, 'iat');
  if (issuedAt == null) {
    throw AidTokenError('ID token is missing a valid "iat" claim');
  }
  if (issuedAt > current + clockToleranceSeconds) {
    throw AidTokenError('ID token "iat" claim is in the future');
  }

  if (maxAgeSeconds != null) {
    if (maxAgeSeconds < 0) {
      throw AidTokenError('Requested max_age must be a non-negative integer');
    }
    final authTime = _numericDate(payload, 'auth_time');
    if (authTime == null) {
      throw AidTokenError(
          'ID token is missing a valid "auth_time" claim required by max_age');
    }
    if (authTime > current + clockToleranceSeconds ||
        current - authTime > maxAgeSeconds + clockToleranceSeconds) {
      throw AidTokenError(
          'ID token authentication time exceeds the requested max_age');
    }
  }

  if (nonce != null) {
    final tokenNonce = payload['nonce'];
    final matches = tokenNonce == null
        ? !nonceRequired
        : tokenNonce is String && constantTimeEquals(nonce, tokenNonce);
    if (!matches) {
      throw AidTokenError('ID token nonce mismatch');
    }
  }
}

/// A finite JSON number, or null.
num? _numericDate(Map<String, Object?> payload, String claim) =>
    switch (payload[claim]) {
      final num value when value.isFinite => value,
      _ => null,
    };

Future<bool> _matchesAnyKey(List<Map<String, Object?>> keys, String? keyId,
    String algorithm, Uint8List signingInput, Uint8List signature) async {
  final keyType = switch (algorithm.substring(0, 2)) {
    'RS' || 'PS' => 'RSA',
    'ES' => 'EC',
    _ => 'OKP',
  };
  for (final jwk in keys) {
    if (jwk['kty'] != keyType ||
        (jwk['use'] ?? 'sig') != 'sig' ||
        (jwk['alg'] ?? algorithm) != algorithm ||
        (keyId != null && jwk['kid'] != keyId)) {
      continue;
    }
    try {
      if (await verifySignature(jwk, algorithm, signingInput, signature)) {
        return true;
      }
    } catch (_) {
      // One malformed key must not hide a valid key later in the set.
    }
  }
  return false;
}
