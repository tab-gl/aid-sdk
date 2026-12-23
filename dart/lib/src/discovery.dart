/// OpenID Connect discovery: fetching, validation and caching.
library;

import 'errors.dart';
import 'http.dart';
import 'internal/host_policy.dart';
import 'internal/url.dart';
import 'redirect.dart';

const defaultDiscoveryCacheTtlSeconds = 300;

const _required = ['authorization_endpoint', 'token_endpoint'];
const _optional = [
  'userinfo_endpoint',
  'jwks_uri',
  'revocation_endpoint',
  'end_session_endpoint',
];

/// Fetch and validate the discovery document of an issuer.
Future<Map<String, Object?>> fetchDiscovery(
  String issuer, {
  num timeoutSeconds = 10,
  RetryPolicy retry = const RetryPolicy(),
  AidHttpTransport? transport,
}) async =>
    (await _fetch(
            issuer, timeoutSeconds, retry, transport ?? IoHttpTransport()))
        .$1;

Future<(Map<String, Object?>, HttpResponse)> _fetch(String issuer,
    num timeoutSeconds, RetryPolicy retry, AidHttpTransport transport) async {
  final normalized = normalizeIssuer(issuer);
  final url = '$normalized/.well-known/openid-configuration';
  final HttpResponse response;
  try {
    response = await requestWithRetry(
      transport,
      AidHttpRequest(
        'GET',
        url,
        headers: const {'Accept': 'application/json'},
        timeout: secondsToDuration(timeoutSeconds),
      ),
      retry: retry,
    );
  } on ResponseSizeException catch (error) {
    throw AidDiscoveryError(
        'OIDC discovery document exceeds the ${error.maxBytes}-byte limit',
        cause: error);
  } on Exception catch (error) {
    throw AidDiscoveryError('Failed to fetch OIDC discovery document from $url',
        cause: error, retryable: true);
  }
  if (!response.isSuccess) {
    throw AidDiscoveryError(
        'OIDC discovery request failed: HTTP ${response.status}',
        retryable: isRetryableStatus(response.status));
  }
  final Map<String, Object?> document;
  try {
    document = response.jsonObject();
  } on FormatException catch (error) {
    throw AidDiscoveryError(
        'OIDC discovery document is not a valid JSON object',
        cause: error);
  }
  _validateDocument(document, normalized);
  return (Map<String, Object?>.unmodifiable(document), response);
}

void _validateDocument(Map<String, Object?> document, String issuer) {
  final received = document['issuer'];
  if (received is! String || received.isEmpty) {
    throw AidDiscoveryError('OIDC discovery document is missing "issuer"');
  }
  if (normalizeIssuer(received) != issuer) {
    throw AidDiscoveryError(
        'OIDC issuer mismatch: expected $issuer, received $received');
  }
  final issuerIsLocal = isLocalHost(AidUrl.parse(issuer)!.host);
  for (final name in _required) {
    _validateEndpoint(document[name], name, issuerIsLocal);
  }
  for (final name in _optional) {
    if (document[name] != null) {
      _validateEndpoint(document[name], name, issuerIsLocal);
    }
  }
}

void _validateEndpoint(Object? endpoint, String name, bool issuerIsLocal) {
  if (endpoint is! String || endpoint.isEmpty) {
    throw AidDiscoveryError('OIDC discovery document is missing "$name"');
  }
  final label = 'OIDC discovery "$name"';
  if (hasObfuscatedHost(endpoint)) {
    throw AidDiscoveryError(
        '$label contains an obfuscated, non-canonical, or prohibited host');
  }
  final url = AidUrl.parse(endpoint);
  if (url == null) {
    throw AidDiscoveryError('$label is not a valid URL');
  }
  if (isProhibitedHost(url.host)) {
    throw AidDiscoveryError(
        '$label must not point to a prohibited private, link-local, or metadata host');
  }
  if (isLocalHost(url.host) && !issuerIsLocal) {
    throw AidDiscoveryError(
        '$label must not target a loopback host for a non-loopback issuer');
  }
  if (!url.isSecure) {
    throw AidDiscoveryError('$label must use HTTPS');
  }
  if (url.userInfo != null) {
    throw AidDiscoveryError('$label must not contain user information');
  }
  if (url.fragment != null) {
    throw AidDiscoveryError('$label must not contain a fragment');
  }
}

typedef _DiscoveryEntry = ({Map<String, Object?> document, Duration expires});

/// Bounded discovery cache, keyed by issuer. Concurrent misses share a request.
final class DiscoveryCache {
  DiscoveryCache({
    this.ttlSeconds = defaultDiscoveryCacheTtlSeconds,
    this.maxEntries = 64,
    this.timeoutSeconds = 10,
    this.retry = const RetryPolicy(),
    AidHttpTransport? transport,
    Duration Function()? elapsed,
  })  : _transport = transport ?? IoHttpTransport(),
        _elapsed = elapsed ?? _monotonic() {
    if (ttlSeconds < 0) {
      throw AidDiscoveryError('Discovery cache TTL must be non-negative');
    }
    if (maxEntries < 1) {
      throw AidDiscoveryError('maxEntries must be at least 1');
    }
  }

  final num ttlSeconds;
  final int maxEntries;
  final num timeoutSeconds;
  final RetryPolicy retry;
  final AidHttpTransport _transport;
  final Duration Function() _elapsed;
  final Map<String, _DiscoveryEntry> _entries = {};
  final Map<String, Future<Map<String, Object?>>> _inFlight = {};

  static Duration Function() _monotonic() {
    final watch = Stopwatch()..start();
    return () => watch.elapsed;
  }

  int get size => _entries.length;

  Future<Map<String, Object?>> get(String issuer,
      {bool forceRefresh = false}) async {
    final key = normalizeIssuer(issuer);
    final cached = _entries[key];
    if (!forceRefresh && cached != null && cached.expires > _elapsed()) {
      return cached.document;
    }
    return _inFlight[key] ??= _refresh(key).whenComplete(() {
      _inFlight.remove(key);
    });
  }

  void clear([String? issuer]) => issuer == null
      ? _entries.clear()
      : _entries.remove(normalizeIssuer(issuer));

  Future<Map<String, Object?>> _refresh(String key) async {
    final (document, response) =
        await _fetch(key, timeoutSeconds, retry, _transport);
    final ttl = _effectiveTtl(response);
    _entries.remove(key);
    if (ttl > Duration.zero) {
      if (_entries.length >= maxEntries) {
        _entries.remove(_entries.keys.first);
      }
      _entries[key] = (document: document, expires: _elapsed() + ttl);
    }
    return document;
  }

  /// The configured TTL, shortened but never extended by Cache-Control.
  Duration _effectiveTtl(HttpResponse response) {
    final header = (response.header('cache-control') ?? '').toLowerCase();
    if (RegExp(r'\bno-(?:store|cache)\b').hasMatch(header)) {
      return Duration.zero;
    }
    final configured = secondsToDuration(ttlSeconds);
    final maxAge = RegExp(r'\bmax-age=(\d{1,9})\b').firstMatch(header)?[1];
    if (maxAge == null) {
      return configured;
    }
    final advertised = Duration(seconds: int.parse(maxAge));
    return advertised < configured ? advertised : configured;
  }
}
