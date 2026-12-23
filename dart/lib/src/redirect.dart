/// Validation of issuers, redirect targets, callback URLs and resolved addresses.
library;

import 'errors.dart';
import 'internal/host_policy.dart';
import 'internal/url.dart';
import 'types.dart';

const _singleValued = ['code', 'state', 'error', 'error_description', 'iss'];
final _controlCharacter = RegExp(r'[\x00-\x1f\x7f]');
final _privateUseRedirect = RegExp(
    r'^([a-z][a-z0-9+-]*(?:\.[a-z0-9+-]+)+):(/[^\s?#\\]*)$',
    caseSensitive: false);

/// Whether [redirectUri] uses a private-use scheme for a native app.
///
/// RFC 8252 section 7.1 bases these schemes on a reversed domain name, such as
/// `com.example.app:/callback`. Requiring the dot also excludes `javascript:`,
/// `data:` and every other registered scheme with a meaning of its own.
bool isPrivateUseRedirect(String redirectUri) =>
    _privateUseRedirect.hasMatch(redirectUri);

/// Validate an issuer URL and return its canonical form.
String normalizeIssuer(String issuer) {
  if (issuer.trim().isEmpty) {
    throw AidDiscoveryError('Issuer must be a non-empty string');
  }
  if (_controlCharacter.hasMatch(issuer)) {
    throw AidDiscoveryError('Issuer URL must not contain control characters');
  }
  if (hasObfuscatedHost(issuer)) {
    throw AidDiscoveryError(
        'Issuer URL contains an obfuscated, non-canonical, or prohibited host');
  }
  final url = AidUrl.parse(issuer);
  if (url == null) {
    throw AidDiscoveryError('Issuer is not a valid URL');
  }
  if (url.userInfo != null) {
    throw AidDiscoveryError('Issuer URL must not contain user information');
  }
  if ((url.query ?? '').isNotEmpty || (url.fragment ?? '').isNotEmpty) {
    throw AidDiscoveryError(
        'Issuer URL must not contain a query string or fragment');
  }
  if (isProhibitedHost(url.host)) {
    throw AidDiscoveryError(
        'Issuer URL must not point to a prohibited private, link-local, or metadata host');
  }
  if (!url.isSecure) {
    throw AidDiscoveryError(
        'Issuer must use HTTPS (HTTP localhost/127.0.0.1/::1 exempt for development)');
  }
  return '${url.origin}${_trimSlashes(url.path)}';
}

/// Resolve a post-login destination and require an allowed origin.
///
/// With a private-use redirect URI there is no origin to resolve against, so a
/// path such as `/settings` is returned unchanged for the app to route.
String? normalizeReturnTo(
  String? returnTo,
  String redirectUri, [
  List<String> additionalOrigins = const [],
]) {
  if (returnTo == null) {
    return null;
  }
  if (returnTo.trim().isEmpty) {
    throw AidConfigurationError('returnTo must be a non-empty string');
  }
  if (_controlCharacter.hasMatch(returnTo)) {
    throw AidConfigurationError('returnTo must not contain control characters');
  }
  if (isPrivateUseRedirect(redirectUri) &&
      returnTo.startsWith('/') &&
      !returnTo.startsWith('//') &&
      !returnTo.contains(r'\')) {
    return returnTo;
  }
  final callback = AidUrl.parse(redirectUri);
  final resolved =
      callback == null ? AidUrl.parse(returnTo) : callback.resolve(returnTo);
  if (resolved == null) {
    throw AidConfigurationError(
        'returnTo must be an absolute URL or relative path');
  }
  _assertAllowedTarget(resolved, callback, additionalOrigins, 'returnTo');
  return resolved.toString();
}

/// Validate a post-logout redirect target.
String validatePostLogoutRedirect(
  String target,
  String redirectUri, [
  List<String> additionalOrigins = const [],
]) {
  final native = _privateUseRedirect.firstMatch(redirectUri);
  if (native != null &&
      _privateUseRedirect.firstMatch(target)?[1]?.toLowerCase() ==
          native[1]!.toLowerCase()) {
    return target;
  }
  final url = AidUrl.parse(target);
  if (url == null) {
    throw AidConfigurationError(
        'signOut redirectTo must be a valid absolute URL without control characters');
  }
  _assertAllowedTarget(
      url, AidUrl.parse(redirectUri), additionalOrigins, 'signOut redirectTo');
  return url.toString();
}

/// Check that a callback URL targets the registered redirect URI and carries
/// each protocol parameter at most once.
void assertCallbackUrl(
  String rawUrl,
  String redirectUri, {
  List<String> additionalOrigins = const [],
  bool strictPath = true,
}) {
  if (isPrivateUseRedirect(redirectUri)) {
    _assertPrivateUseCallback(rawUrl, redirectUri);
  } else {
    final url = AidUrl.parse(rawUrl);
    final registered = AidUrl.parse(redirectUri);
    if (url == null || registered == null) {
      throw AidCallbackError('Callback URL is not a valid URL');
    }
    if (!url.isSecure) {
      throw AidCallbackError(
          'Callback URL must use HTTPS (HTTP localhost is allowed for development)');
    }
    if (url.userInfo != null) {
      throw AidCallbackError('Callback URL must not contain credentials');
    }
    if (!_allowedOrigins(registered, additionalOrigins).contains(url.origin)) {
      throw AidCallbackError(
          'Callback URL origin does not match the registered redirect URI');
    }
    if (strictPath && _trimSlashes(url.path) != _trimSlashes(registered.path)) {
      throw AidCallbackError(
          'Callback URL path does not match the registered redirect URI');
    }
  }
  final seen = <String>{};
  for (final (name, _) in _callbackQuery(rawUrl)) {
    if (name == 'redirect_uri') {
      throw AidCallbackError(
          'Callback URL must not contain a redirect_uri parameter');
    }
    if (!seen.add(name) && _singleValued.contains(name)) {
      throw AidCallbackError(
          'Callback URL contains duplicate "$name" parameters');
    }
  }
}

void _assertPrivateUseCallback(String rawUrl, String redirectUri) {
  if (_controlCharacter.hasMatch(rawUrl)) {
    throw AidCallbackError('Callback URL is not a valid URL');
  }
  final end = rawUrl.indexOf(RegExp('[?#]'));
  final received = _privateUseRedirect
      .firstMatch(end < 0 ? rawUrl : rawUrl.substring(0, end));
  final registered = _privateUseRedirect.firstMatch(redirectUri)!;
  if (received == null ||
      received[1]!.toLowerCase() != registered[1]!.toLowerCase() ||
      _trimSlashes(received[2]!) != _trimSlashes(registered[2]!)) {
    throw AidCallbackError(
        'Callback URL does not match the registered redirect URI');
  }
}

/// Read the protocol parameters. Call [assertCallbackUrl] first.
AidCallbackParams parseCallback(String url) {
  if (AidUrl.parse(url) == null &&
      !isPrivateUseRedirect(url.split(RegExp('[?#]')).first)) {
    throw AidCallbackError('Callback URL is not a valid URL');
  }
  final query = _callbackQuery(url);
  final first = <String, String>{};
  for (final (name, value) in query) {
    first.putIfAbsent(name, () => value);
  }
  return AidCallbackParams(
    code: first['code'],
    state: first['state'],
    error: first['error'],
    errorDescription: first['error_description'],
    iss: first['iss'],
  );
}

/// Reject a host whose DNS answer points inside the network.
///
/// Every address is checked: an attacker controls the order of the records, so
/// one bad address makes the whole answer untrusted.
void validateResolvedHostAddresses(
    String hostname, Iterable<String> addresses) {
  final hostIsLocal = isLocalHost(hostname);
  for (final address in addresses) {
    if (isProhibitedHost(address)) {
      throw AidDiscoveryError(
          'Resolved IP address for "$hostname" is a prohibited private, link-local, or metadata address');
    }
    if (!hostIsLocal && isLocalHost(address)) {
      throw AidDiscoveryError(
          'Non-loopback host "$hostname" resolved to a loopback address');
    }
  }
}

/// The query is everything between the first "?" and the first "#".
List<(String, String)> _callbackQuery(String url) {
  final withoutFragment = url.split('#').first;
  final start = withoutFragment.indexOf('?');
  if (start < 0) {
    return const [];
  }
  return AidUrl.decodeQuery(withoutFragment.substring(start + 1));
}

void _assertAllowedTarget(AidUrl target, AidUrl? callback,
    List<String> additionalOrigins, String label) {
  if (target.userInfo != null) {
    throw AidConfigurationError('$label must not contain credentials');
  }
  if (!target.isSecure) {
    throw AidConfigurationError('$label must use HTTPS');
  }
  if (!_allowedOrigins(callback, additionalOrigins).contains(target.origin)) {
    throw AidConfigurationError(
        '$label must share the registered redirect URI origin');
  }
}

Set<String> _allowedOrigins(
        AidUrl? registered, List<String> additionalOrigins) =>
    {
      if (registered != null) registered.origin,
      for (final origin in additionalOrigins)
        if (AidUrl.parse(origin) case final url?) url.origin,
    };

String _trimSlashes(String path) => path.replaceAll(RegExp(r'/+$'), '');
