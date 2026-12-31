/// Session state rules and sealed cookie payloads.
///
/// Times are epoch milliseconds unless the name ends in `Seconds`.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' show Mac, SecretBox, SecretKey;
import 'package:cryptography/dart.dart' show DartAesGcm;
import 'package:pointycastle/digests/sha256.dart';

import 'errors.dart';
import 'internal/encoding.dart';
import 'pkce.dart';
import 'types.dart';

const defaultUnknownExpiryRefreshIntervalMs = 60000;

const _sealVersion = 'v1';
const _ivBytes = 12;
const _tagBytes = 16;

int _now() => DateTime.now().millisecondsSinceEpoch;

bool hasKnownExpiry(AidTokens tokens) => (tokens.expiresAt ?? 0) > 0;

/// Whether the access token is expired or within the leeway. True when its
/// expiry is unknown.
bool isTokenExpired(AidTokens tokens, {int leewaySeconds = 60, int? nowMs}) =>
    !hasKnownExpiry(tokens) ||
    (nowMs ?? _now()) >= tokens.expiresAt! - leewaySeconds * 1000;

/// Whether to refresh before using the token. An unknown expiry is re-checked
/// at an interval.
bool shouldRefreshToken(
  AidTokens tokens, {
  int leewaySeconds = 60,
  int unknownExpiryRefreshIntervalMs = defaultUnknownExpiryRefreshIntervalMs,
  int? nowMs,
}) {
  final now = nowMs ?? _now();
  if (hasKnownExpiry(tokens)) {
    return isTokenExpired(tokens, leewaySeconds: leewaySeconds, nowMs: now);
  }
  final obtained = tokens.obtainedAt ?? 0;
  return obtained <= 0 || now - obtained >= unknownExpiryRefreshIntervalMs;
}

AidSessionState deriveSessionState(AidSession? session,
    {int leewaySeconds = 60, int? nowMs}) {
  if (session == null) {
    return const AidSessionState(AidSessionStatus.unauthenticated);
  }
  if (!hasKnownExpiry(session.tokens)) {
    return AidSessionState(AidSessionStatus.authenticated,
        session: session, expiryUnknown: true);
  }
  final expired = isTokenExpired(session.tokens,
      leewaySeconds: leewaySeconds, nowMs: nowMs);
  return AidSessionState(
      expired ? AidSessionStatus.expired : AidSessionStatus.authenticated,
      session: session);
}

AidSessionHealth deriveSessionHealth(AidSessionState state,
    {int expiryWarningSeconds = 60, int? nowMs}) {
  final session = state.session;
  if (state.status == AidSessionStatus.refreshFailed) {
    return AidSessionHealth.refreshFailed;
  }
  if (state.status == AidSessionStatus.expired) {
    return AidSessionHealth.expired;
  }
  if (state.status == AidSessionStatus.unauthenticated || session == null) {
    return AidSessionHealth.unauthenticated;
  }
  if (state.expiryUnknown || !hasKnownExpiry(session.tokens)) {
    return AidSessionHealth.unknown;
  }
  final remaining = session.tokens.expiresAt! - (nowMs ?? _now());
  if (remaining <= 0) {
    return AidSessionHealth.expired;
  }
  return remaining <= expiryWarningSeconds * 1000
      ? AidSessionHealth.expiring
      : AidSessionHealth.valid;
}

/// Describe a session without exposing any token.
AidSessionInfo introspectSession(
  AidSession? session,
  AidSessionState state, {
  required String issuer,
  required String clientId,
  int expiryWarningSeconds = 60,
  int? nowMs,
}) {
  final now = nowMs ?? _now();
  final health = deriveSessionHealth(state,
      expiryWarningSeconds: expiryWarningSeconds, nowMs: now);
  if (session == null) {
    return AidSessionInfo(
      status: state.status,
      health: health,
      authenticated: false,
      issuer: issuer,
      clientId: clientId,
    );
  }
  final tokens = session.tokens;
  final expiresAt = hasKnownExpiry(tokens) ? tokens.expiresAt : null;
  return AidSessionInfo(
    status: state.status,
    health: health,
    authenticated: state.status == AidSessionStatus.authenticated &&
        expiresAt != null &&
        expiresAt > now,
    issuer: issuer,
    clientId: clientId,
    subject: session.user.sub,
    scopes: [
      for (final scope in (tokens.scope ?? '').split(RegExp(r'\s+')))
        if (scope.isNotEmpty) scope
    ],
    expiresAt: expiresAt,
    obtainedAt: tokens.obtainedAt,
    remainingMs: expiresAt == null ? null : max(0, expiresAt - now),
    expiryUnknown: expiresAt == null,
    hasRefreshToken: (tokens.refreshToken ?? '').isNotEmpty,
    hasIdToken: (tokens.idToken ?? '').isNotEmpty,
    authTime: session.authTime,
    secondsRemaining: expiresAt == null
        ? null
        : max(0, expiresAt - now) ~/ 1000,
    canRefresh: (tokens.refreshToken ?? '').isNotEmpty,
    expiringSoon: expiresAt != null &&
        expiresAt > now &&
        expiresAt - now <= expiryWarningSeconds * 1000,
  );
}

/// Encrypt and authenticate a payload with AES-256-GCM, for a session cookie.
///
/// Every Ace ID SDK can open it with the same secret, which needs at least 16
/// characters of high-entropy text. The payload's `exp` entry is replaced.
/// [nowSeconds] is epoch seconds.
Future<String> sealPayload(
  String secret,
  Map<String, Object?> payload, {
  int ttlSeconds = 7 * 24 * 60 * 60,
  int? nowSeconds,
}) async {
  final key = _deriveKey(secret);
  final iv = randomBytes(_ivBytes);
  final expires = (nowSeconds ?? _now() ~/ 1000) + ttlSeconds;
  final box = await DartAesGcm.with256bits().encrypt(
    utf8.encode(jsonEncode({...payload, 'exp': expires})),
    secretKey: key,
    nonce: iv,
    aad: utf8.encode(_sealVersion),
  );
  return '$_sealVersion.${base64UrlEncode(iv)}.'
      '${base64UrlEncode([...box.cipherText, ...box.mac.bytes])}';
}

/// Open a sealed payload.
///
/// Null when it is absent, altered, expired or sealed with another secret; the
/// cases are not distinguished on purpose.
Future<Map<String, Object?>?> openPayload(String secret, String? sealed,
    {num? nowSeconds}) async {
  final parts = (sealed ?? '').split('.');
  if (parts.length != 3 || parts.first != _sealVersion) {
    return null;
  }
  try {
    final iv = base64UrlDecode(parts[1]);
    final data = base64UrlDecode(parts[2]);
    if (iv.length != _ivBytes || data.length < _tagBytes) {
      return null;
    }
    final split = data.length - _tagBytes;
    final plaintext = await DartAesGcm.with256bits().decrypt(
      SecretBox(data.sublist(0, split),
          nonce: iv, mac: Mac(data.sublist(split))),
      secretKey: _deriveKey(secret),
      aad: utf8.encode(_sealVersion),
    );
    final payload = decodeJsonObject(utf8.decode(plaintext));
    final expires = payload['exp'];
    final now = nowSeconds ?? _now() / 1000;
    return expires is num && now < expires ? payload : null;
  } on Exception {
    return null;
  }
}

SecretKey _deriveKey(String secret) {
  if (secret.length < 16) {
    throw AidConfigurationError(
        'Session sealing secret must be at least 16 characters');
  }
  return SecretKey(
      SHA256Digest().process(Uint8List.fromList(utf8.encode(secret))));
}
