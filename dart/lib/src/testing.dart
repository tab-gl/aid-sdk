/// Fixtures for applications that test code built on this SDK.
library;

import 'dart:convert';

import 'storage.dart';
import 'types.dart';

/// A session for tests.
///
/// [expiresInSeconds] is negative for an expired session and null for an
/// unknown expiry. [nowMs] is epoch milliseconds.
AidSession createMockSession({
  String sub = 'mock-user',
  String? email = 'mock@example.test',
  String? name = 'Mock User',
  String accessToken = 'mock-access-token',
  String? refreshToken = 'mock-refresh-token',
  String? idToken = 'mock.id.token',
  int? expiresInSeconds = 3600,
  String scope = 'openid profile email',
  String nonce = 'mock-nonce',
  int? authTime,
  int? nowMs,
}) {
  final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
  final expired = expiresInSeconds != null && expiresInSeconds < 0;
  final expiresAt =
      expiresInSeconds == null ? null : now + expiresInSeconds * 1000;
  return AidSession(
    user: AidUser(sub: sub, email: email, name: name),
    tokens: AidTokens(
      accessToken: accessToken,
      idToken: idToken,
      refreshToken: refreshToken,
      expiresIn: expired ? 3600 : expiresInSeconds,
      expiresAt: expiresAt,
      obtainedAt: expired ? expiresAt! - 3600 * 1000 : now,
      scope: scope,
    ),
    nonce: nonce,
    authTime: authTime,
  );
}

/// A [MemoryStorage] that already holds a session or other entries.
MemoryStorage createMockStorage({
  AidSession? session,
  String prefix = 'aid',
  Map<String, String> entries = const {},
}) {
  final storage = MemoryStorage();
  entries.forEach(storage.set);
  if (session != null) {
    storage.set('$prefix:session', jsonEncode(session.toJson()));
  }
  return storage;
}
