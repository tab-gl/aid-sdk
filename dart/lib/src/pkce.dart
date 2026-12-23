/// RFC 7636 PKCE (S256 only) and random values.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';

import 'internal/encoding.dart';

final _random = Random.secure();
final _verifierPattern = RegExp(r'^[A-Za-z0-9._~-]{43,128}$');

/// Bytes from the operating system's secure random source.
Uint8List randomBytes(int length) =>
    Uint8List.fromList(List.generate(length, (_) => _random.nextInt(256)));

/// A base64url value made of [byteLength] random bytes, for `state` or `nonce`.
String randomString([int byteLength = 32]) {
  if (byteLength < 16) {
    throw ArgumentError.value(byteLength, 'byteLength', 'must be at least 16');
  }
  return base64UrlEncode(randomBytes(byteLength));
}

/// A code verifier of 43 to 128 characters (RFC 7636 section 4.1).
String createCodeVerifier([int byteLength = 32]) {
  if (byteLength < 32 || byteLength > 96) {
    throw ArgumentError.value(
        byteLength, 'byteLength', 'must be between 32 and 96');
  }
  return base64UrlEncode(randomBytes(byteLength));
}

/// The `S256` code challenge of a verifier. There is no `plain` fallback.
String createCodeChallenge(String verifier) {
  if (!_verifierPattern.hasMatch(verifier)) {
    // The value is a secret, so it is not part of the error.
    throw ArgumentError(
        'code verifier must be 43 to 128 unreserved characters');
  }
  return base64UrlEncode(
      SHA256Digest().process(Uint8List.fromList(ascii.encode(verifier))));
}
