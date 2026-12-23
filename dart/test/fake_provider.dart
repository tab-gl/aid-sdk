import 'dart:async';
import 'dart:convert';
import 'dart:io' show File;

import 'package:ace_id/ace_id.dart';
import 'package:cryptography/cryptography.dart' show SimpleKeyPair;
import 'package:cryptography/dart.dart' show DartEd25519;

const issuer = 'https://id.example.com';
const clientId = 'client-123';
const clientSecret = 'test-client-secret';
const api = 'https://api.example.com/protected';

/// Read a file of the repository, from its root or from the package directory.
Map<String, Object?> readJson(String path) {
  final file = [File(path), File('../$path')]
      .firstWhere((candidate) => candidate.existsSync());
  return jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
}

String base64UrlJson(Object? value) =>
    base64Url.encode(utf8.encode(jsonEncode(value))).replaceAll('=', '');

HttpResponse json(Object? body, [int status = 200]) =>
    HttpResponse(status, body: utf8.encode(jsonEncode(body)));

/// An in-process OpenID provider, so tests need no network.
final class FakeProvider implements AidHttpTransport {
  static final Future<SimpleKeyPair> _key = DartEd25519().newKeyPair();

  int nowMs = 1750000000000;
  final List<AidHttpRequest> requests = [];

  /// The challenge and nonce that belong to each authorization code.
  final Map<String, (String, String)> codes = {};

  /// Overrides for ID token claims and for the discovery document.
  Map<String, Object?> claims = {};
  Map<String, Object?> discovery = {};

  /// Responses by URL path.
  final Map<String, FutureOr<HttpResponse> Function()> overrides = {};
  String userInfoSubject = 'user-1';
  int _issued = 0;

  @override
  Future<HttpResponse> send(AidHttpRequest request) async {
    requests.add(request);
    final path = Uri.parse(request.url).path;
    final override = overrides[path];
    if (override != null) {
      return override();
    }
    return switch (path) {
      '/.well-known/openid-configuration' => json({
          'issuer': issuer,
          'authorization_endpoint': '$issuer/authorize?tenant=t1',
          'token_endpoint': '$issuer/token',
          'userinfo_endpoint': '$issuer/userinfo',
          'jwks_uri': '$issuer/jwks',
          'revocation_endpoint': '$issuer/revoke',
          'end_session_endpoint': '$issuer/logout',
          'code_challenge_methods_supported': ['S256'],
          'id_token_signing_alg_values_supported': ['EdDSA', 'HS256'],
          ...discovery,
        }),
      '/jwks' => json({
          'keys': [await _publicJwk()]
        }),
      '/token' => await _token(form(request)),
      '/userinfo' => json({'sub': userInfoSubject, 'name': 'Profile Updated'}),
      '/protected' => HttpResponse(
          request.headers['Authorization'] == 'Bearer access-1' ? 401 : 200),
      _ => json(const <String, Object?>{}),
    };
  }

  List<AidHttpRequest> requestsTo(String path) => [
        for (final request in requests)
          if (Uri.parse(request.url).path == path) request
      ];

  static Map<String, String> form(AidHttpRequest request) =>
      Uri.splitQueryString(request.body ?? '');

  Future<String> idToken([Map<String, Object?> claims = const {}]) async {
    final now = nowMs ~/ 1000;
    final input = '${base64UrlJson({'alg': 'EdDSA', 'kid': 'ed'})}.'
        '${base64UrlJson({
          'iss': issuer,
          'sub': 'user-1',
          'aud': clientId,
          'iat': now,
          'exp': now + 3600,
          'auth_time': now,
          'email': 'ada@example.com',
          'email_verified': true,
          'tenant': 't1',
          ...claims,
        })}';
    final signature =
        await DartEd25519().sign(utf8.encode(input), keyPair: await _key);
    return '$input.${base64Url.encode(signature.bytes).replaceAll('=', '')}';
  }

  Future<HttpResponse> _token(Map<String, String> form) async {
    String? nonce;
    if (form['grant_type'] == 'authorization_code') {
      final grant = codes.remove(form['code']);
      final verifier = form['code_verifier'];
      if (grant == null ||
          verifier == null ||
          createCodeChallenge(verifier) != grant.$1) {
        return json({'error': 'invalid_grant'}, 400);
      }
      nonce = grant.$2;
    }
    _issued++;
    return json({
      'access_token': 'access-$_issued',
      'refresh_token': 'refresh-$_issued',
      'id_token': await idToken({if (nonce != null) 'nonce': nonce, ...claims}),
      'token_type': 'Bearer',
      'expires_in': 3600,
      'scope': 'openid profile email',
    });
  }

  static Future<Map<String, Object?>> _publicJwk() async {
    final key = await (await _key).extractPublicKey();
    return {
      'kty': 'OKP',
      'crv': 'Ed25519',
      'x': base64Url.encode(key.bytes).replaceAll('=', ''),
      'kid': 'ed',
      'use': 'sig',
    };
  }
}
