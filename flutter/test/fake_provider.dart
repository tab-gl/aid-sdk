import 'dart:async';
import 'dart:convert';

import 'package:ace_id_flutter/ace_id_flutter.dart';
import 'package:cryptography/cryptography.dart' show SimpleKeyPair;
import 'package:cryptography/dart.dart' show DartEd25519;

const issuer = 'https://id.example.com';
const redirectUri = 'com.example.app:/callback';

AidConfig config(AidStorage storage) => AidConfig(
      issuer: issuer,
      clientId: 'mobile-app',
      redirectUri: redirectUri,
      storage: storage,
      maxRetries: 0,
    );

String _encode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

HttpResponse _json(Object body, [int status = 200]) =>
    HttpResponse(status, body: utf8.encode(jsonEncode(body)));

/// An in-process OpenID provider, so tests need no network.
final class FakeProvider implements AidHttpTransport {
  static final Future<SimpleKeyPair> _key = DartEd25519().newKeyPair();

  /// Requests received, by URL path.
  final List<String> requests = [];

  /// Responses to token requests fail with this OAuth error, if set.
  String? tokenError;

  /// Holds token responses back until it completes.
  Completer<void>? tokenGate;

  /// Whether discovery advertises the pushed authorization request endpoint.
  bool advertisePar = false;

  /// Device-flow poll errors to return, in order, before approving.
  final List<String> devicePollErrors = [];

  (String, String)? _grant;

  /// The callback URL of a user who approves the request.
  String approve(String authorizationUrl) {
    final query = Uri.parse(authorizationUrl).queryParameters;
    _grant = (query['code_challenge']!, query['nonce']!);
    return '$redirectUri?code=good&state=${query['state']}';
  }

  @override
  Future<HttpResponse> send(AidHttpRequest request) async {
    final path = Uri.parse(request.url).path;
    requests.add(path);
    return switch (path) {
      '/.well-known/openid-configuration' => _json({
          'issuer': issuer,
          'authorization_endpoint': '$issuer/authorize',
          'token_endpoint': '$issuer/token',
          'jwks_uri': '$issuer/jwks',
          'end_session_endpoint': '$issuer/logout',
          if (advertisePar)
            'pushed_authorization_request_endpoint': '$issuer/par',
          'device_authorization_endpoint': '$issuer/device',
          'revocation_endpoint': '$issuer/revoke',
          'code_challenge_methods_supported': ['S256'],
          'id_token_signing_alg_values_supported': ['EdDSA'],
        }),
      '/jwks' => _json({
          'keys': [
            {
              'kty': 'OKP',
              'crv': 'Ed25519',
              'kid': 'ed',
              'x': _encode((await (await _key).extractPublicKey()).bytes),
            }
          ]
        }),
      '/token' => await _token(Uri.splitQueryString(request.body!)),
      '/device' => _json({
          'device_code': 'device-code-1',
          'user_code': 'ABCD1234',
          'verification_uri': '$issuer/device-verify',
          'verification_uri_complete': '$issuer/device-verify?user_code=ABCD-1234',
          'expires_in': 600,
          'interval': 5,
        }),
      '/par' => _json({'request_uri': 'urn:example:par-1', 'expires_in': 60}),
      '/revoke' => _json(<String, Object?>{}),
      _ => HttpResponse(404),
    };
  }

  Future<HttpResponse> _token(Map<String, String> form) async {
    await tokenGate?.future;
    if (tokenError case final error?) {
      return _json({'error': error}, 400);
    }
    if (form['grant_type'] ==
            'urn:ietf:params:oauth:grant-type:device_code' &&
        devicePollErrors.isNotEmpty) {
      return _json({'error': devicePollErrors.removeAt(0)}, 400);
    }
    String? nonce;
    if (form['grant_type'] == 'authorization_code') {
      final grant = _grant;
      _grant = null;
      if (grant == null ||
          createCodeChallenge(form['code_verifier']!) != grant.$1) {
        return _json({'error': 'invalid_grant'}, 400);
      }
      nonce = grant.$2;
    }
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final input = '${_encode(utf8.encode('{"alg":"EdDSA","kid":"ed"}'))}.'
        '${_encode(utf8.encode(jsonEncode({
          'iss': issuer,
          'aud': 'mobile-app',
          'sub': 'user-1',
          'email': 'ada@example.com',
          'iat': now,
          'exp': now + 3600,
          if (nonce != null) 'nonce': nonce,
        })))}';
    final signature =
        await DartEd25519().sign(utf8.encode(input), keyPair: await _key);
    return _json({
      'access_token': 'access-1',
      'refresh_token': 'refresh-1',
      'id_token': '$input.${_encode(signature.bytes)}',
      'token_type': 'Bearer',
      'expires_in': 3600,
    });
  }
}

/// A browser controlled by the test.
final class FakeBrowser implements AidBrowser {
  FakeBrowser({this.initial});

  final String? initial;
  final StreamController<String> _links = StreamController.broadcast();
  final List<String> opened = [];
  Completer<String> _page = Completer();

  @override
  Future<String> authenticate(String authorizationUrl, String redirectUri) {
    opened.add(authorizationUrl);
    _page = Completer();
    return _page.future;
  }

  /// The browser session itself returns the callback, as on iOS.
  void finish(String callbackUrl) => _page.complete(callbackUrl);

  void close() => _page.completeError(AidSignInCancelledError());

  @override
  Future<String?> initialLink() async => initial;

  @override
  Stream<String> get links => _links.stream;

  /// The system delivers a link to the running application, as on Android.
  void deliver(String link) => _links.add(link);
}

/// Reads as slowly as a Keystore under load.
final class SlowStorage implements AidStorage {
  SlowStorage(this._backing);

  final AidStorage _backing;
  Duration delay = Duration.zero;

  @override
  Future<String?> get(String key) async {
    await Future<void>.delayed(delay);
    return _backing.get(key);
  }

  @override
  Future<void> set(String key, String value) async =>
      _backing.set(key, value);

  @override
  Future<void> remove(String key) async => _backing.remove(key);
}
