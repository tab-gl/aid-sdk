import 'dart:convert';

import 'package:ace_id/ace_id.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

const jwksUri = '$issuer/jwks';

final Matcher throwsTokenError = throwsA(isA<AidTokenError>());

Matcher throwsTokenErrorWith(String text) => throwsA(isA<AidTokenError>()
    .having((error) => error.message, 'message', contains(text)));

void main() {
  final interop = readJson('dart/test/fixtures/interop.json');
  final jwks = interop['jwks']! as Map<String, Object?>;
  final tokens = (interop['tokens']! as Map).cast<String, String>();
  final rejected = (interop['rejected']! as Map).cast<String, String>();

  JwksCache cacheOf(Map<String, Object?> keySet) => JwksCache(
      transport: FakeProvider()..overrides['/jwks'] = () => json(keySet));

  Future<Map<String, Object?>> verify(String token, {JwksCache? cache}) =>
      verifyIdToken(
        idToken: token,
        jwksUri: jwksUri,
        issuer: interop['issuer']! as String,
        audience: interop['audience']! as String,
        nonce: interop['nonce']! as String,
        jwksCache: cache ?? cacheOf(jwks),
        now: interop['now']! as int,
      );

  group('verifies an unaltered token only', () {
    for (final MapEntry(key: name, value: token) in tokens.entries) {
      test(name, () async {
        expect((await verify(token))['name'], 'Ada');

        final [header, payload, signature] = token.split('.');
        final altered = {
          ...jsonDecode(
                  utf8.decode(base64Url.decode(base64Url.normalize(payload))))
              as Map<String, Object?>,
          'sub': 'attacker',
        };
        await expectLater(
            verify('$header.${base64UrlJson(altered)}.$signature'),
            throwsTokenErrorWith('signature verification failed'));
      });
    }
  });

  group('rejects a signature that does not match the algorithm', () {
    for (final MapEntry(key: name, value: token) in rejected.entries) {
      test(name, () async {
        await expectLater(verify(token),
            throwsTokenErrorWith('signature verification failed'));
      });
    }
  });

  group('rejects before fetching keys', () {
    final headers = {
      for (final algorithm in ['none', 'HS256', 'HS512', 'ES256K', ''])
        'alg "$algorithm"': (
          {'alg': algorithm},
          'algorithm is not allowed',
        ),
      for (final name in ['jwk', 'jku', 'x5u', 'x5c', 'crit'])
        name: ({'alg': 'RS256', name: 'injected'}, '"$name"'),
    };
    for (final MapEntry(key: name, value: (header, message))
        in headers.entries) {
      test(name, () async {
        final provider = FakeProvider();
        final payload = tokens['RS256']!.split('.')[1];
        await expectLater(
          verify('${base64UrlJson(header)}.$payload.c2lnbmF0dXJl',
              cache: JwksCache(transport: provider)),
          throwsTokenErrorWith(message),
        );
        expect(provider.requests, isEmpty);
      });
    }
  });

  test('fetches keys once after a rotation and then cools down', () async {
    var elapsed = Duration.zero;
    final provider = FakeProvider()
      ..overrides['/jwks'] = () => json({'keys': <Object?>[]});
    final cache = JwksCache(transport: provider, elapsed: () => elapsed);
    final token = tokens['ES256']!;
    for (var i = 0; i < 2; i++) {
      await expectLater(verify(token, cache: cache), throwsTokenError);
      expect(provider.requests, hasLength(1));
    }
    elapsed += const Duration(seconds: 6);
    provider.overrides['/jwks'] = () => json(jwks);
    expect((await verify(token, cache: cache))['sub'], 'user-1');
    expect(provider.requests, hasLength(2));
  });

  test('concurrent verifications share one key request', () async {
    final provider = FakeProvider()..overrides['/jwks'] = () => json(jwks);
    final cache = JwksCache(transport: provider);
    await Future.wait([
      for (var i = 0; i < 5; i++) verify(tokens['ES256']!, cache: cache),
    ]);
    expect(provider.requests, hasLength(1));
  });

  test('a malformed key does not hide a valid one', () async {
    final keySet = {
      'keys': [
        {'kty': 'RSA', 'kid': 'rsa', 'n': '!', 'e': 'AQAB'},
        {'kty': 'EC', 'kid': 'ES256'},
        ...jwks['keys']! as List<Object?>,
      ],
    };
    for (final name in ['PS256', 'ES256']) {
      expect((await verify(tokens[name]!, cache: cacheOf(keySet)))['sub'],
          'user-1');
    }
  });

  test('rejects keys that are weak or not on their curve', () async {
    final keys = (jwks['keys']! as List).cast<Map<String, Object?>>();
    Map<String, Object?> withKey(String kid, Map<String, Object?> changes) => {
          'keys': [
            {...keys.firstWhere((key) => key['kid'] == kid), ...changes}
          ]
        };
    final p256 = keys.firstWhere((key) => key['kid'] == 'ES256');
    for (final (token, keySet) in [
      ('RS256', withKey('rsa', {'e': 'AQ'})),
      ('RS256', withKey('rsa', {'n': 'lT069rCboaPxAI_e_kF4zw'})),
      ('ES256', withKey('ES256', {'x': p256['y'], 'y': p256['x']})),
      ('ES256', withKey('ES256', {'crv': 'P-384'})),
    ]) {
      await expectLater(
          verify(tokens[token]!, cache: cacheOf(keySet)), throwsTokenError);
    }
  });

  group('rejects a token forged with an unsafe key', () {
    Map<String, Object?> claims(int serial) => {
          'iss': interop['issuer'],
          'aud': interop['audience'],
          'nonce': interop['nonce'],
          'sub': 'attacker',
          'iat': interop['now'],
          'exp': (interop['now']! as int) + 300,
          'jti': '$serial',
        };

    BigInt number(List<int> bytes) => BigInt.parse(
        bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join(),
        radix: 16);

    List<int> bytes(BigInt value) => [
          for (var shift = 248; shift >= 0; shift -= 8)
            ((value >> shift) & BigInt.from(255)).toInt()
        ];

    String encode(List<int> value) =>
        base64Url.encode(value).replaceAll('=', '');

    test('RSA exponent 1', () async {
      // Raising to the power 1 changes nothing, so the padded hash is itself a
      // valid signature.
      final key = (jwks['keys']! as List)
          .cast<Map<String, Object?>>()
          .firstWhere((key) => key['kid'] == 'rsa');
      final size =
          base64Url.decode(base64Url.normalize(key['n']! as String)).length;
      final input = '${base64UrlJson({'alg': 'RS256', 'kid': 'rsa'})}.'
          '${base64UrlJson(claims(0))}';
      final digest = [
        ...[48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32],
        ...SHA256Digest().process(utf8.encode(input)),
      ];
      final padded = [
        ...[0, 1],
        ...List.filled(size - digest.length - 3, 255),
        0,
        ...digest,
      ];
      await expectLater(
          verify('$input.${encode(padded)}',
              cache: cacheOf({
                'keys': [
                  {...key, 'e': 'AQ'}
                ]
              })),
          throwsTokenErrorWith('signature verification failed'));
    });

    test('EC point of order 2 that is not on the curve', () async {
      // Doubling a point with y = 0 gives infinity, so an even multiple of the
      // key vanishes from the ECDSA equation and any message can be signed.
      final domain = ECCurve_secp256r1();
      final r = domain.G.x!.toBigInteger()!;
      for (var serial = 0;; serial++) {
        final input = '${base64UrlJson({'alg': 'ES256', 'kid': 'bad'})}.'
            '${base64UrlJson(claims(serial))}';
        final hash = number(SHA256Digest().process(utf8.encode(input)));
        final s = hash % domain.n;
        if ((r * s.modInverse(domain.n) % domain.n).isOdd) {
          continue;
        }
        await expectLater(
            verify('$input.${encode([...bytes(r), ...bytes(s)])}',
                cache: cacheOf({
                  'keys': [
                    {
                      'kty': 'EC',
                      'crv': 'P-256',
                      'kid': 'bad',
                      'x': encode(bytes(BigInt.two)),
                      'y': encode(bytes(BigInt.zero)),
                    }
                  ]
                })),
            throwsTokenErrorWith('signature verification failed'));
        break;
      }
    });
  });

  group('rejects an unsafe key set address', () {
    for (final uri in [
      'https://169.254.169.254/jwks.json',
      'https://metadata.google.internal/jwks.json',
      'https://10.0.0.1/jwks',
      'https://id.example.com/jwks#frag',
      'https://user@id.example.com/jwks',
      'http://id.example.com/jwks',
    ]) {
      test(uri, () async {
        final provider = FakeProvider();
        await expectLater(
            JwksCache(transport: provider).getKeys(uri), throwsTokenError);
        expect(provider.requests, isEmpty);
      });
    }
  });

  test('says whether a failed key request may be repeated', () async {
    final provider = FakeProvider();
    Matcher failsWith({required bool retryable}) => throwsA(isA<AidTokenError>()
        .having((error) => error.retryable, 'retryable', retryable));
    provider.overrides['/jwks'] = () => HttpResponse(501);
    await expectLater(JwksCache(transport: provider).getKeys(jwksUri),
        failsWith(retryable: false));
    provider.overrides['/jwks'] =
        () => throw const FormatException('connection reset');
    await expectLater(JwksCache(transport: provider).getKeys(jwksUri),
        failsWith(retryable: true));
  });

  test('opens a payload sealed by the Python SDK', () async {
    final sealed = interop['sealedPayload']! as Map<String, Object?>;
    final opened = await openPayload(
        sealed['secret']! as String, sealed['sealed']! as String,
        nowSeconds: interop['now']! as int);
    expect(opened?..remove('exp'), sealed['expected']);
  });
}
