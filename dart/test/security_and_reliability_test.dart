import 'dart:convert';
import 'dart:math';

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

const redirectUri = 'https://app.example.com/cb';
const jwt = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.'
    'eyJzdWIiOiJ1c2VyLTEyMyIsImV4cCI6OTk5OTk5OTk5OX0.c2lnbmF0dXJlX3NlY3JldF9ieXRlcw';

void main() {
  group('discovery rejects an unsafe endpoint', () {
    for (final url in [
      'https://127.0.0.1/token',
      'http://localhost:8080/token',
      'https://169.254.169.254/latest/meta-data',
      'https://metadata.google.internal/token',
      'https://10.0.0.1/token',
      'https://2130706433/token',
      'https://0x7f.1/token',
      'https://[::ffff:169.254.169.254]/token',
      'https://[fe80::1]/token',
      'http://id.example.com/token',
      'https://user:pass@id.example.com/token',
    ]) {
      test(url, () async {
        final provider = FakeProvider()..discovery = {'token_endpoint': url};
        await expectLater(
            fetchDiscovery(issuer,
                retry: RetryPolicy.none, transport: provider),
            throwsA(isA<AidDiscoveryError>()));
      });
    }
  });

  test('discovery rejects another issuer and invalid documents', () async {
    final provider = FakeProvider();
    for (final response in [
      json({'issuer': 'https://evil.example.com'}),
      json(const <String, Object?>{}),
      json(const <Object?>[]),
      HttpResponse(200, body: utf8.encode('<html>')),
      HttpResponse(404),
    ]) {
      provider.overrides['/.well-known/openid-configuration'] = () => response;
      await expectLater(
          fetchDiscovery(issuer, retry: RetryPolicy.none, transport: provider),
          throwsA(isA<AidDiscoveryError>()
              .having((error) => error.retryable, 'retryable', isFalse)));
    }
  });

  test('the discovery cache honours Cache-Control and its limit', () async {
    var elapsed = Duration.zero;
    var cacheControl = 'no-store';
    var calls = 0;
    final cache = DiscoveryCache(
      ttlSeconds: 60,
      maxEntries: 2,
      elapsed: () => elapsed,
      transport: _FunctionTransport((request) {
        calls++;
        final base =
            request.url.replaceFirst('/.well-known/openid-configuration', '');
        return HttpResponse(200,
            headers: {'Cache-Control': cacheControl},
            body: utf8.encode(jsonEncode({
              'issuer': base,
              'authorization_endpoint': '$base/authorize',
              'token_endpoint': '$base/token',
            })));
      }),
    );
    await cache.get('https://a.example.com');
    await cache.get('https://a.example.com');
    expect((calls, cache.size), (2, 0));

    cacheControl = 'public, max-age=5';
    await Future.wait([
      cache.get('https://a.example.com'),
      cache.get('https://a.example.com/'),
    ]);
    expect(calls, 3, reason: 'concurrent misses share one request');
    elapsed += const Duration(seconds: 3);
    await cache.get('https://a.example.com');
    expect(calls, 3);
    elapsed += const Duration(seconds: 3);
    await cache.get('https://a.example.com');
    expect(calls, 4);

    await cache.get('https://b.example.com');
    await cache.get('https://c.example.com');
    expect(cache.size, 2);
    await cache.get('https://b.example.com');
    expect(calls, 6);
    await cache.get('https://a.example.com');
    expect(calls, 7, reason: 'the oldest entry was evicted');
  });

  group('rejects a callback with a repeated parameter', () {
    for (final query in [
      'code=a&code=b&state=s',
      'code=a&state=s&state=t',
      'code=a&%63ode=b&state=s',
      'error=a&error=b&state=s',
      'code=a&state=s&iss=x&iss=y',
      'code=a&state=s&redirect_uri=https://evil.example.com',
    ]) {
      test(query, () {
        for (final target in [redirectUri, 'com.example.app:/cb']) {
          expect(() => assertCallbackUrl('$target?$query', target),
              throwsA(isA<AidCallbackError>()));
        }
      });
    }
  });

  test('concurrent refreshes share one token request', () async {
    final provider = FakeProvider();
    final client = AidClient(
      AidConfig(
        issuer: issuer,
        clientId: clientId,
        redirectUri: redirectUri,
        storage: createMockStorage(
            session: createMockSession(
                sub: 'user-1', expiresInSeconds: -10, nowMs: provider.nowMs)),
      ),
      transport: provider,
      nowMs: () => provider.nowMs,
    );
    final tokens = await Future.wait([
      for (var i = 0; i < 20; i++) client.getValidAccessToken(),
      client.refresh().then((session) => session.tokens.accessToken),
    ]);
    expect(tokens.toSet(), {'access-1'});
    expect(provider.requestsTo('/token'), hasLength(1));
  });

  test('refuses redirects', () async {
    final provider = FakeProvider()
      ..overrides['/jwks'] = () =>
          HttpResponse(302, headers: {'location': 'http://169.254.169.254/'});
    await expectLater(
        requestWithRetry(provider, const AidHttpRequest('GET', '$issuer/jwks'),
            retry: const RetryPolicy(baseDelayMs: 0)),
        throwsA(isA<RedirectNotAllowedException>()));
    expect(provider.requests, hasLength(1));
  });

  test('an oversized response is a typed error and is not requested again',
      () async {
    final provider = FakeProvider()
      ..overrides['/.well-known/openid-configuration'] =
          () => throw const ResponseSizeException(defaultMaxResponseBytes);
    await expectLater(
        fetchDiscovery(issuer, transport: provider),
        throwsA(isA<AidDiscoveryError>()
            .having((error) => error.message, 'message', contains('524288'))));
    final request = provider.requests.single;
    expect(request.maxBytes, 512 * 1024);

    provider.overrides['/token'] =
        () => throw const ResponseSizeException(maxTokenResponseBytes);
    provider.overrides.remove('/.well-known/openid-configuration');
    final server = AidServerClient(
        const AidServerConfig(
            issuer: issuer, clientId: clientId, clientSecret: clientSecret),
        transport: provider);
    await expectLater(server.refresh('r'), throwsA(isA<AidTokenError>()));
    expect(provider.requestsTo('/token').single.maxBytes, 1024 * 1024);
  });

  test('retries transient failures of idempotent requests', () async {
    final provider = FakeProvider();
    const request = AidHttpRequest('GET', '$issuer/jwks');
    const policy = RetryPolicy(baseDelayMs: 0);
    var attempts = 0;
    provider.overrides['/jwks'] = () => switch (++attempts) {
          1 => HttpResponse(503, headers: {'Retry-After': '0'}),
          2 => throw AidNetworkError('reset'),
          _ => HttpResponse(200, body: utf8.encode('ok')),
        };
    expect(
        (await requestWithRetry(provider, request, retry: policy)).text, 'ok');
    expect(attempts, 3);

    provider
      ..requests.clear()
      ..overrides['/jwks'] = () => HttpResponse(404);
    await requestWithRetry(provider, request, retry: policy);
    expect(provider.requests, hasLength(1));
  });

  test('retry delays are bounded', () {
    const policy = RetryPolicy(baseDelayMs: 100, maxDelayMs: 250);
    for (var i = 0; i < 100; i++) {
      expect(policy.backoffMs(0), inInclusiveRange(50, 100));
      expect(policy.backoffMs(40), inInclusiveRange(125, 250));
    }
  });

  test('errors remove secrets', () {
    final error = AidTokenError('Failed Bearer topSecretBearer99 $jwt '
        'https://app.example/cb?code=secretCode1&state=st2');
    for (final secret in ['topSecretBearer99', jwt, 'secretCode1', 'st2']) {
      expect('$error', isNot(contains(secret)));
    }
    expect(aidErrorCode(error), 'TOKEN_ERROR');
    expect(aidErrorRecovery(error), isNotEmpty);
    expect(aidErrorCode(StateError('x')), 'UNKNOWN');
  });

  test('arbitrary input never escapes validation', () {
    const alphabet = 'abc123:/?#[]@!\$&\'()*+,;=-._~%\r\n\x00 \\';
    final random = Random(0x12345678);
    final samples = [
      '',
      'http://169.254.169.254',
      'https://[::ffff:169.254.169.254]',
      'javascript:alert(1)',
      '//evil.example/cb',
      r'/\evil.example',
      '$redirectUri?code=a&id_token=$jwt',
      r'https://app.example.com\@evil.example/cb',
      'https://app.example.com@evil.example/cb',
      for (var i = 0; i < 2000; i++)
        ['', 'https://', 'https://app.example.com', '/'][i % 4] +
            [
              for (var length = 1 + random.nextInt(40); length > 0; length--)
                alphabet[random.nextInt(alphabet.length)]
            ].join(),
    ];
    // Any exception other than an AidError fails the test.
    for (final sample in samples) {
      try {
        expect(normalizeIssuer(sample), matches(r'^https?://'));
      } on AidError catch (error) {
        expect(error.message, isNot(contains(jwt)));
      }
      try {
        expect(normalizeReturnTo(sample, redirectUri),
            matches(r'^https://app\.example\.com(?:[/?#]|$)'));
      } on AidError {
        // Rejected, as most samples are.
      }
      try {
        assertCallbackUrl(sample, redirectUri);
        expect(sample, startsWith(redirectUri));
      } on AidError {
        // Rejected, as most samples are.
      }
      expect(redact({'token': sample}), {'token': '[redacted]'});
    }
  });
}

final class _FunctionTransport implements AidHttpTransport {
  _FunctionTransport(this._respond);

  final HttpResponse Function(AidHttpRequest request) _respond;

  @override
  Future<HttpResponse> send(AidHttpRequest request) async => _respond(request);
}
