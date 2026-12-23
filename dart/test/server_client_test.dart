import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

const redirectUri = 'https://app.example.com/callback';

void main() {
  late FakeProvider provider;
  late AidServerClient client;

  setUp(() {
    provider = FakeProvider();
    client = AidServerClient(
      const AidServerConfig(
          issuer: issuer, clientId: clientId, clientSecret: clientSecret),
      transport: provider,
    );
  });

  test('completes the confidential flow', () async {
    final verifier = createCodeVerifier();
    final challenge = createCodeChallenge(verifier);
    final url = Uri.parse(await client.authorizationUrl(
      redirectUri: redirectUri,
      state: 'state-1',
      nonce: 'nonce-1',
      codeChallenge: challenge,
      extra: {'audience': 'api'},
    ));
    expect(url.queryParameters, {
      'tenant': 't1',
      'audience': 'api',
      'response_type': 'code',
      'client_id': clientId,
      'redirect_uri': redirectUri,
      'scope': 'openid profile email',
      'state': 'state-1',
      'nonce': 'nonce-1',
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
    });

    provider.codes['good'] = (challenge, 'nonce-1');
    final tokens = await client.exchangeCode(
        code: 'good', redirectUri: redirectUri, codeVerifier: verifier);
    final request = provider.requestsTo('/token').single;
    expect(request.headers['Authorization'],
        'Basic Y2xpZW50LTEyMzp0ZXN0LWNsaWVudC1zZWNyZXQ=');
    expect(request.body, isNot(contains(clientSecret)));

    final user = await client.verifyIdToken(tokens.idToken!,
        nonce: 'nonce-1', now: provider.nowMs / 1000);
    expect(user.sub, 'user-1');
    await expectLater(
        client.verifyIdToken(tokens.idToken!,
            nonce: 'other', now: provider.nowMs / 1000),
        throwsA(isA<AidTokenError>()));
    expect((await client.userInfo(tokens.accessToken)).name, 'Profile Updated');
    expect(
        (await client.refresh(tokens.refreshToken!)).accessToken, 'access-2');
  });

  test('keeps the refresh token when the provider does not rotate it',
      () async {
    provider.overrides['/token'] =
        () => json({'access_token': 'a', 'expires_in': 60});
    expect((await client.refresh('refresh-1')).refreshToken, 'refresh-1');
  });

  test('token errors do not repeat secrets', () async {
    provider.overrides['/token'] = () => json({
          'error': 'invalid_client',
          'error_description': 'Bearer topSecretBearer99 rejected',
        }, 401);
    await expectLater(
      client.exchangeCode(code: 'secret-code1', redirectUri: redirectUri),
      throwsA(isA<AidTokenError>()
          .having((error) => error.oauthError, 'oauthError', 'invalid_client')
          .having(
              (error) => '$error',
              'text',
              allOf(
                  isNot(contains('topSecretBearer99')),
                  isNot(contains('secret-code1')),
                  isNot(contains(clientSecret))))),
    );
    expect(provider.requestsTo('/token'), hasLength(1));
  });

  test('rejects reserved parameters and invalid input', () async {
    final throwsConfigurationError = throwsA(isA<AidConfigurationError>());
    for (final name in ['state', 'Redirect_URI', 'code_challenge_method']) {
      await expectLater(
          client.authorizationUrl(
              redirectUri: redirectUri, state: 's', extra: {name: 'x'}),
          throwsConfigurationError);
    }
    for (final target in [
      'http://app.example.com/callback',
      'https://user@app.example.com/callback',
    ]) {
      await expectLater(client.exchangeCode(code: 'c', redirectUri: target),
          throwsConfigurationError);
    }
    await expectLater(client.refresh(''), throwsConfigurationError);
    expect(
        () => AidServerClient(const AidServerConfig(
            issuer: issuer, clientId: clientId, clientSecret: '')),
        throwsConfigurationError);

    provider.discovery = {
      'grant_types_supported': ['authorization_code']
    };
    await expectLater(
        client.refresh('r'), throwsA(isA<AidAuthenticationError>()));
  });

  test('a sealed payload resists tampering, expiry and other secrets',
      () async {
    const secret = 'a-long-enough-test-secret';
    final sealed = await sealPayload(secret, {'sub': 'u'},
        ttlSeconds: 60, nowSeconds: 100);
    expect(await openPayload(secret, sealed, nowSeconds: 159),
        {'sub': 'u', 'exp': 160});
    final last = sealed.endsWith('A') ? 'B' : 'A';
    for (final (key, value, now) in [
      (secret, sealed, 160),
      ('another-long-enough-secret', sealed, 100),
      (secret, sealed.replaceRange(5, 6, sealed[5] == 'A' ? 'B' : 'A'), 100),
      (secret, '${sealed.substring(0, sealed.length - 2)}$last$last', 100),
      (secret, sealed.replaceFirst('v1', 'v2'), 100),
      (secret, 'v1..', 100),
      (secret, null, 100),
    ]) {
      expect(await openPayload(key, value, nowSeconds: now), isNull);
    }
    await expectLater(
        sealPayload('short', const {}), throwsA(isA<AidConfigurationError>()));
  });
}
