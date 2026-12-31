/// Device flow, DPoP, PAR, import, proactive refresh and sign-out revocation.
library;

import 'dart:async';
import 'dart:convert';

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

const redirectUri = 'https://app.example.com/callback';

void main() {
  late FakeProvider provider;

  setUp(() => provider = FakeProvider());

  AidClient newClient({
    AidStorage? storage,
    bool dpop = false,
    int? expiryWarningSeconds,
    int leewaySeconds = 60,
  }) =>
      AidClient(
        AidConfig(
          issuer: issuer,
          clientId: clientId,
          redirectUri: redirectUri,
          storage: storage ?? MemoryStorage(),
          maxRetries: 0,
          dpop: dpop,
          leewaySeconds: leewaySeconds,
          expiryWarningSeconds: expiryWarningSeconds,
        ),
        transport: provider,
        nowMs: () => provider.nowMs,
      );

  void advertiseDevice() {
    provider.discovery['device_authorization_endpoint'] = '$issuer/device';
    provider.overrides['/device'] = () => json({
          'device_code': 'device-code-1',
          'user_code': 'ABCD1234',
          'verification_uri': '$issuer/device-verify',
          'verification_uri_complete':
              '$issuer/device-verify?user_code=ABCD-1234',
          'expires_in': 600,
          'interval': 5,
        });
  }

  Future<Map<String, Object?>> approvedBody() async => {
        'access_token': 'device-access',
        'token_type': 'Bearer',
        'id_token': await provider.idToken(),
        'refresh_token': 'device-refresh',
        'expires_in': 3600,
        'scope': 'openid profile email',
      };

  Future<AidTokens> importTokens(
      {String? aud, String tokenType = 'Bearer'}) async {
    return AidTokens(
      accessToken: 'external-access',
      tokenType: tokenType,
      idToken: await provider.idToken({if (aud != null) 'aud': aud}),
      refreshToken: 'external-refresh',
      expiresIn: 3600,
    );
  }

  test('device request, poll pending then approved, restart restores',
      () async {
    advertiseDevice();
    var polls = 0;
    provider.overrides['/token'] = () async {
      polls++;
      if (polls <= 2) {
        return json({'error': 'authorization_pending'}, 400);
      }
      return json(await approvedBody());
    };
    final storage = MemoryStorage();
    final client = newClient(storage: storage);
    final auth = await client.requestDeviceAuthorization();
    expect(auth.userCode, 'ABCD1234');
    expect(auth.formattedUserCode, 'ABCD-1234');
    expect(auth.verificationUriComplete, endsWith('user_code=ABCD-1234'));
    expect(auth.intervalSeconds, 5);
    expect(auth.expiresAt, provider.nowMs + 600000);

    final seen = <AidDevicePollStatus>[];
    final session = await client.pollDeviceToken(auth,
        intervalSeconds: 0.01, onPoll: (update) => seen.add(update.status));
    expect(session.user.sub, 'user-1');
    expect(session.tokens.accessToken, 'device-access');
    expect(seen, [
      AidDevicePollStatus.pending,
      AidDevicePollStatus.pending,
      AidDevicePollStatus.approvedOnPhone,
    ]);

    final restarted = newClient(storage: storage);
    expect((await restarted.getSession())?.user.sub, 'user-1');
    expect(await restarted.isAuthenticated(), isTrue);
  });

  test('slow_down grows interval and observer cancellation stops poll',
      () async {
    advertiseDevice();
    var polls = 0;
    provider.overrides['/token'] = () async {
      polls++;
      if (polls == 1) {
        return json({'error': 'authorization_pending'}, 400);
      }
      if (polls == 2) {
        return json({'error': 'slow_down'}, 400);
      }
      return json(await approvedBody());
    };
    final client = newClient();
    final auth = await client.requestDeviceAuthorization();
    final seen = <(AidDevicePollStatus, double)>[];
    var cancelled = false;
    await expectLater(
      client.pollDeviceToken(auth, intervalSeconds: 0.01, onPoll: (update) {
        seen.add((update.status, update.intervalSeconds));
        if (update.status == AidDevicePollStatus.slowDown) {
          cancelled = client.cancelDeviceAuthorization();
        }
      }),
      throwsA(isA<AidNetworkError>()
          .having((error) => error.code, 'code', AidErrorCode.network)),
    );
    expect(cancelled, isTrue);
    expect(seen.map((entry) => entry.$1),
        [AidDevicePollStatus.pending, AidDevicePollStatus.slowDown]);
    expect(seen[1].$2, closeTo(5.01, 0.001));
    expect(await client.getSession(), isNull);
  });

  test('denied and expired are typed token errors', () async {
    advertiseDevice();
    for (final code in ['access_denied', 'expired_token']) {
      provider.overrides['/token'] = () => json({'error': code}, 400);
      final client = newClient();
      final auth = await client.requestDeviceAuthorization();
      await expectLater(
        client.pollDeviceToken(auth, intervalSeconds: 0.01),
        throwsA(isA<AidTokenError>()
            .having((error) => error.oauthError, 'oauthError', code)
            .having((error) => error.code, 'code', AidErrorCode.token)
            .having((error) => error.retryable, 'retryable', isFalse)),
      );
      expect(await client.getSession(), isNull);
    }
  });

  test('cancel stops a background poll', () async {
    advertiseDevice();
    provider.overrides['/token'] =
        () => json({'error': 'authorization_pending'}, 400);
    final client = newClient();
    final auth = await client.requestDeviceAuthorization();
    final future = client.pollDeviceToken(auth, intervalSeconds: 30);
    final deadline = DateTime.now().add(const Duration(seconds: 5));
    while (provider.requestsTo('/token').isEmpty) {
      expect(DateTime.now().isBefore(deadline), isTrue,
          reason: 'first poll never ran');
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(client.cancelDeviceAuthorization(), isTrue);
    await expectLater(future, throwsA(isA<AidNetworkError>()));
    expect(client.cancelDeviceAuthorization(), isFalse);
    expect(await client.getSession(), isNull);
  });

  test('importSession verifies audience and subject', () async {
    final client = newClient();
    final session = await client.importSession(await importTokens());
    expect(session.user.sub, 'user-1');
    expect(session.tokens.expiresAt, provider.nowMs + 3600000);

    await expectLater(
      client.importSession(await importTokens(),
          expectedUser: const AidUser(sub: 'someone-else')),
      throwsA(isA<AidTokenError>()),
    );

    final fresh = newClient();
    await expectLater(
      fresh.importSession(await importTokens(aud: 'other-client')),
      throwsA(isA<AidTokenError>()),
    );
    expect(await fresh.getSession(), isNull);
  });

  test('PAR is used when advertised', () async {
    provider.discovery['pushed_authorization_request_endpoint'] =
        '$issuer/par';
    provider.overrides['/par'] =
        () => json({'request_uri': 'urn:example:par-1', 'expires_in': 60});
    final client = newClient();
    final request = await client.createAuthorizationRequest();
    expect(request.authorizationUrl, contains('request_uri='));
    expect(request.authorizationUrl, isNot(contains('code_challenge=')));
    final parRequests = provider.requestsTo('/par');
    expect(parRequests.length, 1);
    final form = FakeProvider.form(parRequests.single);
    expect(form['code_challenge'], isNotEmpty);
    expect(form['response_type'], 'code');
  });

  test('DPoP proofs on device poll, server flows, bound scheme', () async {
    advertiseDevice();
    provider.overrides['/token'] = () async => json(await approvedBody());
    final client = newClient(dpop: true);
    final auth = await client.requestDeviceAuthorization();
    await client.pollDeviceToken(auth, intervalSeconds: 0.01);
    final proof = provider.requestsTo('/token').last.headers['DPoP'];
    expect(proof, isNotNull);
    final header = (jsonDecode(utf8.decode(
                base64Url.decode(base64Url.normalize(proof!.split('.')[0]))))
            as Map)
        .cast<String, Object?>();
    expect(header['typ'], 'dpop+jwt');
    expect(header['alg'], 'ES256');
    expect(header.containsKey('kid'), isFalse);
    expect((header['jwk']! as Map)['crv'], 'P-256');

    // Bound token uses the DPoP scheme on authorized requests.
    final boundClient = newClient();
    await boundClient.importSession(
        await importTokens(tokenType: 'DPoP'));
    await boundClient.authorizedRequest('GET', '$issuer/userinfo',
        allowedOrigins: [issuer]);
    expect(
        provider.requestsTo('/userinfo').last.headers['Authorization'],
        'DPoP external-access');

    // Server client sends proofs too when enabled.
    final server = AidServerClient(
      AidServerConfig(
        issuer: issuer,
        clientId: clientId,
        clientSecret: clientSecret,
        dpop: true,
      ),
      transport: provider,
    );
    await server.refresh('some-refresh');
    expect(provider.requestsTo('/token').last.headers['DPoP'], isNotNull);
    await server.userInfo('bound-access', tokenType: 'DPoP');
    expect(
        provider.requestsTo('/userinfo').last.headers['Authorization'],
        'DPoP bound-access');
  });

  test('session expiry observability', () async {
    final client = newClient(expiryWarningSeconds: 60, leewaySeconds: 5);
    await client.importSession(AidTokens(
      accessToken: 'external-access',
      idToken: await provider.idToken(),
      refreshToken: 'external-refresh',
      expiresAt: provider.nowMs + 30000,
      obtainedAt: provider.nowMs,
    ));
    final info = await client.introspectSession();
    expect(info.secondsRemaining,
        allOf(greaterThanOrEqualTo(29), lessThanOrEqualTo(30)));
    expect(info.canRefresh, isTrue);
    expect(info.expiringSoon, isTrue);
    expect(info.authenticated, isTrue);
  });

  test('proactive refresh fires with an observer', () async {
    final seeded = createMockSession(
      sub: 'user-1',
      accessToken: 'access-0',
      refreshToken: 'refresh-0',
      expiresInSeconds: 121,
      nowMs: provider.nowMs,
    );
    final client = newClient(storage: createMockStorage(session: seeded));
    final unsubscribe = client.onAuthStateChange((_) {});
    addTearDown(() {
      unsubscribe();
      client.destroy();
    });
    final deadline = DateTime.now().add(const Duration(seconds: 8));
    while (provider.requestsTo('/token').isEmpty) {
      expect(DateTime.now().isBefore(deadline), isTrue,
          reason: 'proactive refresh never fired');
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
  });

  test('sign-out revocation reported and skippable', () async {
    final client = newClient();
    await client.importSession(await importTokens());
    await client.signOut();
    expect(client.lastSignOutRevoked, isTrue);
    expect(provider.requestsTo('/revoke').length, 1);
    expect(await client.getSession(), isNull);

    await client.importSession(await importTokens());
    await client.signOut(revoke: false);
    expect(client.lastSignOutRevoked, isFalse);
    expect(provider.requestsTo('/revoke').length, 1);
  });
}
