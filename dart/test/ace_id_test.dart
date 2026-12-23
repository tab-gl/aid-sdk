import 'dart:async';
import 'dart:convert';

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

import 'fake_provider.dart';

const redirectUri = 'https://app.example.com/callback';
const discoveryPath = '/.well-known/openid-configuration';

Matcher throwsError<T extends AidError>([String text = '']) => throwsA(
    isA<T>().having((error) => error.message, 'message', contains(text)));

final class BrokenStorage implements AidStorage {
  @override
  String? get(String key) => throw StateError('disk');

  @override
  void set(String key, String value) => throw StateError('disk');

  @override
  void remove(String key) => throw StateError('disk');
}

/// A storage whose writes finish when the test says so.
final class SlowStorage implements AidStorage {
  final MemoryStorage inner = MemoryStorage();
  Completer<void>? gate;

  @override
  String? get(String key) => inner.get(key);

  @override
  Future<void> set(String key, String value) async {
    await gate?.future;
    inner.set(key, value);
  }

  @override
  void remove(String key) => inner.remove(key);
}

void main() {
  late FakeProvider provider;
  late MemoryStorage storage;

  setUp(() {
    provider = FakeProvider();
    storage = MemoryStorage();
  });

  AidClient newClient({
    AidStorage? store,
    String id = clientId,
    String redirect = redirectUri,
    int maxRetries = 0,
    AidLogSink? logger,
  }) =>
      AidClient(
        AidConfig(
          issuer: issuer,
          clientId: id,
          redirectUri: redirect,
          storage: store ?? storage,
          maxRetries: maxRetries,
          debug: logger != null,
          logger: logger,
        ),
        transport: provider,
        nowMs: () => provider.nowMs,
      );

  void approve(AidAuthorizationRequest request) =>
      provider.codes['good'] = (request.codeChallenge, request.nonce);

  Future<AidCallbackResult> signIn(AidClient client,
      [AidAuthorizationOptions options =
          const AidAuthorizationOptions()]) async {
    final request = await client.createAuthorizationRequest(options);
    approve(request);
    return client.handleCallback(
        '${client.config.redirectUri}?code=good&state=${request.state}');
  }

  void storeSession({String? refreshToken = 'refresh-0'}) {
    final session = createMockSession(
      sub: 'user-1',
      accessToken: 'access-0',
      refreshToken: refreshToken,
      expiresInSeconds: -10,
      nowMs: provider.nowMs,
    );
    storage.set('aid:session', jsonEncode(session.toJson()));
  }

  group('sign-in', () {
    test('completes with PKCE', () async {
      var client = newClient();
      final request = await client.createAuthorizationRequest(
        const AidAuthorizationOptions(
          prompt: ['login', 'consent'],
          loginHint: 'ada@example.com',
          maxAge: 120,
          additionalParameters: {'audience': 'api'},
          returnTo: '/dashboard',
        ),
      );
      final query = Uri.parse(request.authorizationUrl).queryParameters;
      expect(query['tenant'], 't1', reason: 'the endpoint keeps its own query');
      expect(query['code_challenge_method'], 'S256');
      expect(query['code_challenge'], request.codeChallenge);
      expect(query['prompt'], 'login consent');
      expect(query['max_age'], '120');
      expect(query['audience'], 'api');
      expect(request.authorizationUrl, isNot(contains(request.codeVerifier)));
      expect(await client.hasPendingAuthorization(), isTrue);

      // The app may have been restarted while the browser was open.
      client = newClient();
      approve(request);
      final result = await client.handleCallback('$redirectUri?code=good'
          '&state=${request.state}&iss=${Uri.encodeComponent(issuer)}');
      expect(result.user.sub, 'user-1');
      expect(result.user.emailVerified, isTrue);
      expect(result.user.extraClaims, {'tenant': 't1'});
      expect(result.returnTo, 'https://app.example.com/dashboard');
      expect(await client.getAccessToken(), 'access-1');
      expect(await client.isAuthenticated(), isTrue);
      expect(await client.hasPendingAuthorization(), isFalse);
      expect((await client.getIdTokenClaims())?['sub'], 'user-1');

      final reopened = newClient();
      expect((await reopened.getSession())?.toJson(), result.session.toJson());
      expect(await reopened.getIdTokenClaims(), isNull,
          reason: 'claims from storage are not trusted');
      expect((await reopened.getVerifiedIdTokenClaims())?['sub'], 'user-1');
    });

    test('accepts a callback once, even when it is delivered twice at once',
        () async {
      final client = newClient();
      final request = await client.createAuthorizationRequest();
      approve(request);
      final url = '$redirectUri?code=good&state=${request.state}';
      final first = client.handleCallback(url);
      await expectLater(
          client.handleCallback(url), throwsError<AidCallbackError>());
      expect((await first).user.sub, 'user-1');
      await expectLater(
          client.handleCallback(url), throwsError<AidCallbackError>());
      expect(provider.requestsTo('/token'), hasLength(1));
    });

    test('a forged callback does not consume the transaction', () async {
      final client = newClient();
      final request = await client.createAuthorizationRequest();
      final state = request.state;
      for (final query in [
        '?code=c&state=wrong',
        '?error=access_denied&state=wrong',
        '?error=access_denied',
        '?code=c&error=access_denied&state=$state',
        '?code=c&state=$state&iss=https://evil.example.com',
        '?code=c&state=$state&iss=javascript:alert(1)',
        '?code=c&code=d&state=$state',
        '?code=c',
      ]) {
        await expectLater(client.handleCallback('$redirectUri$query'),
            throwsError<AidCallbackError>());
        expect(await client.hasPendingAuthorization(), isTrue, reason: query);
      }
      expect(provider.requestsTo('/token'), isEmpty);

      await expectLater(
          client.handleCallback('$redirectUri?error=access_denied'
              '&error_description=No&state=$state'),
          throwsError<AidCallbackError>('access_denied - No'));
      expect(await client.hasPendingAuthorization(), isFalse);
    });

    test('rejects an expired or cancelled transaction', () async {
      final client = newClient();
      final request = await client.createAuthorizationRequest();
      provider.nowMs += 600001;
      expect(await client.hasPendingAuthorization(), isFalse);
      await expectLater(
          client.handleCallback('$redirectUri?code=c&state=${request.state}'),
          throwsError<AidCallbackError>('expired'));

      await client.createAuthorizationRequest();
      await client.cancelPendingAuthorization();
      expect(await client.hasPendingAuthorization(), isFalse);
    });

    test('rejects a wrong nonce and a stale authentication', () async {
      final client = newClient();
      provider.claims = {'nonce': 'other'};
      await expectLater(signIn(client), throwsError<AidTokenError>('nonce'));
      provider.claims = {'auth_time': provider.nowMs ~/ 1000 - 500};
      await expectLater(
          signIn(client, const AidAuthorizationOptions(maxAge: 60)),
          throwsError<AidTokenError>('max_age'));
      expect(await client.getSession(), isNull);
    });

    test('rejects invalid options', () async {
      final client = newClient();
      for (final options in const [
        AidAuthorizationOptions(additionalParameters: {'Client_ID': 'x'}),
        AidAuthorizationOptions(additionalParameters: {'a b': 'x'}),
        AidAuthorizationOptions(prompt: []),
        AidAuthorizationOptions(acrValues: ['a b']),
        AidAuthorizationOptions(loginHint: 'a\nb'),
        AidAuthorizationOptions(maxAge: -1),
        AidAuthorizationOptions(returnTo: 'https://evil.example.com/'),
      ]) {
        await expectLater(client.createAuthorizationRequest(options),
            throwsError<AidConfigurationError>());
      }
    });

    test('works with a private-use redirect of a native app', () async {
      const native = 'com.example.app:/callback';
      final client = newClient(redirect: native);
      final result = await signIn(
          client, const AidAuthorizationOptions(returnTo: '/settings'));
      expect(result.returnTo, '/settings');
      final request = await client.createAuthorizationRequest();
      for (final url in [
        'com.example.other:/callback',
        'com.example.app:/other',
        'com.example.app://callback',
        'https://app.example.com/callback',
      ]) {
        await expectLater(
            client.handleCallback('$url?code=good&state=${request.state}'),
            throwsError<AidCallbackError>());
      }
    });

    test('a sign-out during the callback wins', () async {
      final client = newClient();
      provider.overrides['/token'] = () async {
        provider.overrides.remove('/token');
        await client.signOut();
        return json({
          'access_token': 'late',
          'id_token': await provider.idToken({
            'nonce': provider.codes['good']!.$2,
          }),
        });
      };
      await expectLater(signIn(client), throwsError<AidCallbackError>());
      expect(await client.getSession(), isNull);
    });
  });

  group('refresh', () {
    test('is never retried, and neither is a code exchange', () async {
      final client = newClient(maxRetries: 2);
      for (final respond in <HttpResponse Function()>[
        () => HttpResponse(503, body: utf8.encode('{}')),
        () => throw AidNetworkError('reset'),
      ]) {
        provider
          ..requests.clear()
          ..overrides['/token'] = respond;
        await expectLater(signIn(client), throwsError<AidTokenError>());
        expect(provider.requestsTo('/token'), hasLength(1));

        storeSession();
        provider.requests.clear();
        await expectLater(client.refresh(), throwsError<AidTokenError>());
        expect(provider.requestsTo('/token'), hasLength(1));
      }
    });

    test('rotates tokens and reports state', () async {
      storeSession();
      final client = newClient();
      final states = <String>[];
      final events = <Object?>[];
      final stop = client.onAuthStateChange((state) {
        states.add(state.status.value);
        throw StateError('a listener failure must not escape');
      });
      client
        ..on('refresh', (payload) => events.add(payload['rotated']))
        ..once('refresh', (_) => events.add('once'));
      expect(await client.getValidAccessToken(), 'access-1');
      expect(await client.getValidAccessToken(), 'access-1');
      expect(states, ['unauthenticated', 'refreshing', 'authenticated']);
      expect(events, [true, 'once']);
      final form = FakeProvider.form(provider.requestsTo('/token').single);
      expect(form['refresh_token'], 'refresh-0');
      expect(form['client_id'], clientId);

      stop();
      await client.refresh();
      expect(states, hasLength(3));
      expect(events, [true, 'once', true]);
    });

    test('rejects another subject', () async {
      storeSession();
      provider.claims = {'sub': 'someone-else'};
      final client = newClient();
      await expectLater(
          client.refresh(), throwsError<AidTokenError>('subject'));
      expect(
          (await client.getAuthState()).status, AidSessionStatus.refreshFailed);
      expect((await client.getSession())?.user.sub, 'user-1');
    });

    test('invalid_grant ends the session', () async {
      storeSession();
      final client = newClient();
      final reasons = <Object?>[];
      client.on('logout', (payload) => reasons.add(payload['reason']));
      provider.overrides['/token'] =
          () => json({'error': 'invalid_grant'}, 400);
      await expectLater(client.refresh(), throwsError<AidTokenError>());
      expect(await client.getSession(), isNull);
      expect(reasons, ['invalid-grant']);
    });

    test('invalid_grant adopts a session that another process rotated',
        () async {
      storeSession();
      final other = newClient();
      provider.overrides['/token'] = () async {
        provider.overrides.remove('/token');
        await other.refresh();
        return json({'error': 'invalid_grant'}, 400);
      };
      expect((await newClient().refresh()).tokens.accessToken, 'access-1');
    });

    test('a sign-out during the request wins', () async {
      storeSession();
      final client = newClient();
      provider.overrides['/token'] = () async {
        await client.signOut();
        return json({'access_token': 'late', 'expires_in': 3600});
      };
      await expectLater(
          client.refresh(), throwsError<AidAuthenticationError>());
      expect(await client.getSession(), isNull);
      expect((await client.getAuthState()).status,
          AidSessionStatus.unauthenticated);
    });

    test('does not replace the session of a sign-in that finished meanwhile',
        () async {
      storeSession();
      final client = newClient();
      provider.overrides['/token'] = () async {
        provider.overrides.remove('/token');
        await client.signOut();
        await signIn(client);
        return json({'access_token': 'late', 'expires_in': 3600});
      };
      await expectLater(
          client.refresh(), throwsError<AidAuthenticationError>());
      expect(await client.getAccessToken(), 'access-1');
      expect(client.state.status, AidSessionStatus.authenticated);
    });

    test('a sign-out during a slow write wins', () async {
      storeSession();
      final slow = SlowStorage()
        ..inner.set('aid:session', storage.get('aid:session')!);
      final client = newClient(store: slow);
      final gate = slow.gate = Completer<void>();
      final refreshed =
          expectLater(client.refresh(), throwsError<AidAuthenticationError>());
      while (provider.requestsTo('/jwks').isEmpty) {
        await Future<void>.delayed(Duration.zero);
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
      final signedOut = client.signOut();
      await Future<void>.delayed(Duration.zero);
      gate.complete();
      await signedOut;
      await refreshed;
      expect(slow.get('aid:session'), isNull);
      expect(client.state.status, AidSessionStatus.unauthenticated);
    });

    test('an expired session without a refresh token ends', () async {
      storeSession(refreshToken: null);
      final client = newClient();
      expect(await client.recoverSession(), isNull);
      expect(await client.getSession(), isNotNull);
      expect(await client.getValidAccessToken(), isNull);
      expect(await client.getSession(), isNull);
    });

    test('an unreachable provider does not end the session', () async {
      storeSession();
      provider.overrides['/token'] = () => throw AidNetworkError('offline');
      final client = newClient();
      expect(await client.recoverSession(), isNull);
      expect(await client.getSession(), isNotNull);
      provider.overrides.remove('/token');
      expect((await client.refresh()).tokens.accessToken, 'access-1');
    });
  });

  test('fetches the profile of the same subject only', () async {
    final client = newClient();
    await signIn(client);
    provider.requests.clear();
    final profiles = await Future.wait(
        [client.fetchUserProfile(), client.fetchUserProfile()]);
    expect(profiles.first.name, 'Profile Updated');
    expect(provider.requestsTo('/userinfo'), hasLength(1));
    expect((await client.getUser())?.name, 'Profile Updated');
    expect(client.state.session?.user.name, 'Profile Updated');

    provider.userInfoSubject = 'someone-else';
    await expectLater(
        client.fetchUserProfile(), throwsError<AidAuthenticationError>());
    provider.overrides['/userinfo'] = () => HttpResponse(503);
    await expectLater(
        client.fetchUserProfile(),
        throwsA(isA<AidProfileError>()
            .having((error) => error.retryable, 'retryable', isTrue)));
    expect(
        (await client.fetchUserProfile(useCachedSession: true)).sub, 'user-1');
  });

  test('sends the access token to allowed origins only', () async {
    final client = newClient();
    await signIn(client);
    for (final (url, origins) in [
      (api, null),
      (api, ['https://other.example.com']),
      ('http://api.example.com/protected', ['http://api.example.com']),
      (
        'https://api.example.com.evil.test/protected',
        ['https://api.example.com']
      ),
    ]) {
      await client.authorizedRequest('GET', url, allowedOrigins: origins);
    }
    for (final request in provider.requestsTo('/protected')) {
      expect(request.headers, isNot(contains('Authorization')));
    }

    provider.requests.clear();
    final response = await client.authorizedRequest('GET', api,
        allowedOrigins: ['https://api.example.com']);
    expect(response.status, 200);
    expect([
      for (final request in provider.requestsTo('/protected'))
        request.headers['Authorization']
    ], [
      'Bearer access-1',
      'Bearer access-2'
    ]);
  });

  test('signs out locally and at the provider', () async {
    final client = newClient();
    await signIn(client);
    final url =
        Uri.parse((await client.signOut(redirectTo: '$redirectUri/bye'))!);
    expect(url.path, '/logout');
    expect(url.queryParameters['post_logout_redirect_uri'], '$redirectUri/bye');
    expect(FakeProvider.form(provider.requestsTo('/revoke').single)['token'],
        'refresh-1');
    expect(await client.getSession(), isNull);

    await signIn(client);
    await expectLater(client.signOut(redirectTo: 'https://evil.example.com/'),
        throwsError<AidConfigurationError>());
    expect(await client.getSession(), isNull,
        reason: 'the local session ends even if the target is rejected');

    client.clearDiscoveryCache();
    provider.overrides[discoveryPath] = () => throw AidNetworkError('offline');
    expect(await client.signOut(), isNull);
    expect(await client.signOut(redirectTo: redirectUri), redirectUri);
  });

  test('isolates clients and repairs corrupt entries', () async {
    await signIn(newClient());
    expect(await newClient(id: 'another-client').getSession(), isNull);
    expect(await newClient().getSession(), isNotNull);
    for (final raw in [
      'not json',
      '[]',
      '{"user":{"sub":""},"tokens":{"accessToken":"a"}}',
      '{"user":{"sub":"u"}}',
    ]) {
      storage.set('aid:session', raw);
      expect(await newClient().getSession(), isNull, reason: raw);
      expect(storage.get('aid:session'), isNull, reason: raw);
    }
  });

  test('reports storage failures as typed errors', () async {
    final client = newClient(store: BrokenStorage());
    expect(await client.getSession(), isNull);
    await expectLater(
        client.createAuthorizationRequest(), throwsError<AidStorageError>());
    await expectLater(client.signOut(), throwsError<AidStorageError>());
  });

  test('introspection contains no credentials', () async {
    final client = newClient();
    expect((await client.introspectSession()).health,
        AidSessionHealth.unauthenticated);
    final tokens = (await signIn(client)).tokens;
    final info = await client.introspectSession();
    expect(info.authenticated, isTrue);
    expect(info.health, AidSessionHealth.valid);
    expect(info.scopes, ['openid', 'profile', 'email']);
    final text = jsonEncode(info.toJson());
    expect(text, isNot(contains(tokens.accessToken)));
    expect(text, isNot(contains(tokens.idToken)));
    provider.nowMs += 3550000;
    expect((await client.introspectSession()).health, AidSessionHealth.expired);
  });

  test('validates the configuration offline and online', () async {
    expect((await newClient().validateConfiguration()).ok, isTrue);
    provider.discovery = {
      'code_challenge_methods_supported': ['plain'],
      'id_token_signing_alg_values_supported': ['HS256'],
    };
    final report = await newClient().validateConfiguration();
    expect(report.ok, isFalse);
    expect(report.summary, contains('pkce-s256, signing-algorithm'));

    for (final config in const [
      AidConfig(
          issuer: 'http://id.example.com',
          clientId: 'c',
          redirectUri: redirectUri),
      AidConfig(issuer: issuer, clientId: ' ', redirectUri: redirectUri),
      AidConfig(
          issuer: issuer,
          clientId: 'c',
          redirectUri: 'http://app.example.com/callback'),
      AidConfig(issuer: issuer, clientId: 'c', redirectUri: 'myapp:/callback'),
      AidConfig(
          issuer: issuer,
          clientId: 'c',
          redirectUri: redirectUri,
          allowedSigningAlgorithms: ['HS256']),
    ]) {
      expect(validateAidConfig(config).ok, isFalse);
      expect(() => AidClient(config), throwsError<AidError>());
    }
  });

  test('replaces only the storage of a configuration', () {
    // Every option differs from its default, so a forgotten one shows.
    final config = AidConfig(
      issuer: issuer,
      clientId: 'client',
      redirectUri: redirectUri,
      scope: 'openid',
      storage: MemoryStorage(),
      transactionTtlMs: 1,
      requestTimeoutSeconds: 2,
      discoveryCacheTtlSeconds: 3,
      leewaySeconds: 4,
      expiryWarningSeconds: 5,
      clockSkewSeconds: 6,
      maxRetries: 7,
      debug: true,
      logger: (_) {},
      additionalRedirectOrigins: const ['https://other.example'],
      allowedSigningAlgorithms: const ['ES256'],
      storageKeyPrefix: 'prefix',
      unknownExpiryRefreshIntervalMs: 8,
    );
    List<Object?> options(AidConfig config) => [
          config.issuer,
          config.clientId,
          config.redirectUri,
          config.scope,
          config.transactionTtlMs,
          config.requestTimeoutSeconds,
          config.discoveryCacheTtlSeconds,
          config.leewaySeconds,
          config.expiryWarningSeconds,
          config.clockSkewSeconds,
          config.maxRetries,
          config.debug,
          config.logger,
          config.additionalRedirectOrigins,
          config.allowedSigningAlgorithms,
          config.storageKeyPrefix,
          config.unknownExpiryRefreshIntervalMs,
        ];
    final storage = MemoryStorage();
    final copy = config.withStorage(storage);
    expect(copy.storage, same(storage));
    expect(options(copy), options(config));
  });

  test('logs never contain credentials', () async {
    final lines = <String>[];
    final client =
        newClient(logger: (entry) => lines.add(jsonEncode(entry.toJson())));
    final result = await signIn(client);
    await expectLater(
        client.handleCallback('$redirectUri?code=secret-code&state=x'),
        throwsError<AidCallbackError>());
    await client.signOut();
    expect(lines, isNotEmpty);
    final log = lines.join('\n');
    for (final secret in [
      result.tokens.accessToken,
      result.tokens.idToken!,
      result.tokens.refreshToken!,
      'secret-code',
    ]) {
      expect(log, isNot(contains(secret)));
    }
  });
}
