import 'dart:async';
import 'dart:convert';

import 'package:ace_id_flutter/ace_id_flutter.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fake_provider.dart';

Matcher throwsError<T extends AidError>([String text = '']) => throwsA(
    isA<T>().having((error) => error.message, 'message', contains(text)));

/// Let the work that the test did not await reach the browser or finish.
Future<void> settle() => Future.delayed(const Duration(milliseconds: 50));

void main() {
  late FakeProvider provider;
  late FakeBrowser browser;
  late MemoryStorage storage;
  late AceIdFlutter aceId;

  AceIdFlutter start(FakeBrowser with_) => AceIdFlutter(config(storage),
      browser: browser = with_, transport: provider);

  setUp(() {
    provider = FakeProvider();
    storage = MemoryStorage();
    aceId = start(FakeBrowser());
  });

  group('sign-in', () {
    test('uses the callback that the browser session returns', () async {
      final result = aceId.signIn();
      await settle();
      expect(await aceId.hasPendingAuthorization(), isTrue);
      browser.finish(provider.approve(browser.opened.single));

      expect((await result).user.email, 'ada@example.com');
      expect(aceId.state.value.status, AidSessionStatus.authenticated);
      expect(await aceId.hasPendingAuthorization(), isFalse);
      expect(await aceId.withAccessToken((token) async => 'Bearer $token'),
          'Bearer access-1');
    });

    test('uses the callback that arrives as a link', () async {
      final result = aceId.signIn();
      await settle();
      final callback = provider.approve(browser.opened.single);
      browser.deliver(callback);
      // Android reports the return to the application as a cancellation.
      browser.close();
      expect((await result).user.sub, 'user-1');
    });

    test('waits for a code exchange that is slower than the cancellation',
        () async {
      final result = aceId.signIn();
      await settle();
      final gate = provider.tokenGate = Completer();
      browser.deliver(provider.approve(browser.opened.single));
      browser.close();
      await Future<void>.delayed(const Duration(milliseconds: 700));
      gate.complete();
      expect((await result).user.sub, 'user-1');
    });

    test('waits for a storage that is slower than the cancellation', () async {
      final slow = SlowStorage(storage);
      aceId = AceIdFlutter(config(slow),
          browser: browser = FakeBrowser(), transport: provider);
      final result = aceId.signIn();
      await settle();
      slow.delay = const Duration(milliseconds: 700);
      browser.deliver(provider.approve(browser.opened.single));
      browser.close();
      expect((await result).user.sub, 'user-1');
    });

    test('accepts one callback that is delivered twice', () async {
      final result = aceId.signIn();
      await settle();
      final callback = provider.approve(browser.opened.single);
      browser
        ..deliver(callback)
        ..finish(callback)
        ..deliver(callback);
      expect((await result).user.sub, 'user-1');
      await settle();
      expect(provider.requests.where((path) => path == '/token'), hasLength(1));
      expect(aceId.state.value.status, AidSessionStatus.authenticated);
    });

    test('ignores links that are not its callback', () async {
      final result = aceId.signIn();
      await settle();
      final callback = provider.approve(browser.opened.single);
      browser
        ..deliver('com.example.app:/other?code=good&state=x')
        ..deliver('$redirectUri?code=evil&state=wrong')
        ..deliver('$redirectUri?error=access_denied')
        ..deliver('$callback&state=twice')
        ..deliver('not a link');
      await settle();
      expect(await aceId.hasPendingAuthorization(), isTrue);
      expect(provider.requests, isNot(contains('/token')));
      browser.finish(callback);
      expect((await result).user.sub, 'user-1');
    });

    test('shares one browser between simultaneous calls', () async {
      final results = Future.wait([aceId.signIn(), aceId.signIn()]);
      await settle();
      browser.finish(provider.approve(browser.opened.single));
      final [first, second] = await results;
      expect(second, same(first));
    });

    test('reports a cancellation, and a late link still completes it',
        () async {
      final result = aceId.signIn();
      await settle();
      browser.close();
      await expectLater(result, throwsError<AidSignInCancelledError>());
      expect(aceId.state.value.status, AidSessionStatus.unauthenticated);

      browser.deliver(provider.approve(browser.opened.single));
      await settle();
      expect(aceId.state.value.status, AidSessionStatus.authenticated);
    });

    test('reports an error of the provider', () async {
      final result = aceId.signIn();
      await settle();
      final state = Uri.parse(browser.opened.single).queryParameters['state'];
      unawaited(
          expectLater(result, throwsError<AidCallbackError>('access_denied')));
      browser.deliver('$redirectUri?error=access_denied&state=$state');
      await settle();
      expect(await aceId.hasPendingAuthorization(), isFalse);
    });

    test('reports a failed code exchange instead of the cancellation',
        () async {
      provider.tokenError = 'invalid_grant';
      final result = aceId.signIn();
      await settle();
      unawaited(expectLater(result, throwsError<AidTokenError>()));
      browser
        ..deliver(provider.approve(browser.opened.single))
        ..close();
      await Future<void>.delayed(const Duration(milliseconds: 700));
    });

    test('rejects a forged callback from the browser session', () async {
      final result = aceId.signIn();
      await settle();
      unawaited(expectLater(result, throwsError<AidCallbackError>('state')));
      browser.finish('$redirectUri?code=good&state=forged');
      await settle();
      expect(provider.requests, isNot(contains('/token')));
    });
  });

  group('restore', () {
    test('completes a sign-in after the process ended', () async {
      unawaited(aceId.signIn());
      await settle();
      final callback = provider.approve(browser.opened.single);

      // A new process: only the storage and the link that starts it remain.
      final restarted = start(FakeBrowser(initial: callback));
      expect(await restarted.hasPendingAuthorization(), isTrue);
      expect((await restarted.restoreSession())?.user.sub, 'user-1');
      expect(restarted.state.value.status, AidSessionStatus.authenticated);
    });

    test('ignores the link of an earlier sign-in', () async {
      storage.set('aid:session', jsonEncode(createMockSession().toJson()));
      final restarted =
          start(FakeBrowser(initial: '$redirectUri?code=old&state=old'));
      expect((await restarted.restoreSession())?.user.sub, 'mock-user');
      expect(provider.requests, isEmpty);
    });

    test('keeps the session when the refresh fails', () async {
      storage.set('aid:session',
          jsonEncode(createMockSession(expiresInSeconds: -60).toJson()));
      provider.tokenError = 'temporarily_unavailable';
      expect(await aceId.restoreSession(), isNull);
      expect(aceId.state.value.status, AidSessionStatus.refreshFailed);
      expect((await aceId.getSession())?.user.sub, 'mock-user');
    });
  });

  group('device sign-in', () {
    test('requests a code, polls pending then approved', () async {
      provider.devicePollErrors.add('authorization_pending');
      final auth = await aceId.requestDeviceAuthorization();
      expect(auth.formattedUserCode, 'ABCD-1234');
      final seen = <AidDevicePollStatus>[];
      final session = await aceId.pollDeviceToken(auth,
          intervalSeconds: 0.01, onPoll: (update) => seen.add(update.status));
      expect(session.user.sub, 'user-1');
      expect(seen, [
        AidDevicePollStatus.pending,
        AidDevicePollStatus.approvedOnPhone,
      ]);
      expect(aceId.state.value.status, AidSessionStatus.authenticated);
      aceId.dispose();
    });

    test('slow_down observer cancellation stops the poll', () async {
      provider.devicePollErrors.addAll(['authorization_pending', 'slow_down']);
      final auth = await aceId.requestDeviceAuthorization();
      final seen = <AidDevicePollStatus>[];
      await expectLater(
        aceId.pollDeviceToken(auth, intervalSeconds: 0.01, onPoll: (update) {
          seen.add(update.status);
          if (update.status == AidDevicePollStatus.slowDown) {
            aceId.cancelDeviceAuthorization();
          }
        }),
        throwsError<AidNetworkError>(),
      );
      expect(seen, [
        AidDevicePollStatus.pending,
        AidDevicePollStatus.slowDown,
      ]);
      expect(await aceId.getSession(), isNull);
    });

    test('denial is a typed token error', () async {
      provider.devicePollErrors.add('access_denied');
      final auth = await aceId.requestDeviceAuthorization();
      await expectLater(
        aceId.pollDeviceToken(auth, intervalSeconds: 0.01),
        throwsA(isA<AidTokenError>()
            .having((error) => error.oauthError, 'oauthError', 'access_denied')),
      );
      aceId.dispose();
    });
  });

  test('signOut can skip revocation', () async {
    storage.set('aid:session', jsonEncode(createMockSession().toJson()));
    await aceId.restoreSession();
    await aceId.signOut(revoke: false);
    expect(aceId.lastSignOutRevoked, isFalse);
    expect(provider.requests, isNot(contains('/revoke')));
    aceId.dispose();
  });

  test('signing out clears the session and returns the logout page', () async {
    storage.set('aid:session', jsonEncode(createMockSession().toJson()));
    await aceId.restoreSession();
    expect(await aceId.signOut(), startsWith('$issuer/logout?id_token_hint='));
    expect(aceId.state.value.status, AidSessionStatus.unauthenticated);
    expect(await aceId.getValidAccessToken(), isNull);
    await expectLater(aceId.withAccessToken((_) async => 1),
        throwsError<AidAuthenticationError>());
  });

  test('refuses an http redirect', () {
    expect(
        () => AceIdFlutter(const AidConfig(
            issuer: issuer,
            clientId: 'mobile-app',
            redirectUri: 'http://127.0.0.1/callback')),
        throwsError<AidConfigurationError>('http redirect'));
  });

  test('stops after dispose', () async {
    final result = aceId.signIn();
    await settle();
    final callback = provider.approve(browser.opened.single);
    aceId.dispose();
    browser.finish(callback);
    expect((await result).user.sub, 'user-1');
  });

  testWidgets('a screen follows the session', (tester) async {
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: ValueListenableBuilder(
        valueListenable: aceId.state,
        builder: (context, state, _) => state.session == null
            ? GestureDetector(onTap: aceId.signIn, child: const Text('Sign in'))
            : Text('Signed in as ${state.session!.user.email}'),
      ),
    ));
    expect(find.text('Sign in'), findsOneWidget);

    await tester.runAsync(() async {
      await tester.tap(find.text('Sign in'));
      await settle();
      browser.finish(provider.approve(browser.opened.single));
      await settle();
    });
    await tester.pump();

    expect(find.text('Signed in as ada@example.com'), findsOneWidget);
    expect(find.text('Sign in'), findsNothing);
  });
}
