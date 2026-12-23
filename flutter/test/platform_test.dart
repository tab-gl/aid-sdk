import 'dart:async';

import 'package:ace_id_flutter/ace_id_flutter.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  void useTargetPlatform(TargetPlatform platform) {
    setUp(() => debugDefaultTargetPlatformOverride = platform);
    tearDown(() => debugDefaultTargetPlatformOverride = null);
  }

  group('SystemBrowser on Android', () {
    useTargetPlatform(TargetPlatform.android);

    const channel = MethodChannel('ace_id_flutter');
    late List<MethodCall> calls;

    void answer(Object? Function() result) {
      calls = [];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return result();
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    }

    void enter(List<AppLifecycleState> states) =>
        states.forEach(TestWidgetsFlutterBinding
            .instance.handleAppLifecycleStateChanged);

    test('opens a Custom Tab and waits until the user is back', () async {
      answer(() => null);
      var ended = false;
      final result = const SystemBrowser(preferEphemeral: true).authenticate(
          'https://issuer.example/authorize', 'com.example.app:/callback');
      unawaited(result
          .then<void>((_) {}, onError: (Object _) {})
          .whenComplete(() => ended = true));
      final cancelled =
          expectLater(result, throwsA(isA<AidSignInCancelledError>()));
      await pumpEventQueue();

      expect(calls.single.method, 'openCustomTab');
      expect(calls.single.arguments, {
        'url': 'https://issuer.example/authorize',
        'preferEphemeral': true,
      });

      // A dialog above the application is not a return from the browser.
      enter([AppLifecycleState.inactive, AppLifecycleState.resumed]);
      await pumpEventQueue();
      expect(ended, isFalse);

      enter([
        AppLifecycleState.inactive,
        AppLifecycleState.hidden,
        AppLifecycleState.paused,
      ]);
      await pumpEventQueue();
      expect(ended, isFalse);

      enter([
        AppLifecycleState.hidden,
        AppLifecycleState.inactive,
        AppLifecycleState.resumed,
      ]);
      await cancelled;
    });

    test('reports a missing browser as a failure', () async {
      answer(() => throw PlatformException(code: 'NO_BROWSER'));
      await expectLater(
          const SystemBrowser()
              .authenticate('https://issuer.example/', 'com.example.app:/cb'),
          throwsA(allOf(isA<AidAuthenticationError>(),
              isNot(isA<AidSignInCancelledError>()))));
    });
  });

  group('SystemBrowser on iOS', () {
    useTargetPlatform(TargetPlatform.iOS);

    const channel = MethodChannel('flutter_web_auth_2');
    late List<Map<Object?, Object?>> calls;

    void answer(String Function() result) {
      calls = [];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method != 'authenticate') {
          return null;
        }
        calls.add(call.arguments as Map<Object?, Object?>);
        return result();
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    }

    Map<Object?, Object?> options() =>
        calls.single['options'] as Map<Object?, Object?>;

    test('never asks for an embedded WebView', () async {
      answer(() => 'com.example.app:/callback?code=1');
      final callback = await const SystemBrowser().authenticate(
          'https://issuer.example/authorize', 'com.example.app:/callback');

      expect(callback, 'com.example.app:/callback?code=1');
      expect(calls.single['url'], 'https://issuer.example/authorize');
      expect(calls.single['callbackUrlScheme'], 'com.example.app');
      expect(options()['useWebview'], isFalse);
      expect(options()['preferEphemeral'], isFalse);
      expect(options()['httpsHost'], isNull);
    });

    test('names the host and path of an https callback', () async {
      answer(() => 'https://app.example/callback?code=1');
      await const SystemBrowser(preferEphemeral: true).authenticate(
          'https://issuer.example/authorize', 'https://app.example/callback');

      expect(calls.single['callbackUrlScheme'], 'https');
      expect(options()['httpsHost'], 'app.example');
      expect(options()['httpsPath'], '/callback');
      expect(options()['preferEphemeral'], isTrue);
    });

    test('tells a cancellation from a failure', () async {
      Future<String> authenticate(String code) {
        answer(() => throw PlatformException(code: code));
        return const SystemBrowser()
            .authenticate('https://issuer.example/', 'com.example.app:/cb');
      }

      await expectLater(
          authenticate('CANCELED'), throwsA(isA<AidSignInCancelledError>()));
      await expectLater(
          authenticate('NO_BROWSER'),
          throwsA(allOf(isA<AidAuthenticationError>(),
              isNot(isA<AidSignInCancelledError>()))));
    });
  });

  test('SecureStorage reads back what it wrote until it is removed', () async {
    FlutterSecureStorage.setMockInitialValues({});
    const storage = SecureStorage();
    expect(await storage.get('session'), isNull);
    await storage.set('session', 'value');
    expect(await storage.get('session'), 'value');
    await storage.remove('session');
    expect(await storage.get('session'), isNull);
  });
}
