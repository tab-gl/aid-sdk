import 'dart:convert';

import 'package:ace_id_flutter/ace_id_flutter.dart';
import 'package:ace_id_flutter_example/main.dart';
import 'package:flutter_test/flutter_test.dart';

final class OfflineTransport implements AidHttpTransport {
  @override
  Future<HttpResponse> send(AidHttpRequest request) async =>
      throw AidNetworkError('offline');
}

/// A browser that the user closes at once.
final class ClosedBrowser implements AidBrowser {
  @override
  Future<String> authenticate(String url, String redirectUri) async =>
      throw AidSignInCancelledError();

  @override
  Future<String?> initialLink() async => null;

  @override
  Stream<String> get links => const Stream.empty();
}

void main() {
  testWidgets('restores a session, signs out and shows an error',
      (tester) async {
    final storage = MemoryStorage()
      ..set(
          'aid:session',
          jsonEncode(createMockSession(
                  email: 'ada@example.com', idToken: null, refreshToken: null)
              .toJson()));
    await tester.pumpWidget(ExampleApp(
      aceId: AceIdFlutter(
        AidConfig(
          issuer: 'https://id.example.com',
          clientId: 'mobile-app',
          redirectUri: 'com.example.app:/callback',
          storage: storage,
          maxRetries: 0,
        ),
        browser: ClosedBrowser(),
        transport: OfflineTransport(),
      ),
    ));
    expect(find.text('Sign in with Ace ID'), findsNothing);
    await tester.pumpAndSettle();
    expect(find.text('Signed in as ada@example.com'), findsOneWidget);

    await tester.tap(find.text('Sign out'));
    await tester.pumpAndSettle();
    expect(find.text('Sign in with Ace ID'), findsOneWidget);
    expect(storage.get('aid:session'), isNull);

    await tester.tap(find.text('Sign in with Ace ID'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Failed to fetch'), findsOneWidget);
    expect(find.text('Sign in with Ace ID'), findsOneWidget);
  });
}
