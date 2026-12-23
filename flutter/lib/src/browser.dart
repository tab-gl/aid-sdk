import 'package:ace_id/ace_id.dart';
import 'package:app_links/app_links.dart';
import 'package:flutter/services.dart';
import 'package:flutter_web_auth_2/flutter_web_auth_2.dart';

/// The user closed the browser before finishing the sign-in.
class AidSignInCancelledError extends AidAuthenticationError {
  AidSignInCancelledError({super.cause}) : super('The sign-in was cancelled');
}

/// Shows the provider's sign-in page and receives the callback.
///
/// Replace it in tests; an application uses [SystemBrowser].
abstract interface class AidBrowser {
  /// Open [authorizationUrl] and return the callback URL.
  ///
  /// Throws [AidSignInCancelledError] when the user closes the page. The
  /// callback may also arrive through [links] instead.
  Future<String> authenticate(String authorizationUrl, String redirectUri);

  /// The link that started the application, or null.
  Future<String?> initialLink();

  /// The links that reach the running application, whatever their purpose.
  Stream<String> get links;
}

/// `ASWebAuthenticationSession` on iOS and Custom Tabs on Android.
final class SystemBrowser implements AidBrowser {
  const SystemBrowser({this.preferEphemeral = false});

  /// Do not share cookies with the user's browser, where the platform allows it.
  /// The user then has to enter their credentials at every sign-in.
  final bool preferEphemeral;

  @override
  Future<String> authenticate(
      String authorizationUrl, String redirectUri) async {
    final redirect = Uri.parse(redirectUri);
    final https = redirect.isScheme('https');
    try {
      return await FlutterWebAuth2.authenticate(
        url: authorizationUrl,
        callbackUrlScheme: redirect.scheme,
        options: FlutterWebAuth2Options(
          preferEphemeral: preferEphemeral,
          // The plugin defaults to an embedded WebView on some platforms.
          useWebview: false,
          httpsHost: https ? redirect.host : null,
          httpsPath: https ? redirect.path : null,
        ),
      );
    } on PlatformException catch (error) {
      if (error.code == 'CANCELED') {
        throw AidSignInCancelledError(cause: error);
      }
      throw AidAuthenticationError('The system browser could not be opened',
          cause: error);
    }
  }

  @override
  Future<String?> initialLink() => AppLinks().getInitialLinkString();

  @override
  Stream<String> get links => AppLinks().stringLinkStream;
}
