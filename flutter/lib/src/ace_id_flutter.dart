import 'dart:async';

import 'package:ace_id/ace_id.dart';
import 'package:flutter/foundation.dart';

import 'browser.dart';
import 'secure_storage.dart';

/// Signs users in through the system browser and keeps their session.
///
/// Create one instance for the lifetime of the application and call
/// [restoreSession] when it starts.
class AceIdFlutter {
  /// Throws an [AidError] when the configuration is invalid.
  ///
  /// The session is kept in [SecureStorage] unless [config] has a storage.
  AceIdFlutter(
    AidConfig config, {
    AidBrowser browser = const SystemBrowser(),
    AidHttpTransport? transport,
    int Function()? nowMs,
  })  : _browser = browser,
        client = AidClient(
          config.storage == null
              ? config.withStorage(const SecureStorage())
              : config,
          transport: transport,
          nowMs: nowMs,
        ) {
    if (Uri.parse(config.redirectUri).isScheme('http')) {
      throw AidConfigurationError(
          'A mobile application cannot receive an http redirect. Use a scheme '
          'such as com.example.app:/callback, or https.');
    }
    client.onAuthStateChange((state) => _state.value = state);
  }

  /// How long a cancellation waits for a callback link.
  ///
  /// On Android the link brings the application to the front, and
  /// [SystemBrowser] reports every return as a cancellation.
  static const _linkGrace = Duration(milliseconds: 500);

  /// The Dart client underneath, for everything this class does not cover.
  final AidClient client;

  final AidBrowser _browser;
  final ValueNotifier<AidSessionState> _state =
      ValueNotifier(const AidSessionState(AidSessionStatus.unauthenticated));

  StreamSubscription<String>? _links;
  Future<AidCallbackResult>? _signIn;
  Completer<AidCallbackResult>? _waiting;

  /// The last callback and its outcome. The browser and the link stream can
  /// both deliver it, and its code works only once.
  (String, Future<AidCallbackResult>)? _handled;

  /// The links that are being handled.
  Future<void>? _receiving;

  /// The session state, `unauthenticated` until [restoreSession] has finished.
  ValueListenable<AidSessionState> get state => _state;

  /// Open the system browser and wait until the user is signed in.
  ///
  /// Calls made while the browser is open share its result. Throws
  /// [AidSignInCancelledError] when the user closes the browser; a callback that
  /// still arrives later completes the sign-in and updates [state].
  Future<AidCallbackResult> signIn(
          [AidAuthorizationOptions options =
              const AidAuthorizationOptions()]) =>
      _signIn ??= _startSignIn(options).whenComplete(() => _signIn = null);

  /// Complete a sign-in with a callback URL.
  ///
  /// [signIn] and [restoreSession] do this themselves. Call it only when another
  /// part of the application receives the links.
  Future<AidCallbackResult> handleCallback(String callbackUrl) {
    if (_handled case (final url, final result) when url == callbackUrl) {
      return result;
    }
    final result = _handleCallback(callbackUrl);
    _handled = (callbackUrl, result);
    return result;
  }

  /// Restore the session at startup, refreshing it if needed.
  ///
  /// Also completes a sign-in whose callback started the application, because
  /// Android may end the process while the browser is open. Returns null when
  /// there is no usable session. A failed refresh keeps the stored session, so
  /// an offline start does not sign the user out.
  Future<AidSession?> restoreSession() async {
    _listen();
    final link = await _browser.initialLink();
    if (link != null) {
      await _receive(link);
    }
    return client.recoverSession();
  }

  /// Clear the session and revoke its refresh token if possible.
  ///
  /// Returns the provider's logout page, or [redirectTo] when there is none.
  /// The session in the browser lives on until that page is opened, so the next
  /// sign-in may finish without asking for credentials.
  Future<String?> signOut({String? redirectTo, bool revoke = true}) =>
      client.signOut(redirectTo: redirectTo, revoke: revoke);

  /// Whether the last sign-out actually revoked the refresh token.
  bool get lastSignOutRevoked => client.lastSignOutRevoked;

  /// The stored session, or null. Its access token may have expired.
  Future<AidSession?> getSession() => client.getSession();

  /// An access token that is not about to expire, refreshed if needed.
  ///
  /// Null when there is no session, or it expired and cannot be refreshed.
  Future<String?> getValidAccessToken() => client.getValidAccessToken();

  /// Call [action] with a valid access token.
  ///
  /// Throws [AidAuthenticationError] when the user has to sign in.
  Future<T> withAccessToken<T>(
      Future<T> Function(String accessToken) action) async {
    final token = await getValidAccessToken();
    if (token == null) {
      throw AidAuthenticationError('No authenticated Ace ID session');
    }
    return action(token);
  }

  /// Whether a sign-in was started and its callback has not arrived. It is kept
  /// in the storage, so this survives a restart of the application.
  Future<bool> hasPendingAuthorization() => client.hasPendingAuthorization();

  /// Forget a sign-in that the user abandoned.
  Future<void> cancelPendingAuthorization() =>
      client.cancelPendingAuthorization();

  /// Start a device sign-in (RFC 8628): a second screen shows a short code
  /// and the person approves it on their phone.
  ///
  /// Show [AidDeviceAuthorization.formattedUserCode] at
  /// [AidDeviceAuthorization.verificationUri], then wait with
  /// [pollDeviceToken].
  Future<AidDeviceAuthorization> requestDeviceAuthorization() =>
      client.requestDeviceAuthorization();

  /// Poll tokens for a device authorization until approval, denial, expiry or
  /// [cancelDeviceAuthorization].
  ///
  /// `authorization_pending` keeps waiting, `slow_down` adds five seconds to
  /// the interval, and `access_denied` / `expired_token` are terminal typed
  /// token errors. [onPoll] reports every transition; rebuild the code screen
  /// from it.
  Future<AidSession> pollDeviceToken(
    AidDeviceAuthorization authorization, {
    void Function(AidDevicePollUpdate update)? onPoll,
    num? intervalSeconds,
  }) =>
      client.pollDeviceToken(authorization,
          onPoll: onPoll, intervalSeconds: intervalSeconds);

  /// Stop an in-flight device poll. Returns whether one was running.
  bool cancelDeviceAuthorization() => client.cancelDeviceAuthorization();

  /// Adopt tokens obtained elsewhere after verifying them for this client.
  Future<AidSession> importSession(AidTokens tokens,
          {AidUser? expectedUser}) =>
      client.importSession(tokens, expectedUser: expectedUser);

  /// Stop listening to links and state changes. The stored session is kept.
  void dispose() {
    unawaited(_links?.cancel());
    client.destroy();
    _state.dispose();
  }

  void _listen() => _links ??=
      // An error means that the plugin could not read a link.
      _browser.links.listen((link) {
        final earlier = _receiving;
        final receiving = _receive(link);
        _receiving =
            earlier == null ? receiving : Future.wait([earlier, receiving]);
      }, onError: (Object _) {});

  Future<AidCallbackResult> _startSignIn(
      AidAuthorizationOptions options) async {
    _listen();
    final request = await client.createAuthorizationRequest(options);
    final waiting = _waiting = Completer();
    unawaited(_openBrowser(request.authorizationUrl, waiting));
    try {
      return await waiting.future;
    } finally {
      _waiting = null;
    }
  }

  Future<void> _openBrowser(
      String authorizationUrl, Completer<AidCallbackResult> waiting) async {
    try {
      await handleCallback(await _browser.authenticate(
          authorizationUrl, client.config.redirectUri));
    } catch (error, stackTrace) {
      if (error is AidSignInCancelledError) {
        await Future<void>.delayed(_linkGrace);
        // The storage may be slow, or the code of a link still in exchange.
        await _receiving?.then<void>((_) {}, onError: (Object _) {});
        await _handled?.$2.then<void>((_) {}, onError: (Object _) {});
      }
      if (!waiting.isCompleted) {
        waiting.completeError(error, stackTrace);
      }
    }
  }

  Future<AidCallbackResult> _handleCallback(String callbackUrl) async {
    try {
      final result = await client.handleCallback(callbackUrl);
      if (_waiting case final waiting? when !waiting.isCompleted) {
        waiting.complete(result);
      }
      return result;
    } catch (error, stackTrace) {
      // While the sign-in is still pending, this callback was not its own.
      final pending = await _isPending();
      if (_waiting case final waiting? when !pending && !waiting.isCompleted) {
        waiting.completeError(error, stackTrace);
      }
      rethrow;
    }
  }

  /// Handle a link if it is the callback of the pending sign-in.
  ///
  /// Any application can send a link, and the system can repeat an old one, so
  /// everything else is ignored.
  Future<void> _receive(String link) async {
    try {
      assertCallbackUrl(link, client.config.redirectUri,
          additionalOrigins: client.config.additionalRedirectOrigins);
      if (await client.hasPendingAuthorization()) {
        await handleCallback(link);
      }
    } on AidError {
      // signIn reports it, and the client emits an `error` event.
    }
  }

  Future<bool> _isPending() async {
    try {
      return await client.hasPendingAuthorization();
    } on AidError {
      return false;
    }
  }
}
