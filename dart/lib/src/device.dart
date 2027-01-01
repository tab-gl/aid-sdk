/// OAuth 2.0 Device Authorization Grant (RFC 8628) models.
///
/// A person signs in by typing a short code on any device instead of opening a
/// browser on the device that is signing in. The provider already enables the
/// device flow; this module carries the client half: the authorization response
/// shape, the user-code grouping the provider's page shows, and the polling
/// state machine the SDK drives.
///
/// The polling state is a first-class value, not a bare boolean, so an app can
/// say "waiting for you to approve on your phone" without treating a pending
/// poll as an error. `authorization_pending` is what that wait looks like on
/// the wire; `slow_down` means the interval grows by five seconds;
/// `access_denied` and `expired_token` are terminal typed errors.
library;

import 'errors.dart';

/// OAuth device-flow error codes returned by the token endpoint (RFC 8628
/// section 3.5).
const deviceFlowErrorCodes = [
  'authorization_pending',
  'slow_down',
  'access_denied',
  'expired_token',
];

/// Device authorization response (RFC 8628 section 3.2), normalized for the
/// app.
///
/// [deviceCode] is a secret: it is sent only to the token endpoint and must
/// never be logged. [formattedUserCode] is the human-facing grouping
/// (`ABCD-1234`) the provider's page shows; [userCode] is the raw value.
/// Times are epoch milliseconds unless the name ends in `Seconds`.
final class AidDeviceAuthorization {
  const AidDeviceAuthorization({
    required this.deviceCode,
    required this.userCode,
    required this.formattedUserCode,
    required this.verificationUri,
    required this.verificationUriComplete,
    required this.expiresInSeconds,
    required this.expiresAt,
    required this.intervalSeconds,
  });

  final String deviceCode;
  final String userCode;
  final String formattedUserCode;
  final String verificationUri;
  final String verificationUriComplete;

  /// Seconds, as the provider reported them.
  final int expiresInSeconds;
  final int expiresAt;
  final int intervalSeconds;
}

/// Polling state machine: pending, then (slowDown), then approvedOnPhone.
///
/// `pending` covers both browser approval and GitHub-style mobile verification
/// (the signed-in Ace ID app confirms with a number match) — on the wire both
/// are `authorization_pending`, so the SDK sees one state. `slowDown` means the
/// provider asked for a longer interval; the SDK has already added five
/// seconds. `approvedOnPhone` means the token exchange succeeded and a session
/// was stored.
enum AidDevicePollStatus {
  pending('Pending'),
  slowDown('SlowDown'),
  approvedOnPhone('ApprovedOnPhone');

  const AidDevicePollStatus(this.value);

  /// The name used by every Ace ID SDK.
  final String value;
}

/// First-class waiting state emitted while a device poll is in flight.
final class AidDevicePollUpdate {
  const AidDevicePollUpdate({
    required this.status,
    required this.intervalSeconds,
    required this.expiresAt,
  });

  final AidDevicePollStatus status;

  /// The interval the poller will wait before the next attempt, in seconds.
  final double intervalSeconds;
  final int expiresAt;
}

/// Group a user code the way the provider's page shows it (`ABCD-1234`).
///
/// The raw code is uppercased, stripped of existing separators, and chunked in
/// groups of four. A code that is already grouped is returned grouped; a short
/// code is returned as-is rather than padded, because padding would change
/// what the person must type.
String formatUserCode(String userCode) {
  final cleaned = userCode
      .replaceAll(RegExp(r'[^A-Za-z0-9]'), '')
      .toUpperCase();
  if (cleaned.isEmpty) {
    return userCode;
  }
  return [
    for (var i = 0; i < cleaned.length; i += 4)
      cleaned.substring(i, i + 4 <= cleaned.length ? i + 4 : cleaned.length),
  ].join('-');
}

/// Parse and validate a device authorization response (RFC 8628 section 3.2).
///
/// Every required field is checked before a code is shown to the person: a
/// malformed response must fail here rather than produce a code that cannot be
/// redeemed. [expiresAt] is derived from the reported `expires_in` so the app
/// can render a countdown without doing its own clock math. [nowMs] is epoch
/// milliseconds, the current time by default.
AidDeviceAuthorization parseDeviceAuthorization(
  Map<String, Object?> payload, {
  int? nowMs,
}) {
  String requiredString(String name) {
    final value = payload[name];
    if (value is! String || value.isEmpty) {
      throw AidTokenError(
          'Device authorization response is missing "$name"');
    }
    return value;
  }

  final deviceCode = requiredString('device_code');
  final userCode = requiredString('user_code');
  final verificationUri = requiredString('verification_uri');
  final verificationUriComplete =
      requiredString('verification_uri_complete');
  final expiresIn = payload['expires_in'];
  if (expiresIn is! num || !expiresIn.isFinite || expiresIn <= 0) {
    throw AidTokenError(
        'Device authorization response has an invalid "expires_in"');
  }
  final interval = payload['interval'];
  final intervalSeconds =
      interval is num && interval.isFinite && interval > 0
          ? interval.toInt()
          : 5;
  final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
  return AidDeviceAuthorization(
    deviceCode: deviceCode,
    userCode: userCode,
    formattedUserCode: formatUserCode(userCode),
    verificationUri: verificationUri,
    verificationUriComplete: verificationUriComplete,
    expiresInSeconds: expiresIn.toInt(),
    expiresAt: now + (expiresIn * 1000).round(),
    intervalSeconds: intervalSeconds,
  );
}

/// Interpret a token-endpoint error body during a device poll.
///
/// Returns the device error code, or null when the body is not a device-flow
/// error the poller understands (the caller then treats it as a generic token
/// error). `authorization_pending` and `slow_down` are not failures; the
/// poller handles them as state transitions.
String? deviceErrorFromPayload(Map<String, Object?> payload) {
  final error = payload['error'];
  return error is String && deviceFlowErrorCodes.contains(error)
      ? error
      : null;
}
