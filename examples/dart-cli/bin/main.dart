/// Device-flow sign-in for a terminal (RFC 8628).
///
/// Run with `AID_ISSUER` and `AID_CLIENT_ID` set:
/// `dart run` from this directory. Prints the verification URL and the short
/// code to type on a phone, then waits for the approval.
import 'dart:io';

import 'package:ace_id/ace_id.dart';

Future<void> main() async {
  final issuer = Platform.environment['AID_ISSUER'];
  final clientId = Platform.environment['AID_CLIENT_ID'];
  if (issuer == null || clientId == null) {
    stderr.writeln('Set AID_ISSUER and AID_CLIENT_ID.');
    exitCode = 64;
    return;
  }

  final client = AidClient(AidConfig(
    issuer: issuer,
    clientId: clientId,
    redirectUri: 'http://127.0.0.1:8080/callback',
    storage: FileStorage(
        '${Directory.systemTemp.path}/ace-id-dart-cli-session.json'),
  ));

  try {
    final auth = await client.requestDeviceAuthorization();
    stdout.writeln('Open ${auth.verificationUri} and enter ${auth.formattedUserCode}');

    final session = await client.pollDeviceToken(
      auth,
      onPoll: (update) {
        if (update.status == AidDevicePollStatus.pending) {
          stdout.writeln('Waiting for approval on your phone…');
        } else if (update.status == AidDevicePollStatus.slowDown) {
          stdout.writeln('Provider asked to slow down; next check in ${update.intervalSeconds}s.');
        } else {
          stdout.writeln('Approved.');
        }
      },
    );
    stdout.writeln('Signed in as ${session.user.sub}');
  } on AidTokenError catch (error) {
    switch (error.oauthError) {
      case 'access_denied':
        stderr.writeln('Sign-in was denied on the phone.');
      case 'expired_token':
        stderr.writeln('The code expired; run again to get a new one.');
      default:
        stderr.writeln('Sign-in failed: $error');
    }
    exitCode = 1;
  } finally {
    client.destroy();
  }
}
