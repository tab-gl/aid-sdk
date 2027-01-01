<?php

/**
 * Device-flow sign-in for a terminal (RFC 8628).
 *
 * Run `composer install` in php/, then:
 *
 *   AID_ISSUER=https://identity.example.com AID_CLIENT_ID=my-cli php examples/php-cli/device.php
 *
 * Prints the verification URL and the short code to type on a phone, then
 * waits for the approval. No loopback listener is needed.
 */

declare(strict_types=1);

use AceId\AidClient;
use AceId\Errors\AidTokenError;
use AceId\Storage\FileStorage;
use AceId\Types\AidConfig;
use AceId\Types\AidDevicePollStatus;
use AceId\Types\AidDevicePollUpdate;

require __DIR__ . '/../../php/vendor/autoload.php';

$issuer = getenv('AID_ISSUER') ?: '';
$clientId = getenv('AID_CLIENT_ID') ?: '';
if ($issuer === '' || $clientId === '') {
    fwrite(STDERR, "Set AID_ISSUER and AID_CLIENT_ID.\n");
    exit(2);
}

$home = getenv('HOME') ?: sys_get_temp_dir();

$client = new AidClient(new AidConfig(
    issuer: $issuer,
    clientId: $clientId,
    // The device flow never redirects here; it only satisfies the config shape.
    redirectUri: 'http://127.0.0.1:8765/callback',
    storage: new FileStorage("{$home}/.config/ace-id-example/session.json"),
));

try {
    $auth = $client->requestDeviceAuthorization();
    echo "Open {$auth->verificationUri} and enter {$auth->formattedUserCode}\n";

    $session = $client->pollDeviceToken($auth, static function (AidDevicePollUpdate $update): void {
        if ($update->status === AidDevicePollStatus::Pending) {
            echo "Waiting for approval on your phone...\n";
        } elseif ($update->status === AidDevicePollStatus::SlowDown) {
            echo "Provider asked to slow down; next check in {$update->intervalSeconds}s.\n";
        } else {
            echo "Approved.\n";
        }
    });
    echo "Signed in as {$session->user->sub}\n";
} catch (AidTokenError $error) {
    match ($error->oauthError) {
        'access_denied' => fwrite(STDERR, "Sign-in was denied on the phone.\n"),
        'expired_token' => fwrite(STDERR, "The code expired; run again to get a new one.\n"),
        default => fwrite(STDERR, "Sign-in failed: {$error->getMessage()}\n"),
    };
    exit(1);
} finally {
    $client->destroy();
}
