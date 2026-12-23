<?php

/**
 * Signs in from a terminal with a loopback redirect.
 *
 * Run `composer install` in php/, register http://127.0.0.1:8765/callback as a
 * redirect URI of a public client, then:
 *
 *   AID_ISSUER=https://identity.example.com AID_CLIENT_ID=my-cli php examples/php-cli/login.php
 */

declare(strict_types=1);

use AceId\AidClient;
use AceId\Errors\AidError;
use AceId\Storage\FileStorage;
use AceId\Types\AidConfig;

require __DIR__ . '/../../php/vendor/autoload.php';

const PORT = 8765;
const WAIT_SECONDS = 300;

/** Wait for the browser to return and give back the request target. */
function waitForCallback(mixed $server, int $timeoutSeconds): ?string
{
    $deadline = time() + $timeoutSeconds;
    while (($remaining = $deadline - time()) > 0) {
        $connection = @stream_socket_accept($server, $remaining);
        if ($connection === false) {
            return null;
        }
        stream_set_timeout($connection, 5);
        $line = (string) fgets($connection, 8192);
        // Browsers also ask for /favicon.ico; only the callback ends the wait.
        $matched = preg_match('~^GET (/callback\?[^ ]*) HTTP/1\.[01]\r?$~', rtrim($line, "\n"), $request) === 1;
        $body = $matched ? 'You can close this window and return to the terminal.' : 'Not found.';
        fwrite(
            $connection,
            'HTTP/1.1 ' . ($matched ? '200 OK' : '404 Not Found') . "\r\n"
            . "Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n"
            . "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: " . strlen($body) . "\r\n\r\n" . $body,
        );
        fclose($connection);
        if ($matched) {
            return $request[1];
        }
    }
    return null;
}

$issuer = getenv('AID_ISSUER') ?: '';
$clientId = getenv('AID_CLIENT_ID') ?: '';
if ($issuer === '' || $clientId === '') {
    fwrite(STDERR, "Set AID_ISSUER and AID_CLIENT_ID.\n");
    exit(2);
}

$origin = 'http://127.0.0.1:' . PORT;
$home = getenv('HOME') ?: sys_get_temp_dir();

try {
    $client = new AidClient(new AidConfig(
        issuer: $issuer,
        clientId: $clientId,
        redirectUri: "{$origin}/callback",
        storage: new FileStorage("{$home}/.config/ace-id-example/session.json"),
    ));

    $session = $client->recoverSession();
    if ($session === null) {
        // Listen before printing the URL, so the redirect cannot arrive too early.
        $server = @stream_socket_server('tcp://127.0.0.1:' . PORT, $code, $message);
        if ($server === false) {
            fwrite(STDERR, 'Cannot listen on port ' . PORT . ": {$message}\n");
            exit(1);
        }
        $request = $client->createAuthorizationRequest();
        echo "Open this URL in your browser:\n\n{$request->authorizationUrl}\n\n";
        $target = waitForCallback($server, WAIT_SECONDS);
        fclose($server);
        if ($target === null) {
            fwrite(STDERR, "Timed out waiting for the sign-in.\n");
            exit(1);
        }
        $session = $client->handleCallback($origin . $target)->session;
    }
    echo 'Signed in as ' . ($session->user->email ?? $session->user->sub) . "\n";
} catch (AidError $error) {
    fwrite(STDERR, "{$error->code()->value}: {$error->getMessage()}\n{$error->recovery()}\n");
    exit(1);
}
