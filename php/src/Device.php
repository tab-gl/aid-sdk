<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidTokenError;
use AceId\Types\AidDeviceAuthorization;

/**
 * OAuth 2.0 Device Authorization Grant (RFC 8628) models.
 *
 * A person signs in by typing a short code on any device instead of opening a
 * browser on the device that is signing in. The provider already enables the
 * device flow; this class carries the client half: the authorization response
 * shape, the user-code grouping the provider's page shows, and the error codes
 * the poller understands.
 */
final class Device
{
    /** OAuth device-flow error codes returned by the token endpoint (RFC 8628 section 3.5). */
    public const ERROR_CODES = ['authorization_pending', 'slow_down', 'access_denied', 'expired_token'];

    private function __construct()
    {
    }

    /**
     * Group a user code the way the provider's page shows it (`ABCD-1234`).
     *
     * The raw code is uppercased, stripped of existing separators, and chunked
     * in groups of four. A code that is already grouped is returned grouped; a
     * short code is returned as-is rather than padded, because padding would
     * change what the person must type.
     */
    public static function formatUserCode(string $userCode): string
    {
        $cleaned = strtoupper((string) preg_replace('/[^A-Za-z0-9]/', '', $userCode));
        if ($cleaned === '') {
            return $userCode;
        }
        return implode('-', str_split($cleaned, 4));
    }

    /**
     * Parse and validate a device authorization response (RFC 8628 section 3.2).
     *
     * Every required field is checked before a code is shown to the person: a
     * malformed response must fail here rather than produce a code that cannot
     * be redeemed. `expiresAt` is derived from the reported `expires_in` so
     * the app can render a countdown without doing its own clock math.
     *
     * @param array<string, mixed> $payload
     * @param int|float|null $nowMs epoch milliseconds; the current time by default
     * @throws AidTokenError
     */
    public static function parseDeviceAuthorization(array $payload, int|float|null $nowMs = null): AidDeviceAuthorization
    {
        $required = static function (string $name) use ($payload): string {
            $value = $payload[$name] ?? null;
            if (!is_string($value) || $value === '') {
                throw new AidTokenError("Device authorization response is missing \"{$name}\"");
            }
            return $value;
        };
        $deviceCode = $required('device_code');
        $userCode = $required('user_code');
        $verificationUri = $required('verification_uri');
        $verificationUriComplete = $required('verification_uri_complete');
        $expiresIn = $payload['expires_in'] ?? null;
        if ((!is_int($expiresIn) && !is_float($expiresIn)) || !is_finite($expiresIn) || $expiresIn <= 0) {
            throw new AidTokenError('Device authorization response has an invalid "expires_in"');
        }
        $interval = $payload['interval'] ?? null;
        $intervalSeconds = (is_int($interval) || is_float($interval)) && is_finite($interval) && $interval > 0
            ? (int) $interval
            : 5;
        $nowMs ??= microtime(true) * 1000;
        return new AidDeviceAuthorization(
            $deviceCode,
            $userCode,
            self::formatUserCode($userCode),
            $verificationUri,
            $verificationUriComplete,
            (int) $expiresIn,
            (int) round($nowMs + $expiresIn * 1000),
            $intervalSeconds,
        );
    }

    /**
     * Interpret a token-endpoint error body during a device poll.
     *
     * Returns the device error code, or null when the body is not a device-flow
     * error the poller understands (the caller then treats it as a generic
     * token error). `authorization_pending` and `slow_down` are not failures;
     * the poller handles them as state transitions.
     *
     * @param array<string, mixed> $payload
     */
    public static function deviceErrorFromPayload(array $payload): ?string
    {
        $error = $payload['error'] ?? null;
        return is_string($error) && in_array($error, self::ERROR_CODES, true) ? $error : null;
    }
}
