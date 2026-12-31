<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidAuthenticationError;
use AceId\Errors\AidError;
use AceId\Errors\AidTokenError;
use AceId\Http\Http;
use AceId\Http\HttpResponse;
use AceId\Http\ResponseSizeException;
use AceId\Http\TransportInterface;
use AceId\Internal\Url;
use AceId\Jwt\IdToken;
use AceId\Types\AidCheckStatus;
use AceId\Types\AidConfig;
use AceId\Types\AidConfigCheck;
use AceId\Types\AidConfigReport;
use AceId\Types\AidTokens;
use AceId\Types\AidUser;

/** Protocol helpers shared by both clients. */
final class Oidc
{
    /** Parameters the SDK sets itself; extra parameters must not replace them. */
    public const RESERVED_PARAMETERS = [
        'client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'nonce', 'code_challenge',
        'code_challenge_method', 'code_verifier', 'grant_type', 'request', 'request_uri', 'prompt',
        'login_hint', 'max_age', 'acr_values', 'ui_locales',
    ];

    private const PROTOCOL_CLAIMS = [
        'iss', 'aud', 'exp', 'iat', 'nbf', 'sub', 'nonce', 'at_hash', 'c_hash', 'auth_time', 'azp', 'jti',
    ];

    private const CLAIM_FIELDS = [
        'given_name' => 'givenName',
        'family_name' => 'familyName',
        'middle_name' => 'middleName',
        'preferred_username' => 'preferredUsername',
        'email_verified' => 'emailVerified',
    ];

    private function __construct()
    {
    }

    /**
     * Map ID token or UserInfo claims to a user.
     *
     * @param array<string, mixed> $claims
     * @throws \UnexpectedValueException when "sub" is missing
     */
    public static function userFromClaims(array $claims): AidUser
    {
        $data = ['sub' => $claims['sub'] ?? null];
        foreach (array_diff_key($claims, array_flip(self::PROTOCOL_CLAIMS)) as $name => $value) {
            $data[self::CLAIM_FIELDS[$name] ?? $name] = $value;
        }
        return AidUser::fromArray($data);
    }

    /**
     * Validate a token response.
     *
     * @param array<string, mixed> $raw
     * @param string|null $previousRefreshToken kept when the provider does not rotate refresh tokens
     * @param int|float|null $nowMs epoch milliseconds
     * @throws AidAuthenticationError
     */
    public static function normalizeTokenResponse(
        #[\SensitiveParameter] array $raw,
        #[\SensitiveParameter] ?string $previousRefreshToken = null,
        int|float|null $nowMs = null,
    ): AidTokens {
        $text = static function (string $key) use ($raw): ?string {
            $value = $raw[$key] ?? null;
            return is_string($value) && $value !== '' ? $value : null;
        };
        $accessToken = $text('access_token')
            ?? throw new AidAuthenticationError('Token response did not contain a valid access_token.');
        $nowMs ??= microtime(true) * 1000;
        $expiresIn = $raw['expires_in'] ?? null;
        $expiresIn = (is_int($expiresIn) || is_float($expiresIn)) && is_finite($expiresIn) && $expiresIn >= 0
            ? $expiresIn
            : null;
        return new AidTokens(
            $accessToken,
            $text('token_type') ?? 'Bearer',
            $text('id_token'),
            $text('refresh_token') ?? $previousRefreshToken,
            $expiresIn,
            $expiresIn === null ? null : $nowMs + $expiresIn * 1000,
            $nowMs,
            $text('scope'),
        );
    }

    /** Check a configuration without any network request. */
    public static function validateConfig(AidConfig $config): AidConfigReport
    {
        $checks = [];
        $add = static function (string $name, bool $ok, string $pass, string $fail) use (&$checks): void {
            $checks[] = new AidConfigCheck($name, $ok ? AidCheckStatus::Pass : AidCheckStatus::Fail, $ok ? $pass : $fail);
        };

        $hasIssuer = trim($config->issuer) !== '';
        $add('issuer-present', $hasIssuer, 'issuer is present.', 'issuer is required.');
        if ($hasIssuer) {
            try {
                $issuer = Redirect::normalizeIssuer($config->issuer);
                $add('issuer-valid', true, "Issuer normalised to {$issuer}.", '');
            } catch (AidError $error) {
                $add('issuer-valid', false, '', 'issuer is invalid: ' . $error->getMessage());
            }
        }
        $add(
            'client-id',
            trim($config->clientId) !== '',
            'clientId is configured.',
            'clientId is required and must be non-empty.',
        );
        $redirect = Url::parse($config->redirectUri);
        $add(
            'redirect-uri',
            $redirect !== null && $redirect->isSecure() && $redirect->userInfo === null && $redirect->fragment === null,
            'redirectUri is valid.',
            'redirectUri must be HTTPS (or HTTP loopback) with no credentials or fragment.',
        );
        $add('scope', trim($config->scope) !== '', 'scope is valid.', 'scope must be a non-empty string.');

        $limits = [
            ['request-timeout', $config->requestTimeoutSeconds > 0 && is_finite($config->requestTimeoutSeconds),
                'requestTimeoutSeconds must be positive.'],
            ['transaction-ttl', $config->transactionTtlMs > 0, 'transactionTtlMs must be positive.'],
            ['discovery-cache-ttl', $config->discoveryCacheTtlSeconds >= 0 && is_finite($config->discoveryCacheTtlSeconds),
                'discoveryCacheTtlSeconds must be non-negative.'],
            ['leeway-seconds', $config->leewaySeconds >= 0, 'leewaySeconds must be non-negative.'],
            ['refresh-ahead-seconds', $config->refreshAheadSeconds >= 0, 'refreshAheadSeconds must be non-negative.'],
            ['clock-skew-seconds', $config->clockSkewSeconds >= 0, 'clockSkewSeconds must be non-negative.'],
            ['max-retries', $config->maxRetries >= 0 && $config->maxRetries <= 5, 'maxRetries must be between 0 and 5.'],
            ['storage-key-prefix', preg_match('/^[A-Za-z0-9._:-]{1,32}$/D', $config->storageKeyPrefix) === 1,
                'storageKeyPrefix must be 1-32 characters of [A-Za-z0-9._:-].'],
        ];
        foreach ($limits as [$name, $ok, $message]) {
            if (!$ok) {
                $add($name, false, '', $message);
            }
        }
        if ($config->clockSkewSeconds > 300) {
            $checks[] = new AidConfigCheck(
                'clock-skew-range',
                AidCheckStatus::Warn,
                'clockSkewSeconds above 300 is outside the recommended 0-300 range.',
            );
        }
        if ($config->allowedSigningAlgorithms !== null) {
            $algorithms = $config->allowedSigningAlgorithms;
            $add(
                'signing-algorithms',
                $algorithms !== [] && array_diff($algorithms, IdToken::DEFAULT_ALLOWED_SIGNING_ALGORITHMS) === [],
                'Signing algorithm allowlist contains asymmetric algorithms only.',
                'allowedSigningAlgorithms must contain asymmetric algorithms only (RS*, PS*, ES*, EdDSA).',
            );
        }
        return new AidConfigReport($checks);
    }

    /**
     * Send a token request once.
     *
     * Authorization codes and refresh tokens are single-use, and a lost
     * response may mean the provider already consumed one, so there is no retry.
     *
     * @param array<string, string> $form
     * @param array<string, string> $headers
     * @throws AidError
     * @internal
     */
    public static function requestTokens(
        TransportInterface $transport,
        string $url,
        #[\SensitiveParameter] array $form,
        float $timeoutSeconds,
        string $failureMessage,
        #[\SensitiveParameter] ?string $previousRefreshToken = null,
        #[\SensitiveParameter] array $headers = [],
        int|float|null $nowMs = null,
    ): AidTokens {
        try {
            $response = self::postForm($transport, $url, $form, $timeoutSeconds, $headers);
        } catch (ResponseSizeException $error) {
            throw new AidTokenError("Token endpoint response exceeds the {$error->maxBytes}-byte limit", $error);
        } catch (\Throwable $error) {
            throw new AidTokenError($failureMessage, $error);
        }
        try {
            $payload = $response->jsonObject();
        } catch (\JsonException $error) {
            throw new AidTokenError("Token endpoint returned invalid JSON (HTTP {$response->status})", $error);
        }
        if (!$response->isSuccess()) {
            $code = is_string($payload['error'] ?? null) ? $payload['error'] : null;
            $description = is_string($payload['error_description'] ?? null) ? " - {$payload['error_description']}" : '';
            throw new AidTokenError(
                'Token endpoint error: ' . ($code ?? "HTTP {$response->status}") . $description,
                oauthError: $code,
            );
        }
        return self::normalizeTokenResponse($payload, $previousRefreshToken, $nowMs);
    }

    /**
     * @param array<string, string> $form
     * @param array<string, string> $headers
     * @throws \Throwable
     * @internal
     */
    public static function postForm(
        TransportInterface $transport,
        string $url,
        #[\SensitiveParameter] array $form,
        float $timeoutSeconds,
        #[\SensitiveParameter] array $headers = [],
    ): HttpResponse {
        return Http::request(
            $transport,
            'POST',
            $url,
            $headers + ['Content-Type' => 'application/x-www-form-urlencoded', 'Accept' => 'application/json'],
            http_build_query($form, '', '&'),
            $timeoutSeconds,
            Http::MAX_TOKEN_RESPONSE_BYTES,
        );
    }

    /**
     * @param array<string, mixed> $discovery
     * @throws AidAuthenticationError
     * @internal
     */
    public static function assertRefreshSupported(array $discovery): void
    {
        $grants = $discovery['grant_types_supported'] ?? null;
        if (is_array($grants) && !in_array('refresh_token', $grants, true)) {
            throw new AidAuthenticationError('The identity provider does not advertise refresh_token support');
        }
    }
}
