<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Device;
use AceId\DpopKeyPair;
use AceId\Errors\AidError;
use AceId\Errors\AidErrorCategory;
use AceId\Errors\AidErrorCode;
use AceId\Errors\AidTokenError;
use AceId\Internal\Base64Url;
use AceId\Types\AidDevicePollStatus;
use AceId\Http\Http;
use AceId\Jwt\IdToken;
use AceId\Logging\Redactor;
use AceId\Oidc;
use AceId\Pkce;
use AceId\Redirect;
use AceId\Session;
use AceId\Types\AidTokens;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Runs the shared cross-language vectors. */
final class ConformanceTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        /** @var array<string, mixed>|null $vectors */
        static $vectors = null;
        return $vectors ??= json_decode(
            (string) file_get_contents(__DIR__ . '/../../conformance/oidc-vectors.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
    }

    /**
     * @param list<array<string, mixed>> $cases
     * @return array<string, array{array<string, mixed>}>
     */
    private static function named(array $cases, string $key = 'id'): array
    {
        return array_combine(
            array_map(static fn (array $case): string => "{$key} {$case[$key]}", $cases),
            array_map(static fn (array $case): array => [$case], $cases),
        );
    }

    /**
     * @param array<string, mixed> $case
     * @param \Closure(): mixed $run
     */
    private function assertOutcome(array $case, \Closure $run): void
    {
        if (!$case['valid']) {
            $this->expectException(AidError::class);
        }
        $result = $run();
        self::assertSame($case['expected'] ?? null, $result);
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function pkce(): array
    {
        return self::named(self::vectors()['pkce_s256']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('pkce')]
    public function testPkceS256(array $case): void
    {
        self::assertSame($case['expectedChallenge'], Pkce::createCodeChallenge($case['verifier']));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function issuers(): array
    {
        return self::named(self::vectors()['issuer_normalization']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('issuers')]
    public function testIssuerNormalization(array $case): void
    {
        $this->assertOutcome($case, static fn (): string => Redirect::normalizeIssuer($case['input']));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function algorithms(): array
    {
        return self::named(self::vectors()['signing_algorithms']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('algorithms')]
    public function testSigningAlgorithms(array $case): void
    {
        $this->assertOutcome(
            $case,
            static fn (): array => IdToken::resolveSigningAlgorithms($case['advertised'], $case['allowed']),
        );
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function returnTargets(): array
    {
        return self::named(self::vectors()['return_to_validation']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('returnTargets')]
    public function testReturnTo(array $case): void
    {
        $this->assertOutcome($case, static fn (): ?string => Redirect::normalizeReturnTo(
            $case['returnTo'],
            $case['redirectUri'],
            $case['additionalOrigins'],
        ));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function callbacks(): array
    {
        return self::named(self::vectors()['callback_url_validation']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('callbacks')]
    public function testCallbackUrl(array $case): void
    {
        $this->assertOutcome($case, static function () use ($case): void {
            Redirect::assertCallbackUrl($case['callbackUrl'], $case['redirectUri'], $case['additionalOrigins']);
        });
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function claims(): array
    {
        return self::named(self::vectors()['id_token_claims']['cases']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('claims')]
    public function testIdTokenClaims(array $case): void
    {
        $spec = self::vectors()['id_token_claims'];
        $now = 1_750_000_000;
        $offsets = ['expOffset' => 'exp', 'iatOffset' => 'iat', 'nbfOffset' => 'nbf', 'authTimeOffset' => 'auth_time'];
        $payload = [];
        foreach ($case['claims'] as $name => $value) {
            $payload[$offsets[$name] ?? $name] = isset($offsets[$name]) ? $now + $value : $value;
        }
        $this->assertOutcome($case, static function () use ($case, $spec, $payload, $now): void {
            IdToken::validateVerifiedIdTokenClaims(
                $payload,
                $spec['issuer'],
                $spec['audience'],
                $case['nonce'] ?? null,
                $case['nonceRequired'] ?? true,
                $spec['clockToleranceSeconds'],
                $case['maxAgeSeconds'] ?? null,
                $now,
            );
        });
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function statuses(): array
    {
        return self::named(self::vectors()['retryable_http_status'], 'status');
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('statuses')]
    public function testRetryableStatus(array $case): void
    {
        self::assertSame($case['retryable'], Http::isRetryableStatus($case['status']));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function errorCodes(): array
    {
        return self::named(self::vectors()['error_categories'], 'code');
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('errorCodes')]
    public function testErrorCategoriesAndSecretSafety(array $case): void
    {
        $jwt = self::vectors()['redaction']['sampleJwt'];
        $error = new AidError(AidErrorCode::from($case['code']), "failed for {$jwt}");
        self::assertSame($case['category'], AidError::categoryOf($error));
        self::assertSame($case['category'], $error->category()->value);
        self::assertStringNotContainsString($jwt, $error->getMessage());
    }

    public function testRedaction(): void
    {
        $spec = self::vectors()['redaction'];
        $payload = ['safe' => 'visible', 'embedded' => "token={$spec['sampleJwt']}"];
        foreach ($spec['sensitiveKeys'] as $key) {
            $payload[$key] = 'super-secret-value';
        }
        $redacted = Redactor::redactArray($payload);
        self::assertSame('visible', $redacted['safe']);
        self::assertStringNotContainsString($spec['sampleJwt'], $redacted['embedded']);
        foreach ($spec['sensitiveKeys'] as $key) {
            self::assertSame('[redacted]', $redacted[$key], $key);
        }
        self::assertSame('[redacted-token]', Redactor::redact($spec['sampleJwt']));
        self::assertStringNotContainsString(
            'supersecretvalue123',
            (string) Redactor::redact('Authorization: Bearer supersecretvalue123'),
        );
        $url = Redactor::redactUrl($spec['sensitiveUrl']);
        foreach ($spec['forbiddenSubstrings'] as $forbidden) {
            self::assertStringNotContainsString($forbidden, $url);
        }
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function refreshPolicies(): array
    {
        return self::named(self::vectors()['session_refresh_policy']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('refreshPolicies')]
    public function testSessionRefreshPolicy(array $case): void
    {
        $now = 1_750_000_000_000;
        $tokens = new AidTokens(
            'tok',
            expiresAt: $case['expiresInMsFromNow'] === null ? null : $now + $case['expiresInMsFromNow'],
            obtainedAt: $now - $case['obtainedMsAgo'],
        );
        self::assertSame(
            $case['expectedShouldRefresh'],
            Session::shouldRefreshToken($tokens, $case['leewaySeconds'], $case['unknownIntervalMs'], $now),
        );
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function retryAfterHeaders(): array
    {
        return self::named(self::vectors()['retry_after_parsing']['cases']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('retryAfterHeaders')]
    public function testRetryAfterParsing(array $case): void
    {
        $now = self::vectors()['retry_after_parsing']['referenceNowMs'];
        self::assertSame($case['expectedMs'], Http::parseRetryAfterMs($case['header'], $now));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function resolvedHosts(): array
    {
        return self::named(self::vectors()['dns_rebinding_validation']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('resolvedHosts')]
    public function testDnsRebinding(array $case): void
    {
        $this->assertOutcome($case, static function () use ($case): void {
            Redirect::validateResolvedHostAddresses($case['hostname'], $case['addresses']);
        });
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function deviceRequests(): array
    {
        return self::named(self::vectors()['device_flow']['request_parse']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('deviceRequests')]
    public function testDeviceRequestParse(array $case): void
    {
        $now = 1_750_000_000_000;
        $valid = $case['expectedValid'] ?? true;
        if (!$valid) {
            $this->expectException(AidTokenError::class);
        }
        $auth = Device::parseDeviceAuthorization($case['payload'], $now);
        if ($valid) {
            $expected = $case['expected'];
            self::assertSame($expected['userCode'], $auth->userCode);
            self::assertSame($expected['formattedUserCode'], $auth->formattedUserCode);
            if (array_key_exists('verificationUri', $expected)) {
                self::assertSame($expected['verificationUri'], $auth->verificationUri);
            }
            if (array_key_exists('verificationUriComplete', $expected)) {
                self::assertSame($expected['verificationUriComplete'], $auth->verificationUriComplete);
            }
            self::assertSame($expected['expiresIn'], $auth->expiresInSeconds);
            self::assertSame($expected['intervalSeconds'], $auth->intervalSeconds);
            self::assertSame($now + $expected['expiresIn'] * 1000, $auth->expiresAt);
            self::assertSame($case['payload']['device_code'], $auth->deviceCode);
        }
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function deviceUserCodes(): array
    {
        return self::named(self::vectors()['device_flow']['user_code_formatting']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('deviceUserCodes')]
    public function testDeviceUserCodeFormatting(array $case): void
    {
        self::assertSame($case['expected'], Device::formatUserCode($case['input']));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function devicePollSequences(): array
    {
        return self::named(self::vectors()['device_flow']['poll_sequence']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('devicePollSequences')]
    public function testDevicePollSequence(array $case): void
    {
        $interval = 5.0;
        foreach ($case['steps'] as $step) {
            $body = $step['body'];
            switch ($step['expectedState']) {
                case 'Pending':
                    self::assertSame('authorization_pending', Device::deviceErrorFromPayload($body));
                    break;
                case 'SlowDown':
                    $interval += 5.0;
                    self::assertSame('slow_down', Device::deviceErrorFromPayload($body));
                    self::assertEquals($step['delaySeconds'], $interval);
                    self::assertSame('SlowDown', AidDevicePollStatus::SlowDown->value);
                    break;
                case 'ApprovedOnPhone':
                    self::assertSame(200, $step['httpStatus']);
                    $tokens = Oidc::normalizeTokenResponse($body, nowMs: 1_750_000_000_000);
                    self::assertSame('device-access-token', $tokens->accessToken);
                    break;
                default:
                    self::fail("unknown expectedState {$step['expectedState']}");
            }
        }
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function deviceTerminalErrors(): array
    {
        return self::named(self::vectors()['device_flow']['terminal_errors']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('deviceTerminalErrors')]
    public function testDeviceTerminalErrors(array $case): void
    {
        self::assertSame(400, $case['httpStatus']);
        $error = new AidTokenError('device flow failed', oauthError: $case['error']);
        self::assertSame($case['error'], $error->oauthError);
        self::assertSame(AidErrorCode::Token, $error->code());
        self::assertSame(AidErrorCategory::Token, $error->category());
        self::assertSame($case['retryable'], $error->isRetryable());
        self::assertSame($case['error'], Device::deviceErrorFromPayload(['error' => $case['error']]));
    }

    /** @return array<string, array{array<string, mixed>}> */
    public static function deviceAudiences(): array
    {
        return self::named(self::vectors()['device_flow']['id_token_audience']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('deviceAudiences')]
    public function testDeviceIdTokenAudience(array $case): void
    {
        $spec = self::vectors()['id_token_claims'];
        $now = 1_750_000_000;
        $payload = [
            'iss' => $spec['issuer'],
            'sub' => 'user-1',
            'aud' => $case['aud'],
            'exp' => $now + 600,
            'iat' => $now - 10,
        ];
        $this->assertOutcome(
            ['valid' => $case['expectedValid'], 'expected' => null],
            static function () use ($payload, $spec, $case, $now): void {
                IdToken::validateVerifiedIdTokenClaims(
                    $payload,
                    $spec['issuer'],
                    $case['clientId'],
                    null,
                    false,
                    $spec['clockToleranceSeconds'],
                    null,
                    $now,
                );
            },
        );
    }

    public function testDeviceDpopProofShape(): void
    {
        $shape = self::vectors()['device_flow']['dpop_proof_shape'];
        $nowMs = 1_750_000_000_000;
        $pair = DpopKeyPair::create();
        $proof = $pair->createProof($shape['htm'], $shape['htu'], null, $nowMs);
        $parts = explode('.', $proof);
        self::assertCount(3, $parts);
        /** @var \Closure(string): array<string, mixed> $decode */
        $decode = static fn (string $segment): array => json_decode(
            Base64Url::decode($segment),
            true,
            64,
            JSON_THROW_ON_ERROR,
        );
        $header = $decode($parts[0]);
        self::assertSame($shape['typ'], $header['typ']);
        self::assertSame($shape['alg'], $header['alg']);
        foreach ($shape['headerFields'] as $field) {
            self::assertArrayHasKey($field, $header);
        }
        foreach ($shape['forbiddenHeaderFields'] as $field) {
            self::assertArrayNotHasKey($field, $header);
        }
        $jwk = $header['jwk'];
        foreach ($shape['jwkFields'] as $field) {
            self::assertArrayHasKey($field, $jwk);
        }
        self::assertSame($shape['jwkCrv'], $jwk['crv']);
        self::assertArrayNotHasKey('d', $jwk);
        self::assertSame($pair->thumbprint(), DpopKeyPair::jwkThumbprint($jwk));
        $payload = $decode($parts[1]);
        foreach ($shape['payloadFields'] as $field) {
            self::assertArrayHasKey($field, $payload);
        }
        self::assertSame($shape['htm'], $payload['htm']);
        self::assertSame($shape['htu'], $payload['htu']);
        self::assertSame(intdiv($nowMs, 1000), $payload['iat']);
        self::assertNotSame('', $payload['jti']);
    }
}
