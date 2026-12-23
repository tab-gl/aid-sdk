<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Errors\AidError;
use AceId\Errors\AidErrorCode;
use AceId\Http\Http;
use AceId\Jwt\IdToken;
use AceId\Logging\Redactor;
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
}
