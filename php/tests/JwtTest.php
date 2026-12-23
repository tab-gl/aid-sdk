<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Errors\AidTokenError;
use AceId\Http\HttpResponse;
use AceId\Internal\Base64Url;
use AceId\Jwt\IdToken;
use AceId\Jwt\JwksCache;
use AceId\Session;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class JwtTest extends TestCase
{
    private const JWKS_URI = 'https://id.example.com/jwks';

    /** @return array<string, mixed> */
    private static function interop(): array
    {
        return json_decode(
            (string) file_get_contents(__DIR__ . '/fixtures/interop.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
    }

    /** @param array<string, mixed>|null $jwks */
    private static function cache(?array $jwks = null): JwksCache
    {
        $provider = new FakeProvider();
        $provider->overrides['/jwks'] = FakeProvider::json($jwks ?? self::interop()['jwks']);
        return new JwksCache(transport: $provider);
    }

    /** @return array<string, mixed> */
    private static function verify(string $token, ?JwksCache $cache = null): array
    {
        $data = self::interop();
        return IdToken::verifyIdToken(
            $token,
            self::JWKS_URI,
            $data['issuer'],
            $data['audience'],
            $cache ?? self::cache(),
            $data['nonce'],
            now: $data['now'],
        );
    }

    /** @return array<string, array{string}> */
    public static function acceptedTokens(): array
    {
        return array_map(static fn (string $token): array => [$token], self::interop()['tokens']);
    }

    #[DataProvider('acceptedTokens')]
    public function testVerifiesEveryAlgorithmAndRejectsAlteredTokens(string $token): void
    {
        self::assertSame('Ada', self::verify($token)['name']);

        [$header, $payload, $signature] = explode('.', $token);
        $claims = json_decode(Base64Url::decode($payload), true);
        $claims['sub'] = 'attacker';
        $this->expectException(AidTokenError::class);
        $this->expectExceptionMessage('signature verification failed');
        self::verify("{$header}." . Base64Url::encode((string) json_encode($claims)) . ".{$signature}");
    }

    /** @return array<string, array{string}> */
    public static function rejectedTokens(): array
    {
        return array_map(static fn (string $token): array => [$token], self::interop()['rejected']);
    }

    #[DataProvider('rejectedTokens')]
    public function testRejectsSignaturesThatDoNotMatchTheAlgorithm(string $token): void
    {
        $this->expectException(AidTokenError::class);
        $this->expectExceptionMessage('signature verification failed');
        self::verify($token);
    }

    /** @return array<string, array{array<string, string>, string}> */
    public static function forbiddenHeaders(): array
    {
        $cases = [];
        foreach (['none', 'HS256', 'HS512', 'ES256K', ''] as $algorithm) {
            $cases["alg \"{$algorithm}\""] = [['alg' => $algorithm], 'algorithm is not allowed'];
        }
        foreach (['jwk', 'jku', 'x5u', 'x5c', 'crit'] as $name) {
            $cases[$name] = [['alg' => 'RS256', $name => 'injected'], "\"{$name}\""];
        }
        return $cases;
    }

    /** @param array<string, string> $header */
    #[DataProvider('forbiddenHeaders')]
    public function testRejectsForbiddenHeadersBeforeFetchingKeys(array $header, string $message): void
    {
        $provider = new FakeProvider();
        $payload = explode('.', self::interop()['tokens']['RS256'])[1];
        try {
            self::verify(
                Base64Url::encode((string) json_encode($header)) . ".{$payload}.c2lnbmF0dXJl",
                new JwksCache(transport: $provider),
            );
            self::fail('Expected the token to be rejected');
        } catch (AidTokenError $error) {
            self::assertStringContainsString($message, $error->getMessage());
        }
        self::assertSame([], $provider->requests);
    }

    public function testRefetchesKeysOnceAfterRotationAndThenCoolsDown(): void
    {
        $now = 100.0;
        $provider = new FakeProvider();
        $provider->overrides['/jwks'] = FakeProvider::json(['keys' => []]);
        $cache = new JwksCache(5.0, transport: $provider, now: static function () use (&$now): float {
            return $now;
        });
        $token = self::interop()['tokens']['ES256'];
        foreach ([1, 1] as $expected) {
            try {
                self::verify($token, $cache);
                self::fail('Expected the token to be rejected');
            } catch (AidTokenError) {
                self::assertCount($expected, $provider->requests);
            }
        }
        $now += 6;
        $provider->overrides['/jwks'] = FakeProvider::json(self::interop()['jwks']);
        self::assertSame('user-1', self::verify($token, $cache)['sub']);
        self::assertCount(2, $provider->requests);
    }

    public function testAMalformedKeyDoesNotHideAValidOne(): void
    {
        $jwks = self::interop()['jwks'];
        array_unshift($jwks['keys'], ['kty' => 'RSA', 'kid' => 'rsa', 'n' => '!', 'e' => 'AQAB'], ['kty' => 'EC', 'kid' => 'ES256']);
        self::assertSame('user-1', self::verify(self::interop()['tokens']['PS256'], self::cache($jwks))['sub']);
        self::assertSame('user-1', self::verify(self::interop()['tokens']['ES256'], self::cache($jwks))['sub']);
    }

    /** @return array<string, array{string}> */
    public static function unsafeJwksUris(): array
    {
        $uris = [
            'https://169.254.169.254/jwks.json',
            'https://metadata.google.internal/jwks.json',
            'https://10.0.0.1/jwks',
            'https://id.example.com/jwks#frag',
            'https://user@id.example.com/jwks',
            'http://id.example.com/jwks',
        ];
        return array_combine($uris, array_map(static fn (string $uri): array => [$uri], $uris));
    }

    #[DataProvider('unsafeJwksUris')]
    public function testRejectsUnsafeJwksUris(string $uri): void
    {
        $this->expectException(AidTokenError::class);
        (new JwksCache(transport: new FakeProvider()))->getKeys($uri);
    }

    public function testReportsAFailedKeyRequestAsRetryable(): void
    {
        $provider = new FakeProvider();
        $provider->overrides['/jwks'] = new HttpResponse(501);
        try {
            (new JwksCache(transport: $provider))->getKeys(self::JWKS_URI);
            self::fail('Expected an error');
        } catch (AidTokenError $error) {
            self::assertFalse($error->isRetryable());
        }
        $provider->overrides['/jwks'] = new \RuntimeException('connection reset');
        try {
            (new JwksCache(transport: $provider))->getKeys(self::JWKS_URI);
            self::fail('Expected an error');
        } catch (AidTokenError $error) {
            self::assertTrue($error->isRetryable());
        }
    }

    public function testOpensAPayloadSealedByAnotherSdk(): void
    {
        $data = self::interop()['sealedPayload'];
        $opened = Session::openPayload($data['secret'], $data['sealed'], self::interop()['now']);
        self::assertNotNull($opened);
        unset($opened['exp']);
        self::assertSame($data['expected'], $opened);
    }
}
