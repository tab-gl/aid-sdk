<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Discovery;
use AceId\DiscoveryCache;
use AceId\Errors\AidCallbackError;
use AceId\Errors\AidDiscoveryError;
use AceId\Errors\AidError;
use AceId\Errors\AidTokenError;
use AceId\Http\CurlTransport;
use AceId\Http\Http;
use AceId\Http\HttpResponse;
use AceId\Http\RedirectNotAllowedException;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;
use AceId\Logging\Redactor;
use AceId\Redirect;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SecurityAndReliabilityTest extends TestCase
{
    private const JWT = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.'
        . 'eyJzdWIiOiJ1c2VyLTEyMyIsImV4cCI6OTk5OTk5OTk5OX0.c2lnbmF0dXJlX3NlY3JldF9ieXRlcw';

    /** @return array<string, array{string}> */
    public static function unsafeEndpoints(): array
    {
        $urls = [
            'https://127.0.0.1/token',
            'http://localhost:8080/token',
            'https://169.254.169.254/latest/meta-data',
            'https://metadata.google.internal/token',
            'https://10.0.0.1/token',
            'https://2130706433/token',
            'https://0x7f.1/token',
            'https://[::ffff:169.254.169.254]/token',
            'https://[fe80::1]/token',
            'http://id.example.com/token',
            'https://user:pass@id.example.com/token',
        ];
        return array_combine($urls, array_map(static fn (string $url): array => [$url], $urls));
    }

    #[DataProvider('unsafeEndpoints')]
    public function testDiscoveryRejectsUnsafeEndpoints(string $url): void
    {
        $provider = new FakeProvider();
        $provider->discovery = ['token_endpoint' => $url];
        $this->expectException(AidDiscoveryError::class);
        Discovery::fetchDiscovery(FakeProvider::ISSUER, retry: RetryPolicy::none(), transport: $provider);
    }

    public function testDiscoveryRejectsAnotherIssuerAndInvalidDocuments(): void
    {
        $provider = new FakeProvider();
        $path = '/.well-known/openid-configuration';
        $responses = [
            FakeProvider::json(['issuer' => 'https://evil.example.com']),
            FakeProvider::json([]),
            new HttpResponse(200, [], '[]'),
            new HttpResponse(200, [], '<html>'),
            new HttpResponse(404),
        ];
        foreach ($responses as $index => $response) {
            $provider->overrides[$path] = $response;
            try {
                Discovery::fetchDiscovery(FakeProvider::ISSUER, retry: RetryPolicy::none(), transport: $provider);
                self::fail("Expected response {$index} to be rejected");
            } catch (AidDiscoveryError $error) {
                self::assertFalse($error->isRetryable());
            }
        }
    }

    public function testDiscoveryCacheHonoursCacheControlAndItsLimit(): void
    {
        $now = 1000.0;
        $cacheControl = 'no-store';
        $transport = $this->createStub(TransportInterface::class);
        $calls = 0;
        $transport->method('send')->willReturnCallback(
            static function (string $method, string $url) use (&$calls, &$cacheControl): HttpResponse {
                $calls++;
                $issuer = substr($url, 0, -strlen('/.well-known/openid-configuration'));
                return new HttpResponse(200, ['cache-control' => $cacheControl], json_encode([
                    'issuer' => $issuer,
                    'authorization_endpoint' => "{$issuer}/authorize",
                    'token_endpoint' => "{$issuer}/token",
                ], JSON_THROW_ON_ERROR));
            },
        );
        $cache = new DiscoveryCache(60, 2, transport: $transport, now: static function () use (&$now): float {
            return $now;
        });
        $cache->get('https://a.example.com');
        $cache->get('https://a.example.com');
        self::assertSame(2, $calls);
        self::assertSame(0, $cache->size());

        $cacheControl = 'public, max-age=5';
        $cache->get('https://a.example.com');
        $now += 3;
        $cache->get('https://a.example.com/');
        self::assertSame(3, $calls);
        $now += 3;
        $cache->get('https://a.example.com');
        self::assertSame(4, $calls);

        $cache->get('https://b.example.com');
        $cache->get('https://c.example.com');
        self::assertSame(2, $cache->size());
        $cache->get('https://b.example.com');
        self::assertSame(6, $calls);
        $cache->get('https://a.example.com');
        self::assertSame(7, $calls, 'the oldest entry was evicted');
    }

    /** @return array<string, array{string}> */
    public static function rebindingAddresses(): array
    {
        $addresses = [
            '169.254.169.254', '10.0.0.1', '127.0.0.1', '::1', '::ffff:169.254.169.254',
            '64:ff9b::a9fe:a9fe', 'fe80::1',
        ];
        return array_combine($addresses, array_map(static fn (string $ip): array => [$ip], $addresses));
    }

    #[DataProvider('rebindingAddresses')]
    public function testTheTransportChecksEveryResolvedAddress(string $address): void
    {
        $transport = new CurlTransport(static fn (string $host): array => ['93.184.216.34', $address]);
        $this->expectException(AidError::class);
        $this->expectExceptionMessage('rebind.example.com');
        $transport->send('GET', 'https://rebind.example.com/', [], null, 1.0, 1024);
    }

    public function testTheTransportRejectsHeaderInjection(): void
    {
        $transport = new CurlTransport(static fn (string $host): array => ['93.184.216.34']);
        $this->expectException(AidError::class);
        $this->expectExceptionMessage('control character');
        $transport->send('GET', 'https://id.example.com/', ['X-Test' => "a\r\nHost: evil"], null, 1.0, 1024);
    }

    public function testRedirectsAreRefused(): void
    {
        $provider = new FakeProvider();
        $provider->overrides['/jwks'] = new HttpResponse(302, ['location' => 'http://169.254.169.254/']);
        $this->expectException(RedirectNotAllowedException::class);
        Http::request($provider, 'GET', 'https://id.example.com/jwks');
    }

    public function testRetriesTransientFailuresOfIdempotentRequests(): void
    {
        $provider = new FakeProvider();
        $attempts = 0;
        $provider->overrides['/jwks'] = static function () use (&$attempts): HttpResponse {
            return ++$attempts < 3 ? new HttpResponse(503, ['retry-after' => '0']) : new HttpResponse(200, [], 'ok');
        };
        $policy = new RetryPolicy(2, 0);
        self::assertSame('ok', Http::request($provider, 'GET', 'https://id.example.com/jwks', retry: $policy)->body);
        self::assertSame(3, $attempts);

        $provider->overrides['/jwks'] = new HttpResponse(404);
        $provider->requests = [];
        Http::request($provider, 'GET', 'https://id.example.com/jwks', retry: $policy);
        self::assertCount(1, $provider->requests);
    }

    public function testErrorsRemoveSecrets(): void
    {
        $error = new AidTokenError(
            'Failed Bearer topSecretBearer99 ' . self::JWT . ' https://app.example/cb?code=secretCode1&state=st2',
        );
        foreach (['topSecretBearer99', self::JWT, 'secretCode1', 'st2'] as $secret) {
            self::assertStringNotContainsString($secret, $error->getMessage());
        }
        self::assertSame('TOKEN_ERROR', AidError::codeOf($error));
        self::assertNotSame('', AidError::recoveryOf($error));
    }

    public function testArbitraryInputNeverEscapesValidation(): void
    {
        $alphabet = "abc123:/?#[]@!$&'()*+,;=-._~%\r\n\x00 \\";
        $samples = [
            '', 'http://169.254.169.254', 'https://[::ffff:169.254.169.254]', 'javascript:alert(1)',
            '//evil.example/cb', '/\\evil.example', 'https://app.example.com/cb?code=a&id_token=' . self::JWT,
            'https://app.example.com\\@evil.example/cb', 'https://app.example.com@evil.example/cb',
        ];
        $random = new \Random\Randomizer(new \Random\Engine\Mt19937(0x12345678));
        for ($i = 0; $i < 300; $i++) {
            $sample = '';
            for ($length = $random->getInt(1, 40); $length > 0; $length--) {
                $sample .= $alphabet[$random->getInt(0, strlen($alphabet) - 1)];
            }
            $samples[] = ['', 'https://', 'https://app.example.com', '/'][$i % 4] . $sample;
        }
        foreach ($samples as $sample) {
            try {
                self::assertMatchesRegularExpression('~^https?://~', Redirect::normalizeIssuer($sample));
            } catch (AidError $error) {
                self::assertStringNotContainsString(self::JWT, $error->getMessage());
            }
            try {
                $target = Redirect::normalizeReturnTo($sample, 'https://app.example.com/cb');
                self::assertMatchesRegularExpression('~^https://app\.example\.com(?:[/?#]|$)~', $target ?? 'https://app.example.com');
            } catch (AidError) {
            }
            try {
                Redirect::assertCallbackUrl($sample, 'https://app.example.com/cb');
                self::assertMatchesRegularExpression('~^https://app\.example\.com(?::443)?/cb(?:\?|$)~i', $sample);
            } catch (AidCallbackError) {
            }
            self::assertSame('[redacted]', Redactor::redactArray(['token' => $sample])['token']);
        }
    }
}
