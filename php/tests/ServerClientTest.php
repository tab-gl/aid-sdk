<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\AidServerClient;
use AceId\Errors\AidAuthenticationError;
use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidTokenError;
use AceId\Pkce;
use AceId\Session;
use AceId\Types\AidServerConfig;
use PHPUnit\Framework\TestCase;

final class ServerClientTest extends TestCase
{
    private const REDIRECT_URI = 'https://app.example.com/callback';

    private FakeProvider $provider;
    private AidServerClient $server;

    protected function setUp(): void
    {
        // This client verifies tokens against the system clock.
        $this->provider = new FakeProvider(time() * 1000);
        $this->server = new AidServerClient(
            new AidServerConfig(FakeProvider::ISSUER, FakeProvider::CLIENT_ID, FakeProvider::CLIENT_SECRET),
            $this->provider,
        );
    }

    public function testCompletesTheConfidentialFlow(): void
    {
        $verifier = Pkce::createCodeVerifier();
        $challenge = Pkce::createCodeChallenge($verifier);
        $url = $this->server->authorizationUrl(self::REDIRECT_URI, 's1', 'n1', $challenge, ['audience' => 'api']);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertSame('api', $query['audience']);

        $this->provider->codes['good'] = ['challenge' => $challenge, 'nonce' => 'n1'];
        $tokens = $this->server->exchangeCode('good', self::REDIRECT_URI, $verifier);
        $request = $this->provider->requestsTo('/token')[0];
        self::assertSame(
            'Basic ' . base64_encode(FakeProvider::CLIENT_ID . ':' . FakeProvider::CLIENT_SECRET),
            $request['headers']['Authorization'],
        );
        self::assertArrayNotHasKey('client_secret', $request['form']);
        self::assertSame('user-1', $this->server->verifyIdToken((string) $tokens->idToken, 'n1')->sub);
        self::assertSame('Profile Updated', $this->server->userInfo($tokens->accessToken)->name);
        self::assertSame('access-2', $this->server->refresh('refresh-1')->accessToken);
        self::assertCount(1, $this->provider->requestsTo('/.well-known/openid-configuration'));

        $this->expectException(AidTokenError::class);
        $this->server->verifyIdToken((string) $tokens->idToken, 'other-nonce');
    }

    public function testKeepsTheRefreshTokenWhenTheProviderDoesNotRotateIt(): void
    {
        $this->provider->overrides['/token'] = FakeProvider::json(['access_token' => 'a', 'expires_in' => 60]);
        self::assertSame('kept', $this->server->refresh('kept')->refreshToken);

        $this->server->invalidateDiscovery();
        $this->provider->discovery = ['grant_types_supported' => ['authorization_code']];
        $this->expectException(AidAuthenticationError::class);
        $this->server->refresh('kept');
    }

    public function testTokenErrorsDoNotRepeatSecrets(): void
    {
        $this->provider->overrides['/token'] = FakeProvider::json([
            'error' => 'invalid_client',
            'error_description' => 'Bearer topSecretBearer99 rejected',
        ], 401);
        try {
            $this->server->exchangeCode('code-value-1', self::REDIRECT_URI);
            self::fail('Expected an error');
        } catch (AidTokenError $error) {
            self::assertSame('invalid_client', $error->oauthError);
            self::assertStringNotContainsString('topSecretBearer99', $error->getMessage());
            self::assertStringNotContainsString(FakeProvider::CLIENT_SECRET, (string) $error);
            self::assertStringNotContainsString('code-value-1', (string) $error);
        }
    }

    public function testRejectsReservedParametersAndInvalidInput(): void
    {
        $attempts = [
            fn () => $this->server->authorizationUrl(self::REDIRECT_URI, 's', extra: ['client_id' => 'hijack']),
            fn () => $this->server->exchangeCode('', self::REDIRECT_URI),
            fn () => $this->server->exchangeCode('c', 'http://app.example.com/callback'),
            fn () => $this->server->refresh(''),
            static fn () => new AidServerClient(new AidServerConfig(FakeProvider::ISSUER, 'c', '')),
            static fn () => new AidServerClient(new AidServerConfig(FakeProvider::ISSUER, '', 's')),
        ];
        foreach ($attempts as $index => $attempt) {
            try {
                $attempt();
                self::fail("Expected attempt {$index} to be rejected");
            } catch (AidConfigurationError) {
                self::assertSame([], $this->provider->requestsTo('/token'));
            }
        }
    }

    public function testSealedPayloadsRejectTamperingExpiryAndOtherSecrets(): void
    {
        $secret = 'a-very-strong-server-session-secret-0123';
        $sealed = Session::sealPayload($secret, ['sub' => 'user-1'], 60, 1_000);
        self::assertSame(['sub' => 'user-1', 'exp' => 1_060], Session::openPayload($secret, $sealed, 1_059));
        self::assertNull(Session::openPayload($secret, $sealed, 1_060));
        self::assertNull(Session::openPayload(strrev($secret), $sealed, 1_000));
        self::assertNotSame($sealed, Session::sealPayload($secret, ['sub' => 'user-1'], 60, 1_000));

        [$version, $iv, $data] = explode('.', $sealed);
        $flipped = ($data[0] === 'A' ? 'B' : 'A') . substr($data, 1);
        $malformed = [
            null, '', 'v1', "v2.{$iv}.{$data}", "{$version}.{$iv}.{$flipped}", "{$version}.{$iv}.AAAA",
            "{$version}.AAAA.{$data}", "{$version}.!.{$data}", "{$sealed}.x",
        ];
        foreach ($malformed as $value) {
            self::assertNull(Session::openPayload($secret, $value, 1_000), (string) $value);
        }

        $this->expectException(AidConfigurationError::class);
        Session::sealPayload('too-short', []);
    }
}
