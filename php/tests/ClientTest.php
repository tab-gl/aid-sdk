<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\AidClient;
use AceId\Errors\AidAuthenticationError;
use AceId\Errors\AidCallbackError;
use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidError;
use AceId\Errors\AidNetworkError;
use AceId\Errors\AidProfileError;
use AceId\Errors\AidStorageError;
use AceId\Errors\AidTokenError;
use AceId\Http\HttpResponse;
use AceId\Internal\Json;
use AceId\Storage\AidStorageInterface;
use AceId\Storage\LockingStorageInterface;
use AceId\Storage\MemoryStorage;
use AceId\Testing;
use AceId\Types\AidAuthorizationOptions;
use AceId\Types\AidCallbackResult;
use AceId\Types\AidConfig;
use AceId\Types\AidSession;
use AceId\Types\AidSessionHealth;
use AceId\Types\AidSessionState;
use AceId\Types\AidSessionStatus;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientTest extends TestCase
{
    private const REDIRECT_URI = 'https://app.example.com/callback';

    private FakeProvider $provider;
    private MemoryStorage $storage;

    protected function setUp(): void
    {
        $this->provider = new FakeProvider();
        $this->storage = new MemoryStorage();
    }

    private function client(?AidStorageInterface $storage = null, string $clientId = FakeProvider::CLIENT_ID): AidClient
    {
        return new AidClient(
            new AidConfig(
                FakeProvider::ISSUER,
                $clientId,
                self::REDIRECT_URI,
                storage: $storage ?? $this->storage,
                maxRetries: 0,
            ),
            $this->provider,
            nowMs: fn (): int => $this->provider->nowMs,
        );
    }

    private function signIn(AidClient $client, ?AidAuthorizationOptions $options = null): AidCallbackResult
    {
        $request = $client->createAuthorizationRequest($options);
        $this->provider->codes['good'] = ['challenge' => $request->codeChallenge, 'nonce' => $request->nonce];
        return $client->handleCallback(self::REDIRECT_URI . "?code=good&state={$request->state}");
    }

    private function storeSession(?string $refreshToken = 'refresh-0', int|float|null $expiresIn = -10): void
    {
        $session = Testing::createMockSession(
            sub: 'user-1',
            accessToken: 'access-0',
            refreshToken: $refreshToken,
            expiresInSeconds: $expiresIn,
            nowMs: $this->provider->nowMs,
        );
        $this->storage->set('aid:session', Json::encodeObject($session->toArray()));
    }

    /**
     * @template T of \Throwable
     * @param class-string<T> $class
     * @param \Closure(): mixed $run
     * @return T
     */
    private static function catch(string $class, \Closure $run): \Throwable
    {
        try {
            $run();
        } catch (\Throwable $error) {
            self::assertInstanceOf($class, $error);
            return $error;
        }
        self::fail("Expected {$class}");
    }

    public function testCompletesSignInWithPkce(): void
    {
        $client = $this->client();
        $request = $client->createAuthorizationRequest(new AidAuthorizationOptions(
            prompt: ['login', 'consent'],
            loginHint: 'ada@example.com',
            maxAge: 120,
            additionalParameters: ['audience' => 'api'],
            returnTo: '/dashboard',
        ));
        parse_str((string) parse_url($request->authorizationUrl, PHP_URL_QUERY), $query);
        self::assertSame('t1', $query['tenant'], 'the endpoint keeps its own query');
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertSame($request->codeChallenge, $query['code_challenge']);
        self::assertSame('login consent', $query['prompt']);
        self::assertSame('120', $query['max_age']);
        self::assertSame('api', $query['audience']);
        self::assertStringNotContainsString($request->codeVerifier, $request->authorizationUrl);
        self::assertTrue($client->hasPendingAuthorization());

        // The callback usually reaches another PHP process, so a new client handles it.
        $client = $this->client();
        $this->provider->codes['good'] = ['challenge' => $request->codeChallenge, 'nonce' => $request->nonce];
        $result = $client->handleCallback(
            self::REDIRECT_URI . "?code=good&state={$request->state}&iss=" . rawurlencode(FakeProvider::ISSUER),
        );
        self::assertSame('user-1', $result->user->sub);
        self::assertTrue($result->user->emailVerified);
        self::assertSame(['tenant' => 't1'], $result->user->extraClaims);
        self::assertSame('https://app.example.com/dashboard', $result->returnTo);
        self::assertSame('access-1', $client->getAccessToken());
        self::assertTrue($client->isAuthenticated());
        self::assertFalse($client->hasPendingAuthorization());
        self::assertSame('user-1', $client->getIdTokenClaims()['sub'] ?? null);

        $reopened = $this->client();
        self::assertEquals($client->getSession(), $reopened->getSession());
        self::assertNull($reopened->getIdTokenClaims(), 'claims from storage are not trusted');
        self::assertSame('user-1', $reopened->getVerifiedIdTokenClaims()['sub'] ?? null);
    }

    public function testACallbackIsAcceptedOnce(): void
    {
        $client = $this->client();
        $request = $client->createAuthorizationRequest();
        $this->provider->codes['good'] = ['challenge' => $request->codeChallenge, 'nonce' => $request->nonce];
        $url = self::REDIRECT_URI . "?code=good&state={$request->state}";
        $client->handleCallback($url);
        self::catch(AidCallbackError::class, static fn () => $client->handleCallback($url));
        self::assertCount(1, $this->provider->requestsTo('/token'));
    }

    public function testForgedCallbacksDoNotConsumeTheTransaction(): void
    {
        $client = $this->client();
        $request = $client->createAuthorizationRequest();
        foreach (
            [
                '?code=c&state=wrong',
                '?error=access_denied&state=wrong',
                '?error=access_denied',
                "?code=c&error=access_denied&state={$request->state}",
                "?code=c&state={$request->state}&iss=https://evil.example.com",
                "?code=c&state={$request->state}&iss=javascript:alert(1)",
                "?code=c&code=d&state={$request->state}",
                '?code=c',
            ] as $query
        ) {
            self::catch(AidCallbackError::class, static fn () => $client->handleCallback(self::REDIRECT_URI . $query));
            self::assertTrue($client->hasPendingAuthorization(), $query);
        }
        self::assertSame([], $this->provider->requestsTo('/token'));

        $error = self::catch(
            AidCallbackError::class,
            static fn () => $client->handleCallback(
                self::REDIRECT_URI . "?error=access_denied&error_description=No&state={$request->state}",
            ),
        );
        self::assertStringContainsString('access_denied - No', $error->getMessage());
        self::assertFalse($client->hasPendingAuthorization());
    }

    public function testExpiredTransactionIsRejected(): void
    {
        $client = $this->client();
        $request = $client->createAuthorizationRequest();
        $this->provider->nowMs += 600_001;
        self::assertFalse($client->hasPendingAuthorization());
        $error = self::catch(
            AidCallbackError::class,
            static fn () => $client->handleCallback(self::REDIRECT_URI . "?code=c&state={$request->state}"),
        );
        self::assertStringContainsString('expired', $error->getMessage());
    }

    public function testRejectsWrongNonceAndStaleAuthentication(): void
    {
        $client = $this->client();
        $this->provider->claims = ['nonce' => 'other'];
        $error = self::catch(AidTokenError::class, fn () => $this->signIn($client));
        self::assertStringContainsString('nonce', $error->getMessage());

        $this->provider->claims = ['auth_time' => intdiv($this->provider->nowMs, 1000) - 500];
        $error = self::catch(
            AidTokenError::class,
            fn () => $this->signIn($client, new AidAuthorizationOptions(maxAge: 60)),
        );
        self::assertStringContainsString('max_age', $error->getMessage());
        self::assertNull($client->getSession());
    }

    /** @return array<string, array{AidAuthorizationOptions}> */
    public static function invalidOptions(): array
    {
        return [
            'reserved parameter' => [new AidAuthorizationOptions(additionalParameters: ['Client_ID' => 'x'])],
            'invalid parameter name' => [new AidAuthorizationOptions(additionalParameters: ['a b' => 'x'])],
            'empty prompt' => [new AidAuthorizationOptions(prompt: '')],
            'space in a list value' => [new AidAuthorizationOptions(acrValues: ['a b'])],
            'control character' => [new AidAuthorizationOptions(loginHint: "a\nb")],
            'negative max age' => [new AidAuthorizationOptions(maxAge: -1)],
            'foreign return target' => [new AidAuthorizationOptions(returnTo: 'https://evil.example.com/')],
        ];
    }

    #[DataProvider('invalidOptions')]
    public function testRejectsInvalidAuthorizationOptions(AidAuthorizationOptions $options): void
    {
        $this->expectException(AidConfigurationError::class);
        $this->client()->createAuthorizationRequest($options);
    }

    public function testTokenRequestsAreNeverRetried(): void
    {
        $client = new AidClient(
            new AidConfig(FakeProvider::ISSUER, FakeProvider::CLIENT_ID, self::REDIRECT_URI, storage: $this->storage),
            $this->provider,
            nowMs: fn (): int => $this->provider->nowMs,
        );
        foreach ([new HttpResponse(503, [], '{}'), new AidNetworkError('reset')] as $failure) {
            $this->provider->requests = [];
            $this->provider->overrides['/token'] = $failure;
            self::catch(AidTokenError::class, fn () => $this->signIn($client));
            self::assertCount(1, $this->provider->requestsTo('/token'));
        }
        $this->storeSession();
        $this->provider->requests = [];
        self::catch(AidTokenError::class, static fn () => $client->refresh());
        self::assertCount(1, $this->provider->requestsTo('/token'));
    }

    public function testRefreshRotatesTokensAndReportsState(): void
    {
        $this->storeSession();
        $client = $this->client();
        $states = [];
        $events = [];
        $client->onAuthStateChange(static function (AidSessionState $state) use (&$states): void {
            $states[] = $state->status->value;
            throw new \LogicException('a listener failure must not escape');
        });
        $client->on('refresh', static function (array $event) use (&$events): void {
            $events[] = $event['rotated'];
        });
        self::assertSame('access-1', $client->getValidAccessToken());
        self::assertSame('refresh-1', $client->getSession()?->tokens->refreshToken);
        self::assertSame(['expired', 'refreshing', 'authenticated'], $states);
        self::assertSame([true], $events);
        self::assertSame('refresh-0', $this->provider->requestsTo('/token')[0]['form']['refresh_token']);
        self::assertSame('access-1', $client->getValidAccessToken());
        self::assertCount(1, $this->provider->requestsTo('/token'));
    }

    public function testRefreshRejectsAnotherSubject(): void
    {
        $this->storeSession();
        $this->provider->claims = ['sub' => 'attacker'];
        $client = $this->client();
        self::catch(AidTokenError::class, static fn () => $client->refresh());
        self::assertSame('access-0', $client->getAccessToken());
        self::assertSame(AidSessionStatus::RefreshFailed, $client->getAuthState()->status);
        self::assertSame(AidSessionHealth::RefreshFailed, $client->introspectSession()->health);
    }

    public function testInvalidGrantClearsTheSession(): void
    {
        $this->storeSession();
        $this->provider->overrides['/token'] = FakeProvider::json(['error' => 'invalid_grant'], 400);
        $client = $this->client();
        $reasons = [];
        $client->once('logout', static function (array $event) use (&$reasons): void {
            $reasons[] = $event['reason'];
        });
        $error = self::catch(AidTokenError::class, static fn () => $client->refresh());
        self::assertSame('invalid_grant', $error->oauthError);
        self::assertNull($client->getSession());
        self::assertSame(AidSessionStatus::Unauthenticated, $client->getAuthState()->status);
        $client->signOut();
        self::assertSame(['invalid-grant'], $reasons);
    }

    public function testInvalidGrantAdoptsASessionRotatedByAnotherProcess(): void
    {
        $this->storeSession();
        $this->provider->overrides['/token'] = function (): HttpResponse {
            $winner = Testing::createMockSession(
                sub: 'user-1',
                accessToken: 'winner',
                refreshToken: 'refresh-winner',
                nowMs: $this->provider->nowMs,
            );
            $this->storage->set('aid:session', Json::encodeObject($winner->toArray()));
            return FakeProvider::json(['error' => 'invalid_grant'], 400);
        };
        self::assertSame('winner', $this->client()->refresh()->tokens->accessToken);
    }

    public function testALockingStorageCoalescesConcurrentRefreshes(): void
    {
        $this->storeSession();
        $storage = new class ($this->storage) implements LockingStorageInterface {
            public ?\Closure $whileWaiting = null;

            public function __construct(private readonly MemoryStorage $inner)
            {
            }

            public function get(string $key): ?string
            {
                return $this->inner->get($key);
            }

            public function set(string $key, string $value): void
            {
                $this->inner->set($key, $value);
            }

            public function remove(string $key): void
            {
                $this->inner->remove($key);
            }

            public function withLock(string $key, \Closure $work): mixed
            {
                $waiting = $this->whileWaiting;
                $this->whileWaiting = null;
                if ($waiting !== null) {
                    $waiting();
                }
                return $work();
            }
        };
        $first = $this->client($storage);
        $second = $this->client($storage);
        $storage->whileWaiting = static fn (): AidSession => $second->refresh();
        self::assertSame('access-1', $first->refresh()->tokens->accessToken);
        self::assertCount(1, $this->provider->requestsTo('/token'));
    }

    public function testASignOutDuringARefreshWins(): void
    {
        $this->storeSession();
        $client = $this->client();
        $this->provider->overrides['/token'] = static function () use ($client): HttpResponse {
            $client->signOut();
            return FakeProvider::json(['access_token' => 'late', 'expires_in' => 3600]);
        };
        self::catch(AidAuthenticationError::class, static fn () => $client->refresh());
        self::assertNull($client->getSession());
        self::assertSame(AidSessionStatus::Unauthenticated, $client->getAuthState()->status);
    }

    public function testAnExpiredSessionWithoutARefreshToken(): void
    {
        $this->storeSession(null);
        $client = $this->client();
        self::assertNull($client->recoverSession());
        self::assertNotNull($client->getSession());
        self::assertNull($client->getValidAccessToken());
        self::assertNull($client->getSession());
    }

    public function testRecoveryKeepsTheSessionWhenTheProviderIsUnreachable(): void
    {
        $this->storeSession();
        $this->provider->overrides['/token'] = new AidNetworkError('offline');
        $client = $this->client();
        self::assertNull($client->recoverSession());
        self::assertNotNull($client->getSession());
        unset($this->provider->overrides['/token']);
        self::assertSame('access-1', $client->refresh()->tokens->accessToken);
    }

    public function testFetchesTheProfileOfTheSameSubjectOnly(): void
    {
        $client = $this->client();
        $this->signIn($client);
        self::assertSame('Profile Updated', $client->fetchUserProfile()->name);
        self::assertSame('Profile Updated', $client->getUser()?->name);

        $this->provider->userInfoSubject = 'someone-else';
        self::catch(AidAuthenticationError::class, static fn () => $client->fetchUserProfile());
        $this->provider->overrides['/userinfo'] = new HttpResponse(503);
        self::assertTrue(self::catch(AidProfileError::class, static fn () => $client->fetchUserProfile())->isRetryable());
        self::assertSame('user-1', $client->fetchUserProfile(useCachedSession: true)->sub);
    }

    public function testAuthorizedRequestSendsTheTokenToAllowedOriginsOnly(): void
    {
        $client = $this->client();
        $this->signIn($client);
        foreach (
            [
                [FakeProvider::API, null],
                [FakeProvider::API, ['https://other.example.com']],
                ['http://api.example.com/protected', ['http://api.example.com']],
                ['https://api.example.com.evil.test/protected', ['https://api.example.com']],
            ] as [$url, $origins]
        ) {
            $client->authorizedRequest('GET', $url, $origins);
        }
        foreach ($this->provider->requestsTo('/protected') as $request) {
            self::assertArrayNotHasKey('Authorization', $request['headers'], $request['url']);
        }

        $this->provider->requests = [];
        $response = $client->authorizedRequest('GET', FakeProvider::API, ['https://api.example.com']);
        self::assertSame(200, $response->status);
        self::assertSame(
            ['Bearer access-1', 'Bearer access-2'],
            array_map(
                static fn (array $request): string => $request['headers']['Authorization'],
                $this->provider->requestsTo('/protected'),
            ),
        );
    }

    public function testSignOutRevokesAndReturnsTheProviderLogoutUrl(): void
    {
        $client = $this->client();
        $this->signIn($client);
        $url = $client->signOut('https://app.example.com/bye');
        self::assertStringStartsWith('https://id.example.com/logout?', (string) $url);
        self::assertStringContainsString('post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fbye', (string) $url);
        self::assertSame('refresh-1', $this->provider->requestsTo('/revoke')[0]['form']['token']);
        self::assertNull($client->getSession());

        $this->signIn($client);
        self::catch(AidConfigurationError::class, static fn () => $client->signOut('https://evil.example.com/'));
        self::assertNull($client->getSession(), 'the local session ends even if the target is rejected');

        $client->clearDiscoveryCache();
        $this->provider->overrides['/.well-known/openid-configuration'] = new AidNetworkError('offline');
        self::assertNull($client->signOut());
        self::assertSame('https://app.example.com/bye', $client->signOut('https://app.example.com/bye'));
    }

    public function testStorageIsIsolatedByClientAndRepairsCorruptEntries(): void
    {
        $this->signIn($this->client());
        self::assertNull($this->client(clientId: 'another-client')->getSession());
        self::assertNotNull($this->client()->getSession());

        foreach (['not json', '[]', '{"user":{"sub":""},"tokens":{"accessToken":"a"}}', '{"user":{"sub":"u"}}'] as $raw) {
            $this->storage->set('aid:session', $raw);
            self::assertNull($this->client()->getSession(), $raw);
            self::assertNull($this->storage->get('aid:session'), $raw);
        }
    }

    public function testStorageFailuresAreTyped(): void
    {
        $storage = $this->createStub(AidStorageInterface::class);
        $storage->method('get')->willThrowException(new \RuntimeException('disk'));
        $storage->method('set')->willThrowException(new \RuntimeException('disk'));
        $client = $this->client($storage);
        self::assertNull($client->getSession());
        self::catch(AidStorageError::class, static fn () => $client->createAuthorizationRequest());
    }

    public function testIntrospectionContainsNoCredentials(): void
    {
        $client = $this->client();
        self::assertSame(AidSessionHealth::Unauthenticated, $client->introspectSession()->health);
        $tokens = $this->signIn($client)->tokens;
        $info = $client->introspectSession();
        self::assertTrue($info->authenticated);
        self::assertSame(AidSessionHealth::Valid, $info->health);
        self::assertSame(['openid', 'profile', 'email'], $info->scopes);
        $json = json_encode($info, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($tokens->accessToken, $json);
        self::assertStringNotContainsString((string) $tokens->idToken, $json);
        $this->provider->nowMs += 3_550_000;
        self::assertSame(AidSessionHealth::Expired, $client->introspectSession()->health);
    }

    public function testValidatesConfigurationOfflineAndOnline(): void
    {
        self::assertTrue($this->client()->validateConfiguration()->ok);
        $this->provider->discovery = [
            'code_challenge_methods_supported' => ['plain'],
            'id_token_signing_alg_values_supported' => ['HS256'],
        ];
        $report = $this->client()->validateConfiguration();
        self::assertFalse($report->ok);
        self::assertStringContainsString('pkce-s256, signing-algorithm', $report->summary);

        foreach (
            [
                ['http://id.example.com', 'c', self::REDIRECT_URI],
                [FakeProvider::ISSUER, ' ', self::REDIRECT_URI],
                [FakeProvider::ISSUER, 'c', 'http://app.example.com/callback'],
            ] as [$issuer, $clientId, $redirectUri]
        ) {
            self::catch(AidError::class, static fn () => new AidClient(new AidConfig($issuer, $clientId, $redirectUri)));
        }
        self::catch(AidConfigurationError::class, static fn () => new AidClient(new AidConfig(
            FakeProvider::ISSUER,
            'c',
            self::REDIRECT_URI,
            allowedSigningAlgorithms: ['HS256'],
        )));
    }

    public function testLogsNeverContainCredentials(): void
    {
        $lines = [];
        $client = new AidClient(
            new AidConfig(
                FakeProvider::ISSUER,
                FakeProvider::CLIENT_ID,
                self::REDIRECT_URI,
                storage: $this->storage,
                debug: true,
                logger: static function (object $entry) use (&$lines): void {
                    $lines[] = json_encode($entry, JSON_THROW_ON_ERROR);
                },
            ),
            $this->provider,
            nowMs: fn (): int => $this->provider->nowMs,
        );
        $result = $this->signIn($client);
        self::catch(
            AidCallbackError::class,
            static fn () => $client->handleCallback(self::REDIRECT_URI . '?code=secret-code&state=x'),
        );
        $client->signOut();
        self::assertNotEmpty($lines);
        $log = implode("\n", $lines);
        foreach ([$result->tokens->accessToken, $result->tokens->idToken, $result->tokens->refreshToken, 'secret-code'] as $secret) {
            self::assertStringNotContainsString((string) $secret, $log);
        }
    }
}
