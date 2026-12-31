<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\AidClient;
use AceId\AidServerClient;
use AceId\Errors\AidError;
use AceId\Errors\AidErrorCode;
use AceId\Errors\AidTokenError;
use AceId\Http\HttpResponse;
use AceId\Internal\Base64Url;
use AceId\Storage\MemoryStorage;
use AceId\Testing;
use AceId\Types\AidConfig;
use AceId\Types\AidDevicePollStatus;
use AceId\Types\AidDevicePollUpdate;
use AceId\Types\AidServerConfig;
use AceId\Types\AidTokens;
use AceId\Types\AidUser;
use PHPUnit\Framework\TestCase;

/** Device flow, DPoP, PAR, import, proactive refresh and sign-out revocation. */
final class DeviceFlowTest extends TestCase
{
    private const REDIRECT_URI = 'https://app.example.com/callback';

    private FakeProvider $provider;

    protected function setUp(): void
    {
        $this->provider = new FakeProvider();
    }

    private function client(
        ?MemoryStorage $storage = null,
        bool $dpop = false,
        ?int $expiryWarningSeconds = null,
        ?int $leewaySeconds = null,
    ): AidClient {
        return new AidClient(
            new AidConfig(
                FakeProvider::ISSUER,
                FakeProvider::CLIENT_ID,
                self::REDIRECT_URI,
                storage: $storage ?? new MemoryStorage(),
                maxRetries: 0,
                expiryWarningSeconds: $expiryWarningSeconds,
                leewaySeconds: $leewaySeconds ?? 60,
                dpop: $dpop,
            ),
            $this->provider,
            nowMs: fn (): int => $this->provider->nowMs,
        );
    }

    private function advertiseDevice(): void
    {
        $this->provider->discovery['device_authorization_endpoint'] = FakeProvider::ISSUER . '/device';
        $this->provider->overrides['/device'] = static fn (): HttpResponse => FakeProvider::json([
            'device_code' => 'device-code-1',
            'user_code' => 'ABCD1234',
            'verification_uri' => FakeProvider::ISSUER . '/device-verify',
            'verification_uri_complete' => FakeProvider::ISSUER . '/device-verify?user_code=ABCD-1234',
            'expires_in' => 600,
            'interval' => 5,
        ]);
    }

    /** @return array<string, mixed> */
    private function approvedBody(): array
    {
        return [
            'access_token' => 'device-access',
            'token_type' => 'Bearer',
            'id_token' => $this->provider->idToken(),
            'refresh_token' => 'device-refresh',
            'expires_in' => 3600,
            'scope' => 'openid profile email',
        ];
    }

    private function importTokens(string $tokenType = 'Bearer', ?string $aud = null): AidTokens
    {
        return new AidTokens(
            'external-access',
            $tokenType,
            $this->provider->idToken($aud === null ? [] : ['aud' => $aud]),
            'external-refresh',
            3600,
        );
    }

    /**
     * @template T
     * @param \Closure(): T $run
     */
    private function captureError(\Closure $run): AidError
    {
        try {
            $run();
        } catch (AidError $error) {
            return $error;
        }
        self::fail('expected an AidError');
    }

    public function testDeviceRequestPollApprovedAndRestart(): void
    {
        $this->advertiseDevice();
        $polls = 0;
        $this->provider->overrides['/token'] = function () use (&$polls): HttpResponse {
            $polls++;
            return $polls <= 2
                ? FakeProvider::json(['error' => 'authorization_pending'], 400)
                : FakeProvider::json($this->approvedBody());
        };
        $storage = new MemoryStorage();
        $client = $this->client($storage);
        $auth = $client->requestDeviceAuthorization();
        self::assertSame('ABCD1234', $auth->userCode);
        self::assertSame('ABCD-1234', $auth->formattedUserCode);
        self::assertStringEndsWith('user_code=ABCD-1234', $auth->verificationUriComplete);
        self::assertSame(5, $auth->intervalSeconds);
        self::assertSame($this->provider->nowMs + 600_000, $auth->expiresAt);

        /** @var list<AidDevicePollStatus> $seen */
        $seen = [];
        $session = $client->pollDeviceToken($auth, static function (AidDevicePollUpdate $update) use (&$seen): void {
            $seen[] = $update->status;
        }, intervalSeconds: 0.01);
        self::assertSame('user-1', $session->user->sub);
        self::assertSame('device-access', $session->tokens->accessToken);
        self::assertSame(
            [AidDevicePollStatus::Pending, AidDevicePollStatus::Pending, AidDevicePollStatus::ApprovedOnPhone],
            $seen,
        );

        $restarted = $this->client($storage);
        self::assertSame('user-1', $restarted->getSession()?->user->sub);
        self::assertTrue($restarted->isAuthenticated());
    }

    public function testSlowDownGrowsIntervalAndObserverCancellationStopsPoll(): void
    {
        $this->advertiseDevice();
        $polls = 0;
        $this->provider->overrides['/token'] = function () use (&$polls): HttpResponse {
            $polls++;
            if ($polls === 1) {
                return FakeProvider::json(['error' => 'authorization_pending'], 400);
            }
            if ($polls === 2) {
                return FakeProvider::json(['error' => 'slow_down'], 400);
            }
            return FakeProvider::json($this->approvedBody());
        };
        $client = $this->client();
        $auth = $client->requestDeviceAuthorization();
        /** @var list<array{AidDevicePollStatus, float}> $seen */
        $seen = [];
        $cancelled = false;
        $error = $this->captureError(function () use ($client, $auth, &$seen, &$cancelled): void {
            $client->pollDeviceToken($auth, static function (AidDevicePollUpdate $update) use (&$seen, &$cancelled, $client): void {
                $seen[] = [$update->status, $update->intervalSeconds];
                if ($update->status === AidDevicePollStatus::SlowDown) {
                    $cancelled = $client->cancelDeviceAuthorization();
                }
            }, intervalSeconds: 0.01);
        });
        self::assertSame(AidErrorCode::Network, $error->code());
        self::assertTrue($cancelled);
        self::assertSame(
            [AidDevicePollStatus::Pending, AidDevicePollStatus::SlowDown],
            array_column($seen, 0),
        );
        self::assertEqualsWithDelta(5.01, $seen[1][1], 0.001);
        self::assertNull($client->getSession());
    }

    public function testDeniedAndExpiredAreTypedTokenErrors(): void
    {
        $this->advertiseDevice();
        foreach (['access_denied', 'expired_token'] as $code) {
            $this->provider->overrides['/token'] = static fn (): HttpResponse => FakeProvider::json([
                'error' => $code,
            ], 400);
            $client = $this->client();
            $auth = $client->requestDeviceAuthorization();
            $error = $this->captureError(fn (): mixed => $client->pollDeviceToken($auth, intervalSeconds: 0.01));
            self::assertInstanceOf(AidTokenError::class, $error);
            self::assertSame($code, $error->oauthError);
            self::assertSame(AidErrorCode::Token, $error->code());
            self::assertFalse($error->isRetryable());
            self::assertNull($client->getSession());
        }
    }

    public function testImportSessionVerifiesAudienceAndSubject(): void
    {
        $client = $this->client();
        $session = $client->importSession($this->importTokens());
        self::assertSame('user-1', $session->user->sub);
        self::assertSame($this->provider->nowMs + 3_600_000, $session->tokens->expiresAt);

        $error = $this->captureError(
            fn (): mixed => $client->importSession($this->importTokens(), new AidUser('someone-else')),
        );
        self::assertSame(AidErrorCode::Token, $error->code());

        $fresh = $this->client();
        $error = $this->captureError(
            fn (): mixed => $fresh->importSession($this->importTokens(aud: 'other-client')),
        );
        self::assertSame(AidErrorCode::Token, $error->code());
        self::assertNull($fresh->getSession());
    }

    public function testParIsUsedWhenAdvertised(): void
    {
        $this->provider->discovery['pushed_authorization_request_endpoint'] = FakeProvider::ISSUER . '/par';
        $this->provider->overrides['/par'] = static fn (): HttpResponse => FakeProvider::json([
            'request_uri' => 'urn:example:par-1',
            'expires_in' => 60,
        ]);
        $client = $this->client();
        $request = $client->createAuthorizationRequest();
        self::assertStringContainsString('request_uri=', $request->authorizationUrl);
        self::assertStringNotContainsString('code_challenge=', $request->authorizationUrl);
        $parRequests = $this->provider->requestsTo('/par');
        self::assertCount(1, $parRequests);
        self::assertNotSame('', $parRequests[0]['form']['code_challenge'] ?? '');
        self::assertSame('code', $parRequests[0]['form']['response_type'] ?? null);
    }

    public function testDpopProofsOnDevicePollServerFlowsBoundScheme(): void
    {
        $this->advertiseDevice();
        $this->provider->overrides['/token'] = fn (): HttpResponse => FakeProvider::json($this->approvedBody());
        $client = $this->client(dpop: true);
        $auth = $client->requestDeviceAuthorization();
        $client->pollDeviceToken($auth, intervalSeconds: 0.01);
        $tokenRequests = $this->provider->requestsTo('/token');
        self::assertNotEmpty($tokenRequests);
        $lastKey = array_key_last($tokenRequests);
        self::assertNotNull($lastKey);
        $lastToken = $tokenRequests[$lastKey];
        $proof = $lastToken['headers']['DPoP'] ?? null;
        self::assertNotNull($proof);
        /** @var array<string, mixed> $header */
        $header = json_decode(Base64Url::decode(explode('.', (string) $proof)[0]), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('dpop+jwt', $header['typ']);
        self::assertSame('ES256', $header['alg']);
        self::assertArrayNotHasKey('kid', $header);
        $jwk = is_array($header['jwk'] ?? null) ? $header['jwk'] : [];
        self::assertSame('P-256', $jwk['crv'] ?? null);

        // Bound token uses the DPoP scheme on authorized requests.
        $boundClient = $this->client();
        $boundClient->importSession($this->importTokens(tokenType: 'DPoP'));
        $boundClient->authorizedRequest('GET', FakeProvider::ISSUER . '/userinfo', [FakeProvider::ISSUER]);
        $userInfoRequests = $this->provider->requestsTo('/userinfo');
        self::assertSame(
            'DPoP external-access',
            $userInfoRequests[array_key_last($userInfoRequests)]['headers']['Authorization'] ?? null,
        );

        // Server client sends proofs too when enabled.
        $server = new AidServerClient(
            new AidServerConfig(
                FakeProvider::ISSUER,
                FakeProvider::CLIENT_ID,
                FakeProvider::CLIENT_SECRET,
                dpop: true,
            ),
            $this->provider,
        );
        $server->refresh('some-refresh');
        $tokenRequests = $this->provider->requestsTo('/token');
        self::assertNotNull($tokenRequests[array_key_last($tokenRequests)]['headers']['DPoP'] ?? null);
        $server->userInfo('bound-access', 'DPoP');
        $userInfoRequests = $this->provider->requestsTo('/userinfo');
        self::assertSame(
            'DPoP bound-access',
            $userInfoRequests[array_key_last($userInfoRequests)]['headers']['Authorization'] ?? null,
        );
    }

    public function testSessionExpiryObservability(): void
    {
        $client = $this->client(expiryWarningSeconds: 60, leewaySeconds: 5);
        $client->importSession(new AidTokens(
            'external-access',
            idToken: $this->provider->idToken(),
            refreshToken: 'external-refresh',
            expiresAt: $this->provider->nowMs + 30_000,
            obtainedAt: $this->provider->nowMs,
        ));
        $info = $client->introspectSession();
        self::assertNotNull($info->secondsRemaining);
        self::assertGreaterThanOrEqual(29, $info->secondsRemaining);
        self::assertLessThanOrEqual(30, $info->secondsRemaining);
        self::assertTrue($info->canRefresh);
        self::assertTrue($info->expiringSoon);
        self::assertTrue($info->authenticated);
    }

    public function testProactiveRefreshFiresWithObserver(): void
    {
        $seeded = Testing::createMockSession(
            sub: 'user-1',
            accessToken: 'access-0',
            refreshToken: 'refresh-0',
            expiresInSeconds: 119,
            nowMs: $this->provider->nowMs,
        );
        $client = $this->client(Testing::createMockStorage($seeded));
        $remove = $client->onAuthStateChange(static function (): void {
        });
        self::assertCount(1, $this->provider->requestsTo('/token'));
        $remove();
        $client->destroy();
    }

    public function testSignOutRevocationReportedAndSkippable(): void
    {
        $client = $this->client();
        $client->importSession($this->importTokens());
        $client->signOut();
        self::assertTrue($client->lastSignOutRevoked());
        self::assertCount(1, $this->provider->requestsTo('/revoke'));
        self::assertNull($client->getSession());

        $client->importSession($this->importTokens());
        $client->signOut(revoke: false);
        self::assertFalse($client->lastSignOutRevoked());
        self::assertCount(1, $this->provider->requestsTo('/revoke'));
    }
}
