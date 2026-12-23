<?php

declare(strict_types=1);

namespace AceId;

use AceId\Internal\Json;
use AceId\Storage\MemoryStorage;
use AceId\Types\AidSession;
use AceId\Types\AidTokens;
use AceId\Types\AidUser;

/** Fixtures for applications that test code built on this SDK. */
final class Testing
{
    private function __construct()
    {
    }

    /**
     * @param int|float|null $expiresInSeconds negative for an expired session, null for an unknown expiry
     * @param int|float|null $nowMs epoch milliseconds
     */
    public static function createMockSession(
        string $sub = 'mock-user',
        ?string $email = 'mock@example.test',
        ?string $name = 'Mock User',
        string $accessToken = 'mock-access-token',
        ?string $refreshToken = 'mock-refresh-token',
        ?string $idToken = 'mock.id.token',
        int|float|null $expiresInSeconds = 3600,
        string $scope = 'openid profile email',
        string $nonce = 'mock-nonce',
        ?int $authTime = null,
        int|float|null $nowMs = null,
    ): AidSession {
        $nowMs ??= microtime(true) * 1000;
        $expiresAt = $expiresInSeconds === null ? null : $nowMs + $expiresInSeconds * 1000;
        $expired = $expiresInSeconds !== null && $expiresInSeconds < 0;
        return new AidSession(
            new AidUser($sub, name: $name, email: $email),
            new AidTokens(
                $accessToken,
                idToken: $idToken,
                refreshToken: $refreshToken,
                expiresIn: $expired ? 3600 : $expiresInSeconds,
                expiresAt: $expiresAt,
                obtainedAt: $expired ? $expiresAt - 3_600_000 : $nowMs,
                scope: $scope,
            ),
            $nonce,
            $authTime,
        );
    }

    /** @param array<string, string> $entries */
    public static function createMockStorage(
        ?AidSession $session = null,
        string $prefix = 'aid',
        array $entries = [],
    ): MemoryStorage {
        $storage = new MemoryStorage();
        foreach ($entries as $key => $value) {
            $storage->set($key, $value);
        }
        if ($session !== null) {
            $storage->set("{$prefix}:session", Json::encodeObject($session->toArray()));
        }
        return $storage;
    }
}
