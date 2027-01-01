<?php

declare(strict_types=1);

namespace AceId\Types;

use AceId\Discovery;
use AceId\Logging\AidLogEntry;
use AceId\Session;
use AceId\Storage\AidStorageInterface;

/** Configuration of a public (PKCE) client. */
final class AidConfig
{
    /**
     * @param AidStorageInterface|null $storage in-memory storage by default, which ends with the process
     * @param (\Closure(AidLogEntry): void)|null $logger
     * @param list<string> $additionalRedirectOrigins
     * @param list<string>|null $allowedSigningAlgorithms every supported asymmetric algorithm by default
     */
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly string $redirectUri,
        public readonly string $scope = 'openid profile email',
        public readonly ?AidStorageInterface $storage = null,
        public readonly int $transactionTtlMs = 600_000,
        public readonly float $requestTimeoutSeconds = 10.0,
        public readonly float $discoveryCacheTtlSeconds = Discovery::DEFAULT_CACHE_TTL_SECONDS,
        public readonly int $leewaySeconds = 60,
        public readonly ?int $expiryWarningSeconds = null,
        public readonly int $clockSkewSeconds = 60,
        public readonly int $maxRetries = 2,
        public readonly bool $debug = false,
        public readonly ?\Closure $logger = null,
        public readonly array $additionalRedirectOrigins = [],
        public readonly ?array $allowedSigningAlgorithms = null,
        public readonly string $storageKeyPrefix = 'aid',
        public readonly int $unknownExpiryRefreshIntervalMs = Session::DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS,
        public readonly int $refreshAheadSeconds = 120,
        public readonly bool $dpop = false,
    ) {
    }
}
