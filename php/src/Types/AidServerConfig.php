<?php

declare(strict_types=1);

namespace AceId\Types;

use AceId\Logging\AidLogEntry;

/** Configuration of a confidential server client. */
final class AidServerConfig
{
    /**
     * @param (\Closure(AidLogEntry): void)|null $logger
     * @param list<string>|null $allowedSigningAlgorithms every supported asymmetric algorithm by default
     */
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientId,
        #[\SensitiveParameter] public readonly string $clientSecret,
        public readonly string $scope = 'openid profile email',
        public readonly float $requestTimeoutSeconds = 10.0,
        public readonly int $maxRetries = 2,
        public readonly bool $debug = false,
        public readonly ?\Closure $logger = null,
        public readonly ?array $allowedSigningAlgorithms = null,
        public readonly bool $dpop = false,
    ) {
    }
}
