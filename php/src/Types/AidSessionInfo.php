<?php

declare(strict_types=1);

namespace AceId\Types;

/** Session metadata without credentials, safe to log or to send to a browser. */
final class AidSessionInfo
{
    /**
     * @param list<string> $scopes
     * @param int|float|null $expiresAt epoch milliseconds
     * @param int|float|null $obtainedAt epoch milliseconds
     * @param int|null $authTime epoch seconds
     * @param int|null $secondsRemaining whole seconds until expiry, null when unknown
     */
    public function __construct(
        public readonly AidSessionStatus $status,
        public readonly AidSessionHealth $health,
        public readonly bool $authenticated,
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly ?string $subject = null,
        public readonly array $scopes = [],
        public readonly int|float|null $expiresAt = null,
        public readonly int|float|null $obtainedAt = null,
        public readonly int|float|null $remainingMs = null,
        public readonly bool $expiryUnknown = false,
        public readonly bool $hasRefreshToken = false,
        public readonly bool $hasIdToken = false,
        public readonly ?int $authTime = null,
        public readonly ?int $secondsRemaining = null,
        public readonly bool $canRefresh = false,
        public readonly bool $expiringSoon = false,
    ) {
    }
}
