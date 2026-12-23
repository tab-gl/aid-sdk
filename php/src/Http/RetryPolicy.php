<?php

declare(strict_types=1);

namespace AceId\Http;

/** Retry limits for idempotent requests. Token requests are never retried. */
final class RetryPolicy
{
    public function __construct(
        public readonly int $maxRetries = 2,
        public readonly int $baseDelayMs = 200,
        public readonly int $maxDelayMs = 2000,
        public readonly bool $jitter = true,
    ) {
    }

    public static function none(): self
    {
        return new self(maxRetries: 0);
    }

    /** Delay before the retry that follows attempt number $attempt (0-based). */
    public function backoffMs(int $attempt): int
    {
        $delay = min($this->baseDelayMs * (2 ** $attempt), $this->maxDelayMs);
        return $this->jitter ? (int) ($delay * random_int(50, 100) / 100) : (int) $delay;
    }
}
