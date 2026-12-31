<?php

declare(strict_types=1);

namespace AceId\Types;

/** First-class waiting state emitted while a device poll is in flight. */
final class AidDevicePollUpdate
{
    /** @param float $intervalSeconds the wait before the next attempt, in seconds */
    public function __construct(
        public readonly AidDevicePollStatus $status,
        public readonly float $intervalSeconds,
        public readonly int $expiresAt,
    ) {
    }
}
