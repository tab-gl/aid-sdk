<?php

declare(strict_types=1);

namespace AceId\Logging;

/** One redacted log record. */
final class AidLogEntry
{
    /**
     * @param 'debug'|'info'|'warn'|'error' $level
     * @param int $timestamp epoch milliseconds
     * @param array<array-key, mixed>|null $context
     */
    public function __construct(
        public readonly string $level,
        public readonly string $event,
        public readonly string $message,
        public readonly int $timestamp,
        public readonly ?array $context = null,
    ) {
    }
}
