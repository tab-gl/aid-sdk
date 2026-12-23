<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The discovery document could not be fetched or was rejected. */
final class AidDiscoveryError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        bool $retryable = false,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Discovery, $message, $previous, $retryable, $details, $recovery);
    }
}
