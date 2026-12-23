<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The user must sign in again. */
final class AidAuthenticationError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        bool $retryable = false,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Authentication, $message, $previous, $retryable, $details, $recovery);
    }
}
