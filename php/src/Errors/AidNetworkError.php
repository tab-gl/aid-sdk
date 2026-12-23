<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The provider could not be reached. Always retryable. */
final class AidNetworkError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Network, $message, $previous, true, $details, $recovery);
    }
}
