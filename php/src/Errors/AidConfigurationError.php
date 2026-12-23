<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The client was configured or called with invalid values. */
final class AidConfigurationError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Configuration, $message, $previous, false, $details, $recovery);
    }
}
