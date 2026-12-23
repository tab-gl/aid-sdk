<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The storage adapter failed to read or write. */
final class AidStorageError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Storage, $message, $previous, false, $details, $recovery);
    }
}
