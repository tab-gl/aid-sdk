<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The session is in a state that does not allow the operation. */
final class AidSessionError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Session, $message, $previous, false, $details, $recovery);
    }
}
