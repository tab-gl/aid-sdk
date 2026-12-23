<?php

declare(strict_types=1);

namespace AceId\Errors;

/** The authorization callback was invalid, expired or did not match the transaction. */
final class AidCallbackError extends AidError
{
    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Callback, $message, $previous, false, $details, $recovery);
    }
}
