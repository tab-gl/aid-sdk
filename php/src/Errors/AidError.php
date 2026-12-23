<?php

declare(strict_types=1);

namespace AceId\Errors;

use AceId\Logging\Redactor;

/**
 * Base error thrown by every Ace ID SDK operation.
 *
 * Tokens, credentials and sensitive query parameters are removed from the
 * message and details, so an error can be logged as it is.
 */
class AidError extends \RuntimeException
{
    /** @var array<array-key, mixed>|null */
    private readonly ?array $details;
    private readonly string $recovery;

    /** @param array<array-key, mixed>|null $details */
    public function __construct(
        private readonly AidErrorCode $errorCode,
        string $message,
        ?\Throwable $previous = null,
        private readonly bool $retryable = false,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(Redactor::sanitizeMessage($message), 0, $previous);
        $this->details = $details === null ? null : Redactor::redactArray($details);
        $this->recovery = $recovery === null ? $errorCode->recovery() : Redactor::sanitizeMessage($recovery);
    }

    public function code(): AidErrorCode
    {
        return $this->errorCode;
    }

    public function category(): AidErrorCategory
    {
        return $this->errorCode->category();
    }

    public function recovery(): string
    {
        return $this->recovery;
    }

    public function isRetryable(): bool
    {
        return $this->retryable;
    }

    /** @return array<array-key, mixed>|null */
    public function details(): ?array
    {
        return $this->details;
    }

    /** The error's code, or "UNKNOWN" for an error from outside the SDK. */
    public static function codeOf(mixed $error): string
    {
        return $error instanceof self ? $error->code()->value : 'UNKNOWN';
    }

    /** The error's category, or "unknown" for an error from outside the SDK. */
    public static function categoryOf(mixed $error): string
    {
        return $error instanceof self ? $error->category()->value : 'unknown';
    }

    public static function recoveryOf(mixed $error): string
    {
        return $error instanceof self
            ? $error->recovery()
            : 'Retry the operation or prompt the user to sign in again.';
    }

    public static function isRetryableError(mixed $error): bool
    {
        return $error instanceof self && $error->isRetryable();
    }
}
