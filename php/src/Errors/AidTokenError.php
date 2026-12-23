<?php

declare(strict_types=1);

namespace AceId\Errors;

/** A token request or ID token verification failed. */
final class AidTokenError extends AidError
{
    /**
     * @param string|null $oauthError the OAuth `error` code from the token endpoint, such as "invalid_grant"
     * @param array<array-key, mixed>|null $details
     */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        public readonly ?string $oauthError = null,
        bool $retryable = false,
        ?array $details = null,
        ?string $recovery = null,
    ) {
        parent::__construct(AidErrorCode::Token, $message, $previous, $retryable, $details, $recovery);
    }
}
