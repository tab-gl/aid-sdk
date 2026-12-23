<?php

declare(strict_types=1);

namespace AceId\Http;

/** The response body is larger than the limit for its endpoint. */
final class ResponseSizeException extends \RuntimeException
{
    public function __construct(public readonly int $maxBytes)
    {
        parent::__construct("Response body exceeds the {$maxBytes}-byte limit");
    }
}
