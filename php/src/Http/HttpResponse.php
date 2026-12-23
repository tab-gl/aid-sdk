<?php

declare(strict_types=1);

namespace AceId\Http;

use AceId\Internal\Json;

/** A buffered HTTP response. */
final class HttpResponse
{
    /** @var array<string, string> */
    private readonly array $lowerCaseHeaders;

    /** @param array<string, string> $headers */
    public function __construct(
        public readonly int $status,
        public readonly array $headers = [],
        public readonly string $body = '',
    ) {
        $this->lowerCaseHeaders = array_change_key_case($headers);
    }

    /** Read a header without regard to case. */
    public function header(string $name): ?string
    {
        return $this->lowerCaseHeaders[strtolower($name)] ?? null;
    }

    public function isSuccess(): bool
    {
        return $this->status >= 200 && $this->status < 300;
    }

    /**
     * Decode the body as a JSON object. An empty body is an empty object.
     *
     * @return array<string, mixed>
     * @throws \JsonException
     */
    public function jsonObject(): array
    {
        return trim($this->body) === '' ? [] : Json::decodeObject($this->body);
    }
}
