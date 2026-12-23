<?php

declare(strict_types=1);

namespace AceId\Http;

/**
 * Sends one HTTP request.
 *
 * An implementation must not follow redirects, must stop reading after
 * $maxBytes (throw {@see ResponseSizeException}), and must apply the timeout to
 * the whole exchange, body included. A custom transport also takes over the
 * DNS-rebinding check that {@see CurlTransport} performs.
 */
interface TransportInterface
{
    /**
     * @param array<string, string> $headers
     * @throws \Throwable when no response was received
     */
    public function send(
        string $method,
        string $url,
        #[\SensitiveParameter] array $headers,
        #[\SensitiveParameter] ?string $body,
        float $timeoutSeconds,
        int $maxBytes,
    ): HttpResponse;
}
