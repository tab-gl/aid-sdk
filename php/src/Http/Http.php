<?php

declare(strict_types=1);

namespace AceId\Http;

/** Bounded HTTP requests with safe retries. */
final class Http
{
    public const DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024;
    public const MAX_TOKEN_RESPONSE_BYTES = 1024 * 1024;

    private function __construct()
    {
    }

    public static function isRetryableStatus(int $status): bool
    {
        return in_array($status, [408, 425, 429], true)
            || ($status >= 500 && $status <= 599 && $status !== 501 && $status !== 505);
    }

    /**
     * Parse a Retry-After header: delta-seconds or an HTTP date.
     *
     * @param int|float|null $nowMs epoch milliseconds; the current time by default
     * @return int|null milliseconds to wait, or null when the header is absent or malformed
     */
    public static function parseRetryAfterMs(?string $raw, int|float|null $nowMs = null): ?int
    {
        $value = trim($raw ?? '');
        if (preg_match('/^\d+(?:\.\d+)?$/D', $value) === 1) {
            $ms = (float) $value * 1000;
            return $ms < PHP_INT_MAX ? (int) round($ms) : null;
        }
        // IMF-fixdate only. strtotime() would also accept input such as "tomorrow".
        $date = \DateTimeImmutable::createFromFormat('!D, d M Y H:i:s \G\M\T', $value, new \DateTimeZone('UTC'));
        if ($date === false || $date->format('D, d M Y H:i:s \G\M\T') !== $value) {
            return null;
        }
        return max(0, (int) round($date->getTimestamp() * 1000 - ($nowMs ?? microtime(true) * 1000)));
    }

    /**
     * Send a request, retrying transient failures as the policy allows.
     *
     * @param array<string, string> $headers
     * @throws \Throwable the last transport failure
     * @internal
     */
    public static function request(
        TransportInterface $transport,
        string $method,
        string $url,
        #[\SensitiveParameter] array $headers = [],
        #[\SensitiveParameter] ?string $body = null,
        float $timeoutSeconds = 10.0,
        int $maxBytes = self::DEFAULT_MAX_RESPONSE_BYTES,
        ?RetryPolicy $retry = null,
    ): HttpResponse {
        $policy = $retry ?? RetryPolicy::none();
        $headers += ['Cache-Control' => 'no-store'];
        for ($attempt = 0; ; $attempt++) {
            $isLast = $attempt >= $policy->maxRetries;
            try {
                $response = $transport->send($method, $url, $headers, $body, $timeoutSeconds, $maxBytes);
                if ($response->status >= 300 && $response->status <= 399) {
                    throw new RedirectNotAllowedException($response->status);
                }
                if ($isLast || !self::isRetryableStatus($response->status)) {
                    return $response;
                }
                $hinted = self::parseRetryAfterMs($response->header('Retry-After'));
                $delay = $hinted === null ? $policy->backoffMs($attempt) : min($hinted, $policy->maxDelayMs);
            } catch (ResponseSizeException | RedirectNotAllowedException $error) {
                throw $error;
            } catch (\Throwable $error) {
                if ($isLast) {
                    throw $error;
                }
                $delay = $policy->backoffMs($attempt);
            }
            if ($delay > 0) {
                usleep($delay * 1000);
            }
        }
    }
}
