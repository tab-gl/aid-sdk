<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidDiscoveryError;
use AceId\Http\CurlTransport;
use AceId\Http\HttpResponse;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;

/**
 * Bounded discovery cache, keyed by issuer.
 *
 * It lives in process memory: under PHP-FPM that is one request, in a worker or
 * CLI it is the life of the process.
 */
final class DiscoveryCache
{
    /** @var array<string, array{array<string, mixed>, float}> document and expiry in seconds */
    private array $entries = [];
    private readonly TransportInterface $transport;
    /** @var \Closure(): float */
    private readonly \Closure $now;

    /** @param (\Closure(): float)|null $now seconds from any fixed point; monotonic time by default */
    public function __construct(
        private readonly float $ttlSeconds = Discovery::DEFAULT_CACHE_TTL_SECONDS,
        private readonly int $maxEntries = 64,
        private readonly float $timeoutSeconds = 10.0,
        private readonly ?RetryPolicy $retry = null,
        ?TransportInterface $transport = null,
        ?\Closure $now = null,
    ) {
        if ($ttlSeconds < 0) {
            throw new AidDiscoveryError('Discovery cache TTL must be non-negative');
        }
        if ($maxEntries < 1) {
            throw new AidDiscoveryError('maxEntries must be at least 1');
        }
        $this->transport = $transport ?? new CurlTransport();
        $this->now = $now ?? static fn (): float => hrtime(true) / 1e9;
    }

    /**
     * @return array<string, mixed>
     * @throws AidDiscoveryError
     */
    public function get(string $issuer, bool $forceRefresh = false): array
    {
        $key = Redirect::normalizeIssuer($issuer);
        $cached = $this->entries[$key] ?? null;
        if (!$forceRefresh && $cached !== null && $cached[1] > ($this->now)()) {
            return $cached[0];
        }
        [$document, $response] = Discovery::fetch($key, $this->timeoutSeconds, $this->retry, $this->transport);
        $ttl = $this->effectiveTtl($response);
        unset($this->entries[$key]);
        if ($ttl > 0) {
            if (count($this->entries) >= $this->maxEntries) {
                array_shift($this->entries);
            }
            $this->entries[$key] = [$document, ($this->now)() + $ttl];
        }
        return $document;
    }

    public function clear(?string $issuer = null): void
    {
        if ($issuer === null) {
            $this->entries = [];
            return;
        }
        unset($this->entries[Redirect::normalizeIssuer($issuer)]);
    }

    public function size(): int
    {
        return count($this->entries);
    }

    /** The configured TTL, shortened but never extended by Cache-Control. */
    private function effectiveTtl(HttpResponse $response): float
    {
        $header = strtolower($response->header('Cache-Control') ?? '');
        if (preg_match('/\bno-(?:store|cache)\b/', $header) === 1) {
            return 0;
        }
        return preg_match('/\bmax-age=(\d+)\b/', $header, $m) === 1
            ? min($this->ttlSeconds, (float) $m[1])
            : $this->ttlSeconds;
    }
}
