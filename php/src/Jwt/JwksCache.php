<?php

declare(strict_types=1);

namespace AceId\Jwt;

use AceId\Errors\AidTokenError;
use AceId\Http\CurlTransport;
use AceId\Http\Http;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;
use AceId\Internal\HostPolicy;
use AceId\Internal\Json;
use AceId\Internal\Url;

/**
 * Bounded JWKS cache with a rotation cooldown.
 *
 * The cooldown limits how often a token with an unknown key can force a fetch,
 * so forged tokens cannot turn the client into a load generator.
 */
final class JwksCache
{
    public const DEFAULT_COOLDOWN_SECONDS = 5.0;
    public const MAX_ENTRIES = 16;

    /** @var array<string, array{list<array<string, mixed>>, float}> keys and fetch time in seconds */
    private array $entries = [];
    private readonly TransportInterface $transport;
    /** @var \Closure(): float */
    private readonly \Closure $now;

    /** @param (\Closure(): float)|null $now seconds from any fixed point; monotonic time by default */
    public function __construct(
        private readonly float $cooldownSeconds = self::DEFAULT_COOLDOWN_SECONDS,
        private readonly float $timeoutSeconds = 10.0,
        ?TransportInterface $transport = null,
        ?\Closure $now = null,
    ) {
        $this->transport = $transport ?? new CurlTransport();
        $this->now = $now ?? static fn (): float => hrtime(true) / 1e9;
    }

    /**
     * @return list<array<string, mixed>>
     * @throws AidTokenError
     */
    public function getKeys(string $jwksUri, bool $forceRefresh = false): array
    {
        self::assertSafeUri($jwksUri);
        $cached = $this->entries[$jwksUri] ?? null;
        if ($cached !== null && (!$forceRefresh || ($this->now)() - $cached[1] < $this->cooldownSeconds)) {
            return $cached[0];
        }
        $keys = $this->fetch($jwksUri);
        unset($this->entries[$jwksUri]);
        if (count($this->entries) >= self::MAX_ENTRIES) {
            array_shift($this->entries);
        }
        $this->entries[$jwksUri] = [$keys, ($this->now)()];
        return $keys;
    }

    public function clear(?string $jwksUri = null): void
    {
        if ($jwksUri === null) {
            $this->entries = [];
            return;
        }
        unset($this->entries[$jwksUri]);
    }

    public function size(): int
    {
        return count($this->entries);
    }

    /**
     * @return list<array<string, mixed>>
     * @throws AidTokenError
     */
    private function fetch(string $jwksUri): array
    {
        try {
            $response = Http::request(
                $this->transport,
                'GET',
                $jwksUri,
                ['Accept' => 'application/json'],
                timeoutSeconds: $this->timeoutSeconds,
                retry: new RetryPolicy(maxRetries: 1),
            );
        } catch (\Throwable $error) {
            throw new AidTokenError("Failed to fetch JWKS from {$jwksUri}", $error, retryable: true);
        }
        if (!$response->isSuccess()) {
            throw new AidTokenError(
                "JWKS request failed: HTTP {$response->status}",
                retryable: Http::isRetryableStatus($response->status),
            );
        }
        try {
            $keys = Json::decodeObject($response->body)['keys'] ?? null;
        } catch (\JsonException $error) {
            throw new AidTokenError('JWKS response is not a valid JSON object', $error);
        }
        if (!is_array($keys) || !array_is_list($keys)) {
            throw new AidTokenError('JWKS response is missing a "keys" array');
        }
        /** @var list<array<string, mixed>> */
        return array_values(array_filter($keys, is_array(...)));
    }

    /** @throws AidTokenError */
    private static function assertSafeUri(string $jwksUri): void
    {
        if (HostPolicy::isObfuscated($jwksUri)) {
            throw new AidTokenError('JWKS URI contains an obfuscated, non-canonical, or prohibited host');
        }
        $url = Url::parse($jwksUri);
        if ($url === null || !$url->isSecure()) {
            throw new AidTokenError('JWKS URI is not a valid HTTPS URL');
        }
        if (HostPolicy::isProhibited($url->host)) {
            throw new AidTokenError('JWKS URI must not point to a prohibited private, link-local, or metadata host');
        }
        if ($url->userInfo !== null || $url->fragment !== null) {
            throw new AidTokenError('JWKS URI must not contain user information or a fragment');
        }
    }
}
