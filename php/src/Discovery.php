<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidDiscoveryError;
use AceId\Http\Http;
use AceId\Http\HttpResponse;
use AceId\Http\ResponseSizeException;
use AceId\Http\RetryPolicy;
use AceId\Http\TransportInterface;
use AceId\Http\CurlTransport;
use AceId\Internal\HostPolicy;
use AceId\Internal\Json;
use AceId\Internal\Url;

/** Fetches and validates OpenID Connect discovery documents. */
final class Discovery
{
    public const DEFAULT_CACHE_TTL_SECONDS = 300;

    private function __construct()
    {
    }

    /**
     * @return array<string, mixed>
     * @throws AidDiscoveryError
     */
    public static function fetchDiscovery(
        string $issuer,
        float $timeoutSeconds = 10.0,
        ?RetryPolicy $retry = null,
        ?TransportInterface $transport = null,
    ): array {
        return self::fetch($issuer, $timeoutSeconds, $retry, $transport ?? new CurlTransport())[0];
    }

    /**
     * @return array{array<string, mixed>, HttpResponse}
     * @throws AidDiscoveryError
     * @internal
     */
    public static function fetch(
        string $issuer,
        float $timeoutSeconds,
        ?RetryPolicy $retry,
        TransportInterface $transport,
    ): array {
        $normalized = Redirect::normalizeIssuer($issuer);
        $url = "{$normalized}/.well-known/openid-configuration";
        try {
            $response = Http::request(
                $transport,
                'GET',
                $url,
                ['Accept' => 'application/json'],
                timeoutSeconds: $timeoutSeconds,
                retry: $retry ?? new RetryPolicy(),
            );
        } catch (ResponseSizeException $error) {
            throw new AidDiscoveryError("OIDC discovery document exceeds the {$error->maxBytes}-byte limit", $error);
        } catch (\Throwable $error) {
            throw new AidDiscoveryError("Failed to fetch OIDC discovery document from {$url}", $error, true);
        }
        if (!$response->isSuccess()) {
            throw new AidDiscoveryError(
                "OIDC discovery request failed: HTTP {$response->status}",
                retryable: Http::isRetryableStatus($response->status),
            );
        }
        try {
            $document = Json::decodeObject($response->body);
        } catch (\JsonException $error) {
            throw new AidDiscoveryError('OIDC discovery document is not a valid JSON object', $error);
        }
        self::validateDocument($document, $normalized);
        return [$document, $response];
    }

    /**
     * @param array<string, mixed> $document
     * @throws AidDiscoveryError
     */
    private static function validateDocument(array $document, string $issuer): void
    {
        $received = $document['issuer'] ?? null;
        if (!is_string($received) || $received === '') {
            throw new AidDiscoveryError('OIDC discovery document is missing "issuer"');
        }
        if (Redirect::normalizeIssuer($received) !== $issuer) {
            throw new AidDiscoveryError("OIDC issuer mismatch: expected {$issuer}, received {$received}");
        }
        $issuerHost = Url::parse($issuer)->host ?? '';
        foreach (['authorization_endpoint', 'token_endpoint'] as $name) {
            self::validateEndpoint($document[$name] ?? null, $name, $issuerHost);
        }
        foreach (['userinfo_endpoint', 'jwks_uri', 'revocation_endpoint', 'end_session_endpoint'] as $name) {
            if (isset($document[$name])) {
                self::validateEndpoint($document[$name], $name, $issuerHost);
            }
        }
    }

    /** @throws AidDiscoveryError */
    private static function validateEndpoint(mixed $endpoint, string $name, string $issuerHost): void
    {
        if (!is_string($endpoint) || $endpoint === '') {
            throw new AidDiscoveryError("OIDC discovery document is missing \"{$name}\"");
        }
        $label = "OIDC discovery \"{$name}\"";
        if (HostPolicy::isObfuscated($endpoint)) {
            throw new AidDiscoveryError("{$label} contains an obfuscated, non-canonical, or prohibited host");
        }
        $url = Url::parse($endpoint);
        if ($url === null) {
            throw new AidDiscoveryError("{$label} is not a valid URL");
        }
        if (HostPolicy::isProhibited($url->host)) {
            throw new AidDiscoveryError("{$label} must not point to a prohibited private, link-local, or metadata host");
        }
        if (HostPolicy::isLocal($url->host) && !HostPolicy::isLocal($issuerHost)) {
            throw new AidDiscoveryError("{$label} must not target a loopback host for a non-loopback issuer");
        }
        if (!$url->isSecure()) {
            throw new AidDiscoveryError("{$label} must use HTTPS");
        }
        if ($url->userInfo !== null) {
            throw new AidDiscoveryError("{$label} must not contain user information");
        }
        if ($url->fragment !== null) {
            throw new AidDiscoveryError("{$label} must not contain a fragment");
        }
    }
}
