<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidCallbackError;
use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidDiscoveryError;
use AceId\Internal\HostPolicy;
use AceId\Internal\Url;
use AceId\Types\AidCallbackParams;

/** Validation of issuers, redirect targets, callback URLs and resolved addresses. */
final class Redirect
{
    private const SINGLE_VALUED = ['code', 'state', 'error', 'error_description', 'iss'];

    private function __construct()
    {
    }

    /**
     * Validate an issuer URL and return its canonical form.
     *
     * @throws AidDiscoveryError
     */
    public static function normalizeIssuer(string $issuer): string
    {
        if (trim($issuer) === '') {
            throw new AidDiscoveryError('Issuer must be a non-empty string');
        }
        if (self::hasControlCharacters($issuer)) {
            throw new AidDiscoveryError('Issuer URL must not contain control characters');
        }
        if (HostPolicy::isObfuscated($issuer)) {
            throw new AidDiscoveryError('Issuer URL contains an obfuscated, non-canonical, or prohibited host');
        }
        $url = Url::parse($issuer);
        if ($url === null) {
            throw new AidDiscoveryError('Issuer is not a valid URL');
        }
        if ($url->userInfo !== null) {
            throw new AidDiscoveryError('Issuer URL must not contain user information');
        }
        if (($url->query ?? '') !== '' || ($url->fragment ?? '') !== '') {
            throw new AidDiscoveryError('Issuer URL must not contain a query string or fragment');
        }
        if (HostPolicy::isProhibited($url->host)) {
            throw new AidDiscoveryError('Issuer URL must not point to a prohibited private, link-local, or metadata host');
        }
        if (!$url->isSecure()) {
            throw new AidDiscoveryError('Issuer must use HTTPS (HTTP localhost/127.0.0.1/::1 exempt for development)');
        }
        return $url->origin() . rtrim($url->path, '/');
    }

    /**
     * Resolve a post-login destination and require an allowed origin.
     *
     * @param list<string> $additionalOrigins
     * @throws AidConfigurationError
     */
    public static function normalizeReturnTo(?string $returnTo, string $redirectUri, array $additionalOrigins = []): ?string
    {
        if ($returnTo === null) {
            return null;
        }
        if (trim($returnTo) === '') {
            throw new AidConfigurationError('returnTo must be a non-empty string');
        }
        if (self::hasControlCharacters($returnTo)) {
            throw new AidConfigurationError('returnTo must not contain control characters');
        }
        $callback = Url::parse($redirectUri);
        $resolved = $callback === null ? null : Url::resolve($callback, $returnTo);
        if ($callback === null || $resolved === null) {
            throw new AidConfigurationError('returnTo must be an absolute URL or relative path');
        }
        self::assertAllowedTarget($resolved, $callback, $additionalOrigins, 'returnTo');
        return $resolved->toString();
    }

    /**
     * Validate a post-logout redirect target.
     *
     * @param list<string> $additionalOrigins
     * @throws AidConfigurationError
     */
    public static function validatePostLogoutRedirect(string $target, string $redirectUri, array $additionalOrigins = []): string
    {
        $url = Url::parse($target);
        $callback = Url::parse($redirectUri);
        if ($url === null || $callback === null) {
            throw new AidConfigurationError('signOut redirectTo must be a valid absolute URL without control characters');
        }
        self::assertAllowedTarget($url, $callback, $additionalOrigins, 'signOut redirectTo');
        return $url->toString();
    }

    /**
     * Check that a callback URL targets the registered redirect URI and carries
     * each protocol parameter at most once.
     *
     * @param list<string> $additionalOrigins
     * @throws AidCallbackError
     */
    public static function assertCallbackUrl(
        #[\SensitiveParameter] string $rawUrl,
        string $redirectUri,
        array $additionalOrigins = [],
        bool $strictPath = true,
    ): void {
        $url = Url::parse($rawUrl);
        $registered = Url::parse($redirectUri);
        if ($url === null || $registered === null) {
            throw new AidCallbackError('Callback URL is not a valid URL');
        }
        if (!$url->isSecure()) {
            throw new AidCallbackError('Callback URL must use HTTPS (HTTP localhost is allowed for development)');
        }
        if ($url->userInfo !== null) {
            throw new AidCallbackError('Callback URL must not contain credentials');
        }
        if (!in_array($url->origin(), self::allowedOrigins($registered, $additionalOrigins), true)) {
            throw new AidCallbackError('Callback URL origin does not match the registered redirect URI');
        }
        if ($strictPath && rtrim($url->path, '/') !== rtrim($registered->path, '/')) {
            throw new AidCallbackError('Callback URL path does not match the registered redirect URI');
        }
        $counts = array_count_values(array_column($url->queryPairs(), 0));
        if (isset($counts['redirect_uri'])) {
            throw new AidCallbackError('Callback URL must not contain a redirect_uri parameter');
        }
        foreach (self::SINGLE_VALUED as $name) {
            if (($counts[$name] ?? 0) > 1) {
                throw new AidCallbackError("Callback URL contains duplicate \"{$name}\" parameters");
            }
        }
    }

    /**
     * Read the protocol parameters. Call {@see assertCallbackUrl()} first.
     *
     * @throws AidCallbackError
     */
    public static function parseCallback(#[\SensitiveParameter] string $url): AidCallbackParams
    {
        $parsed = Url::parse($url);
        if ($parsed === null) {
            throw new AidCallbackError('Callback URL is not a valid URL');
        }
        $first = [];
        foreach ($parsed->queryPairs() as [$name, $value]) {
            $first[$name] ??= $value;
        }
        return new AidCallbackParams(
            $first['code'] ?? null,
            $first['state'] ?? null,
            $first['error'] ?? null,
            $first['error_description'] ?? null,
            $first['iss'] ?? null,
        );
    }

    /**
     * Reject a host whose DNS answer points inside the network.
     *
     * Every address is checked: an attacker controls the order of the records,
     * so one bad address makes the whole answer untrusted.
     *
     * @param list<string> $addresses
     * @throws AidDiscoveryError
     */
    public static function validateResolvedHostAddresses(string $hostname, array $addresses): void
    {
        $hostIsLocal = HostPolicy::isLocal($hostname);
        foreach ($addresses as $address) {
            if (HostPolicy::isProhibited($address)) {
                throw new AidDiscoveryError(
                    "Resolved IP address for \"{$hostname}\" is a prohibited private, link-local, or metadata address",
                );
            }
            if (!$hostIsLocal && HostPolicy::isLocal($address)) {
                throw new AidDiscoveryError("Non-loopback host \"{$hostname}\" resolved to a loopback address");
            }
        }
    }

    /**
     * @param list<string> $additionalOrigins
     * @throws AidConfigurationError
     */
    private static function assertAllowedTarget(Url $target, Url $callback, array $additionalOrigins, string $label): void
    {
        if ($target->userInfo !== null) {
            throw new AidConfigurationError("{$label} must not contain credentials");
        }
        if (!$target->isSecure()) {
            throw new AidConfigurationError("{$label} must use HTTPS");
        }
        if (!in_array($target->origin(), self::allowedOrigins($callback, $additionalOrigins), true)) {
            throw new AidConfigurationError("{$label} must share the registered redirect URI origin");
        }
    }

    /**
     * @param list<string> $additionalOrigins
     * @return list<string>
     */
    private static function allowedOrigins(Url $registered, array $additionalOrigins): array
    {
        $origins = [$registered->origin()];
        foreach ($additionalOrigins as $origin) {
            $url = Url::parse($origin);
            if ($url !== null) {
                $origins[] = $url->origin();
            }
        }
        return $origins;
    }

    private static function hasControlCharacters(string $value): bool
    {
        return preg_match('/[\x00-\x1f\x7f]/', $value) === 1;
    }
}
