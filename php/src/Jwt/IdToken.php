<?php

declare(strict_types=1);

namespace AceId\Jwt;

use AceId\Errors\AidError;
use AceId\Errors\AidTokenError;
use AceId\Internal\Base64Url;
use AceId\Internal\Json;
use AceId\Redirect;

/** Verifies OpenID Connect ID tokens. */
final class IdToken
{
    public const DEFAULT_ALLOWED_SIGNING_ALGORITHMS = [
        'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA',
    ];

    /** Headers that let a token choose its own key, and extensions this SDK does not implement. */
    private const FORBIDDEN_HEADERS = ['jwk', 'jku', 'x5u', 'x5c', 'crit'];

    private function __construct()
    {
    }

    /**
     * Intersect the algorithms a provider advertises with the allowlist.
     *
     * Symmetric algorithms and "none" are never accepted, even when the caller
     * lists them.
     *
     * @param list<string>|null $allowed
     * @return non-empty-list<string>
     * @throws AidTokenError
     */
    public static function resolveSigningAlgorithms(mixed $advertised, ?array $allowed = null): array
    {
        $allowlist = array_values(array_filter(
            $allowed ?? self::DEFAULT_ALLOWED_SIGNING_ALGORITHMS,
            static fn (mixed $alg): bool => in_array($alg, self::DEFAULT_ALLOWED_SIGNING_ALGORITHMS, true),
        ));
        if ($allowlist === []) {
            throw new AidTokenError(
                'No acceptable ID token signing algorithm is configured; only asymmetric algorithms are supported',
            );
        }
        if (!is_array($advertised) || $advertised === []) {
            return $allowlist;
        }
        $accepted = [];
        foreach ($advertised as $algorithm) {
            if (is_string($algorithm) && in_array($algorithm, $allowlist, true)) {
                $accepted[] = $algorithm;
            }
        }
        if ($accepted === []) {
            throw new AidTokenError(
                'The identity provider does not advertise an ID token signing algorithm this SDK accepts',
            );
        }
        return $accepted;
    }

    /**
     * Verify the signature of an ID token and validate its claims.
     *
     * @param list<string>|null $algorithms
     * @param int|float|null $now epoch seconds; the current time by default
     * @return array<string, mixed> the verified claims
     * @throws AidTokenError
     */
    public static function verifyIdToken(
        #[\SensitiveParameter] string $idToken,
        string $jwksUri,
        string $issuer,
        string $audience,
        JwksCache $jwksCache,
        ?string $nonce = null,
        bool $nonceRequired = true,
        int $clockToleranceSeconds = 60,
        ?int $maxAgeSeconds = null,
        ?array $algorithms = null,
        int|float|null $now = null,
    ): array {
        $parts = explode('.', $idToken);
        if (count($parts) !== 3) {
            throw new AidTokenError('ID token is not a valid compact JWS');
        }
        try {
            $header = Json::decodeObject(Base64Url::decode($parts[0]));
            $payload = Json::decodeObject(Base64Url::decode($parts[1]));
            $signature = Base64Url::decode($parts[2]);
        } catch (\JsonException | \InvalidArgumentException $error) {
            throw new AidTokenError('ID token header or payload could not be decoded', $error);
        }
        foreach (self::FORBIDDEN_HEADERS as $name) {
            if (array_key_exists($name, $header)) {
                throw new AidTokenError("ID token header contains unsupported \"{$name}\" parameter");
            }
        }
        $algorithm = $header['alg'] ?? null;
        if (!is_string($algorithm) || !in_array($algorithm, self::resolveSigningAlgorithms(null, $algorithms), true)) {
            throw new AidTokenError('ID token signing algorithm is not allowed');
        }
        $kid = is_string($header['kid'] ?? null) ? $header['kid'] : null;
        $signingInput = "{$parts[0]}.{$parts[1]}";

        // An unknown key usually means the provider rotated its keys, so refetch once.
        $verified = self::matchesAnyKey($jwksCache->getKeys($jwksUri), $kid, $algorithm, $signingInput, $signature)
            || self::matchesAnyKey($jwksCache->getKeys($jwksUri, true), $kid, $algorithm, $signingInput, $signature);
        if (!$verified) {
            throw new AidTokenError('ID token signature verification failed');
        }
        self::validateVerifiedIdTokenClaims(
            $payload,
            $issuer,
            $audience,
            $nonce,
            $nonceRequired,
            $clockToleranceSeconds,
            $maxAgeSeconds,
            $now,
        );
        return $payload;
    }

    /**
     * Validate the claims of a token whose signature was already verified.
     *
     * @param array<string, mixed> $payload
     * @param int|float|null $now epoch seconds; the current time by default
     * @throws AidError
     */
    public static function validateVerifiedIdTokenClaims(
        array $payload,
        string $issuer,
        string $audience,
        ?string $nonce = null,
        bool $nonceRequired = true,
        int $clockToleranceSeconds = 60,
        ?int $maxAgeSeconds = null,
        int|float|null $now = null,
    ): void {
        $now ??= microtime(true);

        $tokenIssuer = $payload['iss'] ?? null;
        if (!is_string($tokenIssuer) || Redirect::normalizeIssuer($tokenIssuer) !== Redirect::normalizeIssuer($issuer)) {
            throw new AidTokenError('ID token issuer does not match the configured issuer');
        }

        $aud = $payload['aud'] ?? null;
        $audiences = is_string($aud) ? [$aud] : $aud;
        if (!is_array($audiences) || !array_is_list($audiences) || array_filter($audiences, is_string(...)) !== $audiences) {
            throw new AidTokenError('ID token is missing a valid "aud" claim');
        }
        if (!in_array($audience, $audiences, true)) {
            throw new AidTokenError('ID token audience does not include this client');
        }
        $azp = $payload['azp'] ?? null;
        if ($azp !== null && $azp !== $audience) {
            throw new AidTokenError('ID token authorized party does not match this client');
        }
        if (count($audiences) > 1 && $azp === null) {
            throw new AidTokenError('ID token with multiple audiences must identify this client as authorized party');
        }
        if (!is_string($payload['sub'] ?? null) || $payload['sub'] === '') {
            throw new AidTokenError('ID token is missing "sub" claim');
        }

        $exp = self::numericDate($payload, 'exp') ?? throw new AidTokenError('ID token is missing "exp" claim');
        if ($now >= $exp + $clockToleranceSeconds) {
            throw new AidTokenError('ID token has expired');
        }
        $nbf = self::numericDate($payload, 'nbf');
        if ($nbf === null && isset($payload['nbf'])) {
            throw new AidTokenError('ID token "nbf" claim is invalid');
        }
        if ($nbf !== null && $now + $clockToleranceSeconds < $nbf) {
            throw new AidTokenError('ID token is not yet valid');
        }
        $iat = self::numericDate($payload, 'iat') ?? throw new AidTokenError('ID token is missing a valid "iat" claim');
        if ($iat > $now + $clockToleranceSeconds) {
            throw new AidTokenError('ID token "iat" claim is in the future');
        }

        if ($maxAgeSeconds !== null) {
            if ($maxAgeSeconds < 0) {
                throw new AidTokenError('Requested max_age must be a non-negative integer');
            }
            $authTime = self::numericDate($payload, 'auth_time')
                ?? throw new AidTokenError('ID token is missing a valid "auth_time" claim required by max_age');
            if ($authTime > $now + $clockToleranceSeconds || $now - $authTime > $maxAgeSeconds + $clockToleranceSeconds) {
                throw new AidTokenError('ID token authentication time exceeds the requested max_age');
            }
        }

        if ($nonce !== null) {
            $tokenNonce = $payload['nonce'] ?? null;
            $matches = $tokenNonce === null
                ? !$nonceRequired
                : is_string($tokenNonce) && hash_equals($nonce, $tokenNonce);
            if (!$matches) {
                throw new AidTokenError('ID token nonce mismatch');
            }
        }
    }

    /**
     * A finite JSON number, or null.
     *
     * @param array<string, mixed> $payload
     */
    private static function numericDate(array $payload, string $claim): int|float|null
    {
        $value = $payload[$claim] ?? null;
        return is_int($value) || (is_float($value) && is_finite($value)) ? $value : null;
    }

    /** @param list<array<string, mixed>> $keys */
    private static function matchesAnyKey(
        array $keys,
        ?string $kid,
        string $algorithm,
        string $signingInput,
        string $signature,
    ): bool {
        $keyType = match (substr($algorithm, 0, 2)) {
            'RS', 'PS' => 'RSA',
            'ES' => 'EC',
            default => 'OKP',
        };
        foreach ($keys as $jwk) {
            if (
                ($jwk['kty'] ?? null) !== $keyType
                || ($jwk['use'] ?? 'sig') !== 'sig'
                || ($jwk['alg'] ?? $algorithm) !== $algorithm
                || ($kid !== null && ($jwk['kid'] ?? null) !== $kid)
            ) {
                continue;
            }
            try {
                if (SignatureVerifier::verify($jwk, $algorithm, $signingInput, $signature)) {
                    return true;
                }
            } catch (\Throwable) {
                // One malformed key must not hide a valid key later in the set.
            }
        }
        return false;
    }
}
