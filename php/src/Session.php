<?php

declare(strict_types=1);

namespace AceId;

use AceId\Errors\AidConfigurationError;
use AceId\Internal\Base64Url;
use AceId\Internal\Json;
use AceId\Types\AidSession;
use AceId\Types\AidSessionHealth;
use AceId\Types\AidSessionInfo;
use AceId\Types\AidSessionState;
use AceId\Types\AidSessionStatus;
use AceId\Types\AidTokens;

/** Session state rules and sealed cookie payloads. Times are epoch milliseconds unless noted. */
final class Session
{
    public const DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS = 60_000;

    private const CIPHER = 'aes-256-gcm';
    private const SEAL_VERSION = 'v1';
    private const IV_BYTES = 12;
    private const TAG_BYTES = 16;

    private function __construct()
    {
    }

    public static function hasKnownExpiry(AidTokens $tokens): bool
    {
        return $tokens->expiresAt !== null && is_finite($tokens->expiresAt) && $tokens->expiresAt > 0;
    }

    /** Whether the access token is expired or within the leeway. True when its expiry is unknown. */
    public static function isTokenExpired(AidTokens $tokens, int $leewaySeconds = 60, int|float|null $nowMs = null): bool
    {
        return !self::hasKnownExpiry($tokens)
            || ($nowMs ?? self::nowMs()) >= $tokens->expiresAt - $leewaySeconds * 1000;
    }

    /** Whether to refresh before using the token. An unknown expiry is re-checked at an interval. */
    public static function shouldRefreshToken(
        AidTokens $tokens,
        int $leewaySeconds = 60,
        int $unknownExpiryRefreshIntervalMs = self::DEFAULT_UNKNOWN_EXPIRY_REFRESH_INTERVAL_MS,
        int|float|null $nowMs = null,
    ): bool {
        $nowMs ??= self::nowMs();
        if (self::hasKnownExpiry($tokens)) {
            return self::isTokenExpired($tokens, $leewaySeconds, $nowMs);
        }
        $obtained = $tokens->obtainedAt ?? 0;
        return $obtained <= 0 || $nowMs - $obtained >= $unknownExpiryRefreshIntervalMs;
    }

    public static function deriveSessionState(
        ?AidSession $session,
        int $leewaySeconds = 60,
        int|float|null $nowMs = null,
    ): AidSessionState {
        if ($session === null) {
            return new AidSessionState(AidSessionStatus::Unauthenticated);
        }
        if (!self::hasKnownExpiry($session->tokens)) {
            return new AidSessionState(AidSessionStatus::Authenticated, $session, expiryUnknown: true);
        }
        return new AidSessionState(
            self::isTokenExpired($session->tokens, $leewaySeconds, $nowMs)
                ? AidSessionStatus::Expired
                : AidSessionStatus::Authenticated,
            $session,
        );
    }

    public static function deriveSessionHealth(
        AidSessionState $state,
        int $expiryWarningSeconds = 60,
        int|float|null $nowMs = null,
    ): AidSessionHealth {
        $session = $state->session;
        if ($state->status === AidSessionStatus::RefreshFailed) {
            return AidSessionHealth::RefreshFailed;
        }
        if ($state->status === AidSessionStatus::Expired) {
            return AidSessionHealth::Expired;
        }
        if ($state->status === AidSessionStatus::Unauthenticated || $session === null) {
            return AidSessionHealth::Unauthenticated;
        }
        if ($state->expiryUnknown || !self::hasKnownExpiry($session->tokens)) {
            return AidSessionHealth::Unknown;
        }
        $remaining = $session->tokens->expiresAt - ($nowMs ?? self::nowMs());
        return match (true) {
            $remaining <= 0 => AidSessionHealth::Expired,
            $remaining <= $expiryWarningSeconds * 1000 => AidSessionHealth::Expiring,
            default => AidSessionHealth::Valid,
        };
    }

    /** Describe a session without exposing any token. */
    public static function introspectSession(
        ?AidSession $session,
        AidSessionState $state,
        string $issuer,
        string $clientId,
        int $expiryWarningSeconds = 60,
        int|float|null $nowMs = null,
    ): AidSessionInfo {
        $nowMs ??= self::nowMs();
        $health = self::deriveSessionHealth($state, $expiryWarningSeconds, $nowMs);
        if ($session === null) {
            return new AidSessionInfo($state->status, $health, false, $issuer, $clientId);
        }
        $tokens = $session->tokens;
        $expiresAt = self::hasKnownExpiry($tokens) ? $tokens->expiresAt : null;
        return new AidSessionInfo(
            status: $state->status,
            health: $health,
            authenticated: $state->status === AidSessionStatus::Authenticated && $expiresAt !== null && $expiresAt > $nowMs,
            issuer: $issuer,
            clientId: $clientId,
            subject: $session->user->sub,
            scopes: preg_split('/\s+/', $tokens->scope ?? '', -1, PREG_SPLIT_NO_EMPTY) ?: [],
            expiresAt: $expiresAt,
            obtainedAt: $tokens->obtainedAt,
            remainingMs: $expiresAt === null ? null : max(0, $expiresAt - $nowMs),
            expiryUnknown: $expiresAt === null,
            hasRefreshToken: ($tokens->refreshToken ?? '') !== '',
            hasIdToken: ($tokens->idToken ?? '') !== '',
            authTime: $session->authTime,
            secondsRemaining: $expiresAt === null ? null : (int) (max(0, $expiresAt - $nowMs) / 1000),
            canRefresh: ($tokens->refreshToken ?? '') !== '',
            expiringSoon: $expiresAt !== null
                && $expiresAt > $nowMs
                && $expiresAt - $nowMs <= $expiryWarningSeconds * 1000,
        );
    }

    /**
     * Encrypt and authenticate a payload with AES-256-GCM, for a session cookie.
     *
     * The format is shared: every Ace ID SDK can open it with the same secret.
     *
     * @param string $secret at least 16 characters of high-entropy text
     * @param array<string, mixed> $payload its "exp" entry is replaced
     * @param int|float|null $nowSeconds epoch seconds
     * @throws AidConfigurationError
     */
    public static function sealPayload(
        #[\SensitiveParameter] string $secret,
        #[\SensitiveParameter] array $payload,
        int $ttlSeconds = 7 * 24 * 60 * 60,
        int|float|null $nowSeconds = null,
    ): string {
        $key = self::deriveKey($secret);
        $iv = random_bytes(self::IV_BYTES);
        $payload['exp'] = (int) (($nowSeconds ?? time()) + $ttlSeconds);
        $tag = '';
        $ciphertext = openssl_encrypt(
            Json::encodeObject($payload),
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            self::SEAL_VERSION,
            self::TAG_BYTES,
        );
        if ($ciphertext === false) {
            throw new AidConfigurationError('AES-256-GCM is not available in ext-openssl');
        }
        return self::SEAL_VERSION . '.' . Base64Url::encode($iv) . '.' . Base64Url::encode($ciphertext . $tag);
    }

    /**
     * Open a sealed payload. Null when it is absent, altered, expired or sealed
     * with another secret; the cases are not distinguished on purpose.
     *
     * @param int|float|null $nowSeconds epoch seconds
     * @return array<string, mixed>|null
     */
    public static function openPayload(
        #[\SensitiveParameter] string $secret,
        #[\SensitiveParameter] ?string $sealed,
        int|float|null $nowSeconds = null,
    ): ?array {
        $parts = explode('.', $sealed ?? '');
        if (count($parts) !== 3 || $parts[0] !== self::SEAL_VERSION) {
            return null;
        }
        try {
            $key = self::deriveKey($secret);
            $iv = Base64Url::decode($parts[1]);
            $data = Base64Url::decode($parts[2]);
            // A short tag weakens GCM, and ext-openssl would accept one.
            if (strlen($iv) !== self::IV_BYTES || strlen($data) < self::TAG_BYTES) {
                return null;
            }
            $plaintext = openssl_decrypt(
                substr($data, 0, -self::TAG_BYTES),
                self::CIPHER,
                $key,
                OPENSSL_RAW_DATA,
                $iv,
                substr($data, -self::TAG_BYTES),
                self::SEAL_VERSION,
            );
            if ($plaintext === false) {
                return null;
            }
            $payload = Json::decodeObject($plaintext);
        } catch (AidConfigurationError | \InvalidArgumentException | \JsonException) {
            return null;
        }
        $exp = $payload['exp'] ?? null;
        return (is_int($exp) || is_float($exp)) && ($nowSeconds ?? microtime(true)) < $exp ? $payload : null;
    }

    private static function deriveKey(#[\SensitiveParameter] string $secret): string
    {
        if (strlen($secret) < 16) {
            throw new AidConfigurationError('Session sealing secret must be at least 16 characters');
        }
        return hash('sha256', $secret, true);
    }

    private static function nowMs(): float
    {
        return microtime(true) * 1000;
    }
}
