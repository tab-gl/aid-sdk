<?php

declare(strict_types=1);

namespace AceId;

use AceId\Internal\Base64Url;

/** RFC 7636 PKCE (S256 only) and random values for `state` and `nonce`. */
final class Pkce
{
    private const VERIFIER_MIN = 43;
    private const VERIFIER_MAX = 128;

    private function __construct()
    {
    }

    /** A base64url string from the system CSPRNG. */
    public static function randomString(int $byteLength = 32): string
    {
        if ($byteLength < 16) {
            throw new \InvalidArgumentException('byteLength must be at least 16');
        }
        return Base64Url::encode(random_bytes($byteLength));
    }

    /** Create an RFC 7636 section 4.1 code_verifier of 43 to 128 characters. */
    public static function createCodeVerifier(int $byteLength = 32): string
    {
        if ($byteLength < 32 || $byteLength > 96) {
            throw new \InvalidArgumentException('byteLength must be between 32 and 96');
        }
        return Base64Url::encode(random_bytes($byteLength));
    }

    /** Compute the S256 code_challenge. There is no "plain" fallback. */
    public static function createCodeChallenge(#[\SensitiveParameter] string $verifier): string
    {
        $length = strlen($verifier);
        if ($length < self::VERIFIER_MIN || $length > self::VERIFIER_MAX) {
            throw new \InvalidArgumentException('code_verifier must be between 43 and 128 characters');
        }
        return Base64Url::encode(hash('sha256', $verifier, true));
    }
}
