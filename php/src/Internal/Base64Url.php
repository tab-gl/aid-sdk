<?php

declare(strict_types=1);

namespace AceId\Internal;

/** @internal */
final class Base64Url
{
    private function __construct()
    {
    }

    public static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    /** @throws \InvalidArgumentException when the input is not unpadded base64url */
    public static function decode(string $value): string
    {
        // base64_decode() skips characters it does not know, even in strict mode for whitespace.
        $decoded = preg_match('/^[A-Za-z0-9_-]*$/D', $value) === 1
            ? base64_decode(strtr($value, '-_', '+/'), true)
            : false;
        if ($decoded === false) {
            throw new \InvalidArgumentException('Value is not valid base64url');
        }
        return $decoded;
    }
}
