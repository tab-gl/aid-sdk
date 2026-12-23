<?php

declare(strict_types=1);

namespace AceId\Types;

/**
 * Reads optional values of an expected type from decoded JSON.
 *
 * @internal
 */
final class Read
{
    private function __construct()
    {
    }

    /** @param array<string, mixed> $data */
    public static function string(array $data, string $key): ?string
    {
        $value = $data[$key] ?? null;
        return is_string($value) ? $value : null;
    }

    /** @param array<string, mixed> $data */
    public static function number(array $data, string $key): int|float|null
    {
        $value = $data[$key] ?? null;
        return is_int($value) || (is_float($value) && is_finite($value)) ? $value : null;
    }
}
