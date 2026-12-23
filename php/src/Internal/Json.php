<?php

declare(strict_types=1);

namespace AceId\Internal;

/** @internal */
final class Json
{
    private function __construct()
    {
    }

    /**
     * Decode a JSON object.
     *
     * With associative arrays, "[]" and "{}" decode to the same value, so the
     * top-level type is checked on the text.
     *
     * @return array<string, mixed>
     * @throws \JsonException
     */
    public static function decodeObject(string $json): array
    {
        $value = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($value) || !str_starts_with(ltrim($json), '{')) {
            throw new \JsonException('Expected a JSON object');
        }
        $out = [];
        foreach ($value as $key => $item) {
            $out[(string) $key] = $item;
        }
        return $out;
    }

    /**
     * @param array<array-key, mixed> $value
     * @throws \JsonException
     */
    public static function encodeObject(array $value): string
    {
        return json_encode(
            (object) $value,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        );
    }
}
