<?php

declare(strict_types=1);

namespace AceId\Logging;

use AceId\Errors\AidError;
use AceId\Internal\Url;

/** Removes credentials from messages, URLs and structured log context. */
final class Redactor
{
    private const SENSITIVE_KEY = '/(?:^|[_.-])(?:access_?token|refresh_?token|id_?token|token|secret|password|passwd|'
        . 'authorization|auth_?code|code_?verifier|code_?challenge|assertion|assertion_?jwt|'
        . 'client_?secret|nonce|cookie|set-?cookie|session_?id|private_?key|api_?key|jwt|state)'
        . '(?:$|[_.-])/i';
    private const JWT_SHAPED = '/^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/D';
    private const EMBEDDED_JWT = '/\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/';
    private const BEARER_OR_BASIC = '/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{8,}/i';
    private const SENSITIVE_QUERY_PARAM = '/([?&](?:code|state|nonce|id_token|access_token|refresh_token|'
        . 'client_secret|code_verifier|token|assertion)=)[^&\s#]+/i';
    private const MAX_DEPTH = 4;
    private const MAX_ITEMS = 20;
    private const MAX_STRING = 512;

    private function __construct()
    {
    }

    /** Scrub JWTs, Bearer/Basic credentials and sensitive query parameters from free text. */
    public static function sanitizeMessage(string $text): string
    {
        if (preg_match(self::JWT_SHAPED, $text) === 1) {
            return '[redacted-token]';
        }
        $cleaned = preg_replace(
            [self::EMBEDDED_JWT, self::BEARER_OR_BASIC, self::SENSITIVE_QUERY_PARAM],
            ['[redacted-token]', '$1 [redacted]', '$1[redacted]'],
            $text,
        );
        if ($cleaned === null) {
            // The regex engine gave up. Dropping the text is safer than logging it unscrubbed.
            return '[unprintable]';
        }
        if (strlen($cleaned) <= self::MAX_STRING) {
            return $cleaned;
        }
        // Cut on a character boundary; json_encode() rejects a split UTF-8 sequence.
        return preg_match('/^.{0,' . self::MAX_STRING . '}/us', $cleaned, $match) === 1
            ? ($match[0] === $cleaned ? $cleaned : $match[0] . '…')
            : substr($cleaned, 0, self::MAX_STRING) . '…';
    }

    /** Copy a value with sensitive keys, JWTs and embedded secrets redacted. */
    public static function redact(mixed $value, int $depth = 0): mixed
    {
        if ($value === null || is_bool($value) || is_int($value) || is_float($value)) {
            return $value;
        }
        if ($depth >= self::MAX_DEPTH) {
            return '[truncated]';
        }
        if (is_string($value)) {
            return self::sanitizeMessage($value);
        }
        if ($value instanceof \Throwable) {
            $out = [
                'name' => (new \ReflectionClass($value))->getShortName(),
                'message' => self::sanitizeMessage($value->getMessage()),
            ];
            if ($value instanceof AidError) {
                $out['code'] = $value->code()->value;
            }
            return $out;
        }
        return is_array($value) ? self::redactArray($value, $depth) : '[object]';
    }

    /**
     * @param array<array-key, mixed> $value
     * @return array<array-key, mixed>
     */
    public static function redactArray(array $value, int $depth = 0): array
    {
        if (array_is_list($value)) {
            return array_map(
                static fn (mixed $item): mixed => self::redact($item, $depth + 1),
                array_slice($value, 0, self::MAX_ITEMS),
            );
        }
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = preg_match(self::SENSITIVE_KEY, (string) $key) === 1
                ? '[redacted]'
                : self::redact($item, $depth + 1);
        }
        return $out;
    }

    /** Keep the origin, path and parameter names of a URL; drop every value. */
    public static function redactUrl(string $rawUrl): string
    {
        $url = Url::parse($rawUrl);
        if ($url === null || $url->host === '') {
            return '[unparseable-url]';
        }
        $query = [];
        foreach ($url->queryPairs() as [$name]) {
            $query[] = [$name, '[redacted]'];
        }
        return $url->scheme . '://'
            . ($url->userInfo === null ? '' : '[redacted]@')
            . $url->host . ($url->port === null ? '' : ':' . $url->port)
            . $url->path
            . ($query === [] ? '' : '?' . Url::encodePairs($query))
            . ($url->fragment === null ? '' : '#[redacted]');
    }
}
