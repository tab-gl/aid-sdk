<?php

declare(strict_types=1);

namespace AceId\Internal;

/**
 * Strict absolute-URL parser.
 *
 * parse_url() accepts malformed authorities and disagrees with cURL on some of
 * them. A URL that two parsers read differently defeats an origin check, so
 * anything ambiguous (backslashes, whitespace, a non-ASCII host) is rejected.
 *
 * @internal
 */
final class Url
{
    private function __construct(
        public readonly string $scheme,
        public readonly ?string $userInfo,
        public readonly string $host,
        public readonly ?int $port,
        public readonly string $path,
        public readonly ?string $query,
        public readonly ?string $fragment,
    ) {
    }

    public static function parse(string $value): ?self
    {
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $value) === 1) {
            return null;
        }
        $pattern = '~^([a-z][a-z0-9+.-]*)://(?:([^/?#@]*)@)?(\[[0-9a-f:.%]+\]|[a-z0-9._%-]+)(?::([0-9]*))?'
            . '(/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?$~iD';
        if (preg_match($pattern, $value, $m, PREG_UNMATCHED_AS_NULL) !== 1) {
            return null;
        }
        $port = ($m[4] ?? '') === '' ? null : (int) $m[4];
        if ($port !== null && ($port < 1 || $port > 65535)) {
            return null;
        }
        return new self(
            strtolower((string) $m[1]),
            $m[2] ?? null,
            strtolower((string) $m[3]),
            $port,
            $m[5] ?? '',
            $m[6] ?? null,
            $m[7] ?? null,
        );
    }

    /** Resolve an RFC 3986 reference against an absolute base URL. */
    public static function resolve(self $base, string $reference): ?self
    {
        if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $reference) === 1) {
            return self::parse($reference);
        }
        if (str_starts_with($reference, '//')) {
            return self::parse($base->scheme . ':' . $reference);
        }
        preg_match('/^([^?#]*)(.*)$/s', $reference, $m);
        [$path, $suffix] = [$m[1] ?? '', $m[2] ?? ''];
        if ($path === '') {
            $path = $base->path;
            if (!str_starts_with($suffix, '?') && $base->query !== null) {
                $suffix = '?' . $base->query . $suffix;
            }
        } elseif (!str_starts_with($path, '/')) {
            $slash = strrpos($base->path, '/');
            $path = ($slash === false ? '/' : substr($base->path, 0, $slash + 1)) . $path;
        }
        return self::parse($base->authority() . self::removeDotSegments($path) . $suffix);
    }

    private static function removeDotSegments(string $path): string
    {
        $out = [];
        $segments = explode('/', $path);
        foreach ($segments as $index => $segment) {
            $last = $index === count($segments) - 1;
            if ($segment === '..') {
                if (count($out) > 1) {
                    array_pop($out);
                }
            } elseif ($segment !== '.') {
                $out[] = $segment;
                continue;
            }
            if ($last) {
                $out[] = '';
            }
        }
        return implode('/', $out);
    }

    private function authority(): string
    {
        return $this->scheme . '://' . ($this->userInfo === null ? '' : $this->userInfo . '@')
            . $this->host . ($this->port === null ? '' : ':' . $this->port);
    }

    /** Scheme, host and any non-default port. */
    public function origin(): string
    {
        $default = ['https' => 443, 'http' => 80][$this->scheme] ?? null;
        return $this->scheme . '://' . $this->host
            . ($this->port === null || $this->port === $default ? '' : ':' . $this->port);
    }

    public function effectivePort(): int
    {
        return $this->port ?? ($this->scheme === 'https' ? 443 : 80);
    }

    /** HTTPS, or HTTP on a loopback host. */
    public function isSecure(): bool
    {
        return $this->scheme === 'https' || ($this->scheme === 'http' && HostPolicy::isLocal($this->host));
    }

    public function toString(): string
    {
        return $this->authority() . $this->path
            . ($this->query === null ? '' : '?' . $this->query)
            . ($this->fragment === null ? '' : '#' . $this->fragment);
    }

    /**
     * Decoded query parameters in order, duplicates included.
     *
     * parse_str() would drop duplicates and rewrite names, which hides
     * parameter pollution.
     *
     * @return list<array{string, string}>
     */
    public function queryPairs(): array
    {
        $pairs = [];
        foreach (explode('&', $this->query ?? '') as $part) {
            if ($part === '') {
                continue;
            }
            $split = explode('=', $part, 2);
            $pairs[] = [urldecode($split[0]), urldecode($split[1] ?? '')];
        }
        return $pairs;
    }

    /**
     * This URL with the parameters set and any fragment dropped.
     *
     * @param array<string, string> $params
     */
    public function withQuery(array $params): string
    {
        $merged = [];
        foreach ($this->queryPairs() as [$name, $value]) {
            $merged[$name] = $value;
        }
        $pairs = [];
        foreach (array_replace($merged, $params) as $name => $value) {
            $pairs[] = [(string) $name, $value];
        }
        return $this->authority() . $this->path . ($pairs === [] ? '' : '?' . self::encodePairs($pairs));
    }

    /** @param list<array{string, string}> $pairs */
    public static function encodePairs(array $pairs): string
    {
        return implode('&', array_map(
            static fn (array $pair): string => urlencode($pair[0]) . '=' . urlencode($pair[1]),
            $pairs,
        ));
    }
}
