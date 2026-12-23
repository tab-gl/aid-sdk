<?php

declare(strict_types=1);

namespace AceId\Internal;

/**
 * Decides which hosts a server-side client may contact.
 *
 * @internal
 */
final class HostPolicy
{
    private const METADATA_HOSTS = ['metadata.google.internal', 'metadata.internal', 'instance-data'];

    private const PROHIBITED_V4 = [
        '0.0.0.0/8',       // unspecified
        '10.0.0.0/8',      // private
        '100.64.0.0/10',   // carrier-grade NAT
        '127.0.0.0/8',     // loopback; isLocal() exempts literal loopback hosts
        '169.254.0.0/16',  // link-local and cloud metadata
        '172.16.0.0/12',   // private
        '192.0.0.0/24',    // protocol assignments
        '192.0.2.0/24',    // documentation
        '192.168.0.0/16',  // private
        '198.18.0.0/15',   // benchmarking
        '198.51.100.0/24', // documentation
        '203.0.113.0/24',  // documentation
        '224.0.0.0/3',     // multicast and reserved
    ];

    /** Parts of 2000::/3 that are not global unicast, or that embed an IPv4 address. */
    private const PROHIBITED_V6 = [
        '2001::/23',       // protocol assignments, including Teredo
        '2001:db8::/32',   // documentation
        '2002::/16',       // 6to4
        '3fff::/20',       // documentation
    ];

    private function __construct()
    {
    }

    /**
     * Whether a URL hides an IP address behind a non-canonical spelling: octal,
     * hexadecimal, a single integer, fewer than four parts, an IPv6 zone or
     * Unicode full stops.
     */
    public static function isObfuscated(string $rawUrl): bool
    {
        if (preg_match('~^[a-z][a-z0-9+.-]*://([^/?#]+)~i', $rawUrl, $m) !== 1) {
            return false;
        }
        $at = strrpos($m[1], '@');
        $authority = $at === false ? $m[1] : substr($m[1], $at + 1);
        if (preg_match('/[^\x21-\x7e]|%/', $authority) === 1) {
            return true;
        }
        if (str_starts_with($authority, '[')) {
            return false;
        }
        $host = rtrim(explode(':', $authority, 2)[0], '.');
        if ($host === '') {
            return true;
        }
        $parts = explode('.', $host);
        if (preg_match('/^(?:0x[0-9a-f]+|[0-9]+)$/iD', $parts[count($parts) - 1]) !== 1) {
            return false;
        }
        if (count($parts) !== 4) {
            return true;
        }
        foreach ($parts as $part) {
            if (preg_match('/^(?:0|[1-9][0-9]{0,2})$/D', $part) !== 1 || (int) $part > 255) {
                return true;
            }
        }
        return false;
    }

    public static function isLocal(string $host): bool
    {
        $name = self::bareName($host);
        if ($name === 'localhost') {
            return true;
        }
        $ip = self::pack($name);
        return $ip !== null && (strlen($ip) === 4 ? $ip[0] === "\x7f" : $ip === inet_pton('::1'));
    }

    /** Private, link-local, CGNAT, NAT64, multicast, reserved and metadata hosts. */
    public static function isProhibited(string $host): bool
    {
        $name = self::bareName($host);
        if ($name === '' || preg_match('/[^\x21-\x7e]|%/', $name) === 1 || in_array($name, self::METADATA_HOSTS, true)) {
            return true;
        }
        $ip = self::pack($name);
        if ($ip === null) {
            // A name. Its addresses are checked after resolution.
            return str_contains($name, ':');
        }
        if (self::isLocal($name)) {
            return false;
        }
        return strlen($ip) === 4 ? self::inAny($ip, self::PROHIBITED_V4) : self::isProhibitedV6($ip);
    }

    private static function isProhibitedV6(string $ip): bool
    {
        // Both prefixes embed an IPv4 address, which is the address contacted.
        if (self::inRange($ip, '::ffff:0:0/96') || self::inRange($ip, '64:ff9b::/96')) {
            return self::inAny(substr($ip, 12), self::PROHIBITED_V4);
        }
        // Everything outside 2000::/3 is unspecified, local, multicast or unassigned.
        return !self::inRange($ip, '2000::/3') || self::inAny($ip, self::PROHIBITED_V6);
    }

    private static function bareName(string $host): string
    {
        return rtrim(trim(strtolower($host), '[]'), '.');
    }

    private static function pack(string $name): ?string
    {
        if (filter_var($name, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($name);
        return $packed === false ? null : $packed;
    }

    /** @param list<string> $ranges */
    private static function inAny(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if (self::inRange($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    private static function inRange(string $ip, string $range): bool
    {
        [$network, $prefix] = explode('/', $range);
        $base = (string) inet_pton($network);
        if (strlen($base) !== strlen($ip)) {
            return false;
        }
        $bits = (int) $prefix;
        $bytes = intdiv($bits, 8);
        if (substr($ip, 0, $bytes) !== substr($base, 0, $bytes)) {
            return false;
        }
        $mask = (0xff << (8 - $bits % 8)) & 0xff;
        return $mask === 0 || (ord($ip[$bytes]) & $mask) === (ord($base[$bytes]) & $mask);
    }
}
