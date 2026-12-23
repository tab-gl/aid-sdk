<?php

declare(strict_types=1);

namespace AceId\Types;

/** The result of validating a configuration. */
final class AidConfigReport
{
    public readonly bool $ok;
    public readonly string $summary;

    /** @param list<AidConfigCheck> $checks */
    public function __construct(public readonly array $checks)
    {
        $failed = self::names($checks, AidCheckStatus::Fail);
        $warned = self::names($checks, AidCheckStatus::Warn);
        $parts = [];
        if ($failed !== []) {
            $parts[] = count($failed) . ' failing check(s): ' . implode(', ', $failed);
        }
        if ($warned !== []) {
            $parts[] = count($warned) . ' warning(s): ' . implode(', ', $warned);
        }
        $this->ok = $failed === [];
        $this->summary = $parts === [] ? 'All configuration checks passed.' : implode('; ', $parts);
    }

    /**
     * @param list<AidConfigCheck> $checks
     * @return list<string>
     */
    private static function names(array $checks, AidCheckStatus $status): array
    {
        $names = [];
        foreach ($checks as $check) {
            if ($check->status === $status) {
                $names[] = $check->name;
            }
        }
        return $names;
    }
}
