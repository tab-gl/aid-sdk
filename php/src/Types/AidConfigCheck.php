<?php

declare(strict_types=1);

namespace AceId\Types;

/** One configuration check. */
final class AidConfigCheck
{
    public function __construct(
        public readonly string $name,
        public readonly AidCheckStatus $status,
        public readonly string $message,
    ) {
    }
}
