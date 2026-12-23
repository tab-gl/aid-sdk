<?php

declare(strict_types=1);

namespace AceId\Types;

/** The session status with the data that belongs to it. */
final class AidSessionState
{
    /** @param bool $expiryUnknown the provider did not report a token lifetime */
    public function __construct(
        public readonly AidSessionStatus $status,
        public readonly ?AidSession $session = null,
        public readonly bool $expiryUnknown = false,
        public readonly ?\Throwable $error = null,
    ) {
    }
}
