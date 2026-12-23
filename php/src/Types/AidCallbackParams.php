<?php

declare(strict_types=1);

namespace AceId\Types;

/** Protocol parameters read from a callback URL. */
final class AidCallbackParams
{
    public function __construct(
        #[\SensitiveParameter] public readonly ?string $code = null,
        public readonly ?string $state = null,
        public readonly ?string $error = null,
        public readonly ?string $errorDescription = null,
        public readonly ?string $iss = null,
    ) {
    }
}
