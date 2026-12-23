<?php

declare(strict_types=1);

namespace AceId\Types;

/** Optional parameters of an authorization request. */
final class AidAuthorizationOptions
{
    /**
     * @param string|list<string>|null $prompt
     * @param int|null $maxAge seconds
     * @param list<string>|null $acrValues
     * @param list<string>|null $uiLocales
     * @param array<string, string> $additionalParameters must not name a protocol parameter
     */
    public function __construct(
        public readonly string|array|null $prompt = null,
        public readonly ?string $loginHint = null,
        public readonly ?int $maxAge = null,
        public readonly ?array $acrValues = null,
        public readonly ?array $uiLocales = null,
        public readonly array $additionalParameters = [],
        public readonly ?string $returnTo = null,
    ) {
    }
}
