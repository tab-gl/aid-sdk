<?php

declare(strict_types=1);

namespace AceId\Types;

/** A prepared authorization request. Send the user to {@see $authorizationUrl}. */
final class AidAuthorizationRequest
{
    public function __construct(
        public readonly string $authorizationUrl,
        public readonly string $state,
        public readonly string $nonce,
        #[\SensitiveParameter] public readonly string $codeVerifier,
        public readonly string $codeChallenge,
    ) {
    }
}
