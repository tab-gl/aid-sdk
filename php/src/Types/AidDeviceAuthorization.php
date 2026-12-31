<?php

declare(strict_types=1);

namespace AceId\Types;

/**
 * Device authorization response (RFC 8628 section 3.2), normalized for the app.
 *
 * `deviceCode` is a secret: it is sent only to the token endpoint and must
 * never be logged. `formattedUserCode` is the human-facing grouping
 * (`ABCD-1234`) the provider's page shows; `userCode` is the raw value.
 * Times are epoch milliseconds unless the name ends in `Seconds`.
 */
final class AidDeviceAuthorization
{
    public function __construct(
        #[\\SensitiveParameter] public readonly string $deviceCode,
        public readonly string $userCode,
        public readonly string $formattedUserCode,
        public readonly string $verificationUri,
        public readonly string $verificationUriComplete,
        public readonly int $expiresInSeconds,
        public readonly int $expiresAt,
        public readonly int $intervalSeconds,
    ) {
    }
}
