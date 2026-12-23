<?php

declare(strict_types=1);

namespace AceId\Types;

/** The signed-in user. */
final class AidUser
{
    private const STRING_FIELDS = [
        'name', 'givenName', 'familyName', 'middleName', 'nickname',
        'preferredUsername', 'username', 'email', 'picture', 'locale',
    ];

    /** @param array<string, mixed> $extraClaims claims without a dedicated property */
    public function __construct(
        public readonly string $sub,
        public readonly ?string $name = null,
        public readonly ?string $givenName = null,
        public readonly ?string $familyName = null,
        public readonly ?string $middleName = null,
        public readonly ?string $nickname = null,
        public readonly ?string $preferredUsername = null,
        public readonly ?string $username = null,
        public readonly ?string $email = null,
        public readonly ?bool $emailVerified = null,
        public readonly ?string $picture = null,
        public readonly ?string $locale = null,
        public readonly array $extraClaims = [],
    ) {
    }

    /** @return array<string, mixed> the storage shape shared by every Ace ID SDK */
    public function toArray(): array
    {
        $out = get_object_vars($this);
        unset($out['extraClaims']);
        return array_filter($out, static fn (mixed $value): bool => $value !== null) + $this->extraClaims;
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        $sub = Read::string($data, 'sub');
        if ($sub === null || $sub === '') {
            throw new \UnexpectedValueException('User is missing "sub"');
        }
        $text = [];
        foreach (self::STRING_FIELDS as $field) {
            $text[$field] = Read::string($data, $field);
        }
        $verified = $data['emailVerified'] ?? null;
        $verified = is_bool($verified) ? $verified : null;
        $known = array_filter(
            ['sub' => $sub, 'emailVerified' => $verified] + $text,
            static fn (mixed $value): bool => $value !== null,
        );
        return new self(
            $sub,
            $text['name'],
            $text['givenName'],
            $text['familyName'],
            $text['middleName'],
            $text['nickname'],
            $text['preferredUsername'],
            $text['username'],
            $text['email'],
            $verified,
            $text['picture'],
            $text['locale'],
            // A value of an unexpected type stays available as an extra claim.
            array_diff_key($data, $known),
        );
    }
}
