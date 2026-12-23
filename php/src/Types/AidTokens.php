<?php

declare(strict_types=1);

namespace AceId\Types;

/** Tokens issued by the provider. Times are epoch milliseconds. */
final class AidTokens
{
    public function __construct(
        #[\SensitiveParameter] public readonly string $accessToken,
        public readonly string $tokenType = 'Bearer',
        #[\SensitiveParameter] public readonly ?string $idToken = null,
        #[\SensitiveParameter] public readonly ?string $refreshToken = null,
        public readonly int|float|null $expiresIn = null,
        public readonly int|float|null $expiresAt = null,
        public readonly int|float|null $obtainedAt = null,
        public readonly ?string $scope = null,
    ) {
    }

    public function withIdToken(#[\SensitiveParameter] ?string $idToken): self
    {
        return new self(
            $this->accessToken,
            $this->tokenType,
            $idToken,
            $this->refreshToken,
            $this->expiresIn,
            $this->expiresAt,
            $this->obtainedAt,
            $this->scope,
        );
    }

    /** @return array<string, mixed> the storage shape shared by every Ace ID SDK */
    public function toArray(): array
    {
        return array_filter(get_object_vars($this), static fn (mixed $value): bool => $value !== null);
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(#[\SensitiveParameter] array $data): self
    {
        $accessToken = Read::string($data, 'accessToken');
        if ($accessToken === null || $accessToken === '') {
            throw new \UnexpectedValueException('Stored tokens are missing "accessToken"');
        }
        return new self(
            $accessToken,
            Read::string($data, 'tokenType') ?? 'Bearer',
            Read::string($data, 'idToken'),
            Read::string($data, 'refreshToken'),
            Read::number($data, 'expiresIn'),
            Read::number($data, 'expiresAt'),
            Read::number($data, 'obtainedAt'),
            Read::string($data, 'scope'),
        );
    }
}
