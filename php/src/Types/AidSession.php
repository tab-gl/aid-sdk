<?php

declare(strict_types=1);

namespace AceId\Types;

/** A verified user with the tokens issued to them. */
final class AidSession
{
    /** @param int|null $authTime epoch seconds */
    public function __construct(
        public readonly AidUser $user,
        public readonly AidTokens $tokens,
        public readonly ?string $nonce = null,
        public readonly ?int $authTime = null,
        public readonly ?string $issuer = null,
        public readonly ?string $clientId = null,
    ) {
    }

    /** @return array<string, mixed> the storage shape shared by every Ace ID SDK */
    public function toArray(): array
    {
        return array_filter([
            'user' => $this->user->toArray(),
            'tokens' => $this->tokens->toArray(),
            'nonce' => $this->nonce,
            'authTime' => $this->authTime,
            'issuer' => $this->issuer,
            'clientId' => $this->clientId,
        ], static fn (mixed $value): bool => $value !== null);
    }

    /**
     * @param array<string, mixed> $data
     * @throws \UnexpectedValueException when the data is not a stored session
     */
    public static function fromArray(#[\SensitiveParameter] array $data): self
    {
        $user = $data['user'] ?? null;
        $tokens = $data['tokens'] ?? null;
        if (!is_array($user) || !is_array($tokens)) {
            throw new \UnexpectedValueException('Stored session is malformed');
        }
        /** @var array<string, mixed> $user */
        /** @var array<string, mixed> $tokens */
        $authTime = Read::number($data, 'authTime');
        return new self(
            AidUser::fromArray($user),
            AidTokens::fromArray($tokens),
            Read::string($data, 'nonce'),
            $authTime === null ? null : (int) $authTime,
            Read::string($data, 'issuer'),
            Read::string($data, 'clientId'),
        );
    }
}
