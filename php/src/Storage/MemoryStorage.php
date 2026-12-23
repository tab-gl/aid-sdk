<?php

declare(strict_types=1);

namespace AceId\Storage;

/** In-memory storage. Its contents end with the process. */
final class MemoryStorage implements AidStorageInterface
{
    /** @var array<string, string> */
    private array $entries = [];

    public function get(string $key): ?string
    {
        return $this->entries[$key] ?? null;
    }

    public function set(string $key, #[\SensitiveParameter] string $value): void
    {
        $this->entries[$key] = $value;
    }

    public function remove(string $key): void
    {
        unset($this->entries[$key]);
    }
}
