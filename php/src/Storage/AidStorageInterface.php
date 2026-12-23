<?php

declare(strict_types=1);

namespace AceId\Storage;

/** String key-value storage for sessions and pending sign-ins. */
interface AidStorageInterface
{
    public function get(string $key): ?string;

    public function set(string $key, #[\SensitiveParameter] string $value): void;

    public function remove(string $key): void;
}
