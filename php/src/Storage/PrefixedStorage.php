<?php

declare(strict_types=1);

namespace AceId\Storage;

use AceId\Errors\AidConfigurationError;

/** Stores every key of another storage under "<prefix>:". */
final class PrefixedStorage implements LockingStorageInterface
{
    private readonly string $prefix;

    public function __construct(private readonly AidStorageInterface $backing, string $prefix)
    {
        if (trim($prefix) === '') {
            throw new AidConfigurationError('PrefixedStorage requires a non-empty prefix');
        }
        $this->prefix = rtrim($prefix, ':') . ':';
    }

    public function get(string $key): ?string
    {
        return $this->backing->get($this->prefix . $key);
    }

    public function set(string $key, #[\SensitiveParameter] string $value): void
    {
        $this->backing->set($this->prefix . $key, $value);
    }

    public function remove(string $key): void
    {
        $this->backing->remove($this->prefix . $key);
    }

    /** Locks when the backing storage can; otherwise runs $work directly. */
    public function withLock(string $key, \Closure $work): mixed
    {
        return $this->backing instanceof LockingStorageInterface
            ? $this->backing->withLock($this->prefix . $key, $work)
            : $work();
    }
}
