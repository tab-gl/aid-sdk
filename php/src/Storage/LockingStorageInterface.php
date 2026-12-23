<?php

declare(strict_types=1);

namespace AceId\Storage;

/**
 * Storage that can serialize work across processes.
 *
 * PHP processes share no memory, so this is how concurrent requests coalesce a
 * refresh: the first one refreshes, and the others wait and adopt its result
 * instead of replaying a refresh token that has already been rotated.
 */
interface LockingStorageInterface extends AidStorageInterface
{
    /**
     * Run $work while holding an exclusive lock on $key.
     *
     * The lock must be independent of get(), set() and remove(), which $work calls.
     *
     * @template T
     * @param \Closure(): T $work
     * @return T
     */
    public function withLock(string $key, \Closure $work): mixed;
}
