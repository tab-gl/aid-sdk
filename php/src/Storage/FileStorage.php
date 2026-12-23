<?php

declare(strict_types=1);

namespace AceId\Storage;

use AceId\Errors\AidStorageError;
use AceId\Internal\Json;

/**
 * JSON file storage for command-line and desktop applications.
 *
 * The file is readable by its owner only (0600) and replaced atomically, so a
 * reader never sees a partial write. Lock files sit next to it.
 */
final class FileStorage implements LockingStorageInterface
{
    public function __construct(private readonly string $path)
    {
    }

    public function get(string $key): ?string
    {
        return $this->readAll()[$key] ?? null;
    }

    public function set(string $key, #[\SensitiveParameter] string $value): void
    {
        $this->locked($this->path . '.lock', function () use ($key, $value): void {
            $this->writeAll([$key => $value] + $this->readAll());
        });
    }

    public function remove(string $key): void
    {
        $this->locked($this->path . '.lock', function () use ($key): void {
            $entries = $this->readAll();
            if (array_key_exists($key, $entries)) {
                unset($entries[$key]);
                $this->writeAll($entries);
            }
        });
    }

    public function withLock(string $key, \Closure $work): mixed
    {
        return $this->locked($this->path . '.' . hash('crc32b', $key) . '.lock', $work);
    }

    /**
     * @template T
     * @param \Closure(): T $work
     * @return T
     */
    private function locked(string $lockPath, \Closure $work): mixed
    {
        $this->ensureDirectory();
        $handle = self::openPrivate($lockPath, 'c');
        if ($handle === false || !flock($handle, LOCK_EX)) {
            throw new AidStorageError("Failed to lock storage file {$this->path}");
        }
        try {
            return $work();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /** @return array<string, string> */
    private function readAll(): array
    {
        clearstatcache(true, $this->path);
        if (!file_exists($this->path)) {
            return [];
        }
        $raw = @file_get_contents($this->path);
        if ($raw === false) {
            throw new AidStorageError("Failed to read storage file {$this->path}");
        }
        if (trim($raw) === '') {
            return [];
        }
        try {
            return array_filter(Json::decodeObject($raw), is_string(...));
        } catch (\JsonException $error) {
            throw new AidStorageError("Storage file {$this->path} is not valid JSON", $error);
        }
    }

    /** @param array<string, string> $entries */
    private function writeAll(#[\SensitiveParameter] array $entries): void
    {
        $temporary = $this->path . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $handle = self::openPrivate($temporary, 'xb');
        if ($handle === false) {
            throw new AidStorageError("Failed to write storage file {$this->path}");
        }
        try {
            $json = Json::encodeObject($entries);
            $written = fwrite($handle, $json) === strlen($json) && fflush($handle);
            fclose($handle);
            if (!$written || !@chmod($temporary, 0o600) || !@rename($temporary, $this->path)) {
                throw new AidStorageError("Failed to write storage file {$this->path}");
            }
        } finally {
            if (file_exists($temporary)) {
                @unlink($temporary);
            }
        }
    }

    /**
     * Restrict the mode at creation: a later chmod() leaves a window in which
     * another user can open the file.
     *
     * @return resource|false
     */
    private static function openPrivate(string $path, string $mode): mixed
    {
        $previousMask = umask(0o077);
        try {
            return @fopen($path, $mode);
        } finally {
            umask($previousMask);
        }
    }

    private function ensureDirectory(): void
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !@mkdir($directory, 0o700, true) && !is_dir($directory)) {
            throw new AidStorageError("Failed to create storage directory {$directory}");
        }
    }
}
