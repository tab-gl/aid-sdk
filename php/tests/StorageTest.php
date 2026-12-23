<?php

declare(strict_types=1);

namespace AceId\Tests;

use AceId\Errors\AidConfigurationError;
use AceId\Errors\AidStorageError;
use AceId\Storage\FileStorage;
use AceId\Storage\MemoryStorage;
use AceId\Storage\PrefixedStorage;
use PHPUnit\Framework\TestCase;

final class StorageTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/ace-id-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') ?: [] as $file) {
            unlink($file);
        }
        if (is_dir($this->directory)) {
            rmdir($this->directory);
        }
    }

    public function testFileStorageIsPrivateAndPersistent(): void
    {
        $path = $this->directory . '/session.json';
        $storage = new FileStorage($path);
        self::assertNull($storage->get('a'));
        $storage->set('a', '1');
        $storage->set('b', '2');
        $storage->set('a', '3');
        $storage->remove('b');
        $storage->remove('missing');
        self::assertSame('3', (new FileStorage($path))->get('a'));
        self::assertNull($storage->get('b'));
        self::assertSame(0o600, fileperms($path) & 0o777);
        self::assertSame([], glob($this->directory . '/*.tmp'));
        // The application may call get() and set() while it holds the refresh lock.
        self::assertSame('4', $storage->withLock('a', static function () use ($storage): ?string {
            $storage->set('a', '4');
            return $storage->get('a');
        }));
    }

    public function testFileStorageReportsCorruptFiles(): void
    {
        mkdir($this->directory);
        file_put_contents($this->directory . '/session.json', '{broken');
        $this->expectException(AidStorageError::class);
        (new FileStorage($this->directory . '/session.json'))->get('a');
    }

    public function testPrefixedStorageSeparatesKeys(): void
    {
        $memory = new MemoryStorage();
        $storage = new PrefixedStorage($memory, 'app:');
        $storage->set('k', 'v');
        self::assertSame('v', $memory->get('app:k'));
        self::assertNull($memory->get('k'));
        self::assertSame('done', $storage->withLock('k', static fn (): string => 'done'));
        $storage->remove('k');
        self::assertNull($memory->get('app:k'));
        $this->expectException(AidConfigurationError::class);
        new PrefixedStorage($memory, ' ');
    }
}
