<?php

declare(strict_types=1);

// Loads every class of the installed package through the autoloader of a
// project that uses it. Run from the root of that project.

require getcwd() . '/vendor/autoload.php';

$source = realpath(getcwd() . '/vendor/tab-gl/ace-id/php/src');
if ($source === false) {
    fwrite(STDERR, "The package has no php/src directory\n");
    exit(1);
}
$loaded = 0;
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source, FilesystemIterator::SKIP_DOTS));
foreach ($files as $file) {
    $name = 'AceId\\' . strtr(substr((string) $file, strlen($source) + 1, -strlen('.php')), '/', '\\');
    if (!class_exists($name) && !interface_exists($name) && !enum_exists($name)) {
        fwrite(STDERR, "{$name} is not where PSR-4 expects it\n");
        exit(1);
    }
    $loaded++;
}
if (AceId\Version::SDK !== getenv('VERSION')) {
    fwrite(STDERR, 'The package reports version ' . AceId\Version::SDK . "\n");
    exit(1);
}
echo "Loaded {$loaded} classes of version " . AceId\Version::SDK . "\n";
