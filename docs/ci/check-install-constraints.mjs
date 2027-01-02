#!/usr/bin/env node
/**
 * Check versioned installation instructions against each SDK's source of truth.
 *
 * Default mode is hermetic: it checks README constraints against local package
 * metadata. `--online` additionally resolves every constraint that is present
 * against its registry. New, not-yet-published SDKs are allowed to have no
 * install command; this checker never invents one.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERSION = String.raw`(\d+\.\d+\.\d+)`;
const packages = [
  {
    id: 'npm', file: 'package.json', readme: 'README.md', registry: 'https://registry.npmjs.org/ace-id',
    version: (text) => JSON.parse(text).version,
    patterns: [new RegExp(`npm install ace-id@${VERSION}`, 'g')],
    hasVersion: (data, version) => Boolean(data.versions?.[version]),
  },
  {
    id: 'ruby', file: 'ruby/lib/ace_id/version.rb', readme: 'ruby/README.md', registry: 'https://rubygems.org/api/v1/versions/ace-id.json',
    version: (text) => text.match(new RegExp(`VERSION = "${VERSION}"`))?.[1],
    patterns: [new RegExp(`gem ["']ace-id["'],\\s*["']${VERSION}["']`, 'g')],
    hasVersion: (data, version) => Array.isArray(data) && data.some((entry) => entry.number === version),
  },
  {
    id: 'kmp', file: 'kmp/gradle.properties', readme: 'kmp/README.md', registry: 'https://repo1.maven.org/maven2/cc/ace-base/ace-id-kmp/', json: false,
    version: (text) => text.match(new RegExp(`^version=${VERSION}$`, 'm'))?.[1],
    patterns: [new RegExp(`cc\\.ace-base:ace-id-kmp:${VERSION}`, 'g')],
    hasVersion: (data, version) => String(data).includes(`>${version}<`) || String(data).includes(`>${version}/`),
  },
  {
    id: 'jvm', file: 'jvm/gradle.properties', readme: 'jvm/README.md', registry: 'https://repo1.maven.org/maven2/cc/ace-base/ace-id-jvm/', json: false,
    version: (text) => text.match(new RegExp(`^version=${VERSION}$`, 'm'))?.[1],
    patterns: [new RegExp(`cc\\.ace-base:ace-id-jvm:${VERSION}`, 'g')],
    hasVersion: (data, version) => String(data).includes(`>${version}<`) || String(data).includes(`>${version}/`),
  },
  {
    id: 'dart', file: 'dart/pubspec.yaml', readme: 'README.md', registry: 'https://pub.dev/api/packages/ace_id',
    version: (text) => text.match(new RegExp(`^version: ${VERSION}$`, 'm'))?.[1],
    patterns: [new RegExp(`dart pub add ace_id@${VERSION}`, 'g')],
    hasVersion: (data, version) => Array.isArray(data.versions) && data.versions.some((entry) => entry.version === version),
  },
  {
    id: 'flutter', file: 'flutter/pubspec.yaml', readme: 'README.md', registry: 'https://pub.dev/api/packages/ace_id_flutter',
    version: (text) => text.match(new RegExp(`^version: ${VERSION}$`, 'm'))?.[1],
    patterns: [new RegExp(`flutter pub add ace_id_flutter@${VERSION}`, 'g')],
    hasVersion: (data, version) => Array.isArray(data.versions) && data.versions.some((entry) => entry.version === version),
  },
  {
    id: 'php', file: 'php/src/Version.php', readme: 'README.md', registry: 'https://repo.packagist.org/p2/tab-gl/ace-id.json',
    version: (text) => text.match(new RegExp(`SDK = '${VERSION}'`))?.[1],
    patterns: [new RegExp(`composer require tab-gl/ace-id:${VERSION}`, 'g')],
    hasVersion: (data, version) => Array.isArray(data.packages?.['tab-gl/ace-id']) && data.packages['tab-gl/ace-id'].some((entry) => entry.version === version),
  },
];

export async function checkInstallConstraints(read, { online = false, allowUnpublished = false, fetchImpl = globalThis.fetch } = {}) {
  const problems = [];
  const warnings = [];
  let constraints = 0;
  for (const pkg of packages) {
    let metadata;
    let readme;
    try {
      metadata = pkg.version(read(pkg.file));
      readme = read(pkg.readme);
    } catch (error) {
      problems.push(`${pkg.id}: unable to read package metadata or README: ${error.message}`);
      continue;
    }
    if (!metadata) {
      problems.push(`${pkg.id}: no current version in ${pkg.file}`);
      continue;
    }
    const matches = pkg.patterns.flatMap((pattern) => [...readme.matchAll(pattern)].map((match) => match[1]));
    for (const version of matches) {
      constraints += 1;
      if (version !== metadata) problems.push(`${pkg.readme}: ${pkg.id} constraint ${version} does not match ${metadata}`);
    }
    if (!online || matches.length === 0) continue;
    if (typeof fetchImpl !== 'function') {
      problems.push(`${pkg.id}: online mode requires fetch`);
      continue;
    }
    try {
      const response = await fetchImpl(pkg.registry);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = pkg.json === false ? await response.text() : await response.json();
      const missing = matches.filter((version) => !pkg.hasVersion(data, version));
      if (missing.length > 0) {
        const message = `${pkg.id}: registry does not contain the requested version(s): ${missing.join(', ')}`;
        if (allowUnpublished) warnings.push(`${message} (allowed before publication)`);
        else problems.push(message);
      }
    } catch (error) {
      problems.push(`${pkg.id}: registry resolution failed: ${error.message}`);
    }
  }
  return { problems, warnings, constraints };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '../..');
  const online = process.argv.includes('--online');
  const allowUnpublished = process.argv.includes('--allow-unpublished');
  try {
    const result = await checkInstallConstraints((file) => readFileSync(join(root, file), 'utf8'), { online, allowUnpublished });
    for (const warning of result.warnings) console.warn(`⚠ ${warning}`);
    if (result.problems.length) {
      for (const problem of result.problems) console.error(`✗ ${problem}`);
      process.exit(1);
    }
    console.log(`Install constraints verified for ${packages.length} SDKs (${result.constraints} pinned README constraints${online ? ', online' : ', offline'}).`);
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}
