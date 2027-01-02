#!/usr/bin/env node
/**
 * Fails when the coordinated version is not the same everywhere.
 *
 * 1. Every live carrier must hold the version of package.json. A carrier that
 *    no longer matches its pattern also fails, so a refactoring cannot drop it
 *    from the check unnoticed.
 * 2. CI must run at the minimum Dart and Flutter versions of the pubspecs.
 * 3. No other tracked file may mention an earlier release, except the
 *    historical records listed below.
 *
 *   node scripts/check-versions.mjs
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const V = String.raw`(\d+\.\d+\.\d+)`;

/** `[file, pattern]`: each match must capture the current version. */
export const CARRIERS = [
  ['package-lock.json', new RegExp(`^  "version": "${V}"`, 'm')],
  ['package-lock.json', new RegExp(`"name": "ace-id",\\n      "version": "${V}"`)],
  ['conformance/oidc-vectors.json', new RegExp(`^  "version": "${V}"`, 'm')],
  ['python/pyproject.toml', new RegExp(`^version = "${V}"`, 'm')],
  ['python/src/ace_id/__init__.py', new RegExp(`^__version__ = "${V}"`, 'm')],
  ['go/types.go', new RegExp(`^const Version = "${V}"`, 'm')],
  ['go/README.md', new RegExp(`aid-sdk/go@v${V}`)],
  ['rust/Cargo.toml', new RegExp(`^version = "${V}"`, 'm')],
  ['rust/src/lib.rs', new RegExp(`VERSION: &str = "${V}"`)],
  ['rust/README.md', new RegExp(`^ace-id = "${V}"`, 'm')],
  ['dart/pubspec.yaml', new RegExp(`^version: ${V}$`, 'm')],
  ['dart/lib/src/version.dart', new RegExp(`aceIdVersion = '${V}'`)],
  ['dart/CHANGELOG.md', new RegExp(`^## ${V}`, 'm')],
  ['flutter/pubspec.yaml', new RegExp(`^version: ${V}$`, 'm')],
  // The published Flutter package has to find the Dart package on pub.dev.
  ['flutter/pubspec.yaml', new RegExp(`^  ace_id: \\^${V}$`, 'm')],
  ['SECURITY.md', new RegExp(`Superseded \\| Upgrade to \`${V}\``)],
  ['flutter/CHANGELOG.md', new RegExp(`^## ${V}`, 'm')],
  ['php/src/Version.php', new RegExp(`SDK = '${V}'`)],
  ['android/library/build.gradle.kts', new RegExp(`\\?: "${V}"`)],
  ['README.md', new RegExp(`^## Release target: v${V}`, 'm')],
  ['README.md', new RegExp(`npm install ace-id@${V}`)],
  ['README.md', new RegExp(`ace-id-android:${V}`)],
  ['SUPPORT.md', new RegExp(`Runtime Matrix \\(\`v${V}\``)],
  ['CHANGELOG.md', new RegExp(`^## \\[${V}\\]`, 'm')],
  ['.github/workflows/android.yml', new RegExp(`default: "${V}"`)],
  ['.github/workflows/android.yml', new RegExp(`"\\$RELEASE_TAG" = "${V}"`)],
  ['.github/workflows/android-publish.yml', new RegExp(`default: "${V}"`)],
  ['.github/workflows/crates-io.yml', new RegExp(`default: "${V}"`)],
  ['.github/workflows/go.yml', new RegExp(`default: '${V}'`)],
  ['.github/workflows/ios.yml', new RegExp(`tags: \\['${V}'\\]`)],
  ['.github/workflows/ios.yml', new RegExp(`"\\$RELEASE_TAG" = "${V}"`)],
  ['.github/workflows/release.yml', new RegExp(`default: "${V}"`)],
  ['.github/workflows/release.yml', new RegExp(`"\\$RELEASE_VERSION" = "${V}"`)],
  ['c/include/ace_id.h', new RegExp(`AID_VERSION "${V}"`)],
  ['zig/build.zig.zon', new RegExp(`\\.version = "${V}"`)],
  ['zig/src/client.zig', new RegExp(`VERSION = "${V}"`)],
  ['blood/package.blood', new RegExp(`^    version: "${V}"`, 'm')],
  ['blood/src/types.blood', new RegExp(`^pub const VERSION: str = "${V}"`, 'm')],
  ['ruby/lib/ace_id/version.rb', new RegExp(`VERSION = "${V}"`)],
  ['ruby/README.md', new RegExp(`Current coordinated SDK version: ${V}`)],
  ['ruby/CHANGELOG.md', new RegExp(`^## ${V}`, 'm')],
  ['kmp/gradle.properties', new RegExp(`^version=${V}$`, 'm')],
  ['kmp/README.md', new RegExp(`Current coordinated SDK version: ${V}`)],
  ['kmp/CHANGELOG.md', new RegExp(`^## ${V}`, 'm')],
  ['jvm/gradle.properties', new RegExp(`^version=${V}$`, 'm')],
  ['jvm/README.md', new RegExp(`Current coordinated SDK version: ${V}`)],
  ['jvm/CHANGELOG.md', new RegExp(`^## ${V}`, 'm')],
];

/** Symbolic carriers follow a numeric carrier instead of duplicating it. */
export const CARRIER_REFERENCES = [
  ['ruby/ace-id.gemspec', /spec\.version = AceID::VERSION/],
];

/** Records of past releases: they keep the number of their release. */
export const HISTORICAL = [
  'CHANGELOG.md',
  'dart/CHANGELOG.md',
  'flutter/CHANGELOG.md',
  'ruby/CHANGELOG.md',
  'kmp/CHANGELOG.md',
  'jvm/CHANGELOG.md',
  'RELEASE-CHECKLIST.md',
  'SUPPORT.md',
  'docs/BENCHMARK-REPORT.md',
  'docs/CONFORMANCE-REPORT.md',
  'docs/MIGRATION-',
  'docs/ROADMAP.md',
  'docs/SECURITY-ARCHITECTURE.md',
  'docs/SECURITY-AUDIT-REPORT.md',
  'examples/vite-react/main.tsx',
  'scripts/benchmark.mjs',
  // Test titles name the release that introduced the behaviour.
  'test/',
];

/** Lines that link to a historical record. */
const HISTORICAL_LINK = /docs\/MIGRATION-/;

const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** @param {string[]} files tracked paths  @param {(path: string) => string} read */
export function checkVersions(files, read) {
  const version = JSON.parse(read('package.json')).version;
  const problems = [];

  for (const [file, pattern] of CARRIERS) {
    let text;
    try {
      text = read(file);
    } catch {
      problems.push(`${file}: missing, but listed as a version carrier`);
      continue;
    }
    const match = pattern.exec(text);
    if (!match) {
      problems.push(`${file}: no version matches ${pattern}`);
    } else if (match[1] !== version) {
      problems.push(`${file}: has ${match[1]}, expected ${version}`);
    }
  }
  for (const [file, pattern] of CARRIER_REFERENCES) {
    let text;
    try { text = read(file); } catch {
      problems.push(`${file}: missing, but listed as a symbolic version carrier`);
      continue;
    }
    if (!pattern.test(text)) problems.push(`${file}: missing symbolic version reference`);
  }

  // Everything released before, taken from the changelog. The major and minor
  // of 0.x releases are distinctive enough not to hit dependency versions.
  const earlier = [...read('CHANGELOG.md').matchAll(new RegExp(`^## \\[${V}\\]`, 'gm'))]
    .map((match) => match[1])
    .filter((released) => released !== version);
  if (earlier.length === 0) {
    problems.push('CHANGELOG.md: no earlier release found to look for');
    return { version, problems };
  }
  const stale = new RegExp(`(?<![\\d.])(?:${earlier.map(escape).join('|')})(?![\\d.]*\\d)`);
  for (const file of files) {
    if (HISTORICAL.some((prefix) => file.startsWith(prefix)) || file === 'package-lock.json') {
      continue;
    }
    const text = read(file);
    if (text.includes('\0')) continue;
    text.split('\n').forEach((line, index) => {
      if (stale.test(line) && !HISTORICAL_LINK.test(line)) {
        problems.push(`${file}:${index + 1}: mentions an earlier release: ${line.trim().slice(0, 120)}`);
      }
    });
  }
  return { version, problems };
}

/** The published root manifest must describe the same package as php/. */
export function checkComposer(read) {
  const root = JSON.parse(read('composer.json'));
  const php = JSON.parse(read('php/composer.json'));
  const problems = [];
  for (const key of ['name', 'type', 'license', 'require', 'suggest']) {
    if (JSON.stringify(root[key]) !== JSON.stringify(php[key])) {
      problems.push(`composer.json: "${key}" differs from php/composer.json`);
    }
  }
  const expected = Object.fromEntries(
    Object.entries(php.autoload['psr-4']).map(([namespace, path]) => [namespace, `php/${path}`]),
  );
  if (JSON.stringify(root.autoload) !== JSON.stringify({ 'psr-4': expected })) {
    problems.push('composer.json: "autoload" does not point at the php/composer.json classes');
  }
  return problems;
}

/** CI must run at the exact minimum SDK that each pubspec promises. */
export function checkFloors(read) {
  const problems = [];
  for (const [pubspec, key, workflow, matrix] of [
    ['dart/pubspec.yaml', 'sdk', '.github/workflows/dart.yml', 'sdk'],
    ['flutter/pubspec.yaml', 'flutter', '.github/workflows/flutter.yml', 'flutter-version'],
  ]) {
    const floor = new RegExp(`^  ${key}: '>=${V}`, 'm').exec(read(pubspec))?.[1];
    const entries = [...read(workflow).matchAll(new RegExp(`^ +${matrix}: \\[(.*)\\]$`, 'gm'))];
    if (!floor || entries.length === 0) {
      problems.push(`${pubspec}: no minimum version, or no matrix in ${workflow}`);
    } else if (!entries.every((entry) => entry[1].includes(`'${floor}'`))) {
      problems.push(`${workflow}: does not run at the minimum ${floor} of ${pubspec}`);
    }
  }
  return problems;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const read = (path) => readFileSync(join(root, path), 'utf8');
  const files = execFileSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8' })
    .split('\0')
    .filter(Boolean);
  const { version, problems } = checkVersions(files, read);
  problems.push(...checkComposer(read), ...checkFloors(read));
  if (problems.length > 0) {
    for (const problem of problems) {
      console.error(process.env.GITHUB_ACTIONS ? `::error::${problem}` : `✗ ${problem}`);
    }
    process.exit(1);
  }
  console.log(`Version ${version} is consistent across ${CARRIERS.length + CARRIER_REFERENCES.length + 1} carriers.`);
}
