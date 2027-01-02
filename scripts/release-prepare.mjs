#!/usr/bin/env node
/**
 * Atomically prepare every coordinated version carrier for a release.
 *
 *   node scripts/release-prepare.mjs 0.3.0
 *   node scripts/release-prepare.mjs 0.3.0 --dry-run
 *
 * Changelogs receive a new heading while their historical entries remain
 * intact. Add release notes before publishing; no git commit is created.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CARRIERS } from './check-versions.mjs';

const SEMVER = /^\d+\.\d+\.\d+$/;
const CHANGELOGS = new Set([
  'CHANGELOG.md', 'dart/CHANGELOG.md', 'flutter/CHANGELOG.md',
  'ruby/CHANGELOG.md', 'kmp/CHANGELOG.md', 'jvm/CHANGELOG.md',
]);

function globalPattern(pattern) {
  return new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
}

function replaceVersion(text, pattern, version, file) {
  let matches = 0;
  const result = text.replace(globalPattern(pattern), (match, captured) => {
    if (typeof captured !== 'string' || !SEMVER.test(captured)) return match;
    matches += 1;
    return match.replace(captured, version);
  });
  if (matches === 0) throw new Error(`${file}: no version carrier matches ${pattern}`);
  return result;
}

function addChangelogHeading(text, file, version, date) {
  const heading = file === 'CHANGELOG.md' ? `## [${version}]` : `## ${version}`;
  if (text.includes(`${heading} -`)) return text;
  const firstHeading = text.search(/^## /m);
  const entry = `${heading} - ${date}\n\n### Changed\n- Release ${version}; add release notes before publishing.\n\n`;
  return firstHeading >= 0
    ? `${text.slice(0, firstHeading)}${entry}${text.slice(firstHeading)}`
    : `${entry}${text}`;
}

/** Return all updated file contents without touching the workspace. */
export function prepareVersion(read, version, date = new Date().toISOString().slice(0, 10)) {
  if (!SEMVER.test(version)) throw new Error('Version must be a numeric semantic version (for example 0.3.0)');
  const contents = new Map();
  const get = (file) => {
    if (!contents.has(file)) contents.set(file, read(file));
    return contents.get(file);
  };
  const set = (file, text) => contents.set(file, text);

  const manifest = get('package.json');
  const parsed = JSON.parse(manifest);
  if (typeof parsed.version !== 'string') throw new Error('package.json is missing its version');
  set('package.json', manifest.replace(/("version"\s*:\s*")\d+\.\d+\.\d+(")/, `$1${version}$2`));

  for (const file of CHANGELOGS) set(file, addChangelogHeading(get(file), file, version, date));
  for (const [file, pattern] of CARRIERS) {
    if (CHANGELOGS.has(file)) continue;
    set(file, replaceVersion(get(file), pattern, version, file));
  }

  // Verify every carrier against the proposed contents before returning any
  // writes. This catches a missed carrier without leaving a half-edited tree.
  for (const [file, pattern] of CARRIERS) {
    const match = pattern.exec(get(file));
    if (!match || match[1] !== version) {
      throw new Error(`${file}: proposed version does not satisfy ${pattern}`);
    }
  }
  return contents;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const dryRun = args.includes('--dry-run');
  const version = args.find((arg) => !arg.startsWith('--'));
  if (!version) {
    console.error('Usage: node scripts/release-prepare.mjs <version> [--dry-run]');
    process.exit(1);
  }
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  try {
    const contents = prepareVersion((file) => readFileSync(join(root, file), 'utf8'), version);
    if (!dryRun) {
      for (const [file, text] of contents) writeFileSync(join(root, file), text);
    }
    console.log(`${dryRun ? 'Prepared' : 'Updated'} ${contents.size} files for ${version}${dryRun ? ' (dry run)' : ''}.`);
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  }
}
