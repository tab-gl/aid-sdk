import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
// @ts-expect-error The script is plain JavaScript.
import { CARRIERS, checkComposer, checkFloors, checkVersions } from '../scripts/check-versions.mjs';

const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
const read = (path: string) => readFileSync(path, 'utf8');
const { version } = JSON.parse(read('package.json')) as { version: string };

/** The repository with some files replaced. */
const reader = (changed: Record<string, string>) => (path: string) => changed[path] ?? read(path);

describe('version gate', () => {
  it('accepts the repository', () => {
    expect(checkVersions(files, read).problems).toEqual([]);
    expect(checkComposer(read)).toEqual([]);
    expect(checkFloors(read)).toEqual([]);
  });

  it.each(CARRIERS as [string, RegExp][])('fails when %s is left behind (%s)', (file, pattern) => {
    const text = read(file);
    const stale = text.replace(pattern, (match) => match.replace(version, '9.9.9'));
    expect(stale).not.toBe(text);
    const { problems } = checkVersions([], reader({ [file]: stale }));
    expect(problems).toEqual([`${file}: has 9.9.9, expected ${version}`]);
  });

  it('fails when a carrier loses its version', () => {
    const { problems } = checkVersions([], reader({ 'go/types.go': 'package aceid\n' }));
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('go/types.go: no version matches');
  });

  it('fails on an earlier release in a live file, not in a historical one', () => {
    const line = 'install 0.2.6\n';
    const changed = { 'php/README.md': line, 'test/v026-features.test.ts': line };
    const { problems } = checkVersions(Object.keys(changed), reader(changed));
    expect(problems).toEqual(['php/README.md:1: mentions an earlier release: install 0.2.6']);
  });

  it('fails when the two Composer manifests drift apart', () => {
    const manifest = JSON.parse(read('php/composer.json')) as { require: Record<string, string> };
    manifest.require['ext-mbstring'] = '*';
    expect(checkComposer(reader({ 'php/composer.json': JSON.stringify(manifest) }))).toEqual([
      'composer.json: "require" differs from php/composer.json',
    ]);
  });

  it('fails when CI stops running at the minimum Dart version', () => {
    const lowered = read('dart/pubspec.yaml').replace("'>=3.4.0", "'>=3.3.0");
    expect(checkFloors(reader({ 'dart/pubspec.yaml': lowered }))).toEqual([
      '.github/workflows/dart.yml: does not run at the minimum 3.3.0 of dart/pubspec.yaml',
    ]);
  });
});
