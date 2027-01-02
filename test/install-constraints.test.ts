import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
// @ts-expect-error The checker is plain JavaScript.
import { checkInstallConstraints } from '../docs/ci/check-install-constraints.mjs';

const read = (path: string) => readFileSync(path, 'utf8');
const version = JSON.parse(read('package.json')).version as string;

describe('install constraint gate', () => {
  it('accepts the repository metadata offline', async () => {
    const result = await checkInstallConstraints(read);
    expect(result.problems).toEqual([]);
    expect(result.constraints).toBeGreaterThanOrEqual(1);
  });

  it('rejects a stale pinned README constraint', async () => {
    const changed = (path: string) => path === 'README.md'
      ? read(path).replace(`npm install ace-id@${version}`, 'npm install ace-id@9.9.9')
      : read(path);
    const result = await checkInstallConstraints(changed);
    expect(result.problems).toContain(`README.md: npm constraint 9.9.9 does not match ${version}`);
  });

  it('resolves pinned constraints in online mode', async () => {
    const result = await checkInstallConstraints(read, {
      online: true,
      fetchImpl: async () => ({ ok: true, json: async () => ({ versions: { [version]: {} } }) }),
    });
    expect(result.problems).toEqual([]);
  });

  it('reports a version missing from the registry', async () => {
    const result = await checkInstallConstraints(read, {
      online: true,
      fetchImpl: async () => ({ ok: true, json: async () => ({ versions: {} }) }),
    });
    expect(result.problems.some((problem: string) => problem.includes('registry does not contain'))).toBe(true);
  });

  it('can explicitly allow an unpublished pre-release version', async () => {
    const result = await checkInstallConstraints(read, {
      online: true,
      allowUnpublished: true,
      fetchImpl: async () => ({ ok: true, json: async () => ({ versions: {} }) }),
    });
    expect(result.problems).toEqual([]);
    expect(result.warnings.some((warning: string) => warning.includes('allowed before publication'))).toBe(true);
  });
});
