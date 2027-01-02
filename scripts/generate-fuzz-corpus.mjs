#!/usr/bin/env node
/**
 * Generate the deterministic callback/redirect security corpus.
 *
 * The corpus is intentionally data, rather than a collection of ad-hoc test
 * strings. `test/redirect-fuzz.test.ts` checks the generation invariant and
 * exercises the same URL validation boundaries used by handleCallback.
 */
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REDIRECT = 'https://app.example.test/auth/callback';
const SEED = 0xace0d5;

function randomGenerator(seed) {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

export function generateCorpus() {
  const random = randomGenerator(SEED);
  const cases = [
    { kind: 'callback', input: `${REDIRECT}?code=ok&state=ok` },
    { kind: 'callback', input: 'https://evil.example.test/auth/callback?code=x&state=y' },
    { kind: 'callback', input: `${REDIRECT}?code=one&code=two&state=x` },
    { kind: 'callback', input: `${REDIRECT}?code=x&state=y&redirect_uri=https://evil.example.test` },
    { kind: 'callback', input: 'https://user:pass@app.example.test/auth/callback?code=x&state=y' },
    { kind: 'callback', input: `${REDIRECT}?code=x&state=y\u0000` },
    { kind: 'returnTo', input: '/dashboard' },
    { kind: 'returnTo', input: 'https://app.example.test/settings?tab=security' },
    { kind: 'returnTo', input: 'https://evil.example.test/steal' },
    { kind: 'returnTo', input: '//evil.example.test/steal' },
    { kind: 'returnTo', input: 'javascript:alert(1)' },
    { kind: 'returnTo', input: 'https://user:pass@app.example.test/private' },
    { kind: 'returnTo', input: '/dash\u0000board' },
  ];
  const hosts = ['app.example.test', 'evil.example.test', 'localhost', '127.0.0.1'];
  const paths = ['/auth/callback', '/other', '/auth/callback/', '/dashboard', '/a b', '/%2e%2e/'];
  const queries = ['', '?code=x&state=y', '?code=x&code=y&state=z', '?error=login_required&state=x', '?state=x&iss=one&iss=two', '?code=x&state=y&redirect_uri=https://evil.test'];
  const returnTargets = ['dashboard', '/settings', '../outside', 'https://app.example.test/a?b=c', 'http://app.example.test/insecure', 'data:text/html,x', 'https://user@app.example.test/x', '\\evil.example.test\\x', 'https://app.example.test/\n'];
  for (let index = 0; index < 48; index += 1) {
    const host = hosts[Math.floor(random() * hosts.length)];
    const path = paths[Math.floor(random() * paths.length)];
    const query = queries[Math.floor(random() * queries.length)];
    const scheme = random() > 0.2 ? 'https' : 'http';
    cases.push({ kind: 'callback', input: `${scheme}://${host}${path}${query}` });
    cases.push({ kind: 'returnTo', input: returnTargets[Math.floor(random() * returnTargets.length)] });
  }
  return {
    seed: SEED,
    redirectUri: REDIRECT,
    cases: cases.map((testCase, index) => ({ id: `fuzz-${String(index + 1).padStart(3, '0')}`, ...testCase })),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  writeFileSync(join(root, 'conformance/fuzz-corpus.json'), `${JSON.stringify(generateCorpus(), null, 2)}\n`);
  console.log('Wrote conformance/fuzz-corpus.json');
}
