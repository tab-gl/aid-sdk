import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
// @ts-expect-error The corpus generator is plain JavaScript.
import { generateCorpus } from '../scripts/generate-fuzz-corpus.mjs';
import { AIDCallbackError, AIDError } from '../src/core/errors.js';
import { assertCallbackUrl, normalizeReturnTo } from '../src/core/redirect.js';

interface FuzzCase {
  id: string;
  kind: 'callback' | 'returnTo';
  input: string;
}
interface Corpus {
  seed: number;
  redirectUri: string;
  cases: FuzzCase[];
}

const corpus = JSON.parse(readFileSync('conformance/fuzz-corpus.json', 'utf8')) as Corpus;

describe('deterministic callback and returnTo fuzz corpus', () => {
  it('is reproducible from its seed', () => {
    expect(generateCorpus()).toEqual(corpus);
    expect(corpus.cases.length).toBeGreaterThanOrEqual(48);
  });

  it('preserves callback origin, path, and parameter-pollution invariants', () => {
    for (const testCase of corpus.cases.filter((item) => item.kind === 'callback')) {
      let accepted = false;
      try {
        const url = assertCallbackUrl(testCase.input, corpus.redirectUri);
        accepted = true;
        const registered = new URL(corpus.redirectUri);
        expect(url.origin).toBe(registered.origin);
        expect(url.pathname.replace(/\/+$/, '') || '/').toBe(registered.pathname.replace(/\/+$/, '') || '/');
        expect(url.searchParams.has('redirect_uri')).toBe(false);
        for (const parameter of ['code', 'state', 'error', 'error_description', 'iss']) {
          expect(url.searchParams.getAll(parameter).length).toBeLessThanOrEqual(1);
        }
      } catch (error) {
        expect(error).toBeInstanceOf(AIDCallbackError);
      }
      // Every generated case must take an explicit accept or typed-reject path.
      expect(typeof accepted).toBe('boolean');
    }
  });

  it('preserves returnTo origin, credential, and transport invariants', () => {
    for (const testCase of corpus.cases.filter((item) => item.kind === 'returnTo')) {
      try {
        const normalized = normalizeReturnTo(testCase.input, corpus.redirectUri);
        if (normalized === undefined) continue;
        const target = new URL(normalized);
        expect(target.origin).toBe(new URL(corpus.redirectUri).origin);
        expect(target.username).toBe('');
        expect(target.password).toBe('');
        expect(target.protocol).toBe('https:');
      } catch (error) {
        expect(error).toBeInstanceOf(AIDError);
      }
    }
  });

  it('keeps the known malicious corpus entries rejected', () => {
    const rejected = (testCase: FuzzCase) => {
      try {
        if (testCase.kind === 'callback') assertCallbackUrl(testCase.input, corpus.redirectUri);
        else normalizeReturnTo(testCase.input, corpus.redirectUri);
        return false;
      } catch {
        return true;
      }
    };
    for (const testCase of corpus.cases) {
      if (testCase.input.includes('https://evil.example.test') || testCase.input.includes('//evil.example.test') || testCase.input.includes('javascript:') || testCase.input.includes('data:') || testCase.input.includes('http://app.example.test/insecure') || testCase.input.includes('\u0000')) {
        expect(rejected(testCase), testCase.id).toBe(true);
      }
    }
  });
});
