#!/usr/bin/env node
/**
 * Proves that the tests of the ID token verification detect a missing check.
 *
 *   node scripts/check-mutations.mjs dart
 *   node scripts/check-mutations.mjs php
 *
 * Each mutation removes one check from the source, runs the tests, and has to
 * make the named forgery succeed: the test must fail because the SDK accepted
 * the token, not because of another error. The source is restored afterwards.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Run `command` in the directory of one SDK. */
function run(directory, command, args) {
  const result = spawnSync(command, args, { cwd: join(root, directory), encoding: 'utf8', maxBuffer: 1 << 26 });
  if (result.error) throw result.error;
  return result;
}

/** @returns {Map<string, string>} the error text of each failed test, or '' for a passed one. */
function dartTests() {
  const names = new Map();
  const results = new Map();
  const { stdout, stderr } = run('dart', 'dart', ['test', 'test/jwt_test.dart', '--reporter', 'json']);
  for (const line of stdout.split('\n')) {
    if (!line.startsWith('{')) continue;
    const event = JSON.parse(line);
    if (event.type === 'testStart') names.set(event.test.id, event.test.name);
    if (event.type === 'error') results.set(names.get(event.testID), event.error);
    if (event.type === 'testDone' && !event.hidden && event.result === 'success') results.set(names.get(event.testID), '');
  }
  if (results.size === 0) throw new Error(`the tests did not run: ${stdout}${stderr}`);
  return results;
}

/** @returns {Map<string, string>} as above. */
function phpTests() {
  const report = join(mkdtempSync(join(tmpdir(), 'mutations-')), 'junit.xml');
  const { stdout, stderr } = run('php', 'php', ['vendor/bin/phpunit', '--filter', 'JwtTest', '--log-junit', report]);
  const results = new Map();
  const unescape = (text) =>
    text.replace(/&(quot|apos|lt|gt|amp|#\d+);/g, (_, name) =>
      name[0] === '#' ? String.fromCodePoint(Number(name.slice(1))) : { quot: '"', apos: "'", lt: '<', gt: '>', amp: '&' }[name]);
  let xml = '';
  try {
    xml = readFileSync(report, 'utf8');
  } catch {
    // Reported below, with the output.
  }
  for (const [, attributes, body = ''] of xml.matchAll(/<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g)) {
    const name = unescape(/ name="([^"]*)"/.exec(attributes)[1]);
    results.set(name, /<(failure|error)\b/.test(body) ? unescape(body) : '');
  }
  if (results.size === 0) throw new Error(`the tests did not run: ${stdout}${stderr}`);
  return results;
}

const DART_REJECTS = 'rejects a signature that does not match the algorithm';
const DART_ALTERED = 'verifies an unaltered token only';
const phpRejects = (name) => `testRejectsSignaturesThatDoNotMatchTheAlgorithm with data set "${name}"`;
const phpAltered = (name) => `testVerifiesEveryAlgorithmAndRejectsAlteredTokens with data set "${name}"`;

export const SDKS = {
  dart: {
    source: 'dart/lib/src/internal/signature.dart',
    tests: dartTests,
    // A future that should have failed gave the claims of the token instead.
    accepted: /emitted/,
    mutations: [
      {
        check: 'PSS salt as long as the hash',
        from: '_unused, digest.digestSize)',
        to: '_unused, 0)',
        forgery: `${DART_REJECTS} PS256 without a salt`,
      },
      {
        check: 'PSS verification',
        from: 'return signer.verifySignature(signingInput, PSSSignature(signature));',
        to: 'return true;',
        forgery: `${DART_REJECTS} PS256 header on a PKCS #1 v1.5 signature`,
      },
      {
        check: 'strict PKCS #1 v1.5 encoding',
        from: 'if (encoded.length != _digestPrefixLength + digest.digestSize) {',
        to: 'if (encoded.isEmpty) {',
        forgery: `${DART_REJECTS} RS256 without the NULL parameter and with a different hash`,
      },
      {
        check: 'smallest RSA exponent',
        from: 'exponent < BigInt.from(3) ||',
        to: '',
        forgery: 'rejects a token forged with an unsafe key RSA exponent 1',
      },
      {
        check: 'EC key on its curve',
        from: 'if (!onCurve) {',
        to: 'if (!onCurve && x.isEmpty) {',
        forgery: 'rejects a token forged with an unsafe key EC point of order 2 that is not on the curve',
      },
      {
        check: 'Ed25519 verification',
        from: 'return DartEd25519().verify(',
        to: 'return signature.isNotEmpty || await DartEd25519().verify(',
        forgery: `${DART_ALTERED} EdDSA`,
      },
    ],
  },
  php: {
    source: 'php/src/Jwt/SignatureVerifier.php',
    tests: phpTests,
    // The expected exception did not come, so the token was accepted.
    accepted: /exception of type .* is thrown/,
    mutations: [
      {
        check: 'PSS salt as long as the hash',
        from: 'RSA::disableSaltLengthDiscovery();',
        to: '',
        forgery: phpRejects('PS256 without a salt'),
      },
      {
        check: 'PSS padding for PS256',
        from: '->withPadding(RSA::SIGNATURE_PSS)',
        to: '->withPadding(RSA::SIGNATURE_PKCS1)',
        forgery: phpRejects('PS256 header on a PKCS #1 v1.5 signature'),
      },
      {
        check: 'PKCS #1 v1.5 padding for RS256',
        from: '->withPadding(RSA::SIGNATURE_PKCS1)',
        to: '->withPadding(RSA::SIGNATURE_PSS)',
        forgery: phpRejects('RS256 header on a PSS signature'),
      },
      {
        check: 'Ed25519 verification',
        from: "&& self::ecKey($jwk, 'Ed25519')->verify($signingInput, $signature)",
        to: '',
        forgery: phpAltered('EdDSA'),
      },
    ],
  },
};

function main() {
  const name = process.argv[2];
  const sdk = SDKS[name];
  if (!sdk) {
    console.error('Usage: node scripts/check-mutations.mjs dart|php');
    return 2;
  }
  const path = join(root, sdk.source);
  const original = readFileSync(path, 'utf8');

  const before = sdk.tests();
  const broken = [...before].filter(([, error]) => error);
  if (broken.length > 0) {
    console.error(`The tests fail without a mutation:\n${broken.map(([test, error]) => `${test}: ${error}`).join('\n')}`);
    return 1;
  }

  const problems = [];
  try {
    for (const { check, from, to, forgery } of sdk.mutations) {
      if (original.split(from).length !== 2) {
        problems.push(`${check}: ${sdk.source} does not contain this exactly once: ${from}`);
      } else if (!before.has(forgery)) {
        problems.push(`${check}: there is no test "${forgery}"`);
      } else {
        writeFileSync(path, original.replace(from, () => to));
        const result = sdk.tests().get(forgery);
        if (result && sdk.accepted.test(result)) {
          console.log(`✓ without "${check}" the forgery succeeds and the test fails: ${forgery}`);
        } else {
          problems.push(`${check}: "${forgery}" ${result ? `failed for another reason: ${result.slice(0, 600)}` : 'still passed'}`);
        }
      }
    }
  } finally {
    writeFileSync(path, original);
  }
  for (const problem of problems) console.error(`✗ ${problem}`);
  return problems.length > 0 ? 1 : 0;
}

process.exitCode = main();
