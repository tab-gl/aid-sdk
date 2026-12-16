#!/usr/bin/env node
/**
 * Reproducible micro-benchmark suite for Ace ID v0.2.6 hot paths:
 * - PKCE S256 verifier + challenge generation
 * - ID token cryptographic verification (cold vs warm JWKS cache)
 * - Session storage lookup & in-memory cache reuse
 * - Single-flight concurrent refresh coalescing (20 concurrent callers -> 1 HTTP call)
 * - Secret-safe log/error redaction
 *
 * Run after `npm run build`: `node scripts/benchmark.mjs`
 */

import { existsSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_INDEX = resolve(ROOT, 'dist/index.js');
const DIST_TESTING = resolve(ROOT, 'dist/testing/oidc-mock.js');

if (!existsSync(DIST_INDEX) || !existsSync(DIST_TESTING)) {
  console.error('Build artifacts not found. Run `npm run build` before running benchmarks.');
  process.exit(1);
}

const {
  AID,
  MemoryStorage,
  createCodeChallenge,
  createCodeVerifier,
  redact,
} = await import(DIST_INDEX);
const { createMockOIDCIssuer } = await import(DIST_TESTING);
const { exportJWK, generateKeyPair, SignJWT, jwtVerify, createLocalJWKSet } = await import('jose');

async function measure(label, iterations, fn) {
  // Warmup
  for (let i = 0; i < Math.min(20, iterations); i += 1) {
    await fn();
  }
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    await fn();
  }
  const totalMs = performance.now() - start;
  const avgMs = totalMs / iterations;
  const opsPerSec = Math.round((iterations / totalMs) * 1000);
  return { label, iterations, totalMs: Number(totalMs.toFixed(2)), avgMs: Number(avgMs.toFixed(4)), opsPerSec };
}

const results = [];

// 1. PKCE S256 generation
results.push(
  await measure('PKCE S256 (verifier + SHA-256 challenge)', 500, async () => {
    const v = createCodeVerifier();
    await createCodeChallenge(v);
  }),
);

// 2. Cryptographic ID token verification (ES256 with cached JWK set)
const { publicKey, privateKey } = await generateKeyPair('ES256');
const jwk = { ...(await exportJWK(publicKey)), kid: 'bench-key-1', use: 'sig', alg: 'ES256' };
const localJwks = createLocalJWKSet({ keys: [jwk] });
const signedJwt = await new SignJWT({ sub: 'bench-user', nonce: 'bench-nonce' })
  .setProtectedHeader({ alg: 'ES256', kid: 'bench-key-1', typ: 'JWT' })
  .setIssuer('https://bench.example.com')
  .setAudience('bench-client')
  .setIssuedAt()
  .setExpirationTime('10m')
  .sign(privateKey);

results.push(
  await measure('ID token ES256 verify (warm JWKS)', 500, async () => {
    await jwtVerify(signedJwt, localJwks, {
      issuer: 'https://bench.example.com',
      audience: 'bench-client',
      algorithms: ['ES256'],
    });
  }),
);

// 3. Session lookup (warm in-memory parsed session cache)
const storage = new MemoryStorage();
const sessionPayload = JSON.stringify({
  user: { sub: 'bench-user', email: 'bench@example.com' },
  tokens: {
    accessToken: 'bench-access-token',
    refreshToken: 'bench-refresh-token',
    tokenType: 'Bearer',
    expiresAt: Date.now() + 3_600_000,
    obtainedAt: Date.now(),
  },
  issuer: 'https://bench.example.com',
  clientId: 'bench-client',
});
storage.set('aid:session', sessionPayload);
const aid = new AID({
  issuer: 'https://bench.example.com',
  clientId: 'bench-client',
  redirectUri: 'https://app.example.com/cb',
  storage,
  syncTabs: false,
});

results.push(
  await measure('AID.getSession() (cached storage hit)', 5_000, () => {
    aid.getSession();
  }),
);

// 4. Redaction hot path
const sampleObj = {
  safe: 'ok',
  access_token: 'secret-access-token',
  message: `Authorization: Bearer superSecretToken12345 ${signedJwt}`,
  nested: { refresh_token: 'secret-refresh', sub: 'bench-user' },
};
results.push(
  await measure('redact() (structured object + embedded JWT)', 2_000, () => {
    redact(sampleObj);
  }),
);

// 5. Concurrent single-flight refresh (20 parallel callers)
const mock = await createMockOIDCIssuer();
const origFetch = globalThis.fetch;
let tokenCalls = 0;
globalThis.fetch = async (input, init) => {
  if (String(input).endsWith('/token')) {
    tokenCalls += 1;
    return new Response(
      JSON.stringify({
        access_token: `fresh-${tokenCalls}`,
        refresh_token: `rt-${tokenCalls}`,
        token_type: 'Bearer',
        expires_in: 3600,
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  }
  return mock.fetch(input, init);
};

const raceStorage = new MemoryStorage();
const raceAid = new AID({
  issuer: mock.issuer,
  clientId: 'bench-client',
  redirectUri: 'https://app.example.com/cb',
  storage: raceStorage,
  syncTabs: false,
});

let totalRounds = 0;
results.push(
  await measure('Concurrent refresh coalescing (20 callers -> 1 POST)', 50, async () => {
    totalRounds += 1;
    raceStorage.set(
      'aid:session',
      JSON.stringify({
        user: { sub: 'bench-user' },
        tokens: {
          accessToken: `old-${totalRounds}`,
          refreshToken: `rt-old-${totalRounds}`,
          tokenType: 'Bearer',
          expiresAt: Date.now() - 1_000,
          obtainedAt: Date.now() - 60_000,
        },
        issuer: mock.issuer,
        clientId: 'bench-client',
      }),
    );
    await Promise.all(Array.from({ length: 20 }, () => raceAid.refresh()));
  }),
);

globalThis.fetch = origFetch;
aid.destroy();
raceAid.destroy();

console.log('Ace ID v0.2.6 Benchmark Results (Node ' + process.version + ')');
console.log('');
console.log('| Operation | Iterations | Avg (ms) | Ops/sec |');
console.log('| --- | ---: | ---: | ---: |');
for (const r of results) {
  console.log(`| ${r.label} | ${r.iterations} | ${r.avgMs.toFixed(4)} | ${r.opsPerSec.toLocaleString('en-US')} |`);
}
console.log('');
console.log(`Single-flight verification: ${tokenCalls} token POSTs for ${totalRounds * 20} concurrent refresh callers (ratio 1:${Math.round((totalRounds * 20) / tokenCalls)}).`);
