#!/usr/bin/env node
/**
 * Secret-safe CLI diagnostic helper for Ace ID configuration & OIDC issuer checks.
 *
 * Usage:
 *   node scripts/diagnose.mjs --issuer https://id.example.com --client-id my-app --redirect-uri https://app.example.com/cb [--offline] [--json]
 *
 * Never prints secrets, client secrets, tokens, or raw URL query strings.
 */

import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DIST_DIAG = resolve(ROOT, 'dist/diagnostics.js');
const DIST_INDEX = resolve(ROOT, 'dist/index.js');

function parseArgs(argv) {
  const args = { offline: false, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--help' || token === '-h') args.help = true;
    else if (token === '--offline') args.offline = true;
    else if (token === '--json') args.json = true;
    else if (token === '--issuer') args.issuer = argv[++i];
    else if (token === '--client-id') args.clientId = argv[++i];
    else if (token === '--redirect-uri') args.redirectUri = argv[++i];
    else if (token === '--scope') args.scope = argv[++i];
    else if (token === '--timeout-ms') args.timeoutMs = Number(argv[++i]);
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));

if (args.help || (!args.issuer && !args.clientId && !args.redirectUri)) {
  console.log(`Ace ID Secret-Safe Diagnostics CLI

Usage:
  node scripts/diagnose.mjs \\
    --issuer https://id.example.com \\
    --client-id my-client \\
    --redirect-uri https://app.example.com/auth/callback \\
    [--scope "openid profile email"] \\
    [--timeout-ms 10000] \\
    [--offline] [--json]
`);
  process.exit(args.help ? 0 : 1);
}

if (!existsSync(DIST_DIAG) || !existsSync(DIST_INDEX)) {
  console.error('Build artifacts not found. Run `npm run build` before running diagnostics.');
  process.exit(1);
}

const { diagnoseAID } = await import(DIST_DIAG);
const { validateAIDConfig, redact, redactUrl } = await import(DIST_INDEX);

const config = {
  issuer: args.issuer ?? '',
  clientId: args.clientId ?? '',
  redirectUri: args.redirectUri ?? '',
  ...(args.scope ? { scope: args.scope } : {}),
};

const report = args.offline
  ? validateAIDConfig(config)
  : await diagnoseAID({
      ...config,
      ...(Number.isFinite(args.timeoutMs) && args.timeoutMs > 0
        ? { requestTimeoutMs: args.timeoutMs }
        : {}),
    });

const safeOutput = redact({
  mode: args.offline ? 'offline' : 'live',
  issuer: args.issuer ? redactUrl(args.issuer) : '',
  redirectUri: args.redirectUri ? redactUrl(args.redirectUri) : '',
  ok: report.ok,
  summary: report.summary,
  checks: report.checks,
  ...(report.capabilities ? { capabilities: report.capabilities } : {}),
});

if (args.json) {
  console.log(JSON.stringify(safeOutput, null, 2));
} else {
  console.log(`Ace ID Diagnostics (${safeOutput.mode}) — ${safeOutput.ok ? 'PASS' : 'FAIL'}`);
  console.log(`  Issuer:       ${safeOutput.issuer}`);
  console.log(`  Redirect URI: ${safeOutput.redirectUri}`);
  console.log(`  Summary:      ${safeOutput.summary}`);
  for (const check of safeOutput.checks) {
    const badge = check.status === 'pass' ? 'PASS' : check.status === 'warn' ? 'WARN' : 'FAIL';
    console.log(`  [${badge}] ${check.name}: ${check.message}`);
  }
}

process.exit(report.ok ? 0 : 1);
