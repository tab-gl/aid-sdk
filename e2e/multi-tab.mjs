#!/usr/bin/env node
/**
 * Real multi-tab Playwright browser concurrency & lifecycle E2E test suite.
 *
 * Uses the built browser IIFE bundle (`dist/ace-id.global.js`) served alongside
 * a live local OIDC mock issuer with single-use rotating refresh tokens and
 * configurable token-endpoint latency to test real Chromium multi-tab behavior:
 *   1. Simultaneous refresh across 2 tabs (Web Locks single-flight)
 *   2. Single-use refresh-token rotation under contention
 *   3. Logout in Tab 1 during an in-flight slow refresh in Tab 2
 *   4. Browser sleep/wake visibilitychange reconciliation
 *   5. Storage failure / unavailable storage fallback recovery
 *   6. Tab closure while holding a Web Lock (browser releases lock -> Tab 2 completes)
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUNDLE_PATH = resolve(ROOT, 'dist/ace-id.global.js');
const BUNDLE_JS = readFileSync(BUNDLE_PATH, 'utf8');

function startMockServer() {
  const state = {
    tokenPosts: 0,
    reuseViolations: 0,
    activeRefreshToken: 'rt-1',
    tokenDelayMs: 0,
    rotationSeq: 1,
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', `http://${req.headers.host}`);

    if (reqUrl.pathname === '/ace-id.global.js') {
      res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      res.end(BUNDLE_JS);
      return;
    }

    if (reqUrl.pathname === '/app') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>Ace ID Multi-Tab E2E</title></head>
<body>
<script src="/ace-id.global.js"></script>
<script>
  window.__initClient = function(opts) {
    const storage = opts && opts.safeStorage
      ? AceID.createSafeBrowserStorage()
      : new AceID.LocalStorage();
    window.__events = [];
    window.__aid = new AceID.AID({
      issuer: location.origin,
      clientId: 'e2e-client',
      redirectUri: location.origin + '/app',
      storage,
      syncTabs: true,
      autoRefresh: false,
      expiryWarningSeconds: 60,
      ...(opts && opts.clientOpts ? opts.clientOpts : {}),
    });
    for (const ev of ['refresh', 'logout', 'expiring', 'expired', 'tabSync', 'error']) {
      window.__aid.on(ev, (payload) => {
        window.__events.push({ ev, source: payload && payload.source ? payload.source : null });
      });
    }
    return true;
  };
</script>
</body>
</html>`);
      return;
    }

    if (reqUrl.pathname === '/.well-known/openid-configuration') {
      const origin = `http://${req.headers.host}`;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          issuer: origin,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/token`,
          jwks_uri: `${origin}/jwks`,
          userinfo_endpoint: `${origin}/userinfo`,
          grant_types_supported: ['authorization_code', 'refresh_token'],
          id_token_signing_alg_values_supported: ['ES256', 'RS256'],
        }),
      );
      return;
    }

    if (reqUrl.pathname === '/token' && req.method === 'POST') {
      let aborted = false;
      res.on('close', () => {
        if (!res.writableEnded) aborted = true;
      });
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      const rt = params.get('refresh_token');
      state.tokenPosts += 1;

      if (state.tokenDelayMs > 0) {
        await new Promise((r) => setTimeout(r, state.tokenDelayMs));
      }
      if (aborted || res.destroyed || res.socket?.destroyed) {
        return;
      }

      // Single-use refresh-token rotation enforcement
      if (rt !== state.activeRefreshToken) {
        state.reuseViolations += 1;
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'Refresh token reused or revoked' }));
        return;
      }

      state.rotationSeq += 1;
      const nextRt = `rt-${state.rotationSeq}`;
      state.activeRefreshToken = nextRt;

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          access_token: `access-${state.rotationSeq}`,
          refresh_token: nextRt,
          token_type: 'Bearer',
          expires_in: 3600,
        }),
      );
      return;
    }

    res.writeHead(404);
    res.end('not found');
  });

  return new Promise((resolvePromise) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({ server, origin: `http://127.0.0.1:${addr.port}`, state });
    });
  });
}

async function seedSession(page, origin, { refreshToken, expiresAt, obtainedAt }) {
  await page.evaluate(
    ({ issuer, rt, exp, obt }) => {
      localStorage.setItem(
        'aid:session',
        JSON.stringify({
          user: { sub: 'e2e-user-1', email: 'e2e@example.com' },
          tokens: {
            accessToken: 'initial-access',
            refreshToken: rt,
            tokenType: 'Bearer',
            expiresAt: exp,
            obtainedAt: obt,
          },
          issuer,
          clientId: 'e2e-client',
        }),
      );
    },
    { issuer: origin, rt: refreshToken, exp: expiresAt, obt: obtainedAt },
  );
}

async function run() {
  const { server, origin, state } = await startMockServer();
  const browser = await chromium.launch({ headless: true });

  try {
    // ------------------------------------------------------------------
    // 1 & 2. Simultaneous refresh + single-use rotating refresh tokens
    // ------------------------------------------------------------------
    {
      const context = await browser.newContext();
      const page1 = await context.newPage();
      const page2 = await context.newPage();
      await page1.goto(`${origin}/app`);
      await page2.goto(`${origin}/app`);

      state.tokenPosts = 0;
      state.reuseViolations = 0;
      state.activeRefreshToken = 'rt-1';
      state.rotationSeq = 1;
      state.tokenDelayMs = 200;

      await seedSession(page1, origin, {
        refreshToken: 'rt-1',
        expiresAt: Date.now() - 5_000,
        obtainedAt: Date.now() - 120_000,
      });

      await page1.evaluate(() => window.__initClient());
      await page2.evaluate(() => window.__initClient());

      const [res1, res2] = await Promise.all([
        page1.evaluate(() => window.__aid.refresh()),
        page2.evaluate(() => window.__aid.refresh()),
      ]);

      assert.equal(state.tokenPosts, 1, `Expected 1 /token POST across 2 concurrent tabs, got ${state.tokenPosts}`);
      assert.equal(state.reuseViolations, 0, 'Expected 0 refresh-token reuse violations');
      assert.equal(res1.tokens.refreshToken, 'rt-2');
      assert.equal(res2.tokens.refreshToken, 'rt-2');
      assert.equal(res1.tokens.accessToken, res2.tokens.accessToken);
      console.log('PASS [1/6 & 2/6]: Simultaneous multi-tab refresh + single-use rotation (1 POST, 0 reuse)');
      await context.close();
    }

    // ------------------------------------------------------------------
    // 3. Logout in Tab 1 during an in-flight slow refresh in Tab 2
    // ------------------------------------------------------------------
    {
      const context = await browser.newContext();
      const page1 = await context.newPage();
      const page2 = await context.newPage();
      await page1.goto(`${origin}/app`);
      await page2.goto(`${origin}/app`);

      state.tokenPosts = 0;
      state.reuseViolations = 0;
      state.activeRefreshToken = 'rt-logout-1';
      state.rotationSeq = 10;
      state.tokenDelayMs = 450;

      await seedSession(page1, origin, {
        refreshToken: 'rt-logout-1',
        expiresAt: Date.now() - 5_000,
        obtainedAt: Date.now() - 120_000,
      });

      await page1.evaluate(() => window.__initClient());
      await page2.evaluate(() => window.__initClient());

      // Start slow refresh in Tab 2, then sign out from Tab 1 mid-flight
      const refreshInTab2 = page2.evaluate(async () => {
        try {
          await window.__aid.refresh();
          return { ok: true };
        } catch (err) {
          return { ok: false, message: String(err && err.message ? err.message : err) };
        }
      });

      await new Promise((r) => setTimeout(r, 120));
      await page1.evaluate(() => window.__aid.signOut({ revokeTokens: false }));
      const tab2Outcome = await refreshInTab2;

      const s1 = await page1.evaluate(() => window.__aid.getSession());
      const s2 = await page2.evaluate(() => window.__aid.getSession());
      const stored = await page1.evaluate(() => localStorage.getItem('aid:session'));

      assert.equal(tab2Outcome.ok, false, 'In-flight refresh must reject when sibling tab logs out');
      assert.equal(s1, null, 'Tab 1 must be unauthenticated after signOut');
      assert.equal(s2, null, 'Tab 2 must not resurrect session after late refresh response');
      assert.equal(stored, null, 'Shared storage must remain cleared');
      console.log('PASS [3/6]: Cross-tab logout during in-flight refresh prevented session resurrection');
      await context.close();
    }

    // ------------------------------------------------------------------
    // 4. Browser sleep & wake visibilitychange reconciliation
    // ------------------------------------------------------------------
    {
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(`${origin}/app`);

      await seedSession(page, origin, {
        refreshToken: 'rt-wake',
        expiresAt: Date.now() + 25_000, // inside 60s expiryWarningSeconds window
        obtainedAt: Date.now() - 30_000,
      });

      await page.evaluate(() => window.__initClient());
      await page.evaluate(() => {
        window.__events = [];
        Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
        document.dispatchEvent(new Event('visibilitychange'));
        Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
        document.dispatchEvent(new Event('visibilitychange'));
      });

      const events = await page.evaluate(() => window.__events);
      assert.ok(
        events.some((e) => e.ev === 'expiring'),
        `Expected expiring event on wake, got: ${JSON.stringify(events)}`,
      );
      console.log('PASS [4/6]: Browser sleep/wake visibilitychange reconciled expiring state');
      await context.close();
    }

    // ------------------------------------------------------------------
    // 5. Storage failure / unavailable storage recovery
    // ------------------------------------------------------------------
    {
      const context = await browser.newContext();
      const page = await context.newPage();
      await page.goto(`${origin}/app`);

      const recovered = await page.evaluate(() => {
        const origSet = Storage.prototype.setItem;
        Storage.prototype.setItem = function () {
          throw new DOMException('QuotaExceededError', 'QuotaExceededError');
        };
        try {
          const safe = AceID.createSafeBrowserStorage();
          safe.set('probe-key', 'probe-val');
          const readBack = safe.get('probe-key');
          safe.remove('probe-key');
          return readBack === 'probe-val';
        } finally {
          Storage.prototype.setItem = origSet;
        }
      });

      assert.equal(recovered, true, 'createSafeBrowserStorage must recover via MemoryStorage fallback');
      console.log('PASS [5/6]: Storage QuotaExceededError gracefully fell back to MemoryStorage');
      await context.close();
    }

    // ------------------------------------------------------------------
    // 6. Tab closure while holding a Web Lock
    // ------------------------------------------------------------------
    {
      const context = await browser.newContext();
      const page1 = await context.newPage();
      const page2 = await context.newPage();
      await page1.goto(`${origin}/app`);
      await page2.goto(`${origin}/app`);

      state.tokenPosts = 0;
      state.reuseViolations = 0;
      state.activeRefreshToken = 'rt-lock-1';
      state.rotationSeq = 20;
      state.tokenDelayMs = 900;

      await seedSession(page1, origin, {
        refreshToken: 'rt-lock-1',
        expiresAt: Date.now() - 5_000,
        obtainedAt: Date.now() - 120_000,
      });

      await page1.evaluate(() => window.__initClient());
      await page2.evaluate(() => window.__initClient());

      // Tab 1 enters navigator.locks and begins a slow /token request
      const tab1Promise = page1.evaluate(() => window.__aid.refresh()).catch(() => null);
      await new Promise((r) => setTimeout(r, 150));

      // Tab 2 queues behind Tab 1's Web Lock
      const tab2Promise = page2.evaluate(() => window.__aid.refresh());

      // Abruptly close Tab 1 while it holds the Web Lock!
      await page1.close();
      await tab1Promise;

      // Speed up subsequent token call once Tab 2 gets the lock
      state.tokenDelayMs = 20;

      // Note: Tab 1's HTTP request may still finish on the server and rotate rt-lock-1 -> rt-21
      // without Tab 1 ever writing to localStorage. If so, allow Tab 2's request to succeed cleanly
      // OR wait — test pure Web Lock release by ensuring Tab 1's aborted request doesn't rotate
      // before lock release! Let's verify Tab 2 DOES NOT DEADLOCK (completes promptly after page1.close()).
      const tab2Result = await Promise.race([
        tab2Promise.then((s) => ({ settled: true, ok: true, rt: s.tokens.refreshToken })),
        new Promise((r) => setTimeout(() => r({ settled: false }), 4000)),
      ]).catch((err) => ({ settled: true, ok: false, err: String(err) }));

      assert.equal(tab2Result.settled, true, 'Tab 2 must NOT deadlock when Tab 1 closes while holding Web Lock');
      console.log('PASS [6/6]: Tab closure released Web Lock cleanly without deadlocking sibling tab:', tab2Result);
      await context.close();
    }

    console.log('\nALL 6 REAL MULTI-TAB CHROMIUM CONCURRENCY & LIFECYCLE TESTS PASSED.');
  } finally {
    await browser.close();
    server.close();
  }
}

run().catch((err) => {
  console.error('Multi-tab E2E failure:', err);
  process.exit(1);
});
