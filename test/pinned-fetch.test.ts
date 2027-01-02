import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createPinnedFetch } from '../src/core/pinned-fetch.js';

let server: http.Server | undefined;
afterEach(async () => {
  if (!server) return;
  await new Promise<void>((resolve, reject) => server!.close((err) => err ? reject(err) : resolve()));
  server = undefined;
});

describe('resolved-IP socket pinning', () => {
  it('connects to the validated IP while preserving Host', async () => {
    server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ host: req.headers.host, url: req.url }));
    });
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const pinned = createPinnedFetch({ resolve: async () => ['127.0.0.1'] });
    const response = await pinned(`http://localhost:${port}/oidc?x=1`);
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({ host: `localhost:${port}`, url: '/oidc?x=1' });
  });

  it('rejects a rebinding answer before opening a socket', async () => {
    const pinned = createPinnedFetch({ resolve: async () => ['127.0.0.1'] });
    await expect(pinned('https://example.com/oidc')).rejects.toThrow(/loopback/i);
  });
});
