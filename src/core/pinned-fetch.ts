import {
  hasObfuscatedHostSyntax,
  isLoopbackHost,
  isProhibitedInternalHost,
  validateResolvedHostAddresses,
} from './discovery.js';

export interface PinnedFetchOptions {
  /** Test/custom resolver; defaults to node:dns/promises.lookup. */
  resolve?: (hostname: string) => Promise<readonly string[]>;
  /** Maximum buffered response body. Defaults to 1 MiB. */
  maxResponseBytes?: number;
}

interface NodeResponse {
  statusCode?: number;
  headers: Record<string, string | string[] | undefined>;
  on(event: 'data', listener: (chunk: Uint8Array) => void): void;
  on(event: 'error', listener: (error: Error) => void): void;
  on(event: 'end', listener: () => void): void;
}

interface NodeRequest {
  on(event: 'error', listener: (error: Error) => void): void;
  end(body?: string | Uint8Array): void;
  destroy(error?: Error): void;
  setTimeout?(timeout: number, callback: () => void): void;
}

/**
 * Node fetch-compatible transport which resolves and validates every address,
 * then connects to one validated IP while preserving the original Host and
 * TLS SNI names. This closes the DNS check-then-connect rebinding window for
 * server-side OIDC requests. Browsers should use their native fetch; they do
 * not expose a socket-pinning API.
 */
export function createPinnedFetch(options: PinnedFetchOptions = {}): typeof fetch {
  const maxResponseBytes = options.maxResponseBytes ?? 1024 * 1024;
  return async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    const request = typeof Request !== 'undefined' && input instanceof Request ? input : undefined;
    const rawUrl = request?.url ?? String(input);
    if (hasObfuscatedHostSyntax(rawUrl)) throw new TypeError('Request URL contains an obfuscated host');
    const url = new URL(rawUrl);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new TypeError(`Pinned fetch does not support ${url.protocol}`);
    }
    const hostname = url.hostname.replace(/^\[|\]$/g, '');
    if (!hostname || isProhibitedInternalHost(hostname) ||
        (url.protocol === 'http:' && !isLoopbackHost(hostname))) {
      throw new TypeError('Pinned fetch refused a prohibited or non-secure request host');
    }
    let addresses: readonly string[];
    if (options.resolve) addresses = await options.resolve(hostname);
    else {
      const dns = await import('node:dns/promises');
      addresses = (await dns.lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address);
    }
    if (addresses.length === 0) throw new TypeError(`Could not resolve ${hostname}`);
    validateResolvedHostAddresses(hostname, addresses);
    const pinnedAddress = addresses[0]!;

    const method = (init.method ?? request?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init.headers ?? request?.headers);
    // The TCP peer is pinned, but HTTP routing and TLS identity remain the
    // original issuer hostname.
    headers.set('host', url.host);
    let body: string | Uint8Array | undefined;
    const bodyInit = init.body;
    if (bodyInit !== undefined && bodyInit !== null) {
      if (typeof bodyInit === 'string') body = bodyInit;
      else if (bodyInit instanceof URLSearchParams) body = bodyInit.toString();
      else if (bodyInit instanceof Uint8Array) body = bodyInit;
      else if (typeof Blob !== 'undefined' && bodyInit instanceof Blob) body = new Uint8Array(await bodyInit.arrayBuffer());
      else throw new TypeError('Pinned fetch supports string, URLSearchParams, Blob and Uint8Array bodies');
    } else if (request && method !== 'GET' && method !== 'HEAD') {
      body = await request.clone().text();
    }

    const nodeModule = url.protocol === 'https:' ? await import('node:https') : await import('node:http');
    const nodeRequest = nodeModule.request as unknown as (
      requestOptions: Record<string, unknown>,
      callback: (response: NodeResponse) => void,
    ) => NodeRequest;

    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      const fail = (error: Error): void => {
        if (settled) return;
        settled = true;
        reject(error);
      };
      const signal = init.signal ?? request?.signal;
      const onAbort = (): void => {
        req.destroy(signal?.reason instanceof Error ? signal.reason : new Error('Request aborted'));
        fail(signal?.reason instanceof Error ? signal.reason : new Error('Request aborted'));
      };
      const req = nodeRequest({
        protocol: url.protocol,
        hostname: pinnedAddress,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method,
        headers: Object.fromEntries(headers.entries()),
        ...(url.protocol === 'https:' ? { servername: hostname } : {}),
      }, (response) => {
        const chunks: Uint8Array[] = [];
        let total = 0;
        response.on('data', (chunk) => {
          total += chunk.byteLength;
          if (total > maxResponseBytes) {
            req.destroy(new Error(`Response body exceeds the ${maxResponseBytes}-byte limit`));
            fail(new Error(`Response body exceeds the ${maxResponseBytes}-byte limit`));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', fail);
        response.on('end', () => {
          if (settled) return;
          settled = true;
          signal?.removeEventListener('abort', onAbort);
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(response.headers)) {
            if (value !== undefined) responseHeaders.set(name, Array.isArray(value) ? value.join(', ') : value);
          }
          const bytes = new Uint8Array(total);
          let offset = 0;
          for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
          const status = response.statusCode ?? 500;
          const nullBody = status === 204 || status === 205 || status === 304;
          resolve(new Response(nullBody ? null : bytes, { status, headers: responseHeaders }));
        });
      });
      req.on('error', fail);
      if (signal?.aborted) onAbort();
      else signal?.addEventListener('abort', onAbort, { once: true });
      req.end(body);
    });
  };
}
