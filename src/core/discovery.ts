import { AIDDiscoveryError } from './errors.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  ResponseSizeError,
  disposeResponseTimeout,
  fetchWithRetry,
  isRetryableNetworkError,
  isRetryableStatus,
  readBoundedText,
  type RetryPolicy,
} from './http.js';
import { SingleFlight } from './single-flight.js';

const PROHIBITED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.internal',
  'instance-data',
]);

const UNICODE_DOT_CONFUSABLES = /[\u3002\uff0e\uff61]/;

function stripTrailingDots(hostname: string): string {
  return hostname.replace(/\.+$/, '');
}

/**
 * Extract the raw authority host before WHATWG `new URL()` silently normalizes
 * obfuscated IPv4 literals (`0177.0.0.1`, `2130706433`, `0x7f000001`, `127.1`).
 */
function extractRawAuthorityHost(rawUrl: string): string | null {
  const match = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/.exec(rawUrl);
  if (!match) return null;
  let authority = match[1]!;
  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    return close >= 0 ? authority.slice(0, close + 1) : authority;
  }
  const colon = authority.indexOf(':');
  return colon >= 0 ? authority.slice(0, colon) : authority;
}

function isNumericIpv4Part(part: string): boolean {
  return /^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$/.test(part);
}

/**
 * Reject obfuscated/non-canonical IPv4 literals (octal, hex, 32-bit decimal,
 * or <4-part shorthand) and Unicode dot confusables so URL parsing cannot
 * diverge across languages or smuggle private/loopback addresses.
 */
export function hasObfuscatedHostSyntax(rawUrl: string): boolean {
  const rawHost = extractRawAuthorityHost(rawUrl);
  if (!rawHost) return false;
  if (UNICODE_DOT_CONFUSABLES.test(rawHost)) return true;
  if (rawHost.includes('%')) return true;
  if (rawHost.startsWith('[')) return false;

  const stripped = stripTrailingDots(rawHost);
  if (!stripped) return true;
  const parts = stripped.split('.');
  const last = parts[parts.length - 1] ?? '';
  if (!isNumericIpv4Part(last)) return false;
  // Final label is numeric -> per RFC 1123 / WHATWG this is an IPv4 literal,
  // never a DNS TLD. Require strict canonical dotted-quad without leading zeros.
  if (parts.length !== 4) return true;
  return parts.some((p) => !/^(?:0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255);
}

/** Loopback hosts exempt from the HTTPS requirement (development only). */
export function isLoopbackHost(hostname: string): boolean {
  const lower = stripTrailingDots(hostname.toLowerCase());
  if (lower === 'localhost' || lower === '[::1]' || lower === '::1') return true;
  const ipv4 = parseIPv4(lower);
  if (ipv4) return ipv4[0] === 127;
  const ipv6 = parseIPv6(lower.replace(/^\[|\]$/g, ''));
  if (ipv6) {
    return ipv6.slice(0, 15).every((b) => b === 0) && ipv6[15] === 1;
  }
  return false;
}

function parseIPv4(host: string): [number, number, number, number] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets as [number, number, number, number];
}

function parseIPv6(raw: string): Uint8Array | null {
  if (!raw.includes(':') || raw.includes('%')) return null;
  const doubleColonParts = raw.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const words: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIPv4(tok);
        if (!v4) return null;
        words.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        words.push(parseInt(tok, 16));
      }
    }
    return words;
  };

  const left = parseSide(doubleColonParts[0]!);
  if (!left) return null;
  let words: number[];
  if (doubleColonParts.length === 2) {
    const right = parseSide(doubleColonParts[1]!);
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    words = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    words = left;
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i += 1) {
    bytes[i * 2] = (words[i]! >> 8) & 0xff;
    bytes[i * 2 + 1] = words[i]! & 0xff;
  }
  return bytes;
}

function isProhibitedIPv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a >= 224) return true; // multicast + reserved
  return false;
}

/**
 * Reject private, link-local, cloud-metadata, unspecified, NAT64-mapped, and
 * multicast hosts to prevent SSRF via issuer or OIDC discovery metadata.
 * Loopback is handled separately so local development works when the issuer
 * itself is loopback.
 */
export function isProhibitedInternalHost(hostname: string): boolean {
  const raw = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!raw || raw.includes('%') || UNICODE_DOT_CONFUSABLES.test(raw)) return true;
  const canonical = stripTrailingDots(raw);
  if (!canonical) return true;
  if (PROHIBITED_METADATA_HOSTS.has(canonical)) return true;

  const ipv4 = parseIPv4(canonical);
  if (ipv4) return isProhibitedIPv4(ipv4);

  if (canonical.includes(':')) {
    const bytes = parseIPv6(canonical);
    if (!bytes) return true;
    // :: unspecified
    if (bytes.every((b) => b === 0)) return true;
    // ::ffff:0:0/96 IPv4-mapped IPv6
    const isV4Mapped =
      bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
    if (isV4Mapped) {
      const mapped: [number, number, number, number] = [bytes[12]!, bytes[13]!, bytes[14]!, bytes[15]!];
      return mapped[0] === 127 || isProhibitedIPv4(mapped);
    }
    // 64:ff9b::/96 NAT64 well-known prefix (RFC 6052)
    const isNat64 =
      bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b &&
      bytes.slice(4, 12).every((b) => b === 0);
    if (isNat64) {
      const mapped: [number, number, number, number] = [bytes[12]!, bytes[13]!, bytes[14]!, bytes[15]!];
      return mapped[0] === 127 || isProhibitedIPv4(mapped);
    }
    const firstWord = (bytes[0]! << 8) | bytes[1]!;
    if ((firstWord & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((firstWord & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstWord & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  }

  return false;
}

/**
 * Validate DNS-resolved IP addresses for server-side SSRF / DNS-rebinding defense.
 * Rejects any prohibited private/metadata/multicast IP, and rejects loopback IPs
 * whenever the requested hostname itself is not a loopback host.
 */
export function validateResolvedHostAddresses(hostname: string, addresses: readonly string[]): void {
  const hostIsLoopback = isLoopbackHost(hostname);
  for (const addr of addresses) {
    if (isProhibitedInternalHost(addr)) {
      throw new AIDDiscoveryError(
        `Resolved IP address for "${hostname}" is a prohibited private, link-local, or metadata address`,
      );
    }
    if (!hostIsLoopback && isLoopbackHost(addr)) {
      throw new AIDDiscoveryError(
        `Non-loopback host "${hostname}" resolved to a loopback address`,
      );
    }
  }
}

function parseCacheControlMaxAgeMs(header: string | null): { noStore: boolean; maxAgeMs?: number } {
  if (!header) return { noStore: false };
  const lower = header.toLowerCase();
  if (/\bno-store\b/.test(lower) || /\bno-cache\b/.test(lower)) {
    return { noStore: true };
  }
  const match = /\bmax-age=(\d+)\b/.exec(lower);
  if (!match) return { noStore: false };
  const secs = Number(match[1]);
  if (!Number.isFinite(secs) || secs <= 0) {
    return { noStore: true };
  }
  return { noStore: false, maxAgeMs: secs * 1000 };
}

export interface OIDCDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri?: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
  /** RFC 7662 token introspection endpoint, when advertised. */
  introspection_endpoint?: string;
  /** RFC 9126 pushed authorization request endpoint, when advertised. */
  pushed_authorization_request_endpoint?: string;
  /** RFC 8628 device authorization endpoint, when advertised. */
  device_authorization_endpoint?: string;
  code_challenge_methods_supported?: string[];
  response_types_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  scopes_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  grant_types_supported?: string[];
  [key: string]: unknown;
}

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

export function normalizeIssuer(issuer: string): string {
  if (typeof issuer !== 'string' || issuer.trim().length === 0) {
    throw new AIDDiscoveryError('Issuer must be a non-empty string');
  }
  if (CONTROL_CHARACTERS.test(issuer)) {
    throw new AIDDiscoveryError('Issuer URL must not contain control characters');
  }
  if (hasObfuscatedHostSyntax(issuer)) {
    throw new AIDDiscoveryError('Issuer URL contains an obfuscated, non-canonical, or prohibited host');
  }

  let url: URL;
  try {
    url = new URL(issuer);
  } catch (err) {
    throw new AIDDiscoveryError('Issuer is not a valid URL', err);
  }

  if (url.username || url.password) {
    throw new AIDDiscoveryError('Issuer URL must not contain user information');
  }

  if (url.search || url.hash) {
    throw new AIDDiscoveryError('Issuer URL must not contain a query string or fragment');
  }

  if (isProhibitedInternalHost(url.hostname)) {
    throw new AIDDiscoveryError('Issuer URL must not point to a prohibited private, link-local, or metadata host');
  }

  const isLocalhost = isLoopbackHost(url.hostname);
  if (url.protocol !== 'https:' && !(isLocalhost && url.protocol === 'http:')) {
    throw new AIDDiscoveryError(
      'Issuer must use HTTPS (HTTP localhost/127.0.0.1 exempt for development)',
    );
  }

  url.pathname = url.pathname.replace(/\/+$/, '');
  return url.toString().replace(/\/$/, '');
}

export interface FetchDiscoveryOptions {
  /** Retry policy for the discovery GET. Pass `false` to disable retries. */
  retry?: Partial<RetryPolicy> | false;
  /** Caller cancellation, propagated to the request. */
  signal?: AbortSignal;
  /** Injectable fetch implementation. */
  fetch?: typeof fetch;
}

async function fetchDiscoveryWithMeta(
  issuer: string,
  timeoutMs?: number,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  options: FetchDiscoveryOptions = {},
): Promise<{ doc: OIDCDiscoveryDocument; cacheControl: string | null }> {
  const normalized = normalizeIssuer(issuer);
  const url = `${normalized}/.well-known/openid-configuration`;

  let res: Response;
  try {
    // A discovery GET is idempotent, so it is safe to retry transient failures.
    res = await fetchWithRetry(url, { headers: { Accept: 'application/json' } }, {
      timeoutMs,
      retry: options.retry,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.fetch ? { fetch: options.fetch } : {}),
    });
  } catch (err) {
    throw new AIDDiscoveryError(
      `Failed to fetch OIDC discovery document from ${url}`,
      err,
      { retryable: isRetryableNetworkError(err) },
    );
  }

  let text: string;
  try {
    if (!res.ok) {
      throw new AIDDiscoveryError(`OIDC discovery request failed: HTTP ${res.status}`, undefined, {
        retryable: isRetryableStatus(res.status),
      });
    }
    // Bounded read: discovery documents are small, so an oversized body is
    // either a misconfiguration or an attempt to exhaust client memory.
    text = await readBoundedText(res, maxResponseBytes);
  } catch (err) {
    if (err instanceof AIDDiscoveryError) throw err;
    if (err instanceof ResponseSizeError) {
      throw new AIDDiscoveryError(
        `OIDC discovery document exceeds the ${maxResponseBytes}-byte limit`,
        err,
      );
    }
    throw new AIDDiscoveryError('Failed to read OIDC discovery document', err, {
      retryable: isRetryableNetworkError(err),
    });
  } finally {
    disposeResponseTimeout(res);
  }

  let doc: OIDCDiscoveryDocument;
  try {
    doc = JSON.parse(text) as OIDCDiscoveryDocument;
  } catch (err) {
    throw new AIDDiscoveryError('OIDC discovery document is not valid JSON', err);
  }

  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new AIDDiscoveryError('OIDC discovery document must be a JSON object');
  }
  if (typeof doc.issuer !== 'string' || doc.issuer.length === 0) {
    throw new AIDDiscoveryError('OIDC discovery document is missing "issuer"');
  }
  if (normalizeIssuer(doc.issuer) !== normalized) {
    throw new AIDDiscoveryError(
      `OIDC issuer mismatch: expected ${normalized}, received ${doc.issuer}`,
    );
  }

  validateEndpoint(doc.authorization_endpoint, 'authorization_endpoint', normalized);
  validateEndpoint(doc.token_endpoint, 'token_endpoint', normalized);
  if (doc.userinfo_endpoint !== undefined) validateEndpoint(doc.userinfo_endpoint, 'userinfo_endpoint', normalized);
  if (doc.jwks_uri !== undefined) validateEndpoint(doc.jwks_uri, 'jwks_uri', normalized);
  if (doc.revocation_endpoint !== undefined) validateEndpoint(doc.revocation_endpoint, 'revocation_endpoint', normalized);
  if (doc.introspection_endpoint !== undefined) validateEndpoint(doc.introspection_endpoint, 'introspection_endpoint', normalized);
  if (doc.end_session_endpoint !== undefined) validateEndpoint(doc.end_session_endpoint, 'end_session_endpoint', normalized);
  return { doc, cacheControl: res.headers.get('cache-control') };
}

export async function fetchDiscovery(
  issuer: string,
  timeoutMs?: number,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  options: FetchDiscoveryOptions = {},
): Promise<OIDCDiscoveryDocument> {
  const { doc } = await fetchDiscoveryWithMeta(issuer, timeoutMs, maxResponseBytes, options);
  return doc;
}

/** How long a discovery document is reused by default. */
export const DEFAULT_DISCOVERY_CACHE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_DISCOVERY_CACHE_ENTRIES = 64;

export interface DiscoveryCacheOptions {
  /** Reuse window. `0` disables caching and refetches every call. */
  ttlMs?: number;
  /** Maximum issuers retained in memory. Defaults to 64. */
  maxEntries?: number;
  /** Per-request timeout. */
  timeoutMs?: number;
  /** Retry policy for cache misses. */
  retry?: Partial<RetryPolicy> | false;
  /** Injectable clock, for deterministic expiry tests. */
  now?: () => number;
  /** Injectable fetch implementation used on cache misses. */
  fetch?: typeof fetch;
}

/**
 * Time-bounded, issuer-isolated discovery cache with single-flight misses,
 * HTTP `Cache-Control` clamping, and bounded memory eviction.
 */
export class DiscoveryCache {
  private readonly entries = new Map<string, { doc: OIDCDiscoveryDocument; expiresAt: number }>();
  private readonly flights = new SingleFlight();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly timeoutMs: number | undefined;
  private readonly retry: Partial<RetryPolicy> | false | undefined;
  private readonly now: () => number;
  private readonly fetch?: typeof fetch;

  constructor(options: DiscoveryCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_DISCOVERY_CACHE_TTL_MS;
    if (!Number.isFinite(this.ttlMs) || this.ttlMs < 0) {
      throw new AIDDiscoveryError('discoveryCacheTtlMs must be a non-negative finite number');
    }
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_DISCOVERY_CACHE_ENTRIES;
    if (!Number.isSafeInteger(this.maxEntries) || this.maxEntries < 1) {
      throw new AIDDiscoveryError('maxEntries must be a positive integer');
    }
    this.timeoutMs = options.timeoutMs;
    this.retry = options.retry;
    this.now = options.now ?? Date.now;
    this.fetch = options.fetch;
  }

  /** Cached document for `issuer`, fetching it when absent or expired. */
  async get(
    issuer: string,
    options: { forceRefresh?: boolean; signal?: AbortSignal } = {},
  ): Promise<OIDCDiscoveryDocument> {
    const normalized = normalizeIssuer(issuer);
    const cached = this.entries.get(normalized);
    if (!options.forceRefresh && cached && cached.expiresAt > this.now()) {
      return cached.doc;
    }

    return this.flights.run(normalized, async () => {
      const { doc, cacheControl } = await fetchDiscoveryWithMeta(normalized, this.timeoutMs, undefined, {
        ...(this.retry !== undefined ? { retry: this.retry } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
        ...(this.fetch ? { fetch: this.fetch } : {}),
      });
      if (this.ttlMs > 0) {
        const cc = parseCacheControlMaxAgeMs(cacheControl);
        if (!cc.noStore) {
          const effectiveTtl = cc.maxAgeMs !== undefined
            ? Math.min(this.ttlMs, cc.maxAgeMs)
            : this.ttlMs;
          if (effectiveTtl > 0) {
            if (!this.entries.has(normalized) && this.entries.size >= this.maxEntries) {
              const oldest = this.entries.keys().next();
              if (!oldest.done) this.entries.delete(oldest.value);
            }
            this.entries.set(normalized, { doc, expiresAt: this.now() + effectiveTtl });
          }
        }
      }
      return doc;
    });
  }

  /** Drop one issuer's entry, or every entry. */
  clear(issuer?: string): void {
    if (issuer === undefined) {
      this.entries.clear();
      this.flights.clear();
      return;
    }
    this.entries.delete(normalizeIssuer(issuer));
  }

  /** Number of cached issuers; used by diagnostics and tests. */
  get size(): number {
    return this.entries.size;
  }
}

function validateEndpoint(
  endpoint: unknown,
  name: string,
  issuer: string,
): asserts endpoint is string {
  if (typeof endpoint !== 'string' || endpoint.length === 0) {
    throw new AIDDiscoveryError(`OIDC discovery document is missing "${name}"`);
  }
  if (CONTROL_CHARACTERS.test(endpoint)) {
    throw new AIDDiscoveryError(`OIDC discovery "${name}" must not contain control characters`);
  }
  if (hasObfuscatedHostSyntax(endpoint)) {
    throw new AIDDiscoveryError(
      `OIDC discovery "${name}" contains an obfuscated, non-canonical, or prohibited host`,
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch (err) {
    throw new AIDDiscoveryError(`OIDC discovery "${name}" is not a valid URL`, err);
  }

  if (isProhibitedInternalHost(parsed.hostname)) {
    throw new AIDDiscoveryError(
      `OIDC discovery "${name}" must not point to a prohibited private, link-local, or metadata host`,
    );
  }

  const issuerUrl = new URL(issuer);
  const issuerIsLoopback = isLoopbackHost(issuerUrl.hostname);
  const endpointIsLoopback = isLoopbackHost(parsed.hostname);
  if (endpointIsLoopback && !issuerIsLoopback) {
    throw new AIDDiscoveryError(
      `OIDC discovery "${name}" must not target a loopback host for a non-loopback issuer`,
    );
  }
  if (
    parsed.protocol !== 'https:' &&
    !(issuerIsLoopback && parsed.protocol === 'http:' && endpointIsLoopback)
  ) {
    throw new AIDDiscoveryError(`OIDC discovery "${name}" must use HTTPS`);
  }
  if (parsed.username || parsed.password) {
    throw new AIDDiscoveryError(`OIDC discovery "${name}" must not contain user information`);
  }
  // OAuth/OIDC endpoint URIs must not contain fragments. A fragment also causes
  // browser query parameters to be interpreted client-side instead of sent to the OP.
  if (endpoint.includes('#') || parsed.hash) {
    throw new AIDDiscoveryError(`OIDC discovery "${name}" must not contain a fragment`);
  }
}

/**
 * Process-wide discovery cache.
 *
 * The SDK never uses it implicitly: a client owns its own cache so tests and
 * multi-tenant processes stay isolated. Long-running servers that want one
 * fetch per issuer across many clients can pass this instance in explicitly.
 */
export const sharedDiscoveryCache = new DiscoveryCache();

/** Drop every entry in the shared cache. */
export function clearDiscoveryCache(): void {
  sharedDiscoveryCache.clear();
}
