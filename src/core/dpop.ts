/**
 * DPoP (RFC 9449) proof generation for the TypeScript SDK.
 *
 * DPoP binds access and refresh tokens to a key pair the client generates, so
 * a stolen token cannot be replayed from another machine. The key is an EC
 * P-256 pair created with WebCrypto; the private key is non-extractable when
 * the platform supports it, so it never leaves the crypto subsystem. The proof
 * is a short-lived JWT (`typ: dpop+jwt`) signed with that key and sent in the
 * `DPoP` header on token and refresh requests.
 *
 * DPoP is opt-in (`dpop: true` in the client config) and off by default: the
 * provider must advertise DPoP support, and existing deployments keep working
 * without it. Proofs and keys are never logged.
 */

import { AIDError } from './errors.js';

export interface DpopKeyPair {
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
  thumbprint: string;
}

/**
 * Secure persistence boundary for a DPoP key pair. Implementations must keep
 * the non-extractable CryptoKey in platform secure storage (for example
 * IndexedDB's structured clone support or a native Keystore/Keychain adapter).
 * The SDK never serializes private key material to ordinary string storage.
 */
export interface DpopKeyPersistence {
  load(key: string): Promise<DpopKeyPair | null>;
  save(key: string, keyPair: DpopKeyPair): Promise<void>;
  clear?(key: string): Promise<void>;
}

function isStoredDpopKeyPair(value: unknown): value is DpopKeyPair {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<DpopKeyPair>;
  return !!candidate.privateKey && typeof candidate.privateKey === 'object' &&
    candidate.privateKey.type === 'private' && !!candidate.publicJwk &&
    typeof candidate.publicJwk.kty === 'string' && typeof candidate.thumbprint === 'string';
}

/**
 * Browser IndexedDB persistence using structured clone of CryptoKey objects.
 * Unlike localStorage, this does not turn the private key into JSON. Browsers
 * which cannot clone non-extractable keys reject the write instead of silently
 * weakening the key; applications can supply a native secure adapter instead.
 */
export class IndexedDBDpopKeyPersistence implements DpopKeyPersistence {
  private database?: Promise<IDBDatabase>;

  private open(): Promise<IDBDatabase> {
    if (this.database) return this.database;
    this.database = new Promise<IDBDatabase>((resolve, reject) => {
      if (typeof globalThis.indexedDB === 'undefined') {
        reject(new AIDError('STORAGE_ERROR', 'DPoP key persistence requires IndexedDB or a secure key adapter'));
        return;
      }
      const request = globalThis.indexedDB.open('ace-id-dpop', 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('keys')) db.createObjectStore('keys');
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new AIDError(
        'STORAGE_ERROR', 'Could not open the DPoP key store', request.error,
      ));
      request.onblocked = () => reject(new AIDError('STORAGE_ERROR', 'DPoP key store is blocked by another tab'));
    }).catch((err) => {
      this.database = undefined;
      throw err;
    });
    return this.database;
  }

  async load(key: string): Promise<DpopKeyPair | null> {
    const db = await this.open();
    return new Promise<DpopKeyPair | null>((resolve, reject) => {
      const request = db.transaction('keys', 'readonly').objectStore('keys').get(key);
      request.onsuccess = () => {
        if (request.result === undefined) { resolve(null); return; }
        if (!isStoredDpopKeyPair(request.result)) {
          reject(new AIDError('STORAGE_ERROR', 'Persisted DPoP key has an invalid shape'));
          return;
        }
        resolve(request.result);
      };
      request.onerror = () => reject(new AIDError('STORAGE_ERROR', 'Could not read the persisted DPoP key', request.error));
    });
  }

  async save(key: string, keyPair: DpopKeyPair): Promise<void> {
    const db = await this.open();
    return new Promise<void>((resolve, reject) => {
      const transaction = db.transaction('keys', 'readwrite');
      transaction.objectStore('keys').put(keyPair, key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(new AIDError(
        'STORAGE_ERROR', 'Could not persist the DPoP key; the browser refused to clone it', transaction.error,
      ));
      transaction.onabort = () => reject(new AIDError('STORAGE_ERROR', 'DPoP key persistence was aborted', transaction.error));
    });
  }

  async clear(key: string): Promise<void> {
    const db = await this.open();
    return new Promise<void>((resolve, reject) => {
      const transaction = db.transaction('keys', 'readwrite');
      transaction.objectStore('keys').delete(key);
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(new AIDError('STORAGE_ERROR', 'Could not clear the DPoP key', transaction.error));
    });
  }
}

const DPOP_TYP = 'dpop+jwt';

/** DPoP proof lifetime in seconds; proofs older than this are rejected. */
export const DPOP_PROOF_TTL_SECONDS = 60;

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlEncodeText(text: string): string {
  return base64UrlEncode(new TextEncoder().encode(text));
}

async function sha256Digest(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return new Uint8Array(digest);
}

/**
 * RFC 7638 JWK thumbprint (SHA-256, base64url) of a public EC key.
 *
 * The thumbprint is the `jkt` value the authorization server uses to bind a
 * token to this key (`cnf.jkt` in the ID token). It is computed over the
 * canonical member order the RFC requires, so every SDK agrees on it.
 */
export async function jwkThumbprint(jwk: JsonWebKey): Promise<string> {
  const canonical = JSON.stringify({
    crv: jwk['crv'],
    kty: jwk['kty'],
    x: jwk['x'],
    y: jwk['y'],
  });
  const digest = await sha256Digest(new TextEncoder().encode(canonical));
  return base64UrlEncode(digest);
}

/**
 * Generate an EC P-256 key pair for DPoP.
 *
 * The private key is non-extractable: WebCrypto can sign with it but the raw
 * material cannot be exported, which is the browser equivalent of a Keystore /
 * Keychain key. The public JWK is returned for the `jwk` claim in proofs.
 */
export async function createDpopKeyPair(): Promise<DpopKeyPair> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new AIDError('CONFIGURATION_ERROR', 'DPoP requires WebCrypto (crypto.subtle)');
  }
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey;
  const thumbprint = await jwkThumbprint(publicJwk);
  return { privateKey: keyPair.privateKey, publicJwk, thumbprint };
}

export interface DpopProofOptions {
  httpMethod: string;
  httpUrl: string;
  /** Nonce supplied by the authorization server, when it requires one. */
  nonce?: string;
  nowSeconds?: number;
}

/**
 * Build a DPoP proof JWT for one HTTP request (RFC 9449 §4.2).
 *
 * The proof binds the method, URL, issue time and a unique `jti` to the key.
 * It is valid for one minute and must never be reused: each request gets a
 * fresh proof. The proof itself is a bearer credential for this request only
 * and is never logged.
 */
export async function createDpopProof(keyPair: DpopKeyPair, opts: DpopProofOptions): Promise<string> {
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  const jtiBytes = new Uint8Array(16);
  crypto.getRandomValues(jtiBytes);
  const header = { typ: DPOP_TYP, alg: 'ES256', jwk: keyPair.publicJwk };
  const payload: Record<string, unknown> = {
    jti: base64UrlEncode(jtiBytes),
    htm: opts.httpMethod.toUpperCase(),
    htu: opts.httpUrl,
    iat: now,
  };
  if (opts.nonce) payload['nonce'] = opts.nonce;
  const signingInput = `${base64UrlEncodeText(JSON.stringify(header))}.${base64UrlEncodeText(JSON.stringify(payload))}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

/** Whether a token response carries a DPoP-bound access token. */
export function isDpopBoundToken(tokenType: string | undefined): boolean {
  return typeof tokenType === 'string' && tokenType.toLowerCase() === 'dpop';
}

/** DPoP proof lifetime in seconds; proofs older than this are rejected. */
export const DPOP_PROOF_TTL_SECONDS_EXPORT = DPOP_PROOF_TTL_SECONDS;
