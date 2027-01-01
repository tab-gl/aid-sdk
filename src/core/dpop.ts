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
