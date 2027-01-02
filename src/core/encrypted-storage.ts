import { gcm } from '@noble/ciphers/aes';
import { AIDStorageError } from './errors.js';
import type { AIDStorage } from './types.js';

const VERSION = 'v1';
const NONCE_BYTES = 12;
const KEY_BYTES = 32;

function randomBytes(length: number): Uint8Array {
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) {
    throw new AIDStorageError('Encrypted storage requires a cryptographic random generator');
  }
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function encode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decode(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url value');
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64 + '='.repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function associatedData(key: string): Uint8Array {
  return new TextEncoder().encode(`ace-id-storage:${VERSION}:${key}`);
}

/** Generate a 256-bit key for an encrypted storage adapter. Store it in a KMS/keychain, not beside the data. */
export function generateEncryptedStorageKey(): Uint8Array {
  return randomBytes(KEY_BYTES);
}

export function encodeEncryptedStorageKey(key: Uint8Array): string {
  if (key.byteLength !== KEY_BYTES) throw new AIDStorageError('Encrypted storage keys must contain 32 bytes');
  return encode(key);
}

export function decodeEncryptedStorageKey(value: string): Uint8Array {
  const key = decode(value);
  if (key.byteLength !== KEY_BYTES) throw new AIDStorageError('Encrypted storage keys must contain 32 bytes');
  return key;
}

/**
 * Authenticated encryption wrapper for any synchronous AIDStorage adapter.
 * Values are AES-256-GCM sealed with a fresh nonce and the storage key name as
 * associated data. Plaintext legacy values are rejected rather than trusted.
 */
export class EncryptedStorage implements AIDStorage {
  private readonly key: Uint8Array;

  constructor(
    private readonly backing: AIDStorage,
    key: Uint8Array,
    private readonly prefix = 'encrypted',
  ) {
    if (key.byteLength !== KEY_BYTES) {
      throw new AIDStorageError('EncryptedStorage requires a 32-byte AES-256 key');
    }
    if (!prefix || /[\u0000-\u001f\u007f:]/.test(prefix)) {
      throw new AIDStorageError('EncryptedStorage prefix must be non-empty and contain no control characters or colons');
    }
    this.key = new Uint8Array(key);
  }

  private qualified(key: string): string { return `${this.prefix}:${key}`; }

  get(key: string): string | null {
    const raw = this.backing.get(this.qualified(key));
    if (raw === null) return null;
    try {
      const [version, nonceText, ciphertextText, ...rest] = raw.split('.');
      if (version !== VERSION || !nonceText || !ciphertextText || rest.length > 0) {
        throw new Error('Unsupported encrypted value');
      }
      const nonce = decode(nonceText);
      if (nonce.byteLength !== NONCE_BYTES) throw new Error('Invalid nonce');
      const plaintext = gcm(this.key, nonce, associatedData(key)).decrypt(decode(ciphertextText));
      return new TextDecoder().decode(plaintext);
    } catch (err) {
      throw new AIDStorageError(`Encrypted storage value for "${key}" could not be authenticated`, err);
    }
  }

  set(key: string, value: string): void {
    const nonce = randomBytes(NONCE_BYTES);
    const ciphertext = gcm(this.key, nonce, associatedData(key)).encrypt(new TextEncoder().encode(value));
    this.backing.set(this.qualified(key), `${VERSION}.${encode(nonce)}.${encode(ciphertext)}`);
  }

  remove(key: string): void { this.backing.remove(this.qualified(key)); }
}
