import { afterEach, describe, expect, it, vi } from 'vitest';
import { AID } from '../src/browser/client.js';
import { MemoryStorage } from '../src/browser/storage.js';
import { AIDCallbackError } from '../src/core/errors.js';
import type { AIDStorage } from '../src/core/types.js';

const ISSUER = 'https://identity.example.test';
const TRANSACTION_KEY = 'aid:transaction';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function client(storage: AIDStorage): AID {
  return new AID({
    issuer: ISSUER,
    clientId: 'client',
    redirectUri: 'https://app.example.test/callback',
    storage,
  });
}

describe('transaction storage hardening', () => {
  it('treats a storage read that throws as "no transaction" instead of crashing', async () => {
    const throwingStorage: AIDStorage = {
      get: () => {
        throw new DOMException('Access denied', 'SecurityError');
      },
      set: () => undefined,
      remove: () => undefined,
    };

    // Before the guard this rejected with the raw SecurityError.
    await expect(client(throwingStorage).handleCallback(
      'https://app.example.test/callback?code=once&state=state-value',
    )).rejects.toBeInstanceOf(AIDCallbackError);
  });

  it('clears a corrupt transaction even when storage.remove throws', async () => {
    const storage = new MemoryStorage();
    storage.set(TRANSACTION_KEY, '{not json');

    const remove = storage.remove.bind(storage);
    const throwingRemove: AIDStorage = {
      get: key => storage.get(key),
      set: (key, value) => storage.set(key, value),
      remove: key => {
        remove(key);
        throw new DOMException('Access denied', 'SecurityError');
      },
    };

    // The callback failure must be the transaction error, never the storage one.
    await expect(client(throwingRemove).handleCallback(
      'https://app.example.test/callback?code=once&state=state-value',
    )).rejects.toBeInstanceOf(AIDCallbackError);
  });
});
