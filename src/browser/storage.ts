import { AIDError } from '../core/errors.js';
import type { AIDStorage } from '../core/types.js';

export class MemoryStorage implements AIDStorage {
  private readonly map = new Map<string, string>();
  get(key: string): string | null {
    return this.map.has(key) ? (this.map.get(key) as string) : null;
  }
  set(key: string, value: string): void {
    this.map.set(key, value);
  }
  remove(key: string): void {
    this.map.delete(key);
  }
}

class WebStorageAdapter implements AIDStorage {
  constructor(private readonly backing: Storage) {}
  get(key: string): string | null {
    return this.backing.getItem(key);
  }
  set(key: string, value: string): void {
    this.backing.setItem(key, value);
  }
  remove(key: string): void {
    this.backing.removeItem(key);
  }
}

/**
 * Default storage for the browser SDK.
 * The OAuth redirect navigates away from the app; an in-memory map cannot
 * survive that, so sessionStorage is the correct default.
 */
export class SessionStorage implements AIDStorage {
  private readonly impl: WebStorageAdapter;
  constructor() {
    if (typeof globalThis.sessionStorage === 'undefined') {
      throw new AIDError('STORAGE_ERROR', 'sessionStorage is not available in this environment');
    }
    this.impl = new WebStorageAdapter(globalThis.sessionStorage);
  }
  get(key: string): string | null {
    return this.impl.get(key);
  }
  set(key: string, value: string): void {
    this.impl.set(key, value);
  }
  remove(key: string): void {
    this.impl.remove(key);
  }
}

export class LocalStorage implements AIDStorage {
  private readonly impl: WebStorageAdapter;
  constructor() {
    if (typeof globalThis.localStorage === 'undefined') {
      throw new AIDError('STORAGE_ERROR', 'localStorage is not available in this environment');
    }
    this.impl = new WebStorageAdapter(globalThis.localStorage);
  }
  get(key: string): string | null {
    return this.impl.get(key);
  }
  set(key: string, value: string): void {
    this.impl.set(key, value);
  }
  remove(key: string): void {
    this.impl.remove(key);
  }
}

/**
 * Wraps any {@link AIDStorage} and namespaces every key under `prefix:`.
 * Useful for multi-tenant apps or isolating custom storage adapters.
 */
export class PrefixedStorage implements AIDStorage {
  private readonly prefix: string;

  constructor(
    private readonly backing: AIDStorage,
    prefix: string,
  ) {
    if (typeof prefix !== 'string' || !prefix.trim()) {
      throw new AIDError('CONFIGURATION_ERROR', 'PrefixedStorage requires a non-empty prefix');
    }
    this.prefix = prefix.replace(/:+$/, '');
  }

  private qualify(key: string): string {
    return `${this.prefix}:${key}`;
  }

  get(key: string): string | null {
    return this.backing.get(this.qualify(key));
  }

  set(key: string, value: string): void {
    this.backing.set(this.qualify(key), value);
  }

  remove(key: string): void {
    this.backing.remove(this.qualify(key));
  }
}

/**
 * Tries a prioritized list of storage adapters and falls back gracefully when
 * browser storage is blocked (e.g. private browsing, sandboxed iframes, SSR).
 */
export class FallbackStorage implements AIDStorage {
  private active: AIDStorage;
  private readonly candidates: AIDStorage[];

  constructor(candidates: AIDStorage[]) {
    if (!Array.isArray(candidates) || candidates.length === 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'FallbackStorage requires at least one storage adapter');
    }
    this.candidates = [...candidates];
    this.active = this.candidates[0] as AIDStorage;
  }

  get(key: string): string | null {
    return this.run((store) => store.get(key));
  }

  set(key: string, value: string): void {
    this.run((store) => store.set(key, value));
  }

  remove(key: string): void {
    this.run((store) => store.remove(key));
  }

  private run<T>(operation: (store: AIDStorage) => T): T {
    let lastError: unknown;
    const startIndex = Math.max(0, this.candidates.indexOf(this.active));
    for (let i = startIndex; i < this.candidates.length; i += 1) {
      const candidate = this.candidates[i] as AIDStorage;
      try {
        const result = operation(candidate);
        this.active = candidate;
        return result;
      } catch (err) {
        lastError = err;
      }
    }
    throw new AIDError('STORAGE_ERROR', 'All configured storage adapters failed', lastError);
  }
}

/**
 * Create a resilient storage adapter for browser and SSR environments.
 *
 * Probes the preferred Web Storage backend first (`session` by default, or
 * `local` for cross-tab persistence) and falls back cleanly to `MemoryStorage`
 * when Web Storage is unavailable or blocked.
 */
export function createSafeBrowserStorage(preference: 'session' | 'local' = 'session'): AIDStorage {
  const candidates: AIDStorage[] = [];
  const tryPush = (factory: () => AIDStorage): void => {
    try {
      const store = factory();
      const probeKey = '__ace_id_storage_probe__';
      store.set(probeKey, '1');
      store.remove(probeKey);
      candidates.push(store);
    } catch {
      // Storage backend unavailable or blocked in this context.
    }
  };

  if (preference === 'local') {
    tryPush(() => new LocalStorage());
    tryPush(() => new SessionStorage());
  } else {
    tryPush(() => new SessionStorage());
  }
  candidates.push(new MemoryStorage());

  return candidates.length === 1 ? (candidates[0] as AIDStorage) : new FallbackStorage(candidates);
}