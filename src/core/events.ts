import type { AIDSession } from './types.js';

export type AIDErrorOperation =
  | 'signin'
  | 'callback'
  | 'refresh'
  | 'logout'
  | 'profile'
  | 'recovery'
  | 'backchannel';

export interface AIDEventMap {
  login: { session: AIDSession; method: 'redirect' | 'popup' | 'tab-sync' | 'device' | 'import' };
  logout: { reason: 'local' | 'tab-sync' | 'invalid-grant' | 'provider-logout' };
  refresh: { session: AIDSession; rotated: boolean };
  expiring: { session: AIDSession; expiresAt: number; remainingMs: number };
  expired: { session: AIDSession; expiresAt: number };
  error: { operation: AIDErrorOperation; error: Error };
  'tab-sync': { action: 'updated' | 'cleared'; session: AIDSession | null };
  backchannel: { sid?: string; sub?: string };
}

export type AIDEventName = keyof AIDEventMap;

export type AIDEventListener<K extends AIDEventName> = (payload: AIDEventMap[K]) => void;

/**
 * Optional lifecycle callbacks supplied via {@link AIDConfig.hooks}.
 */
export interface AIDEventHooks {
  onLogin?: AIDEventListener<'login'>;
  onLogout?: AIDEventListener<'logout'>;
  onRefresh?: AIDEventListener<'refresh'>;
  onExpiring?: AIDEventListener<'expiring'>;
  onExpired?: AIDEventListener<'expired'>;
  onError?: AIDEventListener<'error'>;
  onTabSync?: AIDEventListener<'tab-sync'>;
  onBackChannelLogout?: AIDEventListener<'backchannel'>;
}

const HOOK_EVENT_MAP: ReadonlyArray<readonly [keyof AIDEventHooks, AIDEventName]> = [
  ['onLogin', 'login'],
  ['onLogout', 'logout'],
  ['onRefresh', 'refresh'],
  ['onExpiring', 'expiring'],
  ['onExpired', 'expired'],
  ['onError', 'error'],
  ['onTabSync', 'tab-sync'],
  ['onBackChannelLogout', 'backchannel'],
];

/**
 * Lightweight, fault-isolated event emitter for SDK lifecycle events.
 */
export class AuthEventBus {
  private readonly listeners = new Map<AIDEventName, Set<(payload: unknown) => void>>();

  registerHooks(hooks: AIDEventHooks | undefined): void {
    if (!hooks) return;
    for (const [hookName, eventName] of HOOK_EVENT_MAP) {
      const handler = hooks[hookName];
      if (typeof handler === 'function') {
        this.on(eventName, handler as AIDEventListener<typeof eventName>);
      }
    }
  }

  on<K extends AIDEventName>(event: K, listener: AIDEventListener<K>): () => void {
    if (typeof listener !== 'function') {
      throw new TypeError(`Event listener for "${event}" must be a function`);
    }
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    const fn = listener as (payload: unknown) => void;
    set.add(fn);
    return () => {
      set?.delete(fn);
      if (set && set.size === 0) this.listeners.delete(event);
    };
  }

  once<K extends AIDEventName>(event: K, listener: AIDEventListener<K>): () => void {
    if (typeof listener !== 'function') {
      throw new TypeError(`Event listener for "${event}" must be a function`);
    }
    let unsubscribe: (() => void) | undefined;
    const wrapper: AIDEventListener<K> = (payload) => {
      unsubscribe?.();
      listener(payload);
    };
    unsubscribe = this.on(event, wrapper);
    return unsubscribe;
  }

  emit<K extends AIDEventName>(event: K, payload: AIDEventMap[K]): void {
    const set = this.listeners.get(event);
    if (!set || set.size === 0) return;
    for (const listener of [...set]) {
      try {
        listener(payload);
      } catch {
        // An application hook must never disrupt authentication or other hooks.
      }
    }
  }

  hasListeners(event: AIDEventName): boolean {
    const set = this.listeners.get(event);
    return Boolean(set && set.size > 0);
  }

  clear(): void {
    this.listeners.clear();
  }
}
