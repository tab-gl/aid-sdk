import { AIDError } from '../core/errors.js';
import type { AIDSessionState } from '../core/session-state.js';
import type { AIDAuthorizationOptions, AIDCallbackResult, AIDConfig, AIDSession } from '../core/types.js';
import { AID } from './client.js';

const PROVIDER_ID_PATTERN = /^[A-Za-z0-9._-]{1,24}$/;

export interface MultiProviderOptions {
  /** Initial active provider ID. Defaults to the first configured key. */
  defaultProvider?: string;
  /** Shared storage prefix namespace. Defaults to `aid`. */
  storageKeyPrefix?: string;
}

export interface MultiProviderStateChange {
  providerId: string;
  state: AIDSessionState;
}

/**
 * Manages multiple configured OIDC identity providers under isolated storage
 * namespaces without requiring callers to recreate clients manually.
 */
export class AIDMultiProvider {
  private readonly clients = new Map<string, AID>();
  private activeId: string;

  constructor(
    providers: Record<string, AIDConfig>,
    options: MultiProviderOptions = {},
  ) {
    if (!providers || typeof providers !== 'object' || Array.isArray(providers)) {
      throw new AIDError('CONFIGURATION_ERROR', 'AIDMultiProvider requires a providers map');
    }
    const entries = Object.entries(providers);
    if (entries.length === 0) {
      throw new AIDError('CONFIGURATION_ERROR', 'AIDMultiProvider requires at least one provider');
    }

    const basePrefix = options.storageKeyPrefix ?? 'aid';
    for (const [id, cfg] of entries) {
      if (!PROVIDER_ID_PATTERN.test(id)) {
        throw new AIDError(
          'CONFIGURATION_ERROR',
          `Invalid provider ID "${id}": use 1–24 characters of [A-Za-z0-9._-]`,
        );
      }
      const prefix = cfg.storageKeyPrefix ?? `${basePrefix}:${id}`.slice(0, 32);
      this.clients.set(id, new AID({ ...cfg, storageKeyPrefix: prefix }));
    }

    if (options.defaultProvider !== undefined) {
      if (!this.clients.has(options.defaultProvider)) {
        throw new AIDError(
          'CONFIGURATION_ERROR',
          `defaultProvider "${options.defaultProvider}" is not registered`,
        );
      }
      this.activeId = options.defaultProvider;
    } else {
      this.activeId = (entries[0] as [string, AIDConfig])[0];
    }
  }

  /** Return all registered provider identifiers. */
  list(): string[] {
    return [...this.clients.keys()];
  }

  has(providerId: string): boolean {
    return this.clients.has(providerId);
  }

  /** Retrieve the underlying {@link AID} client for a registered provider. */
  get(providerId: string): AID {
    const client = this.clients.get(providerId);
    if (!client) {
      throw new AIDError('CONFIGURATION_ERROR', `Unknown identity provider "${providerId}"`);
    }
    return client;
  }

  getActiveProviderId(): string {
    return this.activeId;
  }

  setActiveProvider(providerId: string): AID {
    const client = this.get(providerId);
    this.activeId = providerId;
    return client;
  }

  getActiveClient(): AID {
    return this.get(this.activeId);
  }

  getActiveSession(): AIDSession | null {
    return this.getActiveClient().getSession();
  }

  async signIn(
    providerId: string,
    options?: AIDAuthorizationOptions & { returnTo?: string },
  ): Promise<void> {
    const client = this.setActiveProvider(providerId);
    return client.signIn(options);
  }

  async signInWithPopup(
    providerId: string,
    options?: AIDAuthorizationOptions & { returnTo?: string },
  ): Promise<AIDCallbackResult> {
    const client = this.setActiveProvider(providerId);
    return client.signInWithPopup(options);
  }

  async handleCallback(providerId: string, url?: string): Promise<AIDCallbackResult> {
    const client = this.setActiveProvider(providerId);
    return client.handleCallback(url);
  }

  async signOut(providerId?: string, options?: { redirectTo?: string; revoke?: boolean }): Promise<boolean> {
    const client = this.get(providerId ?? this.activeId);
    return client.signOut(options);
  }

  async signOutAll(options?: { redirectTo?: string; revoke?: boolean }): Promise<void> {
    const list = [...this.clients.values()];
    for (let i = 0; i < list.length; i += 1) {
      const client = list[i] as AID;
      // Only pass redirectTo on the final client so earlier sign-outs complete locally first.
      await client.signOut(i === list.length - 1 ? options : {});
    }
  }

  onAuthStateChange(listener: (change: MultiProviderStateChange) => void): () => void {
    const unsubs: Array<() => void> = [];
    for (const [providerId, client] of this.clients) {
      unsubs.push(client.onAuthStateChange((state) => listener({ providerId, state })));
    }
    return () => {
      for (const unsub of unsubs) unsub();
    };
  }

  destroy(): void {
    for (const client of this.clients.values()) {
      client.destroy();
    }
  }
}

export function createMultiProviderAID(
  providers: Record<string, AIDConfig>,
  options?: MultiProviderOptions,
): AIDMultiProvider {
  return new AIDMultiProvider(providers, options);
}
