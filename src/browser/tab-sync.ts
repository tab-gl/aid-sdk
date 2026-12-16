const SYNC_PROTOCOL = 'ace-id-sync-v1';

export type TabSyncAction = 'updated' | 'cleared';

interface SyncWireMessage {
  protocol: typeof SYNC_PROTOCOL;
  tabId: string;
  key: string;
  action: TabSyncAction;
  timestamp: number;
}

export interface TabSyncOptions {
  channelName: string;
  sessionKey: string;
  onRemoteChange: (action: TabSyncAction) => void;
}

function createTabId(): string {
  try {
    if (typeof globalThis.crypto?.randomUUID === 'function') {
      return globalThis.crypto.randomUUID();
    }
  } catch {
    // Fall back to timestamp + Math.random below.
  }
  return `tab-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function readSyncMessage(value: unknown): SyncWireMessage | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const msg = value as Record<string, unknown>;
  if (
    msg.protocol !== SYNC_PROTOCOL ||
    typeof msg.tabId !== 'string' ||
    !msg.tabId ||
    typeof msg.key !== 'string' ||
    (msg.action !== 'updated' && msg.action !== 'cleared')
  ) {
    return null;
  }
  return msg as unknown as SyncWireMessage;
}

/**
 * Coordinates login, logout, and token updates across browser tabs without ever
 * sending credentials over BroadcastChannel. Only metadata (`updated` / `cleared`)
 * crosses the channel; receiving tabs re-read and validate from storage.
 */
export class TabSyncManager {
  private readonly tabId = createTabId();
  private readonly channelName: string;
  private readonly sessionKey: string;
  private readonly onRemoteChange: (action: TabSyncAction) => void;
  private channel?: BroadcastChannel;
  private storageListener?: (event: StorageEvent) => void;
  private active = false;

  constructor(options: TabSyncOptions) {
    this.channelName = options.channelName;
    this.sessionKey = options.sessionKey;
    this.onRemoteChange = options.onRemoteChange;
  }

  get isActive(): boolean {
    return this.active;
  }

  start(): void {
    if (this.active) return;
    // Cross-tab sync is strictly browser-only: never open storage listeners or
    // BroadcastChannel handles in SSR/Node server runtimes.
    if (typeof globalThis.window === 'undefined') return;
    this.active = true;

    if (typeof globalThis.window.addEventListener === 'function') {
      this.storageListener = (event: StorageEvent) => {
        // `key === null` signals `Storage.clear()`.
        if (event.key === null) {
          this.onRemoteChange('cleared');
          return;
        }
        if (event.key !== this.sessionKey) return;
        this.onRemoteChange(event.newValue === null ? 'cleared' : 'updated');
      };
      try {
        globalThis.window.addEventListener('storage', this.storageListener);
      } catch {
        this.storageListener = undefined;
      }
    }

    if (typeof globalThis.BroadcastChannel === 'function') {
      try {
        const channel = new globalThis.BroadcastChannel(this.channelName);
        channel.onmessage = (event: MessageEvent) => {
          const msg = readSyncMessage(event.data);
          if (!msg || msg.tabId === this.tabId || msg.key !== this.sessionKey) return;
          try {
            this.onRemoteChange(msg.action);
          } catch {
            // Isolate remote sync handler errors so the channel remains healthy.
          }
        };
        channel.onmessageerror = () => {
          // Ignore malformed structured-clone messages from external frames.
        };
        // Never keep a Node test/SSR process alive on an open BroadcastChannel.
        (channel as unknown as { unref?: () => void }).unref?.();
        this.channel = channel;
      } catch {
        this.channel = undefined;
      }
    }
  }

  broadcast(action: TabSyncAction): void {
    if (!this.active || !this.channel) return;
    const payload: SyncWireMessage = {
      protocol: SYNC_PROTOCOL,
      tabId: this.tabId,
      key: this.sessionKey,
      action,
      timestamp: Date.now(),
    };
    try {
      this.channel.postMessage(payload);
    } catch {
      // A channel closed by browser lifecycle/sleep is detached cleanly while
      // window.storage events remain active as fallback.
      try {
        this.channel.onmessage = null;
        this.channel.close();
      } catch {
        // Best-effort cleanup.
      }
      this.channel = undefined;
    }
  }

  stop(): void {
    if (!this.active) return;
    this.active = false;

    if (
      this.storageListener &&
      typeof globalThis.window !== 'undefined' &&
      typeof globalThis.window.removeEventListener === 'function'
    ) {
      try {
        globalThis.window.removeEventListener('storage', this.storageListener);
      } catch {
        // Best-effort cleanup.
      }
    }
    this.storageListener = undefined;

    if (this.channel) {
      try {
        this.channel.onmessage = null;
        this.channel.close();
      } catch {
        // Best-effort cleanup.
      }
      this.channel = undefined;
    }
  }
}
