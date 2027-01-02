package cc.acebase.aceid;

import java.util.concurrent.atomic.AtomicBoolean;

/** Cooperative cancellation token for device polling and blocking HTTP work. */
public final class Cancellation {
  private final AtomicBoolean cancelled = new AtomicBoolean();
  public void cancel() { cancelled.set(true); }
  public boolean isCancelled() { return cancelled.get(); }
  public void throwIfCancelled() {
    if (isCancelled()) throw AceIdException.network("Operation cancelled", null);
  }
}
