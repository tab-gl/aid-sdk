package cc.acebase.aceid;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Small thread-safe session event bus shared by public and confidential clients. */
public final class EventBus {
  private final Map<String, List<Consumer<Map<String, Object>>>> listeners = new ConcurrentHashMap<>();
  public AutoCloseable on(String event, Consumer<Map<String, Object>> listener) {
    listeners.computeIfAbsent(event, ignored -> new CopyOnWriteArrayList<>()).add(listener);
    return () -> listeners.getOrDefault(event, List.of()).remove(listener);
  }
  public void emit(String event, Map<String, Object> payload) {
    for (var listener : listeners.getOrDefault(event, List.of())) {
      try { listener.accept(payload); } catch (RuntimeException ignored) { /* observers cannot break auth */ }
    }
  }
}
