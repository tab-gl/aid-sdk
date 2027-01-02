package cc.acebase.aceid;

import java.util.Map;

final class ModelSupport {
  private ModelSupport() {}
  static String string(Map<String, Object> map, String key) {
    Object value = map.get(key); return value instanceof String s && !s.isEmpty() ? s : null;
  }
  static Long number(Map<String, Object> map, String key) {
    Object value = map.get(key);
    if (value instanceof Number n) return n.longValue();
    return null;
  }
  static Map<String, Object> map(Object value) {
    if (!(value instanceof Map)) throw AceIdException.token("Expected a JSON object");
    @SuppressWarnings("unchecked") var result = (Map<String, Object>) value;
    return result;
  }
  static String requiredString(Map<String, Object> map, String key) {
    String value = string(map, key);
    if (value == null) throw AceIdException.token("Missing required string field: " + key);
    return value;
  }
}
