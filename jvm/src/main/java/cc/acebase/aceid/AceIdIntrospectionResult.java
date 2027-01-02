package cc.acebase.aceid;

import java.util.Map;

/** RFC 7662 introspection result with inconsistent time claims forced inactive. */
public record AceIdIntrospectionResult(boolean active, Map<String, Object> claims) {
  public AceIdIntrospectionResult { claims = java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(claims == null ? Map.of() : claims)); }
  public String subject() { return claims.get("sub") instanceof String s ? s : null; }
}
