package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** RFC 7662 response validation shared by provider introspection calls and conformance tests. */
public final class Introspection {
  private Introspection() {}

  public static AceIdIntrospectionResult parse(Map<String, Object> payload, String clientId, double nowSeconds) {
    if (payload == null || !(payload.get("active") instanceof Boolean active)) {
      throw AceIdException.token("Introspection response requires a boolean active claim");
    }
    if (clientId == null || clientId.isEmpty() || !Double.isFinite(nowSeconds)) {
      throw AceIdException.configuration("Introspection requires a client ID and finite clock");
    }
    for (String field : List.of("sub", "scope", "iss", "token_type", "username")) {
      if (payload.containsKey(field) && !(payload.get(field) instanceof String)) {
        throw AceIdException.token("Introspection " + field + " claim must be a string");
      }
    }
    if (payload.containsKey("client_id")) {
      if (!(payload.get("client_id") instanceof String value) || value.isEmpty() || !value.equals(clientId)) {
        throw AceIdException.token("Introspection client_id does not match this client");
      }
    }
    if (payload.containsKey("aud")) {
      Object value = payload.get("aud");
      List<?> audiences = value instanceof String ? List.of(value) : value instanceof List<?> list ? list : List.of();
      if (audiences.isEmpty() || audiences.stream().anyMatch(item -> !(item instanceof String text) || text.isEmpty()) ||
          !audiences.contains(clientId)) {
        throw AceIdException.token("Introspection audience does not match this client");
      }
    }
    Double exp = null;
    Double nbf = null;
    for (String field : List.of("exp", "iat", "nbf")) {
      if (!payload.containsKey(field)) continue;
      Object value = payload.get(field);
      if (!(value instanceof Number number) || !Double.isFinite(number.doubleValue())) {
        throw AceIdException.token("Introspection " + field + " claim must be a valid timestamp");
      }
      if (field.equals("exp")) exp = number.doubleValue();
      if (field.equals("nbf")) nbf = number.doubleValue();
    }
    boolean effectiveActive = active && (exp == null || exp > nowSeconds) && (nbf == null || nbf <= nowSeconds);
    return new AceIdIntrospectionResult(effectiveActive, new LinkedHashMap<>(payload));
  }
}
