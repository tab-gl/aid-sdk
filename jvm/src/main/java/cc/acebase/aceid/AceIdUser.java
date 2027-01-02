package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.Map;

/** Verified end-user identity; claims are retained for OIDC extensions. */
public record AceIdUser(String sub, Map<String, Object> claims) {
  public AceIdUser {
    if (sub == null || sub.isEmpty()) throw AceIdException.token("User subject is required");
    claims = Map.copyOf(claims == null ? Map.of() : claims);
  }
  public AceIdUser(String sub) { this(sub, Map.of()); }
  public static AceIdUser fromClaims(Map<String, Object> claims) {
    return new AceIdUser(ModelSupport.requiredString(claims, "sub"), new LinkedHashMap<>(claims));
  }
  public Map<String, Object> toJson() { return new LinkedHashMap<>(claims); }
  public String get(String name) { Object value = claims.get(name); return value instanceof String s ? s : null; }
}
