package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.Map;

/** Persisted session with tenant and OIDC session identifiers for safe export/import. */
public record AceIdSession(
    AceIdUser user, AceIdTokens tokens, String nonce, Long authTime,
    String issuer, String clientId, String sid) {
  public AceIdSession(AceIdUser user, AceIdTokens tokens) { this(user, tokens, null, null, null, null, null); }
  public Map<String, Object> toJson() {
    Map<String, Object> out = new LinkedHashMap<>(); out.put("user", user.toJson()); out.put("tokens", tokens.toJson());
    if (nonce != null) out.put("nonce", nonce); if (authTime != null) out.put("authTime", authTime);
    if (issuer != null) out.put("issuer", issuer); if (clientId != null) out.put("clientId", clientId); if (sid != null) out.put("sid", sid);
    return out;
  }
  @SuppressWarnings("unchecked")
  public static AceIdSession fromJson(Map<String, Object> value) {
    return new AceIdSession(AceIdUser.fromClaims(ModelSupport.map(value.get("user"))),
        AceIdTokens.fromExport(ModelSupport.map(value.get("tokens"))), ModelSupport.string(value, "nonce"),
        ModelSupport.number(value, "authTime"), ModelSupport.string(value, "issuer"),
        ModelSupport.string(value, "clientId"), ModelSupport.string(value, "sid"));
  }
}
