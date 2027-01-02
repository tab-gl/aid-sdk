package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.Map;

/** OAuth token response with absolute expiry kept separate from relative lifetime. */
public record AceIdTokens(
    String accessToken, String tokenType, String idToken, String refreshToken,
    Long expiresIn, Long expiresAt, Long obtainedAt, String scope) {
  public AceIdTokens {
    if (accessToken == null || accessToken.isEmpty()) throw AceIdException.configuration("accessToken is required");
    if (tokenType == null || tokenType.isEmpty()) tokenType = "Bearer";
  }
  public AceIdTokens(String accessToken) { this(accessToken, "Bearer", null, null, null, null, null, null); }
  public static AceIdTokens fromJson(Map<String, Object> value) {
    Long obtained = ModelSupport.number(value, "obtained_at");
    Long expiresAt = ModelSupport.number(value, "expires_at");
    Long expiresIn = ModelSupport.number(value, "expires_in");
    long now = System.currentTimeMillis();
    if (obtained == null) obtained = now;
    if (expiresAt == null && expiresIn != null) expiresAt = obtained + expiresIn * 1000;
    return new AceIdTokens(
        ModelSupport.requiredString(value, "access_token"),
        value.get("token_type") instanceof String s ? s : "Bearer",
        ModelSupport.string(value, "id_token"), ModelSupport.string(value, "refresh_token"),
        expiresIn, expiresAt, obtained, ModelSupport.string(value, "scope"));
  }
  public Map<String, Object> toJson() {
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("accessToken", accessToken); out.put("tokenType", tokenType);
    if (idToken != null) out.put("idToken", idToken); if (refreshToken != null) out.put("refreshToken", refreshToken);
    if (expiresIn != null) out.put("expiresIn", expiresIn); if (expiresAt != null) out.put("expiresAt", expiresAt);
    if (obtainedAt != null) out.put("obtainedAt", obtainedAt); if (scope != null) out.put("scope", scope);
    return out;
  }
  public static AceIdTokens fromExport(Map<String, Object> value) {
    return new AceIdTokens(ModelSupport.requiredString(value, "accessToken"),
        value.get("tokenType") instanceof String s ? s : "Bearer", ModelSupport.string(value, "idToken"),
        ModelSupport.string(value, "refreshToken"), ModelSupport.number(value, "expiresIn"),
        ModelSupport.number(value, "expiresAt"), ModelSupport.number(value, "obtainedAt"), ModelSupport.string(value, "scope"));
  }
}
