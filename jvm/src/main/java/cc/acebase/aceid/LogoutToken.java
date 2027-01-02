package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** OIDC Back-Channel Logout token claim validation and bounded replay protection. */
public final class LogoutToken {
  public static final String EVENT = "http://schemas.openid.net/event/backchannel-logout";
  private LogoutToken() {}
  public static Map<String, Object> validateClaims(Map<String, Object> claims, Map<String, Object> header) {
    Object events = claims.get("events");
    if (!(events instanceof Map<?, ?> map) || !(map.get(EVENT) instanceof Map<?, ?>)) throw AceIdException.token("Logout token is missing back-channel logout events");
    if (claims.containsKey("nonce")) throw AceIdException.token("Logout token must not contain nonce");
    if (ModelSupport.string(claims, "sub") == null && ModelSupport.string(claims, "sid") == null) throw AceIdException.token("Logout token requires sub or sid");
    if (ModelSupport.string(claims, "jti") == null || ModelSupport.number(claims, "iat") == null) throw AceIdException.token("Logout token requires jti and iat");
    String typ = ModelSupport.string(header, "typ"); if (typ != null && !typ.equals("logout+jwt")) throw AceIdException.token("Invalid logout token typ");
    return claims;
  }
  public static Map<String, Object> verify(String token, Object key, String issuer, String clientId, List<String> algorithms, long now, int skew) {
    Map<String, Object> header = Jwt.header(token), claims = Jwt.payload(token);
    Jwt.verify(token, key, issuer, null, null, algorithms, now, skew);
    Object aud = claims.get("aud"); boolean matches = aud instanceof String s && s.equals(clientId) || aud instanceof List<?> values && values.contains(clientId);
    if (!matches) throw AceIdException.token("Logout token audience mismatch");
    return validateClaims(claims, header);
  }
  public static final class ReplayCache {
    private final int maxEntries; private final Map<String, Long> entries = new java.util.concurrent.ConcurrentHashMap<>();
    public ReplayCache() { this(10_000); }
    public ReplayCache(int maxEntries) { if (maxEntries < 1) throw AceIdException.configuration("maxEntries must be positive"); this.maxEntries = maxEntries; }
    public synchronized void checkAndRecord(String jti) { checkAndRecord(jti, System.currentTimeMillis() / 1000); }
    public synchronized void checkAndRecord(String jti, long now) {
      if (jti == null || jti.isEmpty()) throw AceIdException.token("Logout token jti is required");
      entries.entrySet().removeIf(entry -> entry.getValue() < now - 86400);
      if (entries.containsKey(jti)) throw AceIdException.token("Logout token has already been processed");
      if (entries.size() >= maxEntries) { String oldest = entries.entrySet().stream().min(Map.Entry.comparingByValue()).orElseThrow().getKey(); entries.remove(oldest); }
      entries.put(jti, now);
    }
  }
}
