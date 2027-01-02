package cc.acebase.aceid;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Versioned session envelope; import still performs ID-token and tenant verification. */
public final class SessionExport {
  public static final String FORMAT = "ace-id-session";
  public static final int VERSION = 1;
  private SessionExport() {}
  public static String serialize(AceIdSession session) {
    if (session == null) throw AceIdException.configuration("session is required");
    Map<String, Object> envelope = new LinkedHashMap<>(); envelope.put("format", FORMAT); envelope.put("version", VERSION); envelope.put("session", session.toJson());
    return Json.stringify(envelope);
  }
  public static AceIdSession parse(String raw) {
    if (raw == null || raw.isEmpty() || raw.getBytes(StandardCharsets.UTF_8).length > 1024 * 1024) throw AceIdException.token("Session export is empty or too large");
    try {
      Map<String, Object> envelope = ModelSupport.map(Json.parse(raw));
      if (!FORMAT.equals(envelope.get("format")) || !Long.valueOf(VERSION).equals(envelope.get("version"))) throw AceIdException.token("Unsupported session export format");
      Map<String, Object> session = ModelSupport.map(envelope.get("session"));
      Map<String, Object> user = ModelSupport.map(session.get("user"));
      Map<String, Object> tokens = ModelSupport.map(session.get("tokens"));
      ModelSupport.requiredString(user, "sub");
      ModelSupport.requiredString(tokens, "accessToken");
      ModelSupport.requiredString(tokens, "tokenType");
      for (String field : List.of("issuer", "clientId", "nonce", "sid")) {
        if (session.containsKey(field)) ModelSupport.requiredString(session, field);
      }
      return AceIdSession.fromJson(session);
    } catch (AceIdException e) { throw e; } catch (Exception e) { throw AceIdException.token("Invalid session export", e); }
  }
  public static void assertTenant(AceIdSession session, String issuer, String clientId) {
    if (!issuer.equals(session.issuer()) || !clientId.equals(session.clientId())) throw AceIdException.token("Exported session belongs to a different issuer or client");
  }
}
