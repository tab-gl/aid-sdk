package cc.acebase.aceid;

import java.util.Map;

/** Normalized RFC 8628 device authorization response. */
public record DeviceAuthorization(
    String deviceCode, String userCode, String formattedUserCode, String verificationUri,
    String verificationUriComplete, double expiresIn, long expiresAt, double intervalSeconds) {
  public static DeviceAuthorization parse(Map<String, Object> value) { return parse(value, System.currentTimeMillis()); }
  public static DeviceAuthorization parse(Map<String, Object> value, long nowMs) {
    String device = ModelSupport.requiredString(value, "device_code"), user = ModelSupport.requiredString(value, "user_code");
    String uri = ModelSupport.requiredString(value, "verification_uri"), complete = ModelSupport.requiredString(value, "verification_uri_complete");
    Double expires = value.get("expires_in") instanceof Number n ? n.doubleValue() : null;
    if (expires == null || !Double.isFinite(expires) || expires <= 0) throw AceIdException.token("Invalid device expires_in");
    double interval = value.get("interval") instanceof Number n && Double.isFinite(n.doubleValue()) && n.doubleValue() > 0 ? n.doubleValue() : 5;
    return new DeviceAuthorization(device, user, formatUserCode(user), uri, complete, expires, nowMs + (long) (expires * 1000), interval);
  }
  public static String errorFromPayload(Map<String, Object> value) {
    String error = ModelSupport.string(value, "error");
    return error != null && java.util.List.of("authorization_pending", "slow_down", "access_denied", "expired_token").contains(error) ? error : null;
  }
  public static String formatUserCode(String userCode) {
    String cleaned = userCode.replaceAll("[^A-Za-z0-9]", "").toUpperCase(java.util.Locale.ROOT);
    if (cleaned.isEmpty()) return userCode;
    StringBuilder formatted = new StringBuilder();
    for (int i = 0; i < cleaned.length(); i++) { if (i > 0 && i % 4 == 0) formatted.append('-'); formatted.append(cleaned.charAt(i)); }
    return formatted.toString();
  }
}
