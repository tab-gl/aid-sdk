package cc.acebase.aceid;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/** RFC 7636 PKCE S256 helpers. */
public final class Pkce {
  private static final SecureRandom RANDOM = new SecureRandom();
  private Pkce() {}
  public static String base64Url(byte[] value) { return Base64.getUrlEncoder().withoutPadding().encodeToString(value); }
  public static byte[] base64UrlDecode(String value) { return Base64.getUrlDecoder().decode(value); }
  public static String randomString(int bytes) {
    if (bytes < 16 || bytes > 96) throw AceIdException.configuration("random byte length must be between 16 and 96");
    byte[] value = new byte[bytes]; RANDOM.nextBytes(value); return base64Url(value);
  }
  public static String codeVerifier() { return randomString(32); }
  public static String codeChallenge(String verifier) {
    if (verifier == null || verifier.length() < 43 || verifier.length() > 128) throw AceIdException.configuration("code_verifier must be 43..128 characters");
    try {
      return base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    } catch (Exception e) { throw new IllegalStateException(e); }
  }
}
