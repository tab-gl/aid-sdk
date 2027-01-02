package cc.acebase.aceid;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/** OIDC Core at_hash/c_hash verification using the ID token's signing algorithm. */
public final class TokenHashes {
  private TokenHashes() {}
  public static void verify(Map<String, Object> claims, Map<String, Object> header, String accessToken, String authorizationCode, boolean require) {
    String algorithm = ModelSupport.string(header, "alg");
    String hash = switch (algorithm == null ? "" : algorithm) {
      case "RS256", "PS256", "ES256" -> "SHA-256"; case "RS384", "PS384", "ES384" -> "SHA-384";
      case "RS512", "PS512", "ES512", "EdDSA" -> "SHA-512"; default -> throw AceIdException.token("Unsupported token hash algorithm");
    };
    verifyOne("at_hash", claims.get("at_hash"), accessToken, hash, require);
    verifyOne("c_hash", claims.get("c_hash"), authorizationCode, hash, require);
  }
  private static void verifyOne(String name, Object claim, String value, String hash, boolean required) {
    int length = switch (hash) { case "SHA-256" -> 22; case "SHA-384" -> 32; default -> 43; };
    if (claim == null) { if (required && value != null) throw AceIdException.token("ID token is missing required " + name); return; }
    if (!(claim instanceof String text) || !text.matches("[A-Za-z0-9_-]+") || text.length() != length) throw AceIdException.token("Invalid " + name + " claim encoding");
    if (value == null) return;
    try {
      byte[] digest = MessageDigest.getInstance(hash).digest(value.getBytes(StandardCharsets.UTF_8));
      String expected = Jwt.base64Url(java.util.Arrays.copyOf(digest, digest.length / 2));
      if (!MessageDigest.isEqual(text.getBytes(StandardCharsets.US_ASCII), expected.getBytes(StandardCharsets.US_ASCII))) throw AceIdException.token(name + " does not match its token");
    } catch (AceIdException e) { throw e; } catch (Exception e) { throw AceIdException.token("Could not verify " + name, e); }
  }
}
