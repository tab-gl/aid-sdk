package cc.acebase.aceid;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.SecretKey;

/** Compact JWT/JWK verification for RS*, PS*, ES*, EdDSA and symmetric HMAC tokens. */
public final class Jwt {
  private Jwt() {}
  public static String base64Url(byte[] input) { return Base64.getUrlEncoder().withoutPadding().encodeToString(input); }
  public static byte[] base64UrlDecode(String input) { return Base64.getUrlDecoder().decode(input); }
  @SuppressWarnings("unchecked")
  public static Map<String, Object> payload(String token) {
    String[] parts = token.split("\\.", -1); if (parts.length != 3) throw AceIdException.token("JWT must be a compact JWS");
    return ModelSupport.map(Json.parse(new String(base64UrlDecode(parts[1]), StandardCharsets.UTF_8)));
  }
  @SuppressWarnings("unchecked")
  public static Map<String, Object> header(String token) {
    String[] parts = token.split("\\.", -1); if (parts.length != 3) throw AceIdException.token("JWT must be a compact JWS");
    return ModelSupport.map(Json.parse(new String(base64UrlDecode(parts[0]), StandardCharsets.UTF_8)));
  }
  public static void verify(String token, Object key, String issuer, String clientId, String audience, List<String> allowedAlgorithms, long nowSeconds, int clockSkewSeconds) {
    String[] parts = token.split("\\.", -1); if (parts.length != 3) throw AceIdException.token("JWT must be a compact JWS");
    Map<String, Object> header = header(token), payload = payload(token); String algorithm = ModelSupport.string(header, "alg");
    for (String name : List.of("jwk", "jku", "x5u", "x5c", "crit")) if (header.containsKey(name)) throw AceIdException.token("Forbidden JWS header " + name);
    if (algorithm == null || allowedAlgorithms != null && !allowedAlgorithms.contains(algorithm)) throw AceIdException.token("JWT signing algorithm is not allowed");
    boolean valid;
    try { valid = verifySignature(token, parts, key, algorithm, header); } catch (Exception e) { throw AceIdException.token("JWT signature verification failed", e); }
    if (!valid) throw AceIdException.token("JWT signature is invalid");
    long now = nowSeconds;
    Long iat = ModelSupport.number(payload, "iat"), exp = ModelSupport.number(payload, "exp"), nbf = ModelSupport.number(payload, "nbf");
    if (exp == null) throw AceIdException.token("JWT requires exp");
    if (exp < now - clockSkewSeconds || nbf != null && nbf > now + clockSkewSeconds || iat != null && iat > now + clockSkewSeconds) throw AceIdException.token("JWT is expired or not yet valid");
    if (issuer != null && !issuer.equals(ModelSupport.string(payload, "iss"))) throw AceIdException.token("JWT issuer mismatch");
    if (clientId != null && !clientId.equals(ModelSupport.string(payload, "aud")) && !audienceContains(payload.get("aud"), clientId)) throw AceIdException.token("JWT audience mismatch");
    if (audience != null && !audienceContains(payload.get("aud"), audience)) throw AceIdException.token("JWT audience mismatch");
    if (ModelSupport.string(payload, "azp") != null && clientId != null && !clientId.equals(ModelSupport.string(payload, "azp"))) throw AceIdException.token("JWT authorized party mismatch");
  }
  private static boolean audienceContains(Object audience, String expected) {
    if (audience instanceof String s) return s.equals(expected);
    if (audience instanceof List<?> values) return values.contains(expected);
    return false;
  }
  private static boolean verifySignature(String token, String[] parts, Object key, String algorithm, Map<String, Object> header) throws Exception {
    byte[] data = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), signature = base64UrlDecode(parts[2]);
    if (algorithm.startsWith("HS")) {
      if (!(key instanceof SecretKey secret) && !(key instanceof byte[] bytes)) throw AceIdException.configuration("HMAC JWT requires a secret key");
      byte[] secretBytes = key instanceof SecretKey s ? s.getEncoded() : (byte[]) key;
      if (secretBytes.length < 32) throw AceIdException.configuration("HMAC JWT secret must be at least 32 bytes");
      String hmac = algorithm.equals("HS256") ? "HmacSHA256" : algorithm.equals("HS384") ? "HmacSHA384" : "HmacSHA512";
      javax.crypto.Mac mac = javax.crypto.Mac.getInstance(hmac); mac.init(new javax.crypto.spec.SecretKeySpec(secretBytes, hmac));
      return java.security.MessageDigest.isEqual(mac.doFinal(data), signature);
    }
    if (key instanceof javax.crypto.SecretKey) throw AceIdException.configuration("Symmetric key cannot verify asymmetric JWT");
    String jca = switch (algorithm) {
      case "RS256" -> "SHA256withRSA"; case "RS384" -> "SHA384withRSA"; case "RS512" -> "SHA512withRSA";
      case "PS256", "PS384", "PS512" -> "RSASSA-PSS";
      case "ES256" -> "SHA256withECDSA"; case "ES384" -> "SHA384withECDSA"; case "ES512" -> "SHA512withECDSA";
      case "EdDSA" -> "Ed25519"; default -> throw AceIdException.token("Unsupported JWT algorithm: " + algorithm);
    };
    var verifier = java.security.Signature.getInstance(jca);
    if (algorithm.startsWith("PS")) {
      String hash = hashName(algorithm);
      verifier.setParameter(new java.security.spec.PSSParameterSpec(hash, "MGF1", new java.security.spec.MGF1ParameterSpec(hash), digestLength(algorithm), 1));
    }
    verifier.initVerify(publicKey(key, header, algorithm)); verifier.update(data);
    return verifier.verify(algorithm.startsWith("ES") ? rawEcdsaToDer(signature, curveSize(algorithm)) : signature);
  }
  public static java.security.PublicKey publicKey(Object key, Map<String, Object> jwk, String algorithm) throws Exception {
    if (key instanceof java.security.PublicKey publicKey) return publicKey;
    if (!(key instanceof Map)) throw AceIdException.configuration("JWT key must be a PublicKey or JWK object");
    @SuppressWarnings("unchecked") Map<String, Object> map = (Map<String, Object>) key; String kty = ModelSupport.string(map, "kty");
    if (kty == null) throw AceIdException.configuration("JWK is missing kty");
    if (kty.equals("RSA")) {
      BigInteger n = new BigInteger(1, base64UrlDecode(ModelSupport.requiredString(map, "n"))), e = new BigInteger(1, base64UrlDecode(ModelSupport.requiredString(map, "e")));
      return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
    }
    if (kty.equals("EC")) {
      String crv = ModelSupport.requiredString(map, "crv"); String curve = crv.equals("P-256") ? "secp256r1" : crv.equals("P-384") ? "secp384r1" : crv.equals("P-521") ? "secp521r1" : null;
      if (curve == null) throw AceIdException.configuration("Unsupported EC curve");
      var parameters = java.security.AlgorithmParameters.getInstance("EC"); parameters.init(new java.security.spec.ECGenParameterSpec(curve));
      var ec = parameters.getParameterSpec(java.security.spec.ECParameterSpec.class);
      BigInteger x = new BigInteger(1, base64UrlDecode(ModelSupport.requiredString(map, "x"))), y = new BigInteger(1, base64UrlDecode(ModelSupport.requiredString(map, "y")));
      return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), ec));
    }
    if (kty.equals("OKP") && ModelSupport.string(map, "crv").equals("Ed25519")) return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(concat(new byte[]{48,42,48,5,6,3,43,101,112,3,33,0}, base64UrlDecode(ModelSupport.requiredString(map, "x")))));
    throw AceIdException.configuration("Unsupported JWK key type");
  }
  private static byte[] concat(byte[]... arrays) { int length = 0; for (byte[] array : arrays) length += array.length; byte[] out = new byte[length]; int offset = 0; for (byte[] array : arrays) { System.arraycopy(array, 0, out, offset, array.length); offset += array.length; } return out; }
  public static String create(String claimsJson, PrivateKeyOrSecret key, String algorithm, String keyId) {
    if (key == null) throw AceIdException.configuration("JWT signing key is required");
    try {
      Map<String, Object> header = new LinkedHashMap<>(); header.put("alg", algorithm); header.put("typ", "JWT"); if (keyId != null) header.put("kid", keyId);
      String encoded = base64Url(Json.stringify(header).getBytes(StandardCharsets.UTF_8)) + "." + base64Url(claimsJson.getBytes(StandardCharsets.UTF_8));
      byte[] signature;
      if (key.secret != null) {
        String hmac = algorithm.equals("HS256") ? "HmacSHA256" : algorithm.equals("HS384") ? "HmacSHA384" : "HmacSHA512";
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance(hmac); mac.init(new javax.crypto.spec.SecretKeySpec(key.secret, hmac)); signature = mac.doFinal(encoded.getBytes(StandardCharsets.US_ASCII));
      } else {
        String jca = switch (algorithm) { case "RS256" -> "SHA256withRSA"; case "RS384" -> "SHA384withRSA"; case "RS512" -> "SHA512withRSA"; case "PS256" -> "RSASSA-PSS"; case "PS384" -> "RSASSA-PSS"; case "PS512" -> "RSASSA-PSS"; case "ES256" -> "SHA256withECDSA"; case "ES384" -> "SHA384withECDSA"; case "ES512" -> "SHA512withECDSA"; case "EdDSA" -> "Ed25519"; default -> throw AceIdException.configuration("Unsupported signing algorithm"); };
        var signer = java.security.Signature.getInstance(jca);
        if (algorithm.startsWith("PS")) { var pss = new java.security.spec.PSSParameterSpec(hashName(algorithm), "MGF1", new java.security.spec.MGF1ParameterSpec(hashName(algorithm)), digestLength(algorithm), 1); signer.setParameter(pss); }
        signer.initSign(key.privateKey); signer.update(encoded.getBytes(StandardCharsets.US_ASCII)); signature = signer.sign();
        if (algorithm.startsWith("ES")) signature = rawEcdsa(signature, curveSize(algorithm));
      }
      return encoded + "." + base64Url(signature);
    } catch (Exception e) { throw AceIdException.token("JWT signing failed", e); }
  }
  private static String hashName(String algorithm) { return "SHA-" + algorithm.substring(2); }
  private static int digestLength(String algorithm) { return Integer.parseInt(algorithm.substring(2)) / 8; }
  private static int curveSize(String algorithm) { return algorithm.equals("ES256") ? 32 : algorithm.equals("ES384") ? 48 : 66; }
  private static byte[] rawEcdsa(byte[] der, int size) throws Exception {
    if (der[0] != 0x30) throw new Exception("Invalid ECDSA signature"); int offset = 2; if ((der[1] & 0x80) != 0) offset = 2 + (der[1] & 0x7f);
    if (der[offset++] != 0x02) throw new Exception("Invalid ECDSA signature"); int rLength = der[offset++] & 0xff; BigInteger r = new BigInteger(java.util.Arrays.copyOfRange(der, offset, offset + rLength)); offset += rLength;
    if (der[offset++] != 0x02) throw new Exception("Invalid ECDSA signature"); int sLength = der[offset++] & 0xff; BigInteger s = new BigInteger(java.util.Arrays.copyOfRange(der, offset, offset + sLength));
    byte[] out = new byte[size * 2]; byte[] rb = r.toByteArray(), sb = s.toByteArray(); System.arraycopy(rb, Math.max(0, rb.length - size), out, size - Math.min(size, rb.length), Math.min(size, rb.length)); System.arraycopy(sb, Math.max(0, sb.length - size), out, size * 2 - Math.min(size, sb.length), Math.min(size, sb.length)); return out;
  }
  private static byte[] rawEcdsaToDer(byte[] raw, int size) throws Exception {
    if (raw.length != size * 2) throw AceIdException.token("Invalid ECDSA signature length");
    byte[] r = new BigInteger(1, java.util.Arrays.copyOfRange(raw, 0, size)).toByteArray();
    byte[] s = new BigInteger(1, java.util.Arrays.copyOfRange(raw, size, raw.length)).toByteArray();
    byte[] body = concat(new byte[]{2, (byte) r.length}, r, new byte[]{2, (byte) s.length}, s);
    if (body.length >= 128) throw AceIdException.token("Invalid ECDSA signature");
    return concat(new byte[]{48, (byte) body.length}, body);
  }
  public record PrivateKeyOrSecret(java.security.PrivateKey privateKey, byte[] secret) {
    public PrivateKeyOrSecret(java.security.PrivateKey privateKey) { this(privateKey, null); }
    public PrivateKeyOrSecret(byte[] secret) { this(null, secret); }
  }
}
