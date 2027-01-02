package cc.acebase.aceid;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** RFC 9449 DPoP keys, fresh proofs, authenticated key persistence and nonce retry. */
public final class Dpop {
  private Dpop() {}
  public static KeyPair generateKeyPair() {
    try { KeyPairGenerator generator = KeyPairGenerator.getInstance("EC"); generator.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom()); return generator.generateKeyPair(); }
    catch (Exception e) { throw AceIdException.configuration("DPoP requires EC P-256", e); }
  }
  public static Map<String, Object> publicJwk(ECPublicKey key) {
    Map<String, Object> jwk = new LinkedHashMap<>(); jwk.put("kty", "EC"); jwk.put("crv", "P-256");
    jwk.put("x", Jwt.base64Url(unsigned(key.getW().getAffineX()))); jwk.put("y", Jwt.base64Url(unsigned(key.getW().getAffineY()))); return jwk;
  }
  public static String thumbprint(Map<String, Object> jwk) {
    String canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + ModelSupport.requiredString(jwk, "x") + "\",\"y\":\"" + ModelSupport.requiredString(jwk, "y") + "\"}";
    try { return Jwt.base64Url(java.security.MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8))); }
    catch (Exception e) { throw new IllegalStateException(e); }
  }
  public static String proof(KeyPair pair, String method, String url, String nonce) { return proof(pair, method, url, nonce, System.currentTimeMillis() / 1000); }
  public static String proof(KeyPair pair, String method, String url, String nonce, long now) {
    if (!(pair.getPrivate() instanceof ECPrivateKey) || !(pair.getPublic() instanceof ECPublicKey)) throw AceIdException.configuration("DPoP requires an EC P-256 key pair");
    try {
      Map<String, Object> header = new LinkedHashMap<>(); header.put("typ", "dpop+jwt"); header.put("alg", "ES256"); header.put("jwk", publicJwk((ECPublicKey) pair.getPublic()));
      Map<String, Object> claims = new LinkedHashMap<>(); claims.put("jti", Pkce.randomString(16)); claims.put("htm", method.toUpperCase()); claims.put("htu", url); claims.put("iat", now); if (nonce != null && !nonce.isEmpty()) claims.put("nonce", nonce);
      String input = Jwt.base64Url(Json.stringify(header).getBytes(StandardCharsets.UTF_8)) + "." + Jwt.base64Url(Json.stringify(claims).getBytes(StandardCharsets.UTF_8));
      var signer = java.security.Signature.getInstance("SHA256withECDSA"); signer.initSign(pair.getPrivate()); signer.update(input.getBytes(StandardCharsets.US_ASCII));
      return input + "." + Jwt.base64Url(rawEcdsa(signer.sign(), 32));
    } catch (Exception e) { throw AceIdException.token("Could not create DPoP proof", e); }
  }
  private static byte[] rawEcdsa(byte[] der, int size) throws Exception {
    int offset = 2; if ((der[1] & 0x80) != 0) offset = 2 + (der[1] & 0x7f); offset++;
    int rLength = der[offset++] & 0xff; java.math.BigInteger r = new java.math.BigInteger(java.util.Arrays.copyOfRange(der, offset, offset + rLength)); offset += rLength; offset++;
    int sLength = der[offset++] & 0xff; java.math.BigInteger s = new java.math.BigInteger(java.util.Arrays.copyOfRange(der, offset, offset + sLength));
    byte[] out = new byte[size * 2]; byte[] rb = r.toByteArray(), sb = s.toByteArray(); System.arraycopy(rb, Math.max(0, rb.length - size), out, size - Math.min(size, rb.length), Math.min(size, rb.length)); System.arraycopy(sb, Math.max(0, sb.length - size), out, size * 2 - Math.min(size, sb.length), Math.min(size, sb.length)); return out;
  }
  private static byte[] unsigned(java.math.BigInteger value) { byte[] bytes = value.toByteArray(); return bytes.length > 1 && bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes; }

  /** Persist only encrypted PKCS#8; metadata and private material are authenticated. */
  public static final class DpopKeyPersistence {
    private final Storage storage; private final byte[] key; private final String name;
    public DpopKeyPersistence(Storage storage, byte[] key) { this(storage, key, "dpop"); }
    public DpopKeyPersistence(Storage storage, byte[] key, String name) {
      if (storage == null || key == null || key.length != 32 || name == null || name.isBlank()) throw AceIdException.configuration("DPoP persistence requires storage, a 32-byte key and a name");
      this.storage = storage; this.key = key.clone(); this.name = name;
    }
    public KeyPair save(KeyPair pair) { return save("default", pair); }
    public KeyPair save(String name, KeyPair pair) {
      if (!(pair.getPrivate() instanceof ECPrivateKey privateKey) || privateKey.getParams().getCurve().getField().getFieldSize() != 256) throw AceIdException.configuration("Only P-256 DPoP keys can be persisted");
      try {
        byte[] nonce = new byte[12]; new SecureRandom().nextBytes(nonce); javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"), new javax.crypto.spec.GCMParameterSpec(128, nonce)); cipher.updateAAD(aad(name));
        Map<String, Object> metadata = new LinkedHashMap<>(); metadata.put("kty", "EC"); metadata.put("crv", "P-256"); metadata.put("x", Jwt.base64Url(unsigned(((ECPublicKey) pair.getPublic()).getW().getAffineX()))); metadata.put("y", Jwt.base64Url(unsigned(((ECPublicKey) pair.getPublic()).getW().getAffineY())));
        String value = "v1." + Jwt.base64Url(nonce) + "." + Jwt.base64Url(cipher.doFinal(Json.stringify(Map.of("privateKey", Jwt.base64Url(pair.getPrivate().getEncoded()), "publicJwk", metadata)).getBytes(StandardCharsets.UTF_8)));
        storage.set("dpop:" + this.name + ":" + name, value); return pair;
      } catch (Exception e) { throw AceIdException.storage("Could not persist DPoP key", e); }
    }
    public KeyPair load(String name) {
      try {
        String raw = storage.get("dpop:" + this.name + ":" + name); if (raw == null) return null;
        String[] parts = raw.split("\\.", -1); if (parts.length != 3 || !parts[0].equals("v1")) throw new Exception("Unsupported DPoP key format");
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(javax.crypto.Cipher.DECRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"), new javax.crypto.spec.GCMParameterSpec(128, Jwt.base64UrlDecode(parts[1]))); cipher.updateAAD(aad(name));
        Map<String, Object> value = ModelSupport.map(Json.parse(new String(cipher.doFinal(Jwt.base64UrlDecode(parts[2])), StandardCharsets.UTF_8)));
        KeyFactory factory = KeyFactory.getInstance("EC"); ECPrivateKey privateKey = (ECPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(Jwt.base64UrlDecode(ModelSupport.requiredString(value, "privateKey"))));
        Map<String, Object> jwk = ModelSupport.map(value.get("publicJwk")); java.security.PublicKey publicKey = Jwt.publicKey(jwk, jwk, "ES256");
        if (!jwkThumbprintMatches(jwk, publicJwk((ECPublicKey) publicKey)) || privateKey.getParams().getCurve().getField().getFieldSize() != 256) throw new Exception("DPoP key mismatch");
        byte[] challenge = "ace-id-dpop-key-check".getBytes(StandardCharsets.US_ASCII);
        java.security.Signature signer = java.security.Signature.getInstance("SHA256withECDSA"); signer.initSign(privateKey); signer.update(challenge); byte[] signature = signer.sign();
        java.security.Signature verifier = java.security.Signature.getInstance("SHA256withECDSA"); verifier.initVerify(publicKey); verifier.update(challenge);
        if (!verifier.verify(signature)) throw new Exception("DPoP private/public key mismatch");
        return new KeyPair(publicKey, privateKey);
      } catch (AceIdException e) { throw e; } catch (Exception e) { throw AceIdException.storage("Persisted DPoP key could not be authenticated", e); }
    }
    private boolean jwkThumbprintMatches(Map<String, Object> a, Map<String, Object> b) { return thumbprint(a).equals(thumbprint(b)); }
    private byte[] aad(String name) { return ("ace-id-dpop:v1:" + this.name + ":" + name).getBytes(StandardCharsets.UTF_8); }
  }

  /** Thread-safe nonce cache keyed by URL origin, not by the complete token URL. */
  public static final class NonceCache {
    private final Map<String, String> values = new ConcurrentHashMap<>();
    private static String origin(String url) { URI uri = URI.create(url); int port = uri.getPort(); return uri.getScheme().toLowerCase() + "://" + uri.getHost().toLowerCase() + (port >= 0 && port != 443 && port != 80 ? ":" + port : ""); }
    public String get(String url) { return values.get(origin(url)); }
    public void set(String url, String nonce) { if (nonce == null || nonce.isEmpty() || nonce.length() > 2048) throw AceIdException.configuration("Invalid DPoP nonce"); values.put(origin(url), nonce); }
    public void clear(String url) { values.remove(origin(url)); }
  }

  /** Retries a provider nonce challenge exactly once and replaces stale proofs. */
  public static final class NonceTransport implements HttpTransport {
    private final HttpTransport delegate; private final KeySupplier keys; private final NonceCache nonces;
    public NonceTransport(HttpTransport delegate, KeySupplier keys, NonceCache nonces) { this.delegate = delegate; this.keys = keys; this.nonces = nonces; }
    @Override public HttpTransport.HttpResponse execute(HttpTransport.HttpRequest request) throws Exception {
      KeyPair pair = keys.get(); String url = request.uri().toString(); String nonce = nonces.get(url);
      HttpTransport.HttpResponse response = delegate.execute(withProof(request, pair, nonce));
      String challenge = response.header("DPoP-Nonce"); if (response.status() == 400 && challenge != null && !challenge.equals(nonce)) {
        nonces.set(url, challenge); response = delegate.execute(withProof(request, pair, challenge));
      }
      return response;
    }
    private static HttpTransport.HttpRequest withProof(HttpTransport.HttpRequest request, KeyPair pair, String nonce) {
      Map<String, String> headers = new LinkedHashMap<>(request.headers()); headers.put("DPoP", proof(pair, request.method(), request.uri().toString(), nonce));
      return new HttpTransport.HttpRequest(request.method(), request.uri(), headers, request.body(), request.timeout());
    }
  }
  @FunctionalInterface public interface KeySupplier { KeyPair get(); }
}
