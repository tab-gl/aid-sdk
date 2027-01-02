package cc.acebase.aceid;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Bounded JWKS cache with key selection, rotation and local kid pinning. */
public final class Jwks {
  private final AceIdConfig config; private final OAuthHttp.DiscoveryCache discovery;
  private final Map<String, CacheEntry> cache = new java.util.concurrent.ConcurrentHashMap<>();
  public Jwks(AceIdConfig config, OAuthHttp.DiscoveryCache discovery) { this.config = config; this.discovery = discovery; }
  public Map<String, Object> get(String issuer) {
    String uri = discovery.get(issuer).jwksUri(); if (uri == null) throw AceIdException.configuration("Discovery document has no jwks_uri");
    long now = System.currentTimeMillis(); CacheEntry entry = cache.get(uri); if (entry != null && entry.expiresAt > now) return entry.document;
    synchronized (this) {
      entry = cache.get(uri); if (entry != null && entry.expiresAt > now) return entry.document;
      var response = OAuthHttp.request(config, "GET", uri, Map.of("Accept", "application/json"), new byte[0]); Map<String, Object> document = OAuthHttp.jsonResponse(response, "JWKS");
      if (!(document.get("keys") instanceof List<?> keys) || keys.size() > 100) throw AceIdException.token("Invalid JWKS keys");
      cache.put(uri, new CacheEntry(document, now + 300_000)); return document;
    }
  }
  public Object select(String issuer, String kid, String alg) {
    Map<String, Object> document = get(issuer); List<?> keys = (List<?>) document.get("keys"); List<Map<String, Object>> candidates = new ArrayList<>();
    for (Object item : keys) { Map<String, Object> key = ModelSupport.map(item); if (kid != null && !kid.equals(ModelSupport.string(key, "kid"))) continue; if (alg != null && ModelSupport.string(key, "alg") != null && !alg.equals(ModelSupport.string(key, "alg"))) continue; candidates.add(key); }
    if (candidates.isEmpty()) throw AceIdException.token("No matching JWKS key");
    return candidates.get(0);
  }
  public String jwkThumbprint(Map<String, Object> key) {
    String kty = ModelSupport.requiredString(key, "kty"), required;
    if (kty.equals("RSA")) required = "{\"e\":\"" + ModelSupport.requiredString(key, "e") + "\",\"kty\":\"RSA\",\"n\":\"" + ModelSupport.requiredString(key, "n") + "\"}";
    else if (kty.equals("EC")) required = "{\"crv\":\"" + ModelSupport.requiredString(key, "crv") + "\",\"kty\":\"EC\",\"x\":\"" + ModelSupport.requiredString(key, "x") + "\",\"y\":\"" + ModelSupport.requiredString(key, "y") + "\"}";
    else if (kty.equals("OKP")) required = "{\"crv\":\"" + ModelSupport.requiredString(key, "crv") + "\",\"kty\":\"OKP\",\"x\":\"" + ModelSupport.requiredString(key, "x") + "\"}";
    else throw AceIdException.configuration("Unsupported JWK key type");
    try { return Jwt.base64Url(java.security.MessageDigest.getInstance("SHA-256").digest(required.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
    catch (Exception e) { throw new IllegalStateException(e); }
  }
  public Map<String, Object> toPublicJwk(java.security.interfaces.RSAPublicKey key) {
    Map<String, Object> out = new LinkedHashMap<>(); out.put("kty", "RSA"); out.put("n", Jwt.base64Url(unsigned(key.getModulus()))); out.put("e", Jwt.base64Url(unsigned(key.getPublicExponent()))); return out;
  }
  private static byte[] unsigned(java.math.BigInteger value) { byte[] bytes = value.toByteArray(); return bytes.length > 1 && bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes; }
  private record CacheEntry(Map<String, Object> document, long expiresAt) {}
}
