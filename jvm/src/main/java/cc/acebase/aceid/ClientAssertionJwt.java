package cc.acebase.aceid;

import java.security.PrivateKey;
import java.util.LinkedHashMap;
import java.util.Map;

/** Creates and validates RFC 7523 private_key_jwt assertions. */
public final class ClientAssertionJwt {
  public static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
  private ClientAssertionJwt() {}
  public static String create(String clientId, ClientAssertion assertion, String audience) { return create(clientId, assertion, audience, System.currentTimeMillis() / 1000); }
  public static String create(String clientId, ClientAssertion assertion, String audience, long now) {
    if (clientId == null || clientId.isBlank() || audience == null || audience.isBlank()) throw AceIdException.configuration("clientId and audience are required");
    Map<String, Object> header = new LinkedHashMap<>(); header.put("alg", assertion.algorithm()); header.put("typ", "JWT"); if (assertion.keyId() != null) header.put("kid", assertion.keyId());
    Map<String, Object> claims = new LinkedHashMap<>(); claims.put("iss", clientId); claims.put("sub", clientId); claims.put("aud", audience); claims.put("jti", Pkce.randomString(16)); claims.put("iat", now); claims.put("exp", now + assertion.lifetimeSeconds());
    return Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(assertion.privateKey()), assertion.algorithm(), assertion.keyId());
  }
  public static Map<String, Object> validate(String assertion, Object publicKey, String clientId, String audience, java.util.List<String> algorithms, long now, int clockSkew) {
    if (assertion == null || publicKey == null) throw AceIdException.token("Client assertion and public key are required");
    Jwt.verify(assertion, publicKey, clientId, null, audience, algorithms, now, clockSkew);
    Map<String, Object> claims = Jwt.payload(assertion);
    if (!clientId.equals(ModelSupport.string(claims, "sub"))) throw AceIdException.token("Client assertion subject mismatch");
    String authorizedParty = ModelSupport.string(claims, "azp");
    if (authorizedParty != null && !clientId.equals(authorizedParty)) throw AceIdException.token("Client assertion authorized party mismatch");
    Long issuedAt = ModelSupport.number(claims, "iat"), expiresAt = ModelSupport.number(claims, "exp");
    if (issuedAt == null || expiresAt == null) throw AceIdException.token("Client assertion requires numeric iat/exp");
    long lifetime = expiresAt - issuedAt;
    if (lifetime < 1 || lifetime > 600) throw AceIdException.token("Client assertion lifetime must be 1..600 seconds");
    return claims;
  }
}
