package cc.acebase.aceid;

import java.net.URI;
import java.util.Map;

/** Validated OIDC discovery endpoints. */
public record DiscoveryDocument(
    String issuer, String authorizationEndpoint, String tokenEndpoint, String userinfoEndpoint,
    String jwksUri, String registrationEndpoint, String revocationEndpoint, String endSessionEndpoint,
    Map<String, Object> raw) {
  public DiscoveryDocument { raw = Map.copyOf(raw); }
  public static DiscoveryDocument parse(Map<String, Object> value, String expectedIssuer) {
    String issuer = Redirect.normalizeIssuer(ModelSupport.requiredString(value, "issuer"));
    if (!issuer.equals(Redirect.normalizeIssuer(expectedIssuer))) throw AceIdException.configuration("Discovery issuer mismatch");
    String authorization = endpoint(value, "authorization_endpoint", expectedIssuer);
    String token = endpoint(value, "token_endpoint", expectedIssuer);
    return new DiscoveryDocument(issuer, authorization, token,
        optionalEndpoint(value, "userinfo_endpoint", expectedIssuer), optionalEndpoint(value, "jwks_uri", expectedIssuer),
        optionalEndpoint(value, "registration_endpoint", expectedIssuer), optionalEndpoint(value, "revocation_endpoint", expectedIssuer),
        optionalEndpoint(value, "end_session_endpoint", expectedIssuer), value);
  }
  public static DiscoveryDocument parse(Map<String, Object> value) { return parse(value, ModelSupport.requiredString(value, "issuer")); }
  private static String endpoint(Map<String, Object> value, String name, String issuer) {
    String result = endpoint(value, name);
    if (result == null) throw AceIdException.configuration("Discovery document is missing " + name);
    return validate(result, name, issuer);
  }
  private static String optionalEndpoint(Map<String, Object> value, String name, String issuer) {
    String result = endpoint(value, name); return result == null ? null : validate(result, name, issuer);
  }
  private static String endpoint(Map<String, Object> value, String name) { return value.get(name) instanceof String s && !s.isEmpty() ? s : null; }
  private static String validate(String endpoint, String name, String issuer) {
    try {
      URI uri = URI.create(endpoint); String issuerHost = URI.create(issuer).getHost(); String endpointHost = uri.getHost();
      if (uri.getUserInfo() != null || uri.getFragment() != null || endpointHost == null || !uri.isAbsolute()) throw AceIdException.configuration("Invalid discovery endpoint " + name);
      boolean localIssuer = Redirect.isLoopbackHost(issuerHost); boolean localEndpoint = Redirect.isLoopbackHost(endpointHost);
      if (Redirect.isProhibitedInternalHost(endpointHost) || localEndpoint && !localIssuer || !uri.getScheme().equalsIgnoreCase("https") && !(localIssuer && localEndpoint && uri.getScheme().equalsIgnoreCase("http"))) throw AceIdException.configuration("Unsafe discovery endpoint " + name);
      return endpoint;
    } catch (IllegalArgumentException e) { throw AceIdException.configuration("Invalid discovery endpoint " + name, e); }
  }
}
