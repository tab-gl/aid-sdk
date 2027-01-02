package cc.acebase.aceid;

import java.util.List;
import java.util.Map;

/** Confidential server client with Basic or private_key_jwt authentication. */
public class AceIdServerClient extends AceIdClient {
  public AceIdServerClient(AceIdConfig config) {
    super(config);
    if (config.clientSecret == null && config.clientAssertion == null) throw AceIdException.configuration("clientSecret or clientAssertion is required for a confidential client");
  }
  public static ServerBuilder newServerBuilder() { return new ServerBuilder(); }
  public DiscoveryDocument serverDiscovery() { return discovery(); }
  public void invalidateDiscovery() { clearDiscoveryCache(); }
  public String authorizationUrl(String redirectUri, String state, String nonce, String codeChallenge, Map<String, String> extra) {
    if (redirectUri == null || state == null) throw AceIdException.configuration("redirectUri and state are required");
    java.util.LinkedHashMap<String, String> parameters = new java.util.LinkedHashMap<>(); parameters.put("response_type", "code"); parameters.put("client_id", clientId); parameters.put("redirect_uri", redirectUri); parameters.put("scope", scope); parameters.put("state", state); if (nonce != null) parameters.put("nonce", nonce); if (codeChallenge != null) { parameters.put("code_challenge", codeChallenge); parameters.put("code_challenge_method", "S256"); }
    if (extra != null) extra.forEach((key, value) -> { if (key.toLowerCase().contains("client_secret") || key.equals("code") || key.equals("error")) throw AceIdException.configuration("Unsafe authorization parameter: " + key); parameters.put(key, value); });
    return appendQuery(discovery().authorizationEndpoint(), parameters);
  }
  public AceIdTokens exchangeCode(String code, String redirectUri, String codeVerifier) {
    if (code == null || code.isBlank() || redirectUri == null || redirectUri.isBlank()) throw AceIdException.configuration("authorization code and redirectUri are required");
    Map<String, String> form = new java.util.LinkedHashMap<>(); form.put("grant_type", "authorization_code"); form.put("code", code); form.put("redirect_uri", redirectUri); if (codeVerifier != null) form.put("code_verifier", codeVerifier); return tokens(postForm(discovery().tokenEndpoint(), form, true), null);
  }
  public AceIdUser verifyIdToken(String idToken, String nonce, boolean nonceRequired, Long maxAgeSeconds, String accessToken, String code, boolean requireHashes) { return AceIdUser.fromClaims(verifyIdToken(idToken, accessToken, code, nonce, nonceRequired, maxAgeSeconds, requireHashes)); }
  public AceIdTokens refresh(String refreshToken, String requestedScope) { if (refreshToken == null || refreshToken.isBlank()) throw AceIdException.configuration("refresh_token is required"); java.util.LinkedHashMap<String, String> form = new java.util.LinkedHashMap<>(); form.put("grant_type", "refresh_token"); form.put("refresh_token", refreshToken); if (requestedScope != null) form.put("scope", requestedScope); return tokens(postForm(discovery().tokenEndpoint(), form, true), refreshToken); }
  public AceIdUser userInfo(String accessToken, String tokenType) { if (accessToken == null || accessToken.isBlank()) throw AceIdException.configuration("access_token is required"); DiscoveryDocument document = discovery(); if (document.userinfoEndpoint() == null) throw AceIdException.configuration("Discovery document has no userinfo_endpoint"); java.util.LinkedHashMap<String, String> headers = new java.util.LinkedHashMap<>(); headers.put("Accept", "application/json"); headers.put("Authorization", (tokenType != null && tokenType.equalsIgnoreCase("DPoP") ? "DPoP" : "Bearer") + " " + accessToken); headers.putAll(dpopHeaders("GET", document.userinfoEndpoint())); return AceIdUser.fromClaims(OAuthHttp.jsonResponse(OAuthHttp.request(config, "GET", document.userinfoEndpoint(), headers, new byte[0]), "UserInfo")); }
  public AceIdIntrospectionResult introspectToken(String token, String tokenTypeHint) { return super.introspectToken(token, tokenTypeHint); }
  public Map<String, Object> verifyLogoutToken(String logoutToken) {
    DiscoveryDocument document = discovery(); if (document.jwksUri() == null) throw AceIdException.configuration("Discovery document has no jwks_uri"); Map<String, Object> header = Jwt.header(logoutToken); String algorithm = ModelSupport.string(header, "alg"); if (algorithm == null || !config.allowedSigningAlgorithms.contains(algorithm) || algorithm.startsWith("HS") || algorithm.equals("none")) throw AceIdException.token("Logout token algorithm is not allowed"); Object key = jwks.select(issuer, ModelSupport.string(header, "kid"), algorithm); Map<String, Object> claims = LogoutToken.verify(logoutToken, key, issuer, clientId, config.allowedSigningAlgorithms, System.currentTimeMillis() / 1000, config.clockSkewSeconds); String jti = ModelSupport.requiredString(claims, "jti"); synchronized (logoutReplayLock) { Long previous = logoutReplay.put(jti, System.currentTimeMillis()); if (previous != null && System.currentTimeMillis() - previous < 86_400_000) throw AceIdException.token("Logout token replay detected"); if (logoutReplay.size() > 10_000) logoutReplay.entrySet().stream().min(Map.Entry.comparingByValue()).ifPresent(entry -> logoutReplay.remove(entry.getKey())); } return claims;
  }
  private final Object logoutReplayLock = new Object();
  public Map<String, Object> handleBackchannelLogout(String logoutToken) { return verifyLogoutToken(logoutToken); }
  public void revokeToken(String token, String tokenTypeHint) { super.revokeToken(token, tokenTypeHint); }

  public static final class ServerBuilder {
    private final AceIdConfig.Builder delegate = AceIdConfig.builder();
    public ServerBuilder issuer(String value) { delegate.issuer(value); return this; } public ServerBuilder clientId(String value) { delegate.clientId(value); return this; }
    public ServerBuilder clientSecret(String value) { delegate.clientSecret(value); return this; } public ServerBuilder clientAssertion(ClientAssertion value) { delegate.clientAssertion(value); return this; }
    public ServerBuilder scope(String value) { delegate.scope(value); return this; } public ServerBuilder storage(Storage value) { delegate.storage(value); return this; }
    public ServerBuilder httpTransport(HttpTransport value) { delegate.httpTransport(value); return this; } public ServerBuilder eventBus(EventBus value) { delegate.eventBus(value); return this; }
    public ServerBuilder dpop(boolean value) { delegate.dpop(value); return this; } public ServerBuilder dpopKeyPersistence(Dpop.DpopKeyPersistence value) { delegate.dpopKeyPersistence(value); return this; }
    public ServerBuilder persistDpopKey(boolean value) { delegate.persistDpopKey(value); return this; } public ServerBuilder pinDns(boolean value) { delegate.pinDns(value); return this; }
    public ServerBuilder requestTimeoutMs(int value) { delegate.requestTimeoutMs(value); return this; } public ServerBuilder maxRetries(int value) { delegate.maxRetries(value); return this; }
    public ServerBuilder clockSkewSeconds(int value) { delegate.clockSkewSeconds(value); return this; } public ServerBuilder maxResponseBytes(int value) { delegate.maxResponseBytes(value); return this; }
    public ServerBuilder transactionTtlMs(long value) { delegate.transactionTtlMs(value); return this; } public ServerBuilder discoveryCacheTtlMs(long value) { delegate.discoveryCacheTtlMs(value); return this; }
    public ServerBuilder storageKeyPrefix(String value) { delegate.storageKeyPrefix(value); return this; } public ServerBuilder allowedSigningAlgorithms(List<String> value) { delegate.allowedSigningAlgorithms(value); return this; }
    public ServerBuilder additionalRedirectOrigins(List<String> value) { delegate.additionalRedirectOrigins(value); return this; } public ServerBuilder usePar(boolean value) { delegate.usePar(value); return this; }
    public AceIdConfig buildConfig() { return delegate.build(); }
    public AceIdServerClient build() { return new AceIdServerClient(delegate.build()); }
  }
}
