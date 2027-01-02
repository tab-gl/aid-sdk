package cc.acebase.aceid;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Java-first OpenID Connect authorization-code client. Network and storage are
 * injectable so applications and tests do not need a global HTTP or disk state.
 */
public class AceIdClient {
  protected final AceIdConfig config;
  protected final String issuer, clientId, redirectUri, scope;
  protected final Storage storage;
  protected final OAuthHttp.DiscoveryCache discoveryCache;
  protected final Jwks jwks;
  protected final Dpop.NonceCache dpopNonces = new Dpop.NonceCache();
  protected final Object lock = new Object();
  protected volatile AceIdSession session;
  protected volatile AceIdSessionState state = new AceIdSessionState("unauthenticated");
  protected volatile Map<String, Object> verifiedClaims;
  protected volatile boolean destroyed;
  private volatile KeyPair dpopKeyPair;
  protected final Map<String, Long> logoutReplay = new ConcurrentHashMap<>();

  public AceIdClient(AceIdConfig config) {
    if (config == null) throw AceIdException.configuration("config is required");
    this.config = config; this.issuer = config.issuer; this.clientId = config.clientId; this.redirectUri = config.redirectUri; this.scope = config.scope; this.storage = config.storage;
    this.discoveryCache = new OAuthHttp.DiscoveryCache(config); this.jwks = new Jwks(config, discoveryCache);
    this.session = loadSession();
    if (session != null) state = new AceIdSessionState("authenticated", session, null);
  }
  public static Builder newBuilder() { return new Builder(); }
  public static AceIdConfig.Builder configBuilder() { return AceIdConfig.builder(); }

  public DiscoveryDocument discovery() { return discoveryCache.get(issuer); }
  public void clearDiscoveryCache() { discoveryCache.clear(); }
  public AceIdSession getSession() { return session; }
  public AceIdSession currentSession() { return session; }
  public boolean isAuthenticated() { return session != null; }
  public AceIdUser getUser() { return session == null ? null : session.user(); }
  public String getAccessToken() { return session == null ? null : session.tokens().accessToken(); }
  public AceIdSessionState getAuthState() { return state; }
  public AutoCloseable onAuthStateChange(java.util.function.Consumer<AceIdSessionState> listener) { return config.eventBus.on("state", value -> listener.accept(state)); }
  public AutoCloseable on(String event, java.util.function.Consumer<Map<String, Object>> listener) { return config.eventBus.on(event, listener); }

  public AceIdAuthorizationRequest createAuthorizationRequest() { return createAuthorizationRequest(null); }
  public AceIdAuthorizationRequest createAuthorizationRequest(AceIdAuthorizationOptions options) {
    ensureActive();
    DiscoveryDocument document = discovery();
    String stateValue = Pkce.randomString(32), nonce = Pkce.randomString(32), verifier = Pkce.codeVerifier(), challenge = Pkce.codeChallenge(verifier);
    String returnTo = options == null ? null : Redirect.normalizeReturnTo(options.returnTo, redirectUri, config.additionalRedirectOrigins);
    Map<String, String> parameters = new LinkedHashMap<>();
    parameters.put("response_type", "code"); parameters.put("client_id", clientId); parameters.put("redirect_uri", redirectUri); parameters.put("scope", scope);
    parameters.put("state", stateValue); parameters.put("nonce", nonce); parameters.put("code_challenge", challenge); parameters.put("code_challenge_method", "S256");
    if (options != null) {
      if (options.prompt != null) parameters.put("prompt", options.prompt);
      if (options.loginHint != null) parameters.put("login_hint", options.loginHint);
      if (options.maxAge != null) parameters.put("max_age", options.maxAge.toString());
      if (options.acrValues != null) parameters.put("acr_values", String.join(" ", options.acrValues));
      if (options.uiLocales != null) parameters.put("ui_locales", String.join(" ", options.uiLocales));
      if (options.claims != null) parameters.put("claims", Json.stringify(options.claims));
      if (options.responseMode != null) parameters.put("response_mode", options.responseMode);
      options.additionalParameters.forEach((key, value) -> { if (isReservedAuthParameter(key)) throw AceIdException.configuration("Authorization parameter is reserved: " + key); parameters.put(key, value); });
    }
    String authorizationUrl;
    Object parEndpoint = document.raw().get("pushed_authorization_request_endpoint");
    if (config.usePar && parEndpoint instanceof String endpoint && !endpoint.isBlank()) {
      authorizationUrl = Par.request(config, endpoint, document.authorizationEndpoint(), parameters, this::postFormResponse, Par::sleep);
    } else authorizationUrl = appendQuery(document.authorizationEndpoint(), parameters);
    Map<String, Object> transaction = new LinkedHashMap<>(); transaction.put("state", stateValue); transaction.put("nonce", nonce); transaction.put("codeVerifier", verifier); transaction.put("redirectUri", redirectUri); transaction.put("createdAt", System.currentTimeMillis());
    if (options != null && options.maxAge != null) transaction.put("maxAgeSeconds", options.maxAge); if (returnTo != null) transaction.put("returnTo", returnTo); if (options != null && "none".equals(options.prompt)) transaction.put("silent", true);
    try { storage.set(config.storageKeyPrefix + ":transaction", Json.stringify(transaction)); } catch (RuntimeException e) { throw AceIdException.storage("Failed to persist authorization transaction", e); }
    return new AceIdAuthorizationRequest(authorizationUrl, stateValue, nonce, verifier, challenge);
  }
  public String signIn() { return createAuthorizationRequest().authorizationUrl(); }
  public String signIn(AceIdAuthorizationOptions options) { return createAuthorizationRequest(options).authorizationUrl(); }
  public AceIdAuthorizationRequest signInSilently() { return signInSilently(null); }
  public AceIdAuthorizationRequest signInSilently(AceIdAuthorizationOptions options) {
    if (options != null && options.prompt != null) throw AceIdException.configuration("signInSilently manages prompt=none itself");
    AceIdAuthorizationOptions.Builder builder = AceIdAuthorizationOptions.builder().prompt("none");
    if (options != null) {
      if (options.loginHint != null) builder.loginHint(options.loginHint);
      if (options.maxAge != null) builder.maxAge(options.maxAge);
      if (options.responseMode != null) builder.responseMode(options.responseMode);
      if (options.returnTo != null) builder.returnTo(options.returnTo);
      if (options.acrValues != null) builder.acrValues(options.acrValues);
      if (options.uiLocales != null) builder.uiLocales(options.uiLocales);
      if (options.claims != null) builder.claims(options.claims);
      builder.additionalParameters(options.additionalParameters);
    }
    return createAuthorizationRequest(builder.build());
  }

  public AceIdCallbackResult handleCallbackFormPost(String body) { return handleCallback(Redirect.callbackUrlFromFormPost(body, redirectUri)); }
  public AceIdCallbackResult handleCallback(String callbackUrl) {
    ensureActive(); Redirect.assertCallbackUrl(callbackUrl, redirectUri, config.additionalRedirectOrigins); Map<String, String> parameters = Redirect.parseCallback(callbackUrl);
    if (parameters.get("iss") != null && !issuer.equals(Redirect.normalizeIssuer(parameters.get("iss")))) throw AceIdException.callback("Callback issuer mismatch");
    if (parameters.get("error") != null && parameters.get("code") != null) throw AceIdException.callback("Callback contains both error and code");
    Map<String, Object> transaction = loadTransaction();
    if (parameters.get("error") != null) {
      if (transaction == null || !constantTimeEquals((String) transaction.get("state"), parameters.get("state"))) throw AceIdException.callback("OAuth state mismatch in provider error response");
      clearTransaction(); boolean silent = Boolean.TRUE.equals(transaction.get("silent")); String error = parameters.get("error");
      if (silent && List.of("login_required", "interaction_required", "account_selection_required", "consent_required", "request_uri_not_supported", "request_not_supported", "invalid_request_object").contains(error)) throw new AceIdException("AUTHENTICATION_ERROR", "Silent authorization failed: " + error);
      throw AceIdException.callback("Authorization error: " + error + (parameters.get("error_description") == null ? "" : ": " + parameters.get("error_description")));
    }
    String code = parameters.get("code"), returnedState = parameters.get("state");
    if (code == null || returnedState == null || transaction == null || !constantTimeEquals((String) transaction.get("state"), returnedState)) throw AceIdException.callback("Missing code/state or invalid authorization transaction");
    long created = ModelSupport.number(transaction, "createdAt") == null ? 0 : ModelSupport.number(transaction, "createdAt");
    if (created > System.currentTimeMillis() || System.currentTimeMillis() - created > config.transactionTtlMs || !redirectUri.equals(transaction.get("redirectUri"))) { clearTransaction(); throw AceIdException.callback("Authorization transaction expired or does not match this client"); }
    try {
      DiscoveryDocument document = discovery(); Map<String, String> form = new LinkedHashMap<>(); form.put("grant_type", "authorization_code"); form.put("code", code); form.put("redirect_uri", redirectUri); form.put("client_id", clientId); form.put("code_verifier", (String) transaction.get("codeVerifier"));
      Map<String, Object> response = postForm(document.tokenEndpoint(), form, true); AceIdTokens tokens = tokens(response, null);
      if (tokens.idToken() == null) throw AceIdException.token("Token response is missing id_token");
      Map<String, Object> claims = verifyIdToken(tokens.idToken(), tokens.accessToken(), code, (String) transaction.get("nonce"), true, ModelSupport.number(transaction, "maxAgeSeconds") == null ? null : ModelSupport.number(transaction, "maxAgeSeconds").longValue(), true);
      AceIdSession next = new AceIdSession(AceIdUser.fromClaims(claims), tokens, (String) transaction.get("nonce"), ModelSupport.number(claims, "auth_time"), issuer, clientId, ModelSupport.string(claims, "sid"));
      saveSession(next); verifiedClaims = claims; config.eventBus.emit("login", Map.of("session", next, "method", "redirect")); state = new AceIdSessionState("authenticated", next, null);
      return new AceIdCallbackResult(next, (String) transaction.get("returnTo"));
    } finally { clearTransaction(); }
  }

  public AceIdSession exportImport(String raw) { return importSession(raw); }
  public String exportSession() { AceIdSession current = session; if (current == null) throw AceIdException.configuration("No session is available to export"); SessionExport.assertTenant(current, issuer, clientId); return SessionExport.serialize(current); }
  public AceIdSession importSession(String raw) {
    AceIdSession imported = SessionExport.parse(raw); SessionExport.assertTenant(imported, issuer, clientId); return importVerified(imported, true);
  }
  public AceIdSession importSession(AceIdTokens tokens) { if (tokens == null || tokens.idToken() == null) throw AceIdException.configuration("importSession requires an ID token"); AceIdUser user = verifiedUser(tokens.idToken()); AceIdSession imported = new AceIdSession(user, tokens, null, null, issuer, clientId, ModelSupport.string(Jwt.payload(tokens.idToken()), "sid")); return importVerified(imported, false); }
  private AceIdSession importVerified(AceIdSession imported, boolean requireHashes) {
    Map<String, Object> claims = verifyIdToken(imported.tokens().idToken(), imported.tokens().accessToken(), null, imported.nonce(), false, null, requireHashes);
    if (!imported.user().sub().equals(ModelSupport.string(claims, "sub"))) throw AceIdException.token("Imported user subject mismatch");
    if (imported.nonce() != null && !imported.nonce().equals(ModelSupport.string(claims, "nonce"))) throw AceIdException.token("Imported nonce mismatch");
    if (imported.sid() != null && !imported.sid().equals(ModelSupport.string(claims, "sid"))) throw AceIdException.token("Imported sid mismatch");
    AceIdSession next = new AceIdSession(AceIdUser.fromClaims(claims), imported.tokens(), imported.nonce(), ModelSupport.number(claims, "auth_time"), issuer, clientId, ModelSupport.string(claims, "sid")); saveSession(next); verifiedClaims = claims; state = new AceIdSessionState("authenticated", next, null); config.eventBus.emit("login", Map.of("session", next, "method", "import")); return next;
  }
  private AceIdUser verifiedUser(String token) { return AceIdUser.fromClaims(verifyIdToken(token, null, null, null, false, null, false)); }

  public AceIdSession refresh() { return refreshSession(); }
  public AceIdSession refreshSession() {
    ensureActive(); AceIdSession current = session; if (current == null || current.tokens().refreshToken() == null) throw AceIdException.configuration("No refresh token is available");
    synchronized (lock) {
      if (session != current) return session;
      state = new AceIdSessionState("refreshing", current, null);
      try {
        DiscoveryDocument document = discovery(); Map<String, String> form = new LinkedHashMap<>(); form.put("grant_type", "refresh_token"); form.put("refresh_token", current.tokens().refreshToken()); if (current.tokens().scope() != null) form.put("scope", current.tokens().scope());
        AceIdTokens tokens = tokens(postForm(document.tokenEndpoint(), form, true), current.tokens().refreshToken()); AceIdSession next = new AceIdSession(current.user(), tokens, current.nonce(), current.authTime(), issuer, clientId, current.sid()); saveSession(next); state = new AceIdSessionState("authenticated", next, null); config.eventBus.emit("refresh", Map.of("session", next)); return next;
      } catch (RuntimeException e) { state = new AceIdSessionState("error", session, e); throw e; }
    }
  }
  public String getValidAccessToken() { return getValidAccessToken(0); }
  public String getValidAccessToken(long leewaySeconds) {
    AceIdSession current = session; if (current == null) return null; Long expiresAt = current.tokens().expiresAt();
    if (expiresAt != null && expiresAt <= System.currentTimeMillis() + (leewaySeconds + config.refreshAheadSeconds) * 1000) return refreshSession().tokens().accessToken(); return current.tokens().accessToken();
  }
  public AceIdSession recoverSession() { AceIdSession current = session; if (current == null) return null; Long expiresAt = current.tokens().expiresAt(); return expiresAt != null && expiresAt <= System.currentTimeMillis() ? refreshSession() : current; }

  public AceIdUser fetchUserProfile() { AceIdSession current = session; if (current == null) throw AceIdException.configuration("No active session"); return fetchUserProfile(current); }
  protected AceIdUser fetchUserProfile(AceIdSession current) {
    DiscoveryDocument document = discovery(); if (document.userinfoEndpoint() == null) throw AceIdException.configuration("Discovery document has no userinfo_endpoint");
    Map<String, String> headers = new LinkedHashMap<>(); headers.put("Accept", "application/json"); headers.put("Authorization", authorizationScheme(current.tokens().tokenType()) + " " + current.tokens().accessToken()); headers.putAll(dpopHeaders("GET", document.userinfoEndpoint()));
    Map<String, Object> value = OAuthHttp.jsonResponse(OAuthHttp.request(config, "GET", document.userinfoEndpoint(), headers, new byte[0]), "UserInfo"); AceIdUser user = AceIdUser.fromClaims(value); if (!user.sub().equals(current.user().sub())) throw AceIdException.token("UserInfo subject does not match the session"); return user;
  }
  public AceIdIntrospectionResult introspectToken(String token, String tokenTypeHint) {
    if (token == null || token.isBlank()) throw AceIdException.configuration("token is required"); DiscoveryDocument document = discovery(); Object endpoint = document.raw().get("introspection_endpoint"); if (!(endpoint instanceof String url)) throw AceIdException.configuration("Discovery document has no introspection_endpoint");
    Map<String, String> form = new LinkedHashMap<>(); form.put("token", token); if (tokenTypeHint != null) form.put("token_type_hint", tokenTypeHint); Map<String, Object> value = postForm(url, form, true); return Introspection.parse(value, clientId, System.currentTimeMillis() / 1000.0);
  }
  public AceIdIntrospectionResult introspectSession() { if (session == null) throw AceIdException.configuration("No active session"); return introspectToken(session.tokens().accessToken(), "access_token"); }

  public String signOut() { return signOut(true); }
  public String signOut(boolean revoke) {
    AceIdSession current = session; String logoutUrl = null;
    if (current != null && revoke) { try { revokeToken(current.tokens().refreshToken() == null ? current.tokens().accessToken() : current.tokens().refreshToken(), current.tokens().refreshToken() == null ? "access_token" : "refresh_token"); } catch (RuntimeException ignored) { /* local logout must still succeed */ } }
    DiscoveryDocument document = discovery(); if (document.endSessionEndpoint() != null) { Map<String, String> query = new LinkedHashMap<>(); if (current != null && current.tokens().idToken() != null) query.put("id_token_hint", current.tokens().idToken()); logoutUrl = appendQuery(document.endSessionEndpoint(), query); }
    clearSession(); return logoutUrl;
  }
  public String logout() { return signOut(); }
  public void revokeToken(String token, String tokenTypeHint) {
    if (token == null || token.isBlank()) return; DiscoveryDocument document = discovery(); if (document.revocationEndpoint() == null) return; Map<String, String> form = new LinkedHashMap<>(); form.put("token", token); if (tokenTypeHint != null) form.put("token_type_hint", tokenTypeHint); postForm(document.revocationEndpoint(), form, true);
  }
  public HttpTransport.HttpResponse authorizedRequest(String method, String url, Map<String, String> headers, byte[] body) {
    AceIdSession current = session; if (current == null) throw AceIdException.configuration("No active session"); Map<String, String> all = new LinkedHashMap<>(headers == null ? Map.of() : headers); all.put("Authorization", authorizationScheme(current.tokens().tokenType()) + " " + current.tokens().accessToken()); all.putAll(dpopHeaders(method, url)); return OAuthHttp.request(config, method, url, all, body);
  }

  public DeviceAuthorization requestDeviceAuthorization() { return requestDeviceAuthorization(null); }
  public DeviceAuthorization requestDeviceAuthorization(String requestedScope) {
    DiscoveryDocument document = discovery(); Object endpoint = document.raw().get("device_authorization_endpoint"); if (!(endpoint instanceof String url)) throw AceIdException.configuration("Discovery document has no device_authorization_endpoint"); Map<String, String> form = new LinkedHashMap<>(); form.put("client_id", clientId); form.put("scope", requestedScope == null ? scope : requestedScope); return DeviceAuthorization.parse(postForm(url, form, true));
  }
  public AceIdTokens pollDeviceToken(DeviceAuthorization authorization, Cancellation cancellation) {
    return pollDeviceToken(authorization, cancellation, null);
  }
  public AceIdTokens pollDeviceToken(DeviceAuthorization authorization, Cancellation cancellation, java.util.function.Consumer<DevicePollUpdate> observer) {
    return pollDeviceToken(authorization, cancellation, observer, null);
  }
  public AceIdTokens pollDeviceToken(DeviceAuthorization authorization, Cancellation cancellation, java.util.function.Consumer<DevicePollUpdate> observer, Double intervalOverride) {
    if (authorization == null || cancellation == null) throw AceIdException.configuration("device authorization and cancellation are required");
    DiscoveryDocument document = discovery();
    if (document.jwksUri() == null) throw AceIdException.configuration("Discovery document has no jwks_uri");
    double interval = intervalOverride != null ? intervalOverride : authorization.intervalSeconds();
    notifyDevicePoll(observer, DevicePollUpdate.PENDING, interval, authorization.expiresAt());
    while (true) {
      cancellation.throwIfCancelled();
      if (System.currentTimeMillis() >= authorization.expiresAt()) throw AceIdException.token("Device authorization expired before approval; request a new code", "expired_token");
      Map<String, String> form = new LinkedHashMap<>(); form.put("grant_type", "urn:ietf:params:oauth:grant-type:device_code"); form.put("device_code", authorization.deviceCode()); form.put("client_id", clientId);
      HttpTransport.HttpResponse response = postFormResponse(document.tokenEndpoint(), form);
      Map<String, Object> payload;
      try { payload = response.json(); } catch (RuntimeException e) { throw AceIdException.token("Device token request returned an invalid JSON object"); }
      if (response.status() >= 200 && response.status() < 300) {
        cancellation.throwIfCancelled();
        AceIdTokens deviceTokens = tokens(payload, null);
        if (deviceTokens.idToken() == null) throw AceIdException.token("Token response is missing id_token");
        Map<String, Object> claims = verifyIdToken(deviceTokens.idToken(), deviceTokens.accessToken(), null, null, false, null, true);
        cancellation.throwIfCancelled();
        AceIdSession next = new AceIdSession(AceIdUser.fromClaims(claims), deviceTokens, null, ModelSupport.number(claims, "auth_time"), issuer, clientId, ModelSupport.string(claims, "sid"));
        saveSession(next); verifiedClaims = claims; state = new AceIdSessionState("authenticated", next, null);
        notifyDevicePoll(observer, DevicePollUpdate.APPROVED, interval, authorization.expiresAt());
        config.eventBus.emit("login", Map.of("session", next, "method", "device"));
        return deviceTokens;
      }
      String error = DeviceAuthorization.errorFromPayload(payload);
      if ("authorization_pending".equals(error)) { sleepDevicePoll(interval, cancellation); continue; }
      if ("slow_down".equals(error)) {
        interval += 5; notifyDevicePoll(observer, DevicePollUpdate.SLOW_DOWN, interval, authorization.expiresAt()); sleepDevicePoll(interval, cancellation); continue;
      }
      if ("access_denied".equals(error)) throw AceIdException.token("Device authorization was denied by the user", "access_denied");
      if ("expired_token".equals(error)) throw AceIdException.token("Device authorization expired before approval; request a new code", "expired_token");
      String message = "Device token request failed: HTTP " + response.status();
      if (error == null && payload.get("error") instanceof String value) error = value;
      if (error == null) throw AceIdException.token(message); else throw AceIdException.token(message, error);
    }
  }
  private static void notifyDevicePoll(java.util.function.Consumer<DevicePollUpdate> observer, String status, double interval, long expiresAt) {
    if (observer == null) return;
    try { observer.accept(new DevicePollUpdate(status, interval, expiresAt)); } catch (RuntimeException ignored) { /* observers cannot break auth */ }
  }
  private static void sleepDevicePoll(double interval, Cancellation cancellation) {
    long remaining = (long) (interval * 1000);
    try {
      while (remaining > 0) { cancellation.throwIfCancelled(); long chunk = Math.min(remaining, 50); Thread.sleep(chunk); remaining -= chunk; }
      cancellation.throwIfCancelled();
    } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw AceIdException.network("Device polling interrupted", e); }
  }
  public boolean cancelDeviceAuthorization(Cancellation cancellation) { if (cancellation == null) return false; cancellation.cancel(); return true; }

  protected Map<String, Object> postForm(String endpoint, Map<String, String> form, boolean clientAuthentication) {
    Map<String, String> authenticationHeaders = new LinkedHashMap<>();
    if (clientAuthentication) applyClientAuthentication(form, authenticationHeaders, endpoint);
    return OAuthHttp.jsonResponse(postFormResponse(endpoint, form, authenticationHeaders), "OAuth request");
  }

  /** Send one form request; PAR uses this boundary to retain DPoP and client authentication. */
  protected HttpTransport.HttpResponse postFormResponse(String endpoint, Map<String, String> form) {
    Map<String, String> authenticationHeaders = new LinkedHashMap<>();
    applyClientAuthentication(form, authenticationHeaders, endpoint);
    return postFormResponse(endpoint, form, authenticationHeaders);
  }

  private HttpTransport.HttpResponse postFormResponse(String endpoint, Map<String, String> form, Map<String, String> authenticationHeaders) {
    Map<String, String> headers = new LinkedHashMap<>(); headers.put("Accept", "application/json"); headers.put("Content-Type", "application/x-www-form-urlencoded"); headers.putAll(authenticationHeaders);
    try {
      HttpTransport.HttpRequest request = new HttpTransport.HttpRequest("POST", URI.create(endpoint), headers, OAuthHttp.form(form), java.time.Duration.ofMillis(config.requestTimeoutMs));
      return config.dpop ? new Dpop.NonceTransport(config.httpTransport, this::dpopKeyPair, dpopNonces).execute(request) : OAuthHttp.request(config, "POST", endpoint, headers, request.body());
    } catch (AceIdException e) { throw e; } catch (Exception e) { throw AceIdException.network("OAuth request failed", e); }
  }
  protected void applyClientAuthentication(Map<String, String> form, Map<String, String> headers, String endpoint) {
    if (config.clientAssertion != null) {
      form.put("client_id", clientId); form.put("client_assertion_type", ClientAssertionJwt.ASSERTION_TYPE);
      if (!form.containsKey("client_assertion")) form.put("client_assertion", ClientAssertionJwt.create(clientId, config.clientAssertion, endpoint));
    } else if (config.clientSecret != null) { headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + config.clientSecret).getBytes(StandardCharsets.UTF_8))); }
  }
  protected Map<String, String> dpopHeaders(String method, String url) { if (!config.dpop) return Map.of(); return Map.of("DPoP", Dpop.proof(dpopKeyPair(), method, url, dpopNonces.get(url))); }
  protected synchronized KeyPair dpopKeyPair() {
    if (dpopKeyPair != null) return dpopKeyPair; String name = config.storageKeyPrefix + ":dpop:" + issuer + ":" + clientId;
    if (config.dpopKeyPersistence != null) { dpopKeyPair = config.dpopKeyPersistence.load(name); if (dpopKeyPair != null) return dpopKeyPair; }
    dpopKeyPair = Dpop.generateKeyPair(); if (config.dpopKeyPersistence != null && config.persistDpopKey) config.dpopKeyPersistence.save(name, dpopKeyPair); return dpopKeyPair;
  }
  protected Map<String, Object> verifyIdToken(String token, String accessToken, String code, String nonce, boolean nonceRequired, Long maxAgeSeconds, boolean requireHashes) {
    DiscoveryDocument document = discovery(); if (document.jwksUri() == null) throw AceIdException.configuration("Discovery document has no jwks_uri"); Map<String, Object> header = Jwt.header(token); for (String forbidden : List.of("jwk", "jku", "x5u", "x5c", "crit")) if (header.containsKey(forbidden)) throw AceIdException.token("Forbidden JWS header: " + forbidden); String algorithm = ModelSupport.string(header, "alg"); if (algorithm == null || !config.allowedSigningAlgorithms.contains(algorithm) || algorithm.startsWith("HS") || algorithm.equals("none")) throw AceIdException.token("ID token algorithm is not allowed"); Object key = jwks.select(issuer, ModelSupport.string(header, "kid"), algorithm); long now = System.currentTimeMillis() / 1000; Jwt.verify(token, key, issuer, clientId, null, config.allowedSigningAlgorithms, now, config.clockSkewSeconds); Map<String, Object> claims = Jwt.payload(token); if (ModelSupport.number(claims, "iat") == null) throw AceIdException.token("ID token requires iat"); if (nonceRequired && !constantTimeEquals(nonce, ModelSupport.string(claims, "nonce"))) throw AceIdException.token("ID token nonce mismatch"); if (nonce != null && !nonce.equals(ModelSupport.string(claims, "nonce"))) throw AceIdException.token("ID token nonce mismatch"); Long authTime = ModelSupport.number(claims, "auth_time"); if (maxAgeSeconds != null && (authTime == null || now - authTime > maxAgeSeconds + config.clockSkewSeconds)) throw AceIdException.token("ID token auth_time exceeds max_age"); TokenHashes.verify(claims, header, accessToken, code, requireHashes); return claims; }
  public Map<String, Object> getVerifiedIdTokenClaims() { return verifiedClaims == null ? null : Map.copyOf(verifiedClaims); }
  public Map<String, Object> getIdTokenClaims() { return session == null || session.tokens().idToken() == null ? null : Jwt.payload(session.tokens().idToken()); }

  protected AceIdTokens tokens(Map<String, Object> value, String previousRefreshToken) {
    AceIdTokens parsed = AceIdTokens.fromJson(value); if (parsed.refreshToken() == null && previousRefreshToken != null) parsed = new AceIdTokens(parsed.accessToken(), parsed.tokenType(), parsed.idToken(), previousRefreshToken, parsed.expiresIn(), parsed.expiresAt(), parsed.obtainedAt(), parsed.scope()); return parsed;
  }
  protected void saveSession(AceIdSession value) { try { storage.set(config.storageKeyPrefix + ":session", Json.stringify(value.toJson())); session = value; } catch (RuntimeException e) { throw AceIdException.storage("Failed to save session", e); } }
  protected AceIdSession loadSession() { try { String raw = storage.get(config.storageKeyPrefix + ":session"); if (raw == null) return null; AceIdSession value = AceIdSession.fromJson(ModelSupport.map(Json.parse(raw))); if (!issuer.equals(value.issuer()) || !clientId.equals(value.clientId())) { storage.remove(config.storageKeyPrefix + ":session"); return null; } return value; } catch (RuntimeException e) { storage.remove(config.storageKeyPrefix + ":session"); return null; } }
  protected void clearSession() { storage.remove(config.storageKeyPrefix + ":session"); session = null; verifiedClaims = null; state = new AceIdSessionState("unauthenticated"); config.eventBus.emit("logout", Map.of()); }
  private Map<String, Object> loadTransaction() { try { String raw = storage.get(config.storageKeyPrefix + ":transaction"); return raw == null ? null : ModelSupport.map(Json.parse(raw)); } catch (RuntimeException e) { return null; } }
  private void clearTransaction() { storage.remove(config.storageKeyPrefix + ":transaction"); }
  protected void ensureActive() { if (destroyed) throw AceIdException.configuration("Client has been destroyed"); }
  public void destroy() { destroyed = true; clearTransaction(); }
  private static boolean isReservedAuthParameter(String key) { return List.of("client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "code_verifier", "grant_type", "request", "request_uri", "prompt", "login_hint", "max_age", "acr_values", "ui_locales", "claims", "response_mode").contains(key.toLowerCase()); }
  private static boolean constantTimeEquals(String a, String b) { if (a == null || b == null) return false; return java.security.MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8)); }
  private static String authorizationScheme(String tokenType) { return tokenType != null && tokenType.equalsIgnoreCase("DPoP") ? "DPoP" : "Bearer"; }
  protected static String appendQuery(String endpoint, Map<String, String> parameters) { return Redirect.appendQuery(endpoint, parameters); }

  public static final class Builder {
    private final AceIdConfig.Builder delegate = AceIdConfig.builder();
    public Builder issuer(String value) { delegate.issuer(value); return this; } public Builder clientId(String value) { delegate.clientId(value); return this; }
    public Builder redirectUri(String value) { delegate.redirectUri(value); return this; } public Builder scope(String value) { delegate.scope(value); return this; }
    public Builder clientSecret(String value) { delegate.clientSecret(value); return this; } public Builder clientAssertion(ClientAssertion value) { delegate.clientAssertion(value); return this; }
    public Builder storage(Storage value) { delegate.storage(value); return this; } public Builder httpTransport(HttpTransport value) { delegate.httpTransport(value); return this; }
    public Builder eventBus(EventBus value) { delegate.eventBus(value); return this; } public Builder dpop(boolean value) { delegate.dpop(value); return this; }
    public Builder persistDpopKey(boolean value) { delegate.persistDpopKey(value); return this; } public Builder dpopKeyPersistence(Dpop.DpopKeyPersistence value) { delegate.dpopKeyPersistence(value); return this; }
    public Builder pinDns(boolean value) { delegate.pinDns(value); return this; } public Builder autoRefresh(boolean value) { delegate.autoRefresh(value); return this; }
    public Builder usePar(boolean value) { delegate.usePar(value); return this; } public Builder requestTimeoutMs(int value) { delegate.requestTimeoutMs(value); return this; }
    public Builder maxRetries(int value) { delegate.maxRetries(value); return this; } public Builder clockSkewSeconds(int value) { delegate.clockSkewSeconds(value); return this; }
    public Builder refreshAheadSeconds(int value) { delegate.refreshAheadSeconds(value); return this; } public Builder maxResponseBytes(int value) { delegate.maxResponseBytes(value); return this; }
    public Builder transactionTtlMs(long value) { delegate.transactionTtlMs(value); return this; } public Builder discoveryCacheTtlMs(long value) { delegate.discoveryCacheTtlMs(value); return this; }
    public Builder storageKeyPrefix(String value) { delegate.storageKeyPrefix(value); return this; } public Builder allowedSigningAlgorithms(List<String> value) { delegate.allowedSigningAlgorithms(value); return this; }
    public Builder additionalRedirectOrigins(List<String> value) { delegate.additionalRedirectOrigins(value); return this; }
    public AceIdConfig buildConfig() { return delegate.build(); }
    public AceIdClient build() { return new AceIdClient(delegate.build()); }
  }
}
