package cc.acebase.aceid;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Dependency-free executable protocol tests; run with java -ea after javac. */
public final class ProtocolTest {
  public static void main(String[] args) throws Exception {
    testAuthorizationCallbackAndExport();
    testFormPostAndSilentError();
    testDpopNonceAndPersistence();
    testParClientFlow();
    testDeviceFlow();
    testPrivateKeyAssertion();
    testEcAndEd25519();
    RoadmapVectorTest.run();
    System.out.println("JVM protocol tests passed");
  }

  private static void testAuthorizationCallbackAndExport() throws Exception {
    Fixture fixture = new Fixture(); Storage storage = new Storage.MemoryStorage(); fixture.storage = storage;
    AceIdClient client = fixture.client(storage, false);
    AceIdAuthorizationRequest request = client.createAuthorizationRequest(); check(request.authorizationUrl().contains("code_challenge="), "PKCE challenge missing");
    String state = Redirect.parseCallback(request.authorizationUrl()).get("state");
    AceIdCallbackResult result = client.handleCallback("https://app.example.test/cb?code=code-1&state=" + state);
    check(result.session().user().sub().equals("user-1"), "wrong subject"); check(client.isAuthenticated(), "session not authenticated");
    String exported = client.exportSession(); AceIdClient restored = fixture.client(new Storage.MemoryStorage(), false); AceIdSession imported = restored.importSession(exported);
    check(imported.sid().equals("session-1"), "sid not retained"); check(imported.tokens().accessToken().equals("access-1"), "token not retained");
    boolean rejected = false; try { restored.importSession(exported.replace("user-1", "user-2")); } catch (AceIdException e) { rejected = true; } check(rejected, "tampered export accepted");
  }

  private static void testFormPostAndSilentError() throws Exception {
    Fixture fixture = new Fixture(); Storage storage = new Storage.MemoryStorage(); fixture.storage = storage; AceIdClient client = fixture.client(storage, false);
    AceIdAuthorizationRequest request = client.createAuthorizationRequest(); String state = Redirect.parseCallback(request.authorizationUrl()).get("state");
    String callback = Redirect.callbackUrlFromFormPost("code=code-1&state=" + state, "https://app.example.test/cb"); check(client.handleCallbackFormPost("code=code-1&state=" + state).session() != null, "form_post callback failed");
    AceIdAuthorizationRequest silent = client.signInSilently(); check(silent.authorizationUrl().contains("prompt=none"), "prompt=none missing"); String silentState = Redirect.parseCallback(silent.authorizationUrl()).get("state");
    boolean typed = false; try { client.handleCallback("https://app.example.test/cb?error=login_required&state=" + silentState); } catch (AceIdException e) { typed = e.code().equals("AUTHENTICATION_ERROR"); } check(typed, "silent error was not typed");
  }

  private static void testDpopNonceAndPersistence() throws Exception {
    KeyPair pair = Dpop.generateKeyPair(); List<Map<String, String>> calls = new ArrayList<>();
    HttpTransport delegate = request -> { calls.add(request.headers()); if (calls.size() == 1) return json(400, Map.of("error", "invalid_dpop_proof"), Map.of("DPoP-Nonce", "provider-nonce")); return json(200, Map.of("access_token", "ok"), Map.of()); };
    Dpop.NonceTransport transport = new Dpop.NonceTransport(delegate, () -> pair, new Dpop.NonceCache());
    HttpTransport.HttpResponse response = transport.execute(new HttpTransport.HttpRequest("POST", URI.create("https://identity.example.test/token"), Map.of(), new byte[0], java.time.Duration.ofSeconds(1)));
    check(response.status() == 200 && calls.size() == 2, "DPoP nonce did not retry once"); String proof = calls.get(1).get("DPoP"); check(Jwt.payload(proof).get("nonce").equals("provider-nonce"), "fresh nonce missing");
    Storage backing = new Storage.MemoryStorage(); Dpop.DpopKeyPersistence persistence = new Dpop.DpopKeyPersistence(backing, new byte[32]); persistence.save("tenant", pair); check(persistence.load("tenant") != null, "DPoP key did not round trip"); String raw = backing.get("dpop:dpop:tenant"); check(raw != null && !raw.contains("privateKey"), "private key stored in clear");
    int tamperAt = raw.length() / 2; backing.set("dpop:dpop:tenant", raw.substring(0, tamperAt) + (raw.charAt(tamperAt) == 'A' ? "B" : "A") + raw.substring(tamperAt + 1)); boolean tamper = false; try { persistence.load("tenant"); } catch (AceIdException e) { tamper = true; } check(tamper, "DPoP tamper accepted");
  }

  private static void testParClientFlow() throws Exception {
    Fixture fixture = new Fixture(); Storage storage = new Storage.MemoryStorage();
    AceIdClient client = fixture.client(storage, true, true);
    AceIdAuthorizationRequest request = client.createAuthorizationRequest();
    check(fixture.parRequests.size() == 2, "PAR client did not retry exactly once");
    check(java.util.Arrays.equals(fixture.parRequests.get(0).body(), fixture.parRequests.get(1).body()), "PAR client retry changed body");
    for (HttpTransport.HttpRequest parRequest : fixture.parRequests) {
      String proof = parRequest.header("DPoP"); check(proof != null, "PAR request has no DPoP proof");
      Map<String, Object> claims = Jwt.payload(proof);
      check(claims.get("htm").equals("POST") && claims.get("htu").equals(fixture.issuer + "/par"), "PAR DPoP binding is wrong");
      check(!claims.containsKey("ath"), "PAR DPoP proof contains ath");
    }
    check(request.authorizationUrl().contains("request_uri="), "PAR request_uri missing from authorize URL");
  }

  private static void testDeviceFlow() throws Exception {
    Fixture fixture = new Fixture();
    AceIdClient matching = deviceClient(fixture, "client-1");
    AceIdTokens tokens = matching.pollDeviceToken(deviceAuthorization(), new Cancellation());
    check(tokens.accessToken().equals("device-access") && matching.isAuthenticated(), "device approval did not create a session");
    check(matching.getSession().user().sub().equals("user-1"), "device session subject mismatch");
    AceIdClient wrong = deviceClient(fixture, "other-client");
    boolean rejected = false;
    try { wrong.pollDeviceToken(deviceAuthorization(), new Cancellation()); } catch (AceIdException e) { rejected = true; }
    check(rejected && !wrong.isAuthenticated(), "device token with wrong audience was accepted");
    List<String> updates = new ArrayList<>();
    AceIdClient polling = deviceClient(fixture, "client-1", List.of("authorization_pending", "slow_down", "authorization_pending"));
    polling.pollDeviceToken(deviceAuthorization(), new Cancellation(), update -> updates.add(update.status() + ":" + update.intervalSeconds()), 0.0);
    check(updates.equals(List.of("Pending:0.0", "SlowDown:5.0", "ApprovedOnPhone:5.0")), "device poll sequence mismatch: " + updates);
    for (String error : List.of("access_denied", "expired_token")) {
      AceIdClient terminal = deviceClient(fixture, "client-1", List.of(error));
      boolean terminalRejected = false;
      try { terminal.pollDeviceToken(deviceAuthorization(), new Cancellation(), null, 0.0); } catch (AceIdException e) { terminalRejected = error.equals(e.oauthError()); }
      check(terminalRejected && !terminal.isAuthenticated(), "terminal device error was not typed: " + error);
    }
  }

  private static AceIdClient deviceClient(Fixture fixture, String audience) throws Exception {
    return deviceClient(fixture, audience, List.of());
  }

  private static AceIdClient deviceClient(Fixture fixture, String audience, List<String> pollErrors) throws Exception {
    HttpTransport delegate = fixture.new MockTransport();
    int[] tokenCalls = {0};
    HttpTransport transport = request -> {
      if (request.uri().getPath().equals("/token")) {
        int call = tokenCalls[0]++;
        if (call < pollErrors.size()) return json(400, Map.of("error", pollErrors.get(call)));
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", fixture.issuer); claims.put("sub", "user-1"); claims.put("aud", audience);
        claims.put("iat", now); claims.put("exp", now + 3600); claims.put("auth_time", now);
        claims.put("at_hash", hash("device-access", "SHA-256"));
        String idToken = Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(fixture.rsa.getPrivate()), "RS256", "key-1");
        return json(200, Map.of("access_token", "device-access", "token_type", "Bearer", "id_token", idToken, "expires_in", 3600));
      }
      return delegate.execute(request);
    };
    AceIdConfig config = AceIdConfig.builder().issuer(fixture.issuer).clientId("client-1").redirectUri("https://app.example.test/cb")
        .storage(new Storage.MemoryStorage()).httpTransport(transport).usePar(false).build();
    return new AceIdClient(config);
  }

  private static DeviceAuthorization deviceAuthorization() {
    return new DeviceAuthorization("device-secret", "ABCD1234", "ABCD-1234", "https://identity.example.test/device",
        "https://identity.example.test/device?user_code=ABCD-1234", 600, System.currentTimeMillis() + 600_000, 0);
  }

  private static void testPrivateKeyAssertion() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); generator.initialize(2048); KeyPair pair = generator.generateKeyPair(); ClientAssertion assertion = new ClientAssertion(pair.getPrivate(), "RS256", "key-1", 300); String token = ClientAssertionJwt.create("client-1", assertion, "https://identity.example.test/token", 1_700_000_000);
    Map<String, Object> claims = ClientAssertionJwt.validate(token, pair.getPublic(), "client-1", "https://identity.example.test/token", List.of("RS256"), 1_700_000_000, 60); check(claims.get("sub").equals("client-1"), "assertion subject mismatch");
    boolean audience = false; try { ClientAssertionJwt.validate(token, pair.getPublic(), "client-1", "https://other.example.test/token", List.of("RS256"), 1_700_000_000, 60); } catch (AceIdException e) { audience = true; } check(audience, "wrong assertion audience accepted");
    ClientAssertion pssAssertion = new ClientAssertion(pair.getPrivate(), "PS256", "key-1", 300);
    String pss = ClientAssertionJwt.create("client-1", pssAssertion, "https://identity.example.test/token", 1_700_000_000);
    Map<String, Object> pssClaims = ClientAssertionJwt.validate(pss, pair.getPublic(), "client-1", "https://identity.example.test/token", List.of("PS256"), 1_700_000_000, 60);
    check(pssClaims.get("sub").equals("client-1"), "PS256 assertion subject mismatch");
  }

  private static void testEcAndEd25519() throws Exception {
    long now = 1_700_000_000L;
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("iss", "https://identity.example.test"); claims.put("sub", "user-1"); claims.put("aud", "client-1"); claims.put("iat", now); claims.put("exp", now + 60);
    KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC"); ecGenerator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1")); KeyPair ec = ecGenerator.generateKeyPair();
    String ecToken = Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(ec.getPrivate()), "ES256", "ec-1");
    Jwt.verify(ecToken, ec.getPublic(), "https://identity.example.test", "client-1", "client-1", List.of("ES256"), now, 60);
    KeyPairGenerator edGenerator = KeyPairGenerator.getInstance("Ed25519"); KeyPair ed = edGenerator.generateKeyPair();
    String edToken = Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(ed.getPrivate()), "EdDSA", "ed-1");
    Jwt.verify(edToken, ed.getPublic(), "https://identity.example.test", "client-1", "client-1", List.of("EdDSA"), now, 60);
  }

  private static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
  private static HttpTransport.HttpResponse json(int status, Map<String, Object> value) { return json(status, value, Map.of()); }
  private static HttpTransport.HttpResponse json(int status, Map<String, Object> value, Map<String, String> headers) { return new HttpTransport.HttpResponse(status, headers, Json.stringify(value).getBytes(StandardCharsets.UTF_8)); }

  private static final class Fixture {
    private final KeyPair rsa; private final String issuer = "https://identity.example.test"; private Storage storage;
    private final List<HttpTransport.HttpRequest> parRequests = new ArrayList<>(); private int parCalls;
    Fixture() throws Exception { KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); generator.initialize(2048); rsa = generator.generateKeyPair(); }
    AceIdClient client(Storage storage, boolean dpop) { return client(storage, dpop, false); }
    AceIdClient client(Storage storage, boolean dpop, boolean usePar) {
      AceIdConfig config = AceIdConfig.builder().issuer(issuer).clientId("client-1").redirectUri("https://app.example.test/cb").storage(storage).httpTransport(new MockTransport()).usePar(usePar).dpop(dpop).build(); return new AceIdClient(config);
    }
    private final class MockTransport implements HttpTransport {
      @Override public HttpResponse execute(HttpRequest request) throws Exception {
        String path = request.uri().getPath();
        if (path.equals("/.well-known/openid-configuration")) return json(200, discovery());
        if (path.equals("/jwks")) return json(200, Map.of("keys", List.of(publicJwk())));
        if (path.equals("/par") && request.method().equals("POST")) {
          parRequests.add(request); parCalls++;
          if (parCalls == 1) return json(503, Map.of("error", "temporarily_unavailable"), Map.of("Retry-After", "0"));
          return json(200, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:abc"));
        }
        if (path.equals("/token") && request.method().equals("POST")) {
          Map<String, Object> transaction = Json.object(storage.get("aid:transaction")); String nonce = (String) transaction.get("nonce"); String access = "access-1";
          Map<String, Object> claims = new LinkedHashMap<>(); long now = System.currentTimeMillis() / 1000; claims.put("iss", issuer); claims.put("sub", "user-1"); claims.put("aud", "client-1"); claims.put("nonce", nonce); claims.put("sid", "session-1"); claims.put("iat", now); claims.put("exp", now + 3600); claims.put("auth_time", now); claims.put("at_hash", hash(access, "SHA-256")); claims.put("c_hash", hash("code-1", "SHA-256"));
          String idToken = Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(rsa.getPrivate()), "RS256", "key-1"); return json(200, Map.of("access_token", access, "token_type", "Bearer", "refresh_token", "refresh-1", "id_token", idToken, "expires_in", 3600));
        }
        if (path.equals("/userinfo")) return json(200, Map.of("sub", "user-1", "email", "user@example.test"));
        return json(404, Map.of("error", "not_found"));
      }
      private Map<String, Object> discovery() { Map<String, Object> value = new LinkedHashMap<>(); value.put("issuer", issuer); value.put("authorization_endpoint", issuer + "/authorize"); value.put("token_endpoint", issuer + "/token"); value.put("userinfo_endpoint", issuer + "/userinfo"); value.put("jwks_uri", issuer + "/jwks"); value.put("end_session_endpoint", issuer + "/logout"); value.put("revocation_endpoint", issuer + "/revoke"); value.put("introspection_endpoint", issuer + "/introspect"); value.put("device_authorization_endpoint", issuer + "/device"); value.put("pushed_authorization_request_endpoint", issuer + "/par"); return value; }
      private Map<String, Object> publicJwk() { RSAPublicKey key = (RSAPublicKey) rsa.getPublic(); Map<String, Object> value = new LinkedHashMap<>(); value.put("kty", "RSA"); value.put("kid", "key-1"); value.put("alg", "RS256"); value.put("n", Jwt.base64Url(unsigned(key.getModulus()))); value.put("e", Jwt.base64Url(unsigned(key.getPublicExponent()))); return value; }
    }
  }
  private static byte[] unsigned(java.math.BigInteger value) { byte[] bytes = value.toByteArray(); return bytes.length > 1 && bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes; }
  private static String hash(String value, String algorithm) throws Exception { byte[] digest = java.security.MessageDigest.getInstance(algorithm).digest(value.getBytes(StandardCharsets.UTF_8)); return Jwt.base64Url(java.util.Arrays.copyOf(digest, digest.length / 2)); }
}
