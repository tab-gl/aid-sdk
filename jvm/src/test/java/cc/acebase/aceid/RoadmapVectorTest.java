package cc.acebase.aceid;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Executes the shared roadmap vectors without a test-framework dependency. */
final class RoadmapVectorTest {
  private RoadmapVectorTest() {}

  interface ThrowingRunnable { void run() throws Exception; }

  static void run() throws Exception {
    Map<String, Object> vectors = vectors("roadmap-vectors.json");
    Map<String, Object> oidc = vectors("oidc-vectors.json");
    testHttpPolicies(oidc);
    testOidcRedirects(oidc);
    testDeviceFlow(map(oidc.get("device_flow")));
    testPar(map(vectors.get("par")));
    testDpopShapes(map(vectors.get("par")), map(vectors.get("dpop_nonce")));
    testTokenHashes(map(vectors.get("token_hashes")));
    testFormPost(map(vectors.get("form_post")));
    testSessionExport(map(vectors.get("session_export")));
    testLogout(map(vectors.get("backchannel_logout")));
    testIntrospection(map(vectors.get("introspection")));
  }

  private static void testHttpPolicies(Map<String, Object> vectors) {
    for (Object item : list(vectors.get("retryable_http_status"))) {
      Map<String, Object> tc = map(item);
      check(Boolean.valueOf(HttpPolicy.isRetryableStatus(((Number) tc.get("status")).intValue())).equals(tc.get("retryable")), "retryable status " + tc.get("status"));
    }
    Map<String, Object> spec = map(vectors.get("retry_after_parsing"));
    long now = ((Number) spec.get("referenceNowMs")).longValue();
    for (Object item : list(spec.get("cases"))) {
      Map<String, Object> tc = map(item);
      Long actual = HttpPolicy.parseRetryAfterMs((String) tc.get("header"), now);
      Long expected = tc.get("expectedMs") == null ? null : ((Number) tc.get("expectedMs")).longValue();
      check(java.util.Objects.equals(actual, expected), "Retry-After " + tc.get("id") + " => " + actual);
    }
  }

  private static void testOidcRedirects(Map<String, Object> vectors) {
    for (Object item : list(vectors.get("issuer_normalization"))) {
      Map<String, Object> tc = map(item);
      boolean valid = (Boolean) tc.get("valid");
      try {
        String actual = Redirect.normalizeIssuer((String) tc.get("input"));
        check(valid && actual.equals(tc.get("expected")), "issuer " + tc.get("id") + " => " + actual);
      } catch (Exception e) { check(!valid, "issuer " + tc.get("id") + " rejected valid input"); }
    }
    for (Object item : list(vectors.get("return_to_validation"))) {
      Map<String, Object> tc = map(item);
      boolean valid = (Boolean) tc.get("valid");
      @SuppressWarnings("unchecked") List<String> origins = (List<String>) (List<?>) tc.get("additionalOrigins");
      try {
        String actual = Redirect.normalizeReturnTo((String) tc.get("returnTo"), (String) tc.get("redirectUri"), origins);
        check(valid && actual.equals(tc.get("expected")), "returnTo " + tc.get("id") + " => " + actual);
      } catch (Exception e) { check(!valid, "returnTo " + tc.get("id") + " rejected valid input"); }
    }
    for (Object item : list(vectors.get("callback_url_validation"))) {
      Map<String, Object> tc = map(item);
      boolean valid = (Boolean) tc.get("valid");
      @SuppressWarnings("unchecked") List<String> origins = (List<String>) (List<?>) tc.get("additionalOrigins");
      try {
        Redirect.assertCallbackUrl((String) tc.get("callbackUrl"), (String) tc.get("redirectUri"), origins);
        check(valid, "callback " + tc.get("id") + " accepted invalid input");
      } catch (Exception e) { check(!valid, "callback " + tc.get("id") + " rejected valid input"); }
    }
    for (Object item : list(vectors.get("dns_rebinding_validation"))) {
      Map<String, Object> tc = map(item);
      boolean valid = (Boolean) tc.get("valid");
      @SuppressWarnings("unchecked") List<String> addresses = (List<String>) (List<?>) tc.get("addresses");
      try {
        Redirect.validateResolvedHostAddresses((String) tc.get("hostname"), addresses);
        check(valid, "DNS " + tc.get("id") + " accepted invalid input");
      } catch (Exception e) { check(!valid, "DNS " + tc.get("id") + " rejected valid input"); }
    }
    for (String input : List.of(
        "https://id.example.com\\foo", "https://id.example.com..", "https://exa_mple.com", "https://\u00e9xample.com")) {
      rejects("malformed issuer " + input, () -> Redirect.normalizeIssuer(input));
    }
    check(Redirect.normalizeIssuer("https://id.example.com./").equals("https://id.example.com."), "single trailing dot was not preserved");
  }

  private static void testDeviceFlow(Map<String, Object> spec) throws Exception {
    for (Object item : list(spec.get("request_parse"))) {
      Map<String, Object> tc = map(item);
      if (Boolean.FALSE.equals(tc.get("expectedValid"))) {
        rejects("device request " + tc.get("id"), () -> DeviceAuthorization.parse(map(tc.get("payload")), 1_000_000));
        continue;
      }
      DeviceAuthorization parsed = DeviceAuthorization.parse(map(tc.get("payload")), 1_000_000);
      Map<String, Object> expected = map(tc.get("expected"));
      check(parsed.userCode().equals(expected.get("userCode")), "device user code " + tc.get("id"));
      check(parsed.formattedUserCode().equals(expected.get("formattedUserCode")), "device formatted code " + tc.get("id"));
      check(Double.compare(parsed.expiresIn(), ((Number) expected.get("expiresIn")).doubleValue()) == 0, "device expiry " + tc.get("id"));
      check(parsed.expiresAt() == 1_000_000L + (long) (((Number) expected.get("expiresIn")).doubleValue() * 1000), "device expiresAt " + tc.get("id"));
      check(Double.compare(parsed.intervalSeconds(), ((Number) expected.get("intervalSeconds")).doubleValue()) == 0, "device interval " + tc.get("id"));
    }
    for (Object item : list(spec.get("user_code_formatting"))) {
      Map<String, Object> tc = map(item);
      check(DeviceAuthorization.formatUserCode((String) tc.get("input")).equals(tc.get("expected")), "device formatting " + tc.get("id"));
    }
    for (Object item : list(spec.get("poll_sequence"))) {
      Map<String, Object> sequence = map(item);
      double interval = 5;
      for (Object stepItem : list(sequence.get("steps"))) {
        Map<String, Object> step = map(stepItem);
        Map<String, Object> body = map(step.get("body"));
        String error = DeviceAuthorization.errorFromPayload(body);
        if (((Number) step.get("httpStatus")).intValue() == 200) {
          check("ApprovedOnPhone".equals(step.get("expectedState")) && body.get("access_token") instanceof String, "device approval vector");
        } else if ("authorization_pending".equals(error)) {
          check("Pending".equals(step.get("expectedState")) && ((Number) step.get("delaySeconds")).doubleValue() == interval, "device pending vector");
        } else if ("slow_down".equals(error)) {
          interval += 5;
          check("SlowDown".equals(step.get("expectedState")) && ((Number) step.get("delaySeconds")).doubleValue() == interval, "device slow-down vector");
        } else throw new AssertionError("unexpected device poll error");
      }
    }
    for (Object item : list(spec.get("terminal_errors"))) {
      Map<String, Object> tc = map(item);
      check(tc.get("error").equals(DeviceAuthorization.errorFromPayload(Map.of("error", tc.get("error")))), "device terminal error " + tc.get("id"));
      check(Boolean.FALSE.equals(tc.get("retryable")), "device terminal error retryable " + tc.get("id"));
    }
    java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("RSA"); generator.initialize(2048);
    java.security.KeyPair pair = generator.generateKeyPair(); long now = System.currentTimeMillis() / 1000;
    for (Object item : list(spec.get("id_token_audience"))) {
      Map<String, Object> tc = map(item);
      Map<String, Object> claims = new LinkedHashMap<>();
      claims.put("iss", "https://identity.example.test"); claims.put("sub", "user-1"); claims.put("aud", tc.get("aud"));
      claims.put("exp", now + 600); claims.put("iat", now - 10);
      String token = Jwt.create(Json.stringify(claims), new Jwt.PrivateKeyOrSecret(pair.getPrivate()), "RS256", "key-1");
      boolean valid = true;
      try { Jwt.verify(token, pair.getPublic(), "https://identity.example.test", (String) tc.get("clientId"), null, List.of("RS256"), now, 60); } catch (AceIdException e) { valid = false; }
      check(valid == ((Boolean) tc.get("expectedValid")), "device audience " + tc.get("id"));
    }
  }

  private static void testPar(Map<String, Object> spec) throws Exception {
    AceIdConfig config = AceIdConfig.builder().issuer("https://identity.example.test").clientId("client-1").maxRetries(1).build();
    Map<String, String> parameters = new LinkedHashMap<>();
    map(spec.get("request")).forEach((key, value) -> parameters.put(key, (String) value));
    for (Object item : list(spec.get("retry_cases"))) {
      Map<String, Object> tc = map(item);
      int status = ((Number) tc.get("status")).intValue();
      boolean retry = (Boolean) tc.get("retry");
      boolean success = status >= 200 && status < 300;
      final int[] calls = {0};
      final List<String> bodies = new ArrayList<>();
      Par.FormSender sender = (endpoint, form) -> {
        calls[0]++;
        bodies.add(new String(OAuthHttp.form(form), java.nio.charset.StandardCharsets.UTF_8));
        if (calls[0] == 1 && !success) {
          Map<String, String> headers = tc.get("retryAfter") == null ? Map.of() : Map.of("Retry-After", (String) tc.get("retryAfter"));
          return json(status, Map.of("error", "temporarily_unavailable"), headers);
        }
        return json(success && calls[0] == 1 || calls[0] > 1 ? 200 : status, Map.of("request_uri", "urn:ietf:params:oauth:request_uri:abc"), Map.of());
      };
      try {
        String url = Par.request(config, (String) spec.get("endpoint"), "https://identity.example.test/authorize?client_id=old&request_uri=old&foo=bar", parameters, sender, millis -> { });
        check(!retry || calls[0] == 2, "PAR retry count for " + tc.get("id"));
        check(success || retry, "PAR accepted non-retryable response " + tc.get("id"));
        check(url.contains("foo=bar") && occurrences(url, "client_id=") == 1 && occurrences(url, "request_uri=") == 1, "PAR authorize query collision for " + tc.get("id"));
      } catch (AceIdException expected) {
        check(!success && !retry, "PAR rejected retryable response " + tc.get("id"));
        check(calls[0] == 1, "PAR retried without an allowed hint for " + tc.get("id"));
      }
      if (calls[0] == 2) check(bodies.get(0).equals(bodies.get(1)), "PAR retry changed its body for " + tc.get("id"));
    }
  }

  private static void testDpopShapes(Map<String, Object> par, Map<String, Object> nonce) {
    java.security.KeyPair pair = Dpop.generateKeyPair();
    Map<String, Object> parProof = Jwt.payload(Dpop.proof(pair, (String) map(par.get("dpop")).get("method"), (String) map(par.get("dpop")).get("htu"), null, 1_700_000_000));
    for (Object field : list(map(par.get("dpop")).get("requiredPayload"))) check(parProof.containsKey(field), "PAR DPoP missing " + field);
    for (Object field : list(map(par.get("dpop")).get("forbiddenPayload"))) check(!parProof.containsKey(field), "PAR DPoP contains " + field);
    Map<String, Object> nonceProof = Jwt.payload(Dpop.proof(pair, (String) nonce.get("method"), (String) nonce.get("url"), (String) nonce.get("nonce"), 1_700_000_000));
    for (Object field : list(nonce.get("requiredPayload"))) check(nonceProof.containsKey(field), "nonce DPoP missing " + field);
    check(nonceProof.get("nonce").equals(nonce.get("nonce")), "DPoP nonce missing");
    for (Object field : list(nonce.get("forbiddenHeader"))) check(!nonceProof.containsKey(field), "DPoP contains " + field);
  }

  private static int occurrences(String value, String needle) {
    int count = 0, from = 0;
    while ((from = value.indexOf(needle, from)) >= 0) { count++; from += needle.length(); }
    return count;
  }

  private static HttpTransport.HttpResponse json(int status, Map<String, Object> value, Map<String, String> headers) {
    return new HttpTransport.HttpResponse(status, headers, Json.stringify(value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  private static void testTokenHashes(Map<String, Object> spec) {
    for (Object item : list(spec.get("cases"))) {
      Map<String, Object> tc = map(item);
      TokenHashes.verify(Map.of("at_hash", tc.get("atHash"), "c_hash", tc.get("cHash")),
          Map.of("alg", tc.get("alg")), (String) spec.get("accessToken"), (String) spec.get("authorizationCode"), true);
    }
    for (Object item : list(spec.get("invalid"))) {
      Map<String, Object> tc = map(item);
      Map<String, Object> claims = new LinkedHashMap<>();
      Map<String, Object> first = map(list(spec.get("cases")).get(0));
      claims.put("at_hash", first.get("atHash")); claims.put("c_hash", first.get("cHash"));
      String access = (String) spec.get("accessToken"), code = (String) spec.get("authorizationCode");
      if (tc.get("id").equals("wrong-access-token")) access = (String) tc.get("value");
      if (tc.get("id").equals("wrong-code")) code = (String) tc.get("value");
      if (tc.get("value") == null) claims.remove(tc.get("claim")); else claims.put((String) tc.get("claim"), tc.get("value"));
      String finalAccess = access, finalCode = code;
      rejects("token hash " + tc.get("id"), () -> TokenHashes.verify(claims, Map.of("alg", "RS256"), finalAccess, finalCode, true));
    }
  }

  private static void testFormPost(Map<String, Object> spec) {
    for (Object item : list(spec.get("cases"))) {
      Map<String, Object> tc = map(item);
      String redirect = tc.get("redirectUri") == null ? (String) spec.get("redirectUri") : (String) tc.get("redirectUri");
      if (!(Boolean) tc.get("valid")) {
        rejects("form_post " + tc.get("id"), () -> Redirect.callbackUrlFromFormPost((String) tc.get("body"), redirect));
        continue;
      }
      String callback = Redirect.callbackUrlFromFormPost((String) tc.get("body"), redirect);
      Map<String, String> query = Redirect.parseCallback(callback);
      map(tc.get("expectedQuery")).forEach((key, value) -> check(value.equals(query.get(key)), "form_post " + tc.get("id") + " " + key));
    }
  }

  private static void testSessionExport(Map<String, Object> spec) {
    Map<String, Object> session = new LinkedHashMap<>(map(spec.get("validSession")));
    Map<String, Object> envelope = new LinkedHashMap<>();
    envelope.put("format", spec.get("format")); envelope.put("version", spec.get("version")); envelope.put("session", session);
    AceIdSession parsed = SessionExport.parse(Json.stringify(envelope));
    SessionExport.assertTenant(parsed, (String) session.get("issuer"), (String) session.get("clientId"));
    rejects("session tenant", () -> SessionExport.assertTenant(parsed, "https://other.example.test", (String) session.get("clientId")));
    for (Object item : list(spec.get("invalid"))) {
      Map<String, Object> tc = map(item);
      Map<String, Object> value = new LinkedHashMap<>(envelope);
      value.put("session", new LinkedHashMap<>(session));
      Map<String, Object> patch = map(tc.get("patch"));
      if (tc.get("id").equals("cross-tenant")) {
        @SuppressWarnings("unchecked") Map<String, Object> target = (Map<String, Object>) value.get("session");
        target.putAll(patch.get("session") instanceof Map<?, ?> ? map(patch.get("session")) : Map.of());
      } else if (patch.containsKey("session")) value.put("session", patch.get("session"));
      else value.putAll(patch);
      String raw = Json.stringify(value);
      rejects("session export " + tc.get("id"), () -> {
        AceIdSession candidate = SessionExport.parse(raw);
        SessionExport.assertTenant(candidate, (String) session.get("issuer"), (String) session.get("clientId"));
      });
    }
  }

  private static void testLogout(Map<String, Object> spec) {
    Map<String, Object> valid = map(spec.get("validPayload"));
    LogoutToken.validateClaims(valid, Map.of());
    for (Object item : list(spec.get("invalidPayloads"))) {
      Map<String, Object> tc = map(item);
      Map<String, Object> payload = new LinkedHashMap<>(valid);
      if (tc.get("remove") instanceof List<?> remove) for (Object key : remove) payload.remove(key);
      if (tc.get("set") instanceof Map<?, ?> set) set.forEach((key, value) -> payload.put((String) key, value));
      rejects("logout " + tc.get("id"), () -> LogoutToken.validateClaims(payload, Map.of()));
    }
  }

  private static void testIntrospection(Map<String, Object> spec) {
    for (Object item : list(spec.get("cases"))) {
      Map<String, Object> tc = map(item);
      Map<String, Object> payload = map(tc.get("payload"));
      if (tc.get("expectedError") == Boolean.TRUE) {
        rejects("introspection " + tc.get("id"), () -> Introspection.parse(payload, (String) spec.get("clientId"), ((Number) spec.get("nowSeconds")).doubleValue()));
      } else {
        AceIdIntrospectionResult result = Introspection.parse(payload, (String) spec.get("clientId"), ((Number) spec.get("nowSeconds")).doubleValue());
        check(Boolean.valueOf(result.active()).equals(tc.get("expectedActive")), "introspection " + tc.get("id"));
      }
    }
  }

  private static Map<String, Object> vectors(String name) throws Exception {
    Path direct = Path.of("conformance", name);
    Path parent = Path.of("..", "conformance", name);
    Path path = Files.exists(direct) ? direct : parent;
    if (!Files.exists(path)) throw new IllegalStateException(name + " not found");
    return Json.object(Files.readString(path));
  }

  private static void rejects(String id, ThrowingRunnable action) {
    try { action.run(); } catch (Exception expected) { return; }
    throw new AssertionError(id + " accepted invalid input");
  }
  private static void check(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
  @SuppressWarnings("unchecked") private static Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
  @SuppressWarnings("unchecked") private static List<Object> list(Object value) { return (List<Object>) value; }
}
