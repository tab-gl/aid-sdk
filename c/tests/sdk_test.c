/* Ace ID C SDK tests: scripted transport + deterministic environment.
 *
 * Usage: sdk_test [path/to/oidc-vectors.json]
 * Without arguments only the scripted flow tests run; with a conformance
 * vector file the shared 0.2.9 vector suites are executed as well. */
#include "ace_id.h"
#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "flow_fixtures.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, ...)                                                    \
  do {                                                                      \
    g_checks++;                                                             \
    if (!(cond)) {                                                          \
      g_failures++;                                                         \
      printf("FAIL %s:%d: ", __FILE__, __LINE__);                           \
      printf(__VA_ARGS__);                                                  \
      putchar('\n');                                                        \
    }                                                                       \
  } while (0)

#define BASE_NOW_MS 1700000000000LL
#define BASE_NOW_SEC 1700000000LL

/* ------------------------------------------------------------------ */
/* Scripted environment                                               */
/* ------------------------------------------------------------------ */

typedef struct {
  int64_t now_ms;
  int64_t slept_total;
  AidEnv env;
} TestEnv;

static int64_t tenv_now(void *ctx) { return ((TestEnv *)ctx)->now_ms; }

static void tenv_sleep(void *ctx, int64_t ms) {
  TestEnv *t = (TestEnv *)ctx;
  t->slept_total += ms;
  t->now_ms += ms;
}

static bool tenv_random(void *ctx, uint8_t *out, size_t len) {
  (void)ctx;
  memset(out, 0xAB, len);
  return true;
}

static void tenv_init(TestEnv *t) {
  memset(t, 0, sizeof(*t));
  t->now_ms = BASE_NOW_MS;
  t->env.now_ms = tenv_now;
  t->env.sleep_ms = tenv_sleep;
  t->env.random_bytes = tenv_random;
  t->env.ctx = t;
}

/* ------------------------------------------------------------------ */
/* Scripted transport                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *method; /* NULL = any */
  const char *url_sub;
  int status;
  char *body;      /* owned */
  int remaining;   /* -1 = unlimited */
  const char *content_type;
} Route;

typedef struct {
  Route *routes;
  size_t n_routes;
  size_t cap_routes;
  char **log_method;
  char **log_url;
  char **log_body;
  char **log_headers;
  size_t log_count;
  size_t log_cap;
  AidHttpTransport transport;
} Stub;

static void stub_init(Stub *s) {
  memset(s, 0, sizeof(*s));
  s->transport.perform = NULL; /* set below via trampoline */
}

static bool stub_perform(void *ctx, const char *method, const char *url,
                         const AidHeader *headers, size_t header_count,
                         const uint8_t *body, size_t body_len,
                         int64_t timeout_ms, size_t max_body_bytes,
                         AidHttpResponse *out, AidError *err);

static void stub_wire(Stub *s) {
  s->transport.perform = stub_perform;
  s->transport.ctx = s;
}

static void stub_add(Stub *s, const char *method, const char *url_sub,
                     int status, const char *body, int remaining) {
  if (s->n_routes == s->cap_routes) {
    s->cap_routes = s->cap_routes ? s->cap_routes * 2 : 8;
    s->routes = (Route *)realloc(s->routes, s->cap_routes * sizeof(Route));
  }
  Route *r = &s->routes[s->n_routes++];
  r->method = method;
  r->url_sub = url_sub;
  r->status = status;
  r->body = aid_strdup(body ? body : "");
  r->remaining = remaining;
  r->content_type = "application/json";
}

static void stub_free(Stub *s) {
  for (size_t i = 0; i < s->n_routes; i++) free(s->routes[i].body);
  free(s->routes);
  for (size_t i = 0; i < s->log_count; i++) {
    free(s->log_method[i]);
    free(s->log_url[i]);
    free(s->log_body[i]);
    free(s->log_headers[i]);
  }
  free(s->log_method);
  free(s->log_url);
  free(s->log_body);
  free(s->log_headers);
  memset(s, 0, sizeof(*s));
}

static void stub_log_record(Stub *s, const char *method, const char *url,
                            const AidHeader *headers, size_t header_count,
                            const uint8_t *body, size_t body_len) {
  if (s->log_count == s->log_cap) {
    s->log_cap = s->log_cap ? s->log_cap * 2 : 16;
    s->log_method =
        (char **)realloc(s->log_method, s->log_cap * sizeof(char *));
    s->log_url = (char **)realloc(s->log_url, s->log_cap * sizeof(char *));
    s->log_body = (char **)realloc(s->log_body, s->log_cap * sizeof(char *));
    s->log_headers =
        (char **)realloc(s->log_headers, s->log_cap * sizeof(char *));
  }
  size_t i = s->log_count++;
  s->log_method[i] = aid_strdup(method);
  s->log_url[i] = aid_strdup(url);
  s->log_body[i] = aid_strndup((const char *)(body ? body : (const uint8_t *)""),
                               body_len);
  AidSb sb;
  aid_sb_init(&sb);
  for (size_t h = 0; h < header_count; h++) {
    aid_sb_puts(&sb, headers[h].name);
    aid_sb_puts(&sb, ": ");
    aid_sb_puts(&sb, headers[h].value ? headers[h].value : "");
    aid_sb_putc(&sb, '\n');
  }
  s->log_headers[i] = aid_sb_finish(&sb);
}

static bool stub_perform(void *ctx, const char *method, const char *url,
                         const AidHeader *headers, size_t header_count,
                         const uint8_t *body, size_t body_len,
                         int64_t timeout_ms, size_t max_body_bytes,
                         AidHttpResponse *out, AidError *err) {
  (void)timeout_ms;
  (void)max_body_bytes;
  Stub *s = (Stub *)ctx;
  stub_log_record(s, method, url, headers, header_count, body, body_len);
  for (size_t i = 0; i < s->n_routes; i++) {
    Route *r = &s->routes[i];
    if (r->remaining == 0) continue;
    if (r->method && strcmp(r->method, method) != 0) continue;
    if (r->url_sub && !strstr(url, r->url_sub)) continue;
    if (r->remaining > 0) r->remaining--;
    memset(out, 0, sizeof(*out));
    out->status = r->status;
    out->body_len = strlen(r->body);
    out->body = (uint8_t *)aid_strdup(r->body);
    out->headers = (AidHeader *)calloc(1, sizeof(AidHeader));
    if (out->headers) {
      out->headers[0].name = aid_strdup("Content-Type");
      out->headers[0].value = aid_strdup(r->content_type);
      out->header_count = 1;
    }
    return true;
  }
  aid_err_setf(err, AID_ERR_NETWORK, "No stub route for %s %s", method, url);
  return false;
}

static int stub_count_url(Stub *s, const char *url_sub) {
  int n = 0;
  for (size_t i = 0; i < s->log_count; i++)
    if (strstr(s->log_url[i], url_sub)) n++;
  return n;
}

static const char *stub_last_body(Stub *s, const char *url_sub) {
  for (size_t i = s->log_count; i-- > 0;)
    if (strstr(s->log_url[i], url_sub)) return s->log_body[i];
  return NULL;
}

static bool stub_any_headers_contain(Stub *s, const char *url_sub,
                                     const char *needle) {
  for (size_t i = 0; i < s->log_count; i++)
    if (strstr(s->log_url[i], url_sub) &&
        strstr(s->log_headers[i], needle))
      return true;
  return false;
}

static bool stub_last_headers_contain(Stub *s, const char *url_sub,
                                      const char *needle) {
  for (size_t i = s->log_count; i-- > 0;)
    if (strstr(s->log_url[i], url_sub))
      return strstr(s->log_headers[i], needle) != NULL;
  return false;
}

/* ------------------------------------------------------------------ */
/* Client helpers                                                     */
/* ------------------------------------------------------------------ */

static AidClient *make_client(Stub *stub, TestEnv *tenv, bool dpop) {
  AidConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.issuer = "https://id.example.test";
  cfg.client_id = "client-123";
  cfg.redirect_uri = "https://app.example.test/callback";
  cfg.transport = &stub->transport;
  cfg.env = &tenv->env;
  cfg.dpop = dpop;
  AidError err;
  aid_error_init(&err);
  AidClient *c = aid_client_new(&cfg, &err);
  CHECK(c != NULL, "aid_client_new failed: %s", err.message);
  return c;
}

static int do_login(AidClient *c, AidCallbackResult *out, AidError *err) {
  AidAuthorizationRequest req;
  memset(&req, 0, sizeof(req));
  int rc = aid_client_create_authorization_request(c, NULL, &req, err);
  if (rc != 0) return rc;
  char url[1024];
  snprintf(url, sizeof(url),
           "https://app.example.test/callback?code=auth-code-1&state=%s",
           req.state ? req.state : "");
  rc = aid_client_handle_callback(c, url, out, err);
  aid_authorization_request_clear(&req);
  return rc;
}

static void add_common_routes(Stub *stub, const char *discovery) {
  stub_add(stub, "GET", "openid-configuration", 200, discovery, -1);
  stub_add(stub, "GET", "jwks", 200, FLOW_JWKS_JSON, -1);
}

/* ------------------------------------------------------------------ */
/* Poll recorder                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
  AidClient *client;
  TestEnv *env;
  char statuses[16][24];
  double intervals[16];
  int64_t slept_at[16];
  int n;
  int cancel_after; /* cancel when n reaches this (0 = never) */
} PollRec;

static void poll_rec_cb(void *ctx, const AidDevicePollUpdate *upd) {
  PollRec *r = (PollRec *)ctx;
  if (r->n < 16) {
    aid_copy_str(r->statuses[r->n], sizeof(r->statuses[r->n]), upd->status);
    r->intervals[r->n] = upd->interval_seconds;
    r->slept_at[r->n] = r->env->slept_total;
    r->n++;
  }
  if (r->cancel_after > 0 && r->n >= r->cancel_after && r->client)
    (void)aid_client_cancel_device_authorization(r->client);
}

static bool poll_saw_status(PollRec *r, const char *status) {
  for (int i = 0; i < r->n; i++)
    if (strcmp(r->statuses[i], status) == 0) return true;
  return false;
}

/* ------------------------------------------------------------------ */
/* Pure / unit tests                                                  */
/* ------------------------------------------------------------------ */

static void test_pure(void) {
  AidError err;
  aid_error_init(&err);
  char *challenge = NULL;
  int rc = aid_create_code_challenge(
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", &challenge, &err);
  CHECK(rc == 0 && challenge &&
            strcmp(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") == 0,
        "PKCE RFC7636 vector (rc=%d got=%s)", rc, challenge ? challenge : "(null)");
  free(challenge);

  char *fmt = aid_format_user_code("abcd1234efgh");
  CHECK(fmt && strcmp(fmt, "ABCD-1234-EFGH") == 0,
        "user code formatting (got %s)", fmt ? fmt : "(null)");
  free(fmt);

  CHECK(aid_is_retryable_status(429) && aid_is_retryable_status(500) &&
            aid_is_retryable_status(408) && !aid_is_retryable_status(404) &&
            !aid_is_retryable_status(200),
        "retryable status samples");

  CHECK(strcmp(aid_error_category(AID_ERR_TOKEN), "token") == 0 &&
            strcmp(aid_error_category(AID_ERR_CONFIGURATION), "configuration") == 0 &&
            strcmp(aid_error_category(AID_ERR_NETWORK), "network") == 0,
        "error categories");

  char *norm = NULL;
  rc = aid_normalize_issuer("https://id.example.com:443///", &norm, &err);
  CHECK(rc == 0 && norm && strcmp(norm, "https://id.example.com") == 0,
        "issuer normalization (rc=%d got=%s)", rc, norm ? norm : "(null)");
  free(norm);
}

/* ------------------------------------------------------------------ */
/* Flow tests                                                         */
/* ------------------------------------------------------------------ */

static void test_flow_par_login(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_PAR_JSON);
  stub_add(&stub, "POST", "/par", 201, FLOW_PAR_RESPONSE_JSON, 1);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, -1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidAuthorizationRequest req;
  memset(&req, 0, sizeof(req));
  int rc = aid_client_create_authorization_request(c, NULL, &req, &err);
  CHECK(rc == 0, "PAR auth request: %s", err.message);
  if (rc == 0) {
    CHECK(req.authorization_url &&
              strstr(req.authorization_url, "request_uri=") != NULL,
          "PAR url carries request_uri: %s",
          req.authorization_url ? req.authorization_url : "(null)");
    CHECK(req.authorization_url &&
              strstr(req.authorization_url, "code_challenge=") == NULL,
          "PAR url must not carry code_challenge");
    CHECK(req.nonce && strcmp(req.nonce, FLOW_SCRIPTED_NONCE) == 0,
          "scripted nonce mismatch: %s", req.nonce ? req.nonce : "(null)");
    const char *par_body = stub_last_body(&stub, "/par");
    CHECK(par_body && strstr(par_body, "code_challenge=") != NULL,
          "PAR body carries code_challenge");
  }
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  char cb[1024];
  snprintf(cb, sizeof(cb),
           "https://app.example.test/callback?code=auth-code-1&state=%s",
           req.state ? req.state : "");
  rc = aid_client_handle_callback(c, cb, &result, &err);
  CHECK(rc == 0, "handle callback (PAR/id_token): %s", err.message);
  if (rc == 0) {
    CHECK(result.session.user.sub &&
              strcmp(result.session.user.sub, "user-1") == 0,
          "session sub user-1 (got %s)",
          result.session.user.sub ? result.session.user.sub : "(null)");
    CHECK(result.session.tokens.access_token &&
              strcmp(result.session.tokens.access_token, "at-1") == 0,
          "access token at-1");
  }
  AidSession stored;
  memset(&stored, 0, sizeof(stored));
  CHECK(aid_client_get_session(c, &stored) == 1, "session retrievable");
  aid_session_clear(&stored);

  /* Event listener receives immediate delivery + login happened before. */
  aid_callback_result_clear(&result);
  aid_authorization_request_clear(&req);
  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_nopar_es256(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_ES256_JSON, -1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidAuthorizationRequest req;
  memset(&req, 0, sizeof(req));
  int rc = aid_client_create_authorization_request(c, NULL, &req, &err);
  CHECK(rc == 0, "auth request: %s", err.message);
  if (rc == 0) {
    CHECK(req.authorization_url &&
              strstr(req.authorization_url, "code_challenge_method=S256") != NULL,
          "non-PAR url carries S256 challenge: %s",
          req.authorization_url ? req.authorization_url : "(null)");
  }
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  char cb[1024];
  snprintf(cb, sizeof(cb),
           "https://app.example.test/callback?code=auth-code-1&state=%s",
           req.state ? req.state : "");
  rc = aid_client_handle_callback(c, cb, &result, &err);
  CHECK(rc == 0, "ES256 login: %s", err.message);
  if (rc == 0)
    CHECK(result.session.user.sub &&
              strcmp(result.session.user.sub, "user-1") == 0,
          "ES256 session sub");
  aid_callback_result_clear(&result);
  aid_authorization_request_clear(&req);
  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_wrong_nonce_and_token_error(void) {
  /* Wrong nonce */
  {
    Stub stub;
    stub_init(&stub);
    stub_wire(&stub);
    TestEnv tenv;
    tenv_init(&tenv);
    add_common_routes(&stub, FLOW_DISCOVERY_JSON);
    char body[8192];
    snprintf(body, sizeof(body),
             "{\"access_token\":\"at-1\",\"token_type\":\"Bearer\","
             "\"expires_in\":3600,\"refresh_token\":\"rt-1\","
             "\"id_token\":\"%s\"}",
             FLOW_ID_TOKEN_WRONG_NONCE);
    stub_add(&stub, "POST", "/token", 200, body, -1);
    AidClient *c = make_client(&stub, &tenv, false);
    AidError err;
    aid_error_init(&err);
    AidCallbackResult result;
    memset(&result, 0, sizeof(result));
    int rc = do_login(c, &result, &err);
    CHECK(rc != 0, "wrong-nonce id token must be rejected");
    AidSession stored;
    memset(&stored, 0, sizeof(stored));
    CHECK(aid_client_get_session(c, &stored) == 0,
          "no session after wrong-nonce rejection");
    aid_session_clear(&stored);
    aid_callback_result_clear(&result);
    aid_client_free(c);
    stub_free(&stub);
  }
  /* Token endpoint OAuth error */
  {
    Stub stub;
    stub_init(&stub);
    stub_wire(&stub);
    TestEnv tenv;
    tenv_init(&tenv);
    add_common_routes(&stub, FLOW_DISCOVERY_JSON);
    stub_add(&stub, "POST", "/token", 400, FLOW_TOKEN_ERROR_JSON, -1);
    AidClient *c = make_client(&stub, &tenv, false);
    AidError err;
    aid_error_init(&err);
    AidCallbackResult result;
    memset(&result, 0, sizeof(result));
    int rc = do_login(c, &result, &err);
    CHECK(rc != 0, "token error must fail login");
    CHECK(strcmp(err.oauth_error, "invalid_grant") == 0,
          "oauth_error invalid_grant (got %s)", err.oauth_error);
    CHECK(strcmp(aid_error_category(err.code), "token") == 0,
          "error category token");
    aid_callback_result_clear(&result);
    aid_client_free(c);
    stub_free(&stub);
  }
}

static void test_flow_refresh_and_profile(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, 1);
  stub_add(&stub, "POST", "/token", 200, FLOW_REFRESH_RESPONSE_JSON, 1);
  stub_add(&stub, "GET", "userinfo", 200, FLOW_USERINFO_JSON, -1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  int rc = do_login(c, &result, &err);
  CHECK(rc == 0, "login for refresh scenario: %s", err.message);
  aid_callback_result_clear(&result);

  AidSession refreshed;
  memset(&refreshed, 0, sizeof(refreshed));
  rc = aid_client_refresh(c, &refreshed, &err);
  CHECK(rc == 0, "refresh: %s", err.message);
  if (rc == 0) {
    CHECK(refreshed.tokens.access_token &&
              strcmp(refreshed.tokens.access_token, "at-2") == 0,
          "refreshed access token at-2 (got %s)",
          refreshed.tokens.access_token ? refreshed.tokens.access_token : "(null)");
  }
  aid_session_clear(&refreshed);

  AidUser profile;
  memset(&profile, 0, sizeof(profile));
  rc = aid_client_fetch_user_profile(c, false, &profile, &err);
  CHECK(rc == 0, "fetch profile: %s", err.message);
  if (rc == 0) {
    CHECK(profile.name && strcmp(profile.name, "Ada Lovelace") == 0,
          "profile name (got %s)", profile.name ? profile.name : "(null)");
  }
  aid_user_clear(&profile);

  /* Cached profile path needs no HTTP. */
  memset(&profile, 0, sizeof(profile));
  rc = aid_client_fetch_user_profile(c, true, &profile, &err);
  CHECK(rc == 0 && profile.sub && strcmp(profile.sub, "user-1") == 0,
        "cached profile sub");
  aid_user_clear(&profile);

  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_authorized_and_expiry(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, 1);
  stub_add(&stub, "POST", "/token", 200, FLOW_REFRESH_NO_IDTOKEN_JSON, 1);
  stub_add(&stub, "GET", "/api", 401, "{}", 1);
  stub_add(&stub, "GET", "/api", 200, "{\"ok\":true}", -1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  int rc = do_login(c, &result, &err);
  CHECK(rc == 0, "login for authorized scenario: %s", err.message);
  aid_callback_result_clear(&result);

  AidHttpResponse resp;
  memset(&resp, 0, sizeof(resp));
  rc = aid_client_authorized_request(c, "GET", "https://app.example.test/api",
                                     NULL, 0, NULL, 0, NULL, 0, &resp, &err);
  CHECK(rc == 0 && resp.status == 200,
        "authorized request retries after 401 (rc=%d status=%d: %s)", rc,
        resp.status, err.message);
  CHECK(stub_count_url(&stub, "/api") == 2, "api called twice");
  CHECK(stub_last_headers_contain(&stub, "/api", "Bearer at-3"),
        "retry carries refreshed token at-3");
  aid_http_response_clear(&resp);

  /* Expiry-driven get_valid_access_token refreshes. */
  tenv.now_ms = BASE_NOW_MS + 3700LL * 1000;
  stub_add(&stub, "POST", "/token", 200, FLOW_REFRESH_RESPONSE_JSON, 1);
  char *token = NULL;
  rc = aid_client_get_valid_access_token(c, NULL, &token, &err);
  CHECK(rc == 0 && token && strcmp(token, "at-2") == 0,
        "get_valid_access_token refreshes expired token (got %s)",
        token ? token : "(null)");
  free(token);

  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_signout(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, -1);
  stub_add(&stub, "POST", "/revoke", 200, "{}", -1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  int rc = do_login(c, &result, &err);
  CHECK(rc == 0, "login for signout: %s", err.message);
  aid_callback_result_clear(&result);

  AidSignOutOptions opts;
  memset(&opts, 0, sizeof(opts));
  opts.redirect_to = "https://app.example.test/signed-out";
  char *url = NULL;
  rc = aid_client_sign_out(c, &opts, &url, &err);
  CHECK(rc == 0, "sign out: %s", err.message);
  CHECK(aid_client_last_sign_out_revoked(c), "revocation succeeded");
  CHECK(url && strstr(url, "id_token_hint=") != NULL,
        "end-session url has id_token_hint");
  CHECK(url && strstr(url, "post_logout_redirect_uri=") != NULL,
        "end-session url has post_logout_redirect_uri");
  const char *revoke_body = stub_last_body(&stub, "/revoke");
  CHECK(revoke_body && strstr(revoke_body, "token=rt-1") != NULL,
        "revocation body carries refresh token");
  AidSession stored;
  memset(&stored, 0, sizeof(stored));
  CHECK(aid_client_get_session(c, &stored) == 0, "session gone after sign-out");
  aid_session_clear(&stored);
  free(url);

  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_device(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/device_authorization", 200, FLOW_DEVICE_AUTH_JSON,
           1);
  stub_add(&stub, "POST", "/token", 400, FLOW_DEVICE_PENDING_JSON, 1);
  stub_add(&stub, "POST", "/token", 400, FLOW_DEVICE_SLOWDOWN_JSON, 1);
  stub_add(&stub, "POST", "/token", 400, FLOW_DEVICE_PENDING_JSON, 1);
  stub_add(&stub, "POST", "/token", 200, FLOW_DEVICE_TOKEN_JSON, 1);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);
  AidDeviceAuthorization auth;
  memset(&auth, 0, sizeof(auth));
  int rc = aid_client_request_device_authorization(c, &auth, &err);
  CHECK(rc == 0, "request device authorization: %s", err.message);
  if (rc == 0) {
    CHECK(auth.device_code && strcmp(auth.device_code, "dc-1") == 0,
          "device code");
    CHECK(auth.formatted_user_code &&
              strcmp(auth.formatted_user_code, "ABCD-1234") == 0,
          "formatted user code (got %s)",
          auth.formatted_user_code ? auth.formatted_user_code : "(null)");
    CHECK(auth.interval_seconds == 5.0, "device interval 5");
  }

  PollRec rec;
  memset(&rec, 0, sizeof(rec));
  rec.client = c;
  rec.env = &tenv;
  AidDevicePollOptions popts;
  memset(&popts, 0, sizeof(popts));
  popts.on_poll = poll_rec_cb;
  popts.on_poll_ctx = &rec;
  AidSession session;
  memset(&session, 0, sizeof(session));
  rc = aid_client_poll_device_token(c, &auth, &popts, &session, &err);
  CHECK(rc == 0, "device poll approved: %s", err.message);
  if (rc == 0) {
    CHECK(session.user.sub && strcmp(session.user.sub, "user-1") == 0,
          "device session sub");
    CHECK(session.tokens.access_token &&
              strcmp(session.tokens.access_token, "at-dev") == 0,
          "device access token");
  }
  CHECK(poll_saw_status(&rec, AID_DEVICE_POLL_SLOW_DOWN),
        "saw SlowDown state");
  CHECK(poll_saw_status(&rec, AID_DEVICE_POLL_APPROVED_ON_PHONE),
        "saw ApprovedOnPhone state");
  for (int i = 0; i < rec.n; i++) {
    if (strcmp(rec.statuses[i], AID_DEVICE_POLL_SLOW_DOWN) == 0)
      CHECK(rec.intervals[i] == 10.0 && rec.slept_at[i] == 5000,
            "slow_down: interval 10 after 5s slept (got %.0f @ %lld)",
            rec.intervals[i], (long long)rec.slept_at[i]);
    if (strcmp(rec.statuses[i], AID_DEVICE_POLL_APPROVED_ON_PHONE) == 0)
      CHECK(rec.slept_at[i] == 25000,
            "approval after 25s of polling sleeps (got %lld)",
            (long long)rec.slept_at[i]);
  }
  aid_session_clear(&session);
  aid_device_authorization_clear(&auth);
  aid_client_free(c);
  stub_free(&stub);
}

static void test_flow_device_denied_and_cancel(void) {
  /* access_denied */
  {
    Stub stub;
    stub_init(&stub);
    stub_wire(&stub);
    TestEnv tenv;
    tenv_init(&tenv);
    add_common_routes(&stub, FLOW_DISCOVERY_JSON);
    stub_add(&stub, "POST", "/token", 400, FLOW_DEVICE_DENIED_JSON, -1);
    AidClient *c = make_client(&stub, &tenv, false);
    AidError err;
    aid_error_init(&err);
    AidDeviceAuthorization auth;
    memset(&auth, 0, sizeof(auth));
    auth.device_code = aid_strdup("dc-1");
    auth.interval_seconds = 5;
    auth.expires_at = BASE_NOW_MS + 600000;
    AidSession session;
    memset(&session, 0, sizeof(session));
    int rc = aid_client_poll_device_token(c, &auth, NULL, &session, &err);
    CHECK(rc != 0, "denied device poll must fail");
    CHECK(strcmp(err.oauth_error, "access_denied") == 0,
          "denied oauth_error (got %s)", err.oauth_error);
    aid_session_clear(&session);
    aid_device_authorization_clear(&auth);
    aid_client_free(c);
    stub_free(&stub);
  }
  /* cancellation from on_poll */
  {
    Stub stub;
    stub_init(&stub);
    stub_wire(&stub);
    TestEnv tenv;
    tenv_init(&tenv);
    add_common_routes(&stub, FLOW_DISCOVERY_JSON);
    stub_add(&stub, "POST", "/token", 400, FLOW_DEVICE_PENDING_JSON, -1);
    AidClient *c = make_client(&stub, &tenv, false);
    AidError err;
    aid_error_init(&err);
    AidDeviceAuthorization auth;
    memset(&auth, 0, sizeof(auth));
    auth.device_code = aid_strdup("dc-1");
    auth.interval_seconds = 5;
    auth.expires_at = BASE_NOW_MS + 600000;
    PollRec rec;
    memset(&rec, 0, sizeof(rec));
    rec.client = c;
    rec.env = &tenv;
    rec.cancel_after = 2;
    AidDevicePollOptions popts;
    memset(&popts, 0, sizeof(popts));
    popts.on_poll = poll_rec_cb;
    popts.on_poll_ctx = &rec;
    AidSession session;
    memset(&session, 0, sizeof(session));
    int rc = aid_client_poll_device_token(c, &auth, &popts, &session, &err);
    CHECK(rc != 0, "cancelled device poll must fail");
    CHECK(strstr(err.message, "cancel") != NULL,
          "cancel error message (got %s)", err.message);
    aid_session_clear(&session);
    aid_device_authorization_clear(&auth);
    aid_client_free(c);
    stub_free(&stub);
  }
}

static void test_flow_import(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);

  AidClient *c = make_client(&stub, &tenv, false);
  AidError err;
  aid_error_init(&err);

  AidTokens tokens;
  memset(&tokens, 0, sizeof(tokens));
  tokens.access_token = aid_strdup("at-import");
  tokens.token_type = aid_strdup("Bearer");
  tokens.id_token = aid_strdup(FLOW_ID_TOKEN);
  tokens.refresh_token = aid_strdup("rt-import");
  tokens.has_expires_in = true;
  tokens.expires_in = 3600;

  AidUser expected;
  memset(&expected, 0, sizeof(expected));
  expected.sub = aid_strdup("someone-else");
  AidSession session;
  memset(&session, 0, sizeof(session));
  int rc = aid_client_import_session(c, &tokens, &expected, &session, &err);
  CHECK(rc != 0, "import with mismatched subject rejected");
  aid_session_clear(&session);

  memset(&session, 0, sizeof(session));
  rc = aid_client_import_session(c, &tokens, NULL, &session, &err);
  CHECK(rc == 0, "import session: %s", err.message);
  if (rc == 0)
    CHECK(session.user.sub && strcmp(session.user.sub, "user-1") == 0,
          "imported session sub");
  char *claims = NULL;
  int found = aid_client_get_id_token_claims(c, &claims);
  CHECK(found == 1 && claims && strstr(claims, "\"sub\":\"user-1\"") != NULL,
        "cached verified claims available");
  free(claims);
  aid_session_clear(&session);
  aid_user_clear(&expected);
  aid_tokens_clear(&tokens);
  aid_client_free(c);
  stub_free(&stub);
}

static void test_server_client(void) {
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv;
  tenv_init(&tenv);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, 1);
  stub_add(&stub, "POST", "/token", 200, FLOW_REFRESH_RESPONSE_JSON, 1);
  stub_add(&stub, "GET", "userinfo", 200, FLOW_USERINFO_JSON, -1);

  AidServerConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.issuer = "https://id.example.test";
  cfg.client_id = "client-123";
  cfg.client_secret = "test-secret";
  cfg.transport = &stub.transport;
  cfg.env = &tenv.env;
  AidError err;
  aid_error_init(&err);
  AidServerClient *s = aid_server_client_new(&cfg, &err);
  CHECK(s != NULL, "server client new: %s", err.message);
  if (!s) {
    stub_free(&stub);
    return;
  }

  char *url = NULL;
  int rc = aid_server_authorization_url(
      s, "https://app.example.test/callback", "st-1", FLOW_SCRIPTED_NONCE,
      "ch-1", NULL, 0, &url, &err);
  CHECK(rc == 0 && url && strstr(url, "state=st-1") != NULL &&
            strstr(url, "code_challenge_method=S256") != NULL,
        "server authorization url (rc=%d %s)", rc, err.message);
  free(url);

  AidKv reserved[] = {{"state", "evil"}};
  url = NULL;
  rc = aid_server_authorization_url(
      s, "https://app.example.test/callback", "st-1", NULL, NULL, reserved, 1,
      &url, &err);
  CHECK(rc != 0, "reserved authorization parameter rejected");
  free(url);

  AidTokens tokens;
  memset(&tokens, 0, sizeof(tokens));
  rc = aid_server_exchange_code(s, "code-1", "https://app.example.test/callback",
                                NULL, &tokens, &err);
  CHECK(rc == 0, "server exchange code: %s", err.message);
  if (rc == 0)
    CHECK(tokens.access_token && strcmp(tokens.access_token, "at-1") == 0,
          "server access token at-1");
  CHECK(stub_last_headers_contain(&stub, "/token",
                                  "Authorization: Basic Y2xpZW50LTEyMzp0ZXN0LXNlY3JldA=="),
        "server exchange uses Basic auth");
  const char *body = stub_last_body(&stub, "/token");
  CHECK(body && strstr(body, "client_id=") == NULL,
        "server exchange omits client_id from form body");
  aid_tokens_clear(&tokens);

  AidUser user;
  memset(&user, 0, sizeof(user));
  rc = aid_server_verify_id_token(s, FLOW_ID_TOKEN, FLOW_SCRIPTED_NONCE, true,
                                  60, NULL, &user, &err);
  CHECK(rc == 0, "server verify id token: %s", err.message);
  if (rc == 0)
    CHECK(user.sub && strcmp(user.sub, "user-1") == 0, "server user sub");
  aid_user_clear(&user);

  memset(&user, 0, sizeof(user));
  rc = aid_server_verify_id_token(s, FLOW_ID_TOKEN_WRONG_NONCE,
                                  FLOW_SCRIPTED_NONCE, true, 60, NULL, &user,
                                  &err);
  CHECK(rc != 0, "server rejects wrong nonce");
  aid_user_clear(&user);

  memset(&tokens, 0, sizeof(tokens));
  rc = aid_server_refresh(s, "rt-1", NULL, &tokens, &err);
  CHECK(rc == 0 && tokens.access_token &&
            strcmp(tokens.access_token, "at-2") == 0,
        "server refresh at-2 (rc=%d %s)", rc, err.message);
  aid_tokens_clear(&tokens);

  memset(&user, 0, sizeof(user));
  rc = aid_server_userinfo(s, "at-2", "Bearer", &user, &err);
  CHECK(rc == 0 && user.name && strcmp(user.name, "Ada Lovelace") == 0,
        "server userinfo (rc=%d %s)", rc, err.message);
  aid_user_clear(&user);

  aid_server_client_free(s);
  stub_free(&stub);
}

/* ------------------------------------------------------------------ */
/* DPoP proof shape                                                   */
/* ------------------------------------------------------------------ */

static bool json_keys_equal(const AjValue *obj, const char *const *expected,
                            size_t n) {
  if (!obj || obj->type != AJ_OBJ || obj->kcount != n) return false;
  for (size_t i = 0; i < n; i++)
    if (strcmp(obj->keys[i], expected[i]) != 0) return false;
  return true;
}

static void check_dpop_shape(const char *proof, const char *expected_htu) {
  CHECK(proof != NULL, "dpop proof produced");
  if (!proof) return;
  char *copy = aid_strdup(proof);
  char *seg0 = copy;
  char *dot0 = seg0 ? strchr(seg0, '.') : NULL;
  if (dot0) *dot0 = '\0';
  char *seg1 = dot0 ? dot0 + 1 : NULL;
  char *dot1 = seg1 ? strchr(seg1, '.') : NULL;
  if (dot1) *dot1 = '\0';
  CHECK(seg0 && seg1, "dpop proof has 3 segments");
  if (!seg0 || !seg1) {
    free(copy);
    return;
  }
  uint8_t *raw0 = NULL, *raw1 = NULL;
  size_t len0 = 0, len1 = 0;
  CHECK(aid_b64url_decode(seg0, &raw0, &len0) && raw0, "dpop header b64");
  CHECK(aid_b64url_decode(seg1, &raw1, &len1) && raw1, "dpop payload b64");
  if (raw0) {
    char *hdr_json = aid_strndup((const char *)raw0, len0);
    AjValue *hdr = aj_parse(hdr_json);
    free(hdr_json);
    const char *const want_hdr[] = {"typ", "alg", "jwk"};
    CHECK(json_keys_equal(hdr, want_hdr, 3), "dpop header field order");
    const char *v = NULL;
    CHECK(hdr && aj_get_str(hdr, "typ", &v) && strcmp(v, "dpop+jwt") == 0,
          "dpop typ");
    CHECK(hdr && aj_get_str(hdr, "alg", &v) && strcmp(v, "ES256") == 0,
          "dpop alg ES256");
    CHECK(hdr && aj_get(hdr, "kid") == NULL, "dpop header has no kid");
    if (hdr) {
      const AjValue *jwk = aj_get(hdr, "jwk");
      const char *const want_jwk[] = {"kty", "crv", "x", "y"};
      CHECK(json_keys_equal(jwk, want_jwk, 4), "dpop jwk field order");
      CHECK(jwk && aj_get_str(jwk, "crv", &v) && strcmp(v, "P-256") == 0,
            "dpop jwk crv P-256");
    }
    aj_free(hdr);
    free(raw0);
  }
  if (raw1) {
    char *pay_json = aid_strndup((const char *)raw1, len1);
    AjValue *pay = aj_parse(pay_json);
    free(pay_json);
    const char *const want_pay[] = {"jti", "htm", "htu", "iat"};
    CHECK(json_keys_equal(pay, want_pay, 4), "dpop payload field order");
    const char *v = NULL;
    CHECK(pay && aj_get_str(pay, "htm", &v) && strcmp(v, "POST") == 0,
          "dpop htm POST");
    if (expected_htu)
      CHECK(pay && aj_get_str(pay, "htu", &v) && strcmp(v, expected_htu) == 0,
            "dpop htu %s", expected_htu);
    aj_free(pay);
    free(raw1);
  }
  free(copy);
}

static void test_dpop(void) {
  TestEnv tenv;
  tenv_init(&tenv);
  AidError err;
  aid_error_init(&err);
  AidDpopKeyPair *kp = NULL;
  int rc = aid_create_dpop_key_pair(&tenv.env, &kp, &err);
  CHECK(rc == 0 && kp != NULL, "dpop key pair: %s", err.message);
  char *proof = NULL;
  rc = aid_create_dpop_proof(kp, "POST", "https://identity.example.test/token",
                             "", BASE_NOW_SEC, &proof, &err);
  CHECK(rc == 0, "dpop proof: %s", err.message);
  check_dpop_shape(proof, "https://identity.example.test/token");
  free(proof);
  aid_dpop_key_pair_free(kp);

  /* Flow: enabled client attaches DPoP to the token request. */
  Stub stub;
  stub_init(&stub);
  stub_wire(&stub);
  TestEnv tenv2;
  tenv_init(&tenv2);
  add_common_routes(&stub, FLOW_DISCOVERY_JSON);
  stub_add(&stub, "POST", "/token", 200, FLOW_TOKEN_RESPONSE_JSON, -1);
  AidClient *c = make_client(&stub, &tenv2, true);
  AidCallbackResult result;
  memset(&result, 0, sizeof(result));
  rc = do_login(c, &result, &err);
  CHECK(rc == 0, "dpop login: %s", err.message);
  CHECK(stub_any_headers_contain(&stub, "/token", "DPoP: "),
        "token request carries DPoP header");
  aid_callback_result_clear(&result);
  aid_client_free(c);
  stub_free(&stub);
}

/* ------------------------------------------------------------------ */
/* Conformance vectors                                                */
/* ------------------------------------------------------------------ */

static const char *aj_str_or_null(const AjValue *obj, const char *key) {
  const char *v = NULL;
  return aj_get_str(obj, key, &v) ? v : NULL;
}

static bool aj_bool_or(const AjValue *obj, const char *key, bool dflt) {
  bool b;
  return aj_get_bool(obj, key, &b) ? b : dflt;
}

/* Pointers into the parsed document's strings; keep *root alive. */
static const char **aj_str_array_ptrs(const AjValue *arr, size_t *out_n) {
  *out_n = 0;
  if (!arr || arr->type != AJ_ARR) return NULL;
  const char **ptrs = (const char **)malloc(arr->count * sizeof(char *));
  if (!ptrs) return NULL;
  for (size_t i = 0; i < arr->count; i++)
    ptrs[i] = arr->items[i] && arr->items[i]->type == AJ_STR
                  ? arr->items[i]->string
                  : "";
  *out_n = arr->count;
  return ptrs;
}

static bool aj_str_arrays_equal(const AjValue *arr, char **actual,
                                size_t n_actual) {
  if (!arr || arr->type != AJ_ARR || arr->count != n_actual) return false;
  for (size_t i = 0; i < arr->count; i++) {
    const char *v = arr->items[i] && arr->items[i]->type == AJ_STR
                        ? arr->items[i]->string
                        : NULL;
    if (!v || strcmp(v, actual[i]) != 0) return false;
  }
  return true;
}

static void conf_pkce(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    const char *verifier = aj_str_or_null(c, "verifier");
    const char *expected = aj_str_or_null(c, "expectedChallenge");
    AidError err;
    aid_error_init(&err);
    char *out = NULL;
    int rc = aid_create_code_challenge(verifier, &out, &err);
    CHECK(rc == 0 && out && expected && strcmp(out, expected) == 0,
          "pkce %s", aj_str_or_null(c, "id"));
    free(out);
  }
}

static void conf_issuer(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    const char *input = aj_str_or_null(c, "input");
    if (!input) input = aj_str_or_null(c, "issuer");
    if (!input) input = aj_str_or_null(c, "raw");
    const char *expected = aj_str_or_null(c, "expected");
    bool valid = aj_bool_or(c, "valid", expected != NULL);
    AidError err;
    aid_error_init(&err);
    char *out = NULL;
    int rc = aid_normalize_issuer(input, &out, &err);
    if (valid && expected) {
      CHECK(rc == 0 && out && strcmp(out, expected) == 0,
            "issuer %s: in=%s want=%s got=%s", aj_str_or_null(c, "id"),
            input, expected, out ? out : "(err)");
    } else if (!valid) {
      CHECK(rc != 0, "issuer %s must be rejected (in=%s)", aj_str_or_null(c, "id"),
            input);
    }
    free(out);
  }
}

static void conf_signing(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    size_t n_adv = 0, n_allow = 0;
    const char **adv = aj_str_array_ptrs(aj_get(c, "advertised"), &n_adv);
    const AjValue *allow_v = aj_get(c, "allowed");
    const char **allow = NULL;
    if (allow_v && allow_v->type == AJ_ARR)
      allow = aj_str_array_ptrs(allow_v, &n_allow);
    bool valid = aj_bool_or(c, "valid", true);
    char **out = NULL;
    size_t n_out = 0;
    AidError err;
    aid_error_init(&err);
    int rc = aid_resolve_signing_algorithms(adv, n_adv, allow, n_allow, &out,
                                            &n_out, &err);
    if (valid) {
      CHECK(rc == 0 && aj_str_arrays_equal(aj_get(c, "expected"), out, n_out),
            "signing_algorithms %s", aj_str_or_null(c, "id"));
    } else {
      CHECK(rc != 0, "signing_algorithms %s must fail", aj_str_or_null(c, "id"));
    }
    aid_free_string_array(out, n_out);
    free((void *)adv);
    free((void *)allow);
  }
}

static void conf_retryable(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    double status = 0;
    (void)aj_get_num(c, "status", &status);
    bool expected = aj_bool_or(c, "retryable", false);
    CHECK(aid_is_retryable_status((int)status) == expected,
          "retryable status %d", (int)status);
  }
}

static void conf_error_categories(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    const char *code = aj_str_or_null(c, "code");
    const char *category = aj_str_or_null(c, "category");
    bool found = false;
    for (int code_int = 0; code_int < 64 && !found; code_int++) {
      const char *s = aid_error_code_string((AidErrorCode)code_int);
      if (s && code && strcmp(s, code) == 0) {
        CHECK(strcmp(aid_error_category((AidErrorCode)code_int), category) == 0,
              "error category %s", code);
        found = true;
      }
    }
    CHECK(found, "error code %s exists", code ? code : "(null)");
  }
}

static void conf_retry_after(const AjValue *suite) {
  double ref = 0;
  (void)aj_get_num(suite, "referenceNowMs", &ref);
  const AjValue *cases = aj_get(suite, "cases");
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    const char *header = aj_str_or_null(c, "header");
    const AjValue *exp_v = aj_get(c, "expectedMs");
    int64_t out = -1;
    bool ok = aid_parse_retry_after_ms(header, (int64_t)ref, &out);
    if (!exp_v || exp_v->type == AJ_NULL) {
      CHECK(!ok, "retry-after %s must be rejected (got %lld)",
            aj_str_or_null(c, "id"), (long long)out);
    } else {
      CHECK(ok && out == (int64_t)exp_v->number,
            "retry-after %s: want %lld got %lld", aj_str_or_null(c, "id"),
            (long long)exp_v->number, (long long)out);
    }
  }
}

static void conf_dns(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    size_t n = 0;
    const char **addrs = aj_str_array_ptrs(aj_get(c, "addresses"), &n);
    bool valid = aj_bool_or(c, "valid", false);
    bool got = aid_validate_resolved_ips(aj_str_or_null(c, "hostname"), addrs,
                                         n);
    CHECK(got == valid, "dns %s", aj_str_or_null(c, "id"));
    free((void *)addrs);
  }
}

static void conf_return_to(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    size_t n = 0;
    const char **origins = aj_str_array_ptrs(aj_get(c, "additionalOrigins"), &n);
    bool valid = aj_bool_or(c, "valid", false);
    AidError err;
    aid_error_init(&err);
    char *out = NULL;
    int rc = aid_normalize_return_to(aj_str_or_null(c, "returnTo"),
                                     aj_str_or_null(c, "redirectUri"), origins,
                                     n, &out, &err);
    if (valid) {
      const char *expected = aj_str_or_null(c, "expected");
      CHECK(rc == 0 && out && expected && strcmp(out, expected) == 0,
            "return_to %s (got %s)", aj_str_or_null(c, "id"),
            out ? out : "(err)");
    } else {
      CHECK(rc != 0, "return_to %s must be rejected", aj_str_or_null(c, "id"));
    }
    free(out);
    free((void *)origins);
  }
}

static void conf_callback(const AjValue *cases) {
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    size_t n = 0;
    const char **origins = aj_str_array_ptrs(aj_get(c, "additionalOrigins"), &n);
    bool valid = aj_bool_or(c, "valid", false);
    AidError err;
    aid_error_init(&err);
    int rc = aid_assert_callback_url(aj_str_or_null(c, "callbackUrl"),
                                     aj_str_or_null(c, "redirectUri"), origins,
                                     n, &err);
    CHECK((rc == 0) == valid, "callback %s", aj_str_or_null(c, "id"));
    free((void *)origins);
  }
}

static const char *offset_claim_name(const char *key) {
  if (strcmp(key, "expOffset") == 0) return "exp";
  if (strcmp(key, "iatOffset") == 0) return "iat";
  if (strcmp(key, "nbfOffset") == 0) return "nbf";
  if (strcmp(key, "authTimeOffset") == 0) return "auth_time";
  return NULL;
}

static void conf_id_token_claims(const AjValue *suite) {
  const char *issuer = aj_str_or_null(suite, "issuer");
  const char *audience = aj_str_or_null(suite, "audience");
  double tolerance = 0, ref_offset = 0;
  (void)aj_get_num(suite, "clockToleranceSeconds", &tolerance);
  (void)aj_get_num(suite, "referenceNowOffsetSeconds", &ref_offset);
  int64_t now_sec = BASE_NOW_SEC + (int64_t)ref_offset;
  const AjValue *cases = aj_get(suite, "cases");
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    const AjValue *claims = aj_get(c, "claims");
    AjValue *built = aj_new_obj();
    if (claims && claims->type == AJ_OBJ) {
      for (size_t k = 0; k < claims->kcount; k++) {
        const char *mapped = offset_claim_name(claims->keys[k]);
        if (mapped) {
          double off = claims->vals[k]->number;
          aj_obj_set(built, mapped,
                     aj_new_num((double)(BASE_NOW_SEC + (int64_t)off)));
        } else {
          aj_obj_set(built, claims->keys[k], aj_clone(claims->vals[k]));
        }
      }
    }
    char *claims_json = aj_serialize(built);
    aj_free(built);
    const char *nonce = aj_str_or_null(c, "nonce");
    bool nonce_required = aj_bool_or(c, "nonceRequired", false);
    double max_age_d = 0;
    int64_t max_age = 0;
    const int64_t *max_age_ptr = NULL;
    if (aj_get_num(c, "maxAgeSeconds", &max_age_d)) {
      max_age = (int64_t)max_age_d;
      max_age_ptr = &max_age;
    }
    bool valid = aj_bool_or(c, "valid", false);
    AidError err;
    aid_error_init(&err);
    int rc = aid_validate_id_token_claims(
        claims_json, issuer, audience, nonce, nonce_required,
        (int64_t)tolerance, max_age_ptr, now_sec, &err);
    CHECK((rc == 0) == valid, "id_token_claims %s (rc=%d err=%s)",
          aj_str_or_null(c, "id"), rc, err.message);
    free(claims_json);
  }
}

static void conf_session_refresh(const AjValue *cases) {
  const int64_t now_ms = BASE_NOW_MS;
  for (size_t i = 0; i < cases->count; i++) {
    const AjValue *c = cases->items[i];
    AidTokens tokens;
    memset(&tokens, 0, sizeof(tokens));
    double d;
    if (aj_get_num(c, "expiresInMsFromNow", &d)) {
      tokens.has_expires_at = true;
      tokens.expires_at = now_ms + (int64_t)d;
    }
    double obtained_ago = 0;
    if (aj_get_num(c, "obtainedMsAgo", &obtained_ago))
      tokens.obtained_at = now_ms - (int64_t)obtained_ago;
    double leeway = 0, unknown = 0;
    (void)aj_get_num(c, "leewaySeconds", &leeway);
    (void)aj_get_num(c, "unknownIntervalMs", &unknown);
    bool expected = aj_bool_or(c, "expectedShouldRefresh", false);
    bool got = aid_should_refresh_token(&tokens, (int64_t)leeway,
                                        (int64_t)unknown, now_ms);
    CHECK(got == expected, "session_refresh %s", aj_str_or_null(c, "id"));
  }
}

static void conf_device(const AjValue *suite) {
  /* request_parse */
  const AjValue *rp = aj_get(suite, "request_parse");
  for (size_t i = 0; rp && i < rp->count; i++) {
    const AjValue *c = rp->items[i];
    char *payload = aj_serialize(aj_get(c, "payload"));
    AidDeviceAuthorization auth;
    memset(&auth, 0, sizeof(auth));
    AidError err;
    aid_error_init(&err);
    int rc = aid_parse_device_authorization_json(payload, BASE_NOW_MS, &auth,
                                                 &err);
    const AjValue *expected = aj_get(c, "expected");
    if (expected && expected->type == AJ_OBJ &&
        aj_get(expected, "userCode")) {
      CHECK(rc == 0, "device request_parse %s: %s", aj_str_or_null(c, "id"),
            err.message);
      if (rc == 0) {
        const char *v = aj_str_or_null(expected, "userCode");
        CHECK(auth.user_code && v && strcmp(auth.user_code, v) == 0,
              "device user_code %s", aj_str_or_null(c, "id"));
        v = aj_str_or_null(expected, "formattedUserCode");
        CHECK(auth.formatted_user_code && v &&
                  strcmp(auth.formatted_user_code, v) == 0,
              "device formatted user code %s", aj_str_or_null(c, "id"));
        v = aj_str_or_null(expected, "verificationUri");
        if (v)
          CHECK(auth.verification_uri &&
                    strcmp(auth.verification_uri, v) == 0,
                "device verification_uri %s", aj_str_or_null(c, "id"));
        v = aj_str_or_null(expected, "verificationUriComplete");
        if (v)
          CHECK(auth.verification_uri_complete &&
                    strcmp(auth.verification_uri_complete, v) == 0,
                "device verification_uri_complete %s",
                aj_str_or_null(c, "id"));
        double d;
        if (aj_get_num(expected, "expiresIn", &d))
          CHECK(auth.expires_in_seconds == d, "device expires_in %s",
                aj_str_or_null(c, "id"));
        if (aj_get_num(expected, "intervalSeconds", &d))
          CHECK(auth.interval_seconds == d, "device interval %s",
                aj_str_or_null(c, "id"));
      }
    } else {
      CHECK(rc != 0, "device request_parse %s must fail",
            aj_str_or_null(c, "id"));
    }
    aid_device_authorization_clear(&auth);
    free(payload);
  }

  /* user_code_formatting */
  const AjValue *ucf = aj_get(suite, "user_code_formatting");
  for (size_t i = 0; ucf && i < ucf->count; i++) {
    const AjValue *c = ucf->items[i];
    char *got = aid_format_user_code(aj_str_or_null(c, "input"));
    const char *expected = aj_str_or_null(c, "expected");
    CHECK(got && expected && strcmp(got, expected) == 0,
          "user_code_formatting %s", aj_str_or_null(c, "id"));
    free(got);
  }

  /* terminal_errors */
  const AjValue *te = aj_get(suite, "terminal_errors");
  for (size_t i = 0; te && i < te->count; i++) {
    const AjValue *c = te->items[i];
    AjValue *body = aj_new_obj();
    aj_obj_set(body, "error", aj_new_str(aj_str_or_null(c, "error")));
    char *json = aj_serialize(body);
    aj_free(body);
    char code[64];
    bool known =
        aid_device_error_from_payload_json(json, code, sizeof(code));
    CHECK(known && strcmp(code, aj_str_or_null(c, "error")) == 0,
          "device terminal error %s", aj_str_or_null(c, "id"));
    free(json);
  }

  /* poll_sequence: run the real poll loop against scripted steps. The
   * final 200 step body is replaced by the signed fixture token response
   * (the vector body carries no id_token to verify). */
  const AjValue *ps = aj_get(suite, "poll_sequence");
  for (size_t s_idx = 0; ps && s_idx < ps->count; s_idx++) {
    const AjValue *seq = ps->items[s_idx];
    const AjValue *steps = aj_get(seq, "steps");
    if (!steps || steps->count == 0) continue;
    Stub stub;
    stub_init(&stub);
    stub_wire(&stub);
    TestEnv tenv;
    tenv_init(&tenv);
    add_common_routes(&stub, FLOW_DISCOVERY_JSON);
    for (size_t i = 0; i < steps->count; i++) {
      const AjValue *step = steps->items[i];
      double status = 400;
      (void)aj_get_num(step, "httpStatus", &status);
      char *body;
      if (status >= 200 && status < 300) {
        body = aid_strdup(FLOW_DEVICE_TOKEN_JSON);
      } else {
        body = aj_serialize(aj_get(step, "body"));
      }
      stub_add(&stub, "POST", "/token", (int)status, body, 1);
      free(body);
    }
    AidClient *c = make_client(&stub, &tenv, false);
    AidError err;
    aid_error_init(&err);
    AidDeviceAuthorization auth;
    memset(&auth, 0, sizeof(auth));
    auth.device_code = aid_strdup("dc-1");
    auth.interval_seconds = 5;
    auth.expires_at = BASE_NOW_MS + 600000;
    PollRec rec;
    memset(&rec, 0, sizeof(rec));
    rec.client = c;
    rec.env = &tenv;
    AidDevicePollOptions popts;
    memset(&popts, 0, sizeof(popts));
    popts.on_poll = poll_rec_cb;
    popts.on_poll_ctx = &rec;
    AidSession session;
    memset(&session, 0, sizeof(session));
    int rc = aid_client_poll_device_token(c, &auth, &popts, &session, &err);
    const char *seq_id = aj_str_or_null(seq, "id");
    CHECK(rc == 0, "device poll_sequence %s: %s", seq_id, err.message);
    /* Verify per-step delays: cumulative slept time at SlowDown is the
     * first step's delay; at approval it is the sum of all delays. */
    int64_t total_delay = 0;
    for (size_t i = 0; i + 1 < steps->count; i++) {
      double d = 0;
      (void)aj_get_num(steps->items[i], "delaySeconds", &d);
      total_delay += (int64_t)(d * 1000);
    }
    bool saw_slow = false;
    for (int i = 0; i < rec.n; i++) {
      if (strcmp(rec.statuses[i], AID_DEVICE_POLL_SLOW_DOWN) == 0) {
        saw_slow = true;
        double first_delay = 0;
        if (steps->count > 0)
          (void)aj_get_num(steps->items[0], "delaySeconds", &first_delay);
        CHECK(rec.slept_at[i] == (int64_t)(first_delay * 1000),
              "poll_sequence %s slow_down timing", seq_id);
        CHECK(rec.intervals[i] == 10.0,
              "poll_sequence %s slow_down interval", seq_id);
      }
      if (strcmp(rec.statuses[i], AID_DEVICE_POLL_APPROVED_ON_PHONE) == 0)
        CHECK(rec.slept_at[i] == total_delay,
              "poll_sequence %s total delay (got %lld want %lld)", seq_id,
              (long long)rec.slept_at[i], (long long)total_delay);
    }
    (void)saw_slow;
    aid_session_clear(&session);
    aid_device_authorization_clear(&auth);
    aid_client_free(c);
    stub_free(&stub);
  }

  /* id_token_audience: claims-level audience check. */
  const AjValue *ita = aj_get(suite, "id_token_audience");
  for (size_t i = 0; ita && i < ita->count; i++) {
    const AjValue *c = ita->items[i];
    AjValue *claims = aj_new_obj();
    aj_obj_set(claims, "iss", aj_new_str("https://id.example.com"));
    aj_obj_set(claims, "sub", aj_new_str("user-1"));
    aj_obj_set(claims, "aud", aj_new_str(aj_str_or_null(c, "aud")));
    aj_obj_set(claims, "exp", aj_new_num((double)(BASE_NOW_SEC + 600)));
    aj_obj_set(claims, "iat", aj_new_num((double)(BASE_NOW_SEC - 10)));
    char *json = aj_serialize(claims);
    aj_free(claims);
    AidError err;
    aid_error_init(&err);
    int rc = aid_validate_id_token_claims(
        json, "https://id.example.com", aj_str_or_null(c, "clientId"), NULL,
        false, 60, NULL, BASE_NOW_SEC, &err);
    bool expected = aj_bool_or(c, "expectedValid", false);
    CHECK((rc == 0) == expected, "id_token_audience %s",
          aj_str_or_null(c, "id"));
    free(json);
  }

  /* dpop_proof_shape */
  const AjValue *shape = aj_get(suite, "dpop_proof_shape");
  if (shape) {
    TestEnv tenv;
    tenv_init(&tenv);
    AidError err;
    aid_error_init(&err);
    AidDpopKeyPair *kp = NULL;
    int rc = aid_create_dpop_key_pair(&tenv.env, &kp, &err);
    CHECK(rc == 0 && kp != NULL, "dpop shape key: %s", err.message);
    char *proof = NULL;
    rc = aid_create_dpop_proof(kp, aj_str_or_null(shape, "htm"),
                               aj_str_or_null(shape, "htu"), "", BASE_NOW_SEC,
                               &proof, &err);
    CHECK(rc == 0 && proof != NULL, "dpop shape proof: %s", err.message);
    check_dpop_shape(proof, aj_str_or_null(shape, "htu"));
    free(proof);
    aid_dpop_key_pair_free(kp);
  }
}

static void conf_redaction(const AjValue *suite) {
  const char *jwt = aj_str_or_null(suite, "sampleJwt");
  if (jwt) {
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "failed with ");
    aid_sb_puts(&sb, jwt);
    aid_sb_puts(&sb, " in the message");
    char *msg = aid_sb_finish(&sb);
    char *clean = aid_sanitize_message(msg);
    CHECK(clean && strstr(clean, jwt) == NULL,
          "sanitize removes embedded JWT");
    free(msg);
    free(clean);
  }
  const char *url = aj_str_or_null(suite, "sensitiveUrl");
  const AjValue *forbidden = aj_get(suite, "forbiddenSubstrings");
  if (url && forbidden) {
    char *clean = aid_redact_url(url);
    for (size_t i = 0; i < forbidden->count; i++) {
      const char *bad = forbidden->items[i]->string;
      CHECK(clean && strstr(clean, bad) == NULL,
            "redact_url removes \"%s\"", bad);
    }
    free(clean);
  }
  /* Sensitive JSON keys. */
  const AjValue *keys = aj_get(suite, "sensitiveKeys");
  if (keys) {
    AjValue *doc = aj_new_obj();
    for (size_t i = 0; i < keys->count; i++) {
      char val[128];
      snprintf(val, sizeof(val), "REDACTME-%s-value", keys->items[i]->string);
      aj_obj_set(doc, keys->items[i]->string, aj_new_str(val));
    }
    char *json = aj_serialize(doc);
    aj_free(doc);
    char *clean = aid_redact_json(json);
    for (size_t i = 0; i < keys->count; i++) {
      char val[128];
      snprintf(val, sizeof(val), "REDACTME-%s-value", keys->items[i]->string);
      CHECK(clean && strstr(clean, val) == NULL,
            "redact_json removes %s", keys->items[i]->string);
    }
    free(json);
    free(clean);
  }
}

static void test_conformance(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    printf("FAIL cannot open conformance file %s\n", path);
    g_checks++;
    g_failures++;
    return;
  }
  AidSb sb;
  aid_sb_init(&sb);
  char buf[8192];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0) aid_sb_putn(&sb, buf, n);
  fclose(f);
  char *text = aid_sb_finish(&sb);
  AjValue *root = aj_parse(text);
  CHECK(root && root->type == AJ_OBJ, "conformance file parses");
  if (!root || root->type != AJ_OBJ) {
    free(text);
    return;
  }
  const AjValue *v;
  if ((v = aj_get(root, "pkce_s256")) && v->type == AJ_ARR) conf_pkce(v);
  if ((v = aj_get(root, "issuer_normalization")) && v->type == AJ_ARR)
    conf_issuer(v);
  if ((v = aj_get(root, "signing_algorithms")) && v->type == AJ_ARR)
    conf_signing(v);
  if ((v = aj_get(root, "retryable_http_status")) && v->type == AJ_ARR)
    conf_retryable(v);
  if ((v = aj_get(root, "error_categories")) && v->type == AJ_ARR)
    conf_error_categories(v);
  if ((v = aj_get(root, "retry_after_parsing")) && v->type == AJ_OBJ)
    conf_retry_after(v);
  if ((v = aj_get(root, "dns_rebinding_validation")) && v->type == AJ_ARR)
    conf_dns(v);
  if ((v = aj_get(root, "return_to_validation")) && v->type == AJ_ARR)
    conf_return_to(v);
  if ((v = aj_get(root, "callback_url_validation")) && v->type == AJ_ARR)
    conf_callback(v);
  if ((v = aj_get(root, "id_token_claims")) && v->type == AJ_OBJ)
    conf_id_token_claims(v);
  if ((v = aj_get(root, "session_refresh_policy")) && v->type == AJ_ARR)
    conf_session_refresh(v);
  if ((v = aj_get(root, "device_flow")) && v->type == AJ_OBJ) conf_device(v);
  if ((v = aj_get(root, "redaction")) && v->type == AJ_OBJ) conf_redaction(v);
  aj_free(root);
  free(text);
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv) {
  test_pure();
  test_flow_par_login();
  test_flow_nopar_es256();
  test_flow_wrong_nonce_and_token_error();
  test_flow_refresh_and_profile();
  test_flow_authorized_and_expiry();
  test_flow_signout();
  test_flow_device();
  test_flow_device_denied_and_cancel();
  test_flow_import();
  test_server_client();
  test_dpop();
  if (argc > 1) test_conformance(argv[1]);
  printf("%d checks, %d failures\n", g_checks, g_failures);
  return g_failures == 0 ? 0 : 1;
}
