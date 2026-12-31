/* Public (browser-style) and confidential (server) Ace ID clients.
 * Mirrors the Go SDK's client.go / device_client.go semantics. */
#include "internal.h"

#include <pthread.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ */
/* Small dynamic helpers                                              */
/* ------------------------------------------------------------------ */

typedef struct {
  char **names;
  char **values;
  size_t count;
  size_t cap;
} FormBuilder;

static bool form_add(FormBuilder *fb, const char *name, const char *value) {
  if (fb->count == fb->cap) {
    size_t nc = fb->cap ? fb->cap * 2 : 8;
    char **nn = (char **)realloc(fb->names, nc * sizeof(char *));
    char **nv = (char **)realloc(fb->values, nc * sizeof(char *));
    if (!nn || !nv) return false;
    fb->names = nn;
    fb->values = nv;
    fb->cap = nc;
  }
  fb->names[fb->count] = aid_strdup(name ? name : "");
  fb->values[fb->count] = aid_strdup(value ? value : "");
  if (!fb->names[fb->count] || !fb->values[fb->count]) return false;
  fb->count++;
  return true;
}

static void form_free(FormBuilder *fb) {
  for (size_t i = 0; i < fb->count; i++) {
    free(fb->names[i]);
    free(fb->values[i]);
  }
  free(fb->names);
  free(fb->values);
  memset(fb, 0, sizeof(*fb));
}

static char *form_encode(FormBuilder *fb) {
  if (fb->count == 0) return aid_strdup("");
  AidKv *pairs = (AidKv *)malloc(fb->count * sizeof(AidKv));
  if (!pairs) return NULL;
  for (size_t i = 0; i < fb->count; i++) {
    pairs[i].name = fb->names[i];
    pairs[i].value = fb->values[i];
  }
  char *out = aid_form_encode_sorted(pairs, fb->count);
  free(pairs);
  return out;
}

/* Sets (replace-or-append) in a FormBuilder. */
static void form_set(FormBuilder *fb, const char *name, const char *value) {
  for (size_t i = 0; i < fb->count; i++) {
    if (strcmp(fb->names[i], name) == 0) {
      char *nv = aid_strdup(value ? value : "");
      free(fb->values[i]);
      fb->values[i] = nv;
      return;
    }
  }
  (void)form_add(fb, name, value);
}

/* Builds base_url?query with Go url.Values.Encode ordering. When
 * merge_existing is true, the base URL's own query parameters are kept
 * (and may be overwritten by pairs); otherwise they are discarded. */
static char *build_url_with_params(const char *base_url, FormBuilder *fb,
                                   bool merge_existing) {
  const char *qmark = strchr(base_url, '?');
  const char *hash = strchr(base_url, '#');
  const char *base_end = base_url + strlen(base_url);
  if (qmark && qmark < base_end) base_end = qmark;
  if (hash && hash < base_end) base_end = hash;

  FormBuilder merged;
  memset(&merged, 0, sizeof(merged));
  if (merge_existing && qmark && qmark < (hash ? hash : base_url + strlen(base_url))) {
    const char *qend = hash ? hash : base_url + strlen(base_url);
    const char *p = qmark + 1;
    while (p < qend) {
      const char *amp = p;
      while (amp < qend && *amp != '&') amp++;
      const char *eq = p;
      while (eq < amp && *eq != '=') eq++;
      char *k = NULL, *v = NULL;
      if (aid_query_unescape(p, (size_t)(eq - p), &k)) {
        if (eq < amp) (void)aid_query_unescape(eq + 1, (size_t)(amp - eq - 1), &v);
        else v = aid_strdup("");
        if (v) {
          form_add(&merged, k, v);
          free(v);
        }
        free(k);
      }
      p = amp + 1;
    }
  }
  for (size_t i = 0; i < fb->count; i++) form_set(&merged, fb->names[i], fb->values[i]);

  char *encoded = form_encode(&merged);
  form_free(&merged);
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_putn(&sb, base_url, (size_t)(base_end - base_url));
  if (encoded && encoded[0]) {
    aid_sb_putc(&sb, '?');
    aid_sb_puts(&sb, encoded);
  }
  free(encoded);
  return aid_sb_finish(&sb);
}

/* ------------------------------------------------------------------ */
/* Headers builder                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  AidHeader *items;
  size_t count;
  size_t cap;
} HeaderBuilder;

static bool headers_add(HeaderBuilder *hb, const char *name, const char *value) {
  if (hb->count == hb->cap) {
    size_t nc = hb->cap ? hb->cap * 2 : 8;
    AidHeader *ni = (AidHeader *)realloc(hb->items, nc * sizeof(AidHeader));
    if (!ni) return false;
    hb->items = ni;
    hb->cap = nc;
  }
  hb->items[hb->count].name = aid_strdup(name);
  hb->items[hb->count].value = aid_strdup(value ? value : "");
  hb->count++;
  return hb->items[hb->count - 1].name && hb->items[hb->count - 1].value;
}

static void headers_free(HeaderBuilder *hb) {
  for (size_t i = 0; i < hb->count; i++) {
    free(hb->items[i].name);
    free(hb->items[i].value);
  }
  free(hb->items);
  memset(hb, 0, sizeof(*hb));
}

static bool headers_set(HeaderBuilder *hb, const char *name, const char *value) {
  for (size_t i = 0; i < hb->count; i++) {
    if (aid_strcaseeq(hb->items[i].name, name)) {
      char *nv = aid_strdup(value ? value : "");
      if (!nv) return false;
      free(hb->items[i].value);
      hb->items[i].value = nv;
      return true;
    }
  }
  return headers_add(hb, name, value);
}

/* ------------------------------------------------------------------ */
/* Config validation (static checks)                                  */
/* ------------------------------------------------------------------ */

static bool prefix_valid(const char *prefix) {
  size_t n = strlen(prefix);
  if (n < 1 || n > 32) return false;
  for (size_t i = 0; i < n; i++) {
    char c = prefix[i];
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' ||
              c == '-';
    if (!ok) return false;
  }
  return true;
}

static void report_add(AidConfigReport *report, const char *name,
                       const char *status, const char *message) {
  report->checks = (AidConfigCheck *)realloc(
      report->checks, (report->check_count + 1) * sizeof(AidConfigCheck));
  if (!report->checks) return;
  AidConfigCheck *c = &report->checks[report->check_count++];
  c->name = aid_strdup(name);
  c->status = aid_strdup(status);
  c->message = aid_strdup(message ? message : "");
}

static void summarize_report(AidConfigReport *report) {
  AidSb fails;
  aid_sb_init(&fails);
  size_t n_fails = 0;
  AidSb warns;
  aid_sb_init(&warns);
  size_t n_warns = 0;
  for (size_t i = 0; i < report->check_count; i++) {
    AidConfigCheck *c = &report->checks[i];
    bool is_fail = strcmp(c->status, "fail") == 0;
    bool is_warn = strcmp(c->status, "warn") == 0;
    if (!is_fail && !is_warn) continue;
    AidSb *target = is_fail ? &fails : &warns;
    if (is_fail) n_fails++;
    else n_warns++;
    if (target->len > 0) aid_sb_puts(target, ", ");
    aid_sb_puts(target, c->name);
  }
  AidSb summary;
  aid_sb_init(&summary);
  bool first = true;
  if (n_fails > 0) {
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%zu failing check(s): ", n_fails);
    aid_sb_puts(&summary, tmp);
    aid_sb_puts(&summary, fails.buf ? fails.buf : "");
    first = false;
  }
  if (n_warns > 0) {
    if (!first) aid_sb_puts(&summary, "; ");
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%zu warning(s): ", n_warns);
    aid_sb_puts(&summary, tmp);
    aid_sb_puts(&summary, warns.buf ? warns.buf : "");
    first = false;
  }
  if (first) aid_sb_puts(&summary, "All configuration checks passed.");
  report->ok = n_fails == 0;
  report->summary = aid_sb_finish(&summary);
  aid_sb_free(&fails);
  aid_sb_free(&warns);
}

static void validate_config_fields(const char *issuer, const char *client_id,
                                   const char *redirect_uri,
                                   const char *prefix_given,
                                   int max_retries, int64_t refresh_ahead,
                                   int64_t clock_skew,
                                   const char *const *allowed_algs,
                                   size_t n_allowed_algs,
                                   AidConfigReport *out) {
  memset(out, 0, sizeof(*out));
  char *issuer_trim = aid_str_trim(issuer ? issuer : "");
  if (!issuer_trim || issuer_trim[0] == '\0') {
    report_add(out, "issuer-present", "fail", "Issuer is required.");
  } else {
    report_add(out, "issuer-present", "pass", "Issuer is present.");
    char *norm = NULL;
    AidError err;
    aid_error_init(&err);
    if (aid_normalize_issuer(issuer, &norm, &err) != 0) {
      char *msg = aid_strerror_dup(&err);
      report_add(out, "issuer-valid", "fail", msg);
      free(msg);
    } else {
      AidSb sb;
      aid_sb_init(&sb);
      aid_sb_puts(&sb, "Issuer normalized to ");
      aid_sb_puts(&sb, norm);
      char *msg = aid_sb_finish(&sb);
      report_add(out, "issuer-valid", "pass", msg);
      free(msg);
    }
    free(norm);
  }
  free(issuer_trim);

  char *client_trim = aid_str_trim(client_id ? client_id : "");
  if (!client_trim || client_trim[0] == '\0') {
    report_add(out, "client-id", "fail", "ClientID is required.");
  } else {
    report_add(out, "client-id", "pass", "ClientID is configured.");
  }
  free(client_trim);

  char *redirect_trim = aid_str_trim(redirect_uri ? redirect_uri : "");
  if (!redirect_trim || redirect_trim[0] == '\0') {
    report_add(out, "redirect-uri", "fail", "RedirectURI is required.");
  } else {
    AidUrl u;
    bool ok = aid_url_parse(redirect_uri, &u) && aid_url_is_secure(&u) &&
              !u.userinfo && !(u.fragment && u.fragment[0]);
    aid_url_clear(&u);
    report_add(out, "redirect-uri", ok ? "pass" : "fail",
               ok ? "RedirectURI is valid."
                  : "RedirectURI must be HTTPS (or HTTP loopback) without "
                    "credentials or fragment.");
  }
  free(redirect_trim);

  const char *prefix = (prefix_given && prefix_given[0]) ? prefix_given : "aid";
  if (!prefix_valid(prefix)) {
    report_add(out, "storage-key-prefix", "fail",
               "StorageKeyPrefix must be 1–32 chars of [A-Za-z0-9._:-].");
  }
  if (max_retries < 0 || max_retries > 5) {
    report_add(out, "max-retries", "fail",
               "MaxRetries must be between 0 and 5.");
  }
  if (refresh_ahead < 0) {
    report_add(out, "refresh-ahead-seconds", "fail",
               "RefreshAheadSeconds must be non-negative.");
  }
  if (clock_skew < 0) {
    report_add(out, "clock-skew-seconds", "fail",
               "ClockSkewSeconds must be non-negative.");
  } else if (clock_skew > 300) {
    report_add(out, "clock-skew-range", "warn",
               "ClockSkewSeconds above 300 exceeds the recommended 0–300 "
               "range.");
  }
  if (n_allowed_algs > 0) {
    char **resolved = NULL;
    size_t n_resolved = 0;
    AidError err;
    aid_error_init(&err);
    if (aid_resolve_signing_algorithms(NULL, 0, allowed_algs, n_allowed_algs,
                                       &resolved, &n_resolved, &err) != 0) {
      char *msg = aid_strerror_dup(&err);
      report_add(out, "signing-algorithms", "fail", msg);
      free(msg);
    } else {
      aid_free_string_array(resolved, n_resolved);
      report_add(out, "signing-algorithms", "pass",
                 "Signing algorithms allowlist is valid.");
    }
  }
  summarize_report(out);
}

int aid_validate_config(const AidConfig *config, AidConfigReport *out) {
  if (!config) {
    memset(out, 0, sizeof(*out));
    report_add(out, "issuer-present", "fail", "Issuer is required.");
    summarize_report(out);
    return 0;
  }
  validate_config_fields(config->issuer, config->client_id,
                         config->redirect_uri, config->storage_key_prefix,
                         config->max_retries, config->refresh_ahead_seconds,
                         config->clock_skew_seconds,
                         config->allowed_signing_algorithms,
                         config->allowed_signing_algorithms_count, out);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Reserved authorization parameters                                  */
/* ------------------------------------------------------------------ */

static bool is_reserved_auth_param(const char *name_lower) {
  static const char *const reserved[] = {
      "client_id",   "redirect_uri", "response_type", "scope",     "state",
      "nonce",       "code_challenge", "code_challenge_method",
      "code_verifier", "grant_type", "request",     "request_uri",
      "prompt",      "login_hint",   "max_age",     "acr_values",
      "ui_locales",
  };
  for (size_t i = 0; i < sizeof(reserved) / sizeof(*reserved); i++) {
    if (strcmp(name_lower, reserved[i]) == 0) return true;
  }
  return false;
}

static bool param_name_valid(const char *name) {
  if (!name || !name[0] || !isalpha((unsigned char)name[0])) return false;
  for (size_t i = 1; name[i]; i++) {
    char c = name[i];
    bool ok = isalnum((unsigned char)c) || c == '_' || c == '.' || c == ':' ||
              c == '-';
    if (!ok) return false;
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Client structures                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
  uint64_t id;
  AidStateCallback callback;
  void *ctx;
} StateListener;

typedef struct {
  uint64_t id;
  char *event;
  AidEventCallback callback;
  void *ctx;
} EventListener;

typedef struct {
  char *state;
  char *nonce;
  char *code_verifier;
  char *redirect_uri;
  int64_t created_at;
  bool has_max_age;
  int64_t max_age;
  char *return_to;
} AuthTransaction;

struct AidClient {
  /* resolved config */
  char *issuer;
  char *client_id;
  char *redirect_uri;
  char *scope;
  AidStorage storage;
  AidMemoryStorage *owned_storage;
  char *session_key;
  char *transaction_key;
  int64_t transaction_ttl_ms;
  int64_t request_timeout_ms;
  int64_t leeway_seconds;
  int64_t expiry_warning_seconds;
  int64_t clock_skew_seconds;
  int max_retries;
  char **additional_origins;
  size_t n_additional_origins;
  char **allowed_algs;
  size_t n_allowed_algs;
  int64_t unknown_expiry_interval_ms;
  int64_t refresh_ahead_seconds;
  bool dpop_enabled;
  bool debug;
  AidLogFn logger;
  void *logger_ctx;
  AidHttpTransport transport_value;
  bool has_transport;
  const AidHttpTransport *transport_ptr;
  AidEnv env_copy;
  const AidEnv *env_ptr;
  AidDiscoveryCache *discovery;
  AidJwksCache *jwks;

  /* raw config for ValidateConfig */
  char *raw_issuer;
  char *raw_client_id;
  char *raw_redirect_uri;
  char *raw_prefix;
  int raw_max_retries;
  int64_t raw_refresh_ahead;
  int64_t raw_clock_skew;
  char **raw_allowed_algs;
  size_t n_raw_allowed_algs;

  pthread_mutex_t mu;
  uint64_t epoch;
  AidSessionState state;
  StateListener *state_listeners;
  size_t n_state_listeners;
  EventListener *event_listeners;
  size_t n_event_listeners;
  uint64_t next_listener_id;
  char *verified_id_token;
  char *verified_claims_json;

  bool refresh_inflight;
  pthread_cond_t refresh_cond;
  bool refresh_result_has_session;
  AidSession refresh_result_session;
  bool refresh_result_has_error;
  AidError refresh_result_error;

  bool profile_inflight;
  pthread_cond_t profile_cond;
  bool profile_result_has_user;
  AidUser profile_result_user;
  bool profile_result_has_error;
  AidError profile_result_error;

  pthread_mutex_t dpop_mu;
  AidDpopKeyPair *dpop_key;
  AidError dpop_key_error;
  bool dpop_key_tried;

  pthread_mutex_t device_mu;
  bool device_polling;
  bool device_cancel_requested;
  uint64_t device_epoch;
  bool closed;

  bool last_sign_out_revoked;

  pthread_t timer_thread;
  bool timer_started;
  pthread_mutex_t timer_mu;
  pthread_cond_t timer_cond;
  bool timer_stop;
};

/* Forward declarations */
static int client_get_session_impl(AidClient *c, AidSession *out);
static void client_log(AidClient *c, const char *level, const char *event,
                       const char *message, const char *ctx_json);
static void schedule_proactive_refresh(AidClient *c);
static void ensure_timer_thread(AidClient *c);
static void emit_event(AidClient *c, const char *name,
                       const AidSession *session, const char *method,
                       const char *reason, bool rotated,
                       const AidError *error);
static int client_set_state_transfer(AidClient *c, AidSessionState *next,
                                     AidSessionState *out_copy);
static int client_update_state_from_session(AidClient *c,
                                            const AidSession *session,
                                            AidSessionState *out_copy);
static void client_clear_session(AidClient *c, const char *reason);
static int client_require_open(AidClient *c, AidError *err);
static int client_dpop_proof(AidClient *c, const char *method, const char *url,
                             const char *access_token, char **out,
                             AidError *err);
static int client_discovery_get(AidClient *c, bool force, AidDiscovery *out,
                                AidError *err);
static int client_save_session(AidClient *c, const AidSession *session,
                               bool force, AidError *err);

/* ------------------------------------------------------------------ */
/* Logging                                                            */
/* ------------------------------------------------------------------ */

static void client_log(AidClient *c, const char *level, const char *event,
                       const char *message, const char *ctx_json) {
  if (!c->debug && !c->logger) return;
  if (strcmp(level, "debug") == 0 && !c->debug) return;
  char *clean_msg = aid_sanitize_message(message ? message : "");
  char *clean_ctx = ctx_json ? aid_redact_json(ctx_json) : NULL;
  if (c->logger)
    c->logger(c->logger_ctx, level, event, clean_msg ? clean_msg : "",
              clean_ctx);
  free(clean_msg);
  free(clean_ctx);
}

static char *json_single_kv(const char *key, const char *value) {
  AjValue *obj = aj_new_obj();
  aj_obj_set(obj, key, aj_new_str(value ? value : ""));
  char *out = aj_serialize(obj);
  aj_free(obj);
  return out;
}

/* ------------------------------------------------------------------ */
/* Session storage                                                    */
/* ------------------------------------------------------------------ */

static int client_get_session_impl(AidClient *c, AidSession *out) {
  memset(out, 0, sizeof(*out));
  char *raw = NULL;
  if (!c->storage.get || !c->storage.get(c->storage.ctx, c->session_key, &raw))
    return 0;
  if (!raw || !raw[0]) {
    free(raw);
    return 0;
  }
  AidSession parsed;
  if (aid_session_from_json(raw, &parsed) != 0 ||
      !parsed.user.sub || parsed.user.sub[0] == '\0' ||
      !parsed.tokens.access_token || parsed.tokens.access_token[0] == '\0') {
    aid_session_clear(&parsed);
    if (c->storage.remove) c->storage.remove(c->storage.ctx, c->session_key);
    client_log(c, "warn", "session.corrupt",
               "Stored session was invalid and was discarded", NULL);
    free(raw);
    return 0;
  }
  free(raw);
  if ((parsed.issuer && parsed.issuer[0] &&
       strcmp(parsed.issuer, c->issuer) != 0) ||
      (parsed.client_id && parsed.client_id[0] &&
       strcmp(parsed.client_id, c->client_id) != 0)) {
    client_log(c, "warn", "session.tenant_mismatch",
               "Stored session belongs to another issuer or clientId and was "
               "ignored",
               NULL);
    aid_session_clear(&parsed);
    return 0;
  }
  *out = parsed;
  return 1;
}

static int client_save_session(AidClient *c, const AidSession *session,
                               bool force, AidError *err) {
  AidSession to_save;
  if (aid_session_copy(session, &to_save) != 0) {
    aid_err_set(err, AID_ERR_STORAGE, "Failed to serialize session");
    return -1;
  }
  free(to_save.issuer);
  to_save.issuer = aid_strdup(c->issuer);
  free(to_save.client_id);
  to_save.client_id = aid_strdup(c->client_id);
  if (!force) {
    AidSession existing;
    if (client_get_session_impl(c, &existing)) {
      bool same_sub = aid_streq(existing.user.sub, to_save.user.sub);
      bool older = to_save.tokens.obtained_at > 0 &&
                   existing.tokens.obtained_at > 0 &&
                   to_save.tokens.obtained_at < existing.tokens.obtained_at;
      if (same_sub && older) {
        (void)client_update_state_from_session(c, &existing, NULL);
        aid_session_clear(&existing);
        aid_session_clear(&to_save);
        return 0;
      }
      aid_session_clear(&existing);
    }
  }
  char *json = NULL;
  if (aid_session_to_json(&to_save, &json) != 0 ||
      !c->storage.set ||
      !c->storage.set(c->storage.ctx, c->session_key, json)) {
    free(json);
    aid_session_clear(&to_save);
    aid_err_set(err, AID_ERR_STORAGE, "Failed to persist session");
    return -1;
  }
  free(json);
  (void)client_update_state_from_session(c, &to_save, NULL);
  aid_session_clear(&to_save);
  return 0;
}

/* ------------------------------------------------------------------ */
/* State machine                                                      */
/* ------------------------------------------------------------------ */

static const char *state_access_token(const AidSessionState *st) {
  if (!st || !st->session || !st->session->tokens.access_token) return "";
  return st->session->tokens.access_token;
}

static const char *state_sub(const AidSessionState *st) {
  if (!st || !st->session || !st->session->user.sub) return "";
  return st->session->user.sub;
}

static int client_set_state_transfer(AidClient *c, AidSessionState *next,
                                     AidSessionState *out_copy) {
  StateListener *listeners_copy = NULL;
  size_t n_listeners = 0;
  pthread_mutex_lock(&c->mu);
  bool same = strcmp(c->state.status, next->status) == 0 &&
              strcmp(state_access_token(&c->state),
                     state_access_token(next)) == 0 &&
              strcmp(state_sub(&c->state), state_sub(next)) == 0;
  if (same) {
    if (out_copy) (void)aid_session_state_copy(&c->state, out_copy);
    pthread_mutex_unlock(&c->mu);
    aid_session_state_clear(next);
    return 0;
  }
  aid_session_state_clear(&c->state);
  c->state = *next;
  memset(next, 0, sizeof(*next));
  if (out_copy) (void)aid_session_state_copy(&c->state, out_copy);
  n_listeners = c->n_state_listeners;
  if (n_listeners > 0) {
    listeners_copy =
        (StateListener *)malloc(n_listeners * sizeof(StateListener));
    if (listeners_copy)
      memcpy(listeners_copy, c->state_listeners,
             n_listeners * sizeof(StateListener));
    else
      n_listeners = 0;
  }
  pthread_mutex_unlock(&c->mu);

  {
    AidSessionState snapshot;
    memset(&snapshot, 0, sizeof(snapshot));
    pthread_mutex_lock(&c->mu);
    (void)aid_session_state_copy(&c->state, &snapshot);
    pthread_mutex_unlock(&c->mu);
    for (size_t i = 0; i < n_listeners; i++)
      listeners_copy[i].callback(listeners_copy[i].ctx, &snapshot);
    aid_session_state_clear(&snapshot);
  }
  free(listeners_copy);
  schedule_proactive_refresh(c);
  return 0;
}

static int client_update_state_from_session(AidClient *c,
                                            const AidSession *session,
                                            AidSessionState *out_copy) {
  AidSessionState derived;
  aid_derive_session_state(session, c->leeway_seconds,
                           aid_env_now_ms(c->env_ptr), &derived);
  return client_set_state_transfer(c, &derived, out_copy);
}

static void client_clear_session(AidClient *c, const char *reason) {
  pthread_mutex_lock(&c->mu);
  c->epoch++;
  free(c->verified_id_token);
  c->verified_id_token = NULL;
  free(c->verified_claims_json);
  c->verified_claims_json = NULL;
  pthread_mutex_unlock(&c->mu);
  if (c->storage.remove) c->storage.remove(c->storage.ctx, c->session_key);
  AidSessionState st;
  memset(&st, 0, sizeof(st));
  aid_copy_str(st.status, sizeof(st.status), AID_STATUS_UNAUTHENTICATED);
  (void)client_set_state_transfer(c, &st, NULL);
  emit_event(c, "logout", NULL, NULL, reason, false, NULL);
}

static void emit_event(AidClient *c, const char *name,
                       const AidSession *session, const char *method,
                       const char *reason, bool rotated,
                       const AidError *error) {
  EventListener *copy = NULL;
  size_t n = 0;
  pthread_mutex_lock(&c->mu);
  /* count + copy matching */
  size_t cap = 0;
  for (size_t i = 0; i < c->n_event_listeners; i++) {
    if (strcmp(c->event_listeners[i].event, name) == 0) {
      if (n == cap) {
        cap = cap ? cap * 2 : 4;
        EventListener *nc =
            (EventListener *)realloc(copy, cap * sizeof(EventListener));
        if (!nc) break;
        copy = nc;
      }
      copy[n++] = c->event_listeners[i];
    }
  }
  pthread_mutex_unlock(&c->mu);
  if (n == 0) {
    free(copy);
    return;
  }
  AidEvent ev;
  memset(&ev, 0, sizeof(ev));
  aid_copy_str(ev.name, sizeof(ev.name), name);
  ev.method = aid_strdup(method ? method : "");
  ev.reason = aid_strdup(reason ? reason : "");
  ev.rotated = rotated;
  if (error) {
    ev.has_error = true;
    ev.error = *error;
  }
  if (session) {
    ev.session = (AidSession *)calloc(1, sizeof(AidSession));
    if (ev.session) {
      if (aid_session_copy(session, ev.session) != 0) {
        free(ev.session);
        ev.session = NULL;
      }
    }
  }
  for (size_t i = 0; i < n; i++) copy[i].callback(copy[i].ctx, &ev);
  aid_event_clear(&ev);
  free(copy);
}

void aid_event_clear(AidEvent *event) {
  if (!event) return;
  if (event->session) {
    aid_session_clear(event->session);
    free(event->session);
  }
  free(event->method);
  free(event->reason);
  memset(event, 0, sizeof(*event));
}

/* ------------------------------------------------------------------ */
/* Proactive refresh timer thread                                     */
/* ------------------------------------------------------------------ */

static void ensure_timer_thread(AidClient *c) {
  pthread_mutex_lock(&c->timer_mu);
  if (!c->timer_started && !c->timer_stop) {
    extern void *aid_timer_main(void *);
    if (pthread_create(&c->timer_thread, NULL, aid_timer_main, c) == 0)
      c->timer_started = true;
  }
  pthread_mutex_unlock(&c->timer_mu);
}

void *aid_timer_main(void *arg) {
  AidClient *c = (AidClient *)arg;
  for (;;) {
    pthread_mutex_lock(&c->timer_mu);
    if (c->timer_stop) {
      pthread_mutex_unlock(&c->timer_mu);
      return NULL;
    }
    AidSession session;
    bool has = client_get_session_impl(c, &session);
    pthread_mutex_lock(&c->mu);
    size_t n_listeners = c->n_state_listeners;
    char status[24];
    aid_copy_str(status, sizeof(status), c->state.status);
    pthread_mutex_unlock(&c->mu);
    bool armed = has && n_listeners > 0 &&
                 strcmp(status, AID_STATUS_REFRESH_FAILED) != 0 &&
                 session.tokens.refresh_token &&
                 session.tokens.refresh_token[0] &&
                 session.tokens.has_expires_at;
    int64_t wake_at = 0;
    bool due = false;
    if (armed) {
      wake_at = session.tokens.expires_at - c->refresh_ahead_seconds * 1000;
      if (aid_env_now_ms(c->env_ptr) >= wake_at) due = true;
    }
    if (has) aid_session_clear(&session);
    if (due) {
      pthread_mutex_unlock(&c->timer_mu);
      AidSession out;
      AidError err;
      aid_error_init(&err);
      if (aid_client_refresh(c, &out, &err) == 0) aid_session_clear(&out);
      continue;
    }
    if (armed) {
      int64_t now = aid_env_now_ms(c->env_ptr);
      int64_t delay_ms = wake_at > now ? wake_at - now : 0;
      if (delay_ms > 1000) delay_ms = 1000;
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += (time_t)(delay_ms / 1000);
      ts.tv_nsec += (long)((delay_ms % 1000) * 1000000L);
      if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
      }
      pthread_cond_timedwait(&c->timer_cond, &c->timer_mu, &ts);
    } else {
      pthread_cond_wait(&c->timer_cond, &c->timer_mu);
    }
    pthread_mutex_unlock(&c->timer_mu);
  }
}

static void schedule_proactive_refresh(AidClient *c) {
  pthread_mutex_lock(&c->mu);
  size_t n = c->n_state_listeners;
  pthread_mutex_unlock(&c->mu);
  if (n == 0) return;
  ensure_timer_thread(c);
  pthread_mutex_lock(&c->timer_mu);
  pthread_cond_broadcast(&c->timer_cond);
  pthread_mutex_unlock(&c->timer_mu);
}

static void stop_timer_thread(AidClient *c) {
  bool started;
  pthread_mutex_lock(&c->timer_mu);
  c->timer_stop = true;
  pthread_cond_broadcast(&c->timer_cond);
  started = c->timer_started;
  c->timer_started = false;
  pthread_mutex_unlock(&c->timer_mu);
  if (started) pthread_join(c->timer_thread, NULL);
}

/* ------------------------------------------------------------------ */
/* Shared client helpers                                              */
/* ------------------------------------------------------------------ */

static int client_require_open(AidClient *c, AidError *err) {
  pthread_mutex_lock(&c->device_mu);
  bool closed = c->closed;
  pthread_mutex_unlock(&c->device_mu);
  if (closed) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Client has been closed");
    return -1;
  }
  return 0;
}

static int client_discovery_get(AidClient *c, bool force, AidDiscovery *out,
                                AidError *err) {
  return aid_discovery_cache_get(c->discovery, c->issuer, force, out, err);
}

static int client_dpop_proof(AidClient *c, const char *method, const char *url,
                             const char *access_token, char **out,
                             AidError *err) {
  *out = aid_strdup("");
  if (!c->dpop_enabled || !*out) return *out ? 0 : -1;
  free(*out);
  *out = NULL;
  pthread_mutex_lock(&c->dpop_mu);
  if (!c->dpop_key && !c->dpop_key_tried) {
    c->dpop_key_tried = true;
    AidError kerr;
    aid_error_init(&kerr);
    if (aid_create_dpop_key_pair(c->env_ptr, &c->dpop_key, &kerr) != 0)
      c->dpop_key_error = kerr;
  }
  AidDpopKeyPair *kp = c->dpop_key;
  AidError kp_err = c->dpop_key_error;
  pthread_mutex_unlock(&c->dpop_mu);
  if (!kp) {
    if (err) *err = kp_err;
    return -1;
  }
  return aid_create_dpop_proof_env(c->env_ptr, kp, method, url, access_token,
                                   aid_env_now_ms(c->env_ptr), out, err);
}

static void cache_verified_claims(AidClient *c, const char *id_token,
                                  const char *claims_json) {
  pthread_mutex_lock(&c->mu);
  free(c->verified_id_token);
  c->verified_id_token = aid_strdup(id_token ? id_token : "");
  free(c->verified_claims_json);
  c->verified_claims_json = aid_strdup(claims_json ? claims_json : "");
  pthread_mutex_unlock(&c->mu);
}

/* POSTs a form to the token endpoint. Mirrors Go postTokenForm. */
static int post_token_form(const AidHttpTransport *transport,
                           const AidEnv *env, int64_t timeout_ms,
                           const char *endpoint, FormBuilder *form,
                           const AidHeader *extra_headers, size_t n_extra,
                           const char *previous_refresh_token,
                           AidTokens *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  char *body = form_encode(form);
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  headers_add(&hb, "Content-Type", "application/x-www-form-urlencoded");
  headers_add(&hb, "Accept", "application/json");
  for (size_t i = 0; i < n_extra; i++)
    headers_add(&hb, extra_headers[i].name, extra_headers[i].value);

  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  int rc = aid_http_do(env, transport, "POST", endpoint, hb.items, hb.count,
                       (const uint8_t *)body, body ? strlen(body) : 0,
                       timeout_ms, AID_MAX_TOKEN_RESPONSE_BYTES, 0, &resp,
                       &herr);
  headers_free(&hb);
  free(body);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_TOKEN, "Token endpoint request failed",
                      cause);
    free(cause);
    return -1;
  }
  char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
  int status = resp.status;
  aid_http_response_clear(&resp);
  AjValue *root = body_text ? aj_parse(body_text) : NULL;
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_setf(err, AID_ERR_TOKEN,
                 "Token endpoint returned invalid JSON (HTTP %d)", status);
    free(body_text);
    return -1;
  }
  if (status < 200 || status >= 300) {
    const char *oauth = NULL, *desc = NULL;
    (void)aj_get_str(root, "error", &oauth);
    (void)aj_get_str(root, "error_description", &desc);
    char code_buf[32];
    const char *code = (oauth && oauth[0]) ? oauth : NULL;
    if (!code) {
      snprintf(code_buf, sizeof(code_buf), "HTTP %d", status);
      code = code_buf;
    }
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Token endpoint error: ");
    aid_sb_puts(&sb, code);
    if (desc && desc[0]) {
      aid_sb_puts(&sb, " — ");
      aid_sb_puts(&sb, desc);
    }
    char *msg = aid_sb_finish(&sb);
    aid_err_set_oauth(err, AID_ERR_TOKEN, msg, oauth ? oauth : "");
    free(msg);
    aj_free(root);
    free(body_text);
    return -1;
  }
  int64_t now_ms = aid_env_now_ms(env);
  rc = normalize_tokens_with_env(root, previous_refresh_token, now_ms, env,
                                 out, err);
  aj_free(root);
  free(body_text);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Constructor / destructor                                           */
/* ------------------------------------------------------------------ */

static char **dup_str_array(const char *const *src, size_t count,
                            size_t *out_count) {
  *out_count = count;
  if (count == 0) {
    char **arr = (char **)calloc(1, sizeof(char *));
    return arr;
  }
  char **arr = (char **)calloc(count, sizeof(char *));
  if (!arr) {
    *out_count = 0;
    return NULL;
  }
  for (size_t i = 0; i < count; i++) arr[i] = aid_strdup(src[i] ? src[i] : "");
  return arr;
}

AidClient *aid_client_new(const AidConfig *config, AidError *err) {
  if (!config) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "Invalid Ace ID configuration: Issuer is required.");
    return NULL;
  }
  AidConfigReport report;
  validate_config_fields(config->issuer, config->client_id,
                         config->redirect_uri, config->storage_key_prefix,
                         config->max_retries, config->refresh_ahead_seconds,
                         config->clock_skew_seconds,
                         config->allowed_signing_algorithms,
                         config->allowed_signing_algorithms_count, &report);
  if (!report.ok) {
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Invalid Ace ID configuration: ");
    aid_sb_puts(&sb, report.summary ? report.summary : "");
    char *msg = aid_sb_finish(&sb);
    aid_err_set(err, AID_ERR_CONFIGURATION, msg);
    free(msg);
    aid_config_report_clear(&report);
    return NULL;
  }
  aid_config_report_clear(&report);

  AidClient *c = (AidClient *)calloc(1, sizeof(*c));
  if (!c) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return NULL;
  }
  pthread_mutex_init(&c->mu, NULL);
  pthread_cond_init(&c->refresh_cond, NULL);
  pthread_cond_init(&c->profile_cond, NULL);
  pthread_mutex_init(&c->dpop_mu, NULL);
  pthread_mutex_init(&c->device_mu, NULL);
  pthread_mutex_init(&c->timer_mu, NULL);
  pthread_cond_init(&c->timer_cond, NULL);
  aid_error_init(&c->state.error);
  aid_error_init(&c->refresh_result_error);
  aid_error_init(&c->profile_result_error);
  aid_error_init(&c->dpop_key_error);

  char *normalized = NULL;
  if (aid_normalize_issuer(config->issuer, &normalized, err) != 0) {
    aid_client_free(c);
    return NULL;
  }
  c->issuer = normalized;
  c->client_id = aid_strdup(config->client_id ? config->client_id : "");
  c->redirect_uri = aid_strdup(config->redirect_uri ? config->redirect_uri : "");
  c->scope = aid_strdup(config->scope && config->scope[0]
                            ? config->scope
                            : "openid profile email");
  const char *prefix =
      (config->storage_key_prefix && config->storage_key_prefix[0])
          ? config->storage_key_prefix
          : "aid";
  AidSb sk, tk;
  aid_sb_init(&sk);
  aid_sb_puts(&sk, prefix);
  aid_sb_puts(&sk, ":session");
  c->session_key = aid_sb_finish(&sk);
  aid_sb_init(&tk);
  aid_sb_puts(&tk, prefix);
  aid_sb_puts(&tk, ":transaction");
  c->transaction_key = aid_sb_finish(&tk);

  c->transaction_ttl_ms = config->transaction_ttl_ms > 0
                              ? config->transaction_ttl_ms
                              : AID_DEFAULT_TRANSACTION_TTL_MS;
  c->request_timeout_ms = config->request_timeout_ms > 0
                              ? config->request_timeout_ms
                              : AID_DEFAULT_REQUEST_TIMEOUT_MS;
  c->leeway_seconds = config->leeway_seconds > 0 ? config->leeway_seconds : 60;
  c->expiry_warning_seconds = config->expiry_warning_seconds > 0
                                  ? config->expiry_warning_seconds
                                  : c->leeway_seconds;
  c->clock_skew_seconds =
      config->clock_skew_seconds != 0 ? config->clock_skew_seconds : 60;
  c->max_retries = config->max_retries == 0 ? 1 : config->max_retries;
  c->unknown_expiry_interval_ms = config->unknown_expiry_refresh_interval_ms > 0
                                      ? config->unknown_expiry_refresh_interval_ms
                                      : AID_DEFAULT_UNKNOWN_EXPIRY_MS;
  c->refresh_ahead_seconds = config->refresh_ahead_seconds != 0
                                 ? config->refresh_ahead_seconds
                                 : 120;
  c->dpop_enabled = config->dpop;
  c->debug = config->debug;
  c->logger = config->logger;
  c->logger_ctx = config->logger_ctx;

  c->additional_origins = dup_str_array(
      config->additional_redirect_origins,
      config->additional_redirect_origins_count, &c->n_additional_origins);
  if (config->allowed_signing_algorithms_count > 0) {
    c->allowed_algs = dup_str_array(config->allowed_signing_algorithms,
                                    config->allowed_signing_algorithms_count,
                                    &c->n_allowed_algs);
  } else {
    size_t n;
    const char *const *def = aid_default_allowed_signing_algorithms(&n);
    c->allowed_algs = dup_str_array(def, n, &c->n_allowed_algs);
  }

  if (config->storage.get && config->storage.set && config->storage.remove) {
    c->storage = config->storage;
    c->owned_storage = NULL;
  } else {
    c->owned_storage = aid_memory_storage_new();
    if (!c->owned_storage) {
      aid_client_free(c);
      aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
      return NULL;
    }
    c->storage = aid_memory_storage_iface(c->owned_storage);
  }

  if (config->env) {
    c->env_copy = *config->env;
    c->env_ptr = &c->env_copy;
  } else {
    c->env_ptr = NULL;
  }
  memset(&c->transport_value, 0, sizeof(c->transport_value));
  if (config->transport && config->transport->perform) {
    c->transport_value = *config->transport;
    c->has_transport = true;
  } else if (aid_curl_transport(&c->transport_value)) {
    c->has_transport = true;
  }
  c->transport_ptr = c->has_transport ? &c->transport_value : NULL;

  int64_t disc_ttl = config->discovery_cache_ttl_ms == 0
                         ? AID_DEFAULT_DISCOVERY_CACHE_TTL_MS
                         : config->discovery_cache_ttl_ms;
  c->discovery = aid_discovery_cache_new(disc_ttl, c->request_timeout_ms,
                                         c->max_retries, c->transport_ptr,
                                         c->env_ptr);
  c->jwks = aid_jwks_cache_new(c->request_timeout_ms, c->transport_ptr,
                               c->env_ptr);

  /* Raw config copies for ValidateConfig parity. */
  c->raw_issuer = aid_strdup(config->issuer ? config->issuer : "");
  c->raw_client_id = aid_strdup(config->client_id ? config->client_id : "");
  c->raw_redirect_uri =
      aid_strdup(config->redirect_uri ? config->redirect_uri : "");
  c->raw_prefix =
      aid_strdup(config->storage_key_prefix ? config->storage_key_prefix : "");
  c->raw_max_retries = config->max_retries;
  c->raw_refresh_ahead = config->refresh_ahead_seconds;
  c->raw_clock_skew = config->clock_skew_seconds;
  c->raw_allowed_algs =
      dup_str_array(config->allowed_signing_algorithms,
                    config->allowed_signing_algorithms_count,
                    &c->n_raw_allowed_algs);

  aid_copy_str(c->state.status, sizeof(c->state.status),
               AID_STATUS_UNAUTHENTICATED);
  AidSession existing;
  if (client_get_session_impl(c, &existing)) {
    (void)client_update_state_from_session(c, &existing, NULL);
    aid_session_clear(&existing);
  }
  return c;
}

void aid_client_close(AidClient *c) {
  if (!c) return;
  (void)aid_client_cancel_device_authorization(c);
  stop_timer_thread(c);
  pthread_mutex_lock(&c->device_mu);
  c->closed = true;
  pthread_mutex_unlock(&c->device_mu);
  pthread_mutex_lock(&c->mu);
  for (size_t i = 0; i < c->n_event_listeners; i++)
    free(c->event_listeners[i].event);
  free(c->event_listeners);
  c->event_listeners = NULL;
  c->n_event_listeners = 0;
  free(c->state_listeners);
  c->state_listeners = NULL;
  c->n_state_listeners = 0;
  free(c->verified_id_token);
  c->verified_id_token = NULL;
  free(c->verified_claims_json);
  c->verified_claims_json = NULL;
  pthread_mutex_unlock(&c->mu);
}

void aid_client_free(AidClient *c) {
  if (!c) return;
  aid_client_close(c);
  aid_discovery_cache_free(c->discovery);
  aid_jwks_cache_free(c->jwks);
  free(c->issuer);
  free(c->client_id);
  free(c->redirect_uri);
  free(c->scope);
  free(c->session_key);
  free(c->transaction_key);
  aid_free_str_array(c->additional_origins, c->n_additional_origins);
  aid_free_str_array(c->allowed_algs, c->n_allowed_algs);
  free(c->raw_issuer);
  free(c->raw_client_id);
  free(c->raw_redirect_uri);
  free(c->raw_prefix);
  aid_free_str_array(c->raw_allowed_algs, c->n_raw_allowed_algs);
  aid_session_state_clear(&c->state);
  aid_session_clear(&c->refresh_result_session);
  aid_user_clear(&c->profile_result_user);
  aid_dpop_key_pair_free(c->dpop_key);
  if (c->owned_storage) aid_memory_storage_free(c->owned_storage);
  pthread_mutex_destroy(&c->mu);
  pthread_cond_destroy(&c->refresh_cond);
  pthread_cond_destroy(&c->profile_cond);
  pthread_mutex_destroy(&c->dpop_mu);
  pthread_mutex_destroy(&c->device_mu);
  pthread_mutex_destroy(&c->timer_mu);
  pthread_cond_destroy(&c->timer_cond);
  free(c);
}

void aid_client_clear_discovery_cache(AidClient *c) {
  if (c) aid_discovery_cache_clear(c->discovery);
}

/* ------------------------------------------------------------------ */
/* Authorization request                                              */
/* ------------------------------------------------------------------ */

static bool list_value_valid(const char *v) {
  char *t = aid_str_trim(v ? v : "");
  bool empty = !t || t[0] == '\0';
  free(t);
  if (empty) return false;
  if (aid_has_control_chars(v)) return false;
  return strpbrk(v, " \t\r\n") == NULL;
}

static int join_list_value(const char *const *values, size_t count,
                           const char *name, char **out, AidError *err) {
  *out = NULL;
  if (count == 0) return 0;
  for (size_t i = 0; i < count; i++) {
    if (!list_value_valid(values[i])) {
      aid_err_setf(err, AID_ERR_CONFIGURATION,
                   "%s must contain non-empty space-free values", name);
      return -1;
    }
  }
  *out = aid_join_strings(values, count, " ");
  return 0;
}

static int normalize_auth_options(AidClient *c,
                                  const AidAuthorizationOptions *opts,
                                  FormBuilder *extra, char **return_to_out,
                                  bool *has_max_age, int64_t *max_age_out,
                                  AidError *err) {
  *return_to_out = aid_strdup("");
  *has_max_age = false;
  *max_age_out = 0;
  if (!opts) return 0;
  if (opts->return_to && opts->return_to[0]) {
    char *normalized = NULL;
    if (aid_normalize_return_to(opts->return_to, c->redirect_uri,
                                (const char *const *)c->additional_origins,
                                c->n_additional_origins, &normalized,
                                err) != 0)
      return -1;
    free(*return_to_out);
    *return_to_out = normalized;
  }
  struct {
    const char *param;
    const char *const *values;
    size_t count;
    const char *label;
  } lists[] = {
      {"prompt", opts->prompt, opts->prompt_count, "prompt"},
      {"acr_values", opts->acr_values, opts->acr_values_count, "acr_values"},
      {"ui_locales", opts->ui_locales, opts->ui_locales_count, "ui_locales"},
  };
  for (size_t i = 0; i < sizeof(lists) / sizeof(*lists); i++) {
    char *joined = NULL;
    if (join_list_value(lists[i].values, lists[i].count, lists[i].label,
                        &joined, err) != 0)
      return -1;
    if (joined) {
      form_add(extra, lists[i].param, joined);
      free(joined);
    }
  }
  if (opts->login_hint && opts->login_hint[0]) {
    char *t = aid_str_trim(opts->login_hint);
    bool bad = !t || t[0] == '\0' || aid_has_control_chars(opts->login_hint);
    free(t);
    if (bad) {
      aid_err_set(err, AID_ERR_CONFIGURATION,
                  "LoginHint must not contain control characters");
      return -1;
    }
    form_add(extra, "login_hint", opts->login_hint);
  }
  if (opts->max_age) {
    if (*opts->max_age < 0) {
      aid_err_set(err, AID_ERR_CONFIGURATION,
                  "MaxAge must be non-negative");
      return -1;
    }
    char buf[32];
    snprintf(buf, sizeof(buf), "%lld", (long long)*opts->max_age);
    form_add(extra, "max_age", buf);
    *has_max_age = true;
    *max_age_out = *opts->max_age;
  }
  for (size_t i = 0; i < opts->additional_parameters_count; i++) {
    const char *name = opts->additional_parameters[i].name;
    const char *value = opts->additional_parameters[i].value;
    char *lower = aid_lower_dup(name ? name : "");
    bool reserved = lower && is_reserved_auth_param(lower);
    free(lower);
    if (!param_name_valid(name) || reserved) {
      aid_err_setf(err, AID_ERR_CONFIGURATION,
                   "AdditionalParameters cannot override reserved parameter "
                   "\"%s\"",
                   name ? name : "");
      return -1;
    }
    if (!value || !value[0] || aid_has_control_chars(value)) {
      aid_err_setf(err, AID_ERR_CONFIGURATION,
                   "AdditionalParameters[\"%s\"] must be non-empty without "
                   "control characters",
                   name);
      return -1;
    }
    form_add(extra, name, value);
  }
  return 0;
}

static int push_authorization_request(AidClient *c, const char *par_endpoint,
                                      FormBuilder *params, char **request_uri,
                                      AidError *err) {
  char *body = form_encode(params);
  AidHeader headers[] = {{"Content-Type", "application/x-www-form-urlencoded"},
                         {"Accept", "application/json"}};
  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  int rc = aid_http_do(c->env_ptr, c->transport_ptr, "POST", par_endpoint,
                       headers, 2, (const uint8_t *)body,
                       body ? strlen(body) : 0, c->request_timeout_ms,
                       AID_MAX_TOKEN_RESPONSE_BYTES, 0, &resp, &herr);
  free(body);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_TOKEN,
                      "Pushed authorization request failed", cause);
    free(cause);
    return -1;
  }
  char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
  int status = resp.status;
  aid_http_response_clear(&resp);
  AjValue *root = body_text ? aj_parse(body_text) : NULL;
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set(err, AID_ERR_TOKEN,
                "Pushed authorization request returned invalid JSON");
    free(body_text);
    return -1;
  }
  if (status < 200 || status >= 300) {
    const char *oauth = NULL, *desc = NULL;
    (void)aj_get_str(root, "error", &oauth);
    (void)aj_get_str(root, "error_description", &desc);
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Pushed authorization request error");
    if (oauth && oauth[0]) {
      aid_sb_puts(&sb, ": ");
      aid_sb_puts(&sb, oauth);
    }
    if (desc && desc[0]) {
      aid_sb_puts(&sb, " — ");
      aid_sb_puts(&sb, desc);
    }
    char *msg = aid_sb_finish(&sb);
    aid_err_set_oauth(err, AID_ERR_TOKEN, msg, oauth ? oauth : "");
    free(msg);
    aj_free(root);
    free(body_text);
    return -1;
  }
  const char *uri = NULL;
  if (!aj_get_str(root, "request_uri", &uri) || !uri[0]) {
    aj_free(root);
    free(body_text);
    aid_err_set(err, AID_ERR_TOKEN,
                "Pushed authorization request response is missing "
                "\"request_uri\"");
    return -1;
  }
  *request_uri = aid_strdup(uri);
  aj_free(root);
  free(body_text);
  return 0;
}

int aid_client_create_authorization_request(
    AidClient *c, const AidAuthorizationOptions *opts,
    AidAuthorizationRequest *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  if (client_require_open(c, err) != 0) return -1;
  FormBuilder extra;
  memset(&extra, 0, sizeof(extra));
  char *return_to = NULL;
  bool has_max_age = false;
  int64_t max_age = 0;
  if (normalize_auth_options(c, opts, &extra, &return_to, &has_max_age,
                             &max_age, err) != 0) {
    form_free(&extra);
    free(return_to);
    return -1;
  }
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) {
    form_free(&extra);
    free(return_to);
    return -1;
  }
  char *state = NULL, *nonce = NULL, *verifier = NULL, *challenge = NULL;
  if (aid_random_string(c->env_ptr, 32, &state, err) != 0 ||
      aid_random_string(c->env_ptr, 32, &nonce, err) != 0 ||
      aid_create_code_verifier(c->env_ptr, 32, &verifier, err) != 0 ||
      aid_create_code_challenge(verifier, &challenge, err) != 0) {
    free(state);
    free(nonce);
    free(verifier);
    free(challenge);
    form_free(&extra);
    free(return_to);
    aid_discovery_clear(&doc);
    return -1;
  }
  AjValue *tx = aj_new_obj();
  aj_obj_set(tx, "state", aj_new_str(state));
  aj_obj_set(tx, "nonce", aj_new_str(nonce));
  aj_obj_set(tx, "codeVerifier", aj_new_str(verifier));
  aj_obj_set(tx, "redirectUri", aj_new_str(c->redirect_uri));
  aj_obj_set(tx, "createdAt",
             aj_new_num((double)aid_env_now_ms(c->env_ptr)));
  if (has_max_age) aj_obj_set(tx, "maxAgeSeconds", aj_new_num((double)max_age));
  if (return_to && return_to[0])
    aj_obj_set(tx, "returnTo", aj_new_str(return_to));
  char *tx_json = aj_serialize(tx);
  aj_free(tx);
  bool stored = tx_json && c->storage.set &&
                c->storage.set(c->storage.ctx, c->transaction_key, tx_json);
  free(tx_json);
  if (!stored) {
    free(state);
    free(nonce);
    free(verifier);
    free(challenge);
    form_free(&extra);
    free(return_to);
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_STORAGE,
                "Failed to persist authorization transaction");
    return -1;
  }

  FormBuilder params;
  memset(&params, 0, sizeof(params));
  form_add(&params, "response_type", "code");
  form_add(&params, "client_id", c->client_id);
  form_add(&params, "redirect_uri", c->redirect_uri);
  form_add(&params, "scope", c->scope);
  form_add(&params, "state", state);
  form_add(&params, "nonce", nonce);
  form_add(&params, "code_challenge", challenge);
  form_add(&params, "code_challenge_method", "S256");
  for (size_t i = 0; i < extra.count; i++)
    form_add(&params, extra.names[i], extra.values[i]);

  char *auth_url = NULL;
  if (doc.pushed_authorization_request_endpoint &&
      doc.pushed_authorization_request_endpoint[0]) {
    char *request_uri = NULL;
    if (push_authorization_request(c, doc.pushed_authorization_request_endpoint,
                                   &params, &request_uri, err) != 0) {
      form_free(&params);
      free(state);
      free(nonce);
      free(verifier);
      free(challenge);
      form_free(&extra);
      free(return_to);
      aid_discovery_clear(&doc);
      return -1;
    }
    FormBuilder par_params;
    memset(&par_params, 0, sizeof(par_params));
    form_add(&par_params, "client_id", c->client_id);
    form_add(&par_params, "request_uri", request_uri);
    free(request_uri);
    auth_url = build_url_with_params(doc.authorization_endpoint, &par_params,
                                     true);
    form_free(&par_params);
  } else {
    auth_url = build_url_with_params(doc.authorization_endpoint, &params,
                                     false);
  }
  form_free(&params);
  aid_discovery_clear(&doc);
  form_free(&extra);
  free(return_to);

  char *ctx = json_single_kv("issuer", c->issuer);
  client_log(c, "info", "signin.start",
             "Starting authorization code flow with PKCE", ctx);
  free(ctx);

  out->authorization_url = auth_url;
  out->state = state;
  out->nonce = nonce;
  out->code_verifier = verifier;
  out->code_challenge = challenge;
  return 0;
}

void aid_authorization_request_clear(AidAuthorizationRequest *req) {
  if (!req) return;
  free(req->authorization_url);
  free(req->state);
  free(req->nonce);
  free(req->code_verifier);
  free(req->code_challenge);
  memset(req, 0, sizeof(*req));
}

/* ------------------------------------------------------------------ */
/* Transactions                                                       */
/* ------------------------------------------------------------------ */

static void auth_transaction_clear(AuthTransaction *tx) {
  if (!tx) return;
  free(tx->state);
  free(tx->nonce);
  free(tx->code_verifier);
  free(tx->redirect_uri);
  free(tx->return_to);
  memset(tx, 0, sizeof(*tx));
}

static bool load_transaction(AidClient *c, AuthTransaction *out) {
  memset(out, 0, sizeof(*out));
  char *raw = NULL;
  if (!c->storage.get ||
      !c->storage.get(c->storage.ctx, c->transaction_key, &raw) || !raw)
    return false;
  AjValue *root = aj_parse(raw);
  free(raw);
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    if (c->storage.remove)
      c->storage.remove(c->storage.ctx, c->transaction_key);
    return false;
  }
  const char *state = NULL, *nonce = NULL, *verifier = NULL, *redirect = NULL,
             *return_to = NULL;
  double created = 0, max_age_d = 0;
  bool ok = aj_get_str(root, "state", &state) && state[0] &&
            aj_get_str(root, "nonce", &nonce) && nonce[0] &&
            aj_get_str(root, "codeVerifier", &verifier) && verifier[0] &&
            aj_get_str(root, "redirectUri", &redirect) && redirect[0] &&
            aj_get_num(root, "createdAt", &created) && created > 0;
  if (!ok) {
    aj_free(root);
    if (c->storage.remove)
      c->storage.remove(c->storage.ctx, c->transaction_key);
    return false;
  }
  out->state = aid_strdup(state);
  out->nonce = aid_strdup(nonce);
  out->code_verifier = aid_strdup(verifier);
  out->redirect_uri = aid_strdup(redirect);
  out->created_at = (int64_t)created;
  if (aj_get_num(root, "maxAgeSeconds", &max_age_d)) {
    out->has_max_age = true;
    out->max_age = (int64_t)max_age_d;
  }
  if (aj_get_str(root, "returnTo", &return_to) && return_to[0]) {
    char *normalized = NULL;
    AidError err;
    aid_error_init(&err);
    if (aid_normalize_return_to(return_to, redirect,
                                (const char *const *)c->additional_origins,
                                c->n_additional_origins, &normalized,
                                &err) != 0) {
      free(normalized);
      aj_free(root);
      auth_transaction_clear(out);
      if (c->storage.remove)
        c->storage.remove(c->storage.ctx, c->transaction_key);
      return false;
    }
    out->return_to = normalized;
  }
  aj_free(root);
  return true;
}

static void clear_transaction_for_state(AidClient *c, const char *state) {
  AuthTransaction tx;
  if (load_transaction(c, &tx)) {
    if (aid_ct_streq(tx.state, state) && c->storage.remove)
      c->storage.remove(c->storage.ctx, c->transaction_key);
    auth_transaction_clear(&tx);
  }
}

/* ------------------------------------------------------------------ */
/* Callback handling                                                  */
/* ------------------------------------------------------------------ */

int aid_client_handle_callback(AidClient *c, const char *callback_url,
                               AidCallbackResult *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  if (aid_assert_callback_url(callback_url, c->redirect_uri,
                              (const char *const *)c->additional_origins,
                              c->n_additional_origins, err) != 0)
    return -1;
  AidCallbackParams params;
  if (aid_parse_callback(callback_url, &params, err) != 0) return -1;

  int rc = -1;
  AuthTransaction tx;
  bool have_tx = false;
  AidDiscovery doc;
  memset(&doc, 0, sizeof(doc));
  bool have_doc = false;
  AidTokens tokens;
  memset(&tokens, 0, sizeof(tokens));
  bool have_tokens = false;
  char *claims_json = NULL;
  AidUser user;
  memset(&user, 0, sizeof(user));
  bool have_user = false;
  char **algs = NULL;
  size_t n_algs = 0;
  char *proof = NULL;

  if (params.iss && params.iss[0]) {
    char *norm = NULL;
    AidError nerr;
    aid_error_init(&nerr);
    bool iss_ok = aid_normalize_issuer(params.iss, &norm, &nerr) == 0 &&
                  aid_streq(norm, c->issuer);
    free(norm);
    if (!iss_ok) {
      aid_err_set(err, AID_ERR_CALLBACK,
                  "Callback issuer does not match the configured issuer");
      goto done;
    }
  }
  if (params.error && params.error[0] && params.code && params.code[0]) {
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback contains both \"error\" and \"code\"");
    goto done;
  }

  have_tx = load_transaction(c, &tx);
  if (params.error && params.error[0]) {
    if (!have_tx) {
      aid_err_set(err, AID_ERR_CALLBACK,
                  "No authorization transaction found for provider error "
                  "response");
      goto done;
    }
    if (!params.state || !params.state[0] ||
        !aid_ct_streq(tx.state, params.state)) {
      aid_err_set(err, AID_ERR_CALLBACK,
                  "OAuth state mismatch in provider error response");
      goto done;
    }
    clear_transaction_for_state(c, tx.state);
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Authorization error: ");
    aid_sb_puts(&sb, params.error);
    if (params.error_description && params.error_description[0]) {
      aid_sb_puts(&sb, " — ");
      aid_sb_puts(&sb, params.error_description);
    }
    char *msg = aid_sb_finish(&sb);
    aid_err_set_oauth(err, AID_ERR_CALLBACK, msg, params.error);
    free(msg);
    emit_event(c, "error", NULL, NULL, "callback", false, err);
    goto done;
  }

  if ((!params.code || !params.code[0]) ||
      (!params.state || !params.state[0])) {
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback is missing \"code\" or \"state\"");
    goto done;
  }
  if (!have_tx) {
    aid_err_set(err, AID_ERR_CALLBACK,
                "No authorization transaction found — the flow may have "
                "expired or been tampered with");
    goto done;
  }
  {
    int64_t now_ms = aid_env_now_ms(c->env_ptr);
    if (tx.created_at > now_ms ||
        (now_ms - tx.created_at) > c->transaction_ttl_ms) {
      clear_transaction_for_state(c, tx.state);
      aid_err_set(err, AID_ERR_CALLBACK,
                  "Authorization transaction has expired or is invalid");
      goto done;
    }
  }
  if (!aid_ct_streq(tx.state, params.state)) {
    aid_err_set(err, AID_ERR_CALLBACK,
                "OAuth state mismatch or invalid authorization transaction");
    goto done;
  }
  if (!aid_streq(tx.redirect_uri, c->redirect_uri)) {
    clear_transaction_for_state(c, tx.state);
    aid_err_set(err, AID_ERR_CALLBACK,
                "Authorization transaction redirectURI does not match this "
                "client");
    goto done;
  }
  /* From here the transaction is consumed regardless of outcome. */
  clear_transaction_for_state(c, params.state);

  uint64_t epoch_snapshot;
  pthread_mutex_lock(&c->mu);
  epoch_snapshot = c->epoch;
  pthread_mutex_unlock(&c->mu);

  if (client_discovery_get(c, false, &doc, err) != 0) {
    have_doc = true;
    emit_event(c, "error", NULL, NULL, "callback", false, err);
    goto done;
  }
  have_doc = true;

  HeaderBuilder extra_headers;
  memset(&extra_headers, 0, sizeof(extra_headers));
  AidError perr;
  aid_error_init(&perr);
  if (client_dpop_proof(c, "POST", doc.token_endpoint, "", &proof, &perr) == 0 &&
      proof && proof[0])
    headers_add(&extra_headers, "DPoP", proof);

  FormBuilder form;
  memset(&form, 0, sizeof(form));
  form_add(&form, "grant_type", "authorization_code");
  form_add(&form, "code", params.code);
  form_add(&form, "redirect_uri", tx.redirect_uri);
  form_add(&form, "client_id", c->client_id);
  form_add(&form, "code_verifier", tx.code_verifier);
  int trc = post_token_form(c->transport_ptr, c->env_ptr,
                            c->request_timeout_ms, doc.token_endpoint, &form,
                            extra_headers.items, extra_headers.count, "",
                            &tokens, err);
  form_free(&form);
  headers_free(&extra_headers);
  have_tokens = trc == 0;
  if (trc != 0) {
    emit_event(c, "error", NULL, NULL, "callback", false, err);
    goto done;
  }
  if (!tokens.id_token || !tokens.id_token[0]) {
    aid_err_set(err, AID_ERR_TOKEN, "Token response is missing \"id_token\"");
    emit_event(c, "error", NULL, NULL, "callback", false, err);
    goto done;
  }
  if (!doc.jwks_uri || !doc.jwks_uri[0]) {
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"jwks_uri\"");
    goto done;
  }
  if (aid_resolve_signing_algorithms(
          (const char *const *)doc.id_token_signing_alg_values_supported,
          doc.id_token_signing_alg_values_count,
          (const char *const *)c->allowed_algs, c->n_allowed_algs, &algs,
          &n_algs, err) != 0)
    goto done;
  {
    AidVerifyOptions vopts;
    memset(&vopts, 0, sizeof(vopts));
    vopts.id_token = tokens.id_token;
    vopts.jwks_uri = doc.jwks_uri;
    vopts.issuer = doc.issuer;
    vopts.audience = c->client_id;
    vopts.nonce = tx.nonce;
    vopts.nonce_required = true;
    vopts.clock_tolerance_seconds = c->clock_skew_seconds;
    vopts.max_age_seconds = tx.has_max_age ? &tx.max_age : NULL;
    vopts.algorithms = (const char *const *)algs;
    vopts.algorithm_count = n_algs;
    vopts.transport = c->transport_ptr;
    vopts.env = c->env_ptr;
    vopts.timeout_ms = c->request_timeout_ms;
    if (aid_verify_id_token_cached(c->jwks, &vopts, &claims_json, err) != 0) {
      emit_event(c, "error", NULL, NULL, "callback", false, err);
      goto done;
    }
  }
  if (aid_user_from_claims_json(claims_json, &user, err) != 0) goto done;
  have_user = true;
  {
    AjValue *claims = aj_parse(claims_json);
    double at = 0;
    bool has_at = claims && aj_get_num(claims, "auth_time", &at);
    aj_free(claims);
    pthread_mutex_lock(&c->mu);
    if (c->epoch != epoch_snapshot) {
      pthread_mutex_unlock(&c->mu);
      aid_err_set(err, AID_ERR_CALLBACK,
                  "Sign-out occurred while the callback was being processed");
      goto done;
    }
    free(c->verified_id_token);
    c->verified_id_token = aid_strdup(tokens.id_token);
    free(c->verified_claims_json);
    c->verified_claims_json = aid_strdup(claims_json);
    pthread_mutex_unlock(&c->mu);

    AidSession session;
    memset(&session, 0, sizeof(session));
    session.user = user;
    memset(&user, 0, sizeof(user));
    have_user = false;
    session.tokens = tokens;
    memset(&tokens, 0, sizeof(tokens));
    have_tokens = false;
    session.nonce = aid_strdup(tx.nonce);
    if (has_at) {
      session.has_auth_time = true;
      session.auth_time = (int64_t)at;
    }
    session.issuer = aid_strdup(c->issuer);
    session.client_id = aid_strdup(c->client_id);
    if (client_save_session(c, &session, true, err) != 0) {
      aid_session_clear(&session);
      goto done;
    }
    emit_event(c, "login", &session, "redirect", NULL, false, NULL);
    char *ctx = json_single_kv("subject", session.user.sub);
    client_log(c, "info", "callback.completed",
               "Authorization code exchanged and ID token verified", ctx);
    free(ctx);
    out->session = session;
    out->return_to = aid_strdup(tx.return_to ? tx.return_to : "");
    rc = 0;
    goto done;
  }

done:
  if (have_tx) auth_transaction_clear(&tx);
  if (have_doc) aid_discovery_clear(&doc);
  if (have_tokens) aid_tokens_clear(&tokens);
  if (have_user) aid_user_clear(&user);
  free(claims_json);
  free(proof);
  aid_free_string_array(algs, n_algs);
  aid_callback_params_clear(&params);
  if (rc != 0) aid_callback_result_clear(out);
  return rc;
}

void aid_callback_result_clear(AidCallbackResult *result) {
  if (!result) return;
  aid_session_clear(&result->session);
  free(result->return_to);
  memset(result, 0, sizeof(*result));
}

/* ------------------------------------------------------------------ */
/* Session accessors                                                  */
/* ------------------------------------------------------------------ */

int aid_client_get_session(AidClient *c, AidSession *out) {
  return client_get_session_impl(c, out);
}

bool aid_client_is_authenticated(AidClient *c) {
  AidSession s;
  if (!client_get_session_impl(c, &s)) return false;
  bool ok = s.tokens.has_expires_at &&
            aid_env_now_ms(c->env_ptr) < s.tokens.expires_at;
  aid_session_clear(&s);
  return ok;
}

void aid_client_get_auth_state(AidClient *c, AidSessionState *out) {
  memset(out, 0, sizeof(*out));
  pthread_mutex_lock(&c->mu);
  if (c->refresh_inflight &&
      strcmp(c->state.status, AID_STATUS_REFRESHING) == 0) {
    (void)aid_session_state_copy(&c->state, out);
    pthread_mutex_unlock(&c->mu);
    return;
  }
  pthread_mutex_unlock(&c->mu);

  AidSession session;
  bool has = client_get_session_impl(c, &session);
  if (has) {
    pthread_mutex_lock(&c->mu);
    bool failed_same =
        strcmp(c->state.status, AID_STATUS_REFRESH_FAILED) == 0 &&
        c->state.session != NULL &&
        aid_streq(state_access_token(&c->state),
                  session.tokens.access_token) &&
        ((c->state.session->tokens.has_expires_at ==
              session.tokens.has_expires_at) &&
         (!c->state.session->tokens.has_expires_at ||
          c->state.session->tokens.expires_at ==
              session.tokens.expires_at));
    if (failed_same) {
      (void)aid_session_state_copy(&c->state, out);
      pthread_mutex_unlock(&c->mu);
      aid_session_clear(&session);
      return;
    }
    pthread_mutex_unlock(&c->mu);
    (void)client_update_state_from_session(c, &session, out);
    aid_session_clear(&session);
    return;
  }
  (void)client_update_state_from_session(c, NULL, out);
}

uint64_t aid_client_on_auth_state_change(AidClient *c, AidStateCallback cb,
                                         void *ctx) {
  if (!c || !cb) return 0;
  pthread_mutex_lock(&c->mu);
  c->next_listener_id++;
  uint64_t id = c->next_listener_id;
  StateListener *nl = (StateListener *)realloc(
      c->state_listeners, (c->n_state_listeners + 1) * sizeof(StateListener));
  if (!nl) {
    pthread_mutex_unlock(&c->mu);
    return 0;
  }
  c->state_listeners = nl;
  c->state_listeners[c->n_state_listeners].id = id;
  c->state_listeners[c->n_state_listeners].callback = cb;
  c->state_listeners[c->n_state_listeners].ctx = ctx;
  c->n_state_listeners++;
  pthread_mutex_unlock(&c->mu);

  AidSessionState current;
  aid_client_get_auth_state(c, &current);
  cb(ctx, &current);
  aid_session_state_clear(&current);
  schedule_proactive_refresh(c);
  return id;
}

uint64_t aid_client_on(AidClient *c, const char *event_name,
                       AidEventCallback cb, void *ctx) {
  if (!c || !cb || !event_name) return 0;
  pthread_mutex_lock(&c->mu);
  c->next_listener_id++;
  uint64_t id = c->next_listener_id;
  EventListener *nl = (EventListener *)realloc(
      c->event_listeners, (c->n_event_listeners + 1) * sizeof(EventListener));
  if (!nl) {
    pthread_mutex_unlock(&c->mu);
    return 0;
  }
  c->event_listeners = nl;
  c->event_listeners[c->n_event_listeners].id = id;
  c->event_listeners[c->n_event_listeners].event = aid_strdup(event_name);
  c->event_listeners[c->n_event_listeners].callback = cb;
  c->event_listeners[c->n_event_listeners].ctx = ctx;
  c->n_event_listeners++;
  pthread_mutex_unlock(&c->mu);
  return id;
}

void aid_client_unsubscribe_state(AidClient *c, uint64_t subscription_id) {
  if (!c) return;
  pthread_mutex_lock(&c->mu);
  for (size_t i = 0; i < c->n_state_listeners; i++) {
    if (c->state_listeners[i].id == subscription_id) {
      memmove(&c->state_listeners[i], &c->state_listeners[i + 1],
              (c->n_state_listeners - i - 1) * sizeof(StateListener));
      c->n_state_listeners--;
      break;
    }
  }
  pthread_mutex_unlock(&c->mu);
  schedule_proactive_refresh(c);
}

void aid_client_unsubscribe_event(AidClient *c, uint64_t subscription_id) {
  if (!c) return;
  pthread_mutex_lock(&c->mu);
  for (size_t i = 0; i < c->n_event_listeners; i++) {
    if (c->event_listeners[i].id == subscription_id) {
      free(c->event_listeners[i].event);
      memmove(&c->event_listeners[i], &c->event_listeners[i + 1],
              (c->n_event_listeners - i - 1) * sizeof(EventListener));
      c->n_event_listeners--;
      break;
    }
  }
  pthread_mutex_unlock(&c->mu);
}

int aid_client_introspect_session(AidClient *c, AidSessionInfo *out) {
  AidSession session;
  bool has = client_get_session_impl(c, &session);
  AidSessionState state;
  aid_client_get_auth_state(c, &state);
  int rc = aid_introspect_session(has ? &session : NULL, &state, c->issuer,
                                  c->client_id, c->expiry_warning_seconds,
                                  aid_env_now_ms(c->env_ptr), out);
  aid_session_state_clear(&state);
  if (has) aid_session_clear(&session);
  return rc;
}

int aid_client_get_id_token_claims(AidClient *c, char **claims_json_out) {
  *claims_json_out = NULL;
  AidSession session;
  if (!client_get_session_impl(c, &session)) return 0;
  int found = 0;
  if (session.tokens.id_token && session.tokens.id_token[0]) {
    pthread_mutex_lock(&c->mu);
    if (c->verified_id_token && c->verified_claims_json &&
        strcmp(c->verified_id_token, session.tokens.id_token) == 0) {
      *claims_json_out = aid_strdup(c->verified_claims_json);
      found = *claims_json_out != NULL;
    }
    pthread_mutex_unlock(&c->mu);
  }
  aid_session_clear(&session);
  return found;
}

int aid_client_get_verified_id_token_claims(AidClient *c,
                                            char **claims_json_out,
                                            AidError *err) {
  *claims_json_out = NULL;
  AidSession session;
  if (!client_get_session_impl(c, &session)) return 0;
  if (!session.tokens.id_token || !session.tokens.id_token[0]) {
    aid_session_clear(&session);
    return 0;
  }
  char *cached = NULL;
  if (aid_client_get_id_token_claims(c, &cached)) {
    aid_session_clear(&session);
    *claims_json_out = cached;
    return 0;
  }
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) {
    aid_session_clear(&session);
    return rc;
  }
  if (!doc.jwks_uri || !doc.jwks_uri[0]) {
    aid_discovery_clear(&doc);
    aid_session_clear(&session);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"jwks_uri\"");
    return -1;
  }
  char **algs = NULL;
  size_t n_algs = 0;
  rc = aid_resolve_signing_algorithms(
      (const char *const *)doc.id_token_signing_alg_values_supported,
      doc.id_token_signing_alg_values_count,
      (const char *const *)c->allowed_algs, c->n_allowed_algs, &algs, &n_algs,
      err);
  if (rc != 0) {
    aid_discovery_clear(&doc);
    aid_session_clear(&session);
    return rc;
  }
  AidVerifyOptions vopts;
  memset(&vopts, 0, sizeof(vopts));
  vopts.id_token = session.tokens.id_token;
  vopts.jwks_uri = doc.jwks_uri;
  vopts.issuer = doc.issuer;
  vopts.audience = c->client_id;
  vopts.nonce = session.nonce;
  vopts.nonce_required = false;
  vopts.clock_tolerance_seconds = c->clock_skew_seconds;
  vopts.algorithms = (const char *const *)algs;
  vopts.algorithm_count = n_algs;
  vopts.transport = c->transport_ptr;
  vopts.env = c->env_ptr;
  vopts.timeout_ms = c->request_timeout_ms;
  char *claims_json = NULL;
  rc = aid_verify_id_token_cached(c->jwks, &vopts, &claims_json, err);
  aid_free_string_array(algs, n_algs);
  aid_discovery_clear(&doc);
  if (rc != 0) {
    aid_session_clear(&session);
    return rc;
  }
  AjValue *claims = aj_parse(claims_json);
  const char *sub = NULL;
  bool sub_ok = claims && aj_get_str(claims, "sub", &sub) &&
                aid_streq(sub, session.user.sub);
  aj_free(claims);
  if (!sub_ok) {
    free(claims_json);
    aid_session_clear(&session);
    aid_err_set(err, AID_ERR_TOKEN,
                "ID token subject does not match the current session");
    return -1;
  }
  cache_verified_claims(c, session.tokens.id_token, claims_json);
  aid_session_clear(&session);
  *claims_json_out = claims_json;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Refresh (single-flight)                                            */
/* ------------------------------------------------------------------ */

static int client_perform_refresh(AidClient *c, AidSession *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  AidSession session;
  if (!client_get_session_impl(c, &session)) {
    aid_err_set(err, AID_ERR_AUTHENTICATION, "No authenticated session exists");
    return -1;
  }
  pthread_mutex_lock(&c->mu);
  uint64_t epoch_snapshot = c->epoch;
  pthread_mutex_unlock(&c->mu);

  char *prev_rt = aid_strdup(session.tokens.refresh_token ? session.tokens.refresh_token : "");
  if (!prev_rt || !prev_rt[0]) {
    free(prev_rt);
    aid_session_clear(&session);
    client_clear_session(c, "local");
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "The current session does not contain a refresh token");
    return -1;
  }
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) {
    free(prev_rt);
    aid_session_clear(&session);
    return rc;
  }
  if (doc.grant_types_count > 0 &&
      !aid_str_list_contains((const char *const *)doc.grant_types_supported,
                             doc.grant_types_count, "refresh_token")) {
    aid_discovery_clear(&doc);
    free(prev_rt);
    aid_session_clear(&session);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "The identity provider does not advertise refresh_token "
                "support");
    return -1;
  }
  {
    AidSessionState refreshing;
    memset(&refreshing, 0, sizeof(refreshing));
    aid_copy_str(refreshing.status, sizeof(refreshing.status),
                 AID_STATUS_REFRESHING);
    refreshing.session = (AidSession *)calloc(1, sizeof(AidSession));
    if (refreshing.session) (void)aid_session_copy(&session, refreshing.session);
    (void)client_set_state_transfer(c, &refreshing, NULL);
  }

  HeaderBuilder extra_headers;
  memset(&extra_headers, 0, sizeof(extra_headers));
  char *proof = NULL;
  AidError perr;
  aid_error_init(&perr);
  if (client_dpop_proof(c, "POST", doc.token_endpoint, "", &proof, &perr) == 0 &&
      proof && proof[0])
    headers_add(&extra_headers, "DPoP", proof);
  free(proof);
  proof = NULL;

  FormBuilder form;
  memset(&form, 0, sizeof(form));
  form_add(&form, "grant_type", "refresh_token");
  form_add(&form, "refresh_token", prev_rt);
  form_add(&form, "client_id", c->client_id);
  if (session.tokens.scope && session.tokens.scope[0])
    form_add(&form, "scope", session.tokens.scope);

  AidTokens tokens;
  memset(&tokens, 0, sizeof(tokens));
  rc = post_token_form(c->transport_ptr, c->env_ptr, c->request_timeout_ms,
                       doc.token_endpoint, &form, extra_headers.items,
                       extra_headers.count, prev_rt, &tokens, err);
  form_free(&form);
  headers_free(&extra_headers);
  if (rc != 0) {
    bool invalid_grant = err && strcmp(err->oauth_error, "invalid_grant") == 0;
    if (invalid_grant) {
      AidSession concurrent;
      if (client_get_session_impl(c, &concurrent) &&
          aid_streq(concurrent.user.sub, session.user.sub) &&
          (!aid_streq(concurrent.tokens.refresh_token, prev_rt) ||
           !aid_streq(concurrent.tokens.access_token,
                      session.tokens.access_token))) {
        (void)client_update_state_from_session(c, &concurrent, NULL);
        *out = concurrent;
        aid_discovery_clear(&doc);
        free(prev_rt);
        aid_session_clear(&session);
        return 0;
      }
      emit_event(c, "error", NULL, NULL, "refresh", false, err);
      aid_discovery_clear(&doc);
      free(prev_rt);
      aid_session_clear(&session);
      client_clear_session(c, "invalid-grant");
      return -1;
    }
    emit_event(c, "error", NULL, NULL, "refresh", false, err);
    AidSessionState failed;
    memset(&failed, 0, sizeof(failed));
    aid_copy_str(failed.status, sizeof(failed.status),
                 AID_STATUS_REFRESH_FAILED);
    AidSession current;
    if (client_get_session_impl(c, &current)) {
      failed.session = (AidSession *)malloc(sizeof(AidSession));
      if (failed.session) *failed.session = current;
    }
    failed.has_error = true;
    failed.error = *err;
    (void)client_set_state_transfer(c, &failed, NULL);
    aid_discovery_clear(&doc);
    free(prev_rt);
    aid_session_clear(&session);
    return -1;
  }

  AidUser user;
  memset(&user, 0, sizeof(user));
  bool has_user = false;
  if (aid_user_copy(&session.user, &user) == 0) has_user = true;
  bool has_auth_time = session.has_auth_time;
  int64_t auth_time = session.auth_time;

  if (tokens.id_token && tokens.id_token[0]) {
    if (!doc.jwks_uri || !doc.jwks_uri[0]) {
      aid_err_set(err, AID_ERR_DISCOVERY,
                  "Discovery document is missing \"jwks_uri\"");
      goto fail;
    }
    char **algs = NULL;
    size_t n_algs = 0;
    if (aid_resolve_signing_algorithms(
            (const char *const *)doc.id_token_signing_alg_values_supported,
            doc.id_token_signing_alg_values_count,
            (const char *const *)c->allowed_algs, c->n_allowed_algs, &algs,
            &n_algs, err) != 0)
      goto fail;
    AidVerifyOptions vopts;
    memset(&vopts, 0, sizeof(vopts));
    vopts.id_token = tokens.id_token;
    vopts.jwks_uri = doc.jwks_uri;
    vopts.issuer = doc.issuer;
    vopts.audience = c->client_id;
    vopts.nonce = session.nonce;
    vopts.nonce_required = false;
    vopts.clock_tolerance_seconds = c->clock_skew_seconds;
    vopts.algorithms = (const char *const *)algs;
    vopts.algorithm_count = n_algs;
    vopts.transport = c->transport_ptr;
    vopts.env = c->env_ptr;
    vopts.timeout_ms = c->request_timeout_ms;
    char *claims_json = NULL;
    rc = aid_verify_id_token_cached(c->jwks, &vopts, &claims_json, err);
    aid_free_string_array(algs, n_algs);
    if (rc != 0) goto fail;
    AjValue *claims = aj_parse(claims_json);
    const char *sub = NULL;
    bool sub_ok = claims && aj_get_str(claims, "sub", &sub) &&
                  aid_streq(sub, session.user.sub);
    if (!sub_ok) {
      aj_free(claims);
      free(claims_json);
      aid_err_set(err, AID_ERR_TOKEN,
                  "Refreshed ID token subject does not match the current "
                  "session");
      goto fail;
    }
    double at;
    if (aj_get_num(claims, "auth_time", &at)) {
      has_auth_time = true;
      auth_time = (int64_t)at;
    }
    aj_free(claims);
    AidUser verified_user;
    memset(&verified_user, 0, sizeof(verified_user));
    if (aid_user_from_claims_json(claims_json, &verified_user, err) != 0) {
      free(claims_json);
      goto fail;
    }
    aid_user_clear(&user);
    user = verified_user;
    has_user = true;
    cache_verified_claims(c, tokens.id_token, claims_json);
    free(claims_json);
  } else if (session.tokens.id_token && session.tokens.id_token[0]) {
    free(tokens.id_token);
    tokens.id_token = aid_strdup(session.tokens.id_token);
  }

  {
    pthread_mutex_lock(&c->mu);
    bool epoch_changed = c->epoch != epoch_snapshot;
    pthread_mutex_unlock(&c->mu);
    if (epoch_changed) {
      aid_err_set(err, AID_ERR_AUTHENTICATION,
                  "Session ended while token refresh was in progress");
      goto fail;
    }
  }

  {
    AidSession refreshed;
    memset(&refreshed, 0, sizeof(refreshed));
    refreshed.user = user;
    memset(&user, 0, sizeof(user));
    has_user = false;
    refreshed.tokens = tokens;
    memset(&tokens, 0, sizeof(tokens));
    refreshed.nonce = aid_strdup(session.nonce ? session.nonce : "");
    if (!session.nonce || !session.nonce[0]) {
      free(refreshed.nonce);
      refreshed.nonce = NULL;
    }
    refreshed.has_auth_time = has_auth_time;
    refreshed.auth_time = auth_time;
    refreshed.issuer = aid_strdup(c->issuer);
    refreshed.client_id = aid_strdup(c->client_id);
    if (client_save_session(c, &refreshed, false, err) != 0) {
      aid_session_clear(&refreshed);
      goto fail;
    }
    bool did_rotate = refreshed.tokens.refresh_token &&
                      refreshed.tokens.refresh_token[0] &&
                      !aid_streq(refreshed.tokens.refresh_token, prev_rt);
    emit_event(c, "refresh", &refreshed, NULL, NULL, did_rotate, NULL);
    *out = refreshed;
    aid_discovery_clear(&doc);
    free(prev_rt);
    aid_session_clear(&session);
    return 0;
  }

fail:
  if (has_user) aid_user_clear(&user);
  aid_tokens_clear(&tokens);
  aid_discovery_clear(&doc);
  free(prev_rt);
  aid_session_clear(&session);
  return -1;
}

int aid_client_refresh(AidClient *c, AidSession *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  aid_error_init(err);
  pthread_mutex_lock(&c->mu);
  if (c->refresh_inflight) {
    while (c->refresh_inflight)
      pthread_cond_wait(&c->refresh_cond, &c->mu);
    bool has_session = c->refresh_result_has_session;
    bool has_error = c->refresh_result_has_error;
    AidError stored_error = c->refresh_result_error;
    AidSession stored;
    memset(&stored, 0, sizeof(stored));
    int rc = -1;
    if (has_session && aid_session_copy(&c->refresh_result_session, &stored) == 0)
      rc = 0;
    pthread_mutex_unlock(&c->mu);
    if (rc == 0) {
      *out = stored;
      return 0;
    }
    if (has_error && err) *err = stored_error;
    aid_session_clear(&stored);
    return -1;
  }
  c->refresh_inflight = true;
  pthread_mutex_unlock(&c->mu);

  AidSession result;
  AidError result_err;
  aid_error_init(&result_err);
  int rc = client_perform_refresh(c, &result, &result_err);

  pthread_mutex_lock(&c->mu);
  aid_session_clear(&c->refresh_result_session);
  memset(&c->refresh_result_session, 0, sizeof(AidSession));
  c->refresh_result_has_session = false;
  c->refresh_result_has_error = false;
  if (rc == 0) {
    (void)aid_session_copy(&result, &c->refresh_result_session);
    c->refresh_result_has_session = true;
  } else {
    c->refresh_result_error = result_err;
    c->refresh_result_has_error = true;
  }
  c->refresh_inflight = false;
  pthread_cond_broadcast(&c->refresh_cond);
  pthread_mutex_unlock(&c->mu);

  if (rc == 0) {
    *out = result;
    return 0;
  }
  if (err) *err = result_err;
  return -1;
}

int aid_client_get_valid_access_token(AidClient *c,
                                      const int64_t *leeway_seconds,
                                      char **out_token, AidError *err) {
  *out_token = NULL;
  int64_t leeway = c->leeway_seconds;
  if (leeway_seconds) {
    if (*leeway_seconds < 0) {
      aid_err_set(err, AID_ERR_CONFIGURATION,
                  "leewaySeconds must be non-negative");
      return -1;
    }
    leeway = *leeway_seconds;
  }
  AidSession session;
  if (!client_get_session_impl(c, &session)) {
    *out_token = aid_strdup("");
    return 0;
  }
  if (!aid_should_refresh_token(&session.tokens, leeway,
                                c->unknown_expiry_interval_ms,
                                aid_env_now_ms(c->env_ptr))) {
    *out_token = aid_strdup(session.tokens.access_token
                                ? session.tokens.access_token
                                : "");
    aid_session_clear(&session);
    return *out_token ? 0 : -1;
  }
  if (!session.tokens.refresh_token || !session.tokens.refresh_token[0]) {
    aid_session_clear(&session);
    client_clear_session(c, "local");
    *out_token = aid_strdup("");
    return 0;
  }
  aid_session_clear(&session);
  AidSession refreshed;
  int rc = aid_client_refresh(c, &refreshed, err);
  if (rc != 0) return rc;
  *out_token = aid_strdup(refreshed.tokens.access_token
                              ? refreshed.tokens.access_token
                              : "");
  aid_session_clear(&refreshed);
  return *out_token ? 0 : -1;
}

int aid_client_recover_session(AidClient *c, AidSession *out) {
  memset(out, 0, sizeof(*out));
  AidSession session;
  if (!client_get_session_impl(c, &session)) {
    (void)client_update_state_from_session(c, NULL, NULL);
    return 0;
  }
  if (!aid_should_refresh_token(&session.tokens, c->leeway_seconds,
                                c->unknown_expiry_interval_ms,
                                aid_env_now_ms(c->env_ptr))) {
    (void)client_update_state_from_session(c, &session, NULL);
    *out = session;
    return 1;
  }
  if (!session.tokens.refresh_token || !session.tokens.refresh_token[0]) {
    (void)client_update_state_from_session(c, &session, NULL);
    aid_session_clear(&session);
    return 0;
  }
  aid_session_clear(&session);
  AidSession refreshed;
  AidError err;
  aid_error_init(&err);
  if (aid_client_refresh(c, &refreshed, &err) != 0) {
    emit_event(c, "error", NULL, NULL, "recovery", false, &err);
    return 0;
  }
  *out = refreshed;
  return 1;
}

/* ------------------------------------------------------------------ */
/* UserInfo profile                                                   */
/* ------------------------------------------------------------------ */

static const char *current_token_type_of(const AidSession *s) {
  if (s && s->tokens.token_type && s->tokens.token_type[0])
    return s->tokens.token_type;
  return "Bearer";
}

static int client_perform_fetch_profile(AidClient *c,
                                        const AidSession *session,
                                        AidUser *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) return rc;
  if (!doc.userinfo_endpoint || !doc.userinfo_endpoint[0]) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_PROFILE,
                "The identity provider does not advertise "
                "userinfo_endpoint");
    return -1;
  }
  char *token = NULL;
  rc = aid_client_get_valid_access_token(c, NULL, &token, err);
  if (rc != 0 || !token || !token[0]) {
    free(token);
    aid_discovery_clear(&doc);
    if (rc == 0)
      aid_err_set(err, AID_ERR_AUTHENTICATION,
                  "No usable access token for UserInfo request");
    return -1;
  }
  AidSession current;
  bool has_current = client_get_session_impl(c, &current);
  const char *token_type = current_token_type_of(has_current ? &current : NULL);
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  char *proof = NULL;
  bool bound = aid_is_dpop_bound_token(token_type);
  AidError perr;
  aid_error_init(&perr);
  if (bound && c->dpop_enabled &&
      client_dpop_proof(c, "GET", doc.userinfo_endpoint, token, &proof,
                        &perr) == 0 &&
      proof && proof[0]) {
    AidSb ab;
    aid_sb_init(&ab);
    aid_sb_puts(&ab, "DPoP ");
    aid_sb_puts(&ab, token);
    char *authz = aid_sb_finish(&ab);
    headers_add(&hb, "Authorization", authz);
    free(authz);
    headers_add(&hb, "DPoP", proof);
  } else {
    AidSb ab;
    aid_sb_init(&ab);
    aid_sb_puts(&ab, aid_authorization_scheme(token_type));
    aid_sb_putc(&ab, ' ');
    aid_sb_puts(&ab, token);
    char *authz = aid_sb_finish(&ab);
    headers_add(&hb, "Authorization", authz);
    free(authz);
  }
  free(proof);
  headers_add(&hb, "Accept", "application/json");
  if (has_current) aid_session_clear(&current);
  free(token);
  token = NULL;

  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  rc = aid_http_do(c->env_ptr, c->transport_ptr, "GET", doc.userinfo_endpoint,
                   hb.items, hb.count, NULL, 0, c->request_timeout_ms,
                   AID_DEFAULT_MAX_RESPONSE_BYTES, c->max_retries, &resp,
                   &herr);
  headers_free(&hb);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_PROFILE, "UserInfo request failed", cause);
    free(cause);
    err->retryable = true;
    aid_discovery_clear(&doc);
    return -1;
  }
  if (resp.status == 401 || resp.status == 403) {
    aid_err_setf(err, AID_ERR_AUTHENTICATION,
                 "UserInfo rejected the access token (HTTP %d)", resp.status);
    aid_http_response_clear(&resp);
    aid_discovery_clear(&doc);
    return -1;
  }
  if (resp.status < 200 || resp.status >= 300) {
    aid_err_setf(err, AID_ERR_PROFILE, "UserInfo failed: HTTP %d", resp.status);
    err->retryable = aid_is_retryable_status(resp.status);
    aid_http_response_clear(&resp);
    aid_discovery_clear(&doc);
    return -1;
  }
  char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
  aid_http_response_clear(&resp);
  AjValue *payload = body_text ? aj_parse(body_text) : NULL;
  if (!payload || payload->type != AJ_OBJ) {
    aj_free(payload);
    aid_err_set(err, AID_ERR_PROFILE, "UserInfo response was not valid JSON");
    free(body_text);
    aid_discovery_clear(&doc);
    return -1;
  }
  const char *sub = NULL;
  if (!aj_get_str(payload, "sub", &sub) || !sub[0]) {
    aj_free(payload);
    aid_err_set(err, AID_ERR_PROFILE,
                "UserInfo response is missing \"sub\"");
    free(body_text);
    aid_discovery_clear(&doc);
    return -1;
  }
  if (!aid_streq(sub, session->user.sub)) {
    aj_free(payload);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "UserInfo subject does not match the current session");
    free(body_text);
    aid_discovery_clear(&doc);
    return -1;
  }
  aj_free(payload);
  AidUser user;
  memset(&user, 0, sizeof(user));
  if (aid_user_from_claims_json(body_text, &user, err) != 0) {
    free(body_text);
    aid_discovery_clear(&doc);
    return -1;
  }
  free(body_text);
  aid_discovery_clear(&doc);

  AidSession latest;
  bool has_latest = client_get_session_impl(c, &latest);
  const AidSession *effective = has_latest ? &latest : session;
  if (!aid_streq(effective->user.sub, user.sub)) {
    if (has_latest) aid_session_clear(&latest);
    aid_user_clear(&user);
    aid_err_set(err, AID_ERR_PROFILE,
                "Session subject changed while profile request was in "
                "flight");
    return -1;
  }
  AidSession updated;
  memset(&updated, 0, sizeof(updated));
  updated.user = user;
  memset(&user, 0, sizeof(user));
  if (aid_tokens_copy(&effective->tokens, &updated.tokens) != 0) {
    if (has_latest) aid_session_clear(&latest);
    aid_user_clear(&updated.user);
    aid_err_set(err, AID_ERR_PROFILE, "Out of memory");
    return -1;
  }
  updated.nonce = aid_strdup(effective->nonce ? effective->nonce : "");
  if (!effective->nonce || !effective->nonce[0]) {
    free(updated.nonce);
    updated.nonce = NULL;
  }
  updated.has_auth_time = effective->has_auth_time;
  updated.auth_time = effective->auth_time;
  if (has_latest) aid_session_clear(&latest);
  if (client_save_session(c, &updated, false, err) != 0) {
    aid_session_clear(&updated);
    return -1;
  }
  *out = updated.user;
  updated.user.sub = NULL;
  memset(&updated.user, 0, sizeof(AidUser));
  aid_session_clear(&updated);
  return 0;
}

int aid_client_fetch_user_profile(AidClient *c, bool use_cached_session,
                                  AidUser *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  aid_error_init(err);
  AidSession session;
  if (!client_get_session_impl(c, &session)) {
    aid_err_set(err, AID_ERR_AUTHENTICATION, "No authenticated session exists");
    return -1;
  }
  if (use_cached_session) {
    int rc = aid_user_copy(&session.user, out);
    aid_session_clear(&session);
    if (rc != 0) aid_err_set(err, AID_ERR_PROFILE, "Out of memory");
    return rc;
  }
  pthread_mutex_lock(&c->mu);
  if (c->profile_inflight) {
    while (c->profile_inflight)
      pthread_cond_wait(&c->profile_cond, &c->mu);
    bool has_user = c->profile_result_has_user;
    bool has_error = c->profile_result_has_error;
    AidError stored_error = c->profile_result_error;
    AidUser stored;
    memset(&stored, 0, sizeof(stored));
    int rc = -1;
    if (has_user && aid_user_copy(&c->profile_result_user, &stored) == 0)
      rc = 0;
    pthread_mutex_unlock(&c->mu);
    if (rc == 0) {
      *out = stored;
      aid_session_clear(&session);
      return 0;
    }
    if (has_error && err) *err = stored_error;
    aid_user_clear(&stored);
    aid_session_clear(&session);
    return -1;
  }
  c->profile_inflight = true;
  pthread_mutex_unlock(&c->mu);

  AidUser result;
  memset(&result, 0, sizeof(result));
  AidError result_err;
  aid_error_init(&result_err);
  int rc = client_perform_fetch_profile(c, &session, &result, &result_err);
  aid_session_clear(&session);

  pthread_mutex_lock(&c->mu);
  aid_user_clear(&c->profile_result_user);
  memset(&c->profile_result_user, 0, sizeof(AidUser));
  c->profile_result_has_user = false;
  c->profile_result_has_error = false;
  if (rc == 0) {
    (void)aid_user_copy(&result, &c->profile_result_user);
    c->profile_result_has_user = true;
  } else {
    c->profile_result_error = result_err;
    c->profile_result_has_error = true;
  }
  c->profile_inflight = false;
  pthread_cond_broadcast(&c->profile_cond);
  pthread_mutex_unlock(&c->mu);

  if (rc == 0) {
    *out = result;
    return 0;
  }
  if (err) *err = result_err;
  return -1;
}

/* ------------------------------------------------------------------ */
/* Sign-out                                                           */
/* ------------------------------------------------------------------ */

static void set_last_sign_out_revoked(AidClient *c, bool v) {
  pthread_mutex_lock(&c->mu);
  c->last_sign_out_revoked = v;
  pthread_mutex_unlock(&c->mu);
}

bool aid_client_last_sign_out_revoked(const AidClient *client) {
  AidClient *c = (AidClient *)client;
  if (!c) return false;
  pthread_mutex_lock(&c->mu);
  bool v = c->last_sign_out_revoked;
  pthread_mutex_unlock(&c->mu);
  return v;
}

int aid_client_sign_out(AidClient *c, const AidSignOutOptions *opts,
                        char **out_redirect_url, AidError *err) {
  *out_redirect_url = NULL;
  const char *redirect_to = opts ? opts->redirect_to : NULL;
  bool revoke = !(opts && opts->revoke) || *opts->revoke;
  (void)aid_client_cancel_device_authorization(c);
  AidSession session;
  bool has_session = client_get_session_impl(c, &session);
  client_clear_session(c, "local");
  if (c->storage.remove)
    c->storage.remove(c->storage.ctx, c->transaction_key);

  char *safe_redirect = aid_strdup("");
  if (redirect_to && redirect_to[0]) {
    free(safe_redirect);
    safe_redirect = NULL;
    if (aid_validate_post_logout_redirect(
            redirect_to, c->redirect_uri,
            (const char *const *)c->additional_origins,
            c->n_additional_origins, &safe_redirect, err) != 0) {
      if (has_session) aid_session_clear(&session);
      return -1;
    }
  }

  set_last_sign_out_revoked(c, false);
  char *end_session = aid_strdup("");
  AidDiscovery doc;
  if (client_discovery_get(c, false, &doc, err) == 0) {
    if (revoke && doc.revocation_endpoint && doc.revocation_endpoint[0] &&
        has_session && session.tokens.refresh_token &&
        session.tokens.refresh_token[0]) {
      HeaderBuilder hb;
      memset(&hb, 0, sizeof(hb));
      headers_add(&hb, "Content-Type", "application/x-www-form-urlencoded");
      char *proof = NULL;
      AidError perr;
      aid_error_init(&perr);
      if (client_dpop_proof(c, "POST", doc.revocation_endpoint, "", &proof,
                            &perr) == 0 &&
          proof && proof[0])
        headers_add(&hb, "DPoP", proof);
      free(proof);
      FormBuilder form;
      memset(&form, 0, sizeof(form));
      form_add(&form, "token", session.tokens.refresh_token);
      form_add(&form, "client_id", c->client_id);
      form_add(&form, "token_type_hint", "refresh_token");
      char *body = form_encode(&form);
      form_free(&form);
      AidHttpResponse resp;
      AidError herr;
      aid_error_init(&herr);
      int rc = aid_http_do(c->env_ptr, c->transport_ptr, "POST",
                           doc.revocation_endpoint, hb.items, hb.count,
                           (const uint8_t *)body, body ? strlen(body) : 0,
                           c->request_timeout_ms,
                           AID_MAX_TOKEN_RESPONSE_BYTES, 0, &resp, &herr);
      headers_free(&hb);
      free(body);
      if (rc == 0) {
        if (resp.status >= 200 && resp.status < 300)
          set_last_sign_out_revoked(c, true);
        aid_http_response_clear(&resp);
      }
    }
    free(end_session);
    end_session = aid_strdup(doc.end_session_endpoint ? doc.end_session_endpoint : "");
    aid_discovery_clear(&doc);
  }

  if (end_session && end_session[0]) {
    FormBuilder params;
    memset(&params, 0, sizeof(params));
    if (has_session && session.tokens.id_token && session.tokens.id_token[0])
      form_add(&params, "id_token_hint", session.tokens.id_token);
    if (safe_redirect && safe_redirect[0])
      form_add(&params, "post_logout_redirect_uri", safe_redirect);
    *out_redirect_url =
        build_url_with_params(end_session, &params, true);
    form_free(&params);
    free(end_session);
    free(safe_redirect);
    if (has_session) aid_session_clear(&session);
    if (!*out_redirect_url) {
      aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
      return -1;
    }
    return 0;
  }
  free(end_session);
  *out_redirect_url = safe_redirect;
  if (has_session) aid_session_clear(&session);
  return *out_redirect_url ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* ValidateConfiguration                                              */
/* ------------------------------------------------------------------ */

int aid_client_validate_configuration(AidClient *c, AidConfigReport *out,
                                      AidError *err) {
  (void)err;
  validate_config_fields(c->raw_issuer, c->raw_client_id, c->raw_redirect_uri,
                         c->raw_prefix, c->raw_max_retries,
                         c->raw_refresh_ahead, c->raw_clock_skew,
                         (const char *const *)c->raw_allowed_algs,
                         c->n_raw_allowed_algs, out);
  AidDiscovery doc;
  AidError derr;
  aid_error_init(&derr);
  if (client_discovery_get(c, true, &doc, &derr) != 0) {
    char *msg = aid_strerror_dup(&derr);
    report_add(out, "discovery", "fail", msg);
    free(msg);
    summarize_report(out);
    return 0;
  }
  {
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Discovery succeeded for ");
    aid_sb_puts(&sb, doc.issuer ? doc.issuer : "");
    char *msg = aid_sb_finish(&sb);
    report_add(out, "discovery", "pass", msg);
    free(msg);
  }
  if (doc.code_challenge_methods_count == 0 ||
      aid_str_list_contains(
          (const char *const *)doc.code_challenge_methods_supported,
          doc.code_challenge_methods_count, "S256")) {
    report_add(out, "pkce-s256", "pass", "S256 PKCE supported.");
  } else {
    report_add(out, "pkce-s256", "fail",
               "Provider does not advertise S256 PKCE.");
  }
  if (doc.jwks_uri && doc.jwks_uri[0]) {
    report_add(out, "jwks", "pass", "JWKS endpoint present.");
  } else {
    report_add(out, "jwks", "fail",
               "Discovery document is missing jwks_uri.");
  }
  {
    char **resolved = NULL;
    size_t n_resolved = 0;
    AidError rerr;
    aid_error_init(&rerr);
    if (aid_resolve_signing_algorithms(
            (const char *const *)doc.id_token_signing_alg_values_supported,
            doc.id_token_signing_alg_values_count,
            (const char *const *)c->allowed_algs, c->n_allowed_algs, &resolved,
            &n_resolved, &rerr) != 0) {
      char *msg = aid_strerror_dup(&rerr);
      report_add(out, "signing-algorithm", "fail", msg);
      free(msg);
    } else {
      aid_free_string_array(resolved, n_resolved);
      report_add(out, "signing-algorithm", "pass",
                 "Accepted asymmetric signing algorithm advertised.");
    }
  }
  aid_discovery_clear(&doc);
  summarize_report(out);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Authorized request helper                                          */
/* ------------------------------------------------------------------ */

static int client_authorization_header(AidClient *c, const char *method,
                                       const char *url, const char *token,
                                       bool set_dpop_header,
                                       HeaderBuilder *hb, char **value_out) {
  const char *token_type = "Bearer";
  AidSession session;
  bool has = client_get_session_impl(c, &session);
  if (has) token_type = current_token_type_of(&session);
  char *proof = NULL;
  AidError perr;
  aid_error_init(&perr);
  bool bound = aid_is_dpop_bound_token(token_type);
  if (bound && c->dpop_enabled &&
      client_dpop_proof(c, method, url, token, &proof, &perr) == 0 &&
      proof && proof[0]) {
    if (set_dpop_header) headers_add(hb, "DPoP", proof);
  }
  free(proof);
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, aid_authorization_scheme(token_type));
  aid_sb_putc(&sb, ' ');
  aid_sb_puts(&sb, token ? token : "");
  *value_out = aid_sb_finish(&sb);
  if (has) aid_session_clear(&session);
  return *value_out ? 0 : -1;
}

int aid_client_authorized_request(
    AidClient *c, const char *method, const char *url,
    const AidHeader *headers, size_t header_count, const uint8_t *body,
    size_t body_len, const char *const *allowed_origins,
    size_t allowed_origins_count, AidHttpResponse *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  /* Build the origin allowlist. */
  char **origins = NULL;
  size_t n_origins = 0;
  if (allowed_origins_count == 0) {
    AidUrl u;
    if (aid_url_parse(c->redirect_uri, &u)) {
      origins = (char **)calloc(1, sizeof(char *));
      if (origins) {
        origins[0] = aid_url_origin(&u);
        n_origins = 1;
      }
    }
    aid_url_clear(&u);
  } else {
    origins = (char **)calloc(allowed_origins_count, sizeof(char *));
    if (origins) {
      for (size_t i = 0; i < allowed_origins_count; i++) {
        AidUrl u;
        if (aid_url_parse(allowed_origins[i] ? allowed_origins[i] : "", &u) &&
            u.scheme && u.scheme[0] && u.host && u.host[0]) {
          origins[n_origins++] = aid_url_origin(&u);
        }
        aid_url_clear(&u);
      }
    }
  }

  AidUrl target;
  bool origin_allowed = false;
  if (aid_url_parse(url, &target)) {
    char *origin = aid_url_origin(&target);
    for (size_t i = 0; i < n_origins; i++) {
      if (aid_streq(origin, origins[i])) origin_allowed = true;
    }
    free(origin);
  }
  aid_url_clear(&target);
  aid_free_str_array(origins, n_origins);

  /* Copy caller headers. */
  HeaderBuilder base;
  memset(&base, 0, sizeof(base));
  for (size_t i = 0; i < header_count; i++)
    headers_add(&base, headers[i].name, headers[i].value);

  if (!origin_allowed) {
    int rc = aid_http_do(c->env_ptr, c->transport_ptr, method, url, base.items,
                         base.count, body, body_len, c->request_timeout_ms,
                         AID_DEFAULT_MAX_RESPONSE_BYTES, 0, out, err);
    headers_free(&base);
    return rc;
  }
  char *token = NULL;
  if (aid_client_get_valid_access_token(c, NULL, &token, err) != 0 ||
      !token || !token[0]) {
    free(token);
    int rc = aid_http_do(c->env_ptr, c->transport_ptr, method, url, base.items,
                         base.count, body, body_len, c->request_timeout_ms,
                         AID_DEFAULT_MAX_RESPONSE_BYTES, 0, out, err);
    headers_free(&base);
    return rc;
  }
  HeaderBuilder first;
  memset(&first, 0, sizeof(first));
  for (size_t i = 0; i < base.count; i++)
    headers_add(&first, base.items[i].name, base.items[i].value);
  char *authz = NULL;
  (void)client_authorization_header(c, method, url, token, true, &first,
                                    &authz);
  headers_set(&first, "Authorization", authz ? authz : "");
  free(authz);
  AidHttpResponse resp;
  int rc = aid_http_do(c->env_ptr, c->transport_ptr, method, url, first.items,
                       first.count, body, body_len, c->request_timeout_ms,
                       AID_DEFAULT_MAX_RESPONSE_BYTES, 0, &resp, err);
  headers_free(&first);
  if (rc != 0) {
    free(token);
    headers_free(&base);
    return rc;
  }
  if (resp.status != 401) {
    *out = resp;
    free(token);
    headers_free(&base);
    return 0;
  }
  AidSession refreshed;
  AidError rerr;
  aid_error_init(&rerr);
  int rrc = aid_client_refresh(c, &refreshed, &rerr);
  if (rrc != 0 || !refreshed.tokens.access_token ||
      !refreshed.tokens.access_token[0] ||
      aid_streq(refreshed.tokens.access_token, token)) {
    if (rrc == 0) aid_session_clear(&refreshed);
    *out = resp;
    free(token);
    headers_free(&base);
    return 0;
  }
  aid_http_response_clear(&resp);
  HeaderBuilder retry;
  memset(&retry, 0, sizeof(retry));
  for (size_t i = 0; i < base.count; i++)
    headers_add(&retry, base.items[i].name, base.items[i].value);
  char *authz2 = NULL;
  (void)client_authorization_header(c, method, url,
                                    refreshed.tokens.access_token, true,
                                    &retry, &authz2);
  headers_set(&retry, "Authorization", authz2 ? authz2 : "");
  free(authz2);
  aid_session_clear(&refreshed);
  free(token);
  rc = aid_http_do(c->env_ptr, c->transport_ptr, method, url, retry.items,
                   retry.count, body, body_len, c->request_timeout_ms,
                   AID_DEFAULT_MAX_RESPONSE_BYTES, 0, out, err);
  headers_free(&retry);
  headers_free(&base);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Device authorization grant                                         */
/* ------------------------------------------------------------------ */

#define DEVICE_GRANT_TYPE "urn:ietf:params:oauth:grant-type:device_code"

int aid_client_request_device_authorization(AidClient *c,
                                            AidDeviceAuthorization *out,
                                            AidError *err) {
  memset(out, 0, sizeof(*out));
  if (client_require_open(c, err) != 0) return -1;
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) return rc;
  if (!doc.device_authorization_endpoint ||
      !doc.device_authorization_endpoint[0]) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing "
                "\"device_authorization_endpoint\"");
    return -1;
  }
  FormBuilder form;
  memset(&form, 0, sizeof(form));
  form_add(&form, "client_id", c->client_id);
  form_add(&form, "scope", c->scope);
  char *body = form_encode(&form);
  form_free(&form);
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  headers_add(&hb, "Content-Type", "application/x-www-form-urlencoded");
  headers_add(&hb, "Accept", "application/json");
  char *proof = NULL;
  AidError perr;
  aid_error_init(&perr);
  if (client_dpop_proof(c, "POST", doc.device_authorization_endpoint, "",
                        &proof, &perr) == 0 &&
      proof && proof[0])
    headers_add(&hb, "DPoP", proof);
  free(proof);

  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  rc = aid_http_do(c->env_ptr, c->transport_ptr, "POST",
                   doc.device_authorization_endpoint, hb.items, hb.count,
                   (const uint8_t *)body, body ? strlen(body) : 0,
                   c->request_timeout_ms, AID_MAX_TOKEN_RESPONSE_BYTES, 0,
                   &resp, &herr);
  headers_free(&hb);
  free(body);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_TOKEN,
                      "Device authorization request failed", cause);
    free(cause);
    aid_discovery_clear(&doc);
    return -1;
  }
  char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
  int status = resp.status;
  aid_http_response_clear(&resp);
  aid_discovery_clear(&doc);
  AjValue *root = body_text ? aj_parse(body_text) : NULL;
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response was not valid JSON");
    free(body_text);
    return -1;
  }
  if (status < 200 || status >= 300) {
    const char *oauth = NULL, *desc = NULL;
    (void)aj_get_str(root, "error", &oauth);
    (void)aj_get_str(root, "error_description", &desc);
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_puts(&sb, "Device authorization error");
    if (oauth && oauth[0]) {
      aid_sb_puts(&sb, ": ");
      aid_sb_puts(&sb, oauth);
    }
    if (desc && desc[0]) {
      aid_sb_puts(&sb, " — ");
      aid_sb_puts(&sb, desc);
    }
    char *msg = aid_sb_finish(&sb);
    aid_err_set_oauth(err, AID_ERR_TOKEN, msg, oauth ? oauth : "");
    free(msg);
    aj_free(root);
    free(body_text);
    return -1;
  }
  rc = parse_device_authorization_obj(root, aid_env_now_ms(c->env_ptr), out,
                                      err);
  aj_free(root);
  free(body_text);
  return rc;
}

bool aid_client_cancel_device_authorization(AidClient *c) {
  if (!c) return false;
  pthread_mutex_lock(&c->device_mu);
  if (!c->device_polling) {
    pthread_mutex_unlock(&c->device_mu);
    return false;
  }
  c->device_polling = false;
  c->device_epoch++;
  c->device_cancel_requested = true;
  pthread_mutex_unlock(&c->device_mu);
  return true;
}

static bool device_poll_current(AidClient *c, uint64_t epoch) {
  pthread_mutex_lock(&c->device_mu);
  bool current = c->device_epoch == epoch && c->device_polling && !c->closed &&
                 !c->device_cancel_requested;
  pthread_mutex_unlock(&c->device_mu);
  return current;
}

int aid_client_poll_device_token(AidClient *c, const AidDeviceAuthorization *auth,
                                 const AidDevicePollOptions *opts,
                                 AidSession *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  aid_error_init(err);
  if (client_require_open(c, err) != 0) return -1;
  if (!auth || !auth->device_code || !auth->device_code[0]) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "Device authorization is missing its device code");
    return -1;
  }
  uint64_t my_epoch;
  pthread_mutex_lock(&c->device_mu);
  if (c->device_polling) {
    pthread_mutex_unlock(&c->device_mu);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "A device authorization poll is already in progress");
    return -1;
  }
  c->device_polling = true;
  c->device_cancel_requested = false;
  c->device_epoch++;
  my_epoch = c->device_epoch;
  pthread_mutex_unlock(&c->device_mu);

  int rc = -1;
  double interval = auth->interval_seconds;
  if (opts && opts->interval_seconds > 0) interval = opts->interval_seconds;
  if (interval <= 0) interval = 5.0;
  int64_t expires_at = auth->expires_at;
  AidDevicePollCallback on_poll = opts ? opts->on_poll : NULL;
  void *on_poll_ctx = opts ? opts->on_poll_ctx : NULL;

  AidDiscovery doc;
  memset(&doc, 0, sizeof(doc));
  if (client_discovery_get(c, false, &doc, err) != 0) goto cleanup;
  if (!doc.token_endpoint || !doc.token_endpoint[0]) {
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"token_endpoint\"");
    goto cleanup;
  }

  for (;;) {
    if (!device_poll_current(c, my_epoch)) {
      aid_err_set(err, AID_ERR_NETWORK, "Device poll cancelled");
      goto cleanup;
    }
    if (expires_at > 0 && aid_env_now_ms(c->env_ptr) >= expires_at) {
      aid_err_set_oauth(err, AID_ERR_TOKEN,
                        "Device code expired before approval",
                        "expired_token");
      goto cleanup;
    }
    if (on_poll) {
      AidDevicePollUpdate upd;
      memset(&upd, 0, sizeof(upd));
      aid_copy_str(upd.status, sizeof(upd.status), AID_DEVICE_POLL_PENDING);
      upd.interval_seconds = interval;
      upd.expires_at = expires_at;
      on_poll(on_poll_ctx, &upd);
    }

    FormBuilder form;
    memset(&form, 0, sizeof(form));
    form_add(&form, "grant_type", DEVICE_GRANT_TYPE);
    form_add(&form, "device_code", auth->device_code);
    form_add(&form, "client_id", c->client_id);
    char *body = form_encode(&form);
    form_free(&form);
    HeaderBuilder hb;
    memset(&hb, 0, sizeof(hb));
    headers_add(&hb, "Content-Type", "application/x-www-form-urlencoded");
    headers_add(&hb, "Accept", "application/json");
    char *proof = NULL;
    AidError perr;
    aid_error_init(&perr);
    if (client_dpop_proof(c, "POST", doc.token_endpoint, "", &proof,
                          &perr) == 0 &&
        proof && proof[0])
      headers_add(&hb, "DPoP", proof);
    free(proof);

    AidHttpResponse resp;
    AidError herr;
    aid_error_init(&herr);
    int hrc = aid_http_do(c->env_ptr, c->transport_ptr, "POST",
                          doc.token_endpoint, hb.items, hb.count,
                          (const uint8_t *)body, body ? strlen(body) : 0,
                          c->request_timeout_ms, AID_MAX_TOKEN_RESPONSE_BYTES,
                          0, &resp, &herr);
    headers_free(&hb);
    free(body);
    if (hrc != 0) {
      char *cause = aid_strerror_dup(&herr);
      aid_err_set_cause(err, AID_ERR_TOKEN, "Device token poll failed", cause);
      free(cause);
      goto cleanup;
    }
    char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
    int status = resp.status;
    aid_http_response_clear(&resp);
    AjValue *root = body_text ? aj_parse(body_text) : NULL;
    if (!root || root->type != AJ_OBJ) {
      aj_free(root);
      aid_err_set(err, AID_ERR_TOKEN,
                  "Device token response was not valid JSON");
      free(body_text);
      goto cleanup;
    }

    if (status >= 200 && status < 300) {
      AidTokens tokens;
      memset(&tokens, 0, sizeof(tokens));
      int nrc = normalize_tokens_with_env(
          root, "", aid_env_now_ms(c->env_ptr), c->env_ptr, &tokens, err);
      if (nrc != 0) {
        aj_free(root);
        free(body_text);
        goto cleanup;
      }
      if (!tokens.id_token || !tokens.id_token[0]) {
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        aid_err_set(err, AID_ERR_TOKEN,
                    "Token response is missing \"id_token\"");
        goto cleanup;
      }
      if (!doc.jwks_uri || !doc.jwks_uri[0]) {
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        aid_err_set(err, AID_ERR_DISCOVERY,
                    "Discovery document is missing \"jwks_uri\"");
        goto cleanup;
      }
      char **algs = NULL;
      size_t n_algs = 0;
      if (aid_resolve_signing_algorithms(
              (const char *const *)doc.id_token_signing_alg_values_supported,
              doc.id_token_signing_alg_values_count,
              (const char *const *)c->allowed_algs, c->n_allowed_algs, &algs,
              &n_algs, err) != 0) {
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        goto cleanup;
      }
      AidVerifyOptions vopts;
      memset(&vopts, 0, sizeof(vopts));
      vopts.id_token = tokens.id_token;
      vopts.jwks_uri = doc.jwks_uri;
      vopts.issuer = doc.issuer;
      vopts.audience = c->client_id;
      vopts.nonce_required = false;
      vopts.clock_tolerance_seconds = c->clock_skew_seconds;
      vopts.algorithms = (const char *const *)algs;
      vopts.algorithm_count = n_algs;
      vopts.transport = c->transport_ptr;
      vopts.env = c->env_ptr;
      vopts.timeout_ms = c->request_timeout_ms;
      char *claims_json = NULL;
      int vrc = aid_verify_id_token_cached(c->jwks, &vopts, &claims_json, err);
      aid_free_string_array(algs, n_algs);
      if (vrc != 0) {
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        goto cleanup;
      }
      AidUser user;
      memset(&user, 0, sizeof(user));
      if (aid_user_from_claims_json(claims_json, &user, err) != 0) {
        free(claims_json);
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        goto cleanup;
      }
      AjValue *claims = aj_parse(claims_json);
      double at;
      bool has_at = claims && aj_get_num(claims, "auth_time", &at);
      aj_free(claims);
      if (!device_poll_current(c, my_epoch)) {
        aid_user_clear(&user);
        free(claims_json);
        aid_tokens_clear(&tokens);
        aj_free(root);
        free(body_text);
        aid_err_set(err, AID_ERR_AUTHENTICATION,
                    "Device poll was cancelled before approval completed");
        goto cleanup;
      }
      if (on_poll) {
        AidDevicePollUpdate upd;
        memset(&upd, 0, sizeof(upd));
        aid_copy_str(upd.status, sizeof(upd.status),
                     AID_DEVICE_POLL_APPROVED_ON_PHONE);
        upd.interval_seconds = interval;
        upd.expires_at = expires_at;
        on_poll(on_poll_ctx, &upd);
      }
      cache_verified_claims(c, tokens.id_token, claims_json);
      free(claims_json);
      AidSession session;
      memset(&session, 0, sizeof(session));
      session.user = user;
      session.tokens = tokens;
      if (has_at) {
        session.has_auth_time = true;
        session.auth_time = (int64_t)at;
      }
      session.issuer = aid_strdup(c->issuer);
      session.client_id = aid_strdup(c->client_id);
      aj_free(root);
      free(body_text);
      if (client_save_session(c, &session, true, err) != 0) {
        aid_session_clear(&session);
        goto cleanup;
      }
      emit_event(c, "login", &session, "device", NULL, false, NULL);
      char *ctx = json_single_kv("subject", session.user.sub);
      client_log(c, "info", "device.approved",
                 "Device authorization approved; session established", ctx);
      free(ctx);
      *out = session;
      rc = 0;
      goto cleanup;
    }

    char code_buf[64];
    bool known = aid_device_error_from_payload_json(body_text, code_buf,
                                                    sizeof(code_buf));
    if (!known) {
      const char *oauth = NULL, *desc = NULL;
      (void)aj_get_str(root, "error", &oauth);
      (void)aj_get_str(root, "error_description", &desc);
      AidSb sb;
      aid_sb_init(&sb);
      char tmp[48];
      snprintf(tmp, sizeof(tmp), "Device token error (HTTP %d)", status);
      aid_sb_puts(&sb, tmp);
      if (oauth && oauth[0]) {
        aid_sb_puts(&sb, ": ");
        aid_sb_puts(&sb, oauth);
      }
      if (desc && desc[0]) {
        aid_sb_puts(&sb, " — ");
        aid_sb_puts(&sb, desc);
      }
      char *msg = aid_sb_finish(&sb);
      aid_err_set_oauth(err, AID_ERR_TOKEN, msg, oauth ? oauth : "");
      free(msg);
      aj_free(root);
      free(body_text);
      goto cleanup;
    }
    aj_free(root);
    free(body_text);
    if (strcmp(code_buf, "slow_down") == 0) {
      interval += 5.0;
      if (on_poll) {
        AidDevicePollUpdate upd;
        memset(&upd, 0, sizeof(upd));
        aid_copy_str(upd.status, sizeof(upd.status), AID_DEVICE_POLL_SLOW_DOWN);
        upd.interval_seconds = interval;
        upd.expires_at = expires_at;
        on_poll(on_poll_ctx, &upd);
      }
    } else if (strcmp(code_buf, "access_denied") == 0) {
      aid_err_set_oauth(err, AID_ERR_TOKEN,
                        "The person denied the device authorization",
                        "access_denied");
      goto cleanup;
    } else if (strcmp(code_buf, "expired_token") == 0) {
      aid_err_set_oauth(err, AID_ERR_TOKEN,
                        "The device code expired before approval",
                        "expired_token");
      goto cleanup;
    }
    /* authorization_pending / slow_down: wait, then poll again. Sleeping
     * in small chunks keeps cancellation responsive. */
    {
      int64_t remaining_ms = (int64_t)(interval * 1000.0);
      while (remaining_ms > 0) {
        if (!device_poll_current(c, my_epoch)) {
          aid_err_set(err, AID_ERR_NETWORK, "Device poll cancelled");
          goto cleanup;
        }
        int64_t chunk = remaining_ms > 100 ? 100 : remaining_ms;
        aid_env_sleep_ms(c->env_ptr, chunk);
        remaining_ms -= chunk;
      }
    }
  }

cleanup:
  aid_discovery_clear(&doc);
  pthread_mutex_lock(&c->device_mu);
  if (c->device_epoch == my_epoch) {
    c->device_polling = false;
    c->device_epoch++;
    c->device_cancel_requested = false;
  }
  pthread_mutex_unlock(&c->device_mu);
  if (rc != 0) aid_session_clear(out);
  return rc;
}

/* ------------------------------------------------------------------ */
/* ImportSession                                                      */
/* ------------------------------------------------------------------ */

int aid_client_import_session(AidClient *c, const AidTokens *tokens_in,
                              const AidUser *expected_user, AidSession *out,
                              AidError *err) {
  memset(out, 0, sizeof(*out));
  aid_error_init(err);
  if (!tokens_in || !tokens_in->access_token || !tokens_in->access_token[0] ||
      !tokens_in->id_token || !tokens_in->id_token[0]) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "Import requires both an access token and an ID token");
    return -1;
  }
  AidDiscovery doc;
  int rc = client_discovery_get(c, false, &doc, err);
  if (rc != 0) return rc;
  if (!doc.jwks_uri || !doc.jwks_uri[0]) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"jwks_uri\"");
    return -1;
  }
  char **algs = NULL;
  size_t n_algs = 0;
  rc = aid_resolve_signing_algorithms(
      (const char *const *)doc.id_token_signing_alg_values_supported,
      doc.id_token_signing_alg_values_count,
      (const char *const *)c->allowed_algs, c->n_allowed_algs, &algs, &n_algs,
      err);
  if (rc != 0) {
    aid_discovery_clear(&doc);
    return rc;
  }
  AidVerifyOptions vopts;
  memset(&vopts, 0, sizeof(vopts));
  vopts.id_token = tokens_in->id_token;
  vopts.jwks_uri = doc.jwks_uri;
  vopts.issuer = doc.issuer;
  vopts.audience = c->client_id;
  vopts.nonce_required = false;
  vopts.clock_tolerance_seconds = c->clock_skew_seconds;
  vopts.algorithms = (const char *const *)algs;
  vopts.algorithm_count = n_algs;
  vopts.transport = c->transport_ptr;
  vopts.env = c->env_ptr;
  vopts.timeout_ms = c->request_timeout_ms;
  char *claims_json = NULL;
  rc = aid_verify_id_token_cached(c->jwks, &vopts, &claims_json, err);
  aid_free_string_array(algs, n_algs);
  aid_discovery_clear(&doc);
  if (rc != 0) return rc;

  AidUser verified_user;
  memset(&verified_user, 0, sizeof(verified_user));
  if (aid_user_from_claims_json(claims_json, &verified_user, err) != 0) {
    free(claims_json);
    return -1;
  }
  if (expected_user && expected_user->sub && expected_user->sub[0] &&
      !aid_streq(expected_user->sub, verified_user.sub)) {
    aid_user_clear(&verified_user);
    free(claims_json);
    aid_err_set(err, AID_ERR_TOKEN,
                "Imported user subject does not match the ID token");
    return -1;
  }
  AidTokens tokens;
  memset(&tokens, 0, sizeof(tokens));
  if (aid_tokens_copy(tokens_in, &tokens) != 0) {
    aid_user_clear(&verified_user);
    free(claims_json);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return -1;
  }
  if (!tokens.token_type || !tokens.token_type[0]) {
    free(tokens.token_type);
    tokens.token_type = aid_strdup("Bearer");
  }
  AjValue *claims = aj_parse(claims_json);
  double exp_d = 0, at_d = 0;
  bool has_at = claims && aj_get_num(claims, "auth_time", &at_d);
  if (!tokens.has_expires_at && claims && aj_get_num(claims, "exp", &exp_d)) {
    tokens.has_expires_at = true;
    tokens.expires_at = (int64_t)(exp_d * 1000.0);
  }
  aj_free(claims);
  if (tokens.obtained_at == 0)
    tokens.obtained_at = aid_env_now_ms(c->env_ptr);
  cache_verified_claims(c, tokens.id_token, claims_json);
  free(claims_json);

  AidSession session;
  memset(&session, 0, sizeof(session));
  session.user = verified_user;
  session.tokens = tokens;
  if (has_at) {
    session.has_auth_time = true;
    session.auth_time = (int64_t)at_d;
  }
  session.issuer = aid_strdup(c->issuer);
  session.client_id = aid_strdup(c->client_id);
  if (client_save_session(c, &session, true, err) != 0) {
    aid_session_clear(&session);
    return -1;
  }
  emit_event(c, "login", &session, "import", NULL, false, NULL);
  *out = session;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Confidential server client                                         */
/* ------------------------------------------------------------------ */

struct AidServerClient {
  char *issuer;
  char *client_id;
  char *client_secret;
  char *scope;
  int64_t request_timeout_ms;
  int max_retries;
  char **allowed_algs;
  size_t n_allowed_algs;
  AidHttpTransport transport_value;
  bool has_transport;
  const AidHttpTransport *transport_ptr;
  AidEnv env_copy;
  const AidEnv *env_ptr;
  AidDiscoveryCache *discovery;
  AidJwksCache *jwks;
  bool dpop_enabled;
  bool debug;
  AidLogFn logger;
  void *logger_ctx;
  pthread_mutex_t dpop_mu;
  AidDpopKeyPair *dpop_key;
  AidError dpop_key_error;
  bool dpop_key_tried;
};

AidServerClient *aid_server_client_new(const AidServerConfig *config,
                                       AidError *err) {
  if (!config) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "ServerConfig.ClientID is required");
    return NULL;
  }
  char *trimmed = aid_str_trim(config->client_id ? config->client_id : "");
  bool client_missing = !trimmed || trimmed[0] == '\0';
  free(trimmed);
  if (client_missing) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "ServerConfig.ClientID is required");
    return NULL;
  }
  if (!config->client_secret || config->client_secret[0] == '\0') {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "ServerConfig.ClientSecret is required");
    return NULL;
  }
  if (config->max_retries < 0 || config->max_retries > 5) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "ServerConfig.MaxRetries must be between 0 and 5");
    return NULL;
  }
  char *normalized = NULL;
  if (aid_normalize_issuer(config->issuer, &normalized, err) != 0) return NULL;

  AidServerClient *s = (AidServerClient *)calloc(1, sizeof(*s));
  if (!s) {
    free(normalized);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return NULL;
  }
  pthread_mutex_init(&s->dpop_mu, NULL);
  aid_error_init(&s->dpop_key_error);
  s->issuer = normalized;
  s->client_id = aid_strdup(config->client_id);
  s->client_secret = aid_strdup(config->client_secret);
  s->scope = aid_strdup(config->scope && config->scope[0]
                            ? config->scope
                            : "openid profile email");
  s->request_timeout_ms = config->request_timeout_ms > 0
                              ? config->request_timeout_ms
                              : AID_DEFAULT_REQUEST_TIMEOUT_MS;
  s->max_retries = config->max_retries == 0 ? 1 : config->max_retries;
  if (config->allowed_signing_algorithms_count > 0) {
    s->allowed_algs = dup_str_array(config->allowed_signing_algorithms,
                                    config->allowed_signing_algorithms_count,
                                    &s->n_allowed_algs);
  } else {
    size_t n;
    const char *const *def = aid_default_allowed_signing_algorithms(&n);
    s->allowed_algs = dup_str_array(def, n, &s->n_allowed_algs);
  }
  s->dpop_enabled = config->dpop;
  s->debug = config->debug;
  s->logger = config->logger;
  s->logger_ctx = config->logger_ctx;
  if (config->env) {
    s->env_copy = *config->env;
    s->env_ptr = &s->env_copy;
  }
  memset(&s->transport_value, 0, sizeof(s->transport_value));
  if (config->transport && config->transport->perform) {
    s->transport_value = *config->transport;
    s->has_transport = true;
  } else if (aid_curl_transport(&s->transport_value)) {
    s->has_transport = true;
  }
  s->transport_ptr = s->has_transport ? &s->transport_value : NULL;
  s->discovery = aid_discovery_cache_new(AID_DEFAULT_DISCOVERY_CACHE_TTL_MS,
                                         s->request_timeout_ms, s->max_retries,
                                         s->transport_ptr, s->env_ptr);
  s->jwks = aid_jwks_cache_new(s->request_timeout_ms, s->transport_ptr,
                               s->env_ptr);
  return s;
}

void aid_server_client_free(AidServerClient *s) {
  if (!s) return;
  aid_discovery_cache_free(s->discovery);
  aid_jwks_cache_free(s->jwks);
  free(s->issuer);
  free(s->client_id);
  free(s->client_secret);
  free(s->scope);
  aid_free_str_array(s->allowed_algs, s->n_allowed_algs);
  aid_dpop_key_pair_free(s->dpop_key);
  pthread_mutex_destroy(&s->dpop_mu);
  free(s);
}

static int server_dpop_proof(AidServerClient *s, const char *method,
                             const char *url, const char *access_token,
                             char **out, AidError *err) {
  *out = aid_strdup("");
  if (!s->dpop_enabled || !*out) return *out ? 0 : -1;
  free(*out);
  *out = NULL;
  pthread_mutex_lock(&s->dpop_mu);
  if (!s->dpop_key && !s->dpop_key_tried) {
    s->dpop_key_tried = true;
    AidError kerr;
    aid_error_init(&kerr);
    if (aid_create_dpop_key_pair(s->env_ptr, &s->dpop_key, &kerr) != 0)
      s->dpop_key_error = kerr;
  }
  AidDpopKeyPair *kp = s->dpop_key;
  AidError kp_err = s->dpop_key_error;
  pthread_mutex_unlock(&s->dpop_mu);
  if (!kp) {
    if (err) *err = kp_err;
    return -1;
  }
  return aid_create_dpop_proof_env(s->env_ptr, kp, method, url, access_token,
                                   aid_env_now_ms(s->env_ptr), out, err);
}

static void server_token_headers(AidServerClient *s, const char *endpoint,
                                 HeaderBuilder *hb) {
  AidSb creds;
  aid_sb_init(&creds);
  aid_sb_puts(&creds, s->client_id);
  aid_sb_putc(&creds, ':');
  aid_sb_puts(&creds, s->client_secret);
  char *cred_text = aid_sb_finish(&creds);
  char *b64 = aid_b64_encode_std((const uint8_t *)cred_text,
                                 strlen(cred_text));
  free(cred_text);
  AidSb ab;
  aid_sb_init(&ab);
  aid_sb_puts(&ab, "Basic ");
  aid_sb_puts(&ab, b64 ? b64 : "");
  free(b64);
  char *authz = aid_sb_finish(&ab);
  headers_add(hb, "Authorization", authz ? authz : "");
  free(authz);
  char *proof = NULL;
  AidError perr;
  aid_error_init(&perr);
  if (server_dpop_proof(s, "POST", endpoint, "", &proof, &perr) == 0 &&
      proof && proof[0])
    headers_add(hb, "DPoP", proof);
  free(proof);
}

int aid_server_discovery(AidServerClient *s, AidDiscovery *out, AidError *err) {
  return aid_discovery_cache_get(s->discovery, s->issuer, false, out, err);
}

void aid_server_invalidate_discovery(AidServerClient *s) {
  if (s) aid_discovery_cache_clear(s->discovery);
}

int aid_server_authorization_url(AidServerClient *s, const char *redirect_uri,
                                 const char *state, const char *nonce,
                                 const char *code_challenge,
                                 const AidKv *extra, size_t extra_count,
                                 char **out, AidError *err) {
  *out = NULL;
  AidDiscovery doc;
  int rc = aid_server_discovery(s, &doc, err);
  if (rc != 0) return rc;
  FormBuilder params;
  memset(&params, 0, sizeof(params));
  form_add(&params, "response_type", "code");
  form_add(&params, "client_id", s->client_id);
  form_add(&params, "redirect_uri", redirect_uri ? redirect_uri : "");
  form_add(&params, "scope", s->scope);
  form_add(&params, "state", state ? state : "");
  if (nonce && nonce[0]) form_add(&params, "nonce", nonce);
  if (code_challenge && code_challenge[0]) {
    form_add(&params, "code_challenge", code_challenge);
    form_add(&params, "code_challenge_method", "S256");
  }
  for (size_t i = 0; i < extra_count; i++) {
    const char *name = extra[i].name ? extra[i].name : "";
    char *lower = aid_lower_dup(name);
    bool reserved = lower && is_reserved_auth_param(lower);
    free(lower);
    if (reserved) {
      aid_err_setf(err, AID_ERR_CONFIGURATION,
                   "Authorization parameter \"%s\" is reserved", name);
      form_free(&params);
      aid_discovery_clear(&doc);
      return -1;
    }
    form_add(&params, name, extra[i].value ? extra[i].value : "");
  }
  *out = build_url_with_params(doc.authorization_endpoint, &params, true);
  form_free(&params);
  aid_discovery_clear(&doc);
  return *out ? 0 : -1;
}

int aid_server_exchange_code(AidServerClient *s, const char *code,
                             const char *redirect_uri,
                             const char *code_verifier, AidTokens *out,
                             AidError *err) {
  memset(out, 0, sizeof(*out));
  if (!code || !code[0]) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Authorization code is required");
    return -1;
  }
  AidUrl u;
  bool uri_ok = aid_url_parse(redirect_uri ? redirect_uri : "", &u) &&
                aid_url_is_secure(&u) && !u.userinfo;
  aid_url_clear(&u);
  if (!uri_ok) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "redirectURI must use HTTPS (or HTTP loopback) without "
                "credentials");
    return -1;
  }
  AidDiscovery doc;
  int rc = aid_server_discovery(s, &doc, err);
  if (rc != 0) return rc;
  FormBuilder form;
  memset(&form, 0, sizeof(form));
  form_add(&form, "grant_type", "authorization_code");
  form_add(&form, "code", code);
  form_add(&form, "redirect_uri", redirect_uri);
  if (code_verifier && code_verifier[0])
    form_add(&form, "code_verifier", code_verifier);
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  server_token_headers(s, doc.token_endpoint, &hb);
  rc = post_token_form(s->transport_ptr, s->env_ptr, s->request_timeout_ms,
                       doc.token_endpoint, &form, hb.items, hb.count, "",
                       out, err);
  form_free(&form);
  headers_free(&hb);
  aid_discovery_clear(&doc);
  return rc;
}

int aid_server_verify_id_token(AidServerClient *s, const char *id_token,
                               const char *nonce, bool nonce_required,
                               int64_t clock_tolerance_seconds,
                               const int64_t *max_age_seconds, AidUser *out,
                               AidError *err) {
  memset(out, 0, sizeof(*out));
  if (!id_token || !id_token[0]) {
    aid_err_set(err, AID_ERR_TOKEN, "idToken is required");
    return -1;
  }
  AidDiscovery doc;
  int rc = aid_server_discovery(s, &doc, err);
  if (rc != 0) return rc;
  if (!doc.jwks_uri || !doc.jwks_uri[0]) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"jwks_uri\"");
    return -1;
  }
  char **algs = NULL;
  size_t n_algs = 0;
  rc = aid_resolve_signing_algorithms(
      (const char *const *)doc.id_token_signing_alg_values_supported,
      doc.id_token_signing_alg_values_count,
      (const char *const *)s->allowed_algs, s->n_allowed_algs, &algs, &n_algs,
      err);
  if (rc != 0) {
    aid_discovery_clear(&doc);
    return rc;
  }
  AidVerifyOptions vopts;
  memset(&vopts, 0, sizeof(vopts));
  vopts.id_token = id_token;
  vopts.jwks_uri = doc.jwks_uri;
  vopts.issuer = doc.issuer;
  vopts.audience = s->client_id;
  vopts.nonce = nonce;
  vopts.nonce_required = nonce_required;
  vopts.clock_tolerance_seconds = clock_tolerance_seconds;
  vopts.max_age_seconds = max_age_seconds;
  vopts.algorithms = (const char *const *)algs;
  vopts.algorithm_count = n_algs;
  vopts.transport = s->transport_ptr;
  vopts.env = s->env_ptr;
  vopts.timeout_ms = s->request_timeout_ms;
  char *claims_json = NULL;
  rc = aid_verify_id_token_cached(s->jwks, &vopts, &claims_json, err);
  aid_free_string_array(algs, n_algs);
  aid_discovery_clear(&doc);
  if (rc != 0) return rc;
  rc = aid_user_from_claims_json(claims_json, out, err);
  free(claims_json);
  return rc;
}

int aid_server_refresh(AidServerClient *s, const char *refresh_token,
                       const char *scope, AidTokens *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  if (!refresh_token || !refresh_token[0]) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "refreshToken is required");
    return -1;
  }
  AidDiscovery doc;
  int rc = aid_server_discovery(s, &doc, err);
  if (rc != 0) return rc;
  if (doc.grant_types_count > 0 &&
      !aid_str_list_contains((const char *const *)doc.grant_types_supported,
                             doc.grant_types_count, "refresh_token")) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Provider does not advertise refresh_token support");
    return -1;
  }
  FormBuilder form;
  memset(&form, 0, sizeof(form));
  form_add(&form, "grant_type", "refresh_token");
  form_add(&form, "refresh_token", refresh_token);
  if (scope && scope[0]) form_add(&form, "scope", scope);
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  server_token_headers(s, doc.token_endpoint, &hb);
  rc = post_token_form(s->transport_ptr, s->env_ptr, s->request_timeout_ms,
                       doc.token_endpoint, &form, hb.items, hb.count,
                       refresh_token, out, err);
  form_free(&form);
  headers_free(&hb);
  aid_discovery_clear(&doc);
  return rc;
}

int aid_server_userinfo(AidServerClient *s, const char *access_token,
                        const char *token_type, AidUser *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  if (!access_token || !access_token[0]) {
    aid_err_set(err, AID_ERR_AUTHENTICATION, "accessToken is required");
    return -1;
  }
  AidDiscovery doc;
  int rc = aid_server_discovery(s, &doc, err);
  if (rc != 0) return rc;
  if (!doc.userinfo_endpoint || !doc.userinfo_endpoint[0]) {
    aid_discovery_clear(&doc);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Discovery document is missing \"userinfo_endpoint\"");
    return -1;
  }
  const char *tt = (token_type && token_type[0]) ? token_type : "Bearer";
  HeaderBuilder hb;
  memset(&hb, 0, sizeof(hb));
  AidSb ab;
  aid_sb_init(&ab);
  aid_sb_puts(&ab, aid_authorization_scheme(tt));
  aid_sb_putc(&ab, ' ');
  aid_sb_puts(&ab, access_token);
  char *authz = aid_sb_finish(&ab);
  headers_add(&hb, "Authorization", authz ? authz : "");
  free(authz);
  headers_add(&hb, "Accept", "application/json");
  if (aid_is_dpop_bound_token(tt)) {
    char *proof = NULL;
    AidError perr;
    aid_error_init(&perr);
    if (server_dpop_proof(s, "GET", doc.userinfo_endpoint, access_token,
                          &proof, &perr) == 0 &&
        proof && proof[0])
      headers_add(&hb, "DPoP", proof);
    free(proof);
  }
  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  rc = aid_http_do(s->env_ptr, s->transport_ptr, "GET", doc.userinfo_endpoint,
                   hb.items, hb.count, NULL, 0, s->request_timeout_ms,
                   AID_DEFAULT_MAX_RESPONSE_BYTES, 1, &resp, &herr);
  headers_free(&hb);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_AUTHENTICATION,
                      "UserInfo request failed", cause);
    free(cause);
    aid_discovery_clear(&doc);
    return -1;
  }
  if (resp.status < 200 || resp.status >= 300) {
    aid_err_setf(err, AID_ERR_AUTHENTICATION,
                 "UserInfo request failed: HTTP %d", resp.status);
    aid_http_response_clear(&resp);
    aid_discovery_clear(&doc);
    return -1;
  }
  char *body_text = aid_strndup((const char *)resp.body, resp.body_len);
  aid_http_response_clear(&resp);
  aid_discovery_clear(&doc);
  AjValue *root = body_text ? aj_parse(body_text) : NULL;
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "UserInfo response was invalid JSON");
    free(body_text);
    return -1;
  }
  aj_free(root);
  rc = aid_user_from_claims_json(body_text, out, err);
  free(body_text);
  return rc;
}
