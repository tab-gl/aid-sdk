/* OIDC protocol core: PKCE, discovery, JWKS, JWT verification, claims,
 * DPoP proofs, device authorization parsing, session policy, and the
 * JSON (de)serialization of users/tokens/sessions. */
#include "internal.h"
#include "curve_tables.h"

#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Deep-copy helpers                                                  */
/* ------------------------------------------------------------------ */

static bool dup_field(char **dst, const char *src) {
  *dst = src ? aid_strdup(src) : NULL;
  return src == NULL || *dst != NULL;
}

static bool dup_array(char ***dst, char **src, size_t count) {
  *dst = NULL;
  if (count == 0) return true;
  char **arr = (char **)calloc(count, sizeof(char *));
  if (!arr) return false;
  for (size_t i = 0; i < count; i++) {
    arr[i] = aid_strdup(src[i] ? src[i] : "");
    if (!arr[i]) {
      aid_free_str_array(arr, count);
      return false;
    }
  }
  *dst = arr;
  return true;
}

void aid_user_clear(AidUser *u) {
  if (!u) return;
  free(u->sub);
  free(u->name);
  free(u->given_name);
  free(u->family_name);
  free(u->middle_name);
  free(u->nickname);
  free(u->preferred_username);
  free(u->username);
  free(u->email);
  free(u->picture);
  free(u->locale);
  free(u->extra_claims_json);
  memset(u, 0, sizeof(*u));
}

int aid_user_copy(const AidUser *src, AidUser *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return -1;
  bool ok = dup_field(&dst->sub, src->sub) &&
            dup_field(&dst->name, src->name) &&
            dup_field(&dst->given_name, src->given_name) &&
            dup_field(&dst->family_name, src->family_name) &&
            dup_field(&dst->middle_name, src->middle_name) &&
            dup_field(&dst->nickname, src->nickname) &&
            dup_field(&dst->preferred_username, src->preferred_username) &&
            dup_field(&dst->username, src->username) &&
            dup_field(&dst->email, src->email) &&
            dup_field(&dst->picture, src->picture) &&
            dup_field(&dst->locale, src->locale) &&
            dup_field(&dst->extra_claims_json, src->extra_claims_json);
  if (!ok) {
    aid_user_clear(dst);
    return -1;
  }
  dst->has_email_verified = src->has_email_verified;
  dst->email_verified = src->email_verified;
  return 0;
}

void aid_tokens_clear(AidTokens *t) {
  if (!t) return;
  free(t->access_token);
  free(t->token_type);
  free(t->id_token);
  free(t->refresh_token);
  free(t->scope);
  memset(t, 0, sizeof(*t));
}

int aid_tokens_copy(const AidTokens *src, AidTokens *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return -1;
  bool ok = dup_field(&dst->access_token, src->access_token) &&
            dup_field(&dst->token_type, src->token_type) &&
            dup_field(&dst->id_token, src->id_token) &&
            dup_field(&dst->refresh_token, src->refresh_token) &&
            dup_field(&dst->scope, src->scope);
  if (!ok) {
    aid_tokens_clear(dst);
    return -1;
  }
  dst->has_expires_in = src->has_expires_in;
  dst->expires_in = src->expires_in;
  dst->has_expires_at = src->has_expires_at;
  dst->expires_at = src->expires_at;
  dst->obtained_at = src->obtained_at;
  return 0;
}

void aid_session_clear(AidSession *s) {
  if (!s) return;
  aid_user_clear(&s->user);
  aid_tokens_clear(&s->tokens);
  free(s->nonce);
  free(s->issuer);
  free(s->client_id);
  memset(s, 0, sizeof(*s));
}

int aid_session_copy(const AidSession *src, AidSession *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return -1;
  if (aid_user_copy(&src->user, &dst->user) != 0) return -1;
  if (aid_tokens_copy(&src->tokens, &dst->tokens) != 0) {
    aid_session_clear(dst);
    return -1;
  }
  bool ok = dup_field(&dst->nonce, src->nonce) &&
            dup_field(&dst->issuer, src->issuer) &&
            dup_field(&dst->client_id, src->client_id);
  if (!ok) {
    aid_session_clear(dst);
    return -1;
  }
  dst->has_auth_time = src->has_auth_time;
  dst->auth_time = src->auth_time;
  return 0;
}

void aid_session_state_clear(AidSessionState *st) {
  if (!st) return;
  if (st->session) {
    aid_session_clear(st->session);
    free(st->session);
  }
  memset(st, 0, sizeof(*st));
}

int aid_session_state_copy(const AidSessionState *src, AidSessionState *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return -1;
  aid_copy_str(dst->status, sizeof(dst->status), src->status);
  dst->has_error = src->has_error;
  dst->error = src->error;
  if (src->session) {
    dst->session = (AidSession *)calloc(1, sizeof(AidSession));
    if (!dst->session) return -1;
    if (aid_session_copy(src->session, dst->session) != 0) {
      free(dst->session);
      dst->session = NULL;
      return -1;
    }
  }
  return 0;
}

void aid_session_info_clear(AidSessionInfo *info) {
  if (!info) return;
  free(info->subject);
  free(info->issuer);
  free(info->client_id);
  aid_free_str_array(info->scopes, info->scope_count);
  memset(info, 0, sizeof(*info));
}

void aid_config_report_clear(AidConfigReport *report) {
  if (!report) return;
  for (size_t i = 0; i < report->check_count; i++) {
    free(report->checks[i].name);
    free(report->checks[i].status);
    free(report->checks[i].message);
  }
  free(report->checks);
  free(report->summary);
  memset(report, 0, sizeof(*report));
}

void aid_discovery_clear(AidDiscovery *doc) {
  if (!doc) return;
  free(doc->issuer);
  free(doc->authorization_endpoint);
  free(doc->token_endpoint);
  free(doc->userinfo_endpoint);
  free(doc->jwks_uri);
  free(doc->revocation_endpoint);
  free(doc->end_session_endpoint);
  free(doc->device_authorization_endpoint);
  free(doc->pushed_authorization_request_endpoint);
  aid_free_str_array(doc->response_types_supported, doc->response_types_count);
  aid_free_str_array(doc->grant_types_supported, doc->grant_types_count);
  aid_free_str_array(doc->code_challenge_methods_supported,
                     doc->code_challenge_methods_count);
  aid_free_str_array(doc->id_token_signing_alg_values_supported,
                     doc->id_token_signing_alg_values_count);
  memset(doc, 0, sizeof(*doc));
}

static int discovery_copy(const AidDiscovery *src, AidDiscovery *dst) {
  memset(dst, 0, sizeof(*dst));
  bool ok =
      dup_field(&dst->issuer, src->issuer) &&
      dup_field(&dst->authorization_endpoint, src->authorization_endpoint) &&
      dup_field(&dst->token_endpoint, src->token_endpoint) &&
      dup_field(&dst->userinfo_endpoint, src->userinfo_endpoint) &&
      dup_field(&dst->jwks_uri, src->jwks_uri) &&
      dup_field(&dst->revocation_endpoint, src->revocation_endpoint) &&
      dup_field(&dst->end_session_endpoint, src->end_session_endpoint) &&
      dup_field(&dst->device_authorization_endpoint,
                src->device_authorization_endpoint) &&
      dup_field(&dst->pushed_authorization_request_endpoint,
                src->pushed_authorization_request_endpoint) &&
      dup_array(&dst->response_types_supported, src->response_types_supported,
                src->response_types_count) &&
      dup_array(&dst->grant_types_supported, src->grant_types_supported,
                src->grant_types_count) &&
      dup_array(&dst->code_challenge_methods_supported,
                src->code_challenge_methods_supported,
                src->code_challenge_methods_count) &&
      dup_array(&dst->id_token_signing_alg_values_supported,
                src->id_token_signing_alg_values_supported,
                src->id_token_signing_alg_values_count);
  if (!ok) {
    aid_discovery_clear(dst);
    return -1;
  }
  dst->response_types_count = src->response_types_count;
  dst->grant_types_count = src->grant_types_count;
  dst->code_challenge_methods_count = src->code_challenge_methods_count;
  dst->id_token_signing_alg_values_count =
      src->id_token_signing_alg_values_count;
  return 0;
}

void aid_device_authorization_clear(AidDeviceAuthorization *a) {
  if (!a) return;
  free(a->device_code);
  free(a->user_code);
  free(a->formatted_user_code);
  free(a->verification_uri);
  free(a->verification_uri_complete);
  memset(a, 0, sizeof(*a));
}

int aid_device_authorization_copy(const AidDeviceAuthorization *src,
                                  AidDeviceAuthorization *dst) {
  memset(dst, 0, sizeof(*dst));
  if (!src) return -1;
  bool ok = dup_field(&dst->device_code, src->device_code) &&
            dup_field(&dst->user_code, src->user_code) &&
            dup_field(&dst->formatted_user_code, src->formatted_user_code) &&
            dup_field(&dst->verification_uri, src->verification_uri) &&
            dup_field(&dst->verification_uri_complete,
                      src->verification_uri_complete);
  if (!ok) {
    aid_device_authorization_clear(dst);
    return -1;
  }
  dst->expires_in_seconds = src->expires_in_seconds;
  dst->expires_at = src->expires_at;
  dst->interval_seconds = src->interval_seconds;
  return 0;
}

void aid_free_string(char *s) { free(s); }

void aid_free_string_array(char **arr, size_t n) { aid_free_str_array(arr, n); }

/* ------------------------------------------------------------------ */
/* PKCE / randomness                                                  */
/* ------------------------------------------------------------------ */

int aid_random_string(const AidEnv *env, int num_bytes, char **out,
                      AidError *err) {
  *out = NULL;
  if (num_bytes < 16) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "RandomString requires at least 16 bytes of entropy");
    return -1;
  }
  uint8_t *buf = (uint8_t *)malloc((size_t)num_bytes);
  if (!buf) {
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Failed to generate cryptographic randomness");
    return -1;
  }
  if (!aid_env_random_bytes(env, buf, (size_t)num_bytes)) {
    free(buf);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Failed to generate cryptographic randomness");
    return -1;
  }
  *out = aid_b64url_encode(buf, (size_t)num_bytes);
  free(buf);
  if (!*out) {
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Failed to generate cryptographic randomness");
    return -1;
  }
  return 0;
}

int aid_create_code_verifier(const AidEnv *env, int num_bytes, char **out,
                             AidError *err) {
  if (num_bytes == 0) num_bytes = 32;
  if (num_bytes < 32 || num_bytes > 96) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "PKCE code_verifier byte length must be between 32 and 96");
    return -1;
  }
  return aid_random_string(env, num_bytes, out, err);
}

int aid_create_code_challenge(const char *verifier, char **out, AidError *err) {
  *out = NULL;
  size_t len = verifier ? strlen(verifier) : 0;
  if (len < 43 || len > 128) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "PKCE code_verifier must be between 43 and 128 characters");
    return -1;
  }
  uint8_t digest[32];
  aid_sha256((const uint8_t *)verifier, len, digest);
  *out = aid_b64url_encode(digest, 32);
  if (!*out) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Signing algorithms                                                 */
/* ------------------------------------------------------------------ */

static const char *const DEFAULT_ALGS[] = {
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "EdDSA",
};

const char *const *aid_default_allowed_signing_algorithms(size_t *out_count) {
  *out_count = sizeof(DEFAULT_ALGS) / sizeof(*DEFAULT_ALGS);
  return DEFAULT_ALGS;
}

int aid_resolve_signing_algorithms(const char *const *advertised,
                                   size_t advertised_count,
                                   const char *const *allowed,
                                   size_t allowed_count, char ***out,
                                   size_t *out_count, AidError *err) {
  *out = NULL;
  *out_count = 0;
  const char *const *allow = allowed;
  size_t n_allow = allowed_count;
  if (n_allow == 0) {
    allow = DEFAULT_ALGS;
    n_allow = sizeof(DEFAULT_ALGS) / sizeof(*DEFAULT_ALGS);
  }
  for (size_t i = 0; i < n_allow; i++) {
    bool known = false;
    for (size_t j = 0; j < sizeof(DEFAULT_ALGS) / sizeof(*DEFAULT_ALGS); j++) {
      if (aid_streq(allow[i], DEFAULT_ALGS[j])) known = true;
    }
    if (!known) {
      aid_err_setf(err, AID_ERR_CONFIGURATION,
                   "Unsupported or non-asymmetric signing algorithm \"%s\"",
                   allow[i]);
      return -1;
    }
  }
  if (advertised_count == 0) {
    char **arr = (char **)calloc(n_allow, sizeof(char *));
    if (!arr) {
      aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
      return -1;
    }
    for (size_t i = 0; i < n_allow; i++) arr[i] = aid_strdup(allow[i]);
    *out = arr;
    *out_count = n_allow;
    return 0;
  }
  char **arr = (char **)calloc(advertised_count, sizeof(char *));
  if (!arr) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return -1;
  }
  size_t count = 0;
  for (size_t i = 0; i < advertised_count; i++) {
    if (!aid_str_list_contains(allow, n_allow, advertised[i])) continue;
    bool dup = false;
    for (size_t j = 0; j < count; j++) {
      if (aid_streq(arr[j], advertised[i])) dup = true;
    }
    if (!dup) arr[count++] = aid_strdup(advertised[i]);
  }
  if (count == 0) {
    free(arr);
    aid_err_set(err, AID_ERR_TOKEN,
                "Identity provider does not advertise any accepted "
                "asymmetric ID token signing algorithm");
    return -1;
  }
  *out = arr;
  *out_count = count;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Discovery                                                          */
/* ------------------------------------------------------------------ */

static int validate_endpoint_url(const char *name, const char *raw,
                                 const char *issuer, AidError *err) {
  if (!raw || raw[0] == '\0') {
    aid_err_setf(err, AID_ERR_DISCOVERY, "Discovery document is missing \"%s\"",
                 name);
    return -1;
  }
  if (aid_has_control_chars(raw) || strchr(raw, '#')) {
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" must not contain fragments or "
                 "control characters",
                 name);
    return -1;
  }
  if (aid_has_obfuscated_host_syntax(raw)) {
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" contains an obfuscated, "
                 "non-canonical, or prohibited host",
                 name);
    return -1;
  }
  AidUrl u;
  if (!aid_url_parse(raw, &u) || !u.scheme || u.scheme[0] == '\0' ||
      !u.host || u.host[0] == '\0' || u.userinfo ||
      (u.fragment && u.fragment[0])) {
    aid_url_clear(&u);
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" must be a valid URL without "
                 "credentials or fragments",
                 name);
    return -1;
  }
  if (aid_host_is_prohibited(u.host)) {
    aid_url_clear(&u);
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" must not point to a prohibited "
                 "private, link-local, or metadata host",
                 name);
    return -1;
  }
  AidUrl issuer_url;
  bool issuer_ok = aid_url_parse(issuer, &issuer_url);
  bool issuer_loopback =
      issuer_ok && issuer_url.host && aid_host_is_loopback(issuer_url.host);
  bool endpoint_loopback = aid_host_is_loopback(u.host);
  bool scheme_ok = aid_strcaseeq(u.scheme, "https") ||
                   (issuer_loopback && aid_strcaseeq(u.scheme, "http") &&
                    endpoint_loopback);
  aid_url_clear(&u);
  if (issuer_ok) aid_url_clear(&issuer_url);
  if (endpoint_loopback && !issuer_loopback) {
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" must not target a loopback host "
                 "for a non-loopback issuer",
                 name);
    return -1;
  }
  if (!scheme_ok) {
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "Discovery endpoint \"%s\" must use HTTPS", name);
    return -1;
  }
  return 0;
}

static bool json_string_array(const AjValue *obj, const char *key,
                              char ***out, size_t *out_count) {
  *out = NULL;
  *out_count = 0;
  const AjValue *v = aj_get(obj, key);
  if (!v) return true;
  if (v->type != AJ_ARR) return false;
  char **arr = (char **)calloc(v->count ? v->count : 1, sizeof(char *));
  if (!arr) return false;
  size_t count = 0;
  for (size_t i = 0; i < v->count; i++) {
    if (v->items[i]->type != AJ_STR) {
      aid_free_str_array(arr, count);
      return false;
    }
    arr[count++] = aid_strdup(v->items[i]->string);
  }
  *out = arr;
  *out_count = count;
  return true;
}

/* Fetches and validates a discovery document for a normalized issuer.
 * On success out_doc is populated and cache_control (if requested) holds
 * the raw Cache-Control header ("" when absent). */
static int fetch_discovery_doc(const char *normalized_issuer,
                               const AidHttpTransport *transport,
                               const AidEnv *env, int64_t timeout_ms,
                               int max_retries, AidDiscovery *out_doc,
                               char **cache_control_out, AidError *err) {
  memset(out_doc, 0, sizeof(*out_doc));
  if (cache_control_out) *cache_control_out = aid_strdup("");
  AidSb target_sb;
  aid_sb_init(&target_sb);
  aid_sb_puts(&target_sb, normalized_issuer);
  aid_sb_puts(&target_sb, "/.well-known/openid-configuration");
  char *target = aid_sb_finish(&target_sb);

  AidHeader headers[] = {{"Accept", "application/json"}};
  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  int rc = aid_http_do(env, transport, "GET", target, headers, 1, NULL, 0,
                       timeout_ms, AID_DEFAULT_MAX_RESPONSE_BYTES, max_retries,
                       &resp, &herr);
  free(target);
  if (rc != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_DISCOVERY,
                      "Failed to fetch OIDC discovery document", cause);
    free(cause);
    err->retryable = true;
    return -1;
  }
  if (cache_control_out) {
    const char *cc = aid_http_response_header(&resp, "Cache-Control");
    free(*cache_control_out);
    *cache_control_out = aid_strdup(cc ? cc : "");
  }
  if (resp.status < 200 || resp.status >= 300) {
    aid_err_setf(err, AID_ERR_DISCOVERY,
                 "OIDC discovery endpoint returned HTTP %d", resp.status);
    err->retryable = aid_is_retryable_status(resp.status);
    aid_http_response_clear(&resp);
    return -1;
  }
  char *body = aid_strndup((const char *)resp.body, resp.body_len);
  aid_http_response_clear(&resp);
  AjValue *root = body ? aj_parse(body) : NULL;
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set_cause(err, AID_ERR_DISCOVERY,
                      "OIDC discovery document was not valid JSON",
                      body ? "parse error" : "empty body");
    free(body);
    return -1;
  }

  const char *iss = NULL;
  char *norm_doc_issuer = NULL;
  AidError nerr;
  aid_error_init(&nerr);
  bool iss_ok = aj_get_str(root, "issuer", &iss) &&
                aid_normalize_issuer(iss, &norm_doc_issuer, &nerr) == 0 &&
                aid_streq(norm_doc_issuer, normalized_issuer);
  if (!iss_ok) {
    free(norm_doc_issuer);
    aj_free(root);
    free(body);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "OIDC discovery issuer does not match the configured issuer");
    return -1;
  }

  memset(out_doc, 0, sizeof(*out_doc));
  out_doc->issuer = norm_doc_issuer;
  struct {
    const char *key;
    char **dst;
  } str_fields[] = {
      {"authorization_endpoint", &out_doc->authorization_endpoint},
      {"token_endpoint", &out_doc->token_endpoint},
      {"userinfo_endpoint", &out_doc->userinfo_endpoint},
      {"jwks_uri", &out_doc->jwks_uri},
      {"revocation_endpoint", &out_doc->revocation_endpoint},
      {"end_session_endpoint", &out_doc->end_session_endpoint},
      {"device_authorization_endpoint",
       &out_doc->device_authorization_endpoint},
      {"pushed_authorization_request_endpoint",
       &out_doc->pushed_authorization_request_endpoint},
  };
  bool arrays_ok = true;
  for (size_t i = 0; i < sizeof(str_fields) / sizeof(*str_fields); i++) {
    const char *v = NULL;
    *str_fields[i].dst =
        aid_strdup(aj_get_str(root, str_fields[i].key, &v) && v ? v : "");
  }
  arrays_ok =
      arrays_ok &&
      json_string_array(root, "response_types_supported",
                        &out_doc->response_types_supported,
                        &out_doc->response_types_count) &&
      json_string_array(root, "grant_types_supported",
                        &out_doc->grant_types_supported,
                        &out_doc->grant_types_count) &&
      json_string_array(root, "code_challenge_methods_supported",
                        &out_doc->code_challenge_methods_supported,
                        &out_doc->code_challenge_methods_count) &&
      json_string_array(root, "id_token_signing_alg_values_supported",
                        &out_doc->id_token_signing_alg_values_supported,
                        &out_doc->id_token_signing_alg_values_count);
  aj_free(root);
  free(body);
  if (!arrays_ok) {
    aid_discovery_clear(out_doc);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "OIDC discovery document was not valid JSON");
    return -1;
  }
  if (validate_endpoint_url("authorization_endpoint",
                            out_doc->authorization_endpoint,
                            normalized_issuer, err) != 0 ||
      validate_endpoint_url("token_endpoint", out_doc->token_endpoint,
                            normalized_issuer, err) != 0) {
    aid_discovery_clear(out_doc);
    return -1;
  }
  struct {
    const char *name;
    const char *value;
  } optional[] = {{"jwks_uri", out_doc->jwks_uri},
                  {"userinfo_endpoint", out_doc->userinfo_endpoint},
                  {"revocation_endpoint", out_doc->revocation_endpoint},
                  {"end_session_endpoint", out_doc->end_session_endpoint}};
  for (size_t i = 0; i < sizeof(optional) / sizeof(*optional); i++) {
    if (optional[i].value && optional[i].value[0]) {
      if (validate_endpoint_url(optional[i].name, optional[i].value,
                                normalized_issuer, err) != 0) {
        aid_discovery_clear(out_doc);
        return -1;
      }
    }
  }
  return 0;
}

int aid_fetch_discovery(const char *issuer, const AidHttpTransport *transport,
                        const AidEnv *env, int64_t timeout_ms, int max_retries,
                        AidDiscovery *out, AidError *err) {
  char *normalized = NULL;
  if (aid_normalize_issuer(issuer, &normalized, err) != 0) return -1;
  int rc = fetch_discovery_doc(normalized, transport, env, timeout_ms,
                               max_retries, out, NULL, err);
  free(normalized);
  return rc;
}

/* Cache-Control TTL parsing (Go parseCacheControlTTL). */
static bool parse_cache_control_ttl(const char *header, int64_t *max_age_ms) {
  *max_age_ms = 0;
  if (!header || !header[0]) return true; /* cacheable, no max-age */
  char *lower = aid_lower_dup(header);
  if (!lower) return false;
  bool no_store = strstr(lower, "no-store") != NULL ||
                  strstr(lower, "no-cache") != NULL;
  if (no_store) {
    free(lower);
    return false;
  }
  const char *p = strstr(lower, "max-age=");
  if (p) {
    p += strlen("max-age=");
    /* Go regex: \bmax-age=(\d+)\b — digits then boundary. */
    int64_t secs = 0;
    bool any = false;
    while (isdigit((unsigned char)*p)) {
      secs = secs * 10 + (*p - '0');
      p++;
      any = true;
    }
    if (!any || secs <= 0) {
      free(lower);
      return false;
    }
    *max_age_ms = secs * 1000;
  }
  free(lower);
  return true;
}

typedef struct {
  char *issuer;
  AidDiscovery doc;
  int64_t expires_at_ms;
} DiscoveryEntry;

struct AidDiscoveryCache {
  pthread_mutex_t mu;
  int64_t ttl_ms;
  int64_t timeout_ms;
  int max_retries;
  const AidHttpTransport *transport;
  const AidEnv *env;
  DiscoveryEntry *entries;
  size_t count;
  size_t cap;
};

AidDiscoveryCache *aid_discovery_cache_new(
    int64_t ttl_ms, int64_t timeout_ms, int max_retries,
    const AidHttpTransport *transport, const AidEnv *env) {
  AidDiscoveryCache *c = (AidDiscoveryCache *)calloc(1, sizeof(*c));
  if (!c) return NULL;
  c->ttl_ms = ttl_ms < 0 ? AID_DEFAULT_DISCOVERY_CACHE_TTL_MS : ttl_ms;
  c->timeout_ms = timeout_ms;
  c->max_retries = max_retries;
  c->transport = transport;
  c->env = env;
  pthread_mutex_init(&c->mu, NULL);
  return c;
}

void aid_discovery_cache_clear(AidDiscoveryCache *cache) {
  if (!cache) return;
  pthread_mutex_lock(&cache->mu);
  for (size_t i = 0; i < cache->count; i++) {
    free(cache->entries[i].issuer);
    aid_discovery_clear(&cache->entries[i].doc);
  }
  cache->count = 0;
  pthread_mutex_unlock(&cache->mu);
}

void aid_discovery_cache_free(AidDiscoveryCache *cache) {
  if (!cache) return;
  aid_discovery_cache_clear(cache);
  free(cache->entries);
  pthread_mutex_destroy(&cache->mu);
  free(cache);
}

int aid_discovery_cache_get(AidDiscoveryCache *cache, const char *issuer,
                            bool force_refresh, AidDiscovery *out,
                            AidError *err) {
  char *normalized = NULL;
  if (aid_normalize_issuer(issuer, &normalized, err) != 0) return -1;
  int64_t now = aid_env_now_ms(cache->env);
  if (!force_refresh && cache->ttl_ms > 0) {
    pthread_mutex_lock(&cache->mu);
    for (size_t i = 0; i < cache->count; i++) {
      if (aid_streq(cache->entries[i].issuer, normalized) &&
          now < cache->entries[i].expires_at_ms) {
        int rc = discovery_copy(&cache->entries[i].doc, out);
        pthread_mutex_unlock(&cache->mu);
        free(normalized);
        if (rc != 0)
          aid_err_set(err, AID_ERR_DISCOVERY, "Out of memory");
        return rc;
      }
    }
    pthread_mutex_unlock(&cache->mu);
  }
  AidDiscovery doc;
  char *cache_control = NULL;
  int rc = fetch_discovery_doc(normalized, cache->transport, cache->env,
                               cache->timeout_ms, cache->max_retries, &doc,
                               &cache_control, err);
  if (rc != 0) {
    free(normalized);
    free(cache_control);
    return -1;
  }
  if (cache->ttl_ms > 0) {
    int64_t max_age_ms = 0;
    bool cacheable = parse_cache_control_ttl(cache_control, &max_age_ms);
    if (cacheable) {
      int64_t eff_ttl = cache->ttl_ms;
      if (max_age_ms > 0 && max_age_ms < eff_ttl) eff_ttl = max_age_ms;
      if (eff_ttl > 0) {
        pthread_mutex_lock(&cache->mu);
        size_t found = (size_t)-1;
        for (size_t i = 0; i < cache->count; i++) {
          if (aid_streq(cache->entries[i].issuer, normalized)) found = i;
        }
        if (found == (size_t)-1) {
          if (cache->count >= 64 && cache->count > 0) {
            free(cache->entries[0].issuer);
            aid_discovery_clear(&cache->entries[0].doc);
            memmove(&cache->entries[0], &cache->entries[1],
                    (cache->count - 1) * sizeof(DiscoveryEntry));
            cache->count--;
          }
          if (cache->count == cache->cap) {
            size_t nc = cache->cap ? cache->cap * 2 : 8;
            DiscoveryEntry *ne =
                (DiscoveryEntry *)realloc(cache->entries, nc * sizeof(*ne));
            if (ne) {
              cache->entries = ne;
              cache->cap = nc;
            }
          }
          if (cache->count < cache->cap) {
            found = cache->count++;
            cache->entries[found].issuer = aid_strdup(normalized);
            memset(&cache->entries[found].doc, 0, sizeof(AidDiscovery));
          }
        }
        if (found != (size_t)-1) {
          aid_discovery_clear(&cache->entries[found].doc);
          (void)discovery_copy(&doc, &cache->entries[found].doc);
          cache->entries[found].expires_at_ms =
              aid_env_now_ms(cache->env) + eff_ttl;
        }
        pthread_mutex_unlock(&cache->mu);
      }
    }
  }
  free(cache_control);
  free(normalized);
  *out = doc;
  return 0;
}

/* ------------------------------------------------------------------ */
/* JWKS cache                                                         */
/* ------------------------------------------------------------------ */

#define JWKS_TTL_MS 600000LL
#define JWKS_ROTATION_COOLDOWN_MS 5000LL
#define JWKS_MAX_ENTRIES 16

typedef struct {
  char *uri;
  char *json;
  int64_t fetched_at_ms;
  int64_t expires_at_ms;
} JwksEntry;

struct AidJwksCache {
  pthread_mutex_t mu;
  int64_t timeout_ms;
  const AidHttpTransport *transport;
  const AidEnv *env;
  JwksEntry *entries;
  size_t count;
  size_t cap;
};

AidJwksCache *aid_jwks_cache_new(int64_t timeout_ms,
                                 const AidHttpTransport *transport,
                                 const AidEnv *env) {
  AidJwksCache *c = (AidJwksCache *)calloc(1, sizeof(*c));
  if (!c) return NULL;
  c->timeout_ms = timeout_ms;
  c->transport = transport;
  c->env = env;
  pthread_mutex_init(&c->mu, NULL);
  return c;
}

void aid_jwks_cache_free(AidJwksCache *cache) {
  if (!cache) return;
  for (size_t i = 0; i < cache->count; i++) {
    free(cache->entries[i].uri);
    free(cache->entries[i].json);
  }
  free(cache->entries);
  pthread_mutex_destroy(&cache->mu);
  free(cache);
}

static int fetch_jwks_document(const AidHttpTransport *transport,
                               const AidEnv *env, int64_t timeout_ms,
                               const char *jwks_uri, char **json_out,
                               AidError *err) {
  if (aid_has_obfuscated_host_syntax(jwks_uri)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "JWKS URI contains an obfuscated, non-canonical, or "
                "prohibited host");
    return -1;
  }
  AidUrl u;
  if (!aid_url_parse(jwks_uri, &u) || !u.scheme || u.scheme[0] == '\0' ||
      !u.host || u.host[0] == '\0' || u.userinfo ||
      (u.fragment && u.fragment[0]) ||
      strchr(jwks_uri, '#') != NULL) {
    aid_url_clear(&u);
    aid_err_set(err, AID_ERR_TOKEN,
                "JWKS URI is invalid or contains credentials/fragments");
    return -1;
  }
  bool prohibited = aid_host_is_prohibited(u.host);
  aid_url_clear(&u);
  if (prohibited) {
    aid_err_set(err, AID_ERR_TOKEN,
                "JWKS URI must not point to a prohibited private, "
                "link-local, or metadata host");
    return -1;
  }
  AidHeader headers[] = {{"Accept", "application/json"}};
  AidHttpResponse resp;
  AidError herr;
  aid_error_init(&herr);
  if (aid_http_do(env, transport, "GET", jwks_uri, headers, 1, NULL, 0,
                  timeout_ms, AID_DEFAULT_MAX_RESPONSE_BYTES, 1, &resp,
                  &herr) != 0) {
    char *cause = aid_strerror_dup(&herr);
    aid_err_set_cause(err, AID_ERR_DISCOVERY, "Failed to fetch JWKS", cause);
    free(cause);
    err->retryable = true;
    return -1;
  }
  if (resp.status < 200 || resp.status >= 300) {
    aid_err_setf(err, AID_ERR_DISCOVERY, "JWKS endpoint returned HTTP %d",
                 resp.status);
    err->retryable = aid_is_retryable_status(resp.status);
    aid_http_response_clear(&resp);
    return -1;
  }
  char *body = aid_strndup((const char *)resp.body, resp.body_len);
  aid_http_response_clear(&resp);
  AjValue *root = body ? aj_parse(body) : NULL;
  const AjValue *keys = root ? aj_get(root, "keys") : NULL;
  if (!root || root->type != AJ_OBJ || !keys || keys->type != AJ_ARR) {
    aj_free(root);
    aid_err_set(err, AID_ERR_TOKEN, "JWKS response was not valid JSON");
    free(body);
    return -1;
  }
  aj_free(root);
  *json_out = body;
  return 0;
}

int aid_jwks_cache_get(AidJwksCache *cache, const char *jwks_uri,
                       bool force_refresh, char **jwks_json_out,
                       AidError *err) {
  *jwks_json_out = NULL;
  int64_t now = aid_env_now_ms(cache->env);
  pthread_mutex_lock(&cache->mu);
  for (size_t i = 0; i < cache->count; i++) {
    if (!aid_streq(cache->entries[i].uri, jwks_uri)) continue;
    bool use = (!force_refresh && now < cache->entries[i].expires_at_ms) ||
               (force_refresh &&
                now - cache->entries[i].fetched_at_ms <
                    JWKS_ROTATION_COOLDOWN_MS);
    if (use) {
      *jwks_json_out = aid_strdup(cache->entries[i].json);
      pthread_mutex_unlock(&cache->mu);
      return *jwks_json_out ? 0 : -1;
    }
    break;
  }
  pthread_mutex_unlock(&cache->mu);

  char *json = NULL;
  if (fetch_jwks_document(cache->transport, cache->env, cache->timeout_ms,
                          jwks_uri, &json, err) != 0)
    return -1;

  pthread_mutex_lock(&cache->mu);
  size_t found = (size_t)-1;
  for (size_t i = 0; i < cache->count; i++) {
    if (aid_streq(cache->entries[i].uri, jwks_uri)) found = i;
  }
  int64_t fetched_at = aid_env_now_ms(cache->env);
  if (found == (size_t)-1) {
    if (cache->count >= JWKS_MAX_ENTRIES && cache->count > 0) {
      free(cache->entries[0].uri);
      free(cache->entries[0].json);
      memmove(&cache->entries[0], &cache->entries[1],
              (cache->count - 1) * sizeof(JwksEntry));
      cache->count--;
    }
    if (cache->count == cache->cap) {
      size_t nc = cache->cap ? cache->cap * 2 : 4;
      JwksEntry *ne = (JwksEntry *)realloc(cache->entries, nc * sizeof(*ne));
      if (ne) {
        cache->entries = ne;
        cache->cap = nc;
      }
    }
    if (cache->count < cache->cap) {
      found = cache->count++;
      cache->entries[found].uri = aid_strdup(jwks_uri);
      cache->entries[found].json = NULL;
    }
  }
  if (found != (size_t)-1) {
    free(cache->entries[found].json);
    cache->entries[found].json = aid_strdup(json);
    cache->entries[found].fetched_at_ms = fetched_at;
    cache->entries[found].expires_at_ms = fetched_at + JWKS_TTL_MS;
  }
  pthread_mutex_unlock(&cache->mu);
  *jwks_json_out = json;
  return 0;
}

/* ------------------------------------------------------------------ */
/* JWT verification                                                   */
/* ------------------------------------------------------------------ */

static bool starts_with(const char *s, const char *prefix) {
  return strncmp(s, prefix, strlen(prefix)) == 0;
}

static const char *const *params_for_curve(AidCurveId curve) {
  switch (curve) {
    case AID_CURVE_P256: return aid_p256_params;
    case AID_CURVE_P384: return aid_p384_params;
    default: return aid_p521_params;
  }
}

/* Coordinate range check (x < p, y < p) mirroring Go's ECDH validation. */
static bool ec_coords_in_range(AidCurveId curve, const uint8_t *x, size_t x_len,
                               const uint8_t *y, size_t y_len) {
  const char *const *params = params_for_curve(curve);
  AidBig *p = aid_big_from_hex(params[0]);
  AidBig *bx = aid_big_from_bytes_be(x, x_len);
  AidBig *by = aid_big_from_bytes_be(y, y_len);
  bool ok = p && bx && by && aid_big_cmp(bx, p) < 0 && aid_big_cmp(by, p) < 0;
  aid_big_free(p);
  aid_big_free(bx);
  aid_big_free(by);
  return ok;
}

static bool rsa_key_acceptable(const uint8_t *n, size_t n_len,
                               const uint8_t *e, size_t e_len) {
  AidBig *be = aid_big_from_bytes_be(e, e_len);
  AidBig *bn = aid_big_from_bytes_be(n, n_len);
  if (!be || !bn) {
    aid_big_free(be);
    aid_big_free(bn);
    return false;
  }
  /* e must fit an int64 and be >= 3; n must be at least 2048 bits. */
  AidBig *limit = aid_big_from_hex("7fffffffffffffff");
  AidBig *three = aid_big_from_u64(3);
  bool ok = limit && three && aid_big_cmp(be, limit) <= 0 &&
            aid_big_cmp(be, three) >= 0 && aid_big_bit_len(bn) >= 2048;
  aid_big_free(limit);
  aid_big_free(three);
  aid_big_free(be);
  aid_big_free(bn);
  return ok;
}

/* Tries every key in the JWKS document. Returns true when one verifies. */
static bool try_verify_with_keys(const AjValue *jwks_root, const char *alg,
                                 const char *kid,
                                 const uint8_t *signing_input,
                                 size_t signing_len, const uint8_t *sig,
                                 size_t sig_len) {
  const AjValue *keys = aj_get(jwks_root, "keys");
  if (!keys || keys->type != AJ_ARR) return false;
  AidHashAlg hash_alg = AID_HASH_SHA256;
  if (strstr(alg, "384")) hash_alg = AID_HASH_SHA384;
  else if (strstr(alg, "512")) hash_alg = AID_HASH_SHA512;

  for (size_t i = 0; i < keys->count; i++) {
    const AjValue *k = keys->items[i];
    if (!k || k->type != AJ_OBJ) continue;
    const char *k_kid = NULL, *k_use = NULL, *k_alg = NULL, *k_kty = NULL;
    (void)aj_get_str(k, "kid", &k_kid);
    (void)aj_get_str(k, "use", &k_use);
    (void)aj_get_str(k, "alg", &k_alg);
    (void)aj_get_str(k, "kty", &k_kty);
    if (kid && kid[0] && k_kid && k_kid[0] && strcmp(kid, k_kid) != 0)
      continue;
    if (k_use && k_use[0] && strcmp(k_use, "sig") != 0) continue;
    if (k_alg && k_alg[0] && strcmp(k_alg, alg) != 0) continue;

    if (starts_with(alg, "RS") || starts_with(alg, "PS")) {
      const char *n_b64 = NULL, *e_b64 = NULL;
      if (!k_kty || strcmp(k_kty, "RSA") != 0) continue;
      if (!aj_get_str(k, "n", &n_b64) || !aj_get_str(k, "e", &e_b64)) continue;
      if (!n_b64[0] || !e_b64[0]) continue;
      uint8_t *n = NULL, *e = NULL;
      size_t n_len = 0, e_len = 0;
      if (!aid_b64url_decode(n_b64, &n, &n_len) ||
          !aid_b64url_decode(e_b64, &e, &e_len)) {
        free(n);
        free(e);
        continue;
      }
      bool ok = rsa_key_acceptable(n, n_len, e, e_len);
      bool verified = false;
      if (ok) {
        uint8_t digest[64];
        size_t dlen = aid_hash_len(hash_alg);
        aid_hash(hash_alg, signing_input, signing_len, digest);
        if (alg[0] == 'R')
          verified = aid_rsa_verify_pkcs1(n, n_len, e, e_len, hash_alg, digest,
                                          dlen, sig, sig_len);
        else
          verified = aid_rsa_verify_pss(n, n_len, e, e_len, hash_alg, digest,
                                        dlen, sig, sig_len);
      }
      free(n);
      free(e);
      if (verified) return true;
      continue;
    }

    if (starts_with(alg, "ES")) {
      AidCurveId curve;
      const char *expected_crv;
      size_t coord_len;
      if (strcmp(alg, "ES256") == 0) {
        curve = AID_CURVE_P256;
        expected_crv = "P-256";
        coord_len = 32;
      } else if (strcmp(alg, "ES384") == 0) {
        curve = AID_CURVE_P384;
        expected_crv = "P-384";
        coord_len = 48;
      } else if (strcmp(alg, "ES512") == 0) {
        curve = AID_CURVE_P521;
        expected_crv = "P-521";
        coord_len = 66;
      } else {
        continue;
      }
      const char *crv = NULL, *x_b64 = NULL, *y_b64 = NULL;
      if (!k_kty || strcmp(k_kty, "EC") != 0) continue;
      (void)aj_get_str(k, "crv", &crv);
      if (!crv || strcmp(crv, expected_crv) != 0) continue;
      if (!aj_get_str(k, "x", &x_b64) || !aj_get_str(k, "y", &y_b64)) continue;
      if (!x_b64[0] || !y_b64[0]) continue;
      if (sig_len != coord_len * 2) continue;
      uint8_t *x = NULL, *y = NULL;
      size_t x_len = 0, y_len = 0;
      if (!aid_b64url_decode(x_b64, &x, &x_len) ||
          !aid_b64url_decode(y_b64, &y, &y_len)) {
        free(x);
        free(y);
        continue;
      }
      if (!ec_coords_in_range(curve, x, x_len, y, y_len)) {
        free(x);
        free(y);
        continue;
      }
      /* Left-pad coordinates to the field size for the verifier. */
      size_t flen = aid_curve_field_bytes(curve);
      uint8_t *pub = (uint8_t *)calloc(flen * 2, 1);
      if (!pub) {
        free(x);
        free(y);
        continue;
      }
      if (x_len <= flen && y_len <= flen) {
        memcpy(pub + (flen - x_len), x, x_len);
        memcpy(pub + flen + (flen - y_len), y, y_len);
        bool verified = aid_ecdsa_verify(curve, pub, flen * 2, hash_alg,
                                         signing_input, signing_len, sig,
                                         sig_len);
        free(pub);
        free(x);
        free(y);
        if (verified) return true;
        continue;
      }
      /* Oversized coordinates with leading zeros: trim and re-check. */
      const uint8_t *xs = x, *ys = y;
      size_t xl = x_len, yl = y_len;
      while (xl > flen && xs[0] == 0) { xs++; xl--; }
      while (yl > flen && ys[0] == 0) { ys++; yl--; }
      if (xl <= flen && yl <= flen) {
        memcpy(pub + (flen - xl), xs, xl);
        memcpy(pub + flen + (flen - yl), ys, yl);
        bool verified = aid_ecdsa_verify(curve, pub, flen * 2, hash_alg,
                                         signing_input, signing_len, sig,
                                         sig_len);
        free(pub);
        free(x);
        free(y);
        if (verified) return true;
        continue;
      }
      free(pub);
      free(x);
      free(y);
      continue;
    }

    if (strcmp(alg, "EdDSA") == 0) {
      const char *crv = NULL, *x_b64 = NULL;
      if (!k_kty || strcmp(k_kty, "OKP") != 0) continue;
      (void)aj_get_str(k, "crv", &crv);
      if (!crv || strcmp(crv, "Ed25519") != 0) continue;
      if (!aj_get_str(k, "x", &x_b64) || !x_b64[0]) continue;
      uint8_t *x = NULL;
      size_t x_len = 0;
      if (!aid_b64url_decode(x_b64, &x, &x_len)) continue;
      bool verified = x_len == 32 && sig_len == 64 &&
                      aid_ed25519_verify(x, signing_input, signing_len, sig);
      free(x);
      if (verified) return true;
      continue;
    }
  }
  return false;
}

static bool split_jwt(const char *token, char **seg0, char **seg1,
                      char **seg2) {
  const char *d1 = strchr(token, '.');
  if (!d1) return false;
  const char *d2 = strchr(d1 + 1, '.');
  if (!d2) return false;
  if (strchr(d2 + 1, '.') != NULL) return false;
  *seg0 = aid_strndup(token, (size_t)(d1 - token));
  *seg1 = aid_strndup(d1 + 1, (size_t)(d2 - (d1 + 1)));
  *seg2 = aid_strdup(d2 + 1);
  return *seg0 && *seg1 && *seg2;
}

/* Signature-only verification against JWKS JSON text. On success the
 * claims JSON (reserialized) is returned via claims_out. */
static int verify_signature_with_jwks(const AidVerifyOptions *opts,
                                      const char *jwks_json,
                                      char **claims_out, AidError *err) {
  *claims_out = NULL;
  const char *token = opts->id_token ? opts->id_token : "";
  if (token[0] == '\0') {
    aid_err_set(err, AID_ERR_TOKEN, "ID token is empty");
    return -1;
  }
  char *seg0 = NULL, *seg1 = NULL, *seg2 = NULL;
  if (!split_jwt(token, &seg0, &seg1, &seg2)) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token must be a compact 3-part JWS");
    return -1;
  }
  uint8_t *header_raw = NULL;
  size_t header_len = 0;
  if (!aid_b64url_decode(seg0, &header_raw, &header_len)) {
    aid_err_set(err, AID_ERR_TOKEN, "Failed to decode ID token header");
    free(seg0);
    free(seg1);
    free(seg2);
    return -1;
  }
  char *header_text = aid_strndup((const char *)header_raw, header_len);
  free(header_raw);
  AjValue *header = header_text ? aj_parse(header_text) : NULL;
  free(header_text);
  if (!header || header->type != AJ_OBJ) {
    aj_free(header);
    aid_err_set(err, AID_ERR_TOKEN, "ID token header is not valid JSON");
    free(seg0);
    free(seg1);
    free(seg2);
    return -1;
  }
  static const char *const forbidden[] = {"jwk", "jku", "x5u", "x5c", "crit"};
  for (size_t i = 0; i < sizeof(forbidden) / sizeof(*forbidden); i++) {
    if (aj_get(header, forbidden[i])) {
      aid_err_setf(err, AID_ERR_TOKEN,
                   "ID token header contains unsupported \"%s\" parameter",
                   forbidden[i]);
      aj_free(header);
      free(seg0);
      free(seg1);
      free(seg2);
      return -1;
    }
  }
  const char *alg = NULL, *kid = NULL;
  (void)aj_get_str(header, "alg", &alg);
  (void)aj_get_str(header, "kid", &kid);
  /* Copy: aj_free(header) below releases the backing strings. */
  char *alg_owned = aid_strdup(alg ? alg : "");
  char *kid_owned = aid_strdup(kid ? kid : "");
  alg = alg_owned;
  kid = kid_owned;

  const char *const *allowed = opts->algorithms;
  size_t n_allowed = opts->algorithm_count;
  if (n_allowed == 0) {
    allowed = DEFAULT_ALGS;
    n_allowed = sizeof(DEFAULT_ALGS) / sizeof(*DEFAULT_ALGS);
  }
  bool alg_allowed = alg[0] && strcmp(alg, "none") != 0 &&
                     !starts_with(alg, "HS") &&
                     aid_str_list_contains(allowed, n_allowed, alg);
  if (!alg_allowed) {
    aid_err_setf(err, AID_ERR_TOKEN,
                 "Disallowed or unsupported ID token signing algorithm \"%s\"",
                 alg);
    aj_free(header);
    free(seg0);
    free(seg1);
    free(seg2);
    free(alg_owned);
    free(kid_owned);
    return -1;
  }
  aj_free(header);

  uint8_t *payload_raw = NULL;
  size_t payload_len = 0;
  if (!aid_b64url_decode(seg1, &payload_raw, &payload_len)) {
    aid_err_set(err, AID_ERR_TOKEN, "Failed to decode ID token payload");
    free(seg0);
    free(seg1);
    free(seg2);
    free(alg_owned);
    free(kid_owned);
    return -1;
  }
  char *payload_text = aid_strndup((const char *)payload_raw, payload_len);
  free(payload_raw);
  AjValue *claims = payload_text ? aj_parse(payload_text) : NULL;
  free(payload_text);
  if (!claims || claims->type != AJ_OBJ) {
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "ID token payload is not a JSON object");
    free(seg0);
    free(seg1);
    free(seg2);
    free(alg_owned);
    free(kid_owned);
    return -1;
  }
  uint8_t *sig = NULL;
  size_t sig_len = 0;
  if (!aid_b64url_decode(seg2, &sig, &sig_len) || sig_len == 0) {
    free(sig);
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "ID token signature is invalid or missing");
    free(seg0);
    free(seg1);
    free(seg2);
    free(alg_owned);
    free(kid_owned);
    return -1;
  }

  AidSb input_sb;
  aid_sb_init(&input_sb);
  aid_sb_puts(&input_sb, seg0);
  aid_sb_putc(&input_sb, '.');
  aid_sb_puts(&input_sb, seg1);
  char *signing_input = aid_sb_finish(&input_sb);
  free(seg0);
  free(seg1);
  free(seg2);

  AjValue *jwks_root = aj_parse(jwks_json ? jwks_json : "");
  bool verified = false;
  if (jwks_root && jwks_root->type == AJ_OBJ) {
    verified = try_verify_with_keys(jwks_root, alg, kid,
                                    (const uint8_t *)signing_input,
                                    strlen(signing_input), sig, sig_len);
  }
  aj_free(jwks_root);
  free(signing_input);
  free(sig);
  free(alg_owned);
  free(kid_owned);
  if (!verified) {
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "ID token signature verification failed");
    return -1;
  }
  *claims_out = aj_serialize(claims);
  aj_free(claims);
  if (!*claims_out) {
    aid_err_set(err, AID_ERR_TOKEN, "Out of memory");
    return -1;
  }
  return 0;
}

int aid_validate_id_token_claims(const char *claims_json, const char *issuer,
                                 const char *audience, const char *nonce,
                                 bool nonce_required,
                                 int64_t clock_tolerance_seconds,
                                 const int64_t *max_age_seconds,
                                 int64_t now_sec, AidError *err) {
  AjValue *claims = aj_parse(claims_json ? claims_json : "");
  if (!claims || claims->type != AJ_OBJ) {
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "ID token payload is not a JSON object");
    return -1;
  }
  int rc = -1;
  const char *iss = NULL;
  char *norm_claim = NULL, *norm_expected = NULL;
  AidError nerr;
  aid_error_init(&nerr);
  if (!aj_get_str(claims, "iss", &iss) ||
      aid_normalize_issuer(iss, &norm_claim, &nerr) != 0) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token has an invalid issuer claim");
    goto done;
  }
  if (aid_normalize_issuer(issuer ? issuer : "", &norm_expected, &nerr) != 0 ||
      !aid_streq(norm_claim, norm_expected)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "ID token issuer does not match the configured issuer");
    goto done;
  }
  const char *sub = NULL;
  if (!aj_get_str(claims, "sub", &sub) || !sub[0]) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token is missing \"sub\"");
    goto done;
  }
  const AjValue *aud = aj_get(claims, "aud");
  if (aud && aud->type == AJ_STR) {
    if (!aid_streq(aud->string, audience ? audience : "")) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token audience does not match clientID");
      goto done;
    }
  } else if (aud && aud->type == AJ_ARR) {
    bool found = false;
    for (size_t i = 0; i < aud->count; i++) {
      if (aud->items[i]->type == AJ_STR &&
          aid_streq(aud->items[i]->string, audience ? audience : ""))
        found = true;
    }
    if (!found) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token audience does not include clientID");
      goto done;
    }
    if (aud->count > 1) {
      const char *azp = NULL;
      if (!aj_get_str(claims, "azp", &azp) ||
          !aid_streq(azp, audience ? audience : "")) {
        aid_err_set(err, AID_ERR_TOKEN,
                    "Multi-audience ID token must have matching \"azp\" "
                    "claim");
        goto done;
      }
    }
  } else {
    aid_err_set(err, AID_ERR_TOKEN,
                "ID token is missing a valid \"aud\" claim");
    goto done;
  }
  const AjValue *azp_raw = aj_get(claims, "azp");
  if (azp_raw) {
    if (azp_raw->type != AJ_STR ||
        !aid_streq(azp_raw->string, audience ? audience : "")) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token \"azp\" does not match clientID");
      goto done;
    }
  }
  double skew = clock_tolerance_seconds < 0
                    ? 0
                    : (double)clock_tolerance_seconds;
  double now = (double)now_sec;
  double exp;
  if (!aj_get_num(claims, "exp", &exp)) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token is missing numeric \"exp\"");
    goto done;
  }
  if (now - skew >= exp) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token has expired");
    goto done;
  }
  double iat;
  if (!aj_get_num(claims, "iat", &iat)) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token is missing numeric \"iat\"");
    goto done;
  }
  if (iat > now + skew) {
    aid_err_set(err, AID_ERR_TOKEN, "ID token \"iat\" is in the future");
    goto done;
  }
  if (aj_get(claims, "nbf")) {
    double nbf;
    if (!aj_get_num(claims, "nbf", &nbf)) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token \"nbf\" claim must be a finite number");
      goto done;
    }
    if (now + skew < nbf) {
      aid_err_set(err, AID_ERR_TOKEN, "ID token is not yet valid (nbf)");
      goto done;
    }
  }
  const char *claim_nonce = NULL;
  bool has_nonce = aj_get_str(claims, "nonce", &claim_nonce);
  if (nonce && nonce[0]) {
    if (nonce_required && (!has_nonce || !claim_nonce[0])) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token is missing expected \"nonce\"");
      goto done;
    }
    if (has_nonce && !aid_ct_streq(claim_nonce, nonce)) {
      aid_err_set(err, AID_ERR_TOKEN, "ID token \"nonce\" mismatch");
      goto done;
    }
  } else if (nonce_required) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Expected nonce is required for ID token verification");
    goto done;
  }
  if (max_age_seconds) {
    double auth_time;
    if (!aj_get_num(claims, "auth_time", &auth_time)) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token is missing \"auth_time\" required by max_age");
      goto done;
    }
    if (auth_time > now + skew) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token \"auth_time\" is in the future");
      goto done;
    }
    if (now - auth_time > (double)*max_age_seconds + skew) {
      aid_err_set(err, AID_ERR_TOKEN,
                  "ID token \"auth_time\" exceeds requested max_age");
      goto done;
    }
  }
  rc = 0;
done:
  free(norm_claim);
  free(norm_expected);
  aj_free(claims);
  return rc;
}

static int finish_verified(const AidVerifyOptions *opts, char *claims_raw,
                           char **claims_json_out, AidError *err) {
  int64_t now_sec = aid_env_now_ms(opts->env) / 1000;
  int rc = aid_validate_id_token_claims(claims_raw, opts->issuer,
                                        opts->audience, opts->nonce,
                                        opts->nonce_required,
                                        opts->clock_tolerance_seconds,
                                        opts->max_age_seconds, now_sec, err);
  if (rc == 0) *claims_json_out = claims_raw;
  else free(claims_raw);
  return rc;
}

int aid_verify_token_with_jwks_json(const AidVerifyOptions *opts,
                                    const char *jwks_json,
                                    char **claims_json_out, AidError *err) {
  char *claims_raw = NULL;
  if (verify_signature_with_jwks(opts, jwks_json, &claims_raw, err) != 0)
    return -1;
  return finish_verified(opts, claims_raw, claims_json_out, err);
}

int aid_verify_id_token_cached(AidJwksCache *jwks_cache,
                               const AidVerifyOptions *opts,
                               char **claims_json_out, AidError *err) {
  char *claims_raw = NULL;
  char *jwks_json = NULL;
  int rc = -1;
  if (aid_jwks_cache_get(jwks_cache, opts->jwks_uri, false, &jwks_json,
                         err) != 0)
    return -1;
  if (verify_signature_with_jwks(opts, jwks_json, &claims_raw, err) == 0) {
    rc = finish_verified(opts, claims_raw, claims_json_out, err);
    claims_raw = NULL; /* owned by finish_verified now */
  } else {
    free(jwks_json);
    jwks_json = NULL;
    if (aid_jwks_cache_get(jwks_cache, opts->jwks_uri, true, &jwks_json,
                           err) == 0) {
      if (verify_signature_with_jwks(opts, jwks_json, &claims_raw, err) == 0) {
        rc = finish_verified(opts, claims_raw, claims_json_out, err);
        claims_raw = NULL; /* owned by finish_verified now */
      }
    }
  }
  free(jwks_json);
  free(claims_raw);
  return rc;
}

static const AidHttpTransport *resolve_transport(
    const AidHttpTransport *transport, AidHttpTransport *fallback) {
  if (transport) return transport;
  if (aid_curl_transport(fallback)) return fallback;
  return NULL;
}

int aid_verify_id_token(const AidVerifyOptions *opts, char **claims_json_out,
                        AidError *err) {
  *claims_json_out = NULL;
  if (opts->jwks_json) {
    return aid_verify_token_with_jwks_json(opts, opts->jwks_json,
                                           claims_json_out, err);
  }
  AidHttpTransport fallback;
  const AidHttpTransport *transport = resolve_transport(opts->transport,
                                                        &fallback);
  if (!transport) {
    aid_err_set(err, AID_ERR_NETWORK,
                "No HTTP transport configured (build with AID_WITH_CURL or "
                "inject an AidHttpTransport)");
    return -1;
  }
  /* Ephemeral cache gives the same fetch/rotation semantics. */
  AidJwksCache *cache = aid_jwks_cache_new(opts->timeout_ms, transport,
                                           opts->env);
  if (!cache) {
    aid_err_set(err, AID_ERR_DISCOVERY, "Out of memory");
    return -1;
  }
  char *claims_raw = NULL;
  char *jwks_json = NULL;
  int rc = -1;
  if (aid_jwks_cache_get(cache, opts->jwks_uri, false, &jwks_json, err) == 0) {
    if (verify_signature_with_jwks(opts, jwks_json, &claims_raw, err) == 0) {
      rc = finish_verified(opts, claims_raw, claims_json_out, err);
      claims_raw = NULL;
    } else {
      AidError sig_err;
      aid_err_copy(&sig_err, err);
      free(jwks_json);
      jwks_json = NULL;
      if (aid_jwks_cache_get(cache, opts->jwks_uri, true, &jwks_json,
                             err) == 0) {
        if (verify_signature_with_jwks(opts, jwks_json, &claims_raw,
                                       err) == 0) {
          rc = finish_verified(opts, claims_raw, claims_json_out, err);
          claims_raw = NULL;
        } else {
          aid_err_copy(err, &sig_err);
        }
      }
    }
  }
  free(jwks_json);
  free(claims_raw);
  aid_jwks_cache_free(cache);
  return rc;
}

/* ------------------------------------------------------------------ */
/* User from claims                                                   */
/* ------------------------------------------------------------------ */

static bool is_reserved_claim(const char *key) {
  static const char *const reserved[] = {
      "iss", "aud", "exp", "iat", "nbf", "sub",   "nonce",
      "at_hash", "c_hash", "auth_time", "azp", "jti",
  };
  for (size_t i = 0; i < sizeof(reserved) / sizeof(*reserved); i++) {
    if (strcmp(key, reserved[i]) == 0) return true;
  }
  return false;
}

int aid_user_from_claims_json(const char *claims_json, AidUser *out,
                              AidError *err) {
  memset(out, 0, sizeof(*out));
  AjValue *claims = aj_parse(claims_json ? claims_json : "");
  if (!claims || claims->type != AJ_OBJ) {
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "Claims are missing \"sub\"");
    return -1;
  }
  const char *sub = NULL;
  if (!aj_get_str(claims, "sub", &sub) || !sub[0]) {
    aj_free(claims);
    aid_err_set(err, AID_ERR_TOKEN, "Claims are missing \"sub\"");
    return -1;
  }
  out->sub = aid_strdup(sub);
  struct {
    const char *key;
    char **dst;
  } str_fields[] = {
      {"name", &out->name},
      {"given_name", &out->given_name},
      {"family_name", &out->family_name},
      {"middle_name", &out->middle_name},
      {"nickname", &out->nickname},
      {"preferred_username", &out->preferred_username},
      {"username", &out->username},
      {"email", &out->email},
      {"picture", &out->picture},
      {"locale", &out->locale},
  };
  for (size_t i = 0; i < sizeof(str_fields) / sizeof(*str_fields); i++) {
    const char *v = NULL;
    if (aj_get_str(claims, str_fields[i].key, &v))
      *str_fields[i].dst = aid_strdup(v);
  }
  bool ev = false;
  if (aj_get_bool(claims, "email_verified", &ev)) {
    out->has_email_verified = true;
    out->email_verified = ev;
  }
  AjValue *extra = aj_new_obj();
  for (size_t i = 0; i < claims->kcount; i++) {
    const char *key = claims->keys[i];
    const AjValue *val = claims->vals[i];
    bool mapped = false;
    if (strcmp(key, "sub") == 0) mapped = true;
    for (size_t j = 0; j < sizeof(str_fields) / sizeof(*str_fields); j++) {
      if (strcmp(key, str_fields[j].key) == 0 && val->type == AJ_STR)
        mapped = true;
    }
    if (strcmp(key, "email_verified") == 0 && val->type == AJ_BOOL)
      mapped = true;
    if (!mapped && !is_reserved_claim(key))
      aj_obj_set(extra, key, aj_clone(val));
  }
  if (extra->kcount > 0) out->extra_claims_json = aj_serialize(extra);
  aj_free(extra);
  aj_free(claims);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Token normalization                                                */
/* ------------------------------------------------------------------ */

int normalize_tokens_with_env(const AjValue *root, const char *prev_refresh,
                              int64_t now_ms, const AidEnv *env,
                              AidTokens *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  const char *access = NULL;
  if (!aj_get_str(root, "access_token", &access) || !access[0]) {
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Token response did not contain a valid access_token");
    return -1;
  }
  if (now_ms == 0) now_ms = aid_env_now_ms(env);
  out->access_token = aid_strdup(access);
  const char *token_type = NULL;
  out->token_type =
      aid_strdup(aj_get_str(root, "token_type", &token_type) && token_type[0]
                     ? token_type
                     : "Bearer");
  const char *id_token = NULL;
  if (aj_get_str(root, "id_token", &id_token) && id_token[0])
    out->id_token = aid_strdup(id_token);
  const char *refresh = NULL;
  if (aj_get_str(root, "refresh_token", &refresh) && refresh[0])
    out->refresh_token = aid_strdup(refresh);
  else if (prev_refresh && prev_refresh[0])
    out->refresh_token = aid_strdup(prev_refresh);
  const char *scope = NULL;
  if (aj_get_str(root, "scope", &scope) && scope[0])
    out->scope = aid_strdup(scope);
  double expires_in;
  if (aj_get_num(root, "expires_in", &expires_in) && expires_in >= 0) {
    out->has_expires_in = true;
    out->expires_in = expires_in;
    out->has_expires_at = true;
    out->expires_at = now_ms + (int64_t)(expires_in * 1000.0);
  }
  out->obtained_at = now_ms;
  return 0;
}

int aid_normalize_token_response_json(const char *json,
                                      const char *previous_refresh_token,
                                      int64_t now_ms, AidTokens *out,
                                      AidError *err) {
  memset(out, 0, sizeof(*out));
  AjValue *root = aj_parse(json ? json : "");
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set(err, AID_ERR_AUTHENTICATION,
                "Token response did not contain a valid access_token");
    return -1;
  }
  int rc = normalize_tokens_with_env(root, previous_refresh_token, now_ms,
                                     NULL, out, err);
  aj_free(root);
  return rc;
}

/* ------------------------------------------------------------------ */
/* Device authorization parsing                                       */
/* ------------------------------------------------------------------ */

char *aid_format_user_code(const char *user_code) {
  if (!user_code) return aid_strdup("");
  AidSb clean;
  aid_sb_init(&clean);
  for (const char *p = user_code; *p; p++) {
    char c = *p;
    if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
      aid_sb_putc(&clean, c);
  }
  char *cleaned = aid_sb_finish(&clean);
  if (!cleaned || cleaned[0] == '\0') {
    free(cleaned);
    return aid_strdup(user_code);
  }
  AidSb out;
  aid_sb_init(&out);
  size_t n = strlen(cleaned);
  for (size_t i = 0; i < n; i += 4) {
    if (i > 0) aid_sb_putc(&out, '-');
    size_t chunk = n - i < 4 ? n - i : 4;
    aid_sb_putn(&out, cleaned + i, chunk);
  }
  free(cleaned);
  return aid_sb_finish(&out);
}

static bool payload_string(const AjValue *root, const char *key,
                           const char **out) {
  const char *v = NULL;
  return aj_get_str(root, key, &v) && v[0] != '\0' && (*out = v, true);
}

int parse_device_authorization_obj(const AjValue *root, int64_t now_ms,
                                   AidDeviceAuthorization *out, AidError *err) {
  memset(out, 0, sizeof(*out));
  const char *device_code = NULL, *user_code = NULL, *v_uri = NULL,
             *v_complete = NULL;
  if (!payload_string(root, "device_code", &device_code)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response is missing \"device_code\"");
    return -1;
  }
  if (!payload_string(root, "user_code", &user_code)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response is missing \"user_code\"");
    return -1;
  }
  if (!payload_string(root, "verification_uri", &v_uri)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response is missing \"verification_uri\"");
    return -1;
  }
  if (!payload_string(root, "verification_uri_complete", &v_complete)) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response is missing "
                "\"verification_uri_complete\"");
    return -1;
  }
  double expires_in;
  if (!aj_get_num(root, "expires_in", &expires_in) || expires_in <= 0) {
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response has an invalid \"expires_in\"");
    return -1;
  }
  double interval = 5.0;
  double raw_interval;
  if (aj_get_num(root, "interval", &raw_interval) && raw_interval > 0)
    interval = raw_interval;
  out->device_code = aid_strdup(device_code);
  out->user_code = aid_strdup(user_code);
  out->formatted_user_code = aid_format_user_code(user_code);
  out->verification_uri = aid_strdup(v_uri);
  out->verification_uri_complete = aid_strdup(v_complete);
  out->expires_in_seconds = expires_in;
  out->expires_at = now_ms + (int64_t)(expires_in * 1000.0);
  out->interval_seconds = interval;
  return 0;
}

int aid_parse_device_authorization_json(const char *json, int64_t now_ms,
                                        AidDeviceAuthorization *out,
                                        AidError *err) {
  memset(out, 0, sizeof(*out));
  AjValue *root = aj_parse(json ? json : "");
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    aid_err_set(err, AID_ERR_TOKEN,
                "Device authorization response was not valid JSON");
    return -1;
  }
  int rc = parse_device_authorization_obj(root, now_ms, out, err);
  aj_free(root);
  return rc;
}

static const char *const DEVICE_CODES[] = {"authorization_pending",
                                           "slow_down", "access_denied",
                                           "expired_token"};

const char *const *aid_device_flow_error_codes(size_t *out_count) {
  *out_count = sizeof(DEVICE_CODES) / sizeof(*DEVICE_CODES);
  return DEVICE_CODES;
}

bool aid_device_error_from_payload_json(const char *json, char *out_code,
                                        size_t out_code_cap) {
  if (!json || !out_code || out_code_cap == 0) return false;
  out_code[0] = '\0';
  AjValue *root = aj_parse(json);
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    return false;
  }
  const char *code = NULL;
  bool found = false;
  if (aj_get_str(root, "error", &code)) {
    for (size_t i = 0; i < sizeof(DEVICE_CODES) / sizeof(*DEVICE_CODES); i++) {
      if (strcmp(code, DEVICE_CODES[i]) == 0) {
        aid_copy_str(out_code, out_code_cap, code);
        found = true;
        break;
      }
    }
  }
  aj_free(root);
  return found;
}

/* ------------------------------------------------------------------ */
/* DPoP                                                               */
/* ------------------------------------------------------------------ */

struct AidDpopKeyPair {
  uint8_t priv[32];
  uint8_t pub[64];
};

int aid_create_dpop_key_pair(const AidEnv *env, AidDpopKeyPair **out,
                             AidError *err) {
  *out = NULL;
  AidDpopKeyPair *kp = (AidDpopKeyPair *)calloc(1, sizeof(*kp));
  if (!kp) {
    aid_err_set(err, AID_ERR_TOKEN, "Failed to generate DPoP key pair");
    return -1;
  }
  for (int attempt = 0; attempt < 100; attempt++) {
    if (!aid_env_random_bytes(env, kp->priv, 32)) {
      free(kp);
      aid_err_set(err, AID_ERR_TOKEN, "Failed to generate DPoP key pair");
      return -1;
    }
    if (aid_p256_public_key(kp->priv, kp->pub)) {
      *out = kp;
      return 0;
    }
  }
  free(kp);
  aid_err_set(err, AID_ERR_TOKEN, "Failed to generate DPoP key pair");
  return -1;
}

void aid_dpop_key_pair_free(AidDpopKeyPair *key_pair) { free(key_pair); }

static char *thumbprint_of_xy(const char *x, const char *y) {
  AjValue *jwk = aj_new_obj();
  aj_obj_set(jwk, "crv", aj_new_str("P-256"));
  aj_obj_set(jwk, "kty", aj_new_str("EC"));
  aj_obj_set(jwk, "x", aj_new_str(x));
  aj_obj_set(jwk, "y", aj_new_str(y));
  char *canonical = aj_serialize(jwk);
  aj_free(jwk);
  if (!canonical) return NULL;
  uint8_t digest[32];
  aid_sha256((const uint8_t *)canonical, strlen(canonical), digest);
  free(canonical);
  return aid_b64url_encode(digest, 32);
}

int aid_dpop_public_jwk_json(const AidDpopKeyPair *key_pair, char **out) {
  *out = NULL;
  char *x = aid_b64url_encode(key_pair->pub, 32);
  char *y = aid_b64url_encode(key_pair->pub + 32, 32);
  AjValue *jwk = aj_new_obj();
  aj_obj_set(jwk, "kty", aj_new_str("EC"));
  aj_obj_set(jwk, "crv", aj_new_str("P-256"));
  aj_obj_set(jwk, "x", aj_new_str(x ? x : ""));
  aj_obj_set(jwk, "y", aj_new_str(y ? y : ""));
  free(x);
  free(y);
  *out = aj_serialize(jwk);
  aj_free(jwk);
  return *out ? 0 : -1;
}

int aid_dpop_thumbprint(const AidDpopKeyPair *key_pair, char **out) {
  char *x = aid_b64url_encode(key_pair->pub, 32);
  char *y = aid_b64url_encode(key_pair->pub + 32, 32);
  *out = thumbprint_of_xy(x ? x : "", y ? y : "");
  free(x);
  free(y);
  return *out ? 0 : -1;
}

char *aid_jwk_thumbprint_json(const char *jwk_json) {
  AjValue *jwk = aj_parse(jwk_json ? jwk_json : "");
  if (!jwk || jwk->type != AJ_OBJ) {
    aj_free(jwk);
    return thumbprint_of_xy("", "");
  }
  const char *kty = "", *crv = "", *x = "", *y = "";
  const char *v;
  if (aj_get_str(jwk, "kty", &v)) kty = v;
  if (aj_get_str(jwk, "crv", &v)) crv = v;
  if (aj_get_str(jwk, "x", &v)) x = v;
  if (aj_get_str(jwk, "y", &v)) y = v;
  /* RFC 7638 canonical form for EC keys: crv, kty, x, y (lexicographic). */
  AjValue *canon = aj_new_obj();
  aj_obj_set(canon, "crv", aj_new_str(crv));
  aj_obj_set(canon, "kty", aj_new_str(kty));
  aj_obj_set(canon, "x", aj_new_str(x));
  aj_obj_set(canon, "y", aj_new_str(y));
  char *canonical = aj_serialize(canon);
  aj_free(canon);
  aj_free(jwk);
  if (!canonical) return NULL;
  uint8_t digest[32];
  aid_sha256((const uint8_t *)canonical, strlen(canonical), digest);
  free(canonical);
  return aid_b64url_encode(digest, 32);
}

int aid_create_dpop_proof_env(const AidEnv *env,
                              const AidDpopKeyPair *key_pair,
                              const char *method, const char *url,
                              const char *access_token, int64_t now_ms,
                              char **out, AidError *err) {
  *out = NULL;
  char *jti = NULL;
  if (aid_random_string(env, 32, &jti, err) != 0) return -1;
  char *method_upper = aid_lower_dup(method ? method : "");
  if (method_upper) {
    for (char *p = method_upper; *p; p++) *p = (char)toupper((unsigned char)*p);
  }
  AjValue *claims = aj_new_obj();
  aj_obj_set(claims, "jti", aj_new_str(jti));
  aj_obj_set(claims, "htm", aj_new_str(method_upper ? method_upper : ""));
  aj_obj_set(claims, "htu", aj_new_str(url ? url : ""));
  aj_obj_set(claims, "iat", aj_new_num((double)(now_ms / 1000)));
  if (access_token && access_token[0]) {
    uint8_t digest[32];
    aid_sha256((const uint8_t *)access_token, strlen(access_token), digest);
    char *ath = aid_b64url_encode(digest, 32);
    aj_obj_set(claims, "ath", aj_new_str(ath ? ath : ""));
    free(ath);
  }
  char *jwk_json = NULL;
  aid_dpop_public_jwk_json(key_pair, &jwk_json);
  AjValue *jwk = jwk_json ? aj_parse(jwk_json) : NULL;
  free(jwk_json);
  AjValue *header = aj_new_obj();
  aj_obj_set(header, "typ", aj_new_str(AID_DPOP_PROOF_TYPE));
  aj_obj_set(header, "alg", aj_new_str("ES256"));
  aj_obj_set(header, "jwk", jwk ? jwk : aj_new_obj());
  char *header_json = aj_serialize(header);
  char *claims_json = aj_serialize(claims);
  aj_free(header);
  aj_free(claims);
  free(jti);
  free(method_upper);
  if (!header_json || !claims_json) {
    free(header_json);
    free(claims_json);
    aid_err_set(err, AID_ERR_TOKEN, "Failed to encode DPoP proof");
    return -1;
  }
  char *h_b64 = aid_b64url_encode_str(header_json);
  char *c_b64 = aid_b64url_encode_str(claims_json);
  free(header_json);
  free(claims_json);
  AidSb input_sb;
  aid_sb_init(&input_sb);
  aid_sb_puts(&input_sb, h_b64);
  aid_sb_putc(&input_sb, '.');
  aid_sb_puts(&input_sb, c_b64);
  free(h_b64);
  free(c_b64);
  char *signing_input = aid_sb_finish(&input_sb);
  uint8_t digest[32];
  aid_sha256((const uint8_t *)signing_input, strlen(signing_input), digest);
  uint8_t sig[64];
  if (!aid_ecdsa_p256_sign(key_pair->priv, digest, sig)) {
    free(signing_input);
    aid_err_set(err, AID_ERR_TOKEN, "Failed to sign DPoP proof");
    return -1;
  }
  char *sig_b64 = aid_b64url_encode(sig, 64);
  AidSb out_sb;
  aid_sb_init(&out_sb);
  aid_sb_puts(&out_sb, signing_input);
  aid_sb_putc(&out_sb, '.');
  aid_sb_puts(&out_sb, sig_b64);
  free(sig_b64);
  free(signing_input);
  *out = aid_sb_finish(&out_sb);
  return *out ? 0 : -1;
}

int aid_create_dpop_proof(const AidDpopKeyPair *key_pair, const char *method,
                          const char *url, const char *access_token,
                          int64_t now_ms, char **out, AidError *err) {
  return aid_create_dpop_proof_env(NULL, key_pair, method, url, access_token,
                                   now_ms, out, err);
}

bool aid_is_dpop_bound_token(const char *token_type) {
  if (!token_type) return false;
  char *t = aid_str_trim(token_type);
  bool ok = t && aid_strcaseeq(t, "DPoP");
  free(t);
  return ok;
}

const char *aid_authorization_scheme(const char *token_type) {
  return aid_is_dpop_bound_token(token_type) ? "DPoP" : "Bearer";
}

/* ------------------------------------------------------------------ */
/* Sealed payloads (AES-256-GCM, mirrors Go SealPayload/OpenPayload)  */
/* ------------------------------------------------------------------ */

int aid_seal_payload(const AidEnv *env, const char *secret,
                     const char *payload_json, int64_t ttl_ms, int64_t now_ms,
                     char **out, AidError *err) {
  *out = NULL;
  if (!secret || strlen(secret) < 16) {
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "Session secret must be at least 16 characters");
    return -1;
  }
  AjValue *data = aj_parse(payload_json ? payload_json : "");
  if (!data) {
    aid_err_set(err, AID_ERR_SESSION, "Failed to encode payload");
    return -1;
  }
  AjValue *envelope = aj_new_obj();
  aj_obj_set(envelope, "exp", aj_new_num((double)(now_ms / 1000 + ttl_ms / 1000)));
  aj_obj_set(envelope, "data", data);
  char *env_json = aj_serialize(envelope);
  aj_free(envelope);
  if (!env_json) {
    aid_err_set(err, AID_ERR_SESSION, "Failed to encode sealed envelope");
    return -1;
  }
  uint8_t key[32];
  aid_sha256((const uint8_t *)secret, strlen(secret), key);
  uint8_t nonce[12];
  if (!aid_env_random_bytes(env, nonce, 12)) {
    free(env_json);
    aid_err_set(err, AID_ERR_SESSION, "Failed to generate GCM nonce");
    return -1;
  }
  size_t pt_len = strlen(env_json);
  uint8_t *ct = (uint8_t *)malloc(pt_len ? pt_len : 1);
  uint8_t tag[16];
  bool ok = ct && aid_aes256_gcm_encrypt(key, nonce, NULL, 0,
                                         (const uint8_t *)env_json, pt_len, ct,
                                         tag);
  free(env_json);
  if (!ok) {
    free(ct);
    aid_err_set(err, AID_ERR_SESSION, "Failed to initialize GCM");
    return -1;
  }
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_putn(&sb, (const char *)nonce, 12);
  aid_sb_putn(&sb, (const char *)ct, pt_len);
  aid_sb_putn(&sb, (const char *)tag, 16);
  free(ct);
  char *joined = aid_sb_finish(&sb);
  *out = aid_b64url_encode((const uint8_t *)joined, 12 + pt_len + 16);
  free(joined);
  return *out ? 0 : -1;
}

int aid_open_payload(const char *secret, const char *token, int64_t now_ms,
                     char **payload_json_out) {
  if (payload_json_out) *payload_json_out = NULL;
  if (!secret || strlen(secret) < 16 || !token || !token[0]) return 0;
  uint8_t *raw = NULL;
  size_t raw_len = 0;
  if (!aid_b64url_decode(token, &raw, &raw_len)) return 0;
  if (raw_len < 12 + 16) {
    free(raw);
    return 0;
  }
  uint8_t key[32];
  aid_sha256((const uint8_t *)secret, strlen(secret), key);
  size_t ct_len = raw_len - 12 - 16;
  uint8_t *pt = (uint8_t *)malloc(ct_len ? ct_len : 1);
  if (!pt) {
    free(raw);
    return 0;
  }
  bool ok = aid_aes256_gcm_decrypt(key, raw, NULL, 0, raw + 12, ct_len,
                                   raw + 12 + ct_len, pt);
  free(raw);
  if (!ok) {
    free(pt);
    return 0;
  }
  char *pt_text = aid_strndup((const char *)pt, ct_len);
  free(pt);
  AjValue *envelope = pt_text ? aj_parse(pt_text) : NULL;
  free(pt_text);
  if (!envelope || envelope->type != AJ_OBJ) {
    aj_free(envelope);
    return 0;
  }
  double exp;
  if (!aj_get_num(envelope, "exp", &exp)) {
    aj_free(envelope);
    return 0;
  }
  if ((double)(now_ms / 1000) > exp) {
    aj_free(envelope);
    return 0;
  }
  const AjValue *data = aj_get(envelope, "data");
  if (!data) {
    aj_free(envelope);
    return 0;
  }
  if (payload_json_out) *payload_json_out = aj_serialize(data);
  aj_free(envelope);
  return 1;
}

/* ------------------------------------------------------------------ */
/* Session policy                                                     */
/* ------------------------------------------------------------------ */

bool aid_should_refresh_token(const AidTokens *tokens,
                              int64_t leeway_seconds,
                              int64_t unknown_interval_ms, int64_t now_ms) {
  if (!tokens) return false;
  if (tokens->has_expires_at) {
    return now_ms >= tokens->expires_at - leeway_seconds * 1000;
  }
  if (unknown_interval_ms <= 0)
    unknown_interval_ms = AID_DEFAULT_UNKNOWN_EXPIRY_MS;
  return now_ms >= tokens->obtained_at + unknown_interval_ms;
}

void aid_derive_session_state(const AidSession *session,
                              int64_t leeway_seconds, int64_t now_ms,
                              AidSessionState *out) {
  memset(out, 0, sizeof(*out));
  if (!session) {
    aid_copy_str(out->status, sizeof(out->status), AID_STATUS_UNAUTHENTICATED);
    return;
  }
  out->session = (AidSession *)calloc(1, sizeof(AidSession));
  if (out->session) (void)aid_session_copy(session, out->session);
  const char *status = AID_STATUS_AUTHENTICATED;
  if (session->tokens.has_expires_at) {
    int64_t exp = session->tokens.expires_at;
    if (now_ms >= exp) status = AID_STATUS_EXPIRED;
    else if (now_ms >= exp - leeway_seconds * 1000) status = AID_STATUS_EXPIRING;
  }
  aid_copy_str(out->status, sizeof(out->status), status);
}

const char *aid_derive_session_health(const AidSessionState *state) {
  if (!state) return AID_HEALTH_UNAUTHENTICATED;
  if (strcmp(state->status, AID_STATUS_UNAUTHENTICATED) == 0)
    return AID_HEALTH_UNAUTHENTICATED;
  if (strcmp(state->status, AID_STATUS_EXPIRED) == 0)
    return AID_HEALTH_EXPIRED;
  if (strcmp(state->status, AID_STATUS_REFRESH_FAILED) == 0)
    return AID_HEALTH_DEGRADED;
  if (strcmp(state->status, AID_STATUS_EXPIRING) == 0)
    return AID_HEALTH_EXPIRING_SOON;
  return AID_HEALTH_VALID;
}

static int64_t floor_div1000(int64_t v) {
  int64_t q = v / 1000;
  if (v < 0 && v % 1000 != 0) q--;
  return q;
}

int aid_introspect_session(const AidSession *session,
                           const AidSessionState *state, const char *issuer,
                           const char *client_id,
                           int64_t expiry_warning_seconds, int64_t now_ms,
                           AidSessionInfo *out) {
  memset(out, 0, sizeof(*out));
  const char *status = AID_STATUS_UNAUTHENTICATED;
  if (!session) {
    aid_copy_str(out->status, sizeof(out->status), AID_STATUS_UNAUTHENTICATED);
    aid_copy_str(out->health, sizeof(out->health),
                 AID_HEALTH_UNAUTHENTICATED);
    out->issuer = aid_strdup(issuer ? issuer : "");
    out->client_id = aid_strdup(client_id ? client_id : "");
    out->scopes = (char **)calloc(1, sizeof(char *));
    out->scope_count = 0;
    return 0;
  }
  if (state && state->status[0]) {
    status = state->status;
  } else {
    AidSessionState derived;
    aid_derive_session_state(session, 60, now_ms, &derived);
    aid_copy_str(out->status, sizeof(out->status), derived.status);
    aid_session_state_clear(&derived);
    status = NULL;
  }
  if (status) aid_copy_str(out->status, sizeof(out->status), status);

  bool is_expired = false;
  bool is_expiring_soon = false;
  if (session->tokens.has_expires_at) {
    int64_t diff_ms = session->tokens.expires_at - now_ms;
    int64_t sec = floor_div1000(diff_ms);
    if (sec < 0) sec = 0;
    out->has_expires_in_seconds = true;
    out->expires_in_seconds = sec;
    out->has_seconds_remaining = true;
    out->seconds_remaining = sec;
    out->has_expires_at = true;
    out->expires_at = session->tokens.expires_at;
    is_expired = now_ms >= session->tokens.expires_at;
    is_expiring_soon = !is_expired &&
                       now_ms >= session->tokens.expires_at -
                                     expiry_warning_seconds * 1000;
  }
  out->has_issued_at = true;
  out->issued_at = session->tokens.obtained_at;
  int64_t age;
  if (session->has_auth_time) {
    age = (now_ms / 1000) - session->auth_time;
    if (age < 0) age = 0;
  } else {
    age = (now_ms - session->tokens.obtained_at) / 1000;
  }
  out->has_session_age_seconds = true;
  out->session_age_seconds = age;
  out->has_auth_time = session->has_auth_time;
  out->auth_time = session->auth_time;

  const char *health;
  if (state) {
    health = aid_derive_session_health(state);
  } else {
    AidSessionState derived;
    aid_derive_session_state(session, 60, now_ms, &derived);
    health = aid_derive_session_health(&derived);
    aid_session_state_clear(&derived);
  }
  if (is_expired && strcmp(health, AID_HEALTH_VALID) == 0)
    health = AID_HEALTH_EXPIRED;
  else if (is_expiring_soon && strcmp(health, AID_HEALTH_VALID) == 0)
    health = AID_HEALTH_EXPIRING_SOON;
  aid_copy_str(out->health, sizeof(out->health), health);

  out->authenticated = !is_expired;
  out->subject = aid_strdup(session->user.sub ? session->user.sub : "");
  out->issuer = aid_strdup(issuer ? issuer : "");
  out->client_id = aid_strdup(client_id ? client_id : "");
  if (session->tokens.scope && session->tokens.scope[0]) {
    out->scopes = aid_split_whitespace(session->tokens.scope,
                                       &out->scope_count);
  } else {
    out->scopes = (char **)calloc(1, sizeof(char *));
    out->scope_count = 0;
  }
  out->can_refresh = session->tokens.refresh_token &&
                     session->tokens.refresh_token[0] &&
                     session->tokens.has_expires_at;
  out->expiring_soon = is_expiring_soon;
  out->is_expiring_soon = is_expiring_soon;
  out->is_expired = is_expired;
  out->has_refresh_token = session->tokens.refresh_token &&
                           session->tokens.refresh_token[0];
  out->has_id_token =
      session->tokens.id_token && session->tokens.id_token[0];
  return 0;
}

/* ------------------------------------------------------------------ */
/* Session / user / token JSON conversion                             */
/* ------------------------------------------------------------------ */

static void obj_set_str_if_nonempty(AjValue *obj, const char *key,
                                    const char *value) {
  if (value && value[0]) aj_obj_set(obj, key, aj_new_str(value));
}

int aid_user_to_json_obj(const AidUser *user, AjValue *parent) {
  AjValue *u = aj_new_obj();
  if (!u) return -1;
  aj_obj_set(u, "sub", aj_new_str(user->sub ? user->sub : ""));
  obj_set_str_if_nonempty(u, "name", user->name);
  obj_set_str_if_nonempty(u, "given_name", user->given_name);
  obj_set_str_if_nonempty(u, "family_name", user->family_name);
  obj_set_str_if_nonempty(u, "middle_name", user->middle_name);
  obj_set_str_if_nonempty(u, "nickname", user->nickname);
  obj_set_str_if_nonempty(u, "preferred_username", user->preferred_username);
  obj_set_str_if_nonempty(u, "username", user->username);
  obj_set_str_if_nonempty(u, "email", user->email);
  if (user->has_email_verified)
    aj_obj_set(u, "email_verified", aj_new_bool(user->email_verified));
  obj_set_str_if_nonempty(u, "picture", user->picture);
  obj_set_str_if_nonempty(u, "locale", user->locale);
  if (user->extra_claims_json) {
    AjValue *extra = aj_parse(user->extra_claims_json);
    if (extra && extra->type == AJ_OBJ) {
      aj_obj_set(u, "extraClaims", extra);
    } else {
      aj_free(extra);
    }
  }
  aj_obj_set(parent, "user", u);
  return 0;
}

int aid_tokens_to_json_obj(const AidTokens *tokens, AjValue *parent) {
  AjValue *t = aj_new_obj();
  if (!t) return -1;
  aj_obj_set(t, "accessToken",
             aj_new_str(tokens->access_token ? tokens->access_token : ""));
  aj_obj_set(t, "tokenType",
             aj_new_str(tokens->token_type ? tokens->token_type : ""));
  obj_set_str_if_nonempty(t, "idToken", tokens->id_token);
  obj_set_str_if_nonempty(t, "refreshToken", tokens->refresh_token);
  if (tokens->has_expires_in)
    aj_obj_set(t, "expiresIn", aj_new_num(tokens->expires_in));
  if (tokens->has_expires_at)
    aj_obj_set(t, "expiresAt", aj_new_num((double)tokens->expires_at));
  aj_obj_set(t, "obtainedAt", aj_new_num((double)tokens->obtained_at));
  obj_set_str_if_nonempty(t, "scope", tokens->scope);
  aj_obj_set(parent, "tokens", t);
  return 0;
}

int aid_session_to_json(const AidSession *session, char **out_json) {
  AjValue *root = aj_new_obj();
  if (!root) return -1;
  if (aid_user_to_json_obj(&session->user, root) != 0 ||
      aid_tokens_to_json_obj(&session->tokens, root) != 0) {
    aj_free(root);
    return -1;
  }
  obj_set_str_if_nonempty(root, "nonce", session->nonce);
  if (session->has_auth_time)
    aj_obj_set(root, "authTime", aj_new_num((double)session->auth_time));
  obj_set_str_if_nonempty(root, "issuer", session->issuer);
  obj_set_str_if_nonempty(root, "clientId", session->client_id);
  *out_json = aj_serialize(root);
  aj_free(root);
  return *out_json ? 0 : -1;
}

static bool json_str_field(const AjValue *obj, const char *key, char **dst) {
  const char *v = NULL;
  if (aj_get_str(obj, key, &v) && v[0]) {
    *dst = aid_strdup(v);
    return *dst != NULL;
  }
  *dst = NULL;
  return true;
}

int aid_session_from_json(const char *json, AidSession *out) {
  memset(out, 0, sizeof(*out));
  AjValue *root = aj_parse(json ? json : "");
  if (!root || root->type != AJ_OBJ) {
    aj_free(root);
    return -1;
  }
  const AjValue *user = aj_get(root, "user");
  const AjValue *tokens = aj_get(root, "tokens");
  bool ok = true;
  if (user && user->type == AJ_OBJ) {
    ok = ok && json_str_field(user, "sub", &out->user.sub);
    ok = ok && json_str_field(user, "name", &out->user.name);
    ok = ok && json_str_field(user, "given_name", &out->user.given_name);
    ok = ok && json_str_field(user, "family_name", &out->user.family_name);
    ok = ok && json_str_field(user, "middle_name", &out->user.middle_name);
    ok = ok && json_str_field(user, "nickname", &out->user.nickname);
    ok = ok &&
         json_str_field(user, "preferred_username",
                        &out->user.preferred_username);
    ok = ok && json_str_field(user, "username", &out->user.username);
    ok = ok && json_str_field(user, "email", &out->user.email);
    bool ev;
    if (aj_get_bool(user, "email_verified", &ev)) {
      out->user.has_email_verified = true;
      out->user.email_verified = ev;
    }
    ok = ok && json_str_field(user, "picture", &out->user.picture);
    ok = ok && json_str_field(user, "locale", &out->user.locale);
    const AjValue *extra = aj_get(user, "extraClaims");
    if (extra) {
      if (extra->type != AJ_OBJ) {
        ok = false;
      } else {
        out->user.extra_claims_json = aj_serialize(extra);
      }
    }
  }
  if (tokens && tokens->type == AJ_OBJ) {
    ok = ok && json_str_field(tokens, "accessToken", &out->tokens.access_token);
    ok = ok && json_str_field(tokens, "tokenType", &out->tokens.token_type);
    ok = ok && json_str_field(tokens, "idToken", &out->tokens.id_token);
    ok = ok && json_str_field(tokens, "refreshToken",
                              &out->tokens.refresh_token);
    double d;
    if (aj_get_num(tokens, "expiresIn", &d)) {
      out->tokens.has_expires_in = true;
      out->tokens.expires_in = d;
    }
    if (aj_get_num(tokens, "expiresAt", &d)) {
      out->tokens.has_expires_at = true;
      out->tokens.expires_at = (int64_t)d;
    }
    if (aj_get_num(tokens, "obtainedAt", &d))
      out->tokens.obtained_at = (int64_t)d;
    ok = ok && json_str_field(tokens, "scope", &out->tokens.scope);
  }
  ok = ok && json_str_field(root, "nonce", &out->nonce);
  {
    double d;
    if (aj_get_num(root, "authTime", &d)) {
      out->has_auth_time = true;
      out->auth_time = (int64_t)d;
    }
  }
  ok = ok && json_str_field(root, "issuer", &out->issuer);
  ok = ok && json_str_field(root, "clientId", &out->client_id);
  aj_free(root);
  if (!ok) {
    aid_session_clear(out);
    return -1;
  }
  return 0;
}
