/* Internal shared declarations for the Ace ID C SDK implementation. */
#ifndef AID_INTERNAL_H
#define AID_INTERNAL_H

#include "ace_id.h"
#include "crypto.h"

#include <stdarg.h>

/* Response size caps (mirror the Go SDK). */
#define AID_DEFAULT_MAX_RESPONSE_BYTES (256u * 1024u)
#define AID_MAX_TOKEN_RESPONSE_BYTES (128u * 1024u)
#define AID_DEFAULT_REQUEST_TIMEOUT_MS 10000
#define AID_DEFAULT_DISCOVERY_CACHE_TTL_MS 3600000LL
#define AID_DEFAULT_TRANSACTION_TTL_MS 600000LL
#define AID_DEFAULT_UNKNOWN_EXPIRY_MS 300000LL

/* ------------------------------------------------------------------ */
/* Errors                                                             */
/* ------------------------------------------------------------------ */

void aid_err_clear(AidError *err);
void aid_err_set(AidError *err, AidErrorCode code, const char *message);
void aid_err_setf(AidError *err, AidErrorCode code, const char *fmt, ...);
void aid_err_set_oauth(AidError *err, AidErrorCode code, const char *message,
                       const char *oauth_error);
void aid_err_set_retryable(AidError *err, AidErrorCode code,
                           const char *message, bool retryable);
void aid_err_set_cause(AidError *err, AidErrorCode code, const char *message,
                       const char *cause);
void aid_err_copy(AidError *dst, const AidError *src);
char *aid_strerror_dup(const AidError *err); /* "CODE: message" style text */

/* ------------------------------------------------------------------ */
/* Growable string buffer / string helpers                            */
/* ------------------------------------------------------------------ */

typedef struct {
  char *buf;
  size_t len;
  size_t cap;
} AidSb;

void aid_sb_init(AidSb *sb);
void aid_sb_free(AidSb *sb);
bool aid_sb_putn(AidSb *sb, const char *s, size_t n);
bool aid_sb_puts(AidSb *sb, const char *s);
bool aid_sb_putc(AidSb *sb, char c);
/* Hands the buffer to the caller (NULL on OOM) and resets the sb. */
char *aid_sb_finish(AidSb *sb);
size_t aid_sb_len(const AidSb *sb);

char *aid_strdup(const char *s);
char *aid_strndup(const char *s, size_t n);
bool aid_streq(const char *a, const char *b);
bool aid_strcaseeq(const char *a, const char *b);
bool aid_str_has_prefix(const char *s, const char *prefix);
bool aid_str_contains(const char *haystack, const char *needle);
char *aid_str_trim(const char *s); /* ASCII whitespace both ends, copy */
char *aid_lower_dup(const char *s);
bool aid_has_control_chars(const char *s);
bool aid_has_unicode_dot_confusable(const char *s);
/* Removes every trailing '/' (returns a copy). */
char *aid_trim_trailing_slashes(const char *s);
/* Splits on ASCII whitespace; returns malloc'd array (count via out). */
char **aid_split_whitespace(const char *s, size_t *out_count);
void aid_free_str_array(char **arr, size_t n);
char *aid_join_strings(const char *const *items, size_t count,
                       const char *sep);

int64_t aid_now_ms_default(void);
void aid_sleep_ms_default(int64_t ms);
bool aid_random_bytes_default(uint8_t *out, size_t len);
char *aid_http_date_format(int64_t epoch_ms);
bool aid_http_date_parse(const char *raw, int64_t now_ms, int64_t *out_ms);

/* ------------------------------------------------------------------ */
/* Encoders                                                           */
/* ------------------------------------------------------------------ */

char *aid_b64url_encode(const uint8_t *data, size_t len);
bool aid_b64url_decode(const char *text, uint8_t **out, size_t *out_len);
char *aid_b64url_encode_str(const char *s);
char *aid_b64_encode_std(const uint8_t *data, size_t len);
bool aid_hex_decode(const char *text, uint8_t **out, size_t *out_len);
char *aid_form_escape(const char *s);
void aid_form_escape_into(AidSb *sb, const char *s);
/* QueryUnescape semantics ('+' -> space). False on malformed % escapes. */
bool aid_query_unescape(const char *in, size_t len, char **out);
/* Percent-decode without '+' handling (for paths). False on bad escapes. */
bool aid_percent_decode(const char *in, size_t len, char **out);

/* ------------------------------------------------------------------ */
/* Minimal JSON DOM (order-preserving, duplicate keys kept)           */
/* aj_obj_get returns the LAST matching member, mirroring Go's map     */
/* unmarshal semantics. Numbers are doubles (Go float64 semantics).    */
/* ------------------------------------------------------------------ */

typedef enum { AJ_NULL, AJ_BOOL, AJ_NUM, AJ_STR, AJ_ARR, AJ_OBJ } AjType;

typedef struct AjValue AjValue;
struct AjValue {
  AjType type;
  bool boolean;
  double number;
  char *string;
  AjValue **items;
  size_t count;
  size_t cap;
  char **keys;
  AjValue **vals;
  size_t kcount;
  size_t kcap;
};

AjValue *aj_parse(const char *text);
void aj_free(AjValue *v);
char *aj_serialize(const AjValue *v);
AjValue *aj_clone(const AjValue *v);

AjValue *aj_new_null(void);
AjValue *aj_new_bool(bool b);
AjValue *aj_new_num(double n);
AjValue *aj_new_str(const char *s);
AjValue *aj_new_arr(void);
AjValue *aj_new_obj(void);
void aj_arr_push(AjValue *arr, AjValue *item); /* takes ownership */
/* Sets (replacing the first existing member of the same key); owns val. */
void aj_obj_set(AjValue *obj, const char *key, AjValue *val);

const AjValue *aj_get(const AjValue *obj, const char *key);
bool aj_get_str(const AjValue *obj, const char *key, const char **out);
bool aj_get_num(const AjValue *obj, const char *key, double *out);
bool aj_get_bool(const AjValue *obj, const char *key, bool *out);
bool aj_is_obj(const AjValue *v);
bool aj_is_arr(const AjValue *v);
bool aj_is_str(const AjValue *v);

/* ------------------------------------------------------------------ */
/* URL parsing & policy                                               */
/* ------------------------------------------------------------------ */

typedef struct {
  char *scheme;
  char *userinfo; /* NULL when absent */
  char *host;     /* unbracketed, as written */
  char *port;     /* NULL when absent */
  char *path;     /* "" when absent (raw, not decoded) */
  char *query;    /* NULL when absent (raw) */
  char *fragment; /* NULL when absent (raw) */
  bool has_authority;
} AidUrl;

bool aid_url_parse(const char *raw, AidUrl *out);
void aid_url_clear(AidUrl *url);
/* scheme://host[:port] with lowercased scheme/host and default ports
 * dropped; IPv6 hosts bracketed. Returns NULL on OOM. */
char *aid_url_origin(const AidUrl *url);
char *aid_url_raw_authority(const AidUrl *url); /* userinfo@host:port raw */
bool aid_url_is_secure(const AidUrl *url);
bool aid_host_is_loopback(const char *host);
bool aid_host_is_prohibited(const char *host);
bool aid_is_prohibited_ipv4_bytes(const uint8_t ip[4]);
/* Parses an IP literal (v4 or v6). Returns false for hostnames. */
bool aid_parse_ip_literal(const char *host, uint8_t out16[16], bool *is_v4);
/* RFC 3986 dot-segment removal (operates on a copy). */
char *aid_remove_dot_segments(const char *path);

/* ------------------------------------------------------------------ */
/* HTTP with retry (transport-independent policy)                     */
/* ------------------------------------------------------------------ */

/* Performs the request through `transport` with Go-SDK semantics:
 * pre-flight URL/SSRF validation, no redirects (3xx is an error),
 * response size cap, bounded retries with backoff/Retry-After/jitter.
 * Returns 0 when an HTTP response (any status) was obtained. */
int aid_http_do(const AidEnv *env, const AidHttpTransport *transport,
                const char *method, const char *url,
                const AidHeader *headers, size_t header_count,
                const uint8_t *body, size_t body_len, int64_t timeout_ms,
                size_t max_body_bytes, int max_retries, AidHttpResponse *out,
                AidError *err);

/* Builds a form body from KV pairs sorted by name (Go url.Values.Encode
 * order). Names/values are borrowed. Returns NULL on OOM. */
char *aid_form_encode_sorted(const AidKv *pairs, size_t count);

/* ------------------------------------------------------------------ */
/* Discovery & JWKS caches                                            */
/* ------------------------------------------------------------------ */

typedef struct AidDiscoveryCache AidDiscoveryCache;
AidDiscoveryCache *aid_discovery_cache_new(
    int64_t ttl_ms, int64_t timeout_ms, int max_retries,
    const AidHttpTransport *transport, const AidEnv *env);
void aid_discovery_cache_free(AidDiscoveryCache *cache);
void aid_discovery_cache_clear(AidDiscoveryCache *cache);
int aid_discovery_cache_get(AidDiscoveryCache *cache, const char *issuer,
                            bool force_refresh, AidDiscovery *out,
                            AidError *err);

typedef struct AidJwksCache AidJwksCache;
AidJwksCache *aid_jwks_cache_new(int64_t timeout_ms,
                                 const AidHttpTransport *transport,
                                 const AidEnv *env);
void aid_jwks_cache_free(AidJwksCache *cache);
int aid_jwks_cache_get(AidJwksCache *cache, const char *jwks_uri,
                       bool force_refresh, char **jwks_json_out,
                       AidError *err);

/* Verifies an ID token against JWKS JSON text (no fetching). Used by the
 * standalone verifier after its (cached) fetch. */
int aid_verify_token_with_jwks_json(
    const AidVerifyOptions *opts, const char *jwks_json,
    char **claims_json_out, AidError *err);

/* Shared "verify with cache + one forced refresh" used by client flows. */
int aid_verify_id_token_cached(AidJwksCache *jwks_cache,
                               const AidVerifyOptions *opts,
                               char **claims_json_out, AidError *err);

/* Helpers shared by client.c / oidc.c. */
int normalize_tokens_with_env(const AjValue *root, const char *prev_refresh,
                              int64_t now_ms, const AidEnv *env,
                              AidTokens *out, AidError *err);
int parse_device_authorization_obj(const AjValue *root, int64_t now_ms,
                                   AidDeviceAuthorization *out, AidError *err);
int aid_create_dpop_proof_env(const AidEnv *env,
                              const AidDpopKeyPair *key_pair,
                              const char *method, const char *url,
                              const char *access_token, int64_t now_ms,
                              char **out, AidError *err);
int aid_session_to_json(const AidSession *session, char **out_json);
int aid_session_from_json(const char *json, AidSession *out);
int aid_tokens_to_json_obj(const AidTokens *tokens, AjValue *parent);
int aid_user_to_json_obj(const AidUser *user, AjValue *parent);

/* Constant-time string equality (lengths may differ). */
bool aid_ct_streq(const char *a, const char *b);

/* Heaps of small helpers. */
char *aid_strdup_or_empty(const char *s);
bool aid_str_list_contains(const char *const *items, size_t count,
                           const char *target);
void aid_copy_str(char *dst, size_t dst_cap, const char *src);

#endif /* AID_INTERNAL_H */
