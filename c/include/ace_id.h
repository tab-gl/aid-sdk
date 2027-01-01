/*
 * Ace ID C SDK — public API.
 *
 * A dependency-light C11 client for Ace ID (OAuth 2.0 Authorization Code
 * with PKCE, OpenID Connect, device authorization grant RFC 8628, Pushed
 * Authorization Requests RFC 9126, and DPoP RFC 9449).
 *
 * Ownership rules used throughout:
 *   - Every `char*` returned through an out-parameter is heap allocated and
 *     owned by the caller. Release it with free(), aid_free_string(), or the
 *     matching *_clear() helper for structs.
 *   - Structs with `char*` fields must be zero-initialized by the caller and
 *     released exactly once with the matching *_clear() function.
 *   - String arrays (`char**`) are released with aid_free_string_array().
 *   - Functions return 0 on success and -1 on failure. When an AidError*
 *     out-parameter is supplied it is populated on failure (and zeroed on
 *     entry); it contains only fixed-size buffers.
 *
 * Cryptography is implemented in-tree (SHA-2, AES-256-GCM, bignum RSA/ECDSA/
 * Ed25519 verification, RFC 6979 P-256 signing) so the SDK needs no crypto
 * library. HTTP is performed through the AidHttpTransport interface; a
 * libcurl-backed default transport is available when the library is built
 * with AID_WITH_CURL (see AidHttpTransport / aid_curl_transport()).
 *
 * Thread safety: distinct AidClient instances may be used concurrently.
 * A single AidClient serializes session state transitions internally, but
 * concurrent calls on one client assume the embedder does not race a
 * destroy with in-flight operations.
 */
#ifndef AID_ACE_ID_H
#define AID_ACE_ID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Version                                                            */
/* ------------------------------------------------------------------ */

#define AID_VERSION "0.2.9"

const char *aid_version(void);

/* ------------------------------------------------------------------ */
/* Errors                                                             */
/* ------------------------------------------------------------------ */

typedef enum {
  AID_ERR_OK = 0,
  AID_ERR_CONFIGURATION,
  AID_ERR_DISCOVERY,
  AID_ERR_CALLBACK,
  AID_ERR_TOKEN,
  AID_ERR_AUTHENTICATION,
  AID_ERR_STORAGE,
  AID_ERR_NETWORK,
  AID_ERR_SESSION,
  AID_ERR_PROFILE
} AidErrorCode;

/* Stable machine-readable error codes (mirrors every other Ace ID SDK). */
#define AID_CODE_CONFIGURATION "CONFIGURATION_ERROR"
#define AID_CODE_DISCOVERY "DISCOVERY_ERROR"
#define AID_CODE_CALLBACK "CALLBACK_ERROR"
#define AID_CODE_TOKEN "TOKEN_ERROR"
#define AID_CODE_AUTHENTICATION "AUTHENTICATION_ERROR"
#define AID_CODE_STORAGE "STORAGE_ERROR"
#define AID_CODE_NETWORK "NETWORK_ERROR"
#define AID_CODE_SESSION "SESSION_ERROR"
#define AID_CODE_PROFILE "PROFILE_ERROR"

typedef struct {
  AidErrorCode code;
  char category[24];
  char message[512];
  char recovery[256];
  char oauth_error[128];
  bool retryable;
  char cause[256];
} AidError;

void aid_error_init(AidError *err);
const char *aid_error_code_string(AidErrorCode code);
const char *aid_error_category(AidErrorCode code);
const char *aid_error_recovery(AidErrorCode code);

/* ------------------------------------------------------------------ */
/* Small utilities                                                    */
/* ------------------------------------------------------------------ */

void aid_free_string(char *s);
void aid_free_string_array(char **arr, size_t n);

typedef struct {
  const char *name;
  const char *value;
} AidKv;

/* Environment hooks: clock, sleep, randomness. NULL (or NULL members)
 * selects the operating-system defaults. Injecting a fixed clock and a
 * scripted random source makes flows fully deterministic in tests. */
typedef struct {
  int64_t (*now_ms)(void *ctx);
  void (*sleep_ms)(void *ctx, int64_t ms);
  bool (*random_bytes)(void *ctx, uint8_t *out, size_t len);
  void *ctx;
} AidEnv;

int64_t aid_env_now_ms(const AidEnv *env);
void aid_env_sleep_ms(const AidEnv *env, int64_t ms);
bool aid_env_random_bytes(const AidEnv *env, uint8_t *out, size_t len);

/* ------------------------------------------------------------------ */
/* Logging / redaction                                                */
/* ------------------------------------------------------------------ */

/* Logs are emitted only when config.debug is set or a callback is given,
 * and only after redaction. `json_context` may be NULL. */
typedef void (*AidLogFn)(void *ctx, const char *level, const char *event,
                         const char *message, const char *json_context);

char *aid_sanitize_message(const char *s);
char *aid_redact_url(const char *raw);
/* Redacts a JSON document (object/array) and re-serializes it. */
char *aid_redact_json(const char *json);

/* ------------------------------------------------------------------ */
/* HTTP transport                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
  char *name;
  char *value;
} AidHeader;

typedef struct {
  int status;
  AidHeader *headers;
  size_t header_count;
  uint8_t *body;
  size_t body_len;
} AidHttpResponse;

void aid_http_response_clear(AidHttpResponse *resp);
const char *aid_http_response_header(const AidHttpResponse *resp,
                                     const char *name);

typedef struct {
  /* Performs one HTTP request. Must not follow redirects (3xx is surfaced
   * as the response status). Returns false on transport failure with err
   * populated. `body` may be NULL when body_len is 0. */
  bool (*perform)(void *ctx, const char *method, const char *url,
                  const AidHeader *headers, size_t header_count,
                  const uint8_t *body, size_t body_len, int64_t timeout_ms,
                  size_t max_body_bytes, AidHttpResponse *out, AidError *err);
  void *ctx;
} AidHttpTransport;

/* libcurl-backed transport (DNS pinning + SSRF validation included).
 * Only available when built with AID_WITH_CURL; returns false otherwise. */
bool aid_curl_transport(AidHttpTransport *out);

/* ------------------------------------------------------------------ */
/* Storage                                                            */
/* ------------------------------------------------------------------ */

typedef struct {
  /* On success *out_value is heap allocated (caller frees with free()). */
  bool (*get)(void *ctx, const char *key, char **out_value);
  bool (*set)(void *ctx, const char *key, const char *value);
  void (*remove)(void *ctx, const char *key);
  void *ctx;
} AidStorage;

typedef struct AidMemoryStorage AidMemoryStorage;
AidMemoryStorage *aid_memory_storage_new(void);
AidStorage aid_memory_storage_iface(AidMemoryStorage *storage);
void aid_memory_storage_free(AidMemoryStorage *storage);

typedef struct AidFileStorage AidFileStorage;
/* Key-value JSON file with owner-only (0600) permissions. NULL on error. */
AidFileStorage *aid_file_storage_new(const char *path);
AidStorage aid_file_storage_iface(AidFileStorage *storage);
void aid_file_storage_free(AidFileStorage *storage);

/* Namespaces every key of `inner` with "<prefix>:". Caller frees the
 * returned storage with aid_prefixed_storage_free(). */
typedef struct AidPrefixedStorage AidPrefixedStorage;
AidPrefixedStorage *aid_prefixed_storage_new(AidStorage inner,
                                             const char *prefix);
AidStorage aid_prefixed_storage_iface(AidPrefixedStorage *storage);
void aid_prefixed_storage_free(AidPrefixedStorage *storage);

/* ------------------------------------------------------------------ */
/* Core value types                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
  char *sub;
  char *name;
  char *given_name;
  char *family_name;
  char *middle_name;
  char *nickname;
  char *preferred_username;
  char *username;
  char *email;
  bool has_email_verified;
  bool email_verified;
  char *picture;
  char *locale;
  /* JSON object text holding claims that are neither mapped above nor
   * reserved OIDC claims, or NULL when there are none. */
  char *extra_claims_json;
} AidUser;

void aid_user_clear(AidUser *user);

typedef struct {
  char *access_token;
  char *token_type;
  char *id_token;
  char *refresh_token;
  bool has_expires_in;
  double expires_in;
  bool has_expires_at;
  int64_t expires_at; /* Unix milliseconds */
  int64_t obtained_at; /* Unix milliseconds */
  char *scope;
} AidTokens;

void aid_tokens_clear(AidTokens *tokens);

typedef struct {
  AidUser user;
  AidTokens tokens;
  char *nonce;
  bool has_auth_time;
  int64_t auth_time; /* Unix seconds */
  char *issuer;
  char *client_id;
} AidSession;

void aid_session_clear(AidSession *session);
int aid_session_copy(const AidSession *src, AidSession *dst);
int aid_tokens_copy(const AidTokens *src, AidTokens *dst);
int aid_user_copy(const AidUser *src, AidUser *dst);

#define AID_STATUS_UNAUTHENTICATED "unauthenticated"
#define AID_STATUS_AUTHENTICATED "authenticated"
#define AID_STATUS_EXPIRING "expiring"
#define AID_STATUS_EXPIRED "expired"
#define AID_STATUS_REFRESHING "refreshing"
#define AID_STATUS_REFRESH_FAILED "refresh-failed"

typedef struct {
  char status[24];
  AidSession *session; /* owned copy, may be NULL */
  bool has_error;
  AidError error;
} AidSessionState;

void aid_session_state_clear(AidSessionState *state);
int aid_session_state_copy(const AidSessionState *src, AidSessionState *dst);

#define AID_HEALTH_UNAUTHENTICATED "unauthenticated"
#define AID_HEALTH_VALID "valid"
#define AID_HEALTH_EXPIRING_SOON "expiring-soon"
#define AID_HEALTH_EXPIRED "expired"
#define AID_HEALTH_DEGRADED "degraded"

typedef struct {
  char status[24];
  char health[24];
  bool authenticated;
  char *subject;
  char *issuer;
  char *client_id;
  char **scopes;
  size_t scope_count;
  bool has_issued_at;
  int64_t issued_at;
  bool has_expires_at;
  int64_t expires_at;
  bool has_expires_in_seconds;
  int64_t expires_in_seconds;
  bool has_seconds_remaining;
  int64_t seconds_remaining;
  bool can_refresh;
  bool expiring_soon;
  bool is_expiring_soon;
  bool is_expired;
  bool has_refresh_token;
  bool has_id_token;
  bool has_auth_time;
  int64_t auth_time;
  bool has_session_age_seconds;
  int64_t session_age_seconds;
} AidSessionInfo;

void aid_session_info_clear(AidSessionInfo *info);

typedef struct {
  char *name;
  char *status; /* "pass" | "warn" | "fail" */
  char *message;
} AidConfigCheck;

typedef struct {
  bool ok;
  AidConfigCheck *checks;
  size_t check_count;
  char *summary;
} AidConfigReport;

void aid_config_report_clear(AidConfigReport *report);

typedef struct {
  char *issuer;
  char *authorization_endpoint;
  char *token_endpoint;
  char *userinfo_endpoint;
  char *jwks_uri;
  char *revocation_endpoint;
  char *end_session_endpoint;
  char *device_authorization_endpoint;
  char *pushed_authorization_request_endpoint;
  char **response_types_supported;
  size_t response_types_count;
  char **grant_types_supported;
  size_t grant_types_count;
  char **code_challenge_methods_supported;
  size_t code_challenge_methods_count;
  char **id_token_signing_alg_values_supported;
  size_t id_token_signing_alg_values_count;
} AidDiscovery;

void aid_discovery_clear(AidDiscovery *doc);

/* ------------------------------------------------------------------ */
/* URL / SSRF helpers (shared security policy)                        */
/* ------------------------------------------------------------------ */

/* Validates and normalizes an OIDC issuer URL: HTTPS (or HTTP loopback),
 * no credentials/query/fragment, SSRF host rules, default ports dropped,
 * trailing slashes trimmed. */
int aid_normalize_issuer(const char *raw, char **out, AidError *err);

bool aid_has_obfuscated_host_syntax(const char *raw_url);
bool aid_is_prohibited_internal_host(const char *host);
/* DNS-rebinding guard: every resolved address must be acceptable for the
 * host (loopback names may resolve to loopback, nothing else may). */
bool aid_validate_resolved_ips(const char *hostname,
                               const char *const *addresses, size_t count);

/* Resolves a post-login returnTo against the redirect URI's origin (plus
 * any additional origins). Empty returnTo yields an empty string. */
int aid_normalize_return_to(const char *return_to, const char *redirect_uri,
                            const char *const *additional_origins,
                            size_t additional_count, char **out,
                            AidError *err);
int aid_validate_post_logout_redirect(const char *target,
                                      const char *redirect_uri,
                                      const char *const *additional_origins,
                                      size_t additional_count, char **out,
                                      AidError *err);

int aid_assert_callback_url(const char *callback_url, const char *redirect_uri,
                            const char *const *additional_origins,
                            size_t additional_count, AidError *err);

typedef struct {
  char *code;
  char *state;
  char *error;
  char *error_description;
  char *error_uri;
  char *iss;
} AidCallbackParams;

void aid_callback_params_clear(AidCallbackParams *params);
int aid_parse_callback(const char *callback_url, AidCallbackParams *out,
                       AidError *err);

/* ------------------------------------------------------------------ */
/* HTTP policy helpers                                                */
/* ------------------------------------------------------------------ */

bool aid_is_retryable_status(int status);
/* Parses a Retry-After header (delta-seconds or HTTP-date). */
bool aid_parse_retry_after_ms(const char *raw, int64_t now_ms, int64_t *out_ms);

/* ------------------------------------------------------------------ */
/* PKCE / randomness                                                  */
/* ------------------------------------------------------------------ */

int aid_random_string(const AidEnv *env, int num_bytes, char **out,
                      AidError *err);
int aid_create_code_verifier(const AidEnv *env, int num_bytes, char **out,
                             AidError *err);
int aid_create_code_challenge(const char *verifier, char **out, AidError *err);

/* ------------------------------------------------------------------ */
/* Signing algorithms & JWT verification                              */
/* ------------------------------------------------------------------ */

const char *const *aid_default_allowed_signing_algorithms(size_t *out_count);
/* Intersects provider-advertised algorithms with the (asymmetric) allowlist.
 * Throws TOKEN_ERROR when the intersection is empty. */
int aid_resolve_signing_algorithms(const char *const *advertised,
                                   size_t advertised_count,
                                   const char *const *allowed,
                                   size_t allowed_count, char ***out,
                                   size_t *out_count, AidError *err);

typedef struct {
  const char *id_token;
  const char *jwks_uri;     /* fetched through transport when jwks_json NULL */
  const char *jwks_json;    /* offline mode: verify against this document   */
  const char *issuer;
  const char *audience;
  const char *nonce;        /* NULL/"" = no expected nonce                  */
  bool nonce_required;
  int64_t clock_tolerance_seconds;
  const int64_t *max_age_seconds; /* NULL = no max_age requirement          */
  const char *const *algorithms;  /* NULL = default asymmetric allowlist    */
  size_t algorithm_count;
  const AidHttpTransport *transport;
  const AidEnv *env;
  int64_t timeout_ms;
  int max_retries;
} AidVerifyOptions;

/* Verifies the ID token signature against JWKS and all OIDC Core claims.
 * On success *claims_json_out holds the verified claims as JSON text. */
int aid_verify_id_token(const AidVerifyOptions *opts, char **claims_json_out,
                        AidError *err);

/* Validates already-verified claims (issuer/audience/expiry/iat/nbf/nonce/
 * max_age). now_sec is Unix seconds. */
int aid_validate_id_token_claims(const char *claims_json, const char *issuer,
                                 const char *audience, const char *nonce,
                                 bool nonce_required,
                                 int64_t clock_tolerance_seconds,
                                 const int64_t *max_age_seconds,
                                 int64_t now_sec, AidError *err);

int aid_user_from_claims_json(const char *claims_json, AidUser *out,
                              AidError *err);

/* ------------------------------------------------------------------ */
/* Session policy (pure functions)                                    */
/* ------------------------------------------------------------------ */

bool aid_should_refresh_token(const AidTokens *tokens, int64_t leeway_seconds,
                              int64_t unknown_interval_ms, int64_t now_ms);
void aid_derive_session_state(const AidSession *session,
                              int64_t leeway_seconds, int64_t now_ms,
                              AidSessionState *out);
const char *aid_derive_session_health(const AidSessionState *state);
int aid_introspect_session(const AidSession *session,
                           const AidSessionState *state, const char *issuer,
                           const char *client_id,
                           int64_t expiry_warning_seconds, int64_t now_ms,
                           AidSessionInfo *out);

/* AES-256-GCM sealed payloads for cookie/session storage. The secret must
 * be at least 16 characters; the key is SHA-256(secret). */
int aid_seal_payload(const AidEnv *env, const char *secret,
                     const char *payload_json, int64_t ttl_ms, int64_t now_ms,
                     char **out, AidError *err);
/* Returns 1 when the payload was opened, 0 when invalid/tampered/expired. */
int aid_open_payload(const char *secret, const char *token, int64_t now_ms,
                     char **payload_json_out);

/* ------------------------------------------------------------------ */
/* Token responses & device authorization (pure functions)            */
/* ------------------------------------------------------------------ */

int aid_normalize_token_response_json(const char *json,
                                      const char *previous_refresh_token,
                                      int64_t now_ms, AidTokens *out,
                                      AidError *err);

/* "Pending" | "SlowDown" | "ApprovedOnPhone" */
#define AID_DEVICE_POLL_PENDING "Pending"
#define AID_DEVICE_POLL_SLOW_DOWN "SlowDown"
#define AID_DEVICE_POLL_APPROVED_ON_PHONE "ApprovedOnPhone"

typedef struct {
  char *device_code; /* secret: never log */
  char *user_code;
  char *formatted_user_code;
  char *verification_uri;
  char *verification_uri_complete;
  double expires_in_seconds;
  int64_t expires_at; /* Unix milliseconds */
  double interval_seconds;
} AidDeviceAuthorization;

void aid_device_authorization_clear(AidDeviceAuthorization *auth);
int aid_device_authorization_copy(const AidDeviceAuthorization *src,
                                  AidDeviceAuthorization *dst);

char *aid_format_user_code(const char *user_code);
int aid_parse_device_authorization_json(const char *json, int64_t now_ms,
                                        AidDeviceAuthorization *out,
                                        AidError *err);
/* Returns true and writes the code when the payload is a known device-flow
 * error (authorization_pending, slow_down, access_denied, expired_token). */
bool aid_device_error_from_payload_json(const char *json, char *out_code,
                                        size_t out_code_cap);
const char *const *aid_device_flow_error_codes(size_t *out_count);

/* ------------------------------------------------------------------ */
/* DPoP (RFC 9449) — opt-in, ES256, in-memory keys                    */
/* ------------------------------------------------------------------ */

#define AID_DPOP_PROOF_TTL_SECONDS 60
#define AID_DPOP_PROOF_TYPE "dpop+jwt"

typedef struct AidDpopKeyPair AidDpopKeyPair;

int aid_create_dpop_key_pair(const AidEnv *env, AidDpopKeyPair **out,
                             AidError *err);
void aid_dpop_key_pair_free(AidDpopKeyPair *key_pair);
int aid_dpop_public_jwk_json(const AidDpopKeyPair *key_pair, char **out);
int aid_dpop_thumbprint(const AidDpopKeyPair *key_pair, char **out);
/* RFC 7638 thumbprint of an EC JWK given as JSON text. */
char *aid_jwk_thumbprint_json(const char *jwk_json);
int aid_create_dpop_proof(const AidDpopKeyPair *key_pair, const char *method,
                          const char *url, const char *access_token,
                          int64_t now_ms, char **out, AidError *err);
bool aid_is_dpop_bound_token(const char *token_type);
/* Returns the static strings "DPoP" or "Bearer". */
const char *aid_authorization_scheme(const char *token_type);

/* ------------------------------------------------------------------ */
/* Discovery                                                          */
/* ------------------------------------------------------------------ */

int aid_fetch_discovery(const char *issuer, const AidHttpTransport *transport,
                        const AidEnv *env, int64_t timeout_ms, int max_retries,
                        AidDiscovery *out, AidError *err);

/* ------------------------------------------------------------------ */
/* Public client                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *issuer;
  const char *client_id;
  const char *redirect_uri;
  const char *scope; /* NULL/"" = "openid profile email" */
  AidStorage storage; /* zeroed = in-memory storage */
  const char *storage_key_prefix; /* NULL/"" = "aid" */
  int64_t transaction_ttl_ms; /* <=0 = 10 minutes */
  int64_t request_timeout_ms; /* <=0 = 10 seconds */
  int64_t discovery_cache_ttl_ms; /* 0 = 1 hour (default), <0 = disabled */
  int64_t leeway_seconds; /* <=0 = 60 */
  int64_t expiry_warning_seconds; /* <=0 = leeway */
  int64_t clock_skew_seconds; /* 0 = 60 */
  int max_retries; /* 0 = 1 (default), valid range 0..5 after defaults */
  const char *const *additional_redirect_origins;
  size_t additional_redirect_origins_count;
  const char *const *allowed_signing_algorithms;
  size_t allowed_signing_algorithms_count;
  int64_t unknown_expiry_refresh_interval_ms; /* <=0 = 5 minutes */
  int64_t refresh_ahead_seconds; /* 0 = 120 */
  bool dpop;
  bool debug;
  AidLogFn logger;
  void *logger_ctx;
  const AidHttpTransport *transport; /* NULL = curl default when built in */
  const AidEnv *env;
} AidConfig;

typedef struct {
  const char *return_to;
  const char *const *prompt;
  size_t prompt_count;
  const char *login_hint;
  const int64_t *max_age; /* seconds */
  const char *const *acr_values;
  size_t acr_values_count;
  const char *const *ui_locales;
  size_t ui_locales_count;
  const AidKv *additional_parameters;
  size_t additional_parameters_count;
} AidAuthorizationOptions;

typedef struct {
  char *authorization_url;
  char *state;
  char *nonce;
  char *code_verifier;
  char *code_challenge;
} AidAuthorizationRequest;

void aid_authorization_request_clear(AidAuthorizationRequest *req);

typedef struct {
  AidSession session;
  char *return_to;
} AidCallbackResult;

void aid_callback_result_clear(AidCallbackResult *result);

typedef struct {
  char name[24]; /* "login" | "logout" | "refresh" | "error" */
  AidSession *session; /* owned copy, may be NULL */
  char *method;        /* e.g. "redirect" | "device" | "import" */
  char *reason;
  bool rotated;
  bool has_error;
  AidError error;
} AidEvent;

void aid_event_clear(AidEvent *event);

typedef void (*AidStateCallback)(void *ctx, const AidSessionState *state);
typedef void (*AidEventCallback)(void *ctx, const AidEvent *event);

typedef struct {
  const char *redirect_to;
  const bool *revoke; /* NULL = true (default) */
} AidSignOutOptions;

typedef struct {
  char status[24]; /* AID_DEVICE_POLL_* */
  double interval_seconds;
  int64_t expires_at;
} AidDevicePollUpdate;

typedef void (*AidDevicePollCallback)(void *ctx,
                                      const AidDevicePollUpdate *update);

typedef struct {
  AidDevicePollCallback on_poll;
  void *on_poll_ctx;
  double interval_seconds; /* 0 = provider-advertised interval */
} AidDevicePollOptions;

typedef struct AidClient AidClient;

AidClient *aid_client_new(const AidConfig *config, AidError *err);
void aid_client_free(AidClient *client);
void aid_client_close(AidClient *client);
void aid_client_clear_discovery_cache(AidClient *client);

int aid_validate_config(const AidConfig *config, AidConfigReport *out);
int aid_client_validate_configuration(AidClient *client, AidConfigReport *out,
                                      AidError *err);

int aid_client_create_authorization_request(
    AidClient *client, const AidAuthorizationOptions *opts,
    AidAuthorizationRequest *out, AidError *err);
int aid_client_handle_callback(AidClient *client, const char *callback_url,
                               AidCallbackResult *out, AidError *err);
/* Returns 1 when a session is present (*out populated), 0 otherwise. */
int aid_client_get_session(AidClient *client, AidSession *out);
bool aid_client_is_authenticated(AidClient *client);
void aid_client_get_auth_state(AidClient *client, AidSessionState *out);
/* Subscribes and immediately delivers the current state. Returns a
 * subscription id (>0) or 0 on failure. */
uint64_t aid_client_on_auth_state_change(AidClient *client,
                                         AidStateCallback callback, void *ctx);
uint64_t aid_client_on(AidClient *client, const char *event_name,
                       AidEventCallback callback, void *ctx);
void aid_client_unsubscribe_state(AidClient *client, uint64_t subscription_id);
void aid_client_unsubscribe_event(AidClient *client, uint64_t subscription_id);

int aid_client_introspect_session(AidClient *client, AidSessionInfo *out);
/* Returns 1 and sets *claims_json_out when verified claims are cached,
 * 0 when unavailable. */
int aid_client_get_id_token_claims(AidClient *client, char **claims_json_out);
/* Returns 0 with *claims_json_out = NULL when there is no session. */
int aid_client_get_verified_id_token_claims(AidClient *client,
                                            char **claims_json_out,
                                            AidError *err);
int aid_client_refresh(AidClient *client, AidSession *out, AidError *err);
/* leeway_seconds may be NULL for the configured default. On success
 * *out_token holds the access token ("" when there is no session). */
int aid_client_get_valid_access_token(AidClient *client,
                                      const int64_t *leeway_seconds,
                                      char **out_token, AidError *err);
/* Returns 1 when a session was recovered (*out populated), else 0. */
int aid_client_recover_session(AidClient *client, AidSession *out);
int aid_client_fetch_user_profile(AidClient *client, bool use_cached_session,
                                  AidUser *out, AidError *err);
int aid_client_sign_out(AidClient *client, const AidSignOutOptions *opts,
                        char **out_redirect_url, AidError *err);
bool aid_client_last_sign_out_revoked(const AidClient *client);

/* Performs a request with the client's token attached only when the URL
 * origin is allowlisted (empty allowlist = redirect URI origin), retrying
 * once after a refresh on HTTP 401. */
int aid_client_authorized_request(
    AidClient *client, const char *method, const char *url,
    const AidHeader *headers, size_t header_count, const uint8_t *body,
    size_t body_len, const char *const *allowed_origins,
    size_t allowed_origins_count, AidHttpResponse *out, AidError *err);

int aid_client_request_device_authorization(AidClient *client,
                                            AidDeviceAuthorization *out,
                                            AidError *err);
int aid_client_poll_device_token(AidClient *client,
                                 const AidDeviceAuthorization *auth,
                                 const AidDevicePollOptions *opts,
                                 AidSession *out, AidError *err);
bool aid_client_cancel_device_authorization(AidClient *client);
/* Adopts externally obtained tokens after verification. expected_user may
 * be NULL; when its sub is non-empty it must match the ID token subject. */
int aid_client_import_session(AidClient *client, const AidTokens *tokens,
                              const AidUser *expected_user, AidSession *out,
                              AidError *err);

/* ------------------------------------------------------------------ */
/* Confidential server client                                         */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *issuer;
  const char *client_id;
  const char *client_secret;
  const char *scope; /* NULL/"" = "openid profile email" */
  int64_t request_timeout_ms; /* <=0 = 10 seconds */
  int max_retries;            /* 0 = 1 (default), valid range 0..5 */
  const char *const *allowed_signing_algorithms;
  size_t allowed_signing_algorithms_count;
  bool dpop;
  bool debug;
  AidLogFn logger;
  void *logger_ctx;
  const AidHttpTransport *transport;
  const AidEnv *env;
} AidServerConfig;

typedef struct AidServerClient AidServerClient;

AidServerClient *aid_server_client_new(const AidServerConfig *config,
                                       AidError *err);
void aid_server_client_free(AidServerClient *client);
int aid_server_discovery(AidServerClient *client, AidDiscovery *out,
                         AidError *err);
void aid_server_invalidate_discovery(AidServerClient *client);
int aid_server_authorization_url(AidServerClient *client,
                                 const char *redirect_uri, const char *state,
                                 const char *nonce,
                                 const char *code_challenge,
                                 const AidKv *extra, size_t extra_count,
                                 char **out, AidError *err);
int aid_server_exchange_code(AidServerClient *client, const char *code,
                             const char *redirect_uri,
                             const char *code_verifier, AidTokens *out,
                             AidError *err);
int aid_server_verify_id_token(AidServerClient *client, const char *id_token,
                               const char *nonce, bool nonce_required,
                               int64_t clock_tolerance_seconds,
                               const int64_t *max_age_seconds, AidUser *out,
                               AidError *err);
int aid_server_refresh(AidServerClient *client, const char *refresh_token,
                       const char *scope, AidTokens *out, AidError *err);
/* token_type may be NULL (Bearer). */
int aid_server_userinfo(AidServerClient *client, const char *access_token,
                        const char *token_type, AidUser *out, AidError *err);

#ifdef __cplusplus
}
#endif

#endif /* AID_ACE_ID_H */
