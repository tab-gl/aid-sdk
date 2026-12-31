/* HTTP execution policy: SSRF pre-flight checks, redirect refusal,
 * response caps, bounded retries with backoff. The transport itself is
 * pluggable (see AidHttpTransport); libcurl lives in http_curl.c. */
#include "internal.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

void aid_http_response_clear(AidHttpResponse *resp) {
  if (!resp) return;
  for (size_t i = 0; i < resp->header_count; i++) {
    free(resp->headers[i].name);
    free(resp->headers[i].value);
  }
  free(resp->headers);
  free(resp->body);
  memset(resp, 0, sizeof(*resp));
}

const char *aid_http_response_header(const AidHttpResponse *resp,
                                     const char *name) {
  if (!resp || !name) return NULL;
  for (size_t i = 0; i < resp->header_count; i++) {
    if (aid_strcaseeq(resp->headers[i].name, name))
      return resp->headers[i].value;
  }
  return NULL;
}

bool aid_is_retryable_status(int status) {
  return status == 408 || status == 425 || status == 429 ||
         (status >= 500 && status <= 599 && status != 501 && status != 505);
}

static bool is_delta_seconds(const char *s) {
  /* ^\d+(\.\d+)?$ */
  if (!isdigit((unsigned char)*s)) return false;
  while (isdigit((unsigned char)*s)) s++;
  if (*s == '.') {
    s++;
    if (!isdigit((unsigned char)*s)) return false;
    while (isdigit((unsigned char)*s)) s++;
  }
  return *s == '\0';
}

bool aid_parse_retry_after_ms(const char *raw, int64_t now_ms,
                              int64_t *out_ms) {
  if (!raw) return false;
  char *trimmed = aid_str_trim(raw);
  if (!trimmed) return false;
  bool ok = false;
  if (trimmed[0] && is_delta_seconds(trimmed)) {
    double secs = strtod(trimmed, NULL);
    if (!isnan(secs) && !isinf(secs) && secs >= 0) {
      *out_ms = (int64_t)llround(secs * 1000.0);
      ok = true;
    }
  } else if (trimmed[0]) {
    int64_t t_ms;
    if (aid_http_date_parse(trimmed, now_ms, &t_ms)) {
      int64_t delta = t_ms - now_ms;
      if (delta < 0) delta = 0;
      *out_ms = delta;
      ok = true;
    }
  }
  free(trimmed);
  return ok;
}

static int64_t compute_backoff_ms(const AidEnv *env, int attempt,
                                  const char *retry_after) {
  const int64_t max_delay = 3000;
  if (retry_after) {
    int64_t ms;
    if (aid_parse_retry_after_ms(retry_after, aid_env_now_ms(env), &ms)) {
      return ms > max_delay ? max_delay : ms;
    }
  }
  int64_t d = 250LL << (attempt < 20 ? attempt : 20);
  if (d > max_delay) d = max_delay;
  uint8_t b = 0;
  double factor = 0.75;
  if (aid_env_random_bytes(env, &b, 1)) {
    factor = 0.5 + ((double)b / 510.0);
  }
  return (int64_t)((double)d * factor);
}

static int cmp_kv(const void *a, const void *b) {
  const AidKv *ka = (const AidKv *)a;
  const AidKv *kb = (const AidKv *)b;
  return strcmp(ka->name, kb->name);
}

char *aid_form_encode_sorted(const AidKv *pairs, size_t count) {
  AidKv *sorted = NULL;
  if (count > 0) {
    sorted = (AidKv *)malloc(count * sizeof(AidKv));
    if (!sorted) return NULL;
    memcpy(sorted, pairs, count * sizeof(AidKv));
    qsort(sorted, count, sizeof(AidKv), cmp_kv);
  }
  AidSb sb;
  aid_sb_init(&sb);
  for (size_t i = 0; i < count; i++) {
    if (i) aid_sb_putc(&sb, '&');
    aid_form_escape_into(&sb, sorted[i].name);
    aid_sb_putc(&sb, '=');
    aid_form_escape_into(&sb, sorted[i].value);
  }
  free(sorted);
  return aid_sb_finish(&sb);
}

int aid_http_do(const AidEnv *env, const AidHttpTransport *transport,
                const char *method, const char *url,
                const AidHeader *headers, size_t header_count,
                const uint8_t *body, size_t body_len, int64_t timeout_ms,
                size_t max_body_bytes, int max_retries, AidHttpResponse *out,
                AidError *err) {
  memset(out, 0, sizeof(*out));
  if (timeout_ms <= 0) timeout_ms = AID_DEFAULT_REQUEST_TIMEOUT_MS;
  if (max_body_bytes == 0) max_body_bytes = AID_DEFAULT_MAX_RESPONSE_BYTES;
  if (max_retries < 0) max_retries = 0;

  /* SSRF pre-flight (transport-independent). */
  if (aid_has_obfuscated_host_syntax(url)) {
    aid_err_set(err, AID_ERR_NETWORK,
                "Request URL contains an obfuscated, non-canonical, or "
                "prohibited host");
    return -1;
  }
  AidUrl parsed;
  if (!aid_url_parse(url, &parsed) || !parsed.host || parsed.host[0] == '\0') {
    aid_url_clear(&parsed);
    aid_err_set(err, AID_ERR_NETWORK, "Failed to construct HTTP request");
    return -1;
  }
  bool prohibited = aid_host_is_prohibited(parsed.host);
  bool secure = aid_url_is_secure(&parsed);
  aid_url_clear(&parsed);
  if (prohibited) {
    aid_err_set(err, AID_ERR_NETWORK,
                "Request URL must not point to a prohibited private, "
                "link-local, or metadata host");
    return -1;
  }
  if (!secure) {
    aid_err_set(err, AID_ERR_NETWORK,
                "Request URL must use HTTPS (or HTTP loopback)");
    return -1;
  }
  if (!transport || !transport->perform) {
    aid_err_set(err, AID_ERR_NETWORK,
                "No HTTP transport configured (build with AID_WITH_CURL or "
                "inject an AidHttpTransport)");
    return -1;
  }

  char *last_cause = NULL;
  for (int attempt = 0; attempt <= max_retries; attempt++) {
    AidHttpResponse resp;
    memset(&resp, 0, sizeof(resp));
    AidError terr;
    aid_error_init(&terr);
    bool ok = transport->perform(transport->ctx, method, url, headers,
                                 header_count, body, body_len, timeout_ms,
                                 max_body_bytes, &resp, &terr);
    if (!ok) {
      free(last_cause);
      last_cause = aid_strerror_dup(&terr);
      if (attempt < max_retries) {
        aid_env_sleep_ms(env, compute_backoff_ms(env, attempt, NULL));
        continue;
      }
      aid_err_set_cause(err, AID_ERR_NETWORK, "HTTP request failed",
                        last_cause);
      err->retryable = true;
      free(last_cause);
      return -1;
    }
    if (resp.status >= 300 && resp.status <= 399) {
      int status = resp.status;
      aid_http_response_clear(&resp);
      aid_err_setf(err, AID_ERR_NETWORK,
                   "Unexpected HTTP redirect (%d) from OIDC endpoint; "
                   "redirects are disabled for SSRF protection",
                   status);
      free(last_cause);
      return -1;
    }
    if (resp.body_len > max_body_bytes) {
      aid_http_response_clear(&resp);
      aid_err_setf(err, AID_ERR_NETWORK,
                   "Response exceeded maximum allowed size of %zu bytes",
                   max_body_bytes);
      free(last_cause);
      return -1;
    }
    if (aid_is_retryable_status(resp.status) && attempt < max_retries) {
      const char *ra = aid_http_response_header(&resp, "Retry-After");
      int64_t delay = compute_backoff_ms(env, attempt, ra);
      aid_http_response_clear(&resp);
      aid_env_sleep_ms(env, delay);
      continue;
    }
    *out = resp;
    free(last_cause);
    return 0;
  }
  aid_err_set_cause(err, AID_ERR_NETWORK, "HTTP request failed", last_cause);
  err->retryable = true;
  free(last_cause);
  return -1;
}
