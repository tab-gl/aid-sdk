/* Error types, message sanitization, and redaction. */
#include "internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* AidError                                                           */
/* ------------------------------------------------------------------ */

void aid_error_init(AidError *err) {
  if (err) memset(err, 0, sizeof(*err));
}

void aid_err_clear(AidError *err) { aid_error_init(err); }

const char *aid_error_code_string(AidErrorCode code) {
  switch (code) {
    case AID_ERR_CONFIGURATION: return AID_CODE_CONFIGURATION;
    case AID_ERR_DISCOVERY: return AID_CODE_DISCOVERY;
    case AID_ERR_CALLBACK: return AID_CODE_CALLBACK;
    case AID_ERR_TOKEN: return AID_CODE_TOKEN;
    case AID_ERR_AUTHENTICATION: return AID_CODE_AUTHENTICATION;
    case AID_ERR_STORAGE: return AID_CODE_STORAGE;
    case AID_ERR_NETWORK: return AID_CODE_NETWORK;
    case AID_ERR_SESSION: return AID_CODE_SESSION;
    case AID_ERR_PROFILE: return AID_CODE_PROFILE;
    default: return AID_CODE_AUTHENTICATION;
  }
}

const char *aid_error_category(AidErrorCode code) {
  switch (code) {
    case AID_ERR_CONFIGURATION: return "configuration";
    case AID_ERR_DISCOVERY: return "discovery";
    case AID_ERR_CALLBACK: return "callback";
    case AID_ERR_TOKEN: return "token";
    case AID_ERR_AUTHENTICATION: return "authentication";
    case AID_ERR_STORAGE: return "storage";
    case AID_ERR_NETWORK: return "network";
    case AID_ERR_SESSION: return "session";
    case AID_ERR_PROFILE: return "profile";
    default: return "authentication";
  }
}

const char *aid_error_recovery(AidErrorCode code) {
  switch (code) {
    case AID_ERR_CONFIGURATION:
      return "Check the Ace ID client configuration (issuer, clientID, "
             "redirectURI) and run ValidateConfiguration.";
    case AID_ERR_DISCOVERY:
      return "Verify the issuer URL is reachable and serves "
             "/.well-known/openid-configuration, then retry.";
    case AID_ERR_CALLBACK:
      return "Restart the sign-in flow; the callback may have expired, "
             "been replayed, or failed state validation.";
    case AID_ERR_TOKEN:
      return "Retry token refresh if retryable; otherwise prompt the user "
             "to sign in again.";
    case AID_ERR_AUTHENTICATION:
      return "Prompt the user to sign in again to establish a fresh session.";
    case AID_ERR_STORAGE:
      return "Ensure the configured Storage implementation is writable or "
             "fall back to MemoryStorage.";
    case AID_ERR_NETWORK:
      return "Check network connectivity and retry with exponential "
             "backoff.";
    case AID_ERR_SESSION:
      return "Clear local session state and start a new sign-in flow.";
    case AID_ERR_PROFILE:
      return "Retry fetching the UserInfo profile or read cached claims "
             "from the current session.";
    default:
      return "Inspect the error details and retry or re-authenticate.";
  }
}

static void err_fill(AidError *err, AidErrorCode code, const char *message) {
  if (!err) return;
  aid_error_init(err);
  err->code = code;
  aid_copy_str(err->category, sizeof(err->category), aid_error_category(code));
  aid_copy_str(err->recovery, sizeof(err->recovery), aid_error_recovery(code));
  char *clean = aid_sanitize_message(message ? message : "");
  aid_copy_str(err->message, sizeof(err->message), clean ? clean : "");
  free(clean);
}

void aid_err_set(AidError *err, AidErrorCode code, const char *message) {
  err_fill(err, code, message);
}

void aid_err_setf(AidError *err, AidErrorCode code, const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  err_fill(err, code, buf);
}

void aid_err_set_oauth(AidError *err, AidErrorCode code, const char *message,
                       const char *oauth_error) {
  err_fill(err, code, message);
  if (err && oauth_error)
    aid_copy_str(err->oauth_error, sizeof(err->oauth_error), oauth_error);
}

void aid_err_set_retryable(AidError *err, AidErrorCode code,
                           const char *message, bool retryable) {
  err_fill(err, code, message);
  if (err) err->retryable = retryable;
}

void aid_err_set_cause(AidError *err, AidErrorCode code, const char *message,
                       const char *cause) {
  err_fill(err, code, message);
  if (err && cause) {
    char *clean = aid_sanitize_message(cause);
    aid_copy_str(err->cause, sizeof(err->cause), clean ? clean : "");
    free(clean);
  }
}

void aid_err_copy(AidError *dst, const AidError *src) {
  if (!dst) return;
  if (!src) {
    aid_error_init(dst);
    return;
  }
  *dst = *src;
}

char *aid_strerror_dup(const AidError *err) {
  if (!err) return aid_strdup("unknown error");
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, aid_error_code_string(err->code));
  aid_sb_puts(&sb, ": ");
  aid_sb_puts(&sb, err->message);
  if (err->cause[0]) {
    aid_sb_puts(&sb, ": ");
    aid_sb_puts(&sb, err->cause);
  }
  return aid_sb_finish(&sb);
}

const char *aid_version(void) { return AID_VERSION; }

/* ------------------------------------------------------------------ */
/* Sanitization (mirrors Go sanitizeMessage, hand-rolled scanners)    */
/* ------------------------------------------------------------------ */

static bool is_b64url_char(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '_' || c == '-';
}

static bool is_word_char(char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '_';
}

/* Matches ^seg{8,}\.seg{8,}\.seg{8,}$ over [A-Za-z0-9_-]. */
static bool jwt_like_whole(const char *s) {
  size_t seg = 0;
  int dots = 0;
  for (const char *p = s;; p++) {
    char c = *p;
    if (c == '.') {
      if (seg < 8) return false;
      seg = 0;
      dots++;
      continue;
    }
    if (c == '\0') break;
    if (!is_b64url_char(c)) return false;
    seg++;
  }
  return dots == 2 && seg >= 8;
}

/* At position i (start of a run of b64url chars), tries to match three
 * runs of >= min_len joined by dots. Returns 1 and sets end on match. */
static bool jwt_at(const char *s, size_t start, size_t min_len,
                   size_t *end_out) {
  size_t i = start;
  for (int part = 0; part < 3; part++) {
    size_t run = 0;
    while (is_b64url_char(s[i])) {
      i++;
      run++;
    }
    if (run < min_len) return false;
    if (part < 2) {
      if (s[i] != '.') return false;
      i++;
    }
  }
  *end_out = i;
  return true;
}

static bool is_bearer_token_char(char c) {
  return is_word_char(c) || c == '.' || c == '~' || c == '+' || c == '/' ||
         c == '=' || c == '-';
}

/* Case-insensitive substring search starting at `from`. */
static const char *ci_find(const char *hay, const char *needle, size_t from) {
  size_t nl = strlen(needle);
  for (size_t i = from; hay[i]; i++) {
    size_t j = 0;
    while (j < nl && hay[i + j] &&
           tolower((unsigned char)hay[i + j]) ==
               tolower((unsigned char)needle[j]))
      j++;
    if (j == nl) return hay + i;
  }
  return NULL;
}

static const char *SENSITIVE_PARAMS[] = {
    "code",       "state",       "nonce",        "id_token",
    "access_token", "refresh_token", "client_secret", "code_verifier",
    "token",      "assertion",
};

char *aid_sanitize_message(const char *s) {
  if (!s) return aid_strdup("");
  if (jwt_like_whole(s)) return aid_strdup("[redacted-token]");

  AidSb sb;
  aid_sb_init(&sb);
  size_t n = strlen(s);
  size_t i = 0;
  while (i < n) {
    /* Embedded JWT: word boundary + three b64url runs of >= 10. */
    if ((i == 0 || !is_word_char(s[i - 1])) && is_b64url_char(s[i])) {
      size_t end;
      if (jwt_at(s, i, 10, &end)) {
        aid_sb_puts(&sb, "[redacted-token]");
        i = end;
        continue;
      }
    }
    /* Bearer/Basic credentials. */
    if ((i == 0 || !is_word_char(s[i - 1]))) {
      const char *scheme = NULL;
      size_t scheme_len = 0;
      if (ci_find(s + i, "Bearer", 0) == s + i) {
        scheme = "Bearer";
        scheme_len = 6;
      } else if (ci_find(s + i, "Basic", 0) == s + i) {
        scheme = "Basic";
        scheme_len = 5;
      }
      if (scheme) {
        size_t j = i + scheme_len;
        size_t ws = j;
        while (s[j] == ' ' || s[j] == '\t') j++;
        if (j > ws) {
          size_t tstart = j;
          while (is_bearer_token_char(s[j])) j++;
          if (j - tstart >= 8) {
            aid_sb_putn(&sb, s + i, scheme_len);
            aid_sb_puts(&sb, " [redacted]");
            i = j;
            /* consume a single trailing space like Go's \s+ would? Go's
             * regex replaces "Bearer <tok>" leaving following text; the
             * space after the token is not part of the match. */
            continue;
          }
        }
      }
    }
    /* Sensitive query parameters: [?&]param=value */
    if (s[i] == '?' || s[i] == '&') {
      bool matched = false;
      for (size_t p = 0; p < sizeof(SENSITIVE_PARAMS) / sizeof(*SENSITIVE_PARAMS);
           p++) {
        const char *name = SENSITIVE_PARAMS[p];
        size_t nl = strlen(name);
        if (ci_find(s + i + 1, name, 0) == s + i + 1 &&
            s[i + 1 + nl] == '=') {
          size_t j = i + 1 + nl + 1;
          size_t vstart = j;
          while (s[j] && s[j] != '&' && s[j] != ' ' && s[j] != '\t' &&
                 s[j] != '\n' && s[j] != '#' && s[j] != '\r')
            j++;
          if (j > vstart) {
            aid_sb_putc(&sb, s[i]);
            aid_sb_puts(&sb, name);
            aid_sb_puts(&sb, "=[redacted]");
            i = j;
            matched = true;
          }
          break;
        }
      }
      if (matched) continue;
    }
    aid_sb_putc(&sb, s[i]);
    i++;
  }
  return aid_sb_finish(&sb);
}

/* Case-insensitive substring test for the redaction key pattern. */
static bool key_is_sensitive(const char *key, size_t key_len) {
  static const char *const needles[] = {
      "token", "secret", "password", "verifier", "authorization",
      "cookie", "credential", "code", "nonce", "state", "session", "jwt",
  };
  /* Lowercase a bounded copy for matching. */
  char buf[256];
  if (key_len >= sizeof(buf)) key_len = sizeof(buf) - 1;
  for (size_t i = 0; i < key_len; i++) buf[i] = (char)tolower((unsigned char)key[i]);
  buf[key_len] = '\0';
  for (size_t i = 0; i < sizeof(needles) / sizeof(*needles); i++) {
    if (strstr(buf, needles[i])) return true;
  }
  return false;
}

static AjValue *redact_value(const AjValue *v, int depth) {
  if (!v) return aj_new_null();
  if (depth > 8) return aj_new_str("[truncated]");
  switch (v->type) {
    case AJ_STR: {
      char *clean = aid_sanitize_message(v->string);
      AjValue *r = aj_new_str(clean ? clean : "");
      free(clean);
      return r;
    }
    case AJ_OBJ: {
      AjValue *out = aj_new_obj();
      for (size_t i = 0; i < v->kcount; i++) {
        if (key_is_sensitive(v->keys[i], strlen(v->keys[i]))) {
          aj_obj_set(out, v->keys[i], aj_new_str("[redacted]"));
        } else {
          aj_obj_set(out, v->keys[i], redact_value(v->vals[i], depth + 1));
        }
      }
      return out;
    }
    case AJ_ARR: {
      AjValue *out = aj_new_arr();
      for (size_t i = 0; i < v->count; i++)
        aj_arr_push(out, redact_value(v->items[i], depth + 1));
      return out;
    }
    default:
      return aj_clone(v);
  }
}

char *aid_redact_json(const char *json) {
  if (!json) return aid_strdup("");
  AjValue *v = aj_parse(json);
  if (!v) return aid_sanitize_message(json);
  AjValue *r = redact_value(v, 0);
  aj_free(v);
  char *out = aj_serialize(r);
  aj_free(r);
  return out;
}

char *aid_redact_url(const char *raw) {
  if (!raw) return aid_strdup("[redacted-url]");
  AidUrl u;
  if (!aid_url_parse(raw, &u) || !u.scheme || u.scheme[0] == '\0' ||
      !u.host || u.host[0] == '\0') {
    aid_url_clear(&u);
    return aid_strdup("[redacted-url]");
  }
  AidSb sb;
  aid_sb_init(&sb);
  char *scheme = aid_lower_dup(u.scheme);
  aid_sb_puts(&sb, scheme ? scheme : "");
  free(scheme);
  aid_sb_puts(&sb, "://");
  if (u.host && strchr(u.host, ':')) {
    aid_sb_putc(&sb, '[');
    aid_sb_puts(&sb, u.host);
    aid_sb_putc(&sb, ']');
  } else {
    aid_sb_puts(&sb, u.host);
  }
  if (u.port) {
    aid_sb_putc(&sb, ':');
    aid_sb_puts(&sb, u.port);
  }
  if (u.path) aid_sb_puts(&sb, u.path);
  aid_url_clear(&u);
  return aid_sb_finish(&sb);
}
