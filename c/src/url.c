/* URL parsing and the shared Ace ID URL/SSRF security policy. */
#include "internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
#include <arpa/inet.h>
#include <sys/socket.h>
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

/* ------------------------------------------------------------------ */
/* Parsing                                                            */
/* ------------------------------------------------------------------ */

static bool valid_scheme_char(char c, bool first) {
  if (first) return isalpha((unsigned char)c) != 0;
  return isalnum((unsigned char)c) || c == '+' || c == '-' || c == '.';
}

static bool escapes_valid(const char *s, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (s[i] == '%') {
      if (i + 2 >= len) return false;
      if (!isxdigit((unsigned char)s[i + 1]) ||
          !isxdigit((unsigned char)s[i + 2]))
        return false;
      i += 2;
    }
  }
  return true;
}

bool aid_url_parse(const char *raw, AidUrl *out) {
  memset(out, 0, sizeof(*out));
  if (!raw) return false;
  const char *s = raw;
  /* fragment */
  const char *hash = strchr(s, '#');
  const char *end = hash ? hash : s + strlen(s);
  if (hash) out->fragment = aid_strndup(hash + 1, strlen(hash + 1));

  /* scheme: [alpha][alpha/digit/+/-/.]* ':' before any '/', '?', '#' */
  const char *colon = NULL;
  for (const char *p = s; p < end; p++) {
    if (*p == ':') {
      colon = p;
      break;
    }
    if (*p == '/' || *p == '?') break;
  }
  const char *rest = s;
  if (colon && colon > s) {
    bool valid = true;
    for (const char *p = s; p < colon; p++) {
      if (!valid_scheme_char(*p, p == s)) valid = false;
    }
    if (valid) {
      out->scheme = aid_strndup(s, (size_t)(colon - s));
      rest = colon + 1;
    }
  }
  if (!out->scheme) out->scheme = aid_strdup("");

  /* split path from query within [rest, end) */
  const char *qmark = NULL;
  for (const char *p = rest; p < end; p++) {
    if (*p == '?') {
      qmark = p;
      break;
    }
  }
  const char *path_end = qmark ? qmark : end;
  if (qmark) out->query = aid_strndup(qmark + 1, (size_t)(end - (qmark + 1)));

  const char *path_begin = rest;
  if (rest + 2 <= end && rest[0] == '/' && rest[1] == '/') {
    out->has_authority = true;
    const char *auth_begin = rest + 2;
    const char *auth_end = auth_begin;
    while (auth_end < path_end && *auth_end != '/') auth_end++;
    /* userinfo up to last '@' */
    const char *at = NULL;
    for (const char *p = auth_begin; p < auth_end; p++) {
      if (*p == '@') at = p;
    }
    const char *hostport_begin = auth_begin;
    if (at) {
      out->userinfo = aid_strndup(auth_begin, (size_t)(at - auth_begin));
      hostport_begin = at + 1;
      if (!escapes_valid(out->userinfo, strlen(out->userinfo))) {
        aid_url_clear(out);
        return false;
      }
    }
    if (hostport_begin < auth_end && *hostport_begin == '[') {
      const char *close = NULL;
      for (const char *p = hostport_begin; p < auth_end; p++) {
        if (*p == ']') close = p;
      }
      if (!close) {
        aid_url_clear(out);
        return false;
      }
      out->host = aid_strndup(hostport_begin + 1,
                              (size_t)(close - (hostport_begin + 1)));
      if (close + 1 < auth_end && close[1] == ':') {
        out->port = aid_strndup(close + 2, (size_t)(auth_end - (close + 2)));
      }
    } else {
      const char *port_colon = NULL;
      for (const char *p = hostport_begin; p < auth_end; p++) {
        if (*p == ':') port_colon = p;
      }
      if (port_colon) {
        out->host = aid_strndup(hostport_begin,
                                (size_t)(port_colon - hostport_begin));
        out->port =
            aid_strndup(port_colon + 1, (size_t)(auth_end - (port_colon + 1)));
      } else {
        out->host = aid_strndup(hostport_begin,
                                (size_t)(auth_end - hostport_begin));
      }
    }
    if (out->port && out->port[0] == '\0') {
      free(out->port);
      out->port = NULL;
    }
    path_begin = auth_end;
  } else {
    out->host = aid_strdup("");
  }

  if (!escapes_valid(path_begin, (size_t)(path_end - path_begin))) {
    aid_url_clear(out);
    return false;
  }
  out->path = aid_strndup(path_begin, (size_t)(path_end - path_begin));
  return out->scheme && out->host && out->path;
}

void aid_url_clear(AidUrl *url) {
  if (!url) return;
  free(url->scheme);
  free(url->userinfo);
  free(url->host);
  free(url->port);
  free(url->path);
  free(url->query);
  free(url->fragment);
  memset(url, 0, sizeof(*url));
}

static char *host_for_origin(const char *host) {
  char *lower = aid_lower_dup(host ? host : "");
  if (!lower) return NULL;
  if (strchr(lower, ':')) {
    AidSb sb;
    aid_sb_init(&sb);
    aid_sb_putc(&sb, '[');
    aid_sb_puts(&sb, lower);
    aid_sb_putc(&sb, ']');
    free(lower);
    return aid_sb_finish(&sb);
  }
  return lower;
}

char *aid_url_origin(const AidUrl *url) {
  AidSb sb;
  aid_sb_init(&sb);
  char *scheme = aid_lower_dup(url->scheme ? url->scheme : "");
  aid_sb_puts(&sb, scheme);
  aid_sb_puts(&sb, "://");
  free(scheme);
  char *host = host_for_origin(url->host);
  aid_sb_puts(&sb, host);
  free(host);
  if (url->port && url->port[0]) {
    bool is_default = (aid_strcaseeq(url->scheme, "https") &&
                       strcmp(url->port, "443") == 0) ||
                      (aid_strcaseeq(url->scheme, "http") &&
                       strcmp(url->port, "80") == 0);
    if (!is_default) {
      aid_sb_putc(&sb, ':');
      aid_sb_puts(&sb, url->port);
    }
  }
  return aid_sb_finish(&sb);
}

/* Raw authority exactly as it appeared (host:port, brackets restored,
 * userinfo NOT included). */
char *aid_url_raw_authority(const AidUrl *url) {
  AidSb sb;
  aid_sb_init(&sb);
  if (url->host && strchr(url->host, ':')) {
    aid_sb_putc(&sb, '[');
    aid_sb_puts(&sb, url->host);
    aid_sb_putc(&sb, ']');
  } else {
    aid_sb_puts(&sb, url->host ? url->host : "");
  }
  if (url->port && url->port[0]) {
    aid_sb_putc(&sb, ':');
    aid_sb_puts(&sb, url->port);
  }
  return aid_sb_finish(&sb);
}

/* ------------------------------------------------------------------ */
/* IP literals                                                        */
/* ------------------------------------------------------------------ */

bool aid_parse_ip_literal(const char *host, uint8_t out16[16], bool *is_v4) {
  memset(out16, 0, 16);
  *is_v4 = false;
  if (!host) return false;
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__) || defined(_WIN32)
  if (inet_pton(AF_INET, host, out16) == 1) {
    *is_v4 = true;
    return true;
  }
  if (inet_pton(AF_INET6, host, out16) == 1) {
    return true;
  }
  return false;
#else
  (void)host;
  return false;
#endif
}

static bool ipv4_mapped_from_v6(const uint8_t bytes[16], uint8_t ip4[4]) {
  for (int i = 0; i < 10; i++) {
    if (bytes[i] != 0) return false;
  }
  if (bytes[10] != 0xff || bytes[11] != 0xff) return false;
  memcpy(ip4, bytes + 12, 4);
  return true;
}

bool aid_is_prohibited_ipv4_bytes(const uint8_t ip[4]) {
  uint8_t a = ip[0], b = ip[1];
  if (a == 0) return true;
  if (a == 10) return true;
  if (a == 100 && b >= 64 && b <= 127) return true;
  if (a == 169 && b == 254) return true;
  if (a == 172 && b >= 16 && b <= 31) return true;
  if (a == 192 && b == 168) return true;
  return a >= 224;
}

static bool ip_bytes_is_loopback(const uint8_t bytes[16], bool is_v4) {
  if (is_v4) return bytes[0] == 127;
  uint8_t ip4[4];
  if (ipv4_mapped_from_v6(bytes, ip4)) return ip4[0] == 127;
  for (int i = 0; i < 15; i++) {
    if (bytes[i] != 0) return false;
  }
  return bytes[15] == 1;
}

static char *trim_brackets_and_dots(const char *host) {
  const char *begin = host;
  const char *end = host + strlen(host);
  if (begin < end && *begin == '[') begin++;
  if (end > begin && end[-1] == ']') end--;
  char *lower = aid_strndup(begin, (size_t)(end - begin));
  if (!lower) return NULL;
  for (char *p = lower; *p; p++) *p = (char)tolower((unsigned char)*p);
  /* trim trailing dots */
  size_t n = strlen(lower);
  while (n > 0 && lower[n - 1] == '.') lower[--n] = '\0';
  return lower;
}

bool aid_host_is_loopback(const char *host) {
  if (!host) return false;
  char *h = trim_brackets_and_dots(host);
  if (!h) return false;
  bool result = false;
  if (strcmp(h, "localhost") == 0 || strcmp(h, "127.0.0.1") == 0 ||
      strcmp(h, "::1") == 0) {
    result = true;
  } else {
    uint8_t bytes[16];
    bool is_v4;
    if (aid_parse_ip_literal(h, bytes, &is_v4)) {
      result = ip_bytes_is_loopback(bytes, is_v4);
    }
  }
  free(h);
  return result;
}

bool aid_host_is_prohibited(const char *host) {
  if (!host) return true;
  const char *begin = host;
  const char *end = host + strlen(host);
  if (begin < end && *begin == '[') begin++;
  if (end > begin && end[-1] == ']') end--;
  char *raw = aid_strndup(begin, (size_t)(end - begin));
  if (!raw) return true;
  bool result;
  if (raw[0] == '\0' || strchr(raw, '%') ||
      aid_has_unicode_dot_confusable(raw)) {
    free(raw);
    return true;
  }
  char *h = aid_lower_dup(raw);
  free(raw);
  if (!h) return true;
  size_t n = strlen(h);
  while (n > 0 && h[n - 1] == '.') h[--n] = '\0';
  if (h[0] == '\0' || strcmp(h, "metadata.google.internal") == 0 ||
      strcmp(h, "metadata.internal") == 0 || strcmp(h, "instance-data") == 0) {
    free(h);
    return true;
  }
  uint8_t bytes[16];
  bool is_v4;
  if (!aid_parse_ip_literal(h, bytes, &is_v4)) {
    free(h);
    return false; /* ordinary hostname */
  }
  bool has_colon = strchr(h, ':') != NULL;
  free(h);

  uint8_t ip4[4];
  bool as_v4 = is_v4;
  if (!is_v4 && ipv4_mapped_from_v6(bytes, ip4)) as_v4 = true;
  if (as_v4) {
    if (is_v4) memcpy(ip4, bytes, 4);
    if (has_colon && ip4[0] == 127) return true;
    if (ip4[0] == 127) return false;
    return aid_is_prohibited_ipv4_bytes(ip4);
  }
  /* NAT64 well-known prefix 64:ff9b::/96 */
  if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff &&
      bytes[3] == 0x9b) {
    bool zero_mid = true;
    for (int i = 4; i < 12; i++) {
      if (bytes[i] != 0) zero_mid = false;
    }
    if (zero_mid) {
      memcpy(ip4, bytes + 12, 4);
      return ip4[0] == 127 || aid_is_prohibited_ipv4_bytes(ip4);
    }
  }
  if (ip_bytes_is_loopback(bytes, false)) return false;
  bool all_zero = true;
  for (int i = 0; i < 16; i++) {
    if (bytes[i] != 0) all_zero = false;
  }
  if (all_zero) return true; /* unspecified :: */
  if ((bytes[0] & 0xfe) == 0xfc) return true;          /* fc00::/7 ULA */
  if (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) return true; /* fe80::/10 */
  if (bytes[0] == 0xff) return true;                   /* multicast */
  result = false;
  return result;
}

bool aid_url_is_secure(const AidUrl *url) {
  if (!url || !url->host || url->host[0] == '\0') return false;
  if (aid_strcaseeq(url->scheme, "https")) return true;
  if (aid_strcaseeq(url->scheme, "http") && aid_host_is_loopback(url->host))
    return true;
  return false;
}

/* ------------------------------------------------------------------ */
/* Obfuscated host syntax                                             */
/* ------------------------------------------------------------------ */

static bool numeric_ipv4_part(const char *s, size_t len) {
  if (len == 0) return false;
  if (len >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    if (len == 2) return false;
    for (size_t i = 2; i < len; i++) {
      if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
  }
  if (s[0] == '0') {
    for (size_t i = 1; i < len; i++) {
      if (s[i] < '0' || s[i] > '7') return false;
    }
    return true;
  }
  if (s[0] >= '1' && s[0] <= '9') {
    for (size_t i = 1; i < len; i++) {
      if (!isdigit((unsigned char)s[i])) return false;
    }
    return true;
  }
  return false;
}

static bool canonical_octet(const char *s, size_t len) {
  if (len == 1 && s[0] == '0') return true;
  if (len == 0 || len > 3) return false;
  if (s[0] < '1' || s[0] > '9') return false;
  int v = 0;
  for (size_t i = 0; i < len; i++) {
    if (!isdigit((unsigned char)s[i])) return false;
    v = v * 10 + (s[i] - '0');
  }
  return v <= 255;
}

bool aid_has_obfuscated_host_syntax(const char *raw_url) {
  if (!raw_url) return false;
  /* ^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+) */
  const char *p = raw_url;
  if (!isalpha((unsigned char)*p)) return false;
  p++;
  while (*p && (isalnum((unsigned char)*p) || *p == '+' || *p == '-' ||
               *p == '.'))
    p++;
  if (!(p[0] == ':' && p[1] == '/' && p[2] == '/')) return false;
  const char *auth = p + 3;
  const char *auth_end = auth;
  while (*auth_end && *auth_end != '/' && *auth_end != '?' &&
         *auth_end != '#')
    auth_end++;
  if (auth_end == auth) return false;
  /* host portion after last '@' */
  const char *host_begin = auth;
  for (const char *i = auth; i < auth_end; i++) {
    if (*i == '@') host_begin = i + 1;
  }
  char *raw_host =
      aid_strndup(host_begin, (size_t)(auth_end - host_begin));
  if (!raw_host) return false;
  bool result = false;
  if (aid_has_unicode_dot_confusable(raw_host) ||
      strchr(raw_host, '%')) {
    result = true;
    goto done;
  }
  if (raw_host[0] == '[') goto done; /* bracketed IPv6 */
  {
    size_t n = strlen(raw_host);
    while (n > 0 && raw_host[n - 1] == '.') raw_host[--n] = '\0';
    if (n == 0) {
      result = true;
      goto done;
    }
    /* split on '.' */
    size_t parts = 1;
    const char *last_begin = raw_host;
    for (size_t i = 0; i <= n; i++) {
      if (raw_host[i] == '.') {
        parts++;
        last_begin = raw_host + i + 1;
      } else if (raw_host[i] == '\0') {
        parts++;
        /* last_begin still points at the final label (set at the last
         * dot, or at the start for a single-label host). */
      }
    }
    parts--; /* trailing sentinel */
    if (!numeric_ipv4_part(last_begin, strlen(last_begin))) goto done;
    if (parts != 4) {
      result = true;
      goto done;
    }
    {
      const char *seg = raw_host;
      for (size_t i = 0; i <= n; i++) {
        if (raw_host[i] == '.' || raw_host[i] == '\0') {
          if (!canonical_octet(seg, (size_t)(raw_host + i - seg))) {
            result = true;
            goto done;
          }
          seg = raw_host[i] == '.' ? raw_host + i + 1 : raw_host + i;
        }
      }
    }
  }
done:
  free(raw_host);
  return result;
}

bool aid_validate_resolved_ips(const char *hostname,
                               const char *const *addresses, size_t count) {
  bool host_loopback = aid_host_is_loopback(hostname);
  for (size_t i = 0; i < count; i++) {
    const char *addr = addresses[i];
    if (!addr) continue;
    if (aid_host_is_prohibited(addr)) return false;
    if (!host_loopback) {
      uint8_t bytes[16];
      bool is_v4;
      if (aid_parse_ip_literal(addr, bytes, &is_v4) &&
          ip_bytes_is_loopback(bytes, is_v4))
        return false;
    }
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Dot-segment removal (RFC 3986 §5.2.4)                              */
/* ------------------------------------------------------------------ */

char *aid_remove_dot_segments(const char *path) {
  if (!path) return aid_strdup("");
  AidSb out;
  aid_sb_init(&out);
  const char *p = path;
  while (*p) {
    if (strncmp(p, "../", 3) == 0) {
      p += 3;
    } else if (strncmp(p, "./", 2) == 0) {
      p += 2;
    } else if (strncmp(p, "/./", 3) == 0) {
      p += 2; /* keep the trailing '/' */
    } else if (strcmp(p, "/.") == 0) {
      aid_sb_putc(&out, '/');
      p += 2;
    } else if (strncmp(p, "/../", 4) == 0) {
      p += 3;
      /* pop last segment from out */
      while (aid_sb_len(&out) > 0 && out.buf[aid_sb_len(&out) - 1] != '/')
        out.len--;
      if (aid_sb_len(&out) > 0) out.len--;
      if (out.buf) out.buf[out.len] = '\0';
    } else if (strcmp(p, "/..") == 0) {
      while (aid_sb_len(&out) > 0 && out.buf[aid_sb_len(&out) - 1] != '/')
        out.len--;
      if (aid_sb_len(&out) > 0) out.len--;
      if (out.buf) out.buf[out.len] = '\0';
      aid_sb_putc(&out, '/');
      p += 3;
    } else if (strcmp(p, ".") == 0 || strcmp(p, "..") == 0) {
      p += strlen(p);
    } else {
      /* move first path segment (incl. leading '/', if any) */
      const char *seg_begin = p;
      if (*p == '/') p++;
      while (*p && *p != '/') p++;
      aid_sb_putn(&out, seg_begin, (size_t)(p - seg_begin));
    }
  }
  return aid_sb_finish(&out);
}

/* ------------------------------------------------------------------ */
/* Issuer normalization                                               */
/* ------------------------------------------------------------------ */

int aid_normalize_issuer(const char *raw, char **out, AidError *err) {
  *out = NULL;
  char *trimmed = aid_str_trim(raw ? raw : "");
  if (!trimmed || trimmed[0] == '\0' || aid_has_control_chars(trimmed)) {
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL must be a non-empty string without control "
                "characters");
    return -1;
  }
  if (aid_has_obfuscated_host_syntax(trimmed)) {
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL contains an obfuscated, non-canonical, or "
                "prohibited host");
    return -1;
  }
  AidUrl u;
  if (!aid_url_parse(trimmed, &u) || !u.scheme || u.scheme[0] == '\0' ||
      !u.host || u.host[0] == '\0') {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY, "Invalid issuer URL");
    return -1;
  }
  if (aid_host_is_prohibited(u.host)) {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL must not point to a prohibited private, "
                "link-local, or metadata host");
    return -1;
  }
  if (!aid_url_is_secure(&u)) {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL must use HTTPS (or HTTP loopback)");
    return -1;
  }
  if (u.userinfo) {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL must not contain credentials");
    return -1;
  }
  if ((u.query && u.query[0]) || (u.fragment && u.fragment[0])) {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY,
                "Issuer URL must not contain a query string or fragment");
    return -1;
  }
  /* Go returns urlOrigin + TrimRight(u.Path, "/") with u.Path decoded. */
  char *decoded_path = NULL;
  if (!aid_percent_decode(u.path, strlen(u.path), &decoded_path)) {
    aid_url_clear(&u);
    free(trimmed);
    aid_err_set(err, AID_ERR_DISCOVERY, "Invalid issuer URL");
    return -1;
  }
  char *path = aid_trim_trailing_slashes(decoded_path);
  free(decoded_path);
  char *origin = aid_url_origin(&u);
  aid_url_clear(&u);
  free(trimmed);
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, origin);
  aid_sb_puts(&sb, path);
  free(origin);
  free(path);
  *out = aid_sb_finish(&sb);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Origin allowlist helpers                                           */
/* ------------------------------------------------------------------ */

static bool origin_in_set(const char *origin, const char *const *origins,
                          size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (aid_streq(origin, origins[i])) return true;
  }
  return false;
}

/* Builds the allowed-origin string set from redirect_uri + additional.
 * Returns 0 on success (caller frees array + strings). */
static int allowed_origins(const char *redirect_uri,
                           const char *const *additional, size_t n_additional,
                           char ***out_origins, size_t *out_count,
                           AidError *err) {
  *out_origins = NULL;
  *out_count = 0;
  AidUrl u;
  if (!aid_url_parse(redirect_uri ? redirect_uri : "", &u) ||
      !aid_url_is_secure(&u)) {
    aid_url_clear(&u);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Invalid redirectURI");
    return -1;
  }
  size_t cap = n_additional + 1;
  char **arr = (char **)malloc(cap * sizeof(char *));
  if (!arr) {
    aid_url_clear(&u);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return -1;
  }
  size_t count = 0;
  arr[count++] = aid_url_origin(&u);
  aid_url_clear(&u);
  for (size_t i = 0; i < n_additional; i++) {
    AidUrl au;
    if (!aid_url_parse(additional[i] ? additional[i] : "", &au) ||
        !aid_url_is_secure(&au)) {
      aid_url_clear(&au);
      aid_free_str_array(arr, count);
      aid_err_set(err, AID_ERR_CONFIGURATION, "Invalid additionalRedirectOrigin");
      return -1;
    }
    arr[count++] = aid_url_origin(&au);
    aid_url_clear(&au);
  }
  *out_origins = arr;
  *out_count = count;
  return 0;
}

/* Escapes characters Go's url.URL.String() would percent-encode in a path. */
static void append_escaped_path(AidSb *sb, const char *path) {
  static const char HEX[] = "0123456789ABCDEF";
  for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
    unsigned char c = *p;
    if (c == ' ' || c == '"' || c == '<' || c == '>' || c == '`' ||
        c == '{' || c == '}' || c == '|' || c == '^' || c < 0x20 ||
        c == 0x7f) {
      aid_sb_putc(sb, '%');
      aid_sb_putc(sb, HEX[(c >> 4) & 15]);
      aid_sb_putc(sb, HEX[c & 15]);
    } else {
      aid_sb_putc(sb, (char)c);
    }
  }
}

int aid_normalize_return_to(const char *return_to, const char *redirect_uri,
                            const char *const *additional_origins,
                            size_t additional_count, char **out,
                            AidError *err) {
  *out = NULL;
  char *trimmed = aid_str_trim(return_to ? return_to : "");
  if (!trimmed) {
    aid_err_set(err, AID_ERR_CONFIGURATION, "Out of memory");
    return -1;
  }
  if (trimmed[0] == '\0') {
    *out = aid_strdup("");
    free(trimmed);
    return 0;
  }
  if (aid_has_control_chars(trimmed) || aid_str_has_prefix(trimmed, "//") ||
      strchr(trimmed, '\\')) {
    free(trimmed);
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "returnTo must not contain control characters, backslashes, "
                "or be protocol-relative");
    return -1;
  }
  AidUrl base;
  if (!aid_url_parse(redirect_uri ? redirect_uri : "", &base) ||
      !aid_url_is_secure(&base)) {
    aid_url_clear(&base);
    free(trimmed);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Invalid redirectURI");
    return -1;
  }
  AidUrl ref;
  if (!aid_url_parse(trimmed, &ref)) {
    aid_url_clear(&base);
    free(trimmed);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Invalid returnTo URL");
    return -1;
  }

  /* Resolve ref against base (RFC 3986), mirroring Go base.Parse. */
  AidUrl resolved;
  memset(&resolved, 0, sizeof(resolved));
  char *resolved_path = NULL;
  if (ref.scheme && ref.scheme[0]) {
    resolved.scheme = aid_strdup(ref.scheme);
    resolved.userinfo = aid_strdup(ref.userinfo ? ref.userinfo : "");
    if (!ref.userinfo) {
      free(resolved.userinfo);
      resolved.userinfo = NULL;
    }
    resolved.host = aid_strdup(ref.host);
    resolved.port = ref.port ? aid_strdup(ref.port) : NULL;
    resolved.path = aid_strdup(ref.path);
    resolved.query = ref.query ? aid_strdup(ref.query) : NULL;
    resolved.fragment = ref.fragment ? aid_strdup(ref.fragment) : NULL;
    resolved.has_authority = ref.has_authority;
    resolved_path = aid_strdup(ref.path);
  } else {
    resolved.scheme = aid_strdup(base.scheme);
    if (ref.has_authority) {
      /* unreachable after the "//" rejection, kept for completeness */
      resolved.userinfo = ref.userinfo ? aid_strdup(ref.userinfo) : NULL;
      resolved.host = aid_strdup(ref.host);
      resolved.port = ref.port ? aid_strdup(ref.port) : NULL;
      resolved.path = aid_strdup(ref.path);
      resolved_path = aid_remove_dot_segments(ref.path);
    } else if (ref.path[0] == '/') {
      resolved.userinfo = base.userinfo ? aid_strdup(base.userinfo) : NULL;
      resolved.host = aid_strdup(base.host);
      resolved.port = base.port ? aid_strdup(base.port) : NULL;
      resolved.path = aid_remove_dot_segments(ref.path);
      resolved_path = aid_strdup(resolved.path);
    } else if (ref.path[0] == '\0' && ref.query) {
      resolved.userinfo = base.userinfo ? aid_strdup(base.userinfo) : NULL;
      resolved.host = aid_strdup(base.host);
      resolved.port = base.port ? aid_strdup(base.port) : NULL;
      resolved.path = aid_strdup(base.path);
      resolved_path = aid_strdup(base.path);
    } else if (ref.path[0] == '\0') {
      resolved.userinfo = base.userinfo ? aid_strdup(base.userinfo) : NULL;
      resolved.host = aid_strdup(base.host);
      resolved.port = base.port ? aid_strdup(base.port) : NULL;
      resolved.path = aid_strdup(base.path);
      resolved.query = base.query ? aid_strdup(base.query) : NULL;
      resolved_path = aid_strdup(base.path);
    } else {
      resolved.userinfo = base.userinfo ? aid_strdup(base.userinfo) : NULL;
      resolved.host = aid_strdup(base.host);
      resolved.port = base.port ? aid_strdup(base.port) : NULL;
      const char *slash = strrchr(base.path, '/');
      AidSb merged;
      aid_sb_init(&merged);
      if (slash) aid_sb_putn(&merged, base.path, (size_t)(slash - base.path + 1));
      aid_sb_puts(&merged, ref.path);
      char *merged_path = aid_sb_finish(&merged);
      resolved.path = aid_remove_dot_segments(merged_path);
      free(merged_path);
      resolved_path = aid_strdup(resolved.path);
    }
    if (ref.path[0] != '\0' || ref.query) {
      resolved.query = ref.query ? aid_strdup(ref.query) : NULL;
    }
    if (ref.fragment) {
      free(resolved.fragment);
      resolved.fragment = aid_strdup(ref.fragment);
    }
    resolved.has_authority = true;
  }

  bool secure = aid_url_is_secure(&resolved);
  if (!secure) {
    aid_url_clear(&resolved);
    aid_url_clear(&base);
    aid_url_clear(&ref);
    free(resolved_path);
    free(trimmed);
    aid_err_setf(err, AID_ERR_CONFIGURATION,
                 "returnTo must be a valid HTTPS (or loopback) URL: %s",
                 return_to ? return_to : "");
    return -1;
  }
  if (resolved.userinfo) {
    aid_url_clear(&resolved);
    aid_url_clear(&base);
    aid_url_clear(&ref);
    free(resolved_path);
    free(trimmed);
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "returnTo must not contain credentials");
    return -1;
  }
  char **origins = NULL;
  size_t n_origins = 0;
  if (allowed_origins(redirect_uri, additional_origins, additional_count,
                      &origins, &n_origins, err) != 0) {
    aid_url_clear(&resolved);
    aid_url_clear(&base);
    aid_url_clear(&ref);
    free(resolved_path);
    free(trimmed);
    return -1;
  }
  char *origin = aid_url_origin(&resolved);
  bool allowed = origin_in_set(origin, (const char *const *)origins, n_origins);
  free(origin);
  if (!allowed) {
    aid_free_str_array(origins, n_origins);
    aid_url_clear(&resolved);
    aid_url_clear(&base);
    aid_url_clear(&ref);
    free(resolved_path);
    free(trimmed);
    aid_err_set(err, AID_ERR_CONFIGURATION,
                "returnTo origin is not permitted for this client");
    return -1;
  }
  aid_free_str_array(origins, n_origins);

  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, resolved.scheme);
  aid_sb_puts(&sb, "://");
  if (resolved.userinfo) {
    aid_sb_puts(&sb, resolved.userinfo);
    aid_sb_putc(&sb, '@');
  }
  char *authority = aid_url_raw_authority(&resolved);
  aid_sb_puts(&sb, authority);
  free(authority);
  append_escaped_path(&sb, resolved_path ? resolved_path : "");
  if (resolved.query) {
    aid_sb_putc(&sb, '?');
    aid_sb_puts(&sb, resolved.query);
  }
  if (resolved.fragment) {
    aid_sb_putc(&sb, '#');
    aid_sb_puts(&sb, resolved.fragment);
  }
  *out = aid_sb_finish(&sb);
  aid_url_clear(&resolved);
  aid_url_clear(&base);
  aid_url_clear(&ref);
  free(resolved_path);
  free(trimmed);
  return 0;
}

int aid_validate_post_logout_redirect(const char *target,
                                      const char *redirect_uri,
                                      const char *const *additional_origins,
                                      size_t additional_count, char **out,
                                      AidError *err) {
  return aid_normalize_return_to(target, redirect_uri, additional_origins,
                                 additional_count, out, err);
}

/* ------------------------------------------------------------------ */
/* Callback validation                                                */
/* ------------------------------------------------------------------ */

static bool is_allowed_callback_param(const char *key) {
  static const char *const allowed[] = {"code",        "state",
                                        "error",       "error_description",
                                        "error_uri",   "iss",
                                        "session_state"};
  for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); i++) {
    if (strcmp(key, allowed[i]) == 0) return true;
  }
  return false;
}

typedef struct {
  char *key;
  char *value;
} QueryPair;

static void free_pairs(QueryPair *pairs, size_t n) {
  for (size_t i = 0; i < n; i++) {
    free(pairs[i].key);
    free(pairs[i].value);
  }
  free(pairs);
}

/* Go url.ParseQuery semantics. Strict mode returns false on the first
 * malformed pair (';' separator or bad escape), leaving pairs collected
 * so far (Go returns the values gathered before the error too). Lenient
 * mode (cb.Query()) skips bad pairs. */
static bool parse_query_pairs(const char *query, bool strict,
                              QueryPair **out_pairs, size_t *out_count) {
  *out_pairs = NULL;
  *out_count = 0;
  size_t cap = 4, count = 0;
  QueryPair *pairs = (QueryPair *)malloc(cap * sizeof(QueryPair));
  if (!pairs) return false;
  const char *p = query ? query : "";
  bool ok = true;
  while (1) {
    const char *amp = strchr(p, '&');
    size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
    bool last = amp == NULL;
    if (seg_len > 0 || !last || count > 0 || p[0] != '\0') {
      /* Go includes empty segments as an empty key (except the single
       * empty query "" which yields nothing). */
      bool include = true;
      if (seg_len == 0 && p[0] == '\0' && count == 0) include = false;
      if (include) {
        if (memchr(p, ';', seg_len)) {
          ok = false;
          if (strict) break;
        } else {
          const char *eq = memchr(p, '=', seg_len);
          size_t klen = eq ? (size_t)(eq - p) : seg_len;
          char *key = NULL, *value = NULL;
          bool kok = aid_query_unescape(p, klen, &key);
          bool vok = true;
          if (eq)
            vok = aid_query_unescape(eq + 1, seg_len - klen - 1, &value);
          else
            value = aid_strdup("");
          if (!kok || !vok) {
            free(key);
            free(value);
            if (strict) {
              ok = false;
              break;
            }
          } else {
            if (count == cap) {
              cap *= 2;
              QueryPair *np =
                  (QueryPair *)realloc(pairs, cap * sizeof(QueryPair));
              if (!np) {
                free(key);
                free(value);
                ok = false;
                break;
              }
              pairs = np;
            }
            pairs[count].key = key;
            pairs[count].value = value;
            count++;
          }
        }
      }
    }
    if (last) break;
    p = amp + 1;
    if (*p == '\0') {
      /* trailing '&': Go would process one final empty segment */
      const char *empty = "";
      char *key = NULL, *value = NULL;
      (void)empty;
      if (aid_query_unescape("", 0, &key) && aid_query_unescape("", 0, &value)) {
        if (count == cap) {
          cap *= 2;
          QueryPair *np = (QueryPair *)realloc(pairs, cap * sizeof(QueryPair));
          if (np) pairs = np;
        }
        if (count < cap) {
          pairs[count].key = key;
          pairs[count].value = value;
          count++;
        } else {
          free(key);
          free(value);
        }
      }
      break;
    }
  }
  *out_pairs = pairs;
  *out_count = count;
  return ok;
}

static char *normalize_path_dup(const char *path) {
  if (!path || path[0] == '\0') return aid_strdup("/");
  char *decoded = NULL;
  const char *use = path;
  if (aid_percent_decode(path, strlen(path), &decoded)) use = decoded;
  char *result;
  size_t n = strlen(use);
  if (n > 1) {
    while (n > 1 && use[n - 1] == '/') n--;
    result = aid_strndup(use, n);
  } else {
    result = aid_strdup(use);
  }
  free(decoded);
  return result;
}

int aid_assert_callback_url(const char *callback_url, const char *redirect_uri,
                            const char *const *additional_origins,
                            size_t additional_count, AidError *err) {
  if (!callback_url || aid_has_control_chars(callback_url)) {
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback URL must not contain control characters");
    return -1;
  }
  AidUrl cb;
  if (!aid_url_parse(callback_url, &cb) || !cb.scheme ||
      cb.scheme[0] == '\0' || !cb.host || cb.host[0] == '\0') {
    aid_url_clear(&cb);
    aid_err_set(err, AID_ERR_CALLBACK, "Callback URL is invalid");
    return -1;
  }
  if (!aid_url_is_secure(&cb) || cb.userinfo) {
    aid_url_clear(&cb);
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback URL must use HTTPS (or HTTP loopback) without "
                "credentials");
    return -1;
  }
  AidUrl expected;
  if (!aid_url_parse(redirect_uri ? redirect_uri : "", &expected)) {
    aid_url_clear(&cb);
    aid_url_clear(&expected);
    aid_err_set(err, AID_ERR_CONFIGURATION, "Invalid redirectURI");
    return -1;
  }
  char **origins = NULL;
  size_t n_origins = 0;
  if (allowed_origins(redirect_uri, additional_origins, additional_count,
                      &origins, &n_origins, err) != 0) {
    aid_url_clear(&cb);
    aid_url_clear(&expected);
    return -1;
  }
  char *cb_origin = aid_url_origin(&cb);
  bool origin_ok =
      origin_in_set(cb_origin, (const char *const *)origins, n_origins);
  free(cb_origin);
  aid_free_str_array(origins, n_origins);
  if (!origin_ok) {
    aid_url_clear(&cb);
    aid_url_clear(&expected);
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback URL origin does not match configured redirectURI");
    return -1;
  }
  char *cb_path = normalize_path_dup(cb.path);
  char *exp_path = normalize_path_dup(expected.path);
  bool path_ok = aid_streq(cb_path, exp_path);
  free(cb_path);
  free(exp_path);
  aid_url_clear(&expected);
  if (!path_ok) {
    aid_url_clear(&cb);
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback URL path does not match configured redirectURI");
    return -1;
  }
  QueryPair *pairs = NULL;
  size_t n_pairs = 0;
  bool qok = parse_query_pairs(cb.query, true, &pairs, &n_pairs);
  if (!qok) {
    free_pairs(pairs, n_pairs);
    aid_url_clear(&cb);
    aid_err_set(err, AID_ERR_CALLBACK,
                "Callback URL has malformed query parameters");
    return -1;
  }
  for (size_t i = 0; i < n_pairs; i++) {
    bool dup = false;
    for (size_t j = 0; j < i; j++) {
      if (strcmp(pairs[j].key, pairs[i].key) == 0) dup = true;
    }
    if (dup) {
      aid_err_setf(err, AID_ERR_CALLBACK,
                   "Callback URL contains duplicate parameter \"%s\"",
                   pairs[i].key);
      free_pairs(pairs, n_pairs);
      aid_url_clear(&cb);
      return -1;
    }
    if (!is_allowed_callback_param(pairs[i].key)) {
      aid_err_setf(err, AID_ERR_CALLBACK,
                   "Callback URL contains unexpected parameter \"%s\"",
                   pairs[i].key);
      free_pairs(pairs, n_pairs);
      aid_url_clear(&cb);
      return -1;
    }
  }
  free_pairs(pairs, n_pairs);
  aid_url_clear(&cb);
  return 0;
}

void aid_callback_params_clear(AidCallbackParams *params) {
  if (!params) return;
  free(params->code);
  free(params->state);
  free(params->error);
  free(params->error_description);
  free(params->error_uri);
  free(params->iss);
  memset(params, 0, sizeof(*params));
}

int aid_parse_callback(const char *callback_url, AidCallbackParams *out,
                       AidError *err) {
  memset(out, 0, sizeof(*out));
  AidUrl cb;
  if (!callback_url || !aid_url_parse(callback_url, &cb)) {
    aid_url_clear(&cb);
    aid_err_set(err, AID_ERR_CALLBACK, "Invalid callback URL");
    return -1;
  }
  QueryPair *pairs = NULL;
  size_t n_pairs = 0;
  (void)parse_query_pairs(cb.query, false, &pairs, &n_pairs);
  aid_url_clear(&cb);
  /* Go Query().Get returns the first value for a key. */
  struct {
    const char *key;
    char **dst;
  } mapping[] = {{"code", &out->code},
                 {"state", &out->state},
                 {"error", &out->error},
                 {"error_description", &out->error_description},
                 {"error_uri", &out->error_uri},
                 {"iss", &out->iss}};
  for (size_t m = 0; m < sizeof(mapping) / sizeof(*mapping); m++) {
    *mapping[m].dst = aid_strdup("");
    for (size_t i = 0; i < n_pairs; i++) {
      if (strcmp(pairs[i].key, mapping[m].key) == 0) {
        free(*mapping[m].dst);
        *mapping[m].dst = aid_strdup(pairs[i].value);
        break;
      }
    }
  }
  free_pairs(pairs, n_pairs);
  return 0;
}
