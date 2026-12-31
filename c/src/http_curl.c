/* libcurl-backed HTTP transport.
 *
 * Built only when AID_WITH_CURL is defined (the default `make` in CI
 * enables it). Performs the same SSRF policy as the other SDKs at dial
 * time: the hostname is resolved once, every resolved address is
 * validated, and the connection is pinned to the first validated
 * address via CURLOPT_CONNECT_TO so a second DNS lookup cannot rebind
 * between validation and connect. Redirects are never followed. */
#include "internal.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if defined(AID_WITH_CURL)

#include <curl/curl.h>

#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#elif defined(_WIN32)
#include <ws2tcpip.h>
#endif

typedef struct {
  AidSb body;
  char *partial_line;
  size_t partial_len;
  size_t partial_cap;
  AidHeader *headers;
  size_t header_count;
  size_t header_cap;
  size_t max_bytes;
  bool overflow;
} CurlCtx;

static size_t write_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
  CurlCtx *ctx = (CurlCtx *)userdata;
  size_t n = size * nmemb;
  if (ctx->body.len + n > ctx->max_bytes) {
    ctx->overflow = true;
    return 0;
  }
  if (!aid_sb_putn(&ctx->body, (const char *)ptr, n)) return 0;
  return n;
}

static bool header_line(CurlCtx *ctx, const char *line, size_t len) {
  /* Strip trailing CR/LF. */
  while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
  if (len == 0) return true;
  if (strncmp(line, "HTTP/", 5) == 0) return true; /* status line */
  const char *colon = memchr(line, ':', len);
  if (!colon) return true;
  size_t name_len = (size_t)(colon - line);
  const char *value = colon + 1;
  size_t value_len = len - name_len - 1;
  while (value_len > 0 && (*value == ' ' || *value == '\t')) {
    value++;
    value_len--;
  }
  if (ctx->header_count == ctx->header_cap) {
    size_t nc = ctx->header_cap ? ctx->header_cap * 2 : 8;
    AidHeader *nh =
        (AidHeader *)realloc(ctx->headers, nc * sizeof(AidHeader));
    if (!nh) return false;
    ctx->headers = nh;
    ctx->header_cap = nc;
  }
  ctx->headers[ctx->header_count].name = aid_strndup(line, name_len);
  ctx->headers[ctx->header_count].value = aid_strndup(value, value_len);
  ctx->header_count++;
  return true;
}

static size_t header_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
  CurlCtx *ctx = (CurlCtx *)userdata;
  size_t n = size * nmemb;
  const char *p = (const char *)ptr;
  size_t i = 0;
  while (i < n) {
    const char *nl = memchr(p + i, '\n', n - i);
    size_t chunk = nl ? (size_t)(nl - (p + i)) + 1 : n - i;
    size_t need = ctx->partial_len + chunk + 1;
    if (need > ctx->partial_cap) {
      size_t nc = ctx->partial_cap ? ctx->partial_cap : 128;
      while (nc < need) nc *= 2;
      char *np = (char *)realloc(ctx->partial_line, nc);
      if (!np) return 0;
      ctx->partial_line = np;
      ctx->partial_cap = nc;
    }
    memcpy(ctx->partial_line + ctx->partial_len, p + i, chunk);
    ctx->partial_len += chunk;
    ctx->partial_line[ctx->partial_len] = '\0';
    if (nl) {
      header_line(ctx, ctx->partial_line, ctx->partial_len);
      ctx->partial_len = 0;
      ctx->partial_line[0] = '\0';
    }
    i += chunk;
  }
  return n;
}

/* Resolves + validates + pins. Returns a CONNECT_TO string or NULL (with
 * err set) on validation failure. When host is an IP literal no pinning
 * is needed and NULL (no error) is returned. */
static char *validated_connect_to(const char *host, const char *port_str,
                                  bool is_https, AidError *err) {
  uint8_t bytes[16];
  bool is_v4 = false;
  if (aid_parse_ip_literal(host, bytes, &is_v4)) {
    const char *addrs[1] = {host};
    if (!aid_validate_resolved_ips(host, addrs, 1)) {
      aid_err_set(err, AID_ERR_NETWORK,
                  "URL host is a prohibited private, link-local, or "
                  "metadata address");
      return NULL;
    }
    return NULL; /* literal: curl dials it directly */
  }
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  struct addrinfo *res = NULL;
  const char *service = port_str && port_str[0] ? port_str
                                                : (is_https ? "443" : "80");
  if (getaddrinfo(host, service, &hints, &res) != 0 || !res) {
    aid_err_setf(err, AID_ERR_NETWORK, "Failed to resolve host \"%s\"", host);
    return NULL;
  }
  char **addr_strs = NULL;
  size_t count = 0, cap = 0;
  char first_ip[128];
  first_ip[0] = '\0';
  for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
    char buf[128];
    void *src = NULL;
    if (rp->ai_family == AF_INET)
      src = &((struct sockaddr_in *)rp->ai_addr)->sin_addr;
    else if (rp->ai_family == AF_INET6)
      src = &((struct sockaddr_in6 *)rp->ai_addr)->sin6_addr;
    else
      continue;
    if (!inet_ntop(rp->ai_family, src, buf, sizeof(buf))) continue;
    if (count == 0) aid_copy_str(first_ip, sizeof(first_ip), buf);
    if (count == cap) {
      cap = cap ? cap * 2 : 4;
      addr_strs = (char **)realloc(addr_strs, cap * sizeof(char *));
    }
    addr_strs[count++] = aid_strdup(buf);
  }
  freeaddrinfo(res);
  bool ok = count > 0 &&
            aid_validate_resolved_ips(host, (const char *const *)addr_strs,
                                      count);
  if (!ok) {
    aid_free_str_array(addr_strs, count);
    aid_err_setf(err, AID_ERR_NETWORK,
                 "Resolved IP address for \"%s\" is a prohibited private, "
                 "link-local, or metadata address",
                 host);
    return NULL;
  }
  aid_free_str_array(addr_strs, count);
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, host);
  aid_sb_putc(&sb, ':');
  aid_sb_puts(&sb, service);
  aid_sb_putc(&sb, ':');
  if (strchr(first_ip, ':')) {
    aid_sb_putc(&sb, '[');
    aid_sb_puts(&sb, first_ip);
    aid_sb_putc(&sb, ']');
  } else {
    aid_sb_puts(&sb, first_ip);
  }
  aid_sb_putc(&sb, ':');
  aid_sb_puts(&sb, service);
  return aid_sb_finish(&sb);
}

static bool curl_perform(void *ctx, const char *method, const char *url,
                         const AidHeader *headers, size_t header_count,
                         const uint8_t *body, size_t body_len,
                         int64_t timeout_ms, size_t max_body_bytes,
                         AidHttpResponse *out, AidError *err) {
  (void)ctx;
  memset(out, 0, sizeof(*out));
  AidUrl parsed;
  if (!aid_url_parse(url, &parsed) || !parsed.host || !parsed.host[0]) {
    aid_url_clear(&parsed);
    aid_err_set(err, AID_ERR_NETWORK, "Failed to construct HTTP request");
    return false;
  }
  bool is_https = aid_strcaseeq(parsed.scheme, "https");
  char *connect_to = validated_connect_to(parsed.host, parsed.port, is_https,
                                          err);
  bool connect_failed = connect_to == NULL && err && err->code != AID_ERR_OK;
  aid_url_clear(&parsed);
  if (connect_failed) return false;

  CURL *curl = curl_easy_init();
  if (!curl) {
    free(connect_to);
    aid_err_set(err, AID_ERR_NETWORK, "Failed to initialize HTTP client");
    return false;
  }
  CurlCtx cctx;
  memset(&cctx, 0, sizeof(cctx));
  aid_sb_init(&cctx.body);
  cctx.max_bytes = max_body_bytes;

  struct curl_slist *slist = NULL;
  for (size_t i = 0; i < header_count; i++) {
    AidSb line;
    aid_sb_init(&line);
    aid_sb_puts(&line, headers[i].name);
    aid_sb_puts(&line, ": ");
    aid_sb_puts(&line, headers[i].value ? headers[i].value : "");
    char *text = aid_sb_finish(&line);
    slist = curl_slist_append(slist, text);
    free(text);
  }

  char errbuf[CURL_ERROR_SIZE];
  errbuf[0] = '\0';
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &cctx);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, &cctx);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)timeout_ms);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, (long)timeout_ms);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "ace-id-c-sdk/" AID_VERSION);
  if (body_len > 0) {
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
                     (curl_off_t)body_len);
  }
  struct curl_slist *connect_list = NULL;
  if (connect_to) connect_list = curl_slist_append(NULL, connect_to);
  if (connect_list)
    curl_easy_setopt(curl, CURLOPT_CONNECT_TO, connect_list);

  CURLcode result = curl_easy_perform(curl);
  long status = 0;
  if (result == CURLE_OK)
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
  curl_easy_cleanup(curl);
  if (connect_list) curl_slist_free_all(connect_list);
  curl_slist_free_all(slist);
  free(connect_to);

  if (result != CURLE_OK) {
    if (cctx.overflow) {
      aid_err_setf(err, AID_ERR_NETWORK,
                   "Response exceeded maximum allowed size of %zu bytes",
                   max_body_bytes);
    } else {
      const char *detail = errbuf[0] ? errbuf : curl_easy_strerror(result);
      aid_err_set_cause(err, AID_ERR_NETWORK, "HTTP request failed", detail);
      err->retryable = true;
    }
    aid_sb_free(&cctx.body);
    free(cctx.partial_line);
    for (size_t i = 0; i < cctx.header_count; i++) {
      free(cctx.headers[i].name);
      free(cctx.headers[i].value);
    }
    free(cctx.headers);
    return false;
  }

  out->status = (int)status;
  out->headers = cctx.headers;
  out->header_count = cctx.header_count;
  out->body_len = cctx.body.len;
  out->body =
      (uint8_t *)aid_sb_finish(&cctx.body); /* NUL-terminated copy */
  free(cctx.partial_line);
  return true;
}

bool aid_curl_transport(AidHttpTransport *out) {
  if (!out) return false;
  out->perform = curl_perform;
  out->ctx = NULL;
  return true;
}

#else /* !AID_WITH_CURL */

bool aid_curl_transport(AidHttpTransport *out) {
  (void)out;
  return false;
}

#endif
