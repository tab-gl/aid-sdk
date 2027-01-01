/* String buffers, encoders, and OS-default environment hooks. */
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <sys/random.h>
#include <unistd.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__)
#include <stdlib.h>
#include <unistd.h>
#elif defined(_WIN32)
#include <bcrypt.h>
#endif

#ifdef _WIN32
#include <windows.h>
#endif

/* ------------------------------------------------------------------ */
/* String buffer                                                      */
/* ------------------------------------------------------------------ */

void aid_sb_init(AidSb *sb) {
  sb->buf = NULL;
  sb->len = 0;
  sb->cap = 0;
}

void aid_sb_free(AidSb *sb) {
  free(sb->buf);
  sb->buf = NULL;
  sb->len = 0;
  sb->cap = 0;
}

static bool sb_reserve(AidSb *sb, size_t extra) {
  if (sb->len + extra + 1 <= sb->cap) return true;
  size_t nc = sb->cap ? sb->cap : 32;
  while (nc < sb->len + extra + 1) nc *= 2;
  char *nb = (char *)realloc(sb->buf, nc);
  if (!nb) return false;
  sb->buf = nb;
  sb->cap = nc;
  return true;
}

bool aid_sb_putn(AidSb *sb, const char *s, size_t n) {
  if (!sb_reserve(sb, n)) return false;
  memcpy(sb->buf + sb->len, s, n);
  sb->len += n;
  sb->buf[sb->len] = '\0';
  return true;
}

bool aid_sb_puts(AidSb *sb, const char *s) {
  return aid_sb_putn(sb, s, strlen(s));
}

bool aid_sb_putc(AidSb *sb, char c) { return aid_sb_putn(sb, &c, 1); }

char *aid_sb_finish(AidSb *sb) {
  if (!sb->buf) {
    sb->buf = aid_strdup("");
    sb->cap = 1;
    sb->len = 0;
  }
  char *out = sb->buf;
  sb->buf = NULL;
  sb->len = 0;
  sb->cap = 0;
  return out;
}

size_t aid_sb_len(const AidSb *sb) { return sb->len; }

/* ------------------------------------------------------------------ */
/* String helpers                                                     */
/* ------------------------------------------------------------------ */

char *aid_strdup(const char *s) {
  if (!s) return NULL;
  size_t n = strlen(s) + 1;
  char *p = (char *)malloc(n);
  if (p) memcpy(p, s, n);
  return p;
}

char *aid_strndup(const char *s, size_t n) {
  char *p = (char *)malloc(n + 1);
  if (!p) return NULL;
  memcpy(p, s, n);
  p[n] = '\0';
  return p;
}

char *aid_strdup_or_empty(const char *s) { return aid_strdup(s ? s : ""); }

bool aid_streq(const char *a, const char *b) {
  if (!a || !b) return a == b;
  return strcmp(a, b) == 0;
}

bool aid_strcaseeq(const char *a, const char *b) {
  if (!a || !b) return a == b;
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
    a++;
    b++;
  }
  return *a == *b;
}

bool aid_str_has_prefix(const char *s, const char *prefix) {
  return s && prefix && strncmp(s, prefix, strlen(prefix)) == 0;
}

bool aid_str_contains(const char *haystack, const char *needle) {
  if (!haystack || !needle) return false;
  return strstr(haystack, needle) != NULL;
}

static bool is_space_byte(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
         c == '\f';
}

char *aid_str_trim(const char *s) {
  if (!s) return aid_strdup("");
  const char *begin = s;
  while (*begin && is_space_byte(*begin)) begin++;
  const char *end = begin + strlen(begin);
  while (end > begin && is_space_byte(end[-1])) end--;
  return aid_strndup(begin, (size_t)(end - begin));
}

char *aid_lower_dup(const char *s) {
  if (!s) return NULL;
  char *p = aid_strdup(s);
  if (!p) return NULL;
  for (char *c = p; *c; c++) *c = (char)tolower((unsigned char)*c);
  return p;
}

bool aid_has_control_chars(const char *s) {
  if (!s) return false;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p < 0x20 || *p == 0x7f) return true;
  }
  return false;
}

bool aid_has_unicode_dot_confusable(const char *s) {
  if (!s) return false;
  static const unsigned char dots[][3] = {
      {0xE3, 0x80, 0x82}, /* U+3002 ideographic full stop */
      {0xEF, 0xBC, 0x8E}, /* U+FF0E fullwidth full stop */
      {0xEF, 0xBD, 0xA1}, /* U+FF61 halfwidth ideographic full stop */
  };
  const unsigned char *p = (const unsigned char *)s;
  for (; *p; p++) {
    for (size_t i = 0; i < sizeof(dots) / sizeof(dots[0]); i++) {
      if (p[0] == dots[i][0] && p[1] == dots[i][1] && p[2] == dots[i][2])
        return true;
    }
  }
  return false;
}

char *aid_trim_trailing_slashes(const char *s) {
  if (!s) return aid_strdup("");
  size_t n = strlen(s);
  while (n > 0 && s[n - 1] == '/') n--;
  return aid_strndup(s, n);
}

char **aid_split_whitespace(const char *s, size_t *out_count) {
  *out_count = 0;
  if (!s) return NULL;
  size_t cap = 4, count = 0;
  char **arr = (char **)malloc(cap * sizeof(char *));
  if (!arr) return NULL;
  const char *p = s;
  while (*p) {
    while (*p && is_space_byte(*p)) p++;
    if (!*p) break;
    const char *begin = p;
    while (*p && !is_space_byte(*p)) p++;
    if (count == cap) {
      cap *= 2;
      char **na = (char **)realloc(arr, cap * sizeof(char *));
      if (!na) break;
      arr = na;
    }
    arr[count++] = aid_strndup(begin, (size_t)(p - begin));
  }
  *out_count = count;
  return arr;
}

void aid_free_str_array(char **arr, size_t n) {
  if (!arr) return;
  for (size_t i = 0; i < n; i++) free(arr[i]);
  free(arr);
}

char *aid_join_strings(const char *const *items, size_t count,
                       const char *sep) {
  AidSb sb;
  aid_sb_init(&sb);
  for (size_t i = 0; i < count; i++) {
    if (i) aid_sb_puts(&sb, sep);
    aid_sb_puts(&sb, items[i] ? items[i] : "");
  }
  return aid_sb_finish(&sb);
}

bool aid_str_list_contains(const char *const *items, size_t count,
                           const char *target) {
  if (!items) return false;
  for (size_t i = 0; i < count; i++) {
    if (aid_streq(items[i], target)) return true;
  }
  return false;
}

void aid_copy_str(char *dst, size_t dst_cap, const char *src) {
  if (!dst || dst_cap == 0) return;
  if (!src) src = "";
  size_t n = strlen(src);
  if (n >= dst_cap) n = dst_cap - 1;
  memcpy(dst, src, n);
  dst[n] = '\0';
}

bool aid_ct_streq(const char *a, const char *b) {
  if (!a || !b) return a == b;
  size_t la = strlen(a), lb = strlen(b);
  uint8_t diff = (uint8_t)(la ^ lb);
  size_t n = la > lb ? la : lb;
  for (size_t i = 0; i < n; i++) {
    uint8_t ca = i < la ? (uint8_t)a[i] : 0;
    uint8_t cb = i < lb ? (uint8_t)b[i] : 0;
    diff |= (uint8_t)(ca ^ cb);
  }
  return diff == 0;
}

/* ------------------------------------------------------------------ */
/* Encoders                                                           */
/* ------------------------------------------------------------------ */

static const char B64URL[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char B64STD[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64_encode_impl(const uint8_t *data, size_t len,
                             const char *alphabet, bool pad) {
  AidSb sb;
  aid_sb_init(&sb);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) |
                 data[i + 2];
    aid_sb_putc(&sb, alphabet[(v >> 18) & 63]);
    aid_sb_putc(&sb, alphabet[(v >> 12) & 63]);
    aid_sb_putc(&sb, alphabet[(v >> 6) & 63]);
    aid_sb_putc(&sb, alphabet[v & 63]);
    i += 3;
  }
  size_t rem = len - i;
  if (rem == 1) {
    uint32_t v = (uint32_t)data[i] << 16;
    aid_sb_putc(&sb, alphabet[(v >> 18) & 63]);
    aid_sb_putc(&sb, alphabet[(v >> 12) & 63]);
    if (pad) aid_sb_puts(&sb, "==");
  } else if (rem == 2) {
    uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
    aid_sb_putc(&sb, alphabet[(v >> 18) & 63]);
    aid_sb_putc(&sb, alphabet[(v >> 12) & 63]);
    aid_sb_putc(&sb, alphabet[(v >> 6) & 63]);
    if (pad) aid_sb_putc(&sb, '=');
  }
  return aid_sb_finish(&sb);
}

char *aid_b64url_encode(const uint8_t *data, size_t len) {
  return b64_encode_impl(data, len, B64URL, false);
}

char *aid_b64url_encode_str(const char *s) {
  return aid_b64url_encode((const uint8_t *)s, strlen(s));
}

char *aid_b64_encode_std(const uint8_t *data, size_t len) {
  return b64_encode_impl(data, len, B64STD, true);
}

static int b64url_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool aid_b64url_decode(const char *text, uint8_t **out, size_t *out_len) {
  *out = NULL;
  *out_len = 0;
  if (!text) return false;
  size_t n = strlen(text);
  if (n % 4 == 1) return false;
  /* Go RawURLEncoding: no padding, no whitespace. */
  for (size_t i = 0; i < n; i++) {
    if (b64url_val(text[i]) < 0) return false;
  }
  size_t olen = (n / 4) * 3 + (n % 4 ? (n % 4) - 1 : 0);
  uint8_t *buf = (uint8_t *)malloc(olen ? olen : 1);
  if (!buf) return false;
  size_t o = 0, i = 0;
  while (i + 4 <= n) {
    uint32_t v = ((uint32_t)b64url_val(text[i]) << 18) |
                 ((uint32_t)b64url_val(text[i + 1]) << 12) |
                 ((uint32_t)b64url_val(text[i + 2]) << 6) |
                 (uint32_t)b64url_val(text[i + 3]);
    buf[o++] = (uint8_t)(v >> 16);
    buf[o++] = (uint8_t)(v >> 8);
    buf[o++] = (uint8_t)v;
    i += 4;
  }
  size_t rem = n - i;
  if (rem == 2) {
    uint32_t v = ((uint32_t)b64url_val(text[i]) << 6) |
                 (uint32_t)b64url_val(text[i + 1]);
    /* low 4 bits must be zero for canonical encoding */
    if (v & 0x0F) {
      free(buf);
      return false;
    }
    buf[o++] = (uint8_t)(v >> 4);
  } else if (rem == 3) {
    uint32_t v = ((uint32_t)b64url_val(text[i]) << 12) |
                 ((uint32_t)b64url_val(text[i + 1]) << 6) |
                 (uint32_t)b64url_val(text[i + 2]);
    if (v & 0x03) {
      free(buf);
      return false;
    }
    buf[o++] = (uint8_t)(v >> 10);
    buf[o++] = (uint8_t)(v >> 2);
  }
  *out = buf;
  *out_len = o;
  return true;
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool aid_hex_decode(const char *text, uint8_t **out, size_t *out_len) {
  *out = NULL;
  *out_len = 0;
  if (!text) return false;
  size_t n = strlen(text);
  if (n % 2 != 0) return false;
  uint8_t *buf = (uint8_t *)malloc(n / 2 ? n / 2 : 1);
  if (!buf) return false;
  for (size_t i = 0; i < n; i += 2) {
    int hi = hex_val(text[i]), lo = hex_val(text[i + 1]);
    if (hi < 0 || lo < 0) {
      free(buf);
      return false;
    }
    buf[i / 2] = (uint8_t)((hi << 4) | lo);
  }
  *out = buf;
  *out_len = n / 2;
  return true;
}

static bool form_unreserved(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
         c == '~';
}

void aid_form_escape_into(AidSb *sb, const char *s) {
  static const char HEX[] = "0123456789ABCDEF";
  if (!s) return;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    unsigned char c = *p;
    if (form_unreserved(c)) {
      aid_sb_putc(sb, (char)c);
    } else if (c == ' ') {
      aid_sb_putc(sb, '+');
    } else {
      aid_sb_putc(sb, '%');
      aid_sb_putc(sb, HEX[(c >> 4) & 15]);
      aid_sb_putc(sb, HEX[c & 15]);
    }
  }
}

char *aid_form_escape(const char *s) {
  AidSb sb;
  aid_sb_init(&sb);
  aid_form_escape_into(&sb, s);
  return aid_sb_finish(&sb);
}

bool aid_percent_decode(const char *in, size_t len, char **out) {
  AidSb sb;
  aid_sb_init(&sb);
  for (size_t i = 0; i < len; i++) {
    char c = in[i];
    if (c == '%') {
      if (i + 2 >= len) {
        aid_sb_free(&sb);
        return false;
      }
      int hi = hex_val(in[i + 1]), lo = hex_val(in[i + 2]);
      if (hi < 0 || lo < 0) {
        aid_sb_free(&sb);
        return false;
      }
      aid_sb_putc(&sb, (char)((hi << 4) | lo));
      i += 2;
    } else {
      aid_sb_putc(&sb, c);
    }
  }
  *out = aid_sb_finish(&sb);
  return true;
}

bool aid_query_unescape(const char *in, size_t len, char **out) {
  AidSb sb;
  aid_sb_init(&sb);
  for (size_t i = 0; i < len; i++) {
    char c = in[i];
    if (c == '%') {
      if (i + 2 >= len) {
        aid_sb_free(&sb);
        return false;
      }
      int hi = hex_val(in[i + 1]), lo = hex_val(in[i + 2]);
      if (hi < 0 || lo < 0) {
        aid_sb_free(&sb);
        return false;
      }
      aid_sb_putc(&sb, (char)((hi << 4) | lo));
      i += 2;
    } else if (c == '+') {
      aid_sb_putc(&sb, ' ');
    } else {
      aid_sb_putc(&sb, c);
    }
  }
  *out = aid_sb_finish(&sb);
  return true;
}

/* ------------------------------------------------------------------ */
/* Environment defaults                                               */
/* ------------------------------------------------------------------ */

int64_t aid_now_ms_default(void) {
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
  }
  return (int64_t)time(NULL) * 1000;
#elif defined(_WIN32)
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  uint64_t v = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  return (int64_t)((v - 116444736000000000ULL) / 10000ULL);
#else
  return (int64_t)time(NULL) * 1000;
#endif
}

void aid_sleep_ms_default(int64_t ms) {
  if (ms <= 0) return;
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
  struct timespec ts;
  ts.tv_sec = (time_t)(ms / 1000);
  ts.tv_nsec = (long)((ms % 1000) * 1000000L);
  while (nanosleep(&ts, &ts) != 0) {
    /* interrupted: retry with the remaining time */
  }
#elif defined(_WIN32)
  Sleep((DWORD)ms);
#else
  (void)ms;
#endif
}

bool aid_random_bytes_default(uint8_t *out, size_t len) {
  if (len == 0) return true;
#if defined(__linux__)
  size_t got = 0;
  while (got < len) {
    ssize_t r = getrandom(out + got, len - got, 0);
    if (r < 0) break;
    got += (size_t)r;
  }
  if (got == len) return true;
  /* fall through to /dev/urandom */
  {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return false;
    size_t r = fread(out, 1, len, f);
    fclose(f);
    return r == len;
  }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__)
  /* arc4random_buf is available on all of these platforms' libcs. */
#if defined(__linux__)
  (void)0;
#else
  arc4random_buf(out, len);
  return true;
#endif
#elif defined(_WIN32)
  return BCryptGenRandom(NULL, out, (ULONG)len,
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
  FILE *f = fopen("/dev/urandom", "rb");
  if (!f) return false;
  size_t r = fread(out, 1, len, f);
  fclose(f);
  return r == len;
#endif
}

int64_t aid_env_now_ms(const AidEnv *env) {
  if (env && env->now_ms) return env->now_ms(env->ctx);
  return aid_now_ms_default();
}

void aid_env_sleep_ms(const AidEnv *env, int64_t ms) {
  if (ms <= 0) return;
  if (env && env->sleep_ms) {
    env->sleep_ms(env->ctx, ms);
    return;
  }
  aid_sleep_ms_default(ms);
}

bool aid_env_random_bytes(const AidEnv *env, uint8_t *out, size_t len) {
  if (env && env->random_bytes) return env->random_bytes(env->ctx, out, len);
  return aid_random_bytes_default(out, len);
}

/* ------------------------------------------------------------------ */
/* HTTP-date (IMF-fixdate, RFC 850, ANSI C)                           */
/* ------------------------------------------------------------------ */

static const char *const MONTHS[12] = {"Jan", "Feb", "Mar", "Apr", "May",
                                       "Jun", "Jul", "Aug", "Sep", "Oct",
                                       "Nov", "Dec"};
static const char *const DAYS[7] = {"Sun", "Mon", "Tue", "Wed",
                                    "Thu", "Fri", "Sat"};

/* Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian. */
static void civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d) {
  z += 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  unsigned doe = (unsigned)(z - era * 146097);
  unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t yy = (int64_t)yoe + era * 400;
  unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  unsigned mp = (5 * doy + 2) / 153;
  *d = doy - (153 * mp + 2) / 5 + 1;
  *m = mp < 10 ? mp + 3 : mp - 9;
  *y = (int)(yy + (*m <= 2));
}

static int64_t days_from_civil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  int64_t era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400);
  unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
  unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

char *aid_http_date_format(int64_t epoch_ms) {
  int64_t sec = epoch_ms / 1000;
  int64_t days = sec / 86400;
  int64_t rem = sec - days * 86400;
  if (rem < 0) {
    rem += 86400;
    days--;
  }
  int y;
  unsigned mo, d;
  civil_from_days(days, &y, &mo, &d);
  /* 1970-01-01 was a Thursday (index 4 with Sunday=0). */
  int dow = (int)(((days + 4) % 7 + 7) % 7);
  char tmp[64];
  snprintf(tmp, sizeof(tmp), "%s, %02u %s %04d %02lld:%02lld:%02lld GMT",
           DAYS[dow], d, MONTHS[mo - 1], y, (long long)(rem / 3600),
           (long long)((rem / 60) % 60), (long long)(rem % 60));
  return aid_strdup(tmp);
}

static bool parse_fixed_int(const char *s, size_t n, int *out) {
  int v = 0;
  for (size_t i = 0; i < n; i++) {
    if (!isdigit((unsigned char)s[i])) return false;
    v = v * 10 + (s[i] - '0');
  }
  *out = v;
  return true;
}

static int month_index(const char *s) {
  for (int i = 0; i < 12; i++) {
    if (strncmp(s, MONTHS[i], 3) == 0) return i;
  }
  return -1;
}

bool aid_http_date_parse(const char *raw, int64_t now_ms, int64_t *out_ms) {
  (void)now_ms;
  if (!raw) return false;
  char *t = aid_str_trim(raw);
  if (!t) return false;
  size_t n = strlen(t);
  int day, mon, year, hh, mm, ss;
  bool ok = false;
  /* IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" (29 chars) */
  if (n == 29 && t[3] == ',' && t[4] == ' ' && t[7] == ' ' && t[11] == ' ' &&
      t[16] == ' ' && t[19] == ':' && t[22] == ':' && t[25] == ' ' &&
      strcmp(t + 26, "GMT") == 0) {
    mon = month_index(t + 8);
    ok = parse_fixed_int(t + 5, 2, &day) && mon >= 0 &&
         parse_fixed_int(t + 12, 4, &year) && parse_fixed_int(t + 17, 2, &hh) &&
         parse_fixed_int(t + 20, 2, &mm) && parse_fixed_int(t + 23, 2, &ss);
  } else if (n >= 24 && strchr(t, ',') &&
             strcmp(t + n - 3, "GMT") == 0) {
    /* RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT" (weekday name variable;
     * two-digit year: 69-99 -> 19xx, 00-68 -> 20xx, per Go's parser). */
    const char *p = strchr(t, ',') + 2;
    if (strlen(p) == 22 && p[2] == '-' && p[6] == '-' && p[9] == ' ' &&
        p[12] == ':' && p[15] == ':' && p[18] == ' ') {
      mon = month_index(p + 3);
      int yy;
      ok = parse_fixed_int(p, 2, &day) && mon >= 0 &&
           parse_fixed_int(p + 7, 2, &yy) &&
           parse_fixed_int(p + 10, 2, &hh) &&
           parse_fixed_int(p + 13, 2, &mm) &&
           parse_fixed_int(p + 16, 2, &ss);
      if (ok) year = yy < 69 ? 2000 + yy : 1900 + yy;
    }
  } else if (n == 24 && t[3] == ' ' && t[7] == ' ' && t[10] == ' ' &&
             t[13] == ':' && t[16] == ':' && t[19] == ' ') {
    /* ANSI C: "Sun Nov  6 08:49:37 1994" */
    mon = month_index(t + 4);
    /* day may be space-padded */
    char daybuf[3] = {t[8], t[9], '\0'};
    day = atoi(daybuf);
    ok = mon >= 0 && day >= 1 && day <= 31 &&
         parse_fixed_int(t + 11, 2, &hh) && parse_fixed_int(t + 14, 2, &mm) &&
         parse_fixed_int(t + 17, 2, &ss) && parse_fixed_int(t + 20, 4, &year);
  }
  if (ok) {
    if (day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60) ok = false;
  }
  if (ok) {
    int64_t days = days_from_civil(year, (unsigned)(mon + 1), (unsigned)day);
    *out_ms = ((days * 86400 + hh * 3600 + mm * 60 + ss) * 1000);
  }
  free(t);
  return ok;
}
