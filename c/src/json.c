/* Minimal strict JSON parser/serializer (objects preserve order and
 * duplicate keys; lookup returns the last match, like Go map unmarshal). */
#include "internal.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AJ_MAX_DEPTH 512

static AjValue *aj_alloc(AjType t) {
  AjValue *v = (AjValue *)calloc(1, sizeof(AjValue));
  if (v) v->type = t;
  return v;
}

AjValue *aj_new_null(void) { return aj_alloc(AJ_NULL); }
AjValue *aj_new_bool(bool b) {
  AjValue *v = aj_alloc(AJ_BOOL);
  if (v) v->boolean = b;
  return v;
}
AjValue *aj_new_num(double n) {
  AjValue *v = aj_alloc(AJ_NUM);
  if (v) v->number = n;
  return v;
}
AjValue *aj_new_str(const char *s) {
  AjValue *v = aj_alloc(AJ_STR);
  if (v) v->string = aid_strdup(s ? s : "");
  return v;
}
AjValue *aj_new_arr(void) { return aj_alloc(AJ_ARR); }
AjValue *aj_new_obj(void) { return aj_alloc(AJ_OBJ); }

void aj_free(AjValue *v) {
  if (!v) return;
  free(v->string);
  for (size_t i = 0; i < v->count; i++) aj_free(v->items[i]);
  free(v->items);
  for (size_t i = 0; i < v->kcount; i++) {
    free(v->keys[i]);
    aj_free(v->vals[i]);
  }
  free(v->keys);
  free(v->vals);
  free(v);
}

AjValue *aj_clone(const AjValue *v) {
  if (!v) return NULL;
  AjValue *c = aj_alloc(v->type);
  if (!c) return NULL;
  c->boolean = v->boolean;
  c->number = v->number;
  if (v->string) c->string = aid_strdup(v->string);
  if (v->type == AJ_ARR) {
    for (size_t i = 0; i < v->count; i++) aj_arr_push(c, aj_clone(v->items[i]));
  } else if (v->type == AJ_OBJ) {
    for (size_t i = 0; i < v->kcount; i++)
      aj_obj_set(c, v->keys[i], aj_clone(v->vals[i]));
  }
  return c;
}

void aj_arr_push(AjValue *arr, AjValue *item) {
  if (!arr || !item) {
    if (item) aj_free(item);
    return;
  }
  if (arr->count == arr->cap) {
    size_t nc = arr->cap ? arr->cap * 2 : 8;
    AjValue **ni = (AjValue **)realloc(arr->items, nc * sizeof(*ni));
    if (!ni) {
      aj_free(item);
      return;
    }
    arr->items = ni;
    arr->cap = nc;
  }
  arr->items[arr->count++] = item;
}

void aj_obj_set(AjValue *obj, const char *key, AjValue *val) {
  if (!obj || !val) {
    if (val) aj_free(val);
    return;
  }
  for (size_t i = 0; i < obj->kcount; i++) {
    if (strcmp(obj->keys[i], key) == 0) {
      aj_free(obj->vals[i]);
      obj->vals[i] = val;
      return;
    }
  }
  if (obj->kcount == obj->kcap) {
    size_t nc = obj->kcap ? obj->kcap * 2 : 8;
    char **nk = (char **)realloc(obj->keys, nc * sizeof(*nk));
    if (!nk) {
      aj_free(val);
      return;
    }
    obj->keys = nk; /* safe even if the vals realloc below fails */
    AjValue **nv = (AjValue **)realloc(obj->vals, nc * sizeof(*nv));
    if (!nv) {
      aj_free(val);
      return;
    }
    obj->vals = nv;
    obj->kcap = nc;
  }
  obj->keys[obj->kcount] = aid_strdup(key);
  obj->vals[obj->kcount] = val;
  obj->kcount++;
}

const AjValue *aj_get(const AjValue *obj, const char *key) {
  if (!obj || obj->type != AJ_OBJ) return NULL;
  const AjValue *found = NULL;
  for (size_t i = 0; i < obj->kcount; i++) {
    if (strcmp(obj->keys[i], key) == 0) found = obj->vals[i];
  }
  return found;
}

bool aj_is_obj(const AjValue *v) { return v && v->type == AJ_OBJ; }
bool aj_is_arr(const AjValue *v) { return v && v->type == AJ_ARR; }
bool aj_is_str(const AjValue *v) { return v && v->type == AJ_STR; }

bool aj_get_str(const AjValue *obj, const char *key, const char **out) {
  const AjValue *v = aj_get(obj, key);
  if (!v || v->type != AJ_STR) return false;
  *out = v->string;
  return true;
}

bool aj_get_num(const AjValue *obj, const char *key, double *out) {
  const AjValue *v = aj_get(obj, key);
  if (!v || v->type != AJ_NUM) return false;
  if (isnan(v->number) || isinf(v->number)) return false;
  *out = v->number;
  return true;
}

bool aj_get_bool(const AjValue *obj, const char *key, bool *out) {
  const AjValue *v = aj_get(obj, key);
  if (!v || v->type != AJ_BOOL) return false;
  *out = v->boolean;
  return true;
}

/* ---------------- parser ---------------- */

typedef struct {
  const char *p;
  int depth;
  bool error;
} Parser;

static void skip_ws(Parser *ps) {
  while (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')
    ps->p++;
}

static bool utf8_put(AidSb *sb, uint32_t cp) {
  char b[4];
  if (cp < 0x80) {
    b[0] = (char)cp;
    return aid_sb_putn(sb, b, 1);
  }
  if (cp < 0x800) {
    b[0] = (char)(0xC0 | (cp >> 6));
    b[1] = (char)(0x80 | (cp & 0x3F));
    return aid_sb_putn(sb, b, 2);
  }
  if (cp < 0x10000) {
    b[0] = (char)(0xE0 | (cp >> 12));
    b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    b[2] = (char)(0x80 | (cp & 0x3F));
    return aid_sb_putn(sb, b, 3);
  }
  b[0] = (char)(0xF0 | (cp >> 18));
  b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
  b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
  b[3] = (char)(0x80 | (cp & 0x3F));
  return aid_sb_putn(sb, b, 4);
}

static bool parse_hex4(Parser *ps, uint32_t *out) {
  uint32_t v = 0;
  for (int i = 0; i < 4; i++) {
    char c = ps->p[i];
    v <<= 4;
    if (c >= '0' && c <= '9') v |= (uint32_t)(c - '0');
    else if (c >= 'a' && c <= 'f') v |= (uint32_t)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') v |= (uint32_t)(c - 'A' + 10);
    else return false;
  }
  ps->p += 4;
  *out = v;
  return true;
}

/* Parses a string starting at the opening quote. Returns malloc'd decoded
 * string or NULL on error. */
static char *parse_string_raw(Parser *ps) {
  if (*ps->p != '"') return NULL;
  ps->p++;
  AidSb sb;
  aid_sb_init(&sb);
  for (;;) {
    unsigned char c = (unsigned char)*ps->p;
    if (c == '\0') {
      aid_sb_free(&sb);
      return NULL;
    }
    if (c == '"') {
      ps->p++;
      break;
    }
    if (c == '\\') {
      ps->p++;
      char e = *ps->p;
      if (e == '\0') {
        aid_sb_free(&sb);
        return NULL;
      }
      ps->p++;
      bool ok = true;
      switch (e) {
        case '"': ok = aid_sb_putc(&sb, '"'); break;
        case '\\': ok = aid_sb_putc(&sb, '\\'); break;
        case '/': ok = aid_sb_putc(&sb, '/'); break;
        case 'b': ok = aid_sb_putc(&sb, '\b'); break;
        case 'f': ok = aid_sb_putc(&sb, '\f'); break;
        case 'n': ok = aid_sb_putc(&sb, '\n'); break;
        case 'r': ok = aid_sb_putc(&sb, '\r'); break;
        case 't': ok = aid_sb_putc(&sb, '\t'); break;
        case 'u': {
          uint32_t cp;
          if (!parse_hex4(ps, &cp)) ok = false;
          else if (cp >= 0xD800 && cp <= 0xDBFF) {
            /* high surrogate: a low surrogate must follow */
            if (ps->p[0] == '\\' && ps->p[1] == 'u') {
              ps->p += 2;
              uint32_t lo;
              if (!parse_hex4(ps, &lo) || lo < 0xDC00 || lo > 0xDFFF) ok = false;
              else ok = utf8_put(&sb, 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00));
            } else ok = false;
          } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            ok = false; /* lone low surrogate */
          } else {
            ok = utf8_put(&sb, cp);
          }
          break;
        }
        default: ok = false; break;
      }
      if (!ok) {
        aid_sb_free(&sb);
        return NULL;
      }
      continue;
    }
    if (c < 0x20) {
      aid_sb_free(&sb);
      return NULL;
    }
    if (!aid_sb_putc(&sb, (char)c)) {
      aid_sb_free(&sb);
      return NULL;
    }
    ps->p++;
  }
  return aid_sb_finish(&sb);
}

static AjValue *parse_value(Parser *ps);

static AjValue *parse_number(Parser *ps) {
  const char *start = ps->p;
  if (*ps->p == '-') ps->p++;
  if (*ps->p == '0') {
    ps->p++;
  } else if (*ps->p >= '1' && *ps->p <= '9') {
    while (isdigit((unsigned char)*ps->p)) ps->p++;
  } else {
    return NULL;
  }
  if (*ps->p == '.') {
    ps->p++;
    if (!isdigit((unsigned char)*ps->p)) return NULL;
    while (isdigit((unsigned char)*ps->p)) ps->p++;
  }
  if (*ps->p == 'e' || *ps->p == 'E') {
    ps->p++;
    if (*ps->p == '+' || *ps->p == '-') ps->p++;
    if (!isdigit((unsigned char)*ps->p)) return NULL;
    while (isdigit((unsigned char)*ps->p)) ps->p++;
  }
  size_t n = (size_t)(ps->p - start);
  char *tmp = aid_strndup(start, n);
  if (!tmp) return NULL;
  double d = strtod(tmp, NULL);
  free(tmp);
  if (isnan(d) || isinf(d)) return NULL;
  return aj_new_num(d);
}

static AjValue *parse_value(Parser *ps) {
  if (ps->error) return NULL;
  if (++ps->depth > AJ_MAX_DEPTH) {
    ps->error = true;
    return NULL;
  }
  skip_ws(ps);
  AjValue *v = NULL;
  char c = *ps->p;
  if (c == '{') {
    ps->p++;
    v = aj_new_obj();
    if (!v) goto fail;
    skip_ws(ps);
    if (*ps->p == '}') {
      ps->p++;
      goto done;
    }
    for (;;) {
      skip_ws(ps);
      char *key = parse_string_raw(ps);
      if (!key) goto fail;
      skip_ws(ps);
      if (*ps->p != ':') {
        free(key);
        goto fail;
      }
      ps->p++;
      AjValue *member = parse_value(ps);
      if (!member) {
        free(key);
        goto fail;
      }
      /* Preserve duplicates as parsed (aj_obj_set replaces; append raw). */
      {
        AjValue *obj = v;
        if (obj->kcount == obj->kcap) {
          size_t nc = obj->kcap ? obj->kcap * 2 : 8;
          char **nk = (char **)realloc(obj->keys, nc * sizeof(*nk));
          AjValue **nv = (AjValue **)realloc(obj->vals, nc * sizeof(*nv));
          if (!nk || !nv) {
            free(key);
            aj_free(member);
            goto fail;
          }
          obj->keys = nk;
          obj->vals = nv;
          obj->kcap = nc;
        }
        obj->keys[obj->kcount] = key;
        obj->vals[obj->kcount] = member;
        obj->kcount++;
      }
      skip_ws(ps);
      if (*ps->p == ',') {
        ps->p++;
        continue;
      }
      if (*ps->p == '}') {
        ps->p++;
        break;
      }
      goto fail;
    }
    goto done;
  }
  if (c == '[') {
    ps->p++;
    v = aj_new_arr();
    if (!v) goto fail;
    skip_ws(ps);
    if (*ps->p == ']') {
      ps->p++;
      goto done;
    }
    for (;;) {
      AjValue *item = parse_value(ps);
      if (!item) goto fail;
      aj_arr_push(v, item);
      skip_ws(ps);
      if (*ps->p == ',') {
        ps->p++;
        continue;
      }
      if (*ps->p == ']') {
        ps->p++;
        break;
      }
      goto fail;
    }
    goto done;
  }
  if (c == '"') {
    char *s = parse_string_raw(ps);
    if (!s) goto fail;
    v = aj_alloc(AJ_STR);
    if (v) v->string = s;
    else free(s);
    goto done;
  }
  if (c == 't' && strncmp(ps->p, "true", 4) == 0) {
    ps->p += 4;
    v = aj_new_bool(true);
    goto done;
  }
  if (c == 'f' && strncmp(ps->p, "false", 5) == 0) {
    ps->p += 5;
    v = aj_new_bool(false);
    goto done;
  }
  if (c == 'n' && strncmp(ps->p, "null", 4) == 0) {
    ps->p += 4;
    v = aj_new_null();
    goto done;
  }
  if (c == '-' || (c >= '0' && c <= '9')) {
    v = parse_number(ps);
    goto done;
  }
fail:
  ps->error = true;
  aj_free(v);
  v = NULL;
done:
  ps->depth--;
  return v;
}

AjValue *aj_parse(const char *text) {
  if (!text) return NULL;
  Parser ps;
  ps.p = text;
  ps.depth = 0;
  ps.error = false;
  AjValue *v = parse_value(&ps);
  if (!v || ps.error) {
    aj_free(v);
    return NULL;
  }
  skip_ws(&ps);
  if (*ps.p != '\0') {
    aj_free(v);
    return NULL;
  }
  return v;
}

/* ---------------- serializer ---------------- */

static void ser_string(AidSb *sb, const char *s) {
  aid_sb_putc(sb, '"');
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    unsigned char c = *p;
    switch (c) {
      case '"': aid_sb_puts(sb, "\\\""); break;
      case '\\': aid_sb_puts(sb, "\\\\"); break;
      case '\b': aid_sb_puts(sb, "\\b"); break;
      case '\f': aid_sb_puts(sb, "\\f"); break;
      case '\n': aid_sb_puts(sb, "\\n"); break;
      case '\r': aid_sb_puts(sb, "\\r"); break;
      case '\t': aid_sb_puts(sb, "\\t"); break;
      default:
        if (c < 0x20) {
          char tmp[8];
          snprintf(tmp, sizeof(tmp), "\\u%04x", c);
          aid_sb_puts(sb, tmp);
        } else {
          aid_sb_putc(sb, (char)c);
        }
        break;
    }
  }
  aid_sb_putc(sb, '"');
}

static void ser_value(AidSb *sb, const AjValue *v) {
  if (!v) {
    aid_sb_puts(sb, "null");
    return;
  }
  switch (v->type) {
    case AJ_NULL: aid_sb_puts(sb, "null"); break;
    case AJ_BOOL: aid_sb_puts(sb, v->boolean ? "true" : "false"); break;
    case AJ_NUM: {
      double d = v->number;
      char tmp[40];
      if (d == 0) {
        aid_sb_putc(sb, '0');
      } else if (d == floor(d) && fabs(d) < 9007199254740992.0) {
        snprintf(tmp, sizeof(tmp), "%lld", (long long)d);
        aid_sb_puts(sb, tmp);
      } else {
        snprintf(tmp, sizeof(tmp), "%.17g", d);
        aid_sb_puts(sb, tmp);
      }
      break;
    }
    case AJ_STR: ser_string(sb, v->string ? v->string : ""); break;
    case AJ_ARR: {
      aid_sb_putc(sb, '[');
      for (size_t i = 0; i < v->count; i++) {
        if (i) aid_sb_putc(sb, ',');
        ser_value(sb, v->items[i]);
      }
      aid_sb_putc(sb, ']');
      break;
    }
    case AJ_OBJ: {
      aid_sb_putc(sb, '{');
      for (size_t i = 0; i < v->kcount; i++) {
        if (i) aid_sb_putc(sb, ',');
        ser_string(sb, v->keys[i]);
        aid_sb_putc(sb, ':');
        ser_value(sb, v->vals[i]);
      }
      aid_sb_putc(sb, '}');
      break;
    }
  }
}

char *aj_serialize(const AjValue *v) {
  AidSb sb;
  aid_sb_init(&sb);
  ser_value(&sb, v);
  return aid_sb_finish(&sb);
}
