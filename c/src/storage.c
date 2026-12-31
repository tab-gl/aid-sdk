/* Storage implementations: in-memory, JSON-file, and prefixed wrapper. */
#include "internal.h"

#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ------------------------------------------------------------------ */
/* Memory storage                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
  char *key;
  char *value;
} MemEntry;

struct AidMemoryStorage {
  pthread_mutex_t mu;
  MemEntry *entries;
  size_t count;
  size_t cap;
};

AidMemoryStorage *aid_memory_storage_new(void) {
  AidMemoryStorage *s = (AidMemoryStorage *)calloc(1, sizeof(*s));
  if (!s) return NULL;
  pthread_mutex_init(&s->mu, NULL);
  return s;
}

static bool mem_get(void *ctx, const char *key, char **out_value) {
  AidMemoryStorage *s = (AidMemoryStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  bool found = false;
  for (size_t i = 0; i < s->count; i++) {
    if (strcmp(s->entries[i].key, key) == 0) {
      *out_value = aid_strdup(s->entries[i].value);
      found = *out_value != NULL;
      break;
    }
  }
  pthread_mutex_unlock(&s->mu);
  return found;
}

static bool mem_set(void *ctx, const char *key, const char *value) {
  AidMemoryStorage *s = (AidMemoryStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  for (size_t i = 0; i < s->count; i++) {
    if (strcmp(s->entries[i].key, key) == 0) {
      char *nv = aid_strdup(value);
      if (!nv) {
        pthread_mutex_unlock(&s->mu);
        return false;
      }
      free(s->entries[i].value);
      s->entries[i].value = nv;
      pthread_mutex_unlock(&s->mu);
      return true;
    }
  }
  if (s->count == s->cap) {
    size_t nc = s->cap ? s->cap * 2 : 16;
    MemEntry *ne = (MemEntry *)realloc(s->entries, nc * sizeof(MemEntry));
    if (!ne) {
      pthread_mutex_unlock(&s->mu);
      return false;
    }
    s->entries = ne;
    s->cap = nc;
  }
  char *k = aid_strdup(key);
  char *v = aid_strdup(value);
  if (!k || !v) {
    free(k);
    free(v);
    pthread_mutex_unlock(&s->mu);
    return false;
  }
  s->entries[s->count].key = k;
  s->entries[s->count].value = v;
  s->count++;
  pthread_mutex_unlock(&s->mu);
  return true;
}

static void mem_remove(void *ctx, const char *key) {
  AidMemoryStorage *s = (AidMemoryStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  for (size_t i = 0; i < s->count; i++) {
    if (strcmp(s->entries[i].key, key) == 0) {
      free(s->entries[i].key);
      free(s->entries[i].value);
      memmove(&s->entries[i], &s->entries[i + 1],
              (s->count - i - 1) * sizeof(MemEntry));
      s->count--;
      break;
    }
  }
  pthread_mutex_unlock(&s->mu);
}

AidStorage aid_memory_storage_iface(AidMemoryStorage *storage) {
  AidStorage iface;
  iface.get = mem_get;
  iface.set = mem_set;
  iface.remove = mem_remove;
  iface.ctx = storage;
  return iface;
}

void aid_memory_storage_free(AidMemoryStorage *storage) {
  if (!storage) return;
  for (size_t i = 0; i < storage->count; i++) {
    free(storage->entries[i].key);
    free(storage->entries[i].value);
  }
  free(storage->entries);
  pthread_mutex_destroy(&storage->mu);
  free(storage);
}

/* ------------------------------------------------------------------ */
/* File storage (JSON object of string->string, mode 0600)            */
/* ------------------------------------------------------------------ */

struct AidFileStorage {
  pthread_mutex_t mu;
  char *path;
};

AidFileStorage *aid_file_storage_new(const char *path) {
  if (!path) return NULL;
  AidFileStorage *s = (AidFileStorage *)calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->path = aid_strdup(path);
  if (!s->path) {
    free(s);
    return NULL;
  }
  pthread_mutex_init(&s->mu, NULL);
  return s;
}

static char *file_read_all(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  AidSb sb;
  aid_sb_init(&sb);
  char buf[4096];
  size_t r;
  while ((r = fread(buf, 1, sizeof(buf), f)) > 0) aid_sb_putn(&sb, buf, r);
  fclose(f);
  return aid_sb_finish(&sb);
}

/* Caller holds the mutex. Returns a parsed object (empty if missing). */
static AjValue *file_load(AidFileStorage *s) {
  char *text = file_read_all(s->path);
  if (!text) return aj_new_obj();
  AjValue *v = aj_parse(text);
  free(text);
  if (!v || v->type != AJ_OBJ) {
    aj_free(v);
    return aj_new_obj();
  }
  return v;
}

static bool file_store(AidFileStorage *s, AjValue *root) {
  char *text = aj_serialize(root);
  if (!text) return false;
  size_t plen = strlen(s->path);
  char *tmp = (char *)malloc(plen + 5);
  if (!tmp) {
    free(text);
    return false;
  }
  memcpy(tmp, s->path, plen);
  memcpy(tmp + plen, ".tmp", 5);
  FILE *f = fopen(tmp, "wb");
  if (!f) {
    free(tmp);
    free(text);
    return false;
  }
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
  fchmod(fileno(f), 0600);
#endif
  bool ok = fwrite(text, 1, strlen(text), f) == strlen(text);
  if (fclose(f) != 0) ok = false;
  free(text);
  if (!ok) {
    remove(tmp);
    free(tmp);
    return false;
  }
#if defined(_WIN32)
  ok = MoveFileExA(tmp, s->path, MOVEFILE_REPLACE_EXISTING) != 0;
#else
  ok = rename(tmp, s->path) == 0;
#endif
  if (!ok) remove(tmp);
  free(tmp);
  return ok;
}

static bool file_get(void *ctx, const char *key, char **out_value) {
  AidFileStorage *s = (AidFileStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  AjValue *root = file_load(s);
  bool found = false;
  const char *v = NULL;
  if (aj_get_str(root, key, &v)) {
    *out_value = aid_strdup(v);
    found = *out_value != NULL;
  }
  aj_free(root);
  pthread_mutex_unlock(&s->mu);
  return found;
}

static bool file_set(void *ctx, const char *key, const char *value) {
  AidFileStorage *s = (AidFileStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  AjValue *root = file_load(s);
  aj_obj_set(root, key, aj_new_str(value));
  bool ok = file_store(s, root);
  aj_free(root);
  pthread_mutex_unlock(&s->mu);
  return ok;
}

static void file_remove(void *ctx, const char *key) {
  AidFileStorage *s = (AidFileStorage *)ctx;
  pthread_mutex_lock(&s->mu);
  AjValue *root = file_load(s);
  /* Rebuild without the key (keeps the file when it becomes empty). */
  AjValue *fresh = aj_new_obj();
  for (size_t i = 0; i < root->kcount; i++) {
    if (strcmp(root->keys[i], key) != 0)
      aj_obj_set(fresh, root->keys[i], aj_clone(root->vals[i]));
  }
  (void)file_store(s, fresh);
  aj_free(fresh);
  aj_free(root);
  pthread_mutex_unlock(&s->mu);
}

AidStorage aid_file_storage_iface(AidFileStorage *storage) {
  AidStorage iface;
  iface.get = file_get;
  iface.set = file_set;
  iface.remove = file_remove;
  iface.ctx = storage;
  return iface;
}

void aid_file_storage_free(AidFileStorage *storage) {
  if (!storage) return;
  free(storage->path);
  pthread_mutex_destroy(&storage->mu);
  free(storage);
}

/* ------------------------------------------------------------------ */
/* Prefixed storage                                                   */
/* ------------------------------------------------------------------ */

struct AidPrefixedStorage {
  AidStorage inner;
  char *prefix;
};

AidPrefixedStorage *aid_prefixed_storage_new(AidStorage inner,
                                             const char *prefix) {
  AidPrefixedStorage *s = (AidPrefixedStorage *)calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->inner = inner;
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, prefix ? prefix : "");
  aid_sb_putc(&sb, ':');
  s->prefix = aid_sb_finish(&sb);
  if (!s->prefix) {
    free(s);
    return NULL;
  }
  return s;
}

static char *prefixed_key(AidPrefixedStorage *s, const char *key) {
  AidSb sb;
  aid_sb_init(&sb);
  aid_sb_puts(&sb, s->prefix);
  aid_sb_puts(&sb, key);
  return aid_sb_finish(&sb);
}

static bool prefixed_get(void *ctx, const char *key, char **out_value) {
  AidPrefixedStorage *s = (AidPrefixedStorage *)ctx;
  char *k = prefixed_key(s, key);
  bool ok = k && s->inner.get && s->inner.get(s->inner.ctx, k, out_value);
  free(k);
  return ok;
}

static bool prefixed_set(void *ctx, const char *key, const char *value) {
  AidPrefixedStorage *s = (AidPrefixedStorage *)ctx;
  char *k = prefixed_key(s, key);
  bool ok = k && s->inner.set && s->inner.set(s->inner.ctx, k, value);
  free(k);
  return ok;
}

static void prefixed_remove(void *ctx, const char *key) {
  AidPrefixedStorage *s = (AidPrefixedStorage *)ctx;
  char *k = prefixed_key(s, key);
  if (k && s->inner.remove) s->inner.remove(s->inner.ctx, k);
  free(k);
}

AidStorage aid_prefixed_storage_iface(AidPrefixedStorage *storage) {
  AidStorage iface;
  iface.get = prefixed_get;
  iface.set = prefixed_set;
  iface.remove = prefixed_remove;
  iface.ctx = storage;
  return iface;
}

void aid_prefixed_storage_free(AidPrefixedStorage *storage) {
  if (!storage) return;
  free(storage->prefix);
  free(storage);
}
