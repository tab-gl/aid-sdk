/* SHA-256, SHA-384, SHA-512 (FIPS 180-4), HMAC-SHA-256, and OS randomness. */

#include "crypto.h"
#include "sha_tables.h"

#include <stdlib.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__) || defined(__unix__)
#include <fcntl.h>
#include <unistd.h>
#endif
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#endif

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define SHR(x, n) ((x) >> (n))

/* ---------------- SHA-256 ---------------- */

typedef struct {
  uint32_t state[8];
  uint64_t bitlen;
  uint8_t block[64];
  size_t block_len;
} Sha256Ctx;

static void aid_sha256_init(Sha256Ctx *ctx) {
  memcpy(ctx->state, aid_sha256_h, sizeof(ctx->state));
  ctx->bitlen = 0;
  ctx->block_len = 0;
}

static void aid_sha256_block(Sha256Ctx *ctx, const uint8_t *data) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
           ((uint32_t)data[i * 4 + 2] << 8) | (uint32_t)data[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ROTR32(w[i - 15], 7) ^ ROTR32(w[i - 15], 18) ^ SHR(w[i - 15], 3);
    uint32_t s1 = ROTR32(w[i - 2], 17) ^ ROTR32(w[i - 2], 19) ^ SHR(w[i - 2], 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2];
  uint32_t d = ctx->state[3], e = ctx->state[4], f = ctx->state[5];
  uint32_t g = ctx->state[6], h = ctx->state[7];
  for (int i = 0; i < 64; i++) {
    uint32_t s1 = ROTR32(e, 6) ^ ROTR32(e, 11) ^ ROTR32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + s1 + ch + aid_sha256_k[i] + w[i];
    uint32_t s0 = ROTR32(a, 2) ^ ROTR32(a, 13) ^ ROTR32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = s0 + maj;
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c;
  ctx->state[3] += d; ctx->state[4] += e; ctx->state[5] += f;
  ctx->state[6] += g; ctx->state[7] += h;
}

static void aid_sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
  ctx->bitlen += (uint64_t)len * 8;
  while (len > 0) {
    size_t take = 64 - ctx->block_len;
    if (take > len) take = len;
    memcpy(ctx->block + ctx->block_len, data, take);
    ctx->block_len += take;
    data += take;
    len -= take;
    if (ctx->block_len == 64) {
      aid_sha256_block(ctx, ctx->block);
      ctx->block_len = 0;
    }
  }
}

static void aid_sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
  uint64_t bits = ctx->bitlen;
  uint8_t pad = 0x80;
  aid_sha256_update(ctx, &pad, 1);
  /* aid_sha256_update already counted the padding byte in bitlen; the saved
   * `bits` is the true message length used below. */
  uint8_t zero = 0;
  while (ctx->block_len != 56) {
    aid_sha256_update(ctx, &zero, 1);
  }
  uint8_t lenbuf[8];
  for (int i = 0; i < 8; i++) {
    lenbuf[i] = (uint8_t)(bits >> (56 - i * 8));
  }
  aid_sha256_update(ctx, lenbuf, 8);
  for (int i = 0; i < 8; i++) {
    out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
    out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
  }
}

void aid_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  Sha256Ctx ctx;
  aid_sha256_init(&ctx);
  aid_sha256_update(&ctx, data, len);
  aid_sha256_final(&ctx, out);
}

/* ---------------- SHA-512 / SHA-384 ---------------- */

typedef struct {
  uint64_t state[8];
  uint64_t bitlen_lo;
  uint8_t block[128];
  size_t block_len;
} Sha512Ctx;

static const uint64_t aid_sha384_iv[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
    0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
    0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};

static void aid_sha512_init(Sha512Ctx *ctx, bool sha384) {
  if (sha384) {
    memcpy(ctx->state, aid_sha384_iv, sizeof(ctx->state));
  } else {
    memcpy(ctx->state, aid_sha512_h, sizeof(ctx->state));
  }
  ctx->bitlen_lo = 0;
  ctx->block_len = 0;
}

static void aid_sha512_block(Sha512Ctx *ctx, const uint8_t *data) {
  uint64_t w[80];
  for (int i = 0; i < 16; i++) {
    uint64_t v = 0;
    for (int j = 0; j < 8; j++) {
      v = (v << 8) | data[i * 8 + j];
    }
    w[i] = v;
  }
  for (int i = 16; i < 80; i++) {
    uint64_t s0 = ROTR64(w[i - 15], 1) ^ ROTR64(w[i - 15], 8) ^ SHR(w[i - 15], 7);
    uint64_t s1 = ROTR64(w[i - 2], 19) ^ ROTR64(w[i - 2], 61) ^ SHR(w[i - 2], 6);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint64_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2];
  uint64_t d = ctx->state[3], e = ctx->state[4], f = ctx->state[5];
  uint64_t g = ctx->state[6], h = ctx->state[7];
  for (int i = 0; i < 80; i++) {
    uint64_t s1 = ROTR64(e, 14) ^ ROTR64(e, 18) ^ ROTR64(e, 41);
    uint64_t ch = (e & f) ^ (~e & g);
    uint64_t t1 = h + s1 + ch + aid_sha512_k[i] + w[i];
    uint64_t s0 = ROTR64(a, 28) ^ ROTR64(a, 34) ^ ROTR64(a, 39);
    uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint64_t t2 = s0 + maj;
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c;
  ctx->state[3] += d; ctx->state[4] += e; ctx->state[5] += f;
  ctx->state[6] += g; ctx->state[7] += h;
}

static void aid_sha512_update(Sha512Ctx *ctx, const uint8_t *data, size_t len) {
  ctx->bitlen_lo += (uint64_t)len * 8;
  while (len > 0) {
    size_t take = 128 - ctx->block_len;
    if (take > len) take = len;
    memcpy(ctx->block + ctx->block_len, data, take);
    ctx->block_len += take;
    data += take;
    len -= take;
    if (ctx->block_len == 128) {
      aid_sha512_block(ctx, ctx->block);
      ctx->block_len = 0;
    }
  }
}

static void aid_sha512_final(Sha512Ctx *ctx, uint8_t *out, size_t out_len) {
  uint64_t bits = ctx->bitlen_lo;
  uint8_t pad = 0x80;
  aid_sha512_update(ctx, &pad, 1);
  uint8_t zero = 0;
  while (ctx->block_len != 112) {
    aid_sha512_update(ctx, &zero, 1);
  }
  uint8_t lenbuf[16] = {0};
  for (int i = 0; i < 8; i++) {
    lenbuf[8 + i] = (uint8_t)(bits >> (56 - i * 8));
  }
  aid_sha512_update(ctx, lenbuf, 16);
  uint8_t full[64];
  for (int i = 0; i < 8; i++) {
    for (int j = 0; j < 8; j++) {
      full[i * 8 + j] = (uint8_t)(ctx->state[i] >> (56 - j * 8));
    }
  }
  memcpy(out, full, out_len);
}

void aid_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
  Sha512Ctx ctx;
  aid_sha512_init(&ctx, false);
  aid_sha512_update(&ctx, data, len);
  aid_sha512_final(&ctx, out, 64);
}

void aid_sha384(const uint8_t *data, size_t len, uint8_t out[48]) {
  Sha512Ctx ctx;
  aid_sha512_init(&ctx, true);
  aid_sha512_update(&ctx, data, len);
  aid_sha512_final(&ctx, out, 48);
}

size_t aid_hash_len(AidHashAlg alg) {
  switch (alg) {
    case AID_HASH_SHA256: return 32;
    case AID_HASH_SHA384: return 48;
    case AID_HASH_SHA512: return 64;
  }
  return 32;
}

void aid_hash(AidHashAlg alg, const uint8_t *data, size_t len, uint8_t *out) {
  switch (alg) {
    case AID_HASH_SHA256: aid_sha256(data, len, out); break;
    case AID_HASH_SHA384: aid_sha384(data, len, out); break;
    case AID_HASH_SHA512: aid_sha512(data, len, out); break;
  }
}

/* ---------------- HMAC-SHA-256 ---------------- */

void aid_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t len, uint8_t out[32]) {
  uint8_t key_block[64];
  memset(key_block, 0, sizeof(key_block));
  if (key_len > 64) {
    aid_sha256(key, key_len, key_block);
  } else {
    memcpy(key_block, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; i++) {
    ipad[i] = (uint8_t)(key_block[i] ^ 0x36);
    opad[i] = (uint8_t)(key_block[i] ^ 0x5c);
  }
  Sha256Ctx ctx;
  uint8_t inner[32];
  aid_sha256_init(&ctx);
  aid_sha256_update(&ctx, ipad, 64);
  aid_sha256_update(&ctx, data, len);
  aid_sha256_final(&ctx, inner);
  aid_sha256_init(&ctx);
  aid_sha256_update(&ctx, opad, 64);
  aid_sha256_update(&ctx, inner, 32);
  aid_sha256_final(&ctx, out);
  memset(key_block, 0, sizeof(key_block));
  memset(ipad, 0, sizeof(ipad));
  memset(opad, 0, sizeof(opad));
}

int aid_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff;
}

/* ---------------- OS randomness ---------------- */

bool aid_random_bytes(uint8_t *out, size_t len) {
#if defined(_WIN32)
  if (BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    return false;
  }
  return true;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) {
    return false;
  }
  size_t done = 0;
  while (done < len) {
    ssize_t n = read(fd, out + done, len - done);
    if (n <= 0) {
      break;
    }
    done += (size_t)n;
  }
  close(fd);
  return done == len;
#endif
}
