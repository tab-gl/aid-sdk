/* AES-256 block encryption (FIPS 197) and GCM (SP 800-38D).
 * Only encryption is needed: GCM decryption is CTR-mode encryption.
 * The S-box is generated from the GF(2^8) multiplicative inverse at
 * startup, avoiding a 256-entry table literal.
 */

#include "crypto.h"

#include <stdlib.h>
#include <string.h>

static uint8_t gf_mul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    uint8_t hi = (uint8_t)(a & 0x80);
    a <<= 1;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

static uint8_t gf_pow(uint8_t a, unsigned e) {
  uint8_t r = 1;
  while (e > 0) {
    if (e & 1) r = gf_mul(r, a);
    a = gf_mul(a, a);
    e >>= 1;
  }
  return r;
}

static uint8_t sbox_of(uint8_t x) {
  uint8_t inv = x == 0 ? 0 : gf_pow(x, 254);
  uint8_t s = inv;
  s ^= (uint8_t)((inv << 1) | (inv >> 7));
  s ^= (uint8_t)((inv << 2) | (inv >> 6));
  s ^= (uint8_t)((inv << 3) | (inv >> 5));
  s ^= (uint8_t)((inv << 4) | (inv >> 4));
  s ^= 0x63;
  return s;
}

typedef struct {
  uint8_t round_key[240]; /* 15 rounds * 16 bytes for AES-256 */
  uint8_t sbox[256];
} Aes256;

static void aes256_init(Aes256 *aes, const uint8_t key[32]) {
  for (int i = 0; i < 256; i++) {
    aes->sbox[i] = sbox_of((uint8_t)i);
  }
  static const uint8_t rcon[7] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};
  memcpy(aes->round_key, key, 32);
  for (int i = 8; i < 60; i++) {
    uint8_t t[4];
    memcpy(t, aes->round_key + (i - 1) * 4, 4);
    if (i % 8 == 0) {
      uint8_t x = t[0];
      t[0] = (uint8_t)(aes->sbox[t[1]] ^ rcon[i / 8 - 1]);
      t[1] = aes->sbox[t[2]];
      t[2] = aes->sbox[t[3]];
      t[3] = aes->sbox[x];
    } else if (i % 8 == 4) {
      for (int j = 0; j < 4; j++) t[j] = aes->sbox[t[j]];
    }
    for (int j = 0; j < 4; j++) {
      aes->round_key[i * 4 + j] = (uint8_t)(aes->round_key[(i - 8) * 4 + j] ^ t[j]);
    }
  }
}

static void aes256_encrypt_block(const Aes256 *aes, const uint8_t in[16],
                                 uint8_t out[16]) {
  uint8_t s[16];
  memcpy(s, in, 16);
  /* State is column-major: s[row + 4*col] = in[row + 4*col] (same order). */
  for (int round = 0; round <= 14; round++) {
    if (round > 0) {
      for (int i = 0; i < 16; i++) s[i] = aes->sbox[s[i]];
      /* ShiftRows: row r rotates left by r. */
      uint8_t t[16];
      memcpy(t, s, 16);
      for (int r = 0; r < 4; r++) {
        for (int c = 0; c < 4; c++) {
          s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
      }
      if (round < 14) {
        /* MixColumns */
        for (int c = 0; c < 4; c++) {
          uint8_t *col = s + 4 * c;
          uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
          col[0] = (uint8_t)(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3);
          col[1] = (uint8_t)(a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3);
          col[2] = (uint8_t)(a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3));
          col[3] = (uint8_t)(gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2));
        }
      }
    }
    for (int i = 0; i < 16; i++) {
      s[i] ^= aes->round_key[round * 16 + i];
    }
  }
  memcpy(out, s, 16);
}

static void xor16(uint8_t *dst, const uint8_t *src) {
  for (int i = 0; i < 16; i++) dst[i] ^= src[i];
}

/* GHASH field multiplication (SP 800-38D Algorithm 1). */
static void gf128_mul(const uint8_t x[16], const uint8_t y[16],
                      uint8_t out[16]) {
  uint8_t z[16] = {0};
  uint8_t v[16];
  memcpy(v, y, 16);
  for (int i = 0; i < 128; i++) {
    int bit = (x[i / 8] >> (7 - (i % 8))) & 1;
    if (bit) xor16(z, v);
    int lsb = v[15] & 1;
    for (int j = 15; j > 0; j--) {
      v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
    }
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1;
  }
  memcpy(out, z, 16);
}

static void ghash_update(const uint8_t h[16], uint8_t y[16],
                         const uint8_t *data, size_t len) {
  size_t blocks = (len + 15) / 16;
  for (size_t b = 0; b < blocks; b++) {
    uint8_t block[16] = {0};
    size_t take = len - b * 16 < 16 ? len - b * 16 : 16;
    memcpy(block, data + b * 16, take);
    xor16(y, block);
    uint8_t tmp[16];
    gf128_mul(y, h, tmp);
    memcpy(y, tmp, 16);
  }
}

static void inc32(uint8_t ctr[16]) {
  uint32_t v = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
               ((uint32_t)ctr[14] << 8) | (uint32_t)ctr[15];
  v++;
  ctr[12] = (uint8_t)(v >> 24);
  ctr[13] = (uint8_t)(v >> 16);
  ctr[14] = (uint8_t)(v >> 8);
  ctr[15] = (uint8_t)v;
}

typedef struct {
  Aes256 aes;
  uint8_t h[16];
  uint8_t j0[16];
} GcmCtx;

static void gcm_init(GcmCtx *ctx, const uint8_t key[32],
                     const uint8_t nonce[12]) {
  aes256_init(&ctx->aes, key);
  uint8_t zero[16] = {0};
  aes256_encrypt_block(&ctx->aes, zero, ctx->h);
  memcpy(ctx->j0, nonce, 12);
  ctx->j0[12] = 0;
  ctx->j0[13] = 0;
  ctx->j0[14] = 0;
  ctx->j0[15] = 1;
}

static void gcm_ctr(const GcmCtx *ctx, const uint8_t *in, size_t len,
                    uint8_t *out) {
  uint8_t ctr[16];
  memcpy(ctr, ctx->j0, 16);
  size_t done = 0;
  while (done < len) {
    inc32(ctr);
    uint8_t stream[16];
    aes256_encrypt_block(&ctx->aes, ctr, stream);
    size_t take = len - done < 16 ? len - done : 16;
    for (size_t i = 0; i < take; i++) {
      out[done + i] = (uint8_t)(in[done + i] ^ stream[i]);
    }
    done += take;
  }
}

static void gcm_tag(const GcmCtx *ctx, const uint8_t *aad, size_t aad_len,
                    const uint8_t *ct, size_t ct_len, uint8_t tag[16]) {
  uint8_t y[16] = {0};
  ghash_update(ctx->h, y, aad, aad_len);
  ghash_update(ctx->h, y, ct, ct_len);
  uint8_t lens[16] = {0};
  uint64_t aad_bits = (uint64_t)aad_len * 8;
  uint64_t ct_bits = (uint64_t)ct_len * 8;
  for (int i = 0; i < 8; i++) {
    lens[i] = (uint8_t)(aad_bits >> (56 - i * 8));
    lens[8 + i] = (uint8_t)(ct_bits >> (56 - i * 8));
  }
  xor16(y, lens);
  uint8_t tmp[16];
  gf128_mul(y, ctx->h, tmp);
  uint8_t ej0[16];
  aes256_encrypt_block(&ctx->aes, ctx->j0, ej0);
  for (int i = 0; i < 16; i++) {
    tag[i] = (uint8_t)(tmp[i] ^ ej0[i]);
  }
}

bool aid_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *pt, size_t pt_len, uint8_t *ct_out,
                            uint8_t tag[16]) {
  GcmCtx ctx;
  gcm_init(&ctx, key, nonce);
  gcm_ctr(&ctx, pt, pt_len, ct_out);
  gcm_tag(&ctx, aad, aad_len, ct_out, pt_len, tag);
  return true;
}

bool aid_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len,
                            const uint8_t tag[16], uint8_t *pt_out) {
  GcmCtx ctx;
  gcm_init(&ctx, key, nonce);
  uint8_t expected[16];
  gcm_tag(&ctx, aad, aad_len, ct, ct_len, expected);
  if (aid_ct_equal(expected, tag, 16) != 0) {
    return false;
  }
  gcm_ctr(&ctx, ct, ct_len, pt_out);
  return true;
}
