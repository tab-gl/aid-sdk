/* RSA PKCS#1 v1.5 and PSS signature verification over AidBig modexp.
 * Verification only needs the public exponent, so no secret-key timing
 * concerns apply.
 */

#include "crypto.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t DIGEST_INFO_SHA256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
static const uint8_t DIGEST_INFO_SHA384[] = {
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
static const uint8_t DIGEST_INFO_SHA512[] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

static const uint8_t *digest_info(AidHashAlg alg, size_t *len) {
  switch (alg) {
    case AID_HASH_SHA256: *len = sizeof(DIGEST_INFO_SHA256); return DIGEST_INFO_SHA256;
    case AID_HASH_SHA384: *len = sizeof(DIGEST_INFO_SHA384); return DIGEST_INFO_SHA384;
    case AID_HASH_SHA512: *len = sizeof(DIGEST_INFO_SHA512); return DIGEST_INFO_SHA512;
  }
  *len = 0;
  return NULL;
}

/* m = sig^e mod n as a k-byte big-endian block, k = modulus byte length
 * after stripping leading zero bytes. Returns malloc'd block or NULL. */
static uint8_t *rsa_public_op(const uint8_t *n, size_t n_len, const uint8_t *e,
                              size_t e_len, const uint8_t *sig, size_t sig_len,
                              size_t *k_out) {
  while (n_len > 0 && n[0] == 0) {
    n++;
    n_len--;
  }
  while (e_len > 0 && e[0] == 0) {
    e++;
    e_len--;
  }
  if (n_len == 0 || e_len == 0 || sig_len != n_len) return NULL;
  AidBig *bn = aid_big_from_bytes_be(n, n_len);
  AidBig *be = aid_big_from_bytes_be(e, e_len);
  AidBig *bs = aid_big_from_bytes_be(sig, sig_len);
  uint8_t *out = NULL;
  if (bn && be && bs && aid_big_cmp(bs, bn) < 0) {
    AidBig *m = aid_big_modpow(bs, be, bn);
    if (m) {
      out = (uint8_t *)malloc(n_len);
      if (out) {
        aid_big_to_bytes_be(m, out, n_len);
        *k_out = n_len;
      }
      aid_big_free(m);
    }
  }
  aid_big_free(bn);
  aid_big_free(be);
  aid_big_free(bs);
  return out;
}

bool aid_rsa_verify_pkcs1(const uint8_t *n, size_t n_len, const uint8_t *e,
                          size_t e_len, AidHashAlg alg, const uint8_t *hash,
                          size_t hash_len, const uint8_t *sig, size_t sig_len) {
  size_t prefix_len = 0;
  const uint8_t *prefix = digest_info(alg, &prefix_len);
  if (prefix == NULL || hash_len != aid_hash_len(alg)) return false;
  size_t k = 0;
  uint8_t *em = rsa_public_op(n, n_len, e, e_len, sig, sig_len, &k);
  if (em == NULL) return false;
  size_t t_len = prefix_len + hash_len;
  bool ok = false;
  if (k >= t_len + 11 && em[0] == 0x00 && em[1] == 0x01) {
    ok = true;
    size_t i = 2;
    while (i < k - t_len - 1) {
      if (em[i] != 0xff) {
        ok = false;
        break;
      }
      i++;
    }
    if (ok && em[k - t_len - 1] == 0x00 &&
        memcmp(em + k - t_len, prefix, prefix_len) == 0 &&
        memcmp(em + k - hash_len, hash, hash_len) == 0) {
      ok = true;
    } else {
      ok = false;
    }
  }
  free(em);
  return ok;
}

/* MGF1 with the given hash. Output buffer must hold `mask_len` bytes. */
static bool mgf1(AidHashAlg alg, const uint8_t *seed, size_t seed_len,
                 uint8_t *mask, size_t mask_len) {
  size_t h_len = aid_hash_len(alg);
  uint32_t counter = 0;
  size_t done = 0;
  uint8_t *buf = (uint8_t *)malloc(seed_len + 4);
  if (buf == NULL) return false;
  memcpy(buf, seed, seed_len);
  while (done < mask_len) {
    buf[seed_len] = (uint8_t)(counter >> 24);
    buf[seed_len + 1] = (uint8_t)(counter >> 16);
    buf[seed_len + 2] = (uint8_t)(counter >> 8);
    buf[seed_len + 3] = (uint8_t)counter;
    uint8_t block[64];
    aid_hash(alg, buf, seed_len + 4, block);
    size_t take = mask_len - done < h_len ? mask_len - done : h_len;
    memcpy(mask + done, block, take);
    done += take;
    counter++;
  }
  free(buf);
  return true;
}

bool aid_rsa_verify_pss(const uint8_t *n, size_t n_len, const uint8_t *e,
                        size_t e_len, AidHashAlg alg, const uint8_t *hash,
                        size_t hash_len, const uint8_t *sig, size_t sig_len) {
  /* Modulus bit length from the stripped modulus. */
  const uint8_t *n_stripped = n;
  size_t n_stripped_len = n_len;
  while (n_stripped_len > 0 && n_stripped[0] == 0) {
    n_stripped++;
    n_stripped_len--;
  }
  if (n_stripped_len == 0 || n_stripped[0] == 0) return false;
  AidBig *bn = aid_big_from_bytes_be(n_stripped, n_stripped_len);
  if (bn == NULL) return false;
  size_t mod_bits = aid_big_bit_len(bn);
  aid_big_free(bn);
  if (mod_bits < 8 || hash_len != aid_hash_len(alg)) return false;
  size_t em_len = (mod_bits - 1 + 7) / 8;
  size_t h_len = hash_len;
  if (em_len < h_len + 2) return false;

  size_t k = 0;
  uint8_t *block = rsa_public_op(n, n_len, e, e_len, sig, sig_len, &k);
  if (block == NULL) return false;
  bool ok = false;
  uint8_t *em = NULL;
  uint8_t *db = NULL;
  if (k < em_len) goto done;
  em = block + (k - em_len);
  if (em[em_len - 1] != 0xbc) goto done;
  {
    size_t db_len = em_len - h_len - 1;
    const uint8_t *h = em + db_len;
    db = (uint8_t *)malloc(db_len);
    uint8_t *mask = (uint8_t *)malloc(db_len);
    if (db == NULL || mask == NULL) {
      free(db);
      free(mask);
      goto done;
    }
    memcpy(db, em, db_len);
    if (!mgf1(alg, h, h_len, mask, db_len)) {
      free(mask);
      goto done;
    }
    for (size_t i = 0; i < db_len; i++) {
      db[i] ^= mask[i];
    }
    free(mask);
    /* Zero the leftmost 8*em_len - em_bits bits of the first octet. */
    unsigned excess = (unsigned)(8 * em_len - (mod_bits - 1));
    if (excess > 0) {
      db[0] &= (uint8_t)(0xffu >> excess);
    }
    /* DB = PS(0x00...) || 0x01 || salt */
    size_t idx = 0;
    while (idx < db_len && db[idx] == 0x00) {
      idx++;
    }
    if (idx >= db_len || db[idx] != 0x01) goto done;
    const uint8_t *salt = db + idx + 1;
    size_t salt_len = db_len - idx - 1;
    /* M' = 8 zero bytes || hash(M) || salt; H' must equal H. */
    size_t mp_len = 8 + h_len + salt_len;
    uint8_t *mp = (uint8_t *)malloc(mp_len);
    if (mp == NULL) goto done;
    memset(mp, 0, 8);
    memcpy(mp + 8, hash, h_len);
    memcpy(mp + 8 + h_len, salt, salt_len);
    uint8_t hp[64];
    aid_hash(alg, mp, mp_len, hp);
    free(mp);
    ok = aid_ct_equal(hp, h, h_len) == 0;
  }
done:
  free(db);
  free(block);
  return ok;
}
