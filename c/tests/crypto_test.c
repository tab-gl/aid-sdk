/* Standalone tests for the internal crypto primitives (sha.c, big.c,
 * ec.c, rsa.c, ed25519.c, aes_gcm.c). Run via `make test-crypto`.
 * Exits non-zero on the first failing check group summary.
 */

#include "crypto.h"
#include "fixtures.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

#define CHECK(cond, label)                                                     \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      printf("FAIL: %s (%s:%d)\n", label, __FILE__, __LINE__);                \
    }                                                                          \
  } while (0)

static void hex_encode(const uint8_t *in, size_t len, char *out) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = d[in[i] >> 4];
    out[i * 2 + 1] = d[in[i] & 15];
  }
  out[len * 2] = '\0';
}

static size_t hex_decode(const char *hex, uint8_t *out) {
  size_t len = strlen(hex) / 2;
  for (size_t i = 0; i < len; i++) {
    unsigned int v;
    sscanf(hex + i * 2, "%2x", &v);
    out[i] = (uint8_t)v;
  }
  return len;
}

static int b64u_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

static size_t b64u_decode(const char *s, size_t len, uint8_t *out) {
  size_t o = 0;
  uint32_t acc = 0;
  int nbits = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] == '=') break;
    int v = b64u_val(s[i]);
    if (v < 0) return 0;
    acc = (acc << 6) | (uint32_t)v;
    nbits += 6;
    if (nbits >= 8) {
      nbits -= 8;
      out[o++] = (uint8_t)(acc >> nbits);
    }
  }
  return o;
}

/* Extract a base64url JWK field for the given kid from the fixtures JWKS.
 * Returns decoded byte length, or 0 when absent. */
static size_t jwk_field(const char *jwks, const char *kid, const char *field,
                        uint8_t *out, size_t out_cap) {
  const char *k = strstr(jwks, kid);
  if (k == NULL) return 0;
  char needle[32];
  snprintf(needle, sizeof(needle), "\"%s\":\"", field);
  const char *f = strstr(k, needle);
  if (f == NULL) return 0;
  f += strlen(needle);
  const char *end = strchr(f, '"');
  if (end == NULL) return 0;
  size_t flen = (size_t)(end - f);
  if (flen / 4 * 3 + 4 > out_cap) return 0;
  return b64u_decode(f, flen, out);
}

static void test_hashes(void) {
  uint8_t out[64];
  char hex[129];
  aid_sha256((const uint8_t *)"abc", 3, out);
  hex_encode(out, 32, hex);
  CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "sha256 abc");
  aid_sha256((const uint8_t *)"", 0, out);
  hex_encode(out, 32, hex);
  CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0, "sha256 empty");
  /* RFC 4231-style long message (56 bytes crosses a block edge). */
  const char *long_msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  aid_sha256((const uint8_t *)long_msg, strlen(long_msg), out);
  hex_encode(out, 32, hex);
  CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0, "sha256 448-bit");
  aid_sha384((const uint8_t *)"abc", 3, out);
  hex_encode(out, 48, hex);
  CHECK(strcmp(hex, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7") == 0, "sha384 abc");
  aid_sha512((const uint8_t *)"abc", 3, out);
  hex_encode(out, 64, hex);
  CHECK(strcmp(hex, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") == 0, "sha512 abc");
  aid_sha512((const uint8_t *)long_msg, strlen(long_msg), out);
  hex_encode(out, 64, hex);
  CHECK(strcmp(hex, "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445") == 0, "sha512 448-bit");
  /* HMAC-SHA-256 RFC 4231 test case 1. */
  uint8_t key[20];
  memset(key, 0x0b, sizeof(key));
  aid_hmac_sha256(key, sizeof(key), (const uint8_t *)"Hi There", 8, out);
  hex_encode(out, 32, hex);
  CHECK(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0, "hmac case1");
}

static void test_big(void) {
  AidBig *a = aid_big_from_hex("ffffffffffffffffffffffffffffffffffffffff");
  AidBig *b = aid_big_from_hex("10000000000000000000000000000000000000001");
  AidBig *prod = aid_big_mul(a, b);
  char *hex = prod ? aid_big_to_hex(prod) : NULL;
  CHECK(hex != NULL && strcmp(hex, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == 0, "big mul");
  free(hex);
  /* divmod round trip through a real RSA-sized modulus is covered by the
   * signature tests; check the small exact case here. */
  AidBig *q = NULL, *r = NULL;
  AidBig *x = aid_big_from_hex("123456789abcdef0123456789abcdef0");
  AidBig *y = aid_big_from_hex("100000001");
  aid_big_divmod(x, y, &q, &r);
  char *qh = q ? aid_big_to_hex(q) : NULL;
  char *rh = r ? aid_big_to_hex(r) : NULL;
  CHECK(qh != NULL && strcmp(qh, "123456788888887789abce01") == 0, "big divmod quotient");
  CHECK(rh != NULL && strcmp(rh, "111110ef") == 0, "big divmod remainder");
  free(qh);
  free(rh);
  aid_big_free(q);
  aid_big_free(r);
  aid_big_free(x);
  aid_big_free(y);
  /* 2^65537-scale exponent sanity via modpow: 3^17 mod 100000 = 31323? */
  AidBig *base = aid_big_from_u64(3);
  AidBig *exp = aid_big_from_u64(17);
  AidBig *mod = aid_big_from_u64(100000);
  AidBig *res = aid_big_modpow(base, exp, mod);
  char *resh = res ? aid_big_to_hex(res) : NULL;
  CHECK(resh != NULL && strcmp(resh, "9ce3") == 0, "big modpow");
  free(resh);
  aid_big_free(a);
  aid_big_free(b);
  aid_big_free(prod);
  aid_big_free(base);
  aid_big_free(exp);
  aid_big_free(mod);
  aid_big_free(res);
}

static bool split_token(const char *token, char *signing_input, uint8_t *sig,
                        size_t *sig_len) {
  const char *dot1 = strchr(token, '.');
  const char *dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
  if (!dot1 || !dot2) return false;
  size_t head_len = (size_t)(dot2 - token);
  memcpy(signing_input, token, head_len);
  signing_input[head_len] = '\0';
  *sig_len = b64u_decode(dot2 + 1, strlen(dot2 + 1), sig);
  return true;
}

static void test_signatures(void) {
  static const struct {
    const char *alg;
    AidHashAlg hash;
  } rsa_algs[] = {
      {"RS256", AID_HASH_SHA256}, {"RS384", AID_HASH_SHA384},
      {"RS512", AID_HASH_SHA512}, {"PS256", AID_HASH_SHA256},
      {"PS384", AID_HASH_SHA384}, {"PS512", AID_HASH_SHA512},
  };
  uint8_t n[512], e[16];
  size_t n_len = jwk_field(AID_TEST_JWKS_JSON, "rsa1", "n", n, sizeof(n));
  size_t e_len = jwk_field(AID_TEST_JWKS_JSON, "rsa1", "e", e, sizeof(e));
  CHECK(n_len == 256 && e_len == 3, "rsa fixture key parse");
  char signing_input[4096];
  uint8_t sig[1024];
  for (size_t i = 0; i < sizeof(rsa_algs) / sizeof(rsa_algs[0]); i++) {
    const char *token = NULL;
    switch (rsa_algs[i].hash) {
      case AID_HASH_SHA256:
        token = rsa_algs[i].alg[0] == 'R' ? AID_TEST_TOKEN_RS256 : AID_TEST_TOKEN_PS256;
        break;
      case AID_HASH_SHA384:
        token = rsa_algs[i].alg[0] == 'R' ? AID_TEST_TOKEN_RS384 : AID_TEST_TOKEN_PS384;
        break;
      default:
        token = rsa_algs[i].alg[0] == 'R' ? AID_TEST_TOKEN_RS512 : AID_TEST_TOKEN_PS512;
        break;
    }
    size_t sig_len = 0;
    CHECK(split_token(token, signing_input, sig, &sig_len), "token split");
    uint8_t digest[64];
    aid_hash(rsa_algs[i].hash, (const uint8_t *)signing_input,
             strlen(signing_input), digest);
    bool ok = rsa_algs[i].alg[0] == 'R'
                  ? aid_rsa_verify_pkcs1(n, n_len, e, e_len, rsa_algs[i].hash,
                                         digest, aid_hash_len(rsa_algs[i].hash),
                                         sig, sig_len)
                  : aid_rsa_verify_pss(n, n_len, e, e_len, rsa_algs[i].hash,
                                       digest, aid_hash_len(rsa_algs[i].hash),
                                       sig, sig_len);
    char label[64];
    snprintf(label, sizeof(label), "%s verifies", rsa_algs[i].alg);
    CHECK(ok, label);
  }
  /* Tampered payload must fail. */
  {
    size_t sig_len = 0;
    CHECK(split_token(AID_TEST_TOKEN_TAMPERED, signing_input, sig, &sig_len), "tampered split");
    uint8_t digest[32];
    aid_hash(AID_HASH_SHA256, (const uint8_t *)signing_input,
             strlen(signing_input), digest);
    CHECK(!aid_rsa_verify_pkcs1(n, n_len, e, e_len, AID_HASH_SHA256, digest, 32,
                                sig, sig_len),
          "tampered RS256 rejected");
  }
  /* ECDSA tokens. */
  const struct {
    const char *alg;
    const char *kid;
    AidCurveId curve;
    AidHashAlg hash;
    const char *token;
  } ec_algs[] = {
      {"ES256", "ec256", AID_CURVE_P256, AID_HASH_SHA256, AID_TEST_TOKEN_ES256},
      {"ES384", "ec384", AID_CURVE_P384, AID_HASH_SHA384, AID_TEST_TOKEN_ES384},
      {"ES512", "ec521", AID_CURVE_P521, AID_HASH_SHA512, AID_TEST_TOKEN_ES512},
  };
  for (size_t i = 0; i < sizeof(ec_algs) / sizeof(ec_algs[0]); i++) {
    uint8_t xy[256];
    uint8_t xf[128], yf[128];
    size_t fb = aid_curve_field_bytes(ec_algs[i].curve);
    size_t x_len = jwk_field(AID_TEST_JWKS_JSON, ec_algs[i].kid, "x", xf, sizeof(xf));
    size_t y_len = jwk_field(AID_TEST_JWKS_JSON, ec_algs[i].kid, "y", yf, sizeof(yf));
    CHECK(x_len == fb && y_len == fb, "ec fixture key parse");
    memcpy(xy, xf, fb);
    memcpy(xy + fb, yf, fb);
    size_t sig_len = 0;
    CHECK(split_token(ec_algs[i].token, signing_input, sig, &sig_len), "ec token split");
    bool ok = aid_ecdsa_verify(ec_algs[i].curve, xy, fb * 2, ec_algs[i].hash,
                               (const uint8_t *)signing_input,
                               strlen(signing_input), sig, sig_len);
    char label[64];
    snprintf(label, sizeof(label), "%s verifies", ec_algs[i].alg);
    CHECK(ok, label);
  }
  /* EdDSA token. */
  {
    uint8_t pub[64];
    size_t pub_len = jwk_field(AID_TEST_JWKS_JSON, "ed1", "x", pub, sizeof(pub));
    CHECK(pub_len == 32, "ed25519 fixture key parse");
    size_t sig_len = 0;
    CHECK(split_token(AID_TEST_TOKEN_EDDSA, signing_input, sig, &sig_len), "eddsa split");
    CHECK(sig_len == 64, "eddsa sig len");
    CHECK(aid_ed25519_verify(pub, (const uint8_t *)signing_input,
                             strlen(signing_input), sig),
          "EdDSA verifies");
    sig[10] ^= 0xff;
    CHECK(!aid_ed25519_verify(pub, (const uint8_t *)signing_input,
                              strlen(signing_input), sig),
          "EdDSA tampered rejected");
  }
  /* P-256 sign -> verify round trip (RFC 6979 deterministic). */
  {
    uint8_t priv[32];
    for (int i = 0; i < 32; i++) priv[i] = (uint8_t)(i + 1);
    uint8_t pub[64];
    CHECK(aid_p256_public_key(priv, pub), "p256 public key derived");
    uint8_t digest[32];
    aid_sha256((const uint8_t *)"dpop proof input", 16, digest);
    uint8_t sig1[64], sig2[64];
    CHECK(aid_ecdsa_p256_sign(priv, digest, sig1), "p256 sign");
    CHECK(aid_ecdsa_p256_sign(priv, digest, sig2), "p256 sign again");
    CHECK(memcmp(sig1, sig2, 64) == 0, "p256 RFC6979 deterministic");
    /* Verify via the ECDSA verifier over the digest preimage: sign the hash
     * of the same input again through the verify path by hashing input. */
    CHECK(aid_ecdsa_verify(AID_CURVE_P256, pub, 64, AID_HASH_SHA256,
                           (const uint8_t *)"dpop proof input", 16, sig1, 64),
          "p256 signature verifies");
  }
}

static void test_gcm(void) {
  for (unsigned i = 0; i < AID_TEST_GCM_COUNT; i++) {
    const AidGcmVector *v = &AID_TEST_GCM[i];
    uint8_t key[32], nonce[12], pt[64], aad[64], ct[64], tag[16], out[64];
    size_t key_len = hex_decode(v->key_hex, key);
    size_t nonce_len = hex_decode(v->nonce_hex, nonce);
    size_t pt_len = hex_decode(v->pt_hex, pt);
    size_t aad_len = hex_decode(v->aad_hex, aad);
    size_t ct_len = hex_decode(v->ct_hex, ct);
    size_t tag_len = hex_decode(v->tag_hex, tag);
    CHECK(key_len == 32 && nonce_len == 12 && tag_len == 16, "gcm fixture lens");
    CHECK(aid_aes256_gcm_encrypt(key, nonce, aad, aad_len, pt, pt_len, out, tag),
          "gcm encrypt runs");
    char label[64];
    snprintf(label, sizeof(label), "gcm vector %u ciphertext", i);
    CHECK(ct_len == pt_len && memcmp(out, ct, ct_len) == 0, label);
    uint8_t back[64];
    CHECK(aid_aes256_gcm_decrypt(key, nonce, aad, aad_len, ct, ct_len, tag, back),
          "gcm decrypt verifies");
    CHECK(pt_len == 0 || memcmp(back, pt, pt_len) == 0, "gcm round trip");
    if (ct_len > 0) {
      uint8_t bad_tag[16];
      memcpy(bad_tag, tag, 16);
      bad_tag[0] ^= 1;
      label[0] = '\0';
      snprintf(label, sizeof(label), "gcm vector %u bad tag rejected", i);
      CHECK(!aid_aes256_gcm_decrypt(key, nonce, aad, aad_len, ct, ct_len,
                                    bad_tag, back),
            label);
    }
  }
}

int main(void) {
  test_hashes();
  test_big();
  test_signatures();
  test_gcm();
  printf("%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
