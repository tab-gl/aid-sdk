/* Internal cryptographic primitives for the Ace ID C SDK.
 *
 * These are implemented in-tree so the SDK needs no third-party crypto
 * library: FIPS 180-4 SHA-256/SHA-512, HMAC, multi-precision integer
 * arithmetic (for RSA/ECC field math), NIST P-256/P-384/P-521 ECDSA,
 * RSA PKCS#1 v1.5 and PSS verification, Ed25519 verification, and
 * AES-256-GCM. They are not a general-purpose crypto library; they exist
 * to verify OIDC signatures and mint DPoP proofs inside this SDK.
 */
#ifndef ACE_ID_CRYPTO_H
#define ACE_ID_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  AID_HASH_SHA256,
  AID_HASH_SHA384,
  AID_HASH_SHA512,
} AidHashAlg;

size_t aid_hash_len(AidHashAlg alg);
void aid_hash(AidHashAlg alg, const uint8_t *data, size_t len, uint8_t *out);
void aid_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void aid_sha384(const uint8_t *data, size_t len, uint8_t out[48]);
void aid_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void aid_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                     size_t len, uint8_t out[32]);

/* Constant-time equality: returns 0 when equal, non-zero otherwise. */
int aid_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Operating-system randomness. Returns false when no OS source is usable. */
bool aid_random_bytes(uint8_t *out, size_t len);

/* ---- Multi-precision unsigned integers (little-endian 32-bit limbs) ---- */

typedef struct AidBig AidBig;

AidBig *aid_big_from_u64(uint64_t value);
AidBig *aid_big_from_bytes_be(const uint8_t *bytes, size_t len);
AidBig *aid_big_from_bytes_le(const uint8_t *bytes, size_t len);
AidBig *aid_big_from_hex(const char *hex);
void aid_big_to_bytes_be(const AidBig *big, uint8_t *out, size_t out_len);
void aid_big_to_bytes_le(const AidBig *big, uint8_t *out, size_t out_len);
char *aid_big_to_hex(const AidBig *big); /* malloc'd, caller frees */
void aid_big_free(AidBig *big);
AidBig *aid_big_clone(const AidBig *big);
int aid_big_cmp(const AidBig *a, const AidBig *b);
bool aid_big_is_zero(const AidBig *big);
bool aid_big_is_one(const AidBig *big);
size_t aid_big_bit_len(const AidBig *big);
bool aid_big_get_bit(const AidBig *big, size_t index);
AidBig *aid_big_add(const AidBig *a, const AidBig *b);
AidBig *aid_big_sub(const AidBig *a, const AidBig *b); /* requires a >= b */
AidBig *aid_big_mul(const AidBig *a, const AidBig *b);
void aid_big_divmod(const AidBig *a, const AidBig *b, AidBig **q_out,
                    AidBig **r_out); /* b != 0 */
AidBig *aid_big_mod(const AidBig *a, const AidBig *mod);
AidBig *aid_big_modmul(const AidBig *a, const AidBig *b, const AidBig *mod);
AidBig *aid_big_modpow(const AidBig *base, const AidBig *exp,
                       const AidBig *mod);
AidBig *aid_big_modinv_prime(const AidBig *a, const AidBig *prime);

/* ---- ECDSA over NIST P-256 / P-384 / P-521 ---- */

typedef enum {
  AID_CURVE_P256,
  AID_CURVE_P384,
  AID_CURVE_P521,
} AidCurveId;

size_t aid_curve_field_bytes(AidCurveId curve);

/* Verifies an IEEE P1363 (r || s) signature over `signing_input` hashed
 * with `hash_alg`. pub_xy is the uncompressed affine point (x || y). */
bool aid_ecdsa_verify(AidCurveId curve, const uint8_t *pub_xy, size_t pub_len,
                      AidHashAlg hash_alg, const uint8_t *signing_input,
                      size_t signing_len, const uint8_t *sig, size_t sig_len);

/* Derives the P-256 public key (x || y) for a 32-byte private scalar. */
bool aid_p256_public_key(const uint8_t priv_scalar[32], uint8_t pub_xy[64]);

/* Signs a 32-byte SHA-256 digest with P-256 using deterministic RFC 6979
 * nonces (no runtime entropy needed, no nonce-reuse risk). Output is
 * IEEE P1363 r || s. */
bool aid_ecdsa_p256_sign(const uint8_t priv_scalar[32],
                         const uint8_t digest[32], uint8_t sig64[64]);

/* ---- RSA verification ---- */

/* RSASSA-PKCS1-v1_5 verification against a precomputed message digest. */
bool aid_rsa_verify_pkcs1(const uint8_t *n, size_t n_len, const uint8_t *e,
                          size_t e_len, AidHashAlg alg, const uint8_t *hash,
                          size_t hash_len, const uint8_t *sig, size_t sig_len);

/* RSASSA-PSS verification (MGF1 with the same hash, auto-detected salt
 * length) against a precomputed message digest. */
bool aid_rsa_verify_pss(const uint8_t *n, size_t n_len, const uint8_t *e,
                        size_t e_len, AidHashAlg alg, const uint8_t *hash,
                        size_t hash_len, const uint8_t *sig, size_t sig_len);

/* ---- Ed25519 verification (RFC 8032) ---- */

bool aid_ed25519_verify(const uint8_t pub[32], const uint8_t *msg,
                        size_t msg_len, const uint8_t sig[64]);

/* ---- AES-256-GCM (NIST SP 800-38D, 96-bit nonce, 128-bit tag) ---- */

bool aid_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *pt, size_t pt_len, uint8_t *ct_out,
                            uint8_t tag[16]);
bool aid_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len,
                            const uint8_t tag[16], uint8_t *pt_out);

#endif /* ACE_ID_CRYPTO_H */
