/* Ed25519 verification (RFC 8032 §5.1) over AidBig field arithmetic.
 * Uses the complete twisted-Edwards addition formulas for a = -1, so no
 * exceptional cases arise. Signatures with non-canonical S >= L or points
 * that fail decompression are rejected.
 */

#include "crypto.h"
#include "curve_tables.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  AidBig *x;
  AidBig *y;
} EdPoint;

static void edpoint_free(EdPoint *pt) {
  if (pt == NULL) return;
  aid_big_free(pt->x);
  aid_big_free(pt->y);
  free(pt);
}

static EdPoint *edpoint_new(AidBig *x, AidBig *y) {
  EdPoint *pt = (EdPoint *)malloc(sizeof(EdPoint));
  if (pt == NULL) {
    aid_big_free(x);
    aid_big_free(y);
    return NULL;
  }
  pt->x = x;
  pt->y = y;
  return pt;
}

static AidBig *q_from_hex(void) { return aid_big_from_hex(aid_ed25519_q); }

/* (a + b) mod q */
static AidBig *qadd(const AidBig *q, const AidBig *a, const AidBig *b) {
  AidBig *s = aid_big_add(a, b);
  if (s == NULL) return NULL;
  AidBig *r = aid_big_mod(s, q);
  aid_big_free(s);
  return r;
}

static AidBig *qsub(const AidBig *q, const AidBig *a, const AidBig *b) {
  AidBig *r = NULL;
  if (aid_big_cmp(a, b) >= 0) {
    r = aid_big_sub(a, b);
  } else {
    AidBig *t = aid_big_add(a, q);
    if (t) {
      r = aid_big_sub(t, b);
      aid_big_free(t);
    }
  }
  if (r) {
    AidBig *m = aid_big_mod(r, q);
    aid_big_free(r);
    r = m;
  }
  return r;
}

static AidBig *qqmul(const AidBig *q, const AidBig *a, const AidBig *b) {
  return aid_big_modmul(a, b, q);
}

static AidBig *qqinv(const AidBig *q, const AidBig *a) {
  return aid_big_modinv_prime(a, q);
}

/* Decode a 32-byte little-endian point encoding. On success returns a
 * point; on failure NULL. Uses q == 5 (mod 8) square-root recovery. */
static EdPoint *decode_point(const AidBig *q, const AidBig *d, const AidBig *i_val,
                             const uint8_t enc[32]) {
  bool x_sign = (enc[31] >> 7) & 1u;
  uint8_t y_bytes[32];
  memcpy(y_bytes, enc, 32);
  y_bytes[31] &= 0x7f;
  AidBig *y = aid_big_from_bytes_le(y_bytes, 32);
  if (y == NULL) return NULL;
  if (aid_big_cmp(y, q) >= 0) {
    aid_big_free(y);
    return NULL;
  }
  /* xx = (y^2 - 1) / (d*y^2 + 1) */
  AidBig *y2 = qqmul(q, y, y);
  AidBig *one = aid_big_from_u64(1);
  AidBig *num = one ? qsub(q, y2, one) : NULL;
  AidBig *dy2 = y2 ? qqmul(q, d, y2) : NULL;
  AidBig *den = dy2 ? qadd(q, dy2, one) : NULL;
  AidBig *den_inv = den ? qqinv(q, den) : NULL;
  AidBig *xx = (num && den_inv) ? qqmul(q, num, den_inv) : NULL;
  aid_big_free(y2);
  aid_big_free(num);
  aid_big_free(dy2);
  aid_big_free(den);
  aid_big_free(den_inv);
  aid_big_free(one);
  if (xx == NULL) {
    aid_big_free(y);
    return NULL;
  }
  /* x = xx^((q+3)/8); correct by I if needed. */
  AidBig *exp = NULL;
  {
    AidBig *three = aid_big_from_u64(3);
    AidBig *t1 = three ? aid_big_add(q, three) : NULL;
    aid_big_free(three);
    if (t1) {
      AidBig *eight = aid_big_from_u64(8);
      AidBig *dummy_q = NULL;
      AidBig *dummy_r = NULL;
      if (eight) {
        aid_big_divmod(t1, eight, &dummy_q, &dummy_r);
        aid_big_free(dummy_r);
        aid_big_free(eight);
      }
      exp = dummy_q;
      aid_big_free(t1);
    }
  }
  AidBig *x = exp ? aid_big_modpow(xx, exp, q) : NULL;
  aid_big_free(exp);
  bool ok = x != NULL;
  if (ok) {
    AidBig *x2 = qqmul(q, x, x);
    if (x2 && aid_big_cmp(x2, xx) != 0) {
      AidBig *cx = qqmul(q, x, i_val);
      aid_big_free(x);
      x = cx;
      AidBig *x22 = x ? qqmul(q, x, x) : NULL;
      if (!x22 || aid_big_cmp(x22, xx) != 0) ok = false;
      aid_big_free(x22);
    } else {
      if (!x2) ok = false;
    }
    aid_big_free(x2);
  }
  if (!ok) {
    aid_big_free(xx);
    aid_big_free(x);
    aid_big_free(y);
    return NULL;
  }
  aid_big_free(xx);
  /* Choose x sign: x must be even iff sign bit is 0. */
  bool x_odd = aid_big_get_bit(x, 0);
  if (aid_big_is_zero(x) && x_sign) {
    aid_big_free(x);
    aid_big_free(y);
    return NULL;
  }
  if (x_odd != x_sign) {
    AidBig *neg = qsub(q, q, x);
    aid_big_free(x);
    x = neg;
    if (x == NULL) {
      aid_big_free(y);
      return NULL;
    }
  }
  return edpoint_new(x, y);
}

static EdPoint *edwards_add_impl(const AidBig *q, const AidBig *d,
                                 const EdPoint *p1, const EdPoint *p2) {
  AidBig *x1x2 = qqmul(q, p1->x, p2->x);
  AidBig *y1y2 = qqmul(q, p1->y, p2->y);
  AidBig *prod = (x1x2 && y1y2) ? qqmul(q, x1x2, y1y2) : NULL;
  AidBig *dxxyy = prod ? qqmul(q, d, prod) : NULL;
  aid_big_free(prod);
  AidBig *x1y2 = qqmul(q, p1->x, p2->y);
  AidBig *x2y1 = qqmul(q, p2->x, p1->y);
  AidBig *num_x = (x1y2 && x2y1) ? qadd(q, x1y2, x2y1) : NULL;
  AidBig *num_y = (x1x2 && y1y2) ? qadd(q, y1y2, x1x2) : NULL;
  AidBig *one = aid_big_from_u64(1);
  AidBig *den_x = (one && dxxyy) ? qadd(q, one, dxxyy) : NULL;
  AidBig *den_y = NULL;
  if (one && dxxyy) {
    AidBig *neg = qsub(q, q, dxxyy);
    den_y = neg ? qadd(q, one, neg) : NULL;
    aid_big_free(neg);
  }
  AidBig *den_x_inv = den_x ? qqinv(q, den_x) : NULL;
  AidBig *den_y_inv = den_y ? qqinv(q, den_y) : NULL;
  AidBig *x3 = (num_x && den_x_inv) ? qqmul(q, num_x, den_x_inv) : NULL;
  AidBig *y3 = (num_y && den_y_inv) ? qqmul(q, num_y, den_y_inv) : NULL;
  aid_big_free(x1x2);
  aid_big_free(y1y2);
  aid_big_free(dxxyy);
  aid_big_free(x1y2);
  aid_big_free(x2y1);
  aid_big_free(num_x);
  aid_big_free(num_y);
  aid_big_free(one);
  aid_big_free(den_x);
  aid_big_free(den_y);
  aid_big_free(den_x_inv);
  aid_big_free(den_y_inv);
  if (!x3 || !y3) {
    aid_big_free(x3);
    aid_big_free(y3);
    return NULL;
  }
  return edpoint_new(x3, y3);
}

static EdPoint *edwards_mul(const AidBig *q, const AidBig *d,
                            const AidBig *scalar, const EdPoint *pt) {
  AidBig *one = aid_big_from_u64(1);
  EdPoint *result = edpoint_new(aid_big_from_u64(0), one ? aid_big_clone(one) : NULL);
  aid_big_free(one);
  EdPoint *current = edpoint_new(aid_big_clone(pt->x), aid_big_clone(pt->y));
  if (result == NULL || current == NULL) {
    edpoint_free(result);
    edpoint_free(current);
    return NULL;
  }
  size_t bits = aid_big_bit_len(scalar);
  for (size_t i = 0; i < bits; i++) {
    if (aid_big_get_bit(scalar, i)) {
      EdPoint *next = edwards_add_impl(q, d, result, current);
      edpoint_free(result);
      result = next;
      if (result == NULL) break;
    }
    if (i + 1 < bits) {
      EdPoint *dbl = edwards_add_impl(q, d, current, current);
      edpoint_free(current);
      current = dbl;
      if (current == NULL) break;
    }
  }
  edpoint_free(current);
  return result;
}

bool aid_ed25519_verify(const uint8_t pub[32], const uint8_t *msg,
                        size_t msg_len, const uint8_t sig[64]) {
  AidBig *q = q_from_hex();
  AidBig *l = aid_big_from_hex(aid_ed25519_l);
  AidBig *d = aid_big_from_hex(aid_ed25519_d);
  bool ok = false;
  EdPoint *a_pt = NULL;
  EdPoint *r_pt = NULL;
  EdPoint *sb = NULL;
  EdPoint *ha = NULL;
  EdPoint *sum = NULL;
  AidBig *s_val = NULL;
  AidBig *h_val = NULL;
  if (!q || !l || !d) goto done;

  /* I = 2^((q-1)/4) mod q */
  AidBig *i_val = NULL;
  {
    AidBig *one = aid_big_from_u64(1);
    AidBig *t = one ? aid_big_sub(q, one) : NULL;
    aid_big_free(one);
    if (t) {
      AidBig *four = aid_big_from_u64(4);
      AidBig *qq = NULL;
      AidBig *rr = NULL;
      if (four) {
        aid_big_divmod(t, four, &qq, &rr);
        aid_big_free(rr);
        aid_big_free(four);
      }
      AidBig *two = aid_big_from_u64(2);
      if (qq && two) i_val = aid_big_modpow(two, qq, q);
      aid_big_free(qq);
      aid_big_free(two);
      aid_big_free(t);
    }
  }
  if (i_val == NULL) goto done;

  s_val = aid_big_from_bytes_le(sig + 32, 32);
  if (s_val == NULL || aid_big_cmp(s_val, l) >= 0) goto done;

  a_pt = decode_point(q, d, i_val, pub);
  r_pt = decode_point(q, d, i_val, sig);
  if (a_pt == NULL || r_pt == NULL) goto done;

  /* h = SHA512(R || A || M) mod L */
  {
    /* Build the hash input: Renc (first 32 sig bytes) || Aenc (pub) || msg */
    size_t total = 64 + msg_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (buf == NULL) goto done;
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pub, 32);
    if (msg_len > 0) memcpy(buf + 64, msg, msg_len);
    uint8_t digest[64];
    aid_sha512(buf, total, digest);
    free(buf);
    AidBig *hraw = aid_big_from_bytes_le(digest, 64);
    h_val = hraw ? aid_big_mod(hraw, l) : NULL;
    aid_big_free(hraw);
  }
  if (h_val == NULL) goto done;

  AidBig *bx = aid_big_from_hex(aid_ed25519_bx);
  AidBig *by = aid_big_from_hex(aid_ed25519_by);
  EdPoint *base = (bx && by) ? edpoint_new(bx, by) : NULL;
  if (base == NULL) {
    aid_big_free(bx);
    aid_big_free(by);
    goto done;
  }
  bx = by = NULL; /* ownership moved to base */
  sb = edwards_mul(q, d, s_val, base);
  ha = edwards_mul(q, d, h_val, a_pt);
  edpoint_free(base);
  if (sb == NULL || ha == NULL) goto done;
  sum = edwards_add_impl(q, d, r_pt, ha);
  if (sum == NULL) goto done;
  ok = aid_big_cmp(sb->x, sum->x) == 0 && aid_big_cmp(sb->y, sum->y) == 0;
  aid_big_free(i_val);

done:
  aid_big_free(q);
  aid_big_free(l);
  aid_big_free(d);
  aid_big_free(s_val);
  aid_big_free(h_val);
  edpoint_free(a_pt);
  edpoint_free(r_pt);
  edpoint_free(sb);
  edpoint_free(ha);
  edpoint_free(sum);
  return ok;
}
