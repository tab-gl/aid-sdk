/* ECDSA over NIST P-256, P-384, and P-521 in affine coordinates over
 * AidBig field arithmetic, plus RFC 6979 deterministic P-256 signing
 * (for DPoP proofs). Affine arithmetic needs one modular inverse per
 * point operation; that is slower than Jacobian coordinates but simple,
 * and verification cost is irrelevant at OIDC token rates.
 */

#include "crypto.h"
#include "curve_tables.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  AidBig *p;
  AidBig *a;
  AidBig *b;
  AidBig *gx;
  AidBig *gy;
  AidBig *n;
  size_t field_bytes;
} Curve;

static void curve_free(Curve *c) {
  if (c == NULL) return;
  aid_big_free(c->p);
  aid_big_free(c->a);
  aid_big_free(c->b);
  aid_big_free(c->gx);
  aid_big_free(c->gy);
  aid_big_free(c->n);
  free(c);
}

static Curve *curve_new(AidCurveId id) {
  const char **tab = NULL;
  size_t field_bytes = 0;
  switch (id) {
    case AID_CURVE_P256: tab = aid_p256_params; field_bytes = 32; break;
    case AID_CURVE_P384: tab = aid_p384_params; field_bytes = 48; break;
    case AID_CURVE_P521: tab = aid_p521_params; field_bytes = 66; break;
  }
  Curve *c = (Curve *)calloc(1, sizeof(Curve));
  if (c == NULL) return NULL;
  c->field_bytes = field_bytes;
  c->p = aid_big_from_hex(tab[0]);
  c->a = aid_big_from_hex(tab[1]);
  c->b = aid_big_from_hex(tab[2]);
  c->gx = aid_big_from_hex(tab[3]);
  c->gy = aid_big_from_hex(tab[4]);
  c->n = aid_big_from_hex(tab[5]);
  if (!c->p || !c->a || !c->b || !c->gx || !c->gy || !c->n) {
    curve_free(c);
    return NULL;
  }
  return c;
}

size_t aid_curve_field_bytes(AidCurveId curve) {
  switch (curve) {
    case AID_CURVE_P256: return 32;
    case AID_CURVE_P384: return 48;
    case AID_CURVE_P521: return 66;
  }
  return 32;
}

/* Field helpers (all results reduced mod p, freshly allocated). */

static AidBig *fadd(const Curve *c, const AidBig *x, const AidBig *y) {
  AidBig *sum = aid_big_add(x, y);
  if (sum == NULL) return NULL;
  AidBig *r = aid_big_mod(sum, c->p);
  aid_big_free(sum);
  return r;
}

static AidBig *fsub(const Curve *c, const AidBig *x, const AidBig *y) {
  AidBig *r = NULL;
  if (aid_big_cmp(x, y) >= 0) {
    r = aid_big_sub(x, y);
  } else {
    AidBig *t = aid_big_add(x, c->p);
    if (t != NULL) {
      r = aid_big_sub(t, y);
      aid_big_free(t);
    }
  }
  if (r != NULL) {
    AidBig *m = aid_big_mod(r, c->p);
    aid_big_free(r);
    r = m;
  }
  return r;
}

static AidBig *fmul(const Curve *c, const AidBig *x, const AidBig *y) {
  return aid_big_modmul(x, y, c->p);
}

static AidBig *finv(const Curve *c, const AidBig *x) {
  return aid_big_modinv_prime(x, c->p);
}

typedef struct {
  AidBig *x;
  AidBig *y;
  bool inf;
} Point;

static void point_free(Point *pt) {
  if (pt == NULL) return;
  aid_big_free(pt->x);
  aid_big_free(pt->y);
  free(pt);
}

static Point *point_new(AidBig *x, AidBig *y) {
  Point *pt = (Point *)malloc(sizeof(Point));
  if (pt == NULL) {
    aid_big_free(x);
    aid_big_free(y);
    return NULL;
  }
  pt->x = x;
  pt->y = y;
  pt->inf = x == NULL && y == NULL;
  return pt;
}

static Point *point_infinity(void) { return point_new(NULL, NULL); }

static Point *point_clone(const Point *pt) {
  if (pt->inf) return point_infinity();
  return point_new(aid_big_clone(pt->x), aid_big_clone(pt->y));
}

static bool point_on_curve(const Curve *c, const Point *pt) {
  if (pt->inf) return false;
  AidBig *lhs = fmul(c, pt->y, pt->y);
  AidBig *rhs1 = fmul(c, pt->x, pt->x);
  AidBig *rhs2 = fmul(c, rhs1, pt->x);
  AidBig *ax = fmul(c, c->a, pt->x);
  AidBig *sum = rhs2 ? fadd(c, rhs2, ax) : NULL;
  AidBig *rhs = sum ? fadd(c, sum, c->b) : NULL;
  bool ok = lhs && rhs && aid_big_cmp(lhs, rhs) == 0;
  aid_big_free(lhs);
  aid_big_free(rhs1);
  aid_big_free(rhs2);
  aid_big_free(ax);
  aid_big_free(sum);
  aid_big_free(rhs);
  return ok;
}

static Point *point_add(const Curve *c, const Point *p1, const Point *p2) {
  if (p1->inf) return point_clone(p2);
  if (p2->inf) return point_clone(p1);
  int cmp = aid_big_cmp(p1->x, p2->x);
  if (cmp == 0) {
    /* Same x: on-curve points are either equal (double) or inverses
     * (sum is the point at infinity). */
    if (aid_big_cmp(p1->y, p2->y) != 0) {
      return point_infinity();
    }
    /* Doubling: m = (3x^2 + a) / (2y) */
    AidBig *x2 = fmul(c, p1->x, p1->x);
    AidBig *three = aid_big_from_u64(3);
    AidBig *num1 = three ? fmul(c, three, x2) : NULL;
    AidBig *num = num1 ? fadd(c, num1, c->a) : NULL;
    AidBig *two = aid_big_from_u64(2);
    AidBig *den = two ? fmul(c, two, p1->y) : NULL;
    AidBig *den_inv = den ? finv(c, den) : NULL;
    AidBig *m = (num && den_inv) ? fmul(c, num, den_inv) : NULL;
    aid_big_free(three);
    aid_big_free(two);
    aid_big_free(x2);
    aid_big_free(num1);
    aid_big_free(num);
    aid_big_free(den);
    aid_big_free(den_inv);
    if (m == NULL) return NULL;
    AidBig *m2 = fmul(c, m, m);
    AidBig *x3 = NULL;
    if (m2) {
      AidBig *t = fsub(c, m2, p1->x);
      x3 = t ? fsub(c, t, p1->x) : NULL;
      aid_big_free(t);
    }
    AidBig *y3 = NULL;
    if (x3) {
      AidBig *t = fsub(c, p1->x, x3);
      AidBig *mt = t ? fmul(c, m, t) : NULL;
      y3 = mt ? fsub(c, mt, p1->y) : NULL;
      aid_big_free(t);
      aid_big_free(mt);
    }
    aid_big_free(m2);
    aid_big_free(m);
    if (!x3 || !y3) {
      aid_big_free(x3);
      aid_big_free(y3);
      return NULL;
    }
    return point_new(x3, y3);
  }
  /* Distinct x: m = (y2 - y1) / (x2 - x1) */
  AidBig *dy = fsub(c, p2->y, p1->y);
  AidBig *dx = fsub(c, p2->x, p1->x);
  AidBig *dx_inv = dx ? finv(c, dx) : NULL;
  AidBig *m = (dy && dx_inv) ? fmul(c, dy, dx_inv) : NULL;
  aid_big_free(dy);
  aid_big_free(dx);
  aid_big_free(dx_inv);
  if (m == NULL) return NULL;
  AidBig *m2 = fmul(c, m, m);
  AidBig *x3 = NULL;
  if (m2) {
    AidBig *t = fsub(c, m2, p1->x);
    x3 = t ? fsub(c, t, p2->x) : NULL;
    aid_big_free(t);
  }
  AidBig *y3 = NULL;
  if (x3) {
    AidBig *t = fsub(c, p1->x, x3);
    AidBig *mt = t ? fmul(c, m, t) : NULL;
    y3 = mt ? fsub(c, mt, p1->y) : NULL;
    aid_big_free(t);
    aid_big_free(mt);
  }
  aid_big_free(m2);
  aid_big_free(m);
  if (!x3 || !y3) {
    aid_big_free(x3);
    aid_big_free(y3);
    return NULL;
  }
  return point_new(x3, y3);
}

static Point *point_mul(const Curve *c, const AidBig *scalar, const Point *pt) {
  Point *result = point_infinity();
  Point *current = point_clone(pt);
  if (result == NULL || current == NULL) {
    point_free(result);
    point_free(current);
    return NULL;
  }
  size_t bits = aid_big_bit_len(scalar);
  for (size_t i = 0; i < bits; i++) {
    if (aid_big_get_bit(scalar, i)) {
      Point *next = point_add(c, result, current);
      point_free(result);
      result = next;
      if (result == NULL) break;
    }
    if (i + 1 < bits) {
      Point *dbl = point_add(c, current, current);
      point_free(current);
      current = dbl;
      if (current == NULL) break;
    }
  }
  point_free(current);
  return result;
}

bool aid_ecdsa_verify(AidCurveId curve_id, const uint8_t *pub_xy, size_t pub_len,
                      AidHashAlg hash_alg, const uint8_t *signing_input,
                      size_t signing_len, const uint8_t *sig, size_t sig_len) {
  size_t fb = aid_curve_field_bytes(curve_id);
  if (pub_len != fb * 2 || sig_len != fb * 2) return false;
  Curve *c = curve_new(curve_id);
  if (c == NULL) return false;
  uint8_t hash[64];
  aid_hash(hash_alg, signing_input, signing_len, hash);
  size_t hash_len = aid_hash_len(hash_alg);

  AidBig *qx = aid_big_from_bytes_be(pub_xy, fb);
  AidBig *qy = aid_big_from_bytes_be(pub_xy + fb, fb);
  AidBig *r = aid_big_from_bytes_be(sig, fb);
  AidBig *s = aid_big_from_bytes_be(sig + fb, fb);
  bool ok = false;
  Point *q = NULL;
  Point *g = NULL;
  Point *p1 = NULL;
  Point *p2 = NULL;
  Point *sum = NULL;
  AidBig *w = NULL;
  AidBig *u1 = NULL;
  AidBig *u2 = NULL;
  AidBig *z = NULL;
  AidBig *v = NULL;
  if (!qx || !qy || !r || !s) goto done;
  if (aid_big_cmp(qx, c->p) >= 0 || aid_big_cmp(qy, c->p) >= 0) goto done;
  if (aid_big_is_zero(r) || aid_big_cmp(r, c->n) >= 0) goto done;
  if (aid_big_is_zero(s) || aid_big_cmp(s, c->n) >= 0) goto done;
  q = point_new(qx, qy);
  qx = qy = NULL;
  if (q == NULL) goto done;
  if (!point_on_curve(c, q)) goto done;
  g = point_new(aid_big_clone(c->gx), aid_big_clone(c->gy));
  if (g == NULL) goto done;
  w = aid_big_modinv_prime(s, c->n);
  if (w == NULL) goto done;
  {
    size_t zlen = hash_len < fb ? hash_len : fb;
    AidBig *zraw = aid_big_from_bytes_be(hash, zlen);
    z = zraw ? aid_big_mod(zraw, c->n) : NULL;
    aid_big_free(zraw);
  }
  u1 = z ? aid_big_modmul(z, w, c->n) : NULL;
  u2 = aid_big_modmul(r, w, c->n);
  if (!u1 || !u2) goto done;
  p1 = point_mul(c, u1, g);
  p2 = point_mul(c, u2, q);
  if (!p1 || !p2) goto done;
  sum = point_add(c, p1, p2);
  if (sum == NULL || sum->inf) goto done;
  v = aid_big_mod(sum->x, c->n);
  ok = v != NULL && aid_big_cmp(v, r) == 0;

done:
  aid_big_free(qx);
  aid_big_free(qy);
  aid_big_free(r);
  aid_big_free(s);
  aid_big_free(w);
  aid_big_free(u1);
  aid_big_free(u2);
  aid_big_free(z);
  aid_big_free(v);
  point_free(q);
  point_free(g);
  point_free(p1);
  point_free(p2);
  point_free(sum);
  curve_free(c);
  return ok;
}

bool aid_p256_public_key(const uint8_t priv_scalar[32], uint8_t pub_xy[64]) {
  Curve *c = curve_new(AID_CURVE_P256);
  if (c == NULL) return false;
  AidBig *d = aid_big_from_bytes_be(priv_scalar, 32);
  bool ok = false;
  Point *g = NULL;
  Point *pub = NULL;
  if (d != NULL && !aid_big_is_zero(d) && aid_big_cmp(d, c->n) < 0) {
    g = point_new(aid_big_clone(c->gx), aid_big_clone(c->gy));
    pub = g ? point_mul(c, d, g) : NULL;
    if (pub != NULL && !pub->inf) {
      aid_big_to_bytes_be(pub->x, pub_xy, 32);
      aid_big_to_bytes_be(pub->y, pub_xy + 32, 32);
      ok = true;
    }
  }
  aid_big_free(d);
  point_free(g);
  point_free(pub);
  curve_free(c);
  return ok;
}

/* RFC 6979 §3.2 HMAC-DRBG instantiation for P-256/SHA-256. */
bool aid_ecdsa_p256_sign(const uint8_t priv_scalar[32],
                         const uint8_t digest[32], uint8_t sig64[64]) {
  Curve *c = curve_new(AID_CURVE_P256);
  if (c == NULL) return false;
  AidBig *d = aid_big_from_bytes_be(priv_scalar, 32);
  AidBig *z = aid_big_from_bytes_be(digest, 32);
  bool ok = false;
  Point *g = NULL;
  if (d == NULL || z == NULL || aid_big_is_zero(d) ||
      aid_big_cmp(d, c->n) >= 0) {
    goto done;
  }
  g = point_new(aid_big_clone(c->gx), aid_big_clone(c->gy));
  if (g == NULL) goto done;
  {
    AidBig *zred = aid_big_mod(z, c->n);
    aid_big_free(z);
    z = zred;
  }
  {
    uint8_t v[32], k[32];
    uint8_t buf[32 + 1 + 32 + 32];
    memset(v, 0x01, sizeof(v));
    memset(k, 0x00, sizeof(k));
    /* K = HMAC(K, V || 00 || priv || hash) */
    memcpy(buf, v, 32);
    buf[32] = 0x00;
    memcpy(buf + 33, priv_scalar, 32);
    memcpy(buf + 65, digest, 32);
    aid_hmac_sha256(k, 32, buf, sizeof(buf), k);
    aid_hmac_sha256(k, 32, v, 32, v);
    /* K = HMAC(K, V || 01 || priv || hash) */
    memcpy(buf, v, 32);
    buf[32] = 0x01;
    memcpy(buf + 33, priv_scalar, 32);
    memcpy(buf + 65, digest, 32);
    aid_hmac_sha256(k, 32, buf, sizeof(buf), k);
    aid_hmac_sha256(k, 32, v, 32, v);
    for (;;) {
      aid_hmac_sha256(k, 32, v, 32, v);
      AidBig *kk = aid_big_from_bytes_be(v, 32);
      if (kk == NULL) break;
      bool valid_k =
          !aid_big_is_zero(kk) && aid_big_cmp(kk, c->n) < 0;
      if (valid_k) {
        Point *kg = point_mul(c, kk, g);
        if (kg != NULL && !kg->inf) {
          AidBig *r = aid_big_mod(kg->x, c->n);
          AidBig *kinv = aid_big_modinv_prime(kk, c->n);
          AidBig *rpriv = r ? aid_big_modmul(r, d, c->n) : NULL;
          AidBig *sum = (z && rpriv) ? aid_big_add(z, rpriv) : NULL;
          AidBig *s = (sum && kinv) ? aid_big_modmul(sum, kinv, c->n) : NULL;
          if (r != NULL && s != NULL && !aid_big_is_zero(r) &&
              !aid_big_is_zero(s)) {
            aid_big_to_bytes_be(r, sig64, 32);
            aid_big_to_bytes_be(s, sig64 + 32, 32);
            ok = true;
          }
          aid_big_free(r);
          aid_big_free(kinv);
          aid_big_free(rpriv);
          aid_big_free(sum);
          aid_big_free(s);
        }
        point_free(kg);
      }
      aid_big_free(kk);
      if (ok) break;
      /* Generate the next candidate. */
      memcpy(buf, v, 32);
      buf[32] = 0x00;
      aid_hmac_sha256(k, 32, buf, 33, k);
      aid_hmac_sha256(k, 32, v, 32, v);
    }
  }
done:
  aid_big_free(d);
  aid_big_free(z);
  point_free(g);
  curve_free(c);
  return ok;
}
