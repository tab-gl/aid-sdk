/* Multi-precision unsigned integer arithmetic.
 *
 * Little-endian 32-bit limbs, normalized so the most significant limb is
 * non-zero (zero is one limb of value 0). Division is Knuth's Algorithm D
 * (TAOCP vol. 2, §4.3.1). All functions return heap values the caller owns
 * and must release with aid_big_free(); NULL signals allocation failure.
 */

#include "crypto.h"

#include <stdlib.h>
#include <string.h>

struct AidBig {
  uint32_t *limb;
  size_t len;
};

static AidBig *big_new(size_t limbs) {
  AidBig *big = (AidBig *)malloc(sizeof(AidBig));
  if (big == NULL) return NULL;
  big->len = limbs == 0 ? 1 : limbs;
  big->limb = (uint32_t *)calloc(big->len, sizeof(uint32_t));
  if (big->limb == NULL) {
    free(big);
    return NULL;
  }
  return big;
}

static void big_trim(AidBig *big) {
  while (big->len > 1 && big->limb[big->len - 1] == 0) {
    big->len--;
  }
}

void aid_big_free(AidBig *big) {
  if (big == NULL) return;
  free(big->limb);
  free(big);
}

AidBig *aid_big_clone(const AidBig *big) {
  if (big == NULL) return NULL;
  AidBig *copy = big_new(big->len);
  if (copy == NULL) return NULL;
  memcpy(copy->limb, big->limb, big->len * sizeof(uint32_t));
  return copy;
}

AidBig *aid_big_from_u64(uint64_t value) {
  AidBig *big = big_new(2);
  if (big == NULL) return NULL;
  big->limb[0] = (uint32_t)value;
  big->limb[1] = (uint32_t)(value >> 32);
  big_trim(big);
  return big;
}

AidBig *aid_big_from_bytes_le(const uint8_t *bytes, size_t len) {
  size_t limbs = (len + 3) / 4;
  AidBig *big = big_new(limbs == 0 ? 1 : limbs);
  if (big == NULL) return NULL;
  for (size_t i = 0; i < len; i++) {
    big->limb[i / 4] |= (uint32_t)bytes[i] << (8 * (i % 4));
  }
  big_trim(big);
  return big;
}

AidBig *aid_big_from_bytes_be(const uint8_t *bytes, size_t len) {
  size_t limbs = (len + 3) / 4;
  AidBig *big = big_new(limbs == 0 ? 1 : limbs);
  if (big == NULL) return NULL;
  for (size_t i = 0; i < len; i++) {
    size_t pos = len - 1 - i;
    big->limb[i / 4] |= (uint32_t)bytes[pos] << (8 * (i % 4));
  }
  big_trim(big);
  return big;
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

AidBig *aid_big_from_hex(const char *hex) {
  if (hex == NULL) return NULL;
  size_t hlen = strlen(hex);
  /* Optional 0x prefix. */
  if (hlen > 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
    hex += 2;
    hlen -= 2;
  }
  size_t limbs = (hlen + 7) / 8;
  AidBig *big = big_new(limbs == 0 ? 1 : limbs);
  if (big == NULL) return NULL;
  /* Fill from the least significant nibble. */
  size_t nibble = 0;
  for (size_t i = hlen; i-- > 0;) {
    int v = hex_val(hex[i]);
    if (v < 0) {
      aid_big_free(big);
      return NULL;
    }
    big->limb[nibble / 8] |= (uint32_t)v << (4 * (nibble % 8));
    nibble++;
  }
  big_trim(big);
  return big;
}

void aid_big_to_bytes_le(const AidBig *big, uint8_t *out, size_t out_len) {
  memset(out, 0, out_len);
  size_t bytes = big->len * 4;
  size_t take = bytes < out_len ? bytes : out_len;
  /* Copy from the least significant byte upward; when the value does not
   * fit, the low bytes are written (callers ensure the value fits). */
  for (size_t i = 0; i < take; i++) {
    out[i] = (uint8_t)(big->limb[i / 4] >> (8 * (i % 4)));
  }
}

void aid_big_to_bytes_be(const AidBig *big, uint8_t *out, size_t out_len) {
  memset(out, 0, out_len);
  if (out_len == 0) return;
  size_t bytes = big->len * 4;
  size_t take = bytes < out_len ? bytes : out_len;
  for (size_t k = 0; k < take; k++) {
    size_t byte_from_value = k; /* 0 = least significant */
    size_t dst = out_len - 1 - k;
    out[dst] = (uint8_t)(big->limb[byte_from_value / 4] >>
                          (8 * (byte_from_value % 4)));
  }
}

char *aid_big_to_hex(const AidBig *big) {
  static const char *digits = "0123456789abcdef";
  size_t bits = aid_big_bit_len(big);
  size_t nibbles = (bits + 3) / 4;
  if (nibbles == 0) nibbles = 1;
  char *out = (char *)malloc(nibbles + 1);
  if (out == NULL) return NULL;
  for (size_t i = 0; i < nibbles; i++) {
    size_t nib = nibbles - 1 - i;
    out[i] = digits[(big->limb[nib / 8] >> (4 * (nib % 8))) & 0xf];
  }
  out[nibbles] = '\0';
  return out;
}

int aid_big_cmp(const AidBig *a, const AidBig *b) {
  if (a->len != b->len) return a->len < b->len ? -1 : 1;
  for (size_t i = a->len; i-- > 0;) {
    if (a->limb[i] != b->limb[i]) return a->limb[i] < b->limb[i] ? -1 : 1;
  }
  return 0;
}

bool aid_big_is_zero(const AidBig *big) {
  return big->len == 1 && big->limb[0] == 0;
}

bool aid_big_is_one(const AidBig *big) {
  return big->len == 1 && big->limb[0] == 1;
}

size_t aid_big_bit_len(const AidBig *big) {
  if (aid_big_is_zero(big)) return 0;
  uint32_t top = big->limb[big->len - 1];
  size_t bits = (big->len - 1) * 32;
  while (top != 0) {
    bits++;
    top >>= 1;
  }
  return bits;
}

bool aid_big_get_bit(const AidBig *big, size_t index) {
  size_t limb = index / 32;
  if (limb >= big->len) return false;
  return (big->limb[limb] >> (index % 32)) & 1u;
}

AidBig *aid_big_add(const AidBig *a, const AidBig *b) {
  size_t len = a->len > b->len ? a->len : b->len;
  AidBig *out = big_new(len + 1);
  if (out == NULL) return NULL;
  uint64_t carry = 0;
  for (size_t i = 0; i < len; i++) {
    uint64_t cur = carry;
    if (i < a->len) cur += a->limb[i];
    if (i < b->len) cur += b->limb[i];
    out->limb[i] = (uint32_t)cur;
    carry = cur >> 32;
  }
  out->limb[len] = (uint32_t)carry;
  big_trim(out);
  return out;
}

AidBig *aid_big_sub(const AidBig *a, const AidBig *b) {
  /* Precondition: a >= b. On violation the result is 0. */
  AidBig *out = big_new(a->len);
  if (out == NULL) return NULL;
  int64_t borrow = 0;
  for (size_t i = 0; i < a->len; i++) {
    int64_t cur = (int64_t)a->limb[i] - borrow;
    if (i < b->len) cur -= (int64_t)b->limb[i];
    if (cur < 0) {
      cur += (int64_t)1 << 32;
      borrow = 1;
    } else {
      borrow = 0;
    }
    out->limb[i] = (uint32_t)cur;
  }
  big_trim(out);
  return out;
}

AidBig *aid_big_mul(const AidBig *a, const AidBig *b) {
  if (aid_big_is_zero(a) || aid_big_is_zero(b)) {
    return aid_big_from_u64(0);
  }
  AidBig *out = big_new(a->len + b->len);
  if (out == NULL) return NULL;
  for (size_t i = 0; i < a->len; i++) {
    uint64_t carry = 0;
    for (size_t j = 0; j < b->len; j++) {
      uint64_t cur = (uint64_t)out->limb[i + j] + carry +
                     (uint64_t)a->limb[i] * (uint64_t)b->limb[j];
      out->limb[i + j] = (uint32_t)cur;
      carry = cur >> 32;
    }
    size_t k = i + b->len;
    while (carry != 0) {
      uint64_t cur = (uint64_t)out->limb[k] + carry;
      out->limb[k] = (uint32_t)cur;
      carry = cur >> 32;
      k++;
    }
  }
  big_trim(out);
  return out;
}

static unsigned clz32(uint32_t v) {
  unsigned n = 0;
  for (uint32_t mask = 0x80000000u; mask != 0 && (v & mask) == 0; mask >>= 1) {
    n++;
  }
  return n;
}

/* Left shift by `shift` bits (0 <= shift < 32); result has `limbs` limbs. */
static AidBig *big_shl(const AidBig *a, unsigned shift, size_t limbs) {
  AidBig *out = big_new(limbs);
  if (out == NULL) return NULL;
  if (shift == 0) {
    size_t take = a->len < limbs ? a->len : limbs;
    memcpy(out->limb, a->limb, take * sizeof(uint32_t));
    return out;
  }
  for (size_t i = 0; i < a->len; i++) {
    if (i < limbs) {
      out->limb[i] |= a->limb[i] << shift;
    }
    if (i + 1 < limbs) {
      out->limb[i + 1] |= a->limb[i] >> (32 - shift);
    }
  }
  big_trim(out);
  return out;
}

static AidBig *big_shr(const AidBig *a, unsigned shift, size_t limbs) {
  AidBig *out = big_new(limbs);
  if (out == NULL) return NULL;
  if (shift == 0) {
    size_t take = a->len < limbs ? a->len : limbs;
    memcpy(out->limb, a->limb, take * sizeof(uint32_t));
    return out;
  }
  size_t top = a->len < limbs ? a->len : limbs;
  for (size_t ii = top; ii-- > 0;) {
    size_t i = ii;
    uint32_t low = a->limb[i] >> shift;
    uint32_t high = 0;
    if (i + 1 < a->len) {
      high = a->limb[i + 1] << (32 - shift);
    }
    out->limb[i] = low | high;
  }
  big_trim(out);
  return out;
}

static void divmod_single(const AidBig *a, uint32_t divisor, AidBig **q_out,
                          AidBig **r_out) {
  AidBig *q = big_new(a->len);
  uint64_t rem = 0;
  for (size_t i = a->len; i-- > 0;) {
    uint64_t cur = (rem << 32) | a->limb[i];
    q->limb[i] = (uint32_t)(cur / divisor);
    rem = cur % divisor;
  }
  big_trim(q);
  *q_out = q;
  *r_out = aid_big_from_u64(rem);
}

void aid_big_divmod(const AidBig *a, const AidBig *b, AidBig **q_out,
                    AidBig **r_out) {
  if (aid_big_is_zero(b)) {
    *q_out = aid_big_from_u64(0);
    *r_out = aid_big_clone(a);
    return;
  }
  int cmp = aid_big_cmp(a, b);
  if (cmp < 0) {
    *q_out = aid_big_from_u64(0);
    *r_out = aid_big_clone(a);
    return;
  }
  if (b->len == 1) {
    divmod_single(a, b->limb[0], q_out, r_out);
    return;
  }
  const size_t n = b->len;
  const size_t m = a->len - n;
  unsigned shift = clz32(b->limb[n - 1]);

  AidBig *vn = big_shl(b, shift, n);
  AidBig *un = big_shl(a, shift, a->len + 1);
  AidBig *q = big_new(m + 1);
  if (vn == NULL || un == NULL || q == NULL) {
    aid_big_free(vn);
    aid_big_free(un);
    aid_big_free(q);
    *q_out = aid_big_from_u64(0);
    *r_out = aid_big_clone(a);
    return;
  }
  /* Ensure un has exactly a->len+1 limbs for indexing below. */
  AidBig *un_full = big_shl(un, 0, a->len + 1);
  aid_big_free(un);
  un = un_full;
  if (un == NULL) {
    aid_big_free(vn);
    aid_big_free(q);
    *q_out = aid_big_from_u64(0);
    *r_out = aid_big_clone(a);
    return;
  }

  for (size_t jj = m + 1; jj-- > 0;) {
    size_t j = jj;
    uint64_t numerator =
        ((uint64_t)un->limb[j + n] << 32) | (uint64_t)un->limb[j + n - 1];
    uint64_t qhat = numerator / vn->limb[n - 1];
    uint64_t rhat = numerator % vn->limb[n - 1];
    while (qhat >= (1ULL << 32) ||
           qhat * (uint64_t)vn->limb[n - 2] >
               ((rhat << 32) | (uint64_t)un->limb[j + n - 2])) {
      qhat--;
      rhat += vn->limb[n - 1];
      if (rhat >= (1ULL << 32)) break;
    }
    /* un[j..j+n] -= qhat * vn, tracking borrow beyond 64 bits via signed
     * 128-bit-free technique: multiply-subtract limb by limb. */
    int64_t borrow = 0;
    uint64_t carry = 0;
    for (size_t i = 0; i < n; i++) {
      uint64_t p = qhat * (uint64_t)vn->limb[i] + carry;
      carry = p >> 32;
      int64_t cur = (int64_t)un->limb[j + i] - (int64_t)(uint32_t)p - borrow;
      if (cur < 0) {
        cur += (int64_t)1 << 32;
        borrow = 1;
      } else {
        borrow = 0;
      }
      un->limb[j + i] = (uint32_t)cur;
    }
    int64_t top = (int64_t)un->limb[j + n] - (int64_t)carry - borrow;
    if (top < 0) {
      un->limb[j + n] = (uint32_t)top;
      /* qhat was one too large: add vn back. */
      qhat--;
      uint64_t c = 0;
      for (size_t i = 0; i < n; i++) {
        uint64_t cur = (uint64_t)un->limb[j + i] + vn->limb[i] + c;
        un->limb[j + i] = (uint32_t)cur;
        c = cur >> 32;
      }
      un->limb[j + n] = (uint32_t)((uint64_t)un->limb[j + n] + c);
    } else {
      un->limb[j + n] = (uint32_t)top;
    }
    q->limb[j] = (uint32_t)qhat;
  }
  big_trim(q);
  AidBig *r = big_shr(un, shift, n);
  aid_big_free(vn);
  aid_big_free(un);
  *q_out = q;
  *r_out = r;
}

AidBig *aid_big_mod(const AidBig *a, const AidBig *mod) {
  AidBig *q = NULL;
  AidBig *r = NULL;
  aid_big_divmod(a, mod, &q, &r);
  aid_big_free(q);
  return r;
}

AidBig *aid_big_modmul(const AidBig *a, const AidBig *b, const AidBig *mod) {
  AidBig *prod = aid_big_mul(a, b);
  if (prod == NULL) return NULL;
  AidBig *out = aid_big_mod(prod, mod);
  aid_big_free(prod);
  return out;
}

AidBig *aid_big_modpow(const AidBig *base, const AidBig *exp,
                       const AidBig *mod) {
  if (aid_big_is_zero(mod) || aid_big_is_one(mod)) {
    return aid_big_from_u64(0);
  }
  AidBig *result = aid_big_from_u64(1);
  AidBig *current = aid_big_mod(base, mod);
  if (result == NULL || current == NULL) {
    aid_big_free(result);
    aid_big_free(current);
    return NULL;
  }
  size_t bits = aid_big_bit_len(exp);
  for (size_t i = 0; i < bits; i++) {
    if (aid_big_get_bit(exp, i)) {
      AidBig *next = aid_big_modmul(result, current, mod);
      aid_big_free(result);
      result = next;
      if (result == NULL) break;
    }
    if (i + 1 < bits) {
      AidBig *squared = aid_big_modmul(current, current, mod);
      aid_big_free(current);
      current = squared;
      if (current == NULL) break;
    }
  }
  aid_big_free(current);
  return result;
}

AidBig *aid_big_modinv_prime(const AidBig *a, const AidBig *prime) {
  if (aid_big_is_zero(a)) return NULL;
  AidBig *two = aid_big_from_u64(2);
  if (two == NULL) return NULL;
  AidBig *exp = aid_big_sub(prime, two);
  aid_big_free(two);
  if (exp == NULL) return NULL;
  AidBig *result = aid_big_modpow(a, exp, prime);
  aid_big_free(exp);
  return result;
}
