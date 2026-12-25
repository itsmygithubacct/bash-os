/* SPDX-License-Identifier: MIT */
/* Numbers of any length for bc and dc: arithmetic as in GNU bc 1.07, and
   output in any base.  Moved here from bc.c. */
#ifndef BOS_BC_NUMBER_H
#define BOS_BC_NUMBER_H

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"

/* ------------------------------------------------------------------ *
 * Number representation                                               *
 *                                                                     *
 * A bc_num is a signed decimal with arbitrary-length digit string.    *
 * digits[0..len-1] are ASCII '0'..'9'.  The decimal point sits after  *
 * (len - scale) integer digits.  E.g. "12345" with scale=2 → 123.45.  *
 *                                                                     *
 * bc_num's are always normalized: no leading or trailing zeros except  *
 * a single '0' for zero (len=1, scale=0, sign=0).                     *
 * ------------------------------------------------------------------ */

typedef struct {
    int  sign;        /* 0 = non-negative, 1 = negative */
    char *digits;     /* malloc'd, NUL-terminated, '0'..'9' */
    int  len;         /* strlen(digits) */
    int  scale;       /* fractional digits (0..len) */
} bc_num;

static bc_num _bc_zero;
static bc_num _bc_one;

/* Forward declarations */
static double bc_to_double (const bc_num *n);
static void bc_fix_scale (bc_num *n, int scale);

/* ---- allocation / free ---- */

static bc_num
bc_alloc (int cap)
{
    bc_num n;
    n.sign = 0;
    n.digits = malloc (cap + 1);
    if (!n.digits) { n.len = 0; n.scale = 0; return n; }
    memset (n.digits, '0', cap);
    n.digits[cap] = '\0';
    n.len = 0;
    n.scale = 0;
    return n;
}

static void
bc_free (bc_num *n)
{
    if (n->digits) { free (n->digits); n->digits = NULL; }
    n->len = 0;
    n->scale = 0;
}

static bc_num
bc_dup (const bc_num *src)
{
    bc_num n;
    n.sign = src->sign;
    n.len = src->len;
    n.scale = src->scale;
    n.digits = strdup (src->digits ? src->digits : "0");
    if (!n.digits) { n.len = 0; n.scale = 0; n.sign = 0; }
    return n;
}

static bc_num
bc_from_int (long long v)
{
    bc_num n;
    if (v < 0) { n.sign = 1; v = -v; } else n.sign = 0;
    if (v < 10) {                 /* booleans, digits, small counters */
        n.digits = malloc (2);
        n.len = n.digits ? 1 : 0;
        n.scale = 0;
        if (n.digits) { n.digits[0] = (char) ('0' + v); n.digits[1] = '\0'; }
        return n;
    }
    char buf[64];
    int l = snprintf (buf, sizeof buf, "%lld", v);
    n.digits = strdup (buf);
    n.len = l;
    n.scale = 0;
    if (!n.digits) { n.len = 0; return n; }
    return n;
}

/* Read the integer part, truncating fractional digits (no sign handling). */
static long long
bc_to_ll (const bc_num *n)
{
    long long v = 0;
    for (int i = 0; i < n->len - n->scale && i < 18; i++) {
        v = v * 10 + (n->digits[i] - '0');
    }
    return v;
}

/* ---- normalisation ---- */

/* Remove leading zeros from the integer part. */
static void
bc_strip_leading (bc_num *n)
{
    int z = 0;
    int intpart = n->len - n->scale;
    while (z < intpart - 1 && n->digits[z] == '0') z++;
    if (z > 0) {
        memmove (n->digits, n->digits + z, n->len - z);
        n->len -= z;
        n->digits[n->len] = '\0';
    }
}

/* Remove trailing zeros from the fractional part. */
static void
bc_strip_trailing (bc_num *n)
{
    while (n->scale > 0 && n->digits[n->len - 1] == '0') {
        n->len--;
        n->scale--;
        n->digits[n->len] = '\0';
    }
}

static void
bc_normalize (bc_num *n)
{
    if (n->len == 0) {
        free (n->digits);
        n->digits = strdup ("0");
        n->len = 1;
        n->scale = 0;
        n->sign = 0;
        return;
    }
    bc_strip_leading (n);
    bc_strip_trailing (n);
    /* check for zero */
    if (n->len == 1 && n->digits[0] == '0') {
        n->sign = 0;
        n->scale = 0;
    }
    if (n->len == 0) {
        free (n->digits);
        n->digits = strdup ("0");
        n->len = 1;
        n->scale = 0;
        n->sign = 0;
    }
}

/* Truncate (toward zero) to at most 'scale' fractional digits.  Handles the
   case where 'scale' is smaller than the number of significant fractional
   digits available: dropping all of them yields zero.  Without this, a tiny
   product/quotient could keep a scale larger than its length, leaving a
   malformed number that bc_is_zero never recognises (series loops hang). */
static void
bc_truncate_to_scale (bc_num *n, int scale)
{
    if (scale < 0) scale = 0;
    if (n->scale <= scale) return;
    int drop = n->scale - scale;
    if (drop >= n->len) {
        /* every stored digit is below the new precision → value is 0 */
        free (n->digits);
        n->digits = strdup ("0");
        n->len = 1;
        n->scale = 0;
        n->sign = 0;
        return;
    }
    n->len -= drop;
    n->scale = scale;
    n->digits[n->len] = '\0';
}

static int
bc_is_zero (const bc_num *n)
{
    for (int i = 0; i < n->len; i++) if (n->digits[i] != '0') return 0;
    return 1;
}

/* ---- comparison ---- */

/* Compare absolute values.  Returns -1 (a<b), 0 (a==b), 1 (a>b). */
static int
bc_abs_cmp (const bc_num *a, const bc_num *b)
{
    /* Zero is stored as "0" (one integer digit), which would otherwise be
       counted as having more integer digits than a pure fraction like .5.
       Handle it explicitly so |.5| > |0| compares correctly. */
    int az = bc_is_zero (a);
    int bz = bc_is_zero (b);
    if (az || bz) {
        if (az && bz) return 0;
        return az ? -1 : 1;
    }

    int a_int = a->len - a->scale;
    int b_int = b->len - b->scale;
    if (a_int != b_int) return a_int > b_int ? 1 : -1;

    /* same number of integer digits — compare digit by digit */
    int max_len = a->len > b->len ? a->len : b->len;
    for (int i = 0; i < max_len; i++) {
        char da = (i < a->len) ? a->digits[i] : '0';
        char db = (i < b->len) ? b->digits[i] : '0';
        if (da != db) return da > db ? 1 : -1;
    }
    return 0;
}

static int
bc_cmp (const bc_num *a, const bc_num *b)
{
    if (a->sign != b->sign) return a->sign ? -1 : 1;
    int r = bc_abs_cmp (a, b);
    return a->sign ? -r : r;
}

/* ---- addition (unsigned) ---- */

static bc_num
bc_add_unsigned (const bc_num *a, const bc_num *b, int scale)
{
    /* work from the rightmost digit */
    int max_scale = a->scale > b->scale ? a->scale : b->scale;
    if (scale > max_scale) max_scale = scale;
    int a_int = a->len - a->scale;
    int b_int = b->len - b->scale;
    int max_int = a_int > b_int ? a_int : b_int;
    int total = max_int + max_scale;
    int cap = total + 2;  /* +1 for possible carry, +1 for NUL */

    bc_num r = bc_alloc (cap);
    r.len = total;
    r.scale = max_scale;

    int carry = 0;
    for (int i = total - 1; i >= 0; i--) {
        int pos_from_right = total - 1 - i;
        int da = 0, db = 0;
        /* Use simpler indexing: position from right of each number */
        int a_idx = a->len - 1 - pos_from_right + (max_scale - a->scale);
        int b_idx = b->len - 1 - pos_from_right + (max_scale - b->scale);
        if (a_idx >= 0 && a_idx < a->len) da = a->digits[a_idx] - '0';
        if (b_idx >= 0 && b_idx < b->len) db = b->digits[b_idx] - '0';
        int sum = da + db + carry;
        r.digits[i] = '0' + (sum % 10);
        carry = sum / 10;
    }

    /* if carry remains, shift right */
    if (carry) {
        memmove (r.digits + 1, r.digits, total);
        r.digits[0] = '1';
        r.len = total + 1;
        r.digits[r.len] = '\0';
        /* scale unchanged */
    } else {
        r.digits[total] = '\0';
    }
    bc_normalize (&r);
    return r;
}

/* ---- subtraction (unsigned, a >= b) ---- */

static bc_num
bc_sub_unsigned (const bc_num *a, const bc_num *b, int scale)
{
    int max_scale = a->scale > b->scale ? a->scale : b->scale;
    if (scale > max_scale) max_scale = scale;
    int a_int = a->len - a->scale;
    int max_int = a_int;  /* a >= b so a's integer part is largest */
    int total = max_int + max_scale;

    bc_num r = bc_alloc (total + 1);
    r.len = total;
    r.scale = max_scale;

    int borrow = 0;
    for (int i = total - 1; i >= 0; i--) {
        int pos_from_right = total - 1 - i;
        int a_idx = a->len - 1 - pos_from_right + (max_scale - a->scale);
        int b_idx = b->len - 1 - pos_from_right + (max_scale - b->scale);
        int da = (a_idx >= 0 && a_idx < a->len) ? a->digits[a_idx] - '0' : 0;
        int db = (b_idx >= 0 && b_idx < b->len) ? b->digits[b_idx] - '0' : 0;
        int diff = da - db - borrow;
        if (diff < 0) { diff += 10; borrow = 1; }
        else borrow = 0;
        r.digits[i] = '0' + diff;
    }
    r.digits[total] = '\0';
    bc_normalize (&r);
    return r;
}

static bc_num
bc_add (const bc_num *a, const bc_num *b, int scale)
{
    bc_num r;
    if (a->sign == b->sign) {
        r = bc_add_unsigned (a, b, scale);
        r.sign = a->sign;
    } else {
        int cmp = bc_abs_cmp (a, b);
        if (cmp >= 0) {
            r = bc_sub_unsigned (a, b, scale);
            r.sign = cmp > 0 && a->sign;
        } else {
            r = bc_sub_unsigned (b, a, scale);
            r.sign = b->sign;
        }
    }
    bc_fix_scale (&r, a->scale > b->scale ? a->scale : b->scale);
    return r;
}

static bc_num
bc_sub (const bc_num *a, const bc_num *b, int scale)
{
    bc_num r;
    if (a->sign != b->sign) {
        r = bc_add_unsigned (a, b, scale);
        r.sign = a->sign;
    } else {
        int cmp = bc_abs_cmp (a, b);
        if (cmp >= 0) {
            r = bc_sub_unsigned (a, b, scale);
            r.sign = cmp > 0 && a->sign;
        } else {
            r = bc_sub_unsigned (b, a, scale);
            r.sign = !a->sign;
        }
    }
    bc_fix_scale (&r, a->scale > b->scale ? a->scale : b->scale);
    return r;
}

/* ---- multiplication ---- */

#define BC_LIMB 1000000000u

/* The N digits at D (most significant first) as base-10^9 limbs, least
   significant first.  *COUNT receives the number of limbs. */
static uint32_t *
bc_to_limbs (const char *d, int n, int *count)
{
    int k = (n + 8) / 9;
    uint32_t *l = malloc (sizeof (uint32_t) * (size_t) (k ? k : 1));
    if (!l) return NULL;
    for (int i = 0; i < k; i++) {
        int end = n - 9 * i, start = end - 9 < 0 ? 0 : end - 9;
        uint32_t v = 0;
        for (int j = start; j < end; j++) v = v * 10 + (uint32_t) (d[j] - '0');
        l[i] = v;
    }
    *count = k;
    return l;
}

/* PROD[0..TOTAL-1] = the decimal digits of A * B (as integers), most
   significant first, exactly as the digit-at-a-time loop produces them. */
static int
bc_mul_limbs (const bc_num *a, const bc_num *b, int *prod, int total)
{
    int ka, kb;
    uint32_t *la = bc_to_limbs (a->digits, a->len, &ka);
    uint32_t *lb = bc_to_limbs (b->digits, b->len, &kb);
    uint32_t *r = calloc ((size_t) (ka + kb), sizeof (uint32_t));
    if (!la || !lb || !r) { free (la); free (lb); free (r); return 0; }
    for (int i = 0; i < ka; i++) {
        uint64_t carry = 0, x = la[i];
        if (!x) continue;
        for (int j = 0; j < kb; j++) {
            uint64_t cur = r[i + j] + x * lb[j] + carry;
            r[i + j] = (uint32_t) (cur % BC_LIMB);
            carry = cur / BC_LIMB;
        }
        r[i + kb] = (uint32_t) carry;
    }
    for (int i = 0; i < ka + kb; i++) {
        uint32_t v = r[i];
        for (int t = 0; t < 9; t++) {
            int pos = total - 1 - (9 * i + t);
            if (pos < 0) break;
            prod[pos] = (int) (v % 10);
            v /= 10;
        }
    }
    free (la); free (lb); free (r);
    return 1;
}

static bc_num
bc_mul (const bc_num *a, const bc_num *b, int scale)
{
    int result_scale = a->scale + b->scale;
    int kept_scale = a->scale > b->scale ? a->scale : b->scale;
    if (scale > kept_scale) kept_scale = scale;
    if (kept_scale > result_scale) kept_scale = result_scale;

    if (bc_is_zero (a) || bc_is_zero (b)) {
        /* a zero product has the scale any other product would */
        bc_num z = bc_dup (&_bc_zero);
        bc_fix_scale (&z, kept_scale);
        return z;
    }
    int total = a->len + b->len;

    /* temp array for digit-at-a-time multiplication */
    int *prod = calloc (total, sizeof (int));
    if (!prod) { bc_num r = bc_dup (&_bc_zero); return r; }

    if (total > 40) {
        /* Long operands: multiply nine digits at a time in base 10^9, then
           spread the product back into decimal digits. */
        if (!bc_mul_limbs (a, b, prod, total)) { free (prod); return bc_dup (&_bc_zero); }
    } else {
        for (int i = a->len - 1; i >= 0; i--) {
            int carry = 0;
            int da = a->digits[i] - '0';
            for (int j = b->len - 1; j >= 0; j--) {
                int db = b->digits[j] - '0';
                int p = da * db + prod[i + j + 1] + carry;
                prod[i + j + 1] = p % 10;
                carry = p / 10;
            }
            prod[i] += carry;
        }
    }

    /* convert to digit string.  Strip integer-position leading zeros, but
       never strip so many that fewer than result_scale digits remain — the
       representation requires len >= scale (the decimal point must land
       within the digit string), otherwise a small product becomes malformed
       (scale > len) and bc_is_zero can never recognise it. */
    int start = 0;
    int min_keep = result_scale + 1;   /* >=1 integer digit + the fraction */
    if (min_keep > total) min_keep = total;
    while (start < total - min_keep && prod[start] == 0) start++;
    int rlen = total - start;

    bc_num r = bc_alloc (rlen + 1);
    for (int i = 0; i < rlen; i++)
        r.digits[i] = '0' + prod[start + i];
    r.digits[rlen] = '\0';
    r.len = rlen;
    r.scale = result_scale;
    r.sign = (a->sign != b->sign) ? 1 : 0;

    free (prod);

    /* GNU bc keeps at least the precision of either operand, even when the
       global scale is smaller, but never more than their combined scale. */
    if (r.scale > kept_scale)
        bc_truncate_to_scale (&r, kept_scale);

    bc_normalize (&r);
    bc_fix_scale (&r, kept_scale);
    return r;
}

/* ---- division ---- */

/* Long division: a / b, producing 'scale' fractional digits in quotient. */
static bc_num
bc_div_internal (const bc_num *a, const bc_num *b, int scale)
{
    if (bc_is_zero (b)) {
        /* return zero on division by zero (caller should warn) */
        return bc_dup (&_bc_zero);
    }
    if (bc_is_zero (a)) {
        /* GNU prints a zero result as bare "0"; keep scale 0 so the single
           "0" digit stays consistent with len (no negative integer part). */
        bc_num r = bc_dup (&_bc_zero);
        r.scale = 0;
        return r;
    }
    if (scale < 0) scale = 0;

    /* Fractional divisors have leading zero digits (for example .25 is
       stored as 025).  Long division needs the divisor's integer digits
       without those zeros, otherwise one quotient digit can exceed 9. */
    const char *divisor = b->digits;
    int divisor_len = b->len;
    while (divisor_len > 1 && *divisor == '0') {
        divisor++;
        divisor_len--;
    }

    /* Build an extended dividend: a's digits + (scale + b->scale) zeros.
       Adding b->scale extra zeros compensates for the divisor's fractional
       digits so the integer long division yields a correctly-scaled result. */
    int extra = scale + b->scale;
    int ext_len = a->len + extra;
    char *dividend = malloc (ext_len + 1);
    if (!dividend) return bc_dup (&_bc_zero);
    memcpy (dividend, a->digits, a->len);
    memset (dividend + a->len, '0', extra);
    dividend[ext_len] = '\0';

    /* b's digits as a string for comparison */
    /* We'll work with a running remainder */
    char *rem = malloc (ext_len + 2);
    if (!rem) { free (dividend); return bc_dup (&_bc_zero); }
    rem[0] = '\0';

    bc_num result = bc_alloc (ext_len + 1);
    int rpos = 0;

    /* Long division: process dividend digit by digit */
    int rem_len = 0;
    for (int i = 0; i < ext_len; i++) {
        /* bring down next digit */
        rem[rem_len] = dividend[i];
        rem_len++;
        rem[rem_len] = '\0';

        /* strip leading zeros in remainder */
        int rz = 0;
        while (rz < rem_len - 1 && rem[rz] == '0') rz++;
        if (rz > 0) { memmove (rem, rem + rz, rem_len - rz); rem_len -= rz; rem[rem_len] = '\0'; }

        /* how many times does divisor go into remainder? */
        int q = 0;
        while (1) {
            /* Compare rem with the divisor's significant digits. */
            if (rem_len < divisor_len) break;
            if (rem_len == divisor_len) {
                int gt = 0, lt = 0;
                for (int k = 0; k < rem_len; k++) {
                    if (rem[k] > divisor[k]) { gt = 1; break; }
                    if (rem[k] < divisor[k]) { lt = 1; break; }
                }
                if (!gt && !lt) {
                    /* exact match: one more subtraction, then done */
                    q++;
                    rem[0] = '0'; rem[1] = '\0'; rem_len = 1;
                    break;
                }
                if (lt) break;
            }
            /* subtract b from rem */
            int borrow = 0;
            for (int k = divisor_len - 1; k >= 0; k--) {
                int rk = rem_len - (divisor_len - k);
                int dr = (rk >= 0) ? rem[rk] - '0' : 0;
                int db = divisor[k] - '0';
                int diff = dr - db - borrow;
                if (diff < 0) { diff += 10; borrow = 1; }
                else borrow = 0;
                if (rk >= 0) rem[rk] = '0' + diff;
            }
            /* handle borrow on the most significant digit */
            if (borrow) {
                for (int k = rem_len - divisor_len - 1; k >= 0; k--) {
                    if (rem[k] > '0') { rem[k]--; break; }
                    rem[k] = '9';
                }
            }
            /* re-strip leading zeros */
            rz = 0;
            while (rz < rem_len - 1 && rem[rz] == '0') rz++;
            if (rz > 0) { memmove (rem, rem + rz, rem_len - rz); rem_len -= rz; rem[rem_len] = '\0'; }
            q++;
        }
        if (rpos < ext_len) {
            result.digits[rpos++] = '0' + q;
        }
    }
    result.digits[rpos] = '\0';
    result.len = rpos;
    /* decimal point: original dividend_scale + scale fractional digits produced,
       then subtract a->scale because the decimal point in the result is offset */
    result.scale = a->scale + scale;

    /* truncate to requested scale */
    if (result.scale > scale)
        bc_truncate_to_scale (&result, scale);

    free (dividend);
    free (rem);
    bc_normalize (&result);
    return result;
}

static bc_num
bc_div (const bc_num *a, const bc_num *b, int scale)
{
    bc_num r = bc_div_internal (a, b, scale);
    r.sign = (a->sign != b->sign) ? 1 : 0;
    if (bc_is_zero (&r)) r.sign = 0;
    bc_fix_scale (&r, scale);
    return r;
}

static bc_num
bc_mod (const bc_num *a, const bc_num *b, int scale)
{
    if (bc_is_zero (b)) return bc_dup (&_bc_zero);
    /* a % b = a - trunc(a / b, scale) * b.  The quotient is truncated
       toward zero and carries the sign of a / b. */
    bc_num q = bc_div_internal (a, b, scale);
    q.sign = a->sign != b->sign && !bc_is_zero (&q);
    /* Modulo retains the full precision of quotient times divisor before
       subtraction, even though ordinary multiplication uses global scale. */
    bc_num prod = bc_mul (&q, b, q.scale + b->scale);
    bc_num r = bc_sub (a, &prod, scale);
    bc_free (&q);
    bc_free (&prod);
    int result_scale = a->scale;
    if (scale + b->scale > result_scale) result_scale = scale + b->scale;
    bc_fix_scale (&r, result_scale);
    return r;
}

/* ---- exponentiation (integer exponent) ---- */

static bc_num
bc_pow (const bc_num *base, const bc_num *exp, int scale)
{
    if (bc_is_zero (exp)) return bc_dup (&_bc_one);
    int negative = exp->sign;

    long long e = bc_to_ll (exp);
    if (e <= 0) return bc_dup (&_bc_one);
    if (bc_is_zero (base) && !negative) {
        /* GNU's raise: rscale = min(scale(base)*e, max(scale, scale(base))) */
        long long full = (long long) base->scale * e;
        int kept = base->scale > scale ? base->scale : scale;
        if (full < kept) kept = (int) full;
        bc_num z = bc_dup (&_bc_zero);
        bc_fix_scale (&z, kept);
        return z;
    }
    if (e == 1 && !negative) { bc_num r = bc_dup (base); return r; }

    bc_num result = bc_dup (&_bc_one);
    bc_num b = bc_dup (base);
    int pow_scale = scale > base->scale * (int)e ? scale : base->scale * (int)e;

    while (e > 0) {
        if (e & 1) {
            bc_num tmp = bc_mul (&result, &b, pow_scale);
            bc_free (&result);
            result = tmp;
        }
        e >>= 1;
        if (e > 0) {
            bc_num tmp = bc_mul (&b, &b, pow_scale);
            bc_free (&b);
            b = tmp;
        }
    }
    bc_free (&b);
    if (negative) {
        bc_num one = bc_dup (&_bc_one);
        bc_num reciprocal = bc_div (&one, &result, scale);
        bc_free (&one);
        bc_free (&result);
        return reciprocal;
    }
    int kept_scale = base->scale;
    if (scale > kept_scale) kept_scale = scale;
    int full_scale = base->scale * (int) bc_to_ll (exp);
    if (kept_scale > full_scale) kept_scale = full_scale;
    /* GNU truncates the power by shortening its scale and keeps the sign,
       so a negative power too small for the scale is a "-0", which prints
       as -0 and compares below zero.  Reproduce that. */
    int sign = result.sign;
    if (result.scale > kept_scale)
        bc_truncate_to_scale (&result, kept_scale);
    bc_normalize (&result);
    bc_fix_scale (&result, kept_scale);
    result.sign = sign;
    return result;
}

/* ---- sqrt (Newton's method) ---- */

static bc_num
bc_sqrt (const bc_num *n, int scale)
{
    if (n->sign) return bc_dup (&_bc_zero);  /* domain error */
    if (bc_is_zero (n)) return bc_dup (&_bc_zero);  /* sqrt(0) prints as "0" */
    if (bc_cmp (n, &_bc_one) == 0) return bc_dup (&_bc_one);
    /* GNU sqrt retains whichever precision is larger: input or scale. */
    if (n->scale > scale) scale = n->scale;

    /* Start above the root using only decimal magnitude. Converting through
       double and %.15f rounded small positive seeds to zero (and could
       overflow for large operands). ceil(digits / 2) gives a power of ten
       above sqrt(n), including when the first significant digit is fractional. */
    int first = 0;
    while (first < n->len && n->digits[first] == '0') first++;
    int magnitude = n->len - n->scale - first;
    int exponent = magnitude > 0 ? (magnitude + 1) / 2 : magnitude / 2;
    int length = (exponent < 0 ? -exponent : exponent) + 1;
    bc_num x = bc_alloc (length);
    if (!x.digits) {
        builtin_error ("out of memory");
        return bc_dup (&_bc_zero);
    }
    x.len = length;
    x.scale = exponent < 0 ? -exponent : 0;
    x.digits[exponent < 0 ? length - 1 : 0] = '1';

    /* Newton iteration: x = (x + n/x) / 2 */
    bc_num two = bc_from_int (2);
    int iter_scale = scale + 5;
    while (1) {
        bc_num q = bc_div (n, &x, iter_scale);
        bc_num s = bc_add (&x, &q, iter_scale);
        bc_num new_x = bc_div (&s, &two, iter_scale);
        bc_free (&q);
        bc_free (&s);

        /* Fixed-precision Newton steps decrease from the upper bound to
           the floor of the root. Stop before a possible rounding cycle. */
        if (bc_cmp (&new_x, &x) >= 0) {
            bc_free (&new_x);
            break;
        }
        bc_free (&x);
        x = new_x;
    }
    bc_free (&two);

    /* truncate to requested scale */
    if (x.scale > scale)
        bc_truncate_to_scale (&x, scale);
    bc_normalize (&x);
    /* GNU sqrt carries the global scale (3.0000000000, not 3). */
    bc_fix_scale (&x, scale);
    return x;
}

/* Convert bc_num to double (best-effort, for transcendental functions). */
static double
bc_to_double (const bc_num *n)
{
    double v = 0.0;
    for (int i = 0; i < n->len; i++)
        v = v * 10.0 + (n->digits[i] - '0');
    for (int i = 0; i < n->scale; i++)
        v /= 10.0;
    if (n->sign) v = -v;
    return v;
}

/* Ensure a result has at least 'scale' fractional digits (pad with zeros). */
static void
bc_pad_scale (bc_num *n, int scale)
{
    if (n->scale >= scale) return;
    int extra = scale - n->scale;
    int new_len = n->len + extra;
    n->digits = realloc (n->digits, new_len + 1);
    if (!n->digits) return;
    memset (n->digits + n->len, '0', extra);
    n->len = new_len;
    n->scale = scale;
    n->digits[new_len] = '\0';
}

/* Fix a freshly-computed result to carry exactly 'scale' fractional digits,
   the way GNU bc div/sqrt/library results do.  bc_normalize strips trailing
   zeros for clean arithmetic; this restores them so e.g. 1/2 at scale 10
   prints ".5000000000" and 6/2 prints "3.0000000000".  A zero keeps its
   scale too: GNU prints it as "0", but 0/5+1 at scale 3 is 1.000. */
static void
bc_fix_scale (bc_num *n, int scale)
{
    if (scale <= 0) return;
    bc_pad_scale (n, scale);
}

/* ---- output ------------------------------------------------------ *
 *
 * Output goes through a private buffer and reaches stdout in blocks, not a
 * putchar per digit.  The column is tracked the way GNU bc tracks it: when
 * a line reaches BC_LINE_LENGTH-1 characters a backslash-newline is
 * inserted, for numbers and strings alike, and the column runs on from one
 * printed item to the next until a newline is written.
 * ------------------------------------------------------------------ */

typedef struct {
    size_t len;
    int    col;
    int    line_size;      /* 0 disables wrapping */
    char   buf[8192];
} bc_out;

static void
bc_out_flush (bc_out *o)
{
    if (o->len)
        fwrite (o->buf, 1, o->len, stdout);   /* failures are seen by ferror */
    o->len = 0;
}

static inline void
bc_out_raw (bc_out *o, int c)
{
    if (o->len == sizeof o->buf) bc_out_flush (o);
    o->buf[o->len++] = (char) c;
}

static void
bc_out_char (bc_out *o, int c)
{
    if (c == '\n') {
        o->col = 0;
        bc_out_raw (o, '\n');
        return;
    }
    o->col++;
    if (o->line_size && o->col == o->line_size - 1) {
        bc_out_raw (o, '\\');
        bc_out_raw (o, '\n');
        o->col = 1;
    }
    bc_out_raw (o, c);
}

/* N characters without a newline among them. */
static void
bc_out_str (bc_out *o, const char *s, size_t n)
{
    if (o->line_size == 0 || o->col + n < (size_t) o->line_size - 1) {
        while (n) {
            size_t room = sizeof o->buf - o->len;
            if (room == 0) { bc_out_flush (o); continue; }
            size_t take = n < room ? n : room;
            memcpy (o->buf + o->len, s, take);
            o->len += take;
            o->col += (int) take;
            s += take;
            n -= take;
        }
        return;
    }
    while (n--) bc_out_char (o, (unsigned char) *s++);
}

/* One digit of a base above 16: a space, then the value zero-padded to the
   width of obase-1 (GNU's bc_out_long). */
static void
bc_out_long (bc_out *o, long val, int width, int space)
{
    char buf[32];
    int n = snprintf (buf, sizeof buf, "%ld", val);
    if (space) bc_out_char (o, ' ');
    for (int i = n; i < width; i++) bc_out_char (o, '0');
    bc_out_str (o, buf, (size_t) n);
}

/* Print N in base OBASE, following GNU bc's bc_out_num: zero is "0", a
   value below one has no integer digit, and a fraction gets as many digits
   as it takes for obase^k to exceed 10^scale. */
static void
bc_out_num (bc_out *o, const bc_num *n, long obase)
{
    static const char ref[] = "0123456789ABCDEF";

    if (n->sign) bc_out_char (o, '-');      /* before the zero test, as GNU does */
    if (bc_is_zero (n)) { bc_out_char (o, '0'); return; }

    int intpart = n->len - n->scale;
    const char *d = n->digits;

    if (obase == 10) {
        if (intpart > 0 && !(intpart == 1 && d[0] == '0'))
            bc_out_str (o, d, (size_t) intpart);
        if (n->scale > 0) {
            bc_out_char (o, '.');
            for (int i = intpart; i < 0; i++) bc_out_char (o, '0');
            int from = intpart > 0 ? intpart : 0;
            bc_out_str (o, d + from, (size_t) (n->len - from));
        }
        return;
    }

    int width = snprintf (NULL, 0, "%ld", obase - 1);

    /* Integer part: repeated division of base-10^9 limbs by the largest
       power of the base that fits 32 bits; each remainder gives that many
       output digits. */
    if (intpart > 0) {
        int first = 0;
        while (first < intpart && d[first] == '0') first++;
        int ilen = intpart - first;
        if (ilen > 0) {
            int nl = (ilen + 8) / 9;
            uint32_t *limb = malloc (sizeof (uint32_t) * (size_t) nl);   /* most significant first */
            uint64_t chunk = (uint64_t) obase;
            int per = 1;
            while (chunk * (uint64_t) obase <= UINT32_MAX) { chunk *= (uint64_t) obase; per++; }
            /* base 2 needs log2(10) < 4 digits per decimal digit */
            long *stack = malloc (sizeof (long) * ((size_t) ilen * 4 + (size_t) per + 1));
            if (!limb || !stack) { free (limb); free (stack); return; }
            int lead = ilen - 9 * (nl - 1), pos = first;
            for (int i = 0; i < nl; i++) {
                int take = i == 0 ? lead : 9;
                uint32_t v = 0;
                for (int t = 0; t < take; t++) v = v * 10 + (uint32_t) (d[pos++] - '0');
                limb[i] = v;
            }
            int top = 0, lo = 0;
            while (lo < nl) {
                uint64_t rem = 0;
                for (int i = lo; i < nl; i++) {
                    uint64_t cur = rem * BC_LIMB + limb[i];
                    limb[i] = (uint32_t) (cur / chunk);
                    rem = cur % chunk;
                }
                while (lo < nl && limb[lo] == 0) lo++;
                for (int t = 0; t < per; t++) {
                    stack[top++] = (long) (rem % (uint64_t) obase);
                    rem /= (uint64_t) obase;
                    if (lo == nl && rem == 0) break;   /* no padding above the top digit */
                }
            }
            while (top > 1 && stack[top - 1] == 0) top--;
            while (top > 0) {
                long digit = stack[--top];
                if (obase <= 16) bc_out_char (o, ref[digit]);
                else bc_out_long (o, digit, width, 1);
            }
            free (limb);
            free (stack);
        }
    }

    if (n->scale > 0) {
        int scale = n->scale;
        unsigned char *f = calloc ((size_t) scale, 1);
        unsigned char *t = calloc ((size_t) scale + 24, 1);   /* obase^k, little-endian */
        if (!f || !t) { free (f); free (t); return; }
        for (int i = 0; i < scale; i++) {
            int src = intpart + i;
            f[i] = src >= 0 ? (unsigned char) (d[src] - '0') : 0;
        }
        int tlen = 1, pre_space = 0;
        t[0] = 1;
        bc_out_char (o, '.');
        while (tlen <= scale) {
            long long carry = 0;
            for (int i = scale - 1; i >= 0; i--) {
                long long cur = (long long) f[i] * obase + carry;
                f[i] = (unsigned char) (cur % 10);
                carry = cur / 10;
            }
            if (obase <= 16) bc_out_char (o, ref[carry]);
            else { bc_out_long (o, (long) carry, width, pre_space); pre_space = 1; }
            carry = 0;
            for (int i = 0; i < tlen; i++) {
                long long cur = (long long) t[i] * obase + carry;
                t[i] = (unsigned char) (cur % 10);
                carry = cur / 10;
            }
            while (carry && tlen < scale + 24) {
                t[tlen++] = (unsigned char) (carry % 10);
                carry /= 10;
            }
        }
        free (f);
        free (t);
    }
}

#pragma GCC diagnostic pop
#endif
