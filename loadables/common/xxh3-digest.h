/* SPDX-License-Identifier: MIT */
/* XXH64, XXH3 (64 bits) and XXH128: the fast checksums that rsync agrees on.
   Written from the published description of the algorithm; the numbers below
   are its constants. The results are given as rsync puts them on the wire,
   the low half first, each in little-endian order. */
#ifndef BASHOS_XXH3_DIGEST_H
#define BASHOS_XXH3_DIGEST_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef __SSE2__
#  include <emmintrin.h>
#endif

#define XH_P32_1 0x9E3779B1U
#define XH_P32_2 0x85EBCA77U
#define XH_P32_3 0xC2B2AE3DU
#define XH_P64_1 0x9E3779B185EBCA87ULL
#define XH_P64_2 0xC2B2AE3D27D4EB4FULL
#define XH_P64_3 0x165667B19E3779F9ULL
#define XH_P64_4 0x85EBCA77C2B2AE63ULL
#define XH_P64_5 0x27D4EB2F165667C5ULL
#define XH_MX1   0x165667919E3779F9ULL
#define XH_MX2   0x9FB21C651E98DF25ULL
#define XH_SECRET 192
#define XH_STRIPES 16           /* stripes in a block: (192 - 64) / 8 */

static const unsigned char xh_secret[XH_SECRET] = {
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c,
    0xf7, 0x21, 0xad, 0x1c, 0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb,
    0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f, 0xcb, 0x79, 0xe6, 0x4e,
    0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6,
    0x81, 0x3a, 0x26, 0x4c, 0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb,
    0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3, 0x71, 0x64, 0x48, 0x97,
    0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7,
    0xc7, 0x0b, 0x4f, 0x1d, 0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31,
    0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64, 0xea, 0xc5, 0xac, 0x83,
    0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26,
    0x29, 0xd4, 0x68, 0x9e, 0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc,
    0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce, 0x45, 0xcb, 0x3a, 0x8f,
    0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e
};

typedef struct { uint64_t lo, hi; } xh_128;

typedef struct {
    uint64_t acc[8];
    unsigned char buf[256];
    size_t used;                /* bytes in buf */
    size_t stripes;             /* stripes done in the present block */
    uint64_t total;
} xh3_state;

typedef struct {
    uint64_t v[4];
    unsigned char buf[32];
    size_t used;
    uint64_t total;
} xh64_state;

static inline uint32_t
xh_r32 (const void *p)
{
    const unsigned char *b = p;
    return (uint32_t) b[0] | (uint32_t) b[1] << 8 | (uint32_t) b[2] << 16 | (uint32_t) b[3] << 24;
}

static inline uint64_t
xh_r64 (const void *p)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t v;
    memcpy (&v, p, 8);
    return v;
#else
    return xh_r32 (p) | (uint64_t) xh_r32 ((const unsigned char *) p + 4) << 32;
#endif
}

static inline uint32_t xh_rol32 (uint32_t x, int n) { return x << n | x >> (32 - n); }
static inline uint64_t xh_rol64 (uint64_t x, int n) { return x << n | x >> (64 - n); }

static inline xh_128
xh_mul128 (uint64_t a, uint64_t b)
{
    xh_128 r;
#ifdef __SIZEOF_INT128__
    __extension__ unsigned __int128 p = (unsigned __int128) a * b;
    r.lo = (uint64_t) p;
    r.hi = (uint64_t) (p >> 64);
#else
    uint64_t ll = (a & 0xffffffff) * (b & 0xffffffff), hl = (a >> 32) * (b & 0xffffffff);
    uint64_t lh = (a & 0xffffffff) * (b >> 32), hh = (a >> 32) * (b >> 32);
    uint64_t mid = (ll >> 32) + (hl & 0xffffffff) + lh;
    r.hi = (hl >> 32) + (mid >> 32) + hh;
    r.lo = mid << 32 | (ll & 0xffffffff);
#endif
    return r;
}

static inline uint64_t
xh_fold (uint64_t a, uint64_t b)
{
    xh_128 r = xh_mul128 (a, b);
    return r.lo ^ r.hi;
}

static inline uint64_t
xh_avalanche64 (uint64_t h)
{
    h ^= h >> 33; h *= XH_P64_2;
    h ^= h >> 29; h *= XH_P64_3;
    return h ^ h >> 32;
}

static inline uint64_t
xh_avalanche3 (uint64_t h)
{
    h ^= h >> 37; h *= XH_MX1;
    return h ^ h >> 32;
}

/* ----- XXH64 ----- */

static inline uint64_t
xh64_round (uint64_t acc, uint64_t in)
{
    return xh_rol64 (acc + in * XH_P64_2, 31) * XH_P64_1;
}

static void
xh64_init (xh64_state *s, uint64_t seed)
{
    memset (s, 0, sizeof *s);
    s->v[0] = seed + XH_P64_1 + XH_P64_2;
    s->v[1] = seed + XH_P64_2;
    s->v[2] = seed;
    s->v[3] = seed - XH_P64_1;
}

static void
xh64_update (xh64_state *s, const void *data, size_t n)
{
    const unsigned char *p = data;
    s->total += n;
    if (s->used) {
        size_t k = 32 - s->used;
        if (k > n)
            k = n;
        memcpy (s->buf + s->used, p, k);
        s->used += k; p += k; n -= k;
        if (s->used < 32)
            return;
        for (int i = 0; i < 4; i++)
            s->v[i] = xh64_round (s->v[i], xh_r64 (s->buf + 8 * i));
        s->used = 0;
    }
    for (; n >= 32; p += 32, n -= 32)
        for (int i = 0; i < 4; i++)
            s->v[i] = xh64_round (s->v[i], xh_r64 (p + 8 * i));
    if (n)
        memcpy (s->buf, p, n);
    s->used = n;
}

static uint64_t
xh64_final (const xh64_state *s)
{
    uint64_t h;
    const unsigned char *p = s->buf;
    size_t n = s->used;
    if (s->total >= 32) {
        h = xh_rol64 (s->v[0], 1) + xh_rol64 (s->v[1], 7) + xh_rol64 (s->v[2], 12) + xh_rol64 (s->v[3], 18);
        for (int i = 0; i < 4; i++)
            h = (h ^ xh64_round (0, s->v[i])) * XH_P64_1 + XH_P64_4;
    } else
        h = s->v[2] + XH_P64_5;
    h += s->total;
    for (; n >= 8; p += 8, n -= 8)
        h = xh_rol64 (h ^ xh64_round (0, xh_r64 (p)), 27) * XH_P64_1 + XH_P64_4;
    if (n >= 4) {
        h = xh_rol64 (h ^ (uint64_t) xh_r32 (p) * XH_P64_1, 23) * XH_P64_2 + XH_P64_3;
        p += 4; n -= 4;
    }
    for (; n; p++, n--)
        h = xh_rol64 (h ^ *p * XH_P64_5, 11) * XH_P64_1;
    return xh_avalanche64 (h);
}

/* ----- XXH3, long input ----- */

static inline void
xh3_start (uint64_t *acc)
{
    acc[0] = XH_P32_3; acc[1] = XH_P64_1; acc[2] = XH_P64_2; acc[3] = XH_P64_3;
    acc[4] = XH_P64_4; acc[5] = XH_P32_2; acc[6] = XH_P64_5; acc[7] = XH_P32_1;
}

static inline void
xh3_stripe (uint64_t *acc, const unsigned char *in, const unsigned char *sec)
{
#ifdef __SSE2__
    for (int i = 0; i < 4; i++) {
        __m128i a = _mm_loadu_si128 ((const __m128i *) (const void *) (acc + 2 * i));
        __m128i d = _mm_loadu_si128 ((const __m128i *) (const void *) (in + 16 * i));
        __m128i k = _mm_xor_si128 (d, _mm_loadu_si128 ((const __m128i *) (const void *) (sec + 16 * i)));
        __m128i m = _mm_mul_epu32 (k, _mm_shuffle_epi32 (k, _MM_SHUFFLE (0, 3, 0, 1)));
        a = _mm_add_epi64 (a, _mm_shuffle_epi32 (d, _MM_SHUFFLE (1, 0, 3, 2)));
        _mm_storeu_si128 ((__m128i *) (void *) (acc + 2 * i), _mm_add_epi64 (a, m));
    }
#else
    for (int i = 0; i < 8; i++) {
        uint64_t d = xh_r64 (in + 8 * i), k = d ^ xh_r64 (sec + 8 * i);
        acc[i ^ 1] += d;
        acc[i] += (k & 0xffffffff) * (k >> 32);
    }
#endif
}

static inline void
xh3_scramble (uint64_t *acc, const unsigned char *sec)
{
    for (int i = 0; i < 8; i++)
        acc[i] = (acc[i] ^ acc[i] >> 47 ^ xh_r64 (sec + 8 * i)) * XH_P32_1;
}

/* Take N whole stripes; *DONE counts them within a block of XH_STRIPES. */
static void
xh3_stripes (uint64_t *acc, size_t *done, const unsigned char *in, size_t n, const unsigned char *sec)
{
    while (n--) {
        xh3_stripe (acc, in, sec + 8 * *done);
        in += 64;
        if (++*done == XH_STRIPES) {
            xh3_scramble (acc, sec + XH_SECRET - 64);
            *done = 0;
        }
    }
}

static uint64_t
xh3_merge (const uint64_t *acc, const unsigned char *sec, uint64_t start)
{
    for (int i = 0; i < 4; i++)
        start += xh_fold (acc[2 * i] ^ xh_r64 (sec + 16 * i), acc[2 * i + 1] ^ xh_r64 (sec + 16 * i + 8));
    return xh_avalanche3 (start);
}

static xh_128
xh3_finish (const uint64_t *acc, const unsigned char *sec, uint64_t len)
{
    xh_128 r;
    r.lo = xh3_merge (acc, sec + 11, len * XH_P64_1);
    r.hi = xh3_merge (acc, sec + XH_SECRET - 64 - 11, ~(len * XH_P64_2));
    return r;
}

/* ----- XXH3, short input ----- */

static inline uint64_t
xh3_mix16 (const unsigned char *in, const unsigned char *sec, uint64_t seed)
{
    return xh_fold (xh_r64 (in) ^ (xh_r64 (sec) + seed), xh_r64 (in + 8) ^ (xh_r64 (sec + 8) - seed));
}

static uint64_t
xh3_short64 (const unsigned char *p, size_t n, uint64_t seed)
{
    const unsigned char *s = xh_secret;
    if (n > 128) {
        uint64_t acc = n * XH_P64_1;
        size_t i, rounds = n / 16;
        for (i = 0; i < 8; i++)
            acc += xh3_mix16 (p + 16 * i, s + 16 * i, seed);
        acc = xh_avalanche3 (acc);
        for (i = 8; i < rounds; i++)
            acc += xh3_mix16 (p + 16 * i, s + 16 * (i - 8) + 3, seed);
        return xh_avalanche3 (acc + xh3_mix16 (p + n - 16, s + 136 - 17, seed));
    }
    if (n > 16) {
        uint64_t acc = n * XH_P64_1;
        for (int i = (int) (n - 1) / 32; i >= 0; i--) {
            acc += xh3_mix16 (p + 16 * i, s + 32 * i, seed);
            acc += xh3_mix16 (p + n - 16 * (i + 1), s + 32 * i + 16, seed);
        }
        return xh_avalanche3 (acc);
    }
    if (n > 8) {
        uint64_t lo = xh_r64 (p) ^ ((xh_r64 (s + 24) ^ xh_r64 (s + 32)) + seed);
        uint64_t hi = xh_r64 (p + n - 8) ^ ((xh_r64 (s + 40) ^ xh_r64 (s + 48)) - seed);
        return xh_avalanche3 (n + __builtin_bswap64 (lo) + hi + xh_fold (lo, hi));
    }
    if (n >= 4) {
        seed ^= (uint64_t) __builtin_bswap32 ((uint32_t) seed) << 32;
        uint64_t h = (xh_r32 (p + n - 4) + ((uint64_t) xh_r32 (p) << 32))
                     ^ ((xh_r64 (s + 8) ^ xh_r64 (s + 16)) - seed);
        h ^= xh_rol64 (h, 49) ^ xh_rol64 (h, 24);
        h *= XH_MX2;
        h ^= (h >> 35) + n;
        h *= XH_MX2;
        return h ^ h >> 28;
    }
    if (n) {
        uint32_t v = (uint32_t) p[0] << 16 | (uint32_t) p[n >> 1] << 24 | p[n - 1] | (uint32_t) n << 8;
        return xh_avalanche64 (v ^ ((uint64_t) (xh_r32 (s) ^ xh_r32 (s + 4)) + seed));
    }
    return xh_avalanche64 (seed ^ xh_r64 (s + 56) ^ xh_r64 (s + 64));
}

static inline void
xh3_mix32 (xh_128 *a, const unsigned char *x, const unsigned char *y, const unsigned char *sec, uint64_t seed)
{
    a->lo += xh3_mix16 (x, sec, seed);
    a->lo ^= xh_r64 (y) + xh_r64 (y + 8);
    a->hi += xh3_mix16 (y, sec + 16, seed);
    a->hi ^= xh_r64 (x) + xh_r64 (x + 8);
}

static xh_128
xh3_short128 (const unsigned char *p, size_t n, uint64_t seed)
{
    const unsigned char *s = xh_secret;
    xh_128 r;
    if (n > 16) {
        xh_128 a = { n * XH_P64_1, 0 };
        if (n > 128) {
            size_t i;
            for (i = 0; i < 4; i++)
                xh3_mix32 (&a, p + 32 * i, p + 32 * i + 16, s + 32 * i, seed);
            a.lo = xh_avalanche3 (a.lo);
            a.hi = xh_avalanche3 (a.hi);
            for (i = 4; i < n / 32; i++)
                xh3_mix32 (&a, p + 32 * i, p + 32 * i + 16, s + 3 + 32 * (i - 4), seed);
            xh3_mix32 (&a, p + n - 16, p + n - 32, s + 136 - 17 - 16, 0 - seed);
        } else
            for (int i = (int) (n - 1) / 32; i >= 0; i--)
                xh3_mix32 (&a, p + 16 * i, p + n - 16 * (i + 1), s + 32 * i, seed);
        r.lo = xh_avalanche3 (a.lo + a.hi);
        r.hi = 0 - xh_avalanche3 (a.lo * XH_P64_1 + a.hi * XH_P64_4 + (n - seed) * XH_P64_2);
        return r;
    }
    if (n > 8) {
        uint64_t flip_lo = (xh_r64 (s + 32) ^ xh_r64 (s + 40)) - seed;
        uint64_t flip_hi = (xh_r64 (s + 48) ^ xh_r64 (s + 56)) + seed;
        uint64_t lo = xh_r64 (p), hi = xh_r64 (p + n - 8);
        xh_128 m = xh_mul128 (lo ^ hi ^ flip_lo, XH_P64_1);
        m.lo += (uint64_t) (n - 1) << 54;
        hi ^= flip_hi;
        m.hi += hi + (hi & 0xffffffff) * (uint64_t) (XH_P32_2 - 1);
        m.lo ^= __builtin_bswap64 (m.hi);
        r = xh_mul128 (m.lo, XH_P64_2);
        r.hi += m.hi * XH_P64_2;
        r.lo = xh_avalanche3 (r.lo);
        r.hi = xh_avalanche3 (r.hi);
        return r;
    }
    if (n >= 4) {
        seed ^= (uint64_t) __builtin_bswap32 ((uint32_t) seed) << 32;
        uint64_t in = xh_r32 (p) + ((uint64_t) xh_r32 (p + n - 4) << 32);
        r = xh_mul128 (in ^ ((xh_r64 (s + 16) ^ xh_r64 (s + 24)) + seed), XH_P64_1 + (n << 2));
        r.hi += r.lo << 1;
        r.lo ^= r.hi >> 3;
        r.lo ^= r.lo >> 35;
        r.lo *= XH_MX2;
        r.lo ^= r.lo >> 28;
        r.hi = xh_avalanche3 (r.hi);
        return r;
    }
    if (n) {
        uint32_t v = (uint32_t) p[0] << 16 | (uint32_t) p[n >> 1] << 24 | p[n - 1] | (uint32_t) n << 8;
        uint32_t w = xh_rol32 (__builtin_bswap32 (v), 13);
        r.lo = xh_avalanche64 (v ^ ((uint64_t) (xh_r32 (s) ^ xh_r32 (s + 4)) + seed));
        r.hi = xh_avalanche64 (w ^ ((uint64_t) (xh_r32 (s + 8) ^ xh_r32 (s + 12)) - seed));
        return r;
    }
    r.lo = xh_avalanche64 (seed ^ xh_r64 (s + 64) ^ xh_r64 (s + 72));
    r.hi = xh_avalanche64 (seed ^ xh_r64 (s + 80) ^ xh_r64 (s + 88));
    return r;
}

/* ----- whole buffers and streams ----- */

/* Both results of the long form; for short input use the functions above. */
static xh_128
xh3_long (const unsigned char *p, size_t n, uint64_t seed)
{
    unsigned char own[XH_SECRET];
    const unsigned char *sec = xh_secret;
    uint64_t acc[8];
    size_t done = 0;
    if (seed) {
        for (int i = 0; i < XH_SECRET; i += 8) {
            uint64_t v = i & 8 ? xh_r64 (xh_secret + i) - seed : xh_r64 (xh_secret + i) + seed;
            for (int k = 0; k < 8; k++)
                own[i + k] = (unsigned char) (v >> 8 * k);
        }
        sec = own;
    }
    xh3_start (acc);
    xh3_stripes (acc, &done, p, (n - 1) / 64, sec);
    xh3_stripe (acc, p + n - 64, sec + XH_SECRET - 64 - 7);
    return xh3_finish (acc, sec, n);
}

static uint64_t
xh3_sum64 (const void *p, size_t n, uint64_t seed)
{
    return n <= 240 ? xh3_short64 (p, n, seed) : xh3_long (p, n, seed).lo;
}

static xh_128
xh3_sum128 (const void *p, size_t n, uint64_t seed)
{
    return n <= 240 ? xh3_short128 (p, n, seed) : xh3_long (p, n, seed);
}

static void
xh3_init (xh3_state *s)
{
    memset (s, 0, sizeof *s);
    xh3_start (s->acc);
}

static void
xh3_update (xh3_state *s, const void *data, size_t n)
{
    const unsigned char *p = data;
    s->total += n;
    if (n <= sizeof s->buf - s->used) {
        if (n)
            memcpy (s->buf + s->used, p, n);
        s->used += n;
        return;
    }
    if (s->used) {
        size_t k = sizeof s->buf - s->used;
        memcpy (s->buf + s->used, p, k);
        p += k; n -= k;
        xh3_stripes (s->acc, &s->stripes, s->buf, 4, xh_secret);
        s->used = 0;
    }
    if (n > sizeof s->buf) {
        size_t k = (n - 1) / 64;
        xh3_stripes (s->acc, &s->stripes, p, k, xh_secret);
        p += 64 * k; n -= 64 * k;
        /* the last stripe may reach back over what was used already */
        memcpy (s->buf + sizeof s->buf - 64, p - 64, 64);
    }
    memcpy (s->buf, p, n);
    s->used = n;
}

/* The end of a stream: both halves, or with SHORT64 the 64-bit form. */
static xh_128
xh3_final (const xh3_state *s, int short64)
{
    uint64_t acc[8];
    unsigned char last[64];
    size_t done = s->stripes;
    xh_128 r = { 0, 0 };
    if (s->total <= 240) {
        if (!short64)
            return xh3_short128 (s->buf, (size_t) s->total, 0);
        r.lo = xh3_short64 (s->buf, (size_t) s->total, 0);
        return r;
    }
    memcpy (acc, s->acc, sizeof acc);
    if (s->used >= 64) {
        xh3_stripes (acc, &done, s->buf, (s->used - 1) / 64, xh_secret);
        memcpy (last, s->buf + s->used - 64, 64);
    } else {
        memcpy (last, s->buf + sizeof s->buf - (64 - s->used), 64 - s->used);
        memcpy (last + 64 - s->used, s->buf, s->used);
    }
    xh3_stripe (acc, last, xh_secret + XH_SECRET - 64 - 7);
    return xh3_finish (acc, xh_secret, s->total);
}

static inline void
xh_put64 (unsigned char *out, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        out[i] = (unsigned char) (v >> 8 * i);
}

#endif
