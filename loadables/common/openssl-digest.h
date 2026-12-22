/* SPDX-License-Identifier: MIT */
/* The message digests of the openssl builtin, behind one interface, with
   HMAC and the key derivations made from them. SHA-1, SHA-2 and MD5 come
   from the bundled mbed TLS and BLAKE2b from Monocypher; SHA-3, BLAKE2s,
   RIPEMD-160 and SM3 are written here from their specifications. */
#ifndef OPENSSL_DIGEST_H
#define OPENSSL_DIGEST_H

#include <stdint.h>
#include <string.h>
#include "_mbedtls_md5.h"
#include "_mbedtls_sha1.h"
#include "_mbedtls_sha256.h"
#include "_mbedtls_sha512.h"
#include "_monocypher_monocypher.h"

enum od_kind { OD_NONE, OD_MD5, OD_SHA1, OD_MD5SHA1, OD_SHA256, OD_SHA512, OD_SHA3, OD_SHAKE, OD_BLAKE2B,
               OD_BLAKE2S, OD_RIPEMD, OD_SM3 };

struct od_digest {
    const char *name;                   /* as an option and a command */
    const char *shown;                  /* before a result */
    enum od_kind kind;
    int size, block;
};

static const struct od_digest od_digests[] = {
    { "blake2b512", "BLAKE2B-512", OD_BLAKE2B, 64, 128 }, { "blake2s256", "BLAKE2S-256", OD_BLAKE2S, 32, 64 },
    { "md4", "MD4", OD_NONE, 0, 0 }, { "md5", "MD5", OD_MD5, 16, 64 },
    { "md5-sha1", "MD5-SHA1", OD_MD5SHA1, 36, 64 }, { "ripemd", "RIPEMD-160", OD_RIPEMD, 20, 64 },
    { "ripemd160", "RIPEMD-160", OD_RIPEMD, 20, 64 }, { "rmd160", "RIPEMD-160", OD_RIPEMD, 20, 64 },
    { "sha1", "SHA1", OD_SHA1, 20, 64 }, { "sha224", "SHA2-224", OD_SHA256, 28, 64 },
    { "sha256", "SHA2-256", OD_SHA256, 32, 64 }, { "sha3-224", "SHA3-224", OD_SHA3, 28, 144 },
    { "sha3-256", "SHA3-256", OD_SHA3, 32, 136 }, { "sha3-384", "SHA3-384", OD_SHA3, 48, 104 },
    { "sha3-512", "SHA3-512", OD_SHA3, 64, 72 }, { "sha384", "SHA2-384", OD_SHA512, 48, 128 },
    { "sha512", "SHA2-512", OD_SHA512, 64, 128 }, { "sha512-224", "SHA2-512/224", OD_SHA512, 28, 128 },
    { "sha512-256", "SHA2-512/256", OD_SHA512, 32, 128 }, { "shake128", "SHAKE-128", OD_SHAKE, 0, 168 },
    { "shake256", "SHAKE-256", OD_SHAKE, 0, 136 }, { "sm3", "SM3", OD_SM3, 32, 64 },
    { "ssl3-md5", "MD5", OD_MD5, 16, 64 }, { "ssl3-sha1", "SHA1", OD_SHA1, 20, 64 },
    { "whirlpool", "whirlpool", OD_NONE, 0, 0 },
    { NULL, NULL, OD_NONE, 0, 0 }
};

static const struct od_digest *
od_find (const char *name)
{
    for (const struct od_digest *d = od_digests; d->name; d++)
        if (!strcasecmp (d->name, name) || !strcasecmp (d->shown, name))
            return d;
    return NULL;
}

struct od_ctx {
    const struct od_digest *digest;
    union {
        mbedtls_md5_context md5;
        mbedtls_sha1_context sha1;
        mbedtls_sha256_context sha256;
        mbedtls_sha512_context sha512;
        crypto_blake2b_ctx blake2b;
        uint64_t lanes[25];
        uint32_t words[8];
    } u;
    mbedtls_sha1_context second;        /* of MD5-SHA1 */
    uint8_t buffer[168];
    size_t used;
    uint64_t total;
    int squeezing;
};

static uint32_t od_left (uint32_t x, int n) { n &= 31; return n ? x << n | x >> (32 - n) : x; }
static uint32_t od_le32 (const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t) p[3] << 24; }
static uint32_t od_be32 (const uint8_t *p) { return (uint32_t) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void od_put_le32 (uint8_t *p, uint32_t x) { p[0] = x, p[1] = x >> 8, p[2] = x >> 16, p[3] = x >> 24; }
static void od_put_be32 (uint8_t *p, uint32_t x) { p[3] = x, p[2] = x >> 8, p[1] = x >> 16, p[0] = x >> 24; }

/* Keccak-f[1600], FIPS 202. The round constants come from the shift register
   the standard defines them by. */
static void
od_keccak (uint64_t *a)
{
    unsigned lfsr = 1;
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        for (int x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
#define OD_D(x, before, after) d[x] = c[before] ^ (c[after] << 1 | c[after] >> 63)
        OD_D (0, 4, 1); OD_D (1, 0, 2); OD_D (2, 1, 3); OD_D (3, 2, 4); OD_D (4, 3, 0);
#undef OD_D
        /* Lane FROM turned by N goes to lane TO. */
#define OD_T(to, from, n) b[to] = (a[from] ^ d[from % 5]) << n | (a[from] ^ d[from % 5]) >> (64 - n)
        b[0] = a[0] ^ d[0];
        OD_T (10, 1, 1); OD_T (7, 10, 3); OD_T (11, 7, 6); OD_T (17, 11, 10); OD_T (18, 17, 15); OD_T (3, 18, 21);
        OD_T (5, 3, 28); OD_T (16, 5, 36); OD_T (8, 16, 45); OD_T (21, 8, 55); OD_T (24, 21, 2); OD_T (4, 24, 14);
        OD_T (15, 4, 27); OD_T (23, 15, 41); OD_T (19, 23, 56); OD_T (13, 19, 8); OD_T (12, 13, 25); OD_T (2, 12, 43);
        OD_T (20, 2, 62); OD_T (14, 20, 18); OD_T (22, 14, 39); OD_T (9, 22, 61); OD_T (6, 9, 20); OD_T (1, 6, 44);
#undef OD_T
        for (int y = 0; y < 25; y += 5) {
            a[y] = b[y] ^ (~b[y + 1] & b[y + 2]);
            a[y + 1] = b[y + 1] ^ (~b[y + 2] & b[y + 3]);
            a[y + 2] = b[y + 2] ^ (~b[y + 3] & b[y + 4]);
            a[y + 3] = b[y + 3] ^ (~b[y + 4] & b[y]);
            a[y + 4] = b[y + 4] ^ (~b[y] & b[y + 1]);
        }
        for (int j = 0; j < 7; j++) {
            if (lfsr & 1)
                a[0] ^= 1ULL << ((1 << j) - 1);
            lfsr = lfsr & 0x80 ? (lfsr << 1 ^ 0x71) & 0xff : lfsr << 1;
        }
    }
}

static void
od_sponge_in (struct od_ctx *c, const uint8_t *data, size_t n)
{
    size_t rate = c->digest->block;
    while (n) {
        if (c->used % 8 == 0 && n >= 8) {
            c->u.lanes[c->used / 8] ^= od_le32 (data) | (uint64_t) od_le32 (data + 4) << 32;
            data += 8, n -= 8;
            if ((c->used += 8) == rate) {
                od_keccak (c->u.lanes);
                c->used = 0;
            }
            continue;
        }
        n--;
        c->u.lanes[c->used / 8] ^= (uint64_t) *data++ << (c->used % 8 * 8);
        if (++c->used == rate) {
            od_keccak (c->u.lanes);
            c->used = 0;
        }
    }
}

static void
od_sponge_out (struct od_ctx *c, uint8_t *out, size_t n)
{
    size_t rate = c->digest->block;
    if (!c->squeezing) {
        c->u.lanes[c->used / 8] ^= (uint64_t) (c->digest->kind == OD_SHAKE ? 0x1f : 0x06) << (c->used % 8 * 8);
        c->u.lanes[(rate - 1) / 8] ^= 0x8000000000000000ULL;
        od_keccak (c->u.lanes);
        c->squeezing = 1;
        c->used = 0;
    }
    while (n--) {
        if (c->used == rate) {
            od_keccak (c->u.lanes);
            c->used = 0;
        }
        *out++ = c->u.lanes[c->used / 8] >> (c->used % 8 * 8);
        c->used++;
    }
}

/* RIPEMD-160: the message order and the turns of the five rounds, left and
   right. */
static void
od_ripemd_block (uint32_t *h, const uint8_t *data)
{
    static const uint8_t order[2][80] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13 },
        { 5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11 }
    };
    static const uint8_t turns[2][80] = {
        { 11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6 },
        { 8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11 }
    };
    static const uint32_t add[2][5] = {
        { 0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e }, { 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0 }
    };
    uint32_t line[2][5];
    for (int side = 0; side < 2; side++) {
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f;
            switch (side ? 4 - i / 16 : i / 16) {
            case 0: f = b ^ c ^ d; break;
            case 1: f = (b & c) | (~b & d); break;
            case 2: f = (b | ~c) ^ d; break;
            case 3: f = (b & d) | (c & ~d); break;
            default: f = b ^ (c | ~d);
            }
            uint32_t t = od_left (a + f + od_le32 (data + 4 * order[side][i]) + add[side][i / 16], turns[side][i]) + e;
            a = e, e = d, d = od_left (c, 10), c = b, b = t;
        }
        uint32_t end[5] = { a, b, c, d, e };
        memcpy (line[side], end, sizeof end);
    }
    uint32_t t = h[1] + line[0][2] + line[1][3];
    h[1] = h[2] + line[0][3] + line[1][4];
    h[2] = h[3] + line[0][4] + line[1][0];
    h[3] = h[4] + line[0][0] + line[1][1];
    h[4] = h[0] + line[0][1] + line[1][2];
    h[0] = t;
}

static void
od_sm3_block (uint32_t *h, const uint8_t *data)
{
    uint32_t w[68], v[8];
    for (int i = 0; i < 16; i++)
        w[i] = od_be32 (data + 4 * i);
    for (int i = 16; i < 68; i++) {
        uint32_t x = w[i - 16] ^ w[i - 9] ^ od_left (w[i - 3], 15);
        w[i] = x ^ od_left (x, 15) ^ od_left (x, 23) ^ od_left (w[i - 13], 7) ^ w[i - 6];
    }
    memcpy (v, h, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t turned = od_left (v[0], 12);
        uint32_t s1 = od_left (turned + v[4] + od_left (i < 16 ? 0x79cc4519 : 0x7a879d8a, i), 7), s2 = s1 ^ turned;
        uint32_t f = i < 16 ? v[0] ^ v[1] ^ v[2] : (v[0] & v[1]) | (v[0] & v[2]) | (v[1] & v[2]);
        uint32_t g = i < 16 ? v[4] ^ v[5] ^ v[6] : (v[4] & v[5]) | (~v[4] & v[6]);
        uint32_t t1 = f + v[3] + s2 + (w[i] ^ w[i + 4]), t2 = g + v[7] + s1 + w[i];
        v[3] = v[2], v[2] = od_left (v[1], 9), v[1] = v[0], v[0] = t1;
        v[7] = v[6], v[6] = od_left (v[5], 19), v[5] = v[4], v[4] = t2 ^ od_left (t2, 9) ^ od_left (t2, 17);
    }
    for (int i = 0; i < 8; i++)
        h[i] ^= v[i];
}

static const uint32_t od_blake2s_iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                           0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

static void
od_blake2s_block (uint32_t *h, const uint8_t *data, uint64_t total, int last)
{
    static const uint8_t order[10][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
        { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
        { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
        { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
        { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
    };
    static const uint8_t mix[8][4] = { { 0, 4, 8, 12 }, { 1, 5, 9, 13 }, { 2, 6, 10, 14 }, { 3, 7, 11, 15 },
                                       { 0, 5, 10, 15 }, { 1, 6, 11, 12 }, { 2, 7, 8, 13 }, { 3, 4, 9, 14 } };
    uint32_t v[16];
    memcpy (v, h, 32);
    memcpy (v + 8, od_blake2s_iv, 32);
    v[12] ^= (uint32_t) total;
    v[13] ^= (uint32_t) (total >> 32);
    if (last)
        v[14] = ~v[14];
    for (int round = 0; round < 10; round++)
        for (int i = 0; i < 8; i++) {
            uint32_t *a = v + mix[i][0], *b = v + mix[i][1], *c = v + mix[i][2], *d = v + mix[i][3];
            *a += *b + od_le32 (data + 4 * order[round][2 * i]);
            *d = od_left (*d ^ *a, 16);
            *c += *d;
            *b = od_left (*b ^ *c, 20);
            *a += *b + od_le32 (data + 4 * order[round][2 * i + 1]);
            *d = od_left (*d ^ *a, 24);
            *c += *d;
            *b = od_left (*b ^ *c, 25);
        }
    for (int i = 0; i < 8; i++)
        h[i] ^= v[i] ^ v[i + 8];
}

static void od_update (struct od_ctx *c, const void *data, size_t n);
static void od_final (struct od_ctx *c, uint8_t *out, size_t n);

static void
od_init (struct od_ctx *c, const struct od_digest *d)
{
    memset (c, 0, sizeof *c);
    c->digest = d;
    switch (d->kind) {
    case OD_MD5SHA1:
        mbedtls_sha1_init (&c->second);
        mbedtls_sha1_starts (&c->second);
        /* fall through */
    case OD_MD5:
        mbedtls_md5_init (&c->u.md5);
        mbedtls_md5_starts (&c->u.md5);
        break;
    case OD_SHA1:
        mbedtls_sha1_init (&c->u.sha1);
        mbedtls_sha1_starts (&c->u.sha1);
        break;
    case OD_SHA256:
        mbedtls_sha256_init (&c->u.sha256);
        mbedtls_sha256_starts (&c->u.sha256, 0);
        if (d->size == 28) {
            static const uint32_t start[8] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                               0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
            memcpy (c->u.sha256.MBEDTLS_PRIVATE (state), start, sizeof start);
        }
        break;
    case OD_SHA512:
        mbedtls_sha512_init (&c->u.sha512);
        mbedtls_sha512_starts (&c->u.sha512, d->size == 48);
        if (d->size < 48) {
            /* FIPS 180-4, 5.3.6: the start of SHA-512/t is itself a digest. */
            uint8_t first[64];
            const char *name = d->size == 28 ? "SHA-512/224" : "SHA-512/256";
            for (int i = 0; i < 8; i++)
                c->u.sha512.MBEDTLS_PRIVATE (state)[i] ^= 0xa5a5a5a5a5a5a5a5ULL;
            mbedtls_sha512_update (&c->u.sha512, (const uint8_t *) name, strlen (name));
            mbedtls_sha512_finish (&c->u.sha512, first);
            mbedtls_sha512_starts (&c->u.sha512, 0);
            for (int i = 0; i < 8; i++)
                c->u.sha512.MBEDTLS_PRIVATE (state)[i] =
                    (uint64_t) od_be32 (first + 8 * i) << 32 | od_be32 (first + 8 * i + 4);
        }
        break;
    case OD_BLAKE2B:
        crypto_blake2b_init (&c->u.blake2b, 64);
        break;
    case OD_BLAKE2S:
        memcpy (c->u.words, od_blake2s_iv, sizeof od_blake2s_iv);
        c->u.words[0] ^= 0x01010020;
        break;
    case OD_RIPEMD: {
        static const uint32_t start[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
        memcpy (c->u.words, start, sizeof start);
        break;
    }
    case OD_SM3: {
        static const uint32_t start[8] = { 0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
                                           0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e };
        memcpy (c->u.words, start, sizeof start);
        break;
    }
    default:
        break;
    }
}

static void
od_block (struct od_ctx *c, const uint8_t *data)
{
    if (c->digest->kind == OD_RIPEMD)
        od_ripemd_block (c->u.words, data);
    else if (c->digest->kind == OD_SM3)
        od_sm3_block (c->u.words, data);
    else
        od_blake2s_block (c->u.words, data, c->total, 0);
}

static void
od_update (struct od_ctx *c, const void *from, size_t n)
{
    const uint8_t *data = from;
    if (!n)
        return;
    switch (c->digest->kind) {
    case OD_MD5SHA1:
        mbedtls_sha1_update (&c->second, data, n);
        /* fall through */
    case OD_MD5:
        mbedtls_md5_update (&c->u.md5, data, n);
        return;
    case OD_SHA1:
        mbedtls_sha1_update (&c->u.sha1, data, n);
        return;
    case OD_SHA256:
        mbedtls_sha256_update (&c->u.sha256, data, n);
        return;
    case OD_SHA512:
        mbedtls_sha512_update (&c->u.sha512, data, n);
        return;
    case OD_BLAKE2B:
        crypto_blake2b_update (&c->u.blake2b, data, n);
        return;
    case OD_SHA3:
    case OD_SHAKE:
        od_sponge_in (c, data, n);
        return;
    default:
        break;
    }
    /* A full block waits until more comes: BLAKE2 marks the last one. */
    while (n) {
        if (c->used == 64) {
            od_block (c, c->buffer);
            c->used = 0;
        }
        size_t take = 64 - c->used < n ? 64 - c->used : n;
        memcpy (c->buffer + c->used, data, take);
        c->used += take;
        c->total += take;
        data += take;
        n -= take;
    }
}

/* The digest; N counts for those of any length only. */
static void
od_final (struct od_ctx *c, uint8_t *out, size_t n)
{
    uint8_t whole[64];
    int size = c->digest->size;
    switch (c->digest->kind) {
    case OD_MD5SHA1:
        mbedtls_md5_finish (&c->u.md5, out);
        mbedtls_sha1_finish (&c->second, out + 16);
        return;
    case OD_MD5:
        mbedtls_md5_finish (&c->u.md5, out);
        return;
    case OD_SHA1:
        mbedtls_sha1_finish (&c->u.sha1, out);
        return;
    case OD_SHA256:
        mbedtls_sha256_finish (&c->u.sha256, whole);
        break;
    case OD_SHA512:
        mbedtls_sha512_finish (&c->u.sha512, whole);
        break;
    case OD_BLAKE2B:
        crypto_blake2b_final (&c->u.blake2b, out);
        return;
    case OD_SHA3:
        od_sponge_out (c, out, size);
        return;
    case OD_SHAKE:
        od_sponge_out (c, out, n);
        return;
    case OD_BLAKE2S:
        memset (c->buffer + c->used, 0, 64 - c->used);
        od_blake2s_block (c->u.words, c->buffer, c->total, 1);
        for (int i = 0; i < 8; i++)
            od_put_le32 (whole + 4 * i, c->u.words[i]);
        break;
    default: {
        uint64_t bits = c->total * 8;
        int big = c->digest->kind == OD_SM3;
        if (c->used == 64) {
            od_block (c, c->buffer);
            c->used = 0;
        }
        c->buffer[c->used++] = 0x80;
        if (c->used > 56) {
            memset (c->buffer + c->used, 0, 64 - c->used);
            od_block (c, c->buffer);
            c->used = 0;
        }
        memset (c->buffer + c->used, 0, 56 - c->used);
        if (big) {
            od_put_be32 (c->buffer + 56, bits >> 32);
            od_put_be32 (c->buffer + 60, bits);
        } else {
            od_put_le32 (c->buffer + 56, bits);
            od_put_le32 (c->buffer + 60, bits >> 32);
        }
        od_block (c, c->buffer);
        for (int i = 0; i < size / 4; i++)
            if (big)
                od_put_be32 (whole + 4 * i, c->u.words[i]);
            else
                od_put_le32 (whole + 4 * i, c->u.words[i]);
    }
    }
    memcpy (out, whole, size);
}

/* ---- HMAC, RFC 2104 ---- */

struct od_hmac { struct od_ctx inner, outer, inner_start, outer_start; };

static void
od_hmac_key (struct od_hmac *h, const struct od_digest *d, const uint8_t *key, size_t n)
{
    uint8_t block[168] = { 0 }, pad[168];
    if (n > (size_t) d->block) {
        struct od_ctx c;
        od_init (&c, d);
        od_update (&c, key, n);
        od_final (&c, block, 0);
    } else if (n)
        memcpy (block, key, n);
    for (int side = 0; side < 2; side++) {
        for (int i = 0; i < d->block; i++)
            pad[i] = block[i] ^ (side ? 0x5c : 0x36);
        struct od_ctx *start = side ? &h->outer_start : &h->inner_start;
        od_init (start, d);
        od_update (start, pad, d->block);
    }
    h->inner = h->inner_start;
}

static void
od_hmac_final (struct od_hmac *h, uint8_t *out)
{
    uint8_t first[64];
    od_final (&h->inner, first, 0);
    h->outer = h->outer_start;
    od_update (&h->outer, first, h->outer.digest->size);
    od_final (&h->outer, out, 0);
    h->inner = h->inner_start;
}

static void
od_pbkdf2 (const struct od_digest *d, const void *pass, size_t n_pass, const uint8_t *salt, size_t n_salt,
           long rounds, uint8_t *out, size_t n)
{
    struct od_hmac h;
    od_hmac_key (&h, d, pass, n_pass);
    for (uint32_t block = 1; n; block++) {
        uint8_t u[64], sum[64], number[4];
        od_put_be32 (number, block);
        od_update (&h.inner, salt, n_salt);
        od_update (&h.inner, number, 4);
        od_hmac_final (&h, u);
        memcpy (sum, u, d->size);
        for (long i = 1; i < rounds; i++) {
            od_update (&h.inner, u, d->size);
            od_hmac_final (&h, u);
            for (int k = 0; k < d->size; k++)
                sum[k] ^= u[k];
        }
        size_t take = n < (size_t) d->size ? n : (size_t) d->size;
        memcpy (out, sum, take);
        out += take;
        n -= take;
    }
}

/* HKDF, RFC 5869. */
static void
od_hkdf (const struct od_digest *d, const uint8_t *key, size_t n_key, const uint8_t *salt, size_t n_salt,
         const uint8_t *info, size_t n_info, uint8_t *out, size_t n)
{
    struct od_hmac h;
    uint8_t mid[64], last[64], none[64] = { 0 };
    od_hmac_key (&h, d, n_salt ? salt : none, n_salt ? n_salt : (size_t) d->size);
    od_update (&h.inner, key, n_key);
    od_hmac_final (&h, mid);
    od_hmac_key (&h, d, mid, d->size);
    for (uint8_t block = 1; n; block++) {
        if (block > 1)
            od_update (&h.inner, last, d->size);
        od_update (&h.inner, info, n_info);
        od_update (&h.inner, &block, 1);
        od_hmac_final (&h, last);
        size_t take = n < (size_t) d->size ? n : (size_t) d->size;
        memcpy (out, last, take);
        out += take;
        n -= take;
    }
}

/* The older derivation of `openssl enc': each part is the digest of the part
   before, the password and the salt. */
static void
od_bytes_to_key (const struct od_digest *d, const void *pass, size_t n_pass, const uint8_t *salt, size_t n_salt,
                 uint8_t *out, size_t n)
{
    uint8_t last[64];
    for (int first = 1; n; first = 0) {
        struct od_ctx c;
        od_init (&c, d);
        if (!first)
            od_update (&c, last, d->size);
        od_update (&c, pass, n_pass);
        od_update (&c, salt, n_salt);
        od_final (&c, last, 0);
        size_t take = n < (size_t) d->size ? n : (size_t) d->size;
        memcpy (out, last, take);
        out += take;
        n -= take;
    }
}

#endif
