/* SPDX-License-Identifier: MIT */
/* ext-hash.h: the hash by which the index of an ext folder finds a name.
   Written from the description of the format in the kernel's documentation
   and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_HASH_H
#define BASHOS_EXT_HASH_H

#include "ext-fs.h"

/* COUNT words from the N bytes at NAME; what is missing is filled with the length. */
static void
xn_words (const unsigned char *name, size_t n, int plain, uint32_t *words, size_t count)
{
    uint32_t fill = (uint32_t) (n & 0xff) * 0x01010101u, word = fill;
    size_t have = 0;

    for (size_t i = 0; i < count; i++)
        words[i] = fill;
    for (size_t i = 0; i < n && i < count * 4; i++)
    {
        word = (word << 8) + (plain ? name[i] : (uint32_t) (int32_t) (signed char) name[i]);
        if (i % 4 == 3)
        {
            words[have++] = word;
            word = fill;
        }
    }
    if (have < count)
        words[have] = word;
}

/* Three rounds of MD4 with eight words. */
static void
xn_md4 (uint32_t *sum, const uint32_t *words)
{
    static const unsigned char order[3][8] = { { 0, 1, 2, 3, 4, 5, 6, 7 }, { 1, 3, 5, 7, 0, 2, 4, 6 }, { 3, 7, 2, 6, 1, 5, 0, 4 } },
                               turns[3][4] = { { 3, 7, 11, 19 }, { 3, 5, 9, 13 }, { 3, 9, 11, 15 } };
    static const uint32_t more[3] = { 0, 0x5A827999, 0x6ED9EBA1 };
    uint32_t v[4] = { sum[0], sum[1], sum[2], sum[3] };

    for (int round = 0; round < 3; round++)
        for (int i = 0; i < 8; i++)
        {
            uint32_t *to = v + (4 - i % 4) % 4, x = v[(5 - i % 4) % 4], y = v[(6 - i % 4) % 4], z = v[(7 - i % 4) % 4], mix;
            int by = turns[round][i % 4];

            mix = round == 0 ? (x & y) | (~x & z) : round == 1 ? (x & y) | (x & z) | (y & z) : x ^ y ^ z;
            mix += *to + words[order[round][i]] + more[round];
            *to = mix << by | mix >> (32 - by);
        }
    for (int i = 0; i < 4; i++)
        sum[i] += v[i];
}

/* Sixteen rounds of TEA with four words as the key. */
static void
xn_tea (uint32_t *sum, const uint32_t *words)
{
    uint32_t a = sum[0], b = sum[1], add = 0;

    for (int i = 0; i < 16; i++)
    {
        add += 0x9E3779B9;
        a += ((b << 4) + words[0]) ^ (b + add) ^ ((b >> 5) + words[1]);
        b += ((a << 4) + words[2]) ^ (a + add) ^ ((a >> 5) + words[3]);
    }
    sum[0] += a;
    sum[1] += b;
}

/* The hash that the index has for a name. KIND: 0 the old one, 1 half MD4, 2 TEA; PLAIN: the
   bytes count from 0 to 255. */
static uint32_t
xn_hash (const unsigned char *sb, const unsigned char *name, size_t n, int kind, int plain)
{
    uint32_t sum[4] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476 }, words[8], hash;

    if (!xf_is_zero (sb + SB_HASH_SEED, 16))
        for (int i = 0; i < 4; i++)
            sum[i] = xf_g32 (sb + SB_HASH_SEED + i * 4);
    if (kind == 0)
    {
        uint32_t last = 0x12A3FE2D, older = 0x37ABE8F9;

        for (size_t i = 0; i < n; i++)
        {
            uint32_t next = older + (last ^ (plain ? name[i] : (uint32_t) (int32_t) (signed char) name[i]) * 7152373u);

            if (next & 0x80000000)
                next -= 0x7FFFFFFF;
            older = last;
            last = next;
        }
        hash = last << 1;
    }
    else
    {
        size_t step = kind == 1 ? 32 : 16;

        for (size_t at = 0; at < n; at += step)
        {
            xn_words (name + at, n - at, plain, words, step / 4);
            if (kind == 1)
                xn_md4 (sum, words);
            else
                xn_tea (sum, words);
        }
        hash = sum[kind == 1];
    }
    hash &= ~1u;
    return hash == 0xFFFFFFFE ? 0xFFFFFFFC : hash;     /* that one means the end */
}

#endif
