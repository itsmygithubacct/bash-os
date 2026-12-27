/* SPDX-License-Identifier: MIT */
/* MD5 (RFC 1321) for sort -R, package file checksums and other utilities.
   Not for security. */
#ifndef BASHOS_MD5_DIGEST_H
#define BASHOS_MD5_DIGEST_H

#include <stdint.h>
#include <string.h>

typedef struct {
    uint32_t state[4];
    uint64_t length;
    unsigned char block[64];
} bos_md5;

static inline void
bos_md5_init (bos_md5 *m)
{
    m->state[0] = 0x67452301u;
    m->state[1] = 0xefcdab89u;
    m->state[2] = 0x98badcfeu;
    m->state[3] = 0x10325476u;
    m->length = 0;
}

static inline void
bos_md5_block (bos_md5 *m, const unsigned char *p)
{
    static const uint32_t sine[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
    };
    static const unsigned char turn[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
    uint32_t w[16], a = m->state[0], b = m->state[1], c = m->state[2], d = m->state[3];

    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t) p[4 * i] | (uint32_t) p[4 * i + 1] << 8
               | (uint32_t) p[4 * i + 2] << 16 | (uint32_t) p[4 * i + 3] << 24;
    /* With a constant round number the compiler can fold the word
       index, rotation count and choice of boolean function. */
#if defined (__clang__)
#pragma clang loop unroll(full)
#elif defined (__GNUC__) && __GNUC__ >= 8
#pragma GCC unroll 64
#endif
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g, s = turn[(i / 16) * 4 + i % 4];
        switch (i / 16) {
        case 0: f = (b & c) | (~b & d); g = i; break;
        case 1: f = (d & b) | (~d & c); g = (5 * i + 1) % 16; break;
        case 2: f = b ^ c ^ d; g = (3 * i + 5) % 16; break;
        default: f = c ^ (b | ~d); g = (7 * i) % 16; break;
        }
        f += a + sine[i] + w[g];
        a = d;
        d = c;
        c = b;
        b += f << s | f >> (32 - s);
    }
    m->state[0] += a;
    m->state[1] += b;
    m->state[2] += c;
    m->state[3] += d;
}

static inline void
bos_md5_add (bos_md5 *m, const void *data, size_t n)
{
    const unsigned char *p = data;
    size_t used = m->length % 64;

    m->length += n;
    if (used && n >= 64 - used) {
        memcpy (m->block + used, p, 64 - used);
        bos_md5_block (m, m->block);
        p += 64 - used;
        n -= 64 - used;
        used = 0;
    }
    while (n >= 64) {
        bos_md5_block (m, p);
        p += 64;
        n -= 64;
    }
    if (n)
        memcpy (m->block + used, p, n);
}

static inline void
bos_md5_end (bos_md5 *m, unsigned char digest[16])
{
    static const unsigned char pad[64] = { 0x80 };
    uint64_t bits = m->length * 8;
    size_t used = m->length % 64;
    unsigned char count[8];

    for (int i = 0; i < 8; i++)
        count[i] = (unsigned char) (bits >> (8 * i));
    bos_md5_add (m, pad, (used < 56 ? 56 : 120) - used);
    bos_md5_add (m, count, 8);
    for (int i = 0; i < 16; i++)
        digest[i] = (unsigned char) (m->state[i / 4] >> (8 * (i % 4)));
}

#endif
