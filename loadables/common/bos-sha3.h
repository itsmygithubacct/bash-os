/* SPDX-License-Identifier: MIT */
/* FIPS 202 sponge shared by openssl and sqlite3. Zero-initialize the
   state, set the byte rate and set shake only for SHAKE output. */
#ifndef BOS_SHA3_H
#define BOS_SHA3_H
#include <stddef.h>
#include <stdint.h>

struct bos_sponge {
    uint64_t lanes[25];
    size_t used, rate;
    int shake, squeezing;
};

static uint32_t bos_sponge_le32 (const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t) p[3] << 24; }

/* Keccak-f[1600], FIPS 202. The round constants come from the shift register
   the standard defines them by. */
static void
bos_keccak (uint64_t *a)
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
bos_sponge_in (struct bos_sponge *c, const uint8_t *data, size_t n)
{
    size_t rate = c->rate;
    while (n) {
        if (c->used % 8 == 0 && n >= 8) {
            c->lanes[c->used / 8] ^= bos_sponge_le32 (data) | (uint64_t) bos_sponge_le32 (data + 4) << 32;
            data += 8, n -= 8;
            if ((c->used += 8) == rate) {
                bos_keccak (c->lanes);
                c->used = 0;
            }
            continue;
        }
        n--;
        c->lanes[c->used / 8] ^= (uint64_t) *data++ << (c->used % 8 * 8);
        if (++c->used == rate) {
            bos_keccak (c->lanes);
            c->used = 0;
        }
    }
}

static void
bos_sponge_out (struct bos_sponge *c, uint8_t *out, size_t n)
{
    size_t rate = c->rate;
    if (!c->squeezing) {
        c->lanes[c->used / 8] ^= (uint64_t) (c->shake ? 0x1f : 0x06) << (c->used % 8 * 8);
        c->lanes[(rate - 1) / 8] ^= 0x8000000000000000ULL;
        bos_keccak (c->lanes);
        c->squeezing = 1;
        c->used = 0;
    }
    while (n--) {
        if (c->used == rate) {
            bos_keccak (c->lanes);
            c->used = 0;
        }
        *out++ = c->lanes[c->used / 8] >> (c->used % 8 * 8);
        c->used++;
    }
}

#endif
