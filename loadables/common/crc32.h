/* SPDX-License-Identifier: MIT */
/* The CRC-32 of zlib, gzip, PNG and GPT (reflected, 0xEDB88320), eight bytes
   at a time. */
#ifndef BASHOS_CRC32_H
#define BASHOS_CRC32_H

#include "runtime.h"
#include <stddef.h>
#include <stdint.h>

/* CRC of what came before (0 at the start), carried on over N bytes. */
BOS_SHARED uint32_t bos_crc32 (uint32_t crc, const void *data, size_t n);

#ifdef BOS_BODIES
BOS_SHARED uint32_t
bos_crc32 (uint32_t crc, const void *data, size_t n)
{
    static uint32_t table[8][256];
    const unsigned char *p = data;
    if (!table[0][1]) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? c >> 1 ^ 0xEDB88320U : c >> 1;
            table[0][i] = c;
        }
        for (int t = 1; t < 8; t++)
            for (int i = 0; i < 256; i++)
                table[t][i] = table[t - 1][i] >> 8 ^ table[0][table[t - 1][i] & 255];
    }
    crc = ~crc;
    for (; n >= 8; n -= 8, p += 8) {
        crc ^= (uint32_t) p[0] | (uint32_t) p[1] << 8 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 24;
        crc = table[7][crc & 255] ^ table[6][crc >> 8 & 255] ^ table[5][crc >> 16 & 255] ^ table[4][crc >> 24]
            ^ table[3][p[4]] ^ table[2][p[5]] ^ table[1][p[6]] ^ table[0][p[7]];
    }
    while (n--)
        crc = crc >> 8 ^ table[0][(crc ^ *p++) & 255];
    return ~crc;
}
#endif
#endif
