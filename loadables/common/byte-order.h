/* SPDX-License-Identifier: MIT */
/* Numbers in files and packets: big-endian (be) or little-endian (le), at any
   address, whatever the machine has. */
#ifndef BASHOS_BYTE_ORDER_H
#define BASHOS_BYTE_ORDER_H

#include <stdint.h>

static inline uint16_t
bos_be16 (const void *p)
{
    const unsigned char *b = p;
    return (uint16_t) (b[0] << 8 | b[1]);
}

static inline uint32_t
bos_be32 (const void *p)
{
    const unsigned char *b = p;
    return (uint32_t) b[0] << 24 | (uint32_t) b[1] << 16 | (uint32_t) b[2] << 8 | b[3];
}

static inline uint16_t
bos_le16 (const void *p)
{
    const unsigned char *b = p;
    return (uint16_t) (b[0] | b[1] << 8);
}

static inline uint32_t
bos_le32 (const void *p)
{
    const unsigned char *b = p;
    return b[0] | (uint32_t) b[1] << 8 | (uint32_t) b[2] << 16 | (uint32_t) b[3] << 24;
}

static inline uint64_t
bos_le64 (const void *p)
{
    return bos_le32 (p) | (uint64_t) bos_le32 ((const unsigned char *) p + 4) << 32;
}

static inline void
bos_put_be16 (void *p, uint16_t v)
{
    unsigned char *b = p;
    b[0] = (unsigned char) (v >> 8);
    b[1] = (unsigned char) v;
}

static inline void
bos_put_be32 (void *p, uint32_t v)
{
    bos_put_be16 (p, (uint16_t) (v >> 16));
    bos_put_be16 ((unsigned char *) p + 2, (uint16_t) v);
}

static inline void
bos_put_le16 (void *p, uint16_t v)
{
    unsigned char *b = p;
    b[0] = (unsigned char) v;
    b[1] = (unsigned char) (v >> 8);
}

static inline void
bos_put_le32 (void *p, uint32_t v)
{
    bos_put_le16 (p, (uint16_t) v);
    bos_put_le16 ((unsigned char *) p + 2, (uint16_t) (v >> 16));
}

#endif
