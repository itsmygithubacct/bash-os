/* SPDX-License-Identifier: MIT */
/* The value of a hexadecimal digit. */
#ifndef BASHOS_HEX_H
#define BASHOS_HEX_H

/* 0 to 15, or -1 when C is no hexadecimal digit. */
static inline int
bos_hex_value (int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
#endif
