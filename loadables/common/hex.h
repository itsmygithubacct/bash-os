/* SPDX-License-Identifier: MIT */
/* Hexadecimal text and the bytes that it stands for. */
#ifndef BASHOS_HEX_H
#define BASHOS_HEX_H

#include "runtime.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 0 to 15, or -1 when C is no hexadecimal digit. */
static inline int
bos_hex_value (int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* The N bytes at DATA as 2 * N digits, without a NUL. */
static inline void
bos_hex_digits (const void *data, size_t n, char *out)
{
    const unsigned char *in = data;
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = "0123456789abcdef"[in[i] >> 4];
        out[2 * i + 1] = "0123456789abcdef"[in[i] & 15];
    }
}

/* The same as a string. */
static inline void
bos_hex_text (const void *data, size_t n, char *out)
{
    bos_hex_digits (data, n, out);
    out[2 * n] = '\0';
}

/* The bytes of HEX, which may have blanks, tabs and line ends in it. Returns how
   many, or -1 for another character, half a byte or more than ROOM bytes. */
BOS_SHARED int bos_hex_decode (const char *hex, unsigned char *out, size_t room);
/* The same for HEX that has nothing else in it. */
BOS_SHARED int bos_hex_strict (const char *hex, unsigned char *out, size_t room);
/* The bytes of HEX, which has nothing else in it, with a NUL behind them, or NULL. */
BOS_SHARED unsigned char *bos_hex_bytes (const char *hex, size_t *n);
/* Write the N bytes at DATA as digits. */
BOS_SHARED void bos_hex_print (FILE *out, const void *data, size_t n);

#ifdef BOS_BODIES
static int
bos_hex_read (const char *hex, unsigned char *out, size_t room, const char *skip)
{
    size_t n = 0;
    int high = -1;
    for (; *hex; hex++) {
        if (strchr (skip, *hex)) continue;
        int v = bos_hex_value ((unsigned char) *hex);
        if (v < 0) return -1;
        if (high < 0) { high = v; continue; }
        if (n >= room) return -1;
        out[n++] = (unsigned char) (high << 4 | v);
        high = -1;
    }
    return high < 0 ? (int) n : -1;
}

BOS_SHARED int
bos_hex_decode (const char *hex, unsigned char *out, size_t room)
{
    return bos_hex_read (hex, out, room, " \t\n\r");
}

BOS_SHARED int
bos_hex_strict (const char *hex, unsigned char *out, size_t room)
{
    return bos_hex_read (hex, out, room, "");
}

BOS_SHARED unsigned char *
bos_hex_bytes (const char *hex, size_t *n)
{
    size_t digits = strlen (hex);
    unsigned char *out = digits % 2 ? NULL : malloc (digits / 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < digits / 2; i++) {
        int high = bos_hex_value (hex[2 * i]), low = bos_hex_value (hex[2 * i + 1]);
        if (high < 0 || low < 0) { free (out); return NULL; }
        out[i] = (unsigned char) (high << 4 | low);
    }
    out[digits / 2] = '\0';
    *n = digits / 2;
    return out;
}

BOS_SHARED void
bos_hex_print (FILE *out, const void *data, size_t n)
{
    char text[4096];
    for (const unsigned char *p = data; n;) {
        size_t part = n < sizeof text / 2 ? n : sizeof text / 2;
        bos_hex_digits (p, part, text);
        fwrite (text, 1, 2 * part, out);
        p += part;
        n -= part;
    }
}
#endif

#endif
