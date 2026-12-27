/* SPDX-License-Identifier: MIT */
/* Base64 for every command: the letters, their values, one encoder, and the
   part of decoding that does not depend on what a command accepts. */
#ifndef BASHOS_BASE64_H
#define BASHOS_BASE64_H

#include "runtime.h"
#include <stddef.h>

static const char bos_base64_letters[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char bos_base64url_letters[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* A letter's value plus one; 0 for any other character. The letters that
   only one of the two alphabets has are in neither place here. */
static const unsigned char bos_base64_values[256] = {
    ['A'] = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    ['a'] = 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52,
    ['0'] = 53, 54, 55, 56, 57, 58, 59, 60, 61, 62
};

/* 0 to 63, or -1. URL: '-' and '_' are the last two letters, not '+' and '/'. */
static inline int
bos_base64_value (int c, int url)
{
    if (c == (url ? '-' : '+')) return 62;
    if (c == (url ? '_' : '/')) return 63;
    return (int) bos_base64_values[(unsigned char) c] - 1;
}

/* N bytes as text in OUT, which has room for (N + 2) / 3 * 4 + 1; returns its
   length. PAD: the last group is filled up with '='. */
BOS_SHARED size_t bos_base64_encode (const void *from, size_t n, char *out, const char *letters, int pad);

/* Decode whole groups of four letters, as far as nothing else comes between.
   Returns the number of characters used, three bytes in OUT for each four of
   them. What stops it, and what is left over, is for the caller to judge. */
BOS_SHARED size_t bos_base64_groups (const void *from, size_t n, unsigned char *out, int url);

/* Decode TEXT and pass over whatever is no letter; returns the number of
   bytes. TO_PAD: '=' ends it. OUT has room for N / 4 * 3 + 4. */
BOS_SHARED size_t bos_base64_decode_loose (const void *text, size_t n, unsigned char *out, int to_pad);

#ifdef BOS_BODIES
BOS_SHARED size_t
bos_base64_encode (const void *from, size_t n, char *out, const char *letters, int pad)
{
    const unsigned char *p = from;
    char *o = out;
    for (; n >= 3; n -= 3, p += 3) {
        unsigned v = (unsigned) p[0] << 16 | (unsigned) p[1] << 8 | p[2];
        *o++ = letters[v >> 18];
        *o++ = letters[v >> 12 & 63];
        *o++ = letters[v >> 6 & 63];
        *o++ = letters[v & 63];
    }
    if (n) {
        unsigned v = (unsigned) p[0] << 16 | (n == 2 ? (unsigned) p[1] << 8 : 0);
        *o++ = letters[v >> 18];
        *o++ = letters[v >> 12 & 63];
        if (n == 2) *o++ = letters[v >> 6 & 63];
        else if (pad) *o++ = '=';
        if (pad) *o++ = '=';
    }
    *o = '\0';
    return (size_t) (o - out);
}

BOS_SHARED size_t
bos_base64_groups (const void *from, size_t n, unsigned char *out, int url)
{
    static unsigned char values[2][256];        /* 64: not a letter */
    unsigned char *value = values[url != 0];
    const unsigned char *in = from;
    size_t i = 0;
    if (!value[0])
        for (int c = 0; c < 256; c++) {
            int v = bos_base64_value (c, url);
            value[c] = (unsigned char) (v < 0 ? 64 : v);
        }
    for (; n - i >= 4; i += 4, out += 3) {
        unsigned a = value[in[i]], b = value[in[i + 1]], c = value[in[i + 2]], d = value[in[i + 3]];
        if ((a | b | c | d) & 64) break;
        unsigned v = a << 18 | b << 12 | c << 6 | d;
        out[0] = (unsigned char) (v >> 16);
        out[1] = (unsigned char) (v >> 8);
        out[2] = (unsigned char) v;
    }
    return i;
}

BOS_SHARED size_t
bos_base64_decode_loose (const void *text, size_t n, unsigned char *out, int to_pad)
{
    const unsigned char *in = text;
    size_t made = 0;
    unsigned held = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        if (!bits) {
            size_t used = bos_base64_groups (in + i, n - i, out + made, 0);
            made += used / 4 * 3;
            if ((i += used) >= n) break;
        }
        if (in[i] == '=' && to_pad) break;
        int v = bos_base64_value (in[i], 0);
        if (v < 0) continue;
        held = held << 6 | (unsigned) v;
        if ((bits += 6) >= 8) out[made++] = (unsigned char) (held >> (bits -= 8));
    }
    return made;
}
#endif
#endif
