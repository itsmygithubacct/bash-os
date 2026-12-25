/* SPDX-License-Identifier: MIT */
/* How getfattr and setfattr write names and values: names with octal escapes,
   values as text, 0x and hex digits, or 0s and base64. Written for bash-os
   from the manual pages and the observed behaviour of attr 2.5.2. */
#ifndef BASHOS_ATTR_TEXT_H
#define BASHOS_ATTR_TEXT_H

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* The kernel says ENODATA for an attribute that is not there. */
static inline const char *
attr_strerror (int err)
{
    return err == ENODATA ? "No such attribute" : strerror (err);
}

/* TEXT, LEN bytes, with a backslash and three octal digits for a line end, a
   carriage return, a backslash, a NUL and every byte in ALSO. To be freed. */
static inline char *
attr_quote (const char *text, size_t len, const char *also)
{
    char *out = xmalloc (4 * len + 1), *q = out;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char) text[i];
        if (!c || strchr ("\n\r\\", c) || strchr (also, c)) {
            *q++ = '\\';
            *q++ = (char) ('0' + (c >> 6));
            *q++ = (char) ('0' + (c >> 3 & 7));
            *q++ = (char) ('0' + (c & 7));
        } else *q++ = (char) c;
    }
    *q = 0;
    return out;
}

/* Undoes the escapes in TEXT, in place, and returns the length. With VALUE, a
   backslash also protects a quotation mark and itself. */
static inline size_t
attr_unquote (char *text, size_t len, int value)
{
    size_t n = 0;
    for (size_t i = 0; i < len; ) {
        char c = text[i++];
        if (c == '\\' && i < len && text[i] >= '0' && text[i] <= '7') {
            unsigned v = 0;
            for (int k = 0; k < 3 && i < len && text[i] >= '0' && text[i] <= '7'; k++)
                v = v * 8 + (unsigned) (text[i++] - '0');
            c = (char) (v & 0xff);
        } else if (value && c == '\\' && i < len && (text[i] == '\\' || text[i] == '"'))
            c = text[i++];
        text[n++] = c;
    }
    text[n] = 0;
    return n;
}

static inline int
attr_hex_digit (char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
           : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static inline int
attr_base64_digit (char c)
{
    return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26
           : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* Decodes the value TEXT in place; the length, or -1 for a wrong encoding. */
static inline ssize_t
attr_decode (char *text)
{
    size_t len = strlen (text), n = 0;
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        int high = -1;
        for (const char *p = text + 2; *p; p++) {
            if (isspace ((unsigned char) *p)) continue;
            int v = attr_hex_digit (*p);
            if (v < 0) return -1;
            if (high < 0) high = v;
            else { text[n++] = (char) (high << 4 | v); high = -1; }
        }
        return high < 0 ? (ssize_t) n : -1;
    }
    if (text[0] == '0' && (text[1] == 's' || text[1] == 'S')) {
        unsigned bits = 0;
        int have = 0, pad = 0;
        for (const char *p = text + 2; *p; p++) {
            if (isspace ((unsigned char) *p)) continue;
            int v = attr_base64_digit (*p);
            if (*p == '=' && have + pad >= 2) { pad++; v = 0; }
            else if (v < 0 || pad) return -1;
            else have++;
            bits = bits << 6 | (unsigned) v;
            if (have + pad < 4) continue;
            text[n++] = (char) (bits >> 16 & 0xff);
            if (pad < 2) text[n++] = (char) (bits >> 8 & 0xff);
            if (!pad) text[n++] = (char) (bits & 0xff);
            /* Nothing may follow a group that was filled up. */
            if (pad) { while (isspace ((unsigned char) p[1])) p++; if (p[1]) return -1; }
            bits = 0; have = 0; pad = 0;
        }
        return have || pad ? -1 : (ssize_t) n;
    }
    if (len >= 2 && text[0] == '"' && text[len - 1] == '"') {
        len -= 2;
        memmove (text, text + 1, len);
        text[len] = 0;
    }
    return (ssize_t) attr_unquote (text, len, 1);
}

#endif
