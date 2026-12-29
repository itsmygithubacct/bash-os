/* SPDX-License-Identifier: MIT */
/* Names of files for a terminal: nothing in them steers it, and their width
   is known. UTF-8 counts as text in every locale. */
#ifndef BASHOS_VISIBLE_TEXT_H
#define BASHOS_VISIBLE_TEXT_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ucs-width.h"

/* The bytes of the character at S; 0 when it is no text. */
static inline int
bos_utf8_char (const char *s, uint32_t *cp)
{
    const unsigned char *u = (const unsigned char *) s;
    int n = *u < 0x80 ? 1 : *u >= 0xc2 && *u < 0xe0 ? 2 : (*u & 0xf0) == 0xe0 ? 3 : *u >= 0xf0 && *u < 0xf5 ? 4 : 0;
    uint32_t v = n < 2 ? *u : *u & (0xffu >> (n + 1));

    for (int i = 1; i < n; i++) {
        if ((u[i] & 0xc0) != 0x80)
            return 0;
        v = v << 6 | (u[i] & 0x3f);
    }
    if ((n == 3 && v < 0x800) || (n == 4 && (v < 0x10000 || v > 0x10ffff)) || (v >= 0xd800 && v < 0xe000))
        return 0;
    *cp = v;
    return n;
}

/* The columns of CP; -1: not to be sent to a terminal. */
static inline int
bos_char_columns (uint32_t cp)
{
    if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0))
        return -1;
    int w = cp < 0x7f ? 1 : bos_wcwidth ((wchar_t) cp);
    /* in the C locale wcwidth knows none of them */
    return w >= 0 ? w : MB_CUR_MAX == 1 ? 1 : -1;
}

/* NAME with \t, ^[ or \377 for what would not show or would steer the
   terminal, in new memory. */
static inline char *
bos_visible_text (const char *name)
{
    char *text = xmalloc (4 * strlen (name) + 1), *q = text;

    while (*name) {
        const char *at;
        uint32_t cp;
        int n = bos_utf8_char (name, &cp);
        if (n == 1 && cp < 32 && (at = strchr ("\bb\nn\rr\tt", *name))) {
            *q++ = '\\';
            *q++ = at[1];
        } else if (n == 1 && (cp < 32 || cp == 127)) {
            *q++ = '^';
            *q++ = (char) (cp ^ 64);
        } else if (n && bos_char_columns (cp) >= 0) {
            memcpy (q, name, (size_t) n);
            q += n;
        } else
            for (int i = 0; i < (n ? n : 1); i++)
                q += sprintf (q, "\\%03o", (unsigned char) name[i]);
        name += n ? n : 1;
    }
    *q = '\0';
    return text;
}

/* The columns of a text that bos_visible_text made. */
static inline int
bos_text_columns (const char *s)
{
    int columns = 0;

    while (*s) {
        uint32_t cp;
        int n = bos_utf8_char (s, &cp), w = n ? bos_char_columns (cp) : 1;
        columns += w > 0 ? w : 0;
        s += n ? n : 1;
    }
    return columns;
}
#endif
