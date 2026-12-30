/* SPDX-License-Identifier: MIT */
/* json-text.h: text as JSON. " and \ get a \ in front, and what is below a
   blank becomes \u00XX; bytes from 0x80 on stay as they are. */
#ifndef BASHOS_JSON_TEXT_H
#define BASHOS_JSON_TEXT_H

#include "runtime.h"
#include <stdio.h>
#include <string.h>

enum {
    BOS_JSON_SHORT = 1,         /* \b \f \n \r \t rather than \u000a and so on */
    BOS_JSON_DEL = 2,           /* \u007f too */
    BOS_JSON_LOWER = 4          /* A to Z as a to z */
};

/* The N bytes at S. */
BOS_SHARED void bos_json_put (FILE *out, const char *s, size_t n, unsigned how);
/* The same with quotes around it, on standard output; and all of S. */
BOS_SHARED void bos_json_bytes (const char *s, size_t n, unsigned how);
BOS_SHARED void bos_json_text (const char *s, unsigned how);

#ifdef BOS_BODIES
BOS_SHARED void
bos_json_put (FILE *out, const char *s, size_t n, unsigned how)
{
    static const char from[] = "\"\\\b\f\n\r\t", to[] = "\"\\bfnrt";
    size_t start = 0, i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        int lower = (how & BOS_JSON_LOWER) && c >= 'A' && c <= 'Z';
        const char *at;
        if (c >= ' ' && c != '"' && c != '\\' && !lower && (c != 0x7f || !(how & BOS_JSON_DEL))) continue;
        if (i > start) fwrite_unlocked (s + start, 1, i - start, out);
        start = i + 1;
        if (lower) putc_unlocked (c + ('a' - 'A'), out);
        else if (c && (at = memchr (from, c, how & BOS_JSON_SHORT ? sizeof from - 1 : 2)) != NULL) {
            putc_unlocked ('\\', out);
            putc_unlocked (to[at - from], out);
        } else fprintf (out, "\\u%04x", c);
    }
    if (i > start) fwrite_unlocked (s + start, 1, i - start, out);
}

BOS_SHARED void
bos_json_bytes (const char *s, size_t n, unsigned how)
{
    putc_unlocked ('"', stdout);
    bos_json_put (stdout, s, n, how);
    putc_unlocked ('"', stdout);
}

BOS_SHARED void
bos_json_text (const char *s, unsigned how)
{
    bos_json_bytes (s, strlen (s), how);
}
#endif
#endif
