/* SPDX-License-Identifier: MIT */
/* plain-search.h: a regular expression that is only text is looked for as
   text, which takes a small part of the time regexec needs for a short line. */
#ifndef BASHOS_PLAIN_SEARCH_H
#define BASHOS_PLAIN_SEARCH_H
#include <string.h>

/* Whether the LEN bytes at RE mean only themselves in every syntax: ASCII, so
   that a hit can not begin inside a longer character, and no operator. */
static inline int
bos_regex_is_text (const char *re, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (!re[i] || (re[i] & 0x80) || strchr ("\\.^$*+?[](){}|", re[i])) return 0;
    return len > 0;
}

/* The first place of the NL bytes at N in the HL bytes at H, or NULL. For
   short needles, memchr plus memcmp avoids the per-call setup of some libcs'
   two-way memmem (musl), with at most NL comparisons per candidate; longer
   needles keep memmem's linear bound. */
static inline const char *
bos_text_find (const char *h, size_t hl, const char *n, size_t nl)
{
    if (nl > hl) return NULL;
    if (nl > 32) return memmem (h, hl, n, nl);
    const char *end = h + (hl - nl) + 1;
    while (h < end) {
        const char *p = memchr (h, (unsigned char) n[0], (size_t) (end - h));
        if (!p) return NULL;
        if (!memcmp (p + 1, n + 1, nl - 1)) return p;
        h = p + 1;
    }
    return NULL;
}
#endif
