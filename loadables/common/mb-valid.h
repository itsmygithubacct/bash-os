/* SPDX-License-Identifier: MIT */
/* mb-valid.h — how much of a buffer is text in the current locale.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_MB_VALID_H
#define BOS_MB_VALID_H

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* The length of the part of S (LEN bytes) before the first byte that is not
   part of a character of the locale. *PARTIAL is set when what follows may
   be the start of a character that the end of S cut off. In the C locale
   every byte above 127 is invalid (musl gives those characters of its own). */
static inline size_t
bos_mb_valid (const char *s, size_t len, int *partial)
{
    size_t i = 0;
    int single = MB_CUR_MAX == 1;

    *partial = 0;
    while (i < len) {
        mbstate_t state;
        wchar_t wc;
        size_t n;
        if ((unsigned char) s[i] < 0x80) {
            i++;
            continue;
        }
        if (single)
            break;
        memset (&state, 0, sizeof state);
        n = mbrtowc (&wc, s + i, len - i, &state);
        if (n == (size_t) -1 || n == (size_t) -2) {
            *partial = n == (size_t) -2;
            break;
        }
        i += n ? n : 1;
    }
    return i;
}

#endif
