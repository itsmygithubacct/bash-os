/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_XZ_NAME_H
#define BASHOS_XZ_NAME_H
#include <limits.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#define xz_shown(name) xz_mask((name), (char[PATH_MAX + 1]){0})

/* A file name for the terminal: a character that does not print is ?. */
static inline const char *xz_mask(const char *name, char *out)
{
    size_t len = strlen(name), used = 0;
    mbstate_t state = { 0 };

    while (*name && used < PATH_MAX) {
        wchar_t c;
        size_t n = mbrtowc(&c, name, len, &state);
        if (n == (size_t)-1 || n == (size_t)-2) {
            memset(&state, 0, sizeof state);
            out[used++] = '?';
            n = 1;
        } else if (iswprint((wint_t)c) && n <= PATH_MAX - used) {
            memcpy(out + used, name, n);
            used += n;
        } else
            out[used++] = '?';
        name += n;
        len -= n;
    }
    out[used] = 0;
    return out;
}

#endif
