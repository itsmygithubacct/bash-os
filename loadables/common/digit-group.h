/* SPDX-License-Identifier: MIT */
/* digit-group.h: the thousands separators of a size asked for with a leading
   apostrophe ("ls --block-size=\'1", "stat -c %\'s").

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_DIGIT_GROUP_H
#define BOS_DIGIT_GROUP_H

#include <locale.h>
#include <string.h>

/* The separator of the numeric locale, or "". A C library without locale
   data still knows the name of an English locale, where it is a comma. */
static inline const char *
bos_thousands_sep (void)
{
    const char *sep = localeconv ()->thousands_sep, *name;

    if (sep && *sep)
        return sep;
    name = setlocale (LC_NUMERIC, NULL);
    return name && strncmp (name, "en_US", 5) == 0 ? "," : "";
}

/* Group the digits at the start of S in threes, in place; what follows them
   (a fraction, a unit) is kept. S is left alone when SIZE is too small. */
static inline void
bos_group_digits (char *s, size_t size)
{
    const char *sep = bos_thousands_sep ();
    size_t n = strspn (s, "0123456789"), len = strlen (s), k = strlen (sep);

    if (n < 4 || k == 0 || len + (n - 1) / 3 * k >= size)
        return;
    for (size_t at = n; at > 3; ) {
        at -= 3;
        memmove (s + at + k, s + at, len - at + 1);
        memcpy (s + at, sep, k);
        len += k;
    }
}

#endif
