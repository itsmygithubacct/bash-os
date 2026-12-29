/* SPDX-License-Identifier: MIT */
/* Text order as GNU sort, comm, join and ls use it.

   GNU tools read the collating locale from the environment (LC_ALL, then
   LC_COLLATE, then LANG). When it is C or POSIX they compare bytes; in
   another locale they compare with strcoll, segment by segment between NUL
   bytes, as gnulib's memcoll does. tc_init () decides once per run: it
   returns 1 when the locale orders other than by code point (en_US.UTF-8
   does, C.UTF-8 does not) and tc_memcoll () is to be used, else 0. */
#ifndef BASH_OS_TEXT_COLLATE_H
#define BASH_OS_TEXT_COLLATE_H

#include <locale.h>
#include <stdlib.h>
#include <string.h>

static locale_t tc_locale;

/* Set, by any thread, when a comparison had no memory for a copy and compared
   the bytes: the order of the lines is then not that of the locale. */
static int tc_no_memory __attribute__ ((unused));

/* The locale name GNU would collate in, or NULL for C and POSIX. */
static const char *
tc_name (void)
{
    static const char *const vars[] = { "LC_ALL", "LC_COLLATE", "LANG" };
    for (size_t i = 0; i < 3; i++) {
        const char *v = getenv (vars[i]);
        if (v && *v)
            return strcmp (v, "C") && strcmp (v, "POSIX") ? v : NULL;
    }
    return NULL;
}

static int
tc_init (void)
{
    static char cached[64];
    const char *v = tc_name ();
    locale_t l;

    if (tc_locale && v && !strcmp (cached, v))
        return 1;
    /* A builtin can switch to byte order and back in one process. Drop
       the old locale on every cache miss, including the early returns. */
    if (tc_locale) {
        freelocale (tc_locale);
        tc_locale = (locale_t) 0;
    }
    if (!v || strlen (v) >= sizeof cached)
        return 0;
    /* The shell can reuse the buffer returned by getenv. */
    strcpy (cached, v);
    if (!(l = newlocale (LC_COLLATE_MASK, cached, (locale_t) 0)))
        return 0;
    /* A locale that keeps code point order needs no strcoll. */
    if (strcoll_l ("a", "B", l) > 0) {
        freelocale (l);
        return 0;
    }
    tc_locale = l;
    return 1;
}

/* Compare A[0..LA) and B[0..LB) as gnulib's memcoll does: strcoll on each
   NUL-separated piece in turn. Equal bytes are equal without strcoll. */
static int
tc_memcoll (const char *a, size_t la, const char *b, size_t lb)
{
    char sa[512], sb[512], *ca = sa, *cb = sb;
    int diff = 0;

    if (la == lb && memcmp (a, b, la) == 0)
        return 0;
    if ((la >= sizeof sa && !(ca = malloc (la + 1))) || (lb >= sizeof sb && !(cb = malloc (lb + 1)))) {
        __atomic_store_n (&tc_no_memory, 1, __ATOMIC_RELAXED);
        goto bytes;
    }
    memcpy (ca, a, la), ca[la] = 0;
    memcpy (cb, b, lb), cb[lb] = 0;
    {
        const char *p = ca, *q = cb;
        size_t na = la + 1, nb = lb + 1;
        while (!(diff = strcoll_l (p, q, tc_locale))) {
            size_t s1 = strlen (p) + 1, s2 = strlen (q) + 1;
            p += s1, q += s2;
            na -= s1, nb -= s2;
            if (na == 0) { diff = -(nb != 0); break; }
            if (nb == 0) { diff = 1; break; }
        }
    }
    if (ca != sa) free (ca);
    if (cb != sb) free (cb);
    return diff;
bytes:
    if (ca != sa) free (ca);
    {
        size_t m = la < lb ? la : lb;
        diff = m ? memcmp (a, b, m) : 0;
        return diff ? diff : (la > lb) - (la < lb);
    }
}

#endif
