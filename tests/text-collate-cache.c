/* SPDX-License-Identifier: MIT */
/* Count the locale handles held across successive builtin invocations. */
#define _GNU_SOURCE
#include <assert.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int opened, closed;

static locale_t
open_locale (int mask, const char *name, locale_t base)
{
    locale_t l = newlocale (mask, name, base);
    if (l)
        opened++;
    return l;
}

static void
close_locale (locale_t l)
{
    closed++;
    freelocale (l);
}

#define newlocale open_locale
#define freelocale close_locale
#include "../loadables/common/text-collate.h"
#undef newlocale
#undef freelocale

int
main (void)
{
    const char *fallback[] = { "C", "C.UTF-8", "POSIX", "invalid_locale",
        "a_locale_name_far_too_long_to_fit_in_the_collation_cache_of_this_program" };
    assert (setenv ("LC_ALL", "en_US.UTF-8", 1) == 0);
    if (!tc_init ()) {
        puts ("SKIP text-collate-cache needs en_US.UTF-8 collation");
        return 0;
    }
    for (size_t i = 0; i < sizeof fallback / sizeof *fallback; i++) {
        assert (setenv ("LC_ALL", "en_US.UTF-8", 1) == 0);
        assert (tc_init () && opened == closed + 1);
        int retained = opened;
        assert (tc_init () && opened == retained);
        assert (tc_memcoll ("a", 1, "B", 1) < 0);
        assert (setenv ("LC_ALL", fallback[i], 1) == 0);
        assert (!tc_init () && !tc_locale);
        assert (opened == closed);
    }
    printf ("text-collate-cache: released all %d handles\n", opened);
    return 0;
}
