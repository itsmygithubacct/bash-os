/* SPDX-License-Identifier: MIT */
/* rtstat is lnstat for the file rt_cache. The work is in lnstat.c. */
#include <config.h>
#include "loadables.h"

extern int bos_lnstat (const char *, WORD_LIST *);

int
rtstat_builtin (WORD_LIST *list)
{
    return bos_lnstat ("rtstat", list);
}

char *rtstat_doc[] = {
    "Show the counters in /proc/net/stat/rt_cache every few seconds.",
    "",
    "The same as lnstat -f rt_cache, with the options of lnstat.",
    (char *) NULL
};

struct builtin rtstat_struct = {
    "rtstat", rtstat_builtin, BUILTIN_ENABLED, rtstat_doc,
    "rtstat [-dj] [-c N] [-f FILE] [-i N] [-k KEY,...] [-s N] [-w N,...]", 0
};
