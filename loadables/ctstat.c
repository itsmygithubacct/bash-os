/* SPDX-License-Identifier: MIT */
/* ctstat is lnstat for the file ip_conntrack. The work is in lnstat.c. */
#include <config.h>
#include "loadables.h"

extern int bos_lnstat (const char *, WORD_LIST *);

int
ctstat_builtin (WORD_LIST *list)
{
    return bos_lnstat ("ctstat", list);
}

char *ctstat_doc[] = {
    "Show the counters in /proc/net/stat/ip_conntrack every few seconds.",
    "",
    "The same as lnstat -f ip_conntrack, with the options of lnstat.",
    (char *) NULL
};

struct builtin ctstat_struct = {
    "ctstat", ctstat_builtin, BUILTIN_ENABLED, ctstat_doc,
    "ctstat [-dj] [-c N] [-f FILE] [-i N] [-k KEY,...] [-s N] [-w N,...]", 0
};
