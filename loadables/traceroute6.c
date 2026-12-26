/* SPDX-License-Identifier: MIT */
/* traceroute6 is traceroute -6. The work is in traceroute.c. */
#include <config.h>
#include "loadables.h"

extern int traceroute_builtin(WORD_LIST *list);

int traceroute6_builtin(WORD_LIST *list)
{
    return traceroute_builtin(list);
}

char *traceroute6_doc[] = {
    "Show the routers on the way to a host, by IPv6. The same as traceroute -6.",
    (char *)NULL
};

struct builtin traceroute6_struct = {
    "traceroute6", traceroute6_builtin, BUILTIN_ENABLED, traceroute6_doc,
    "traceroute6 [OPTION]... HOST [SIZE]", 0
};
