/* SPDX-License-Identifier: MIT */
/* ping6 is ping -6. The work is in ping.c. */
#include <config.h>
#include "loadables.h"

extern int ping_builtin(WORD_LIST *list);

int ping6_builtin(WORD_LIST *list)
{
    return ping_builtin(list);
}

char *ping6_doc[] = {
    "Send one or more IPv6 echo requests. The same as ping -6.",
    (char *)NULL
};

struct builtin ping6_struct = {
    "ping6", ping6_builtin, BUILTIN_ENABLED, ping6_doc,
    "ping6 [-c N] HOST", 0
};
