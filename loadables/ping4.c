/* SPDX-License-Identifier: MIT */
/* ping4 is ping -4. The work is in ping.c. */
#include <config.h>
#include "loadables.h"

extern int ping_builtin(WORD_LIST *list);

int ping4_builtin(WORD_LIST *list)
{
    return ping_builtin(list);
}

char *ping4_doc[] = {
    "Send one or more IPv4 echo requests. The same as ping -4.",
    (char *)NULL
};

struct builtin ping4_struct = {
    "ping4", ping4_builtin, BUILTIN_ENABLED, ping4_doc,
    "ping4 [-c N] HOST", 0
};
