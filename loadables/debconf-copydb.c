/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_copydb_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_copydb_doc[] = { "Copy matching records between debconf databases.", NULL };
struct builtin debconf_copydb_struct = {
    "debconf-copydb", debconf_copydb_builtin, BUILTIN_ENABLED, debconf_copydb_doc,
    "debconf-copydb sourcedb destdb [options]", 0
};
