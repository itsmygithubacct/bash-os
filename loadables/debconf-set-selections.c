/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_set_selections_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_set_selections_doc[] = { "Import or check answers from files or stdin.", NULL };
struct builtin debconf_set_selections_struct = {
    "debconf-set-selections", debconf_set_selections_builtin, BUILTIN_ENABLED, debconf_set_selections_doc,
    "debconf-set-selections [-vcu] [file]", 0
};
