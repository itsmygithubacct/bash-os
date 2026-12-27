/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_get_selections_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_get_selections_doc[] = { "Print stored answers in debconf selection format.", NULL };
struct builtin debconf_get_selections_struct = {
    "debconf-get-selections", debconf_get_selections_builtin, BUILTIN_ENABLED, debconf_get_selections_doc,
    "debconf-get-selections [--installer]", 0
};
