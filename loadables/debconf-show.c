/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_show_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_show_doc[] = { "List questions for a package, database names or package owners.", NULL };
struct builtin debconf_show_struct = {
    "debconf-show", debconf_show_builtin, BUILTIN_ENABLED, debconf_show_doc,
    "debconf-show [options] [package ...]", 0
};
