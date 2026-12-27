/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_loadtemplate_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_loadtemplate_doc[] = { "Register questions from template files for a package.", NULL };
struct builtin debconf_loadtemplate_struct = {
    "debconf-loadtemplate", debconf_loadtemplate_builtin, BUILTIN_ENABLED, debconf_loadtemplate_doc,
    "debconf-loadtemplate owner file [file ...]", 0
};
