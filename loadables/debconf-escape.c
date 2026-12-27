/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_escape_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_escape_doc[] = { "Quote or unquote backslashes and newlines for debconf.", NULL };
struct builtin debconf_escape_struct = {
    "debconf-escape", debconf_escape_builtin, BUILTIN_ENABLED, debconf_escape_doc,
    "debconf-escape -e|-u", 0
};
