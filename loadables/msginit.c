/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msginit_doc[];
int
msginit_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msginit", "[OPTION]", msginit_doc[0]);
}

char *msginit_doc[] = {"Initialize translations from a template.", NULL};
struct builtin msginit_struct = {
    "msginit", msginit_builtin, BUILTIN_ENABLED, msginit_doc,
    "msginit [OPTION]", 0
};
