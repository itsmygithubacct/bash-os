/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgconv_doc[];
int
msgconv_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgconv", "[OPTION] [INPUTFILE]", msgconv_doc[0]);
}

char *msgconv_doc[] = {"Convert the encoding of a translation catalog.", NULL};
struct builtin msgconv_struct = {
    "msgconv", msgconv_builtin, BUILTIN_ENABLED, msgconv_doc,
    "msgconv [OPTION] [INPUTFILE]", 0
};
