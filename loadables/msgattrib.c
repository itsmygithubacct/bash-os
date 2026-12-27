/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgattrib_doc[];
int
msgattrib_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgattrib", "[OPTION] [INPUTFILE]", msgattrib_doc[0]);
}

char *msgattrib_doc[] = {"Select messages and change their flags or obsolete status.", NULL};
struct builtin msgattrib_struct = {
    "msgattrib", msgattrib_builtin, BUILTIN_ENABLED, msgattrib_doc,
    "msgattrib [OPTION] [INPUTFILE]", 0
};
