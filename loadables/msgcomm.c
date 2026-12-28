/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgcomm_doc[];
int
msgcomm_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgcomm", "[OPTION] [INPUTFILE]...", msgcomm_doc[0]);
}

char *msgcomm_doc[] = {"Find messages shared by catalogs.", NULL};
struct builtin msgcomm_struct = {
    "msgcomm", msgcomm_builtin, BUILTIN_ENABLED, msgcomm_doc,
    "msgcomm [OPTION] [INPUTFILE]...", 0
};
