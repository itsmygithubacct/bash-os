/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgcat_doc[];
int
msgcat_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgcat", "[OPTION] [INPUTFILE]...", msgcat_doc[0]);
}

char *msgcat_doc[] = {"Combine translation catalogs and resolve repeated entries.", NULL};
struct builtin msgcat_struct = {
    "msgcat", msgcat_builtin, BUILTIN_ENABLED, msgcat_doc,
    "msgcat [OPTION] [INPUTFILE]...", 0
};
