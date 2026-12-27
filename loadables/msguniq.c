/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msguniq_doc[];
int
msguniq_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msguniq", "[OPTION] [INPUTFILE]", msguniq_doc[0]);
}

char *msguniq_doc[] = {"Combine repeated messages within a catalog.", NULL};
struct builtin msguniq_struct = {
    "msguniq", msguniq_builtin, BUILTIN_ENABLED, msguniq_doc,
    "msguniq [OPTION] [INPUTFILE]", 0
};
