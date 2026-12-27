/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgen_doc[];
int
msgen_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgen", "[OPTION] INPUTFILE", msgen_doc[0]);
}

char *msgen_doc[] = {"Fill untranslated messages with English source text.", NULL};
struct builtin msgen_struct = {
    "msgen", msgen_builtin, BUILTIN_ENABLED, msgen_doc,
    "msgen [OPTION] INPUTFILE", 0
};
