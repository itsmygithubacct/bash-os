/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgunfmt_doc[];
int
msgunfmt_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgunfmt", "[OPTION] [FILE]...", msgunfmt_doc[0]);
}

char *msgunfmt_doc[] = {"Decode binary message catalogs.", NULL};
struct builtin msgunfmt_struct = {
    "msgunfmt", msgunfmt_builtin, BUILTIN_ENABLED, msgunfmt_doc,
    "msgunfmt [OPTION] [FILE]...", 0
};
