/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgmerge_doc[];
int
msgmerge_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgmerge", "[OPTION] def.po ref.pot", msgmerge_doc[0]);
}

char *msgmerge_doc[] = {"Update translations against a new template.", NULL};
struct builtin msgmerge_struct = {
    "msgmerge", msgmerge_builtin, BUILTIN_ENABLED, msgmerge_doc,
    "msgmerge [OPTION] def.po ref.pot", 0
};
