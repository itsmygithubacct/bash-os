/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgcmp_doc[];
int
msgcmp_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgcmp", "[OPTION] def.po ref.pot", msgcmp_doc[0]);
}

char *msgcmp_doc[] = {"Check translations against a reference catalog.", NULL};
struct builtin msgcmp_struct = {
    "msgcmp", msgcmp_builtin, BUILTIN_ENABLED, msgcmp_doc,
    "msgcmp [OPTION] def.po ref.pot", 0
};
