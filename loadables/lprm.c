/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_lp_queue (WORD_LIST *, int);

int lprm_builtin (WORD_LIST *list)
{
    return bos_lp_queue (list, 1);
}

char *lprm_doc[] = { "Remove selected print jobs.", NULL };
struct builtin lprm_struct = {
    "lprm", lprm_builtin, BUILTIN_ENABLED, lprm_doc,
    "lprm [-] [-Pprinter] [[job# ...] [user ...]]", 0
};
