/* SPDX-License-Identifier: MIT */
/* vdir: ls with other defaults, see ls.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_ls_as_dir (WORD_LIST *list, int longer);

int
vdir_builtin (WORD_LIST *list)
{
    return bashos_ls_as_dir (list, 1);
}

char *vdir_doc[] = {
    "List directories in the long format, with escapes for odd characters.",
    "",
    "The same as `ls -l -b', on a terminal and elsewhere. All options of ls can",
    "be given (see `help ls') and go before these defaults.",
    "",
    "Exit status: 0, 1 for a minor problem, 2 for a serious one.",
    (char *) NULL
};

struct builtin vdir_struct = {
    "vdir", vdir_builtin, BUILTIN_ENABLED, vdir_doc, "vdir [OPTION]... [FILE]...", 0
};
