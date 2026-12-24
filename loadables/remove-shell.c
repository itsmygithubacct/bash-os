/* SPDX-License-Identifier: MIT */
/* remove-shell: see common/etc-shells.h. */
#include "etc-shells.h"

int
remove_shell_builtin (WORD_LIST *list)
{
    return es_change (list, 0);
}

char *remove_shell_doc[] = {
    "Remove shells from /etc/shells, the list of shells for a login.",
    "",
    "A SHELL is given with its full name. One that is not in the list is no error.",
    "Where the folder is a link, as /bin to /usr/bin, both names count.",
    "The variable DPKG_ROOT names another folder that has the system in it.",
    "",
    "Exit status: 0, or 1 for an error; the list is as before then.",
    (char *) NULL
};

struct builtin remove_shell_struct = {
    "remove-shell", remove_shell_builtin, BUILTIN_ENABLED, remove_shell_doc, "remove-shell SHELL...", 0
};
