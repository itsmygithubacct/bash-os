/* SPDX-License-Identifier: MIT */
/* add-shell: see common/etc-shells.h. */
#include "etc-shells.h"

int
add_shell_builtin (WORD_LIST *list)
{
    return es_change (list, 1);
}

char *add_shell_doc[] = {
    "Add shells to /etc/shells, the list of shells for a login.",
    "",
    "A SHELL is given with its full name. One that is in the list stays as it is.",
    "Where the folder is a link, as /bin to /usr/bin, both names count.",
    "The variable DPKG_ROOT names another folder that has the system in it.",
    "",
    "Exit status: 0, or 1 for an error; the list is as before then.",
    (char *) NULL
};

struct builtin add_shell_struct = {
    "add-shell", add_shell_builtin, BUILTIN_ENABLED, add_shell_doc, "add-shell SHELL...", 0
};
