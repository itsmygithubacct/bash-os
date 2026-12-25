/* SPDX-License-Identifier: MIT */
/* sensible-pager: read with the chosen pager. Written for bash-os from the manual page and the
   observed behaviour of sensible-utils 0.0.25. */
#include "sensible.h"

static void
ss_main (int argc, char **argv)
{
    ss_start (argc, argv);
    ss_try (getenv ("PAGER"));
    ss_try ("command pager");
    ss_try ("command more");
    ss_none ("a pager", "PAGER", "pager");
}

int
sensible_pager_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ss_main);
}

char *sensible_pager_doc[] = {
    "Show files with the pager that was chosen.",
    "",
    "It is the first of these that can be started: $PAGER, which may hold",
    "options as well, pager and more.",
    "",
    "Exit status: that of the pager, or 1 when there is none.",
    (char *) NULL
};

struct builtin sensible_pager_struct = {
    "sensible-pager", sensible_pager_builtin, BUILTIN_ENABLED, sensible_pager_doc, "sensible-pager [FILE]...", 0
};
