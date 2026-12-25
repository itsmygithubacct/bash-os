/* SPDX-License-Identifier: MIT */
/* runlevel: the previous and the current runlevel. Written for bash-os from
   runlevel(8) and the observed behaviour of systemd 257. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include <string.h>
#include <utmp.h>

int
runlevel_builtin (WORD_LIST *list)
{
    if (list && !strcmp (list->word->word, "--help")) {
        puts ("runlevel [OPTIONS...]\n\nShow the previous and the current runlevel.\n\nOptions:\n     --help      Show this");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (list && *list->word->word == '-' && list->word->word[1] && strcmp (list->word->word, "--")) {
        const char *w = list->word->word;
        if (w[1] == '-') fprintf (stderr, "runlevel: unrecognized option '%s'\n", w);
        else fprintf (stderr, "runlevel: invalid option -- '%c'\n", w[1]);
        return EXECUTION_FAILURE;
    }
    if (list && !strcmp (list->word->word, "--")) list = list->next;
    if (list) {
        fputs ("Too many arguments.\n", stderr);
        return EXECUTION_FAILURE;
    }
    /* The record has the current one in the low byte, the one before above it. */
    struct utmp want, *found;
    memset (&want, 0, sizeof want);
    want.ut_type = RUN_LVL;
    setutent ();
    found = getutid (&want);
    int now = found ? found->ut_pid & 0xff : 0, before = found ? found->ut_pid >> 8 & 0xff : 0;
    endutent ();
    if (!now) {
        puts ("unknown");
        sh_chkwrite (EXECUTION_SUCCESS);
        return EXECUTION_FAILURE;
    }
    printf ("%c %c\n", before ? before : 'N', now);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *runlevel_doc[] = {
    "Show the previous and the current runlevel.",
    "",
    "N stands for none before. They come from the record of logins; where that",
    "has none, as on most systems with systemd, it writes `unknown'.",
    "",
    "Exit status: 0, or 1 when the runlevel is not known.",
    (char *) NULL
};

struct builtin runlevel_struct = {
    "runlevel", runlevel_builtin, BUILTIN_ENABLED, runlevel_doc, "runlevel", 0
};
