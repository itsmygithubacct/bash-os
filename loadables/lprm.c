/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "lp-queue.h"

static WORD_LIST *words;

static void lprm_main (int argc, char **argv)
{
    (void)argc;
    (void)argv;
    lp_queue (words, 1);
}

int lprm_builtin (WORD_LIST *list)
{
    words = list;
    return bos_run_apart (list, lprm_main);
}

char *lprm_doc[] = { "Remove selected print jobs.", NULL };
struct builtin lprm_struct = {
    "lprm", lprm_builtin, BUILTIN_ENABLED, lprm_doc,
    "lprm [-] [-Pprinter] [[job# ...] [user ...]]", 0
};
