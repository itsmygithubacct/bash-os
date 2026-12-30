/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "lp-queue.h"

static WORD_LIST *words;
static int remove_jobs;

static void lpq_main (int argc, char **argv)
{
    (void)argc;
    (void)argv;
    lp_queue (words, remove_jobs);
}

/* lprm walks the same queues, and removes what it finds. */
int bos_lp_queue (WORD_LIST *list, int remove)
{
    words = list;
    remove_jobs = remove;
    return bos_run_apart (list, lpq_main);
}

int lpq_builtin (WORD_LIST *list)
{
    return bos_lp_queue (list, 0);
}

char *lpq_doc[] = { "Display queued print jobs.", NULL };
struct builtin lpq_struct = {
    "lpq", lpq_builtin, BUILTIN_ENABLED, lpq_doc,
    "lpq [-al] [-Pprinter] [job# ...] [user ...]", 0
};
