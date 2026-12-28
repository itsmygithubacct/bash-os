/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "lp-queue.h"

static WORD_LIST *words;

static void lpq_main (int argc, char **argv)
{
    (void)argc;
    (void)argv;
    lp_queue (words, 0);
}

int lpq_builtin (WORD_LIST *list)
{
    words = list;
    return bos_run_apart (list, lpq_main);
}

char *lpq_doc[] = { "Display queued print jobs.", NULL };
struct builtin lpq_struct = {
    "lpq", lpq_builtin, BUILTIN_ENABLED, lpq_doc,
    "lpq [-al] [-Pprinter] [job# ...] [user ...]", 0
};
