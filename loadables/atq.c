/* SPDX-License-Identifier: MIT */
/* atq: at -l under its own name, see at.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_atq (WORD_LIST *list);

int
atq_builtin (WORD_LIST *list)
{
    return bashos_atq (list);
}

char *atq_doc[] = {
    "List the jobs that wait for at and batch.",
    "",
    "  -q QUEUE   only the jobs of this queue, a letter",
    "  -o FORMAT  show times as strftime(3) does",
    "  -V         print the version",
    "",
    "Each line has the number of the job, its time, its queue and its owner.",
    "With JOB, only those jobs are listed.",
    (char *) NULL
};

struct builtin atq_struct = {
    "atq", atq_builtin, BUILTIN_ENABLED, atq_doc, "atq [-V] [-q QUEUE] [-o FORMAT] [JOB...]", 0
};
