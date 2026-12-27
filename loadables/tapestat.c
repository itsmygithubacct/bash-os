/* SPDX-License-Identifier: MIT */
#include "storage-stats.h"

char *tapestat_doc[] = {
    "Report tape drive throughput and wait times.",
    "Use -k or -m for transfer units, --human for size suffixes and -t",
    "for timestamps.  -y skips the initial report and -z hides idle tapes.",
    "Supply an interval in seconds and an optional report count.",
    NULL
};

static void
tapestat_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    int rc = storage_main (argc, argv, 1);
    fflush (stdout);
    _exit (rc);
}

int
tapestat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, tapestat_program);
}

struct builtin tapestat_struct = {
    "tapestat", tapestat_builtin, BUILTIN_ENABLED, tapestat_doc,
    "tapestat [OPTIONS] [INTERVAL [COUNT]]", 0
};
