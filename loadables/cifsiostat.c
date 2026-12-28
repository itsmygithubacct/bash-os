/* SPDX-License-Identifier: MIT */
#include "storage-stats.h"

char *cifsiostat_doc[] = {
    "Report transfer and operation rates for CIFS shares.",
    "Use -k or -m to scale transferred bytes, -t to mark report times,",
    "--dec=N for precision, --pretty for names on the right and --human",
    "for size suffixes.  -h combines --pretty and --human.",
    "Supply an interval in seconds and an optional report count.",
    NULL
};

static void
cifsiostat_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    int rc = storage_main (argc, argv, 0);
    fflush (stdout);
    _exit (rc);
}

int
cifsiostat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, cifsiostat_program);
}

struct builtin cifsiostat_struct = {
    "cifsiostat", cifsiostat_builtin, BUILTIN_ENABLED, cifsiostat_doc,
    "cifsiostat [OPTIONS] [INTERVAL [COUNT]]", 0
};
