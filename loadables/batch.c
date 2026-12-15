/* SPDX-License-Identifier: MIT */
/* batch.c - small batch(1)-shaped wrapper for bash-os.
 *
 * batch reads a script from stdin and queues it for immediate execution
 * by cron. bash-os does not yet track system load, so "low load" is
 * interpreted as now.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>

#include "loadables.h"
#include "cron-access.h"

#include "at_job.h"

int
batch_builtin (WORD_LIST *list)
{
    struct passwd *caller = getpwuid (getuid ());
    if (!cron_access ("at", caller ? caller->pw_name : NULL, 0)) {
        fputs ("You do not have permission to use at.\n", stderr);
        return EXECUTION_FAILURE;
    }
    char *script;
    size_t len;
    if (list) { builtin_error ("batch takes no arguments"); return EX_USAGE; }
    if (bat_read_stdin (&script, &len) < 0) {
        builtin_error ("read stdin: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    time_t now = time (NULL);
    int rc = bat_schedule (now - now % 60, script, len, 'b');
    free (script);
    return rc;
}

char *batch_doc[] = {
    "Schedule a job for low-load execution (currently immediate).",
    "",
    "    batch < script",
    "",
    "Jobs are written to ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/atjobs.",
    "Batch and at share integer job IDs. Batch uses queue b.",
    (char *)NULL
};

struct builtin batch_struct = {
    "batch",
    batch_builtin,
    BUILTIN_ENABLED,
    batch_doc,
    "batch",
    0
};
