/* SPDX-License-Identifier: MIT */
/* pslog: name the log files that a process has open. Written for bash-os
   from the manual page and the observed output of the pslog of psmisc 23.7. */
#include <config.h>
#include <sys/types.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"

static int
pl_usage (void)
{
    fflush (stdout);
    fputs ("Usage: pslog PID...\n       pslog -V, --version\n\n"
           "  -V,--version show the version\n\n", stderr);
    return 255;
}

int
pslog_builtin (WORD_LIST *list)
{
    char path[PATH_MAX], target[PATH_MAX];
    const char *word, *pid;
    struct dirent *e;
    DIR *d;

    if (!list)
        return pl_usage ();
    word = list->word->word;
    if (!strcmp (word, "--help") && !list->next && bos_gnu_help ("pslog"))
        return EXECUTION_SUCCESS;
    if (!strcmp (word, "-V") || !strcmp (word, "--version")) {
        puts ("pslog (bash-os), compatible with psmisc 23.7");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    pid = strncmp (word, "/proc/", 6) ? word : word + 6;
    if (!*pid || *pid == '0' || pid[strspn (pid, "0123456789")] || strlen (pid) > 20) {
        fflush (stdout);
        fprintf (stderr, "pslog: invalid process id: %s\n\n", word);
        return pl_usage ();
    }
    snprintf (path, sizeof path, "/proc/%s/fd", pid);
    d = opendir (path);
    if (!d) {
        fflush (stdout);
        fprintf (stderr, "opendir: %s\n", strerror (errno));
        return EXECUTION_FAILURE;
    }
    printf ("Pid no %s:\n", word);
    while ((e = readdir (d))) {
        ssize_t n = readlinkat (dirfd (d), e->d_name, target, sizeof target - 1);
        if (n < 3 || !isdigit ((unsigned char) e->d_name[0]))
            continue;
        target[n] = '\0';
        if (!strcmp (target + n - 3, "log"))
            printf ("Log path: %s\n", target);
    }
    closedir (d);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *pslog_doc[] = {
    "Name the log files that the process PID has open.",
    "",
    "These are the open files whose name ends with log.",
    "",
    "  -V, --version  show the version",
    (char *) NULL
};

struct builtin pslog_struct = {
    "pslog", pslog_builtin, BUILTIN_ENABLED, pslog_doc, "pslog PID... | -V", 0
};
