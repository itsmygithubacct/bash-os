/* SPDX-License-Identifier: MIT */
/* pwdx: show the current directory of processes. Written for bash-os from
   the manual page and the observed output of the pwdx of procps 4.0.4. */
#include <config.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

static void
pw_usage (FILE *to)
{
    fflush (stdout);
    fprintf (to, "\nUsage:\n %s [options] pid...\n\nOptions:\n"
             " -h, --help     show this help and exit\n"
             " -V, --version  show the version and exit\n\n"
             "For more details see pwdx(1).\n", bos_shim_prog_name ("pwdx"));
}

int
pwdx_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, status = EXECUTION_SUCCESS;

    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("pwdx"))
        return EXECUTION_SUCCESS;
    bos_getopt_init (&g, "pwdx", "Vh", longs, list);
    g.no_hint = 1;
    if ((c = bos_getopt_next (&g)) != -1) {
        bos_getopt_free (&g);
        if (c == 'V')
            puts ("pwdx from procps-ng 4.0.4");
        else
            pw_usage (c == 'h' ? stdout : stderr);
        return c == 'V' || c == 'h' ? sh_chkwrite (EXECUTION_SUCCESS) : EXECUTION_FAILURE;
    }
    if (!g.noperands) {
        pw_usage (stderr);
        bos_getopt_free (&g);
        return EXECUTION_FAILURE;
    }
    for (int i = 0; i < g.noperands; i++) {
        const char *word = g.operands[i], *pid = strncmp (word, "/proc/", 6) ? word : word + 6;
        char path[PATH_MAX], link[PATH_MAX], *end;
        ssize_t n;

        errno = 0;
        long v = strtol (pid, &end, 10);
        if (errno || end == pid || *end || v < 1) {
            fflush (stdout);
            builtin_error ("invalid process id: %s", word);
            status = EXECUTION_FAILURE;
            break;
        }
        snprintf (link, sizeof link, "/proc/%s/cwd", pid);
        n = readlink (link, path, sizeof path - 1);
        int problem = n < 0 ? errno : 0;
        if (n < 0) {
            fflush (stdout);
            fprintf (stderr, "%s: %s\n", word, strerror (problem == ENOENT ? ESRCH : problem));
            status = EXECUTION_FAILURE;
        } else {
            path[n] = '\0';
            printf ("%s: %s\n", word, path);
        }
    }
    bos_getopt_free (&g);
    return sh_chkwrite (status);
}

char *pwdx_doc[] = {
    "Show the current directory of the processes PID.",
    "",
    "  -h, --help     show help",
    "  -V, --version  show the version",
    (char *) NULL
};

struct builtin pwdx_struct = {
    "pwdx", pwdx_builtin, BUILTIN_ENABLED, pwdx_doc, "pwdx PID...", 0
};
