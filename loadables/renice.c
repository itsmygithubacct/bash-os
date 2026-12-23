/* SPDX-License-Identifier: MIT */
/* renice.c — util-linux 2.41.5 renice(1) as a bash builtin.
 *
 *   renice [-n|--priority|--relative] PRIORITY [-p|--pid|-g|--pgrp|-u|--user] ID...
 *
 * The first argument is the priority. -n is absolute unless POSIXLY_CORRECT
 * is set, when it is added to the current priority. --priority is always
 * absolute. --relative is always an increment. Later selectors apply to the
 * ids that follow. Process id 0 is applied in a short-lived child so the
 * shell's niceness stays unchanged, matching an external renice.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <pwd.h>

#include "bos-gnu-help.h"
#include "loadables.h"
#include "own-life.h"

static const char *
renice_kind (int which)
{
    if (which == PRIO_PGRP) return "process group ID";
    if (which == PRIO_USER) return "user ID";
    return "process ID";
}

/* util-linux 2.41.5 keeps the low 32 bits of strtol and ignores ERANGE. */
static int
renice_bits (uint32_t bits)
{
    int32_t narrowed;
    memcpy (&narrowed, &bits, sizeof narrowed);
    return (int) narrowed;
}

static int
renice_i32 (const char *text, char **end)
{
    return renice_bits ((uint32_t) (unsigned long) strtol (text, end, 10));
}

static int
renice_i32_uid (unsigned long uid)
{
    return renice_bits ((uint32_t) uid);
}

static void
renice_warnx (const char *fmt, ...)
{
    va_list args;
    fprintf (stderr, "renice: ");
    va_start (args, fmt);
    vfprintf (stderr, fmt, args);
    va_end (args);
    fputc ('\n', stderr);
}

static void
renice_warn (const char *fmt, ...)
{
    int saved = errno;
    va_list args;
    fprintf (stderr, "renice: ");
    va_start (args, fmt);
    vfprintf (stderr, fmt, args);
    va_end (args);
    fprintf (stderr, ": %s\n", strerror (saved));
}

static void
renice_tryhelp (void)
{
    fputs ("Try 'renice --help' for more information.\n", stderr);
}

static void
renice_help (void)
{
    bos_gnu_help ("renice");
}

static int
renice_getprio (int which, int who, int *prio)
{
    errno = 0;
    *prio = getpriority (which, who);
    if (*prio == -1 && errno) {
        renice_warn ("failed to get priority for %d (%s)", who, renice_kind (which));
        return -1;
    }
    return 0;
}

static int
renice_donice (int which, int who, int prio, int relative, int *write_error)
{
    int oldprio, newprio;

    if (renice_getprio (which, who, &oldprio) != 0)
        return 1;
    newprio = relative
        ? renice_bits ((uint32_t) ((unsigned) oldprio + (unsigned) prio))
        : prio;
    if (setpriority (which, who, newprio) < 0) {
        renice_warn ("failed to set priority for %d (%s)", who, renice_kind (which));
        return 1;
    }
    if (renice_getprio (which, who, &newprio) != 0)
        return 1;
    if (printf ("%d (%s) old priority %d, new priority %d\n",
                who, renice_kind (which), oldprio, newprio) < 0
        && errno != EPIPE && *write_error == 0)
        *write_error = errno;
    return 0;
}

static int
renice_finish (int status, int write_error)
{
    errno = 0;
    if ((fflush (stdout) == EOF || ferror (stdout)) && errno != EPIPE && write_error == 0)
        write_error = errno ? errno : EIO;
    if (write_error) {
        errno = write_error;
        renice_warn ("write error");
        status = EXECUTION_FAILURE;
    }
    fflush (stderr);
    clearerr (stdout);
    clearerr (stderr);
    return status;
}

typedef struct { WORD_LIST *list; int prio, relative; char *endptr; } renice_job;

/* Change every target in the list; process 0 is whoever runs this. */
static int
renice_targets (void *arg)
{
    renice_job *job = arg;
    int which = PRIO_PROCESS, errs = 0, write_error = 0;
    char *endptr = job->endptr;
    const char *text;
    for (WORD_LIST *list = job->list; list; list = list->next) {
        int who;
        text = list->word->word;
        if (!strcmp (text, "-g") || !strcmp (text, "--pgrp")) {
            which = PRIO_PGRP;
            continue;
        }
        if (!strcmp (text, "-u") || !strcmp (text, "--user")) {
            which = PRIO_USER;
            continue;
        }
        if (!strcmp (text, "-p") || !strcmp (text, "--pid")) {
            which = PRIO_PROCESS;
            continue;
        }
        if (which == PRIO_USER) {
            struct passwd *pw = getpwnam (text);
            if (pw)
                who = renice_i32_uid (pw->pw_uid);
            else
                who = renice_i32 (text, &endptr);
            /* endptr is left unchanged when getpwnam succeeds, matching
               util-linux 2.41.5. A previous failed numeric parse can make
               the next resolved name fail this check. */
            if (who < 0 || !endptr || *endptr) {
                renice_warnx ("unknown user %s", text);
                errs = 1;
                continue;
            }
        } else {
            who = renice_i32 (text, &endptr);
            if (who < 0 || !endptr || *endptr) {
                renice_warnx ("bad %s value: %s", renice_kind (which), text);
                errs = 1;
                continue;
            }
        }
        errs |= renice_donice (which, who, job->prio, job->relative, &write_error);
    }
    return renice_finish (errs ? EXECUTION_FAILURE : EXECUTION_SUCCESS, write_error);
}

int
renice_builtin (WORD_LIST *list)
{
    int which = PRIO_PROCESS;
    int relative = 0;
    int prio = 0;
    char *endptr = NULL;
    const char *text;

    if (list && !list->next) {
        text = list->word->word;
        if (!strcmp (text, "-h") || !strcmp (text, "--help")) {
            renice_help ();
            return renice_finish (EXECUTION_SUCCESS, 0);
        }
        if (!strcmp (text, "-v") || !strcmp (text, "-V") || !strcmp (text, "--version")) {
            printf ("renice from util-linux 2.41.5\n");
            return renice_finish (EXECUTION_SUCCESS, 0);
        }
    }

    if (list) {
        text = list->word->word;
        if (!strcmp (text, "-n")) {
            relative = getenv ("POSIXLY_CORRECT") != NULL;
            list = list->next;
        } else if (!strcmp (text, "--relative")) {
            relative = 1;
            list = list->next;
        } else if (!strcmp (text, "--priority")) {
            list = list->next;
        }
    }

    /* A priority and at least one following argument are required. Selectors
       with no id still count as that following argument. */
    if (!list || !list->next) {
        renice_warnx ("not enough arguments");
        renice_tryhelp ();
        return renice_finish (EXECUTION_FAILURE, 0);
    }

    text = list->word->word;
    prio = renice_i32 (text, &endptr);
    if (!endptr || *endptr) {
        renice_warnx ("invalid priority '%s'", text);
        renice_tryhelp ();
        return renice_finish (EXECUTION_FAILURE, 0);
    }
    list = list->next;

    /* External renice changes only itself for process 0, and for group 0
       where job control gives programs a group of their own. The shell is
       left alone: that work is done in a child. */
    renice_job job = { list, prio, relative, endptr };
    which = PRIO_PROCESS;
    int own = 0;
    for (WORD_LIST *w = list; w && !own; w = w->next) {
        text = w->word->word;
        if (!strcmp (text, "-g") || !strcmp (text, "--pgrp")) which = PRIO_PGRP;
        else if (!strcmp (text, "-u") || !strcmp (text, "--user")) which = PRIO_USER;
        else if (!strcmp (text, "-p") || !strcmp (text, "--pid")) which = PRIO_PROCESS;
        else if (which == PRIO_PROCESS || (which == PRIO_PGRP && job_control))
            own = renice_i32 (text, &endptr) == 0 && endptr && !*endptr;
    }
    return own ? bos_own_life ("renice", renice_targets, &job) : renice_targets (&job);
}

char *renice_doc[] = {
    "Alter the priority of running processes.",
    "",
    "    renice [-n|--priority|--relative] PRIORITY [-p|--pid|-g|--pgrp|-u|--user] ID...",
    "",
    "Options:",
    "  -n PRIORITY             the new nice value",
    "      --priority NUMBER   the same, whatever the environment says",
    "      --relative NUMBER   add NUMBER to the nice value",
    "  -p, --pid               the numbers after it are processes (default)",
    "  -g, --pgrp              the numbers after it are process groups",
    "  -u, --user              names or numbers of users come after it",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "The first argument is the priority. -n is absolute unless POSIXLY_CORRECT",
    "is set, when it is added to the current priority. --priority is always",
    "absolute and --relative is always an increment. Later -p, -g, and -u",
    "select process IDs (the default), process groups, or users.",
    "",
    "Success prints \"ID (kind) old priority OLD, new priority NEW\". Linux",
    "clamps the nice value to -20 through 19. A bad priority or a missing",
    "target fails before any change. A bad id or a syscall error is reported",
    "and later ids are still attempted. Process id 0 is renice itself, which ends",
    "at once: the shell is not changed. -h/--help and -V/--version need exactly one argument.",
    (char *)NULL
};

struct builtin renice_struct = {
    "renice",
    renice_builtin,
    BUILTIN_ENABLED,
    renice_doc,
    "renice [-n|--priority|--relative] PRIORITY [-p|--pid|-g|--pgrp|-u|--user] ID...",
    0
};
