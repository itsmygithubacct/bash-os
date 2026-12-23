/* SPDX-License-Identifier: MIT */
/* ionice.c — get/set I/O scheduling class & priority, as a bash builtin.
 *
 *   ionice [-c CLASS] [-n LEVEL] -p PID...     # set (or, with no -c/-n, get)
 *   ionice [-c CLASS] [-n LEVEL] command [args] # set for a new process
 *   ionice -p PID                               # print PID's class/priority
 *
 *   -c CLASS  none|0, realtime|1, best-effort|2, idle|3
 *   -n LEVEL  priority within the class, 0 (highest) .. 7 (lowest)
 *   -p PID    act on an existing process (repeatable)
 *   -t        ignore failures when setting
 *
 * Uses the ioprio_get/ioprio_set syscalls directly (no libc wrappers).
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "loadables.h"
#include "child-wait.h"
#include "own-life.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"

extern char *ionice_doc[];

#define IOPRIO_CLASS_SHIFT 13
#define IOPRIO_PRIO_MASK   ((1u << IOPRIO_CLASS_SHIFT) - 1)
#define IOPRIO_PRIO_CLASS(v) ((v) >> IOPRIO_CLASS_SHIFT)
#define IOPRIO_PRIO_DATA(v)  ((v) & IOPRIO_PRIO_MASK)
#define IOPRIO_PRIO_VALUE(c, d) (((c) << IOPRIO_CLASS_SHIFT) | (d))

enum { IOPRIO_CLASS_NONE = 0, IOPRIO_CLASS_RT = 1, IOPRIO_CLASS_BE = 2, IOPRIO_CLASS_IDLE = 3 };
enum { IOPRIO_WHO_PROCESS = 1, IOPRIO_WHO_PGRP = 2, IOPRIO_WHO_USER = 3 };

static const char *class_names[] = { "none", "realtime", "best-effort", "idle" };

/* A kernel built without block devices has no I/O priorities and answers
   ENOSYS. There is no I/O to order then, so a class that would have been
   accepted is, and everything reads as "none" (r134-a6-011). */
static int
ioprio_absent (int who, int id, int class, int data)
{
    if (class < 0 || class > IOPRIO_CLASS_IDLE || data < 0) {
        errno = EINVAL;
        return -1;
    }
    if (class == IOPRIO_CLASS_RT && geteuid () != 0) {
        errno = EPERM;
        return -1;
    }
    if (who == IOPRIO_WHO_USER || id == 0)
        return 0;
    return kill (who == IOPRIO_WHO_PGRP ? -id : id, 0) < 0 && errno == ESRCH ? -1 : 0;
}

static int
ioprio_get_id (int who, int id)
{
    int v = (int) syscall (SYS_ioprio_get, who, id);
    return v < 0 && errno == ENOSYS ? ioprio_absent (who, id, 0, 0) : v;
}

static int
ioprio_set_id (int who, int id, int class, int data)
{
    int v = (int) syscall (SYS_ioprio_set, who, id, IOPRIO_PRIO_VALUE (class, data));
    return v < 0 && errno == ENOSYS ? ioprio_absent (who, id, class, data) : v;
}

static int
parse_class (const char *s, int *out)
{
    if (!strcasecmp (s, "none") || !strcmp (s, "0")) { *out = IOPRIO_CLASS_NONE; return 0; }
    if (!strcasecmp (s, "realtime") || !strcmp (s, "1")) { *out = IOPRIO_CLASS_RT; return 0; }
    if (!strcasecmp (s, "best-effort") || !strcmp (s, "2")) { *out = IOPRIO_CLASS_BE; return 0; }
    if (!strcasecmp (s, "idle") || !strcmp (s, "3")) { *out = IOPRIO_CLASS_IDLE; return 0; }
    return -1;
}

/* util-linux strtos32_or_err: status 1, no 0..7 pre-check. The kernel
   rejects class data outside 0..7 when a set is actually attempted. */
static int
ion_s32 (const char *s, int *out, const char *what)
{
    char *end = NULL;
    long long v;
    errno = 0;
    if (!s)
        s = "";
    v = strtoll (s, &end, 10);
    if (end == s || *end) {
        fprintf (stderr, "ionice: %s: '%s'\n", what, s);
        return -1;
    }
    if (errno == ERANGE || v < (long long) INT32_MIN || v > (long long) INT32_MAX) {
        fprintf (stderr, "ionice: %s: '%s': Numerical result out of range\n", what, s);
        return -1;
    }
    *out = (int) v;
    return 0;
}

static int
ion_tryhelp (void)
{
    fprintf (stderr, "Try 'ionice --help' for more information.\n");
    return EXECUTION_FAILURE;
}

static int
ion_add_id (int **ids, int *n, int *cap, int id)
{
    if (*n == *cap) {
        int next = *cap ? *cap * 2 : 16;
        int *grown = realloc (*ids, (size_t) next * sizeof **ids);
        if (!grown) {
            fprintf (stderr, "ionice: realloc: %s\n", strerror (errno));
            return -1;
        }
        *ids = grown;
        *cap = next;
    }
    (*ids)[(*n)++] = id;
    return 0;
}

static int
print_ioprio (int who, int id)
{
    int v = ioprio_get_id (who, id);
    if (v < 0) {
        /* util-linux err(EXIT_FAILURE, "ioprio_get failed"): the first
           failure ends the id list. */
        fprintf (stderr, "ionice: ioprio_get failed: %s\n", strerror (errno));
        return EXECUTION_FAILURE;
    }
    int cls = IOPRIO_PRIO_CLASS (v);
    int data = IOPRIO_PRIO_DATA (v);
    if (cls < 0 || cls > 3) cls = 0;
    /* util-linux prints the bare class name only for idle; every other class,
       none included, carries its priority ("none: prio 0"). */
    if (cls == IOPRIO_CLASS_IDLE)
        printf ("%s\n", class_names[cls]);
    else
        printf ("%s: prio %d\n", class_names[cls], data);
    return EXECUTION_SUCCESS;
}

typedef struct {
    int who, set, klass, level, ignore_fail;
    const int *ids; int nids;
    char **words; int nwords;           /* more targets, read one by one */
    const char *bad_id;
} ion_targets;

static int
ion_target_work (void *arg)
{
    const ion_targets *t = arg;
    for (int i = 0; i < t->nids + t->nwords; i++) {
        int id = i < t->nids ? t->ids[i] : 0;
        if (i >= t->nids && ion_s32 (t->words[i - t->nids], &id, t->bad_id) < 0)
            return EXECUTION_FAILURE;
        if (!t->set) {
            if (print_ioprio (t->who, id) != EXECUTION_SUCCESS)
                return EXECUTION_FAILURE;
        } else if (ioprio_set_id (t->who, id, t->klass, t->level) < 0 && !t->ignore_fail) {
            fprintf (stderr, "ionice: ioprio_set failed: %s\n", strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
    return EXECUTION_SUCCESS;
}

int
ionice_builtin (WORD_LIST *list)
{
    /* Defaults match util-linux: best-effort class, class data 4. */
    int klass = IOPRIO_CLASS_BE, level = 4, ignore_fail = 0;
    int class_set = 0, data_set = 0;
    int *pids = NULL;
    int npid = 0, pcap = 0, who = 0;
    const char *bad_id = "invalid PID argument";

    static const struct bos_longopt longopts[] = {
        { "classdata", BOS_REQ_ARG, 'n' }, { "class", BOS_REQ_ARG, 'c' },
        { "help", BOS_NO_ARG, 'h' }, { "ignore", BOS_NO_ARG, 't' },
        { "pid", BOS_REQ_ARG, 'p' }, { "pgid", BOS_REQ_ARG, 'P' },
        { "uid", BOS_REQ_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int opt, bad = 0;
    bos_getopt_init (&g, "ionice", "+n:c:p:P:u:tVh", longopts, list);
    g.posix = 1;                /* the command's own options are not ours */
    while (!bad && (opt = bos_getopt_next (&g)) != -1) {
        const char *val = g.optarg;
        int id, kind;
        switch (opt) {
        case 'h':
            bos_gnu_help ("ionice");
            bos_getopt_free (&g);
            free (pids);
            return EXECUTION_SUCCESS;
        case 'V':
            puts ("ionice from util-linux 2.41.5");
            bos_getopt_free (&g);
            free (pids);
            return EXECUTION_SUCCESS;
        case 't': ignore_fail = 1; break;
        case 'c':
            if (isdigit ((unsigned char) val[0]))
                bad = ion_s32 (val, &klass, "invalid class argument") < 0;
            else if (parse_class (val, &klass) < 0) {
                fprintf (stderr, "ionice: unknown scheduling class: '%s'\n", val);
                bad = 1;
            }
            class_set = 1;
            break;
        case 'n':
            bad = ion_s32 (val, &level, "invalid class data argument") < 0;
            data_set = 1;
            break;
        case 'p': case 'P': case 'u':
            kind = opt == 'p' ? IOPRIO_WHO_PROCESS : opt == 'P' ? IOPRIO_WHO_PGRP : IOPRIO_WHO_USER;
            if (who && who != kind) {
                fprintf (stderr, "ionice: can handle only one of pid, pgid or uid at once\n");
                bad = 1;
                break;
            }
            who = kind;
            bad_id = opt == 'p' ? "invalid PID argument" : opt == 'P' ? "invalid PGID argument" : "invalid UID argument";
            bad = ion_s32 (val, &id, bad_id) < 0 || ion_add_id (&pids, &npid, &pcap, id) < 0;
            break;
        default: bad = 1;
        }
    }
    int argc = g.noperands;
    char **argv = g.operands;           /* freed below */
    if (bad) {
        bos_getopt_free (&g);
        free (pids);
        return EXECUTION_FAILURE;
    }

    if (class_set && (klass < IOPRIO_CLASS_NONE || klass > IOPRIO_CLASS_IDLE) && !ignore_fail)
        fprintf (stderr, "ionice: unknown prio class %d\n", klass);
    if (klass == IOPRIO_CLASS_NONE || klass == IOPRIO_CLASS_IDLE) {
        if (data_set && !ignore_fail)
            fprintf (stderr, "ionice: ignoring given class data for %s class\n",
                     klass == IOPRIO_CLASS_IDLE ? "idle" : "none");
        level = (klass == IOPRIO_CLASS_IDLE) ? 7 : 0;
    }

    if (npid > 0) {
        ion_targets t = { who, class_set || data_set, klass, level, ignore_fail, pids, npid, argv, argc, bad_id };
        int own = 0, rc;
        /* Process 0 is ionice itself, not the shell; so is group 0 where
           programs have groups of their own. */
        if (t.set && (who == IOPRIO_WHO_PROCESS || (who == IOPRIO_WHO_PGRP && job_control)))
            for (int i = 0; i < npid + argc && !own; i++)
                own = i < npid ? !pids[i] : !strtol (argv[i - npid], NULL, 10);
        rc = own ? bos_own_life ("ionice", ion_target_work, &t) : ion_target_work (&t);
        free (pids);
        bos_getopt_free (&g);
        return rc;
    }

    if (!argc) {
        bos_getopt_free (&g);
        if (class_set || data_set) {
            fprintf (stderr, "ionice: bad usage\n");
            return ion_tryhelp ();
        }
        return print_ioprio (IOPRIO_WHO_PROCESS, 0);
    }

    /* Command form: set our intended class, then fork+exec it. */
    bos_child_wait child_wait;
    if (bos_child_wait_begin (&child_wait) < 0) {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        bos_getopt_free (&g); return EXECUTION_FAILURE;
    }

    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) { builtin_error ("fork: %s", strerror (errno)); bos_child_wait_end (&child_wait); bos_getopt_free (&g); return EXECUTION_FAILURE; }
    if (pid == 0) {
        bos_child_wait_child (&child_wait);
        if (ioprio_set_id (IOPRIO_WHO_PROCESS, 0, klass, level) < 0 && !ignore_fail) {
            fprintf (stderr, "ionice: ioprio_set failed: %s\n", strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        execvp (argv[0], argv);
        int saved = errno;
        fprintf (stderr, "ionice: failed to execute %s: %s\n", argv[0], strerror (saved));
        _exit (saved == ENOENT ? 127 : 126);
    }
    bos_getopt_free (&g);
    int wst = 0, status = EXECUTION_SUCCESS; pid_t w;
    while ((w = bos_wait_program (pid, &wst)) < 0 && errno == EINTR) ;
    bos_child_wait_end (&child_wait);
    if (w < 0) { builtin_error ("waitpid: %s", strerror (errno)); return EXECUTION_FAILURE; }
    if (WIFEXITED (wst)) status = WEXITSTATUS (wst);
    else if (WIFSIGNALED (wst)) status = 128 + WTERMSIG (wst);
    return status;
}

char *ionice_doc[] = {
    "Get or set the I/O scheduling class and priority of a process.",
    "",
    "    ionice [-c CLASS] [-n LEVEL] -p PID...      set (or get) for PIDs",
    "    ionice [-c CLASS] [-n LEVEL] command [args] set for a new process",
    "    ionice -p PID                               print PID's class/priority",
    "",
    "    -c CLASS  none|0, realtime|1, best-effort|2, idle|3",
    "    -n LEVEL  0 (highest) .. 7 (lowest); default 4",
    "    -p PID    operate on an existing process (repeatable)",
    "    -P PGID   operate on a process group",
    "    -u UID    operate on all processes of a user",
    "    -t        ignore set failures",
    "",
    "PID 0 is ionice itself, which ends at once: the shell keeps its class.",
    "",
    "On a kernel without I/O priorities every process reads as none, and",
    "setting a class has no effect.",
    (char *) NULL
};

struct builtin ionice_struct = {
    "ionice",
    ionice_builtin,
    BUILTIN_ENABLED,
    ionice_doc,
    "ionice [-c CLASS] [-n LEVEL] [-t] {-p PID... | -P PGID... | -u UID... | command [args]}",
    0
};
