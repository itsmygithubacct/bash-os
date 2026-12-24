/* SPDX-License-Identifier: MIT */
/* waitpid: wait for the end of any processes. Written for bash-os from
   waitpid(1), pidfd_open(2) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/syscall.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "utility-signal.h"

enum { WP_TIMEOUT = 3 };

/* A number from 1 to MOST, or 0 with a message that starts with WHAT. */
static long long
wp_number (const char *text, const char *what, long long most)
{
    char *end;
    errno = 0;
    long long n = strtoll (text, &end, 10);
    if (end == text || *end)
        builtin_error ("%s: '%s'", what, text);
    else if (errno || n < 1 || n > most)
        builtin_error ("%s: '%s': %s", what, text, strerror (ERANGE));
    else
        return n;
    return 0;
}

static long long
wp_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

/* Wait for COUNT of the processes in P. LIMIT: nanoseconds, or 0. After a
   signal that ends the command, the caller closes P first. */
static int
wp_wait (struct pollfd *p, const int *pid, int n, int count, long long limit, int verbose)
{
    long long end = wp_now () + limit;
    while (count > 0) {
        long long left = limit ? end - wp_now () : 0;
        struct timespec wait = { left > 0 ? left / 1000000000 : 0, left > 0 ? left % 1000000000 : 0 };
        int r = ppoll (p, (nfds_t) n, limit ? &wait : NULL, NULL);
        if (interrupt_state || bos_program_is_dead ())
            return EXECUTION_FAILURE;
        if (r < 0 && errno == EINTR) {
            run_pending_traps ();
            continue;
        }
        if (r < 0) {
            builtin_error ("failure during wait: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        if (!r) {
            if (verbose)
                puts ("Timeout expired");
            return WP_TIMEOUT;
        }
        for (int i = 0; i < n; i++)
            if (p[i].fd >= 0 && p[i].revents) {
                if (verbose)
                    printf ("PID %d finished\n", pid[i]);
                close (p[i].fd);
                p[i].fd = -1;
                count--;
            }
    }
    return EXECUTION_SUCCESS;
}

int
waitpid_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "verbose", BOS_NO_ARG, 'v' }, { "timeout", BOS_REQ_ARG, 't' }, { "exited", BOS_NO_ARG, 'e' },
        { "count", BOS_REQ_ARG, 'c' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("waitpid");
    int option, verbose = 0, exited = 0, alive = 0, rc = EXECUTION_FAILURE, *pid = NULL;
    long long count = 0;
    double seconds = 0;
    struct pollfd *p = NULL;
    bos_getopt g;
    bos_getopt_init (&g, prog, "vt:c:eVh", longs, list);
    while ((option = bos_getopt_next (&g)) != -1) {
        switch (option) {
        case 'v': verbose = 1; break;
        case 't': {
            char *end;
            errno = 0;
            seconds = strtod (g.optarg, &end);
            if (end == g.optarg || *end) {
                builtin_error ("Could not parse timeout: '%s'", g.optarg);
                goto done;
            }
            break;
        }
        case 'e': exited = 1; break;
        case 'c':
            if (!(count = wp_number (g.optarg, "Invalid count", LLONG_MAX)))
                goto done;
            break;
        case 'V':
            puts ("waitpid from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("waitpid"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
        if (count && exited) {
            builtin_error ("mutually exclusive arguments: --count --exited");
            goto done;
        }
    }
    if (!g.noperands) {
        builtin_error ("no PIDs specified");
        goto done;
    }
    if (count > g.noperands) {
        builtin_error ("can't wait for %lld of %d PIDs", count, g.noperands);
        goto done;
    }
    pid = xmalloc ((size_t) g.noperands * sizeof *pid);
    p = xmalloc ((size_t) g.noperands * sizeof *p);
    for (int i = 0; i < g.noperands; i++) {
        p[i].fd = -1;
        p[i].events = POLLIN;
        p[i].revents = 0;
    }
    for (int i = 0; i < g.noperands; i++)
        if (!(pid[i] = (int) wp_number (g.operands[i], "failed to parse pid", INT_MAX)))
            goto done;
    for (int i = 0; i < g.noperands; i++) {
        p[i].fd = (int) syscall (434 /* pidfd_open */, pid[i], 0);
        if (p[i].fd >= 0)
            alive++;
        else if (errno != ESRCH || !exited) {
            builtin_error ("could not open pid %d: %s", pid[i], strerror (errno));
            goto done;
        } else if (verbose)
            builtin_error ("PID %d has exited, skipping", pid[i]);
    }
    if (!count || count > alive)
        count = alive;
    /* What the kernel takes for no time of a timer; the longest are cut. */
    if (!(seconds > -1e-9 && seconds < 0x1p63)) {
        builtin_error ("could not set timer: %s", strerror (EINVAL));
        goto done;
    }
    double limit = seconds > 0 ? seconds * 1e9 : 0;
    rc = wp_wait (p, pid, g.noperands, (int) count, limit > 9e18 ? 0 : (long long) limit, verbose);
done:
    for (int i = 0; p && i < g.noperands; i++)
        if (p[i].fd >= 0)
            close (p[i].fd);
    free (p);
    free (pid);
    bos_getopt_free (&g);
    QUIT;
    return bos_finish_output (rc);
}

char *waitpid_doc[] = {
    "Wait until processes have ended, also those of others.",
    "",
    "Options:",
    "  -c, --count N    end after N of them",
    "  -e, --exited     leave out those that have ended already",
    "  -t, --timeout S  wait at most S seconds",
    "  -v, --verbose    say what happens",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "Exit Status:",
    "0, 3 when the time was over, or 1 for an error.",
    (char *) NULL
};

struct builtin waitpid_struct = {
    "waitpid", waitpid_builtin, BUILTIN_ENABLED, waitpid_doc,
    "waitpid [-ev] [-c N] [-t SECONDS] PID...", 0
};
