/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   An output that is written under a temporary name beside its target. When
   INT, TERM or HUP ends the process, the unfinished file goes away first.
   One such file at a time. */
#ifndef BASHOS_TEMP_OUTPUT_H
#define BASHOS_TEMP_OUTPUT_H

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "trap.h"

static const int bos_temp_ends[] = { SIGINT, SIGTERM, SIGHUP };
static char bos_temp_name[PATH_MAX];
static struct { struct sigaction old; int set; } bos_temp_saved[3];

/* The name is finished with: it was renamed or removed. */
static void
bos_temp_done (void)
{
    for (int i = 0; i < 3; i++)
        if (bos_temp_saved[i].set) {
            sigaction (bos_temp_ends[i], &bos_temp_saved[i].old, NULL);
            bos_temp_saved[i].set = 0;
        }
    bos_temp_name[0] = '\0';
}

static void
bos_temp_ending (int sig)
{
    if (bos_temp_name[0])
        unlink (bos_temp_name);
    bos_temp_done ();
    raise (sig);                /* arrives when this handler returns */
}

/* mkstemp (NAME), with NAME removed by the signals that end this process.
   A signal that is ignored, or for which the shell has a trap, does not. */
static int
bos_temp_open (char *name)
{
    sigset_t block, before;
    struct sigaction act = { .sa_handler = bos_temp_ending };
    int fd;

    sigemptyset (&block);
    for (int i = 0; i < 3; i++)
        sigaddset (&block, bos_temp_ends[i]);
    act.sa_mask = block;
    sigprocmask (SIG_BLOCK, &block, &before);
    fd = mkstemp (name);
    if (fd >= 0 && strlen (name) < sizeof bos_temp_name) {
        int failed = errno;
        bos_temp_done ();
        strcpy (bos_temp_name, name);
        for (int i = 0; i < 3; i++) {
            if (signal_is_trapped (bos_temp_ends[i]) || signal_is_ignored (bos_temp_ends[i])
                || sigaction (bos_temp_ends[i], NULL, &bos_temp_saved[i].old) < 0
                || bos_temp_saved[i].old.sa_handler == SIG_IGN)
                continue;
            bos_temp_saved[i].set = sigaction (bos_temp_ends[i], &act, NULL) == 0;
        }
        errno = failed;
    }
    sigprocmask (SIG_SETMASK, &before, NULL);
    return fd;
}
#endif
