/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   Files and folders under temporary names. When INT, TERM or HUP ends the
   command they go away first, whether it has a process of its own or runs in
   the shell. */
#ifndef BASHOS_TEMP_FILES_H
#define BASHOS_TEMP_FILES_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "trap.h"

enum { BOS_TEMPS = 4, BOS_TEMP_ENDS = 3 };
static const int bos_temp_ends[BOS_TEMP_ENDS] = { SIGINT, SIGTERM, SIGHUP };
static struct { volatile sig_atomic_t used; int dir; char name[PATH_MAX]; } bos_temps[BOS_TEMPS];
static struct { struct sigaction old; int set; } bos_temp_saved[BOS_TEMP_ENDS];

static void
bos_temp_unwatch (void)
{
    for (int i = 0; i < BOS_TEMP_ENDS; i++)
        if (bos_temp_saved[i].set) {
            sigaction (bos_temp_ends[i], &bos_temp_saved[i].old, NULL);
            bos_temp_saved[i].set = 0;
        }
}

static void
bos_temp_ending (int sig)
{
    /* The last one first: a folder stands before what is in it. */
    for (int i = BOS_TEMPS; i-- > 0;) {
        if (bos_temps[i].used && unlinkat (bos_temps[i].dir, bos_temps[i].name, 0) < 0)
            unlinkat (bos_temps[i].dir, bos_temps[i].name, AT_REMOVEDIR);
        bos_temps[i].used = 0;
    }
    bos_temp_unwatch ();
    raise (sig);                /* arrives when this handler returns */
}

/* Hold the signals back: before a file is made, until its name is added. */
static void
bos_temp_hold (sigset_t *before)
{
    sigset_t block;
    sigemptyset (&block);
    for (int i = 0; i < BOS_TEMP_ENDS; i++)
        sigaddset (&block, bos_temp_ends[i]);
    sigprocmask (SIG_BLOCK, &block, before);
}

/* NAME, below the open folder DIR or AT_FDCWD, is removed by the signals that
   end the command, until bos_temp_done. A signal that is ignored, or for which
   the shell has a trap, ends nothing. */
static void
bos_temp_add (int dir, const char *name)
{
    int i = 0, error = errno;
    while (i < BOS_TEMPS && bos_temps[i].used)
        i++;
    if (i < BOS_TEMPS && strlen (name) < sizeof bos_temps[i].name) {
        bos_temps[i].dir = dir;
        strcpy (bos_temps[i].name, name);
        bos_temps[i].used = 1;
        struct sigaction act = { .sa_handler = bos_temp_ending };
        for (int k = 0; k < BOS_TEMP_ENDS; k++)
            sigaddset (&act.sa_mask, bos_temp_ends[k]);
        for (int k = 0; k < BOS_TEMP_ENDS; k++) {
            if (bos_temp_saved[k].set || signal_is_trapped (bos_temp_ends[k])
                || signal_is_ignored (bos_temp_ends[k])
                || sigaction (bos_temp_ends[k], NULL, &bos_temp_saved[k].old) < 0
                || bos_temp_saved[k].old.sa_handler == SIG_IGN)
                continue;
            bos_temp_saved[k].set = sigaction (bos_temp_ends[k], &act, NULL) == 0;
        }
    }
    errno = error;
}

/* NAME is finished with: it has its final name, or is gone. */
static void
bos_temp_done (const char *name)
{
    int left = 0, error = errno;
    for (int i = 0; i < BOS_TEMPS; i++) {
        if (bos_temps[i].used && !strcmp (bos_temps[i].name, name))
            bos_temps[i].used = 0;
        left |= bos_temps[i].used;
    }
    if (!left)
        bos_temp_unwatch ();
    errno = error;
}

/* mkstemp (NAME) for such a file. */
__attribute__ ((unused)) static int
bos_temp_open (char *name)
{
    sigset_t before;
    bos_temp_hold (&before);
    int fd = mkstemp (name), error = errno;
    if (fd >= 0)
        bos_temp_add (AT_FDCWD, name);
    sigprocmask (SIG_SETMASK, &before, NULL);
    errno = error;
    return fd;
}
#endif
