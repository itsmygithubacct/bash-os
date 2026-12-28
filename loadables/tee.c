/* SPDX-License-Identifier: MIT */
/* Copy standard input to independently managed output descriptors. */
/*
 * Descriptor relocation and idle-reader detection adapted from Rash/tee.c.
 *
 * MIT License
 *
 * Copyright (c) 2026 itsmygithubacct
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "write-all.h"

#define TEE_SYNOPSIS "tee [-aip] [--output-error[=MODE]] [file ...]"

char *tee_doc[] = {
    "Copy standard input to standard output and to each file.",
    "",
    "Files are created as needed. Existing files are truncated unless",
    "the input is appended with -a. A lone dash names a file.",
    "",
    "  -a, --append             Add data at the end of each file.",
    "  -i, --ignore-interrupts  While copying, tee ignores interrupts.",
    "  -p                       Select warn-nopipe.",
    "      --output-error[=MODE]",
    "                           Choose how to handle output failures.",
    "      --                   Treat the remaining words as file names.",
    "      --help               Display this help.",
    "      --version            Display the version.",
    "",
    "With warn, report failures and continue with the remaining outputs.",
    "With exit, stop at the first failure, including a failed open.",
    "The warn-nopipe and exit-nopipe modes disregard broken pipes.",
    "--output-error alone selects warn-nopipe. Without -p or --output-error,",
    "normal SIGPIPE handling applies and other failures are reported.",
    "Copying ends at EOF or when no outputs remain. Reported errors return 1.",
    NULL
};

enum tee_mode {
    TEE_DEFAULT, TEE_WARN, TEE_WARN_NOPIPE, TEE_EXIT, TEE_EXIT_NOPIPE
};

struct tee_sink {
    const char *name;
    int fd;
    struct tee_sink *next;
};

static void
tee_error (const char *name, int error)
{
    if (!bos_stopped ())
        fprintf (stderr, "tee: %s: %s\n", bos_qf (name), strerror (error));
}

/* Default mode leaves SIGPIPE alone. If the caller ignores it, an EPIPE
   retires the output quietly, just as in the two nopipe modes. */
static int
tee_report_write (int mode, const char *name, int error)
{
    if (error == EPIPE && mode != TEE_WARN && mode != TEE_EXIT)
        return 0;
    tee_error (name, error);
    return 1;
}

/* An open can borrow any missing standard descriptor, including stderr.
   Move it out of the way before any other I/O or diagnostics. */
static int
tee_open (const char *name, int flags)
{
    int fd;
    do {
        fd = open (name, flags, 0666);
    } while (fd < 0 && errno == EINTR && !bos_stopped ());
    if (fd < 0 || fd > STDERR_FILENO)
        return fd;

    int moved;
    do {
        moved = fcntl (fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    } while (moved < 0 && errno == EINTR && !bos_stopped ());
    int saved = errno;
    close (fd);
    errno = saved;
    return moved;
}

/* Remove a target in constant time, preserving the order of later writes.
   A write failure already diagnosed this target. Only report a new failure
   on close when the preceding writes succeeded. */
static int
tee_retire (struct tee_sink **link, int check_close)
{
    struct tee_sink *sink = *link;
    *link = sink->next;
    if (sink->fd != STDOUT_FILENO && close (sink->fd) < 0 && check_close) {
        tee_error (sink->name, errno);
        return 1;
    }
    return 0;
}

/* In the nopipe modes even an idle producer must not strand tee after
   its last reader goes away. Watch the first pipe, then its successor
   if it disconnects. Never turn a nonblocking read into a blocking one. */
static int
tee_watch_pipe (int fd)
{
    struct stat st;
    int flags = fcntl (STDIN_FILENO, F_GETFL);
    if (flags < 0 || (flags & O_NONBLOCK) || (flags & O_ACCMODE) == O_WRONLY
        || fstat (fd, &st) < 0)
        return 0;
    /* A socket error can be something other than a lost reader. Let
       write determine the error in that case. */
    if (S_ISFIFO (st.st_mode))
        return POLLERR | POLLHUP;
    return S_ISSOCK (st.st_mode) ? POLLHUP : 0;
}

static int
tee_copy (struct tee_sink **first, int mode, int stop_on_error)
{
    unsigned char block[8192];
    int status = 0;
    int nopipe = mode == TEE_WARN_NOPIPE || mode == TEE_EXIT_NOPIPE;
    struct tee_sink *watched = NULL;
    int watch = 0;

    while (*first && !bos_stopped ()) {
        if (nopipe && watched != *first) {
            watched = *first;
            watch = tee_watch_pipe (watched->fd);
        }
        if (watch) {
            struct pollfd fds[2] = {
                { .fd = STDIN_FILENO, .events = POLLIN },
                { .fd = watched->fd }
            };
            int ready = poll (fds, 2, -1);
            if (bos_stopped ())
                break;
            if (ready < 0 && errno == EINTR)
                continue;
            /* Prefer input already available. If polling is unavailable,
               read and write still give the actual I/O errors. */
            if (ready > 0 && !fds[0].revents && (fds[1].revents & watch)) {
                if (tee_retire (first, 1)) {
                    status = 1;
                    if (stop_on_error)
                        return 1;
                }
                continue;
            }
        }

        ssize_t n = bos_read (STDIN_FILENO, block, sizeof block);
        if (bos_stopped () || n == 0)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fprintf (stderr, "tee: read error: %s\n", strerror (errno));
            return 1;
        }

        struct tee_sink **link = first;
        while (*link && !bos_stopped ()) {
            struct tee_sink *sink = *link;
            size_t sent = bos_write_until (sink->fd, block, (size_t) n, bos_stopped);
            if (sent == (size_t) n) {
                link = &sink->next;
                continue;
            }
            int error = errno;
            if (bos_stopped ())
                return 1;
            int report = tee_report_write (mode, sink->name, error);
            status |= report;
            tee_retire (link, 0);
            if (report && stop_on_error)
                return 1;
        }
    }
    return bos_stopped () ? 1 : status;
}

static int
tee_run (const bos_getopt *args, int append, int ignore_int, int mode)
{
    struct sigaction ignore = { .sa_handler = SIG_IGN }, old_int, old_pipe;
    int changed_int = 0, changed_pipe = 0, status = 0;
    int stop_on_error = mode == TEE_EXIT || mode == TEE_EXIT_NOPIPE;
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
    struct tee_sink *storage = calloc ((size_t) args->noperands + 1, sizeof *storage);
    if (!storage) {
        builtin_error ("memory exhausted");
        return 1;
    }

    struct tee_sink *first = storage, *last = first;
    first->fd = STDOUT_FILENO;
    first->name = "standard output";
    sigemptyset (&ignore.sa_mask);
    if (ignore_int) {
        if (sigaction (SIGINT, &ignore, &old_int) < 0)
            goto signal_error;
        changed_int = 1;
    }
    if (mode != TEE_DEFAULT) {
        if (sigaction (SIGPIPE, &ignore, &old_pipe) < 0)
            goto signal_error;
        changed_pipe = 1;
    }

    /* Drain any shell output before switching to descriptor writes. */
    if (fflush (stdout) == EOF) {
        int error = errno ? errno : EIO;
        clearerr (stdout);
        status = tee_report_write (mode, first->name, error);
        if (status && stop_on_error)
            goto done;
        first = NULL;
    }
    for (int i = 0; i < args->noperands && !bos_stopped (); ++i) {
        const char *path = args->operands[i];
        int fd = tee_open (path, flags);
        if (fd < 0) {
            tee_error (path, errno);
            status = 1;
            if (stop_on_error)
                goto done;
            continue;
        }
        struct tee_sink *sink = &storage[i + 1];
        sink->name = path;
        sink->fd = fd;
        if (first)
            last->next = sink;
        else
            first = sink;
        last = sink;
    }
    status |= tee_copy (&first, mode, stop_on_error);
    goto done;

signal_error:
    builtin_error ("sigaction: %s", strerror (errno));
    status = 1;
done:
    while (first)
        status |= tee_retire (&first, 1);
    free (storage);
    if (changed_pipe && sigaction (SIGPIPE, &old_pipe, NULL) < 0) {
        builtin_error ("sigaction: %s", strerror (errno));
        status = 1;
    }
    if (changed_int && sigaction (SIGINT, &old_int, NULL) < 0) {
        builtin_error ("sigaction: %s", strerror (errno));
        status = 1;
    }
    return status;
}

int
tee_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "append",            BOS_NO_ARG, 'a' },
        { "ignore-interrupts", BOS_NO_ARG, 'i' },
        { "output-error",      BOS_OPT_ARG, 'p' },
        { "help",              BOS_NO_ARG, BOS_OPT_HELP },
        { "version",           BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    static const char *const modes[] = {
        "warn", "warn-nopipe", "exit", "exit-nopipe", NULL
    };
    static const int values[] = {
        TEE_WARN, TEE_WARN_NOPIPE, TEE_EXIT, TEE_EXIT_NOPIPE
    };
    bos_getopt args;
    int opt, append = 0, ignore_int = 0, mode = TEE_DEFAULT, status = 1;

    bos_getopt_init (&args, "tee", "aip", options, list);
    while ((opt = bos_getopt_next (&args)) != -1) {
        switch (opt) {
        case 'a':
            append = 1;
            break;
        case 'i':
            ignore_int = 1;
            break;
        case 'p':
            mode = args.optarg ? bos_argmatch ("tee", "--output-error",
                                              args.optarg, modes, values)
                               : TEE_WARN_NOPIPE;
            if (mode < 0)
                goto done;
            break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("tee")) {
                puts ("Usage: " TEE_SYNOPSIS);
                for (char **line = tee_doc; *line; ++line)
                    puts (*line);
            }
            status = sh_chkwrite (EXECUTION_SUCCESS);
            goto done;
        case BOS_OPT_VERSION:
            puts ("tee (bash-os) 1.0");
            status = sh_chkwrite (EXECUTION_SUCCESS);
            goto done;
        default:
            goto done;
        }
    }
    status = tee_run (&args, append, ignore_int, mode);
done:
    bos_getopt_free (&args);
    return status;
}

struct builtin tee_struct = {
    "tee", tee_builtin, BUILTIN_ENABLED, tee_doc, TEE_SYNOPSIS, 0
};
