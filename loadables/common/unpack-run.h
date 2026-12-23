/* SPDX-License-Identifier: MIT */
/* Run grep, diff or cmp on the output of a decompressor, for zgrep, zdiff
   and their relatives. Each side is a child that runs the builtin of that
   name, or the program where there is no builtin (lzop), connected by
   pipes, so no decompressed text reaches the disk. */
#ifndef BASHOS_UNPACK_RUN_H
#define BASHOS_UNPACK_RUN_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child-wait.h"
#include "command-run.h"

/* A growing argument vector. The words are borrowed. */
struct bos_args { char **v; int n, cap; };

static inline void
bos_args_add (struct bos_args *a, const char *word)
{
    if (a->n + 1 >= a->cap) {
        a->cap = a->cap ? a->cap * 2 : 16;
        a->v = xrealloc (a->v, (size_t) a->cap * sizeof *a->v);
    }
    a->v[a->n++] = (char *) word;
    a->v[a->n] = NULL;
}

static inline void
bos_args_copy (struct bos_args *to, const struct bos_args *from)
{
    for (int i = 0; i < from->n; i++)
        bos_args_add (to, from->v[i]);
}

/* What reads and writes in one run. FIRST and SECOND are decompressor
   commands or NULL. With both, the tool reads FIRST as /dev/fd/5 and
   SECOND as standard input. The output of the tool goes to OUT_FD, or to
   standard output when that is -1. */
struct bos_unpack {
    char **first, **second, **tool;
    int out_fd;
    int first_status, second_status;
};

static inline int
bos_unpack_status (int status)
{
    return WIFEXITED (status) ? WEXITSTATUS (status) : WIFSIGNALED (status) ? 128 + WTERMSIG (status) : 2;
}

/* The child: IN_FD and OUT_FD (or -1) become its standard streams and
   EXTRA (or -1) its descriptor 5. Every pipe end is closed, since a
   builtin runs without exec and close-on-exec would not apply. */
static inline void
bos_unpack_child (char **argv, int in_fd, int out_fd, int extra, const int *pipes, int npipes)
{
    bos_prepare_child ();
    if ((in_fd >= 0 && dup2 (in_fd, STDIN_FILENO) < 0) || (out_fd >= 0 && dup2 (out_fd, STDOUT_FILENO) < 0)
        || (extra >= 0 && dup2 (extra, 5) < 0))
        _exit (2);
    for (int i = 0; i < npipes; i++)
        if (pipes[i] > 5)
            close (pipes[i]);
    bos_run_program (argv[0], argv, NULL);
    maybe_make_export_env ();
    bos_exec_program (argv[0], argv, export_env, 1);
    int err = errno;
    fprintf (stderr, "%s: %s\n", argv[0], err == ENOENT ? "command not found" : strerror (err));
    _exit (err == ENOENT ? 127 : 126);
}

/* Returns the status of the tool, 128 plus the number of a signal that
   ended it, or 2 after a message. */
static inline int
bos_unpack_run (struct bos_unpack *u)
{
    enum { A_READ, A_WRITE, B_READ, B_WRITE, NULL_FD, PIPES };
    int fd[PIPES] = { -1, -1, -1, -1, -1 };
    pid_t pids[3] = { -1, -1, -1 };
    int status[3] = { 0, 0, 0 };
    int rc = 2, failed = 0;
    bos_child_wait wait_state;

    fflush (stdout);
    fflush (stderr);
    for (int i = 0; i < 2 && !failed; i++) {
        int two[2];
        if (!(i ? u->second : u->first))
            continue;
        if (pipe2 (two, O_CLOEXEC) < 0) {
            failed = errno;
            break;
        }
        /* Above every descriptor that a child assigns. */
        for (int j = 0; j < 2; j++) {
            fd[2 * i + j] = fcntl (two[j], F_DUPFD_CLOEXEC, 10);
            if (fd[2 * i + j] < 0)
                failed = errno;
            close (two[j]);
        }
    }
    if (!failed && u->second) {
        int null_fd = open ("/dev/null", O_RDONLY | O_CLOEXEC);
        fd[NULL_FD] = null_fd < 0 ? -1 : fcntl (null_fd, F_DUPFD_CLOEXEC, 10);
        if (null_fd >= 0)
            close (null_fd);
    }
    if (!failed && bos_child_wait_begin (&wait_state) < 0)
        failed = errno;
    if (failed) {
        builtin_error ("pipe: %s", strerror (failed));
        goto out;
    }
    for (int i = 0; i < 3; i++) {
        char **argv = i == 0 ? u->first : i == 1 ? u->second : u->tool;
        if (!argv)
            continue;
        pids[i] = fork ();
        if (pids[i] < 0) {
            failed = errno;
            break;
        }
        if (pids[i] == 0) {
            bos_child_wait_child (&wait_state);
            if (i < 2)
                bos_unpack_child (argv, i ? fd[NULL_FD] : -1, fd[2 * i + 1], -1, fd, PIPES);
            bos_unpack_child (argv, u->second ? fd[B_READ] : fd[A_READ], u->out_fd, u->second ? fd[A_READ] : -1, fd,
                              PIPES);
        }
    }
    for (int i = 0; i < PIPES; i++)
        if (fd[i] >= 0) {
            close (fd[i]);
            fd[i] = -1;
        }
    for (int i = 2; i >= 0; i--)
        if (pids[i] > 0) {
            if (failed)
                kill (pids[i], SIGTERM);
            while (bos_waitpid (pids[i], &status[i], 0) < 0 && errno == EINTR)
                ;
        }
    bos_child_wait_end (&wait_state);
    if (failed) {
        builtin_error ("fork: %s", strerror (failed));
        goto out;
    }
    u->first_status = bos_unpack_status (status[0]);
    u->second_status = bos_unpack_status (status[1]);
    rc = bos_unpack_status (status[2]);
out:
    for (int i = 0; i < PIPES; i++)
        if (fd[i] >= 0)
            close (fd[i]);
    return rc;
}

/* Whether NAME ends in one of the space-separated SUFFIXES. A suffix that
   starts with "?" takes "-" or "." there. */
static inline int
bos_unpack_suffix (const char *name, const char *suffixes)
{
    size_t n = strlen (name);
    while (*suffixes) {
        size_t m = strcspn (suffixes, " ");
        if (n >= m && m) {
            const char *end = name + n - m;
            if (suffixes[0] == '?' ? (*end == '-' || *end == '.') && !memcmp (end + 1, suffixes + 1, m - 1)
                                   : !memcmp (end, suffixes, m))
                return 1;
        }
        suffixes += m;
        while (*suffixes == ' ')
            suffixes++;
    }
    return 0;
}

/* The program that made NAME, going by its suffix; NULL for an unknown one. */
static inline const char *
bos_unpack_program (const char *name)
{
    if (bos_unpack_suffix (name, "?z ?Z _z ?gz .taz .tgz"))
        return "gzip";
    if (bos_unpack_suffix (name, "?bz2 ?tbz ?tbz2"))
        return "bzip2";
    if (bos_unpack_suffix (name, "?lzo ?tzo"))
        return "lzop";
    if (bos_unpack_suffix (name, "?zst ?tzst"))
        return "zstd";
    if (bos_unpack_suffix (name, "?lz4"))
        return "lz4";
    if (bos_unpack_suffix (name, "?xz ?lzma ?lz .tlz .txz"))
        return "xz";
    return NULL;
}

#endif
