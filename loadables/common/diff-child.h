/* SPDX-License-Identifier: MIT */
/* Run diff for sdiff and diff3: the diff builtin, the diff that PATH leads
   to, or the program that --diff-program names. */
#ifndef BASHOS_DIFF_CHILD_H
#define BASHOS_DIFF_CHILD_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "child-wait.h"
#include "command-run.h"
#include "utility-signal.h"

struct dc_text { char *data; size_t len; };

/* One line of a text. LEN has the newline, unless the file ends without
   one. */
struct dc_line { const char *data; size_t len; };

/* An unnamed file for a child's output or a copy of standard input, on a
   descriptor above those that a child assigns. */
static inline int
dc_scratch (void)
{
    int fd = memfd_create ("bash-os-diff", MFD_CLOEXEC);
    if (fd < 0) {
        FILE *f = tmpfile ();
        if (!f)
            return -1;
        fd = dup (fileno (f));
        fclose (f);
    }
    if (fd >= 0 && fd < 10) {
        int high = fcntl (fd, F_DUPFD_CLOEXEC, 10);
        close (fd);
        fd = high;
    }
    return fd;
}

/* All of FD from its current offset. */
static inline int
dc_read_all (int fd, struct dc_text *t)
{
    size_t cap = 65536;
    t->len = 0;
    if (!(t->data = malloc (cap)))
        return -1;
    for (;;) {
        if (t->len == cap) {
            char *g = cap > (size_t) -1 / 2 ? NULL : realloc (t->data, cap * 2);
            if (!g) {
                errno = ENOMEM;
                goto fail;
            }
            t->data = g;
            cap *= 2;
        }
        ssize_t n = read (fd, t->data + t->len, cap - t->len);
        if (n < 0 && errno == EINTR && !bos_program_is_dead () && !interrupt_state)
            continue;
        if (n < 0)
            goto fail;
        if (n == 0)
            return 0;
        t->len += (size_t) n;
    }
fail:;
    int err = errno;
    free (t->data);
    t->data = NULL;
    t->len = 0;
    errno = err;
    return -1;
}

/* The lines of T; NULL without memory. */
static inline struct dc_line *
dc_split (const struct dc_text *t, size_t *count)
{
    size_t n = 0, at = 0;
    for (size_t i = 0; i < t->len; i++)
        n += t->data[i] == '\n';
    struct dc_line *v = malloc ((n + 2) * sizeof *v);
    if (!v)
        return NULL;
    n = 0;
    while (at < t->len) {
        const char *nl = memchr (t->data + at, '\n', t->len - at);
        size_t len = nl ? (size_t) (nl - (t->data + at)) + 1 : t->len - at;
        v[n].data = t->data + at;
        v[n++].len = len;
        at += len;
    }
    *count = n;
    return v;
}

/* Run ARGV and wait for it. IN_FD and OUT_FD, unless -1, are its standard
   input and output. Returns its exit status, 127 when there is no such
   program, 126 when it cannot run (*ERR has the reason for both), 128 plus
   a signal, or -1 after a message. */
static inline int
dc_run (char **argv, int in_fd, int out_fd, int *err)
{
    int note[2], status = 0;
    bos_child_wait wait_state;

    *err = 0;
    fflush (stdout);
    fflush (stderr);
    if (pipe2 (note, O_CLOEXEC) < 0) {
        builtin_error ("pipe: %s", strerror (errno));
        return -1;
    }
    if (bos_child_wait_begin (&wait_state) < 0) {
        builtin_error ("fork: %s", strerror (errno));
        close (note[0]);
        close (note[1]);
        return -1;
    }
    pid_t pid = fork ();
    if (pid == 0) {
        bos_child_wait_child (&wait_state);
        bos_prepare_child ();
        int high = fcntl (note[1], F_DUPFD_CLOEXEC, 10);
        close (note[0]);
        close (note[1]);
        if (high < 0 || (in_fd >= 0 && dup2 (in_fd, STDIN_FILENO) < 0)
            || (out_fd >= 0 && dup2 (out_fd, STDOUT_FILENO) < 0))
            _exit (2);
        bos_run_program (argv[0], argv, NULL);
        maybe_make_export_env ();
        bos_exec_program (argv[0], argv, export_env, 1);
        int e = errno;
        while (write (high, &e, sizeof e) < 0 && errno == EINTR && !bos_program_is_dead ())
            ;
        _exit (e == ENOENT ? 127 : 126);
    }
    int fork_error = errno;
    close (note[1]);
    if (pid > 0) {
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
        while (read (note[0], err, sizeof *err) < 0 && errno == EINTR && !bos_program_is_dead ())
            ;
    }
    close (note[0]);
    bos_child_wait_end (&wait_state);
    if (pid < 0) {
        builtin_error ("fork: %s", strerror (fork_error));
        return -1;
    }
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

/* A message for STATUS of the program NAME; 1 when it could not do its
   work. A comparison ends with 0 or 1, an editor with 0. */
static inline int
dc_failed (const char *name, int status, int worst)
{
    if (status >= 0 && status <= worst)
        return 0;
    if (status == 127)
        builtin_error ("subsidiary program '%s' not found", name);
    else if (status == 126)
        builtin_error ("subsidiary program '%s' could not be invoked", name);
    else if (status >= 0)
        builtin_error ("subsidiary program '%s' failed (exit status %d)", name, status);
    return 1;
}

#endif
