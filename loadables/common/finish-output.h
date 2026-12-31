/* SPDX-License-Identifier: MIT */
/* The end of a command's output: a failed write is an error, a reader that has
   gone ends the command as it ends any other one. */
#ifndef BASHOS_FINISH_OUTPUT_H
#define BASHOS_FINISH_OUTPUT_H

#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "run-apart.h"

BOS_SHARED int bos_finish_output (int rc);

BOS_SHARED int bos_output_error (void);

BOS_SHARED int bos_finish_perl (int rc);

/* Closed standard files stay unusable, but no other file can take their number
   and with it what is meant for them. HELD is for bos_release_closed. */
BOS_SHARED int bos_hold_closed (int held[3]);

BOS_SHARED void bos_release_closed (const int held[3], int n);

BOS_STATE void (*bos_output_main) (int, char **);
BOS_STATE char bos_output_space[1 << 16];

/* The shell's; a module can be loaded into one without it. */
extern int bashos_stdout_errors_apart __attribute__ ((weak));

BOS_SHARED void bos_output_start (int argc, char **argv);

BOS_SHARED int bos_run_apart_output (WORD_LIST *list, void (*main_part) (int, char **));

#ifdef BOS_BODIES
/* RC, or 1 with a message when standard output could not be written. */
BOS_SHARED int
bos_finish_output (int rc)
{
    int error = bos_output_error ();
    if (!error)
        return rc;
    clearerr (stdout);
    if (error == EPIPE || error == EBADF)
        return rc;
    builtin_error ("write error: %s", strerror (error));
    return EXECUTION_FAILURE;
}

/* Write out what was printed: 0, or why some of it was lost. A write that
   failed earlier has left only its mark; one more byte fails the same way. */
BOS_SHARED int
bos_output_error (void)
{
    errno = 0;
    if (!fflush (stdout) && !ferror (stdout))
        return 0;
    if (!errno && write (STDOUT_FILENO, "\n", 1) >= 0)
        return EIO;
    return errno;
}

/* The end of a program of Perl: lost output is status 1 when all else went
   well. */
BOS_SHARED int
bos_finish_perl (int rc)
{
    int error = bos_output_error ();
    if (!error)
        return rc;
    clearerr (stdout);
    fprintf (stderr, "Unable to flush stdout: %s\n", strerror (error));
    return rc ? rc : EXECUTION_FAILURE;
}

BOS_SHARED int
bos_hold_closed (int held[3])
{
    int n = 0;
    for (int fd = 0; fd < 3; fd++)
        if (fcntl (fd, F_GETFD) < 0 && errno == EBADF
            && (held[n] = open ("/dev/null", (fd ? O_RDONLY : O_WRONLY) | O_CLOEXEC)) >= 0)
            n++;
    return n;
}

BOS_SHARED void
bos_release_closed (const int held[3], int n)
{
    while (n)
        close (held[--n]);
}

BOS_SHARED void
bos_output_start (int argc, char **argv)
{
    /* util-linux programs do not write their output before a message. */
    if (&bashos_stdout_errors_apart)
        bashos_stdout_errors_apart = 1;
    bos_pipe_as_given ();
    /* The shell writes line by line, which would hide why a write failed. */
    clearerr (stdout);
    if (!isatty (STDOUT_FILENO)) {
        setvbuf (stdout, bos_output_space, _IOFBF, sizeof bos_output_space);
#if defined (__GLIBC__)
        /* On a stream in use (0x800, _IO_CURRENTLY_PUTTING) glibc sees no
           room in the new buffer and would send the first piece at once. */
        if (stdout->_flags & 0x800)
            stdout->_IO_write_end = stdout->_IO_buf_end;
#endif
    }
    bos_output_main (argc, argv);
    _exit (bos_finish_output (0));
}

/* bos_run_apart for a command that prints: SIGPIPE stays as it was. */
BOS_SHARED int
bos_run_apart_output (WORD_LIST *list, void (*main_part) (int, char **))
{
    bos_output_main = main_part;
    return bos_run_apart (list, bos_output_start);
}
#endif
#endif
