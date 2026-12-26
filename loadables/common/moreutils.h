/* SPDX-License-Identifier: MIT */
/* What chronic, ifne, lckdo, mispipe, pee, sponge, vidir, vipe and zrun have in
   common. All of it runs in a process apart (run-apart.h). */
#ifndef BASHOS_MOREUTILS_H
#define BASHOS_MOREUTILS_H

#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include "finish-output.h"

/* Say what is wrong and end with STATUS. */
__attribute__ ((unused, noreturn, format (printf, 2, 3))) static void
mu_die (int status, const char *form, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, form);
    vfprintf (stderr, form, args);
    va_end (args);
    fputc ('\n', stderr);
    exit (status);
}

/* Become the program ARGV; returns, with errno, when it cannot be started. */
__attribute__ ((unused)) static void
mu_exec (char **argv)
{
    bos_run_program (argv[0], argv, NULL);
    bos_exec_program (argv[0], argv, export_env, 1);
}

/* Become the shell for COMMAND. */
__attribute__ ((unused, noreturn)) static void
mu_shell (const char *command)
{
    execle ("/bin/sh", "sh", "-c", "--", command, (char *) NULL, export_env);
    execle ("/proc/self/exe", "bash", "--posix", "-c", "--", command, (char *) NULL, export_env);
    fprintf (stderr, "%s: sh: %s\n", this_command_name, strerror (errno));
    _exit (127);
}

__attribute__ ((unused)) static pid_t
mu_fork (void)
{
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) mu_die (EXECUTION_FAILURE, "fork: %s", strerror (errno));
    return pid;
}

/* A pipe that no program inherits. */
__attribute__ ((unused)) static void
mu_pipe (int *ends)
{
    if (pipe2 (ends, O_CLOEXEC) < 0) mu_die (EXECUTION_FAILURE, "pipe: %s", strerror (errno));
}

/* FD becomes the descriptor TO of a program. */
__attribute__ ((unused)) static void
mu_move (int fd, int to)
{
    if (fd == to) fcntl (fd, F_SETFD, 0);
    else dup2 (fd, to), close (fd);
}

/* The status of waitpid for PID. */
__attribute__ ((unused)) static int
mu_wait (pid_t pid)
{
    int status = 0;
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    return status;
}

__attribute__ ((unused)) static int
mu_code (int status)
{
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* read and write, whole and not ended by a signal that is handled. */
__attribute__ ((unused)) static ssize_t
mu_read (int fd, void *to, size_t size)
{
    ssize_t n;
    while ((n = read (fd, to, size)) < 0 && errno == EINTR)
        ;
    return n;
}

__attribute__ ((unused)) static int
mu_write (int fd, const char *from, size_t size)
{
    while (size) {
        ssize_t n = write (fd, from, size);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        from += n, size -= n;
    }
    return 0;
}

/* Everything that FD gives, added to what is in TEXT; -1 for an error. */
struct mu_text { char *at; size_t size, room; };

__attribute__ ((unused)) static int
mu_read_all (int fd, struct mu_text *text)
{
    for (;;) {
        if (text->room - text->size < 1 << 16) text->at = xrealloc (text->at, text->room = text->room * 2 + (1 << 17));
        ssize_t n = mu_read (fd, text->at + text->size, text->room - text->size - 1);
        if (n <= 0) return n;
        text->size += n;
    }
}

/* Files that go away at the end, also when a signal ends the command. */
static char **mu_temps;
static volatile sig_atomic_t mu_temp_count;

static void
mu_temp_remove (void)
{
    while (mu_temp_count) unlink (mu_temps[--mu_temp_count]);
}

static void
mu_temp_ending (int sig)
{
    mu_temp_remove ();
    signal (sig, SIG_DFL);
    raise (sig);
}

/* A new file, open for writing, with the name FORM, which has six X before
   the last END characters. */
__attribute__ ((unused)) static int
mu_temp_open (char *form, int end)
{
    static const int ends[] = { SIGHUP, SIGINT, SIGTERM };
    sigset_t block, before;
    sigemptyset (&block);
    for (int i = 0; i < 3; i++) sigaddset (&block, ends[i]);
    sigprocmask (SIG_BLOCK, &block, &before);
    int fd = mkostemps (form, end, O_CLOEXEC), error = errno;
    if (fd >= 0) {
        if (!mu_temps) {
            atexit (mu_temp_remove);
            for (int i = 0; i < 3; i++)
                if (signal (ends[i], mu_temp_ending) == SIG_IGN) signal (ends[i], SIG_IGN);
        }
        mu_temps = xrealloc (mu_temps, (mu_temp_count + 1) * sizeof *mu_temps);
        mu_temps[mu_temp_count] = form;
        mu_temp_count++;
    }
    sigprocmask (SIG_SETMASK, &before, NULL);
    errno = error;
    return fd;
}

/* The folder for them. */
__attribute__ ((unused)) static const char *
mu_temp_folder (void)
{
    const char *folder = getenv ("TMPDIR");
    return folder && *folder ? savestring (folder) : "/tmp";
}

/* In the child: the signals as they were for a program. */
__attribute__ ((unused)) static void
mu_child_signals (void)
{
    signal (SIGHUP, SIG_DFL), signal (SIGINT, SIG_DFL), signal (SIGTERM, SIG_DFL), signal (SIGQUIT, SIG_DFL);
}

/* Run ARGV and wait for it. The keyboard's signals are for the program. When
   it cannot be started, *ERROR has the reason. */
#include <sys/mman.h>
__attribute__ ((unused)) static int
mu_run (char **argv, int *error)
{
    volatile int *why = mmap (NULL, sizeof *why, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (why == MAP_FAILED) mu_die (EXECUTION_FAILURE, "%s: %s", this_command_name, strerror (errno));
    struct sigaction ignore = { .sa_handler = SIG_IGN }, interrupt, quit;
    sigaction (SIGINT, &ignore, &interrupt);
    sigaction (SIGQUIT, &ignore, &quit);
    pid_t pid = mu_fork ();
    if (!pid) {
        if (interrupt.sa_handler != SIG_IGN) signal (SIGINT, SIG_DFL);
        if (quit.sa_handler != SIG_IGN) signal (SIGQUIT, SIG_DFL);
        if (mu_temps) signal (SIGHUP, SIG_DFL), signal (SIGTERM, SIG_DFL);
        mu_temp_count = 0;
        mu_exec (argv);
        *why = errno;
        _exit (127);
    }
    int status = mu_wait (pid);
    sigaction (SIGINT, &interrupt, NULL);
    sigaction (SIGQUIT, &quit, NULL);
    *error = *why;
    munmap ((void *) why, sizeof *why);
    return status;
}

/* Edit FILE with the editor of the user; ends the command when that fails. */
__attribute__ ((unused)) static void
mu_edit (char *file)
{
    const char *editor = getenv ("VISUAL");
    if (!editor || !*editor) editor = getenv ("EDITOR");
    if (!editor || !*editor) editor = access ("/usr/bin/editor", X_OK) ? "vi" : "/usr/bin/editor";
    char *words = savestring (editor), **argv = xmalloc ((strlen (editor) / 2 + 3) * sizeof *argv);
    int n = 0, error;
    for (char *word = strtok (words, " \t\n"); word; word = strtok (NULL, " \t\n")) argv[n++] = word;
    if (!n) argv[n++] = "vi";
    char *shown = memset (xmalloc (strlen (editor) + 3), 0, 1);
    for (int i = 0; i < n; i++) strcat (strcat (shown, i ? " " : ""), argv[i]);
    argv[n++] = file;
    argv[n] = NULL;
    int status = mu_run (argv, &error);
    if (error) fprintf (stderr, "%s: %s: %s\n", this_command_name, argv[0], strerror (error));
    if (status) mu_die (2, "%s exited nonzero, aborting", shown);
}

/* The arguments as the builtin got them, for bos_getopt. */
static WORD_LIST *mu_list;
static void (*mu_main) (int, char **);

/* What is left ends here, not in exit. */
static void
mu_whole (int argc, char **argv)
{
    mu_main (argc, argv);
    mu_temp_remove ();
}

__attribute__ ((unused)) static int
mu_start (WORD_LIST *list, void (*main_part) (int, char **))
{
    mu_list = list;
    mu_main = main_part;
    return bos_run_apart_output (list, mu_whole);
}
#endif
