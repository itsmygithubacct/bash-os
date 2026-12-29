/* SPDX-License-Identifier: MIT */
/* Preserve the shell's SIGCHLD handler and pending background-job signals
   while a raw-fork wrapper waits for its own child, and let that child decide
   what ^C means. */
#ifndef BASHOS_CHILD_WAIT_H
#define BASHOS_CHILD_WAIT_H

#include "runtime.h"
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include "utility-signal.h"

typedef struct {
    sigset_t previous_mask;
    struct sigaction previous_action;
} bos_child_wait;

BOS_SHARED int bos_child_wait_begin (bos_child_wait *state);

BOS_SHARED void bos_child_wait_child (const bos_child_wait *state);

BOS_SHARED void bos_child_wait_end (const bos_child_wait *state);

/* fork with the guard on in the parent; -1 when there is no process. */
BOS_SHARED pid_t bos_child_fork (bos_child_wait *state);

/* Wait for it and take the guard off: its status as the shell gives it, or -1. */
BOS_SHARED int bos_child_status (const bos_child_wait *state, pid_t pid);

/* This process was forked for one tool. */
extern int bashos_util_child;
#pragma weak bashos_util_child

/* For the shell: the program PID, that a tool ran, was ended by a signal. It
   says so as after a program of its own. */
extern int bashos_utility_ended;
extern pid_t bashos_utility_pid;
#pragma weak bashos_utility_ended
#pragma weak bashos_utility_pid

BOS_STATE volatile sig_atomic_t bos_interrupted;

BOS_SHARED void bos_note_interrupt (int signal);

BOS_STATE volatile sig_atomic_t bos_quit_noted;

BOS_SHARED void bos_note_quit (int signal);

BOS_SHARED pid_t bos_wait_program (pid_t pid, int *status);

/* For callers that block terminal signals across fork. Keep SIGCHLD
   blocked in MASK until bos_child_wait_end restores the shell's mask. */
BOS_SHARED pid_t bos_wait_program_masked (pid_t pid, int *status, const sigset_t *mask);

/* The program PID has ended with STATUS: the shell learns of a signal. */
BOS_SHARED void bos_program_ended (pid_t pid, int status);

#ifdef BOS_BODIES
BOS_SHARED int
bos_child_wait_begin (bos_child_wait *state)
{
    sigset_t blocked;
    sigemptyset (&blocked);
    sigaddset (&blocked, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &blocked, &state->previous_mask) < 0)
        return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset (&action.sa_mask);
    if (sigaction (SIGCHLD, &action, &state->previous_action) < 0) {
        int saved = errno;
        sigprocmask (SIG_SETMASK, &state->previous_mask, NULL);
        errno = saved;
        return -1;
    }
    return 0;
}

BOS_SHARED void
bos_child_wait_child (const bos_child_wait *state)
{
    sigprocmask (SIG_SETMASK, &state->previous_mask, NULL);
}

BOS_SHARED void
bos_child_wait_end (const bos_child_wait *state)
{
    int saved = errno;
    /* Restore the handler before unblocking. Reversing this order discards
       pending SIGCHLD with SIG_DFL and strands unrelated Bash jobs. */
    sigaction (SIGCHLD, &state->previous_action, NULL);
    sigprocmask (SIG_SETMASK, &state->previous_mask, NULL);
    errno = saved;
}

BOS_SHARED pid_t
bos_child_fork (bos_child_wait *state)
{
    if (bos_child_wait_begin (state) < 0)
        return -1;
    pid_t pid = fork ();
    if (pid == 0)
        bos_child_wait_child (state);
    else if (pid < 0) {
        int error = errno;
        bos_child_wait_end (state);
        errno = error;
    }
    return pid;
}

BOS_SHARED int
bos_child_status (const bos_child_wait *state, pid_t pid)
{
    int status = 0;
    pid_t got;
    while ((got = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR)
        ;
    int error = errno;
    bos_child_wait_end (state);
    errno = error;
    if (got < 0)
        return -1;
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

BOS_SHARED void
bos_note_interrupt (int signal)
{
    (void) signal;
    bos_interrupted = 1;
}

BOS_SHARED void
bos_note_quit (int signal)
{
    (void) signal;
    bos_quit_noted = 1;
}

/* Wait for the program of a wrapper, as the shell waits for one. ^C is for
   the program, which may go on after it. Only when it ended the program, or
   when a trap waits for it, does the shell get the signal that it got itself;
   a SIGINT for the program alone does not count. Returns PID, or -1. */
BOS_SHARED void
bos_program_ended (pid_t pid, int status)
{
    if (WIFSIGNALED (status) && &bashos_utility_ended && &bashos_utility_pid) {
        bashos_utility_ended = WTERMSIG (status);
        bashos_utility_pid = pid;
    }
}

BOS_SHARED pid_t
bos_wait_program (pid_t pid, int *status)
{
    return bos_wait_program_masked (pid, status, NULL);
}

BOS_SHARED pid_t
bos_wait_program_masked (pid_t pid, int *status, const sigset_t *mask)
{
    extern int signal_is_trapped (int), signal_is_ignored (int);
    extern void trap_handler (int);
    struct sigaction note = { .sa_handler = bos_note_interrupt }, before, quit;
    bos_interrupted = bos_quit_noted = 0;
    sigaction (SIGINT, NULL, &before);
    int watch = before.sa_handler != SIG_IGN;
    if (watch)
        sigaction (SIGINT, &note, NULL);
    /* ^\ is for the program too, and the status says what it did, also where
       this process was forked for the wrapper alone and would end. A trap of
       the script runs after it. */
    sigaction (SIGQUIT, NULL, &quit);
    int hold = quit.sa_handler != SIG_IGN
        && (quit.sa_handler != SIG_DFL || (&bashos_util_child && bashos_util_child));
    if (hold)
        signal (SIGQUIT, bos_note_quit);
    if (mask)
        sigprocmask (SIG_SETMASK, mask, NULL);
    pid_t got;
    while ((got = bos_waitpid (pid, status, 0)) < 0 && errno == EINTR)
        ;
    int error = errno;
    if (hold)
        sigaction (SIGQUIT, &quit, NULL);
    if (bos_quit_noted && signal_is_trapped (SIGQUIT) && !signal_is_ignored (SIGQUIT))
        trap_handler (SIGQUIT);
    if (watch)
        sigaction (SIGINT, &before, NULL);
    if (bos_interrupted && got > 0
        && ((WIFSIGNALED (*status) && WTERMSIG (*status) == SIGINT) || signal_is_trapped (SIGINT)))
        raise (SIGINT);
    if (got > 0)
        bos_program_ended (got, *status);
    errno = error;
    return got;
}
#endif
#endif
