/* SPDX-License-Identifier: MIT */
/* The question for the password of a zip archive. For code inside bos_run_apart. */
#ifndef BASHOS_ZIP_ASK_H
#define BASHOS_ZIP_ASK_H

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "utility-signal.h"

static volatile sig_atomic_t zip_prompt_signal;

static void
zip_prompt_stop (int sig)
{
    zip_prompt_signal = sig;
}

/* Leave ISIG enabled so that ^C works even without a following newline.
   Deliver the signal to the usual handler only after restoring the terminal.
   ^Z does nothing here: the shell that waits would not learn of the stop, and
   the terminal would stay without echo. */
static int
zip_ask_password (const char *question, char *to, size_t size)
{
    static const int signals[] = { SIGTSTP, SIGINT, SIGQUIT, SIGHUP, SIGTERM };
    enum { COUNT = sizeof signals / sizeof *signals };
    struct sigaction save[COUNT], action = { .sa_handler = zip_prompt_stop }, ignore = { .sa_handler = SIG_IGN };
    struct termios before, quiet;
    sigset_t old;
    int fd = open ("/dev/tty", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (tcgetattr (fd, &before) < 0) {
        close (fd);
        return -1;
    }
    sigemptyset (&action.sa_mask);
    for (int i = 0; i < COUNT; i++) sigaddset (&action.sa_mask, signals[i]);
    sigprocmask (SIG_BLOCK, &action.sa_mask, &old);
    zip_prompt_signal = 0;
    int installed = 0, rc = -1;
    size_t n = 0;
    for (; installed < COUNT; installed++)
        if (sigaction (signals[installed], installed ? &action : &ignore, &save[installed]) < 0) goto done;
    quiet = before;
    quiet.c_lflag &= ~(tcflag_t) (ECHO | ECHONL);
    if (tcsetattr (fd, TCSAFLUSH, &quiet) < 0) goto done;
    struct pollfd input = { .fd = fd, .events = POLLIN };
    if (write (fd, question, strlen (question)) == (ssize_t) strlen (question))
        while (!zip_prompt_signal && !bos_stopped ()) {
            char c;
            if (ppoll (&input, 1, NULL, &old) < 0) {
                if (errno == EINTR) continue;
                break;
            }
            ssize_t got = read (fd, &c, 1);
            if (got < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (got < 0) break;
            if (!got || c == '\n') {
                rc = 0;
                break;
            }
            if (n + 1 < size) to[n++] = c;
        }
    if (write (fd, "\n", 1) < 0) rc = -1;
    if (tcsetattr (fd, TCSAFLUSH, &before) < 0) rc = -1;
done:
    to[n] = 0;
    while (installed) {
        installed--;
        sigaction (signals[installed], &save[installed], NULL);
    }
    close (fd);
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (zip_prompt_signal) raise (zip_prompt_signal);
    return rc;
}
#endif
