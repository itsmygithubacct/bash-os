/* SPDX-License-Identifier: MIT */
/* The question for the password of a zip archive. For code inside bos_run_apart. */
#ifndef BASHOS_ZIP_ASK_H
#define BASHOS_ZIP_ASK_H

#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

/* A line from the terminal without what is typed on it. -1: there is no terminal. */
static int
zip_ask_password (const char *question, char *to, size_t size)
{
    struct termios before, quiet;
    size_t n = 0;
    char c;
    int fd = open ("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    if (tcgetattr (fd, &before) < 0) {
        close (fd);
        return -1;
    }
    quiet = before;
    quiet.c_lflag &= ~(tcflag_t) ECHO;
    /* Stopping the command must not leave a terminal that shows nothing. */
    sigset_t all, old;
    sigemptyset (&all);
    sigaddset (&all, SIGINT);
    sigaddset (&all, SIGTERM);
    sigaddset (&all, SIGQUIT);
    sigaddset (&all, SIGTSTP);
    sigprocmask (SIG_BLOCK, &all, &old);
    quiet.c_lflag &= ~(tcflag_t) ISIG;
    tcsetattr (fd, TCSAFLUSH, &quiet);
    int stopped = write (fd, question, strlen (question)) < 0;
    while (!stopped && read (fd, &c, 1) == 1 && c != '\n') {
        if (c == quiet.c_cc[VINTR]) stopped = 1;
        else if (n + 1 < size) to[n++] = c;
    }
    to[n] = 0;
    if (write (fd, "\n", 1) < 0) stopped = 1;
    tcsetattr (fd, TCSAFLUSH, &before);
    sigprocmask (SIG_SETMASK, &old, NULL);
    close (fd);
    if (stopped) raise (SIGINT);
    return 0;
}
#endif
