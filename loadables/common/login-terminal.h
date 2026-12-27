/* SPDX-License-Identifier: MIT */
/* The terminal on standard input, for agetty and sulogin: its modes while a
   name or password is typed, and those that a login finds.

   Written for bash-os from termios(3), ioctl_console(2), ioctl_tty(2) and the
   terminal modes that util-linux 2.41 leaves. */
#ifndef BASHOS_LOGIN_TERMINAL_H
#define BASHOS_LOGIN_TERMINAL_H

#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include <linux/kd.h>

#ifndef CTRL                    /* musl */
#define CTRL(c) ((c) & 037)
#endif

struct lt_terminal {
    struct termios mode;        /* as found; c_cflag and speeds count later too */
    int is_console;             /* a virtual console of Linux */
    int unicode;                /* ... that sends UTF-8 */
    int saw_cr;                 /* the Enter key sends a carriage return */
    cc_t erase, kill;
};

/* Look at the terminal and give it a size when it has none. -1 without one. */
static int
lt_look (struct lt_terminal *t)
{
    int mode;
    struct winsize size;
    t->erase = 0x7f;
    t->kill = CTRL ('u');
    if (tcgetattr (0, &t->mode) < 0)
        return -1;
    if (!ioctl (0, KDGKBMODE, &mode)) {
        t->is_console = 1;
        t->unicode = mode == K_UNICODE;
    } else if (!ioctl (0, TIOCGWINSZ, &size) && (!size.ws_row || !size.ws_col)) {
        if (!size.ws_row)
            size.ws_row = 24;
        if (!size.ws_col)
            size.ws_col = 80;
        ioctl (0, TIOCSWINSZ, &size);
    }
    return 0;
}

/* Every key comes at once and is not shown. */
static void
lt_quiet (struct lt_terminal *t, int when)
{
    struct termios m = t->mode;
    m.c_iflag = 0;
    m.c_lflag = 0;
    m.c_oflag = OPOST | ONLCR;
    m.c_cc[VMIN] = 1;
    m.c_cc[VTIME] = 0;
    tcsetattr (0, when, &m);
}

/* What a login or a shell should find, in M. */
static void
lt_usual (const struct lt_terminal *t, struct termios *m)
{
    *m = t->mode;
    m->c_iflag = IXON;
    m->c_oflag = OPOST | ONLCR;
    m->c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOKE;
    if (t->is_console) {
        m->c_iflag |= ICRNL | (t->unicode ? IUTF8 : 0);
        m->c_lflag |= IEXTEN | ECHOCTL;
    } else
        m->c_iflag |= IXOFF | (t->saw_cr ? ICRNL : 0);
    m->c_cc[VINTR] = CTRL ('c');
    m->c_cc[VQUIT] = CTRL ('\\');
    m->c_cc[VERASE] = t->erase;
    m->c_cc[VKILL] = t->kill;
    m->c_cc[VEOF] = CTRL ('d');
    m->c_cc[VSTART] = CTRL ('q');
    m->c_cc[VSTOP] = CTRL ('s');
    m->c_cc[VSUSP] = CTRL ('z');
    m->c_cc[VEOL] = _POSIX_VDISABLE;
    m->c_cc[VMIN] = 1;
    m->c_cc[VTIME] = 0;
}
#endif
