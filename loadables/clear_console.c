/* SPDX-License-Identifier: MIT */
/* clear_console: clear a console of the system, with the lines that have gone
   off its top. Debian's ~/.bash_logout calls it. Written for bash-os from
   clear_console(1), console_codes(4) and the program's observed behaviour. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/kd.h>
#include <sys/ioctl.h>
#include "gnu-longopt.h"
#include "bos-gnu-help.h"

extern char *this_command_name;

/* The console that this process has, or -1. */
static int
cc_open (void)
{
    static const char *const names[] = { "/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2", "/dev/tty" };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char type;
        int fd = open (names[i], O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;
        if (isatty (fd) && !ioctl (fd, KDGKBTYPE, &type) && (type == KB_101 || type == KB_84))
            return fd;
        close (fd);
    }
    return -1;
}

int
clear_console_builtin (WORD_LIST *list)
{
    static const struct bos_longopt names[] = {
        { "help", BOS_NO_ARG, 'h' },
        { "quiet", BOS_NO_ARG, 'q' },
        { "version", BOS_NO_ARG, 'V' },
        { NULL, 0, 0 }
    };
    static const char clear[] = "\033[H\033[2J\033[3J";
    int quiet = 0;
    bos_getopt g;
    bos_getopt_init (&g, this_command_name, "hqV", names, list);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'q': quiet = 1; break;
        case 'V':
            puts ("clear_console (bash-os)");
            bos_getopt_free (&g);
            return EXECUTION_SUCCESS;
        case 'h':
            if (!bos_gnu_help ("clear_console"))
                builtin_help ();
            bos_getopt_free (&g);
            return EXECUTION_SUCCESS;
        }
    int extra = g.noperands;
    bos_getopt_free (&g);
    if (extra) {
        if (!quiet)
            builtin_error ("no non-option arguments are valid");
        return EXECUTION_FAILURE;
    }
    int fd = cc_open ();
    if (fd < 0) {
        if (!quiet)
            builtin_error ("terminal is not a console");
        return EXECUTION_FAILURE;
    }
    int good = write (fd, clear, sizeof clear - 1) == sizeof clear - 1;
    if (!good && !quiet)
        builtin_error ("%s", strerror (errno));
    close (fd);
    return good ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *clear_console_doc[] = {
    "Clear the console, with the lines that have gone off its top, so that the",
    "next user does not see them. It does nothing on other terminals.",
    "",
    "Options:",
    "  -q, --quiet    no messages",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0 if a console was cleared, else 1.",
    (char *) NULL
};

struct builtin clear_console_struct = {
    "clear_console", clear_console_builtin, BUILTIN_ENABLED, clear_console_doc,
    "clear_console [-q]", 0
};
