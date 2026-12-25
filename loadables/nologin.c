/* SPDX-License-Identifier: MIT */
/* nologin: tell that an account cannot be used. Written for bash-os from the
   manual page and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include "loadables.h"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include "gnu-longopt.h"

int
nologin_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "command", BOS_REQ_ARG, 'c' }, { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' },
        /* What a login shell may be given, and what is taken no notice of. */
        { "init-file", BOS_REQ_ARG, 'I' }, { "interactive", BOS_NO_ARG, 'i' }, { "login", BOS_NO_ARG, 'l' },
        { "noprofile", BOS_NO_ARG, 'I' }, { "norc", BOS_NO_ARG, 'I' }, { "posix", BOS_NO_ARG, 'I' },
        { "rcfile", BOS_REQ_ARG, 'I' }, { "restricted", BOS_NO_ARG, 'r' }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, told = 0;
    bos_getopt_init (&g, "nologin", "c:hilrV", longopts, list);
    while (!told && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'h':
                puts ("\nUsage:\n nologin [options]\n\n"
                      "Say that this account cannot be used, and fail.\n\n"
                      "Options:\n"
                      " -c, --command <command>  no effect, as su -c gives it to a shell\n"
                      " -h, --help\n"
                      " -V, --version\n\n"
                      "The options of a login shell have no effect either.");
                told = 1;
                break;
            case 'V': puts ("nologin (bash-os)"); told = 1; break;
            case '?': told = 1; break;
        }
    bos_getopt_free (&g);
    if (!told) {
        /* The text of the administrator, or the usual one. */
        char buf[4096];
        ssize_t n;
        int fd = open ("/etc/nologin.txt", O_RDONLY | O_CLOEXEC | O_NONBLOCK), any = 0;
        if (fd >= 0) {
            while ((n = read (fd, buf, sizeof buf)) > 0) { any = 1; fwrite (buf, 1, (size_t) n, stdout); }
            close (fd);
        }
        if (!any) puts ("This account is currently not available.");
    }
    fflush (stdout);
    return EXECUTION_FAILURE;
}

char *nologin_doc[] = {
    "Say that this account cannot be used, and fail.",
    "",
    "The shell of accounts that nobody may log in to. The text of",
    "/etc/nologin.txt is shown when there is one. A command given with -c is",
    "not run.",
    "",
    "Exit status: always 1.",
    (char *) NULL
};

struct builtin nologin_struct = {
    "nologin", nologin_builtin, BUILTIN_ENABLED, nologin_doc, "nologin [-c COMMAND]", 0
};
