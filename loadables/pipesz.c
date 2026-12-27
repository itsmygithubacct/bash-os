/* SPDX-License-Identifier: MIT */
/* pipesz: show and set the size of pipes, and run a program with them.
   Written for bash-os from pipesz(1), fcntl(2), pipe(7) and the observed
   behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"
#include "util-size.h"

#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#define F_GETPIPE_SZ 1032
#endif

static WORD_LIST *pz_words;
static const char *pz_prog;
static int pz_get, pz_check, pz_quiet, pz_verbose;
static int pz_size;

static void
pz_warn (const char *what, const char *name)
{
    int error = errno;
    if (!pz_quiet || pz_check)
        builtin_error ("cannot %s %s: %s", what, name, strerror (error));
    if (pz_check) {
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
}

static void
pz_pipe (int fd, const char *name)
{
    int unread = 0, size;
    if (pz_get) {
        if ((size = fcntl (fd, F_GETPIPE_SZ)) < 0)
            pz_warn ("get pipe buffer size of", name);
        else if (ioctl (fd, FIONREAD, &unread) < 0)
            pz_warn ("get unread data size of", name);
        else
            printf ("%s\t%d\t%d\n", name, size, unread);
    } else if ((size = fcntl (fd, F_SETPIPE_SZ, pz_size)) < 0)
        pz_warn ("set pipe buffer size of", name);
    else if (pz_verbose)
        builtin_error ("%s pipe buffer size set to %d", name, size);
}

static void
pz_fd (int fd)
{
    char name[24];
    snprintf (name, sizeof name, "fd %d", fd);
    pz_pipe (fd, name);
}

static void
pz_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "get", BOS_NO_ARG, 'g' }, { "set", BOS_REQ_ARG, 's' }, { "file", BOS_REQ_ARG, 'f' },
        { "fd", BOS_REQ_ARG, 'n' }, { "stdin", BOS_NO_ARG, 'i' }, { "stdout", BOS_NO_ARG, 'o' },
        { "stderr", BOS_NO_ARG, 'e' }, { "check", BOS_NO_ARG, 'c' }, { "quiet", BOS_NO_ARG, 'q' },
        { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    static const char shorts[] = "cef:ghin:oqs:vV";
    struct { int fd; const char *file; } *at = xmalloc ((size_t) (argc * 64 + 1) * sizeof *at);
    int option, set = 0, count = 0, room = argc * 64;
    (void) unused;
    bos_getopt g;
    pz_get = pz_check = pz_quiet = pz_verbose = 0;
    bos_getopt_init (&g, pz_prog, shorts, longs, pz_words);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        if (count == room)
            at = xrealloc (at, (size_t) (room = room * 2 + 1) * sizeof *at);
        switch (option) {
        case 'g': pz_get = 1; break;
        case 's': {
            uint64_t n;
            int error = -bashos_parse_size (g.optarg, &n);
            if (error) {
                builtin_error ("invalid size argument: '%s': %s", g.optarg, strerror (error));
                _exit (EXECUTION_FAILURE);
            }
            pz_size = n < INT_MAX ? (int) n : INT_MAX;
            set = 1;
            break;
        }
        case 'f': at[count].fd = -1; at[count++].file = g.optarg; break;
        case 'n': {
            char *end;
            errno = 0;
            long n = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end || errno || n < INT_MIN || n > INT_MAX) {
                if (end != g.optarg && !*end)
                    builtin_error ("invalid fd argument: '%s': %s", g.optarg, strerror (ERANGE));
                else
                    builtin_error ("invalid fd argument: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            at[count].fd = (int) n;
            at[count++].file = NULL;
            break;
        }
        case 'i': case 'o': case 'e':
            at[count].fd = option == 'i' ? STDIN_FILENO : option == 'o' ? STDOUT_FILENO : STDERR_FILENO;
            at[count++].file = NULL;
            break;
        case 'c': pz_check = 1; break;
        case 'q': pz_quiet = 1; break;
        case 'v': pz_verbose = 1; break;
        case 'V':
            puts ("pipesz from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("pipesz"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
        if (pz_get && set) {
            builtin_error ("mutually exclusive arguments: --get --set");
            _exit (EXECUTION_FAILURE);
        }
    }
    if (pz_get) {
        if (g.noperands) {
            builtin_error ("cannot specify a command with --get");
            _exit (EXECUTION_FAILURE);
        }
        if (pz_verbose)
            puts ("pipe\tsize\tunread");
    } else if (!set) {
        FILE *f = fopen ("/proc/sys/fs/pipe-max-size", "re");
        if (!f || fscanf (f, "%d", &pz_size) != 1)
            pz_size = 1 << 20;
        if (f)
            fclose (f);
    }
    if (!count)
        pz_fd (pz_get ? STDIN_FILENO : STDOUT_FILENO);
    for (int i = 0; i < count; i++) {
        if (!at[i].file) {
            pz_fd (at[i].fd);
            continue;
        }
        int fd = open (at[i].file, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            pz_warn ("open", at[i].file);
            continue;
        }
        pz_pipe (fd, at[i].file);
        close (fd);
    }
    if (g.noperands)
        nr_exec (g.operands);
}

int
pipesz_builtin (WORD_LIST *list)
{
    pz_prog = bos_shim_prog_name ("pipesz");
    pz_words = list;
    bos_becomes_program = 1;
    return bos_run_apart_output (list, pz_main);
}

char *pipesz_doc[] = {
    "Show or set the size of pipes, and run a program with them.",
    "",
    "Options:",
    "  -g, --get        show the size and how much is waiting to be read;",
    "                   standard input without another option",
    "  -s, --set SIZE   set the size, with K, M...; the most that is allowed",
    "                   without this option",
    "  -f, --file PATH  a named pipe; may be repeated, as the next ones",
    "  -n, --fd N       an open file",
    "  -i, --stdin, -o, --stdout, -e, --stderr",
    "                   one of these; standard output without another option",
    "  -c, --check      stop after an error",
    "  -q, --quiet      no message for errors, unless with -c",
    "  -v, --verbose    say what is set, and show a heading",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "Exit Status:",
    "That of the program, 126 or 127 when it cannot be run, or 1 for an error.",
    (char *) NULL
};

struct builtin pipesz_struct = {
    "pipesz", pipesz_builtin, BUILTIN_ENABLED, pipesz_doc,
    "pipesz [OPTION]... [-s SIZE] [PROGRAM [ARGUMENT]...] | pipesz -g [OPTION]...", 0
};
