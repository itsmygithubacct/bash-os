/* SPDX-License-Identifier: MIT */
/* fadvise: tell the kernel how a file will be read. Written for bash-os from
   fadvise(1), posix_fadvise(2) and the observed behaviour of util-linux 2.41. */
#include <config.h>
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
#include "util-size.h"

static const struct { const char *name; int value; } fa_advice[] = {
    { "normal", POSIX_FADV_NORMAL }, { "sequential", POSIX_FADV_SEQUENTIAL }, { "random", POSIX_FADV_RANDOM },
    { "noreuse", POSIX_FADV_NOREUSE }, { "willneeded", POSIX_FADV_WILLNEED }, { "dontneed", POSIX_FADV_DONTNEED }
};

static int
fa_size (const char *text, const char *what, off_t *out)
{
    uint64_t n;
    int error = -bashos_parse_size (text, &n);
    if (!error && n > INT64_MAX)
        error = ERANGE;
    if (error)
        builtin_error ("invalid %s argument: '%s': %s", what, text, strerror (error));
    else
        *out = (off_t) n;
    return error;
}

int
fadvise_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "advice", BOS_REQ_ARG, 'a' }, { "fd", BOS_REQ_ARG, 'd' }, { "length", BOS_REQ_ARG, 'l' },
        { "offset", BOS_REQ_ARG, 'o' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("fadvise"), *wrong = NULL;
    int option, advice = POSIX_FADV_DONTNEED, fd = -1, opened = 0, rc = EXECUTION_FAILURE;
    off_t offset = 0, length = 0;
    bos_getopt g;
    bos_getopt_init (&g, prog, "a:d:l:o:Vh", longs, list);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'a': {
            size_t i = 0;
            while (i < sizeof fa_advice / sizeof *fa_advice && strcmp (g.optarg, fa_advice[i].name))
                i++;
            if (i == sizeof fa_advice / sizeof *fa_advice) {
                builtin_error ("invalid advice argument: '%s'", g.optarg);
                goto done;
            }
            advice = fa_advice[i].value;
            break;
        }
        case 'd': {
            char *end;
            errno = 0;
            long n = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end) {
                builtin_error ("invalid fd argument: '%s'", g.optarg);
                goto done;
            }
            if (errno || n < INT_MIN || n > INT_MAX) {
                builtin_error ("invalid fd argument: '%s': %s", g.optarg, strerror (ERANGE));
                goto done;
            }
            fd = (int) n;
            break;
        }
        case 'l':
            if (fa_size (g.optarg, "length", &length))
                goto done;
            break;
        case 'o':
            if (fa_size (g.optarg, "offset", &offset))
                goto done;
            break;
        case 'V':
            puts ("fadvise from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("fadvise"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    if (!g.noperands && fd < 0)
        wrong = "no file specified";
    else if (g.noperands && fd >= 0)
        wrong = "specify either file descriptor or file name";
    else if (g.noperands > 1)
        wrong = "specify one file descriptor or file name";
    if (wrong) {
        builtin_error ("%s", wrong);
        bos_try_help (prog);
        goto done;
    }
    if (g.noperands) {
        fd = open (g.operands[0], O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            builtin_error ("cannot open %s: %s", g.operands[0], strerror (errno));
            goto done;
        }
        opened = 1;
    }
    int error = posix_fadvise (fd, offset, length, advice);
    if (error)
        builtin_error ("failed to advise: %s", strerror (error));
    else
        rc = EXECUTION_SUCCESS;
    if (opened)
        close (fd);
done:
    bos_getopt_free (&g);
    return bos_finish_output (rc);
}

char *fadvise_doc[] = {
    "Tell the kernel how a file will be read.",
    "",
    "Options:",
    "  -a, --advice ADVICE  normal, sequential, random, noreuse, willneeded or",
    "                       dontneed, which is used without this option and",
    "                       drops the file from the cache",
    "  -d, --fd N           an open file instead of FILE",
    "  -o, --offset N       the start of the range, with K, M, G...",
    "  -l, --length N       the length of the range, 0 for up to the end",
    "  -h, --help           show this help",
    "  -V, --version        show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin fadvise_struct = {
    "fadvise", fadvise_builtin, BUILTIN_ENABLED, fadvise_doc,
    "fadvise [-a ADVICE] [-o N] [-l N] FILE | -d N", 0
};
