/* SPDX-License-Identifier: MIT */
/* mcookie: a random number of 128 bits for xauth. Written for bash-os from
   mcookie(1) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/random.h>
#include <errno.h>
#include <fcntl.h>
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
#include "md5-digest.h"
#include "util-size.h"

enum { MC_FILES = 64, MC_DEFAULT = 4096, MC_RANDOM = 128 };

/* Mix up to MOST bytes of FILE into M. */
static void
mc_file (bos_md5 *m, const char *file, uint64_t most, int verbose)
{
    unsigned char buffer[4096];
    uint64_t done = 0;
    int own = strcmp (file, "-") != 0, fd = own ? open (file, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    if (fd < 0) {
        builtin_error ("cannot open %s: %s", file, strerror (errno));
        return;
    }
    while (done < most && !interrupt_state) {
        size_t want = most - done < sizeof buffer ? (size_t) (most - done) : sizeof buffer;
        ssize_t n = read (fd, buffer, want);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        bos_md5_add (m, buffer, (size_t) n);
        done += (uint64_t) n;
    }
    if (own)
        close (fd);
    if (verbose)
        fprintf (stderr, "Got %ju bytes from %s\n", (uintmax_t) done, file);
}

int
mcookie_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "file", BOS_REQ_ARG, 'f' }, { "max-size", BOS_REQ_ARG, 'm' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("mcookie"), *file[MC_FILES];
    int option, verbose = 0, files = 0, rc = EXECUTION_FAILURE;
    uint64_t most = 0;
    unsigned char random[MC_RANDOM], digest[16];
    size_t got = 0;
    bos_md5 m;
    bos_getopt g;
    bos_getopt_init (&g, prog, "f:m:vVh", longs, list);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'f':
            if (files == MC_FILES) {
                builtin_error ("too many files");
                goto done;
            }
            file[files++] = g.optarg;
            break;
        case 'm': {
            int error = bashos_parse_size (g.optarg, &most);
            if (error) {
                builtin_error ("failed to parse length: '%s': %s", g.optarg, strerror (-error));
                goto done;
            }
            break;
        }
        case 'v': verbose = 1; break;
        case 'V':
            puts ("mcookie from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("mcookie"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    if (most && !files)
        builtin_error ("--max-size ignored when used without --file");
    bos_md5_init (&m);
    for (int i = 0; i < files; i++) {
        mc_file (&m, file[i], most ? most : MC_DEFAULT, verbose);
        QUIT;
    }
    while (got < sizeof random) {
        ssize_t n = getrandom (random + got, sizeof random - got, 0);
        if (n < 0 && errno != EINTR) {
            builtin_error ("getrandom: %s", strerror (errno));
            goto done;
        }
        got += n > 0 ? (size_t) n : 0;
    }
    bos_md5_add (&m, random, sizeof random);
    if (verbose)
        fprintf (stderr, "Got %d bytes from getrandom() function\n", MC_RANDOM);
    bos_md5_end (&m, digest);
    for (size_t i = 0; i < sizeof digest; i++)
        printf ("%02x", digest[i]);
    putchar ('\n');
    rc = EXECUTION_SUCCESS;
done:
    bos_getopt_free (&g);
    return bos_finish_output (rc);
}

char *mcookie_doc[] = {
    "Print a random number of 128 bits, as xauth needs it.",
    "",
    "Options:",
    "  -f, --file FILE     mix the contents of FILE in, - for standard input;",
    "                      may be repeated",
    "  -m, --max-size NUM  read at most NUM bytes of each FILE, with K, M, G...;",
    "                      4096 without this option",
    "  -v, --verbose       say on standard error what is read",
    "  -h, --help          show this help",
    "  -V, --version       show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin mcookie_struct = {
    "mcookie", mcookie_builtin, BUILTIN_ENABLED, mcookie_doc, "mcookie [-v] [-f FILE]... [-m NUM]", 0
};
