/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "finish-output.h"
#include "run-apart.h"

static void
mkfs_main (int argc, char **argv)
{
    const char *type = "ext2", *version = "mkfs from util-linux 2.41.5";
    int verbose = 0, pass = 0, n = 1;
    char **builder = xmalloc (((size_t)argc + 2) * sizeof *builder);
    bos_pipe_as_given ();
    if (argc == 2 && !strcmp (argv[1], "-V")) {
        puts (version);
        _exit (bos_finish_output (0));
    }
    /* Once a builder option is seen, the entire remaining tail belongs
       to the builder, including any subsequent -t or -V. */
    for (int i = 1; i < argc; i++) {
        char *w = argv[i];
        if (!pass && w[0] == '-' && w[1]) {
            if (!strcmp (w, "--")) { pass = 1; continue; }
            if (!strcmp (w, "--version")) { puts (version); _exit (bos_finish_output (0)); }
            if (!strcmp (w, "--verbose")) { verbose++; continue; }
            if (!strncmp (w, "--type=", 7)) { type = w + 7; continue; }
            if (!strcmp (w, "--type") && i + 1 < argc) { type = argv[++i]; continue; }
            const char *p = w + 1;
            while (*p == 'V') { verbose++; p++; }
            if (!*p) continue;
            if (*p == 'h' || !strcmp (w, "--help")) {
                puts ("\nUsage:\n mkfs [options] [-t <type>] [fs-options] <device> [<size>]\n"
                      "\n -t, --type=<type>  select mkfs.TYPE (default ext2)\n"
                      " -V, --verbose      show the command, repeat to skip execution\n"
                      " -h, --help         show usage\n     --version      show the release");
                _exit (bos_finish_output (0));
            }
            if (*p == 't' && (p[1] || i + 1 < argc)) {
                type = p[1] ? p + 1 : argv[++i];
                continue;
            }
            /* On an unknown option util-linux forwards from optind-1.
               In the middle of a short cluster optind still points to
               the current word, otherwise it points past that word. */
            n = 1;
            if (w[1] != '-' && p[1]) builder[n++] = argv[i-1];
            pass = 1;
        }
        builder[n++] = w;
    }
    if (n == 1) {
        fputs ("mkfs: no device specified\nTry 'mkfs --help' for more information.\n", stderr);
        _exit (1);
    }
    argv = builder;
    argv[n] = NULL;
    argv[0] = xmalloc (strlen (type) + 6);
    sprintf (argv[0], "mkfs.%s", type);
    if (verbose) {
        puts (version);
        for (int i = 0; i < n; i++) printf ("%s ", argv[i]);
        putchar ('\n');
        fflush (stdout);
        if (verbose > 1) return;
    }
    bos_exec_program (argv[0], argv, NULL, 1);
    fprintf (stderr, "mkfs: failed to execute %s: %s\n", argv[0], strerror (errno));
    _exit (1);
}

int mkfs_builtin (WORD_LIST *list) { return bos_run_apart (list, mkfs_main); }

char *mkfs_doc[] = {
    "Create a minimal ext2 filesystem on IMAGE.",
    "Use -t TYPE to start another mkfs.TYPE builder. Pass its options after",
    "the frontend options. -V prints the command and -VV only prints it.",
    NULL
};
struct builtin mkfs_struct = {
    "mkfs", mkfs_builtin, BUILTIN_ENABLED, mkfs_doc, "mkfs [-V] [-t TYPE] [OPTIONS] DEVICE [SIZE]", 0
};
