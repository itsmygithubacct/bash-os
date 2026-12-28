/* SPDX-License-Identifier: MIT */
#ifndef BOS_EXT_CLI_H
#define BOS_EXT_CLI_H
#include "gnu-longopt.h"
#include "run-apart.h"
#include "ext-fs.h"

static void
ext_options (bos_getopt *g, int argc, char **argv, const char *opts)
{
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (g, argv[0], opts, NULL, words);
    g->short_only = g->no_hint = 1;
    bos_pipe_as_given ();
}

/* These programs report a truncated descriptor table like a short
   superblock read. dumpe2fs gives the descriptor-specific diagnostic. */
static const char * XF_UNUSED
ext_open_error (const char *why)
{
    if (why && !strcmp (why,"Can't read group descriptors"))
        return "Attempt to read block from filesystem resulted in short read";
    return why;
}

static void XF_UNUSED
ext_done (int code)
{
    fflush (stdout);
    _exit (code);
}
#endif
