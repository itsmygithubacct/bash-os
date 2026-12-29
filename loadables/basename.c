/* SPDX-License-Identifier: MIT */
/* Select a component by byte offsets, leaving the shell's words intact. */
#include <config.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *basename_doc[] = {
    "Return non-directory portion of pathname.",
    "",
    "Skip trailing slashes and print the last pathname component in STRING.",
    "An empty STRING gives an empty result. A run of slashes alone gives /.",
    "Remove one matching SUFFIX only if some of the component would remain.",
    "",
    "  -a, --multiple       Treat every operand as a pathname.",
    "  -s, --suffix=SUFFIX  Apply the same suffix rule to every pathname.",
    "  -z, --zero           End each result with a NUL byte.",
    "      --help           Show this description.",
    "      --version        Show the builtin version.",
    (char *) NULL
};

static int
basename_emit (const char *name, const char *suffix, size_t suffix_len, int delim)
{
    size_t end = strlen (name);
    while (end && name[end - 1] == '/')
        --end;

    size_t start = end;
    while (start && name[start - 1] != '/')
        --start;

    size_t len = end - start;
    if (!end && *name)
        len = 1;  /* Keep one slash for the root. */
    else if (suffix_len && suffix_len < len
             && memcmp (name + end - suffix_len, suffix, suffix_len) == 0)
        len -= suffix_len;

    if (len && fwrite (name + start, 1, len, stdout) != len)
        return EXECUTION_FAILURE;
    return putchar (delim) == EOF ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
basename_run (bos_getopt *args)
{
    const char *suffix = "";
    int multiple = 0, delim = '\n', opt;

    while ((opt = bos_getopt_next (args)) != -1) {
        switch (opt) {
        case 'a':
            multiple = 1;
            break;
        case 's':
            suffix = args->optarg;
            multiple = 1;
            break;
        case 'z':
            delim = '\0';
            break;
        case BOS_OPT_HELP:
            builtin_help ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            puts ("basename (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        default:
            return EXECUTION_FAILURE;
        }
    }

    int count = args->noperands;
    if (!count || (!multiple && count > 2)) {
        if (!count)
            builtin_error ("missing operand");
        else
            builtin_error ("extra operand %s", bos_q (args->operands[2]));
        bos_try_help ("basename");
        return EXECUTION_FAILURE;
    }
    if (!multiple && count == 2) {
        suffix = args->operands[1];
        count = 1;
    }

    size_t suffix_len = strlen (suffix);
    for (int i = 0; i < count; ++i) {
        if (bos_stopped ()
            || basename_emit (args->operands[i], suffix, suffix_len, delim)
               != EXECUTION_SUCCESS
            || ferror (stdout))
            return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

int
basename_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "multiple", BOS_NO_ARG, 'a' },
        { "suffix", BOS_REQ_ARG, 's' },
        { "zero", BOS_NO_ARG, 'z' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    bos_getopt_init (&args, "basename", "as:z", options, list);
    /* A suffix following the first name may itself look like an option. */
    args.posix = 1;
    int status = basename_run (&args);
    bos_getopt_free (&args);
    return sh_chkwrite (status);
}

struct builtin basename_struct = {
    "basename",
    basename_builtin,
    BUILTIN_ENABLED,
    basename_doc,
    "basename [-z] [--] STRING [SUFFIX] | basename [-az] [-s SUFFIX] [--] STRING...",
    0
};
