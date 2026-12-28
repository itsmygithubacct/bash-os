/* SPDX-License-Identifier: MIT */
/* Lexical directory extraction. No component needs to exist. */
#include <config.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *dirname_doc[] = {
    "Display directory portion of pathname.",
    "",
    "For each NAME, skip trailing slashes, then drop the last component",
    "and the slashes just before it. Preserve separators inside the result.",
    "Print / for the root or a direct child of it, and . for a bare name",
    "or an empty string.",
    "",
    "  -z, --zero     End each result with a NUL byte.",
    "      --help     Show this description.",
    "      --version  Show the builtin version.",
    (char *) NULL
};

static int
dirname_emit (const char *name, int delim)
{
    size_t len = strlen (name);
    while (len && name[len - 1] == '/')
        --len;
    while (len && name[len - 1] != '/')
        --len;
    while (len && name[len - 1] == '/')
        --len;

    if (len == 0) {
        name = *name == '/' ? "/" : ".";
        len = 1;
    }
    if (fwrite (name, 1, len, stdout) != len || putchar (delim) == EOF)
        return EXECUTION_FAILURE;
    return EXECUTION_SUCCESS;
}

static int
dirname_run (bos_getopt *args)
{
    int delim = '\n', opt;
    while ((opt = bos_getopt_next (args)) != -1) {
        switch (opt) {
        case 'z':
            delim = '\0';
            break;
        case BOS_OPT_HELP:
            builtin_help ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            puts ("dirname (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        default:
            return EXECUTION_FAILURE;
        }
    }
    if (!args->noperands) {
        builtin_error ("missing operand");
        bos_try_help ("dirname");
        return EXECUTION_FAILURE;
    }
    for (int i = 0; i < args->noperands; ++i) {
        if (bos_stopped ()
            || dirname_emit (args->operands[i], delim) != EXECUTION_SUCCESS
            || ferror (stdout))
            return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

int
dirname_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "zero", BOS_NO_ARG, 'z' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    bos_getopt_init (&args, "dirname", "z", options, list);
    int status = dirname_run (&args);
    bos_getopt_free (&args);
    return sh_chkwrite (status);
}

struct builtin dirname_struct = {
    "dirname",
    dirname_builtin,
    BUILTIN_ENABLED,
    dirname_doc,
    "dirname [-z|--zero] [--] NAME...",
    0
};
