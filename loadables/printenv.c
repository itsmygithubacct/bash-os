/* SPDX-License-Identifier: MIT */
/* Print records from the environment prepared by the shell for this command. */
#include <config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"
#include "bl-output.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

#define PRINTENV_SYNOPSIS "printenv [-0|--null] [--] [VARIABLE...]"

char *printenv_doc[] = {
    "Print the values of exported environment variables.",
    "",
    "With no names, print each exported NAME=VALUE record.",
    "With names, print just their values in the order requested.",
    "An empty value still gets a terminator. Missing names are skipped.",
    "",
    "  -0, --null    End each record with NUL instead of a newline.",
    "  --            Treat all remaining words as names.",
    "  --help        Display this help.",
    "  --version     Display the version.",
    "",
    "Options end at the first name. The status is 0 on success, 1 if any",
    "name was missing, or 2 for an option or output error.",
    NULL
};

/* Only the first '=' separates a name from its value. In particular a
   request for A=B must not match a record such as A=B=C. */
static const char *
printenv_value (char *const *entries, const char *name)
{
    size_t length = strlen (name);
    if (!length || strchr (name, '='))
        return NULL;
    for (; entries && *entries; ++entries) {
        const char *equal = strchr (*entries, '=');
        if (equal && (size_t) (equal - *entries) == length
            && memcmp (*entries, name, length) == 0)
            return equal + 1;
    }
    return NULL;
}

static int
printenv_records (const bos_getopt *options, unsigned char end)
{
    /* Materialize once, including assignments on the command line. Keep
       the shell's vector untouched and use the same view for every name. */
    maybe_make_export_env ();
    bl_output *out = malloc (sizeof *out);
    if (!out) {
        builtin_error ("memory exhausted");
        return 2;
    }

    int status = 0;
    char **ordered = NULL;
    if (!options->noperands && bashos_shim_runs ("printenv"))
        ordered = bashos_restore_initial_env_order (export_env);
    char **entries = ordered ? ordered : export_env;
    char **words = options->noperands ? options->operands : entries;

    bl_output_init (out, stdout);
    for (; words && *words && !out->error && !bos_stopped (); ++words) {
        const char *record = options->noperands
                             ? printenv_value (entries, *words) : *words;
        if (!record) {
            status = 1;
            continue;
        }
        bl_output_write (out, record, strlen (record));
        bl_output_byte (out, end);
    }
    if (!bos_stopped ())
        bl_output_flush (out);
    int error = out->error;
    free (ordered);
    free (out);
    if (bos_stopped ())
        return 2;  /* The shell supplies the signal status. */
    if (error) {
        clearerr (stdout);
        builtin_error ("write error: %s", strerror (error));
        return 2;
    }
    return status;
}

int
printenv_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "null",    BOS_NO_ARG, '0' },
        { "help",    BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    unsigned char end = '\n';
    int opt;

    bos_getopt_init (&args, "printenv", "0", options, list);
    args.posix = 1;
    while ((opt = bos_getopt_next (&args)) != -1) {
        if (opt == '0') {
            end = 0;
            continue;
        }
        bos_getopt_free (&args);
        if (opt == BOS_OPT_VERSION)
            puts ("printenv (bash-os) 1.0");
        else if (opt == BOS_OPT_HELP) {
            if (!bos_gnu_help ("printenv")) {
                puts ("Usage: " PRINTENV_SYNOPSIS);
                for (char **line = printenv_doc; *line; ++line)
                    puts (*line);
            }
        } else
            return 2;
        return sh_chkwrite (EXECUTION_SUCCESS) == EXECUTION_SUCCESS ? 0 : 2;
    }
    int status = printenv_records (&args, end);
    bos_getopt_free (&args);
    return status;
}

struct builtin printenv_struct = {
    "printenv", printenv_builtin, BUILTIN_ENABLED, printenv_doc,
    PRINTENV_SYNOPSIS, 0
};
