/* SPDX-License-Identifier: MIT */
/* Create named pipes directly in the calling shell. */

#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "gnu-mode.h"
#include "gnu-quote.h"
#include "utility-signal.h"

char *mkfifo_doc[] = {
    "Create FIFOs (named pipes).",
    "",
    "Each pipe is created using mode a=rw as modified by the current",
    "umask. An existing entry is left intact and counts as a failure.",
    "",
    "The -m option causes the file permission bits to be set from an",
    "octal number or a symbolic mode. Symbolic changes start at 0666.",
    "",
    "  -m, --mode=MODE   use MODE for all the pipes in this call",
    "  -Z, --context[=CTX]  accept a labeling request without setting a label",
    "      --help        display this guide",
    "      --version     print the builtin version",
    "",
    "Use -- before names beginning with a dash. A failure on one name",
    "does not skip later names. Status is zero only if all pipes were made.",
    (char *) NULL
};

static const struct bos_longopt mkfifo_options[] = {
    { "context", BOS_OPT_ARG, 'Z' },
    { "mode",    BOS_REQ_ARG, 'm' },
    { "help",    BOS_NO_ARG,  BOS_OPT_HELP },
    { "version", BOS_NO_ARG,  BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int
mkfifo_info (int option)
{
    if (option == BOS_OPT_VERSION)
        puts ("mkfifo (bash-os coreutils) 9.7-compat\n"
              "Bash OS named pipe builtin, licensed under the MIT License.");
    else if (!bos_gnu_help ("mkfifo"))
    {
        puts ("Usage: mkfifo [OPTION]... NAME...");
        for (int i = 0; mkfifo_doc[i] && !ferror (stdout) && !bos_stopped (); i++)
            puts (mkfifo_doc[i]);
    }
    return sh_chkwrite (EXECUTION_SUCCESS);
}

/* The caller's mask filters symbolic actions with an omitted class.
   Applying it again at creation would also filter explicitly named bits. */
static int
mkfifo_mode (const char *arg, mode_t *result)
{
    int nomem;
    struct bos_mode_change *changes = bos_mode_compile (arg, &nomem);

    if (changes == NULL)
    {
        if (nomem)
            builtin_error ("memory exhausted");
        else
            builtin_error ("invalid mode");
        return -1;
    }

    mode_t mask = umask (0777);
    umask (mask);
    *result = bos_mode_adjust (0666, 0, mask, changes, NULL);
    free (changes);
    if (*result & ~(mode_t) BOS_MODE_RWX)
    {
        builtin_error ("mode must specify only file permission bits");
        return -1;
    }
    return 0;
}

/* Return the creation error with the shell's mask already restored.
   Never reopen a name or change permissions by path after creation. */
static int
mkfifo_create (const char *name, mode_t mode, int explicit_mode)
{
    mode_t saved = 0;
    int error;

    if (explicit_mode)
        saved = umask (0);
    error = mkfifo (name, mode) == 0 ? 0 : errno;
    if (explicit_mode)
        umask (saved);
    return error;
}

int
mkfifo_builtin (WORD_LIST *list)
{
    bos_getopt args;
    const char *mode_arg = NULL;
    mode_t mode = 0666;
    int option, status = EXECUTION_FAILURE;

    bos_getopt_init (&args, "mkfifo", "m:Z", mkfifo_options, list);
    while ((option = bos_getopt_next (&args)) != -1)
    {
        switch (option)
        {
        case 'm':
            mode_arg = args.optarg;
            break;
        case 'Z':
            if (args.optarg)
                builtin_error ("warning: ignoring --context; it requires an SELinux/SMACK-enabled kernel");
            break;
        case BOS_OPT_HELP:
        case BOS_OPT_VERSION:
            bos_getopt_free (&args);
            return mkfifo_info (option);
        default:
            goto done;
        }
    }

    if (args.noperands == 0)
    {
        builtin_error ("missing operand");
        bos_try_help ("mkfifo");
        goto done;
    }
    if (mode_arg && mkfifo_mode (mode_arg, &mode) < 0)
        goto done;

    status = EXECUTION_SUCCESS;
    for (int i = 0; i < args.noperands; i++)
    {
        const char *name = args.operands[i];
        if (bos_stopped ())
        {
            status = EXECUTION_FAILURE;
            break;
        }
        int error = mkfifo_create (name, mode, mode_arg != NULL);
        if (error)
        {
            status = EXECUTION_FAILURE;
            if (bos_stopped ())
                break;
            char *quoted = bos_quoteaf (name);
            builtin_error ("cannot create fifo %s: %s",
                           quoted ? quoted : name, strerror (error));
            free (quoted);
        }
    }

done:
    bos_getopt_free (&args);
    QUIT;
    return status;
}

struct builtin mkfifo_struct = {
    "mkfifo",
    mkfifo_builtin,
    BUILTIN_ENABLED,
    mkfifo_doc,
    "mkfifo [-m mode] fifo_name [fifo_name ...]",
    0
};
