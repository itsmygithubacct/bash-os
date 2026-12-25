/* SPDX-License-Identifier: MIT */
/* insmod: put one module file into the kernel, as kmod 34 does. Written from
   the manual page and observed behaviour; see common/kmod-change.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-change.h"
#include "run-apart.h"

static const char *
im_reason (int wrong)
{
    switch (wrong)
    {
    case ENOEXEC: return "Invalid module format";
    case ENOENT: return "Unknown symbol in module";
    case ESRCH: return "Module has wrong symbol version";
    case EINVAL: return "Invalid parameters";
    default: return strerror (wrong);
    }
}

static void
im_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "force", BOS_NO_ARG, 'f' }, { "syslog", BOS_NO_ARG, 's' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    char *parameters = NULL;
    struct stat st;
    bos_getopt g;
    int c, flags = 0, wrong, status = 1;

    bos_pipe_as_given ();
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "insmod", "fsvVh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'f': flags = KC_VERSIONS | KC_MAGIC; break;
        case 's':
            kc_to_log = 1;
            openlog ("insmod", LOG_CONS, LOG_DAEMON);
            break;
        case 'v': break;
        case 'V':
            kf_version ();
            status = 0;
            goto out;
        case 'h':
            if (!bos_gnu_help ("insmod"))
                builtin_usage ();
            status = 0;
            goto out;
        default:
            goto out;
        }
    if (g.noperands == 0)
        kc_say ("ERROR", "missing filename.");
    else if (strcmp (g.operands[0], "-") == 0)
        kc_say ("ERROR", "this tool does not support loading from stdin!");
    else if (stat (g.operands[0], &st) < 0)
        kc_say ("ERROR", "could not load module %s: %s", g.operands[0], strerror (errno));
    else
    {
        for (int i = 1; i < g.noperands; i++)
            parameters = kc_parameter (parameters, g.operands[i], 1);
        wrong = kc_insert (g.operands[0], parameters ? parameters : "", flags);
        if (wrong)
            kc_say ("ERROR", "could not insert module %s: %s", g.operands[0], im_reason (wrong));
        status = wrong != 0;
    }
out:
    fflush (stdout);
    _exit (status);
}

int
insmod_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, im_main);
}

char *insmod_doc[] = {
    "Put a module into the running kernel.",
    "",
    "FILE is the module itself, with a path. The modules that it needs have to be",
    "there; modprobe finds them by itself. Each further word is a parameter for",
    "the module, as NAME=VALUE.",
    "",
    "  -f, --force       do not let the kernel compare versions; this can crash it",
    "  -s, --syslog      send errors to the system log, not to the terminal",
    "  -v, --verbose     say more",
    "  -V, --version     show the version",
    "  -h, --help        show this help",
    "",
    "Exit Status:",
    "0, or 1 when the module could not be loaded.",
    (char *) NULL
};

struct builtin insmod_struct = {
    "insmod", insmod_builtin, BUILTIN_ENABLED, insmod_doc, "insmod [OPTION]... FILE [NAME=VALUE]...", 0
};
