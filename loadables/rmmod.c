/* SPDX-License-Identifier: MIT */
/* rmmod: take modules out of the kernel, as kmod 34 does. Written from the
   manual page and observed behaviour; see common/kmod-change.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-change.h"
#include "run-apart.h"

/* Whether NAME can go; otherwise say why not. */
static int
rm_is_free (const char *name)
{
    struct kf_strings users = { 0 };
    long count;
    int r;

    if (kc_state (name) == KC_ABSENT)
    {
        kc_say ("ERROR", "Module %s is not currently loaded", name);
        return 0;
    }
    kc_holders (name, &users);
    if (users.n)
    {
        char *all = kf_copy ("", 0);

        for (size_t i = 0; i < users.n; i++)
            all = kf_join (all, " ", users.v[i]);
        kc_say ("ERROR", "Module %s is in use by:%s", name, all);
        return 0;
    }
    r = kc_number (name, "refcnt", &count);
    if (r == -ENOENT)
        kc_say ("ERROR", "Module unloading is not supported");
    else if (r == -EINVAL)
        kc_say ("ERROR", "could not read integer from '/sys/module/%s/refcnt': '%s'", name, strerror (EINVAL));
    else if (r == 0 && count > 0)
        kc_say ("ERROR", "Module %s is in use", name);
    return r == 0 && count <= 0;
}

static void
rm_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "force", BOS_NO_ARG, 'f' }, { "syslog", BOS_NO_ARG, 's' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    bos_getopt g;
    int c, force = 0, status = 0;

    bos_pipe_as_given ();
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "rmmod", "fsvVh", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'f': force = 1; break;
        case 's':
            kc_to_log = 1;
            openlog ("rmmod", LOG_CONS, LOG_DAEMON);
            break;
        case 'v': break;
        case 'V':
            kf_version ();
            goto out;
        case 'h':
            if (!bos_gnu_help ("rmmod"))
                builtin_usage ();
            goto out;
        default:
            status = 1;
            goto out;
        }
    if (g.noperands == 0)
    {
        kc_say ("ERROR", "missing module name.");
        status = 1;
    }
    for (int i = 0; i < g.noperands; i++)
    {
        char *name = kf_copy (g.operands[i], strcspn (g.operands[i], "."));
        int wrong;

        for (char *p = name; *p; p++)
            if (*p == '-')
                *p = '_';
        if (!force && !rm_is_free (name))
            status = 1;
        else if ((wrong = kc_delete (name, force, 0)))
        {
            kc_say ("ERROR", "could not remove module %s: %s", g.operands[i], strerror (wrong));
            status = 1;
        }
        free (name);
    }
out:
    fflush (stdout);
    _exit (status);
}

int
rmmod_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, rm_main);
}

char *rmmod_doc[] = {
    "Take modules out of the running kernel.",
    "",
    "A module that others use, or that is at work, stays. `modprobe -r' also takes",
    "out what a module needed and nothing else uses.",
    "",
    "  -f, --force       take it out even when it is in use; this can crash the kernel",
    "  -s, --syslog      send errors to the system log, not to the terminal",
    "  -v, --verbose     say more",
    "  -V, --version     show the version",
    "  -h, --help        show this help",
    "",
    "Exit Status:",
    "0, or 1 when a module could not be taken out.",
    (char *) NULL
};

struct builtin rmmod_struct = {
    "rmmod", rmmod_builtin, BUILTIN_ENABLED, rmmod_doc, "rmmod [OPTION]... MODULE...", 0
};
