/* SPDX-License-Identifier: MIT */
/* ctrlaltdel [hard|soft]: show or set what the kernel does for the keys
   Ctrl-Alt-Del.

   Written for bash-os from ctrlaltdel(8), reboot(2), proc_sys_kernel(5) and
   the behaviour of util-linux 2.41. */
#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

#define CD_SETTING "/proc/sys/kernel/ctrl-alt-del"

static WORD_LIST *cd_words;
static const char *cd_prog;

static void
cd_show (void)
{
    FILE *f = fopen (CD_SETTING, "r");
    int value, got;
    if (f)
        errno = 0;
    got = f ? fscanf (f, "%d", &value) : 0;
    if (got != 1) {
        builtin_error ("cannot read %s: %s", CD_SETTING, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    fclose (f);
    if (value == 0 || value == 1) {
        puts (value ? "hard" : "soft");
        return;
    }
    /* The kernel takes all but 0 for hard. */
    puts ("implicit hard");
    builtin_error ("unexpected value in %s: %d", CD_SETTING, value);
    fflush (stdout);
    _exit (EXECUTION_FAILURE);
}

static void
cd_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option, how;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, cd_prog, "hV", longs, cd_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'h':
            if (!bos_gnu_help ("ctrlaltdel"))
                builtin_help ();
            return;
        case 'V':
            puts ("ctrlaltdel from util-linux 2.41 (bash-os)");
            return;
        default:
            _exit (EXECUTION_FAILURE);
        }
    /* A "--" is taken for the argument itself. */
    const char *want = g.ended ? "--" : g.noperands ? g.operands[0] : NULL;
    if (!want) {
        cd_show ();
        return;
    }
    if (!strcmp (want, "hard"))
        how = RB_ENABLE_CAD;
    else if (!strcmp (want, "soft"))
        how = RB_DISABLE_CAD;
    else {
        builtin_error ("unknown argument: %s", want);
        _exit (EXECUTION_FAILURE);
    }
    if (reboot (how) < 0) {
        builtin_error ("reboot: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
}

int
ctrlaltdel_builtin (WORD_LIST *list)
{
    cd_prog = bos_shim_prog_name ("ctrlaltdel");
    cd_words = list;
    return bos_run_apart_output (list, cd_main);
}

char *ctrlaltdel_doc[] = {
    "Show or set what the kernel does for the keys Ctrl-Alt-Del.",
    "",
    "With \"hard\" the machine starts anew at once, without writing data back.",
    "With \"soft\" process 1 is sent SIGINT and decides. Without an argument",
    "the present setting is shown.",
    "",
    "Options:",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin ctrlaltdel_struct = {
    "ctrlaltdel", ctrlaltdel_builtin, BUILTIN_ENABLED, ctrlaltdel_doc,
    "ctrlaltdel [hard|soft]", 0
};
