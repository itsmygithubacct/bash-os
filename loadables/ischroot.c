/* SPDX-License-Identifier: MIT */
/* ischroot: tell whether the caller runs in a chroot. Written for bash-os from
   the manual page and the observed behaviour of debianutils 5.23. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gnu-longopt.h"

/* The line of a mountinfo FILE that tells what is mounted on /: *LINE is NULL
   without one. 0, or -1 when there is no such file to read. */
static int
ischroot_root_line (const char *file, char **line)
{
    char *text = NULL;
    size_t size = 0;
    FILE *in = fopen (file, "r");
    *line = NULL;
    if (!in) return -1;
    while (getline (&text, &size, in) > 0) {
        char at[8] = "";
        /* ID, parent, device, folder of the file system, place */
        if (sscanf (text, "%*s %*s %*s %*s %7s", at) == 1 && !strcmp (at, "/")) {
            /* The last one lies above the others. */
            free (*line);
            *line = savestring (text);
        }
    }
    free (text);
    fclose (in);
    return 0;
}

int
ischroot_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "default-false", BOS_NO_ARG, 'f' }, { "default-true", BOS_NO_ARG, 't' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, yes = 0, no = 0, rc = -1;
    bos_getopt_init (&g, "ischroot", "fthV", longopts, list);
    g.no_hint = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'f': no = 1; break;
            case 't': yes = 1; break;
            case 'V': puts ("ischroot (bash-os)"); rc = 0; break;
            case 'h':
                puts ("Usage: ischroot [OPTION]\n"
                      "Tell by the exit status whether this is a chroot: 0 it is, 1 it is not.\n\n"
                      "  -f, --default-false  1 instead of 2 when it cannot be told\n"
                      "  -t, --default-true   0 instead of 2 when it cannot be told\n"
                      "  -h, --help\n"
                      "  -V, --version");
                rc = 0;
                break;
            default: fputs ("Try `ischroot --help' for more information.\n", stderr); rc = 1; break;
        }
    bos_getopt_free (&g);
    if (rc < 0 && yes && no) {
        builtin_error ("-f and -t exclude each other");
        rc = 1;
    }
    if (rc >= 0) return rc;
    char *first, *own = NULL;
    /* The first process has the root folder of the system. */
    if (ischroot_root_line ("/proc/1/mountinfo", &first) < 0
        || ischroot_root_line ("/proc/self/mountinfo", &own) < 0)
        rc = no ? 1 : yes ? 0 : 2;
    else
        rc = first && own && !strcmp (first, own) ? 1 : 0;
    free (first);
    free (own);
    return rc;
}

char *ischroot_doc[] = {
    "Tell whether this shell runs in a chroot.",
    "",
    "  -f, --default-false  exit status 1 instead of 2 when it cannot be told",
    "  -t, --default-true   exit status 0 instead of 2 when it cannot be told",
    "  -V, --version",
    "",
    "What is mounted on / for the first process is compared with what is mounted",
    "on / here, so a mount namespace of its own counts as a chroot, too.",
    "",
    "Exit status: 0 in a chroot, 1 outside of one, 2 when /proc does not tell.",
    (char *) NULL
};

struct builtin ischroot_struct = {
    "ischroot", ischroot_builtin, BUILTIN_ENABLED, ischroot_doc, "ischroot [-f | -t]", 0
};
