/* SPDX-License-Identifier: MIT */
/* swapoff.c: disable swap areas, as a bash builtin.
 *
 * Status, as in swapoff(8): 0 ok, 2 no memory, 4 swapoff(2) failed, 16 wrong
 * usage or no permission, 32 every area of -a failed, 64 some of them failed;
 * 255 when a device is not found.
 *
 * Written for bash-os from swapoff(8), swapoff(2) and observed behaviour of
 * util-linux 2.41. What it shares with swapon is in common/swap-areas.h.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/swap.h>

#include "loadables.h"
#include "finish-output.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "swap-areas.h"

enum { SO_NO_MEMORY = 2, SO_FAILED = 4, SO_USAGE = 16, SO_ALL_FAILED = 32, SO_SOME_FAILED = 64 };

struct so_state { struct sa_areas areas; int have_areas, verbose; };

static const struct sa_areas *
so_areas (struct so_state *so)
{
    if (!so->have_areas++)
        (void) sa_read_areas (&so->areas);
    return &so->areas;
}

/* The path of SPEC. A label or UUID without a link in /dev/disk may be the
   one of an active file. */
static char *
so_resolve (struct so_state *so, const char *spec)
{
    char *path = sa_resolve (spec);
    int uuid = !strncmp (spec, "UUID=", 5);

    if (path || kr_tag (spec) < 0)
        return path;
    const struct sa_areas *t = so_areas (so);
    for (size_t i = 0; i < t->n && (uuid || !strncmp (spec, "LABEL=", 6)); i++) {
        struct sa_header h;
        if (strcmp (t->v[i].type, "file"))
            continue;
        if (sa_probe (t->v[i].path, &h) < 0)
            builtin_error ("%s: unable to probe device: %s", t->v[i].path, strerror (errno));
        else if (*h.label && !uuid && !strcmp (h.label, spec + 6))
            return savestring (t->v[i].path);
        else if (*h.uuid && uuid && !strcmp (h.uuid, spec + 5))
            return savestring (t->v[i].path);
    }
    return NULL;
}

/* Disable PATH, which messages call NAME. -a (QUIET) says nothing of a
   failure other than missing memory or permission. */
static int
so_path (struct so_state *so, const char *path, const char *name, int quiet)
{
    if (so->verbose)
        printf ("swapoff %s\n", name);
    if (swapoff (path) == 0)
        return 0;
    if (errno == EPERM) {
        builtin_error ("Not superuser.");
        return SO_USAGE;
    }
    if (errno == ENOMEM || !quiet)
        builtin_error ("%s: swapoff failed: %s", name, strerror (errno));
    return errno == ENOMEM ? SO_NO_MEMORY : SO_FAILED;
}

static int
so_operand (struct so_state *so, const char *spec)
{
    char *path = so_resolve (so, spec);

    if (!path) {
        if (so->verbose)
            printf ("swapoff %s\n", spec);
        builtin_error ("cannot find the device for %s", spec);
        return -1;
    }
    int rc = so_path (so, path, spec, 0);
    free (path);
    return rc;
}

/* -L and -U: messages have the path that was found. */
static int
so_tagged (struct so_state *so, const char *tag, const char *value)
{
    char *spec = sa_join (tag, value), *path = so_resolve (so, spec);
    int rc = -1;

    if (path)
        rc = so_path (so, path, path, 0);
    else
        builtin_error ("cannot find the device for %s", value);
    free (path);
    free (spec);
    return rc;
}

/* The active areas, the last one first, then what else fstab has. */
static int
so_all (struct so_state *so)
{
    const struct sa_areas *t = so_areas (so);
    struct sa_entries fstab;
    size_t good = 0, bad = 0;
    int rc;

    for (size_t i = t->n; i-- > 0;) {
        QUIT;
        rc = so_path (so, t->v[i].path, t->v[i].path, 1);
        if (rc == SO_USAGE)
            return rc;
        if (rc)
            bad++;
        else
            good++;
    }
    rc = 0;
    if (sa_read_entries (&fstab, "/etc/fstab") == 0) {
        for (size_t i = 0; i < fstab.n && rc != SO_USAGE; i++) {
            char *path = so_resolve (so, fstab.v[i].source);
            if (!path)
                continue;
            /* only a missing permission counts here */
            if (!sa_active (t, path))
                rc = so_path (so, path, fstab.v[i].source, 1);
            free (path);
        }
        sa_free_entries (&fstab);
    }
    return rc == SO_USAGE ? rc : !bad ? 0 : good ? SO_SOME_FAILED : SO_ALL_FAILED;
}

int
swapoff_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "all", BOS_NO_ARG, 'a' }, { "help", BOS_NO_ARG, 'h' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    struct so_state so = { .verbose = 0 };
    struct { int kind; const char *name; } *tags = NULL;
    size_t ntags = 0;
    int c, all = 0, status = SO_USAGE, rc = 0;
    bos_getopt g;

    bos_getopt_init (&g, "swapoff", "ahvVL:U:", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': all = 1; break;
        case 'v': so.verbose = 1; break;
        case 'L': case 'U':
            tags = xrealloc (tags, (ntags + 1) * sizeof *tags);
            tags[ntags].kind = c;
            tags[ntags++].name = g.optarg;
            break;
        case 'h': bos_gnu_help ("swapoff"); status = 0; goto done;
        case 'V': puts ("swapoff from util-linux 2.41.5"); status = 0; goto done;
        default: goto done;
        }
    if (!all && !ntags && !g.noperands) {
        builtin_error ("bad usage");
        bos_try_help ("swapoff");
        goto done;
    }

    status = 0;
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < ntags && rc != SO_USAGE; i++)
            if (tags[i].kind == "LU"[pass])
                status |= rc = so_tagged (&so, pass ? "UUID=" : "LABEL=", tags[i].name);
    for (int i = 0; i < g.noperands && rc != SO_USAGE; i++) {
        QUIT;
        status |= rc = so_operand (&so, g.operands[i]);
    }
    if (all && rc != SO_USAGE)
        status |= rc = so_all (&so);
    /* without permission nothing else counts */
    status = rc == SO_USAGE ? rc : status & 255;
done:
    free (tags);
    sa_free_areas (&so.areas);
    bos_getopt_free (&g);
    return bos_finish_output (status);
}

char *swapoff_doc[] = {
    "Disable a swap area.",
    "",
    "Options:",
    "  -a, --all        every active area, the last one first, and what fstab lists",
    "  -L LABEL         the area with this label",
    "  -U UUID          the area with this UUID",
    "  -v, --verbose    name each area",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "A device is a path, or LABEL=, UUID=, PARTLABEL=, PARTUUID= or ID= with a value.",
    "Status: 0 ok, 2 no memory for the pages, 4 it failed, 16 wrong usage or not",
    "root, 32 all of -a failed, 64 some of -a failed, 255 no such device.",
    (char *) NULL
};

struct builtin swapoff_struct = {
    "swapoff",
    swapoff_builtin,
    BUILTIN_ENABLED,
    swapoff_doc,
    "swapoff [-a] [device...]",
    0
};
