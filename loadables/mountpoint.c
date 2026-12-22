/* SPDX-License-Identifier: MIT */
/* mountpoint: tell whether something is mounted on a directory or file.
   Written for bash-os from the manual page and the observed behaviour of
   util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

enum { MP_YES = 0, MP_WRONG = 1, MP_NO = 32, MP_NOFOLLOW = BOS_OPT_FIRST };

static const struct bos_longopt mp_options[] = {
    { "quiet", BOS_NO_ARG, 'q' }, { "nofollow", BOS_NO_ARG, MP_NOFOLLOW },
    { "fs-devno", BOS_NO_ARG, 'd' }, { "devno", BOS_NO_ARG, 'x' },
    { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
};

/* PATH from the root without links; with KEEP a link at its end stays. The
   caller frees it. */
static char *
mp_real (const char *path, int keep)
{
    size_t n = strlen (path);
    while (n > 1 && path[n - 1] == '/')
        n--;
    const char *slash = memrchr (path, '/', n), *base = slash ? slash + 1 : path;
    size_t len = n - (size_t) (base - path);
    if (!keep || !len || path[n] == '/' || (len == 1 && *base == '.')
        || (len == 2 && !strncmp (base, "..", 2)))
        return realpath (path, NULL);
    char *dir = slash ? strndup (path, slash == path ? 1 : (size_t) (slash - path)) : strdup ("."),
         *real = dir ? realpath (dir, NULL) : NULL, *out = NULL;
    if (real && asprintf (&out, "%s/%.*s", strcmp (real, "/") ? real : "", (int) len, base) < 0)
        out = NULL;
    free (dir);
    free (real);
    return out;
}

/* Undo the \ooo of the mount table. */
static void
mp_plain (char *s)
{
    char *to = s;
    while (*s)
        if (*s == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7'
            && s[3] >= '0' && s[3] <= '7') {
            *to++ = (char) ((s[1] - '0') << 6 | (s[2] - '0') << 3 | (s[3] - '0'));
            s += 4;
        } else
            *to++ = *s++;
    *to = 0;
}

/* Is REAL in the table of mounts? -1 when there is none to read. */
static int
mp_mounted (const char *real)
{
    FILE *f = fopen ("/proc/self/mountinfo", "re");
    char *line = NULL;
    size_t room = 0;
    int found = 0;
    if (!f)
        return -1;
    while (!found && getline (&line, &room, f) > 0) {
        char *p = line, *word = NULL;
        for (int i = 0; i < 5 && p; i++)
            word = strsep (&p, " ");
        if (!word || !p)
            continue;
        mp_plain (word);
        found = !strcmp (word, real);
    }
    free (line);
    fclose (f);
    return found;
}

int
mountpoint_builtin (WORD_LIST *list)
{
    const char *prog = bos_shim_prog_name ("mountpoint"), *path;
    int option, quiet = 0, nofollow = 0, fs = 0, device = 0, rc = MP_WRONG;
    struct stat st;
    bos_getopt g;
    bos_getopt_init (&g, prog, "qdxhV", mp_options, list);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'q': quiet = 1; break;
        case 'd': fs = 1; break;
        case 'x': device = 1; break;
        case MP_NOFOLLOW: nofollow = 1; break;
        case 'V':
            puts ("mountpoint from util-linux 2.41.5");
            rc = MP_YES;
            goto done;
        case 'h': case BOS_OPT_HELP:
            if (!bos_gnu_help ("mountpoint"))
                builtin_help ();
            rc = MP_YES;
            goto done;
        default:
            goto done;
        }
    if (g.noperands != 1) {
        builtin_error ("bad usage");
        bos_try_help (prog);
        goto done;
    }
    if (nofollow && device) {
        builtin_error ("--devno and --nofollow are mutually exclusive");
        goto done;
    }
    path = g.operands[0];
    if ((nofollow ? lstat : stat) (path, &st) != 0) {
        if (!quiet)
            builtin_error ("%s: %s", path, strerror (errno));
        goto done;
    }
    if (device) {
        if (!S_ISBLK (st.st_mode)) {
            if (!quiet)
                builtin_error ("%s: not a block device", path);
            rc = MP_NO;
        } else {
            printf ("%u:%u\n", major (st.st_rdev), minor (st.st_rdev));
            rc = MP_YES;
        }
        goto done;
    }
    char *real = mp_real (path, nofollow);
    int mounted = real ? mp_mounted (real) : 0;
    if (mounted < 0) {
        /* no table: another device than the folder above, or the root */
        struct stat up;
        char above[PATH_MAX];
        mounted = S_ISDIR (st.st_mode)
                  && snprintf (above, sizeof above, "%s/..", real) < (int) sizeof above
                  && stat (above, &up) == 0
                  && (up.st_dev != st.st_dev || up.st_ino == st.st_ino);
    }
    free (real);
    rc = mounted ? MP_YES : MP_NO;
    if (!quiet || (mounted && fs)) {
        if (mounted && fs)
            printf ("%u:%u\n", major (st.st_dev), minor (st.st_dev));
        else
            printf (mounted ? "%s is a mountpoint\n" : "%s is not a mountpoint\n", path);
    }
done:
    bos_getopt_free (&g);
    fflush (stdout);
    return rc;
}

char *mountpoint_doc[] = {
    "Tell whether something is mounted on a directory or file.",
    "",
    "Options:",
    "  -q, --quiet      say nothing, only return the status",
    "      --nofollow   look at a link itself, not at what it points to",
    "  -d, --fs-devno   show the device number of the file system mounted there",
    "  -x, --devno      show the device number of a block device",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "Exit Status:",
    "0 for a mount point (with -x a block device), 32 when it is none, 1 for an",
    "error.",
    (char *) NULL
};

struct builtin mountpoint_struct = {
    "mountpoint", mountpoint_builtin, BUILTIN_ENABLED, mountpoint_doc,
    "mountpoint [-qd] [--nofollow] PATH | -x DEVICE", 0
};
