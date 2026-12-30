/* SPDX-License-Identifier: MIT */
/* fsfreeze.c — suspend or resume access to a filesystem, as a bash builtin
 * (util-linux fsfreeze).
 *
 *   fsfreeze -f | --freeze    MOUNTPOINT
 *   fsfreeze -u | --unfreeze  MOUNTPOINT
 *
 * Issues the FIFREEZE / FITHAW ioctls on the mountpoint's directory fd.
 * Requires CAP_SYS_ADMIN (root) and a filesystem that supports freezing.
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include "loadables.h"
#include "gnu-longopt.h"

#ifndef FIFREEZE
#  define FIFREEZE _IOWR('X', 119, int)   /* freeze the filesystem */
#endif
#ifndef FITHAW
#  define FITHAW   _IOWR('X', 120, int)   /* thaw  the filesystem */
#endif

/* Checks, their order, their wording and status 1 follow util-linux. */
int
fsfreeze_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, 'h' }, { "freeze", BOS_NO_ARG, 'f' },
        { "unfreeze", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    __attribute__ ((cleanup (bos_getopt_free))) bos_getopt g;
    int freeze = 0, unfreeze = 0, opt;

    bos_getopt_init (&g, "fsfreeze", "hfuV", longopts, list);
    /* Both of them are an error before anything after them is looked at. */
    while (!(freeze && unfreeze) && (opt = bos_getopt_next (&g)) != -1)
        switch (opt) {
        case 'f': freeze = 1; break;
        case 'u': unfreeze = 1; break;
        case 'h':
            clearerr (stdout);
            builtin_help ();
            return (fflush (stdout) == EOF || ferror (stdout))
                ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
        case 'V':
            return puts ("fsfreeze from util-linux 2.41.5") == EOF || fflush (stdout) == EOF
                ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
    if (freeze && unfreeze) {
        builtin_error ("mutually exclusive arguments: --freeze --unfreeze");
        return EXECUTION_FAILURE;
    }
    if (!freeze && !unfreeze) {
        builtin_error ("neither --freeze or --unfreeze specified");
        return EXECUTION_FAILURE;
    }
    if (!g.noperands) { builtin_error ("no filename specified"); return EXECUTION_FAILURE; }
    if (g.noperands > 1) {
        builtin_error ("unexpected number of arguments");
        bos_try_help ("fsfreeze");
        return EXECUTION_FAILURE;
    }

    const char *mp = g.operands[0];
    int fd = open (mp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { builtin_error ("cannot open %s: %s", mp, strerror (errno)); return EXECUTION_FAILURE; }

    /* The object actually opened is the one checked, so a replacement
     * between the two cannot be frozen in its place. The kernel ioctl decides
     * whether this directory's filesystem supports the requested action. */
    struct stat st;
    if (fstat (fd, &st) < 0) {
        builtin_error ("stat of %s failed: %s", mp, strerror (errno));
        close (fd);
        return EXECUTION_FAILURE;
    }
    if (!S_ISDIR (st.st_mode)) {
        builtin_error ("%s: is not a directory", mp);
        close (fd);
        return EXECUTION_FAILURE;
    }

    int rc = ioctl (fd, freeze ? FIFREEZE : FITHAW, 0);
    int e = errno;
    close (fd);
    if (rc < 0) {
        builtin_error ("%s: %s failed: %s", mp, freeze ? "freeze" : "unfreeze", strerror (e));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

char *fsfreeze_doc[] = {
    "Suspend or resume access to a filesystem.",
    "",
    "    fsfreeze -f | --freeze    MOUNTPOINT",
    "    fsfreeze -u | --unfreeze  MOUNTPOINT",
    "",
    "Uses the FIFREEZE / FITHAW ioctls; requires root and a freezable fs.",
    (char *) NULL
};

struct builtin fsfreeze_struct = {
    "fsfreeze",
    fsfreeze_builtin,
    BUILTIN_ENABLED,
    fsfreeze_doc,
    "fsfreeze {-f|-u} MOUNTPOINT",
    0
};
