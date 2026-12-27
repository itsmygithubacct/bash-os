/* SPDX-License-Identifier: MIT */
/* sum.c — GNU sum(1). BSD checksum and 1K blocks by default; -s / --sysv
 * is the System V checksum and 512-byte blocks. The arithmetic and the
 * line layout are cksum's bsd and sysv modes.
 *
 *   sum [-rs] [--sysv] [FILE...]
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "name-error.h"
#include "bos-gnu-help.h"

int bck_sum_compute (int fd, int sysv, uint32_t *value, uint64_t *bytes);
void bck_sum_print (int sysv, uint32_t value, uint64_t bytes, const char *name);

static int
sum_file (int sysv, const char *path)
{
    int stdin_operand = strcmp (path, "-") == 0;
    int fd = stdin_operand ? STDIN_FILENO : open (path, O_RDONLY);
    if (fd < 0) {
        bos_name_error (path, errno);
        return -1;
    }
    if (!stdin_operand) {
        struct stat st;
        if (fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
            bos_name_error (path, EISDIR);
            close (fd);
            return -1;
        }
    }
    uint32_t value;
    uint64_t bytes;
    if (bck_sum_compute (fd, sysv, &value, &bytes) < 0) {
        bos_name_error (path, errno);
        if (!stdin_operand)
            close (fd);
        return -1;
    }
    if (!stdin_operand)
        close (fd);
    bck_sum_print (sysv, value, bytes, path);
    return 0;
}

static int
sum_main (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "sysv", BOS_NO_ARG, 's' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, sysv = 0, rc = EXECUTION_SUCCESS;

    bos_getopt_init (&g, "sum", "rs", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'r': sysv = 0; break;
        case 's': sysv = 1; break;
        case BOS_OPT_HELP:
            bos_getopt_free (&g);
            if (!bos_gnu_help ("sum")) builtin_usage ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            bos_getopt_free (&g);
            puts ("sum 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        default:
            bos_getopt_free (&g);
            return EXECUTION_FAILURE;
        }
    if (g.noperands == 0) {
        uint32_t value;
        uint64_t bytes;
        if (bck_sum_compute (STDIN_FILENO, sysv, &value, &bytes) < 0) {
            builtin_error ("%s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        bck_sum_print (sysv, value, bytes, NULL);
        return EXECUTION_SUCCESS;
    }
    for (int i = 0; i < g.noperands; i++)
        if (sum_file (sysv, g.operands[i]) < 0)
            rc = EXECUTION_FAILURE;
    bos_getopt_free (&g);
    return rc;
}

int
sum_builtin (WORD_LIST *list)
{
    int rc = sum_main (list);
    if (fflush (stdout) != 0 || ferror (stdout)) {
        builtin_error ("write error");
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    return rc;
}

char *sum_doc[] = {
    "BSD checksum and block count, or System V with -s, as GNU sum.",
    "",
    "    sum [-rs] [--sysv] [FILE...]",
    "    With no FILE, or when FILE is -, read standard input.",
    "    -r           BSD sum, 1K blocks (the default)",
    "    -s, --sysv   System V sum, 512-byte blocks",
    "    The last of -r and -s wins. Each FILE is named on its line;",
    "    standard input with no FILE omits the name.",
    (char *) NULL
};

struct builtin sum_struct = {
    "sum",
    sum_builtin,
    BUILTIN_ENABLED,
    sum_doc,
    "sum [-rs] [--sysv] [FILE...]",
    0
};
