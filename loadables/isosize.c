/* SPDX-License-Identifier: MIT */
/* isosize: the length of an ISO 9660 file system. Written for bash-os from
   isosize(8), ECMA-119 and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"

enum { IZ_ALL_FAILED = 32, IZ_SOME_FAILED = 64, IZ_DESCRIPTOR = 16 * 2048 };

static int iz_error;                    /* the last one; a short file has none of its own */

/* A number of N bytes, stored with the low byte first and then again with
   the high one first. WHAT: its place as in the standard. */
static int
iz_both (const unsigned char *p, int n, int what, int check)
{
    uint32_t low = 0, high = 0;
    for (int i = 0; i < n; i++) {
        low |= (uint32_t) p[i] << (8 * i);
        high = high << 8 | p[n + i];
    }
    if (check && low != high) {
        fflush (stdout);
        builtin_error ("%derror: le=%d be=%d", what, (int) low, (int) high);
    }
    return (int) low;
}

static int
iz_file (const char *name, int several, int sectors, long long divisor)
{
    unsigned char d[2048];
    int fd = open (name, O_RDONLY | O_CLOEXEC), rc = EXECUTION_FAILURE;
    if (fd < 0) {
        iz_error = errno;
        builtin_error ("cannot open %s: %s", name, strerror (iz_error));
        return rc;
    }
    memset (d, 0, sizeof d);
    if (pread (fd, d, 6, IZ_DESCRIPTOR) != 6 || memcmp (d + 1, "CD001", 5))
        builtin_error ("%s: might not be an ISO filesystem", name);
    errno = 0;
    ssize_t n = pread (fd, d, sizeof d, IZ_DESCRIPTOR);
    if (n < 132) {                      /* up to the size of a sector */
        if (errno)
            iz_error = errno;
        if (iz_error)
            builtin_error ("read error on %s: %s", name, strerror (iz_error));
        else
            builtin_error ("read error on %s", name);
    } else {
        int count = iz_both (d + 80, 4, 733, sectors), size = iz_both (d + 128, 2, 723, sectors);
        long long bytes = (long long) count * size;
        if (several)
            printf ("%s: ", name);
        if (sectors)
            printf ("sector count: %d, sector size: %d\n", count, size);
        else
            printf ("%lld\n", !divisor || (divisor == -1 && bytes == LLONG_MIN) ? bytes : bytes / divisor);
        rc = EXECUTION_SUCCESS;
    }
    close (fd);
    return rc;
}

int
isosize_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "divisor", BOS_REQ_ARG, 'd' }, { "sectors", BOS_NO_ARG, 'x' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("isosize");
    int option, sectors = 0, bad = 0, rc = EXECUTION_FAILURE;
    long long divisor = 0;
    bos_getopt g;
    iz_error = 0;
    bos_getopt_init (&g, prog, "d:xVh", longs, list);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'd': {
            char *end;
            errno = 0;
            divisor = strtoll (g.optarg, &end, 10);
            if (end == g.optarg || *end || errno) {
                if (errno && !*end)
                    builtin_error ("invalid divisor argument: '%s': %s", g.optarg, strerror (errno));
                else
                    builtin_error ("invalid divisor argument: '%s'", g.optarg);
                goto done;
            }
            break;
        }
        case 'x': sectors = 1; break;
        case 'V':
            puts ("isosize from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("isosize"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    if (!g.noperands) {
        builtin_error ("no device specified");
        bos_try_help (prog);
        goto done;
    }
    for (int i = 0; i < g.noperands; i++) {
        bad += iz_file (g.operands[i], g.noperands > 1, sectors, divisor);
        QUIT;
    }
    rc = !bad ? EXECUTION_SUCCESS : bad == g.noperands ? IZ_ALL_FAILED : IZ_SOME_FAILED;
done:
    bos_getopt_free (&g);
    return bos_finish_output (rc);
}

char *isosize_doc[] = {
    "Show the length of ISO 9660 file systems, in bytes.",
    "",
    "Options:",
    "  -d, --divisor N  divide the length by N",
    "  -x, --sectors    show the number and the size of the sectors",
    "  -h, --help       show this help",
    "  -V, --version    show the version",
    "",
    "Exit Status:",
    "0, 1 for wrong use, 32 when all files failed, or 64 when some did.",
    (char *) NULL
};

struct builtin isosize_struct = {
    "isosize", isosize_builtin, BUILTIN_ENABLED, isosize_doc, "isosize [-x] [-d N] FILE...", 0
};
