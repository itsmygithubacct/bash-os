/* SPDX-License-Identifier: MIT */
/* blockdev.c — call block-device ioctls, as a bash builtin.
 *
 *   blockdev [actions...] device [device...]
 *
 *   --getsz        size in 512-byte sectors
 *   --getsize64    size in bytes
 *   --getsize      size in 512-byte sectors (32-bit, deprecated)
 *   --getss        logical sector size (bytes)
 *   --getbsz       block size (bytes)
 *   --getro        1 if read-only, else 0
 *   --setro        set read-only
 *   --setrw        set read-write
 *   --flushbufs    flush buffers
 *   --rereadpt     re-read the partition table
 *   --report       one table row per device (every device when none is named)
 *
 * Actions are applied in order to each device argument.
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
#include <stdint.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <linux/blkzoned.h>
#include <limits.h>

#include "loadables.h"

extern char *blockdev_doc[];

#include <sys/stat.h>
#include <sys/sysmacros.h>

/* One row per action, in util-linux's terms: the ioctl it issues, the name
   that ioctl has in a diagnostic, and how its argument is passed and shown. */
enum { T_NONE, T_INT, T_UINT, T_LONG, T_ULONG, T_U64, T_SECTORS, T_BYTES, T_SETRO, T_SETRW, T_USHORT, T_BSZ, T_RA };

static const struct action {
    const char *option;
    const char *iocname;
    unsigned long request;
    int type;
    const char *description;
} actions[] = {
    { "--getsz",        "BLKGETSIZE64", BLKGETSIZE64, T_SECTORS, "get size in 512-byte sectors" },
    { "--getsize64",    "BLKGETSIZE64", BLKGETSIZE64, T_BYTES, "get size in bytes" },
    { "--getsize",      "BLKGETSIZE",   BLKGETSIZE,   T_ULONG, "get 32-bit sector count (deprecated, use --getsz)" },
    { "--getss",        "BLKSSZGET",    BLKSSZGET,    T_INT, "get logical block (sector) size" },
    { "--getpbsz",      "BLKPBSZGET",   BLKPBSZGET,   T_UINT, "get physical block (sector) size" },
    { "--getbsz",       "BLKBSZGET",    BLKBSZGET,    T_INT, "get blocksize" },
    { "--getro",        "BLKROGET",     BLKROGET,     T_INT, "get read-only" },
    { "--getra",        "BLKRAGET",     BLKRAGET,     T_LONG, "get readahead" },
    { "--getfra",       "BLKFRAGET",    BLKFRAGET,    T_LONG, "get filesystem readahead" },
    { "--getiomin",     "BLKIOMIN",     BLKIOMIN,     T_UINT, "get minimum I/O size" },
    { "--getioopt",     "BLKIOOPT",     BLKIOOPT,     T_UINT, "get optimal I/O size" },
    { "--getalignoff",  "BLKALIGNOFF",  BLKALIGNOFF,  T_INT, "get alignment offset in bytes" },
    { "--getmaxsect",   "BLKSECTGET",   BLKSECTGET,   T_USHORT, "get max sectors per request" },
    { "--getdiscardzeroes", "BLKDISCARDZEROES", BLKDISCARDZEROES, T_UINT, "get discard zeroes support status" },
    { "--setro",        "BLKROSET",     BLKROSET,     T_SETRO, "set read-only" },
    { "--setrw",        "BLKROSET",     BLKROSET,     T_SETRW, "set read-write" },
    { "--flushbufs",    "BLKFLSBUF",    BLKFLSBUF,    T_NONE, "flush buffers" },
    { "--rereadpt",     "BLKRRPART",    BLKRRPART,    T_NONE, "reread partition table" },
    { "--getdiskseq", "BLKGETDISKSEQ", BLKGETDISKSEQ, T_U64, "get disk sequence number" },
    { "--getzonesz", "BLKGETZONESZ", BLKGETZONESZ, T_UINT, "get zone size" },
    { "--setra", "BLKRASET", BLKRASET, T_RA, "set readahead" },
    { "--setfra", "BLKFRASET", BLKFRASET, T_RA, "set filesystem readahead" },
    { "--setbsz", "BLKBSZSET", BLKBSZSET, T_BSZ, "set blocksize on file descriptor opening the block device" },
};

/* A failed ioctl is named as util-linux names it. */
static int
run_action (int fd, const struct action *act, int verbose, const char *arg)
{
    int res, setting = 0;
    char result[64] = "";
    if (arg) {
        char *end;
        errno = 0;
        long n = strtol (arg, &end, 10);
        if (errno || end == arg || *end || n < INT_MIN || n > INT_MAX) {
            fprintf (stderr, "blockdev: failed to parse command argument: '%s'%s\n", arg,
                     errno == ERANGE || n < INT_MIN || n > INT_MAX ? ": Numerical result out of range" : "");
            return -1;
        }
        setting = n;
    }
    union { uint64_t size; unsigned long sectors; long ra; int i; unsigned u; unsigned short small; } v = {0};
    if (act->type == T_RA) res = ioctl (fd, act->request, (long) setting);
    else if (act->type == T_BSZ) res = ioctl (fd, act->request, &setting);
    else if (act->type == T_SETRO || act->type == T_SETRW) {
        setting = act->type == T_SETRO;
        res = ioctl (fd, act->request, &setting);
    } else if (act->type == T_NONE) res = ioctl (fd, act->request, 0);
    else {
        struct stat st;
        if (act->type == T_SECTORS && !fstat (fd, &st) && S_ISREG (st.st_mode)) {
            v.size = st.st_size;
            res = 0;
        } else res = ioctl (fd, act->request, &v);
        switch (act->type) {
        case T_INT: snprintf (result, sizeof result, "%d", v.i); break;
        case T_UINT: snprintf (result, sizeof result, "%u", v.u); break;
        case T_LONG: snprintf (result, sizeof result, "%ld", v.ra); break;
        case T_ULONG: snprintf (result, sizeof result, "%lu", v.sectors); break;
        case T_USHORT: snprintf (result, sizeof result, "%hu", v.small); break;
        default: snprintf (result, sizeof result, "%llu",
                     (unsigned long long) v.size / (act->type == T_SECTORS ? 512 : 1));
        }
    }
    if (res < 0) {
        if (act->type == T_SECTORS) {
            fputs ("blockdev: could not get device size\n", stderr);
            return -1;
        }
        fprintf (stderr, "blockdev: ioctl error on %s: %s\n", act->iocname, strerror (errno));
        if (verbose) printf ("%s failed.\n", act->description);
        return -1;
    }
    if (*result) {
        if (verbose) printf ("%s: ", act->description);
        puts (result);
    } else if (verbose) printf ("%s succeeded.\n", act->description);
    return 0;
}

static const struct action *
find_action (const char *word)
{
    for (size_t i = 0; i < sizeof actions / sizeof actions[0]; i++)
        if (!strcmp (word, actions[i].option)) return &actions[i];
    return NULL;
}

static int
finish_output (int rc)
{
    if (fflush (stdout) == EOF || ferror (stdout)) {
        fprintf (stderr, "blockdev: write error: %s\n", strerror (errno));
        clearerr (stdout);
        return EXECUTION_FAILURE;
    }
    return rc;
}

/* First sector of a partition, from sysfs; zero for a whole device. */
static unsigned long long
start_sector (int fd)
{
    struct stat st;
    char path[96], text[64];
    unsigned long long start = 0;
    if (fstat (fd, &st) < 0 || !S_ISBLK (st.st_mode)) return 0;
    snprintf (path, sizeof path, "/sys/dev/block/%u:%u/start", major (st.st_rdev), minor (st.st_rdev));
    int sfd = open (path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return 0;
    ssize_t n = read (sfd, text, sizeof text - 1);
    close (sfd);
    if (n > 0) { text[n] = 0; start = strtoull (text, NULL, 10); }
    return start;
}

static int
blockdev_try (void)
{
    fprintf (stderr, "Try 'blockdev --help' for more information.\n");
    return EXECUTION_FAILURE;
}

static int
report_device (const char *dev, int quiet)
{
    int fd = open (dev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (!quiet) fprintf (stderr, "blockdev: cannot open %s: %s\n", dev, strerror (errno));
        return quiet ? 0 : -1;
    }
    int ro = 0, ssz = 0, bsz = 0, rc = 0;
    long ra = 0;
    uint64_t bytes = 0;
    if (ioctl (fd, BLKROGET, &ro) == 0 && ioctl (fd, BLKRAGET, &ra) == 0
        && ioctl (fd, BLKSSZGET, &ssz) == 0 && ioctl (fd, BLKBSZGET, &bsz) == 0
        && ioctl (fd, BLKGETSIZE64, &bytes) == 0)
        printf ("%s %5ld %5d %5d %15llu %15lld   %s\n", ro ? "ro" : "rw", ra, ssz, bsz,
                start_sector (fd), (long long) bytes, dev);
    else if (!quiet) {
        fprintf (stderr, "blockdev: ioctl error on %s\n", dev);
        rc = -1;
    }
    close (fd);
    return rc;
}

static int
report (WORD_LIST *devices)
{
    int rc = EXECUTION_SUCCESS;
    puts ("RO    RA   SSZ   BSZ        StartSec            Size   Device");
    if (devices) {
        for (WORD_LIST *p = devices; p; p = p->next)
            if (report_device (p->word->word, 0) < 0) rc = EXECUTION_FAILURE;
        return finish_output (rc);
    }
    /* No device named: every block device the kernel lists. */
    FILE *f = fopen ("/proc/partitions", "re");
    if (!f) {
        fprintf (stderr, "blockdev: cannot open %s: %s\n", "/proc/partitions", strerror (errno));
        return EXECUTION_FAILURE;
    }
    char line[256], name[200], path[216];
    while (fgets (line, sizeof line, f)) {
        if (sscanf (line, " %*d %*d %*u %199[^\n ]", name) != 1) continue;
        snprintf (path, sizeof path, "/dev/%s", name);
        report_device (path, 1);
    }
    fclose (f);
    return finish_output (rc);
}

int
blockdev_builtin (WORD_LIST *list)
{
    WORD_LIST *first_action = list;
    if (!list) { fputs ("blockdev: not enough arguments\n", stderr); return blockdev_try (); }
    const char *first = list->word->word;
    if (!strcmp (first, "--report")) return report (list->next);
    if (!strcmp (first, "-V") || !strcmp (first, "--version")) {
        puts ("blockdev from util-linux 2.41.5");
        return finish_output (0);
    }
    if (!strcmp (first, "-h") || !strcmp (first, "--help")) {
        puts ("\nUsage:\n blockdev [-v|-q] commands devices\n blockdev --report [devices]\n blockdev -h|-V\n"
              "\nUse -v for action descriptions and -q for values alone.\n");
        for (size_t i = 0; i < sizeof actions / sizeof actions[0]; i++)
            printf (" %-20s %s\n", actions[i].option, actions[i].description);
        return finish_output (0);
    }
    while (list && list->word->word[0] == '-') {
        const char *word = list->word->word;
        const struct action *a = find_action (word);
        list = list->next;
        /* util-linux stops looking for options here, but still processes
           the marker as a command after opening the first device. */
        if (!strcmp (word, "--")) break;
        if (list && a && (a->type == T_RA || a->type == T_BSZ)) list = list->next;
    }
    if (!list) { fputs ("blockdev: no device specified\n", stderr); return blockdev_try (); }

    /* The first device that cannot be opened, or the first ioctl that fails,
       ends the command, as in util-linux. */
    int rc = EXECUTION_SUCCESS, stop = 0;
    for (WORD_LIST *p = list; p && !stop; p = p->next) {
        const char *dev = p->word->word;
        int fd = open (dev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            fprintf (stderr, "blockdev: cannot open %s: %s\n", dev, strerror (errno));
            rc = EXECUTION_FAILURE;
            break;
        }
        int verbose = 0;
        for (WORD_LIST *action = first_action; action != list; action = action->next) {
            const char *w = action->word->word;
            if (!strcmp (w, "-v")) { verbose = 1; continue; }
            if (!strcmp (w, "-q")) { verbose = 0; continue; }
            const struct action *a = find_action (w);
            if (!a) {
                fprintf (stderr, "blockdev: Unknown command: %s\n", w);
                rc = stop = blockdev_try ();
                break;
            }
            const char *arg = NULL;
            if (a->type == T_RA || a->type == T_BSZ) {
                action = action->next;
                arg = action->word->word;
            }
            if (run_action (fd, a, verbose, arg) < 0) {
                rc = stop = 1;
                break;
            }
        }
        if (close (fd) < 0) {
            fprintf (stderr, "blockdev: %s: close: %s\n", dev, strerror (errno));
            rc = EXECUTION_FAILURE;
        }
    }
    return finish_output (rc);
}

char *blockdev_doc[] = {
    "Call block-device ioctls from the command line.",
    "",
    "    blockdev [actions...] device [device...]",
    "",
    "    --getsz       size in 512-byte sectors      --getsize64  size in bytes",
    "    --getsize     size in 512-byte sectors (legacy ioctl)",
    "    --getss       logical sector size            --getbsz     block size",
    "    --getro       read-only flag (1/0)            --setro/--setrw  set ro/rw",
    "    --flushbufs   flush buffers                   --rereadpt   re-read partitions",
    "    --getra/--getfra  readahead     --getpbsz  physical block size",
    "    --getiomin/--getioopt/--getalignoff/--getmaxsect/--getdiscardzeroes",
    "    --report      table of RO RA SSZ BSZ StartSec Size Device",
    "",
    "Actions are applied in order to each device.",
    (char *) NULL
};

struct builtin blockdev_struct = {
    "blockdev",
    blockdev_builtin,
    BUILTIN_ENABLED,
    blockdev_doc,
    "blockdev [--report] [--getsz|--getsize64|--getsize|--getss|--getbsz|--getro|--setro|--setrw|--flushbufs|--rereadpt] [device...]",
    0
};
