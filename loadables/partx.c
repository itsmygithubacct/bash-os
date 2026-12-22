/* SPDX-License-Identifier: MIT */
/* partx [-a|-d|-s|-u] [--nr M:N | PARTITION] DISK: tell the kernel which
   partitions a disk has, or show them. The disk itself is never written.

   Written for bash-os from partx(8), linux/blkpg.h, the documentation of
   libblkid, which reads the tables, and the behaviour of util-linux 2.41. */
#include <config.h>

#include <blkid/blkid.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/blkpg.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "human-size.h"
#include "list-options.h"
#include "shim-prog-name.h"

enum { PX_NR, PX_START, PX_END, PX_SECTORS, PX_SIZE, PX_NAME, PX_UUID, PX_TYPE, PX_FLAGS, PX_SCHEME, PX_COLUMNS };

static const struct lo_col px_columns[] = {
    [PX_NR] = { "NR", 0, TT_RIGHT, "number" },
    [PX_START] = { "START", 0, TT_RIGHT, "first sector" },
    [PX_END] = { "END", 0, TT_RIGHT, "last sector" },
    [PX_SECTORS] = { "SECTORS", 0, TT_RIGHT, "size in sectors" },
    [PX_SIZE] = { "SIZE", 0, TT_RIGHT, "size" },
    [PX_NAME] = { "NAME", 0, 0, "name in the table" },
    [PX_UUID] = { "UUID", 36, 0, "UUID in the table" },
    [PX_TYPE] = { "TYPE", 0, TT_RIGHT, "type" },
    [PX_FLAGS] = { "FLAGS", 0, 0, "flags" },
    [PX_SCHEME] = { "SCHEME", 0, 0, "kind of table" },
};

static WORD_LIST *px_words;
static const char *px_prog;
static int px_verbose;

/* Numbers that failed: PX_BAD of them, from PX_FIRST on without a gap. */
struct px_failed { const char *what, *disk; int first, count, any; };

static void
px_flush (struct px_failed *f)
{
    if (f->count == 1)
        builtin_error ("%s: error %s partition %d", f->disk, f->what, f->first);
    else if (f->count > 1)
        builtin_error ("%s: error %s partitions %d-%d", f->disk, f->what, f->first, f->first + f->count - 1);
    f->count = 0;
}

static void
px_fail (struct px_failed *f, int n)
{
    if (f->count && f->first + f->count != n)
        px_flush (f);
    if (!f->count++)
        f->first = n;
    f->any = 1;
}

static void
px_say (const char *disk, int n, const char *done)
{
    if (px_verbose)
        printf ("%s: partition #%d %s\n", disk, n, done);
}

static int
px_ioctl (int fd, int op, int n, long long start, long long length)
{
    struct blkpg_partition part = { .start = start, .length = length, .pno = n };
    struct blkpg_ioctl_arg arg = { .op = op, .datalen = sizeof part, .data = &part };
    return ioctl (fd, BLKPG, &arg);
}

/* Read "M", "M:", ":N" or "M:N", also with "-" in the middle. */
static int
px_range (const char *text, int *lower, int *upper)
{
    char *end;
    errno = 0;
    *lower = *upper = 0;
    if (*text == ':') {
        *upper = (int) strtol (text + 1, &end, 10);
        return errno || end == text + 1 || *end ? -1 : 0;
    }
    *lower = *upper = (int) strtol (text, &end, 10);
    if (errno || end == text)
        return -1;
    if (*end == ':' && !end[1])
        *upper = 0;
    else if (*end == ':' || *end == '-') {
        text = end + 1;
        *upper = (int) strtol (text, &end, 10);
        if (errno || end == text || *end)
            return -1;
    }
    return 0;
}

/* Where sysfs has the block device DEV. */
static void
px_sysfs (char *path, size_t room, dev_t dev, const char *leaf)
{
    snprintf (path, room, "/sys/dev/block/%u:%u%s", major (dev), minor (dev), leaf);
}

static int
px_sysfs_number (dev_t dev, const char *leaf, int *n)
{
    char path[80];
    px_sysfs (path, sizeof path, dev, leaf);
    FILE *fp = fopen (path, "re");
    if (!fp)
        return -1;
    int rc = fscanf (fp, "%d", n) == 1 ? 0 : -1;
    fclose (fp);
    return rc;
}

/* How many partitions the kernel allows on the device FD, or -1 when it is
   none that has them. */
static int
px_most (int fd)
{
    struct stat st;
    char path[80];
    int n = 0;
    if (fstat (fd, &st) || !S_ISBLK (st.st_mode))
        return -1;
    px_sysfs (path, sizeof path, st.st_rdev, "");
    if (access (path, F_OK))
        return -1;
    px_sysfs_number (st.st_rdev, "/ext_range", &n);
    return n;
}

/* When ST is of a partition, its number, and its disk in DISK. */
static int
px_partition (const struct stat *st, char *disk)
{
    char path[80], real[PATH_MAX], *slash;
    int n;
    if (!S_ISBLK (st->st_mode) || px_sysfs_number (st->st_rdev, "/partition", &n))
        return 0;
    px_sysfs (path, sizeof path, st->st_rdev, "");
    if (!realpath (path, real) || !(slash = strrchr (real, '/')))
        return 0;
    *slash = '\0';
    slash = strrchr (real, '/');
    if (!slash || snprintf (disk, PATH_MAX, "/dev/%s", slash + 1) >= PATH_MAX)
        return 0;
    for (char *p = disk + 5; *p; p++)
        if (*p == '!')                  /* a "/" in the name of the device */
            *p = '/';
    return n;
}

/* The number at the end of NAME, or -1. */
static int
px_last_number (const char *name)
{
    struct stat st;
    int n;
    const char *p = name + strlen (name);
    if (!stat (name, &st) && S_ISBLK (st.st_mode) && !px_sysfs_number (st.st_rdev, "/partition", &n))
        return n;
    while (p > name && isdigit ((unsigned char) p[-1]))
        p--;
    if (!*p)
        return -1;
    errno = 0;
    long v = strtol (p, NULL, 10);
    return errno || v > INT_MAX ? -1 : (int) v;
}

/* Put the image FILE on a loop device, whose name goes to NAME. */
static int
px_loop (const char *file, char *name, size_t room)
{
    int nr = 0, control = open ("/dev/loop-control", O_RDWR | O_CLOEXEC);
    if (control >= 0) {
        nr = ioctl (control, LOOP_CTL_GET_FREE);
        close (control);
        if (nr < 0)
            nr = 0;
    }
    snprintf (name, room, "/dev/loop%d", nr);
    if (px_verbose)
        printf ("Trying to use '%s' for the loop device\n", name);
    int ro = 0, fd = open (file, O_RDWR | O_CLOEXEC);
    if (fd < 0 && (errno == EACCES || errno == EROFS || errno == EPERM))
        fd = open (file, (ro = 1, O_RDONLY) | O_CLOEXEC);
    if (fd < 0) {
        builtin_error ("%s: failed to set up loop device: %s", file, strerror (errno));
        return -1;
    }
    int device = open (name, (ro ? O_RDONLY : O_RDWR) | O_CLOEXEC);
    if (device < 0) {
        builtin_error ("cannot open %s: %s", name, strerror (errno));
        close (fd);
        return -1;
    }
    struct loop_info64 info;
    memset (&info, 0, sizeof info);
    info.lo_flags = ro ? LO_FLAGS_READ_ONLY : 0;
    char *whole = realpath (file, NULL);
    strncpy ((char *) info.lo_file_name, whole ? whole : file, sizeof info.lo_file_name - 1);
    free (whole);
    int rc = ioctl (device, LOOP_SET_FD, fd);
    if (!rc && ioctl (device, LOOP_SET_STATUS64, &info)) {
        int saved = errno;
        ioctl (device, LOOP_CLR_FD, 0);
        errno = saved;
        rc = -1;
    }
    if (rc)
        builtin_error ("%s: failed to set up loop device: %s", file, strerror (errno));
    close (device);
    close (fd);
    return rc;
}

static int
px_outside (int n, int lower, int upper)
{
    return (lower && n < lower) || (upper && n > upper);
}

/* Negative limits count from the end. */
static void
px_limits (int *lower, int *upper, int most)
{
    if (*lower < 0)
        *lower += most + 1;
    if (*upper < 0)
        *upper += most + 1;
}

static int
px_order (int lower, int upper, int strict)
{
    if (lower <= upper || (!strict && !upper))
        return 0;
    builtin_error ("specified range <%d:%d> does not make sense", lower, upper);
    return -1;
}

static int
px_delete (int fd, const char *disk, int lower, int upper)
{
    struct px_failed failed = { .what = "deleting", .disk = disk };
    int most = px_most (fd);
    if (most < 0) {
        builtin_error ("%s: cannot delete partitions", disk);
        return -1;
    }
    px_limits (&lower, &upper, most);
    if (!lower)
        lower = 1;
    if (!upper)
        upper = most;
    if (px_order (lower, upper, 1))
        return -1;
    for (long n = lower; n <= upper; n++) {
        if (!px_ioctl (fd, BLKPG_DEL_PARTITION, (int) n, 0, 0))
            px_say (disk, (int) n, "removed");
        else if (errno == ENXIO)
            px_say (disk, (int) n, "doesn't exist");
        else {
            if (px_verbose)
                builtin_error ("%s: deleting partition #%d failed: %s", disk, (int) n, strerror (errno));
            px_fail (&failed, (int) n);
        }
    }
    px_flush (&failed);
    return failed.any ? -1 : 0;
}

static void
px_place (blkid_partition part, long long *start, long long *length)
{
    *start = blkid_partition_get_start (part) * 512LL;
    *length = blkid_partition_get_size (part) * 512LL;
    /* Of an extended partition only the start is of use, for boot loaders. */
    if (blkid_partition_is_extended (part) && *length > 1024)
        *length = 1024;
}

static int
px_add (int fd, const char *disk, blkid_partlist list, int lower, int upper, int on_loop)
{
    struct px_failed failed = { .what = "adding", .disk = disk };
    int count = blkid_partlist_numof_partitions (list);
    for (int i = 0; i < count; i++) {
        blkid_partition part = blkid_partlist_get_partition (list, i);
        int n = blkid_partition_get_partno (part);
        long long start, length;
        if (px_outside (n, lower, upper))
            continue;
        px_place (part, &start, &length);
        if (!px_ioctl (fd, BLKPG_ADD_PARTITION, n, start, length))
            px_say (disk, n, "added");
        else {
            if (px_verbose)
                builtin_error ("%s: adding partition #%d failed: %s", disk, n, strerror (errno));
            px_fail (&failed, n);
        }
    }
    px_flush (&failed);
    /* A new loop device may have got all its partitions by itself. */
    for (int i = 0; on_loop && !failed.any && i < count; i++) {
        int n = blkid_partition_get_partno (blkid_partlist_get_partition (list, i));
        if (px_outside (n, lower, upper))
            px_ioctl (fd, BLKPG_DEL_PARTITION, n, 0, 0);
    }
    return failed.any ? -1 : 0;
}

static int
px_update (int fd, const char *disk, blkid_partlist list, int lower, int upper)
{
    struct px_failed failed = { .what = "updating", .disk = disk };
    int most = px_most (fd), last = 0, count = blkid_partlist_numof_partitions (list);
    for (int i = 0; i < count; i++) {
        int n = blkid_partition_get_partno (blkid_partlist_get_partition (list, i));
        if (n > last)
            last = n;
    }
    if (!lower)
        lower = 1;
    if (!upper)
        upper = most < 0 ? 256 : most;
    errno = 0;
    for (long n = lower; n <= upper && (px_verbose || n <= last); n++) {
        blkid_partition part = n < 1 ? NULL : blkid_partlist_get_partition_by_partno (list, (int) n);
        long long start, length;
        int failure = 0;
        if (!part) {
            if (px_verbose)
                builtin_error ("%s: no partition #%d: %s", disk, (int) n, strerror (errno));
            continue;
        }
        px_place (part, &start, &length);
        if (!px_ioctl (fd, BLKPG_DEL_PARTITION, (int) n, 0, 0) || errno == ENXIO) {
            if (!px_ioctl (fd, BLKPG_ADD_PARTITION, (int) n, start, length))
                px_say (disk, (int) n, "added");
            else {
                /* The partition is gone now, which has to be said. */
                builtin_error ("%s: adding partition #%d failed: %s", disk, (int) n, strerror (errno));
                failed.any = 1;
            }
        } else if (errno == EBUSY) {
            if (px_ioctl (fd, BLKPG_RESIZE_PARTITION, (int) n, start, length))
                failure = errno;
            else
                px_say (disk, (int) n, "resized");
        } else
            failure = errno;
        if (failure) {
            if (px_verbose)
                builtin_error ("%s: updating partition #%d failed: %s", disk, (int) n, strerror (failure));
            px_fail (&failed, (int) n);
        }
    }
    px_flush (&failed);
    return failed.any ? -1 : 0;
}

static void
px_list (blkid_partlist list, int lower, int upper)
{
    int count = blkid_partlist_numof_partitions (list);
    for (int i = 0; i < count; i++) {
        blkid_partition part = blkid_partlist_get_partition (list, i);
        int n = blkid_partition_get_partno (part);
        unsigned long long start = (unsigned long long) blkid_partition_get_start (part);
        unsigned long long size = (unsigned long long) blkid_partition_get_size (part);
        if (!px_outside (n, lower, upper))
            printf ("#%2d: %9llu-%9llu (%9llu sectors, %6llu MB)\n", n, start, start + size - 1,
                    size, (size << 9) / 1000000);
    }
}

static char *
px_cell (blkid_partition part, int column, int bytes)
{
    char text[64];
    const char *s = text;
    unsigned long long start = (unsigned long long) blkid_partition_get_start (part);
    unsigned long long size = (unsigned long long) blkid_partition_get_size (part);
    switch (column) {
    case PX_NR: snprintf (text, sizeof text, "%d", blkid_partition_get_partno (part)); break;
    case PX_START: snprintf (text, sizeof text, "%llu", start); break;
    case PX_END: snprintf (text, sizeof text, "%llu", start + size - 1); break;
    case PX_SECTORS: snprintf (text, sizeof text, "%llu", size); break;
    case PX_SIZE:
        if (bytes)
            snprintf (text, sizeof text, "%llu", size << 9);
        else
            bos_human_size (size << 9, 0, text, sizeof text);
        break;
    case PX_NAME: s = blkid_partition_get_name (part); break;
    case PX_UUID: s = blkid_partition_get_uuid (part); break;
    case PX_TYPE:
        s = blkid_partition_get_type_string (part);
        if (!s) {
            snprintf (text, sizeof text, "0x%x", (unsigned) blkid_partition_get_type (part));
            s = text;
        }
        break;
    case PX_FLAGS: snprintf (text, sizeof text, "0x%llx", blkid_partition_get_flags (part)); break;
    case PX_SCHEME: s = blkid_parttable_get_type (blkid_partition_get_table (part)); break;
    }
    return s ? strdup (s) : NULL;
}

/* The columns to show, from --output-all and --output. */
static int
px_select (struct bos_columns *columns, const char *output, int all)
{
    static const int first[] = { PX_NR, PX_START, PX_END, PX_SECTORS, PX_SIZE, PX_NAME, PX_UUID };
    if (all)
        lo_all (columns, PX_COLUMNS);
    else
        for (size_t i = 0; i < sizeof first / sizeof *first; i++)
            columns->index[columns->count++] = first[i];
    if (output) {
        if (*output != '+')
            columns->count = 0;
        if (lo_select (columns, output, px_columns, PX_COLUMNS))
            return -1;
    }
    return 0;
}

static void
px_show (blkid_partlist list, int lower, int upper, struct tt *t, const struct bos_columns *columns, int bytes)
{
    int count = blkid_partlist_numof_partitions (list);
    lo_table (t, columns, px_columns);
    for (int i = 0; i < count; i++) {
        blkid_partition part = blkid_partlist_get_partition (list, i);
        if (px_outside (blkid_partition_get_partno (part), lower, upper))
            continue;
        int row = tt_add (t, -1);
        for (int c = 0; c < columns->count; c++)
            t->row[row].cell[c] = px_cell (part, columns->index[c], bytes);
    }
    if (t->nrows)
        tt_print (t);
    tt_free (t);
}

static void
px_main (int argc, char **argv)
{
    enum { ALL = BOS_OPT_FIRST, TYPES };
    static const struct bos_longopt longs[] = {
        { "bytes", BOS_NO_ARG, 'b' }, { "noheadings", BOS_NO_ARG, 'g' }, { "pairs", BOS_NO_ARG, 'P' },
        { "add", BOS_NO_ARG, 'a' }, { "delete", BOS_NO_ARG, 'd' }, { "list", BOS_NO_ARG, 'l' },
        { "raw", BOS_NO_ARG, 'r' }, { "show", BOS_NO_ARG, 's' }, { "update", BOS_NO_ARG, 'u' },
        { "type", BOS_REQ_ARG, 't' }, { "list-types", BOS_NO_ARG, TYPES }, { "nr", BOS_REQ_ARG, 'n' },
        { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL },
        { "sector-size", BOS_REQ_ARG, 'S' }, { "verbose", BOS_NO_ARG, 'v' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    struct bos_columns columns = { 0 };
    struct tt t = { .mode = TT_TABLE };
    struct stat st;
    const char *type = NULL, *output = NULL, *part = NULL, *disk;
    int option, what = 0, lower = 0, upper = 0, ranged = 0, bytes = 0, all = 0, on_loop = 0, rc = -1;
    unsigned sector = 0;
    char whole[PATH_MAX], loop[64];
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, px_prog, "abdglrsuvn:t:o:PS:hV", longs, px_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && option < 256 && lo_exclusive (&what, option, "Padlrsu", longs))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'a': case 'd': case 'l': case 's': case 'u': break;
        case 'P': t.mode = TT_PAIRS; break;
        case 'r': t.mode = TT_RAW; break;
        case 'b': bytes = 1; break;
        case 'g': t.no_heads = 1; break;
        case 'n':
            if (px_range (g.optarg, &lower, &upper)) {
                builtin_error ("failed to parse --nr <M-N> range");
                _exit (EXECUTION_FAILURE);
            }
            ranged = 1;
            break;
        case 'o': output = g.optarg; break;
        case ALL: all = 1; break;
        case 'S': {
            char *end;
            const char *p = g.optarg;
            errno = 0;
            unsigned long long v = strtoull (p, &end, 10);
            while (isspace ((unsigned char) *p))
                p++;
            if (end == g.optarg || *end) {
                builtin_error ("invalid sector size argument: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            if (errno || *p == '-' || v > UINT_MAX) {
                builtin_error ("invalid sector size argument: '%s': %s", g.optarg, strerror (ERANGE));
                _exit (EXECUTION_FAILURE);
            }
            sector = (unsigned) v;
            break;
        }
        case 't': type = g.optarg; break;
        case 'v': px_verbose = 1; break;
        case TYPES: {
            const char *name;
            for (size_t i = 0; !blkid_partitions_get_name (i, &name); i++)
                puts (name);
            return;
        }
        case 'h':
            if (!bos_gnu_help ("partx"))
                builtin_help ();
            return;
        case 'V':
            puts ("partx from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if ((!what || strchr ("sPr", what)) && px_select (&columns, output, all))
        _exit (EXECUTION_FAILURE);
    if (g.noperands < 1 || g.noperands > 2) {
        builtin_error ("bad usage");
        bos_try_help (px_prog);
        _exit (EXECUTION_FAILURE);
    }
    disk = g.operands[g.noperands - 1];
    if (g.noperands == 2) {
        if (strcmp (g.operands[0], "-"))
            part = g.operands[0];
        if (part && (!*disk || strncmp (part, disk, strlen (disk)))) {
            builtin_error ("partition and disk name do not match");
            _exit (EXECUTION_FAILURE);
        }
        if (part && !ranged && (lower = upper = px_last_number (part)) < 0) {
            builtin_error ("%s: failed to get partition number", part);
            _exit (EXECUTION_FAILURE);
        }
    } else {
        if (stat (disk, &st)) {
            builtin_error ("stat of %s failed: %s", disk, strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        int n = px_partition (&st, whole);
        if (n) {
            part = disk;
            disk = whole;
            if (!ranged)
                lower = upper = n;
        }
    }
    if (part && ranged) {
        builtin_error ("--nr and <partition> are mutually exclusive");
        _exit (EXECUTION_FAILURE);
    }
    if (px_verbose)
        printf ("partition: %s, disk: %s, lower: %d, upper: %d\n", part ? part : "none", disk, lower, upper);
    if (what == 'a' && !stat (disk, &st) && S_ISREG (st.st_mode)) {
        if (px_loop (disk, loop, sizeof loop)) {
            fflush (stdout);
            _exit (EXECUTION_FAILURE);
        }
        disk = loop;
        on_loop = 1;
    }
    int fd = open (disk, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        builtin_error ("cannot open %s: %s", disk, strerror (errno));
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
    if (what == 'd')
        rc = px_delete (fd, disk, lower, upper);
    else {
        blkid_probe probe = blkid_new_probe ();
        blkid_partlist list = NULL;
        blkid_parttable table;
        char *types[] = { (char *) type, NULL };
        if (!probe || blkid_probe_set_device (probe, fd, 0, 0)) {
            builtin_error ("%s: failed to initialize blkid prober", disk);
            goto done;
        }
        if (sector)
            blkid_probe_set_sectorsize (probe, sector);
        if (type)
            blkid_probe_filter_partitions_type (probe, BLKID_FLTR_ONLYIN, types);
        list = blkid_probe_get_partitions (probe);
        if (!list) {
            builtin_error ("%s: failed to read partition table", disk);
            goto done;
        }
        if (px_verbose && (table = blkid_partlist_get_table (list)))
            printf ("%s: partition table type '%s' detected\n", disk, blkid_parttable_get_type (table));
        if (what != 'u') {
            int most = 0, count = blkid_partlist_numof_partitions (list);
            for (int i = 0; i < count; i++) {
                int n = blkid_partition_get_partno (blkid_partlist_get_partition (list, i));
                if (n > most)
                    most = n;
            }
            px_limits (&lower, &upper, most);
            if (px_verbose && count)
                printf ("range recount: max partno=%d, lower=%d, upper=%d\n", most, lower, upper);
        }
        if (px_order (lower, upper, 0))
            goto done;
        switch (what) {
        case 'a': rc = px_add (fd, disk, list, lower, upper, on_loop); break;
        case 'u': rc = px_update (fd, disk, list, lower, upper); break;
        case 'l': rc = (px_list (list, lower, upper), 0); break;
        default: rc = (px_show (list, lower, upper, &t, &columns, bytes), 0);
        }
done:
        blkid_free_probe (probe);
    }
    close (fd);
    if (rc) {
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
}

int
partx_builtin (WORD_LIST *list)
{
    px_prog = bos_shim_prog_name ("partx");
    px_words = list;
    px_verbose = 0;
    return bos_run_apart_output (list, px_main);
}

char *partx_doc[] = {
    "Show the partitions of a disk, or tell the kernel about them.",
    "",
    "DISK is a device or a file with the image of one. With PARTITION only that",
    "one is meant; `-' in its place takes DISK as a whole disk even when it is a",
    "partition itself. Nothing is ever written to the disk.",
    "",
    "What to do:",
    "  -s, --show             show the partitions in a table (the default)",
    "  -P, --pairs            show them as NAME=\"value\"",
    "  -r, --raw              show them with one blank between the columns",
    "  -l, --list             show them in an old form",
    "  -a, --add              make the partitions known to the kernel; an image",
    "                         gets a loop device for it",
    "  -d, --delete           make the kernel forget them",
    "  -u, --update           forget them and add them as they are now",
    "",
    "Options:",
    "  -n, --nr M:N           only these numbers: M, M:, :N or M:N; negative ones",
    "                         count from the end",
    "  -o, --output LIST      the columns, or more of them with +LIST: NR START",
    "                         END SECTORS SIZE NAME UUID TYPE FLAGS SCHEME",
    "      --output-all       all columns",
    "  -b, --bytes            sizes in bytes",
    "  -g, --noheadings       no line with the names of the columns",
    "  -t, --type TYPE        read only this kind of partition table",
    "      --list-types       print the kinds of tables and end",
    "  -S, --sector-size NUM  the size of a sector of DISK",
    "  -v, --verbose          say what is done",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin partx_struct = {
    "partx", partx_builtin, BUILTIN_ENABLED, partx_doc,
    "partx [-a|-d|-s|-u] [-bglrvP] [-n M:N] [-o LIST] [-S NUM] [-t TYPE] [PARTITION] DISK", 0
};
