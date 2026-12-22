/* SPDX-License-Identifier: MIT */
/* zramctl: show and set up zram devices, compressed disks in memory.

   All of it goes through the attributes in /sys/block/zramN and
   /sys/class/zram-control, as the kernel's documentation of zram describes
   them. Written for bash-os from that, zramctl(8) and the behaviour of
   util-linux 2.41. */
#include <config.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#include "util-size.h"

enum { ZC_NAME, ZC_DISKSIZE, ZC_DATA, ZC_COMPR, ZC_ALGORITHM, ZC_STREAMS, ZC_ZERO, ZC_TOTAL, ZC_LIMIT,
       ZC_USED, ZC_MIGRATED, ZC_RATIO, ZC_MOUNTPOINT, ZC_COLUMNS };

static const struct lo_col zc_columns[] = {
    [ZC_NAME] = { "NAME", 0, 0, "device" },
    [ZC_DISKSIZE] = { "DISKSIZE", 5, TT_RIGHT, "size of the device" },
    [ZC_DATA] = { "DATA", 5, TT_RIGHT, "data on it" },
    [ZC_COMPR] = { "COMPR", 5, TT_RIGHT, "the same, compressed" },
    [ZC_ALGORITHM] = { "ALGORITHM", 3, 0, "compression" },
    [ZC_STREAMS] = { "STREAMS", 3, TT_RIGHT, "compressions at the same time" },
    [ZC_ZERO] = { "ZERO-PAGES", 3, TT_RIGHT, "pages that need no memory" },
    [ZC_TOTAL] = { "TOTAL", 5, TT_RIGHT, "memory in use" },
    [ZC_LIMIT] = { "MEM-LIMIT", 5, TT_RIGHT, "limit for it" },
    [ZC_USED] = { "MEM-USED", 5, TT_RIGHT, "the most there was" },
    [ZC_MIGRATED] = { "MIGRATED", 5, TT_RIGHT, "objects moved" },
    [ZC_RATIO] = { "COMP-RATIO", 5, TT_RIGHT, "DATA/TOTAL" },
    [ZC_MOUNTPOINT] = { "MOUNTPOINT", 0, 0, "where it is mounted" },
};

/* The numbers of mm_stat, and the files that older kernels had for them. */
enum { MM_DATA, MM_COMPR, MM_TOTAL, MM_LIMIT, MM_MAX, MM_ZERO, MM_MIGRATED, MM_COUNT };
static const char *const zc_old[] = {
    "orig_data_size", "compr_data_size", "mem_used_total", "mem_limit", "mem_used_max", "zero_pages",
    "num_migrated"
};

static WORD_LIST *zc_words;
static const char *zc_prog;

/* The attribute LEAF of the device NUMBER, without the newline. */
static int
zc_read (int number, const char *leaf, char *text, size_t room)
{
    char path[128];
    snprintf (path, sizeof path, "/sys/block/zram%d/%s", number, leaf);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read (fd, text, room - 1);
    close (fd);
    if (n < 0)
        return -1;
    while (n && text[n - 1] == '\n')
        n--;
    text[n] = '\0';
    return 0;
}

static int
zc_write_file (const char *path, const char *text)
{
    int fd = open (path, O_WRONLY | O_CLOEXEC), error = 0;
    size_t length = strlen (text);
    if (fd < 0)
        return -1;
    if (length) {
        ssize_t n = write (fd, text, length);
        if (n != (ssize_t) length)
            error = n < 0 ? errno : EIO;
    }
    if (close (fd) && !error)
        error = errno;
    errno = error;
    return error ? -1 : 0;
}

static int
zc_write (int number, const char *leaf, const char *text)
{
    char path[128];
    snprintf (path, sizeof path, "/sys/block/zram%d/%s", number, leaf);
    return zc_write_file (path, text);
}

/* The number of the device NAME, "zram1" or "/dev/zram1", or -1. */
static int
zc_number (const char *name)
{
    char text[64];
    char *end;
    if (!strncmp (name, "/dev/", 5))
        name += 5;
    if (strncmp (name, "zram", 4) || !isdigit ((unsigned char) name[4]))
        return -1;
    errno = 0;
    long n = strtol (name + 4, &end, 10);
    if (*end || errno || n > INT_MAX || (name[4] == '0' && name[5]))
        return -1;
    return zc_read ((int) n, "dev", text, sizeof text) ? -1 : (int) n;
}

/* Does the device NUMBER have a size, so that it is in use? */
static int
zc_in_use (int number)
{
    char text[64];
    return !zc_read (number, "disksize", text, sizeof text) && strtoull (text, NULL, 10) != 0;
}

/* The number of a free device, which the kernel makes if there is none. */
static int
zc_find (void)
{
    char text[64], path[64];
    int n;
    for (n = 0; n < INT_MAX; n++) {
        snprintf (path, sizeof path, "/dev/zram%d", n);
        if (zc_read (n, "dev", text, sizeof text))
            break;
        if (!access (path, F_OK) && !zc_in_use (n))
            return n;
    }
    /* Reading the file makes a device and gives its number. */
    FILE *fp = fopen ("/sys/class/zram-control/hot_add", "re");
    if (!fp)
        return -1;
    int rc = fscanf (fp, "%d", &n);
    fclose (fp);
    if (rc != 1 || n < 0 || zc_in_use (n))
        return -1;
    return n;
}

/* Undo the escapes of /proc/mounts. */
static char *
zc_unescape (const char *s)
{
    char *out = xmalloc (strlen (s) + 1), *q = out;
    while (*s)
        if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
            *q++ = (char) ((s[1] - '0') * 64 + (s[2] - '0') * 8 + (s[3] - '0'));
            s += 4;
        } else
            *q++ = *s++;
    *q = '\0';
    return out;
}

/* Where the device NUMBER is mounted, or "[SWAP]"; NULL when it is not. */
static char *
zc_mounted (int number)
{
    char name[64], dev[64], *line = NULL, *found = NULL;
    size_t room = 0;
    snprintf (name, sizeof name, "/dev/zram%d", number);
    FILE *fp = fopen ("/proc/swaps", "re");
    while (fp && !found && getline (&line, &room, fp) > 0) {
        char *end = line + strcspn (line, " \t\n");
        *end = '\0';
        if (!strcmp (line, name))
            found = strdup ("[SWAP]");
    }
    if (fp)
        fclose (fp);
    if (!found && !zc_read (number, "dev", dev, sizeof dev) && (fp = fopen ("/proc/self/mountinfo", "re"))) {
        while (!found && getline (&line, &room, fp) > 0) {
            char *save = NULL, *word = strtok_r (line, " ", &save);
            for (int i = 0; word && i < 2; i++)
                word = strtok_r (NULL, " ", &save);
            if (word && !strcmp (word, dev) && strtok_r (NULL, " ", &save) && (word = strtok_r (NULL, " ", &save)))
                found = zc_unescape (word);
        }
        fclose (fp);
    }
    free (line);
    return found;
}

/* What is known of the memory of a device. */
struct zc_memory { int read; int known; uint64_t n[MM_COUNT]; };

static uint64_t
zc_count (const char *text)
{
    char *end;
    errno = 0;
    unsigned long long v = strtoull (text, &end, 10);
    if (end == text || *end || *text == '-') {
        builtin_error ("Failed to parse mm_stat: '%s'", text);
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
    if (errno) {
        builtin_error ("Failed to parse mm_stat: '%s': %s", text, strerror (errno));
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
    return v;
}

static int
zc_memory (int number, struct zc_memory *m, int which, uint64_t *out)
{
    char text[512], *word[MM_COUNT], *save = NULL;
    if (!m->read) {
        m->read = 1;
        if (!zc_read (number, "mm_stat", text, sizeof text)) {
            int n = 0;
            for (char *w = strtok_r (text, " \t", &save); w && n < MM_COUNT; w = strtok_r (NULL, " \t", &save))
                word[n++] = w;
            for (int i = 0; n == MM_COUNT && i < n; i++) {
                m->n[i] = zc_count (word[i]);
                m->known |= 1 << i;
            }
        } else
            for (int i = 0; i < MM_COUNT; i++)
                if (!zc_read (number, zc_old[i], text, sizeof text) && isdigit ((unsigned char) *text)) {
                    m->n[i] = strtoull (text, NULL, 10);
                    m->known |= 1 << i;
                }
    }
    *out = m->n[which];
    return m->known >> which & 1;
}

static char *
zc_amount (uint64_t n, int bytes)
{
    char text[64];
    if (bytes)
        snprintf (text, sizeof text, "%llu", (unsigned long long) n);
    else
        bos_human_size (n, 0, text, sizeof text);
    return strdup (text);
}

static char *
zc_cell (int number, int column, int bytes, struct zc_memory *m)
{
    static const signed char memory[ZC_COLUMNS] = {
        [ZC_DATA] = MM_DATA + 1, [ZC_COMPR] = MM_COMPR + 1, [ZC_TOTAL] = MM_TOTAL + 1, [ZC_LIMIT] = MM_LIMIT + 1,
        [ZC_USED] = MM_MAX + 1, [ZC_MIGRATED] = MM_MIGRATED + 1
    };
    char text[512], *p, *q;
    uint64_t a, b;
    if (memory[column])
        return zc_memory (number, m, memory[column] - 1, &a) ? zc_amount (a, bytes) : NULL;
    switch (column) {
    case ZC_NAME:
        snprintf (text, sizeof text, "/dev/zram%d", number);
        return strdup (text);
    case ZC_DISKSIZE:
        return zc_read (number, "disksize", text, sizeof text) ? NULL : zc_amount (strtoull (text, NULL, 10), bytes);
    case ZC_ALGORITHM:
        /* All that there are, with the one in use in brackets. */
        if (zc_read (number, "comp_algorithm", text, sizeof text) || !(p = strchr (text, '['))
            || !(q = strchr (p, ']')) || q == p + 1)
            return NULL;
        *q = '\0';
        return strdup (p + 1);
    case ZC_STREAMS:
        return zc_read (number, "max_comp_streams", text, sizeof text) ? NULL : strdup (text);
    case ZC_ZERO:
        return zc_memory (number, m, MM_ZERO, &a) ? zc_amount (a, 1) : NULL;
    case ZC_RATIO: {
        int known = zc_memory (number, m, MM_DATA, &a) & zc_memory (number, m, MM_TOTAL, &b);
        if (!known || (!a && !b))
            return strdup ("-nan");
        if (!b)
            return strdup ("inf");
        snprintf (text, sizeof text, "%.4f", (double) a / (double) b);
        return strdup (text);
    }
    case ZC_MOUNTPOINT: return zc_mounted (number);
    }
    return NULL;
}

static void
zc_row (struct tt *t, const struct bos_columns *columns, int number, int bytes)
{
    struct zc_memory memory = { 0 };
    int row = tt_add (t, -1);
    for (int c = 0; c < columns->count; c++)
        t->row[row].cell[c] = zc_cell (number, columns->index[c], bytes, &memory);
}

/* All devices that are in use, in the order of the directory. */
static void
zc_all (struct tt *t, const struct bos_columns *columns, int bytes)
{
    DIR *dir = opendir ("/dev");
    struct dirent *e;
    if (!dir) {
        builtin_error ("cannot open %s: %s", "/dev", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    while ((e = readdir (dir))) {
        int n = strncmp (e->d_name, "zram", 4) ? -1 : zc_number (e->d_name);
        if (n >= 0 && zc_in_use (n))
            zc_row (t, columns, n, bytes);
    }
    closedir (dir);
}

static int
zc_reset (int number)
{
    if (!zc_write (number, "reset", "1"))
        return 0;
    builtin_error ("/dev/zram%d: failed to reset: %s", number, strerror (errno));
    return -1;
}

static void
zc_main (int argc, char **argv)
{
    enum { RAW = BOS_OPT_FIRST, ALL };
    static const struct bos_longopt longs[] = {
        { "algorithm", BOS_REQ_ARG, 'a' }, { "bytes", BOS_NO_ARG, 'b' }, { "find", BOS_NO_ARG, 'f' },
        { "help", BOS_NO_ARG, 'h' }, { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL },
        { "algorithm-params", BOS_REQ_ARG, 'p' }, { "noheadings", BOS_NO_ARG, 'n' }, { "reset", BOS_NO_ARG, 'r' },
        { "raw", BOS_NO_ARG, RAW }, { "size", BOS_REQ_ARG, 's' }, { "streams", BOS_REQ_ARG, 't' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    static const int first[] = {
        ZC_NAME, ZC_ALGORITHM, ZC_DISKSIZE, ZC_DATA, ZC_COMPR, ZC_TOTAL, ZC_STREAMS, ZC_MOUNTPOINT
    };
    bos_getopt g;
    struct bos_columns columns = { 0 };
    struct tt t = { .mode = TT_TABLE };
    const char *algorithm = NULL, *params = NULL, *output = NULL;
    char streams[32] = "", text[32];
    int option, bytes = 0, all = 0, find = 0, reset = 0, sized = 0, one = 0, two = 0, number;
    uint64_t size = 0;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, zc_prog, "a:bfho:p:nrs:t:V", longs, zc_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && option < 256
            && (lo_exclusive (&one, option, "for", longs) || lo_exclusive (&two, option, "ors", longs)))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'a': algorithm = g.optarg; break;
        case 'b': bytes = 1; break;
        case 'f': find = 1; break;
        case 'o': output = g.optarg; break;
        case ALL: all = 1; break;
        case 'p': params = g.optarg; break;
        case 'n': t.no_heads = 1; break;
        case RAW: t.mode = TT_RAW; break;
        case 'r': reset = 1; break;
        case 's': {
            int error = -bashos_parse_size (g.optarg, &size);
            if (error) {
                builtin_error ("failed to parse size: '%s': %s", g.optarg, strerror (error));
                _exit (EXECUTION_FAILURE);
            }
            sized = 1;
            break;
        }
        case 't': {
            const char *p = g.optarg;
            char *end;
            errno = 0;
            unsigned long long v = strtoull (p, &end, 10);
            while (isspace ((unsigned char) *p))
                p++;
            if (end == g.optarg || *end) {
                builtin_error ("failed to parse streams: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            if (errno || *p == '-') {
                builtin_error ("failed to parse streams: '%s': %s", g.optarg, strerror (ERANGE));
                _exit (EXECUTION_FAILURE);
            }
            snprintf (streams, sizeof streams, "%llu", v);
            if (!v)
                *streams = '\0';
            break;
        }
        case 'h':
            if (!bos_gnu_help ("zramctl"))
                builtin_help ();
            return;
        case 'V':
            puts ("zramctl from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (find && g.noperands) {
        builtin_error ("option --find is mutually exclusive with <device>");
        _exit (EXECUTION_FAILURE);
    }
    if (!reset && !sized && (algorithm || params || *streams)) {
        builtin_error ("options --algorithm, --algorithm-params, and --streams must be combined with --size");
        _exit (EXECUTION_FAILURE);
    }
    if ((reset || (sized && !find)) && !g.noperands) {
        builtin_error ("no device specified");
        _exit (EXECUTION_FAILURE);
    }
    if (reset) {
        int rc = 0;
        for (int i = 0; i < g.noperands; i++) {
            if ((number = zc_number (g.operands[i])) < 0) {
                builtin_error ("%s: failed to reset: %s", g.operands[i], strerror (ENODEV));
                rc = 1;
            } else if (zc_reset (number))
                rc = 1;
            else {
                /* The device can go away as well, if the kernel lets it. */
                snprintf (text, sizeof text, "%d", number);
                zc_write_file ("/sys/class/zram-control/hot_remove", text);
            }
        }
        if (rc)
            _exit (EXECUTION_FAILURE);
        return;
    }
    if (!find && g.noperands > 1) {
        builtin_error ("only one <device> at a time is allowed");
        _exit (EXECUTION_FAILURE);
    }
    if (!find && !sized) {
        if (all)
            lo_all (&columns, ZC_COLUMNS);
        else
            for (size_t i = 0; i < sizeof first / sizeof *first; i++)
                columns.index[columns.count++] = first[i];
        if (output) {
            if (*output != '+')
                columns.count = 0;
            if (lo_select (&columns, output, zc_columns, ZC_COLUMNS))
                _exit (EXECUTION_FAILURE);
        }
        lo_table (&t, &columns, zc_columns);
        if (g.noperands) {
            if ((number = zc_number (g.operands[0])) < 0) {
                builtin_error ("%s: %s", g.operands[0], strerror (ENODEV));
                _exit (EXECUTION_FAILURE);
            }
            zc_row (&t, &columns, number, bytes);
        } else
            zc_all (&t, &columns, bytes);
        if (t.nrows)
            tt_print (&t);
        tt_free (&t);
        return;
    }
    if (find) {
        if ((number = zc_find ()) < 0) {
            builtin_error ("no free zram device found");
            _exit (EXECUTION_FAILURE);
        }
    } else if ((number = zc_number (g.operands[0])) < 0) {
        builtin_error ("%s: %s", g.operands[0], strerror (ENODEV));
        _exit (EXECUTION_FAILURE);
    }
    if (sized) {
        const char *failed = NULL;
        if (zc_reset (number))
            _exit (EXECUTION_FAILURE);
        if (*streams && zc_write (number, "max_comp_streams", streams))
            failed = "number of streams";
        else if (algorithm && zc_write (number, "comp_algorithm", algorithm))
            failed = "algorithm";
        else if (params && zc_write (number, "algorithm_params", params))
            failed = "algorithm params";
        if (failed) {
            builtin_error ("/dev/zram%d: failed to set %s: %s", number, failed, strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        snprintf (text, sizeof text, "%llu", (unsigned long long) size);
        if (zc_write (number, "disksize", text)) {
            builtin_error ("/dev/zram%d: failed to set disksize (%s bytes): %s", number, text, strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
    }
    if (find)
        printf ("/dev/zram%d\n", number);
}

int
zramctl_builtin (WORD_LIST *list)
{
    zc_prog = bos_shim_prog_name ("zramctl");
    zc_words = list;
    return bos_run_apart_output (list, zc_main);
}

char *zramctl_doc[] = {
    "Show zram devices, compressed disks in memory, or set them up.",
    "",
    "Without --size, --find and --reset the devices in use are shown, or DEVICE.",
    "",
    "Set up:",
    "  -s, --size SIZE               give the device this size, after a reset",
    "  -f, --find                    take a free device and print its name",
    "  -a, --algorithm NAME          compress with lzo, lz4, lz4hc, deflate, 842",
    "                                or zstd; the kernel decides what there is",
    "  -p, --algorithm-params TEXT   parameters for that, such as level=3",
    "  -t, --streams NUMBER          compressions at the same time",
    "  -r, --reset                   empty the devices, which loses their data",
    "",
    "Show:",
    "  -o, --output LIST             the columns, or more of them with +LIST:",
    "                                NAME DISKSIZE DATA COMPR ALGORITHM STREAMS",
    "                                ZERO-PAGES TOTAL MEM-LIMIT MEM-USED MIGRATED",
    "                                COMP-RATIO MOUNTPOINT",
    "      --output-all              all columns",
    "  -b, --bytes                   sizes in bytes",
    "  -n, --noheadings              no line with the names of the columns",
    "      --raw                     one blank between the columns",
    "",
    "  -h, --help                    show this help",
    "  -V, --version                 show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin zramctl_struct = {
    "zramctl", zramctl_builtin, BUILTIN_ENABLED, zramctl_doc,
    "zramctl [-bn] [-o LIST] [DEVICE] | -r DEVICE... | [-a NAME] [-p TEXT] [-t N] -s SIZE {-f|DEVICE}", 0
};
