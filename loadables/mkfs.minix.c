/* SPDX-License-Identifier: MIT */
/* mkfs.minix [OPTION]... DEVICE [BLOCKS]: make a Minix file system.

   Written for bash-os from mkfs.minix(8), the layout of the file system and
   the behaviour of util-linux 2.41. The layout is in common/minix-fs.h. */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <linux/fs.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "minix-fs.h"
#include "shim-prog-name.h"

enum { MM_FAILED = 8, MM_USAGE = 16, MM_LOCK = BOS_OPT_FIRST };

static WORD_LIST *mm_words;
static const char *mm_prog;

static struct {
    struct mx_super super;
    const char *path;
    int fd;
    unsigned char *imap, *zmap, *table;
} mm;

static void mm_die (const char *, ...) __attribute__ ((format (printf, 1, 2), noreturn));
static void
mm_die (const char *format, ...)
{
    char text[8192];
    va_list ap;
    va_start (ap, format);
    vsnprintf (text, sizeof text, format, ap);
    va_end (ap);
    builtin_error ("%s", text);
    fflush (stdout);
    _exit (MM_FAILED);
}

/* A decimal number up to MOST, or the end with a message about WHAT. */
static uint64_t
mm_number (const char *text, uint64_t most, const char *what)
{
    char *end;
    const char *at = text;
    while (*at == ' ' || (*at >= '\t' && *at <= '\r'))
        at++;
    errno = 0;
    unsigned long long n = strtoull (at, &end, 10);
    if (!*at || end == at || *end) {
        builtin_error ("failed to parse %s: '%s'", what, text);
        _exit (MM_USAGE);
    }
    if (errno == ERANGE || *at == '-' || n > most) {
        builtin_error ("failed to parse %s: '%s': %s", what, text, strerror (ERANGE));
        _exit (MM_USAGE);
    }
    return n;
}

static void
mm_lock (const char *how)
{
    int operation = LOCK_EX;
    if (!how)
        how = bos_exported ("LOCK_BLOCK_DEVICE");
    if (!how || !strcasecmp (how, "no") || !strcmp (how, "0"))
        return;
    if (!strcasecmp (how, "nonblock"))
        operation |= LOCK_NB;
    else if (strcasecmp (how, "yes") && strcmp (how, "1"))
        mm_die ("unsupported lock mode: %s", how);
    if (flock (mm.fd, operation))
        mm_die (errno == EWOULDBLOCK ? "%s: device already locked" : "%s: failed to get lock", mm.path);
}

static uint64_t
mm_device_blocks (const struct stat *st)
{
    uint64_t bytes = 0;
    if (S_ISBLK (st->st_mode)) {
        if (ioctl (mm.fd, BLKGETSIZE64, &bytes))
            mm_die ("cannot determine size of %s: %s", mm.path, strerror (errno));
    } else if (S_ISREG (st->st_mode))
        bytes = (uint64_t) st->st_size;
    return bytes / MX_BLOCK;
}

/* Lay out ZONES blocks with room for WANTED inodes, or as many as is usual. */
static void
mm_layout (uint64_t zones, uint64_t wanted)
{
    struct mx_super *s = &mm.super;
    uint64_t each = MX_BLOCK / mx_inode_size (s), inodes = wanted;
    if (s->version == 1 && zones > 65535)
        zones = 65535;
    if (zones > UINT32_MAX)
        zones = UINT32_MAX;
    if (!inodes)
        /* A large disk will rather have large files. */
        inodes = zones / (zones > 2048 * 1024 ? 16 : zones > 512 * 1024 ? 8 : 3);
    if (inodes > UINT32_MAX - each)
        inodes = UINT32_MAX - each;
    inodes = (inodes + each - 1) / each * each;
    if (s->version < 3 && inodes > 65535)
        inodes = 65535;
    s->zones = (uint32_t) zones;
    s->inodes = (uint32_t) inodes;
    s->max_size = s->version == 1 ? (7 + 512 + 512 * 512) * MX_BLOCK : 0x7fffffff;
    s->state = MX_FLAG_VALID;
    s->imaps = (uint32_t) ((inodes + 1 + MX_BITS - 1) / MX_BITS);
    uint64_t before = 1 + (uint64_t) s->imaps + mx_table_blocks (s);
    s->zmaps = zones > before ? (uint32_t) ((zones - before + MX_BITS) / (MX_BITS + 1)) : 0;
    uint64_t first = before + 1 + s->zmaps;
    /* The superblock has 16 bits for it, and for the two before it. */
    if (first > UINT16_MAX && first < zones)
        mm_die ("the data would begin at block %" PRIu64 ", and %d is the last possible: use fewer inodes (-i)", first, UINT16_MAX);
    s->first = (uint32_t) (first > UINT32_MAX ? UINT32_MAX : first);

    printf ("%" PRIu32 " inodes\n%" PRIu32 " blocks\nFirstdatazone=%" PRIu64 " (%" PRIu64 ")\nZonesize=%d\nMaxsize=%" PRIu32
            "\n\n", s->inodes, s->zones, first, first, MX_BLOCK, s->max_size);
    if (first >= zones)
        mm_die ("%s: not enough good blocks", mm.path);

    mm.imap = malloc ((size_t) s->imaps * MX_BLOCK);
    mm.zmap = malloc (((size_t) s->zmaps + 1) * MX_BLOCK);
    mm.table = calloc (mx_table_blocks (s), MX_BLOCK);
    if (!mm.imap || !mm.zmap || !mm.table)
        mm_die ("cannot allocate memory");
    memset (mm.imap, 0xff, (size_t) s->imaps * MX_BLOCK);
    memset (mm.zmap, 0xff, (size_t) s->zmaps * MX_BLOCK);
    for (uint32_t i = 1; i <= s->inodes && i; i++)
        mx_clear (mm.imap, i);
    for (uint32_t z = s->first; z < s->zones; z++)
        mx_clear (mm.zmap, z - s->first + 1);
}

static int
mm_block_in_use (uint32_t zone)
{
    return zone < mm.super.first || zone >= mm.super.zones || mx_bit (mm.zmap, zone - mm.super.first + 1);
}

static void
mm_bad_block (uint64_t zone)
{
    if (zone < mm.super.first)
        mm_die ("%s: bad block %" PRIu64 " is needed by the file system itself", mm.path, zone);
    if (zone < mm.super.zones)
        mx_set (mm.zmap, (uint32_t) zone - mm.super.first + 1);
}

static unsigned
mm_read_bad_blocks (const char *name)
{
    FILE *f = fopen (name, "r");
    unsigned count = 0;
    unsigned long n;
    if (!f)
        mm_die ("%s: can't open file of bad blocks: %s", mm.path, strerror (errno));
    /* An empty file is a mistake, too. */
    do {
        if (fscanf (f, "%lu ", &n) != 1) {
            printf ("badblock number input error on line %u\n", count + 1);
            mm_die ("%s: cannot read badblocks file", mm.path);
        }
        mm_bad_block (n);
        count++;
    } while (!feof (f));
    fclose (f);
    return count;
}

/* Read all that will be used. */
static unsigned
mm_check_blocks (void)
{
    unsigned char data[16 * MX_BLOCK];
    unsigned count = 0;
    for (uint32_t z = 0; z < mm.super.zones;) {
        uint32_t n = mm.super.zones - z < 16 ? mm.super.zones - z : 16;
        if (pread (mm.fd, data, n * MX_BLOCK, (off_t) z * MX_BLOCK) != (ssize_t) (n * MX_BLOCK))
            for (uint32_t i = 0; i < n; i++)
                if (pread (mm.fd, data, MX_BLOCK, (off_t) (z + i) * MX_BLOCK) != MX_BLOCK) {
                    mm_bad_block (z + i);
                    count++;
                }
        z += n;
    }
    return count;
}

static uint32_t
mm_new_block (void)
{
    for (uint32_t z = mm.super.first; z < mm.super.zones; z++)
        if (!mm_block_in_use (z)) {
            mx_set (mm.zmap, z - mm.super.first + 1);
            return z;
        }
    mm_die ("%s: not enough good blocks", mm.path);
}

static void
mm_write (uint64_t place, const void *data, size_t size, const char *what)
{
    const char *at = data;
    while (size) {
        ssize_t n = pwrite (mm.fd, at, size, (off_t) place);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            mm_die ("%s: unable to write %s", mm.path, what);
        at += n;
        place += (uint64_t) n;
        size -= (size_t) n;
    }
}

static void
mm_inode (uint32_t number, unsigned mode, unsigned links, uint32_t size)
{
    const struct mx_super *s = &mm.super;
    unsigned char *p = mm.table + (size_t) (number - 1) * mx_inode_size (s);
    uint32_t now = (uint32_t) time (NULL);
    unsigned uid = S_ISDIR (mode) ? getuid () : 0, gid = uid ? getgid () : 0;
    mx_set (mm.imap, number);
    mx_put (p, 2, mode);
    if (s->version == 1) {
        mx_put (p + 2, 2, uid);
        mx_put (p + 8, 4, now);
        p[12] = (unsigned char) gid;
    } else {
        mx_put (p + 4, 2, uid);
        mx_put (p + 6, 2, gid);
        for (int i = 12; i <= 20; i += 4)
            mx_put (p + i, 4, now);
    }
    mx_put (p + (s->version == 1 ? 4 : 8), 4, size);
    mx_put_links (s, p, links);
}

/* A file that has all bad blocks, for nobody to use them. */
static void
mm_bad_file (unsigned count, uint32_t *next)
{
    struct mx_super *s = &mm.super;
    unsigned char *p = mm.table + mx_inode_size (s), one[MX_BLOCK] = "", two[MX_BLOCK] = "";
    unsigned size = mx_zone_size (s), per = MX_BLOCK / size, n = 0;
    uint32_t single = 0, twice = 0, inner = 0;
    mm_inode (2, S_IFREG, 1, (uint32_t) count * MX_BLOCK);
    for (uint32_t z = next[0]; z < s->zones; z = next[z - s->first + 1]) {
        if (n < 7)
            mx_put (mx_zone (s, p, n), size, z);
        else if (n < 7 + per) {
            if (!single)
                mx_put (mx_zone (s, p, 7), size, single = mm_new_block ());
            mx_put (one + (n - 7) * size, size, z);
        } else if (n < 7 + per + per * per) {
            unsigned at = n - 7 - per;
            if (!twice)
                mx_put (mx_zone (s, p, 8), size, twice = mm_new_block ());
            if (at % per == 0) {
                mm_write ((uint64_t) (inner ? inner : single) * MX_BLOCK, one, sizeof one, "bad blocks");
                memset (one, 0, sizeof one);
                mx_put (two + at / per * size, size, inner = mm_new_block ());
            }
            mx_put (one + at % per * size, size, z);
        } else
            mm_die ("%s: too many bad blocks", mm.path);
        n++;
    }
    if (single)
        mm_write ((uint64_t) (inner ? inner : single) * MX_BLOCK, one, sizeof one, "bad blocks");
    if (twice)
        mm_write ((uint64_t) twice * MX_BLOCK, two, sizeof two, "bad blocks");
}

static void
mm_make (int check, const char *list)
{
    struct mx_super *s = &mm.super;
    unsigned char root[MX_BLOCK] = "", super[MX_BLOCK] = "", boot[512] = "";
    unsigned entry = mx_entry_size (s), bad = 0;
    if (check)
        bad = mm_check_blocks ();
    else if (list)
        bad = mm_read_bad_blocks (list);
    if (bad)
        printf ("%u bad block%s\n", bad, bad == 1 ? "" : "s");

    /* The bad ones as a chain, before others are taken: at 0 the first, then
       for each the next. */
    uint32_t *next = NULL;
    if (bad) {
        next = malloc (((size_t) s->zones + 2) * sizeof *next);
        if (!next)
            mm_die ("cannot allocate memory");
        uint32_t *at = next;
        for (uint32_t z = s->first; z < s->zones; z++)
            if (mm_block_in_use (z)) {
                *at = z;
                at = &next[z - s->first + 1];
            }
        *at = s->zones;
    }

    /* The root directory. */
    uint32_t zone = mm_new_block ();
    unsigned char *p = mm.table;
    mm_inode (MX_ROOT, S_IFDIR | 0755, 2, (bad ? 3 : 2) * entry);
    mx_put (mx_zone (s, p, 0), mx_zone_size (s), zone);
    mx_put (root, mx_number_size (s), MX_ROOT);
    mx_put (root + entry, mx_number_size (s), MX_ROOT);
    memcpy (root + mx_number_size (s), ".", 1);
    memcpy (root + entry + mx_number_size (s), "..", 2);
    if (bad) {
        mx_put (root + 2 * entry, mx_number_size (s), 2);
        memcpy (root + 2 * entry + mx_number_size (s), ".badblocks", 10);
        mm_bad_file (bad, next);
        free (next);
    }
    mm_write ((uint64_t) zone * MX_BLOCK, root, sizeof root, "root directory");

    mx_super_write (super, s);
    mm_write (0, boot, sizeof boot, "boot sector");
    mm_write (MX_BLOCK, super, sizeof super, "super-block");
    uint64_t place = 2 * MX_BLOCK;
    mm_write (place, mm.imap, (size_t) s->imaps * MX_BLOCK, "inode map");
    place += (uint64_t) s->imaps * MX_BLOCK;
    mm_write (place, mm.zmap, (size_t) s->zmaps * MX_BLOCK, "zone map");
    place += (uint64_t) s->zmaps * MX_BLOCK;
    mm_write (place, mm.table, (size_t) mx_table_blocks (s) * MX_BLOCK, "inodes");
}

static void
mm_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "namelength", BOS_REQ_ARG, 'n' }, { "inodes", BOS_REQ_ARG, 'i' }, { "check", BOS_NO_ARG, 'c' },
        { "badblocks", BOS_REQ_ARG, 'l' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' },
        { "lock", BOS_OPT_ARG, MM_LOCK }, { NULL, 0, 0 }
    };
    bos_getopt g;
    const char *list = NULL, *lock = NULL;
    uint64_t inodes = 0, blocks = 0;
    int check = 0, option;
    struct stat st;
    (void) argc;
    (void) argv;
    memset (&mm, 0, sizeof mm);
    mm.super.version = 1;
    mm.super.name_length = 30;
    bos_getopt_init (&g, mm_prog, "1v23n:i:cl:Vh", longs, mm_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case '1': mm.super.version = 1; break;
        case 'v':
            builtin_error ("-v is ambiguous, use '-2' instead");
            /* fall through */
        case '2': mm.super.version = 2; break;
        case '3':
            mm.super.version = 3;
            mm.super.name_length = 60;
            break;
        case 'n':
            mm.super.name_length = (int) mm_number (g.optarg, UINT16_MAX, "maximum length of filenames");
            break;
        case 'i': inodes = mm_number (g.optarg, UINT64_MAX, "number of inodes"); break;
        case 'c': check = 1; break;
        case 'l': list = g.optarg; break;
        case MM_LOCK: lock = g.optarg ? g.optarg : "1"; break;
        case 'V':
            puts ("mkfs.minix from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("mkfs.minix"))
                builtin_help ();
            return;
        default:
            _exit (MM_USAGE);
        }
    if (g.noperands)
        mm.path = g.operands[0];
    if (g.noperands > 1)
        blocks = mm_number (g.operands[1], UINT64_MAX, "number of blocks");
    if (!mm.path) {
        builtin_error ("no device specified");
        bos_try_help (mm_prog);
        _exit (MM_USAGE);
    }
    int length = mm.super.name_length;
    if (mm.super.version == 3 ? length != 60 : length != 14 && length != 30)
        mm_die ("unsupported name length: %d", length);
    if (stat (mm.path, &st))
        mm_die ("stat of %s failed: %s", mm.path, strerror (errno));
    if (mx_is_mounted (mm.path))
        mm_die ("%s is mounted; will not make a filesystem here!", mm.path);
    /* A block device that is in use elsewhere is refused by the kernel. */
    mm.fd = open (mm.path, O_RDWR | O_CLOEXEC | (S_ISBLK (st.st_mode) ? O_EXCL : 0));
    if (mm.fd < 0)
        mm_die ("cannot open %s: %s", mm.path, strerror (errno));
    mm_lock (lock);
    uint64_t room = mm_device_blocks (&st);
    if (!blocks)
        blocks = room;
    else if (blocks > room)
        mm_die ("%s: requested blocks (%" PRIu64 ") exceeds available (%" PRIu64 ") blocks\n", mm.path, blocks, room);
    if (blocks < 10)
        mm_die ("%s: number of blocks too small", mm.path);
    mm_layout (blocks, inodes);
    mm_make (check, list);
    if (fsync (mm.fd) && errno != EINVAL && errno != EROFS)
        mm_die ("write failed: %s", strerror (errno));
    if (close (mm.fd))
        mm_die ("write failed: %s", strerror (errno));
}

int
mkfs_minix_builtin (WORD_LIST *list)
{
    mm_prog = bos_shim_prog_name ("mkfs.minix");
    mm_words = list;
    return bos_run_apart_output (list, mm_main);
}

char *mkfs_minix_doc[] = {
    "Make a Minix file system on a device or in an image file.",
    "",
    "All that DEVICE holds is lost. BLOCKS have 1024 bytes; without BLOCKS the",
    "whole DEVICE is used, by version 1 not more than 65535 blocks.",
    "",
    "Options:",
    "  -1                      version 1 of the file system, as usual",
    "  -2, -v                  version 2",
    "  -3                      version 3",
    "  -n, --namelength NUMBER longest file name: 14 or 30, with version 3 only 60",
    "  -i, --inodes NUMBER     make room for NUMBER files",
    "  -c, --check             read all blocks first and set bad ones aside",
    "  -l, --badblocks FILE    set the blocks with the numbers in FILE aside",
    "      --lock[=MODE]       lock DEVICE meanwhile: yes, no or nonblock",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "Exit Status:",
    "0 when it is made, 8 after an error, 16 for wrong use.",
    (char *) NULL
};

struct builtin mkfs_minix_struct = {
    "mkfs.minix", mkfs_minix_builtin, BUILTIN_ENABLED, mkfs_minix_doc,
    "mkfs.minix [OPTION]... DEVICE [BLOCKS]", 0
};
