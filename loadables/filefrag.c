/* SPDX-License-Identifier: MIT */
/* filefrag: show in how many pieces files lie on the disk, as in e2fsprogs
   1.47. Written from the manual page, the kernel's description of FIEMAP and
   observed output.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <fcntl.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/vfs.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#define FF_HOLE 0x08000000u             /* only from the cache of ext4 */
#define FF_CACHE _IOWR ('f', 42, struct fiemap)
#define FF_PRECACHE _IO ('f', 18)

enum { FF_AT_ONCE = 292 };

static int ff_verbose, ff_hex, ff_fibmap, ff_cached, ff_precache;
static unsigned ff_flags;
static uint64_t ff_unit;                /* -b; 0: that of the filesystem */

static const struct { unsigned bit; const char *name; } ff_names[] = {
    { FIEMAP_EXTENT_LAST, "last" }, { FIEMAP_EXTENT_UNKNOWN, "unknown_loc" }, { FIEMAP_EXTENT_DELALLOC, "delalloc" },
    { FIEMAP_EXTENT_ENCODED, "encoded" }, { FIEMAP_EXTENT_DATA_ENCRYPTED, "encrypted" },
    { FIEMAP_EXTENT_NOT_ALIGNED, "not_aligned" }, { FIEMAP_EXTENT_DATA_INLINE, "inline" },
    { FIEMAP_EXTENT_DATA_TAIL, "tail_packed" }, { FIEMAP_EXTENT_UNWRITTEN, "unwritten" },
    { FIEMAP_EXTENT_MERGED, "merged" }, { FIEMAP_EXTENT_SHARED, "shared" }, { FF_HOLE, "hole" }
};

struct ff_state
{
    int bits;                           /* of the unit */
    int number;                         /* extents seen */
    int found;                          /* those that count */
    uint64_t end;                       /* where the last one ended in the file */
    uint64_t physical;                  /* and on the disk */
    uint64_t size;
};

static void
ff_extent (struct ff_state *s, const struct fiemap_extent *e)
{
    uint64_t expected = s->number ? s->physical + (e->fe_logical - s->end) : e->fe_logical;
    /* Data that go on at once on the disk are one piece, also after a hole. */
    int apart = e->fe_logical != 0 && e->fe_physical != expected && !(s->number && e->fe_physical == s->physical);
    int nowhere = e->fe_flags & (FIEMAP_EXTENT_UNKNOWN | FF_HOLE) ? 1 : 0;
    int wide = ff_cached ? 10 : 8;
    unsigned long long first = e->fe_logical >> s->bits, last = first, at = 0, to = 0, length = 0;
    unsigned long long span = (e->fe_length + (1ull << s->bits) - 1) >> s->bits;
    unsigned flags = e->fe_flags;
    char text[200] = "";
    size_t n = 0;

    if (apart || s->number == 0)
        s->found++;
    if (ff_verbose)
    {
        if (s->number == 0)
            printf (" ext: %*s %*s length: %*s flags:\n", wide * 2 + 3, "logical_offset:", 23, "physical_offset:", 11, "expected:");
        if (span)
            last = first + span - 1;
        if (!nowhere)
        {
            length = e->fe_length >> s->bits;
            at = e->fe_physical >> s->bits;
            to = span ? at + span - 1 : at;
        }
        for (size_t i = 0; i < sizeof ff_names / sizeof *ff_names; i++)
            if (flags & ff_names[i].bit)
            {
                n += (size_t) snprintf (text + n, sizeof text - n, "%s%s", n ? "," : "", ff_names[i].name);
                flags &= ~ff_names[i].bit;
            }
        if (flags)
            n += (size_t) snprintf (text + n, sizeof text - n, "%s0x%x", n ? "," : "", flags);
        if (e->fe_logical + e->fe_length >= s->size)
            snprintf (text + n, sizeof text - n, ",eof");
        printf (ff_hex ? "%4d: %*llx..%*llx: %10llx..%10llx: %6llx: " : "%4d: %*llu..%*llu: %10llu..%10llu: %6llu: ",
                s->number, wide, first, wide, last, at, to, length);
        if (apart && !nowhere)
            printf (ff_hex ? "%10llx:" : "%10llu:", (unsigned long long) (expected >> s->bits));
        else
            printf ("%11s", "");
        printf ("%s%s\n", n ? " " : "", text);
    }
    s->end = e->fe_logical + e->fe_length;
    s->physical = nowhere ? (ff_cached ? e->fe_length : 0) : e->fe_physical + e->fe_length;
    s->number++;
}

/* Ask the kernel for all extents; 0 or an error. */
static int
ff_fiemap (int fd, struct ff_state *s)
{
    size_t room = sizeof (struct fiemap) + FF_AT_ONCE * sizeof (struct fiemap_extent);
    struct fiemap *map = calloc (1, room);
    uint64_t start = 0;
    int last = 0;

    if (map == NULL)
        return ENOMEM;
    while (!last)
    {
        memset (map, 0, room);
        map->fm_start = start;
        map->fm_length = ~0ull - start;
        map->fm_flags = ff_flags;
        map->fm_extent_count = FF_AT_ONCE;
        if (ioctl (fd, ff_cached ? FF_CACHE : FS_IOC_FIEMAP, map) < 0)
        {
            int wrong = errno;
            free (map);
            return wrong;
        }
        if (map->fm_mapped_extents == 0)
            break;
        for (unsigned i = 0; i < map->fm_mapped_extents && i < FF_AT_ONCE; i++)
        {
            const struct fiemap_extent *e = &map->fm_extents[i];

            ff_extent (s, e);
            if (e->fe_logical + e->fe_length <= start && e->fe_length)
                last = 1;               /* it does not go on */
            start = e->fe_logical + e->fe_length;
            last |= (e->fe_flags & FIEMAP_EXTENT_LAST) != 0 || e->fe_length == 0;
        }
    }
    free (map);
    return 0;
}

/* The old way, block for block; only root may ask. */
static int
ff_blocks (int fd, struct ff_state *s, unsigned block)
{
    struct fiemap_extent e = { 0 };
    uint64_t count = (s->size + block - 1) / block;

    for (uint64_t i = 0; i < count && i <= INT_MAX; i++)
    {
        int at = (int) i;
        uint64_t physical;

        if (ioctl (fd, FIBMAP, &at) < 0)
            return errno;
        physical = (uint64_t) (unsigned) at * block;
        if (at && e.fe_length && e.fe_logical + e.fe_length == i * block && e.fe_physical + e.fe_length == physical)
        {
            e.fe_length += block;
            continue;
        }
        if (e.fe_length)
            ff_extent (s, &e);
        e.fe_length = 0;
        if (at)
        {
            e.fe_logical = i * block;
            e.fe_physical = physical;
            e.fe_length = block;
            e.fe_flags = FIEMAP_EXTENT_MERGED;
        }
    }
    if (e.fe_length)
    {
        e.fe_flags |= FIEMAP_EXTENT_LAST;
        ff_extent (s, &e);
    }
    return 0;
}

static int
ff_file (const char *name)
{
    static long last_type;
    static int shown;
    struct ff_state s = { 0 };
    struct statfs fs;
    struct stat st;
    int block;
    uint64_t unit, blocks;
    int fd = open (name, O_RDONLY | O_CLOEXEC), wrong = 0;

    if (fd < 0 || fstat (fd, &st) < 0 || fstatfs (fd, &fs) < 0)
    {
        wrong = errno;
        fflush (stdout);
        fprintf (stderr, "open: %s\n", strerror (wrong));
        if (fd >= 0)
            close (fd);
        return wrong;
    }
    if (ioctl (fd, FIGETBSZ, &block) < 0 || block <= 0)
        block = fs.f_bsize > 0 ? (int) fs.f_bsize : 1024;
    unit = ff_unit ? ff_unit : (unsigned) block;
    while (unit >> s.bits > 1)
        s.bits++;
    s.size = (uint64_t) st.st_size;
    if (ff_verbose && (!shown || last_type != (long) fs.f_type))
    {
        printf ("Filesystem type is: %lx\n", (unsigned long) fs.f_type);
        last_type = (long) fs.f_type;
        shown = 1;
    }
    blocks = (s.size + (unsigned) block - 1) / (unsigned) block;
    if (ff_verbose)
        printf ("File size of %s is %llu (%llu block%s of %llu bytes)\n", name, (unsigned long long) s.size,
                (unsigned long long) (blocks * (unsigned) block >> s.bits), blocks == 1 ? "" : "s", 1ull << s.bits);
    if (ff_precache)
        ioctl (fd, FF_PRECACHE);
    wrong = ff_fibmap ? ENOTTY : ff_fiemap (fd, &s);
    fflush (stdout);
    if (wrong && !ff_fibmap && (ff_cached || ff_flags & FIEMAP_FLAG_XATTR))
        fprintf (stderr, "%s: %s: %s\n ", name, ff_cached ? "EXT4_IOC_GET_ES_CACHE" : "FS_IOC_FIEMAP", strerror (wrong));
    else if (wrong)
    {
        wrong = ff_blocks (fd, &s, (unsigned) block);
        fflush (stdout);
        if (wrong == EPERM)
            fprintf (stderr, "%s: FIBMAP requires root privileges\n", name);
        else if (wrong == EINVAL || wrong == ENOTTY)
            fprintf (stderr, "%s: FIBMAP/FIEMAP unsupported\n", name);
        else if (wrong)
            fprintf (stderr, "%s: FIBMAP error: %s\n", name, strerror (wrong));
    }
    close (fd);
    if (wrong == 0)
        printf ("%s: %d extent%s found\n", name, s.found, s.found == 1 ? "" : "s");
    return wrong;
}

static void __attribute__ ((noreturn))
ff_usage (void)
{
    fputs ("Usage: filefrag [-b{blocksize}[KMG]] [-BeEksvxX] file ...\n", stderr);
    _exit (1);
}

static void
ff_main (int argc, char **argv)
{
    WORD_LIST *words = NULL;
    bos_getopt g;
    int c, version = 0, status = 0;

    signal (SIGPIPE, SIG_DFL);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "filefrag", "Bb::eEkPsvVxX", NULL, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'B': ff_fibmap = 1; break;
        case 'b':
            if (g.optarg)
            {
                char *end;
                unsigned long long n = strtoull (g.optarg, &end, 0);

                if (end != g.optarg)
                    switch (*end)
                    {
                    case 'G': case 'g': n <<= 10; __attribute__ ((fallthrough));
                    case 'M': case 'm': n <<= 10; __attribute__ ((fallthrough));
                    case 'K': case 'k': n <<= 10; break;
                    default: break;
                    }
                if (n > 1u << 30)
                {
                    fprintf (stderr, "filefrag: blocksize %llu over 1GB\n", n);
                    ff_usage ();
                }
                ff_unit = n;
            }
            else
            {
                fputs ("filefrag: -b needs a blocksize option, assuming 1024-byte blocks.\n", stderr);
                ff_unit = 1024;
            }
            break;
        case 'E': ff_cached = 1; __attribute__ ((fallthrough));
        case 'e': ff_verbose = 1; break;
        case 'k': ff_unit = 1024; break;
        case 'P': ff_precache = 1; break;
        case 's': ff_flags |= FIEMAP_FLAG_SYNC; break;
        case 'v': ff_verbose = 1; break;
        case 'V': version++; break;
        case 'x': ff_flags |= FIEMAP_FLAG_XATTR; break;
        case 'X': ff_hex = 1; break;
        default: ff_usage ();
        }
    if (version)
    {
        puts ("filefrag 1.47.2 (1-Jan-2025)");
        if (version > 1 || ff_verbose)
        {
            fputs ("supported: ", stdout);
            for (size_t i = 0; i < sizeof ff_names / sizeof *ff_names; i++)
                printf ("%s%s", i ? "," : "", ff_names[i].name);
            putchar ('\n');
        }
    }
    else if (g.noperands == 0)
        ff_usage ();
    else
        for (int i = 0; i < g.noperands; i++)
        {
            int r = ff_file (g.operands[i]);
            if (r && !status)
                status = r;
        }
    fflush (stdout);
    fflush (stderr);
    _exit (status == EPERM ? 1 : status);
}

int
filefrag_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("filefrag"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, ff_main);
}

char *filefrag_doc[] = {
    "Show in how many pieces (extents) files lie on the disk.",
    "",
    "  -b[SIZE]  count in blocks of SIZE bytes, with K, M or G; alone: 1024",
    "  -B        ask block for block, as for old filesystems; only for root",
    "  -e        show the extents, also when -B asks for blocks",
    "  -E        show what ext4 has in its cache of extents",
    "  -k        count in blocks of 1024 bytes",
    "  -P        have ext4 fill that cache before",
    "  -s        write the data to the disk before",
    "  -v        show each extent",
    "  -V        show the version; twice: also the names of the flags",
    "  -x        show where the extended attributes are",
    "  -X        show the numbers of the extents in hexadecimal",
    "",
    "Exit Status:",
    "0, or the number of the first error.",
    (char *) NULL
};

struct builtin filefrag_struct = {
    "filefrag", filefrag_builtin, BUILTIN_ENABLED, filefrag_doc, "filefrag [-BeEkPsvVxX] [-b[SIZE]] FILE...", 0
};
