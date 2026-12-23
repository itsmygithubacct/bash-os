/* SPDX-License-Identifier: MIT */
/* dumpe2fs: show the superblock and the block groups of an ext2, ext3 or ext4
   filesystem, as in e2fsprogs 1.47. Written from the manual page, the
   description of the format and observed output.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "ext-open.h"
#include "ext-show.h"
#include "gnu-longopt.h"
#include "run-apart.h"

static struct xf de_fs;
static const char *de_path;
static int de_hex, de_damaged, de_status;

static void
de_number (uint64_t n)
{
    if (de_hex)
        printf ("0x%0*llx", de_fs.incompat & FI_64BIT ? 8 : 4, (unsigned long long) n);
    else
        printf ("%llu", (unsigned long long) n);
}

static void
de_range (uint64_t from, uint64_t to)
{
    de_number (from);
    putchar ('-');
    de_number (to);
}

/* The bits of MAP that are not set, as numbers: bit 0 is FIRST, each stands
   for RATIO, and LAST is the end of all. */
static void
de_free (const unsigned char *map, uint32_t bits, uint64_t first, uint32_t ratio, uint64_t last)
{
    const char *between = "";

    for (uint32_t i = 0; i < bits; i++)
    {
        uint32_t end = i;
        uint64_t to;

        if (xf_bit (map, i))
            continue;
        while (end + 1 < bits && !xf_bit (map, end + 1))
            end++;
        to = first + (uint64_t) (end + 1) * ratio - 1;
        if (to > last)
            to = last;
        fputs (between, stdout);
        between = ", ";
        de_number (first + (uint64_t) i * ratio);
        if (to != first + (uint64_t) i * ratio)
        {
            putchar ('-');
            de_number (to);
        }
        i = end;
    }
    putchar ('\n');
}

/* Where BLOCK lies: in this group, or as seen from the start of another. */
static void
de_place (uint32_t group, uint64_t block)
{
    const struct xf *x = &de_fs;

    if (block >= xf_group_first (x, group) && block <= xf_group_last (x, group))
        printf (" (+%llu)", (unsigned long long) (block - xf_group_first (x, group)));
    else if (x->incompat & FI_FLEX_BG && block >= x->first)
        printf (" (bg #%u + %llu)", (uint32_t) ((block - x->first) / x->group_blocks),
                (unsigned long long) ((block - x->first) % x->group_blocks));
}

static void
de_map (const char *title, uint32_t group, int field, int sum)
{
    uint64_t at = xf_gd_block (&de_fs, group, field);

    printf ("  %s bitmap at ", title);
    de_number (at);
    de_place (group, at);
    if (de_fs.ro_compat & FR_CSUM)
        printf (", csum 0x%08x", xf_gd_count (&de_fs, group, sum));
    putchar ('\n');
}

/* Read a bitmap and compare its checksum. */
static void
de_read_map (uint32_t group, int inodes, unsigned char *map)
{
    const struct xf *x = &de_fs;
    uint32_t uninit = inodes ? GF_INODE_UNINIT : GF_BLOCK_UNINIT, want, have;
    static int de_told;
    const char *wrong = NULL;
    uint64_t at = xf_gd_block (x, group, inodes ? GD_INODE_MAP : GD_BLOCK_MAP);
    int trusted = xf_g16 (xf_gd (x, group) + GD_CSUM) == xf_gd_csum (x, group), r = 0;

    /* The mark that there is no bitmap counts only in a whole descriptor. */
    if (trusted && x->ro_compat & (FR_CSUM | FR_GDT_CSUM) && xf_g16 (xf_gd (x, group) + GD_FLAGS) & uninit)
        r = xf_group_map (x, group, inodes, map);
    else if (at && at < x->blocks)
        r = xf_read (x, at, map);
    else
    {
        memset (map, 0, x->bs);
        return;
    }
    if (r)
    {
        de_status = xo_status ("Attempt to read");
        wrong = r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r);
        memset (map, 0, x->bs);
    }
    else if (x->ro_compat & FR_CSUM && !(trusted && xf_g16 (xf_gd (x, group) + GD_FLAGS) & uninit))
    {
        want = xf_gd_count (x, group, inodes ? GD_INODE_CSUM : GD_BLOCK_CSUM);
        have = xf_crc (x->seed, map, (inodes ? x->group_inodes : x->group_clusters) / 8);
        if (x->desc_size < 64)
            have &= 0xFFFF;
        if (want != have)
        {
            wrong = inodes ? "Inode bitmap checksum does not match bitmap" : "Block bitmap checksum does not match bitmap";
            if (!de_status)
                de_status = inodes ? 147 : 156;
        }
    }
    if (wrong && !de_told)
    {
        fflush (stdout);
        fprintf (stderr, "dumpe2fs: %s while trying to read '%s' bitmaps\n\n", wrong, de_path);
        de_told = de_damaged = 1;
    }
}

/* Whether the file is long enough for all bitmaps. Without one of them no
   group shows what is free. */
static int
de_maps_there (unsigned char *map)
{
    const struct xf *x = &de_fs;

    for (uint32_t g = 0; g < x->groups; g++)
        for (int inodes = 0; inodes < 2; inodes++)
        {
            uint64_t at = xf_gd_block (x, g, inodes ? GD_INODE_MAP : GD_BLOCK_MAP);

            if (x->ro_compat & (FR_CSUM | FR_GDT_CSUM)
                && xf_g16 (xf_gd (x, g) + GD_FLAGS) & (inodes ? GF_INODE_UNINIT : GF_BLOCK_UNINIT))
                continue;
            if (at == 0 || at >= x->blocks || xf_read (x, at, map) == 0)
                continue;
            fflush (stdout);
            fprintf (stderr, "dumpe2fs: Can't read %s bitmap while trying to read '%s' bitmaps\n\n",
                     inodes ? "an inode" : "a block", de_path);
            de_status = inodes ? 28 : 30;
            de_damaged = 1;
            return 0;
        }
    return 1;
}

static void
de_groups (void)
{
    const struct xf *x = &de_fs;
    static const char *const flags[] = { "INODE_UNINIT", "BLOCK_UNINIT", "ITABLE_ZEROED" };
    unsigned char *map = xf_alloc (x->bs);
    int sums = x->ro_compat & (FR_CSUM | FR_GDT_CSUM), maps = de_maps_there (map);
    const char *unit = x->ratio > 1 ? "clusters" : "blocks";

    fputs (maps ? "\n\n" : "\n", stdout);
    for (uint32_t g = 0; g < x->groups; g++)
    {
        const unsigned char *d = xf_gd (x, g);
        uint64_t first = xf_group_first (x, g), last = xf_group_last (x, g), super, old, single;
        int has;
        uint32_t count, set = xf_g16 (d + GD_FLAGS), reserved = xf_g16 (x->sb + SB_RESERVED_GDT);

        printf ("Group %u: (Blocks ", g);
        de_range (first, last);
        putchar (')');
        if (sums)
        {
            const char *open = " [";
            uint32_t csum = xf_g16 (d + GD_CSUM);

            printf (" csum 0x%04x", csum);
            if (csum != xf_gd_csum (x, g))
                printf (" (EXPECTED 0x%04x)", xf_gd_csum (x, g));
            for (int i = 0; i < 3; i++)
                if (set >> i & 1)
                {
                    printf ("%s%s", open, flags[i]);
                    open = ", ";
                }
            if (open[0] == ',')
                putchar (']');
        }
        putchar ('\n');

        has = xf_group_heads (x, g, &super, &old, &single, &count);
        if (has)
        {
            printf ("  %s superblock at ", g ? "Backup" : "Primary");
            de_number (super);
        }
        if (old && xf_old_descs (x))
        {
            printf (", Group descriptors at ");
            de_range (old, old + xf_old_descs (x) - 1);
            if (reserved)
            {
                printf ("\n  Reserved GDT blocks at ");
                de_range (old + xf_old_descs (x), old + count - 1);
            }
        }
        else if (single)
        {
            printf ("%c Group descriptor at ", has ? ',' : ' ');
            de_number (single);
        }
        if (has || single)
            putchar ('\n');
        de_map ("Block", g, GD_BLOCK_MAP, GD_BLOCK_CSUM);
        de_map ("Inode", g, GD_INODE_MAP, GD_INODE_CSUM);
        printf ("  Inode table at ");
        de_range (xf_gd_block (x, g, GD_TABLE), xf_gd_block (x, g, GD_TABLE) + x->table_blocks - 1);
        de_place (g, xf_gd_block (x, g, GD_TABLE));
        printf ("\n  %u free %s, %u free inodes, %u directories", xf_gd_count (x, g, GD_FREE_BLOCKS), unit,
                xf_gd_count (x, g, GD_FREE_INODES), xf_gd_count (x, g, GD_DIRS));
        if (xf_gd_count (x, g, GD_UNUSED))
            printf (", %u unused inodes", xf_gd_count (x, g, GD_UNUSED));
        putchar ('\n');
        if (!maps)
            continue;
        de_read_map (g, 0, map);
        printf ("  Free blocks: ");
        de_free (map, (uint32_t) ((last - first) / x->ratio + 1), first, x->ratio, last);
        de_read_map (g, 1, map);
        printf ("  Free inodes: ");
        de_free (map, x->group_inodes, (uint64_t) g * x->group_inodes + 1, 1, UINT64_MAX);
    }
    free (map);
}

/* -g: one line of numbers for each group. */
static void
de_table (void)
{
    const struct xf *x = &de_fs;

    puts ("\ngroup:block:super:gdt:bbitmap:ibitmap:itable");
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t super, old, single;
        uint32_t count;
        int has;

        has = xf_group_heads (x, g, &super, &old, &single, &count);
        printf ("%u:%llu:", g, (unsigned long long) xf_group_first (x, g));
        if (has)
            printf ("%llu:", (unsigned long long) super);
        else
            printf ("-1:");
        if (old && xf_old_descs (x))
            printf ("%llu-%llu:", (unsigned long long) old, (unsigned long long) (old + xf_old_descs (x) - 1));
        else if (single)
            printf ("%llu:", (unsigned long long) single);
        else
            printf ("-1:");
        printf ("%llu:%llu:%llu\n", (unsigned long long) xf_gd_block (x, g, GD_BLOCK_MAP),
                (unsigned long long) xf_gd_block (x, g, GD_INODE_MAP), (unsigned long long) xf_gd_block (x, g, GD_TABLE));
    }
}

static int
de_by_number (const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;

    return x < y ? -1 : x > y;
}

/* -b: the blocks of inode 1, which are known to be bad, in order and each once. */
static int
de_bad_blocks (void)
{
    const struct xf *x = &de_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    int r = xf_inode (x, 1, inode);

    if (r)
    {
        fprintf (stderr, "dumpe2fs: %s while reading bad block inode\n", r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r));
        return 1;
    }
    uint64_t *list = NULL;
    size_t n = 0, room = 0;

    for (uint64_t i = 0; i * x->bs < xf_g32 (inode + 4); i++)
    {
        uint64_t at = xf_file_block (x, inode, i);

        if (at == 0)
            continue;
        if (n == room)
        {
            uint64_t *more = realloc (list, (room = room ? 2 * room : 64) * sizeof *list);

            if (more == NULL)
            {
                fputs ("dumpe2fs: Memory allocation failed while reading bad block inode\n", stderr);
                free (list);
                free (inode);
                return 1;
            }
            list = more;
        }
        list[n++] = at;
    }
    if (n)
        qsort (list, n, sizeof *list, de_by_number);
    for (size_t i = 0; i < n; i++)
        if (i == 0 || list[i] != list[i - 1])
        {
            de_number (list[i]);
            putchar ('\n');
        }
    free (list);
    free (inode);
    return 0;
}

static void __attribute__ ((noreturn))
de_usage (void)
{
    fputs ("Usage: dumpe2fs [-bfghimxV] [-o superblock=<num>] [-o blocksize=<num>] device\n", stderr);
    _exit (1);
}

static void
de_extended (const char *given, uint64_t *super, uint32_t *blocksize)
{
    char *text = strcpy (xf_alloc (strlen (given) + 1), given), *save, *word, *end;

    for (word = strtok_r (text, ",", &save); word; word = strtok_r (NULL, ",", &save))
    {
        char *value = strchr (word, '=');

        if (value)
            *value++ = '\0';
        if (value && strcmp (word, "superblock") == 0)
        {
            *super = strtoull (value, &end, 0);
            if (*end == '\0' && end != value)
                continue;
            fprintf (stderr, "Invalid superblock parameter: %s\n", value);
            word = "";
        }
        else if (value && strcmp (word, "blocksize") == 0)
        {
            *blocksize = (uint32_t) strtoul (value, &end, 0);
            if (*end == '\0' && end != value)
                continue;
            fprintf (stderr, "Invalid blocksize parameter: %s\n", value);
            word = "";
        }
        fprintf (stderr, "\nBad extended option(s) specified: %s\n\n"
                 "Extended options are separated by commas, and may take an argument which\n"
                 "\tis set off by an equals ('=') sign.\n\nValid extended options are:\n"
                 "\tsuperblock=<superblock number>\n\tblocksize=<blocksize>\n", word);
        _exit (1);
    }
}

static void
de_main (int argc, char **argv)
{
    WORD_LIST *words = NULL;
    bos_getopt g;
    static const struct bos_longopt none[] = { { NULL, 0, 0 } };
    int c, bad = 0, table = 0, header = 0, mmp = 0, image = 0, how = XF_JOURNAL_DEV, csum, status = 0;
    uint64_t super = 0;
    uint32_t blocksize = 0;
    const char *wrong;

    bos_pipe_as_given ();
    fputs ("dumpe2fs " XF_VERSION "\n", stderr);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "dumpe2fs", "bfghimxVo:", none, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'b': bad = 1; break;
        case 'f': how |= XF_FORCE; break;
        case 'g': table = 1; break;
        case 'h': header = 1; break;
        case 'i': image = 1; break;
        case 'm': mmp = 1; break;
        case 'o': de_extended (g.optarg, &super, &blocksize); break;
        case 'x': de_hex = 1; break;
        case 'V':
            fputs ("\tUsing EXT2FS Library version 1.47.2\n", stderr);
            _exit (0);
        default:
            de_usage ();
        }
    if (g.noperands != 1)
        de_usage ();
    de_path = g.operands[0];
    if (image)
    {
        fprintf (stderr, "dumpe2fs: Wrong magic number for Ext2 Image Header while trying to open %s\n", de_path);
        puts ("Couldn't find valid filesystem superblock.");
        fflush (stdout);
        _exit (16);
    }
    if (super && !blocksize)
        for (blocksize = 1024; blocksize < 65536; blocksize *= 2)
            if (xf_open (&de_fs, de_path, how | XF_NO_CSUM | XF_SUPER_ONLY, super, blocksize, NULL) == NULL)
            {
                xf_close (&de_fs);
                break;
            }
    wrong = xf_open (&de_fs, de_path, how, super, blocksize, &csum);
    if (wrong && csum)
    {
        const char *again = xf_open (&de_fs, de_path, how | XF_NO_CSUM, super, blocksize, NULL);

        if (again == NULL)
        {
            fprintf (stderr, "dumpe2fs: %s while trying to open %s\n", wrong, de_path);
            status = xo_status (wrong);
            de_damaged = 1;
        }
        wrong = again;
    }
    if (wrong)
    {
        fprintf (stderr, "dumpe2fs: %s while trying to open %s\n", wrong, de_path);
        puts ("Couldn't find valid filesystem superblock.");
        if (strncmp (wrong, "Bad magic", 9) == 0)
            xo_contains (de_path);
        fflush (stdout);
        _exit (xo_status (wrong));
    }
    if (bad)
        status = de_bad_blocks ();
    else if (table)
        de_table ();
    else if (mmp)
        status = xs_mmp_state (&de_fs, "dumpe2fs", de_path);
    else
    {
        int r;

        xs_super (&de_fs, stdout);
        r = xs_journal (&de_fs, "dumpe2fs");
        if (r)
        {
            fflush (stdout);
            _exit (r);
        }
        if (de_fs.incompat & FI_MMP)
            xs_mmp (&de_fs, "dumpe2fs", de_path);
        if (!header && !de_fs.journal_dev)
            de_groups ();
        else if (!de_fs.journal_dev)
            putchar ('\n');
    }
    if (de_status)
        status = de_status;
    else if (de_damaged && !status)
        status = 152;
    if (de_damaged && !mmp)
        puts ("*** Run e2fsck now!\n");
    fflush (stdout);                    /* a failed write does not count */
    _exit (status);
}

int
dumpe2fs_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("dumpe2fs"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, de_main);
}

char *dumpe2fs_doc[] = {
    "Show the superblock and the block groups of an ext2, ext3 or ext4 filesystem.",
    "",
    "DEVICE may be an image file. Nothing is changed.",
    "",
    "  -b            show the blocks that are marked as bad",
    "  -f            go on although features are unknown",
    "  -g            show the places of the groups as numbers with colons",
    "  -h            show only the superblock, not the groups",
    "  -i            read an image of e2image; not supported here",
    "  -m            tell whether multiple mount protection sees a user",
    "  -o superblock=N, -o blocksize=N",
    "                read the copy of the superblock in block N, of N bytes",
    "  -x            block and inode numbers of the groups in hexadecimal",
    "  -V            show the version",
    "",
    "Exit Status:",
    "0, or another status when DEVICE holds no such filesystem.",
    (char *) NULL
};

struct builtin dumpe2fs_struct = {
    "dumpe2fs", dumpe2fs_builtin, BUILTIN_ENABLED, dumpe2fs_doc,
    "dumpe2fs [-bfghimxV] [-o superblock=N] [-o blocksize=N] DEVICE", 0
};
