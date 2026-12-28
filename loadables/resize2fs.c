/* SPDX-License-Identifier: MIT */
/* resize2fs: make an ext2, ext3 or ext4 filesystem larger or smaller, as in
   e2fsprogs 1.47. Written from the manual page, the description of the format
   in the kernel's documentation, and observed behaviour.

   Everything is worked out in memory first: what is written over blocks in use
   waits (ext-held.h), and contents that have to move are copied only to blocks
   that were free. The result is looked at as a whole before any of it counts.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/random.h>

#include "bos-gnu-help.h"
#include "ext-change.h"
#include "ext-fs.h"
#include "ext-mounted.h"
#include "ext-undo.h"
#include "ext-walk.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#define RS_RESIZE _IOW ('f', 16, uint64_t)      /* the kernel's call for a mounted ext4 */

static const char *rs_program = "resize2fs", *rs_device;
static struct xf rs_x, rs_y;            /* the filesystem as it is, and as it will be */
static struct xw rs_w;                  /* works on rs_y */
static struct xc_mmp rs_mmp;
static int rs_locked;                   /* the MMP block says that we are here */
static int rs_fd = -1;
static int rs_regular;                  /* an image file */
static uint64_t rs_length;              /* its size at the start */
static int rs_longer;                   /* it was made longer */
static const char *rs_undo;
static int rs_late;                     /* the filesystem is being written to */

static struct { int force, least, show, progress, wide, narrow; unsigned debug; } rs;

/* Bits for clusters, counted from the first block. */
static struct xw_bits rs_used;          /* in use before */
static struct xw_bits rs_files;         /* those that belong to files */
static uint64_t rs_dind;                /* the block that belongs to the resize inode */
static struct xw_bits rs_tables;        /* the tables of inodes afterwards, by block */

/* What goes elsewhere, in the order of FROM. */
struct rs_move { uint64_t from, to, n; };
static struct rs_move *rs_moves;
static size_t rs_nmoves, rs_moves_room;

/* Inodes behind the new end and their new numbers, in the order of FROM. */
struct rs_name { uint32_t from, to; };
static struct rs_name *rs_names;
static size_t rs_nnames, rs_names_room;

static void __attribute__ ((noreturn))
rs_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    xh_drop ();
    if (rs_longer && !rs_late && ftruncate (rs_fd, (off_t) rs_length) < 0)
        fprintf (stderr, "%s: %s while trying to truncate %s\n", rs_program, strerror (errno), rs_device);
    if (rs_locked)
        xc_mmp_end (&rs_x, &rs_mmp, rs_device);
    _exit (status);
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
rs_die (const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fprintf (stderr, "%s: ", rs_program);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    rs_exit (1);
}

/* It cannot be done. Before the end begins, at most free blocks were written. */
static void __attribute__ ((noreturn))
rs_give_up (const char *why)
{
    fflush (stdout);
    fprintf (stderr, "%s: %s while trying to resize %s\n", rs_program, why, rs_device);
    if (rs_late)
        fprintf (stderr, "Please run 'e2fsck -fy %s' to fix the filesystem\nafter the aborted resize operation.\n", rs_device);
    else
        fputs ("The filesystem is as it was.\n", stderr);
    rs_exit (1);
}

/* Something was found that has to be repaired before. */
static void __attribute__ ((noreturn))
rs_damaged (const char *what)
{
    fflush (stdout);
    fprintf (stderr, "%s: %s: %s\nPlease run 'e2fsck -f %s' first.\n\n", rs_program, rs_device, what, rs_device);
    rs_exit (1);
}

static const char *
rs_why (int error)
{
    return error < 0 ? "Attempt to read block from filesystem resulted in short read"
        : error == EUCLEAN ? "The filesystem is damaged" : strerror (error);
}

static void
rs_check (int error)
{
    if (error)
        rs_give_up (rs_why (error));
}

static void __attribute__ ((noreturn))
rs_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [-d debug_flags] [-f] [-F] [-M] [-P] [-p] device [-b|-s|new_size] [-S RAID-stride] [-z undo_file]\n\n", rs_program);
    rs_exit (1);
}

/* ---- numbers ---- */

static uint64_t
rs_cluster (const struct xf *x, uint64_t block)
{
    return (block - x->first) / x->ratio;
}

static uint64_t
rs_clusters (const struct xf *x)
{
    return (x->blocks - x->first + x->ratio - 1) / x->ratio;
}

/* Whether BLOCK was in use before. */
static int
rs_was_used (uint64_t block)
{
    return block < rs_x.first || (block < rs_x.blocks && xw_bits_get (&rs_used, rs_cluster (&rs_x, block)));
}

/* What a group has besides files: its heads, bitmaps and table. */
static uint64_t
rs_overhead (const struct xf *x, uint32_t group)
{
    uint64_t super, old, single;
    uint32_t count;
    int has = xf_group_heads (x, group, &super, &old, &single, &count);

    return 2 + (uint64_t) x->table_blocks + (uint64_t) has + count + (single != 0);
}

/* The same for GROUP and those behind it that keep their tables together with it. */
static uint64_t
rs_flex_overhead (const struct xf *x, uint32_t group, uint32_t flex)
{
    uint64_t n = 0;

    for (uint32_t g = group; g < x->groups && g < group / flex * flex + flex; g++)
        n += rs_overhead (x, g);
    return n;
}

/* What is left for files of HAVE blocks and MORE groups behind the first WAS.
   With tables kept together, those of the groups that follow count as well; with
   NEXT also when they begin right behind. */
static uint64_t
rs_room_in (const struct xf *x, uint64_t have, uint32_t was, uint32_t more, uint32_t flex, int next)
{
    uint64_t own = 0;

    for (uint32_t g = was; g < was + more; g++)
        if (flex == 1)
            own += rs_overhead (x, g);
        else if ((g + 1) % flex == 0 && (next || g + 1 < was + more))
            own += rs_flex_overhead (x, g + 1, flex);
    if (flex > 1 && was == 0)
        own += rs_flex_overhead (x, 0, flex);
    have += (uint64_t) more * x->group_blocks;
    return own < have ? have - own : 0;
}

static void __attribute__ ((format (printf, 1, 2)))
rs_tell (const char *format, ...)
{
    va_list args;

    if (!(rs.debug & 32))
        return;
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
}

/* The number of blocks that the filesystem needs at least, as an estimate:
   programs compare it with that of Debian's resize2fs, so it is the same. */
static uint64_t
rs_least (void)
{
    const struct xf *x = &rs_x;
    uint32_t inodes = x->inodes - xf_g32 (x->sb + SB_FREE_INODES), groups = (inodes + x->group_inodes - 1) / x->group_inodes;
    uint32_t flex = x->incompat & FI_FLEX_BG ? 1u << x->sb[SB_LOG_FLEX] : 1;
    uint64_t over = 0, need, have, before = 0, last, rest = 0, size;
    int next = 1;

    for (uint32_t g = 0; g < x->groups; g++)
        over += rs_overhead (x, g);
    need = x->blocks - xw_free_blocks (x) / x->ratio;
    if (need < over || groups > x->groups)
        return x->blocks;
    need -= over;
    if (groups == 0)
        groups = 1;
    rs_tell ("fs has %u inodes, %u groups required.\n", inodes, groups);
    rs_tell ("fs requires %llu data blocks.\n", (unsigned long long) need);
    have = rs_room_in (x, 0, 0, groups, flex, 1);
    for (uint32_t g = 0; g + 1 < groups; g++)
        before += x->group_blocks - rs_overhead (x, g);
    rs_tell ("With %u group(s), we have %llu blocks available.\n", groups, (unsigned long long) have);
    while (need > have)
    {
        uint64_t more = (need - have + x->group_blocks - 1) / x->group_blocks;

        if (more > x->groups - groups)
            return x->blocks;
        before += x->group_blocks - rs_overhead (x, groups - 1);
        for (uint64_t g = flex > 1 ? (uint64_t) (groups / flex + 1) * flex : groups; g < groups + more - 1; g++)
            before += x->group_blocks - rs_overhead (x, (uint32_t) g);
        next = more > flex;
        have = rs_room_in (x, have, groups, (uint32_t) more, flex, next);
        groups += (uint32_t) more;
        rs_tell ("Added %llu extra group(s), blks_needed %llu, data_blocks %llu, last_start %llu\n", (unsigned long long) more,
                 (unsigned long long) need, (unsigned long long) have, (unsigned long long) before);
    }
    last = rs_flex_overhead (x, groups > flex ? groups - 1 : 0, flex);
    if (flex == 1)
        last = rs_overhead (x, groups - 1);
    else if (next && groups % flex == 0)
        last += rs_flex_overhead (x, groups, flex);
    rs_tell ("Last group's overhead is %llu\n", (unsigned long long) last);
    if (need > before)
    {
        rest = need - before;
        rs_tell ("Need %llu data blocks in last group\n", (unsigned long long) rest);
    }
    last += (rest < 50 ? 50 : rest) + x->first;
    rs_tell ("Final size of last group is %llu\n", (unsigned long long) last);
    size = (uint64_t) (groups - 1) * x->group_blocks + last;
    if (x->ratio > 1)
        size += 2 * (uint64_t) x->ratio;
    rs_tell ("Estimated blocks needed: %llu\n", (unsigned long long) size);
    if (size < x->blocks && x->incompat & FI_EXTENTS)
    {   /* maps may need more blocks when what they describe is spread */
        uint64_t margin = (x->blocks - size) / 500, per = (x->bs - 12) / 12, most = (need + per - 1) / per;

        most = most < inodes ? inodes : most;
        margin = margin < most ? margin : most;
        size += margin;
        rs_tell ("Extents safety margin: %llu\n", (unsigned long long) margin);
    }
    return size < x->blocks ? size : x->blocks;
}

/* A size in blocks from TEXT. */
static int
rs_size (const char *text, uint64_t *to)
{
    char *end;
    unsigned long long n;
    int shift = -1;

    if (*text < '0' || *text > '9')
        return -1;
    errno = 0;
    n = strtoull (text, &end, 0);
    switch (*end)
    {
    case 'T': case 't': shift = 40; break;
    case 'G': case 'g': shift = 30; break;
    case 'M': case 'm': shift = 20; break;
    case 'K': case 'k': shift = 10; break;
    case 's': shift = 9; break;
    case '\0': break;
    default: return -1;
    }
    if (errno || (*end && end[1]) || (shift > 0 && n >> (64 - shift)))
        return -1;
    *to = shift > 0 ? (n << shift) / rs_x.bs : n;
    return *to ? 0 : -1;
}

/* ---- a look at a whole filesystem ---- */

struct rs_look
{
    const struct xf *x;
    struct xw_bits claimed, files, shared;      /* by cluster */
    uint32_t number;
    const char *wrong;
};

static int
rs_claim (struct rs_look *l, uint64_t block, uint64_t n, int file)
{
    for (uint64_t b = block; b < block + n; b++)
    {
        uint64_t c;

        if (b < l->x->first || b >= l->x->blocks)
        {
            l->wrong = "a block outside of the filesystem is in use";
            return EUCLEAN;
        }
        c = rs_cluster (l->x, b);
        if (xw_bits_get (&l->claimed, c) && l->x->ratio == 1)
        {
            l->wrong = "a block is in use twice";
            return EUCLEAN;
        }
        if (file && xw_bits_get (&l->claimed, c) && !xw_bits_get (&l->files, c))
        {
            l->wrong = "a block of the filesystem itself is in a file";
            return EUCLEAN;
        }
        xw_bits_set (&l->claimed, c);
        if (file)
            xw_bits_set (&l->files, c);
    }
    return 0;
}

static int
rs_claim_part (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) kind, (void) logical, (void) block;
    return rs_claim (data, at, count, 1);
}

static uint64_t
rs_attributes_at (const struct xf *x, const unsigned char *inode)
{
    return xf_g32 (inode + 104) | (x->incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);
}

/* How many inodes of GROUP were ever in use: those behind need no look. */
static uint32_t
rs_started (const struct xf *x, uint32_t group)
{
    uint32_t unused;

    if (!xw_lazy (x))
        return x->group_inodes;
    if (xf_g16 (xf_gd (x, group) + GD_FLAGS) & GF_INODE_UNINIT)
        return 0;
    unused = xf_gd_count (x, group, GD_UNUSED);
    return unused < x->group_inodes ? x->group_inodes - unused : 0;
}

static int
rs_look_inode (struct rs_look *l, unsigned char *inode, int used)
{
    const struct xf *x = l->x;
    uint32_t links = xf_g16 (inode + 26), first = xf_g32 (x->sb + SB_REV) ? xf_g32 (x->sb + SB_FIRST_INODE) : 11;
    uint64_t at;
    int r;

    if (!used)
    {
        if (links && l->number >= first)
            l->wrong = "an inode in use is noted as free";
        return l->wrong ? EUCLEAN : 0;
    }
    if (!xf_inode_whole (x, l->number, inode))
    {
        l->wrong = "the checksum of an inode is wrong";
        return EUCLEAN;
    }
    if (l->number == 7)
    {   /* the blocks it lists stand behind the descriptors; one is its own */
        at = xf_g32 (inode + 40 + 13 * 4);
        if (!xf_is_zero (inode + 40, 13 * 4) || xf_g32 (inode + 40 + 14 * 4) || (at && !(x->compat & FC_RESIZE_INODE)))
        {
            l->wrong = "the resize inode is damaged";
            return EUCLEAN;
        }
        if (x == &rs_x)
            rs_dind = at;
        return at ? rs_claim (l, at, 1, 0) : 0;
    }
    if (links == 0 && l->number >= first)
    {
        l->wrong = "a deleted file is still there";
        return EUCLEAN;
    }
    if (l->number == 1 && !xf_is_zero (inode + 40, 60))
    {
        l->wrong = "bad blocks are noted; their places cannot be kept here";
        return EUCLEAN;
    }
    if (links == 0)
        return 0;
    if ((r = xg_walk (x, inode, rs_claim_part, l)))
        return r;
    at = rs_attributes_at (x, inode);
    if (at && at < x->blocks && at >= x->first && xw_bits_get (&l->shared, rs_cluster (x, at)))
        return 0;                       /* several inodes may have the same */
    if (at && (r = rs_claim (l, at, 1, 1)) == 0)
        xw_bits_set (&l->shared, rs_cluster (x, at));
    return r;
}

/* The bytes of B from bit I on, to the end of its part. */
static const unsigned char *
rs_bytes (const struct xw_bits *b, uint64_t i)
{
    static const unsigned char none[XW_PART];
    const unsigned char *part = i / (XW_PART * 8) < b->n ? b->part[i / (XW_PART * 8)] : NULL;

    return part ? part + i / 8 % XW_PART : none;
}

/* Go through all of X: every block that is in use belongs to one thing, and the
   bitmaps say the same. What files have goes to *FILES, all to *CLAIMED. */
static int
rs_look_at (const struct xf *x, struct xw_bits *files, struct xw_bits *claimed, const char **wrong)
{
    size_t size = (size_t) x->group_inodes * x->inode_size;
    struct rs_look l = { .x = x };
    unsigned char *table = xf_alloc (size), *map = xf_alloc (x->bs);
    uint64_t free_blocks = 0, free_inodes = 0;
    static char text[100];
    int r = 0;

    xw_bits_begin (&l.claimed, rs_clusters (x));
    xw_bits_begin (&l.files, rs_clusters (x));
    xw_bits_begin (&l.shared, rs_clusters (x));
    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint64_t super, old, single;
        uint32_t count;

        if (xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_CSUM) != xf_gd_csum (x, g))
        {
            l.wrong = "the checksum of a group is wrong";
            r = EUCLEAN;
            break;
        }
        xf_group_heads (x, g, &super, &old, &single, &count);
        if (g == 0 && x->first == 0)
            r = rs_claim (&l, 0, 1, 0);
        if (super && r == 0)
            r = rs_claim (&l, super, 1, 0);
        if (old && r == 0)
            r = rs_claim (&l, old, count, 0);
        if (single && r == 0)
            r = rs_claim (&l, single, 1, 0);
        for (int i = 0; i < 3 && r == 0; i++)
            r = rs_claim (&l, xf_gd_block (x, g, i == 0 ? GD_BLOCK_MAP : i == 1 ? GD_INODE_MAP : GD_TABLE), i < 2 ? 1 : x->table_blocks, 0);
    }
    if (r == 0 && x->incompat & FI_MMP)
        r = rs_claim (&l, xf_g64 (x->sb + SB_MMP_BLOCK), 1, 1);
    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint32_t n = rs_started (x, g), group_free = 0;

        r = xf_group_map (x, g, 1, map);
        if (r == 0 && x->ro_compat & FR_CSUM && !(xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT)
            && (xw_map_csum (x, map, x->group_inodes) & (x->desc_size >= 64 ? ~0u : 0xFFFF)) != xf_gd_count (x, g, GD_INODE_CSUM))
        {
            l.wrong = "the checksum of a bitmap of inodes is wrong";
            r = EUCLEAN;
        }
        if (r == 0 && n)
            r = xf_pread (x->fd, table, (size_t) n * x->inode_size, xf_gd_block (x, g, GD_TABLE) * x->bs);
        for (uint32_t i = 0; i < x->group_inodes && r == 0; i++)
        {
            int used = xf_bit (map, i);

            group_free += !used;
            l.number = g * x->group_inodes + i + 1;
            if (i < n)
                r = rs_look_inode (&l, table + (size_t) i * x->inode_size, used);
            else if (used)
            {
                l.wrong = "an inode in use stands where none should be";
                r = EUCLEAN;
            }
        }
        if (r == 0 && group_free != xf_gd_count (x, g, GD_FREE_INODES))
        {
            l.wrong = "the number of free inodes is wrong";
            r = EUCLEAN;
        }
        free_inodes += group_free;
    }
    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint64_t from = rs_cluster (x, xf_group_first (x, g));
        uint32_t n = (uint32_t) ((xf_group_last (x, g) - xf_group_first (x, g)) / x->ratio + 1), group_free = 0;

        r = xf_group_map (x, g, 0, map);
        for (uint32_t i = 0; i < n && r == 0;)
        {
            const unsigned char *mine = rs_bytes (&l.claimed, from + i);
            uint32_t some = XW_PART - (uint32_t) ((from + i) / 8 % XW_PART);

            if ((from + i) % 8 == 0 && n - i >= 8 && (some = some < (n - i) / 8 ? some : (n - i) / 8, memcmp (map + i / 8, mine, some)) == 0)
            {
                for (uint32_t k = 0; k < some; k++)
                    group_free += 8 - (uint32_t) __builtin_popcount (mine[k]);
                i += some * 8;
                continue;
            }
            /* bit by bit: the end, or something is wrong */
            for (uint32_t end = n - i > 8 ? n - n % 8 : n; i < end && r == 0; i++)
            {
                int used = xf_bit (map, i);

                group_free += !used;
                if (used != xw_bits_get (&l.claimed, from + i))
                {
                    snprintf (text, sizeof text, used ? "block %llu is noted as in use, but nothing has it" : "block %llu is in use, but noted as free",
                              (unsigned long long) (x->first + (from + i) * x->ratio));
                    l.wrong = text;
                    r = EUCLEAN;
                }
            }
        }
        if (r == 0 && group_free != xf_gd_count (x, g, GD_FREE_BLOCKS))
        {
            l.wrong = "the number of free blocks is wrong";
            r = EUCLEAN;
        }
        free_blocks += (uint64_t) group_free * x->ratio;
    }
    if (r == 0 && (free_blocks != xw_free_blocks (x) || free_inodes != xf_g32 (x->sb + SB_FREE_INODES)))
    {
        l.wrong = "the totals of free blocks or inodes are wrong";
        r = EUCLEAN;
    }
    free (table);
    free (map);
    xw_bits_free (&l.shared);
    *files = l.files;
    *claimed = l.claimed;
    *wrong = l.wrong;
    return r;
}

/* ---- the new shape ---- */

/* The groups with copies in a filesystem that has only two (sparse_super2). */
static void
rs_backups (unsigned char *sb, uint32_t was, uint32_t groups)
{
    uint32_t one = xf_g32 (sb + SB_BACKUP_GROUPS), two = xf_g32 (sb + SB_BACKUP_GROUPS + 4);

    if (was == 1)
    {
        one = groups > 1 ? 1 : 0;
        two = groups > 2 ? groups - 1 : 0;
    }
    else if (groups != was)
    {   /* the copy in the last group stays in the last group */
        if (two == was - 1)
            two = groups > 2 ? groups - 1 : 0;
        else if (two >= groups)
            two = 0;
        if (was == 2 && groups > 2)
            one = groups - 1;
        else if (one >= groups)
            one = 0;
    }
    xf_p32 (sb + SB_BACKUP_GROUPS, one);
    xf_p32 (sb + SB_BACKUP_GROUPS + 4, two);
}

/* Set up rs_y with BLOCKS blocks; NULL or what is wrong. */
static const char *
rs_shape (uint64_t blocks)
{
    struct xf *x = &rs_x, *y = &rs_y;
    uint32_t held = xf_old_descs (x) + xf_g16 (x->sb + SB_RESERVED_GDT);

    for (;;)
    {
        uint64_t groups = (blocks - x->first + x->group_blocks - 1) / x->group_blocks, rest = (blocks - x->first) % x->group_blocks, table;
        const char *wrong;

        *y = *x;
        y->gdt = NULL;
        if (rs.wide)
        {
            xf_p32 (y->sb + SB_INCOMPAT, x->incompat | FI_64BIT);
            xf_p16 (y->sb + SB_DESC_SIZE, 64);
        }
        if (rs.narrow)
        {
            xf_p32 (y->sb + SB_INCOMPAT, x->incompat & ~(uint32_t) FI_64BIT);
            xf_p16 (y->sb + SB_DESC_SIZE, 32);
            xf_p32 (y->sb + SB_BLOCKS_HI, 0);
            xf_p32 (y->sb + SB_RESERVED_HI, 0);
            xf_p32 (y->sb + SB_FREE_BLOCKS_HI, 0);
        }
        table = (groups * (rs.wide ? 64 : rs.narrow ? 32 : x->desc_size) + x->bs - 1) / x->bs;
        if (groups * x->group_inodes > UINT32_MAX)
            return "Too many inodes";
        if (table >= x->group_blocks && !(x->incompat & FI_META_BG))
            return "New size results in too many block group descriptors.";
        xf_p32 (y->sb + SB_BLOCKS, (uint32_t) blocks);
        if (xf_g32 (y->sb + SB_INCOMPAT) & FI_64BIT)
            xf_p32 (y->sb + SB_BLOCKS_HI, (uint32_t) (blocks >> 32));
        if (blocks != x->blocks)
        {   /* the same part of the whole as before */
            uint64_t kept = xf_g32 (x->sb + SB_RESERVED) | (x->incompat & FI_64BIT ? (uint64_t) xf_g32 (x->sb + SB_RESERVED_HI) << 32 : 0);

            kept = (uint64_t) ((unsigned __int128) kept * blocks / x->blocks);
            xf_p32 (y->sb + SB_RESERVED, (uint32_t) kept);
            if (x->incompat & FI_64BIT)
                xf_p32 (y->sb + SB_RESERVED_HI, (uint32_t) (kept >> 32));
        }
        xf_p32 (y->sb + SB_INODES, (uint32_t) groups * x->group_inodes);
        if (x->compat & FC_SPARSE2)
            rs_backups (y->sb, x->groups, (uint32_t) groups);
        if (x->incompat & FI_META_BG && xf_g32 (y->sb + SB_FIRST_META_BG) > table)
            xf_p32 (y->sb + SB_FIRST_META_BG, (uint32_t) table);
        if (x->compat & FC_RESIZE_INODE)
        {   /* the place for descriptors stays as large as it was */
            uint64_t left = held > table ? held - table : 0;

            xf_p16 (y->sb + SB_RESERVED_GDT, (uint32_t) (left > x->bs / 4 ? x->bs / 4 : left));
        }
        if ((wrong = xf_understand (y, 0)))
            return wrong;
        /* A last group that has no room for its own tables is left out. */
        if (rest && y->groups > 1 && rest < rs_overhead (y, y->groups - 1) + 50)
        {
            blocks -= rest;
            continue;
        }
        if (xf_old_descs (y) + 1 + (uint64_t) xf_g16 (y->sb + SB_RESERVED_GDT) >= y->group_blocks)
            return "New size results in too many block group descriptors.";
        return NULL;
    }
}

/* ---- places ---- */

/* The first run of N free blocks between FROM and TO; 0: none. */
static uint64_t
rs_find (uint64_t from, uint64_t to, uint64_t n)
{
    uint64_t run = 0;

    if (to > rs_y.blocks)
        to = rs_y.blocks;
    for (uint64_t at = from; at < to; at++)
        if (xw_used (&rs_w, at))
            run = 0;
        else if (++run == n)
            return at + 1 - n;
    return 0;
}

/* N blocks for bitmaps or a table, between FROM and TO if there is room, and
   only there when it is STRICT. Files that stand in the way go elsewhere. */
static uint64_t
rs_place (uint64_t from, uint64_t to, uint64_t n, int strict)
{
    uint64_t at = 0;
    const struct xw_bits *before = rs_w.before;

    for (int turn = 0; turn < 2 && at == 0; turn++)
    {
        rs_w.before = turn ? NULL : before;
        at = rs_find (from, to, n);
        if (at == 0 && !strict)
            at = rs_find (rs_y.first, rs_y.blocks, n);
    }
    rs_w.before = before;
    if (at == 0)
        rs_give_up (strerror (ENOSPC));
    xw_mark_run (&rs_w, at, n, 1);
    return at;
}

/* Whether N blocks from AT on can stay where they are. */
static int
rs_can_stay (uint64_t at, uint64_t n)
{
    const struct xw_bits *before = rs_w.before;
    int r = at >= rs_y.first && at < rs_y.blocks && n <= rs_y.blocks - at;

    rs_w.before = NULL;
    for (uint64_t i = 0; i < n && r; i++)
        r = !xw_used (&rs_w, at + i) || rs_y.ratio > 1;
    rs_w.before = before;
    return r;
}

static const int rs_fields[3] = { GD_BLOCK_MAP, GD_INODE_MAP, GD_TABLE };

/* The bitmaps before anything is placed: inodes as they were, no blocks. */
static void
rs_load (uint32_t group, int inodes, unsigned char *map)
{
    struct xf *y = &rs_y;
    uint32_t n = inodes ? y->group_inodes : (uint32_t) ((xf_group_last (y, group) - xf_group_first (y, group)) / y->ratio + 1);

    if (inodes && group < rs_x.groups)
    {
        int on = xh.on;

        xh.on = 0;
        rs_check (xf_group_map (&rs_x, group, 1, map));
        xh.on = on;
    }
    if (n < y->bs * 8)
        xf_set_bits (map, n, y->bs * 8 - n);
}

/* Set up the groups: heads first, then what can stay, then the rest. */
static void
rs_groups (void)
{
    struct xf *x = &rs_x, *y = &rs_y;
    struct xw *w = &rs_w;
    uint32_t both = x->groups < y->groups ? x->groups : y->groups, flex = y->incompat & FI_FLEX_BG ? 1u << y->sb[SB_LOG_FLEX] : 1;

    y->gdt = xf_alloc ((size_t) y->desc_blocks * y->bs);
    xw_init (w, y);
    w->before = &rs_used;
    xw_bits_begin (&w->again, rs_clusters (x) > rs_clusters (y) ? rs_clusters (x) : rs_clusters (y));
    w->load = rs_load;
    xf_p32 (y->sb + SB_FREE_INODES, 0);
    xw_set_free_blocks (y, 0);
    for (uint32_t g = 0; g < y->groups; g++)
    {
        uint32_t clusters = (uint32_t) ((xf_group_last (y, g) - xf_group_first (y, g)) / y->ratio + 1), free_inodes = y->group_inodes;

        w->changed[g] = 3;
        if (g < both)
        {
            unsigned char *d = xf_gd (y, g);

            memcpy (d, xf_gd (x, g), x->desc_size < y->desc_size ? x->desc_size : y->desc_size);
            for (int i = 0; i < 3; i++)
                xw_set_block (y, g, rs_fields[i], 0);
            free_inodes = xf_gd_count (x, g, GD_FREE_INODES);
            xw_set_count (y, g, GD_FREE_INODES, free_inodes);
            xw_set_count (y, g, GD_DIRS, xf_gd_count (x, g, GD_DIRS));
            xw_set_count (y, g, GD_UNUSED, xf_gd_count (x, g, GD_UNUSED));
        }
        else
        {
            xw_set_count (y, g, GD_FREE_INODES, free_inodes);
            if (xw_lazy (y))
            {
                xw_flags (y, g, GF_INODE_UNINIT, 0);
                xw_set_count (y, g, GD_UNUSED, free_inodes);
            }
        }
        xw_set_count (y, g, GD_FREE_BLOCKS, clusters);
        xf_p32 (y->sb + SB_FREE_INODES, xf_g32 (y->sb + SB_FREE_INODES) + free_inodes);
        xw_set_free_blocks (y, xw_free_blocks (y) + (uint64_t) clusters * y->ratio);
    }
    for (uint32_t g = 0; g < y->groups; g++)
    {
        uint64_t super, table, single;
        uint32_t count;

        xf_group_heads (y, g, &super, &table, &single, &count);
        if (g == 0 && y->first == 0)
            xw_mark (w, 0, 1);
        if (super)
            xw_mark (w, super, 1);
        xw_mark_run (w, table, count, 1);
        if (single)
            xw_mark (w, single, 1);
    }
    for (uint32_t g = 0; g < both; g++)
        for (int i = 0; i < 3; i++)
        {
            uint64_t at = xf_gd_block (x, g, rs_fields[i]), n = i < 2 ? 1 : y->table_blocks;

            if (rs_can_stay (at, n))
            {
                xw_set_block (y, g, rs_fields[i], at);
                xw_mark_run (w, at, n, 1);
            }
        }
    for (uint32_t first = 0; first < y->groups; first += flex)
    {
        uint32_t n = y->groups - first < flex ? y->groups - first : flex;
        uint64_t from = xf_group_first (y, first), to = xf_group_last (y, first + n - 1) + 1;

        if (first >= x->groups && n > 1)
            for (int i = 0; i < 2; i++)
            {   /* all bitmaps side by side */
                uint64_t at = rs_place (from, to, n, 0);

                for (uint32_t k = 0; k < n; k++)
                    xw_set_block (y, first + k, rs_fields[i], at + k);
            }
        for (uint32_t g = first; g < first + n; g++)
            for (int i = 0; i < 3; i++)
                if (xf_gd_block (y, g, rs_fields[i]) == 0)
                {   /* beside those of the groups before it, if there is room */
                    uint64_t size = i < 2 ? 1 : y->table_blocks, base = xf_gd_block (y, first, rs_fields[i]), goal = base + (g - first) * size, at = 0;

                    if (flex > 1 && base && goal > from && goal < to && (at = rs_find (goal, to, size)))
                        xw_mark_run (w, at, size, 1);
                    xw_set_block (y, g, rs_fields[i], at ? at : rs_place (from, to, size, flex == 1));
                }
    }
}

/* ---- what goes elsewhere ---- */

static void
rs_add_move (uint64_t from, uint64_t to, uint64_t n)
{
    struct rs_move *last = rs_nmoves ? &rs_moves[rs_nmoves - 1] : NULL;

    if (last && last->from + last->n == from && last->to + last->n == to)
    {
        last->n += n;
        return;
    }
    if (rs_nmoves == rs_moves_room)
    {
        rs_moves_room = rs_moves_room ? rs_moves_room * 2 : 64;
        rs_moves = realloc (rs_moves, rs_moves_room * sizeof *rs_moves);
        if (rs_moves == NULL)
            rs_give_up (strerror (ENOMEM));
    }
    rs_moves[rs_nmoves++] = (struct rs_move) { from, to, n };
}

/* The new place of BLOCK; for *LEFT blocks from there on it goes on like that. */
static uint64_t
rs_to (uint64_t block, uint64_t *left)
{
    size_t low = 0, high = rs_nmoves;

    while (low < high)
    {
        size_t middle = (low + high) / 2;

        if (rs_moves[middle].from + rs_moves[middle].n <= block)
            low = middle + 1;
        else
            high = middle;
    }
    if (low == rs_nmoves)
        *left = UINT64_MAX;
    else if (block < rs_moves[low].from)
        *left = rs_moves[low].from - block;
    else
    {
        *left = rs_moves[low].from + rs_moves[low].n - block;
        return rs_moves[low].to + (block - rs_moves[low].from);
    }
    return block;
}

static uint64_t
rs_to_one (uint64_t block)
{
    uint64_t left;

    return rs_to (block, &left);
}

/* Free blocks for N in a row; how many there are goes to *GOT, 0 when all is full. */
static uint64_t
rs_room_for (uint64_t n, uint64_t *got)
{
    static uint64_t goal, never = UINT64_MAX;
    uint64_t at = n < never ? xw_find (&rs_w, goal, n) : 0;

    *got = n;
    if (at == 0)
    {
        never = n < never ? n : never;
        at = xw_find (&rs_w, goal, 1);
        if (at == 0 && rs_w.before)
        {   /* only places are left that something else has today */
            rs_w.before = NULL;
            never = UINT64_MAX;
            return rs_room_for (n, got);
        }
        for (*got = at != 0; at && *got < n && !xw_used (&rs_w, at + *got);)
            ++*got;
    }
    goal = at + *got;
    return at;
}

/* Find new places for the blocks of files that cannot stay. */
static uint64_t
rs_plan_moves (void)
{
    struct xf *y = &rs_y;
    uint64_t total = 0, clusters = rs_clusters (&rs_x);
    struct xw_bits go;

    xw_bits_begin (&go, clusters);
    for (size_t p = 0; p < rs_files.n; p++)
        for (uint32_t k = 0; rs_files.part[p] && k < XW_PART; k++)
        {
            unsigned all = rs_files.part[p][k], step = y->group_clusters % 8 ? 1 : 8;

            for (unsigned b = 0; all && b < 8; b += step)
            {   /* eight clusters at a time when they are in one group for sure */
                unsigned files = all & (step == 8 ? 255 : 1u << b), stay = 0;
                uint64_t c = ((uint64_t) p * XW_PART + k) * 8;
                uint32_t g = (uint32_t) ((c + b) / y->group_clusters), at = (uint32_t) ((c + b) % y->group_clusters), n;

                if (files == 0)
                    continue;
                if (g < y->groups)
                {
                    unsigned char *map = xw_block_map (&rs_w, g);

                    stay = step == 8 ? files & ~(unsigned) map[at / 8] : xf_bit (map, at) ? 0 : files;
                    if (stay)
                    {
                        map[at / 8] |= (unsigned char) (step == 8 ? stay : 1u << at % 8);
                        n = (uint32_t) __builtin_popcount (stay);
                        xw_set_count (y, g, GD_FREE_BLOCKS, xf_gd_count (y, g, GD_FREE_BLOCKS) - n);
                        xw_set_free_blocks (y, xw_free_blocks (y) - (uint64_t) n * y->ratio);
                        if (xw_lazy (y))
                            xw_flags (y, g, 0, GF_BLOCK_UNINIT);
                    }
                }
                for (int i = 0; i < 8; i++)
                    if ((files & ~stay) >> i & 1)
                    {
                        xw_bits_set (&go, c + i);
                        total++;
                    }
            }
        }
    if (total && rs_x.ratio > 1)
        rs_give_up ("Contents would have to move, which is not done here with clusters (bigalloc),");
    if (total > xw_free_blocks (y))
        rs_give_up (strerror (ENOSPC));
    for (uint64_t c = 0; c < clusters; c++)
    {
        uint64_t n = 0;

        if (go.part[c / (XW_PART * 8)] == NULL)
        {
            c |= XW_PART * 8 - 1;
            continue;
        }
        while (c + n < clusters && n < 32768 && xw_bits_get (&go, c + n))
            n++;
        for (uint64_t done = 0, got; done < n; done += got)
        {
            uint64_t at = rs_room_for (n - done, &got);

            if (at == 0)
                rs_give_up (strerror (ENOSPC));
            xw_mark_run (&rs_w, at, got, 1);
            rs_add_move (rs_x.first + c + done, at, got);
        }
        if (n)
            c += n - 1;
    }
    xw_bits_free (&go);
    return total;
}

/* Read what the disk holds, not what waits to be written. */
static int
rs_read_old (void *to, size_t n, uint64_t at)
{
    return xf_pread_now (rs_fd, to, n, at);
}

/* With -z even a free block must keep its original bytes until the
   transaction is on disk. */
static int
rs_hold (uint64_t block)
{
    return rs_undo || rs_was_used (block);
}

/* Copy N blocks. What was in use is written over only at the end. */
static void
rs_copy (uint64_t from, uint64_t to, uint64_t n)
{
    enum { SOME = 256 };
    uint32_t bs = rs_x.bs;
    static unsigned char *buffer;

    if (buffer == NULL)
        buffer = xf_alloc ((size_t) SOME * bs);
    for (uint64_t done = 0, some; done < n; done += some)
    {
        int wait = rs_hold (to + done), r;

        for (some = 1; some < SOME && done + some < n && rs_hold (to + done + some) == wait; some++)
            ;
        r = rs_read_old (buffer, (size_t) some * bs, (from + done) * bs);
        if (r == 0)
            r = (wait ? xf_pwrite : xf_pwrite_now) (rs_fd, buffer, (size_t) some * bs, (to + done) * bs);
        rs_check (r);
    }
}

/* Write zeros to N blocks. */
static void
rs_clear (uint64_t at, uint64_t n)
{
    unsigned char *none = xf_alloc (rs_y.bs);

    for (uint64_t i = 0; i < n; i++)
        rs_check ((rs_hold (at + i) ? xf_pwrite : xf_pwrite_now) (rs_fd, none, rs_y.bs, (at + i) * rs_y.bs));
    free (none);
}

/* Tables of inodes: those that move, and new ones. */
static void
rs_move_tables (void)
{
    struct xf *x = &rs_x, *y = &rs_y;

    for (uint32_t g = 0; g < y->groups; g++)
    {
        uint64_t to = xf_gd_block (y, g, GD_TABLE), from = g < x->groups ? xf_gd_block (x, g, GD_TABLE) : 0;

        if (to == from)
            continue;
        if (from == 0 || rs_started (x, g) == 0)
        {   /* the kernel clears it when the group says that it is not in use */
            if (xw_lazy (y))
                xw_flags (y, g, 0, GF_ZEROED);
            else
                rs_clear (to, y->table_blocks);
        }
        else
            rs_copy (from, to, y->table_blocks);
    }
}

/* ---- inodes ---- */

static uint32_t
rs_new_name (uint32_t number)
{
    size_t low = 0, high = rs_nnames;

    while (low < high)
    {
        size_t middle = (low + high) / 2;

        if (rs_names[middle].from < number)
            low = middle + 1;
        else
            high = middle;
    }
    return low < rs_nnames && rs_names[low].from == number ? rs_names[low].to : number;
}

/* Give the inodes behind the new end other numbers. */
static void
rs_rename (void)
{
    struct xf *x = &rs_x, *y = &rs_y;
    unsigned char *map = xf_alloc (x->bs), *inode = xf_alloc (x->inode_size);
    uint32_t to = xf_g32 (x->sb + SB_REV) ? xf_g32 (x->sb + SB_FIRST_INODE) : 11;

    for (uint32_t g = y->groups; g < x->groups; g++)
    {
        rs_check (xf_group_map (x, g, 1, map));
        for (uint32_t i = 0; i < x->group_inodes; i++)
            if (xf_bit (map, i))
            {
                uint32_t number = g * x->group_inodes + i + 1;
                int directory;

                /* The lowest free one: no gap is left in front of it in the table. */
                while (to <= y->inodes && xf_bit (xw_inode_map (&rs_w, (to - 1) / y->group_inodes), (to - 1) % y->group_inodes))
                    to++;
                if (to > y->inodes)
                    rs_give_up (strerror (ENOSPC));
                xh.on = 0;
                rs_check (xf_inode (x, number, inode));
                xh.on = 1;
                if (xf_g32 (inode + 32) & 0x200000)
                    rs_give_up ("An inode with a large attribute would have to move, which is not done here,");
                directory = xf_g16 (inode) >> 12 == 4;
                xw_mark_inode (&rs_w, to, 1, directory);
                if (rs_nnames == rs_names_room)
                {
                    rs_names_room = rs_names_room ? rs_names_room * 2 : 256;
                    rs_names = realloc (rs_names, rs_names_room * sizeof *rs_names);
                    if (rs_names == NULL)
                        rs_give_up (strerror (ENOMEM));
                }
                rs_names[rs_nnames++] = (struct rs_name) { number, to };
            }
    }
    free (map);
    free (inode);
}

struct rs_map
{
    struct xw_runs runs;                /* the extents at their new places */
    uint64_t *nodes;                    /* the blocks of the old map */
    size_t n, room;
    int moved, split;
    uint32_t number;                    /* the new one */
    unsigned char *inode;
};

/* See where the extents below NODE go. */
static void
rs_extents_look (struct rs_map *m, const unsigned char *node, int depth)
{
    for (uint32_t i = 1; i <= xf_g16 (node + 2); i++)
    {
        const unsigned char *e = node + i * 12;

        if (depth)
        {
            uint64_t at = xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32;
            unsigned char *block = xf_alloc (rs_x.bs);

            rs_check (rs_read_old (block, rs_x.bs, at * rs_x.bs));
            m->moved |= rs_to_one (at) != at;
            if (m->n == m->room)
            {
                m->room = m->room ? m->room * 2 : 16;
                m->nodes = realloc (m->nodes, m->room * sizeof *m->nodes);
                if (m->nodes == NULL)
                    rs_give_up (strerror (ENOMEM));
            }
            m->nodes[m->n++] = at;
            rs_extents_look (m, block, depth - 1);
            free (block);
        }
        else
        {
            uint32_t length = xf_g16 (e + 4), empty = length > 32768 ? 32768 : 0, logical = xf_g32 (e);
            uint64_t at = xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;

            length -= empty;
            for (uint64_t left, to; length; length -= (uint32_t) left, at += left, logical += (uint32_t) left)
            {
                to = rs_to (at, &left);
                m->moved |= to != at;
                m->split |= left < length;
                left = left < length ? left : length;
                if (m->runs.n == m->runs.room)
                {
                    m->runs.room = m->runs.room ? m->runs.room * 2 : 16;
                    m->runs.run = realloc (m->runs.run, m->runs.room * sizeof *m->runs.run);
                    if (m->runs.run == NULL)
                        rs_give_up (strerror (ENOMEM));
                }
                m->runs.run[m->runs.n++] = (struct xw_run) { logical, (uint32_t) left + empty, to };
            }
        }
    }
}

/* Put the new places into the extents below NODE. */
static void
rs_extents_set (struct rs_map *m, unsigned char *node, int depth)
{
    for (uint32_t i = 1; i <= xf_g16 (node + 2); i++)
    {
        unsigned char *e = node + i * 12;
        int low = depth ? 4 : 8, high = depth ? 8 : 6;
        uint64_t at = xf_g32 (e + low) | (uint64_t) xf_g16 (e + high) << 32, to = rs_to_one (at);

        if (depth)
        {
            unsigned char *block = xf_alloc (rs_x.bs);

            rs_check (rs_read_old (block, rs_x.bs, at * rs_x.bs));
            rs_extents_set (m, block, depth - 1);
            xw_extent_csum (&rs_y, m->number, m->inode, block);
            xw_block (&rs_w, to, block);
            free (block);
        }
        xf_p32 (e + low, (uint32_t) to);
        xf_p16 (e + high, (uint32_t) (to >> 32));
    }
}

/* The map of a file with extents; whether INODE was changed. */
static int
rs_extents (uint32_t number, unsigned char *inode, int renamed)
{
    struct rs_map m = { .number = number, .inode = inode };
    unsigned char *root = inode + 40;
    int depth = (int) xf_g16 (root + 6), change;

    rs_extents_look (&m, root, depth);
    change = m.moved || (renamed && depth);
    if (m.moved && m.split)
    {
        uint64_t goal = m.runs.n ? m.runs.run[0].at : rs_y.first, nodes = 0, sectors;
        unsigned unit = xf_g32 (inode + 32) & 0x40000 ? rs_x.bs : 512;

        for (size_t i = 0; i < m.n; i++)
            xw_mark (&rs_w, rs_to_one (m.nodes[i]), 0);
        if (rs_w.before)
        {   /* rather free blocks, but the old ones of the map will do */
            uint64_t want = m.runs.n / ((rs_x.bs - 12) / 12) * 2 + 8, seen = 0;

            for (uint64_t at = xw_find (&rs_w, goal, 1); at && seen < want; seen++)
            {
                uint64_t next = xw_find (&rs_w, at + 1, 1);

                if (next <= at)
                    break;
                at = next;
            }
            if (seen < want)
                rs_w.before = NULL;
        }
        nodes = xw_map_extents (&rs_w, number, inode, &m.runs, goal);
        rs_check (rs_w.error);
        if (nodes != m.n && rs_y.ro_compat & FR_QUOTA)
            rs_give_up ("The space that a file takes would change, and with it the quota, which is not done here,");
        sectors = xf_g32 (inode + 28) | (uint64_t) xf_g16 (inode + 116) << 32;
        sectors += (nodes - m.n) * (rs_x.bs / unit);
        xf_p32 (inode + 28, (uint32_t) sectors);
        xf_p16 (inode + 116, (uint32_t) (sectors >> 32));
    }
    else if (change)
        rs_extents_set (&m, root, depth);
    free (m.runs.run);
    free (m.nodes);
    return change;
}

/* The new place of a block of a map, or of contents at LEVEL 0. */
static uint64_t
rs_indirect (uint64_t at, int level)
{
    uint64_t to = at ? rs_to_one (at) : 0;
    unsigned char *block;
    int change = to != at;

    if (at == 0 || level == 0)
        return to;
    block = xf_alloc (rs_x.bs);
    rs_check (rs_read_old (block, rs_x.bs, at * rs_x.bs));
    for (uint32_t i = 0; i < rs_x.bs / 4; i++)
    {
        uint32_t was = xf_g32 (block + i * 4), now = was ? (uint32_t) rs_indirect (was, level - 1) : 0;

        if (was != now)
        {
            xf_p32 (block + i * 4, now);
            change = 1;
        }
    }
    if (change)
        xw_block (&rs_w, to, block);
    free (block);
    return to;
}

/* Checksums of what belongs to an inode and depends on numbers and places. */
static void
rs_sums (uint32_t number, unsigned char *inode, int kind)
{
    struct xg_sums s = { .w = &rs_w, .had = 1, .number = number, .inode = inode, .kind = kind };

    if (!(rs_y.ro_compat & FR_CSUM))
        return;
    s.indexed = kind == 1 && xf_g32 (inode + 32) & 0x1000 && rs_y.compat & FC_DIR_INDEX;
    rs_check (xg_walk (&rs_y, inode, xg_sum_block, &s));
}

/* Bring one inode of the old filesystem over; it was read already. */
static void
rs_inode (uint32_t was, unsigned char *inode)
{
    uint32_t number = rs_new_name (was), type = xf_g16 (inode) >> 12;
    uint64_t at = rs_attributes_at (&rs_x, inode), to;
    int change = number != was;

    if (was == 7)
        return;                         /* made anew */
    if (xf_g16 (inode + 26) && xg_mapped (&rs_x, inode))
    {
        if (xf_g32 (inode + 32) & 0x80000)
            change |= rs_extents (number, inode, number != was);
        else if (rs_nmoves)
            for (int i = 0; i < 15; i++)
            {
                uint32_t block = xf_g32 (inode + 40 + i * 4), now = (uint32_t) rs_indirect (block, i < 12 ? 0 : i - 11);

                if (block != now)
                {
                    xf_p32 (inode + 40 + i * 4, now);
                    change = 1;
                }
            }
    }
    if (at && (to = rs_to_one (at)) != at)
    {
        struct xg_sums s = { .w = &rs_w, .number = number, .inode = inode };

        xf_p32 (inode + 104, (uint32_t) to);
        if (rs_x.incompat & FI_64BIT)
            xf_p16 (inode + 118, (uint32_t) (to >> 32));
        change = 1;
        rs_check (xg_sum_attributes (&s));
    }
    if (!change)
        return;
    xw_put_inode (&rs_w, number, inode);
    rs_check (rs_w.error);
    if (number != was && type == 4)
        rs_sums (number, inode, 1);
    if (rs_x.compat & FC_ORPHAN_FILE && was == xf_g32 (rs_x.sb + SB_ORPHAN_FILE))
    {
        xf_p32 (rs_y.sb + SB_ORPHAN_FILE, number);
        rs_sums (number, inode, 2);
    }
    if (was == xf_g32 (rs_x.sb + SB_JOURNAL_INODE) && rs_x.compat & FC_HAS_JOURNAL && rs_x.sb[SB_JOURNAL_BACKUP] == 1)
    {   /* the superblock knows where the journal is, too */
        memcpy (rs_y.sb + SB_JOURNAL_BLOCKS, inode + 40, 60);
        memcpy (rs_y.sb + SB_JOURNAL_BLOCKS + 60, inode + 108, 4);
        memcpy (rs_y.sb + SB_JOURNAL_BLOCKS + 64, inode + 4, 4);
    }
}

/* ---- progress ---- */

static void
rs_pass (int pass, uint64_t most)
{
    static const char *const names[] = { "", "Extending the inode table", "Relocating blocks", "Scanning inode table", "Updating inode references" };

    if (rs.progress)
    {
        printf ("Begin pass %d (max = %llu)\n%-30s", pass, (unsigned long long) most, names[pass]);
        for (int i = 0; i < 40; i++)
            putchar ('-');
        for (int i = 0; i < 40; i++)
            putchar ('\b');
        fflush (stdout);
    }
}

static void
rs_pass_at (uint64_t done, uint64_t most)
{
    static int marks;
    int now = most ? (int) (done * 40 / most) : 40;

    if (!rs.progress)
        return;
    for (; marks < now; marks++)
        putchar ('X');
    if (done >= most)
    {
        putchar ('\n');
        marks = 0;
    }
    fflush (stdout);
}

static void
rs_all_inodes (int pass)
{
    struct xf *x = &rs_x;
    size_t size = (size_t) x->group_inodes * x->inode_size;
    unsigned char *table = xf_alloc (size), *map = xf_alloc (x->bs);

    if (pass)
        rs_pass (3, x->groups);
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint32_t n = rs_started (x, g);

        if (n)
        {
            xh.on = 0;
            rs_check (xf_group_map (x, g, 1, map));
            xh.on = 1;
            rs_check (rs_read_old (table, (size_t) n * x->inode_size, xf_gd_block (x, g, GD_TABLE) * x->bs));
        }
        for (uint32_t i = 0; i < n; i++)
            if (xf_bit (map, i))
                rs_inode (g * x->group_inodes + i + 1, table + (size_t) i * x->inode_size);
        if (pass)
            rs_pass_at (g + 1, x->groups);
    }
    free (table);
    free (map);
}

/* ---- names ---- */

struct rs_folder { int change; };

/* The inode that a name for WAS leads to now. A name for an inode that was free
   would come to lead to a file that got this number. */
static uint32_t
rs_name_to (uint32_t was)
{
    uint32_t now = was ? rs_new_name (was) : 0;
    size_t low = 0, high = rs_nnames;

    if (now != was || was == 0)
        return now;
    while (low < high)
    {   /* the new numbers stand in order, too */
        size_t middle = (low + high) / 2;

        if (rs_names[middle].to < was)
            low = middle + 1;
        else
            high = middle;
    }
    if (was > rs_y.inodes || (low < rs_nnames && rs_names[low].to == was)
        || !xf_bit (xw_inode_map (&rs_w, (was - 1) / rs_y.group_inodes), (was - 1) % rs_y.group_inodes))
        rs_damaged ("a name leads to an inode that is not in use");
    return now;
}

/* Put new numbers into a block of a directory. */
static int
rs_folder_block (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct rs_folder *f = data;
    uint32_t bs = rs_y.bs;

    (void) logical, (void) block;
    if (kind != XG_DATA)
        return 0;
    for (uint32_t i = 0; i < count; i++)
    {
        unsigned char *b = xf_alloc (bs);
        int r = xf_read (&rs_y, at + i, b), change = 0;

        for (size_t e = 0; r == 0 && e + 8 <= bs;)
        {
            uint32_t n = xf_g16 (b + e + 4), was = xf_g32 (b + e), now = rs_name_to (was);

            if (n == 0 || n == 65535)
                n = bs > 65535 ? bs : n;
            if (n < 8 || n % 4 || e + n > bs)
                r = EUCLEAN;
            else if (was != now)
            {
                xf_p32 (b + e, now);
                change = 1;
            }
            e += n;
        }
        if (r == 0 && change)
        {
            xw_block (&rs_w, at + i, b);
            f->change = 1;
        }
        free (b);
        if (r)
            return r < 0 ? EIO : r;
    }
    return rs_w.error;
}

/* The same for N bytes of entries that stand in an inode. */
static int
rs_folder_part (unsigned char *b, size_t n)
{
    int change = 0;

    for (size_t e = 0; e + 8 <= n;)
    {
        uint32_t length = xf_g16 (b + e + 4), was = xf_g32 (b + e), now = rs_name_to (was);

        if (length < 8 || length % 4 || e + length > n)
            rs_check (EUCLEAN);
        if (was != now)
        {
            xf_p32 (b + e, now);
            change = 1;
        }
        e += length;
    }
    return change;
}

/* A directory that has its entries in the inode: the parent, then what fits,
   then the rest in an attribute. */
static int
rs_folder_inside (unsigned char *inode)
{
    uint32_t extra = xf_g16 (inode + 128), size = rs_y.inode_size, parent = xf_g32 (inode + 40), now = rs_name_to (parent);
    unsigned char *base = inode + 128 + extra + 4, *end = inode + size;
    int change = parent != now;

    xf_p32 (inode + 40, now);
    change |= rs_folder_part (inode + 44, 56);
    if (extra < 4 || extra % 4 || 128 + extra + 8 > size || xf_g32 (base - 4) != 0xEA020000)
        return change;
    for (unsigned char *e = base; end - e >= 16 && xf_g32 (e);)
    {
        uint32_t at = xf_g16 (e + 2), n = xf_g32 (e + 8), step = (16u + e[0] + 3) & ~3u;

        if (step > end - e)
            rs_check (EUCLEAN);
        if (e[0] == 4 && e[1] == 7 && memcmp (e + 16, "data", 4) == 0 && n)
        {
            if (xf_g32 (e + 4) || at > end - base || n > end - base - at)
                rs_check (EUCLEAN);
            if (rs_folder_part (base + at, n))
            {
                xf_p32 (e + 12, 0);     /* no hash is needed here */
                change = 1;
            }
        }
        e += step;
    }
    return change;
}

static void
rs_all_folders (void)
{
    struct xf *y = &rs_y;
    unsigned char *inode = xf_alloc (y->inode_size);

    rs_pass (4, y->groups);
    for (uint32_t g = 0; g < y->groups; g++)
    {
        for (uint32_t i = 0; i < y->group_inodes; i++)
        {
            struct rs_folder f = { 0 };
            uint32_t number = g * y->group_inodes + i + 1;

            if (!xf_bit (xw_inode_map (&rs_w, g), i))
                continue;
            rs_check (xf_inode (y, number, inode));
            if (xf_g16 (inode) >> 12 != 4 || xf_g16 (inode + 26) == 0)
                continue;
            if (xf_g32 (inode + 32) & 0x10000000)
            {
                if (rs_folder_inside (inode))
                    xw_put_inode (&rs_w, number, inode);
                rs_check (rs_w.error);
                continue;
            }
            rs_check (xg_walk (y, inode, rs_folder_block, &f));
            if (f.change)
                rs_sums (number, inode, 1);
        }
        rs_pass_at (g + 1, y->groups);
    }
    free (inode);
}

/* ---- the end ---- */

/* First what is new and does not touch anything, then the inodes, then the
   rest: names and bitmaps follow what they speak of. */
static int
rs_stage (uint64_t block)
{
    return !rs_was_used (block) ? 0 : block < rs_y.blocks && xw_bits_get (&rs_tables, block) ? 1 : 2;
}

static int
rs_sync (void)
{
    return fsync (rs_fd) < 0 && errno != EINVAL ? errno : 0;
}

/* The primary superblock in the undo header must describe the completed
   resize, before rs_write_out temporarily marks it dirty. */
static void
rs_save (uint64_t keep, uint64_t end)
{
    int r = undo_save_range (rs_fd, rs_undo, 0, keep, end);
    if (r)
        rs_die ("%s while writing undo file %s", strerror (r), rs_undo);
}

static void
rs_unchanged (void)
{
    if (rs_undo)
    {
        xh_begin (rs_x.bs);
        rs_save (UINT64_MAX, 0);
    }
    rs_exit (0);
}

/* Write all that waits. While that lasts the superblock says that the
   filesystem has to be checked. */
static int
rs_write_out (void)
{
    unsigned char now[1024], last[1024];
    int r = xf_pread (rs_fd, last, sizeof last, 1024);

    if (r == 0)
        r = rs_sync ();
    if (r)
        return r;
    rs_late = 1;
    r = rs_read_old (now, sizeof now, 1024);
    if (r == 0)
    {
        xf_p16 (now + SB_STATE, xf_g16 (now + SB_STATE) & ~1u);
        if (rs_x.ro_compat & FR_CSUM)
            xf_p32 (now + SB_CSUM, xf_super_csum (now));
        r = xf_pwrite_now (rs_fd, now, sizeof now, 1024);
    }
    if (r == 0)
        r = rs_sync ();
    memcpy (now, last, sizeof now);
    xf_p16 (now + SB_STATE, xf_g16 (now + SB_STATE) & ~1u);
    if (rs_y.ro_compat & FR_CSUM)
        xf_p32 (now + SB_CSUM, xf_super_csum (now));
    if (r == 0)
        r = xf_pwrite (rs_fd, now, sizeof now, 1024);
    xh_stage = rs_stage;
    if (r == 0)
        r = xh_release (rs_fd);
    if (r == 0)
        r = rs_sync ();
    if (r == 0)
        r = xf_pwrite_now (rs_fd, last, sizeof last, 1024);
    return r ? r : rs_sync ();
}

static void
rs_signals (void (*how) (int))
{
    signal (SIGINT, how);
    signal (SIGTERM, how);
    signal (SIGHUP, how);
    signal (SIGPIPE, how);
}

/* Bring the filesystem to the shape of rs_y. */
static void
rs_resize (uint64_t length)
{
    struct xf *x = &rs_x, *y = &rs_y, z;
    uint64_t moved;
    const char *wrong;
    struct xw_bits files, claimed;
    int r;

    r = rs_look_at (x, &rs_files, &rs_used, &wrong);
    if (r == EUCLEAN)
        rs_damaged (wrong ? wrong : "a map of blocks is damaged");
    rs_check (r);
    if (rs_regular && length * x->bs > rs_length)
    {
        rs_longer = 1;
        if (ftruncate (rs_fd, (off_t) (length * x->bs)) < 0)
            rs_give_up (strerror (errno));
    }
    xh_begin (x->bs);
    rs_groups ();
    if (y->compat & FC_RESIZE_INODE)
    {
        if (rs_dind && rs_can_stay (rs_dind, 1))
            rs_w.resize_at = rs_dind;
        if (xw_find (&rs_w, 0, 1) == 0)
            rs_w.before = NULL;
        if (rs_w.resize_at == 0 && xw_find (&rs_w, 0, 1) == 0)
            rs_give_up (strerror (ENOSPC));
        rs_move_tables ();
        xw_make_resize (&rs_w);
    }
    else
        rs_move_tables ();
    moved = rs_plan_moves ();
    if (y->groups < x->groups)
        rs_rename ();
    if (moved)
        rs_pass (2, moved);
    for (size_t i = 0; i < rs_nmoves; i++)
        rs_copy (rs_moves[i].from, rs_moves[i].to, rs_moves[i].n);
    if (moved)
        rs_pass_at (moved, moved);
    if (moved || rs_nnames)
        rs_all_inodes (1);
    if (rs_nnames)
        rs_all_folders ();
    if (y->incompat & FI_MMP)
        xf_p64 (y->sb + SB_MMP_BLOCK, rs_to_one (xf_g64 (x->sb + SB_MMP_BLOCK)));
    if (y->ro_compat & (FR_QUOTA | FR_PROJECT))
        xf_p32 (y->sb + SB_PROJECT_QUOTA, xf_g32 (y->sb + SB_PROJECT_QUOTA) ? rs_new_name (xf_g32 (y->sb + SB_PROJECT_QUOTA)) : 0);
    if (xw_lazy (y))
        for (uint32_t g = 0; g < y->groups; g++)
        {   /* a whole group without anything needs no bitmap, except for the last one */
            int none = g + 1 < y->groups && xf_gd_count (y, g, GD_FREE_BLOCKS) == y->group_clusters
                && xf_gd_count (y, g, GD_FREE_INODES) == y->group_inodes;

            xw_flags (y, g, none ? GF_BLOCK_UNINIT : 0, none ? 0 : GF_BLOCK_UNINIT);
        }
    xf_p32 (y->sb + SB_OVERHEAD, 0);
    xf_p32 (y->sb + SB_WTIME, (uint32_t) rs_w.now);
    y->sb[SB_WTIME_HI] = (unsigned char) ((uint64_t) rs_w.now >> 32);
    rs_check (rs_w.error);
    rs_check (xw_write_groups (&rs_w));
    if (xf_g64 (y->sb + SB_KBYTES))
        xf_p64 (y->sb + SB_KBYTES, xf_g64 (y->sb + SB_KBYTES) + rs_w.wrote / 1024);
    rs_check (xw_write_supers (&rs_w));

    /* Read it all again, as it will be. */
    xf_opened = rs_fd;
    wrong = xf_open (&z, rs_device, XF_WRITE, 0, 0, NULL);
    if (wrong == NULL && z.blocks != y->blocks)
        wrong = "the size is not the wanted one";
    if (wrong == NULL)
    {
        r = rs_look_at (&z, &files, &claimed, &wrong);
        xw_bits_free (&files);
        xw_bits_free (&claimed);
        if (r && wrong == NULL)
            wrong = rs_why (r);
        xf_close (&z);
    }
    if (wrong)
    {
        fflush (stdout);
        fprintf (stderr, "%s: the result would not be in order: %s\n", rs_program, wrong);
        rs_give_up ("Internal error");
    }
    xw_bits_begin (&rs_tables, y->blocks);
    for (uint32_t g = 0; g < y->groups; g++)
        for (uint32_t i = 0; i < y->table_blocks; i++)
            xw_bits_set (&rs_tables, xf_gd_block (y, g, GD_TABLE) + i);
    rs_signals (SIG_IGN);
    if (rs_undo)
    {
        if (rs_regular && !rs.wide && !rs.narrow && length * x->bs < rs_length)
            rs_save (length, rs_length / x->bs);
        else
            rs_save (UINT64_MAX, 0);
        rs_check (xh_reserve (rs_fd));
    }
    r = rs_write_out ();
    if (r)
        rs_give_up (rs_why (r));
    if (rs_locked)
    {
        rs_mmp.block = xf_g64 (y->sb + SB_MMP_BLOCK);
        rs_locked = 0;
        rs_check (xc_mmp_end (y, &rs_mmp, rs_device));
    }
}

/* ---- a mounted filesystem ---- */

static void
rs_mounted (const char *where, uint64_t blocks)
{
    struct xf *x = &rs_x;
    uint64_t groups = (blocks - x->first + x->group_blocks - 1) / x->group_blocks;
    int fd;

    if (x->compat & FC_SPARSE2)
        rs_die ("kernel does not support online resize with sparse_super2");
    printf ("Filesystem at %s is mounted on %s; on-line resizing required\n", rs_device, where);
    if (blocks < x->blocks)
    {
        fprintf (stderr, "%s: On-line shrinking not supported\n", rs_program);
        rs_exit (1);
    }
    printf ("old_desc_blocks = %lu, new_desc_blocks = %lu\n", (unsigned long) x->desc_blocks,
            (unsigned long) ((groups * x->desc_size + x->bs - 1) / x->bs));
    fflush (stdout);
    fd = open (where, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        rs_die ("%s while trying to open mountpoint %s", strerror (errno), where);
    if (ioctl (fd, RS_RESIZE, &blocks) < 0)
    {
        if (errno == EPERM || errno == EACCES)
            rs_die ("Permission denied to resize filesystem");
        if (errno == ENOTTY || errno == EOPNOTSUPP)
            rs_die ("Kernel does not support online resizing");
        rs_give_up (strerror (errno));
    }
    close (fd);
}

/* ---- the start ---- */

static uint64_t
rs_room (void)
{
    uint64_t bytes = 0;

    if (rs_regular)
        return rs_length;
    if (ioctl (rs_fd, BLKGETSIZE64, &bytes) == 0)
        return bytes;
    return (uint64_t) lseek (rs_fd, 0, SEEK_END);
}

static void __attribute__ ((noreturn))
rs_check_first (void)
{
    fflush (stdout);
    fprintf (stderr, "Please run 'e2fsck -f %s' first.\n\n", rs_device);
    rs_exit (1);
}

static void
rs_open (int write)
{
    struct stat st;
    const char *wrong;

    rs_fd = open (rs_device, (write ? O_RDWR | O_EXCL : O_RDONLY) | O_CLOEXEC);
    if (rs_fd < 0 || fstat (rs_fd, &st) < 0)
    {
        fprintf (stderr, "open: %s while opening %s\n", strerror (errno), rs_device);
        rs_exit (1);
    }
    if (S_ISDIR (st.st_mode))
    {
        fprintf (stderr, "open: %s while opening %s\n", strerror (EISDIR), rs_device);
        rs_exit (1);
    }
    rs_regular = S_ISREG (st.st_mode);
    rs_length = (uint64_t) st.st_size;
    xf_opened = rs_fd;
    wrong = xf_open (&rs_x, rs_device, XF_WRITE, 0, 0, NULL);
    if (wrong == NULL && write && S_ISBLK (st.st_mode))
    {
        int protected = 0;

        if (ioctl (rs_fd, BLKROGET, &protected) == 0 && protected)
            wrong = strerror (EPERM);
    }
    if (wrong)
    {
        if (strstr (wrong, "journal device"))
            wrong = "Filesystem has unsupported feature(s)";
        fprintf (stderr, "%s: %s while trying to open %s\n", rs_program, wrong, rs_device);
        puts ("Couldn't find valid filesystem superblock.");
        rs_exit (1);
    }
    close (rs_x.fd);
    rs_x.fd = rs_fd;
}

static void
rs_main (int argc, char **argv)
{
    struct xf *x = &rs_x;
    WORD_LIST *words = NULL;
    bos_getopt g;
    const char *name = strrchr (argv[0], '/') ? strrchr (argv[0], '/') + 1 : argv[0], *wrong, *text;
    char where[4096];
    uint64_t least, blocks, length, room;
    int c, use, explicit;

    bos_pipe_as_given ();
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    rs_program = name;
    fprintf (stderr, "resize2fs " XF_VERSION "\n");
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, rs_program, "d:fFhMPpS:bsz:", NULL, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'f': rs.force = 1; break;
        case 'F': break;                /* only of use for measurements */
        case 'M': rs.least = 1; break;
        case 'P': rs.show = 1; break;
        case 'p': rs.progress = 1; break;
        case 'd': rs.debug = (unsigned) atoi (g.optarg); break;
        case 'b': rs.wide = 1; break;
        case 's': rs.narrow = 1; break;
        case 'S': break;                /* tables are not spread over the disks of an array */
        case 'z': rs_undo = g.optarg; break;
        default: rs_usage ();
        }
    if (g.noperands < 1 || g.noperands > 2)
        rs_usage ();
    if (rs.wide && rs.narrow)
    {
        fprintf (stderr, "Cannot set and unset 64bit feature.\n");
        rs_exit (1);
    }
    rs_device = g.operands[0];
    text = g.noperands > 1 ? g.operands[1] : NULL;
    use = xm_use (rs_device, where, sizeof where);
    rs_open (!rs.show && !(use & XM_MOUNTED));
    if (rs_undo)
    {
        if ((use & (XM_MOUNTED | XM_BUSY | XM_SWAP)) || (x->incompat & FI_MMP))
            rs_die ("an undo file requires an unmounted filesystem without MMP");
        rs_undo = undo_name (rs_undo, rs_program, rs_device);
    }
    if (!(use & XM_MOUNTED))
    {
        uint32_t state = xf_g16 (x->sb + SB_STATE);

        if (!rs.force && (!(state & 1) || state & 2 || xf_time (x->sb, SB_LASTCHECK, SB_LASTCHECK_HI) < xf_time (x->sb, SB_MTIME, SB_MTIME_HI)
                          || x->incompat & FI_RECOVER || xf_g32 (x->sb + SB_LAST_ORPHAN)))
            rs_check_first ();
    }
    least = rs_least ();
    if (rs.show)
    {
        printf ("Estimated minimum size of the filesystem: %llu\n", (unsigned long long) least);
        rs_unchanged ();
    }
    explicit = text && !rs.least && !rs.wide && !rs.narrow;
    room = rs_room () / x->bs;
    if (rs.least)
        blocks = least;
    else if (explicit)
    {
        if (rs_size (text, &blocks))
            rs_die ("Invalid new size: %s\n", text);
    }
    else if (rs.wide || rs.narrow)
        blocks = x->blocks;
    else
        blocks = room - (x->bs < 4096 ? room % (4096 / x->bs) : 0);
    if (blocks > INT64_MAX / x->bs || (!(x->incompat & FI_64BIT) && blocks > UINT32_MAX))
        rs_die ("New size too large to be expressed in 32 bits\n");
    if (blocks <= x->first)
        rs_die ("New size smaller than minimum (%llu)\n", (unsigned long long) least);
    length = blocks;
    wrong = rs_shape (blocks);
    if (wrong)
        rs_die ("%s\n", wrong);
    if (!rs.force && blocks < least)
        rs_die ("New size smaller than minimum (%llu)\n", (unsigned long long) least);
    blocks = rs_y.blocks;
    if (!rs_regular && length > room)
    {
        fflush (stdout);
        fprintf (stderr, "The containing partition (or device) is only %llu (%uk) blocks.\nYou requested a new size of %llu blocks.\n\n",
                 (unsigned long long) room, x->bs / 1024, (unsigned long long) length);
        rs_exit (1);
    }
    if (rs.wide || rs.narrow)
    {
        if (use & XM_MOUNTED)
        {
            fprintf (stderr, "Cannot change the 64bit feature while the filesystem is mounted.\n");
            rs_exit (1);
        }
        if (rs.wide && !(x->incompat & FI_EXTENTS))
        {
            fprintf (stderr, "Please enable the extents feature with tune2fs before enabling the 64bit feature.\n");
            rs_exit (1);
        }
        if (x->blocks > UINT32_MAX)
        {
            fprintf (stderr, "Cannot change the 64bit feature on a filesystem that is larger than 2^32 blocks.\n");
            rs_exit (1);
        }
        if (rs.wide ? x->desc_size >= 64 : x->desc_size < 64)
        {
            fprintf (stderr, "The filesystem is already %d-bit.\n", rs.wide ? 64 : 32);
            rs_unchanged ();
        }
    }
    else if (length == x->blocks || blocks == x->blocks)
    {
        fprintf (stderr, "The filesystem is already %llu (%uk) blocks long.  Nothing to do!\n\n", (unsigned long long) x->blocks, x->bs / 1024);
        rs_unchanged ();
    }
    if (rs_undo && rs_regular && !rs.wide && !rs.narrow && length * x->bs < rs_length
        && rs_length != x->blocks * x->bs)
        rs_die ("cannot save an image with trailing data before truncation");
    if (blocks < x->blocks && x->compat & 0x800)
    {
        fprintf (stderr, "Cannot shrink this filesystem because it has the stable_inodes feature flag.\n");
        rs_exit (1);
    }
    if (use & XM_MOUNTED)
        rs_mounted (where, length);
    else
    {
        if (x->ratio > 1 && !rs.force)
        {
            fprintf (stderr, "\nResizing bigalloc file systems has not been fully tested.  Proceed at\n"
                     "your own risk!  Use the force option if you want to go ahead anyway.\n\n");
            rs_exit (1);
        }
        if (x->incompat & FI_RECOVER || xf_g32 (x->sb + SB_LAST_ORPHAN) || x->ro_compat & FR_ORPHANS)
            rs_check_first ();          /* also with -f: what is in the journal would be lost,
                                           and the orphan file has the old numbers of inodes */
        if ((wrong = xc_mmp_begin (x, &rs_mmp, rs_device)))
            rs_die ("%s while trying to open %s", wrong, rs_device);
        rs_locked = rs_mmp.data != NULL;
        if (rs.wide || rs.narrow)
            printf ("Converting the filesystem to %d-bit.\n", rs.wide ? 64 : 32);
        else
            printf ("Resizing the filesystem on %s to %llu (%uk) blocks.\n", rs_device, (unsigned long long) blocks, x->bs / 1024);
        fflush (stdout);
        rs_resize (length);
        if (rs_regular && !rs.wide && !rs.narrow && length * x->bs != rs_length)
        {
            if (ftruncate (rs_fd, (off_t) (length * x->bs)) < 0)
                rs_die ("%s while trying to truncate %s", strerror (errno), rs_device);
            if (rs_undo)
                rs_check (rs_sync ());
        }
    }
    printf ("The filesystem on %s is now %llu (%uk) blocks long.\n\n", rs_device, (unsigned long long) blocks, x->bs / 1024);
    rs_locked = 0;
    rs_exit (0);
}

int
resize2fs_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("resize2fs"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, rs_main);
}

char *resize2fs_doc[] = {
    "Make the ext2, ext3 or ext4 filesystem on DEVICE, which may be an image file,",
    "larger or smaller. Without SIZE it fills the device.",
    "",
    "SIZE counts blocks of the filesystem, or with a unit after it: s (512 bytes),",
    "K, M, G or T. A mounted filesystem can only become larger.",
    "",
    "  -M          make it as small as its contents allow",
    "  -P          only show how small that is, as an estimate",
    "  -p          show progress",
    "  -f          go on where it would stop otherwise",
    "  -b, -s      switch the 64bit feature on or off; the size stays",
    "  -d FLAGS    show more; 32: how the smallest size is found",
    "  -F, -S N    accepted, without effect",
    "  -z FILE     save original blocks for e2undo in a new file, offline only",
    "              include the discarded end of an image when shrinking",
    "",
    "The filesystem must have been checked with e2fsck -f before. Make the partition",
    "larger before the filesystem, and smaller only after it.",
    "",
    "Exit Status:",
    "0, or 1 when something was wrong.",
    (char *) NULL
};

struct builtin resize2fs_struct = {
    "resize2fs", resize2fs_builtin, BUILTIN_ENABLED, resize2fs_doc, "resize2fs [OPTION]... DEVICE [SIZE]", 0
};
