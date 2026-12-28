/* SPDX-License-Identifier: MIT */
/* ext-make.h: change what an ext2, ext3 or ext4 filesystem holds: give out
   blocks and inodes, write inodes, directories, the journal, the file of
   orphans and the inode for growing. Works on a struct xf (ext-fs.h) with its
   descriptors in memory; xw_finish writes bitmaps, descriptors and superblocks.
   Written from the description of the format and observed output.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASH_OS_EXT_MAKE_H
#define BASH_OS_EXT_MAKE_H

#include "ext-fs.h"
#include "free-list.h"
#include "byte-order.h"

/* Bits for very many clusters: parts without any take no memory. */
enum { XW_PART = 4096 };                /* bytes */
struct xw_bits { unsigned char **part; size_t n; };

static void XF_UNUSED
xw_bits_begin (struct xw_bits *b, uint64_t count)
{
    b->n = (size_t) (count / (XW_PART * 8) + 1);
    b->part = xf_alloc (b->n * sizeof *b->part);
}

static void XF_UNUSED
xw_bits_free (struct xw_bits *b)
{
    bos_free_list (b->part, b->n);
    b->part = NULL;
    b->n = 0;
}

static int XF_UNUSED
xw_bits_get (const struct xw_bits *b, uint64_t i)
{
    const unsigned char *part = i / (XW_PART * 8) < b->n ? b->part[i / (XW_PART * 8)] : NULL;

    return part ? part[i / 8 % XW_PART] >> (i & 7) & 1 : 0;
}

static void XF_UNUSED
xw_bits_set (struct xw_bits *b, uint64_t i)
{
    unsigned char **part = b->part + i / (XW_PART * 8);

    if (*part == NULL)
        *part = xf_alloc (XW_PART);
    (*part)[i / 8 % XW_PART] |= (unsigned char) (1u << (i & 7));
}

struct xw
{
    uint64_t resize_at;         /* a free block for the map of the resize inode; 0: any */
    struct xf *x;
    unsigned char **block_maps, **inode_maps;   /* by group; NULL: not looked at */
    unsigned char *changed;             /* by group: 1 blocks, 2 inodes */
    int error;                          /* the first one */
    uint64_t wrote;                     /* bytes */
    time_t now;
    uint64_t base;                      /* where the filesystem begins, in bytes */
    uint64_t leaf;                      /* a block taken already for the next leaf of extents */
    unsigned char *also;                /* by cluster: in use, whatever the bitmaps say; or NULL */
    const unsigned char *late;          /* by cluster: taken only when nothing else is free; or NULL */
    int only_also;                      /* and what is not there is free, whatever the bitmaps say */
    const struct xw_bits *before;       /* the same, but never changed here; or NULL */
    struct xw_bits again;               /* of those: given back, so that they may be taken again */
    /* Gives a map that was not looked at, in place of the disk. No block is in use then
       in groups without a map, and maps are given back when they are written. */
    void (*load) (uint32_t group, int inodes, unsigned char *map);
    int first;                          /* leave the copies of the superblock and descriptors alone */
};

/* A piece of a file on the disk. */
struct xw_run { uint32_t logical; uint32_t count; uint64_t at; };
struct xw_runs { struct xw_run *run; size_t n, room; };

/* The time that goes into the filesystem. */
static time_t XF_UNUSED
xw_time (void)
{
    static const char *const names[] = { "E2FSPROGS_FAKE_TIME", "SOURCE_DATE_EPOCH" };

    for (int i = 0; i < 2; i++)
    {
        const char *text = getenv (names[i]);
        char *end;
        long long n;

        if (text && *text && (n = strtoll (text, &end, 0), *end == '\0'))
            return (time_t) n;
    }
    return time (NULL);
}

static void
xw_init (struct xw *w, struct xf *x)
{
    memset (w, 0, sizeof *w);
    w->x = x;
    w->block_maps = xf_alloc (x->groups * sizeof *w->block_maps);
    w->inode_maps = xf_alloc (x->groups * sizeof *w->inode_maps);
    w->changed = xf_alloc (x->groups);
    w->now = xw_time ();
}

static void XF_UNUSED
xw_free (struct xw *w)
{
    for (uint32_t g = 0; w->block_maps && g < w->x->groups; g++)
    {
        free (w->block_maps[g]);
        free (w->inode_maps[g]);
    }
    free (w->block_maps);
    free (w->inode_maps);
    free (w->changed);
    memset (w, 0, sizeof *w);
}

static void
xw_bytes (struct xw *w, const void *data, size_t n, uint64_t at)
{
    int r = xf_pwrite (w->x->fd, data, n, w->base + at);

    if (r && !w->error)
        w->error = r;
    w->wrote += n;
}

static void
xw_block (struct xw *w, uint64_t block, const void *data)
{
    xw_bytes (w, data, w->x->bs, block * w->x->bs);
}

/* ---- descriptors ---- */

static void
xw_set_block (struct xf *x, uint32_t group, int field, uint64_t block)
{
    unsigned char *d = xf_gd (x, group);

    xf_p32 (d + field, (uint32_t) block);
    if (x->desc_size >= 64)
        xf_p32 (d + 32 + field, (uint32_t) (block >> 32));
}

static void
xw_set_count (struct xf *x, uint32_t group, int field, uint32_t n)
{
    static const unsigned char high[] = { [GD_FREE_BLOCKS] = 44, [GD_FREE_INODES] = 46, [GD_DIRS] = 48,
        [GD_BLOCK_CSUM] = 56, [GD_INODE_CSUM] = 58, [GD_UNUSED] = 50 };
    unsigned char *d = xf_gd (x, group);

    xf_p16 (d + field, n);
    if (x->desc_size >= 64)
        xf_p16 (d + high[field], n >> 16);
}

static int
xw_lazy (const struct xf *x)
{
    return (x->ro_compat & (FR_CSUM | FR_GDT_CSUM)) != 0;
}

static void
xw_flags (struct xf *x, uint32_t group, uint32_t set, uint32_t clear)
{
    unsigned char *d = xf_gd (x, group);

    xf_p16 (d + GD_FLAGS, (xf_g16 (d + GD_FLAGS) | set) & ~clear);
}

static uint64_t
xw_free_blocks (const struct xf *x)
{
    return xf_g32 (x->sb + SB_FREE_BLOCKS) | (x->incompat & FI_64BIT ? (uint64_t) xf_g32 (x->sb + SB_FREE_BLOCKS_HI) << 32 : 0);
}

static void
xw_set_free_blocks (struct xf *x, uint64_t n)
{
    xf_p32 (x->sb + SB_FREE_BLOCKS, (uint32_t) n);
    if (x->incompat & FI_64BIT)
        xf_p32 (x->sb + SB_FREE_BLOCKS_HI, (uint32_t) (n >> 32));
}

/* ---- bitmaps ---- */

static uint32_t
xw_group_of (const struct xf *x, uint64_t block)
{
    return (uint32_t) ((block - x->first) / x->group_blocks);
}

static unsigned char *
xw_block_map (struct xw *w, uint32_t group)
{
    if (w->block_maps[group] == NULL)
    {
        int r;

        w->block_maps[group] = xf_alloc (w->x->bs);
        if (w->load)
        {
            w->load (group, 0, w->block_maps[group]);
            return w->block_maps[group];
        }
        r = xf_group_map (w->x, group, 0, w->block_maps[group]);
        if (r && !w->error)
            w->error = r < 0 ? EIO : r;
    }
    return w->block_maps[group];
}

static unsigned char *
xw_inode_map (struct xw *w, uint32_t group)
{
    if (w->inode_maps[group] == NULL)
    {
        int r;

        w->inode_maps[group] = xf_alloc (w->x->bs);
        if (w->load)
        {
            w->load (group, 1, w->inode_maps[group]);
            return w->inode_maps[group];
        }
        r = xf_group_map (w->x, group, 1, w->inode_maps[group]);
        if (r && !w->error)
            w->error = r < 0 ? EIO : r;
    }
    return w->inode_maps[group];
}

static int
xw_used (struct xw *w, uint64_t block)
{
    uint32_t group;

    if (block < w->x->first || block >= w->x->blocks)
        return 1;
    if (w->also || w->before)
    {
        uint64_t c = (block - w->x->first) / w->x->ratio;

        if ((w->also && w->also[c >> 3] >> (c & 7) & 1) || (w->before && xw_bits_get (w->before, c) && !xw_bits_get (&w->again, c)))
            return 1;
        if (w->only_also)
            return 0;
    }
    group = xw_group_of (w->x, block);
    if (w->load && w->block_maps[group] == NULL)
        return 0;
    return xf_bit (xw_block_map (w, group), (uint32_t) ((block - xf_group_first (w->x, group)) / w->x->ratio));
}

/* Take (USED) or give back the cluster of BLOCK. */
static void
xw_mark (struct xw *w, uint64_t block, int used)
{
    struct xf *x = w->x;
    uint32_t group, bit;
    unsigned char *map, mask;

    if (block < x->first || block >= x->blocks)
        return;
    group = xw_group_of (x, block);
    bit = (uint32_t) ((block - xf_group_first (x, group)) / x->ratio);
    map = xw_block_map (w, group);
    mask = (unsigned char) (1u << (bit & 7));
    if (w->also)
    {
        uint64_t c = (block - x->first) / x->ratio;

        w->also[c >> 3] = (unsigned char) ((w->also[c >> 3] & ~(1u << (c & 7))) | (used ? 1u << (c & 7) : 0));
    }
    if (w->before && !used)
        xw_bits_set (&w->again, (block - x->first) / x->ratio);
    if (!(map[bit >> 3] & mask) == !used)
        return;
    map[bit >> 3] ^= mask;
    xw_set_count (x, group, GD_FREE_BLOCKS, xf_gd_count (x, group, GD_FREE_BLOCKS) + (used ? -1u : 1u));
    xw_set_free_blocks (x, xw_free_blocks (x) + (used ? -(uint64_t) x->ratio : x->ratio));
    if (xw_lazy (x))
        xw_flags (x, group, 0, GF_BLOCK_UNINIT);
    w->changed[group] |= 1;
}

static void XF_UNUSED
xw_mark_run (struct xw *w, uint64_t block, uint64_t n, int used)
{
    for (uint64_t i = 0; i < n; i++)
        xw_mark (w, block + i, used);
}

static int
xw_is_late (const struct xw *w, uint64_t block)
{
    uint64_t c = (block - w->x->first) / w->x->ratio;

    return w->late && w->late[c >> 3] >> (c & 7) & 1;
}

/* The first place at or behind GOAL with N free blocks in a row, then from the
   beginning; 0 when there is none. */
static uint64_t
xw_find (struct xw *w, uint64_t goal, uint64_t n)
{
    struct xf *x = w->x;
    const unsigned char *late = w->late;

    if (goal < x->first || goal >= x->blocks)
        goal = x->first;
    for (int turn = 0; turn < 2; turn++)
    {
        uint64_t end = turn ? goal + n - 1 : x->blocks, run = 0;

        if (end > x->blocks)
            end = x->blocks;
        for (uint64_t at = turn ? x->first : goal; at < end; at++)
            if (xw_used (w, at) || xw_is_late (w, at))
            {
                run = 0;
                /* Go on with the next cluster. */
                at += x->ratio - 1 - (at - x->first) % x->ratio;
            }
            else if (++run == n)
                return at - n + 1;
        if (goal == x->first)
            break;
    }
    if (late)
    {
        w->late = NULL;
        goal = xw_find (w, goal, n);
        w->late = late;
        return goal;
    }
    return 0;
}

/* The next free block at or behind GOAL, now taken; 0 when there is none. */
static uint64_t
xw_take (struct xw *w, uint64_t goal)
{
    uint64_t at = xw_find (w, goal, 1);

    if (at)
        xw_mark (w, at, 1);
    else if (!w->error)
        w->error = ENOSPC;
    return at;
}

/* A free inode behind the reserved ones, now taken; 0 when there is none. */
static uint32_t XF_UNUSED
xw_take_inode (struct xw *w)
{
    struct xf *x = w->x;
    uint32_t from = xf_g32 (x->sb + SB_REV) ? xf_g32 (x->sb + SB_FIRST_INODE) : 11;

    for (uint32_t n = from; n && n <= x->inodes; n++)
    {
        uint32_t group = (n - 1) / x->group_inodes, bit = (n - 1) % x->group_inodes;

        if (!xf_bit (xw_inode_map (w, group), bit))
            return n;
    }
    if (!w->error)
        w->error = ENOSPC;
    return 0;
}

static void
xw_mark_inode (struct xw *w, uint32_t number, int used, int directory)
{
    struct xf *x = w->x;
    uint32_t group = (number - 1) / x->group_inodes, bit = (number - 1) % x->group_inodes, unused;
    unsigned char *map = xw_inode_map (w, group), mask = (unsigned char) (1u << (bit & 7));

    if (directory)
        xw_set_count (x, group, GD_DIRS, xf_gd_count (x, group, GD_DIRS) + (used ? 1u : -1u));
    if (!(map[bit >> 3] & mask) == !used)
        return;
    map[bit >> 3] ^= mask;
    xw_set_count (x, group, GD_FREE_INODES, xf_gd_count (x, group, GD_FREE_INODES) + (used ? -1u : 1u));
    xf_p32 (x->sb + SB_FREE_INODES, xf_g32 (x->sb + SB_FREE_INODES) + (used ? -1u : 1u));
    if (xw_lazy (x) && used)
    {
        xw_flags (x, group, 0, GF_INODE_UNINIT | GF_BLOCK_UNINIT);
        unused = x->group_inodes - bit - 1;
        if (unused < xf_gd_count (x, group, GD_UNUSED))
            xw_set_count (x, group, GD_UNUSED, unused);
        w->changed[group] |= 1;
        xw_block_map (w, group);
    }
    w->changed[group] |= 2;
}

/* ---- inodes and their blocks ---- */

static void
xw_put_inode (struct xw *w, uint32_t number, unsigned char *inode)
{
    struct xf *x = w->x;
    uint32_t group = (number - 1) / x->group_inodes, at = (number - 1) % x->group_inodes;

    if (x->ro_compat & FR_CSUM)
    {
        int wide;
        uint32_t crc = xf_inode_csum (x, number, inode, &wide);

        xf_p16 (inode + 124, crc);
        if (wide)
            xf_p16 (inode + 130, crc >> 16);
    }
    xw_bytes (w, inode, x->inode_size, xf_gd_block (x, group, GD_TABLE) * x->bs + (uint64_t) at * x->inode_size);
}

/* An empty inode with MODE. */
static unsigned char *
xw_new_inode (struct xw *w, unsigned mode, unsigned links)
{
    unsigned char *inode = xf_alloc (w->x->inode_size);

    xf_p16 (inode, mode);
    xf_p16 (inode + 26, links);
    for (int at = 8; at <= 16; at += 4)
        xf_p32 (inode + at, (uint32_t) w->now);
    if (w->x->inode_size > 128)
    {
        uint32_t extra = (uint32_t) ((uint64_t) w->now >> 32) & 3;

        xf_p16 (inode + 128, 32);
        for (int at = 132; at <= 140; at += 4)
            xf_p32 (inode + at, extra);
        xf_p32 (inode + 144, (uint32_t) w->now);
        xf_p32 (inode + 148, extra);
    }
    return inode;
}

static void
xw_set_size (unsigned char *inode, uint64_t size)
{
    xf_p32 (inode + 4, (uint32_t) size);
    xf_p32 (inode + 108, (uint32_t) (size >> 32));
}

/* Count N blocks of the filesystem for INODE. */
static void
xw_set_blocks (const struct xf *x, unsigned char *inode, uint64_t n)
{
    n *= x->bs / 512;
    xf_p32 (inode + 28, (uint32_t) n);
    xf_p16 (inode + 116, (uint32_t) (n >> 32));
}

static void
xw_add_run (struct xw_runs *r, uint32_t logical, uint64_t at, uint32_t count)
{
    struct xw_run *last = r->n ? &r->run[r->n - 1] : NULL;

    if (last && last->logical + last->count == logical && last->at + last->count == at && last->count + count <= 32768)
    {
        last->count += count;
        return;
    }
    if (r->n == r->room)
    {
        struct xw_run *run;

        r->room = r->room ? r->room * 2 : 16;
        run = xf_alloc (r->room * sizeof *run);
        if (r->n)
            memcpy (run, r->run, r->n * sizeof *run);
        free (r->run);
        r->run = run;
    }
    r->run[r->n++] = (struct xw_run) { logical, count, at };
}

/* Take COUNT blocks from GOAL on for blocks 0 and on of a file. */
static uint64_t XF_UNUSED
xw_take_runs (struct xw *w, struct xw_runs *r, uint64_t goal, uint32_t count)
{
    uint64_t at = goal;

    for (uint32_t i = 0; i < count && !w->error; i++)
    {
        /* The rest of a cluster that is ours already. */
        if (i % w->x->ratio)
            at++;
        else
            at = xw_take (w, i ? at + 1 : at);
        if (at)
            xw_add_run (r, i, at, 1);
    }
    return at;
}

static uint32_t
xw_extent_crc (const struct xf *x, uint32_t number, const unsigned char *inode, const unsigned char *node, size_t tail)
{
    unsigned char id[4];
    xf_p32 (id, number);
    uint32_t crc = xf_crc (xf_crc (x->seed, id, 4), inode + 100, 4);
    return xf_crc (crc, node, tail);
}

static int XF_UNUSED
xw_extent_whole (const struct xf *x, uint32_t number, const unsigned char *inode, const unsigned char *node)
{
    size_t tail = 12 + (size_t) xf_g16 (node + 4) * 12;
    if (tail + 4 > x->bs || xf_g16 (node + 2) > xf_g16 (node + 4)) return 0;
    return !(x->ro_compat & FR_CSUM) || xf_g32 (node + tail) == xw_extent_crc (x, number, inode, node, tail);
}

static void
xw_extent_csum (const struct xf *x, uint32_t number, const unsigned char *inode, unsigned char *node)
{
    size_t tail = 12 + (size_t) xf_g16 (node + 4) * 12;
    if ((x->ro_compat & FR_CSUM) && tail + 4 <= x->bs)
        xf_p32 (node + tail, xw_extent_crc (x, number, inode, node, tail));
}

static void
xw_node (unsigned char *node, size_t size, uint32_t n, uint32_t depth)
{
    xf_p16 (node, 0xF30A);
    xf_p16 (node + 2, n);
    xf_p16 (node + 4, (uint32_t) ((size - 12) / 12));
    xf_p16 (node + 6, depth);
}

/* Write the runs into INODE as extents, with one level of blocks when four are
   not enough. How many blocks that takes. */
static uint64_t XF_UNUSED
xw_map_extents (struct xw *w, uint32_t number, unsigned char *inode, const struct xw_runs *r, uint64_t goal)
{
    struct xf *x = w->x;
    unsigned char *root = inode + 40, *node = NULL;
    uint32_t per = (x->bs - 12) / 12, depth = 0;
    struct xw_runs now = { r->run, r->n, r->n }, up;
    uint64_t taken = 0;

    memset (root, 0, 60);
    xf_p32 (inode + 32, xf_g32 (inode + 32) | 0x80000);
    for (;;)
    {
        size_t most = now.n <= 4 ? 4 : per;

        memset (&up, 0, sizeof up);
        for (size_t done = 0; done < now.n || (now.n == 0 && node == NULL); done += most)
        {
            uint32_t n = now.n - done < most ? (uint32_t) (now.n - done) : (uint32_t) most;

            node = now.n <= 4 ? root : xf_alloc (x->bs);
            /* The slots behind the first keep what stood there before the map
               outgrew the inode; so do they in images made elsewhere. */
            for (size_t i = 1; node == root && depth && i < 4 && i < r->n; i++)
            {
                xf_p32 (root + 12 + i * 12, r->run[i].logical);
                xf_p16 (root + 16 + i * 12, r->run[i].count);
                xf_p16 (root + 18 + i * 12, (uint32_t) (r->run[i].at >> 32));
                xf_p32 (root + 20 + i * 12, (uint32_t) r->run[i].at);
            }
            xw_node (node, now.n <= 4 ? 60 : x->bs, n, depth);
            for (uint32_t i = 0; i < n; i++)
            {
                const struct xw_run *run = &now.run[done + i];
                unsigned char *e = node + 12 + i * 12;

                xf_p32 (e, run->logical);
                if (depth)
                {
                    xf_p32 (e + 4, (uint32_t) run->at);
                    xf_p16 (e + 8, (uint32_t) (run->at >> 32));
                }
                else
                {
                    xf_p16 (e + 4, run->count);
                    xf_p16 (e + 6, (uint32_t) (run->at >> 32));
                    xf_p32 (e + 8, (uint32_t) run->at);
                }
            }
            if (node != root)
            {
                uint64_t at = w->leaf ? w->leaf : xw_take (w, goal);

                w->leaf = 0;
                xw_extent_csum (x, number, inode, node);
                if (at)
                    xw_block (w, at, node);
                /* This count keeps neighbours apart. */
                xw_add_run (&up, now.run[done].logical, at, 40000);
                taken += x->ratio;
                free (node);
            }
        }
        if (depth)
            free (now.run);
        if (node == root)
            break;
        now = up;
        depth++;
    }
    return taken;
}

/* A file mapped with indirect blocks, block after block, so that the blocks of
   the map stand between those of the data. */
struct xw_map
{
    struct xw *w;
    unsigned char *inode;
    unsigned char *block[3];            /* those being filled */
    uint64_t at[3];
    uint64_t next, count, mapped;       /* mapped: how many blocks of the map */
    uint64_t key[3];                    /* which part of the file each block maps */
};

static void XF_UNUSED
xw_map_begin (struct xw_map *m, struct xw *w, unsigned char *inode, uint64_t goal)
{
    memset (m, 0, sizeof *m);
    m->w = w;
    m->inode = inode;
    m->next = goal;
    for (int i = 0; i < 3; i++)
        m->block[i] = xf_alloc (w->x->bs);
}

static void
xw_map_flush (struct xw_map *m, int level)
{
    if (m->at[level])
        xw_block (m->w, m->at[level], m->block[level]);
    memset (m->block[level], 0, m->w->x->bs);
    m->at[level] = 0;
}

static uint64_t
xw_map_take (struct xw_map *m)
{
    uint64_t at = xw_take (m->w, m->next);

    m->next = at + 1;
    return at;
}

/* Put block N of the file at AT, or anywhere when AT is 0; the place. Blocks
   come in rising order and some may be left out. */
static uint64_t XF_UNUSED
xw_map_put (struct xw_map *m, uint64_t n, uint64_t at)
{
    uint64_t per = m->w->x->bs / 4;

    m->count = n + 1;
    if (n < 12)
    {
        if (at == 0)
            at = xw_map_take (m);
        xf_p32 (m->inode + 40 + n * 4, (uint32_t) at);
        return at;
    }
    n -= 12;
    for (int depth = 0; depth < 3; depth++)
    {
        uint64_t span = per;

        for (int i = 0; i < depth; i++)
            span *= per;
        if (n >= span)
        {
            n -= span;
            continue;
        }
        /* Levels DEPTH (outermost) to 0; a new block where one begins. */
        for (int level = depth; level >= 0; level--)
        {
            uint64_t unit = per, key;

            for (int i = 0; i < level; i++)
                unit *= per;
            key = n / unit | (uint64_t) (depth + 1) << 56;
            if (m->key[level] != key)
            {
                xw_map_flush (m, level);
                m->key[level] = key;
                m->at[level] = xw_map_take (m);
                m->mapped++;
                if (level == depth)
                    xf_p32 (m->inode + 40 + (12 + depth) * 4, (uint32_t) m->at[level]);
                else
                    xf_p32 (m->block[level + 1] + n / unit % per * 4, (uint32_t) m->at[level]);
            }
        }
        if (at == 0)
            at = xw_map_take (m);
        xf_p32 (m->block[0] + n % per * 4, (uint32_t) at);
        return at;
    }
    if (!m->w->error)
        m->w->error = EFBIG;
    return 0;
}

/* The place of the next block of the file. */
static uint64_t XF_UNUSED
xw_map_add (struct xw_map *m)
{
    return xw_map_put (m, m->count, 0);
}

static void XF_UNUSED
xw_map_end (struct xw_map *m)
{
    for (int i = 0; i < 3; i++)
    {
        xw_map_flush (m, i);
        free (m->block[i]);
    }
}

/* ---- directories ---- */

/* Room for the checksum at the end of a block of a directory. */
static size_t
xw_dir_room (const struct xf *x)
{
    return x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
}

/* An entry of LENGTH bytes at P. */
static void
xw_entry (const struct xf *x, unsigned char *p, uint32_t inode, size_t length, const char *name, int type)
{
    size_t n = strlen (name);

    xf_p32 (p, inode);
    xf_p16 (p + 4, length > 65535 ? 0 : (uint32_t) length);
    p[6] = (unsigned char) n;
    p[7] = (unsigned char) (x->incompat & FI_FILETYPE ? type : 0);
    memcpy (p + 8, name, n);
}

static void
xw_dir_csum (const struct xf *x, uint32_t number, const unsigned char *inode, unsigned char *block)
{
    unsigned char id[4], *tail = block + x->bs - 12;
    uint32_t crc;

    if (!(x->ro_compat & FR_CSUM))
        return;
    xf_p32 (tail, 0);
    xf_p16 (tail + 4, 12);
    tail[6] = 0;
    tail[7] = 0xDE;
    xf_p32 (id, number);
    crc = xf_crc (xf_crc (x->seed, id, 4), inode + 100, 4);
    xf_p32 (tail + 8, xf_crc (crc, block, x->bs - 12));
}

/* ---- the journal ---- */

/* The first block of a journal of COUNT blocks, FAST of them for fast commits. */
static unsigned char *
xw_journal_head (const struct xf *x, uint32_t count, uint32_t fast, int device)
{
    unsigned char *block = xf_alloc (x->bs);

    bos_put_be32 (block, 0xC03B3998);
    bos_put_be32 (block + 4, 4);
    bos_put_be32 (block + 12, x->bs);
    bos_put_be32 (block + 16, count);
    bos_put_be32 (block + 20, 1);
    bos_put_be32 (block + 24, 1);
    bos_put_be32 (block + 64, device ? 0 : 1);
    if (fast)
        bos_put_be32 (block + 84, fast);
    memcpy (block + 48, x->sb + SB_UUID, 16);
    return block;
}

/* How long the journal of a filesystem with BLOCKS blocks is; 0: too small. */
static uint32_t XF_UNUSED
xw_journal_usual (uint64_t blocks)
{
    static const struct { uint64_t under; uint32_t size; } steps[] = {
        { 2048, 0 }, { 32768, 1024 }, { 262144, 4096 }, { 524288, 8192 }, { 4194304, 16384 }, { 8388608, 32768 },
        { 16777216, 65536 }, { 33554432, 131072 }
    };

    for (size_t i = 0; i < sizeof steps / sizeof *steps; i++)
        if (blocks < steps[i].under)
            return steps[i].size;
    return 262144;
}

/* Where to begin to look for the place of the journal: near the middle, in the
   emptier one of two groups. */
static uint64_t XF_UNUSED
xw_journal_goal (const struct xf *x)
{
    uint32_t start = xw_group_of (x, x->first + (x->blocks - x->first) / 2), end = start + 1, best, flex = 1u << (x->sb[SB_LOG_FLEX] & 31);

    if (x->incompat & FI_FLEX_BG && x->sb[SB_LOG_FLEX] && start > flex)
    {
        start &= ~(flex - 1);
        while (start + 1 < x->groups && xf_gd_count (x, start, GD_FREE_BLOCKS) == 0)
            start++;
        end = start + 1;
    }
    else if (start)
        start--;
    if (end >= x->groups)
        end = x->groups - 1;
    best = start;
    for (uint32_t g = start; g <= end; g++)
        if (xf_gd_count (x, g, GD_FREE_BLOCKS) > xf_gd_count (x, best, GD_FREE_BLOCKS))
            best = g;
    return xf_group_first (x, best);
}

/* Make a journal of COUNT blocks in inode 8 from GOAL on. */
static void XF_UNUSED
xw_make_journal (struct xw *w, uint32_t count, uint32_t fast, uint64_t goal, int zero)
{
    struct xf *x = w->x;
    unsigned char *inode = xw_new_inode (w, 0100600, 1), *head = xw_journal_head (x, count + fast, fast, 0);
    unsigned char *none = xf_alloc (x->bs);
    uint32_t total = count + fast;
    uint64_t at = goal, taken = 0;

    if (x->incompat & FI_EXTENTS)
    {
        struct xw_runs runs = { 0 };

        at = xw_take_runs (w, &runs, goal, total);
        taken = total + xw_map_extents (w, 8, inode, &runs, goal);
        for (size_t i = 0; i < runs.n && !w->error; i++)
            for (uint32_t k = 0; k < runs.run[i].count; k++)
                if (i + k == 0)
                    xw_block (w, runs.run[i].at, head);
                else if (zero)
                    xw_block (w, runs.run[i].at + k, none);
        free (runs.run);
    }
    else
    {
        struct xw_map map;

        xw_map_begin (&map, w, inode, goal);
        for (uint32_t i = 0; i < total && !w->error; i++)
        {
            at = xw_map_add (&map);
            if (i == 0)
                xw_block (w, at, head);
            else if (zero)
                xw_block (w, at, none);
        }
        xw_map_end (&map);
        taken = total + map.mapped;
    }
    xw_set_size (inode, (uint64_t) total * x->bs);
    xw_set_blocks (x, inode, (taken + x->ratio - 1) / x->ratio * x->ratio);
    if ((uint64_t) total * x->bs >> 31)
    {
        xf_p32 (x->sb + SB_RO_COMPAT, xf_g32 (x->sb + SB_RO_COMPAT) | FR_LARGE_FILE);
        x->ro_compat |= FR_LARGE_FILE;
    }
    xw_put_inode (w, 8, inode);
    memcpy (x->sb + SB_JOURNAL_BLOCKS, inode + 40, 60);
    memcpy (x->sb + SB_JOURNAL_BLOCKS + 60, inode + 108, 4);
    memcpy (x->sb + SB_JOURNAL_BLOCKS + 64, inode + 4, 4);
    x->sb[SB_JOURNAL_BACKUP] = 1;
    xf_p32 (x->sb + SB_JOURNAL_INODE, 8);
    free (inode);
    free (head);
    free (none);
}

/* ---- the file of orphans ---- */

static uint32_t XF_UNUSED
xw_orphan_blocks (const struct xf *x)
{
    uint64_t n = x->blocks / 4096;

    n = n < 32 ? 32 : n > 512 ? 512 : n;
    return (uint32_t) ((n + x->ratio - 1) / x->ratio * x->ratio);
}

static uint32_t XF_UNUSED
xw_make_orphans (struct xw *w, uint32_t count, uint64_t goal)
{
    struct xf *x = w->x;
    uint32_t number = xw_take_inode (w);
    unsigned char *inode, *block;
    struct xw_runs runs = { 0 };
    uint64_t taken = count;

    if (number == 0)
        return 0;
    xw_mark_inode (w, number, 1, 0);
    inode = xw_new_inode (w, 0100600, 1);
    if (x->incompat & FI_EXTENTS)
    {
        xw_take_runs (w, &runs, goal, count);
        taken += xw_map_extents (w, number, inode, &runs, goal);
    }
    else
    {
        struct xw_map map;

        xw_map_begin (&map, w, inode, goal);
        for (uint32_t i = 0; i < count && !w->error; i++)
            xw_add_run (&runs, i, xw_map_add (&map), 1);
        xw_map_end (&map);
        taken += map.mapped;
    }
    block = xf_alloc (x->bs);
    xf_p32 (block + x->bs - 8, 0x0B10CA04);
    for (size_t i = 0; i < runs.n && !w->error; i++)
        for (uint32_t k = 0; k < runs.run[i].count; k++)
        {
            uint64_t at = runs.run[i].at + k;

            if (x->ro_compat & FR_CSUM)
            {
                unsigned char id[8];
                uint32_t crc;

                xf_p32 (id, number);
                crc = xf_crc (xf_crc (x->seed, id, 4), inode + 100, 4);
                xf_p64 (id, at);
                xf_p32 (block + x->bs - 4, xf_crc (xf_crc (crc, id, 8), block, x->bs - 8));
            }
            xw_block (w, at, block);
        }
    xw_set_size (inode, (uint64_t) count * x->bs);
    xw_set_blocks (x, inode, taken);
    xw_put_inode (w, number, inode);
    xf_p32 (x->sb + SB_ORPHAN_FILE, number);
    x->compat |= FC_ORPHAN_FILE;
    xf_p32 (x->sb + SB_COMPAT, x->compat);
    free (block);
    free (inode);
    free (runs.run);
    return number;
}

/* ---- the inode for growing ---- */

/* Inode 7 holds the reserved descriptor blocks: its double indirect block
   lists those behind the first superblock, and each of them lists its copies. */
static void XF_UNUSED
xw_make_resize (struct xw *w)
{
    struct xf *x = w->x;
    uint32_t reserved = xf_g16 (x->sb + SB_RESERVED_GDT), per = x->bs / 4;
    unsigned char *inode, *top, *part;
    uint64_t taken = 0, first = x->first + (uint64_t) (x->first == 0 && x->bs == 1024) + 1 + x->desc_blocks, dind;

    if (!(x->compat & FC_RESIZE_INODE))
        return;
    inode = xw_new_inode (w, 0100600, 1);
    top = xf_alloc (x->bs);
    dind = w->resize_at;
    if (dind)
        xw_mark (w, dind, 1);
    else
        dind = xw_take (w, 3 + reserved + x->desc_blocks + x->table_blocks);
    taken++;
    for (uint32_t i = 0; i < reserved; i++)
    {
        uint32_t n = 0;

        part = xf_alloc (x->bs);
        for (uint32_t g = 1; g < x->groups; g++)
            if (xf_has_super (x, g))
            {
                if (n < per)
                    xf_p32 (part + n * 4, (uint32_t) (first + i + (uint64_t) g * x->group_blocks));
                n++;
            }
        taken += 1 + n;
        xw_block (w, first + i, part);
        xf_p32 (top + (x->desc_blocks + i) % per * 4, (uint32_t) (first + i));
        free (part);
    }
    xw_block (w, dind, top);
    xf_p32 (inode + 40 + 13 * 4, (uint32_t) dind);
    free (top);
    xw_set_size (inode, ((uint64_t) per * per + per + 12) * x->bs);
    xw_set_blocks (x, inode, taken * x->ratio);
    xw_put_inode (w, 7, inode);
    free (inode);
}

/* ---- the end ---- */

static uint32_t
xw_map_csum (const struct xf *x, const unsigned char *map, uint32_t bits)
{
    return xf_crc (x->seed, map, bits / 8);
}

/* Write a bitmap; not when the disk has it already and memory counts. */
static void XF_UNUSED
xw_map_out (struct xw *w, uint64_t block, const unsigned char *map)
{
    if (w->load)
    {
        unsigned char *now = xf_alloc (w->x->bs);
        int same = xf_read (w->x, block, now) == 0 && memcmp (now, map, w->x->bs) == 0;

        free (now);
        if (same)
        {
            w->wrote += w->x->bs;       /* the count of kilobytes does not depend on it */
            return;
        }
    }
    xw_block (w, block, map);
}

/* Write the changed bitmaps and all descriptors; then the superblocks. */
static int XF_UNUSED
xw_write_groups (struct xw *w)
{
    struct xf *x = w->x;
    uint32_t old = xf_old_descs (x), per = x->bs / x->desc_size;

    for (uint32_t g = 0; g < x->groups; g++)
    {
        if (w->changed[g] & 1 && (w->block_maps[g] || w->load))
        {
            int lazy = xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_BLOCK_UNINIT;

            if (!lazy)
                xw_block_map (w, g);
            if (x->ro_compat & FR_CSUM)
                xw_set_count (x, g, GD_BLOCK_CSUM, lazy ? 0 : xw_map_csum (x, w->block_maps[g], x->group_clusters));
            if (!lazy)
                xw_map_out (w, xf_gd_block (x, g, GD_BLOCK_MAP), w->block_maps[g]);
            if (w->load)
            {
                free (w->block_maps[g]);
                w->block_maps[g] = NULL;
            }
        }
        if (w->changed[g] & 2 && (w->inode_maps[g] || w->load))
        {
            int lazy = xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT;

            if (!lazy)
                xw_inode_map (w, g);
            if (x->group_inodes < x->bs * 8 && w->inode_maps[g])
                xf_set_bits (w->inode_maps[g], x->group_inodes, x->bs * 8 - x->group_inodes);
            if (x->ro_compat & FR_CSUM)
                xw_set_count (x, g, GD_INODE_CSUM, lazy ? 0 : xw_map_csum (x, w->inode_maps[g], x->group_inodes));
            if (!lazy)
                xw_map_out (w, xf_gd_block (x, g, GD_INODE_MAP), w->inode_maps[g]);
            if (w->load)
            {
                free (w->inode_maps[g]);
                w->inode_maps[g] = NULL;
            }
        }
        w->changed[g] = 0;
        if (xw_lazy (x))
            xf_p16 (xf_gd (x, g) + GD_CSUM, xf_gd_csum (x, g));
    }
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t super, table, single;
        uint32_t count;

        xf_group_heads (x, g, &super, &table, &single, &count);
        if (w->first && (g % per || (table && g)))
            continue;
        if (table)
            xw_bytes (w, x->gdt, (size_t) old * x->bs, table * x->bs);
        if (single)
            xw_block (w, single, x->gdt + (size_t) (g / per) * x->bs);
    }
    return w->error;
}

/* The superblock and its copies. */
static int XF_UNUSED
xw_write_supers (struct xw *w)
{
    struct xf *x = w->x;

    for (uint32_t g = x->groups; g-- > 0;)
        if (xf_has_super (x, g) && !(w->first && g))
        {
            unsigned char sb[1024];

            memcpy (sb, x->sb, sizeof sb);
            xf_p16 (sb + SB_GROUP_NUMBER, g);
            if (g)
                xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);
            if (x->ro_compat & FR_CSUM)
                xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
            /* The first one says that all is well: it goes after the rest, also in a device that sorts its writes. */
            if (g == 0 && !xh.on && w->error == 0 && fsync (x->fd) < 0 && errno != EINVAL)
                w->error = errno;
            xw_bytes (w, sb, sizeof sb, g ? xf_group_first (x, g) * x->bs : 1024);
        }
    return w->error;
}

#endif
