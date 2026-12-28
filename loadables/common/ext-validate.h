/* SPDX-License-Identifier: MIT */
/* Check the allocation of an ext filesystem before and after an edit.
   All reads include pending writes held by ext-held.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_VALIDATE_H
#define BASHOS_EXT_VALIDATE_H

#include "ext-walk.h"

static uint64_t
xv_cluster (const struct xf *x, uint64_t block)
{
    return (block - x->first) / x->ratio;
}

static uint64_t
xv_clusters (const struct xf *x)
{
    return (x->blocks - x->first + x->ratio - 1) / x->ratio;
}

/* ---- a look at a whole filesystem ---- */

struct xv_look
{
    const struct xf *x;
    struct xw_bits claimed, files, shared;      /* by cluster */
    uint32_t number;
    const unsigned char *inode;
    const char *wrong;
    uint64_t *resize_block;
};

static int
xv_claim (struct xv_look *l, uint64_t block, uint64_t n, int file)
{
    for (uint64_t b = block; b < block + n; b++)
    {
        uint64_t c;

        if (b < l->x->first || b >= l->x->blocks)
        {
            l->wrong = "a block outside of the filesystem is in use";
            return EUCLEAN;
        }
        c = xv_cluster (l->x, b);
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
xv_claim_part (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct xv_look *l = data;
    (void) logical;
    if (kind == XG_MAP && (xf_g32 (l->inode + 32) & 0x80000) &&
        !xw_extent_whole (l->x, l->number, l->inode, block))
    {
        l->wrong = "a block of the extent tree is damaged";
        return EUCLEAN;
    }
    return xv_claim (l, at, count, 1);
}

static uint64_t
xv_attributes_at (const struct xf *x, const unsigned char *inode)
{
    return xf_g32 (inode + 104) | (x->incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);
}

/* How many inodes of GROUP were ever in use: those behind need no look. */
static uint32_t
xv_started (const struct xf *x, uint32_t group)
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
xv_look_inode (struct xv_look *l, unsigned char *inode, int used)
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
        if (l->resize_block)
            *l->resize_block = at;
        return at ? xv_claim (l, at, 1, 0) : 0;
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
    l->inode = inode;
    if ((r = xg_walk (x, inode, xv_claim_part, l)))
        return r;
    at = xv_attributes_at (x, inode);
    if (at && at < x->blocks && at >= x->first && xw_bits_get (&l->shared, xv_cluster (x, at)))
        return 0;                       /* several inodes may have the same */
    if (at && (r = xv_claim (l, at, 1, 1)) == 0)
        xw_bits_set (&l->shared, xv_cluster (x, at));
    return r;
}

/* The bytes of B from bit I on, to the end of its part. */
static const unsigned char *
xv_bytes (const struct xw_bits *b, uint64_t i)
{
    static const unsigned char none[XW_PART];
    const unsigned char *part = i / (XW_PART * 8) < b->n ? b->part[i / (XW_PART * 8)] : NULL;

    return part ? part + i / 8 % XW_PART : none;
}

/* Go through all of X: every block that is in use belongs to one thing, and the
   bitmaps say the same. What files have goes to *FILES, all to *CLAIMED. */
static int
xv_look_at (const struct xf *x, struct xw_bits *files, struct xw_bits *claimed, const char **wrong, uint64_t *resize_block)
{
    size_t size = (size_t) x->group_inodes * x->inode_size;
    struct xv_look l = { .x = x, .resize_block = resize_block };
    unsigned char *table = xf_alloc (size), *map = xf_alloc (x->bs);
    uint64_t free_blocks = 0, free_inodes = 0;
    static char text[100];
    int r = 0;

    xw_bits_begin (&l.claimed, xv_clusters (x));
    xw_bits_begin (&l.files, xv_clusters (x));
    xw_bits_begin (&l.shared, xv_clusters (x));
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
            r = xv_claim (&l, 0, 1, 0);
        if (super && r == 0)
            r = xv_claim (&l, super, 1, 0);
        if (old && r == 0)
            r = xv_claim (&l, old, count, 0);
        if (single && r == 0)
            r = xv_claim (&l, single, 1, 0);
        for (int i = 0; i < 3 && r == 0; i++)
            r = xv_claim (&l, xf_gd_block (x, g, i == 0 ? GD_BLOCK_MAP : i == 1 ? GD_INODE_MAP : GD_TABLE), i < 2 ? 1 : x->table_blocks, 0);
    }
    if (r == 0 && x->incompat & FI_MMP)
        r = xv_claim (&l, xf_g64 (x->sb + SB_MMP_BLOCK), 1, 1);
    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint32_t n = xv_started (x, g), group_free = 0;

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
                r = xv_look_inode (&l, table + (size_t) i * x->inode_size, used);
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
        uint64_t from = xv_cluster (x, xf_group_first (x, g));
        uint32_t n = (uint32_t) ((xf_group_last (x, g) - xf_group_first (x, g)) / x->ratio + 1), group_free = 0;

        r = xf_group_map (x, g, 0, map);
        for (uint32_t i = 0; i < n && r == 0;)
        {
            const unsigned char *mine = xv_bytes (&l.claimed, from + i);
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

#endif
