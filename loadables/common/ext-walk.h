/* SPDX-License-Identifier: MIT */
/* ext-walk.h: every block of an inode, and the checksums of a whole ext
   filesystem written anew. Written from the description of the format in the
   kernel's documentation and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_WALK_H
#define BASHOS_EXT_WALK_H

#include "ext-make.h"

enum { XG_DATA, XG_MAP, XG_UNWRITTEN };

/* COUNT blocks from AT on hold what stands at LOGICAL. BLOCK is the content of
   a map block (else NULL), which may be changed and written. Not 0: stop. */
typedef int xg_see (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block);

static int
xg_place (const struct xf *x, uint64_t at, uint64_t n)
{
    return at >= x->first && at < x->blocks && n <= x->blocks - at;
}

static int
xg_node (const struct xf *x, const unsigned char *node, size_t size, uint32_t depth, xg_see *see, void *data, int reserved)
{
    uint32_t n = xf_g16 (node + 2);
    int r = 0;

    if (xf_g16 (node) != 0xF30A || (size_t) (n + 1) * 12 > size || xf_g16 (node + 6) != depth)
        return EUCLEAN;
    for (uint32_t i = 1; i <= n && r == 0; i++)
    {
        const unsigned char *e = node + i * 12;

        if (depth == 0)
        {
            uint32_t length = xf_g16 (e + 4);
            uint64_t at = xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32;

            int kind = length > 32768 ? reserved : XG_DATA;
            if (length > 32768)
                length -= 32768;
            r = length && xg_place (x, at, length) ? see (data, kind, at, xf_g32 (e), length, NULL) : EUCLEAN;
        }
        else
        {
            uint64_t at = xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32;
            unsigned char *block;

            if (!xg_place (x, at, 1))
                return EUCLEAN;
            block = xf_alloc (x->bs);
            r = xf_read (x, at, block);
            r = r < 0 ? EIO : r ? r : xg_node (x, block, x->bs, depth - 1, see, data, reserved);
            if (r == 0)
                r = see (data, XG_MAP, at, xf_g32 (e), 1, block);
            free (block);
        }
    }
    return r;
}

static int
xg_indirect (const struct xf *x, uint64_t at, int level, uint64_t logical, xg_see *see, void *data)
{
    uint64_t per = x->bs / 4, span = 1;
    unsigned char *block;
    int r;

    if (at == 0)
        return 0;
    if (!xg_place (x, at, 1))
        return EUCLEAN;
    if (level == 0)
        return see (data, XG_DATA, at, logical, 1, NULL);
    for (int i = 1; i < level; i++)
        span *= per;
    block = xf_alloc (x->bs);
    r = xf_read (x, at, block);
    r = r < 0 ? EIO : r;
    for (uint64_t i = 0; i < per && r == 0; i++)
        r = xg_indirect (x, xf_g32 (block + i * 4), level - 1, logical + i * span, see, data);
    if (r == 0)
        r = see (data, XG_MAP, at, logical, 1, block);
    free (block);
    return r;
}

static uint64_t XF_UNUSED
xg_length (const unsigned char *inode)
{
    return xf_g32 (inode + 4) | (uint64_t) xf_g32 (inode + 108) << 32;
}

/* Whether INODE has a map of blocks at all. */
static int
xg_mapped (const struct xf *x, const unsigned char *inode)
{
    uint32_t type = xf_g16 (inode) & 0170000, flags = xf_g32 (inode + 32);
    uint64_t sectors = xf_g32 (inode + 28) | (uint64_t) xf_g16 (inode + 116) << 32;

    if (flags & 0x10000000)             /* the contents stand in the inode */
        return 0;
    if (type == 0120000 && !(flags & 0x80000) && xf_g32 (inode + 4) >= 60 && xf_g32 (inode + 4) < x->bs && xf_is_zero (inode + 44, 56)
        && xf_g32 (inode + 40) >= x->first && xf_g32 (inode + 40) < x->blocks)
        return 1;                       /* too long for the inode, and one block: whatever the count says */
    if (type == 0120000 && !(flags & 0x80000) && xf_g32 (inode + 4) && xf_g32 (inode + 4) < 60
        && strnlen ((const char *) inode + 40, 60) == xf_g32 (inode + 4))
        return 0;                       /* the name stands there */
    if (type == 0120000 && !(flags & 0x80000))
        return sectors > (xf_g32 (inode + 104) ? (uint64_t) x->cluster / 512 : 0);
    return type == 0100000 || type == 0040000 || type == 0120000 || type == 0;
}

/* 0, or an error; EUCLEAN when the map is damaged. */
static int XF_UNUSED
xg_walk_kind (const struct xf *x, const unsigned char *inode, xg_see *see, void *data, int reserved)
{
    const unsigned char *map = inode + 40;
    uint64_t per = x->bs / 4, logical = 12, span = 1;
    int r = 0;

    if (!xg_mapped (x, inode))
        return 0;
    if (xf_g32 (inode + 32) & 0x80000)
        return xf_g16 (map + 6) > 5 ? EUCLEAN : xg_node (x, map, 60, xf_g16 (map + 6), see, data, reserved);
    for (int i = 0; i < 12 && r == 0; i++)
        r = xg_indirect (x, xf_g32 (map + i * 4), 0, (uint64_t) i, see, data);
    for (int level = 1; level < 4 && r == 0; level++)
    {
        span *= per;
        r = xg_indirect (x, xf_g32 (map + (11 + level) * 4), level, logical, see, data);
        logical += span;
    }
    return r;
}

/* For allocation and checksums, reserved data blocks count as data. */
static int XF_UNUSED
xg_walk (const struct xf *x, const unsigned char *inode, xg_see *see, void *data)
{
    return xg_walk_kind (x, inode, see, data, XG_DATA);
}

/* Give the blocks of an inode back. */
static int
xg_give_one (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) kind, (void) logical, (void) block;
    xw_mark_run (data, at, count, 0);
    return 0;
}

static int
xg_nothing (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) data, (void) kind, (void) at, (void) logical, (void) count, (void) block;
    return 0;
}

/* Look at the whole map first, so that a damaged one changes nothing. */
static int XF_UNUSED
xg_give_back (struct xw *w, const unsigned char *inode)
{
    int r = xg_walk (w->x, inode, xg_nothing, NULL);

    return r ? r : xg_walk (w->x, inode, xg_give_one, w);
}

/* ---- checksums ---- */

struct xg_sums
{
    struct xw *w;
    int had;                            /* there were checksums before */
    uint32_t number;                    /* of the inode in work */
    unsigned char *inode;
    int kind;                           /* 0 other, 1 directory, 2 the file of orphans */
    int indexed;                        /* 1: a directory with an index, 2: of more than one level */
    unsigned long bare;                 /* blocks of directories without room */
};

static uint32_t
xg_seed (const struct xg_sums *s)
{
    unsigned char id[4];

    xf_p32 (id, s->number);
    return xf_crc (xf_crc (s->w->x->seed, id, 4), s->inode + 100, 4);
}

/* A block of the index of a directory: where its count stands, or 0. */
static size_t
xg_index_at (const struct xg_sums *s, const unsigned char *b, uint64_t logical)
{
    uint32_t bs = s->w->x->bs, whole = bs > 65535 ? 0 : bs, limit;
    size_t at;

    if (logical == 0 && xf_g16 (b + 4) == 12 && xf_g16 (b + 16) == (bs - 12 > 65535 ? 0 : bs - 12) && b[29] == 8)
        at = 32;
    else if (logical && s->indexed > 1 && xf_g32 (b) == 0 && xf_g16 (b + 4) == whole && b[6] == 0)
        at = 8;
    else
        return 0;
    limit = xf_g16 (b + at);
    if ((limit != (bs - at) / 8 && limit != (bs - at) / 8 - 1) || xf_g16 (b + at + 2) > limit || xf_g16 (b + at + 2) == 0)
        return 0;
    return at;
}

/* Bring the end of a block of a directory in order; whether it is to be written. */
static int
xg_directory (struct xg_sums *s, uint64_t logical, unsigned char *b)
{
    const struct xf *x = s->w->x;
    uint32_t bs = x->bs, room = bs - 12;
    int want = (x->ro_compat & FR_CSUM) != 0;
    size_t at = s->indexed ? xg_index_at (s, b, logical) : 0, last = 0;

    if (logical == 0 && at)
        s->indexed = b[30] ? 2 : 1;
    if (at)
    {
        uint32_t limit = xf_g16 (b + at), count = xf_g16 (b + at + 2), most = (uint32_t) ((bs - at) / 8);
        unsigned char *tail = b + at + (size_t) (most - 1) * 8, none[4] = { 0 };

        if (want && count > most - 1)
        {
            s->bare++;
            return 0;
        }
        if (!want && !s->had)
            return 0;
        if (want)
        {
            uint32_t crc;

            xf_p16 (b + at, limit = most - 1);
            if (!s->had)
                xf_p32 (tail, 0);
            crc = xf_crc (xg_seed (s), b, at + (size_t) count * 8);
            crc = xf_crc (xf_crc (crc, tail, 4), none, 4);
            xf_p32 (tail + 4, crc);
        }
        else
        {
            xf_p16 (b + at, most);
            memset (tail, 0, 8);
        }
        return 1;
    }
    /* An entry without a name closes a block that has a checksum. */
    if (xf_g32 (b + room) == 0 && xf_g16 (b + room + 4) == 12 && b[room + 6] == 0 && b[room + 7] == 0xDE)
    {
        size_t entry = 0;

        while (entry < room)
        {
            uint32_t n = xf_g16 (b + entry + 4);

            if (n < 12 || n % 4 || entry + n > room)
                break;
            last = entry;
            entry += n;
        }
        if (entry != room)
            return 0;                   /* damaged: not ours to repair */
        if (!want)
        {
            xf_p16 (b + last + 4, (uint32_t) (bs - last > 65535 ? 0 : bs - last));
            memset (b + room, 0, 12);
            return 1;
        }
    }
    else
    {
        size_t entry = 0, own;

        if (!want)
            return 0;
        while (entry < bs)
        {
            uint32_t n = xf_g16 (b + entry + 4);

            if (n == 0 || n == 65535)
                n = bs > 65535 ? bs : n;
            if (n < 8 || n % 4 || entry + n > bs)
                return 0;
            last = entry;
            entry += n;
        }
        own = xf_g32 (b + last) ? (8u + b[last + 6] + 3) & ~3u : 8;
        if (last + own > room)
        {
            s->bare++;
            return 0;
        }
        if (last == room)
            return 0;
        xf_p16 (b + last + 4, (uint32_t) (room - last));
        memset (b + room, 0, 12);
        xf_p16 (b + room + 4, 12);
        b[room + 7] = 0xDE;
    }
    xf_p32 (b + room + 8, xf_crc (xg_seed (s), b, room));
    return 1;
}

static int
xg_sum_block (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct xg_sums *s = data;
    struct xw *w = s->w;
    const struct xf *x = w->x;

    if (kind == XG_MAP)
    {
        if (xf_g32 (s->inode + 32) & 0x80000 && x->ro_compat & FR_CSUM)
        {
            xw_extent_csum (x, s->number, s->inode, block);
            xw_block (w, at, block);
        }
        return w->error;
    }
    if (s->kind == 0)
        return 0;
    for (uint32_t i = 0; i < count && !w->error; i++)
    {
        unsigned char *b = xf_alloc (x->bs);
        int r = xf_read (x, at + i, b), changed = 0;

        if (r)
            w->error = r < 0 ? EIO : r;
        else if (s->kind == 1)
            changed = xg_directory (s, logical + i, b);
        else if (xf_g32 (b + x->bs - 8) == 0x0B10CA04)
        {
            unsigned char id[8];

            xf_p64 (id, at + i);
            xf_p32 (b + x->bs - 4, x->ro_compat & FR_CSUM ? xf_crc (xf_crc (xg_seed (s), id, 8), b, x->bs - 8) : 0);
            changed = 1;
        }
        if (changed)
            xw_block (w, at + i, b);
        free (b);
    }
    return w->error;
}

/* The block with the attributes of an inode. */
static int
xg_sum_attributes (struct xg_sums *s)
{
    struct xw *w = s->w;
    const struct xf *x = w->x;
    uint64_t at = xf_g32 (s->inode + 104) | (x->incompat & FI_64BIT ? (uint64_t) xf_g16 (s->inode + 118) << 32 : 0);
    unsigned char *b, id[8];
    int r;

    if (at == 0)
        return 0;
    if (!xg_place (x, at, 1))
        return EUCLEAN;
    b = xf_alloc (x->bs);
    r = xf_read (x, at, b);
    if (r == 0 && xf_g32 (b) == 0xEA020000)
    {
        xf_p32 (b + 16, 0);
        xf_p64 (id, at);
        if (x->ro_compat & FR_CSUM)
            xf_p32 (b + 16, xf_crc (xf_crc (x->seed, id, 8), b, x->bs));
        xw_block (w, at, b);
    }
    free (b);
    return r < 0 ? EIO : r ? r : w->error;
}

/* Write all checksums as the features and the seed of the filesystem now say;
   HAD: there were some before. With CHECK nothing is written, only looked at
   whether every map can be followed. How many blocks of directories have no
   room goes to BARE. 0 or an error. */
static int XF_UNUSED
xg_all_sums (struct xw *w, int had, int check, unsigned long *bare)
{
    struct xf *x = w->x;
    struct xg_sums s = { .w = w, .had = had };
    size_t size = (size_t) x->group_inodes * x->inode_size;
    unsigned char *table = xf_alloc (size);
    int r = 0;

    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint32_t flags = xw_lazy (x) || had ? xf_g16 (xf_gd (x, g) + GD_FLAGS) : 0, n = x->group_inodes;
        uint64_t at = xf_gd_block (x, g, GD_TABLE);

        if (flags & GF_INODE_UNINIT)
            continue;
        if (!xg_place (x, at, x->table_blocks))
        {
            r = EUCLEAN;
            break;
        }
        r = xf_pread (x->fd, table, size, x->base + at * x->bs);
        r = r < 0 ? EIO : r;
        for (uint32_t i = 0; i < n && r == 0; i++)
        {
            unsigned char *inode = table + (size_t) i * x->inode_size;
            uint32_t crc = 0;
            int wide;

            if (xf_is_zero (inode, x->inode_size))
                continue;
            s.number = g * x->group_inodes + i + 1;
            s.inode = inode;
            if (xf_g16 (inode + 26) && s.number != 7)
            {
                uint32_t type = xf_g16 (inode) & 0170000;

                s.kind = s.number == xf_g32 (x->sb + SB_ORPHAN_FILE) && x->compat & FC_ORPHAN_FILE ? 2 : type == 0040000;
                s.indexed = s.kind == 1 && xf_g32 (inode + 32) & 0x1000 && x->compat & FC_DIR_INDEX;
                r = xg_walk (x, inode, check ? xg_nothing : xg_sum_block, &s);
                if (r == 0 && !check)
                    r = xg_sum_attributes (&s);
            }
            if (check)
                continue;
            wide = x->inode_size > 128 && xf_g16 (inode + 128) >= 4;
            if (x->ro_compat & FR_CSUM)
                crc = xf_inode_csum (x, s.number, inode, &wide);
            xf_p16 (inode + 124, crc);
            if (wide)
                xf_p16 (inode + 130, crc >> 16);
        }
        if (r == 0 && !check)
        {
            xw_bytes (w, table, size, at * x->bs);
            r = w->error;
        }
    }
    free (table);
    for (uint32_t g = 0; g < x->groups && r == 0 && !check; g++)
    {
        unsigned char *map = xf_alloc (x->bs);
        uint32_t flags = xw_lazy (x) ? xf_g16 (xf_gd (x, g) + GD_FLAGS) : 0;

        /* What was changed already is written, with its checksum, later. */
        for (int inodes = 0; inodes < 2 && r == 0; inodes++)
        {
            unsigned char *mine = inodes ? w->inode_maps[g] : w->block_maps[g];

            if (mine == NULL)
            {
                r = xf_group_map (x, g, inodes, map);
                r = r < 0 ? EIO : r;
            }
            if (r == 0)
                xw_set_count (x, g, inodes ? GD_INODE_CSUM : GD_BLOCK_CSUM,
                              !(x->ro_compat & FR_CSUM) || flags & (inodes ? GF_INODE_UNINIT : GF_BLOCK_UNINIT) ? 0
                              : xw_map_csum (x, mine ? mine : map, inodes ? x->group_inodes : x->group_clusters));
        }
        free (map);
    }
    if (bare)
        *bare = s.bare;
    return r;
}

#endif
