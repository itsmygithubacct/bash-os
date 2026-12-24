/* SPDX-License-Identifier: MIT */
/* ext-fast.h: the fast commits of an ext4 journal brought into the filesystem.
   They are records of what was synced after the last transaction: names that
   came and went, inodes, and which blocks a file got or lost. All of it is
   worked out in memory first, so that a record that makes no sense, or one of
   a kind that is not known here, leaves everything as it is. Written from the
   description in the kernel's documentation and from journals that a kernel
   wrote.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_FAST_H
#define BASHOS_EXT_FAST_H

#include "ext-hash.h"
#include "ext-replay.h"

enum { XL_ADD = 1, XL_DEL, XL_CREAT, XL_LINK, XL_UNLINK, XL_INODE };
enum { XL_INDEX = 0x1000, XL_EXTENTS = 0x80000, XL_HUGE = 0x40000, XL_INLINE = 0x10000000, XL_FOLD = 0x40000000, XL_CRYPT = 0x800 };

/* A piece of a file; UNWRITTEN: it is reserved and reads as zeros. */
struct xl_run { uint32_t logical, count; uint64_t at; int unwritten; };

struct xl_file
{
    uint32_t number, parent;
    unsigned char *inode;
    struct xl_run *run;                 /* in order, none over another */
    size_t n, room;
    struct xw_runs old;                 /* what it has on the disk, the map too */
    uint64_t old_attributes, attributes;
    int was, was_dir;                   /* on the disk, in use and a folder */
    int fresh, dead, drop_attributes;
    /* a folder */
    int opened;
    uint32_t blocks;
    unsigned char **block, *changed;    /* NULL: not read */
    uint64_t *at;                       /* 0: has no place yet */
};

/* What goes to a place that was free, by block, and what it was taken from. */
struct xl_places { struct xw_bits fresh, last; };

struct xl
{
    struct xw *w;
    struct xf *x;
    struct xl_file **file;              /* by a hash of the number; ROOM is a power of two */
    size_t n, room;
    struct xw_bits mine, taken, heads;  /* by block */
    struct xl_places *places;
    const char *why;
};

static int
xl_no (struct xl *q, const char *why)
{
    if (q->why == NULL)
        q->why = why;
    return XJ_FAST_WAITS;
}

/* ---- the pieces of a file ---- */

static struct xl_run *
xl_run_room (struct xl_file *f, size_t i)
{
    if (f->n == f->room)
    {
        struct xl_run *more = realloc (f->run, (f->room = f->room ? f->room * 2 : 8) * sizeof *more);

        if (more == NULL)
            _exit (1);
        f->run = more;
    }
    if (i < f->n)
        memmove (f->run + i + 1, f->run + i, (f->n - i) * sizeof *f->run);
    f->n++;
    return f->run + i;
}

/* The first piece that ends behind LOGICAL. */
static size_t
xl_run_at (const struct xl_file *f, uint64_t logical)
{
    size_t low = 0, high = f->n;

    while (low < high)
    {
        size_t middle = (low + high) / 2;

        if ((uint64_t) f->run[middle].logical + f->run[middle].count > logical)
            high = middle;
        else
            low = middle + 1;
    }
    return low;
}

/* COUNT blocks from LOGICAL on are not mapped any more. */
static void
xl_cut (struct xl_file *f, uint64_t logical, uint64_t count)
{
    uint64_t end = logical + count;
    size_t i = xl_run_at (f, logical), from;

    if (i < f->n && f->run[i].logical < logical)
    {
        struct xl_run whole = f->run[i];
        uint32_t left = (uint32_t) (logical - whole.logical);

        f->run[i++].count = left;
        if ((uint64_t) whole.logical + whole.count > end)
        {
            uint32_t skip = (uint32_t) (end - whole.logical);

            *xl_run_room (f, i) = (struct xl_run) { whole.logical + skip, whole.count - skip, whole.at + skip, whole.unwritten };
            return;
        }
    }
    for (from = i; i < f->n && (uint64_t) f->run[i].logical + f->run[i].count <= end; i++)
        ;
    if (i > from && i < f->n)
        memmove (f->run + from, f->run + i, (f->n - i) * sizeof *f->run);
    f->n -= i - from;
    if (from < f->n && f->run[from].logical < end)
    {
        uint32_t skip = (uint32_t) (end - f->run[from].logical);

        f->run[from].logical += skip;
        f->run[from].at += skip;
        f->run[from].count -= skip;
    }
}

static void
xl_put (struct xl_file *f, uint32_t logical, uint32_t count, uint64_t at, int unwritten)
{
    xl_cut (f, logical, count);
    *xl_run_room (f, xl_run_at (f, logical)) = (struct xl_run) { logical, count, at, unwritten };
}

/* ---- inodes ---- */

static int
xl_is_dir (const struct xl_file *f)
{
    return (xf_g16 (f->inode) & 0170000) == 0040000;
}

/* The blocks that an inode has on the disk. */
static int
xl_see (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) kind, (void) logical, (void) block;
    xw_add_run (data, 0, at, count);
    return 0;
}

/* The extents of a node, in order. */
static int
xl_extents (struct xl *q, struct xl_file *f, const unsigned char *node, size_t size, int depth)
{
    uint32_t n = xf_g16 (node + 2);
    int r = 0;

    if (xf_g16 (node) != 0xF30A || (size_t) (n + 1) * 12 > size || depth > 5 || (int) xf_g16 (node + 6) != depth)
        return EUCLEAN;
    for (uint32_t i = 1; i <= n && r == 0; i++)
    {
        const unsigned char *e = node + i * 12;

        if (depth == 0)
        {
            uint32_t length = xf_g16 (e + 4), first = xf_g32 (e);
            int unwritten = length > 32768;

            length -= unwritten ? 32768 : 0;
            if (length == 0 || (f->n && (uint64_t) f->run[f->n - 1].logical + f->run[f->n - 1].count > first))
                return EUCLEAN;
            *xl_run_room (f, f->n) = (struct xl_run) { first, length, xf_g32 (e + 8) | (uint64_t) xf_g16 (e + 6) << 32, unwritten };
        }
        else
        {
            unsigned char *b = xf_alloc (q->x->bs);

            r = xf_read (q->x, xf_g32 (e + 4) | (uint64_t) xf_g16 (e + 8) << 32, b);
            r = r < 0 ? EIO : r ? r : xl_extents (q, f, b, q->x->bs, depth - 1);
            free (b);
        }
    }
    return r;
}

static uint64_t
xl_attributes (const struct xf *x, const unsigned char *inode)
{
    return xf_g32 (inode + 104) | (x->incompat & FI_64BIT ? (uint64_t) xf_g16 (inode + 118) << 32 : 0);
}

static struct xl_file **
xl_slot (struct xl *q, uint32_t number)
{
    size_t i = number * 0x9E3779B1u & (q->room - 1);

    while (q->file[i] && q->file[i]->number != number)
        i = (i + 1) & (q->room - 1);
    return q->file + i;
}

/* Inode NUMBER as it is by now, from the disk the first time. */
static int
xl_get (struct xl *q, uint32_t number, struct xl_file **to)
{
    struct xf *x = q->x;
    struct xl_file *f, **slot;
    uint32_t g, own = xf_g32 (x->sb + SB_REV) ? xf_g32 (x->sb + SB_FIRST_INODE) : 11;
    int r;

    if (number > x->inodes || (number < own && number != 2))
        return xl_no (q, "a record is about an inode that no file can have");
    if (q->n * 2 >= q->room)
    {
        struct xl_file **old = q->file;
        size_t room = q->room;

        q->room = room ? room * 2 : 64;
        q->file = xf_alloc (q->room * sizeof *q->file);
        for (size_t i = 0; i < room; i++)
            if (old[i])
                *xl_slot (q, old[i]->number) = old[i];
        free (old);
    }
    slot = xl_slot (q, number);
    if (*slot)
    {
        *to = *slot;
        return 0;
    }
    f = *slot = xf_alloc (sizeof *f);
    q->n++;
    *to = f;
    f->number = number;
    f->inode = xf_alloc (x->inode_size);
    g = (number - 1) / x->group_inodes;
    f->was = xf_bit (xw_inode_map (q->w, g), (number - 1) % x->group_inodes);
    if (q->w->error)
        return q->w->error;
    if (!f->was)
    {
        f->fresh = f->dead = 1;
        return 0;
    }
    r = xf_inode (x, number, f->inode);
    if (r)
        return r < 0 ? EIO : r;
    if (!xf_inode_whole (x, number, f->inode))
        return xl_no (q, "an inode that a record changes is damaged");
    f->was_dir = xl_is_dir (f);
    f->old_attributes = f->attributes = xl_attributes (x, f->inode);
    if (xg_walk (x, f->inode, xl_see, &f->old)
        || (xf_g32 (f->inode + 32) & XL_EXTENTS && xl_extents (q, f, f->inode + 40, 60, (int) xf_g16 (f->inode + 46))))
        return xl_no (q, "the map of a file that a record changes is damaged");
    for (size_t i = 0; i < f->old.n; i++)
        for (uint32_t k = 0; k < f->old.run[i].count; k++)
            xw_bits_set (&q->mine, f->old.run[i].at + k);
    return 0;
}

static void
xl_forget_dir (struct xl_file *f)
{
    for (uint32_t i = 0; i < f->blocks; i++)
        free (f->block[i]);
    free (f->block);
    free (f->changed);
    free (f->at);
    f->block = NULL;
    f->changed = NULL;
    f->at = NULL;
    f->blocks = 0;
    f->opened = 0;
}

/* A record with an inode, of N bytes at I. */
static int
xl_inode (struct xl *q, uint32_t number, const unsigned char *i, size_t n)
{
    struct xf *x = q->x;
    struct xl_file *f;
    uint32_t flags, type;
    int r = xl_get (q, number, &f);

    if (r)
        return r;
    if (n < 128)
        return xl_no (q, "a record of an inode is too short");
    n = n > x->inode_size ? x->inode_size : n;
    flags = xf_g32 (i + 32);
    type = xf_g16 (i) & 0170000;
    if (flags & XL_INLINE)
        return xl_no (q, "a file is kept inside its inode");
    if (type != 0100000 && type != 0040000 && type != 0120000 && type != 0020000 && type != 0060000 && type != 0010000 && type != 0140000)
        return xl_no (q, "an inode has no type");
    if (!(flags & XL_EXTENTS) && (type == 0100000 || type == 0040000))
        return xl_no (q, "a file has no extents");
    if (xf_g32 (f->inode + 100) != xf_g32 (i + 100) || type != (xf_g16 (f->inode) & 0170000u))
    {   /* another file with the number of an old one */
        if (f->was && f->old_attributes)
            f->drop_attributes = 1;
        f->n = 0;
        xl_forget_dir (f);
        f->parent = 0;
        memset (f->inode, 0, x->inode_size);
        f->attributes = 0;
        f->fresh = 1;
    }
    else if ((flags ^ xf_g32 (f->inode + 32)) & XL_EXTENTS)
        return xl_no (q, "a file has another kind of map");
    if (xl_attributes (x, i) != f->attributes)
        return xl_no (q, "a file has other attributes");
    f->dead = 0;
    if (type == 0040000)
        flags = (flags & ~(uint32_t) XL_INDEX) | (xf_g32 (f->inode + 32) & XL_INDEX);
    memcpy (f->inode, i, 40);
    if (!(flags & XL_EXTENTS) && type != 0100000 && type != 0040000)
        memcpy (f->inode + 40, i + 40, 60);
    memcpy (f->inode + 100, i + 100, n - 100);
    xf_p32 (f->inode + 32, flags);
    if (xf_g16 (f->inode + 26) == 0)
        f->dead = 1;
    return 0;
}

static int
xl_range (struct xl *q, uint32_t number, uint32_t logical, uint32_t count, uint64_t at, int add)
{
    struct xl_file *f;
    int r = xl_get (q, number, &f), unwritten = add && count > 32768;

    if (r)
        return r;
    if (xl_is_dir (f) || !(xf_g32 (f->inode + 32) & XL_EXTENTS))
        return xl_no (q, "blocks for something that is no file with extents");
    if (!add)
    {
        xl_cut (f, logical, count);
        return 0;
    }
    count -= unwritten ? 32768 : 0;
    if (count == 0 || (uint64_t) logical + count > 0xFFFFFFFFu || !xg_place (q->x, at, count))
        return xl_no (q, "a record is about blocks that are not there");
    xl_put (f, logical, count, at, unwritten);
    return 0;
}

/* ---- folders ---- */

static size_t
xl_usable (const struct xf *x)
{
    return x->bs - (x->ro_compat & FR_CSUM ? 12 : 0);
}

/* A block without names, and with the place for a checksum. */
static void
xl_empty (const struct xf *x, unsigned char *b)
{
    size_t usable = xl_usable (x);

    memset (b, 0, x->bs);
    xw_entry (x, b, 0, usable, "", 0);
    if (usable < x->bs)
    {
        xf_p16 (b + usable + 4, 12);
        b[usable + 7] = 0xDE;
    }
}

/* Block I of folder F, or NULL. */
static unsigned char *
xl_block (struct xl *q, struct xl_file *f, uint32_t i)
{
    if (i >= f->blocks)
        return NULL;
    if (f->block[i] == NULL)
    {
        f->block[i] = xf_alloc (q->x->bs);
        if (f->at[i] == 0 || xf_read (q->x, f->at[i], f->block[i]))
        {
            free (f->block[i]);
            f->block[i] = NULL;
        }
    }
    return f->block[i];
}

/* One more block, empty; its number. */
static uint32_t
xl_longer (struct xl *q, struct xl_file *f)
{
    uint32_t i = f->blocks++;
    unsigned char **block = realloc (f->block, f->blocks * sizeof *block), *changed = realloc (f->changed, f->blocks);
    uint64_t *at = realloc (f->at, f->blocks * sizeof *at);

    if (block == NULL || changed == NULL || at == NULL)
        _exit (1);
    f->block = block;
    f->changed = changed;
    f->at = at;
    f->at[i] = 0;
    f->changed[i] = 1;
    f->block[i] = xf_alloc (q->x->bs);
    xl_empty (q->x, f->block[i]);
    return i;
}

static int
xl_open_dir (struct xl *q, uint32_t number, struct xl_file **to)
{
    struct xf *x = q->x;
    struct xl_file *f;
    uint32_t flags;
    uint64_t blocks;
    int r = xl_get (q, number, to);

    if (r)
        return r;
    f = *to;
    if (f->dead || !xl_is_dir (f))
        return xl_no (q, "a name is in something that is no folder");
    if (f->opened)
        return 0;
    flags = xf_g32 (f->inode + 32);
    if (flags & XL_INLINE)
        return xl_no (q, "a folder is kept inside its inode");
    if ((flags & (XL_CRYPT | XL_FOLD)) == (XL_CRYPT | XL_FOLD))
        return xl_no (q, "a folder is encrypted and without case");
    f->opened = 1;
    if (f->fresh)
    {   /* its first block is not in any record */
        unsigned char *b;

        if (f->parent == 0)
            return xl_no (q, "a new folder has no name");
        xf_p32 (f->inode + 32, flags & ~(uint32_t) XL_INDEX);
        xl_longer (q, f);
        b = f->block[0];
        xw_entry (x, b, number, 12, ".", 2);
        xw_entry (x, b + 12, f->parent, xl_usable (x) - 12, "..", 2);
        return 0;
    }
    if (!(flags & XL_EXTENTS))
        return xl_no (q, "a folder has no extents");
    blocks = xg_length (f->inode) / x->bs;
    if (blocks == 0 || blocks > x->blocks)
        return xl_no (q, "a folder that a record changes is damaged");
    f->blocks = (uint32_t) blocks;
    f->block = xf_alloc (blocks * sizeof *f->block);
    f->changed = xf_alloc (blocks);
    f->at = xf_alloc (blocks * sizeof *f->at);
    for (size_t i = 0; i < f->n; i++)
        for (uint32_t k = 0; k < f->run[i].count; k++)
            if ((uint64_t) f->run[i].logical + k < blocks && !f->run[i].unwritten)
                f->at[f->run[i].logical + k] = f->run[i].at + k;
    return 0;
}

/* The next entry of a block from *AT on, which moves on; NULL at the end or where it is damaged. */
static unsigned char *
xl_next (const struct xf *x, unsigned char *b, size_t *at)
{
    size_t here = *at, usable = xl_usable (x), n;

    if (here + 12 > usable)
        return NULL;
    n = xf_g16 (b + here + 4);
    if (n < 12 || n % 4 || here + n > usable || (xf_g32 (b + here) && 8u + b[here + 6] > n))
        return NULL;
    *at = here + n;
    return b + here;
}

static size_t
xl_need (size_t n)
{
    return (8 + n + 3) & ~(size_t) 3;
}

/* The way through the index to the leaf for a hash. */
struct xl_way
{
    int levels;
    struct { uint32_t block, count, i; unsigned char *entry; } step[4];
    uint32_t leaf;
};

static uint32_t
xl_hash (const struct xf *x, int kind, const unsigned char *name, size_t n)
{
    return xn_hash (x->sb, name, n, kind, (xf_g32 (x->sb + SB_FLAGS) & 2) != 0);
}

/* The entries of the node BLOCK, which is the first one at LEVEL 0; 0 when they make sense. */
static int
xl_step (struct xl *q, struct xl_file *f, struct xl_way *way, int level, uint32_t block)
{
    size_t from = level ? 8 : 32;
    unsigned char *b = xl_block (q, f, block);
    uint32_t count;

    if (b == NULL)
        return -1;
    count = xf_g16 (b + from + 2);
    if (count == 0 || count > xf_g16 (b + from) || from + (size_t) count * 8 > q->x->bs)
        return -1;
    way->step[level].block = block;
    way->step[level].count = count;
    way->step[level].entry = b + from;
    way->step[level].i = 0;
    return 0;
}

static uint32_t
xl_below (const struct xl_way *way, int level)
{
    return xf_g32 (way->step[level].entry + way->step[level].i * 8 + 4) & 0x0fffffff;
}

/* Find the leaf of the name; 0, or -1 when there is no index that can be used. */
static int
xl_find_way (struct xl *q, struct xl_file *f, const unsigned char *name, size_t n, struct xl_way *way, uint32_t *hash)
{
    unsigned char *b;
    uint32_t block = 0;

    if (!(xf_g32 (f->inode + 32) & XL_INDEX) || xf_g32 (f->inode + 32) & XL_FOLD || (b = xl_block (q, f, 0)) == NULL)
        return -1;
    if (xf_g32 (b + 24) || b[29] != 8 || b[28] > 2 || b[30] > 2)
        return -1;
    way->levels = b[30] + 1;
    *hash = xl_hash (q->x, b[28], name, n);
    for (int level = 0; level < way->levels; level++)
    {
        if (xl_step (q, f, way, level, block))
            return -1;
        while (way->step[level].i + 1 < way->step[level].count && xf_g32 (way->step[level].entry + (way->step[level].i + 1) * 8) <= *hash)
            way->step[level].i++;
        block = xl_below (way, level);
    }
    way->leaf = block;
    return xl_block (q, f, block) ? 0 : -1;
}

/* Names of one hash can go on in the next leaf. */
static int
xl_goes_on (struct xl *q, struct xl_file *f, struct xl_way *way, uint32_t hash)
{
    int level = way->levels - 1;

    while (level >= 0 && way->step[level].i + 1 >= way->step[level].count)
        level--;
    if (level < 0)
        return 0;
    way->step[level].i++;
    if (xf_g32 (way->step[level].entry + way->step[level].i * 8) != (hash | 1))
        return 0;
    for (; level + 1 < way->levels; level++)
        if (xl_step (q, f, way, level + 1, xl_below (way, level)))
            return 0;
    way->leaf = xl_below (way, level);
    return 1;
}

/* An entry with the name in block I; PREVIOUS is the one before it. */
static unsigned char *
xl_in_block (struct xl *q, struct xl_file *f, uint32_t i, const unsigned char *name, size_t n, unsigned char **previous)
{
    unsigned char *b = xl_block (q, f, i), *e;
    size_t at = 0;

    *previous = NULL;
    while (b && (e = xl_next (q->x, b, &at)) != NULL)
    {
        if (xf_g32 (e) && e[6] == n && memcmp (e + 8, name, n) == 0)
            return e;
        *previous = e;
    }
    return NULL;
}

static unsigned char *
xl_find (struct xl *q, struct xl_file *f, const unsigned char *name, size_t n, uint32_t *block, unsigned char **previous)
{
    struct xl_way way;
    uint32_t hash;
    unsigned char *e;

    if (xl_find_way (q, f, name, n, &way, &hash) == 0)
    {
        do
        {
            *block = way.leaf;
            if ((e = xl_in_block (q, f, way.leaf, name, n, previous)) != NULL)
                return e;
        }
        while (xl_goes_on (q, f, &way, hash));
        return NULL;
    }
    for (*block = 0; *block < f->blocks; ++*block)
        if ((e = xl_in_block (q, f, *block, name, n, previous)) != NULL)
            return e;
    return NULL;
}

/* Without its index a folder is a list of blocks. Those of the index hold no
   names and have their checksum at another place. */
static void
xl_drop_index (struct xl *q, struct xl_file *f)
{
    unsigned char *b;

    xf_p32 (f->inode + 32, xf_g32 (f->inode + 32) & ~(uint32_t) XL_INDEX);
    for (uint32_t i = 0; i < f->blocks; i++)
        if ((b = xl_block (q, f, i)) != NULL)
        {
            if (i == 0 && xf_g16 (b + 4) == 12)
            {
                uint32_t up = xf_g32 (b + 12);

                xl_empty (q->x, b);
                xw_entry (q->x, b, f->number, 12, ".", 2);
                xw_entry (q->x, b + 12, up, xl_usable (q->x) - 12, "..", 2);
            }
            else if (i && xf_g32 (b) == 0 && xf_g16 (b + 4) == q->x->bs)
                xl_empty (q->x, b);
            else
                continue;
            f->changed[i] |= 1;
        }
}

static int
xl_insert (struct xl *q, struct xl_file *f, uint32_t i, const unsigned char *name, size_t n, uint32_t number, int type)
{
    unsigned char *b = xl_block (q, f, i), *e;
    size_t at = 0, need = xl_need (n);

    while (b && (e = xl_next (q->x, b, &at)) != NULL)
    {
        size_t whole = xf_g16 (e + 4), own = xf_g32 (e) ? xl_need (e[6]) : 0;

        if (whole < own + need)
            continue;
        if (own)
        {
            xf_p16 (e + 4, (uint32_t) own);
            e += own;
        }
        xf_p32 (e, number);
        xf_p16 (e + 4, (uint32_t) (whole - own));
        e[6] = (unsigned char) n;
        e[7] = (unsigned char) (q->x->incompat & FI_FILETYPE ? type : 0);
        memcpy (e + 8, name, n);
        f->changed[i] |= 1;
        return 0;
    }
    return -1;
}

struct xl_name { uint32_t hash; unsigned char *e; };

static int
xl_name_order (const void *a, const void *b)
{
    const struct xl_name *x = a, *y = b;

    return x->hash != y->hash ? x->hash < y->hash ? -1 : 1 : x->e < y->e ? -1 : x->e > y->e;
}

/* The names LIST from FROM up to TO in block I, one behind the other. */
static void
xl_fill (struct xl *q, struct xl_file *f, uint32_t i, const struct xl_name *list, size_t from, size_t to)
{
    unsigned char *b = xf_alloc (q->x->bs), *last = NULL;
    size_t at = 0, usable = xl_usable (q->x);

    xl_empty (q->x, b);
    for (; from < to; from++)
    {
        size_t n = xl_need (list[from].e[6]);

        last = b + at;
        memcpy (last, list[from].e, 8u + list[from].e[6]);
        xf_p16 (last + 4, (uint32_t) n);
        at += n;
    }
    if (last)
        xf_p16 (last + 4, (uint32_t) (usable - (size_t) (last - b)));
    free (f->block[i]);
    f->block[i] = b;
    f->changed[i] |= 1;
}

/* A full leaf becomes two, the names with the higher half of the hashes in a
   new block. 0, or -1 when the index has no room for it. */
static int
xl_split (struct xl *q, struct xl_file *f, struct xl_way *way, int kind)
{
    int level = way->levels - 1;
    unsigned char *entry = way->step[level].entry, *b, *e, *old, *at;
    uint32_t count = way->step[level].count, fresh, hash;
    size_t from = 0, n = 0, split = 0, sum = 0, half = 0;
    struct xl_name *list;

    if (count >= xf_g16 (entry) || (b = xl_block (q, f, way->leaf)) == NULL)
        return -1;
    old = xf_alloc (q->x->bs);
    memcpy (old, b, q->x->bs);
    list = xf_alloc (q->x->bs / 12 * sizeof *list);
    while ((e = xl_next (q->x, old, &from)) != NULL)
        if (xf_g32 (e) && e[6])
        {
            list[n++] = (struct xl_name) { xl_hash (q->x, kind, e + 8, e[6]), e };
            sum += xl_need (e[6]);
        }
    if (n < 2 || from != xl_usable (q->x))
    {
        free (list);
        free (old);
        return -1;
    }
    qsort (list, n, sizeof *list, xl_name_order);
    while (split < n - 1 && (split == 0 || half + xl_need (list[split].e[6]) <= sum / 2))
        half += xl_need (list[split++].e[6]);
    hash = list[split].hash | (list[split].hash == list[split - 1].hash);
    fresh = xl_longer (q, f);
    xl_fill (q, f, way->leaf, list, 0, split);
    f->changed[way->leaf] |= 2;
    xl_fill (q, f, fresh, list, split, n);
    at = entry + (way->step[level].i + 1) * 8;
    memmove (at + 8, at, (count - way->step[level].i - 1) * 8);
    xf_p32 (at, hash);
    xf_p32 (at + 4, fresh);
    xf_p16 (entry + 2, count + 1);
    f->changed[way->step[level].block] |= 1;
    free (list);
    free (old);
    return 0;
}

/* A folder that outgrows its first block gets an index, as the kernel does it. */
static int
xl_make_index (struct xl *q, struct xl_file *f)
{
    struct xf *x = q->x;
    unsigned char *b = xl_block (q, f, 0), *e, *first, *second;
    size_t at = 0, n = 0;
    struct xl_name *list;
    uint32_t leaf, kind = x->sb[SB_HASH], up;

    if (f->blocks != 1 || b == NULL || !(x->compat & FC_DIR_INDEX) || xf_g32 (f->inode + 32) & XL_FOLD || kind > 2)
        return -1;
    first = xl_next (x, b, &at);
    second = first ? xl_next (x, b, &at) : NULL;
    if (second == NULL || first[6] != 1 || first[8] != '.' || xf_g16 (first + 4) != 12 || second[6] != 2 || memcmp (second + 8, "..", 2))
        return -1;
    up = xf_g32 (second);
    list = xf_alloc (x->bs / 12 * sizeof *list);
    while ((e = xl_next (x, b, &at)) != NULL)
        if (xf_g32 (e) && e[6])
            list[n++] = (struct xl_name) { 0, e };
    if (at != xl_usable (x))
    {
        free (list);
        return -1;
    }
    leaf = xl_longer (q, f);
    xl_fill (q, f, leaf, list, 0, n);
    free (list);
    memset (b, 0, x->bs);
    xw_entry (x, b, f->number, 12, ".", 2);
    xw_entry (x, b + 12, up, x->bs - 12, "..", 2);
    b[28] = (unsigned char) kind;
    b[29] = 8;
    xf_p16 (b + 32, (x->bs - 32) / 8 - (x->ro_compat & FR_CSUM ? 1 : 0));
    xf_p16 (b + 34, 1);
    xf_p32 (b + 36, leaf);
    f->changed[0] |= 1;
    xf_p32 (f->inode + 32, xf_g32 (f->inode + 32) | XL_INDEX);
    return 0;
}

static void
xl_add_name (struct xl *q, struct xl_file *f, const unsigned char *name, size_t n, uint32_t number, int type)
{
    struct xl_way way;
    uint32_t hash;

    for (int tries = 0; ; tries++)
    {
        if (!(xf_g32 (f->inode + 32) & XL_INDEX))
        {
            uint32_t i = 0;

            while (i < f->blocks && xl_insert (q, f, i, name, n, number, type))
                i++;
            if (i < f->blocks)
                return;
            if (tries == 0 && xl_make_index (q, f) == 0)
                continue;
            xl_insert (q, f, xl_longer (q, f), name, n, number, type);
            return;
        }
        if (xl_find_way (q, f, name, n, &way, &hash) == 0)
        {
            if (xl_insert (q, f, way.leaf, name, n, number, type) == 0)
                return;
            if (tries < 20 && xl_split (q, f, &way, f->block[0][28]) == 0)
                continue;
        }
        xl_drop_index (q, f);
    }
}

static int
xl_lower (struct xl *q, uint32_t number)
{
    struct xl_file *f;
    uint32_t links;
    int r = xl_get (q, number, &f);

    if (r || f->dead)
        return r;
    links = xf_g16 (f->inode + 26);
    if (xl_is_dir (f) || links <= 1)
    {
        f->dead = 1;
        links = 1;
    }
    xf_p16 (f->inode + 26, links - 1);
    return 0;
}

/* A record with a name. */
static int
xl_name (struct xl *q, int tag, uint32_t parent, uint32_t number, const unsigned char *name, size_t n)
{
    static const unsigned char types[] = { 0, 5, 3, 0, 2, 0, 4, 0, 1, 0, 7, 0, 6, 0, 0, 0 };
    const struct xf *x = q->x;
    struct xl_file *dir, *f;
    unsigned char *e, *previous;
    uint32_t block;
    int r = xl_open_dir (q, parent, &dir);

    if (r)
        return r;
    if (n == 0 || n > 255 || (!(xf_g32 (dir->inode + 32) & XL_CRYPT) && (memchr (name, '/', n) || memchr (name, 0, n)))
        || (name[0] == '.' && (n == 1 || (n == 2 && name[1] == '.'))))
        return xl_no (q, "a record has a name that no file can have");
    e = xl_find (q, dir, name, n, &block, &previous);
    if (tag == XL_UNLINK)
    {
        if (e == NULL || xf_g32 (e) != number)
            return 0;                   /* it is gone already */
        if (previous)
            xf_p16 (previous + 4, xf_g16 (previous + 4) + xf_g16 (e + 4));
        else
            xf_p32 (e, 0);
        dir->changed[block] |= 1;
        return xl_lower (q, number);
    }
    r = xl_get (q, number, &f);
    if (r)
        return r;
    if (f->dead && f->fresh && xf_g16 (f->inode) == 0)
        return xl_no (q, "a name leads to an inode that is not in use");
    if (e && xf_g32 (e) == number)
        return 0;
    if (tag == XL_LINK && xl_is_dir (f))
        return xl_no (q, "a folder has a second name");
    if (xl_is_dir (f))
    {
        if (!f->fresh)
        {   /* somebody may have written a part of all this before */
            unsigned char *b, *up;
            size_t at = 0;

            if ((r = xl_open_dir (q, number, &f)))
                return r;
            b = xl_block (q, f, 0);
            up = b && xl_next (x, b, &at) && at == 12 ? b + 12 : NULL;
            if (up == NULL || up[6] != 2 || memcmp (up + 8, "..", 2) || xf_g32 (up) != parent)
                return xl_no (q, "a folder has a second name");
        }
        else if (f->parent)
            return xl_no (q, "a folder has a second name");
        f->parent = parent;
    }
    if (e)
    {
        uint32_t before = xf_g32 (e);

        xf_p32 (e, number);
        e[7] = (unsigned char) (q->x->incompat & FI_FILETYPE ? types[xf_g16 (f->inode) >> 12] : 0);
        dir->changed[block] |= 1;
        return xl_lower (q, before);
    }
    xl_add_name (q, dir, name, n, number, types[xf_g16 (f->inode) >> 12]);
    return 0;
}

/* The links of a folder are those of the folders in it, and two. */
static int
xl_count_links (struct xl *q, struct xl_file *f)
{
    unsigned char *b, *e, *inode = xf_alloc (q->x->inode_size);
    uint32_t links = 2;
    int r = 0;

    for (uint32_t i = 0; i < f->blocks && r == 0; i++)
    {
        size_t at = 0;

        if ((b = xl_block (q, f, i)) == NULL)
        {
            r = xl_no (q, "a folder that a record changes is damaged");
            break;
        }
        while ((e = xl_next (q->x, b, &at)) != NULL && r == 0)
        {
            uint32_t number = xf_g32 (e);
            int dir = e[7] == 2;

            if (number == 0 || (e[6] == 1 && e[8] == '.') || (e[6] == 2 && e[8] == '.' && e[9] == '.'))
                continue;
            if (!(q->x->incompat & FI_FILETYPE))
            {
                struct xl_file **known = xl_slot (q, number);

                if (*known == NULL && (number > q->x->inodes || xf_inode (q->x, number, inode)))
                    r = xl_no (q, "a folder that a record changes is damaged");
                else
                    dir = (xf_g16 (*known ? (*known)->inode : inode) & 0170000) == 0040000;
            }
            links += dir;
        }
    }
    free (inode);
    xf_p16 (f->inode + 26, links >= 65000 ? 1 : links);
    return r;
}

/* ---- does it fit into the filesystem? ---- */

static void
xl_head (struct xl *q, uint64_t at, uint64_t n)
{
    for (uint64_t i = 0; i < n; i++)
        if (at + i < q->x->blocks)
            xw_bits_set (&q->heads, at + i);
}

struct xl_look { struct xl *q; int found; };

static int
xl_look (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct xl_look *l = data;

    (void) kind, (void) logical, (void) block;
    for (uint32_t i = 0; i < count; i++)
        if (xw_bits_get (&l->q->taken, at + i))
            return l->found = 1;
    return 0;
}

/* The bitmaps say that blocks of the records are in use already. It may be that
   somebody wrote only a part of all this before; not when another file has them. */
static int
xl_owners (struct xl *q)
{
    struct xf *x = q->x;
    struct xl_look l = { q, 0 };
    unsigned char *inode = xf_alloc (x->inode_size);

    for (uint32_t number = 1; number <= x->inodes && !l.found; number++)
    {
        uint32_t g = (number - 1) / x->group_inodes, bit = (number - 1) % x->group_inodes;
        uint64_t at;

        if (!xf_bit (xw_inode_map (q->w, g), bit) || *xl_slot (q, number) || xf_inode (x, number, inode) || (xf_g16 (inode + 26) == 0 && number > 10))
            continue;
        xg_walk (x, inode, xl_look, &l);
        at = xl_attributes (x, inode);
        l.found |= at && at < x->blocks && xw_bits_get (&q->taken, at);
    }
    free (inode);
    return l.found;
}

static int
xl_fits (struct xl *q)
{
    struct xf *x = q->x;
    uint64_t need = 0, free = 0;
    int doubt = 0, r = 0;

    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t super, table, single;
        uint32_t count;

        free += xf_gd_count (x, g, GD_FREE_BLOCKS);     /* the total is not kept up to date */
        if (xf_group_heads (x, g, &super, &table, &single, &count))
            xl_head (q, super, 1);
        if (table)
            xl_head (q, table, count);
        if (single)
            xl_head (q, single, 1);
        xl_head (q, xf_gd_block (x, g, GD_BLOCK_MAP), 1);
        xl_head (q, xf_gd_block (x, g, GD_INODE_MAP), 1);
        xl_head (q, xf_gd_block (x, g, GD_TABLE), x->table_blocks);
    }
    for (size_t i = 0; i < q->room && r == 0; i++)
    {
        struct xl_file *f = q->file[i];

        if (f == NULL || f->dead)
            continue;
        if (xl_is_dir (f))
        {
            struct xl_file *same;

            if ((r = xl_open_dir (q, f->number, &same)) || (r = xl_count_links (q, f)))
                break;
            for (uint32_t k = 0; k < f->blocks; k++)
                need += f->at[k] == 0;
            need += f->blocks / 32 + 6;
        }
        else
            need += f->n / 32 + 6;
        for (size_t k = 0; k < f->old.n && !(xf_g32 (f->inode + 32) & XL_EXTENTS) && !f->fresh; k++)
            for (uint32_t m = 0; m < f->old.run[k].count; m++)
                xw_bits_set (&q->taken, f->old.run[k].at + m);          /* its map stays */
        for (size_t k = 0; k < f->n && r == 0; k++)
            for (uint32_t m = 0; m < f->run[k].count; m++)
            {
                uint64_t at = f->run[k].at + m;

                if (!xg_place (x, at, 1) || xw_bits_get (&q->heads, at) || xw_bits_get (&q->taken, at))
                {
                    r = xl_no (q, "two files would have the same block, or one a block of the filesystem");
                    break;
                }
                xw_bits_set (&q->taken, at);
                need += !xw_bits_get (&q->mine, at);
                doubt |= !xw_bits_get (&q->mine, at) && xw_used (q->w, at);
            }
    }
    if (r == 0 && doubt && xl_owners (q))
        r = xl_no (q, "a file would get a block of another one");
    if (r == 0 && need > free)
        r = xl_no (q, "there may not be enough room");
    return r ? r : q->w->error;
}

/* ---- writing ---- */

/* One user less for the block of attributes AT. */
static void
xl_leave_attributes (struct xl *q, uint64_t at)
{
    struct xf *x = q->x;
    unsigned char *b = xf_alloc (x->bs), id[8];

    if (xg_place (x, at, 1) && xf_read (x, at, b) == 0 && xf_g32 (b) == 0xEA020000)
    {
        if (xf_g32 (b + 4) <= 1)
            xw_mark (q->w, at, 0);
        else
        {
            xf_p32 (b + 4, xf_g32 (b + 4) - 1);
            xf_p32 (b + 16, 0);
            xf_p64 (id, at);
            if (x->ro_compat & FR_CSUM)
                xf_p32 (b + 16, xf_crc (xf_crc (x->seed, id, 8), b, x->bs));
            xw_block (q->w, at, b);
        }
    }
    free (b);
}

/* The blocks of a folder and where they are. */
static void
xl_write_dir (struct xl *q, struct xl_file *f)
{
    struct xf *x = q->x;
    struct xg_sums s = { .w = q->w, .had = 1, .number = f->number, .inode = f->inode, .kind = 1 };
    uint64_t goal = f->at[0] ? f->at[0] : xf_group_first (x, (f->number - 1) / x->group_inodes);

    s.indexed = (xf_g32 (f->inode + 32) & XL_INDEX) != 0;
    f->n = 0;
    for (uint32_t i = 0; i < f->blocks; i++)
    {
        if (f->at[i] == 0 && f->block[i])
        {
            f->at[i] = xw_take (q->w, goal);
            if (f->at[i])
                xw_bits_set (&q->places->fresh, f->at[i]);
        }
        if (f->at[i] == 0)
            continue;                   /* a hole that was there before */
        goal = f->at[i] + 1;
        if (i == 0 || f->changed[i])
        {
            unsigned char *b = xl_block (q, f, i);

            if (b && x->ro_compat & FR_CSUM)
                xg_directory (&s, i, b);
            if (f->changed[i] & 2)
                xw_bits_set (&q->places->last, f->at[i]);
            if (b && f->changed[i])
                xw_block (q->w, f->at[i], b);
        }
        if (f->n && f->run[f->n - 1].at + f->run[f->n - 1].count == f->at[i] && f->run[f->n - 1].logical + f->run[f->n - 1].count == i
            && f->run[f->n - 1].count < 32768)
            f->run[f->n - 1].count++;
        else
            *xl_run_room (f, f->n) = (struct xl_run) { i, 1, f->at[i], 0 };
    }
    xw_set_size (f->inode, (uint64_t) f->blocks * x->bs);
}

static int
xl_new_map (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    (void) logical, (void) count, (void) block;
    if (kind == XG_MAP)
        xw_bits_set (data, at);
    return 0;
}

static void
xl_write_file (struct xl *q, struct xl_file *f)
{
    struct xf *x = q->x;
    uint32_t flags = xf_g32 (f->inode + 32);

    if (f->dead)
    {
        xw_set_size (f->inode, 0);
        xw_set_blocks (x, f->inode, 0);
        xf_p16 (f->inode + 26, 0);
        xf_p32 (f->inode + 104, 0);
        xf_p16 (f->inode + 118, 0);
        if (xf_g32 (x->sb + SB_LAST_ORPHAN) == 0)       /* else this leads to the next orphan */
            xf_p32 (f->inode + 20, (uint32_t) q->w->now);
        memset (f->inode + 40, 0, 60);
        if (flags & XL_EXTENTS)
            xw_node (f->inode + 40, 60, 0, 0);
        xf_p32 (f->inode + 32, flags & ~(uint32_t) XL_INDEX);
    }
    else
    {
        if (xl_is_dir (f))
            xl_write_dir (q, f);
        if (flags & XL_EXTENTS)
        {
            struct xw_runs runs = { 0 };
            uint64_t blocks = f->attributes != 0;

            for (size_t i = 0; i < f->n; i++)
            {
                const struct xl_run *r = f->run + i;
                struct xw_run *last = runs.n ? runs.run + runs.n - 1 : NULL;
                uint32_t had = last ? last->count & 32767 : 0;

                blocks += r->count;
                if (last && had && last->logical + had == r->logical && last->at + had == r->at && had + r->count < 32768 && (last->count > 32768) == r->unwritten)
                    last->count += r->count;
                else
                {
                    if (runs.n == runs.room)
                    {
                        last = realloc (runs.run, (runs.room = runs.room ? runs.room * 2 : 16) * sizeof *last);
                        if (last == NULL)
                            _exit (1);
                        runs.run = last;
                    }
                    runs.run[runs.n++] = (struct xw_run) { r->logical, r->count + (r->unwritten ? 32768 : 0), r->at };
                }
            }
            blocks += xw_map_extents (q->w, f->number, f->inode, &runs, f->n ? f->run[0].at : xf_group_first (x, (f->number - 1) / x->group_inodes));
            free (runs.run);
            if (xf_g16 (f->inode + 46))
                xg_walk (x, f->inode, xl_new_map, &q->places->fresh);
            if (flags & XL_HUGE && x->ro_compat & FR_HUGE_FILE)
            {
                xf_p32 (f->inode + 28, (uint32_t) blocks);
                xf_p16 (f->inode + 116, (uint32_t) (blocks >> 32));
            }
            else
                xw_set_blocks (x, f->inode, blocks);
        }
    }
    if (f->was && (f->dead || f->was_dir != xl_is_dir (f)))
        xw_mark_inode (q->w, f->number, 0, f->was_dir);
    if (!f->dead && (!f->was || f->was_dir != xl_is_dir (f)))
        xw_mark_inode (q->w, f->number, 1, xl_is_dir (f));
    if (f->was || !f->dead)
        xw_put_inode (q->w, f->number, f->inode);
}

static void
xl_write (struct xl *q)
{
    struct xf *x = q->x;
    uint64_t blocks = 0;
    uint32_t inodes = 0;

    /* The kernel brings the totals up to date only when it is done with a filesystem. */
    for (uint32_t g = 0; g < x->groups; g++)
    {
        blocks += xf_gd_count (x, g, GD_FREE_BLOCKS);
        inodes += xf_gd_count (x, g, GD_FREE_INODES);
    }
    xw_set_free_blocks (x, blocks);
    xf_p32 (x->sb + SB_FREE_INODES, inodes);
    /* What is new gets places that nobody has, nor had before: so it can be
       written before anything leads to it. */
    for (size_t i = 0; i < q->room; i++)
        for (size_t k = 0; q->file[i] && !q->file[i]->dead && k < q->file[i]->n; k++)
            xw_mark_run (q->w, q->file[i]->run[k].at, q->file[i]->run[k].count, 1);
    for (size_t i = 0; i < q->room; i++)
        if (q->file[i])
            xl_write_file (q, q->file[i]);
    for (size_t i = 0; i < q->room; i++)
        for (size_t k = 0; q->file[i] && k < q->file[i]->old.n; k++)
            for (uint32_t m = 0; m < q->file[i]->old.run[k].count; m++)
                if (!xw_bits_get (&q->taken, q->file[i]->old.run[k].at + m) && !xw_bits_get (&q->places->fresh, q->file[i]->old.run[k].at + m))
                    xw_mark (q->w, q->file[i]->old.run[k].at + m, 0);
    for (size_t i = 0; i < q->room; i++)
        if (q->file[i] && q->file[i]->old_attributes && (q->file[i]->dead || q->file[i]->drop_attributes))
            xl_leave_attributes (q, q->file[i]->old_attributes);
}

/* Bring the N bytes of records at P into the filesystem of W, whose log is in
   its places already. 0; XJ_FAST_WAITS, and nothing was changed, with the reason
   in WHY; or an error. PLACES: for the order in which this is written. */
static int
xl_replay (struct xw *w, const unsigned char *p, size_t n, struct xl_places *places, const char **why)
{
    struct xf *x = w->x;
    struct xl q = { .w = w, .x = x, .places = places };
    int r = 0;

    if (x->ratio != 1 || x->bs > 32768 || !(x->incompat & FI_EXTENTS))
        r = xl_no (&q, x->ratio != 1 ? "it has clusters" : "it is of a kind that has none");
    xw_bits_begin (&places->fresh, x->blocks);
    xw_bits_begin (&places->last, x->blocks);
    xw_bits_begin (&q.mine, x->blocks);
    xw_bits_begin (&q.taken, x->blocks);
    xw_bits_begin (&q.heads, x->blocks);
    for (size_t at = 0; r == 0 && at + 4 <= n;)
    {
        uint32_t tag = xf_g16 (p + at), length = xf_g16 (p + at + 2);
        const unsigned char *d = p + at + 4;

        if (at + 4 + length > n)
            r = xl_no (&q, "a record is cut off");
        else if (tag == XL_ADD && length >= 16)
            r = xl_range (&q, xf_g32 (d), xf_g32 (d + 4), xf_g16 (d + 8), xf_g32 (d + 12) | (uint64_t) xf_g16 (d + 10) << 32, 1);
        else if (tag == XL_DEL && length >= 12)
            r = xl_range (&q, xf_g32 (d), xf_g32 (d + 4), xf_g32 (d + 8), 0, 0);
        else if ((tag == XL_CREAT || tag == XL_LINK || tag == XL_UNLINK) && length > 8)
            r = xl_name (&q, (int) tag, xf_g32 (d), xf_g32 (d + 4), d + 8, length - 8);
        else if (tag == XL_INODE && length >= 4)
            r = xl_inode (&q, xf_g32 (d), d + 4, length - 4);
        else if (tag < 7)
            r = xl_no (&q, "a record is too short");
        at += 4 + length;
    }
    if (r == 0 && q.n && (r = xl_fits (&q)) == 0)
    {
        xl_write (&q);
        r = w->error;
    }
    for (size_t i = 0; i < q.room; i++)
        if (q.file[i])
        {
            xl_forget_dir (q.file[i]);
            free (q.file[i]->inode);
            free (q.file[i]->run);
            free (q.file[i]->old.run);
            free (q.file[i]);
        }
    free (q.file);
    xw_bits_free (&q.mine);
    xw_bits_free (&q.taken);
    xw_bits_free (&q.heads);
    *why = q.why;
    return r;
}

#endif
