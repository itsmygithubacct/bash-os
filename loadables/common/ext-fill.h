/* SPDX-License-Identifier: MIT */
/* Files for an ext filesystem that is being made or changed: contents, whole
   directory trees, extended attributes, quota files, the MMP block. Written
   from the kernel's documentation of the format and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_EXT_FILL_H
#define BOS_EXT_FILL_H

#include <dirent.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>

#include "ext-make.h"

/* ---- one file, block after block ---- */

struct xp
{
    struct xw *w;
    uint32_t number;
    unsigned char *inode;
    int extents;
    struct xw_runs runs;
    struct xw_map map;
    uint64_t next, count, last, last_at, leaf;
};

/* Where the blocks of inode NUMBER had best begin. */
static uint64_t
xp_goal (const struct xf *x, uint32_t number)
{
    uint32_t g = (number - 1) / x->group_inodes, flex = x->incompat & FI_FLEX_BG && x->sb[SB_LOG_FLEX] ? 1u << x->sb[SB_LOG_FLEX] : 1;

    if (flex > 1)
        g &= ~(flex - 1);
    return xf_group_first (x, g);
}

static void
xp_begin (struct xp *p, struct xw *w, uint32_t number, unsigned char *inode)
{
    memset (p, 0, sizeof *p);
    p->w = w;
    p->number = number;
    p->inode = inode;
    p->extents = (w->x->incompat & FI_EXTENTS) != 0;
    p->next = xp_goal (w->x, number);
    if (!p->extents)
        xw_map_begin (&p->map, w, inode, p->next);
}

/* A place for block N of the file. */
static uint64_t
xp_block (struct xp *p, uint64_t n)
{
    const struct xf *x = p->w->x;
    uint64_t at;
    size_t runs = p->runs.n;

    if (!p->extents)
        return xw_map_put (&p->map, n, 0) + 0 * p->count++;
    if (p->last_at && x->ratio > 1 && n / x->ratio == p->last / x->ratio)
        at = p->last_at + (n - p->last);
    else
    {
        at = xw_take (p->w, p->next);
        if (at == 0)
            return 0;
        at += n % x->ratio;
        p->count += x->ratio;
    }
    xw_add_run (&p->runs, (uint32_t) n, at, 1);
    p->last = n;
    p->last_at = at;
    p->next = at + 1;
    if (runs == 4 && p->runs.n == 5 && !p->w->error)
        p->leaf = xw_take (p->w, p->next);
    return at;
}

/* The map is complete: EXTRA blocks more belong to the inode. */
static void
xp_end (struct xp *p, uint64_t size, uint64_t extra)
{
    p->w->leaf = p->leaf;
    if (p->extents)
        p->count += xw_map_extents (p->w, p->number, p->inode, &p->runs, p->next);
    else
    {
        xw_map_end (&p->map);
        p->count += p->map.mapped;
    }
    xw_set_size (p->inode, size);
    xw_set_blocks (p->w->x, p->inode, p->count + extra);
    free (p->runs.run);
}

/* ---- quota files ---- */

struct xq_use { uint32_t id; uint64_t bytes, inodes; };
struct xq { struct xq_use *use; size_t n; };

static int
xq_order (const void *a, const void *b)
{
    uint32_t x = ((const struct xq_use *) a)->id, y = ((const struct xq_use *) b)->id;

    return x < y ? -1 : x > y;
}

static void
xq_add (struct xq *q, uint32_t id, uint64_t bytes, uint32_t inodes)
{
    size_t i;

    for (i = 0; i < q->n && q->use[i].id != id; i++)
        ;
    if (i == q->n)
    {
        struct xq_use *use = realloc (q->use, (q->n + 1) * sizeof *use);

        if (use == NULL)
            _exit (1);
        q->use = use;
        q->use[q->n++] = (struct xq_use) { id, 0, 0 };
    }
    q->use[i].bytes += bytes;
    q->use[i].inodes += inodes;
}

/* How many attributes in AREA, SIZE bytes, have their value in an inode of its own. */
static uint32_t
xq_values_in (const unsigned char *area, size_t size)
{
    uint32_t n = 0;

    for (size_t at = 0; size - at >= 20 && xf_g32 (area + at); at += (16u + area[at] + 3) & ~3u)
    {
        n += xf_g32 (area + at + 4) != 0;
        if (((16u + area[at] + 3) & ~3u) > size - at)
            break;
    }
    return n;
}

/* The same for INODE with its attribute block: its owner answers for them. */
static uint32_t
xq_values (const struct xf *x, const unsigned char *inode)
{
    uint64_t at = xf_g32 (inode + 104) | (uint64_t) xf_g16 (inode + 118) << 32;
    uint32_t extra = x->inode_size > 128 ? xf_g16 (inode + 128) : 0, n = 0;

    if (!(x->incompat & FI_EA_INODE))
        return 0;
    if (extra && 128 + extra + 8 <= x->inode_size && xf_g32 (inode + 128 + extra) == 0xEA020000)
        n = xq_values_in (inode + 132 + extra, x->inode_size - 132 - extra);
    if (at && at < x->blocks)
    {
        unsigned char *b = xf_alloc (x->bs);

        if (xf_read (x, at, b) == 0 && xf_g32 (b) == 0xEA020000)
            n += xq_values_in (b + 32, x->bs - 32);
        free (b);
    }
    return n;
}

/* Count what every user (0), group (1) or project (2) owns. */
static void
xq_count (struct xw *w, int kind, struct xq *q)
{
    const struct xf *x = w->x;
    unsigned char *inode = xf_alloc (x->inode_size);
    uint32_t own = xf_g32 (x->sb + SB_FIRST_INODE);

    memset (q, 0, sizeof *q);
    if (own < 11 || own > x->inodes)
        own = 11;                       /* damaged */
    for (uint32_t i = 2; i <= x->inodes; i = i == 2 ? own : i + 1)
    {
        uint32_t id;

        if ((i - 1) % x->group_inodes == 0 && xw_lazy (x) && xf_g16 (xf_gd (x, (i - 1) / x->group_inodes) + GD_FLAGS) & GF_INODE_UNINIT)
        {
            i += x->group_inodes - 1;
            continue;
        }
        if (!xf_bit (xw_inode_map (w, (i - 1) / x->group_inodes), (i - 1) % x->group_inodes) || i == xf_g32 (x->sb + SB_PROJECT_QUOTA)
            || i == xf_g32 (x->sb + SB_ORPHAN_FILE) || xf_inode (x, i, inode) || xf_g16 (inode + 26) == 0
            || xf_g32 (inode + 32) & 0x200000)  /* holds an attribute of another one: counted there */
            continue;
        id = kind == 0 ? xf_g16 (inode + 2) | xf_g16 (inode + 120) << 16 : kind == 1 ? xf_g16 (inode + 24) | xf_g16 (inode + 122) << 16
             : x->inode_size > 128 && xf_g16 (inode + 128) >= 32 ? xf_g32 (inode + 156) : 0;
        xq_add (q, id, (xf_g32 (inode + 28) | (uint64_t) xf_g16 (inode + 116) << 32) * (xf_g32 (inode + 32) & 0x40000 ? x->bs : 512), 1 + xq_values (x, inode));
    }
    if (q->n)
        qsort (q->use, q->n, sizeof *q->use, xq_order);
    free (inode);
}

/* What a quota file said before it is written anew: entries of 72 bytes, whose
   limits stay, and its header. */
struct xq_old { unsigned char *entries, head[24]; size_t n; };
static const struct xq_old *xq_before;

/* Write the quota file of KIND as inode NUMBER. */
static void
xq_write (struct xw *w, int kind, uint32_t number)
{
    static const uint32_t magic[] = { 0xD9C01F11, 0xD9C01927, 0xD9C03F14 };
    struct xf *x = w->x;
    /* These files have blocks of 1024 bytes in every filesystem. */
    enum { QB = 1024, refs = QB / 4, room = (QB - 16) / 72 };
    uint32_t blocks = 2, depth = 0, leaf = 0, used = 0, per = x->bs / QB, n;
    unsigned char *file, *inode = xw_new_inode (w, 0100600, 1);
    uint64_t *at;
    struct xq q;
    struct xp p;
    size_t most;

    for (uint64_t reach = 1; reach < (uint64_t) 1 << 32; reach *= refs)
        depth++;
    xq_count (w, kind, &q);
    for (size_t i = 0; xq_before && i < xq_before->n; i++)
    {
        uint32_t id = xf_g32 (xq_before->entries + i * 72);
        size_t had = q.n, k;

        for (k = 0; k < had && q.use[k].id != id; k++)
            ;
        if (k == had)
            xq_add (&q, id, 0, 0);       /* it has limits only */
    }
    if (xq_before && q.n)
        qsort (q.use, q.n, sizeof *q.use, xq_order);
    most = 2 + q.n * (depth + 1);
    file = xf_alloc ((most + per) * QB);
    for (size_t i = 0; i < q.n; i++)
    {
        uint32_t block = 1;
        unsigned char *e;

        for (uint32_t level = 0; level < depth; level++)
        {
            uint64_t unit = 1;
            unsigned char *ref;

            for (uint32_t k = level + 1; k < depth; k++)
                unit *= refs;
            ref = file + (size_t) block * QB + q.use[i].id / unit % refs * 4;
            if (level == depth - 1)
            {
                if (leaf == 0 || used == room)
                {
                    leaf = blocks++;
                    used = 0;
                }
                xf_p32 (ref, leaf);
            }
            else if (xf_g32 (ref) == 0)
                xf_p32 (ref, blocks++);
            block = xf_g32 (ref);
        }
        e = file + (size_t) leaf * QB;
        xf_p16 (e + 8, used + 1);
        e += 16 + used++ * 72;
        for (size_t k = 0; xq_before && k < xq_before->n; k++)
            if (xf_g32 (xq_before->entries + k * 72) == q.use[i].id)
                memcpy (e, xq_before->entries + k * 72, 72);
        xf_p32 (e, q.use[i].id);
        xf_p64 (e + 24, q.use[i].inodes);
        xf_p64 (e + 48, q.use[i].bytes);
    }
    xf_p32 (file, magic[kind]);
    xf_p32 (file + 4, 1);
    xf_p32 (file + 8, 7 * 86400);
    xf_p32 (file + 12, 7 * 86400);
    if (xq_before)
        memcpy (file + 8, xq_before->head + 8, 12);
    xf_p32 (file + 20, blocks);
    xf_p32 (file + 28, used < room ? leaf : 0);
    /* The root of the tree is the last block to be written, and so to get a
       place. */
    n = (blocks + per - 1) / per;
    at = xf_alloc (n * sizeof *at);
    xw_mark_inode (w, number, 1, 0);
    xf_p32 (inode + 32, 0x10);
    xp_begin (&p, w, number, inode);
    if (x->ratio == 1)
    {
        for (uint32_t i = 0; i < blocks; i++)
        {
            uint32_t k = (i == 0 ? 0 : i == blocks - 1 ? 1 : i + 1) / per;

            if (at[k] == 0)
            {
                at[k] = xw_take (w, p.next);
                p.next = at[k] + 1;
                p.count++;
            }
        }
        for (uint32_t i = 0; i < n; i++)
            if (p.extents)
                xw_add_run (&p.runs, i, at[i], 1);
            else
                xw_map_put (&p.map, i, at[i]);
    }
    else
        for (uint32_t i = 0; i < n; i++)
            at[i] = xp_block (&p, i);
    if (x->ratio > 1 && p.extents && per == 1 && p.runs.n && p.runs.run[0].count > 2)
    {   /* the map of a file whose block 1 came last */
        struct xw_runs all = p.runs;

        memset (&p.runs, 0, sizeof p.runs);
        xw_add_run (&p.runs, 0, all.run[0].at, 2);
        all.run[0].at += 2;
        all.run[0].logical = 2;
        all.run[0].count -= 2;
        for (size_t i = 0; i < all.n; i++)
        {
            /* The count of the run before keeps the two apart. */
            uint32_t count = p.runs.run[p.runs.n - 1].count;

            p.runs.run[p.runs.n - 1].count = 40000;
            xw_add_run (&p.runs, all.run[i].logical, all.run[i].at, all.run[i].count);
            p.runs.run[p.runs.n - 2].count = count;
        }
        free (all.run);
    }
    for (uint32_t i = 0; i < n && !w->error; i++)
        xw_block (w, at[i], file + (size_t) i * x->bs);
    xp_end (&p, (uint64_t) blocks * QB, 0);
    xw_put_inode (w, number, inode);
    xf_p32 (x->sb + (kind == 0 ? SB_USER_QUOTA : kind == 1 ? SB_GROUP_QUOTA : SB_PROJECT_QUOTA), number);
    free (at);
    free (file);
    free (inode);
    free (q.use);
}

/* ---- the MMP block ---- */

static void XF_UNUSED
xw_make_mmp (struct xw *w, uint32_t interval, const char *device)
{
    struct xf *x = w->x;
    unsigned char *m = xf_alloc (x->bs);
    uint64_t at = xw_take (w, x->first);
    const char *name = strrchr (device, '/');

    if (interval == 0)
        interval = 5;
    xf_p32 (m, 0x4D4D50);
    xf_p32 (m + 4, 0xFF4D4D50);
    xf_p64 (m + 8, (uint64_t) time (NULL));
    gethostname ((char *) m + 16, 63);
    strncpy ((char *) m + 80, name ? name + 1 : device, 31);
    xf_p16 (m + 112, interval);
    if (x->ro_compat & FR_CSUM)
        xf_p32 (m + 1020, xf_crc (x->seed, m, 1020));
    if (at)
        xw_block (w, at, m);
    xf_p64 (x->sb + SB_MMP_BLOCK, at);
    xf_p16 (x->sb + SB_MMP_INTERVAL, interval);
    free (m);
}

/* ---- directories ---- */

struct xd
{
    uint32_t number;
    unsigned char *inode, *data;
    uint32_t blocks;
    uint32_t *slack;                    /* the largest gap in each block, or more */
    uint64_t *at;
    uint32_t links;
    struct xp p;
};

static void
xd_more (struct xw *w, struct xd *d, uint64_t at)
{
    size_t bs = w->x->bs;
    unsigned char *data = realloc (d->data, (d->blocks + 1) * bs);
    uint32_t *slack = realloc (d->slack, (d->blocks + 1) * sizeof *slack);
    uint64_t *places = realloc (d->at, (d->blocks + 1) * sizeof *places);

    if (data == NULL || slack == NULL || places == NULL)
        _exit (1);
    d->data = data;
    d->slack = slack;
    d->at = places;
    memset (data + d->blocks * bs, 0, bs);
    xf_p16 (data + d->blocks * bs + 4, xw_dir_room (w->x) > 65535 ? 0 : (uint32_t) xw_dir_room (w->x));
    slack[d->blocks] = (uint32_t) bs;
    places[d->blocks++] = at;
}

/* A new directory, to be filled. */
static void
xd_new (struct xw *w, struct xd *d, uint32_t number, uint32_t parent, unsigned char *inode)
{
    size_t room = xw_dir_room (w->x);

    memset (d, 0, sizeof *d);
    d->number = number;
    d->inode = inode;
    d->links = 2;
    xp_begin (&d->p, w, number, inode);
    xd_more (w, d, xp_block (&d->p, 0));
    xw_entry (w->x, d->data, number, 12, ".", 2);
    xw_entry (w->x, d->data + 12, parent, room - 12, "..", 2);
}

/* One of the two directories that every filesystem has. */
static int
xd_open (struct xw *w, struct xd *d, uint32_t number)
{
    const struct xf *x = w->x;
    uint32_t blocks;

    memset (d, 0, sizeof *d);
    d->number = number;
    d->inode = xf_alloc (x->inode_size);
    if (xf_inode (x, number, d->inode))
        return -1;
    d->links = xf_g16 (d->inode + 26);
    blocks = xf_g32 (d->inode + 4) / x->bs;
    xp_begin (&d->p, w, number, d->inode);
    for (uint32_t i = 0; i < blocks; i++)
    {
        uint64_t at = xf_file_block (x, d->inode, i);

        xd_more (w, d, at);
        if (xf_read (x, at, d->data + (size_t) i * x->bs))
            return -1;
        if (d->p.extents)
            xw_add_run (&d->p.runs, i, at, 1);
        d->p.last = i;
        d->p.last_at = at;
        d->p.next = at + 1;
        if (i % x->ratio == 0)
            d->p.count += x->ratio;
    }
    return 0;
}

static unsigned char *
xd_find (struct xw *w, struct xd *d, const char *name)
{
    size_t bs = w->x->bs, room = xw_dir_room (w->x), n = strlen (name);

    for (uint32_t b = 0; b < d->blocks; b++)
        for (size_t at = 0; at + 8 <= room;)
        {
            unsigned char *e = d->data + b * bs + at;
            size_t length = xf_g16 (e + 4) ? xf_g16 (e + 4) : bs;

            if (xf_g32 (e) && e[6] == n && memcmp (e + 8, name, n) == 0)
                return e;
            at += length < 8 ? bs : length;
        }
    return NULL;
}

/* Room for an entry named NAME; its place, where the number and the type
   still have to be put. */
static unsigned char *
xd_add (struct xw *w, struct xd *d, const char *name)
{
    size_t bs = w->x->bs, room = xw_dir_room (w->x), need = (8 + strlen (name) + 3) & ~(size_t) 3;

    for (uint32_t b = 0;; b++)
    {
        uint32_t widest = 0;

        if (b == d->blocks)
        {
            uint64_t at = xp_block (&d->p, b);

            if (at == 0)
                return NULL;
            xd_more (w, d, at);
        }
        if (d->slack[b] < need)
            continue;
        for (size_t at = 0; at + 8 <= room;)
        {
            unsigned char *e = d->data + b * bs + at;
            size_t length = xf_g16 (e + 4) ? xf_g16 (e + 4) : bs, own = xf_g32 (e) ? (8u + e[6] + 3) & ~3u : 0;

            if (length < 8 || at + length > room)
                break;
            if (length - own >= need)
            {
                if (own)
                    xf_p16 (e + 4, (uint32_t) own);
                xw_entry (w->x, e + own, 0, length - own, name, 0);
                return e + own;
            }
            if (length - own > widest)
                widest = (uint32_t) (length - own);
            at += length;
        }
        d->slack[b] = widest;
    }
}

static void
xd_close (struct xw *w, struct xd *d, uint64_t extra)
{
    xp_end (&d->p, (uint64_t) d->blocks * w->x->bs, extra);
    for (uint32_t i = 0; i < d->blocks && !w->error; i++)
    {
        xw_dir_csum (w->x, d->number, d->inode, d->data + (size_t) i * w->x->bs);
        xw_block (w, d->at[i], d->data + (size_t) i * w->x->bs);
    }
    xf_p16 (d->inode + 26, d->links >= 65000 ? 1 : d->links);
    xw_put_inode (w, d->number, d->inode);
    free (d->data);
    free (d->slack);
    free (d->at);
    free (d->inode);
}

/* ---- extended attributes ---- */

struct xa { int index; const char *name; unsigned char *value; size_t size; };

static int
xa_order (const void *a, const void *b)
{
    const struct xa *x = a, *y = b;
    size_t n = strlen (x->name), m = strlen (y->name);

    return x->index != y->index ? x->index - y->index : n != m ? (n < m ? -1 : 1) : strcmp (x->name, y->name);
}

/* An access list as the kernel gives it, in the form of the filesystem. */
static void
xa_acl (struct xa *a)
{
    unsigned char *to = xf_alloc (a->size + 4);
    size_t n = 4;

    xf_p32 (to, 1);
    for (size_t at = 4; at + 8 <= a->size; at += 8)
    {
        uint32_t tag = xf_g16 (a->value + at);

        memcpy (to + n, a->value + at, 4);
        n += 4;
        if (tag == 2 || tag == 8)
        {
            memcpy (to + n, a->value + at + 4, 4);
            n += 4;
        }
    }
    free (a->value);
    a->value = to;
    a->size = n;
}

static uint32_t
xa_hash (const struct xa *a)
{
    uint32_t h = 0;

    for (const char *p = a->name; *p; p++)
        h = h << 5 ^ h >> 27 ^ (unsigned char) *p;
    for (size_t i = 0; i < a->size; i += 4)
    {
        unsigned char word[4] = { 0 };

        memcpy (word, a->value + i, a->size - i < 4 ? a->size - i : 4);
        h = h << 16 ^ h >> 16 ^ xf_g32 (word);
    }
    return h;
}

/* Put the N attributes that DONE does not mark into AREA; offsets count from
   BASE. Marks what fitted; the number of them. */
static size_t
xa_place (struct xa *a, size_t n, char *done, unsigned char *area, size_t size, unsigned char *base, int hash)
{
    unsigned char *entry = area, *end = area + size;
    size_t placed = 0;

    for (size_t i = 0; i < n; i++)
    {
        size_t length = strlen (a[i].name), own = (16 + length + 3) & ~(size_t) 3, value = (a[i].size + 3) & ~(size_t) 3;

        if (done[i] || (size_t) (end - entry) < own + value + 4)
            continue;
        end -= value;
        entry[0] = (unsigned char) length;
        entry[1] = (unsigned char) a[i].index;
        xf_p16 (entry + 2, a[i].size ? (uint32_t) (end - base) : 0);
        xf_p32 (entry + 8, (uint32_t) a[i].size);
        xf_p32 (entry + 12, hash ? xa_hash (&a[i]) : 0);
        memcpy (entry + 16, a[i].name, length);
        memcpy (end, a[i].value, a[i].size);
        entry += own;
        done[i] = 1;
        placed++;
    }
    return placed;
}

/* Copy the attributes of PATH to INODE; how many blocks that took. */
static uint64_t
xa_copy (struct xw *w, const char *path, unsigned char *inode, uint64_t goal)
{
    static const struct { const char *start; int index; } kinds[] = {
        { "system.posix_acl_access", 2 }, { "system.posix_acl_default", 3 }, { "user.", 1 }, { "trusted.", 4 }, { "security.", 6 }, { "system.", 7 }
    };
    struct xf *x = w->x;
    ssize_t length = llistxattr (path, NULL, 0);
    char *names, *done;
    struct xa *a;
    size_t n = 0, placed = 0;
    uint64_t took = 0;

    if (length <= 0)
        return 0;
    names = xf_alloc ((size_t) length + 1);
    length = llistxattr (path, names, (size_t) length);
    a = xf_alloc (((size_t) (length > 0 ? length : 0) / 2 + 1) * sizeof *a);
    done = xf_alloc ((size_t) (length > 0 ? length : 0) / 2 + 1);
    for (char *name = names; length > 0 && name < names + length; name += strlen (name) + 1)
        for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++)
        {
            size_t start = strlen (kinds[k].start);
            ssize_t size;

            if (strncmp (name, kinds[k].start, start))
                continue;
            size = lgetxattr (path, name, NULL, 0);
            if (size >= 0)
            {
                a[n].value = xf_alloc ((size_t) size + 1);
                size = lgetxattr (path, name, a[n].value, (size_t) size);
                if (size >= 0)
                {
                    a[n].index = kinds[k].index;
                    a[n].name = name + start;
                    a[n].size = (size_t) size;
                    if (a[n].index == 2 || a[n].index == 3)
                        xa_acl (&a[n]);
                    n++;
                }
                else
                    free (a[n].value);
            }
            break;
        }
    qsort (a, n, sizeof *a, xa_order);
    if (n && x->inode_size > 164)
    {
        placed = xa_place (a, n, done, inode + 164, x->inode_size - 164, inode + 164, 0);
        if (placed)
            xf_p32 (inode + 160, 0xEA020000);
    }
    if (placed < n)
    {
        unsigned char *block = xf_alloc (x->bs);

        placed += xa_place (a, n, done, block + 32, x->bs - 32, block, 1);
        if (placed < n && !w->error)
            w->error = ENOSPC;
        else
        {
            uint64_t at = xw_take (w, goal);

            xf_p32 (block, 0xEA020000);
            xf_p32 (block + 4, 1);
            xf_p32 (block + 8, 1);
            if (x->ro_compat & FR_CSUM)
            {
                unsigned char id[8];

                xf_p64 (id, at);
                xf_p32 (block + 16, xf_crc (xf_crc (x->seed, id, 8), block, x->bs));
            }
            if (at)
                xw_block (w, at, block);
            xf_p32 (inode + 104, (uint32_t) at);
            xf_p16 (inode + 118, (uint32_t) (at >> 32));
            took = x->ratio;
        }
        free (block);
    }
    for (size_t i = 0; i < n; i++)
        free (a[i].value);
    free (a);
    free (done);
    free (names);
    return took;
}

/* ---- a whole tree ---- */

struct xt_link { dev_t dev; ino_t ino; uint32_t number; };

static const char *xt_program = "mke2fs";

struct xt
{
    struct xw *w;
    struct xt_link *links;
    size_t nlinks;
    int no_attributes;
};

static const char *
xt_why (const struct xw *w)
{
    return w->error == ENOSPC ? "Could not allocate block in ext2 filesystem" : strerror (w->error);
}

static int
xt_failed (const char *why, const char *what, const char *name)
{
    static char last[200];

    fflush (stdout);
    fprintf (stderr, "__populate_fs: %s while %s \"%s\"\n", why, what, name);
    if (why != last)
        snprintf (last, sizeof last, "%s", why);
    fprintf (stderr, "%s: %s while populating file system\n", xt_program, last);
    return -1;
}

static int
xt_contents (struct xw *w, struct xp *p, const char *path, uint64_t size)
{
    size_t bs = w->x->bs, most = bs < 65536 ? 65536 : bs;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    unsigned char *data;
    uint64_t at = 0;

    if (fd < 0)
        return errno;
    data = xf_alloc (most);
    while (at < size && !w->error)
    {
        off_t next = lseek (fd, (off_t) at, SEEK_DATA);
        ssize_t n;

        if (next < 0 && errno == ENXIO)
            break;
        if (next > 0 && (uint64_t) next > at)
            at = (uint64_t) next / bs * bs;
        memset (data, 0, most);
        n = pread (fd, data, most, (off_t) at);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            if (n < 0)
                w->error = errno;
            break;
        }
        if (n % (ssize_t) bs && at + (uint64_t) n < size)
        {   /* a short read inside the file: only whole blocks */
            ssize_t more;

            while ((size_t) n < most && (more = pread (fd, data + n, most - (size_t) n, (off_t) (at + (uint64_t) n))) > 0)
                n += more;
        }
        for (size_t i = 0; i < (size_t) n && !w->error; i += bs)
            if (!xf_is_zero (data + i, bs))
            {
                uint64_t place = xp_block (p, (at + i) / bs);

                if (place)
                    xw_block (w, place, data + i);
            }
        at += ((uint64_t) n + bs - 1) / bs * bs;
    }
    free (data);
    close (fd);
    return w->error;
}

static int
xt_names (const struct dirent **a, const struct dirent **b)
{
    return strcmp ((*a)->d_name, (*b)->d_name);
}

static int
xt_wanted (const struct dirent *e)
{
    return strcmp (e->d_name, ".") && strcmp (e->d_name, "..");
}

/* Mode, owner and times of INODE as in ST. */
static void
xt_owner (const struct xf *x, unsigned char *inode, const struct stat *st)
{
    xf_p16 (inode, st->st_mode);
    xf_p16 (inode + 2, st->st_uid);
    xf_p16 (inode + 120, st->st_uid >> 16);
    xf_p16 (inode + 24, st->st_gid);
    xf_p16 (inode + 122, st->st_gid >> 16);
    for (int k = 0; k < 3; k++)
    {
        int64_t when = k == 0 ? st->st_atime : k == 1 ? st->st_ctime : st->st_mtime;

        xf_p32 (inode + 8 + k * 4, (uint32_t) when);
        if (x->inode_size > 128)            /* change, modification and access stand in this order */
            xf_p32 (inode + (k == 0 ? 140 : k == 1 ? 132 : 136), (uint32_t) ((when - (int32_t) when) >> 32) & 3);
    }
}

/* Copy what is in the directory PATH into D. */
static int
xt_fill (struct xt *t, const char *path, struct xd *d)
{
    struct xw *w = t->w;
    struct xf *x = w->x;
    struct dirent **names;
    int n = scandir (path, &names, xt_wanted, xt_names), r = 0;

    if (n < 0)
        return xt_failed (strerror (errno), "opening directory", path);
    for (int i = 0; i < n; free (names[i++]))
    {
        const char *name = names[i]->d_name;
        struct stat st;
        size_t room = strlen (path) + strlen (name) + 2;
        char *full;
        unsigned char *inode, *entry;
        uint32_t number;
        uint64_t extra = 0, goal;
        struct xp p;
        int type;

        if (r)
            continue;
        full = xf_alloc (room);
        snprintf (full, room, "%s/%s", path, name);
        if (lstat (full, &st) < 0)
        {
            r = xt_failed (strerror (errno), "lstat of", name);
            free (full);
            continue;
        }
        if (d->number == 2 && strcmp (name, "lost+found") == 0 && S_ISDIR (st.st_mode))
        {
            struct xd inner;

            if (xd_open (w, &inner, 11) == 0)
            {
                xt_owner (x, inner.inode, &st);
                r = xt_fill (t, full, &inner);
            }
            xd_close (w, &inner, 0);
            free (full);
            continue;
        }
        if (xd_find (w, d, name))
        {
            r = xt_failed ("Ext2 directory entry already exists", "writing file", name);
            free (full);
            continue;
        }
        type = S_ISREG (st.st_mode) ? 1 : S_ISDIR (st.st_mode) ? 2 : S_ISCHR (st.st_mode) ? 3 : S_ISBLK (st.st_mode) ? 4
               : S_ISFIFO (st.st_mode) ? 5 : S_ISSOCK (st.st_mode) ? 6 : 7;
        number = 0;
        if (st.st_nlink > 1 && type != 2)
            for (size_t k = 0; k < t->nlinks; k++)
                if (t->links[k].ino == st.st_ino && t->links[k].dev == st.st_dev)
                    number = t->links[k].number;
        entry = xd_add (w, d, name);
        if (entry && number)
        {   /* one more name for a file that is there */
            inode = xf_alloc (x->inode_size);
            if (xf_inode (x, number, inode) == 0)
            {
                xf_p16 (inode + 26, xf_g16 (inode + 26) + 1);
                xw_put_inode (w, number, inode);
            }
            xf_p32 (entry, number);
            entry[7] = (unsigned char) (x->incompat & FI_FILETYPE ? type : 0);
            free (inode);
            free (full);
            continue;
        }
        if (entry == NULL || (number = xw_take_inode (w)) == 0)
        {
            r = xt_failed (entry ? "Could not allocate inode in ext2 filesystem" : "Could not allocate block in ext2 filesystem",
                           type == 2 ? "making directory" : type == 7 ? "writing symlink" : type == 1 ? "writing file" : "creating special file", name);
            free (full);
            continue;
        }
        xw_mark_inode (w, number, 1, type == 2);
        xf_p32 (entry, number);
        entry[7] = (unsigned char) (x->incompat & FI_FILETYPE ? type : 0);
        if (st.st_nlink > 1 && type != 2)
        {
            struct xt_link *more = realloc (t->links, (t->nlinks + 1) * sizeof *more);

            if (more == NULL)
                _exit (1);
            t->links = more;
            t->links[t->nlinks++] = (struct xt_link) { st.st_dev, st.st_ino, number };
        }
        inode = xw_new_inode (w, st.st_mode, 1);
        xt_owner (x, inode, &st);
        goal = xp_goal (x, number);
        if (type == 2)
        {
            struct xd inner;

            d->links++;
            xd_new (w, &inner, number, d->number, inode);
            if (!t->no_attributes)
                extra = xa_copy (w, full, inode, goal);
            r = xt_fill (t, full, &inner);
            xd_close (w, &inner, extra);
            free (full);
            continue;
        }
        if (type == 1)
        {
            int error;

            xp_begin (&p, w, number, inode);
            error = xt_contents (w, &p, full, (uint64_t) st.st_size);
            if (error)
                r = xt_failed (error == ENOSPC ? xt_why (w) : strerror (error), "writing file", name);
            if (!t->no_attributes)
                extra = xa_copy (w, full, inode, goal);
            xp_end (&p, (uint64_t) st.st_size, extra);
        }
        else
        {
            if (type == 7)
            {
                unsigned char *target = xf_alloc (x->bs + 1);
                ssize_t length = readlink (full, (char *) target, x->bs);

                if (length < 0 || (size_t) length >= x->bs)
                    r = xt_failed (length < 0 ? strerror (errno) : "The symlink target is too long", "reading symlink", name);
                else if (length < 60)
                {
                    memcpy (inode + 40, target, (size_t) length);
                    xw_set_size (inode, (uint64_t) length);
                }
                else
                {
                    uint64_t at;

                    xp_begin (&p, w, number, inode);
                    at = xp_block (&p, 0);
                    if (at)
                        xw_block (w, at, target);
                    xp_end (&p, (uint64_t) length, 0);
                }
                free (target);
            }
            else if (type == 3 || type == 4)
            {
                unsigned major = major (st.st_rdev), minor = minor (st.st_rdev);

                if (major < 256 && minor < 256)
                    xf_p32 (inode + 40, major << 8 | minor);
                else
                    xf_p32 (inode + 44, (minor & 0xFF) | major << 8 | (minor & ~0xFFu) << 12);
            }
            if (!t->no_attributes && (extra = xa_copy (w, full, inode, goal)) != 0)
                xf_p32 (inode + 28, xf_g32 (inode + 28) + (uint32_t) (extra * (x->bs / 512)));
        }
        if (w->error && r == 0)
            r = xt_failed (xt_why (w), "writing file", name);
        xw_put_inode (w, number, inode);
        free (inode);
        free (full);
    }
    free (names);
    return r;
}

/* Copy the tree at PATH into the new filesystem; 0 when all went well. */
static int XF_UNUSED
xw_copy_tree (struct xw *w, const char *path, int no_attributes)
{
    struct xt t = { .w = w, .no_attributes = no_attributes };
    struct xd root;
    int r = -1;

    if (xd_open (w, &root, 2) == 0)
        r = xt_fill (&t, path, &root);
    xd_close (w, &root, 0);
    free (t.links);
    return r;
}

#endif
