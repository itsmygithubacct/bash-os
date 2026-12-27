/* SPDX-License-Identifier: MIT */
/* ext-replay.h: bring an ext filesystem up to date from its journal, as the
   kernel does when it mounts one that was not closed. Written from the
   description of the journal in the kernel's documentation.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_REPLAY_H
#define BASHOS_EXT_REPLAY_H

#include "ext-walk.h"

enum { XJ_64BIT = 2, XJ_ASYNC = 4, XJ_SUM2 = 8, XJ_SUM3 = 16, XJ_FAST = 32 };

struct xj_revoked { uint64_t block; uint32_t sequence; };

/* What was wrong with a journal, for somebody who repairs: what is left of it
   is used all the same. */
enum { XJ_BLOCK = 2, XJ_LIST = 4, XJ_COMMIT = 8 };
struct xj_end
{
    int hurt, drop;                     /* DROP: go on without the fast commits that wait */
    uint32_t transaction;               /* the one that XJ_COMMIT is about */
    void (*lost) (uint64_t block);      /* called for each block that was left out */
    int collect;                        /* fast commits that wait go to RECORDS, for the caller */
    unsigned char *records;
    size_t fast;                        /* how many bytes */
    int odd;                            /* they ask for something that is not known here */
    /* The journal is not emptied: the N blocks at BLOCK, in their order, go through it as one
       more transaction. With no room for them, or one of them its own, nothing is written. */
    int keep;
    const uint64_t *block;
    uint64_t n;
    struct xj_log *log;
};

/* Where the next transaction goes. */
struct xj_log
{
    uint64_t *at;                       /* the caller frees it */
    uint32_t length, first, sequence, compat, incompat, seed;
    uint64_t time;                      /* of the last transaction */
    unsigned char uuid[16];
};

struct xj
{
    struct xw *w;
    uint64_t *at, *sorted;              /* where each block of the journal is */
    uint64_t have, limit;               /* no block of the device is at LIMIT or after it */
    unsigned char sb[1024];
    uint32_t length, first, start, sequence, compat, incompat, seed, fast;
    struct xj_revoked *revoked;
    size_t count, room;
    unsigned long written;
    struct xj_end *end;                 /* NULL: any damage is an error */
    int aborted;                        /* the block that ends a transaction is damaged */
    uint32_t after;                     /* the place behind the last whole transaction */
    uint64_t time;
};

/* ---- is it a journal at all ---- */

struct xj_map { const struct xf *x; const unsigned char *inode; uint32_t number; uint64_t have, sum, *at; };

static int
xj_note (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct xj_map *m = data;

    if (kind == XG_MAP)
    {   /* a block of the tree has a checksum of its own */
        size_t tail = 12 + (size_t) xf_g16 (block + 4) * 12;
        uint32_t have;
        int good;

        if (!(xf_g32 (m->inode + 32) & 0x80000) || !(m->x->ro_compat & FR_CSUM) || m->x->unchecked)
            return 0;
        if (tail + 4 > m->x->bs)
            return EUCLEAN;
        have = xf_g32 (block + tail);
        xw_extent_csum (m->x, m->number, m->inode, block);
        good = xf_g32 (block + tail) == have;
        return good ? 0 : EUCLEAN;
    }
    if ((m->sum += count) > m->x->blocks)
        return EUCLEAN;
    for (uint32_t i = 0; m->at && i < count && logical + i < m->have; i++)
    {
        if (m->at[logical + i])
            return EUCLEAN;
        m->at[logical + i] = at + i;
    }
    return 0;
}

static int
xj_by_place (const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;

    return x < y ? -1 : x > y;
}

/* Whether one of the N places in SORTED is from FROM to before END. */
static int
xj_among (const uint64_t *sorted, uint64_t n, uint64_t from, uint64_t end)
{
    uint64_t low = 0, high = n;

    while (low < high)
    {
        uint64_t half = low + (high - low) / 2;

        if (sorted[half] < from)
            low = half + 1;
        else
            high = half;
    }
    return low < n && sorted[low] < end;
}

/* Whether INODE, which has the NUMBER, is one that a journal can be read from:
   a plain file with a name that is whole itself, of 1024 blocks or more, all
   of them there, none twice, none in a place that the filesystem has for
   itself, and the first begins like a journal. What a damaged inode points to
   may still look like a journal, an old one or one of another filesystem, and
   it would be written over good blocks. 0 with the places in *AT (the caller
   frees them) and how many they are, EUCLEAN, or another error. */
static int
xj_believe (const struct xf *x, uint32_t number, const unsigned char *inode, uint64_t **at, uint64_t *have)
{
    struct xj_map m = { .x = x, .inode = inode, .number = number, .have = xg_length (inode) / x->bs + (xg_length (inode) % x->bs != 0) };
    uint32_t flags = xf_g32 (inode + 32), most = xf_g16 (inode + 44);
    uint64_t size, *sorted = NULL, table = ((uint64_t) x->group_inodes * x->inode_size + x->bs - 1) / x->bs;
    unsigned char *head = NULL;
    int r;

    if ((xf_g16 (inode) & 0170000) != 0100000 || xf_g16 (inode + 26) == 0 || flags & 0x10000000 || (x->incompat & FI_RECOVER && (xg_length (inode) / x->bs < 1024 || m.have > x->blocks || !xf_inode_whole (x, number, inode)))
        || (flags & 0x80000 && most != 3 && most != 4))
        return EUCLEAN;
    r = xg_walk (x, inode, xj_note, &m);
    size = xg_length (inode) / x->bs;
    if (r == 0 && !(x->incompat & FI_RECOVER))
        size = m.have = m.sum;          /* with no work in it only the size is wrong, and that is put right */
    if (r == 0 && (m.sum < m.have || size < 1024))
        r = EUCLEAN;
    if (r)
        return r < 0 ? EIO : r;
    m.at = xf_alloc (m.have * sizeof *m.at);
    m.sum = 0;
    r = xg_walk (x, inode, xj_note, &m);
    for (uint64_t i = 0; i < m.have && r == 0; i++)
        r = m.at[i] ? 0 : EUCLEAN;
    if (r == 0)
    {
        sorted = xf_alloc (m.have * sizeof *sorted);
        memcpy (sorted, m.at, m.have * sizeof *sorted);
        qsort (sorted, m.have, sizeof *sorted, xj_by_place);
    }
    for (uint64_t i = 1; i < m.have && r == 0; i++)
        r = sorted[i] == sorted[i - 1] ? EUCLEAN : 0;
    for (uint32_t g = 0; g < x->groups && r == 0; g++)
    {
        uint64_t start = xf_group_first (x, g), inodes = xf_gd_block (x, g, GD_TABLE);

        if (xj_among (sorted, m.have, inodes, inodes + table)
            || (xf_has_super (x, g) && xj_among (sorted, m.have, start, start + 1 + (x->incompat & FI_META_BG ? 0 : x->desc_blocks))))
            r = EUCLEAN;
    }
    if (r == 0)
    {
        head = xf_alloc (x->bs);
        r = xf_read (x, m.at[0], head);
        r = r < 0 ? EIO : r ? r : xf_b32 (head) == 0xC03B3998 ? 0 : EUCLEAN;
    }
    free (head);
    free (sorted);
    if (r || at == NULL)
        free (m.at);
    else
        *at = m.at;
    *have = size;
    return r;
}

enum { XJ_NAMED, XJ_EIGHT, XJ_COPY };

/* Find the journal: the inode that the superblock names, else number 8, which
   is there for nothing else, else what the superblock keeps of the inode. That
   copy has no flags, so it is good for a map without extents only, as with
   Debian's. INODE is filled in. *HOW says which it is; with ONLY the first way
   only. */
static int
xj_find (const struct xf *x, int only, int *how, uint32_t *number, unsigned char *inode, uint64_t **at, uint64_t *have)
{
    int r;

    *number = xf_g32 (x->sb + SB_JOURNAL_INODE);
    *how = XJ_NAMED;
    if (!xf_is_zero (x->sb + SB_JOURNAL_UUID, 16))
        return ENOTSUP;                 /* on another device */
    r = *number && *number <= x->inodes ? xf_inode (x, *number, inode) : EUCLEAN;
    if (r == 0)
        r = xj_believe (x, *number, inode, at, have);
    if (r == 0 || only)
        return r < 0 ? EIO : r;
    if (*number != 8)
    {
        *how = XJ_EIGHT;
        r = xf_inode (x, 8, inode);
        if (r == 0 && xj_believe (x, 8, inode, at, have) == 0)
        {
            *number = 8;
            return 0;
        }
    }
    if (*number == 0 || x->sb[SB_JOURNAL_BACKUP] != 1)
        return EUCLEAN;
    *how = XJ_COPY;
    *number = 8;
    memset (inode, 0, x->inode_size);
    xf_p16 (inode, 0100600);
    xf_p16 (inode + 26, 1);
    memcpy (inode + 40, x->sb + SB_JOURNAL_BLOCKS, 60);
    memcpy (inode + 108, x->sb + SB_JOURNAL_BLOCKS + 60, 4);
    memcpy (inode + 4, x->sb + SB_JOURNAL_BLOCKS + 64, 4);
    if (x->inode_size > 128)
        xf_p16 (inode + 128, 32);
    if (x->ro_compat & FR_CSUM)
    {
        int wide;
        uint32_t crc = xf_inode_csum (x, 8, inode, &wide);

        xf_p16 (inode + 124, crc);
        if (wide)
            xf_p16 (inode + 130, crc >> 16);
    }
    return xj_believe (x, 8, inode, at, have);
}

/* The first block B of a journal of HAVE blocks: 0, EUCLEAN when it makes no
   sense, ENOTSUP for what nobody here knows. */
static int
xj_head_look (const struct xf *x, const unsigned char *b, uint64_t have)
{
    uint32_t type = xf_b32 (b + 4), features = type == 4 ? xf_b32 (b + 40) : 0, fast;

    if (xf_b32 (b) != 0xC03B3998 || (type != 3 && type != 4) || xf_b32 (b + 12) != x->bs || xf_b32 (b + 16) > have)
        return EUCLEAN;
    if (features & ~(uint32_t) 63 || (type == 4 && xf_b32 (b + 44)))
        return ENOTSUP;
    fast = features & XJ_FAST ? xf_b32 (b + 84) ? xf_b32 (b + 84) : 256 : 0;
    if (fast >= xf_b32 (b + 16) || xf_b32 (b + 28) >= xf_b32 (b + 16) - fast)
        return EUCLEAN;                 /* it is not known where anything begins */
    if (features & (XJ_SUM2 | XJ_SUM3))
    {
        unsigned char copy[1024];

        memcpy (copy, b, 1024);
        memset (copy + 252, 0, 4);
        if ((features & (XJ_SUM2 | XJ_SUM3)) == (XJ_SUM2 | XJ_SUM3) || xf_b32 (b + 36) & 1 || b[80] != 4 || xf_crc (~0u, copy, 1024) != xf_b32 (b + 252))
            return EUCLEAN;
    }
    return 0;
}

static int
xj_read (const struct xj *j, uint32_t n, unsigned char *to)
{
    int r = n < j->length && j->at[n] ? xf_read (j->w->x, j->at[n], to) : EUCLEAN;

    return r < 0 ? EIO : r;
}

static uint32_t
xj_next (const struct xj *j, uint32_t n)
{
    return n + 1 >= j->length ? j->first : n + 1;
}

/* CRC-32 with the highest bit first, for the oldest kind of checksums. */
static uint32_t
xj_crc (uint32_t crc, const unsigned char *p, size_t n)
{
    while (n--)
    {
        crc ^= (uint32_t) *p++ << 24;
        for (int i = 0; i < 8; i++)
            crc = crc & 0x80000000u ? crc << 1 ^ 0x04C11DB7u : crc << 1;
    }
    return crc;
}

static void
xj_revoke (struct xj *j, uint64_t block, uint32_t sequence)
{
    if (j->count == j->room)
    {
        struct xj_revoked *more = realloc (j->revoked, (j->room = j->room ? 2 * j->room : 64) * sizeof *more);

        if (more == NULL)
            _exit (1);
        j->revoked = more;
    }
    j->revoked[j->count++] = (struct xj_revoked) { block, sequence };
}

static int
xj_order (const void *a, const void *b)
{
    const struct xj_revoked *x = a, *y = b;

    if (x->block != y->block)
        return x->block < y->block ? -1 : 1;
    return x->sequence == y->sequence ? 0 : (int32_t) (x->sequence - y->sequence) < 0 ? -1 : 1;
}

/* Whether a later part of the journal says that BLOCK is not to be written. */
static int
xj_is_revoked (const struct xj *j, uint64_t block, uint32_t sequence)
{
    size_t low = 0, high = j->count;

    while (low < high)                  /* the first entry behind BLOCK */
    {
        size_t half = (low + high) / 2;

        if (j->revoked[half].block <= block)
            low = half + 1;
        else
            high = half;
    }
    return low && j->revoked[low - 1].block == block && (int32_t) (j->revoked[low - 1].sequence - sequence) >= 0;
}

/* Whether the last four bytes of a block are its checksum. */
static int
xj_tail_good (const struct xj *j, unsigned char *b)
{
    uint32_t bs = j->w->x->bs, have = xf_b32 (b + bs - 4);
    int good;

    if (!(j->incompat & (XJ_SUM2 | XJ_SUM3)))
        return 1;
    memset (b + bs - 4, 0, 4);
    good = xf_crc (j->seed, b, bs) == have;
    bos_put_be32 (b + bs - 4, have);
    return good;
}

/* Something is wrong. An error for all but somebody who repairs. */
static int
xj_hurt (struct xj *j, int what)
{
    j->aborted |= what == XJ_COMMIT;
    if (j->end == NULL)
        return what == XJ_COMMIT ? 0 : EUCLEAN;         /* the last one is often not whole */
    j->end->hurt |= what;
    return 0;
}

/* Whether every place in the list B can be one that a journal writes to: on
   the device, not in the journal itself, and a superblock looks like one.
   Without checksums nothing else tells that a list is damaged. The blocks begin
   at N. The end of the filesystem is no limit: when it was made larger while it
   was in use, the log has blocks after the old end, and the superblock that
   knows of them comes later, or is in the log itself. */
static int
xj_list_good (const struct xj *j, const unsigned char *b, size_t tag, size_t usable, uint32_t n)
{
    const struct xf *x = j->w->x;

    for (size_t at = 12; at + tag <= usable; n = xj_next (j, n))
    {
        uint32_t flags = j->incompat & XJ_SUM3 ? xf_b32 (b + at + 4) : (uint32_t) (b[at + 6] << 8 | b[at + 7]);
        uint64_t to = xf_b32 (b + at) | (j->incompat & XJ_64BIT ? (uint64_t) xf_b32 (b + at + 8) << 32 : 0);

        if (to >= j->limit || xj_among (j->sorted, j->have, to, to + 1))
            return 0;
        if (to == 1024 / x->bs)
        {
            unsigned char *block = xf_alloc (x->bs);
            int good = xj_read (j, n, block) == 0 && xf_g16 (block + 1024 % x->bs + SB_MAGIC) == 0xEF53;

            free (block);
            if (!good)
                return 0;
        }
        if (flags & 8)
            break;
        at += tag + (flags & 2 ? 0 : 16);
    }
    return 1;
}

/* The seconds of a commit block. */
static uint64_t
xj_commit_time (const unsigned char *b)
{
    return (uint64_t) xf_b32 (b + 48) << 32 | xf_b32 (b + 52);
}

/* A list of transaction SEQUENCE is not whole. When the power went while it was
   written, that is only the end of the log: the block that ends a transaction
   is written after all others. So look whether there is one, of this or a later
   transaction, that is not left over from an older use of the place (LAST is
   the time of the one before). */
static int
xj_was_finished (struct xj *j, uint32_t sequence, uint64_t last)
{
    unsigned char *b = xf_alloc (j->w->x->bs);
    int found = 0;

    for (uint32_t n = j->first; n < j->length && !found; n++)
        if (xj_read (j, n, b) == 0 && xf_b32 (b) == 0xC03B3998 && xf_b32 (b + 4) == 2 && xf_b32 (b + 8) - sequence < j->length
            && xj_commit_time (b) >= last)
        {
            uint32_t have = xf_b32 (b + 16);

            if (j->incompat & (XJ_SUM2 | XJ_SUM3))
                memset (b + 16, 0, 4);
            found = !(j->incompat & (XJ_SUM2 | XJ_SUM3)) || xf_crc (j->seed, b, j->w->x->bs) == have;
        }
    free (b);
    return found;
}

/* One turn over the journal up to the transaction END. TURN 0 finds the last
   whole transaction (its successor goes to *END), 1 what is revoked, 2 writes. */
static int
xj_turn (struct xj *j, int turn, uint32_t *end)
{
    const struct xf *x = j->w->x;
    unsigned char *b = xf_alloc (x->bs), *block = xf_alloc (x->bs);
    uint32_t n = j->start, sequence = j->sequence, steps = 0, crc = ~0u;
    size_t tag = j->incompat & XJ_SUM3 ? 16 : 8 + (j->incompat & XJ_SUM2 ? 2 : 0) + (j->incompat & XJ_64BIT ? 4 : 0);
    size_t usable = x->bs - (j->incompat & (XJ_SUM2 | XJ_SUM3) ? 4 : 0);
    uint64_t last = 0;
    int r = 0, doubt = 0, torn = 0;

    while (r == 0 && steps < j->length && (turn == 0 || sequence != *end))
    {
        uint32_t type;

        if ((r = xj_read (j, n, b)))
            break;
        if (xf_b32 (b) != 0xC03B3998 || xf_b32 (b + 8) != sequence)
            break;
        type = xf_b32 (b + 4);
        n = xj_next (j, n);
        steps++;
        if (type == 1)                  /* a list of blocks, which follow */
        {
            if (!xj_tail_good (j, b) || (turn == 0 && !xj_list_good (j, b, tag, usable, n)))
            {
                doubt = 1;
                break;
            }
            if (turn == 0 && j->compat & 1)
                crc = xj_crc (crc, b, x->bs);
            for (size_t at = 12; at + tag <= usable;)
            {
                uint32_t flags = j->incompat & XJ_SUM3 ? xf_b32 (b + at + 4) : (uint32_t) (b[at + 6] << 8 | b[at + 7]);
                uint32_t sum = j->incompat & XJ_SUM3 ? xf_b32 (b + at + 12) : (uint32_t) (b[at + 4] << 8 | b[at + 5]);
                uint64_t to = xf_b32 (b + at) | (j->incompat & XJ_64BIT ? (uint64_t) xf_b32 (b + at + 8) << 32 : 0);
                int bad = 0;

                if (turn == 0 && j->compat & 1 && (r = xj_read (j, n, block)) == 0)
                    crc = xj_crc (crc, block, x->bs);
                if (turn == 2 && !xj_is_revoked (j, to, sequence) && (r = xj_read (j, n, block)) == 0)
                {
                    if (j->incompat & (XJ_SUM2 | XJ_SUM3))
                    {
                        unsigned char id[4];
                        uint32_t have;

                        bos_put_be32 (id, sequence);
                        have = xf_crc (xf_crc (j->seed, id, 4), block, x->bs);
                        if ((j->incompat & XJ_SUM3 ? have : have & 0xFFFF) != sum)
                        {
                            bad = 1;
                            r = xj_hurt (j, XJ_BLOCK);
                            if (r == 0 && j->end->lost)
                                j->end->lost (to);
                        }
                    }
                    if (to >= j->limit)
                        r = EUCLEAN;
                    if (flags & 1)      /* these four bytes looked like a head */
                        bos_put_be32 (block, 0xC03B3998);
                    if (r == 0 && !bad)
                    {
                        xw_block (j->w, to, block);
                        r = j->w->error;
                        j->written++;
                    }
                }
                n = xj_next (j, n);
                steps++;
                at += tag + (flags & 2 ? 0 : 16);
                if (flags & 8 || r)
                    break;
            }
        }
        else if (type == 2)             /* the transaction is whole */
        {
            if (turn == 0 && j->incompat & (XJ_SUM2 | XJ_SUM3))
            {
                uint32_t have = xf_b32 (b + 16);

                memset (b + 16, 0, 4);
                if (xf_crc (j->seed, b, x->bs) != have)
                {
                    torn = xj_commit_time (b) >= last;
                    break;
                }
            }
            else if (turn == 0 && j->compat & 1 && b[12] == 1 && b[13] == 4 && xf_b32 (b + 16) != crc)
            {
                torn = xj_commit_time (b) >= last;
                break;
            }
            crc = ~0u;
            last = xj_commit_time (b);
            sequence++;
            if (turn == 0)
            {
                j->after = n;
                j->time = last;
            }
        }
        else if (type == 5)             /* blocks that are not to be written */
        {
            uint32_t used = xf_b32 (b + 12), size = j->incompat & XJ_64BIT ? 8 : 4;

            if (!xj_tail_good (j, b) || used > usable)
            {
                doubt = 1;
                break;
            }
            for (uint32_t at = 16; turn == 1 && at + size <= used; at += size)
                xj_revoke (j, size == 8 ? (uint64_t) xf_b32 (b + at) << 32 | xf_b32 (b + at + 4) : xf_b32 (b + at), sequence);
        }
        else
            break;
    }
    if (r == 0 && doubt)
        r = turn ? EUCLEAN : xj_was_finished (j, sequence, last) ? xj_hurt (j, XJ_LIST) : 0;
    /* With "async commit" the last one may well come before its blocks. */
    if (r == 0 && torn && !(j->incompat & XJ_ASYNC))
        r = xj_hurt (j, XJ_COMMIT);
    if (turn == 0)
    {
        *end = sequence;
        if (j->end && j->end->hurt & XJ_COMMIT)
            j->end->transaction = sequence;
    }
    else if (r == 0 && sequence != *end)
        r = EUCLEAN;
    free (b);
    free (block);
    return r;
}

#define XJ_FAST_WAITS EINPROGRESS
#define XJ_FAST_TEXT "The journal of %s has fast commits: run e2fsck on it, or mount it once"

/* Do whole fast commits wait behind the log? They are small records of what
   was synced after the last transaction, whose successor END they carry. They
   begin in the second block behind the log, the first one with a head, each
   with an end that has a checksum and fills its block; one without its end was
   never confirmed to anybody. How many there are; the records of all go to the
   caller who collects them. */
static int
xj_fast_waits (struct xj *j, uint32_t end)
{
    size_t bs = j->w->x->bs;
    unsigned char *b = xf_alloc (bs);
    uint32_t crc = 0;
    int waits = 0, over = !j->fast;
    struct xj_end *to = j->end && j->end->collect ? j->end : NULL;
    size_t n = 0;                       /* of a commit whose end was not seen yet */

    if (to && !over)
        to->records = xf_alloc ((size_t) j->fast * bs);
    for (uint64_t i = (uint64_t) j->length + 1; i < j->have && i - j->length < j->fast && !over && xf_read (j->w->x, j->at[i], b) == 0; i++)
        for (size_t at = 0; at + 4 <= bs && !over;)
        {
            uint32_t tag = xf_g16 (b + at), length = xf_g16 (b + at + 2);

            if (at + 4 + length > bs || tag == 0 || tag > 9 || (i == (uint64_t) j->length + 1 && at == 0 && tag != 9))
                over = 1;
            else if (tag == 9 && (length < 8 || xf_g32 (b + at + 8) != end))
                over = 1;
            else if (tag == 8)
            {
                if (length < 8 || xf_g32 (b + at + 4) != end || xf_crc (crc, b + at, 8) != xf_g32 (b + at + 8))
                    over = 1;
                else
                {
                    waits++;
                    crc = 0;
                    if (to)
                        to->fast = n;
                }
            }
            else
            {
                crc = xf_crc (crc, b + at, 4 + length);
                if (to && tag == 9)
                    to->odd |= xf_g32 (b + at + 4) != 0;
                else if (to && tag != 7)
                {
                    memcpy (to->records + n, b + at, 4 + length);
                    n += 4 + length;
                }
            }
            at += 4 + length;
        }
    if (to && waits == 0)
        to->odd = 0;                    /* the head of one that is not whole */
    free (b);
    return waits;
}

/* The bytes of an entry in a list, those of a list that can be used, and how
   many entries go into one: the first has the 16 bytes of the name, too. */
static void
xj_sizes (uint32_t incompat, size_t bs, size_t *tag, size_t *usable, size_t *many)
{
    *tag = incompat & XJ_SUM3 ? 16 : 8 + (incompat & XJ_SUM2 ? 2 : 0) + (incompat & XJ_64BIT ? 4 : 0);
    *usable = bs - (incompat & (XJ_SUM2 | XJ_SUM3) ? 4 : 0);
    *many = (*usable - 12 - 16) / *tag;
}

/* Whether what SAY wants to send through the journal can go there. */
static int
xj_takes (const struct xj *j, const struct xj_end *say)
{
    size_t tag, usable, many;

    xj_sizes (j->incompat, j->w->x->bs, &tag, &usable, &many);
    for (uint64_t i = 0; i < say->n; i++)
        if (say->block[i] >= j->limit || (say->block[i] != j->at[0] && xj_among (j->sorted, j->have, say->block[i], say->block[i] + 1)))
            return EUCLEAN;
        else if (say->block[i] >> 32 && !(j->incompat & XJ_64BIT))
            return EFBIG;               /* an entry has no room for such a number */
    return say->n + say->n / many + 1 + 1 < j->length - j->first ? 0 : ENOSPC;
}

/* Bring the filesystem of W up to date. 0 and the journal is empty, or an
   error: EUCLEAN for a damaged journal, ENOTSUP for one we cannot use,
   XJ_FAST_WAITS when it has fast commits that nobody collects, and then nothing is written. The
   superblock and the descriptors in memory are old afterwards. With SAY what is
   whole of a damaged journal is used, wherever xj_find () finds it, and SAY has
   what was wrong. */
static int XF_UNUSED
xj_replay (struct xw *w, struct xj_end *say)
{
    struct xf *x = w->x;
    struct xj j = { .w = w, .end = say };
    unsigned char *inode = xf_alloc (x->inode_size), *head = xf_alloc (x->bs);
    uint32_t end = 0, number = 0;
    int how, r = xj_find (x, say == NULL, &how, &number, inode, &j.at, &j.have);

    if (r == 0)
    {
        off_t bytes = lseek (x->fd, 0, SEEK_END);

        j.limit = bytes < 0 ? x->blocks : (uint64_t) bytes / x->bs;
        j.sorted = xf_alloc (j.have * sizeof *j.sorted);
        memcpy (j.sorted, j.at, j.have * sizeof *j.sorted);
        qsort (j.sorted, j.have, sizeof *j.sorted, xj_by_place);
        r = xf_read (x, j.at[0], head);
    }
    r = r < 0 ? EIO : r;
    if (r == 0)
        r = xj_head_look (x, head, j.have);
    if (r == 0)
    {
        memcpy (j.sb, head, 1024);
        j.length = xf_b32 (j.sb + 16);
        j.first = xf_b32 (j.sb + 20);
        j.sequence = xf_b32 (j.sb + 24);
        j.start = xf_b32 (j.sb + 28);
        if (xf_b32 (j.sb + 4) == 4)
        {
            j.compat = xf_b32 (j.sb + 36);
            j.incompat = xf_b32 (j.sb + 40);
        }
        j.fast = j.incompat & XJ_FAST ? xf_b32 (j.sb + 84) ? xf_b32 (j.sb + 84) : 256 : 0;
        if (j.first == 0 || j.first >= j.length - j.fast)
            bos_put_be32 (head + 20, j.first = 1);           /* only for a log that has come round, and there it is always this */
        j.length -= j.fast;
        j.seed = xf_crc (~0u, j.sb + 48, 16);
        j.after = j.start;
    }
    end = j.sequence;
    if (r == 0 && j.start)
    {
        r = xj_turn (&j, 0, &end);
        if (r == 0 && !(say && say->drop) && xj_fast_waits (&j, end) && !(say && say->collect))
            r = XJ_FAST_WAITS;          /* and nothing is written */
        if (r == 0 && say && say->keep)
            r = xj_takes (&j, say);
        if (r == 0)
            r = xj_turn (&j, 1, &end);
        if (r == 0 && j.count)
            qsort (j.revoked, j.count, sizeof *j.revoked, xj_order);
        if (r == 0)
            r = xj_turn (&j, 2, &end);
        if (r == 0 && fsync (x->fd) < 0 && errno != EINVAL)
            r = errno;
    }
    if (r == 0)
    {   /* empty now, and what is still there is older; or it goes on behind all that is in its
           place, and the fast commits still count */
        int keep = say && say->keep;

        bos_put_be32 (head + 24, keep ? end : end + 1);
        bos_put_be32 (head + 28, keep ? j.after : 0);
        if (j.aborted && say == NULL)
            bos_put_be32 (head + 32, -22);   /* for e2fsck: a full check is wanted */
        if (j.incompat & (XJ_SUM2 | XJ_SUM3))
        {
            memset (head + 252, 0, 4);
            bos_put_be32 (head + 252, xf_crc (~0u, head, 1024));
        }
        xw_block (w, j.at[0], head);
        r = w->error;
        if (r == 0 && keep)
        {
            *say->log = (struct xj_log) { .at = j.at, .length = j.length, .first = j.first, .sequence = end, .compat = j.compat,
                                          .incompat = j.incompat, .seed = j.seed, .time = j.time };
            memcpy (say->log->uuid, j.sb + 48, 16);
            j.at = NULL;
        }
    }
    free (j.at);
    free (j.sorted);
    free (j.revoked);
    free (inode);
    free (head);
    return r;
}

/* The checksum at the end of a list. */
static void
xj_seal (const struct xj_log *log, unsigned char *b, size_t bs, size_t at)
{
    if (!(log->incompat & (XJ_SUM2 | XJ_SUM3)))
        return;
    memset (b + at, 0, 4);
    bos_put_be32 (b + at, xf_crc (log->seed, b, bs));
}

/* In the first block B of a journal: where it begins, and with which number. */
static void
xj_head_set (unsigned char *b, uint32_t sequence, uint32_t start, uint32_t incompat)
{
    bos_put_be32 (b + 24, sequence);
    bos_put_be32 (b + 28, start);
    if (xf_b32 (b + 4) != 4)
        return;                         /* the oldest kind has no features */
    bos_put_be32 (b + 40, incompat);
    if (incompat & (XJ_SUM2 | XJ_SUM3))
    {
        memset (b + 252, 0, 4);
        bos_put_be32 (b + 252, xf_crc (~0u, b, 1024));
    }
}

/* Write the N blocks at BLOCK as a transaction of LOG, which has room for them.
   GIVE has what is to stand in a block; TAKE reads and PUT writes a block of the
   device, SYNC brings all to it. The head of the journal looks for a transaction
   with another number until this one is there as a whole. Then one write, all of
   it in one sector, points to it and switches the fast commits off: whoever
   replays the journal before that finds what was there, and after it finishes this
   work. Were they only out of date, Debian's e2fsck would throw all away. The
   journal has to be emptied, with the number SEQUENCE + 2 or a later one, and with
   its features, when all is in its place. */
static int XF_UNUSED
xj_transaction (const struct xj_log *log, size_t bs, const uint64_t *block, uint64_t n, uint64_t now,
                int (*give) (void *, uint64_t, unsigned char *), int (*take) (void *, uint64_t, unsigned char *), int (*put) (void *, uint64_t, const unsigned char *),
                int (*sync) (void *), void *data)
{
    size_t tag, usable, many;
    unsigned char *list = xf_alloc (bs), *b = xf_alloc (bs), id[4];
    uint32_t place = log->first, sequence = log->sequence + 1, crc = ~0u;
    int r = 0;

    xj_sizes (log->incompat, bs, &tag, &usable, &many);
    bos_put_be32 (id, sequence);
    for (uint64_t from = 0, some; from < n && r == 0; from += some)
    {
        uint32_t here = place;
        size_t at = 12;

        some = n - from < many ? n - from : many;
        memset (list, 0, bs);
        bos_put_be32 (list, 0xC03B3998);
        bos_put_be32 (list + 4, 1);
        bos_put_be32 (list + 8, sequence);
        /* The oldest checksums go over the list first. */
        for (int turn = 0; turn < 2 && r == 0; turn++)
        {
            uint32_t to = here + 1;

            at = 12;
            for (uint64_t i = 0; i < some && r == 0; i++)
            {
                uint32_t flags = (i ? 2 : 0) | (i + 1 == some ? 8 : 0), sum = 0;

                r = give (data, block[from + i], b);
                if (r)
                    break;
                if (xf_b32 (b) == 0xC03B3998)   /* it would look like a head */
                {
                    memset (b, 0, 4);
                    flags |= 1;
                }
                if (turn == 0)
                {
                    if (log->incompat & (XJ_SUM2 | XJ_SUM3))
                        sum = xf_crc (xf_crc (log->seed, id, 4), b, bs);
                    bos_put_be32 (list + at, (uint32_t) block[from + i]);
                    if (log->incompat & XJ_SUM3)
                    {
                        bos_put_be32 (list + at + 4, flags);
                        bos_put_be32 (list + at + 12, sum);
                    }
                    else
                    {
                        list[at + 4] = (unsigned char) (sum >> 8);
                        list[at + 5] = (unsigned char) sum;
                        list[at + 7] = (unsigned char) flags;
                    }
                    if (log->incompat & XJ_64BIT)
                        bos_put_be32 (list + at + 8, (uint32_t) (block[from + i] >> 32));
                    if (i == 0)
                        memcpy (list + at + tag, log->uuid, 16);
                }
                else
                {
                    crc = xj_crc (crc, b, log->compat & 1 ? bs : 0);
                    r = put (data, log->at[to++], b);
                }
                at += tag + (i ? 0 : 16);
            }
            if (turn == 0 && r == 0)
            {
                xj_seal (log, list, bs, bs - 4);
                crc = xj_crc (crc, list, log->compat & 1 ? bs : 0);
                r = put (data, log->at[here], list);
            }
            place = to;
        }
    }
    if (r == 0)
    {
        now = now < log->time ? log->time : now;
        memset (b, 0, bs);
        bos_put_be32 (b, 0xC03B3998);
        bos_put_be32 (b + 4, 2);
        bos_put_be32 (b + 8, sequence);
        bos_put_be32 (b + 48, (uint32_t) (now >> 32));
        bos_put_be32 (b + 52, (uint32_t) now);
        if (log->incompat & (XJ_SUM2 | XJ_SUM3))
            xj_seal (log, b, bs, 16);
        else if (log->compat & 1)
        {
            b[12] = 1;
            b[13] = 4;
            bos_put_be32 (b + 16, crc);
        }
        r = put (data, log->at[place], b);
    }
    if (r == 0)
        r = sync (data);
    if (r == 0)
        r = take (data, log->at[0], b);
    if (r == 0)
    {
        xj_head_set (b, sequence, log->first, log->incompat & ~(uint32_t) XJ_FAST);
        r = put (data, log->at[0], b);
    }
    if (r == 0)
        r = sync (data);
    free (list);
    free (b);
    return r;
}

#endif
