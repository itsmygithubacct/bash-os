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

struct xj
{
    struct xw *w;
    uint64_t *at;                       /* where each block of the journal is */
    uint64_t have;
    unsigned char sb[1024];
    uint32_t length, first, start, sequence, compat, incompat, seed, fast;
    struct xj_revoked *revoked;
    size_t count, room;
    unsigned long written;
};

static int
xj_note (void *data, int kind, uint64_t at, uint64_t logical, uint32_t count, unsigned char *block)
{
    struct xj *j = data;

    (void) block;
    if (kind == XG_DATA)
        for (uint32_t i = 0; i < count; i++)
            if (logical + i < j->have)
                j->at[logical + i] = at + i;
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
    xw_pb32 (b + bs - 4, have);
    return good;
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
    int r = 0;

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
            if (!xj_tail_good (j, b))
            {
                r = turn ? EUCLEAN : 0;
                break;
            }
            if (turn == 0 && j->compat & 1)
                crc = xj_crc (crc, b, x->bs);
            for (size_t at = 12; at + tag <= usable;)
            {
                uint32_t flags = j->incompat & XJ_SUM3 ? xf_b32 (b + at + 4) : (uint32_t) (b[at + 6] << 8 | b[at + 7]);
                uint32_t sum = j->incompat & XJ_SUM3 ? xf_b32 (b + at + 12) : (uint32_t) (b[at + 4] << 8 | b[at + 5]);
                uint64_t to = xf_b32 (b + at) | (j->incompat & XJ_64BIT ? (uint64_t) xf_b32 (b + at + 8) << 32 : 0);

                if (turn == 0 && j->compat & 1 && (r = xj_read (j, n, block)) == 0)
                    crc = xj_crc (crc, block, x->bs);
                if (turn == 2 && !xj_is_revoked (j, to, sequence) && (r = xj_read (j, n, block)) == 0)
                {
                    if (j->incompat & (XJ_SUM2 | XJ_SUM3))
                    {
                        unsigned char id[4];
                        uint32_t have;

                        xw_pb32 (id, sequence);
                        have = xf_crc (xf_crc (j->seed, id, 4), block, x->bs);
                        if ((j->incompat & XJ_SUM3 ? have : have & 0xFFFF) != sum)
                            r = EUCLEAN;
                    }
                    if (to >= x->blocks)
                        r = EUCLEAN;
                    if (flags & 1)      /* these four bytes looked like a head */
                        xw_pb32 (block, 0xC03B3998);
                    if (r == 0)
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
                    break;
            }
            else if (turn == 0 && j->compat & 1 && b[12] == 1 && b[13] == 4 && xf_b32 (b + 16) != crc)
                break;
            crc = ~0u;
            sequence++;
        }
        else if (type == 5)             /* blocks that are not to be written */
        {
            uint32_t used = xf_b32 (b + 12), size = j->incompat & XJ_64BIT ? 8 : 4;

            if (!xj_tail_good (j, b) || used > usable)
            {
                r = turn ? EUCLEAN : 0;
                break;
            }
            for (uint32_t at = 16; turn == 1 && at + size <= used; at += size)
                xj_revoke (j, size == 8 ? (uint64_t) xf_b32 (b + at) << 32 | xf_b32 (b + at + 4) : xf_b32 (b + at), sequence);
        }
        else
            break;
    }
    if (turn == 0)
        *end = sequence;
    else if (r == 0 && sequence != *end)
        r = EUCLEAN;
    free (b);
    free (block);
    return r;
}

/* Is there anything in the part for fast commits? */
static int
xj_fast_used (struct xj *j)
{
    unsigned char *b = xf_alloc (j->w->x->bs);
    int used = 0;

    /* It begins with a head: tag 9, length 8, features, transaction. */
    if (j->incompat & XJ_FAST && j->length < j->have && j->at[j->length] && xf_read (j->w->x, j->at[j->length], b) == 0)
        used = xf_g16 (b) == 9 && xf_g32 (b + 8) == j->sequence;
    free (b);
    return used;
}

/* Bring the filesystem of W up to date. 0 and the journal is empty, or an
   error: EUCLEAN for a damaged journal, ENOTSUP for one we cannot use. The
   superblock and the descriptors in memory are old afterwards. */
static int XF_UNUSED
xj_replay (struct xw *w)
{
    struct xf *x = w->x;
    struct xj j = { .w = w };
    unsigned char *inode = xf_alloc (x->inode_size), *head = xf_alloc (x->bs);
    uint32_t end = 0, number = xf_g32 (x->sb + SB_JOURNAL_INODE);
    int r;

    if (number == 0)
        r = ENOTSUP;                    /* on another device */
    else
        r = xf_inode (x, number, inode);
    r = r < 0 ? EIO : r;
    if (r == 0)
    {
        j.have = (xf_g32 (inode + 4) | (uint64_t) xf_g32 (inode + 108) << 32) / x->bs;
        if (j.have < 1024 || j.have > x->blocks)
            r = EUCLEAN;
    }
    if (r == 0)
    {
        j.at = xf_alloc (j.have * sizeof *j.at);
        r = xg_walk (x, inode, xj_note, &j);
    }
    if (r == 0)
        r = j.at[0] ? xf_read (x, j.at[0], head) : EUCLEAN;
    r = r < 0 ? EIO : r;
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
        if (xf_b32 (j.sb) != 0xC03B3998 || (xf_b32 (j.sb + 4) != 3 && xf_b32 (j.sb + 4) != 4) || xf_b32 (j.sb + 12) != x->bs
            || j.length > j.have || j.first == 0 || j.fast >= j.length || j.first >= j.length - j.fast || j.start >= j.length - j.fast)
            r = EUCLEAN;
        else if (j.incompat & ~(uint32_t) 63 || xf_b32 (j.sb + 44))
            r = ENOTSUP;
        j.length -= r ? 0 : j.fast;
        j.seed = xf_crc (~0u, j.sb + 48, 16);
        if (r == 0 && j.incompat & (XJ_SUM2 | XJ_SUM3))
        {
            uint32_t have = xf_b32 (j.sb + 252);

            memset (j.sb + 252, 0, 4);
            if (xf_crc (~0u, j.sb, 1024) != have)
                r = EUCLEAN;
        }
    }
    if (r == 0 && xj_fast_used (&j))
        r = ENOTSUP;
    end = j.sequence;
    if (r == 0 && j.start)
    {
        r = xj_turn (&j, 0, &end);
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
    {   /* empty now, and what is still there is older */
        xw_pb32 (head + 24, end + 1);
        xw_pb32 (head + 28, 0);
        if (j.incompat & (XJ_SUM2 | XJ_SUM3))
        {
            memset (head + 252, 0, 4);
            xw_pb32 (head + 252, xf_crc (~0u, head, 1024));
        }
        xw_block (w, j.at[0], head);
        r = w->error;
    }
    free (j.at);
    free (j.revoked);
    free (inode);
    free (head);
    return r;
}

#endif
