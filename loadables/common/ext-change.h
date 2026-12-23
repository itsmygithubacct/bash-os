/* SPDX-License-Identifier: MIT */
/* Writing the superblock and the group descriptors of an ext filesystem back,
   the copies included. See ext-fs.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_CHANGE_H
#define BASHOS_EXT_CHANGE_H

#include <sys/random.h>

#include "ext-fs.h"

/* ---- multiple mount protection ----

   A block of the filesystem says who uses it: its sequence is XC_CLEAN, or
   XC_CHECKED while a program works on it, or a number that a mount changes
   every few seconds. Who wants to write takes it over: wait whether the number
   changes, put an own one there, wait whether it stays, and mark it. */

enum { XC_MMP_MAGIC = 0x4D4D50, XC_SEQUENCE = 4, XC_WHEN = 8, XC_NODE = 16, XC_DEVICE = 80, XC_INTERVAL = 112 };
#define XC_CLEAN 0xFF4D4D50u
#define XC_CHECKED 0xE24D4D50u
#define XC_MOST 0xE24D4D4Fu         /* the largest number of a mount */

struct xc_mmp { uint64_t block; unsigned char *data; };

static const char *
xc_mmp_read (const struct xf *x, struct xc_mmp *m)
{
    int r = xf_read (x, m->block, m->data);

    if (r)
        return r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r);
    if (xf_g32 (m->data) != XC_MMP_MAGIC)
        return "MMP: invalid magic number";
    if (x->ro_compat & FR_CSUM && xf_crc (x->seed, m->data, 1020) != xf_g32 (m->data + 1020))
        return "MMP: block checksum does not match";
    return NULL;
}

static int
xc_mmp_write (const struct xf *x, struct xc_mmp *m, const char *path, uint32_t sequence)
{
    const char *base = strrchr (path, '/');
    int r;

    xf_p32 (m->data + XC_SEQUENCE, sequence);
    xf_p64 (m->data + XC_WHEN, (uint64_t) time (NULL));
    memset (m->data + XC_NODE, 0, 64 + 32);
    gethostname ((char *) m->data + XC_NODE, 64);
    base = base ? base + 1 : path;
    memcpy (m->data + XC_DEVICE, base, strnlen (base, 32));
    if (x->ro_compat & FR_CSUM)
        xf_p32 (m->data + 1020, xf_crc (x->seed, m->data, 1020));
    r = xf_pwrite (x->fd, m->data, x->bs, m->block * x->bs);
    return r ? r : fsync (x->fd) < 0 && errno != EINVAL ? errno : 0;
}

/* Let the time go in which a mount writes a new number, and read again; what
   is wrong, also when the number is not SEQUENCE any more. */
static const char *
xc_mmp_wait (const struct xf *x, struct xc_mmp *m, uint32_t sequence)
{
    unsigned every = xf_g16 (x->sb + SB_MMP_INTERVAL), other = xf_g16 (m->data + XC_INTERVAL);
    const char *wrong;

    every = every < 5 ? 5 : every;
    every = other > every ? other : every;
    every = every > 300 ? 300 : every;
    for (unsigned left = every < 60 ? 2 * every + 1 : every + 60; left;)
        left = sleep (left);
    /* What the kernel keeps of the block does not show another host. */
    posix_fadvise (x->fd, (off_t) (m->block * x->bs), x->bs, POSIX_FADV_DONTNEED);
    wrong = xc_mmp_read (x, m);
    return wrong ? wrong : xf_g32 (m->data + XC_SEQUENCE) != sequence ? "MMP: device currently active" : NULL;
}

/* Take the filesystem at PATH for us; NULL, or why it cannot be written to. */
static const char * XF_UNUSED
xc_mmp_begin (const struct xf *x, struct xc_mmp *m, const char *path)
{
    const char *wrong;
    uint32_t sequence;
    int r;

    m->data = NULL;
    m->block = xf_g64 (x->sb + SB_MMP_BLOCK);
    if (!(x->incompat & FI_MMP))
        return NULL;
    if (m->block < x->first || m->block >= x->blocks)
        return "MMP: block number beyond filesystem range";
    m->data = xf_alloc (x->bs);
    if ((wrong = xc_mmp_read (x, m)))
        return wrong;
    sequence = xf_g32 (m->data + XC_SEQUENCE);
    if (sequence == XC_CHECKED)
        return "MMP: e2fsck being run";
    if (sequence != XC_CLEAN && (wrong = xc_mmp_wait (x, m, sequence)))
        return wrong;
    if (getrandom (&sequence, sizeof sequence, 0) != sizeof sequence)
        sequence = (uint32_t) time (NULL) ^ (uint32_t) getpid () << 16;
    sequence = 1 + sequence % XC_MOST;
    if ((r = xc_mmp_write (x, m, path, sequence)))
        return strerror (r);
    if ((wrong = xc_mmp_wait (x, m, sequence)))
        return wrong;
    r = xc_mmp_write (x, m, path, XC_CHECKED);
    return r ? strerror (r) : NULL;
}

/* Give it back. */
static int XF_UNUSED
xc_mmp_end (const struct xf *x, struct xc_mmp *m, const char *path)
{
    return m->data ? xc_mmp_write (x, m, path, XC_CLEAN) : 0;
}

/* ---- the superblocks ---- */

/* One superblock at the byte AT, as that of GROUP. */
static int
xc_write_super (const struct xf *x, uint64_t at, uint32_t group)
{
    unsigned char sb[1024];

    memcpy (sb, x->sb, sizeof sb);
    xf_p16 (sb + SB_GROUP_NUMBER, group);
    if (group)
        xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);   /* a copy never counts as clean */
    if (x->ro_compat & FR_CSUM)
        xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
    return xf_pwrite (x->fd, sb, sizeof sb, at);
}

/* The superblock and all its copies; the first one last, so that a broken
   write leaves it whole. */
static int XF_UNUSED
xc_write_supers (struct xf *x)
{
    int bad = 0;

    xf_p32 (x->sb + SB_WTIME, (uint32_t) time (NULL));
    x->sb[SB_WTIME_HI] = (unsigned char) ((uint64_t) time (NULL) >> 32);
    for (uint32_t g = 1; g < x->groups && !bad; g++)
        if (xf_has_super (x, g))
            bad = xc_write_super (x, xf_group_first (x, g) * x->bs, g);
    if (!bad)
        bad = xc_write_super (x, 1024, 0);
    if (!bad && fsync (x->fd) < 0 && errno != EINVAL)
        bad = errno;
    return bad;
}

#endif
