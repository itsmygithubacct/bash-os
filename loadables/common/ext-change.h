/* SPDX-License-Identifier: MIT */
/* Writing the superblock and the group descriptors of an ext filesystem back,
   the copies included. See ext-fs.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_CHANGE_H
#define BASHOS_EXT_CHANGE_H

#include "ext-fs.h"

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
