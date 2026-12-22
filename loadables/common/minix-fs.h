/* SPDX-License-Identifier: MIT */
/* minix-fs.h: the layout of a Minix file system, for mkfs.minix and
   fsck.minix. Blocks and zones have 1024 bytes:

       0  boot block          2  bitmap of inodes, then of zones
       1  super block            table of inodes, then the data

   A bit set in a map means: in use. Bit 0 of the map of zones is the zone
   in front of the first data zone, bit 0 of that of inodes is no inode.
   Numbers are little-endian as on the machines this is built for. */
#ifndef BASHOS_MINIX_FS_H
#define BASHOS_MINIX_FS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mount-table.h"

enum { MX_BLOCK = 1024, MX_BITS = 8 * MX_BLOCK, MX_ROOT = 1, MX_FLAG_VALID = 1, MX_FLAG_ERROR = 2 };

struct mx_super {
    int version;                        /* 1, 2 or 3 */
    int name_length;                    /* 14, 30 or 60 */
    uint32_t inodes, zones, imaps, zmaps, first, log_size, max_size;
    unsigned state;                     /* not in version 3 */
};

/* The bytes of an inode, a zone number and a directory entry. */
static inline unsigned mx_inode_size (const struct mx_super *s) { return s->version == 1 ? 32 : 64; }
static inline unsigned mx_zone_size (const struct mx_super *s) { return s->version == 1 ? 2 : 4; }
static inline unsigned mx_number_size (const struct mx_super *s) { return s->version == 3 ? 4 : 2; }
static inline unsigned mx_entry_size (const struct mx_super *s) { return (unsigned) s->name_length + mx_number_size (s); }
/* Seven zones are named in the inode, then come one to three with names of
   others, by level. */
static inline unsigned mx_levels (const struct mx_super *s) { return s->version == 1 ? 2 : 3; }

static inline uint32_t
mx_blocks_for (uint32_t n, uint32_t each)
{
    return n / each + (n % each != 0);
}

static inline uint32_t mx_table_blocks (const struct mx_super *s) { return mx_blocks_for (s->inodes, MX_BLOCK / mx_inode_size (s)); }

static inline uint32_t
mx_get (const unsigned char *p, unsigned size)
{
    uint32_t v = p[0] | (uint32_t) p[1] << 8;
    return size == 2 ? v : v | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 24;
}

static inline void
mx_put (unsigned char *p, unsigned size, uint32_t v)
{
    for (unsigned i = 0; i < size; i++)
        p[i] = (unsigned char) (v >> (8 * i));
}

static inline int mx_bit (const unsigned char *map, uint32_t n) { return map[n / 8] >> (n % 8) & 1; }
static inline void mx_set (unsigned char *map, uint32_t n) { map[n / 8] |= (unsigned char) (1u << (n % 8)); }
static inline void mx_clear (unsigned char *map, uint32_t n) { map[n / 8] &= (unsigned char) ~(1u << (n % 8)); }

/* Where the fields of inode data P are. */
static inline unsigned mx_mode (const unsigned char *p) { return mx_get (p, 2); }
static inline uint32_t mx_size (const struct mx_super *s, const unsigned char *p) { return mx_get (p + (s->version == 1 ? 4 : 8), 4); }
static inline unsigned mx_links (const struct mx_super *s, const unsigned char *p) { return s->version == 1 ? p[13] : mx_get (p + 2, 2); }
static inline void mx_put_links (const struct mx_super *s, unsigned char *p, unsigned n) { mx_put (p + (s->version == 1 ? 13 : 2), s->version == 1 ? 1 : 2, n); }
static inline unsigned char *mx_zone (const struct mx_super *s, unsigned char *p, unsigned i) { return p + (s->version == 1 ? 14 + 2 * i : 24 + 4 * i); }

/* Read a super block; 0, or -1 when it is none of this kind. */
static inline int
mx_super_read (const unsigned char *p, struct mx_super *s)
{
    unsigned magic = mx_get (p + 16, 2);
    memset (s, 0, sizeof *s);
    if (magic != 0x137f && magic != 0x138f && magic != 0x2468 && magic != 0x2478) {
        if (mx_get (p + 24, 2) != 0x4d5a)
            return -1;
        *s = (struct mx_super) { .version = 3, .name_length = 60, .inodes = mx_get (p, 4), .zones = mx_get (p + 20, 4),
            .imaps = mx_get (p + 6, 2), .zmaps = mx_get (p + 8, 2), .first = mx_get (p + 10, 2),
            .log_size = mx_get (p + 12, 2), .max_size = mx_get (p + 16, 4) };
        return 0;
    }
    s->version = magic < 0x2000 ? 1 : 2;
    s->name_length = magic == 0x137f || magic == 0x2468 ? 14 : 30;
    s->inodes = mx_get (p, 2);
    s->zones = s->version == 1 ? mx_get (p + 2, 2) : mx_get (p + 20, 4);
    s->imaps = mx_get (p + 4, 2);
    s->zmaps = mx_get (p + 6, 2);
    s->first = mx_get (p + 8, 2);
    s->log_size = mx_get (p + 10, 2);
    s->max_size = mx_get (p + 12, 4);
    s->state = mx_get (p + 18, 2);
    return 0;
}

static inline void
mx_super_write (unsigned char *p, const struct mx_super *s)
{
    if (s->version == 3) {
        mx_put (p, 4, s->inodes);
        mx_put (p + 6, 2, s->imaps);
        mx_put (p + 8, 2, s->zmaps);
        mx_put (p + 10, 2, s->first);
        mx_put (p + 12, 2, s->log_size);
        mx_put (p + 16, 4, s->max_size);
        mx_put (p + 20, 4, s->zones);
        mx_put (p + 24, 2, 0x4d5a);
        mx_put (p + 28, 2, MX_BLOCK);
        return;
    }
    mx_put (p, 2, s->inodes);
    mx_put (p + 2, 2, s->version == 1 ? s->zones : 0);
    mx_put (p + 4, 2, s->imaps);
    mx_put (p + 6, 2, s->zmaps);
    mx_put (p + 8, 2, s->first);
    mx_put (p + 10, 2, s->log_size);
    mx_put (p + 12, 4, s->max_size);
    mx_put (p + 16, 2, s->version == 1 ? (s->name_length == 14 ? 0x137f : 0x138f) : (s->name_length == 14 ? 0x2468 : 0x2478));
    mx_put (p + 18, 2, s->state);
    if (s->version == 2)
        mx_put (p + 20, 4, s->zones);
}

/* Whether PATH is mounted. */
static inline int
mx_is_mounted (const char *path)
{
    struct mt_table t = { 0 };
    char *full = realpath (path, NULL);
    int found = 0;
    if (!mt_read (&t, "/proc/self/mountinfo", NULL))
        for (size_t i = 0; i < t.count && !found; i++)
            found = t.row[i].source && (!strcmp (t.row[i].source, path) || (full && !strcmp (t.row[i].source, full)));
    mt_free (&t);
    free (full);
    return found;
}

#endif
