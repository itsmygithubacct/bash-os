/* SPDX-License-Identifier: MIT */
/* ext2, ext3 and ext4 on a file or device: the superblock, the groups, bitmaps,
   inodes and the blocks of a file. Written from the description of the format
   (Documentation/filesystems/ext4 of Linux) and observed behaviour.

   Numbers on the disk are little endian. They are read and written in place,
   with the offsets below, so that fields we do not know stay as they are.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_FS_H
#define BASHOS_EXT_FS_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define XF_UNUSED __attribute__ ((unused))
#define XF_VERSION "1.47.2 (1-Jan-2025)"

/* Fields of the superblock. */
enum
{
    SB_INODES = 0, SB_BLOCKS = 4, SB_RESERVED = 8, SB_FREE_BLOCKS = 12, SB_FREE_INODES = 16, SB_FIRST_BLOCK = 20,
    SB_LOG_BLOCK = 24, SB_LOG_CLUSTER = 28, SB_GROUP_BLOCKS = 32, SB_GROUP_CLUSTERS = 36, SB_GROUP_INODES = 40,
    SB_MTIME = 44, SB_WTIME = 48, SB_MOUNTS = 52, SB_MAX_MOUNTS = 54, SB_MAGIC = 56, SB_STATE = 58, SB_ERRORS = 60,
    SB_LASTCHECK = 64, SB_INTERVAL = 68, SB_OS = 72, SB_REV = 76, SB_UID = 80, SB_GID = 82, SB_FIRST_INODE = 84,
    SB_INODE_SIZE = 88, SB_GROUP_NUMBER = 90, SB_COMPAT = 92, SB_INCOMPAT = 96, SB_RO_COMPAT = 100, SB_UUID = 104,
    SB_LABEL = 120, SB_LAST_MOUNTED = 136, SB_RESERVED_GDT = 206, SB_JOURNAL_UUID = 208, SB_JOURNAL_INODE = 224,
    SB_JOURNAL_DEV = 228, SB_LAST_ORPHAN = 232, SB_HASH_SEED = 236, SB_HASH = 252, SB_JOURNAL_BACKUP = 253,
    SB_DESC_SIZE = 254, SB_MOUNT_OPTS = 256, SB_FIRST_META_BG = 260, SB_CREATED = 264, SB_JOURNAL_BLOCKS = 268,
    SB_BLOCKS_HI = 336, SB_RESERVED_HI = 340, SB_FREE_BLOCKS_HI = 344, SB_MIN_EXTRA = 348, SB_WANT_EXTRA = 350,
    SB_FLAGS = 352, SB_STRIDE = 356, SB_MMP_INTERVAL = 358, SB_MMP_BLOCK = 360, SB_STRIPE = 368, SB_LOG_FLEX = 372,
    SB_CSUM_TYPE = 373, SB_KBYTES = 376, SB_SNAP_INODE = 384, SB_SNAP_ID = 388, SB_SNAP_RESERVED = 392,
    SB_SNAP_LIST = 400, SB_ERROR_COUNT = 404, SB_FIRST_ERROR = 408, SB_LAST_ERROR = 460, SB_MOUNT_TEXT = 512,
    SB_USER_QUOTA = 576, SB_GROUP_QUOTA = 580, SB_OVERHEAD = 584, SB_BACKUP_GROUPS = 588, SB_ENCRYPT_ALGOS = 596, SB_PROJECT_QUOTA = 620,
    SB_CSUM_SEED = 624, SB_WTIME_HI = 628, SB_MTIME_HI = 629, SB_CREATED_HI = 630, SB_LASTCHECK_HI = 631,
    SB_FIRST_ERROR_HI = 632, SB_LAST_ERROR_HI = 633, SB_FIRST_ERROR_CODE = 634, SB_LAST_ERROR_CODE = 635,
    SB_ENCODING = 636, SB_ENCODING_FLAGS = 638, SB_ORPHAN_FILE = 640, SB_CSUM = 1020
};

enum { FC_HAS_JOURNAL = 4, FC_EXT_ATTR = 8, FC_RESIZE_INODE = 0x10, FC_DIR_INDEX = 0x20, FC_SPARSE2 = 0x200,
    FC_FAST_COMMIT = 0x400, FC_ORPHAN_FILE = 0x1000 };
enum { FI_FILETYPE = 2, FI_RECOVER = 4, FI_JOURNAL_DEV = 8, FI_META_BG = 0x10, FI_EXTENTS = 0x40, FI_64BIT = 0x80,
    FI_MMP = 0x100, FI_FLEX_BG = 0x200, FI_EA_INODE = 0x400, FI_CSUM_SEED = 0x2000, FI_LARGE_DIR = 0x4000,
    FI_INLINE = 0x8000, FI_ENCRYPT = 0x10000, FI_CASEFOLD = 0x20000 };
enum { FR_SPARSE = 1, FR_LARGE_FILE = 2, FR_HUGE_FILE = 8, FR_GDT_CSUM = 0x10, FR_DIR_NLINK = 0x20,
    FR_EXTRA_ISIZE = 0x40, FR_QUOTA = 0x100, FR_BIGALLOC = 0x200, FR_CSUM = 0x400, FR_PROJECT = 0x2000,
    FR_VERITY = 0x8000, FR_ORPHANS = 0x10000 };

/* Fields of a group descriptor; the upper halves stand at 32 and on. */
enum { GD_BLOCK_MAP = 0, GD_INODE_MAP = 4, GD_TABLE = 8, GD_FREE_BLOCKS = 12, GD_FREE_INODES = 14, GD_DIRS = 16,
    GD_FLAGS = 18, GD_BLOCK_CSUM = 24, GD_INODE_CSUM = 26, GD_UNUSED = 28, GD_CSUM = 30 };
enum { GF_INODE_UNINIT = 1, GF_BLOCK_UNINIT = 2, GF_ZEROED = 4 };

struct xf
{
    int fd;
    unsigned char sb[1024];
    uint32_t compat, incompat, ro_compat;
    uint32_t bs, cluster;               /* bytes */
    uint32_t ratio;                     /* blocks in a cluster */
    uint32_t first, group_blocks, group_clusters, group_inodes, inodes;
    uint32_t inode_size, table_blocks, desc_size, desc_blocks, groups;
    uint64_t blocks;
    unsigned char *gdt;
    uint32_t seed;                      /* of the checksums */
    int journal_dev;
    int unchecked;                      /* opened with XF_NO_CSUM */
    uint64_t base;                      /* where the filesystem begins in the file, in bytes */
};

static inline uint32_t xf_g16 (const void *p) { const unsigned char *b = p; return (uint32_t) (b[0] | b[1] << 8); }
static inline uint32_t xf_g32 (const void *p) { const unsigned char *b = p; return xf_g16 (b) | xf_g16 (b + 2) << 16; }
static inline uint64_t xf_g64 (const void *p) { const unsigned char *b = p; return xf_g32 (b) | (uint64_t) xf_g32 (b + 4) << 32; }
static inline uint32_t xf_b32 (const void *p) { const unsigned char *b = p; return (uint32_t) b[0] << 24 | (uint32_t) b[1] << 16 | (uint32_t) b[2] << 8 | b[3]; }
static inline void xf_p16 (void *p, uint32_t v) { unsigned char *b = p; b[0] = (unsigned char) v; b[1] = (unsigned char) (v >> 8); }
static inline void xf_p32 (void *p, uint32_t v) { xf_p16 (p, v); xf_p16 ((unsigned char *) p + 2, v >> 16); }
static inline void xf_p64 (void *p, uint64_t v) { xf_p32 (p, (uint32_t) v); xf_p32 ((unsigned char *) p + 4, (uint32_t) (v >> 32)); }

static int xf_no_memory = 1;    /* the status then */

static void *
xf_alloc (size_t n)
{
    void *p = calloc (1, n ? n : 1);

    if (p == NULL)
    {
        fputs ("out of memory\n", stderr);
        _exit (xf_no_memory);
    }
    return p;
}

/* CRC-32C as ext4 uses it: SEED goes in, the plain register comes out. */
static uint32_t
xf_crc (uint32_t crc, const void *data, size_t n)
{
    static uint32_t table[256];
    const unsigned char *p = data;

    if (table[1] == 0)
        for (uint32_t i = 0; i < 256; i++)
        {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? c >> 1 ^ 0x82F63B78u : c >> 1;
            table[i] = c;
        }
    while (n--)
        crc = crc >> 8 ^ table[(crc ^ *p++) & 255];
    return crc;
}

/* CRC-16 with the polynomial 0x8005, for groups without metadata_csum. */
static uint32_t
xf_crc16 (uint32_t crc, const void *data, size_t n)
{
    const unsigned char *p = data;

    while (n--)
    {
        crc ^= *p++;
        for (int k = 0; k < 8; k++)
            crc = crc & 1 ? crc >> 1 ^ 0xA001 : crc >> 1;
    }
    return crc;
}

/* Read N bytes at AT; 0, an error, or -1 when the file ends before. */
static int
xf_pread_now (int fd, void *to, size_t n, uint64_t at)
{
    char *p = to;

    while (n)
    {
        ssize_t r = pread (fd, p, n, (off_t) at);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return errno;
        if (r == 0)
            return -1;
        p += r;
        n -= (size_t) r;
        at += (uint64_t) r;
    }
    return 0;
}

static int XF_UNUSED
xf_pwrite_now (int fd, const void *from, size_t n, uint64_t at)
{
    const char *p = from;

    while (n)
    {
        ssize_t r = pwrite (fd, p, n, (off_t) at);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return r < 0 ? errno : ENOSPC;
        p += r;
        n -= (size_t) r;
        at += (uint64_t) r;
    }
    return 0;
}

#include "ext-held.h"

/* The same two, as long as writes are held through what is in memory. */
/* Told of every read, when it is set: how it went, 0, an errno or -1 for a
   short one. */
static void (*xf_after_read) (int fd, size_t n, uint64_t at, int r) XF_UNUSED;

static int
xf_pread (int fd, void *to, size_t n, uint64_t at)
{
    int r = xf_pread_now (fd, to, n, at);

    if (xf_after_read)
        xf_after_read (fd, n, at, r);
    if (r == 0 && xh.on)
        xh_show (to, n, at);
    return r;
}

static int XF_UNUSED
xf_pwrite (int fd, const void *from, size_t n, uint64_t at)
{
    return xh.on ? xh_write (fd, from, n, at) : xf_pwrite_now (fd, from, n, at);
}

static int
xf_read (const struct xf *x, uint64_t block, void *to)
{
    return block >= x->blocks ? EINVAL : xf_pread (x->fd, to, x->bs, x->base + block * x->bs);
}

/* ---- names of features ---- */

struct xf_name { uint32_t bit; const char *name; };

static const struct xf_name xf_compat_names[] = {
    { 1, "dir_prealloc" }, { 2, "imagic_inodes" }, { 4, "has_journal" }, { 8, "ext_attr" }, { 0x10, "resize_inode" },
    { 0x20, "dir_index" }, { 0x40, "lazy_bg" }, { 0x100, "snapshot_bitmap" }, { 0x200, "sparse_super2" },
    { 0x400, "fast_commit" }, { 0x800, "stable_inodes" }, { 0x1000, "orphan_file" }, { 0, NULL }
};
static const struct xf_name xf_incompat_names[] = {
    { 1, "compression" }, { 2, "filetype" }, { 4, "needs_recovery" }, { 8, "journal_dev" }, { 0x10, "meta_bg" },
    { 0x40, "extent" }, { 0x80, "64bit" }, { 0x100, "mmp" }, { 0x200, "flex_bg" }, { 0x400, "ea_inode" },
    { 0x1000, "dirdata" }, { 0x2000, "metadata_csum_seed" }, { 0x4000, "large_dir" }, { 0x8000, "inline_data" },
    { 0x10000, "encrypt" }, { 0x20000, "casefold" }, { 0, NULL }
};
static const struct xf_name xf_ro_names[] = {
    { 1, "sparse_super" }, { 2, "large_file" }, { 8, "huge_file" }, { 0x10, "uninit_bg" }, { 0x20, "dir_nlink" },
    { 0x40, "extra_isize" }, { 0x100, "quota" }, { 0x200, "bigalloc" },
    { 0x400, "metadata_csum" }, { 0x800, "replica" }, { 0x1000, "read-only" }, { 0x2000, "project" },
    { 0x4000, "shared_blocks" }, { 0x8000, "verity" }, { 0x10000, "orphan_present" }, { 0, NULL }
};

static void XF_UNUSED
xf_show_names (FILE *out, uint32_t mask, const struct xf_name *names, const char *kind)
{
    for (int i = 0; i < 32; i++)
        if (mask >> i & 1)
        {
            const struct xf_name *n = names;
            while (n->name && n->bit != 1u << i)
                n++;
            if (n->name)
                fprintf (out, " %s", n->name);
            else
                fprintf (out, " %s%d", kind, i);
        }
}

/* ---- opening ---- */

enum { XF_WRITE = 1, XF_JOURNAL_DEV = 2, XF_NO_CSUM = 4, XF_FORCE = 8, XF_SUPER_ONLY = 16 };

static uint32_t
xf_super_csum (const unsigned char *sb)
{
    return xf_crc (~0u, sb, SB_CSUM);
}

static int
xf_is_power (uint32_t n, uint32_t base)
{
    while (n && n % base == 0)
        n /= base;
    return n == 1;
}

/* Whether GROUP has a copy of the superblock. */
static int
xf_has_super (const struct xf *x, uint32_t group)
{
    if (group == 0)
        return 1;
    if (x->compat & FC_SPARSE2)
        return group == xf_g32 (x->sb + SB_BACKUP_GROUPS) || group == xf_g32 (x->sb + SB_BACKUP_GROUPS + 4);
    if (group == 1 || !(x->ro_compat & FR_SPARSE))
        return 1;
    return xf_is_power (group, 3) || xf_is_power (group, 5) || xf_is_power (group, 7);
}

static uint64_t
xf_group_first (const struct xf *x, uint32_t group)
{
    return x->first + (uint64_t) group * x->group_blocks;
}

static uint64_t
xf_group_last (const struct xf *x, uint32_t group)
{
    return group + 1 == x->groups ? x->blocks - 1 : xf_group_first (x, group) + x->group_blocks - 1;
}

/* The descriptor blocks that stand in one piece behind each superblock. */
static uint32_t
xf_old_descs (const struct xf *x)
{
    uint32_t meta = xf_g32 (x->sb + SB_FIRST_META_BG);

    return x->incompat & FI_META_BG && meta < x->desc_blocks ? meta : x->desc_blocks;
}

/* Whether GROUP has a superblock, and where; its descriptors in one piece and
   their number, or its single descriptor block of meta_bg. */
static int
xf_group_heads (const struct xf *x, uint32_t group, uint64_t *super, uint64_t *old, uint64_t *single, uint32_t *count)
{
    uint64_t at = xf_group_first (x, group);
    uint32_t per = x->bs / x->desc_size, meta = group / per, within = group % per;
    int has = xf_has_super (x, group);

    if (group == 0 && x->first == 0 && x->bs == 1024)
        at = 1;
    *super = has ? at : 0;
    *old = *single = 0;
    *count = 0;
    if (!(x->incompat & FI_META_BG) || meta < xf_g32 (x->sb + SB_FIRST_META_BG))
    {
        if (has)
        {
            *old = at + 1;
            *count = xf_old_descs (x) + xf_g16 (x->sb + SB_RESERVED_GDT);
        }
    }
    else if (within == 0 || within == 1 || within == per - 1)
        *single = at + (uint64_t) has;
    return has;
}

static unsigned char *
xf_gd (const struct xf *x, uint32_t group)
{
    return x->gdt + (size_t) group * x->desc_size;
}

static uint64_t
xf_gd_block (const struct xf *x, uint32_t group, int field)
{
    const unsigned char *d = xf_gd (x, group);

    return xf_g32 (d + field) | (x->desc_size >= 64 ? (uint64_t) xf_g32 (d + 32 + field) << 32 : 0);
}

/* The 16 bits at FIELD with their upper half. */
static uint32_t
xf_gd_count (const struct xf *x, uint32_t group, int field)
{
    static const unsigned char high[] = { [GD_FREE_BLOCKS] = 44, [GD_FREE_INODES] = 46, [GD_DIRS] = 48,
        [GD_BLOCK_CSUM] = 56, [GD_INODE_CSUM] = 58, [GD_UNUSED] = 50 };
    const unsigned char *d = xf_gd (x, group);

    return xf_g16 (d + field) | (x->desc_size >= 64 ? xf_g16 (d + high[field]) << 16 : 0);
}

static uint32_t
xf_gd_csum (const struct xf *x, uint32_t group)
{
    const unsigned char *d = xf_gd (x, group);
    unsigned char number[4], none[2] = { 0, 0 };
    uint32_t crc;

    xf_p32 (number, group);
    if (x->ro_compat & FR_CSUM)
    {
        crc = xf_crc (x->seed, number, 4);
        crc = xf_crc (crc, d, GD_CSUM);
        crc = xf_crc (crc, none, 2);
        if (x->desc_size > 32)
            crc = xf_crc (crc, d + 32, x->desc_size - 32);
        return crc & 0xFFFF;
    }
    if (!(x->ro_compat & FR_GDT_CSUM))
        return 0;
    crc = xf_crc16 (0xFFFF, x->sb + SB_UUID, 16);
    crc = xf_crc16 (crc, number, 4);
    crc = xf_crc16 (crc, d, GD_CSUM);
    if (x->desc_size > 32)
        crc = xf_crc16 (crc, d + 32, x->desc_size - 32);
    return crc;
}

static void
xf_close (struct xf *x)
{
    if (x->fd >= 0)
        close (x->fd);
    free (x->gdt);
    x->fd = -1;
    x->gdt = NULL;
}

/* What the fields of the superblock in X mean; NULL or what is wrong. */
static const char *
xf_understand (struct xf *x, int how)
{
    const unsigned char *sb = x->sb;
    uint32_t log = xf_g32 (sb + SB_LOG_BLOCK), log_cluster = xf_g32 (sb + SB_LOG_CLUSTER), rev = xf_g32 (sb + SB_REV);
    static const char corrupt[] = "The ext2 superblock is corrupt";
    uint64_t groups;

    x->compat = xf_g32 (sb + SB_COMPAT);
    x->incompat = xf_g32 (sb + SB_INCOMPAT);
    x->ro_compat = xf_g32 (sb + SB_RO_COMPAT);
    if (rev > 1)
        return "Filesystem revision too high";
    if (!(how & XF_FORCE))
    {
        if (x->incompat & ~(uint32_t) (FI_FILETYPE | FI_RECOVER | FI_JOURNAL_DEV | FI_META_BG | FI_EXTENTS | FI_64BIT
                                       | FI_MMP | FI_FLEX_BG | FI_EA_INODE | FI_CSUM_SEED | FI_LARGE_DIR | FI_INLINE
                                       | FI_ENCRYPT | FI_CASEFOLD))
            return "Filesystem has unsupported feature(s)";
        if (how & XF_WRITE && x->ro_compat & ~(uint32_t) (FR_SPARSE | FR_LARGE_FILE | FR_HUGE_FILE | FR_GDT_CSUM
                | FR_DIR_NLINK | FR_EXTRA_ISIZE | FR_QUOTA | FR_BIGALLOC | FR_CSUM | FR_PROJECT | FR_VERITY
                | FR_ORPHANS | 0x1000 | 0x4000))
            return "Filesystem has unsupported read-only feature(s)";
        if (!(how & XF_JOURNAL_DEV) && x->incompat & FI_JOURNAL_DEV)
            return "The ext2 superblock is a journal device";
    }
    if (log > 6 || log_cluster > 20 || sb[SB_LOG_FLEX] > 31)
        return corrupt;
    x->bs = 1024u << log;
    x->cluster = x->ro_compat & FR_BIGALLOC ? 1024u << log_cluster : x->bs;
    if (x->ro_compat & FR_BIGALLOC ? log_cluster < log : log_cluster != log)
        return corrupt;
    x->ratio = x->cluster / x->bs;
    x->first = xf_g32 (sb + SB_FIRST_BLOCK);
    x->group_blocks = xf_g32 (sb + SB_GROUP_BLOCKS);
    x->group_clusters = xf_g32 (sb + SB_GROUP_CLUSTERS);
    x->group_inodes = xf_g32 (sb + SB_GROUP_INODES);
    x->inodes = xf_g32 (sb + SB_INODES);
    x->inode_size = rev ? xf_g16 (sb + SB_INODE_SIZE) : 128;
    x->desc_size = x->incompat & FI_64BIT ? xf_g16 (sb + SB_DESC_SIZE) : 32;
    x->blocks = xf_g32 (sb + SB_BLOCKS) | (x->incompat & FI_64BIT ? (uint64_t) xf_g32 (sb + SB_BLOCKS_HI) << 32 : 0);
    if (x->incompat & FI_CSUM_SEED)
        x->seed = xf_g32 (sb + SB_CSUM_SEED);
    else
        x->seed = xf_crc (~0u, sb + SB_UUID, 16);
    x->table_blocks = (uint32_t) (((uint64_t) x->group_inodes * x->inode_size + x->bs - 1) / x->bs);
    if (x->incompat & FI_JOURNAL_DEV)
    {
        x->journal_dev = 1;
        x->groups = 0;
        return NULL;
    }
    if (x->desc_size < 32 || x->desc_size > 1024 || x->desc_size > x->bs || x->desc_size & (x->desc_size - 1)
        || (x->incompat & FI_64BIT && x->desc_size < 64))
        return "Block group descriptor size incorrect";
    if (x->inode_size < 128 || x->inode_size > x->bs || x->inode_size & (x->inode_size - 1) || x->group_inodes == 0 || x->group_inodes > x->bs * 8
        || x->group_blocks == 0 || x->group_blocks % 8 || x->group_clusters == 0 || x->group_clusters > x->bs * 8
        || (uint64_t) x->group_clusters * x->ratio != x->group_blocks || x->blocks <= x->first
        || (uint64_t) x->first * x->bs > 65536 || xf_g16 (sb + SB_RESERVED_GDT) > x->bs / 4)
        return corrupt;
    groups = (x->blocks - x->first + x->group_blocks - 1) / x->group_blocks;
    if (groups > UINT32_MAX || groups * x->group_inodes != x->inodes)
        return corrupt;
    x->groups = (uint32_t) groups;
    x->desc_blocks = (uint32_t) ((groups * x->desc_size + x->bs - 1) / x->bs);
    if ((uint64_t) x->table_blocks + 3 > x->group_blocks)
        return corrupt;
    return NULL;
}

/* When it is not -1, this descriptor is used in place of the path: who has one
   works on the same device to the end, whatever the path leads to by then. */
static int xf_opened = -1;

/* Open PATH. SUPER with BLOCKSIZE names another superblock (0: the usual one).
   NULL, or what is wrong; then *CSUM tells of a wrong checksum alone. */
static const char *
xf_open (struct xf *x, const char *path, int how, uint64_t super, uint32_t blocksize, int *csum)
{
    static char text[200];
    const char *wrong;
    int r;

    memset (x, 0, sizeof *x);
    x->unchecked = how & XF_NO_CSUM;
    if (csum)
        *csum = 0;
    x->fd = xf_opened >= 0 ? fcntl (xf_opened, F_DUPFD_CLOEXEC, 3) : open (path, (how & XF_WRITE ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (x->fd < 0)
        return strerror (errno);
    r = xf_pread (x->fd, x->sb, 1024, x->base + (super ? super * blocksize : 1024));
    if (r)
        wrong = r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r);
    else if (xf_g16 (x->sb + SB_MAGIC) != 0xEF53)
        wrong = "Bad magic number in super-block";
    else
    {
        uint32_t ro = xf_g32 (x->sb + SB_RO_COMPAT);

        wrong = NULL;
        if (ro & FR_CSUM && !(how & XF_NO_CSUM) && xf_g32 (x->sb + SB_REV) == 1)
        {
            if (xf_g32 (x->sb + SB_CSUM) != xf_super_csum (x->sb))
                wrong = "Superblock checksum does not match superblock";
            else if (x->sb[SB_CSUM_TYPE] != 1)
                wrong = "Unknown checksum algorithm";
            if (wrong && csum)
                *csum = 1;
        }
        if (wrong == NULL)
            wrong = xf_understand (x, how);
    }
    if (wrong == NULL && !x->journal_dev && !(how & XF_SUPER_ONLY))
    {
        uint32_t per = x->bs / x->desc_size, old = xf_old_descs (x);
        off_t end;
        uint64_t from = super ? super : x->first + (uint64_t) (x->first == 0 && x->bs == 1024);

        /* The table in memory cannot be larger than what the file can hold. */
        if ((end = lseek (x->fd, 0, SEEK_END)) >= 0 && x->desc_blocks > (uint64_t) end / x->bs)
            wrong = "Attempt to read block from filesystem resulted in short read";
        else
            x->gdt = xf_alloc ((size_t) x->desc_blocks * x->bs);
        for (uint32_t i = 0; wrong == NULL && i < x->desc_blocks; i++)
        {
            uint64_t at = from + 1 + i;

            if (i >= old)
            {
                uint32_t group = i * per;

                if (super && group + 1 < x->groups)
                    group++;            /* the copy */
                at = xf_group_first (x, group) + (uint64_t) xf_has_super (x, group);
                if (group == 0 && x->first == 0 && x->bs == 1024)
                    at++;
            }
            r = xf_pread (x->fd, x->gdt + (size_t) i * x->bs, x->bs, x->base + at * x->bs);
            if (r)
            {
                snprintf (text, sizeof text, "%s", r < 0 ? "Can't read group descriptors" : strerror (r));
                wrong = text;
            }
        }
    }
    if (wrong)
        xf_close (x);
    else if (super && x->gdt && x->ro_compat & (FR_CSUM | FR_GDT_CSUM))
        for (uint32_t g = 0; g < x->groups; g++)
        {   /* the marks of a copy may be old: do not trust them */
            unsigned char *d = xf_gd (x, g);

            xf_p16 (d + GD_FLAGS, xf_g16 (d + GD_FLAGS) & ~(uint32_t) (GF_INODE_UNINIT | GF_BLOCK_UNINIT));
            xf_p16 (d + GD_UNUSED, 0);
            if (x->desc_size >= 64)
                xf_p16 (d + 50, 0);
            xf_p16 (d + GD_CSUM, xf_gd_csum (x, g));
        }
    return wrong;
}

static int XF_UNUSED
xf_is_zero (const void *p, size_t n)
{
    const unsigned char *b = p;

    while (n && *b == 0)
        b++, n--;
    return n == 0;
}

/* ---- bitmaps, inodes, blocks of a file ---- */

static int
xf_bit (const unsigned char *map, uint32_t i)
{
    return map[i >> 3] >> (i & 7) & 1;
}

static void XF_UNUSED
xf_set_bits (unsigned char *map, uint32_t from, uint32_t n)
{
    for (; n; n--, from++)
        map[from >> 3] |= (unsigned char) (1u << (from & 7));
}

/* The clusters that a group without a bitmap uses for itself. */
static void
xf_make_block_map (const struct xf *x, uint32_t group, unsigned char *map)
{
    uint64_t first = xf_group_first (x, group), last = xf_group_last (x, group), super, old, single;
    uint32_t count, clusters = (uint32_t) ((last - first) / x->ratio + 1);
    int has;
    struct { uint64_t at; uint32_t n; } own[] = { { 0, 1 }, { 0, 0 }, { 0, 1 }, { 0, 1 }, { 0, 1 }, { 0, 0 } };

    memset (map, 0, x->bs);
    has = xf_group_heads (x, group, &super, &old, &single, &count);
    if (has && super == first)
        xf_set_bits (map, 0, 1);
    own[0].at = super;
    own[1].at = old;
    own[1].n = count;
    own[2].at = single;
    own[3].at = xf_gd_block (x, group, GD_BLOCK_MAP);
    own[4].at = xf_gd_block (x, group, GD_INODE_MAP);
    own[5].at = xf_gd_block (x, group, GD_TABLE);
    own[5].n = x->table_blocks;
    for (size_t i = 0; i < sizeof own / sizeof *own; i++)
        for (uint32_t k = 0; own[i].at && k < own[i].n; k++)
            if (own[i].at + k >= first && own[i].at + k <= last)
                xf_set_bits (map, (uint32_t) ((own[i].at + k - first) / x->ratio), 1);
    if (clusters < x->bs * 8)
        xf_set_bits (map, clusters, x->bs * 8 - clusters);
}

/* The bitmap of the blocks or inodes of GROUP; 0 or an error (-1: it ends). */
static int XF_UNUSED
xf_group_map (const struct xf *x, uint32_t group, int inodes, unsigned char *map)
{
    uint32_t flags = x->ro_compat & (FR_CSUM | FR_GDT_CSUM) ? xf_g16 (xf_gd (x, group) + GD_FLAGS) : 0;

    if (inodes && flags & GF_INODE_UNINIT)
    {
        memset (map, 0, x->bs);
        return 0;
    }
    if (!inodes && flags & GF_BLOCK_UNINIT)
    {
        xf_make_block_map (x, group, map);
        return 0;
    }
    return xf_read (x, xf_gd_block (x, group, inodes ? GD_INODE_MAP : GD_BLOCK_MAP), map);
}

/* Read inode NUMBER into TO, which has room for inode_size bytes. */
static int XF_UNUSED
xf_inode (const struct xf *x, uint32_t number, unsigned char *to)
{
    uint32_t group = (number - 1) / x->group_inodes, at = (number - 1) % x->group_inodes;
    uint64_t table;

    if (number == 0 || number > x->inodes)
        return EINVAL;
    table = xf_gd_block (x, group, GD_TABLE);
    if (table == 0 || table >= x->blocks)
        return EINVAL;
    return xf_pread (x->fd, to, x->inode_size, x->base + table * x->bs + (uint64_t) at * x->inode_size);
}

/* The checksum of the inode NUMBER, in the 16 or 32 bits that it has room for. */
static uint32_t XF_UNUSED
xf_inode_csum (const struct xf *x, uint32_t number, const unsigned char *inode, int *wide)
{
    unsigned char id[4], none[2] = { 0, 0 };
    uint32_t crc;

    *wide = x->inode_size > 128 && xf_g16 (inode + 128) >= 4;
    xf_p32 (id, number);
    crc = xf_crc (x->seed, id, 4);
    crc = xf_crc (crc, inode + 100, 4);
    crc = xf_crc (crc, inode, 124);
    crc = xf_crc (crc, none, 2);
    crc = xf_crc (crc, inode + 126, 2);
    if (x->inode_size > 128)
    {
        crc = xf_crc (crc, inode + 128, 2);
        crc = xf_crc (crc, *wide ? none : inode + 130, 2);
        crc = xf_crc (crc, inode + 132, x->inode_size - 132);
    }
    return *wide ? crc : crc & 0xFFFF;
}

/* Whether the checksum in INODE is right, or none is kept. */
static int XF_UNUSED
xf_inode_whole (const struct xf *x, uint32_t number, const unsigned char *inode)
{
    int wide;
    uint32_t want;

    if (x->unchecked || !(x->ro_compat & FR_CSUM) || xf_is_zero (inode, x->inode_size))
        return 1;
    want = xf_inode_csum (x, number, inode, &wide);
    return want == (xf_g16 (inode + 124) | (wide ? xf_g16 (inode + 130) << 16 : 0));
}

/* The block of the disk that holds block WANT of the file with INODE; 0 for a
   hole or a damaged map. */
static uint64_t XF_UNUSED
xf_file_block_info (const struct xf *x, const unsigned char *inode, uint64_t want, int *unwritten)
{
    const unsigned char *map = inode + 40;
    unsigned char *block = NULL;
    uint64_t at = 0, per = x->bs / 4, span = 1;

    if (unwritten) *unwritten = 0;
    if (xf_g32 (inode + 32) & 0x10000000)       /* the contents are here, not a map */
        return 0;
    if (xf_g32 (inode + 32) & 0x80000)          /* extents */
    {
        const unsigned char *node = map;
        size_t size = 60;

        for (int depth = 5; depth >= 0; depth--)
        {
            uint32_t n = xf_g16 (node + 2), level = xf_g16 (node + 6), i, found = UINT32_MAX;

            if (xf_g16 (node) != 0xF30A || (size_t) (n + 1) * 12 > size)
                break;
            for (i = 1; i <= n && xf_g32 (node + i * 12) <= want; i++)
                found = i;
            if (found == UINT32_MAX)
                break;
            node += found * 12;
            if (level == 0)
            {
                uint32_t length = xf_g16 (node + 4), first = xf_g32 (node);

                int reserved = length > 32768;
                if (reserved) length -= 32768;
                if (want - first < length)
                {
                    at = (xf_g32 (node + 8) | (uint64_t) xf_g16 (node + 6) << 32) + want - first;
                    if (unwritten && at && at < x->blocks) *unwritten = reserved;
                }
                break;
            }
            at = xf_g32 (node + 4) | (uint64_t) xf_g16 (node + 8) << 32;
            if (block == NULL)
                block = xf_alloc (x->bs);
            if (xf_read (x, at, block))
            {
                at = 0;
                break;
            }
            at = 0;
            node = block;
            size = x->bs;
        }
        free (block);
        return at < x->blocks ? at : 0;
    }
    if (want < 12)
        at = xf_g32 (map + want * 4);
    else
    {
        int level = 1;

        for (want -= 12, span = 1; level < 4 && want >= span * per; level++)
            want -= span *= per;
        if (level < 4)
        {
            at = xf_g32 (map + (11 + level) * 4);
            block = xf_alloc (x->bs);
            for (; at && level; level--, span /= per)
            {
                if (xf_read (x, at, block))
                    at = 0;
                else
                    at = xf_g32 (block + want / span % per * 4);
            }
            free (block);
        }
    }
    return at < x->blocks ? at : 0;
}

static uint64_t XF_UNUSED
xf_file_block (const struct xf *x, const unsigned char *inode, uint64_t want)
{
    return xf_file_block_info (x, inode, want, NULL);
}

/* ---- texts ---- */

/* 5 bytes of a time: the low 32 bits at LOW, the upper 8 at HIGH. */
static time_t XF_UNUSED
xf_time (const unsigned char *sb, int low, int high)
{
    return (time_t) ((uint64_t) xf_g32 (sb + low) | (uint64_t) sb[high] << 32);
}

static const char * XF_UNUSED
xf_uuid (const unsigned char *u, char *to)
{
    char *p = to;

    for (int i = 0; i < 16; i++)
        p += sprintf (p, "%s%02x", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", u[i]);
    return to;
}

#endif
