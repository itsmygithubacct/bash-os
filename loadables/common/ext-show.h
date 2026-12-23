/* SPDX-License-Identifier: MIT */
/* The text of an ext superblock, journal and MMP block, for dumpe2fs and
   tune2fs -l. See ext-fs.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_SHOW_H
#define BASHOS_EXT_SHOW_H

#include <grp.h>
#include <pwd.h>

#include "ext-fs.h"

static void
xs_time (FILE *out, const char *title, time_t when)
{
    const char *text = ctime (&when);

    fprintf (out, "%-26s%s", title, text ? text : "n/a\n");
}

/* Seconds as months, weeks, days and a time of day. */
static void
xs_interval (FILE *out, uint32_t s)
{
    static const struct { uint32_t seconds; const char *name; } units[] = {
        { 2592000, "month" }, { 604800, "week" }, { 86400, "day" }
    };
    const char *between = "";

    if (s == 0)
    {
        fputs ("<none>", out);
        return;
    }
    for (int i = 0; i < 3; i++)
        if (s >= units[i].seconds)
        {
            uint32_t n = s / units[i].seconds;
            fprintf (out, "%s%u %s%s", between, n, units[i].name, n > 1 ? "s" : "");
            between = ", ";
            s %= units[i].seconds;
        }
    if (s)
        fprintf (out, "%s%u:%02u:%02u", between, s / 3600, s / 60 % 60, s % 60);
}

static void
xs_id (FILE *out, const char *title, unsigned id, int group)
{
    const char *name = NULL;

    if (group)
    {
        struct group *g = getgrgid (id);
        name = g ? g->gr_name : NULL;
    }
    else
    {
        struct passwd *p = getpwuid (id);
        name = p ? p->pw_name : NULL;
    }
    fprintf (out, "%-26s%u (%s %s)\n", title, id, group ? "group" : "user", name ? name : "unknown");
}

static void
xs_error (FILE *out, const unsigned char *sb, int last)
{
    static const char *const codes[] = { "Unknown", "Unknown", "EIO", "ENOMEM", "EFSBADCRC", "EFSCORRUPTED", "ENOSPC",
        "ENOKEY", "EROFS", "EFBIG", "EEXIST", "ERANGE", "EOVERFLOW", "EBUSY", "ENOTDIR", "ENOTEMPTY", "ESHUTDOWN", "EFAULT" };
    int at = last ? SB_LAST_ERROR : SB_FIRST_ERROR;
    /* first: time, inode, block, function, line; last: time, inode, line, block, function */
    uint32_t inode = xf_g32 (sb + at + 4), line = xf_g32 (sb + (last ? at + 8 : at + 48));
    uint64_t block = xf_g64 (sb + (last ? at + 12 : at + 8));
    const char *function = (const char *) sb + (last ? at + 20 : at + 16), *which = last ? "Last" : "First";
    unsigned code = sb[last ? SB_LAST_ERROR_CODE : SB_FIRST_ERROR_CODE];
    time_t when = xf_time (sb, at, last ? SB_LAST_ERROR_HI : SB_FIRST_ERROR_HI);
    char title[40];

    if (when == 0)
        return;
    snprintf (title, sizeof title, "%s error time:", which);
    xs_time (out, title, when);
    snprintf (title, sizeof title, "%s error function:", which);
    fprintf (out, "%-26s%.32s\n", title, function);
    snprintf (title, sizeof title, "%s error line #:", which);
    fprintf (out, "%-26s%u\n", title, line);
    snprintf (title, sizeof title, "%s error inode #:", which);
    if (inode)
        fprintf (out, "%-26s%u\n", title, inode);
    snprintf (title, sizeof title, "%s error block #:", which);
    if (block)
        fprintf (out, "%-26s%llu\n", title, (unsigned long long) block);
    snprintf (title, sizeof title, "%s error err:", which);
    if (code)
    {
        if (code < sizeof codes / sizeof *codes)
            fprintf (out, "%-26s%s\n", title, codes[code]);
        else
            fprintf (out, "%-26sUnknown_%u\n", title, code);
    }
}

static void
xs_number (FILE *out, const char *title, uint64_t n)
{
    fprintf (out, "%-26s%llu\n", title, (unsigned long long) n);
}

static void
xs_uuid (FILE *out, const char *title, const unsigned char *uuid)
{
    char text[40];

    fprintf (out, "%-26s%s\n", title, xf_is_zero (uuid, 16) ? "<none>" : xf_uuid (uuid, text));
}

static const char *
xs_hash (unsigned kind)
{
    static const char *const names[] = { "legacy", "half_md4", "tea", "legacy_unsigned", "half_md4_unsigned",
        "tea_unsigned", "siphash" };
    static char text[24];

    if (kind < sizeof names / sizeof *names)
        return names[kind];
    snprintf (text, sizeof text, "HASHALG_%u", kind);
    return text;
}

static void
xs_mount_options (FILE *out, uint32_t set)
{
    static const char *const names[] = { "debug", "bsdgroups", "user_xattr", "acl", "uid16", NULL, NULL, NULL,
        "nobarrier", "block_validity", "discard", "nodelalloc" };
    static const char *const modes[] = { "", "journal_data", "journal_data_ordered", "journal_data_writeback" };
    unsigned mode = set >> 5 & 3;

    fputs ("Default mount options:   ", out);
    if (mode)
        fprintf (out, " %s", modes[mode]);
    for (int i = 0; i < 32; i++)
        if (set >> i & 1 && i != 5 && i != 6)
        {
            if (i < 12 && names[i])
                fprintf (out, " %s", names[i]);
            else
                fprintf (out, " MNTOPT_%d", i);
        }
    fputs (set ? "\n" : " (none)\n", out);
}

static void
xs_super (const struct xf *x, FILE *out)
{
    const unsigned char *sb = x->sb;
    static const char *const systems[] = { "Linux", "Hurd", "Masix", "FreeBSD", "Lites" };
    uint32_t rev = xf_g32 (sb + SB_REV), v = xf_g16 (sb + SB_STATE), flags = xf_g32 (sb + SB_FLAGS);
    int wide = x->incompat & FI_64BIT ? 1 : 0;
    uint64_t n;
    time_t when;

    fprintf (out, "%-26s", "Filesystem volume name:");
    if (sb[SB_LABEL])
        fprintf (out, "%.16s\n", (const char *) sb + SB_LABEL);
    else
        fputs ("<none>\n", out);
    if (sb[SB_LAST_MOUNTED])
        fprintf (out, "%-26s%.64s\n", "Last mounted on:", (const char *) sb + SB_LAST_MOUNTED);
    else
        fprintf (out, "%-26s<not available>\n", "Last mounted on:");
    xs_uuid (out, "Filesystem UUID:", sb + SB_UUID);
    fprintf (out, "%-26s0x%04X\n", "Filesystem magic number:", xf_g16 (sb + SB_MAGIC));
    fprintf (out, "%-26s%u %s\n", "Filesystem revision #:", rev, rev == 0 ? "(original)" : rev == 1 ? "(dynamic)" : "(unknown)");
    fputs ("Filesystem features:     ", out);
    if (!x->compat && !x->incompat && !x->ro_compat)
        fputs (" (none)", out);
    xf_show_names (out, x->compat, xf_compat_names, "FEATURE_C");
    xf_show_names (out, x->incompat, xf_incompat_names, "FEATURE_I");
    xf_show_names (out, x->ro_compat, xf_ro_names, "FEATURE_R");
    putchar ('\n');
    if (flags)
    {
        fprintf (out, "%-26s", "Filesystem flags:");
        if (flags & 1)
            fputs ("signed_directory_hash ", out);
        if (flags & 2)
            fputs ("unsigned_directory_hash ", out);
        if (flags & 4)
            fputs ("test_filesystem ", out);
        putchar ('\n');
    }
    xs_mount_options (out, xf_g32 (sb + SB_MOUNT_OPTS));
    if (sb[SB_MOUNT_TEXT])
        fprintf (out, "%-26s%.64s\n", "Mount options:", (const char *) sb + SB_MOUNT_TEXT);
    fprintf (out, "%-26s%s%s\n", "Filesystem state:", v & 1 ? "clean" : "not clean", v & 2 ? " with errors" : "");
    v = xf_g16 (sb + SB_ERRORS);
    fprintf (out, "%-26s%s\n", "Errors behavior:", v == 1 ? "Continue" : v == 2 ? "Remount read-only" : v == 3 ? "Panic"
             : "Unknown (continue)");
    v = xf_g32 (sb + SB_OS);
    fprintf (out, "%-26s%s\n", "Filesystem OS type:", v < 5 ? systems[v] : "(unknown os)");
    xs_number (out, "Inode count:", x->inodes);
    xs_number (out, "Block count:", x->blocks);
    xs_number (out, "Reserved block count:", xf_g32 (sb + SB_RESERVED) | (wide ? (uint64_t) xf_g32 (sb + SB_RESERVED_HI) << 32 : 0));
    if (xf_g32 (sb + SB_OVERHEAD))
        xs_number (out, "Overhead clusters:", xf_g32 (sb + SB_OVERHEAD));
    xs_number (out, "Free blocks:", xf_g32 (sb + SB_FREE_BLOCKS) | (wide ? (uint64_t) xf_g32 (sb + SB_FREE_BLOCKS_HI) << 32 : 0));
    xs_number (out, "Free inodes:", xf_g32 (sb + SB_FREE_INODES));
    xs_number (out, "First block:", x->first);
    xs_number (out, "Block size:", x->bs);
    xs_number (out, x->ro_compat & FR_BIGALLOC ? "Cluster size:" : "Fragment size:", x->cluster);
    if (wide)
        xs_number (out, "Group descriptor size:", xf_g16 (sb + SB_DESC_SIZE));
    if (xf_g16 (sb + SB_RESERVED_GDT))
        xs_number (out, "Reserved GDT blocks:", xf_g16 (sb + SB_RESERVED_GDT));
    xs_number (out, "Blocks per group:", x->group_blocks);
    xs_number (out, x->ro_compat & FR_BIGALLOC ? "Clusters per group:" : "Fragments per group:", x->group_clusters);
    xs_number (out, "Inodes per group:", x->group_inodes);
    xs_number (out, "Inode blocks per group:", x->table_blocks);
    if (xf_g32 (sb + SB_FIRST_META_BG))
        xs_number (out, "First meta block group:", xf_g32 (sb + SB_FIRST_META_BG));
    if (xf_g16 (sb + SB_STRIDE))
        xs_number (out, "RAID stride:", xf_g16 (sb + SB_STRIDE));
    if (xf_g32 (sb + SB_STRIPE))
        xs_number (out, "RAID stripe width:", xf_g32 (sb + SB_STRIPE));
    if (sb[SB_LOG_FLEX])
        xs_number (out, "Flex block group size:", sb[SB_LOG_FLEX] < 32 ? 1u << sb[SB_LOG_FLEX] : 0);
    when = xf_time (sb, SB_CREATED, SB_CREATED_HI);
    if (when)
        xs_time (out, "Filesystem created:", when);
    when = xf_time (sb, SB_MTIME, SB_MTIME_HI);
    if (when)
        xs_time (out, "Last mount time:", when);
    else
        fprintf (out, "%-26sn/a\n", "Last mount time:");
    xs_time (out, "Last write time:", xf_time (sb, SB_WTIME, SB_WTIME_HI));
    xs_number (out, "Mount count:", xf_g16 (sb + SB_MOUNTS));
    fprintf (out, "%-26s%d\n", "Maximum mount count:", (int16_t) xf_g16 (sb + SB_MAX_MOUNTS));
    when = xf_time (sb, SB_LASTCHECK, SB_LASTCHECK_HI);
    xs_time (out, "Last checked:", when);
    v = xf_g32 (sb + SB_INTERVAL);
    fprintf (out, "%-26s%u (", "Check interval:", v);
    xs_interval (out, v);
    fputs (")\n", out);
    if (v)
        xs_time (out, "Next check after:", when + (time_t) v);
    n = xf_g64 (sb + SB_KBYTES);
    if (n)
    {
        static const char units[] = "kMGTP";
        int unit = 0;

        while (n >= 8192 && units[unit + 1])
        {
            n = (n + 512) / 1024;
            unit++;
        }
        fprintf (out, "%-26s%llu %cB\n", "Lifetime writes:", (unsigned long long) n, units[unit]);
    }
    xs_id (out, "Reserved blocks uid:", xf_g16 (sb + SB_UID), 0);
    xs_id (out, "Reserved blocks gid:", xf_g16 (sb + SB_GID), 1);
    if (rev >= 1)
    {
        xs_number (out, "First inode:", xf_g32 (sb + SB_FIRST_INODE));
        xs_number (out, "Inode size:", xf_g16 (sb + SB_INODE_SIZE));
        if (xf_g16 (sb + SB_MIN_EXTRA))
            xs_number (out, "Required extra isize:", xf_g16 (sb + SB_MIN_EXTRA));
        if (xf_g16 (sb + SB_WANT_EXTRA))
            xs_number (out, "Desired extra isize:", xf_g16 (sb + SB_WANT_EXTRA));
    }
    if (!xf_is_zero (sb + SB_JOURNAL_UUID, 16))
        xs_uuid (out, "Journal UUID:", sb + SB_JOURNAL_UUID);
    if (xf_g32 (sb + SB_JOURNAL_INODE))
        xs_number (out, "Journal inode:", xf_g32 (sb + SB_JOURNAL_INODE));
    if (xf_g32 (sb + SB_JOURNAL_DEV))
        fprintf (out, "%-26s0x%04x\n", "Journal device:", xf_g32 (sb + SB_JOURNAL_DEV));
    if (xf_g32 (sb + SB_LAST_ORPHAN))
        xs_number (out, "First orphan inode:", xf_g32 (sb + SB_LAST_ORPHAN));
    if (x->compat & FC_DIR_INDEX || sb[SB_HASH])
        fprintf (out, "%-26s%s\n", "Default directory hash:", xs_hash (sb[SB_HASH]));
    if (!xf_is_zero (sb + SB_HASH_SEED, 16))
        xs_uuid (out, "Directory Hash Seed:", sb + SB_HASH_SEED);
    if (sb[SB_JOURNAL_BACKUP] == 1)
        fprintf (out, "%-26sinode blocks\n", "Journal backup:");
    else if (sb[SB_JOURNAL_BACKUP])
        fprintf (out, "%-26stype %u\n", "Journal backup:", sb[SB_JOURNAL_BACKUP]);
    if (xf_g32 (sb + SB_BACKUP_GROUPS) || xf_g32 (sb + SB_BACKUP_GROUPS + 4))
    {
        fprintf (out, "%-26s", "Backup block groups:");
        for (int i = 0; i < 2; i++)
            if (xf_g32 (sb + SB_BACKUP_GROUPS + 4 * i))
                fprintf (out, "%u ", xf_g32 (sb + SB_BACKUP_GROUPS + 4 * i));
        putchar ('\n');
    }
    if (xf_g32 (sb + SB_SNAP_INODE))
    {
        xs_number (out, "Snapshot inode:", xf_g32 (sb + SB_SNAP_INODE));
        xs_number (out, "Snapshot ID:", xf_g32 (sb + SB_SNAP_ID));
        xs_number (out, "Snapshot reserved blocks:", xf_g64 (sb + SB_SNAP_RESERVED));
    }
    if (xf_g32 (sb + SB_SNAP_LIST))
        xs_number (out, "Snapshot list head:", xf_g32 (sb + SB_SNAP_LIST));
    if (xf_g32 (sb + SB_ERROR_COUNT))
        xs_number (out, "FS Error count:", xf_g32 (sb + SB_ERROR_COUNT));
    xs_error (out, sb, 0);
    xs_error (out, sb, 1);
    if (x->incompat & FI_MMP)
    {
        xs_number (out, "MMP block number:", xf_g64 (sb + SB_MMP_BLOCK));
        xs_number (out, "MMP update interval:", xf_g16 (sb + SB_MMP_INTERVAL));
    }
    if (xf_g32 (sb + SB_USER_QUOTA))
        xs_number (out, "User quota inode:", xf_g32 (sb + SB_USER_QUOTA));
    if (xf_g32 (sb + SB_GROUP_QUOTA))
        xs_number (out, "Group quota inode:", xf_g32 (sb + SB_GROUP_QUOTA));
    if (xf_g32 (sb + SB_PROJECT_QUOTA))
        xs_number (out, "Project quota inode:", xf_g32 (sb + SB_PROJECT_QUOTA));
    if (x->ro_compat & FR_CSUM)
    {
        fprintf (out, "%-26s%s\n", "Checksum type:", sb[SB_CSUM_TYPE] == 1 ? "crc32c" : "unknown");
        fprintf (out, "%-26s0x%08x\n", "Checksum:", xf_g32 (sb + SB_CSUM));
    }
    if (!xf_is_zero (sb + 600, 16))
        xs_uuid (out, "Encryption PW Salt:", sb + 600);
    if (x->incompat & FI_CSUM_SEED)
        fprintf (out, "%-26s0x%08x\n", "Checksum seed:", xf_g32 (sb + SB_CSUM_SEED));
    if (x->incompat & FI_CASEFOLD)
    {
        uint32_t encoding = xf_g16 (sb + SB_ENCODING);
        if (encoding == 1)
            fprintf (out, "%-26sutf8-12.1\n", "Character encoding:");
        else
            fprintf (out, "%-26sUNKNOWN_ENCODING_%u\n", "Character encoding:", encoding);
    }
    if (x->compat & FC_ORPHAN_FILE)
        xs_number (out, "Orphan file inode:", xf_g32 (sb + SB_ORPHAN_FILE));
}

/* The journal, inside the filesystem or on this device; 0 or the status. */
static int XF_UNUSED
xs_journal (const struct xf *x, const char *program)
{
    static const struct xf_name compat[] = { { 1, "journal_checksum" }, { 0, NULL } };
    static const struct xf_name incompat[] = { { 1, "journal_incompat_revoke" }, { 2, "journal_64bit" },
        { 4, "journal_async_commit" }, { 8, "journal_checksum_v2" }, { 0x10, "journal_checksum_v3" }, { 0, NULL } };
    static const struct xf_name none[] = { { 0, NULL } };
    unsigned char *j = xf_alloc (x->bs > 1024 ? x->bs : 1024), *inode = NULL;
    uint32_t number = xf_g32 (x->sb + SB_JOURNAL_INODE), fc, max, block, has;
    uint64_t at, size;
    int r;

    fflush (stdout);
    if (x->journal_dev)
    {
        r = xf_pread (x->fd, j, 1024, x->bs > 1024 ? x->bs : 2048);
        if (r)
        {
            fprintf (stderr, "%s: %s while reading journal superblock\n", program, r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r));
            return 1;
        }
        if (xf_b32 (j) != 0xC03B3998u)
        {
            fprintf (stderr, "%s: Couldn't find journal superblock magic numbers\n", program);
            return 1;
        }
    }
    else
    {
        if (!(x->compat & FC_HAS_JOURNAL) || number == 0)
            return 0;
        inode = xf_alloc (x->inode_size);
        r = number > x->inodes ? EINVAL : xf_inode (x, number, inode);
        if (r)
        {
            fprintf (stderr, "%s: %s while reading journal inode\n", program, number > x->inodes ? "Illegal inode number"
                     : r < 0 ? "Attempt to read block from filesystem resulted in short read"
                     : xf_gd_block (x, (number - 1) / x->group_inodes, GD_TABLE) == 0 ? "A block group is missing an inode table"
                     : r == EINVAL ? "Corrupt group descriptor: bad block for inode table"
                     : strerror (r));
            return 1;
        }
        if (!xf_inode_whole (x, number, inode))
        {
            fprintf (stderr, "%s: Inode checksum does not match inode while reading journal inode\n", program);
            return 1;
        }
        at = xf_file_block (x, inode, 0);
        if (at && (r = xf_read (x, at, j)))
        {
            fprintf (stderr, "%s: %s while reading journal super block\n", program,
                     r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r));
            return 1;
        }
        if (at == 0 || xf_b32 (j) != 0xC03B3998u)
        {
            fputs ("Journal superblock magic number invalid!\n", stderr);
            return 1;
        }
    }
    has = xf_b32 (j + 4) == 4;
    printf ("%-25s", "Journal features:");
    if (!has || (!xf_b32 (j + 36) && !xf_b32 (j + 40) && !xf_b32 (j + 44)))
        fputs (" (none)", stdout);
    xf_show_names (stdout, xf_b32 (j + 36), compat, "FEATURE_C");
    xf_show_names (stdout, xf_b32 (j + 40), incompat, "FEATURE_I");
    xf_show_names (stdout, xf_b32 (j + 44), none, "FEATURE_R");
    putchar ('\n');
    max = xf_b32 (j + 16);
    block = xf_b32 (j + 12);
    size = (uint64_t) max * block / 1024;
    printf (size < 8192 ? "%-26s%lluk\n" : "%-26s%lluM\n", "Total journal size:", (unsigned long long) (size < 8192 ? size : size / 1024));
    fc = x->compat & FC_FAST_COMMIT ? xf_b32 (j + 84) ? xf_b32 (j + 84) : 256 : 0;
    xs_number (stdout, "Total journal blocks:", max);
    xs_number (stdout, "Max transaction length:", fc < max ? max - fc : 0);
    xs_number (stdout, "Fast commit length:", fc);
    if (block != x->bs)
        xs_number (stdout, "Journal block size:", block);
    if (xf_b32 (j + 20) != 1)
        xs_number (stdout, "Journal first block:", xf_b32 (j + 20));
    printf ("%-26s0x%08x\n", "Journal sequence:", xf_b32 (j + 24));
    xs_number (stdout, "Journal start:", xf_b32 (j + 28));
    if (xf_b32 (j + 64) != 1)
        xs_number (stdout, "Journal number of users:", xf_b32 (j + 64));
    if (xf_b32 (j + 36) & 1)
        printf ("%-26scrc32\n", "Journal checksum type:");
    if (xf_b32 (j + 40) & 0x18)
    {
        printf ("%-26s%s\n", "Journal checksum type:", j[80] == 4 ? "crc32c" : "unknown");
        printf ("%-26s0x%08x\n", "Journal checksum:", xf_b32 (j + 252));
    }
    for (uint32_t i = 0; i < xf_b32 (j + 64) && i < 48; i++)
        if (xf_b32 (j + 64) > 1 || !xf_is_zero (j + 256, 16))
            xs_uuid (stdout, i ? "" : "Journal users:", j + 256 + 16 * i);
    if (xf_b32 (j + 32))
        printf ("%-26s%d\n", "Journal errno:", (int) xf_b32 (j + 32));
    free (j);
    free (inode);
    return 0;
}

static int
xs_read_mmp (const struct xf *x, unsigned char *m)
{
    return xf_read (x, xf_g64 (x->sb + SB_MMP_BLOCK), m);
}

static void XF_UNUSED
xs_mmp (const struct xf *x, const char *program, const char *path)
{
    unsigned char *m = xf_alloc (x->bs);
    time_t when;

    uint64_t block = xf_g64 (x->sb + SB_MMP_BLOCK);
    const char *wrong = NULL;

    if (block < x->first || block >= x->blocks)
        wrong = "MMP: block number beyond filesystem range";
    else if (xs_read_mmp (x, m))
        wrong = "Attempt to read block from filesystem resulted in short read";
    else if (xf_g32 (m) != 0x4D4D50)
        wrong = "MMP: invalid magic number";
    else if (!x->unchecked && x->ro_compat & FR_CSUM && xf_crc (x->seed, m, 1020) != xf_g32 (m + 1020))
        wrong = "MMP block checksum does not match";
    fflush (stdout);
    if (block == 0)
        ;                       /* the feature without a block: not in use */
    else if (wrong)
        fprintf (stderr, "%s: %s reading MMP block %llu from '%s'\n\n", program, wrong, (unsigned long long) block, path);
    else
    {
        when = (time_t) xf_g64 (m + 8);
        printf ("MMP_block:\n    mmp_magic: 0x%x\n    mmp_check_interval: %u\n    mmp_sequence: %#08x\n",
                xf_g32 (m), xf_g16 (m + 112), xf_g32 (m + 4));
        printf ("    mmp_update_date: %s", ctime (&when));
        printf ("    mmp_update_time: %lld\n    mmp_node_name: %.64s\n    mmp_device_name: %.32s\n",
                (long long) when, (const char *) m + 16, (const char *) m + 80);
    }
    free (m);
}

/* dumpe2fs -m: whether somebody uses the filesystem now. */
static int XF_UNUSED
xs_mmp_state (const struct xf *x, const char *program, const char *path)
{
    unsigned char *m;
    uint32_t sequence;

    if (!(x->incompat & FI_MMP) || xf_g64 (x->sb + SB_MMP_BLOCK) == 0)
    {
        fprintf (stderr, "%s: MMP feature not enabled.\n", program);
        return 2;
    }
    m = xf_alloc (x->bs);
    if (xs_read_mmp (x, m) || xf_g32 (m) != 0x4D4D50)
    {
        fprintf (stderr, "%s: reading MMP block\n", program);
        return 1;
    }
    sequence = xf_g32 (m + 4);
    if (sequence == 0xFF4D4D50)
    {
        printf ("%s: it is safe to mount '%s', MMP is clean\n", program, path);
        return 0;
    }
    if (sequence == 0xE24D4D50)
        printf ("%s: MMP update by '%.64s%.32s' at %s", program, (const char *) m + 16, (const char *) m + 80, "");
    return 1;
}

#endif
