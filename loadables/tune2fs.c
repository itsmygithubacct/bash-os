/* SPDX-License-Identifier: MIT */
/* tune2fs: change the settings and features of an ext2, ext3 or ext4
   filesystem, as in e2fsprogs 1.47. Written from the manual page, the
   description of the format in the kernel's documentation, and observed
   behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <ctype.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/random.h>

#include "bos-gnu-help.h"
#include "ext-change.h"
#include "ext-fill.h"
#include "ext-fs.h"
#include "ext-mounted.h"
#include "ext-open.h"
#include "ext-replay.h"
#include "ext-show.h"
#include "ext-undo.h"
#include "ext-walk.h"
#include "gnu-longopt.h"
#include "run-apart.h"

static const char *tn_program = "tune2fs", *tn_device;
static struct xf tn_fs;
static struct xw tn_w;
static struct xc_mmp tn_mmp;
static int tn_locked;                   /* the MMP block says that we are here */
static int tn_use;                      /* what the system does with the device */

/* What the user wants. */
static struct
{
    int force, list, max_set, max, count_set, count, errors, gid_set, uid_set, interval_set, percent_set, reserved_set, checked_set;
    unsigned long gid, uid, interval;
    double percent;
    unsigned long long reserved;
    time_t checked;
    const char *label, *directory, *options, *features, *extended, *quota, *uuid, *sparse, *journal_options, *mount_text;
    int journal, journal_size, fast_size, location_set, inode_size;
    uint64_t location, orphans;
    const char *location_text, *journal_device, *undo;
    int clear_mmp, seen, stride_set, stripe_set, orphans_set;
    unsigned long stride, stripe;
} tn;

static uint32_t tn_old_compat, tn_old_incompat, tn_old_ro;      /* the features before */
static int tn_replayed;                 /* the journal was replayed, in memory */
static int tn_check_after;              /* e2fsck has to follow */

static void __attribute__ ((noreturn))
tn_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    xh_drop ();                         /* what was not released does not count */
    if (tn_locked)
        xc_mmp_end (&tn_fs, &tn_mmp, tn_device);
    _exit (status);
}

static void __attribute__ ((noreturn))
tn_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [-c max_mounts_count] [-e errors_behavior] [-f] [-g group]\n"
             "\t[-i interval[d|m|w]] [-j] [-J journal_options] [-l]\n"
             "\t[-m reserved_blocks_percent] [-o [^]mount_options[,...]]\n"
             "\t[-r reserved_blocks_count] [-u user] [-C mount_count]\n"
             "\t[-L volume_label] [-M last_mounted_dir]\n"
             "\t[-O [^]feature[,...]] [-Q quota_options]\n"
             "\t[-E extended-option[,...]] [-T last_check_time] [-U UUID]\n"
             "\t[-I new_inode_size] [-z undo_file] device\n", tn_program);
    tn_exit (1);
}

/* "tune2fs: FORMAT"; with USAGE also what is right. */
static void __attribute__ ((noreturn, format (printf, 2, 3)))
tn_die (int usage, const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fprintf (stderr, "%s: ", tn_program);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    if (usage)
        tn_usage ();
    tn_exit (1);
}

/* TEXT alone on the standard error, and the end. */
static void __attribute__ ((noreturn))
tn_stop (const char *text)
{
    fflush (stdout);
    fputs (text, stderr);
    tn_exit (1);
}

static const char *
tn_why (int error)
{
    return error == ENOSPC ? "Could not allocate block in ext2 filesystem" : error == EUCLEAN ? "The filesystem is damaged: run e2fsck first" : strerror (error);
}

static int
tn_in_use (void)
{
    return (tn_use & (XM_MOUNTED | XM_BUSY)) != 0;
}

/* The same, but one that is mounted read-only does not count. */
static int
tn_written_to (void)
{
    return tn_in_use () && !(tn_use & XM_READONLY);
}

/* ---- numbers ---- */

static int
tn_size (const char *text, uint32_t bs, uint64_t *to)
{
    char *end;
    unsigned long long n = strtoull (text, &end, 0);
    int shift = -1;

    if (end == text)
        return -1;
    switch (*end)
    {
    case 'T': case 't': shift = 40; end++; break;
    case 'G': case 'g': shift = 30; end++; break;
    case 'M': case 'm': shift = 20; end++; break;
    case 'K': case 'k': shift = 10; end++; break;
    case 's': shift = 9; end++; break;
    }
    if (*end)
        return -1;
    *to = shift < 0 ? n : (n << shift) / bs;
    return 0;
}

static int
tn_uuid (const char *text, unsigned char *to)
{
    static const char digits[] = "0123456789abcdef";
    int n = 0;

    if (strlen (text) != 36)
        return -1;
    for (int i = 0; i < 36; i++)
    {
        const char *d;

        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (text[i] != '-')
                return -1;
            continue;
        }
        d = strchr (digits, tolower ((unsigned char) text[i]));
        if (d == NULL || *d == '\0')
            return -1;
        to[n / 2] = (unsigned char) (n % 2 ? to[n / 2] | (d - digits) : (d - digits) << 4);
        n++;
    }
    return 0;
}

/* YYYYMMDD[HH[MM[SS]]] in local time. */
static int
tn_date (const char *text, time_t *to)
{
    static const int width[] = { 4, 2, 2, 2, 2, 2 };
    int part[6] = { 0 }, n = 0;
    struct tm tm;

    if (strcmp (text, "now") == 0)
    {
        *to = time (NULL);
        return 0;
    }
    for (; n < 6 && *text; n++)
        for (int i = 0; i < width[n] && *text; i++, text++)
        {
            if (!isdigit ((unsigned char) *text))
                return -1;
            part[n] = part[n] * 10 + *text - '0';
        }
    if (n < 3 || *text || part[1] < 1 || part[1] > 12 || part[2] < 1 || part[2] > 31 || part[3] > 23 || part[4] > 59 || part[5] > 60)
        return -1;
    memset (&tm, 0, sizeof tm);
    tm.tm_year = part[0] - 1900;
    tm.tm_mon = part[1] - 1;
    tm.tm_mday = part[2];
    tm.tm_hour = part[3];
    tm.tm_min = part[4];
    tm.tm_sec = part[5];
    tm.tm_isdst = -1;
    *to = mktime (&tm);
    return *to == (time_t) -1 ? -1 : 0;
}

static void
tn_fresh (int directories)
{
    const unsigned char *sb = tn_fs.sb;

    if (!directories && xf_g16 (sb + SB_STATE) & 1 && !(xf_g16 (sb + SB_STATE) & 2)
        && xf_time (sb, SB_LASTCHECK, SB_LASTCHECK_HI) >= xf_time (sb, SB_MTIME, SB_MTIME_HI))
        return;
    printf ("\nThis operation requires a freshly checked filesystem.\n\nPlease run e2fsck %s on the filesystem.\n\n", directories ? "-fD" : "-f");
    if (!directories)
        tn_exit (1);
}

/* ---- features ---- */

static const uint32_t tn_may_set[3] = {
    FC_HAS_JOURNAL | FC_DIR_INDEX | FC_FAST_COMMIT | 0x800 | FC_ORPHAN_FILE,
    FI_FILETYPE | FI_EXTENTS | FI_FLEX_BG | FI_MMP | FI_64BIT | FI_CSUM_SEED | FI_ENCRYPT | FI_CASEFOLD | FI_LARGE_DIR | FI_EA_INODE,
    FR_SPARSE | FR_LARGE_FILE | FR_HUGE_FILE | FR_DIR_NLINK | FR_EXTRA_ISIZE | FR_GDT_CSUM | FR_QUOTA | FR_CSUM | 0x1000 | FR_PROJECT | FR_VERITY
};
static const uint32_t tn_may_clear[3] = {
    FC_HAS_JOURNAL | FC_RESIZE_INODE | FC_DIR_INDEX | FC_FAST_COMMIT | FC_ORPHAN_FILE,
    FI_FILETYPE | FI_FLEX_BG | FI_MMP | FI_64BIT | FI_CSUM_SEED | FI_CASEFOLD,
    FR_LARGE_FILE | FR_HUGE_FILE | FR_DIR_NLINK | FR_EXTRA_ISIZE | FR_GDT_CSUM | FR_QUOTA | FR_CSUM | 0x1000 | FR_PROJECT
};

/* Change the features in memory as LIST says. */
static void
tn_edit_features (const char *list, uint32_t *sets[3])
{
    static const struct xf_name *const names[3] = { xf_compat_names, xf_incompat_names, xf_ro_names };
    static const struct { const char *other, *name; } alias[] = { { "extents", "extent" }, { "flex_group", "flex_bg" }, { "sparse_super1", "sparse_super" } };

    for (const char *p = list; *p;)
    {
        size_t n = strcspn (p, ", \t");
        char word[64], *name = word;
        int on = 1, set = -1;
        uint32_t bit = 0;

        snprintf (word, sizeof word, "%.*s", (int) (n < 63 ? n : 63), p);
        p += n;
        p += strspn (p, ", \t");
        if (*word == '\0')
            continue;
        if (strcasecmp (word, "none") == 0)
        {
            /* Not those that the data depends on, as extents. */
            for (int i = 0; i < 3; i++)
                *sets[i] &= ~tn_may_clear[i];
            continue;
        }
        if (*name == '^' || *name == '-')
            on = 0, name++;
        else if (*name == '+')
            name++;
        for (size_t i = 0; i < sizeof alias / sizeof *alias; i++)
            if (strcasecmp (name, alias[i].other) == 0)
                strcpy (name, alias[i].name);
        for (int i = 0; i < 3 && set < 0; i++)
            for (const struct xf_name *f = names[i]; f->name; f++)
                if (strcasecmp (f->name, name) == 0)
                    set = i, bit = f->bit, strcpy (name, f->name);
        if (set < 0 && strncasecmp (name, "FEATURE_", 8) == 0 && name[8] && strchr ("CIRcir", name[8]) && isdigit ((unsigned char) name[9]))
        {
            char *end;
            unsigned long k = strtoul (name + 9, &end, 10);

            if (*end == '\0' && k < 32)
                set = toupper ((unsigned char) name[8]) == 'C' ? 0 : toupper ((unsigned char) name[8]) == 'I' ? 1 : 2, bit = 1u << k;
        }
        if (set < 0)
        {
            fflush (stdout);
            fprintf (stderr, "Invalid filesystem option set: %s\n", list);
            tn_exit (1);
        }
        if (!(bit & (on ? tn_may_set : tn_may_clear)[set]))
        {
            fflush (stdout);
            fprintf (stderr, "%s filesystem feature '%s' not supported.\n", on ? "Setting" : "Clearing", name);
            tn_exit (1);
        }
        if (on)
            *sets[set] |= bit;
        else
            *sets[set] &= ~bit;
    }
}

/* Whether -O has NAME as a word. */
static int
tn_named (const char *name)
{
    size_t n = strlen (name);

    for (const char *p = tn.features; p && *p; p += strcspn (p, ", \t"), p += strspn (p, ", \t"))
        if (strcspn (p, ", \t") == n && strncasecmp (p, name, n) == 0)
            return 1;
    return 0;
}

static void
tn_store_features (void)
{
    struct xf *x = &tn_fs;

    xf_p32 (x->sb + SB_COMPAT, x->compat);
    xf_p32 (x->sb + SB_INCOMPAT, x->incompat);
    xf_p32 (x->sb + SB_RO_COMPAT, x->ro_compat);
}

/* Free inode NUMBER with all its blocks. The reserved ones stay taken. */
static void
tn_drop_inode (uint32_t number)
{
    struct xf *x = &tn_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    uint32_t less = 0;
    int r = xf_inode (x, number, inode);

    if (r == 0 && number == xf_g32 (x->sb + SB_JOURNAL_INODE))
        less = (uint32_t) (xg_length (inode) / x->bs / x->ratio);
    if (r == 0)
        r = xg_give_back (&tn_w, inode);
    if (r)
        tn_die (0, "%s while reading inode %u", tn_why (r < 0 ? EIO : r), number);
    memset (inode, 0, 128);
    xw_put_inode (&tn_w, number, inode);
    if (number >= xf_g32 (x->sb + SB_FIRST_INODE))
        xw_mark_inode (&tn_w, number, 0, 0);
    free (inode);
    if (less && xf_g32 (x->sb + SB_OVERHEAD) > less)
        xf_p32 (x->sb + SB_OVERHEAD, xf_g32 (x->sb + SB_OVERHEAD) - less);
}

/* How many blocks the data of inode NUMBER takes. */
static uint64_t
tn_inode_blocks (uint32_t number)
{
    unsigned char *inode = xf_alloc (tn_fs.inode_size);
    uint64_t n = xf_inode (&tn_fs, number, inode) == 0 ? xg_length (inode) / tn_fs.bs : 0;

    free (inode);
    return n;
}

static void
tn_no_journal (void)
{
    struct xf *x = &tn_fs;

    if (xf_g32 (x->sb + SB_JOURNAL_INODE))
    {
        tn_drop_inode (xf_g32 (x->sb + SB_JOURNAL_INODE));
        memset (x->sb + SB_JOURNAL_BLOCKS, 0, 68);
    }
    else if (!tn.force)
        tn_stop ("Cannot locate journal device. It was NOT removed\nUse -f option to remove missing journal device.\n");
    xf_p32 (x->sb + SB_JOURNAL_INODE, 0);
    xf_p32 (x->sb + SB_JOURNAL_DEV, 0);
    memset (x->sb + SB_JOURNAL_UUID, 0, 16);
}

/* A filesystem of the first revision gets the fields of the second. */
static void
tn_dynamic (void)
{
    struct xf *x = &tn_fs;

    if (xf_g32 (x->sb + SB_REV))
        return;
    xf_p32 (x->sb + SB_REV, 1);
    xf_p32 (x->sb + SB_FIRST_INODE, 11);
    xf_p16 (x->sb + SB_INODE_SIZE, 128);
}

/* Whether a directory has names whose letters are compared without case. */
static int
tn_folded (void)
{
    struct xf *x = &tn_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    int found = 0;

    for (uint32_t i = 2; i <= x->inodes && !found; i++)
    {
        uint32_t g = (i - 1) / x->group_inodes;

        if (xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT)
            i = (g + 1) * x->group_inodes;
        else if (xf_inode (x, i, inode) == 0 && xf_g16 (inode + 26) && xf_g32 (inode + 32) & 0x40000000)
            found = 1;
    }
    free (inode);
    return found;
}

/* Whether every group has its bitmaps and tables in itself. */
static int
tn_groups_apart (void)
{
    const struct xf *x = &tn_fs;

    for (uint32_t g = 0; g < x->groups; g++)
        for (int field = GD_BLOCK_MAP; field <= GD_TABLE; field += 4)
        {
            uint64_t at = xf_gd_block (x, g, field), n = field == GD_TABLE ? x->table_blocks : 1;

            if (at < xf_group_first (x, g) || at + n - 1 > xf_group_last (x, g))
                return 0;
        }
    return 1;
}

/* The descriptors when their checksums come or go, and what they say about
   parts of the tables that were never written. */
static void
tn_group_marks (int had)
{
    struct xf *x = &tn_fs;

    for (uint32_t g = 0; g < x->groups; g++)
    {
        unsigned char *d = xf_gd (x, g);

        if (xw_lazy (x) && !had)
        {
            xf_p16 (d + GD_FLAGS, GF_ZEROED);
            xw_set_count (x, g, GD_UNUSED, 0);
        }
        else if (!xw_lazy (x) && had)
        {
            uint32_t flags = xf_g16 (d + GD_FLAGS), unused = flags & GF_INODE_UNINIT ? x->group_inodes : xf_gd_count (x, g, GD_UNUSED);
            uint64_t from = xf_gd_block (x, g, GD_TABLE) * x->bs + (uint64_t) (x->group_inodes - unused) * x->inode_size;
            size_t n = (size_t) unused * x->inode_size;

            /* xf_group_map still needs the marks: read the maps first. */
            x->ro_compat |= FR_GDT_CSUM;
            xw_block_map (&tn_w, g);
            xw_inode_map (&tn_w, g);
            x->ro_compat &= ~(uint32_t) FR_GDT_CSUM;
            if (!(flags & GF_ZEROED) && n && unused <= x->group_inodes)
            {
                unsigned char *none = xf_alloc (n);

                xw_bytes (&tn_w, none, n, from);
                free (none);
            }
            if (flags & (GF_BLOCK_UNINIT | GF_INODE_UNINIT))
                tn_w.changed[g] |= 3;
            xf_p16 (d + GD_FLAGS, 0);
            xw_set_count (x, g, GD_UNUSED, 0);
        }
    }
}

/* What the changed features need besides their bits. */
static void
tn_apply_features (void)
{
    struct xf *x = &tn_fs;
    uint32_t compat = x->compat, incompat = x->incompat, ro = x->ro_compat;
    uint32_t *sets[3] = { &compat, &incompat, &ro };
#define ON(set, bit) (set & (bit) && !(x->set & (bit)))
#define ON_RO(bit) (ro & (bit) && !(x->ro_compat & (bit)))
#define OFF(set, bit) (!(set & (bit)) && x->set & (bit))
#define OFF_RO(bit) (!(ro & (bit)) && x->ro_compat & (bit))

    tn_edit_features (tn.features, sets);
    if (OFF (compat, FC_HAS_JOURNAL) && tn_written_to ())
        tn_stop ("The has_journal feature may only be cleared when the filesystem is\nunmounted or mounted read-only.\n");
    if (OFF (incompat, FI_FLEX_BG) && !tn_groups_apart ())
        tn_stop ("Clearing the flex_bg flag would cause the the filesystem to be\ninconsistent.\n");
    if (OFF (compat, FC_ORPHAN_FILE))
    {
        if (tn_written_to ())
            tn_stop ("The orphan_file feature may only be cleared when the filesystem is unmounted.\n");
        if (x->ro_compat & FR_ORPHANS)
            tn_stop ("The orphan_present feature is set. Please run e2fsck before clearing orphan_file feature.\n");
    }
    if (ON (compat, FC_ORPHAN_FILE) && !(compat & FC_HAS_JOURNAL))
        tn_stop ("orphan_file feature can be set only for filesystems with journal.\n");
    if (ON_RO (FR_SPARSE) && x->incompat & FI_META_BG)
        tn_stop ("Setting filesystem feature 'sparse_super' not supported\nfor filesystems with the meta_bg feature enabled.\n");
    if (ON (incompat, FI_MMP) && tn_in_use ())
        tn_stop ("The multiple mount protection feature can't\nbe set if the filesystem is mounted or\nread-only.\n");
    if (OFF (compat, FC_DIR_INDEX) && x->ro_compat & FR_CSUM && tn_in_use ())
        tn_stop ("Cannot disable dir_index on a mounted filesystem!\n");
    if ((ON_RO (FR_CSUM) || OFF_RO (FR_CSUM)) && tn_in_use ())
        tn_stop (ON_RO (FR_CSUM) ? "Cannot enable metadata_csum on a mounted filesystem!\n" : "Cannot disable metadata_csum on a mounted filesystem!\n");
    if ((ON_RO (FR_GDT_CSUM) || OFF_RO (FR_GDT_CSUM)) && tn_in_use ())
        tn_stop (ON_RO (FR_GDT_CSUM) ? "Cannot enable uninit_bg on a mounted filesystem!\n" : "Cannot disable uninit_bg on a mounted filesystem!\n");
    if (ON_RO (FR_PROJECT) && x->inode_size <= 128)
        tn_stop ("Cannot enable project feature; inode size too small.\n");
    if ((ON_RO (FR_QUOTA | FR_PROJECT) || OFF_RO (FR_QUOTA) || OFF_RO (FR_PROJECT)) && tn_in_use ())
        tn_stop ("The quota feature may only be changed when the filesystem is unmounted and not in use.\n");
    if (ON (incompat, FI_CASEFOLD) && tn_in_use ())
        tn_stop ("The casefold feature may only be enabled when the filesystem is unmounted.\n");
    if (OFF (incompat, FI_CASEFOLD))
    {
        if (tn_in_use ())
            tn_stop ("The casefold feature may only be disabled when the filesystem is unmounted.\n");
        if (tn_folded ())
            tn_stop ("The casefold feature can't be cleared when there are inodes with +F flag.\n");
        xf_p32 (x->sb + SB_ENCODING, 0);
    }
    if (ON (incompat, FI_CASEFOLD))
        xf_p32 (x->sb + SB_ENCODING, 1);
    if (ON (incompat, FI_ENCRYPT))
    {
        x->sb[SB_ENCRYPT_ALGOS] = 1;
        x->sb[SB_ENCRYPT_ALGOS + 1] = 4;
        x->sb[SB_ENCRYPT_ALGOS + 2] = x->sb[SB_ENCRYPT_ALGOS + 3] = 0;
    }
    if (ON (compat, FC_DIR_INDEX))
    {
        if (x->sb[SB_HASH] == 0 && xf_is_zero (x->sb + SB_HASH_SEED, 16))
            x->sb[SB_HASH] = 1;
        if (xf_is_zero (x->sb + SB_HASH_SEED, 16) && getrandom (x->sb + SB_HASH_SEED, 16, 0) != 16)
            tn_die (0, "cannot get random numbers");
    }
    if ((ro ^ x->ro_compat) & FR_SPARSE || OFF_RO (FR_LARGE_FILE) || OFF_RO (FR_HUGE_FILE) || (incompat ^ x->incompat) & FI_FILETYPE
        || OFF (compat, FC_RESIZE_INODE))
        tn_check_after = 1;

    /* The checksums: the kinds exclude each other. */
    if (ON_RO (FR_CSUM))
    {
        ro &= ~(uint32_t) FR_GDT_CSUM;
        tn_fresh (0);
        if (!(incompat & FI_EXTENTS))
            puts ("Extents are not enabled.  The file extent tree can be checksummed, whereas block maps cannot.  Not enabling extents reduces the coverage of metadata checksumming.  Re-run with -O extent to rectify.");
        if (!(incompat & FI_64BIT))
            puts ("64-bit filesystem support is not enabled.  The larger fields afforded by this feature enable full-strength checksumming.  Run resize2fs -b to rectify.");
    }
    else if (ro & FR_CSUM)
        ro &= ~(uint32_t) FR_GDT_CSUM;
    if (OFF_RO (FR_CSUM))
    {
        if (!tn_named ("^uninit_bg"))
            ro |= FR_GDT_CSUM;
        incompat &= ~(uint32_t) FI_CSUM_SEED;
    }
    if (ON (incompat, FI_CSUM_SEED) && !(ro & FR_CSUM))
        tn_stop ("Setting feature 'metadata_csum_seed' is only supported\non filesystems with the metadata_csum feature enabled.\n");
    if ((incompat ^ x->incompat) & FI_64BIT)
    {
        int on = (incompat & FI_64BIT) != 0;

        if (tn_in_use ())
            tn_stop (on ? "Cannot enable 64-bit mode while mounted!\n" : "Cannot disable 64-bit mode while mounted!\n");
        fflush (stdout);
        fprintf (stderr, "Please run `resize2fs %s %s' to %s 64-bit mode.\n", on ? "-b" : "-s", tn_device, on ? "enable" : "disable");
        incompat ^= FI_64BIT;
    }

    if (compat != x->compat || incompat != x->incompat || ro != x->ro_compat)
        tn_dynamic ();
    /* Files that go: before the features change, for their checksums. */
    if (OFF (compat, FC_ORPHAN_FILE))
    {
        tn_drop_inode (xf_g32 (x->sb + SB_ORPHAN_FILE));
        xf_p32 (x->sb + SB_ORPHAN_FILE, 0);
    }
    if (OFF (compat, FC_HAS_JOURNAL))
        tn_no_journal ();
    if (OFF (incompat, FI_MMP))
    {
        uint64_t at = xf_g64 (x->sb + SB_MMP_BLOCK);

        if (at >= x->first && at < x->blocks)
            xw_mark (&tn_w, at, 0);
        xf_p64 (x->sb + SB_MMP_BLOCK, 0);
        xf_p16 (x->sb + SB_MMP_INTERVAL, 0);
        tn_locked = 0;
    }
    if (ON (compat, FC_HAS_JOURNAL))
    {
        tn.journal = 1;                 /* the bit comes with the journal */
        compat &= ~(uint32_t) FC_HAS_JOURNAL;
    }
    if (ON (compat, FC_ORPHAN_FILE))
    {
        tn.orphans_set |= 2;
        compat &= ~(uint32_t) FC_ORPHAN_FILE;
    }
    if (ON (incompat, FI_CSUM_SEED))
    {
        xf_p32 (x->sb + SB_CSUM_SEED, x->seed);
        if (access ("/sys/fs/ext4/features/metadata_csum_seed", R_OK) < 0)
            fputs ("WARNING: Could not confirm kernel support for metadata_csum_seed.\n  This requires Linux >= v4.4.\n", stderr);
    }
    if (OFF (incompat, FI_CSUM_SEED))
        xf_p32 (x->sb + SB_CSUM_SEED, 0);
    if (ON (incompat, FI_MMP))
    {
        x->incompat = incompat;
        xw_make_mmp (&tn_w, 0, tn_device);
        if (tn_w.error)
        {
            fflush (stdout);
            fputs ("Error while enabling multiple mount protection feature.", stderr);
            tn_exit (1);
        }
        printf ("Multiple mount protection has been enabled with update interval %ds.\n", 5);
    }
    x->compat = compat;
    x->incompat = incompat;
    x->ro_compat = ro;
    tn_store_features ();
}

/* ---- -E ---- */

static void __attribute__ ((noreturn))
tn_bad_extended (void)
{
    tn_stop ("\nBad options specified.\n\nExtended options are separated by commas, and may take an argument which\n\tis set off by an equals ('=') sign.\n\n"
             "Valid extended options are:\n\tclear_mmp\n\thash_alg=<hash algorithm>\n\tmount_opts=<extended default mount options>\n"
             "\tmmp_update_interval=<mmp update interval in seconds>\n\tstride=<RAID per-disk chunk size in blocks>\n"
             "\tstripe_width=<RAID stride*data disks in blocks>\n\tforce_fsck\n\ttest_fs\n\t^test_fs\n\tencoding=<encoding>\n\tencoding_flags=<flags>\n");
}

/* The option CLEAR_MMP has to be known before the filesystem is touched. */
static int
tn_has_extended (const char *name)
{
    size_t n = strlen (name);

    for (const char *p = tn.extended; p && *p; p += strcspn (p, ","), p += *p == ',')
        if (strcspn (p, ",=") == n && strncmp (p, name, n) == 0)
            return 1;
    return 0;
}

static void
tn_extended (void)
{
    static const char *const hashes[] = { "legacy", "half_md4", "tea" };
    struct xf *x = &tn_fs;
    char *copy = strdup (tn.extended), *next = copy, *word, *end;
    int bad = 0, encoding = 0;
    const char *flags = NULL;

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        char *value = strchr (word, '=');
        unsigned long n;

        if (*word == '\0')
            continue;
        if (value)
            *value++ = '\0';
        n = value ? strtoul (value, &end, 0) : 0;
        if (strcmp (word, "clear_mmp") == 0)
            ;
        else if (strcmp (word, "mmp_update_interval") == 0 && value)
        {
            if (*end || end == value)
            {
                fprintf (stderr, "Invalid mmp_update_interval: %s\n", value);
                bad = 1;
                continue;
            }
            if (n > 300)
            {
                fprintf (stderr, "mmp_update_interval too big: %lu\n", n);
                bad = 1;
                continue;
            }
            n = n ? n : 5;
            printf ("Setting multiple mount protection update interval to %lu second%s\n", n, n == 1 ? "" : "s");
            xf_p16 (x->sb + SB_MMP_INTERVAL, (uint32_t) n);
        }
        else if (strcmp (word, "force_fsck") == 0)
        {
            xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) | 2);
            puts ("Setting filesystem error flag to force fsck.");
        }
        else if (strcmp (word, "test_fs") == 0)
        {
            xf_p32 (x->sb + SB_FLAGS, xf_g32 (x->sb + SB_FLAGS) | 4);
            puts ("Setting test filesystem flag");
        }
        else if (strcmp (word, "^test_fs") == 0)
        {
            xf_p32 (x->sb + SB_FLAGS, xf_g32 (x->sb + SB_FLAGS) & ~4u);
            puts ("Clearing test filesystem flag");
        }
        else if (strcmp (word, "stride") == 0 && value)
        {
            if (*end || end == value)
            {
                fprintf (stderr, "Invalid RAID stride: %s\n", value);
                bad = 1;
                continue;
            }
            tn.stride = n;
            tn.stride_set = 1;
        }
        else if ((strcmp (word, "stripe-width") == 0 || strcmp (word, "stripe_width") == 0) && value)
        {
            if (*end || end == value)
            {
                fprintf (stderr, "Invalid RAID stripe-width: %s\n", value);
                bad = 1;
                continue;
            }
            tn.stripe = n;
            tn.stripe_set = 1;
        }
        else if (strcmp (word, "hash_alg") == 0 && value)
        {
            int k;

            for (k = 0; k < 3 && strcasecmp (hashes[k], value); k++)
                ;
            if (k == 3)
            {
                fprintf (stderr, "Invalid hash algorithm: %s\n", value);
                bad = 1;
                continue;
            }
            x->sb[SB_HASH] = (unsigned char) k;
            printf ("Setting default hash algorithm to %s (%d)\n", value, k);
        }
        else if (strcmp (word, "mount_opts") == 0 && value)
        {
            if (strlen (value) > 63)
                fputs ("Extended mount options too long\n", stderr);
            else
                tn.mount_text = value;
        }
        else if (strcmp (word, "encoding") == 0 && value)
        {
            if (tn_in_use ())
                tn_stop ("The casefold feature may only be enabled when the filesystem is unmounted.\n");
            if (tn_old_incompat & FI_CASEFOLD)
            {
                fputs ("Cannot alter existing encoding\n", stderr);
                bad = 1;
                continue;
            }
            if (strcasecmp (value, "utf8") && strcasecmp (value, "utf8-12.1"))
            {
                fprintf (stderr, "Invalid encoding: %s\n", value);
                bad = 1;
                continue;
            }
            encoding = 1;
            printf ("Setting encoding to '%s'\n", value);
        }
        else if (strcmp (word, "encoding_flags") == 0 && value)
            flags = value;
        else if (strcmp (word, "orphan_file_size") == 0 && value)
        {
            if (tn_size (value, x->bs, &tn.orphans) < 0 || tn.orphans == 0)
            {
                fprintf (stderr, "Invalid size of orphan file %s\n", value);
                bad = 1;
                continue;
            }
            tn.orphans_set |= 1;
        }
        else
            bad = 1;
    }
    if (encoding)
    {
        tn_dynamic ();
        x->incompat |= FI_CASEFOLD;
        tn_store_features ();
        xf_p32 (x->sb + SB_ENCODING, 1);
    }
    if (flags && !encoding)
    {
        fputs ("error: An encoding must be explicitly specified when passing encoding-flags\n", stderr);
        bad = 1;
    }
    else if (flags && strcmp (flags, "strict") && strcmp (flags, "no_compat_fallback"))
    {
        fprintf (stderr, "error: Invalid encoding flag: %s\n", flags);
        bad = 1;
    }
    else if (flags)
    {
        xf_p16 (x->sb + SB_ENCODING_FLAGS, strcmp (flags, "strict") == 0 ? 1 : 2);
        printf ("Setting encoding_flags to '%s'\n", flags);
    }
    if (bad)
        tn_bad_extended ();
}

/* ---- -o ---- */

static void
tn_mount_options (void)
{
    static const struct xf_name names[] = { { 1, "debug" }, { 2, "bsdgroups" }, { 4, "user_xattr" }, { 8, "acl" }, { 0x10, "uid16" },
        { 0x20, "journal_data" }, { 0x40, "journal_data_ordered" }, { 0x60, "journal_data_writeback" }, { 0x100, "nobarrier" },
        { 0x200, "block_validity" }, { 0x400, "discard" }, { 0x800, "nodelalloc" }, { 0, NULL } };
    uint32_t set = xf_g32 (tn_fs.sb + SB_MOUNT_OPTS);

    for (const char *p = tn.options; *p;)
    {
        size_t n = strcspn (p, ", \t");
        int on = *p != '^' && *p != '-', skip = !on || *p == '+';
        const struct xf_name *f = names;
        uint32_t bit = 0, modes = 0x60;

        while (f->name && (strlen (f->name) != n - (size_t) skip || strncasecmp (f->name, p + skip, n - (size_t) skip)))
            f++;
        if (n > 0 && f->name)
            bit = f->bit;
        else if (n > (size_t) skip + 7 && strncasecmp (p + skip, "MNTOPT_", 7) == 0)
        {
            char *end;
            unsigned long k = strtoul (p + skip + 7, &end, 10);

            if (end == p + n && k < 32)
                bit = 1u << k;
        }
        if (n > 0 && bit == 0)
        {
            fflush (stdout);
            fprintf (stderr, "Invalid mount option set: %s\n", tn.options);
            tn_exit (1);
        }
        if (bit & modes && !(bit & ~modes))
        {
            if (on)
                set = (set & ~modes) | bit;
            else if ((set & modes) == bit)
                set &= ~modes;
        }
        else
            set = on ? set | bit : set & ~bit;
        p += n;
        p += strspn (p, ", \t");
    }
    xf_p32 (tn_fs.sb + SB_MOUNT_OPTS, set);
}

/* ---- the journal ---- */

static void
tn_journal_words (void)
{
    char *copy = strdup (tn.journal_options), *next = copy, *word, *end;
    int bad = 0;

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        char *value = strchr (word, '=');

        if (*word == '\0')
            continue;
        if (value)
            *value++ = '\0';
        if (strcmp (word, "device") == 0 && value && *value)
        {
            const char *found = blkid_get_devname (NULL, value, NULL);

            if (found == NULL)
            {
                fprintf (stderr, "\nCould not find journal device matching %s\n", value);
                bad = 1;
            }
            tn.journal_device = found;
        }
        else if ((strcmp (word, "size") == 0 || strcmp (word, "fast_commit_size") == 0) && value && *value)
        {
            long n = strtol (value, &end, 0);

            if (*end || n < 0 || n > INT_MAX)
                bad = 1;
            else if (*word == 's')
                tn.journal_size = (int) n;
            else
                tn.fast_size = (int) n;
        }
        else if (strcmp (word, "location") == 0 && value && *value)
            tn.location_text = value;
        else if (strcmp (word, "v1_superblock"))
            bad = 1;
    }
    if (bad)
        tn_stop ("\nBad journal options specified.\n\nJournal options are separated by commas, and may take an argument which\n\tis set off by an equals ('=') sign.\n\n"
                 "Valid journal options are:\n\tsize=<journal size in megabytes>\n\tdevice=<journal device>\n\tlocation=<journal location>\n\n"
                 "The journal size must be between 1024 and 10240000 filesystem blocks.\n\n");
}

static void
tn_add_journal (void)
{
    struct xf *x = &tn_fs;
    uint32_t count, fast = 0;
    int mounts;

    if (x->compat & FC_HAS_JOURNAL)
        tn_stop ("The filesystem already has a journal.\n");
    if (tn.journal_device)
    {
        struct stat st;

        if (stat (tn.journal_device, &st) < 0)
        {
            fflush (stdout);
            fprintf (stderr, "Could not open %s: %s\n", tn.journal_device, strerror (errno));
            if (errno == ENOENT)
                fputs ("\nThe device apparently does not exist; did you specify it correctly?\n", stderr);
            tn_exit (1);
        }
        tn_die (0, "external journals cannot be attached here");
    }
    if (tn_in_use ())
        tn_die (0, "a journal can only be added when the filesystem is unmounted");
    printf ("Creating journal inode: ");
    fflush (stdout);
    count = x->blocks < 2048 ? 0 : tn.journal_size > 0 ? (uint32_t) ((uint64_t) tn.journal_size * 1048576 / x->bs > UINT32_MAX ? UINT32_MAX : (uint64_t) tn.journal_size * 1048576 / x->bs)
            : xw_journal_usual (x->blocks);
    if (count == 0)
    {
        fputs ("\nFilesystem too small for a journal\n", stderr);
        fprintf (stderr, "\n%s: Journal must be at least 1024 blocks \n\twhile trying to create journal file\n", tn_program);
        tn_exit (1);
    }
    if (x->compat & FC_FAST_COMMIT)
        fast = tn.fast_size >= 0 ? (uint32_t) ((uint64_t) tn.fast_size * 1024 / x->bs) : count / 64;
    if (count < 1024 || (uint64_t) count + fast > 10240000)
    {
        fprintf (stderr, "\nThe total requested journal size is %u blocks; it must be\nbetween 1024 and 10240000 blocks.  Aborting.\n", count + fast);
        tn_exit (1);
    }
    if ((uint64_t) count + fast > xw_free_blocks (x) || (uint64_t) count + fast > x->blocks / 2)
        tn_stop ("\nTotal journal size too big for filesystem.\n");
    if (tn.location_text && tn_size (tn.location_text, x->bs, &tn.location) == 0 && tn.location < x->blocks)
        tn.location_set = 1;
    xw_make_journal (&tn_w, count, fast, tn.location_set ? tn.location : x->incompat & FI_EXTENTS ? xw_journal_goal (x) : x->first, 1);
    if (tn_w.error)
    {
        fprintf (stderr, "\n");
        tn_die (0, "%s\n\twhile trying to create journal file", tn_why (tn_w.error));
    }
    x->compat |= FC_HAS_JOURNAL;
    tn_store_features ();
    xf_p32 (x->sb + SB_OVERHEAD, xf_g32 (x->sb + SB_OVERHEAD) ? xf_g32 (x->sb + SB_OVERHEAD) + (count + fast) / x->ratio : 0);
    puts ("done");
    mounts = (int16_t) xf_g16 (x->sb + SB_MAX_MOUNTS);
    if (mounts > 0 || xf_g32 (x->sb + SB_INTERVAL))
        printf ("This filesystem will be automatically checked every %d mounts or\n%g days, whichever comes first.  Use tune2fs -c or -i to override.\n",
                mounts > 0 ? mounts : 0, xf_g32 (x->sb + SB_INTERVAL) / 86400.0);
}

/* ---- quotas ---- */

static void
tn_quotas (void)
{
    static const int field[] = { SB_USER_QUOTA, SB_GROUP_QUOTA, SB_PROJECT_QUOTA };
    struct xf *x = &tn_fs;
    int have = 0, want, by_word = 0;

    for (int k = 0; k < 3; k++)
        if (xf_g32 (x->sb + field[k]))
            have |= 1 << k;
    want = have;
    if (tn.quota)
    {
        char *copy = strdup (tn.quota), *next = copy, *word;

        while (copy && (word = strsep (&next, ",")) != NULL)
        {
            int off = *word == '^', kind;

            if (*word == '\0')
                continue;
            word += off;
            kind = strncmp (word, "usr", 3) == 0 ? 1 : strncmp (word, "grp", 3) == 0 ? 2 : strncmp (word, "prj", 3) == 0 ? 4 : 0;
            if (kind == 0 || (word[3] && strcmp (word + 3, "quota")))
                tn_stop ("\nBad quota options specified.\n\nFollowing valid quota options are available (pass by separating with comma):\n"
                         "\t[^]usr[quota]\n\t[^]grp[quota]\n\t[^]prj[quota]\n\n\n");
            want = off ? want & ~kind : want | kind;
            by_word = 1;
        }
        free (copy);
    }
    if (x->ro_compat & FR_QUOTA && !(tn_old_ro & FR_QUOTA) && !by_word)
        want |= 3;
    if (x->ro_compat & FR_PROJECT && !(tn_old_ro & FR_PROJECT))
        want |= 4;
    if (!(x->ro_compat & FR_PROJECT) && tn_old_ro & FR_PROJECT)
        want &= ~4;
    if (!(x->ro_compat & FR_QUOTA) && tn_old_ro & FR_QUOTA)
    {
        if (by_word || (x->ro_compat ^ tn_old_ro) & FR_PROJECT)
            fputs ("\nWarning: '^quota' option overrides '-Q'arguments.\n", stderr);
        want = 0;
    }
    if (want == 0 && !(tn_old_ro & FR_QUOTA))
        x->ro_compat &= ~(uint32_t) FR_QUOTA, tn_store_features ();
    if (want == have)
        return;
    if (tn_in_use ())
        tn_stop ("The quota feature may only be changed when the filesystem is unmounted and not in use.\n");
    if (want & ~have & 4 && x->inode_size <= 128)
        tn_stop ("Cannot enable project quota; inode size too small.\n");
    tn_dynamic ();
    for (int k = 0; k < 3; k++)
        if (have & ~want & 1 << k)
        {
            tn_drop_inode (xf_g32 (x->sb + field[k]));
            xf_p32 (x->sb + field[k], 0);
        }
    x->ro_compat = want ? x->ro_compat | FR_QUOTA : x->ro_compat & ~(uint32_t) FR_QUOTA;
    x->ro_compat = want & 4 ? x->ro_compat | FR_PROJECT : x->ro_compat & ~(uint32_t) FR_PROJECT;
    tn_store_features ();
    for (int k = 0; k < 3; k++)
        if (want & ~have & 1 << k)
        {
            uint32_t number = k < 2 ? 3u + (uint32_t) k : xw_take_inode (&tn_w);

            if (number)
                xq_write (&tn_w, k, number);
            if (tn_w.error)
                tn_die (0, "%s while writing quota file (%d)", tn_why (tn_w.error), k);
        }
}

/* ---- the UUID and the checksums ---- */

/* With a terminal: time to think, five seconds. */
static void
tn_nothing (int signal)
{
    (void) signal;
}

static void
tn_long_work (const char *what)
{
    char answer[80] = "n";
    struct sigaction act = { .sa_handler = tn_nothing }, old;
    ssize_t n;

    if (!isatty (0) || !isatty (1))
        return;
    puts (what);
    printf ("Proceed anyway (or wait %d seconds to proceed) ? (y,N) ", 5);
    fflush (stdout);
    sigaction (SIGALRM, &act, &old);
    alarm (5);
    n = read (0, answer, sizeof answer - 1);
    alarm (0);
    sigaction (SIGALRM, &old, NULL);
    if (n < 0 && errno == EINTR)
        puts ("<proceeding>");
    else if (n <= 0 || (*answer != 'y' && *answer != 'Y'))
        tn_exit (1);
}

static void
tn_new_uuid (void)
{
    struct xf *x = &tn_fs;
    unsigned char id[16] = { 0 };

    if (x->compat & 0x800)
        tn_stop ("Cannot change the UUID of this filesystem because it has the stable_inodes feature flag.\n");
    if (x->ro_compat & FR_CSUM && !(x->incompat & FI_CSUM_SEED) && tn_in_use ())
        tn_stop ("The UUID may only be changed when the filesystem is unmounted.\n"
                 "If you only use kernels newer than v4.4, run 'tune2fs -O metadata_csum_seed' and re-run this command.\n");
    if (strcasecmp (tn.uuid, "random") == 0 || strcasecmp (tn.uuid, "time") == 0)
    {
        int timed = strcasecmp (tn.uuid, "time") == 0;

        if (getrandom (id, 16, 0) != 16)
            tn_die (0, "cannot get random numbers");
        if (timed)
        {   /* tenths of a microsecond since October 1582 */
            struct timespec now;
            uint64_t t;

            clock_gettime (CLOCK_REALTIME, &now);
            t = (uint64_t) now.tv_sec * 10000000 + (uint64_t) now.tv_nsec / 100 + 0x01B21DD213814000ull;
            for (int i = 0; i < 4; i++)
                id[i] = (unsigned char) (t >> (24 - 8 * i));
            id[4] = (unsigned char) (t >> 40), id[5] = (unsigned char) (t >> 32);
            id[6] = (unsigned char) (t >> 56), id[7] = (unsigned char) (t >> 48);
            id[10] |= 1;                /* no address of a network card */
        }
        id[6] = (unsigned char) ((id[6] & 0x0F) | (timed ? 0x10 : 0x40));
        id[8] = (unsigned char) ((id[8] & 0x3F) | 0x80);
    }
    else if (strcasecmp (tn.uuid, "null") && strcasecmp (tn.uuid, "clear") && tn_uuid (tn.uuid, id) < 0)
        tn_die (0, "Invalid UUID format\n");
    memcpy (x->sb + SB_UUID, id, 16);
}

/* Inodes that hold a large attribute carry a hash that the seed goes into. */
static int
tn_big_attributes (void)
{
    struct xf *x = &tn_fs;
    unsigned char *inode = xf_alloc (x->inode_size);
    int found = 0;

    if (x->incompat & FI_EA_INODE)
        for (uint32_t i = 11; i <= x->inodes && !found; i++)
        {
            uint32_t g = (i - 1) / x->group_inodes;

            if (xw_lazy (x) && xf_g16 (xf_gd (x, g) + GD_FLAGS) & GF_INODE_UNINIT)
                i = (g + 1) * x->group_inodes;
            else if (xf_inode (x, i, inode) == 0 && xf_g16 (inode + 26) && xf_g32 (inode + 32) & 0x200000)
                found = 1;
        }
    free (inode);
    return found;
}

/* Write everything back; the checksums anew when they came, went or have
   another seed than OLD_SEED. BEFORE is the superblock as it was. */
/* ---- the command ---- */

static void
tn_open (int how)
{
    int no_sum;
    const char *wrong = xf_open (&tn_fs, tn_device, how, 0, 0, &no_sum);

    if (wrong)
    {
        fflush (stdout);
        fprintf (stderr, "%s: %s while trying to open %s\n", tn_program, wrong, tn_device);
        if (strncmp (wrong, "Bad magic", 9) == 0)
            xo_contains (tn_device);
        else
            fputs ("Couldn't find valid filesystem superblock.\n", stderr);
        tn_exit (1);
    }
    if (tn_fs.journal_dev)
        tn_stop ("Cannot modify a journal device.\n");
}

/* Say WHY the filesystem cannot be had, from its MMP block. */
static void __attribute__ ((noreturn))
tn_not_ours (const char *why)
{
    const unsigned char *m = tn_mmp.data;
    time_t when = m ? (time_t) xf_g64 (m + XC_WHEN) : 0;

    fflush (stdout);
    fprintf (stderr, "%s: %s while trying to open %s\n", tn_program, why, tn_device);
    if (strcmp (why, "MMP: invalid magic number") == 0)
        fprintf (stderr, "MMP block magic is bad. Try to fix it by running:\n'e2fsck -f %s'\n", tn_device);
    else if (strcmp (why, "MMP: block number beyond filesystem range") == 0)
        fputs ("Couldn't find valid filesystem superblock.\n", stderr);
    else if (strstr (why, "being run"))
        puts ("MMP check failed: If you are sure the filesystem is not in use on any node, run:\n'tune2fs -f -E clear_mmp {device}'\n");
    if (strstr (why, "being run") || strstr (why, "currently active"))
        printf ("MMP error info: node: %.64s, device: %.32s, updated: %s", (const char *) m + XC_NODE, (const char *) m + XC_DEVICE, ctime (&when));
    tn_exit (1);
}

/* Put what the journal still holds into the filesystem: into memory while
   writes are held, otherwise in the order that a power failure needs. */
static int
tn_replay (struct xw *w)
{
    struct xf *x = w->x;
    unsigned char sb[1024];
    int r = xj_replay (w, NULL);

    if (r == 0)
        r = xf_pread (x->fd, sb, sizeof sb, 1024);
    if (r)
        return r;
    /* The journal may have held the superblock too. */
    xf_p32 (sb + SB_INCOMPAT, xf_g32 (sb + SB_INCOMPAT) & ~(uint32_t) FI_RECOVER);
    if (xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM)
        xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
    r = xf_pwrite (x->fd, sb, sizeof sb, 1024);
    return r == 0 && fsync (x->fd) < 0 && errno != EINVAL ? errno : r;
}

/* Everything was looked at: what was held goes out. BEFORE is the superblock
   as it was. */
static int
tn_release (const unsigned char *before)
{
    struct xf *x = &tn_fs;
    unsigned char sb[1024];
    int r = 0;

    if (xh.n && !tn_in_use ())
    {   /* whoever reads the filesystem after a power failure must know */
        memcpy (sb, before, sizeof sb);
        xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);
        if (xf_g32 (sb + SB_RO_COMPAT) & FR_CSUM)
            xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
        /* With -z the final superblock is already in the held writes.
           Mark only the device dirty and commit that superblock last. */
        if (!tn.undo && (r = xf_pwrite (x->fd, sb, sizeof sb, 1024)))
            return r;
        if (tn_replayed)
        {
            struct xf y;
            struct xw w;
            int no_sum;

            xh.on = 0;
            const char *wrong = xf_open (&y, tn_device, XF_WRITE, 0, 0, &no_sum);

            if (wrong)
                tn_die (0, "%s while opening %s again to replay its journal; nothing was changed", wrong, tn_device);
            memset (&w, 0, sizeof w);
            xw_init (&w, &y);
            r = tn_replay (&w);
            xw_free (&w);
            xf_close (&y);
            xh.on = 1;
            if (r)
                return r < 0 ? EIO : r;
        }
        r = xf_pwrite_now (x->fd, sb, sizeof sb, 1024);
        if (r == 0 && fsync (x->fd) < 0 && errno != EINVAL)
            r = errno;
    }
    return r ? r : xh_release (x->fd);
}

static int
tn_stage (uint64_t block)
{
    return block == 1024 / tn_fs.bs;
}

static void
tn_save (void)
{
    int r = undo_save (tn_fs.fd, tn.undo, 0);

    if (r)
        tn_die (0, "%s while writing undo file %s", strerror (r), tn.undo);
}

static void
tn_write (uint32_t old_seed, const unsigned char *before)
{
    struct xf *x = &tn_fs;
    int had = (tn_old_ro & FR_CSUM) != 0, have = (x->ro_compat & FR_CSUM) != 0, r = 0;
    int lazy = (tn_old_ro & (FR_CSUM | FR_GDT_CSUM)) != 0;
    int all = have != had || (have && x->seed != old_seed);
    unsigned long bare = 0;

    /* -z needs the old contents of every block, including checksum
       updates and backup superblocks. Keep the whole edit in memory. */
    if (!tn.undo)
        r = tn_release (before);
    if (r == 0 && all)
    {
        unsigned char sb[1024];

        /* Whoever reads the filesystem after a power failure must know. */
        memcpy (sb, before, sizeof sb);
        xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);
        if (had)
            xf_p32 (sb + SB_CSUM, xf_super_csum (sb));
        r = xf_pwrite (x->fd, sb, sizeof sb, 1024);
        if (r == 0 && fsync (x->fd) < 0 && errno != EINVAL)
            r = errno;
    }
    if (r == 0 && lazy != xw_lazy (x))
        tn_group_marks (lazy);
    if (r == 0 && all)
        r = xg_all_sums (&tn_w, had, 0, &bare);
    if (r == 0)
        r = tn_w.error;
    if (r == 0)
        r = xw_write_groups (&tn_w);
    if (r)
        tn_die (0, "%s while writing out and closing file system", tn_why (r));
    if (bare && !had)
    {
        xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) & ~1u);
        tn_fresh (1);
    }
}

static void
tn_recover (void)
{
    struct xf *x = &tn_fs;
    int r;

    puts ("Recovering journal.");
    r = x->compat & FC_HAS_JOURNAL ? tn_replay (&tn_w) : EBADF;
    if (r == XJ_FAST_WAITS)
    {
        fflush (stdout);
        fprintf (stderr, "%s: " XJ_FAST_TEXT ".\n", tn_program, tn_device);
        tn_exit (1);
    }
    if (r)
    {
        printf ("Please run e2fsck -fy %s.\n", tn_device);
        fflush (stdout);
        fprintf (stderr, "%s: %s while recovering journal.\n\n", tn_program, r == ENOTSUP ? "The journal is of a kind that is not supported here"
                 : r == EUCLEAN ? "The journal superblock is corrupt" : r == EBADF ? "Journal flags inconsistent" : strerror (r < 0 ? EIO : r));
        tn_exit (1);
    }
    tn_replayed = 1;
    xw_free (&tn_w);
    xf_close (x);
    tn_open (XF_WRITE);
    xw_init (&tn_w, x);
}

static unsigned long
tn_who (const char *text, int group)
{
    char *end;
    unsigned long n = strtoul (text, &end, 0);

    if (*end)
    {
        const struct passwd *p = group ? NULL : getpwnam (text);
        const struct group *g = group ? getgrnam (text) : NULL;

        if (p == NULL && g == NULL)
            tn_die (1, group ? "bad gid/group name - %s" : "bad uid/user name - %s", text);
        n = p ? p->pw_uid : g->gr_gid;
    }
    return n;
}

static void
tn_options (bos_getopt *g)
{
    int c;
    char *end;

    while ((c = bos_getopt_next (g)) != -1)
    {
        const char *arg = g->optarg;

        if (c != 'f' && c != 'l' && c != 'z')
            tn.seen = 1;
        switch (c)
        {
        case 'c':
        case 'C':
        {
            long n = strtol (arg, &end, 0);

            if (c == 'c' && strcmp (arg, "random") == 0)
            {
                unsigned char byte = 0;

                if (getrandom (&byte, 1, 0) != 1)
                    byte = (unsigned char) time (NULL);
                n = 20 + byte % 20;
            }
            else if (*end || n > 16000 || (n == 0 && end == arg && *arg))
                tn_die (1, "bad mounts count - %s", arg);
            if (c == 'c')
                tn.max = n == 0 ? -1 : (int) n, tn.max_set = 1;
            else
                tn.count = (int) n, tn.count_set = 1;
            break;
        }
        case 'e':
            tn.errors = strcmp (arg, "continue") == 0 ? 1 : strcmp (arg, "remount-ro") == 0 ? 2 : strcmp (arg, "panic") == 0 ? 3 : 0;
            if (tn.errors == 0)
                tn_die (1, "bad error behavior - %s", arg);
            break;
        case 'E': tn.extended = arg; break;
        case 'f': tn.force++; break;
        case 'g': tn.gid = tn_who (arg, 1); tn.gid_set = 1; break;
        case 'u': tn.uid = tn_who (arg, 0); tn.uid_set = 1; break;
        case 'i':
        {
            unsigned long n = strtoul (arg, &end, 0), unit = 86400;

            if (end != arg || *arg == '\0')
                switch (*end)
                {
                case 's': unit = 1; end++; break;
                case '\0': break;
                case 'd': case 'D': end++; break;
                case 'm': case 'M': unit = 86400 * 30; end++; break;
                case 'w': case 'W': unit = 86400 * 7; end++; break;
                }
            if (*end)
                tn_die (1, "bad interval - %s", arg);
            tn.interval = n * unit;
            tn.interval_set = 1;
            break;
        }
        case 'j': tn.journal = 1; break;
        case 'J': tn.journal_options = arg; tn_journal_words (); break;
        case 'l': tn.list = 1; break;
        case 'L': tn.label = arg; break;
        case 'm':
            tn.percent = strtod (arg, &end);
            if (*end || !(tn.percent >= 0 && tn.percent <= 50))
                tn_die (1, "bad reserved block ratio - %s", arg);
            tn.percent_set = 1;
            break;
        case 'M': tn.directory = arg; break;
        case 'o':
            if (tn.options)
                tn_die (1, "-o may only be specified once");
            tn.options = arg;
            break;
        case 'O':
            if (tn.features)
                tn_die (1, "-O may only be specified once");
            tn.features = arg;
            break;
        case 'Q':
        {   /* several add up */
            char *both = NULL;

            if (tn.quota && asprintf (&both, "%s,%s", tn.quota, arg) > 0)
                arg = both;
            tn.quota = arg;
            break;
        }
        case 'r':
            tn.reserved = strtoull (arg, &end, 0);
            if (*end)
                tn_die (1, "bad reserved blocks count - %s", arg);
            tn.reserved_set = 1;
            break;
        case 's': tn.sparse = arg; break;
        case 'T':
            if (tn_date (arg, &tn.checked) < 0)
                tn_die (1, "Couldn't parse date/time specifier: %s", arg);
            tn.checked_set = 1;
            break;
        case 'U': tn.uuid = arg; break;
        case 'I':
        {
            unsigned long n = strtoul (arg, &end, 0);

            if (*end)
                tn_die (1, "bad inode size - %s", arg);
            if (n == 0 || n & (n - 1) || n > 1u << 30)
                tn_die (1, "Inode size must be a power of two- %s", arg);
            tn.inode_size = (int) n;
            break;
        }
        case 'z': tn.undo = arg; break;
        default: tn_usage ();
        }
    }
}

/* -I: only what can be said without doing it. */
static void
tn_inode_size (void)
{
    const struct xf *x = &tn_fs;
    uint32_t want = (uint32_t) tn.inode_size;

    if (want == x->inode_size)
    {
        fflush (stdout);
        fprintf (stderr, "The inode size is already %u\n", want);
        tn_exit (1);
    }
    if (want < x->inode_size)
        tn_stop ("Shrinking inode size is not supported\n");
    if (want > x->bs)
    {
        fflush (stdout);
        fprintf (stderr, "Invalid inode size %u (max %u)\n", want, x->bs);
        tn_exit (1);
    }
    if (x->incompat & FI_FLEX_BG)
        tn_stop ("Changing the inode size not supported for filesystems with the flex_bg\nfeature enabled.\n");
    tn_die (0, "changing the inode size is not supported here");
}

/* The numbers and names in the superblock. */
static void
tn_simple (void)
{
    struct xf *x = &tn_fs;
    unsigned char *sb = x->sb;

    if (tn.max_set)
    {
        xf_p16 (sb + SB_MAX_MOUNTS, (uint32_t) tn.max);
        printf ("Setting maximal mount count to %d\n", tn.max);
    }
    if (tn.count_set)
    {
        xf_p16 (sb + SB_MOUNTS, (uint32_t) tn.count);
        printf ("Setting current mount count to %d\n", tn.count);
    }
    if (tn.errors)
    {
        xf_p16 (sb + SB_ERRORS, (uint32_t) tn.errors);
        printf ("Setting error behavior to %d\n", tn.errors);
    }
    if (tn.gid_set)
    {
        xf_p16 (sb + SB_GID, (uint32_t) tn.gid);
        printf ("Setting reserved blocks gid to %lu\n", tn.gid);
    }
    if (tn.interval_set)
    {
        if (tn.interval > UINT32_MAX)
            tn_die (0, "interval between checks is too big (%lu)", tn.interval);
        xf_p32 (sb + SB_INTERVAL, (uint32_t) tn.interval);
        printf ("Setting interval between checks to %lu seconds\n", tn.interval);
    }
    if (tn.percent_set)
    {
        tn.reserved = tn.reserved_set ? tn.reserved : (unsigned long long) (tn.percent * (double) x->blocks / 100.0);
        printf ("Setting reserved blocks percentage to %g%% (%llu blocks)\n", tn.percent, (unsigned long long) (tn.percent * (double) x->blocks / 100.0));
    }
    if (tn.reserved_set)
    {
        if (tn.reserved > x->blocks / 2)
            tn_die (0, "reserved blocks count is too big (%llu)", tn.reserved);
        printf ("Setting reserved blocks count to %llu\n", tn.reserved);
    }
    if (tn.percent_set || tn.reserved_set)
    {
        xf_p32 (sb + SB_RESERVED, (uint32_t) tn.reserved);
        if (x->incompat & FI_64BIT)
            xf_p32 (sb + SB_RESERVED_HI, (uint32_t) (tn.reserved >> 32));
    }
    if (tn.sparse)
    {
        int n = atoi (tn.sparse);

        fflush (stdout);
        if (n == 0)
            tn_stop ("\nClearing the sparse superblock flag not supported.\n");
        if (n == 1 && x->ro_compat & FR_SPARSE)
            fputs ("\nThe filesystem already has sparse superblocks.\n", stderr);
        else if (n == 1 && x->incompat & FI_META_BG)
            tn_stop ("\nSetting the sparse superblock flag not supported\nfor filesystems with the meta_bg feature enabled.\n");
        else if (n == 1)
        {
            x->ro_compat |= FR_SPARSE;
            tn_store_features ();
            xf_p16 (sb + SB_STATE, xf_g16 (sb + SB_STATE) & ~1u);
            puts ("\nSparse superblock flag set.  \nPlease run e2fsck -f on the filesystem.\n");
        }
    }
    if (tn.checked_set)
    {
        xf_p32 (sb + SB_LASTCHECK, (uint32_t) tn.checked);
        sb[SB_LASTCHECK_HI] = (unsigned char) ((uint64_t) tn.checked >> 32);
        printf ("Setting time filesystem last checked to %s\n", ctime (&tn.checked));
    }
    if (tn.uid_set)
    {
        xf_p16 (sb + SB_UID, (uint32_t) tn.uid);
        printf ("Setting reserved blocks uid to %lu\n", tn.uid);
    }
    if (tn.label)
    {
        if (strlen (tn.label) > 16)
            fputs ("Warning: label too long, truncating.\n", stderr);
        memset (sb + SB_LABEL, 0, 16);
        memcpy (sb + SB_LABEL, tn.label, strnlen (tn.label, 16));
    }
    if (tn.directory)
    {
        memset (sb + SB_LAST_MOUNTED, 0, 64);
        memcpy (sb + SB_LAST_MOUNTED, tn.directory, strnlen (tn.directory, 64));
    }
}

static void
tn_main (int argc, char **argv)
{
    struct xf *x = &tn_fs;
    WORD_LIST *words = NULL;
    bos_getopt g;
    const char *name = strrchr (argv[0], '/') ? strrchr (argv[0], '/') + 1 : argv[0], *wrong;
    unsigned char before[1024];
    uint32_t old_seed;
    uint64_t wrote;
    char where[256];
    int r;

    bos_pipe_as_given ();
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    tn_program = name;
    tn.journal_size = tn.fast_size = -1;
    puts ("tune2fs " XF_VERSION);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, tn_program, "c:e:fg:i:jlm:o:r:s:u:C:E:I:J:L:M:O:Q:T:U:z:", NULL, words);
    g.no_hint = g.short_only = 1;
    tn_options (&g);
    if (g.noperands != 1 || (!tn.seen && !tn.list))
        tn_usage ();
    tn_device = blkid_get_devname (NULL, g.operands[0], NULL);
    if (tn_device == NULL)
    {
        fflush (stdout);
        fprintf (stderr, "Unable to resolve '%s'\n", g.operands[0]);
        tn_exit (1);
    }
    tn_open (XF_JOURNAL_DEV | (tn.seen ? XF_WRITE : 0));
    if (tn.undo)
        tn.undo = undo_name (tn.undo, tn_program, tn_device);
    if (!tn.seen)
    {
        if (tn.undo)
        {
            xh_begin (x->bs);
            tn_save ();
        }
        xs_super (x, stdout);
        tn_exit (0);
    }
    tn.clear_mmp = tn_has_extended ("clear_mmp");
    if (tn.clear_mmp && !tn.force)
        tn_stop ("Error in using clear_mmp. It must be used with -f\n");
    tn_use = xm_use (tn_device, where, sizeof where);
    /* An active writer or the MMP handshake would change the preimage
       before an undo file can be made. */
    if (tn.undo && (tn_in_use () || (x->incompat & FI_MMP)))
        tn_die (0, "an undo file requires an unmounted filesystem without MMP");
    if (tn.clear_mmp)
    {
        xh_begin (x->bs);
        if (!(x->incompat & FI_MMP))
            tn_exit (1);
        tn_mmp.block = xf_g64 (x->sb + SB_MMP_BLOCK);
        tn_mmp.data = xf_alloc (x->bs);
        r = tn_mmp.block < x->first || tn_mmp.block >= x->blocks ? EINVAL : xf_read (x, tn_mmp.block, tn_mmp.data);
        if (r)
            tn_die (0, "%s while reading MMP block.", r < 0 ? "Attempt to read block from filesystem resulted in short read" : strerror (r));
        xf_p32 (tn_mmp.data, XC_MMP_MAGIC);
        r = xc_mmp_write (x, &tn_mmp, tn_device, XC_CLEAN);
        if (r)
            tn_die (0, "%s while writing the MMP block", strerror (r));
    }
    else if ((wrong = xc_mmp_begin (x, &tn_mmp, tn_device)))
        tn_not_ours (wrong);
    else
        tn_locked = tn_mmp.data != NULL;
    if (!xh.on)
        xh_begin (x->bs);
    xw_init (&tn_w, x);
    if (x->incompat & FI_RECOVER && !tn_in_use ())
        tn_recover ();
    memcpy (before, x->sb, sizeof before);
    old_seed = x->seed;
    tn_old_compat = x->compat;
    tn_old_incompat = x->incompat;
    tn_old_ro = x->ro_compat;

    tn_simple ();
    if (tn.options)
        tn_mount_options ();
    if (tn.features)
        tn_apply_features ();
    if (tn.extended)
        tn_extended ();
    /* Only settings may be changed below a mount. */
    if (tn_in_use () && (tn.orphans_set || tn.inode_size))
        tn_stop (tn.inode_size ? "The inode size may only be changed when the filesystem is unmounted and not in use.\n"
                 : "The orphan_file feature may only be changed when the filesystem is unmounted.\n");
    if (tn.inode_size)
        tn_inode_size ();
    if (tn.journal || tn.journal_size > 0 || tn.journal_device)
        tn_add_journal ();
    if (tn.orphans_set)
    {
        uint32_t n = tn.orphans_set & 1 ? (uint32_t) (tn.orphans > UINT32_MAX ? UINT32_MAX : tn.orphans) : xw_orphan_blocks (x);

        if (n > xw_free_blocks (x) + (x->compat & FC_ORPHAN_FILE ? tn_inode_blocks (xf_g32 (x->sb + SB_ORPHAN_FILE)) : 0))
            tn_die (0, "%s while creating orphan file", tn_why (ENOSPC));
        if (x->compat & FC_ORPHAN_FILE)
        {
            if (x->ro_compat & FR_ORPHANS)
                tn_stop ("The orphan_present feature is set. Please run e2fsck before clearing orphan_file feature.\n");
            tn_drop_inode (xf_g32 (x->sb + SB_ORPHAN_FILE));
        }
        xw_make_orphans (&tn_w, n, x->first);
        if (tn_w.error)
            tn_die (0, "%s while creating orphan file", tn_why (tn_w.error));
    }
    if (tn.quota || (x->ro_compat ^ tn_old_ro) & (FR_QUOTA | FR_PROJECT))
        tn_quotas ();
    if (tn.uuid)
        tn_new_uuid ();
    x->seed = x->incompat & FI_CSUM_SEED ? xf_g32 (x->sb + SB_CSUM_SEED) : xf_crc (~0u, x->sb + SB_UUID, 16);
    x->sb[SB_CSUM_TYPE] = x->ro_compat & FR_CSUM ? 1 : 0;
    if (tn.stride_set)
    {
        xf_p16 (x->sb + SB_STRIDE, (uint32_t) tn.stride);
        printf ("Setting stride size to %lu\n", tn.stride);
    }
    if (tn.stripe_set)
    {
        xf_p32 (x->sb + SB_STRIPE, (uint32_t) tn.stripe);
        printf ("Setting stripe width to %lu\n", tn.stripe);
    }
    if (tn.mount_text)
    {
        memset (x->sb + SB_MOUNT_TEXT, 0, 64);
        memcpy (x->sb + SB_MOUNT_TEXT, tn.mount_text, strlen (tn.mount_text));
        printf ("Setting extended default mount options to '%s'\n", tn.mount_text);
    }
    if ((x->ro_compat ^ tn_old_ro) & FR_CSUM || (x->ro_compat & FR_CSUM && x->seed != old_seed))
    {
        int on = x->ro_compat & FR_CSUM && !(tn_old_ro & FR_CSUM), off = !(x->ro_compat & FR_CSUM);
        uint32_t now = x->seed;

        if (tn_in_use ())
            tn_stop ("UUID has changed since enabling metadata_csum.  Filesystem must be unmounted \nto safely rewrite all metadata to match the new UUID.\n");
        tn_fresh (0);
        if (x->seed != old_seed && tn_big_attributes ())
            tn_die (0, "large attributes in inodes of their own keep the old seed of the checksums: cannot change it");
        x->seed = old_seed;
        r = xg_all_sums (&tn_w, (tn_old_ro & FR_CSUM) != 0, 1, NULL);
        x->seed = now;
        if (r)
            tn_die (0, "%s", tn_why (r));
        tn_long_work (on ? "Enabling checksums could take some time." : off ? "Disabling checksums could take some time."
                      : tn.uuid ? "Setting the UUID on this filesystem could take some time." : "Recalculating checksums could take some time.");
    }
    wrote = tn_w.wrote;
    tn_write (old_seed, before);
    (void) wrote;
    if (tn_check_after)
    {
        xf_p16 (x->sb + SB_STATE, xf_g16 (x->sb + SB_STATE) & ~1u);
        puts ("\nPlease run e2fsck -f on the filesystem.\n");
    }
    if (x->incompat & FI_MMP && tn_locked)
        r = xc_mmp_end (x, &tn_mmp, tn_device);
    else
        r = 0;
    tn_locked = 0;
    xf_p32 (x->sb + SB_WTIME, (uint32_t) tn_w.now);
    x->sb[SB_WTIME_HI] = (unsigned char) ((uint64_t) tn_w.now >> 32);
    if (xf_g64 (x->sb + SB_KBYTES))
        xf_p64 (x->sb + SB_KBYTES, xf_g64 (x->sb + SB_KBYTES) + tn_w.wrote / 1024);
    if (xw_write_supers (&tn_w) == 0 && !r && tn.undo)
    {
        tn_save ();
        xh_stage = tn_stage;
        r = xh_reserve (x->fd);
        if (!r)
            r = tn_release (before);
    }
    if (!tn_w.error && !r && fsync (x->fd) < 0 && errno != EINVAL)
        tn_w.error = errno;
    if (r || tn_w.error)
        tn_die (0, "%s while writing out and closing file system", strerror (r ? r : tn_w.error));
    if (tn.list)
        xs_super (x, stdout);
    tn_exit (0);
}

int
tune2fs_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("tune2fs"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, tn_main);
}

char *tune2fs_doc[] = {
    "Change settings and features of an ext2, ext3 or ext4 filesystem on DEVICE,",
    "which may be an image file, LABEL=NAME or UUID=ID.",
    "",
    "  -l                show the superblock",
    "  -c N, -C N        mounts between two checks (0: never), and mounts so far",
    "  -i N[s|d|w|m]     time between two checks; 0: never",
    "  -T TIME           note a check at YYYYMMDD[HH[MM[SS]]], or now",
    "  -e WHAT           on errors: continue, remount-ro or panic",
    "  -L LABEL, -U UUID name it; UUID may be random, time or clear",
    "  -M DIRECTORY      note where it was mounted last",
    "  -m PERCENT, -r N  blocks that only some may use, as a part or a number",
    "  -u USER, -g GROUP who may use them besides root",
    "  -o [^]OPTION,...  mount options that hold without being given",
    "  -O [^]FEATURE,... switch features on or off",
    "  -j, -J OPTION,... make a journal: size=MEGABYTES, location=BLOCK",
    "  -Q [^]KIND,...    count what users (usrquota), groups (grpquota) or projects",
    "                    (prjquota) have",
    "  -E OPTION,...     more settings; a wrong word lists them",
    "  -z FILE           save changed blocks in a new file for e2undo",
    "                    (unmounted filesystems without MMP)",
    "  -f                go on where it would stop otherwise",
    "",
    "Changes that touch more than settings need a filesystem that is not mounted",
    "and was checked with e2fsck.",
    "",
    "Exit Status:",
    "0, or 1 when something was wrong.",
    (char *) NULL
};

struct builtin tune2fs_struct = {
    "tune2fs", tune2fs_builtin, BUILTIN_ENABLED, tune2fs_doc, "tune2fs [OPTION]... DEVICE", 0
};
