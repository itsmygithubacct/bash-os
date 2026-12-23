/* SPDX-License-Identifier: MIT */
/* mke2fs, mkfs.ext2, mkfs.ext3, mkfs.ext4: make an ext2, ext3 or ext4
   filesystem, as in e2fsprogs 1.47. Written from the manual pages mke2fs(8),
   mke2fs.conf(5) and ext4(5), the description of the format in the kernel's
   documentation, and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <ctype.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/random.h>

#include "bos-gnu-help.h"
#include "ext-fill.h"
#include "ext-make.h"
#include "ext-mounted.h"
#include "ext-open.h"
#include "gnu-longopt.h"
#include "run-apart.h"

static const char *mk_program = "mke2fs", *mk_device;
static int mk_new;                      /* the file is not older than we */
static uint32_t mk_least;               /* the block size is this at least: -b -N */
static int mk_quiet, mk_verbose, mk_dry, mk_force;
static int mk_unsaid;                      /* nobody gave the size of an inode */

/* ---- mke2fs.conf ---- */

struct mk_line { char *section, *part, *name, *value; };        /* [section] part = { name = value } */
static struct mk_line *mk_conf;
static size_t mk_nconf;

static const char mk_builtin[] =
    "[defaults]\nbase_features = sparse_super,large_file,filetype,resize_inode,dir_index,ext_attr\n"
    "default_mntopts = acl,user_xattr\nenable_periodic_fsck = 0\nblocksize = 4096\ninode_size = 256\ninode_ratio = 16384\n"
    "[fs_types]\next3 = {\nfeatures = has_journal\n}\next4 = {\n"
    "features = has_journal,extent,huge_file,flex_bg,metadata_csum,metadata_csum_seed,64bit,dir_nlink,extra_isize,orphan_file\n}\n"
    "small = {\nblocksize = 1024\ninode_ratio = 4096\n}\nfloppy = {\nblocksize = 1024\ninode_ratio = 8192\n}\n"
    "big = {\ninode_ratio = 32768\n}\nhuge = {\ninode_ratio = 65536\n}\n";

static char *
mk_trim (char *s)
{
    char *end;

    while (isspace ((unsigned char) *s))
        s++;
    end = s + strlen (s);
    while (end > s && isspace ((unsigned char) end[-1]))
        *--end = '\0';
    if (*s == '"' && end > s + 1 && end[-1] == '"')
    {
        end[-1] = '\0';
        s++;
    }
    return s;
}

static void
mk_read_conf (void)
{
    const char *path = getenv ("MKE2FS_CONFIG");
    FILE *in = fopen (path ? path : "/etc/mke2fs.conf", "re");
    char *line = NULL, *section = NULL, *part = NULL, *open = NULL;
    size_t size = 0;
    ssize_t n;
    int number = 0, wrong = 0, depth = 0;

    if (in == NULL)
        in = fmemopen ((void *) (uintptr_t) mk_builtin, sizeof mk_builtin - 1, "r");
    while (in && !wrong && (n = getline (&line, &size, in)) >= 0)
    {
        char *s = mk_trim (line), *name, *value;

        number++;
        if (*s == '\0' || *s == '#' || *s == ';')
            continue;
        if (open)
        {   /* NAME = alone: the brace is on the next line */
            if (*s != '{')
                wrong = 17;
            else if (depth++ == 0)
                part = open;
            open = NULL;
            continue;
        }
        if (*s == '[')
        {
            if (strchr (s, ']') == NULL)
                wrong = 14;
            s[strcspn (s, "]")] = '\0';
            section = strdup (s + 1);
            part = NULL;
            depth = 0;
            continue;
        }
        if (section == NULL)
            continue;
        if (*s == '}')
        {
            if (depth == 0)
                wrong = 16;
            else if (--depth == 0)
                part = NULL;
            continue;
        }
        value = strchr (s, '=');
        if (value)
            *value++ = '\0';
        name = mk_trim (s);
        value = value ? mk_trim (value) : NULL;
        if (value == NULL || *name == '\0' || name[strcspn (name, " \t")] || (*value == '{' && value[1]))
        {
            wrong = 15;
            continue;
        }
        if (*value == '\0')
        {
            open = strdup (name);
            continue;
        }
        if (*value == '{')
        {
            if (depth++ == 0)
                part = strdup (name);
            continue;
        }
        if (*value == '"')
        {   /* in quotes, with \n, \t, \b and the like */
            char *to = value;

            for (const char *from = value + 1; *from && *from != '"'; from++)
                if (*from == '\\' && from[1])
                {
                    from++;
                    *to++ = *from == 'n' ? '\n' : *from == 't' ? '\t' : *from == 'b' ? '\b' : *from;
                }
                else
                    *to++ = *from;
            *to = '\0';
        }
        if (depth > 1)
            continue;
        mk_conf = realloc (mk_conf, (mk_nconf + 1) * sizeof *mk_conf);
        if (mk_conf == NULL)
            _exit (1);
        mk_conf[mk_nconf++] = (struct mk_line) { section, part, strdup (name), strdup (value) };
    }
    free (line);
    if (in)
        fclose (in);
    if (wrong)
    {
        fprintf (stderr, "Syntax error in mke2fs config file (%s, line #%d)\n\tUnknown code prof %d\n", path ? path : "/etc/mke2fs.conf", number, wrong);
        _exit (1);
    }
}

/* The value of NAME in PART of SECTION. */
static const char *
mk_find (const char *section, const char *part, const char *name)
{
    for (size_t i = 0; i < mk_nconf; i++)
        if (strcmp (mk_conf[i].section, section) == 0 && mk_conf[i].value && strcmp (mk_conf[i].name, name) == 0
            && (part ? mk_conf[i].part && strcmp (mk_conf[i].part, part) == 0 : mk_conf[i].part == NULL))
            return mk_conf[i].value;
    return NULL;
}

static int
mk_is_type (const char *name)
{
    for (size_t i = 0; i < mk_nconf; i++)
        if (strcmp (mk_conf[i].section, "fs_types") == 0 && mk_conf[i].part && strcmp (mk_conf[i].part, name) == 0)
            return 1;   /* an empty one does not count */
    return 0;
}

static const char *mk_types[32];
static int mk_ntypes;

/* What the file says about NAME for our types; the last one wins. */
static const char *
mk_setting (const char *name)
{
    const char *value = mk_find ("defaults", NULL, name), *v;

    for (int i = 0; i < mk_ntypes; i++)
        if ((v = mk_find ("fs_types", mk_types[i], name)) != NULL)
            value = v;
    return value;
}

static long
mk_number (const char *name, long usual)
{
    const char *v = mk_setting (name);

    return v ? strtol (v, NULL, 0) : usual;
}

static int
mk_truth (const char *name, int usual)
{
    const char *v = mk_setting (name);

    if (v == NULL)
        return usual;
    return strcasecmp (v, "y") == 0 || strcasecmp (v, "yes") == 0 || strcasecmp (v, "true") == 0 || strcasecmp (v, "t") == 0
           || strcmp (v, "1") == 0 || strcasecmp (v, "on") == 0;
}

/* ---- what the user wants ---- */

static struct
{
    uint32_t bs, cluster, ratio, inode_size, group_blocks, inodes, flex, stride, stripe, desc_size;
    int ratio_set, have_inodes, errors, journal, journal_size, fast_size, lazy_journal, state_only, check, revision, packed, backups;
    double reserved;
    int reserved_set;
    uint64_t blocks, resize, location, offset, orphan_size;
    int location_set, discard, prezeroed, test_fs, periodic;
    const char *label, *mounted, *os, *uuid, *type, *usage, *features, *extended, *list, *from, *journal_device, *location_text;
    unsigned root_uid, root_gid, root_perms;
    int root_perms_set, encoding, encoding_flags, encoding_flags_set, quotas, mmp_interval, lazy_tables, no_attributes;
    unsigned char hash_seed[16];
    int have_seed;
} mk;

/* What was said so far must not be lost. */
static int mk_no_orphans;               /* orphan_file was asked for, but there is no journal */
static int mk_type_orphans;             /* the type has it by itself */

static void __attribute__ ((noreturn))
mk_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
mk_usage (void)
{
    fprintf (stderr, "Usage: %s [-c|-l filename] [-b block-size] [-C cluster-size]\n"
             "\t[-i bytes-per-inode] [-I inode-size] [-J journal-options]\n"
             "\t[-G flex-group-size] [-N number-of-inodes] [-d root-directory|tarball]\n"
             "\t[-m reserved-blocks-percentage] [-o creator-os]\n"
             "\t[-g blocks-per-group] [-L volume-label] [-M last-mounted-directory]\n"
             "\t[-O feature[,...]] [-E extended-option[,...]] [-t fs-type]\n"
             "\t[-T usage-type ] [-U UUID] [-e errors_behavior][-z undo_file]\n"
             "\t[-jnqvDFSV] device [blocks-count]\n", mk_program);
    mk_exit (1);
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
mk_die (const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fprintf (stderr, "%s: ", mk_program);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    mk_exit (1);
}

/* The logarithm of N to the base 2. */
static uint32_t
mk_log (uint64_t n)
{
    uint32_t log = 0;

    while (n >>= 1)
        log++;
    return log;
}

/* A number of blocks or bytes with a unit; BS 0: plain bytes. */
static int
mk_size (const char *text, uint32_t bs, uint64_t *to)
{
    char *end;
    unsigned long long n = strtoull (text, &end, 0);
    int shift = 0, unit = 1;

    if (end == text)
        return -1;
    switch (*end)
    {
    case 'T': case 't': shift = 40; end++; break;
    case 'G': case 'g': shift = 30; end++; break;
    case 'M': case 'm': shift = 20; end++; break;
    case 'K': case 'k': shift = 10; end++; break;
    case 's': shift = 9; end++; break;
    default: unit = 0; break;
    }
    if (*end)
        return -1;
    n <<= shift;
    *to = unit && bs ? n / bs : n;
    return 0;
}

static int
mk_parse_uuid (const char *text, unsigned char *to)
{
    int n = 0;

    if (strlen (text) != 36)
        return -1;
    for (int i = 0; i < 36; i++)
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (text[i] != '-')
                return -1;
        }
        else
        {
            const char *digits = "0123456789abcdef", *d = strchr (digits, tolower ((unsigned char) text[i]));

            if (d == NULL)
                return -1;
            if (n % 2 == 0)
                to[n / 2] = (unsigned char) ((d - digits) << 4);
            else
                to[n / 2] |= (unsigned char) (d - digits);
            n++;
        }
    return 0;
}

static void
mk_random (unsigned char *to)
{
    if (getrandom (to, 16, 0) != 16)
        mk_die ("cannot get random numbers");
    to[6] = (unsigned char) ((to[6] & 0x0F) | 0x40);
    to[8] = (unsigned char) ((to[8] & 0x3F) | 0x80);
}

/* ---- features ---- */

static int mk_cluster_given;
static uint32_t mk_compat, mk_incompat, mk_ro;

static const uint32_t mk_ok_compat = FC_HAS_JOURNAL | FC_EXT_ATTR | FC_RESIZE_INODE | FC_DIR_INDEX | FC_SPARSE2 | FC_FAST_COMMIT | 0x800
                                     | FC_ORPHAN_FILE;
static const uint32_t mk_ok_incompat = FI_FILETYPE | FI_JOURNAL_DEV | FI_META_BG | FI_EXTENTS | FI_64BIT | FI_MMP | FI_FLEX_BG
                                       | FI_EA_INODE | FI_CSUM_SEED | FI_LARGE_DIR | FI_INLINE | FI_ENCRYPT | FI_CASEFOLD;
static const uint32_t mk_ok_ro = FR_SPARSE | FR_LARGE_FILE | FR_HUGE_FILE | FR_GDT_CSUM | FR_DIR_NLINK | FR_EXTRA_ISIZE | FR_QUOTA
                                 | FR_BIGALLOC | FR_CSUM | FR_PROJECT | FR_VERITY;

static int
mk_one_feature (const char *name, size_t n, int on)
{
    static const struct { const char *other, *name; } alias[] = { { "extents", "extent" }, { "flex_group", "flex_bg" }, { "sparse_super1", "sparse_super" } };
    static const struct { const struct xf_name *names; uint32_t *to; const uint32_t *ok; } sets[] = {
        { xf_compat_names, &mk_compat, &mk_ok_compat }, { xf_incompat_names, &mk_incompat, &mk_ok_incompat }, { xf_ro_names, &mk_ro, &mk_ok_ro }
    };

    for (size_t i = 0; i < sizeof alias / sizeof *alias; i++)
        if (strlen (alias[i].other) == n && strncasecmp (alias[i].other, name, n) == 0)
        {
            name = alias[i].name;
            n = strlen (name);
            break;
        }
    for (size_t s = 0; s < 3; s++)
        for (const struct xf_name *f = sets[s].names; f->name; f++)
            if (strlen (f->name) == n && strncasecmp (f->name, name, n) == 0)
            {
                if (!(f->bit & *sets[s].ok))
                    return -1;
                if (on)
                    *sets[s].to |= f->bit;
                else
                    *sets[s].to &= ~f->bit;
                return 0;
            }
    return -1;
}

/* Change the features as LIST says; the word that is wrong, or NULL. */
static const char *
mk_features (const char *list)
{
    static char bad[80];

    while (list && *list)
    {
        size_t n = strcspn (list, ", \t");
        const char *word = list;

        list += n + (list[n] == ',');
        list += strspn (list, " \t");
        if (n == 0 && *word != ',')
            continue;
        if (n == 4 && strncasecmp (word, "none", 4) == 0)
        {
            mk_compat = mk_incompat = mk_ro = 0;
            continue;
        }
        if (mk_one_feature (*word == '^' || *word == '-' || *word == '+' ? word + 1 : word,
                            *word == '^' || *word == '-' || *word == '+' ? n - 1 : n, *word != '^' && *word != '-') < 0)
        {
            snprintf (bad, sizeof bad, "%.*s", (int) n, word);
            return bad;
        }
    }
    return NULL;
}

/* ---- options with "name=value,..." ---- */

static void
mk_journal_options (const char *list)
{
    char *copy = strdup (list), *next = copy, *word;
    int bad = 0;

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        char *value = strchr (word, '='), *end;

        if (*word == '\0')
            continue;
        if (value)
            *value++ = '\0';
        if (strcmp (word, "device") == 0 && value && *value)
        {
            const char *tag = blkid_get_devname (NULL, value, NULL);
            mk.journal_device = tag ? tag : value;
        }
        else if ((strcmp (word, "size") == 0 || strcmp (word, "fast_commit_size") == 0) && value && *value)
        {
            long n = strtol (value, &end, 0);

            if (*end || n < 0 || n > INT_MAX)
                bad = 1;
            else if (*word == 's')
                mk.journal_size = (int) n;
            else
                mk.fast_size = (int) n;
        }
        else if (strcmp (word, "location") == 0 && value && *value)
            mk.location_text = value;
        else if (strcmp (word, "v1_superblock") != 0)
            bad = 1;
    }
    if (bad)
    {
        fputs ("\nBad journal options specified.\n\n"
               "Journal options are separated by commas, and may take an argument which\n\tis set off by an equals ('=') sign.\n\n"
               "Valid journal options are:\n\tsize=<journal size in megabytes>\n\tdevice=<journal device>\n\tlocation=<journal location>\n\n"
               "The journal size must be between 1024 and 10240000 filesystem blocks.\n\n", stderr);
        mk_exit (1);
    }
}

static int
mk_extended_one (const char *word, char *value)
{
    char *end = NULL;
    unsigned long n = value ? strtoul (value, &end, 0) : 0;
    int whole = value && *value && *end == '\0';

    if (strcmp (word, "desc-size") == 0 || strcmp (word, "desc_size") == 0)
    {
        if (!(mk_incompat & FI_64BIT))
        {
            fputs ("desc_size requires '-O 64bit'\n", stderr);
            return 1;
        }
        if (!whole || n < 64 || n & (n - 1))
        {
            fprintf (stderr, "Invalid desc_size: '%s'\n", value ? value : "");
            return 1;
        }
        mk.desc_size = (uint32_t) n;
    }
    else if (strcmp (word, "hash_seed") == 0)
    {
        if (value == NULL || mk_parse_uuid (value, mk.hash_seed) < 0)
        {
            fprintf (stderr, "Invalid hash seed: %s\n", value ? value : "");
            return 1;
        }
        mk.have_seed = 1;
    }
    else if (strcmp (word, "offset") == 0)
    {
        if (value == NULL || mk_size (value, 0, &mk.offset) < 0)
        {
            fprintf (stderr, "Invalid offset: %s\n", value ? value : "");
            return 1;
        }
    }
    else if (strcmp (word, "mmp_update_interval") == 0)
    {
        if (!whole)
        {
            fprintf (stderr, "Invalid mmp_update_interval: %s\n", value ? value : "");
            return 1;
        }
        mk.mmp_interval = (int) n;
    }
    else if (strcmp (word, "no_copy_xattrs") == 0)
        mk.no_attributes = 1;
    else if (strcmp (word, "num_backup_sb") == 0)
    {
        if (!whole || n > 2)
        {
            fprintf (stderr, "Invalid # of backup superblocks: %s\n", value ? value : "");
            return 1;
        }
        mk.backups = (int) n;
    }
    else if (strcmp (word, "packed_meta_blocks") == 0)
        mk.packed = value ? n != 0 : 1;
    else if (strcmp (word, "stride") == 0 || strcmp (word, "stripe-width") == 0 || strcmp (word, "stripe_width") == 0)
    {
        if (!whole)
        {
            fprintf (stderr, strcmp (word, "stride") == 0 ? "Invalid stride parameter: %s\n" : "Invalid stripe-width parameter: %s\n", value ? value : "");
            return 1;
        }
        *(strcmp (word, "stride") == 0 ? &mk.stride : &mk.stripe) = (uint32_t) n;
    }
    else if (strcmp (word, "resize") == 0)
    {
        if (value == NULL || mk_size (value, mk.bs, &mk.resize) < 0 || mk.resize == 0)
        {
            fprintf (stderr, "Invalid resize parameter: %s\n", value ? value : "");
            return 1;
        }
        if (mk.resize <= mk.blocks)
        {
            fputs ("The resize maximum must be greater than the filesystem size.\n", stderr);
            return 1;
        }
    }
    else if (strcmp (word, "test_fs") == 0)
        mk.test_fs = 1;
    else if (strcmp (word, "lazy_itable_init") == 0)
        mk.lazy_tables = value ? n != 0 : 1;
    else if (strcmp (word, "lazy_journal_init") == 0)
        mk.lazy_journal = value ? n != 0 : 1;
    else if (strcmp (word, "root_owner") == 0)
    {
        if (value)
        {
            char *second;
            unsigned long uid = strtoul (value, &second, 0), gid = *second == ':' ? strtoul (second + 1, &end, 0) : 0;

            if (*second != ':' || second == value || *end || end == second + 1)
            {
                fprintf (stderr, "Invalid root_owner: '%s'\n", value);
                return 1;
            }
            mk.root_uid = (unsigned) uid;
            mk.root_gid = (unsigned) gid;
        }
        else
        {
            mk.root_uid = (unsigned) getuid ();
            mk.root_gid = (unsigned) getgid ();
        }
    }
    else if (strcmp (word, "root_perms") == 0)
    {
        if (value)
        {
            mk.root_perms = (unsigned) strtoul (value, NULL, 8);
            mk.root_perms_set = 1;
        }
    }
    else if (strcmp (word, "discard") == 0)
        mk.discard = 1;
    else if (strcmp (word, "nodiscard") == 0)
        mk.discard = 0;
    else if (strcmp (word, "quotatype") == 0 && value)
    {
        mk.quotas = 0;
        for (const char *p = value; *p;)
        {
            size_t k = strcspn (p, ":");

            if (strncmp (p, "usrquota", 8) == 0 && k == 8)
                mk.quotas |= 1;
            else if (strncmp (p, "grpquota", 8) == 0 && k == 8)
                mk.quotas |= 2;
            else if (strncmp (p, "prjquota", 8) == 0 && k == 8)
                mk.quotas |= 4;
            else
            {
                fprintf (stderr, "Failed to parse quota type at %s", p);
                return 2;
            }
            p += k + (p[k] == ':');
        }
    }
    else if (strcmp (word, "encoding") == 0)
    {
        if (value && strcasecmp (value, "utf8") && strcasecmp (value, "utf8-12.1"))
        {
            fprintf (stderr, "Invalid encoding: %s", value);
            return 1;
        }
        mk.encoding = 1;
        mk_incompat |= FI_CASEFOLD;
    }
    else if (strcmp (word, "encoding_flags") == 0)
    {
        mk.encoding_flags_set = 1;
        mk.encoding_flags = value && strcmp (value, "strict") == 0 ? 1 : value && strcmp (value, "no_compat_fallback") == 0 ? 2 : 0;
    }
    else if (strcmp (word, "revision") == 0)
    {
        if (n == 0)
            mk_die ("filesystems of revision 0 are not made here");
        mk.revision = (int) n;
    }
    else if (strcmp (word, "assume_storage_prezeroed") == 0)
        mk.prezeroed = value ? n != 0 : 1;
    else if (strcmp (word, "orphan_file_size") == 0)
    {
        if (value == NULL || mk_size (value, mk.bs, &mk.orphan_size) < 0)
        {
            fprintf (stderr, "Invalid size of orphan file %s\n", value ? value : "");
            return 1;
        }
    }
    else
        return -1;
    return 0;
}

static void
mk_extended (const char *list)
{
    char *copy = strdup (list), *next = copy, *word;
    char bad[200] = "";
    int wrong = 0;

    while (copy && (word = strsep (&next, ",")) != NULL)
    {
        char *value = strchr (word, '=');
        int r;

        if (value)
            *value++ = '\0';
        r = mk_extended_one (word, value);
        if (r)
        {
            wrong = 1;
            if (r != 1)
                snprintf (bad, sizeof bad, "%s", word);
        }
    }
    if (wrong)
    {
        fprintf (stderr, "\nBad option(s) specified: %s\n\n"
                 "Extended options are separated by commas, and may take an argument which\n\tis set off by an equals ('=') sign.\n\n"
                 "Valid extended options are:\n\tmmp_update_interval=<interval>\n\tnum_backup_sb=<0|1|2>\n"
                 "\tstride=<RAID per-disk data chunk in blocks>\n\tstripe-width=<RAID stride * data disks in blocks>\n"
                 "\toffset=<offset to create the file system>\n\tresize=<resize maximum size in blocks>\n"
                 "\tpacked_meta_blocks=<0 to disable, 1 to enable>\n\tlazy_itable_init=<0 to disable, 1 to enable>\n"
                 "\tlazy_journal_init=<0 to disable, 1 to enable>\n\troot_owner=<uid of root dir>:<gid of root dir>\n"
                 "\troot_perms=<octal root directory permissions>\n\ttest_fs\n\tdiscard\n\tnodiscard\n\trevision=<revision>\n"
                 "\tencoding=<encoding>\n\tencoding_flags=<flags>\n\tquotatype=<quota type(s) to be enabled>\n"
                 "\tassume_storage_prezeroed=<0 to disable, 1 to enable>\n\n", bad);
        mk_exit (1);
    }
    if (mk.stride && mk.stripe && mk.stripe % mk.stride)
        fprintf (stderr, "\nWarning: RAID stripe-width %u not an even multiple of stride %u.\n\n", mk.stripe, mk.stride);
}

/* ---- the size and shape ---- */

static struct xf mk_fs;
static struct xw mk_w;

static uint64_t mk_reserved_from;       /* the size the reserved blocks are a part of */

/* Fill the superblock and work out groups and inodes. NULL or what is wrong. */
static const char *
mk_shape (void)
{
    struct xf *x = &mk_fs;
    unsigned char *sb = x->sb;
    uint64_t blocks = mk.blocks, rem, want;
    uint32_t cluster = mk_ro & FR_BIGALLOC ? mk.cluster : mk.bs, per_block = mk.bs / mk.inode_size, group_inodes, first;
    const char *wrong;
    uint32_t group_blocks = mk.group_blocks;

    x->ratio = cluster / mk.bs;
    first = mk.bs == 1024 && x->ratio == 1 ? 1 : 0;
    if (group_blocks)                   /* -g counts clusters */
        group_blocks *= x->ratio;
    else
        group_blocks = (mk.bs * 8 < 65528u ? mk.bs * 8 : 65528u) * x->ratio;
    mk_reserved_from = blocks;
again:
    memset (sb, 0, sizeof x->sb);
    xf_p16 (sb + SB_MAGIC, 0xEF53);
    xf_p32 (sb + SB_REV, 1);
    xf_p32 (sb + SB_COMPAT, mk_compat);
    xf_p32 (sb + SB_INCOMPAT, mk_incompat);
    xf_p32 (sb + SB_RO_COMPAT, mk_ro);
    xf_p32 (sb + SB_FIRST_INODE, 11);
    xf_p16 (sb + SB_INODE_SIZE, mk.inode_size);
    xf_p32 (sb + SB_FIRST_BLOCK, first);
    xf_p32 (sb + SB_LOG_BLOCK, mk_log (mk.bs) - 10);
    xf_p32 (sb + SB_LOG_CLUSTER, mk_log (cluster) - 10);
    if (blocks <= first)
        return "Not enough space to build proposed filesystem";
    x->groups = (uint32_t) ((blocks - first + group_blocks - 1) / group_blocks);
    xf_p32 (sb + SB_BLOCKS, (uint32_t) blocks);
    if (mk_incompat & FI_64BIT)
    {
        xf_p32 (sb + SB_BLOCKS_HI, (uint32_t) (blocks >> 32));
        xf_p16 (sb + SB_DESC_SIZE, mk.desc_size ? mk.desc_size : 64);
    }
    want = mk.inodes;
    if (want < 12)
        want = 12;
    group_inodes = (uint32_t) ((want + x->groups - 1) / x->groups);
    if (group_inodes > mk.bs * 8)
    {
        if (group_blocks >= 256 && !mk.group_blocks)
        {
            group_blocks -= 8 * x->ratio;
            blocks = mk.blocks;
            goto again;
        }
        return "Too many inodes specified";
    }
    group_inodes = (group_inodes + per_block - 1) / per_block * per_block;
    if (group_inodes > mk.bs * 8)
        group_inodes = mk.bs * 8;
    if (group_inodes > 65536 - per_block)       /* the counters have 16 bits */
        group_inodes = 65536 - per_block;
    group_inodes &= ~7u;
    while (group_inodes < 8 || (uint64_t) group_inodes * x->groups < 12)
        group_inodes += per_block > 8 ? per_block : 8;
    xf_p32 (sb + SB_GROUP_BLOCKS, group_blocks);
    xf_p32 (sb + SB_GROUP_CLUSTERS, group_blocks / x->ratio);
    xf_p32 (sb + SB_GROUP_INODES, group_inodes);
    xf_p32 (sb + SB_INODES, group_inodes * x->groups);
    if ((uint64_t) group_inodes * x->groups > UINT32_MAX)
        return "Too many inodes specified";
    if (mk.backups >= 0 && mk_compat & FC_SPARSE2)
    {
        if (mk.backups > 0 && x->groups > 1)
            xf_p32 (sb + SB_BACKUP_GROUPS, 1);
        if (mk.backups > 1 && x->groups > 2)
            xf_p32 (sb + SB_BACKUP_GROUPS + 4, x->groups - 1);
    }
    if (mk_incompat & FI_CSUM_SEED)
        xf_p32 (sb + SB_CSUM_SEED, 0);
    wrong = xf_understand (x, 0);
    if (wrong)
        return wrong;
    if (mk_compat & FC_RESIZE_INODE)
    {
        uint64_t most = mk.resize, table = 0;

        for (int turn = 0; turn < 2 && table == 0; turn++)
        {
            if (turn || most == 0)
                most = blocks > UINT32_MAX / 1024 ? UINT32_MAX : blocks * 1024;
            if (most > UINT32_MAX)
                most = UINT32_MAX;
            table = ((most - first + group_blocks - 1) / group_blocks * x->desc_size + x->bs - 1) / x->bs;
            table = table > x->desc_blocks ? table - x->desc_blocks : 0;
        }
        if (table > x->bs / 4)
            table = x->bs / 4;
        xf_p16 (sb + SB_RESERVED_GDT, (uint32_t) table);
    }
    /* Descriptors that would fill most of a group are spread instead. */
    if (!(mk_incompat & FI_META_BG) && x->desc_blocks + xf_g16 (sb + SB_RESERVED_GDT) > group_blocks * 3 / 4)
    {
        mk_compat &= ~(uint32_t) FC_RESIZE_INODE;
        mk_incompat |= FI_META_BG;
        goto again;
    }
    /* A last group that has no room for its own tables is left out. */
    rem = (blocks - first) % group_blocks;
    if (rem)
    {
        uint64_t super, old, single, over;
        uint32_t count;
        int has = xf_group_heads (x, x->groups - 1, &super, &old, &single, &count);

        over = 2 + (uint64_t) x->table_blocks + (uint64_t) has + count + (single != 0);
        if (x->groups == 1 && rem < over + 50)
            return "Not enough space to build proposed filesystem";
        if (x->groups > 1 && rem < over + 50)
        {
            blocks -= rem;
            mk_reserved_from = blocks;
            goto again;
        }
    }
    mk.blocks = blocks;
    return NULL;
}

/* Bitmaps and tables are placed by blocks, also when the filesystem counts
   in clusters: one bit for each block that is taken. */
static unsigned char *mk_taken;

static void
mk_take (uint64_t block, uint64_t n)
{
    for (uint64_t i = block; i < block + n && i < mk_fs.blocks; i++)
        mk_taken[i >> 3] |= (unsigned char) (1u << (i & 7));
    xw_mark_run (&mk_w, block, n, 1);
}

/* The first run of N free blocks from *AT on; the place behind it goes to *AT. */
static uint64_t
mk_place (uint64_t *at, uint64_t n)
{
    uint64_t run = 0, end = mk_fs.blocks;

    for (int turn = 0; turn < 2; turn++, run = 0)
        for (uint64_t i = turn ? mk_fs.first : *at; i < end; i++)
            if (mk_taken[i >> 3] >> (i & 7) & 1)
                run = 0;
            else if (++run == n)
            {
                mk_take (i + 1 - n, n);
                *at = i + 1;
                return i + 1 - n;
            }
    mk_die ("Could not allocate block in ext2 filesystem while trying to allocate filesystem tables");
}

/* Give every group its bitmaps and its table of inodes. */
static void
mk_tables (void)
{
    struct xf *x = &mk_fs;
    uint32_t flex = x->incompat & FI_FLEX_BG && x->sb[SB_LOG_FLEX] ? 1u << x->sb[SB_LOG_FLEX] : 1;

    for (uint32_t g = 0; g < x->groups; g += flex)
    {
        uint32_t n = x->groups - g < flex ? x->groups - g : flex;
        uint64_t at = xf_group_first (x, g);

        if (flex == 1 && mk.stride)
        {   /* spread the bitmaps over the disks of the array */
            uint64_t last = xf_group_last (x, g);

            xw_set_block (x, g, GD_TABLE, mk_place (&at, x->table_blocks));
            if (at <= last)
                at += (uint64_t) mk.stride * g % (last - at + 1);
            xw_set_block (x, g, GD_BLOCK_MAP, mk_place (&at, 1));
            xw_set_block (x, g, GD_INODE_MAP, mk_place (&at, 1));
            continue;
        }
        for (uint32_t i = 0; i < n; i++)
            xw_set_block (x, g + i, GD_BLOCK_MAP, mk_place (&at, 1));
        if (n == 1)                     /* room for groups that may come */
            at += flex - 1;
        for (uint32_t i = 0; i < n; i++)
            xw_set_block (x, g + i, GD_INODE_MAP, mk_place (&at, 1));
        if (n == 1)
            at += flex - 1;
        for (uint32_t i = 0; i < n; i++)
            xw_set_block (x, g + i, GD_TABLE, mk_place (&at, x->table_blocks));
    }
}

/* Set up memory for the groups: what is in use before any file. */
static void
mk_groups (void)
{
    struct xf *x = &mk_fs;

    x->gdt = xf_alloc ((size_t) x->desc_blocks * x->bs);
    mk_taken = xf_alloc ((size_t) (x->blocks / 8 + 1));
    xw_init (&mk_w, x);
    for (uint32_t g = 0; g < x->groups; g++)
    {
        uint64_t first = xf_group_first (x, g), last = xf_group_last (x, g), super, old, single;
        uint32_t count, clusters = (uint32_t) ((last - first) / x->ratio + 1);

        xw_set_count (x, g, GD_FREE_BLOCKS, clusters);
        xw_set_count (x, g, GD_FREE_INODES, x->group_inodes);
        mk_w.block_maps[g] = xf_alloc (x->bs);
        if (clusters < x->bs * 8)
            xf_set_bits (mk_w.block_maps[g], clusters, x->bs * 8 - clusters);
        mk_w.inode_maps[g] = xf_alloc (x->bs);
        xw_set_free_blocks (x, xw_free_blocks (x) + (uint64_t) clusters * x->ratio);
        xf_group_heads (x, g, &super, &old, &single, &count);
        if (g == 0 && x->first == 0)
            mk_take (0, 1);
        if (super)
            mk_take (super, 1);
        mk_take (old, count);
        if (single)
            mk_take (single, 1);
        mk_w.changed[g] = 3;
    }
    xf_p32 (x->sb + SB_FREE_INODES, x->inodes);
}

/* ---- the contents ---- */

static void
mk_directory (uint32_t number, uint32_t parent, unsigned mode, unsigned links, uint32_t blocks, const char *name, uint32_t child)
{
    struct xf *x = &mk_fs;
    unsigned char *inode = xw_new_inode (&mk_w, 040000 | mode, links), *block = xf_alloc (x->bs);
    struct xw_runs runs = { 0 };
    size_t room = xw_dir_room (x), at = 24;
    uint64_t taken = blocks, goal = xp_goal (x, number);

    xw_mark_inode (&mk_w, number, 1, 1);
    if (number == 2)
    {
        xf_p16 (inode + 2, mk.root_uid);
        xf_p16 (inode + 120, mk.root_uid >> 16);
        xf_p16 (inode + 24, mk.root_gid);
        xf_p16 (inode + 122, mk.root_gid >> 16);
    }
    if (x->incompat & FI_EXTENTS)
    {
        xw_take_runs (&mk_w, &runs, goal, blocks);
        taken = (blocks + x->ratio - 1) / x->ratio * x->ratio + xw_map_extents (&mk_w, number, inode, &runs, goal);
    }
    else
    {
        struct xw_map map;

        xw_map_begin (&map, &mk_w, inode, goal);
        for (uint32_t i = 0; i < blocks; i++)
            xw_add_run (&runs, i, xw_map_add (&map), 1);
        xw_map_end (&map);
        taken += map.mapped;
    }
    xw_entry (x, block, number, 12, ".", 2);
    xw_entry (x, block + 12, parent, name || x->incompat & FI_INLINE ? 12 : room - 12, "..", 2);
    if (!name && x->incompat & FI_INLINE)
    {
        xf_p16 (block + 28, room - 24);
        if (x->inode_size > 128)
            xf_p32 (inode + 160, 0xEA020000);
    }
    if (name)
        xw_entry (x, block + at, child, room - at, name, 2);
    for (size_t i = 0; i < runs.n && !mk_w.error; i++)
        for (uint32_t k = 0; k < runs.run[i].count; k++)
        {
            xw_dir_csum (x, number, inode, block);
            xw_block (&mk_w, runs.run[i].at + k, block);
            memset (block, 0, x->bs);
            xf_p16 (block + 4, room > 65535 ? 0 : (uint32_t) room);
        }
    xw_set_size (inode, (uint64_t) blocks * x->bs);
    xw_set_blocks (x, inode, taken);
    xw_put_inode (&mk_w, number, inode);
    free (inode);
    free (block);
    free (runs.run);
}

/* ---- what the user sees ---- */

static void
mk_progress (const char *title, uint64_t most, int spaces)
{
    int width = 1;

    if (mk_quiet)
        return;
    for (uint64_t n = most; n >= 10; n /= 10)
        width++;
    printf ("%s%*d/%llu", title, width, 0, (unsigned long long) most);
    for (int i = 0; i < 2 * width + 1; i++)
        putchar ('\b');
    printf ("%*s", 2 * width + 1, "");
    for (int i = 0; i < 2 * width + 1; i++)
        putchar ('\b');
    printf ("done%*s\n", spaces, "");
}

static void
mk_say_shape (void)
{
    const struct xf *x = &mk_fs;
    char uuid[40];
    int column = 0, first = 1;

    if (mk_quiet)
        return;
    if (mk_verbose)
    {
        static const char *const systems[] = { "Linux", "Hurd", "Masix", "FreeBSD", "Lites" };

        printf ("Filesystem label=%.16s\n", (const char *) x->sb + SB_LABEL);
        printf ("OS type: %s\n", xf_g32 (x->sb + SB_OS) < 5 ? systems[xf_g32 (x->sb + SB_OS)] : "(unknown os)");
        printf ("Block size=%u (log=%u)\n", x->bs, xf_g32 (x->sb + SB_LOG_BLOCK));
        printf (x->ro_compat & FR_BIGALLOC ? "Cluster size=%u (log=%u)\n" : "Fragment size=%u (log=%u)\n", x->cluster, xf_g32 (x->sb + SB_LOG_CLUSTER));
        printf ("Stride=%u blocks, Stripe width=%u blocks\n", mk.stride, mk.stripe);
        printf ("%u inodes, %llu blocks\n", x->inodes, (unsigned long long) x->blocks);
        printf ("%llu blocks (%2.2f%%) reserved for the super user\n",
                (unsigned long long) (xf_g32 (x->sb + SB_RESERVED) | (uint64_t) xf_g32 (x->sb + SB_RESERVED_HI) << 32),
                100.0 * (double) xf_g32 (x->sb + SB_RESERVED) / (double) x->blocks);
        printf ("First data block=%u\n", x->first);
        if (xf_g16 (x->sb + SB_RESERVED_GDT))
            printf ("Maximum filesystem blocks=%lu\n", (unsigned long) (x->desc_blocks + xf_g16 (x->sb + SB_RESERVED_GDT)) * (x->bs / x->desc_size) * x->group_blocks);
        printf ("%u block group%s\n", x->groups, x->groups > 1 ? "s" : "");
        printf (x->ro_compat & FR_BIGALLOC ? "%u blocks per group, %u clusters per group\n" : "%u blocks per group, %u fragments per group\n", x->group_blocks, x->group_clusters);
        printf ("%u inodes per group\n", x->group_inodes);
    }
    else
        printf ("Creating filesystem with %llu %uk blocks and %u inodes\n", (unsigned long long) x->blocks, x->bs / 1024, x->inodes);
    if (x->groups > 1)
    {
        if (!xf_is_zero (x->sb + SB_UUID, 16))
            printf ("Filesystem UUID: %s\n", xf_uuid (x->sb + SB_UUID, uuid));
        printf ("Superblock backups stored on blocks: ");
        for (uint32_t g = 1; g < x->groups; g++)
            if (xf_has_super (x, g))
            {
                char text[24];
                int n = snprintf (text, sizeof text, "%llu", (unsigned long long) xf_group_first (x, g));

                if (!first)
                    column += printf (", ");
                if (first || column + n > 78)
                {
                    printf ("\n\t");
                    column = 8;
                }
                column += printf ("%s", text);
                first = 0;
            }
        putchar ('\n');
    }
    putchar ('\n');
    fflush (stdout);
}

/* ---- the device ---- */

static uint64_t
mk_device_size (int fd)
{
    struct stat st;
    uint64_t size = 0;

    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode))
        return (uint64_t) st.st_size;
    if (ioctl (fd, BLKGETSIZE64, &size) < 0)
        size = 0;
    return size;
}

static void
mk_ask (void)
{
    char answer[80] = "";

    fputs ("Proceed anyway? (y,N) ", stdout);
    fflush (stdout);
    if (fgets (answer, sizeof answer, stdin) == NULL || (*answer != 'y' && *answer != 'Y'))
    {
        putchar ('\n');
        fflush (stdout);
        mk_exit (1);
    }
}

static void
mk_check_device (const char *name)
{
    char where[256];
    int use;

    use = xm_use (name, where, sizeof where);
    if (use & XM_MOUNTED)
        fprintf (stderr, "%s is mounted; ", name);
    else if (use & XM_BUSY)
        fprintf (stderr, "%s is apparently in use by the system; ", name);
    else
        return;
    if (mk_force > 1)
    {
        fprintf (stderr, use & XM_MOUNTED ? "%s forced anyway.  Hope /etc/mtab is incorrect.\n" : "%s forced anyway.\n", mk_program);
        return;
    }
    fprintf (stderr, "will not make a %s here!\n", "filesystem");
    mk_exit (1);
}

/* Zeros where other programs leave their marks: in the first blocks, and in the
   last 64 KiB, where a GPT has its copy. Otherwise the old name of a filesystem
   or a partition table would still be found beside the new filesystem. */
static void
mk_wipe (int fd, uint64_t from, uint64_t size)
{
    uint64_t start = mk.bs > 4096 ? mk.bs : 4096, end = 65536;
    unsigned char *none = xf_alloc (end);
    int r;

    start = start < size ? start : size;
    end = end < size ? end : size;
    r = xf_pwrite (fd, none, start, from);
    if (r == 0)
        r = xf_pwrite (fd, none, end, from + size - end);
    free (none);
    if (r)
        mk_die ("%s while clearing the old contents", strerror (r));
}

/* The number of the system that -o names; -1 when it is unknown. */
static int
mk_os (void)
{
    static const char *const systems[] = { "Linux", "GNU/Hurd", " ", "FreeBSD", "Lites", NULL };

    if (mk.os == NULL)
        return 0;
    for (int i = 0; systems[i]; i++)
        if (strcasecmp (mk.os, systems[i]) == 0)
            return i;
    if (isdigit ((unsigned char) *mk.os))
        return atoi (mk.os);
    return strcasecmp (mk.os, "hurd") == 0 || strcasecmp (mk.os, "GNU") == 0 ? 1 : -1;
}

/* Whether -d names a directory. */
static int
mk_source (void)
{
    struct stat st;

    if (stat (mk.from, &st) < 0)
    {
        int error = errno;

        fprintf (stderr, "populate_fs2: %s while calling stat\n%s: %s while populating file system\n", strerror (error), mk_program, strerror (error));
        return -1;
    }
    if (!S_ISDIR (st.st_mode))
    {
        fprintf (stderr, "%s: only directories can be copied, no archives\n", mk_program);
        return -1;
    }
    return 0;
}

/* What cannot be done, or is written wrong, is refused before the old contents
   are gone. */
static void
mk_refuse (void)
{
    unsigned char uuid[16];
    struct stat st;

    if (mk.uuid && strcasecmp (mk.uuid, "random") && strcasecmp (mk.uuid, "time") && strcasecmp (mk.uuid, "null")
        && strcasecmp (mk.uuid, "clear") && mk_parse_uuid (mk.uuid, uuid) < 0)
    {
        fflush (stdout);
        fprintf (stderr, "%s: could not parse UUID: %s\n\n", mk_device, mk.uuid);
        mk_exit (1);
    }
    if (mk.os && mk_os () < 0)
        mk_die ("unknown os - %s", mk.os);
    if (mk_dry || mk_incompat & FI_JOURNAL_DEV)
        return;
    if (mk_no_orphans)
        mk_die ("cannot set orphan_file feature without a journal.");
    if (mk.list)
    {
        FILE *in = fopen (mk.list, "re");

        if (in == NULL)
        {
            fflush (stdout);
            fprintf (stderr, "read_bad_blocks_file: %s while trying to open %s\n", strerror (errno), mk.list);
            mk_exit (1);
        }
        fclose (in);
    }
    if (mk.from && mk_source () < 0)
        mk_exit (1);
    if (mk.journal_device)
    {
        if (stat (mk.journal_device, &st) < 0)
            mk_exit (1);
        if (!S_ISBLK (st.st_mode))
        {
            printf ("%s is not a block special device.\n", mk.journal_device);
            if (!mk_force)
                mk_ask ();
        }
        mk_die (S_ISBLK (st.st_mode) ? "external journals cannot be attached here\n\twhile trying to add journal to device %s"
                : "Supplied journal device not a block device \n\twhile trying to add journal to device %s", mk.journal_device);
    }
}

/* Make the whole range read as zeros; 0 when that is certain. */
static int
mk_clear (int fd, uint64_t from, uint64_t size)
{
    struct stat st;
    uint64_t range[2] = { from, size };

    if (fstat (fd, &st) < 0)
        return -1;
    if (S_ISREG (st.st_mode))
        return fallocate (fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t) from, (off_t) size);
    if (S_ISBLK (st.st_mode))
    {
        ioctl (fd, BLKDISCARD, range);
        return -1;                      /* old contents may still be read */
    }
    return -1;
}

static void
mk_zero (uint64_t block, uint64_t n)
{
    unsigned char *none = xf_alloc (mk_fs.bs);

    for (uint64_t i = 0; i < n && !mk_w.error; i++)
        xw_block (&mk_w, block + i, none);
    free (none);
}

/* ---- the program ---- */

static void
mk_warn_type (const char *type)
{
    if (!mk_is_type (type))
        fprintf (stderr, "\nWarning: the fs_type %s is not defined in mke2fs.conf\n\n", type);
}

static const char *mk_size_type = "";    /* "small" and the like */

static void
mk_choose_types (void)
{
    static char usage[300];
    uint64_t size = mk.blocks * (uint64_t) (mk.bs ? mk.bs : 1024) / 1048576;
    const char *type = mk.type, *by_size;

    by_size = size < 3 ? "floppy" : size < 512 ? "small" : size < 4 * 1048576ull ? "default" : size < 16 * 1048576ull ? "big" : "huge";
    mk_size_type = by_size;
    if (mk.features && strstr (mk.features, "journal_dev"))
    {
        if (strcmp (by_size, "default"))
            mk_warn_type (by_size);
        mk_types[mk_ntypes++] = "journal";
        return;
    }
    if (type == NULL)
        type = mk.journal ? "ext3" : "ext2";
    if (!mk_is_type (type) && strcmp (type, "ext2"))
    {
        printf ("\nYour mke2fs.conf file does not define the %s filesystem type.\n", type);
        if (strncmp (type, "ext3", 4) == 0 || strncmp (type, "ext4", 4) == 0)
            printf ("You probably need to install an updated mke2fs.conf file.\n\n");
        printf ("Aborting...\n");
        fflush (stdout);
        mk_exit (1);
    }
    mk_types[mk_ntypes++] = type;
    if (mk.usage == NULL)
    {
        if (strcmp (by_size, "default"))
        {
            mk_warn_type (by_size);
            mk_types[mk_ntypes++] = by_size;
        }
        if (mk_os () == 1)
            mk_types[mk_ntypes++] = "hurd";
        return;
    }
    snprintf (usage, sizeof usage, "%s", mk.usage);
    for (char *word = strtok (usage, ", \t"); word && mk_ntypes < 30; word = strtok (NULL, ", \t"))
    {
        if (!mk_is_type (word) && strcmp (word, "default"))
            fprintf (stderr, "\nWarning: the fs_type %s is not defined in mke2fs.conf\n\n", word);
        mk_types[mk_ntypes++] = word;
    }
    if (mk_os () == 1)
        mk_types[mk_ntypes++] = "hurd";
}



/* Whether -O asks for the feature NAME. */
static int
mk_named (const char *name)
{
    size_t n = strlen (name);

    for (const char *p = mk.features; p && *p; p += strcspn (p, ", "), p += strspn (p, ", "))
        if (strcspn (p, ", ") == n && strncasecmp (p, name, n) == 0)
            return 1;
    return 0;
}

/* Whether the features fit together. */
static void
mk_check_features (void)
{
    if (mk_incompat & FI_JOURNAL_DEV)
    {
        mk_compat = mk_ro = 0;
        mk_incompat = FI_JOURNAL_DEV;
        return;
    }
    if (mk_ro & FR_BIGALLOC && !(mk_incompat & FI_EXTENTS))
        mk_die ("Can't support bigalloc feature without extents feature");
    if (mk_cluster_given && !(mk_ro & FR_BIGALLOC))
        mk_die ("specifying a cluster size requires the bigalloc feature");
    if (mk_ro & FR_VERITY && !(mk_incompat & FI_EXTENTS))
    {
        puts ("Extents MUST be enabled for fs-verity support.  Pass -O extents to rectify.");
        fflush (stdout);
        mk_exit (1);
    }
    if (mk.group_blocks && (mk.group_blocks < 256 || mk.group_blocks > mk.bs * 8))
        mk_die ("blocks per group count out of range");
    if (mk_incompat & FI_META_BG && mk_compat & FC_RESIZE_INODE)
    {
        fputs ("The resize_inode and meta_bg features are not compatible.\nThey can not be both enabled simultaneously.\n", stderr);
        mk_exit (1);
    }
    if (mk_incompat & FI_64BIT && !(mk_incompat & FI_EXTENTS))
    {
        puts ("Extents MUST be enabled for a 64-bit filesystem.  Pass -O extents to rectify.");
        fflush (stdout);
        mk_exit (1);
    }
    if (mk_ro & FR_CSUM)
    {
        mk_ro &= ~(uint32_t) FR_GDT_CSUM;
        if (!mk_quiet && !(mk_incompat & FI_EXTENTS))
            puts ("Extents are not enabled.  The file extent tree can be checksummed, whereas block maps cannot.  Not enabling extents reduces the coverage of metadata checksumming.  Pass -O extents to rectify.");
        if (!mk_quiet && !(mk_incompat & FI_64BIT))
            puts ("64-bit filesystem support is not enabled.  The larger fields afforded by this feature enable full-strength checksumming.  Pass -O 64bit to rectify.");
    }
    if (mk_incompat & FI_CSUM_SEED && !(mk_ro & FR_CSUM) && mk_named ("metadata_csum_seed") && !mk_named ("^metadata_csum"))
    {
        puts ("The metadata_csum_seed feature requires the metadata_csum feature.");
        fflush (stdout);
        mk_exit (1);
    }
    if (mk_incompat & FI_INLINE && mk.inode_size == 128 && !mk_unsaid)
        mk_die ("128 byte inodes are too small for inline data; specify larger size");
    if (mk_ro & FR_PROJECT && mk.inode_size == 128 && !mk_unsaid)
        mk_die ("128 byte inodes are too small for project quota");
    if (mk_incompat & FI_CSUM_SEED && !(mk_ro & FR_CSUM))
        mk_incompat &= ~(uint32_t) FI_CSUM_SEED;
    if (mk_compat & FC_ORPHAN_FILE && !(mk_compat & FC_HAS_JOURNAL) && mk_named ("orphan_file") && !mk_type_orphans)
        mk_no_orphans = 1;
    if (!(mk_compat & FC_HAS_JOURNAL))
        mk_compat &= ~(uint32_t) FC_ORPHAN_FILE;
    if (mk_compat & FC_RESIZE_INODE && !(mk_ro & FR_SPARSE))
        mk_die ("reserved online resize blocks not supported on non-sparse filesystem");
}

static void
mk_finish_super (void)
{
    struct xf *x = &mk_fs;
    unsigned char *sb = x->sb;
    const char *options = mk_setting ("default_mntopts"), *hash = mk_setting ("hash_alg");
    double percent = mk.reserved;
    uint64_t reserved;
    unsigned spread = 0;

    if (!mk.reserved_set)
    {
        const char *v = mk_setting ("reserved_ratio");
        char *end = NULL;

        percent = v ? strtod (v, &end) : 5.0;
        if (v && (end == v || *end))
            percent = 5.0;
    }
    reserved = (uint64_t) (percent * (double) mk_reserved_from / 100.0);
    xf_p32 (sb + SB_RESERVED, (uint32_t) reserved);
    if (x->incompat & FI_64BIT)
        xf_p32 (sb + SB_RESERVED_HI, (uint32_t) (reserved >> 32));
    for (int at = SB_CREATED; at; at = at == SB_CREATED ? SB_LASTCHECK : at == SB_LASTCHECK ? SB_WTIME : 0)
        xf_p32 (sb + at, (uint32_t) mk_w.now);
    sb[SB_CREATED_HI] = sb[SB_LASTCHECK_HI] = sb[SB_WTIME_HI] = (unsigned char) ((uint64_t) mk_w.now >> 32);
    xf_p16 (sb + SB_MAX_MOUNTS, 0xFFFF);
    if (mk_truth ("enable_periodic_fsck", 0))
    {
        xf_p32 (sb + SB_INTERVAL, 180 * 86400);
        for (int i = 0; i < 16; i++)
            spread += sb[SB_UUID + i];
        xf_p16 (sb + SB_MAX_MOUNTS, 20 + spread % 20);
    }
    xf_p16 (sb + SB_STATE, 1);
    xf_p16 (sb + SB_ERRORS, (uint32_t) (mk.errors ? mk.errors : 1));
    sb[SB_HASH] = hash && strcmp (hash, "legacy") == 0 ? 0 : hash && strcmp (hash, "tea") == 0 ? 2 : 1;
    memcpy (sb + SB_HASH_SEED, mk.hash_seed, 16);
    xf_p32 (sb + SB_FLAGS, (((char) -1 < 0) ? 1u : 2u) | (mk.test_fs ? 4u : 0));
    if (x->inode_size > 128)
    {
        xf_p16 (sb + SB_MIN_EXTRA, 32);
        xf_p16 (sb + SB_WANT_EXTRA, 32);
    }
    xf_p16 (sb + SB_STRIDE, mk.stride);
    xf_p32 (sb + SB_STRIPE, mk.stripe);
    if (options == NULL)
        options = "acl,user_xattr";
    {
        static const struct xf_name names[] = { { 1, "debug" }, { 2, "bsdgroups" }, { 4, "user_xattr" }, { 8, "acl" }, { 0x10, "uid16" },
            { 0x20, "journal_data" }, { 0x40, "journal_data_ordered" }, { 0x60, "journal_data_writeback" }, { 0x100, "nobarrier" },
            { 0x200, "block_validity" }, { 0x400, "discard" }, { 0x800, "nodelalloc" }, { 0, NULL } };
        uint32_t set = 0;

        while (*options)
        {
            size_t n = strcspn (options, ", ");

            for (const struct xf_name *f = names; f->name; f++)
                if (strlen (f->name) == n && strncmp (f->name, options, n) == 0)
                    set |= f->bit;
            options += n + strspn (options + n, ", ");
        }
        xf_p32 (sb + SB_MOUNT_OPTS, set);
    }
    if (mk.label)
    {
        strncpy ((char *) sb + SB_LABEL, mk.label, 16);
    }
    if (mk.mounted)
        strncpy ((char *) sb + SB_LAST_MOUNTED, mk.mounted, 64);
    if (x->ro_compat & FR_CSUM)
        sb[SB_CSUM_TYPE] = 1;
    if (x->incompat & FI_ENCRYPT)
    {
        sb[SB_ENCRYPT_ALGOS] = 1;
        sb[SB_ENCRYPT_ALGOS + 1] = 4;
    }
    if (x->incompat & FI_CASEFOLD)
    {
        xf_p16 (sb + SB_ENCODING, 1);
        xf_p16 (sb + SB_ENCODING_FLAGS, (uint32_t) mk.encoding_flags);
    }
}

/* ---- blocks that cannot be used ---- */

static uint64_t *mk_bad;
static size_t mk_nbad;

static void
mk_bad_add (uint64_t block)
{
    size_t i;
    uint64_t *more;

    for (i = mk_nbad; i > 0 && mk_bad[i - 1] >= block; i--)
        if (mk_bad[i - 1] == block)
            return;
    more = realloc (mk_bad, (mk_nbad + 1) * sizeof *more);
    if (more == NULL)
        mk_exit (1);
    mk_bad = more;
    memmove (mk_bad + i + 1, mk_bad + i, (mk_nbad - i) * sizeof *more);
    mk_bad[i] = block;
    mk_nbad++;
}

static void
mk_bad_file (void)
{
    FILE *in = fopen (mk.list, "re");
    char *line = NULL;
    size_t size = 0;

    if (in == NULL)
    {
        fprintf (stderr, "read_bad_blocks_file: %s while trying to open %s\n", strerror (errno), mk.list);
        mk_exit (1);
    }
    while (getline (&line, &size, in) >= 0)
    {
        unsigned long long block;

        if (sscanf (line, "%llu", &block) != 1)
            continue;
        if (block > UINT32_MAX)
        {
            fprintf (stderr, "ext2fs_read_bb_FILE: %s while reading in list of bad blocks from file\n", strerror (EOVERFLOW));
            mk_exit (1);
        }
        if (block < mk_fs.first || block >= mk_fs.blocks)
            fprintf (stderr, "Bad block %llu out of range; ignored.\n", block);
        else
            mk_bad_add (block);
    }
    free (line);
    fclose (in);
}

/* Read the device, or with -c -c write four patterns and read them back. */
static void
mk_test (void)
{
    static const char start[] = "  0.00% done, 0:00 elapsed. (0/0/0 errors)";
    static const unsigned char patterns[] = { 0xAA, 0x55, 0xFF, 0x00 };
    const struct xf *x = &mk_fs;
    size_t bs = x->bs, many = 64;
    unsigned char *data = xf_alloc (bs * many), *want = xf_alloc (bs);

    for (int pass = 0; pass < (mk.check > 1 ? 8 : 1); pass++)
    {
        int writing = mk.check > 1 && pass % 2 == 0;

        if (!mk_quiet)
        {
            if (mk.check == 1)
                fputs ("Checking for bad blocks (read-only test): ", stderr);
            else if (writing)
                fprintf (stderr, "Testing with pattern 0x%02x: ", patterns[pass / 2]);
            else
                fputs ("Reading and comparing: ", stderr);
            fputs (start, stderr);
            for (size_t i = 0; i < sizeof start - 1; i++)
                fputc ('\b', stderr);
            fflush (stderr);
        }
        memset (want, patterns[pass / 2], bs);
        for (uint64_t at = x->first; at < x->blocks; at += many)
        {
            size_t n = x->blocks - at < many ? (size_t) (x->blocks - at) : many;

            if (writing)
                memset (data, patterns[pass / 2], n * bs);
            if ((writing ? xf_pwrite (x->fd, data, n * bs, mk.offset + at * bs) : xf_pread (x->fd, data, n * bs, mk.offset + at * bs)) == 0
                && (writing || mk.check == 1))
                continue;
            /* Something is wrong here, or must be compared: one by one. */
            for (size_t i = 0; i < n; i++)
                if (writing ? xf_pwrite (x->fd, data, bs, mk.offset + (at + i) * bs) : xf_pread (x->fd, data, bs, mk.offset + (at + i) * bs))
                    mk_bad_add (at + i);
                else if (!writing && mk.check > 1 && memcmp (data, want, bs))
                    mk_bad_add (at + i);
        }
        if (writing)
            fsync (x->fd);
        if (!mk_quiet)
            fprintf (stderr, "done%*s\n", 49, "");
    }
    free (data);
    free (want);
}

/* Keep the bad blocks out of everything; the start must be good. */
static void
mk_bad_use (void)
{
    const struct xf *x = &mk_fs;
    uint64_t good = x->first + 1 + x->desc_blocks;

    for (size_t i = 0; i < mk_nbad && mk_bad[i] <= good; i++)
    {
        fflush (stdout);
        fprintf (stderr, "Block %llu in primary superblock/group descriptor area bad.\nBlocks %u through %llu must be good in order to build a filesystem.\nAborting....\n",
                 (unsigned long long) mk_bad[i], x->first, (unsigned long long) good);
        mk_exit (1);
    }
    for (uint32_t g = 1; g < x->groups; g++)
    {
        uint64_t first = xf_group_first (x, g);
        int said = 0;

        for (size_t i = 0; i < mk_nbad && xf_has_super (x, g); i++)
            if (mk_bad[i] >= first && mk_bad[i] <= first + x->desc_blocks && !said++)
                fprintf (stderr, "Warning: the backup superblock/group descriptors at block %llu contain\n\tbad blocks.\n\n", (unsigned long long) first);
    }
    for (size_t i = 0; i < mk_nbad; i++)
        mk_take (mk_bad[i], 1);
}

/* ---- a device that only holds a journal ---- */

static void __attribute__ ((noreturn))
mk_journal_device (void)
{
    struct xf *x = &mk_fs;
    unsigned char *sb = x->sb, *head, whole[1024] = { 0 };
    uint32_t first = mk.bs == 1024;
    int width = 1;

    x->bs = mk.bs;
    xf_p32 (sb + SB_BLOCKS, (uint32_t) mk.blocks);
    xf_p32 (sb + SB_FIRST_BLOCK, first);
    xf_p32 (sb + SB_LOG_BLOCK, mk_log (mk.bs) - 10);
    xf_p32 (sb + SB_LOG_CLUSTER, mk_log (mk.bs) - 10);
    xf_p32 (sb + SB_GROUP_BLOCKS, mk.bs * 8 < 65528 ? mk.bs * 8 : 65528);
    xf_p32 (sb + SB_GROUP_CLUSTERS, mk.bs * 8 < 65528 ? mk.bs * 8 : 65528);
    xf_p16 (sb + SB_MAGIC, 0xEF53);
    xf_p32 (sb + SB_REV, 1);
    xf_p32 (sb + SB_FIRST_INODE, 11);
    xf_p16 (sb + SB_INODE_SIZE, mk.inode_size);
    xf_p32 (sb + SB_INCOMPAT, FI_JOURNAL_DEV);
    mk.reserved_set = 1;
    mk.reserved = 0;
    mk_finish_super ();
    xf_p32 (sb + SB_FLAGS, 0);
    if (mk.inode_size > 128)
    {
        xf_p16 (sb + SB_MIN_EXTRA, 32);
        xf_p16 (sb + SB_WANT_EXTRA, 32);
    }
    if (mk_verbose)
        printf ("Filesystem label=%.16s\nOS type: Linux\nBlock size=%u (log=%u)\nFragment size=%u (log=%u)\nStride=%u blocks, Stripe width=%u blocks\n"
                "0 inodes, %llu blocks\n0 blocks (0.00%%) reserved for the super user\nFirst data block=%u\n0 block group\n"
                "%u blocks per group, %u fragments per group\n0 inodes per group\n", (const char *) sb + SB_LABEL, mk.bs, mk_log (mk.bs) - 10,
                mk.bs, mk_log (mk.bs) - 10, mk.stride, mk.stripe, (unsigned long long) mk.blocks, first, xf_g32 (sb + SB_GROUP_BLOCKS), xf_g32 (sb + SB_GROUP_BLOCKS));
    else if (!mk_quiet)
        printf ("Creating filesystem with %llu %uk blocks and 0 inodes\n", (unsigned long long) mk.blocks, mk.bs / 1024);
    if (!mk_quiet)
    {
        char uuid[40];

        printf ("Filesystem UUID: %s\nSuperblock backups stored on blocks: \n\n", xf_uuid (sb + SB_UUID, uuid));
        fflush (stdout);
    }
    if (mk_dry)
        mk_exit (0);
    if (mk.blocks < 1024)
    {
        fflush (stdout);
        fputs ("create_journal_dev: Journal must be at least 1024 blocks while splitting the journal size\n", stderr);
        mk_exit (1);
    }
    for (uint64_t n = mk.blocks; n >= 10; n /= 10)
        width++;
    if (!mk_quiet)
    {
        printf ("Zeroing journal device: %*d/%llu", width, 1024, (unsigned long long) mk.blocks);
        for (int turn = 0; turn < 3; turn++)
            for (int i = 0; i < 2 * width + 1; i++)
                putchar (turn == 1 ? ' ' : '\b');
    }
    putchar ('\n');                     /* also with -q */
    if (mk.type && strcmp (mk.type, "ext4") == 0)
    {
        xf_p32 (sb + SB_RO_COMPAT, FR_CSUM);
        sb[SB_CSUM_TYPE] = 1;
        xf_p32 (sb + 1020, xf_super_csum (sb));
    }
    x->blocks = mk.blocks;
    if (!mk.discard)
        mk_zero (0, mk.blocks);
    head = xw_journal_head (x, (uint32_t) mk.blocks, 0, 1);
    xf_p32 (head + 20, htobe32 (first + 2));
    xw_block (&mk_w, first + 1, head);
    memcpy (whole, sb, sizeof whole);
    xw_bytes (&mk_w, whole, sizeof whole, 1024);
    if (!mk_w.error && fsync (x->fd) < 0 && errno != EINVAL)
        mk_w.error = errno;
    if (mk_w.error)
        mk_die ("%s while writing journal superblock", strerror (mk_w.error));
    fflush (stdout);
    mk_exit (0);
}

static uint32_t mk_project;             /* the inode for the quotas of projects */

/* The files that count what users, groups and projects have. */
static void
mk_quota_files (int late)
{
    int kinds = mk.quotas;

    if (kinds == 0)
        kinds = mk_fs.ro_compat & FR_PROJECT ? 7 : 3;
    if (kinds & 1)
        xq_write (&mk_w, 0, 3);
    if (kinds & 2)
        xq_write (&mk_w, 1, 4);
    if (kinds & 4)
    {
        if (!late)
            mk_project = xw_take_inode (&mk_w);
        xq_write (&mk_w, 2, mk_project);
        mk_project = 0;
    }
}

/* The end of all ways: descriptors and superblocks go out. */
static void
mk_finish (void)
{
    struct xf *x = &mk_fs;

    xw_write_supers (&mk_w);
    if (!mk_w.error && fsync (x->fd) < 0 && errno != EINVAL)
        mk_w.error = errno;
    if (mk_w.error)
        mk_die ("%s\nwhile writing out and closing file system", strerror (mk_w.error));
    if (!mk_quiet)
    {
        mk_progress ("Writing superblocks and filesystem accounting information: ", x->groups, 0);
        putchar ('\n');
        if (mk_truth ("enable_periodic_fsck", 0))
            printf ("This filesystem will be automatically checked every %u mounts or\n%u days, whichever comes first.  Use tune2fs -c or -i to override.\n",
                    xf_g16 (x->sb + SB_MAX_MOUNTS), xf_g32 (x->sb + SB_INTERVAL) / 86400);
    }
}

/* With -S only the heads of the groups are written, from what the options
   say; e2fsck has to do the rest. */
static void
mk_only_heads (void)
{
    struct xf *x = &mk_fs;

    memset (mk_w.changed, 0, x->groups * sizeof *mk_w.changed);
    /* Nothing is known about the inodes: e2fsck has to look at them all. */
    for (uint32_t g = 0; g < x->groups; g++)
    {
        xf_p16 (xf_gd (x, g) + GD_FLAGS, 0);
        xw_set_count (x, g, GD_UNUSED, 0);
    }
    if (x->compat & FC_HAS_JOURNAL)
        xf_p32 (x->sb + SB_JOURNAL_INODE, 8);
    x->compat &= ~(uint32_t) FC_ORPHAN_FILE;
    xf_p32 (x->sb + SB_COMPAT, x->compat);
    xf_p16 (x->sb + SB_STATE, 3);
    xw_write_groups (&mk_w);
    mk_finish ();
}

static void
mk_make (void)
{
    struct xf *x = &mk_fs;
    uint32_t journal = 0, fast = 0, overhead, done;
    int zeroed = 0, lazy, told;

    mk_bad_use ();
    mk_tables ();
    overhead = (uint32_t) ((x->blocks - x->first + x->ratio - 1) / x->ratio + x->first - xw_free_blocks (x) / x->ratio - mk_nbad);
    if (mk.packed && !mk_quiet)
        printf ("Allocating group tables: done%*s\n", 28, "");
    else
        mk_progress ("Allocating group tables: ", x->groups, 28);
    if (mk.discard || mk.prezeroed)
        zeroed = 1;
    /* The kernel clears the tables later when the descriptors say so. */
    told = mk.lazy_tables == 0;
    if (mk.lazy_tables < 0)
        mk.lazy_tables = access ("/sys/fs/ext4/features/lazy_itable_init", F_OK) == 0;
    lazy = mk.lazy_tables && xw_lazy (x);
    done = (zeroed && !mk_new) || told ? GF_ZEROED : 0;
    for (uint32_t g = 0; g < x->groups; g++)
        if (xw_lazy (x))
        {
            uint32_t flags = GF_INODE_UNINIT | done;

            xw_set_count (x, g, GD_UNUSED, x->group_inodes);
            /* What the kernel can work out itself is not written. */
            if (!xf_has_super (x, g) && g + 1 < x->groups)
            {
                unsigned char *map = xf_alloc (x->bs);

                xf_make_block_map (x, g, map);
                if (memcmp (map, mk_w.block_maps[g], x->bs) == 0)
                    flags |= GF_BLOCK_UNINIT;
                free (map);
            }
            xf_p16 (xf_gd (x, g) + GD_FLAGS, flags);
        }
        else
            xf_p16 (xf_gd (x, g) + GD_FLAGS, done);
    if (mk.state_only)
    {
        if (!mk_force)
        {
            printf ("%s may be further corrupted by superblock rewrite\n", mk_device);
            mk_ask ();
        }
        else
            printf ("%s may be further corrupted by superblock rewrite\n", mk_device);
        if (x->compat & FC_HAS_JOURNAL && !mk_quiet)
            puts ("Skipping journal creation in super-only mode");
        mk_only_heads ();
        return;
    }
    if (!zeroed)
        for (uint32_t g = 0; g < (lazy && mk.from == NULL ? 1 : x->groups); g++)
            mk_zero (xf_gd_block (x, g, GD_TABLE), x->table_blocks);
    mk_progress ("Writing inode tables: ", x->groups, 28);

    mk_directory (2, 2, mk.root_perms_set ? mk.root_perms & 07777 : 0755, 3, 1, "lost+found", 11);
    {
        uint32_t n = 16384 / x->bs;

        n = n > 12 ? 12 : n ? n : 1;
        if (x->incompat & FI_INLINE && n > 1)
            n--;
        mk_directory (11, 2, 0700, 2, n, NULL, 0);
    }
    for (uint32_t i = 1; i <= 10; i++)
        xw_mark_inode (&mk_w, i, 1, 0);
    {
        unsigned char *inode = xw_new_inode (&mk_w, 0, 0);

        if (x->inode_size > 128)
            memset (inode + 128, 0, x->inode_size - 128);
        if (mk_nbad)
        {   /* the bad blocks are the file of inode 1 */
            struct xw_map map;

            xw_map_begin (&map, &mk_w, inode, x->first);
            for (size_t i = 0; i < mk_nbad; i++)
                xw_map_put (&map, i, mk_bad[i]);
            xw_map_end (&map);
            xw_set_size (inode, (uint64_t) mk_nbad * x->bs);
            xw_set_blocks (x, inode, mk_nbad);
        }
        xw_put_inode (&mk_w, 1, inode);
        /* The other reserved ones are empty, with a checksum. */
        memset (inode, 0, x->inode_size);
        for (uint32_t i = 3; x->ro_compat & FR_CSUM && i <= 10; i++)
        {
            xf_p16 (inode + 124, 0);
            xw_put_inode (&mk_w, i, inode);
        }
        free (inode);
    }
    xw_make_resize (&mk_w);

    if (x->compat & FC_HAS_JOURNAL)
    {
        journal = mk.journal_size > 0 && x->blocks >= 2048 ? (uint32_t) ((uint64_t) mk.journal_size * 1048576 / x->bs) : xw_journal_usual (x->blocks);
        if (mk.journal_size == 0)
            journal = 0;
        if (journal == 0)
        {
            if (mk.journal_size != 0)
                fputs ("\nFilesystem too small for a journal\n", stderr);
            x->compat &= ~(uint32_t) (FC_HAS_JOURNAL | FC_ORPHAN_FILE);
            xf_p32 (x->sb + SB_COMPAT, x->compat);
        }
    }
    if (journal)
    {
        if (x->compat & FC_FAST_COMMIT)
            fast = mk.fast_size >= 0 ? (uint32_t) ((uint64_t) mk.fast_size * 1024 / x->bs) : journal / 64;
        if (!mk_quiet)
            printf ("Creating journal (%u blocks): ", journal + fast);
        fflush (stdout);
        xw_make_journal (&mk_w, journal, fast, mk.location_set ? mk.location : mk.packed || !(x->incompat & FI_EXTENTS) ? x->first : xw_journal_goal (x), !zeroed && !mk.lazy_journal);
        if (mk_w.error)
            mk_die ("%s\n\twhile trying to create journal", strerror (mk_w.error));
        if (!mk_quiet)
            puts ("done");
    }
    if (x->incompat & FI_MMP)
    {
        if (mk.mmp_interval > 300)
        {
            fflush (stdout);
            fputs ("Error while enabling multiple mount protection feature.", stderr);
            mk_exit (1);
        }
        xw_make_mmp (&mk_w, (uint32_t) mk.mmp_interval, mk_device);
        if (!mk_quiet)
            printf ("Multiple mount protection is enabled with update interval %d seconds.\n", mk.mmp_interval ? mk.mmp_interval : 5);
    }
    if (x->ro_compat & FR_QUOTA && mk.from == NULL)
        mk_quota_files (0);
    if (x->ro_compat & FR_QUOTA && x->ro_compat & FR_PROJECT && mk.from)
        mk_project = xw_take_inode (&mk_w);
    if (mk_project)
        xw_mark_inode (&mk_w, mk_project, 1, 0);
    if (x->compat & FC_ORPHAN_FILE)
    {
        xw_make_orphans (&mk_w, mk.orphan_size ? (uint32_t) mk.orphan_size : xw_orphan_blocks (x), x->first);
        if (mk_w.error)
            mk_die ("%s while creating orphan file", xt_why (&mk_w));
    }
    if (mk.from)
    {
        if (!mk_quiet)
            printf ("Copying files into the device: ");
        fflush (stdout);
        if (xw_copy_tree (&mk_w, mk.from, mk.no_attributes))
            mk_exit (1);
        if (!mk_quiet)
            puts ("done");
        if (x->ro_compat & FR_QUOTA)
            mk_quota_files (1);
    }
    xf_p32 (x->sb + SB_OVERHEAD, overhead + (journal + fast) / x->ratio);
    xw_write_groups (&mk_w);
    mk_finish ();
}

/* The UUID of the filesystem that -S is to save: the checksums of all it holds
   depend on it. */
static int
mk_old_uuid (unsigned char *to)
{
    const struct xf *x = &mk_fs;
    unsigned char sb[1024];

    for (uint32_t g = 0; g < x->groups; g++)
        if (xf_has_super (x, g) && xf_pread (x->fd, sb, sizeof sb, x->base + (g ? xf_group_first (x, g) * x->bs : 1024)) == 0
            && xf_g16 (sb + SB_MAGIC) == 0xEF53)
        {
            memcpy (to, sb + SB_UUID, 16);
            return 1;
        }
    return 0;
}

static int
mk_on_errors (const char *word)
{
    return strcmp (word, "continue") == 0 ? 1 : strcmp (word, "remount-ro") == 0 ? 2 : strcmp (word, "panic") == 0 ? 3 : 0;
}

static void
mk_main (int argc, char **argv)
{
    struct xf *x = &mk_fs;
    WORD_LIST *words = NULL;
    const char *name, *wrong, *v;
    bos_getopt g;
    char *end;
    struct stat st;
    uint64_t device = 0;
    int c, mk_typed = 0, version = 0, created = 0, given_ratio;

    bos_pipe_as_given ();
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    mk.journal_size = mk.fast_size = -1;
    mk.discard = 1;
    mk.backups = 2;
    mk.lazy_tables = -1;
    mk.lazy_journal = mk.packed = -1;
    mk.revision = 1;
    name = strrchr (argv[0], '/') ? strrchr (argv[0], '/') + 1 : argv[0];
    mk_program = xt_program = name;
    if (strncmp (name, "mkfs.ext", 8) == 0)
        mk.type = name + 5;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    mk_read_conf ();
    bos_getopt_init (&g, mk_program, "b:cd:e:g:i:jl:m:no:qr:s:t:vC:DE:FG:I:J:KL:M:N:O:R:ST:U:Vz:", NULL, words);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 'b':
        {
            long n = strtol (g.optarg, &end, 0);

            if (*end || end == g.optarg || (n > 0 ? n < 1024 || n > 65536 : n < -65536 || n > -1024))
                mk_die ("invalid block size - %s", g.optarg);
            if (n > 0)
                for (mk.bs = 1024; mk.bs * 2 <= (uint32_t) n; mk.bs *= 2)
                    ;
            if (n < 0)
                mk_least = (uint32_t) -n;
            if (n > 4096)
                fprintf (stderr, "Warning: blocksize %ld not usable on most systems.\n", n);
            break;
        }
        case 'c': mk.check++; break;
        case 'C':
        {
            uint64_t n;

            if (mk_size (g.optarg, 0, &n) < 0 || n < 2048 || n > 1u << 29)
                mk_die ("invalid cluster size - %s", g.optarg);
            mk.cluster = 1u << mk_log (n);
            mk_cluster_given = 1;
            break;
        }
        case 'D': break;
        case 'K':
            fputs ("Warning: -K option is deprecated and should not be used anymore. Use '-E nodiscard' extended option instead!\n", stderr);
            mk.discard = 0;
            break;
        case 's':
            mk_die ("the -s option has been removed.\n\nUse the -O option to set or clear the sparse_super feature.\n");
        case 'd': mk.from = g.optarg; break;
        case 'e':
            mk.errors = mk_on_errors (g.optarg);
            if (mk.errors == 0)
            {
                fprintf (stderr, "%s: bad error behavior - %s\n", mk_program, g.optarg);
                mk_usage ();
            }
            break;
        case 'R':
            fprintf (stderr, "%s: '-R' is deprecated, use '-E' instead\n", mk_program);
            __attribute__ ((fallthrough));
        case 'E': mk.extended = g.optarg; break;
        case 'F': mk_force++; break;
        case 'g':
        {
            unsigned long n = strtoul (g.optarg, &end, 0);

            if (*end || end == g.optarg)
                mk_die ("Illegal number for blocks per group");
            if (n % 8)
                mk_die ("blocks per group must be multiple of 8");
            mk.group_blocks = (uint32_t) n;
            break;
        }
        case 'G':
        {
            unsigned long n = strtoul (g.optarg, &end, 0);

            if (*end || end == g.optarg)
                mk_die ("Illegal number for flex_bg size");
            if (n < 1 || n & (n - 1))
                mk_die ("flex_bg size must be a power of 2");
            mk.flex = (uint32_t) n;
            break;
        }
        case 'i':
        {
            unsigned long n = strtoul (g.optarg, &end, 0);

            if (*end || n < 1024 || n > 67108864)
                mk_die ("invalid inode ratio %s (min 1024/max 67108864)", g.optarg);
            mk.ratio = (uint32_t) n;
            break;
        }
        case 'I':
            mk.inode_size = (uint32_t) strtoul (g.optarg, &end, 0);
            if (*end)
                mk_die ("invalid inode size - %s", g.optarg);
            break;
        case 'j': mk.journal = 1; break;
        case 'J': mk.journal = 1; mk_journal_options (g.optarg); break;
        case 'l': mk.list = g.optarg; break;
        case 'L':
            mk.label = g.optarg;
            if (strlen (mk.label) > 16)
                fprintf (stderr, "Warning: label too long; will be truncated to '%.16s'\n\n", mk.label);
            break;
        case 'm':
            mk.reserved = strtod (g.optarg, &end);
            if (*end || end == g.optarg || mk.reserved > 50 || mk.reserved < 0)
                mk_die ("invalid reserved blocks percent - %s", g.optarg);
            mk.reserved_set = 1;
            break;
        case 'M': mk.mounted = g.optarg; break;
        case 'n': mk_dry = 1; break;
        case 'N':
        {
            unsigned long n = strtoul (g.optarg, &end, 0);

            if (*end || n > UINT32_MAX)
                mk_die ("bad num inodes - %s", g.optarg);
            mk.inodes = (uint32_t) n;
            break;
        }
        case 'o': mk.os = g.optarg; break;
        case 'O': mk.features = g.optarg; break;
        case 'q': mk_quiet = 1; break;
        case 'r':
            mk.revision = (int) strtol (g.optarg, &end, 0);
            if (*end)
                mk_die ("bad revision level - %s", g.optarg);
            if (mk.revision > 1)
                mk_die ("Filesystem revision too high while trying to create revision %d", mk.revision);
            if (mk.revision == 0)
                mk_die ("the -r option has been removed.\n\nIf you really need compatibility with pre-1995 Linux systems, use the\ncommand-line option \"-E revision=0\".\n");
            break;
        case 'S': mk.state_only = 1; break;
        case 't':
            if (mk_typed++)
                mk_die ("The -t option may only be used once");
            mk.type = g.optarg;
            break;
        case 'T':
            if (mk.usage)
                mk_die ("The -T option may only be used once");
            mk.usage = g.optarg;
            break;
        case 'U': mk.uuid = g.optarg; break;
        case 'v': mk_verbose = 1; break;
        case 'V': version = 1; break;
        case 'z': mk_die ("undo files are not made here"); break;
        default: mk_usage ();
        }
    if (g.noperands == 0 && !version)
        mk_usage ();
    if (!mk_quiet || version)
        fprintf (stderr, "mke2fs %s\n", XF_VERSION);
    if (version)
    {
        fprintf (stderr, "\tUsing EXT2FS Library version 1.47.2\n");
        mk_exit (0);
    }
    mk_device = name = g.operands[0];
    if (mk.os == NULL)
        mk.os = mk_find ("defaults", NULL, "creator_os");
    if (g.noperands >= 2 && (mk_size (g.operands[1], mk.bs ? mk.bs : 1024, &mk.blocks) < 0 || mk.blocks == 0))
        mk_die ("invalid blocks '%s' on device '%s'", g.operands[1], name);
    if (g.noperands > 2)
        mk_usage ();
    if (stat (name, &st) < 0)
    {
        int fd;

        if (errno != ENOENT)
            mk_die ("%s while trying to determine device size", strerror (errno));
        if (mk_dry && mk.blocks)
            mk_die ("%s while trying to determine hardware sector size", strerror (errno));
        if (mk.blocks == 0)
        {
            fprintf (stderr, "The file %s does not exist and no size was specified.\n", name);
            mk_exit (1);
        }
        if (!mk_dry)
        {
            fd = open (name, O_RDWR | O_CREAT | O_CLOEXEC, 0666);
            if (fd < 0)
            {
                mk_die ("%s while trying to determine filesystem size", strerror (errno));
            }
            close (fd);
        }
        if (!mk_quiet)
            printf ("Creating regular file %s\n", name);
        created = mk_new = 1;
    }
    else
    {
        int fd;

        mk_check_device (name);
        fd = open (name, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            mk_die ("%s while trying to determine filesystem size", strerror (errno));
        device = mk_device_size (fd);
        close (fd);
    }
    if (mk.blocks == 0 && device < 1024)
        mk_die ("Device size reported to be zero.  Invalid partition specified, or\n\tpartition table wasn't reread after running fdisk, due to\n"
                "\ta modified partition being busy and in use.  You may need to reboot\n\tto re-read your partition table.\n");
    {
        int given = mk.blocks != 0;

        if (!given)
            mk.blocks = device / (mk.bs ? mk.bs : 1024);
        mk_choose_types ();
        if (mk_verbose)
        {
            printf ("fs_types for mke2fs.conf resolution: ");
            for (int i = 0; i < mk_ntypes; i++)
                printf ("%s'%s'", i ? ", " : "", mk_types[i]);
            putchar ('\n');
        }
        mk_features (mk_find ("defaults", NULL, "base_features") ? mk_find ("defaults", NULL, "base_features")
                     : "sparse_super,large_file,filetype,resize_inode,dir_index");
        for (int i = 0; i < mk_ntypes; i++)
        {
            if ((v = mk_find ("fs_types", mk_types[i], "base_features")) != NULL)
                mk_features (v);
            if ((v = mk_find ("fs_types", mk_types[i], "features")) != NULL)
                mk_features (v);
        }
        if (mk_os () == 1)
        {
            mk_incompat &= ~(uint32_t) (FI_FILETYPE | FI_CSUM_SEED);
            mk_ro &= ~(uint32_t) (FR_HUGE_FILE | FR_CSUM);
        }
        if (mk.features == NULL)
            mk.features = mk_setting ("default_features");
        mk_type_orphans = (mk_compat & FC_ORPHAN_FILE) != 0;
        if ((wrong = mk_features (mk.features)) != NULL)
        {
            fprintf (stderr, "Invalid filesystem option set: %s\n", mk.features);
            mk_exit (1);
        }
        if (mk_os () == 1)
        {
            const char *no = mk_incompat & FI_FILETYPE ? "filetype" : mk_ro & FR_HUGE_FILE ? "huge_file" : mk_ro & FR_CSUM ? "metadata_csum" : NULL;

            if (no)
            {
                fprintf (stderr, "The HURD does not support the %s feature.\n", no);
                mk_exit (1);
            }
        }
        if (mk.journal && mk.journal_size != 0)
            mk_compat |= FC_HAS_JOURNAL;
        if (mk.bs == 0)
        {
            long n = mk_number ("blocksize", 4096);
            const char *by_size = mk_find ("fs_types", mk_size_type, "blocksize");

            if (mk_incompat & FI_JOURNAL_DEV && by_size)
                n = strtol (by_size, NULL, 0);

            mk.bs = n > 0 ? (uint32_t) n : 4096;
            while (mk.bs < mk_least)
                mk.bs *= 2;
            mk.blocks = given ? mk.blocks * 1024 / mk.bs : device / mk.bs;
            if (given && strtoull (g.operands[1], &end, 0) && *end == '\0')
                mk.blocks = strtoull (g.operands[1], NULL, 0);
        }
    }
    if (mk.cluster == 0)
    {
        long n = mk_ro & FR_BIGALLOC ? mk_number ("cluster_size", 0) : 0;

        mk.cluster = n > (long) mk.bs && n <= 1 << 29 ? 1u << mk_log ((uint64_t) n) : mk.bs * 16;
    }
    given_ratio = mk.ratio != 0;
    if (mk.journal_device)
    {
        unsigned char sb[1024];
        int fd = open (mk.journal_device, O_RDONLY | O_CLOEXEC), error = fd < 0 ? errno : xf_pread (fd, sb, sizeof sb, 1024);

        if (error)
            mk_die ("%s while trying to open journal device %s\n", error == EIO || error < 0 ? "Attempt to read block from filesystem resulted in short read"
                    : strerror (error), mk.journal_device);
        close (fd);
        if (xf_g16 (sb + SB_MAGIC) != 0xEF53 || !(xf_g32 (sb + SB_INCOMPAT) & FI_JOURNAL_DEV))
            mk_die ("Bad magic number in super-block while trying to open journal device %s\n", mk.journal_device);
        if (xf_g32 (sb + SB_LOG_BLOCK) < 7)
        {
            mk.blocks = mk.blocks * mk.bs / (1024u << xf_g32 (sb + SB_LOG_BLOCK));
            mk.bs = 1024u << xf_g32 (sb + SB_LOG_BLOCK);
        }
        printf ("Using journal device's blocksize: %u\n", mk.bs);
    }
    if (mk.bs > (uint32_t) sysconf (_SC_PAGESIZE))
    {
        if (!mk_force)
        {
            fprintf (stderr, "%s: %u-byte blocks too big for system (max %ld)\n", mk_program, mk.bs, sysconf (_SC_PAGESIZE));
            mk_ask ();
        }
        fprintf (stderr, "Warning: %u-byte blocks too big for system (max %ld), forced to continue\n", mk.bs, sysconf (_SC_PAGESIZE));
    }
    if (mk.ratio == 0)
        mk.ratio = (uint32_t) mk_number ("inode_ratio", 8192);
    if (!given_ratio && mk_ro & FR_BIGALLOC && mk.ratio < mk.cluster)
        mk.ratio = mk.cluster;
    if (!given_ratio && mk.ratio < mk.bs)
        mk.ratio = mk.bs;
    if (mk.inode_size == 0)
    {
        mk.inode_size = (uint32_t) mk_number ("inode_size", 0);
        if (mk_ro & FR_PROJECT && mk.inode_size < 256)
            mk.inode_size = 256;
    }
    if (mk.inode_size == 0)
    {
        mk.inode_size = 128;
        mk_unsaid = 1;
    }
    if (!mk.reserved_set && (v = mk_setting ("reserved_ratio")) != NULL && !(strtod (v, NULL) >= 0 && strtod (v, NULL) <= 50))
        mk_die ("invalid reserved blocks percent - %f", strtod (v, NULL));
    if (mk.flex == 0)
        mk.flex = (uint32_t) mk_number ("flex_bg_size", 16);
    mk.backups = (int) mk_number ("num_backup_sb", 2);
    if (mk.backups < 0 || mk.backups > 2)
        mk.backups = 2;
    if (!mk_truth ("discard", 1))
        mk.discard = 0;
    if ((v = mk_setting ("options")) != NULL)
        mk_extended (v);
    if (mk.extended)
        mk_extended (mk.extended);
    if (mk.lazy_tables < 0 && mk_setting ("lazy_itable_init"))
        mk.lazy_tables = mk_truth ("lazy_itable_init", 0);
    if (mk.lazy_journal < 0)
        mk.lazy_journal = mk_truth ("lazy_journal_init", 0);
    if (mk.packed < 0)
        mk.packed = mk_truth ("packed_meta_blocks", 0);
    if (mk.errors == 0 && (v = mk_setting ("errors")) != NULL && (mk.errors = mk_on_errors (v)) == 0)
    {
        fprintf (stderr, "%s: bad error behavior in profile - %s\n", mk_program, v);
        mk_usage ();
    }
    if (mk.encoding_flags_set && !mk.encoding)
    {
        fputs ("error: An encoding must be explicitly specified when passing encoding-flags\n", stderr);
        mk_exit (1);
    }
    if (mk.offset)
    {
        if (g.noperands < 2)
            mk.blocks -= mk.offset / mk.bs;
        fprintf (stderr, "\nWarning: offset specified without an explicit file system size.\nCreating a file system with %llu blocks but this might\nnot be what you want.\n\n",
                 (unsigned long long) mk.blocks);
    }
    if (mk.inode_size < 128 || mk.inode_size > mk.bs || mk.inode_size & (mk.inode_size - 1))
        mk_die ("invalid inode size %u (min 128/max %u)", mk.inode_size, mk.bs);
    mk_check_features ();
    if (mk.inode_size == 128 && !mk_unsaid && mk_truth ("warn_y2038_dates", 1))
        puts ("128-byte inodes cannot handle dates beyond 2038 and are deprecated");
    if (mk.inodes == 0)
        mk.inodes = (uint32_t) (mk.blocks * mk.bs / mk.ratio > UINT32_MAX ? UINT32_MAX : mk.blocks * mk.bs / mk.ratio);
    if (mk.inodes == 0)
        mk.inodes = (uint32_t) (mk.blocks * mk.bs / 4096);
    if ((uint64_t) mk.inodes * mk.inode_size >= mk.blocks * mk.bs)
    {
        fprintf (stderr, "%s: inode_size (%u) * inodes_count (%u) too big for a\n\tfilesystem with %llu blocks, specify higher inode_ratio (-i)\n\tor lower inode count (-N).\n\n",
                 mk_program, mk.inode_size, mk.inodes, (unsigned long long) mk.blocks);
        mk_exit (1);
    }
    /* Somebody who can answer is asked about what is there. */
    if (!created && !mk.offset && isatty (0) && isatty (1) && xo_contains (name) && !mk_force)
        mk_ask ();
    if (mk.location_text == NULL)
        mk.location_text = mk_setting ("journal_location");
    if (mk.location_text && mk_size (mk.location_text, mk.bs, &mk.location) < 0)
        mk.location = 0;
    mk.location_set = mk.location_text != NULL;
    if (mk_incompat & FI_JOURNAL_DEV)
        x->blocks = mk.blocks;
    else if ((wrong = mk_shape ()) != NULL)
    {
        fflush (stdout);
        fprintf (stderr, "%s: %s while setting up superblock\n", name, wrong);
        mk_exit (1);
    }
    if (mk.journal_size > 0 && ((uint64_t) mk.journal_size * 1048576 / mk.bs < 1024 || (uint64_t) mk.journal_size * 1048576 / mk.bs > 10240000))
    {
        fprintf (stderr, "\nThe total requested journal size is %llu blocks; it must be\nbetween 1024 and 10240000 blocks.  Aborting.\n",
                 (unsigned long long) mk.journal_size * 1048576 / mk.bs);
        mk_exit (1);
    }
    if (mk.journal_size > 0 && mk.blocks >= 2048 && (uint64_t) mk.journal_size * 1048576 / mk.bs > mk.blocks / 2)
    {
        fputs ("\nTotal journal size too big for filesystem.\n", stderr);
        mk_exit (1);
    }
    mk_refuse ();
    x->fd = -1;
    x->base = mk.offset;
    if (!mk_dry)
    {
        /* On a block device O_EXCL alone means: not while somebody uses it. */
        x->fd = open (name, O_RDWR | O_EXCL | O_CLOEXEC);
        if (x->fd < 0)
        {
            fprintf (stderr, "%s: %s while setting up superblock\n", name, strerror (errno));
            mk_exit (1);
        }
        if (mk_device_size (x->fd) < mk.offset + mk.blocks * mk.bs && fstat (x->fd, &st) == 0 && S_ISREG (st.st_mode)
            && ftruncate (x->fd, (off_t) (mk.offset + mk.blocks * mk.bs)) < 0)
            mk_die ("%s while making the file larger", strerror (errno));
        if (mk.discard)
        {
            /* -S is for a filesystem that is to be saved: nothing is cleared. */
            int certain = mk.state_only || mk_clear (x->fd, mk.offset, mk.blocks * mk.bs) == 0;

            if (!created)
                mk_progress ("Discarding device blocks: ", mk.blocks, 28);
            if (mk_verbose && certain && !created)
                puts ("Discard succeeded and will return 0s - skipping inode table wipe");
            mk.discard = certain;
        }
        if (!mk.discard && !mk.state_only)
            mk_wipe (x->fd, mk.offset, mk.blocks * mk.bs);
    }
    if (mk.state_only && mk.uuid == NULL && mk_old_uuid (x->sb + SB_UUID))
        ;
    else if (mk.uuid == NULL || strcasecmp (mk.uuid, "random") == 0 || strcasecmp (mk.uuid, "time") == 0)
        mk_random (x->sb + SB_UUID);
    else if (strcasecmp (mk.uuid, "null") && strcasecmp (mk.uuid, "clear"))
        mk_parse_uuid (mk.uuid, x->sb + SB_UUID);
    if (!mk.have_seed)
        mk_random (mk.hash_seed);
    if (mk_incompat & FI_JOURNAL_DEV)
    {
        mk_w.x = x;
        mk_w.now = xw_time ();
        mk_w.base = mk.offset;
        mk_journal_device ();
    }
    x->seed = xf_crc (~0u, x->sb + SB_UUID, 16);
    if (x->incompat & FI_CSUM_SEED)
        xf_p32 (x->sb + SB_CSUM_SEED, x->seed);
    if (mk.os)
    {
        xf_p32 (x->sb + SB_OS, (uint32_t) mk_os ());
    }
    if (x->incompat & FI_FLEX_BG)
        x->sb[SB_LOG_FLEX] = (unsigned char) mk_log (mk.flex);
    mk_groups ();
    mk_w.base = mk.offset;
    mk_finish_super ();
    mk_say_shape ();
    if (mk_dry)
        mk_exit (0);
    if (mk.list)
        mk_bad_file ();
    if (mk.check)
        mk_test ();
    mk_make ();
    fflush (stdout);
    mk_exit (0);
}

/* The names mkfs.ext2, mkfs.ext3 and mkfs.ext4 choose the type. */
int
bos_mke2fs (const char *name, WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help (name))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, mk_main);
}

int
mke2fs_builtin (WORD_LIST *list)
{
    return bos_mke2fs ("mke2fs", list);
}

char *mke2fs_doc[] = {
    "Make an ext2, ext3 or ext4 filesystem on DEVICE, or in a file, of BLOCKS",
    "blocks or of a size such as 100M.",
    "",
    "  -t TYPE           ext2, ext3 or ext4; -j is ext3",
    "  -T USE,...        settings for a use, from /etc/mke2fs.conf",
    "  -b SIZE, -C SIZE  bytes in a block, and in a cluster with bigalloc",
    "  -d DIRECTORY      copy what is in DIRECTORY into it",
    "  -E OPTION,...     more settings; a wrong word lists them",
    "  -e WHAT           on errors: continue, remount-ro or panic",
    "  -g N, -G N        blocks in a group, groups in a flex group",
    "  -i BYTES, -N N    one inode for so many bytes, or N in all",
    "  -I SIZE           bytes in an inode",
    "  -J OPTION,...     size=MEGABYTES or location=BLOCK of the journal",
    "  -L LABEL, -U UUID name it; UUID may be random or clear",
    "  -m PERCENT        blocks for root alone, 5 % otherwise",
    "  -M DIRECTORY      note where it was mounted last",
    "  -o SYSTEM         note who made it",
    "  -O FEATURE,...    switch features on, or off with ^FEATURE",
    "  -c, -l FILE       look for bad blocks (-c -c writes), or read a list of them",
    "  -n                only show what would be done",
    "  -q, -v            say less, say more",
    "  -F                do not ask; twice: also when it is in use",
    "  -S                write only superblocks and descriptors, to save a damaged",
    "                    filesystem; run e2fsck afterwards. The rest is left alone",
    "  -V                show the version",
    "",
    "What DEVICE held is lost. On a terminal there is a question first, except with",
    "-F.",
    (char *) NULL
};

struct builtin mke2fs_struct = {
    "mke2fs", mke2fs_builtin, BUILTIN_ENABLED, mke2fs_doc, "mke2fs [OPTION]... DEVICE [BLOCKS]", 0
};
