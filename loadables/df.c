/* bashdf.c — POSIX df(1) as a bash builtin.
 *
 * Phase T of bash-os POSIX gap-fillers.
 *
 *   bashdf [-ahHiklmPT] [-t TYPE] [-x TYPE] [FILE...]
 *
 *   -a   show all filesystems, including pseudo filesystems
 *   -h   human-readable sizes (1.0K, 2.5G, etc.)
 *   -H   SI human-readable sizes, powers of 1000 (1.0k, 2.5G, etc.)
 *   -i   list inode usage instead of block usage
 *   -k   1024-byte blocks (POSIX default; we follow this even without -k)
 *   -m   1024K-byte (1M) blocks
 *   -l   limit listing to local filesystems
 *   -P   POSIX output format: 6 columns, no breaks
 *   -t   limit listing to filesystems of type TYPE
 *   -T   print filesystem type column
 *   -x   exclude filesystems of type TYPE
 *
 * No FILE: enumerate /proc/mounts and report each mounted filesystem.
 * With FILE: report the FS containing each path.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <sys/statvfs.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include "loadables.h"
#include "ucs-width.h"
#include "gnu-quote.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "block-size.h"
#include "digit-group.h"
#include "mount-table.h"

/* Runtime diagnostics use GNU df's "df: MESSAGE" form; usage errors keep the
   shell's builtin_error prefix. */
static void __attribute__ ((format (printf, 1, 2)))
bdf_diag (const char *fmt, ...)
{
    va_list ap;
    fflush (stdout);
    fputs ("df: ", stderr);
    va_start (ap, fmt);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
}

static void
bdf_name_error (const char *name, int error)
{
    char *q = bos_quotef (name);
    bdf_diag ("%s: %s", q ? q : name, strerror (error));
    free (q);
}

typedef struct {
    int aflag, hflag, Hflag, iflag, lflag, Pflag, Tflag;
    int totalflag, output_count, block_explicit;
    const char **type_filter, **exclude_type;
    int ntype, nexclude;
    uint64_t block_size;
    char block_unit[4];
    int group;                  /* a size with a leading apostrophe: 1,234 */
    int output_all;         /* bare --output seen */
    int output_fields[16];
} bdf_opts;

enum {
    BDF_OUT_SOURCE,
    BDF_OUT_FSTYPE,
    BDF_OUT_SIZE,
    BDF_OUT_USED,
    BDF_OUT_AVAIL,
    BDF_OUT_PCENT,
    BDF_OUT_FILE,
    BDF_OUT_TARGET,
    BDF_OUT_ITOTAL,
    BDF_OUT_IUSED,
    BDF_OUT_IAVAIL,
    BDF_OUT_IPCENT
};

typedef struct {
    const char *fs;
    const char *type;
    const char *path;
    const char *file;
    uint64_t total, used, avail;
    uint64_t inodes, iused, ifree;
    int use_pct, iuse_pct;
} bdf_row;

extern char *df_doc[];

static void
bdf_print_help (void)
{
    if (!bos_gnu_help ("df"))
      for (char **lp = df_doc; *lp; lp++)
        puts (*lp);
}


static int
bdf_is_remote (const char *source, const char *type)
{
    return strchr (source, ':') != NULL || strcmp (source, "-hosts") == 0
        || (source[0] == '/' && source[1] == '/'
            && (strcmp (type, "smbfs") == 0 || strcmp (type, "cifs") == 0));
}

static int
bdf_dummy (const char *type)
{
    static const char *const types[] = { "autofs", "proc", "subfs", "debugfs",
        "devpts", "fusectl", "fuse.portal", "mqueue", "rpc_pipefs", "sysfs",
        "devfs", "kernfs", "none" };
    for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
        if (strcmp (type, types[i]) == 0) return 1;
    return 0;
}

static int
bdf_type_selected (const bdf_opts *o, const char *type)
{
    if (!o->ntype) return 1;
    for (int i = 0; i < o->ntype; i++)
        if (strcmp (o->type_filter[i], type) == 0) return 1;
    return 0;
}

static int
bdf_type_excluded (const bdf_opts *o, const char *type)
{
    for (int i = 0; i < o->nexclude; i++)
        if (strcmp (o->exclude_type[i], type) == 0) return 1;
    return 0;
}

static void
bdf_human (uint64_t bytes, int si, char *out, size_t outsz)
{
    const char *unit = si ? " kMGTPE" : " KMGTPE";
    const double base = si ? 1000.0 : 1024.0;
    double v = (double) bytes;
    int u = 0;
    while (v >= base && u < 6) { v /= base; u++; }
    if (u == 0) { snprintf (out, outsz, "%" PRIu64, bytes); return; }
    /* GNU df -h/-H rounds UP (ceiling) at the display precision, so the
       shown figure is never smaller than the true size: one decimal below
       10, integer at/above 10. */
    if (v < 10.0) {
        double r = ceil (v * 10.0) / 10.0;
        if (r < 10.0) { snprintf (out, outsz, "%.1f%c", r, unit[u]); return; }
        v = r;                                  /* carried into the >=10 range */
    }
    v = ceil (v);
    if (v >= base && u < 6)                      /* carried into the next unit */
        snprintf (out, outsz, "1.0%c", unit[u + 1]);
    else
        snprintf (out, outsz, "%.0f%c", v, unit[u]);
}

static uint64_t
bdf_div_ceil (uint64_t n, uint64_t d)
{
    if (d == 0)
        return 0;
    return n / d + (n % d != 0);
}

static void
bdf_block_value (uint64_t bytes, const bdf_opts *o, char *out, size_t outsz)
{
    uint64_t v = bdf_div_ceil (bytes, o->block_size);
    snprintf (out, outsz, "%" PRIu64 "%s", v, o->block_unit);
    if (o->group)
        bos_group_digits (out, outsz);
}

static void
bdf_use_block_size (bdf_opts *o, const struct bos_block_size *b)
{
    o->block_explicit = 1;
    o->hflag = b->human == 1024;
    o->Hflag = b->human == 1000;
    if (!b->human) {
        o->block_size = b->size;
        memcpy (o->block_unit, b->unit, sizeof o->block_unit);
        o->group = b->group;
    }
}

static int
bdf_field_id (const char *name)
{
    if (strcmp (name, "source") == 0) return BDF_OUT_SOURCE;
    if (strcmp (name, "fstype") == 0) return BDF_OUT_FSTYPE;
    if (strcmp (name, "size") == 0) return BDF_OUT_SIZE;
    if (strcmp (name, "used") == 0) return BDF_OUT_USED;
    if (strcmp (name, "avail") == 0) return BDF_OUT_AVAIL;
    if (strcmp (name, "pcent") == 0) return BDF_OUT_PCENT;
    if (strcmp (name, "file") == 0) return BDF_OUT_FILE;
    if (strcmp (name, "target") == 0) return BDF_OUT_TARGET;
    if (strcmp (name, "itotal") == 0) return BDF_OUT_ITOTAL;
    if (strcmp (name, "iused") == 0) return BDF_OUT_IUSED;
    if (strcmp (name, "iavail") == 0) return BDF_OUT_IAVAIL;
    if (strcmp (name, "ipcent") == 0) return BDF_OUT_IPCENT;
    return -1;
}

static int
bdf_output_add (bdf_opts *o, int id)
{
    if (o->output_count >= (int) (sizeof o->output_fields / sizeof o->output_fields[0]))
        return -1;
    o->output_fields[o->output_count++] = id;
    return 0;
}

static int
bdf_parse_output (const char *spec, bdf_opts *o)
{
    char *copy, *tok;

    /* A bare --output asks for every field, unless a named --output list
       also appears (GNU); the caller adds them after option parsing. */
    if (spec == NULL) {
        o->output_all = 1;
        return 0;
    }
    char *rest = copy = strdup (spec);
    if (copy == NULL)
        return -1;
    while ((tok = strsep (&rest, ",")) != NULL) {
        const char *problem = NULL;
        int id = bdf_field_id (tok);
        if (id < 0)
            problem = "unknown";
        for (int i = 0; i < o->output_count; i++)
            if (o->output_fields[i] == id)
                problem = "used more than once";
        if (problem) {
            char *q = bos_quote (tok);
            bdf_diag ("option --output: field %s %s", q ? q : tok, problem);
            free (q);
            free (copy);
            return -2;
        }
        if (bdf_output_add (o, id) < 0) {
            free (copy);
            return -1;
        }
    }
    free (copy);
    return 0;
}

/* Use the longest matching directory on this device. Prefer a real
   filesystem over one that only stands for the kernel. If the closest
   directory is overmounted, fall back to the last mount of the device. */
static const struct mt_row *
bdf_find_mount_info (const struct mt_table *mounts, const char *path, dev_t device)
{
    char *resolved = realpath (path, NULL);
    const struct mt_row *best = NULL, *last = NULL;
    size_t best_len = 0;
    int right = 0, dummy = 1, last_dummy = 1;
    if (!resolved)
        return NULL;
    for (size_t i = 0; i < mounts->count; i++) {
        const struct mt_row *m = &mounts->row[i];
        struct stat st;
        size_t len = strlen (m->target);
        int stands = bdf_dummy (m->type), same = -1;
        if (strncmp (resolved, m->target, len) == 0
            && (len == 1 || resolved[len] == '\0' || resolved[len] == '/')
            && (!best || ((dummy || !stands) && len >= best_len))) {
            same = stat (m->target, &st) == 0 && st.st_dev == device;
            best = m;
            best_len = len;
            dummy = stands;
            right = same;
        }
        if (right || (last && !last_dummy && stands))
            continue;
        if (same < 0)
            same = stat (m->target, &st) == 0 && st.st_dev == device;
        if (same) {
            last = m;
            last_dummy = stands;
        }
    }
    free (resolved);
    return right ? best : last;
}

static int
bdf_fill_row (const char *path, const char *fs, const char *type, bdf_row *row)
{
    struct statvfs vfs;
    uint64_t bsize;

    if (statvfs (path, &vfs) < 0) {
        bdf_name_error (path, errno);
        return -1;
    }

    bsize = vfs.f_frsize ? vfs.f_frsize : vfs.f_bsize;
    memset (row, 0, sizeof *row);
    row->fs = fs;
    row->type = type;
    row->path = path;
    row->file = path;
    row->total = (uint64_t) vfs.f_blocks * bsize;
    row->avail = (uint64_t) vfs.f_bavail * bsize;
    row->used = row->total - (uint64_t) vfs.f_bfree * bsize;
    if (row->used + row->avail > 0)
        row->use_pct = (int) ((row->used * 100 + row->used + row->avail - 1) / (row->used + row->avail));
    row->inodes = (uint64_t) vfs.f_files;
    /* GNU df reports free inodes, not the subset available to non-root. */
    row->ifree = (uint64_t) vfs.f_ffree;
    row->iused = row->inodes >= (uint64_t) vfs.f_ffree ? row->inodes - (uint64_t) vfs.f_ffree : 0;
    if (row->iused + row->ifree > 0)
        row->iuse_pct = (int) ((row->iused * 100 + row->iused + row->ifree - 1) / (row->iused + row->ifree));
    return 0;
}

static void
bdf_format_space (uint64_t bytes, const bdf_opts *o, char *out, size_t outsz)
{
    if (o->hflag || o->Hflag)
        bdf_human (bytes, o->Hflag, out, outsz);
    else
        bdf_block_value (bytes, o, out, outsz);
}

/* GNU df's size header is human_readable(block_size) with ceiling autoscaling,
   not the digits the user typed.  An exact multiple of 1000 is an SI unit
   ("1kB"); an exact multiple of 1024 is a binary unit ("1K", "1M"). */
static void
bdf_header_amount (uint64_t n, int base1024, int human_b, char *out, size_t outsz)
{
    unsigned base = base1024 ? 1024u : 1000u;
    uint64_t amt = n;
    unsigned tenths = 0;
    int rounding = 0;
    int exponent = 0;
    char scratch[64];
    char *p = scratch + sizeof scratch;
    static const char powers[] = " KMGTPEZYRQ";

    *--p = '\0';
    if (base <= amt) {
        do {
            unsigned r10 = (unsigned) (amt % base) * 10u + tenths;
            unsigned r2 = (r10 % base) * 2u + (unsigned) (rounding >> 1);
            amt /= base;
            tenths = r10 / base;
            rounding = (r2 < base)
                ? ((r2 + (unsigned) rounding) != 0)
                : 2 + (base < r2 + (unsigned) rounding);
            exponent++;
        } while (base <= amt && exponent < 10);
        if (amt < 10 && rounding > 0) {
            tenths++;
            rounding = 0;
            if (tenths == 10) {
                amt++;
                tenths = 0;
            }
        }
        if (amt < 10 && tenths != 0) {
            *--p = (char) ('0' + tenths);
            *--p = '.';
            tenths = 0;
            rounding = 0;
        }
    }
    if ((int) tenths + rounding > 0) {
        amt++;
        if (amt == base && exponent < 10) {
            exponent++;
            amt = 1;
        }
    }
    do {
        *--p = (char) ('0' + (int) (amt % 10));
    } while ((amt /= 10) != 0);
    {
        char suffix[4];
        int sn = 0;
        if (exponent)
            suffix[sn++] = (!base1024 && exponent == 1) ? 'k' : powers[exponent];
        if (human_b)
            suffix[sn++] = 'B';
        suffix[sn] = '\0';
        snprintf (out, outsz, "%s%s", p, suffix);
    }
}

static void
bdf_blocks_header (const bdf_opts *o, char *out, size_t outsz)
{
    uint64_t n, q1000, q1024;
    int div1000, div1024, base1024;
    char num[64];

    /* -P always names the block size in bytes: "1024-blocks", "2048-blocks". */
    if (o->Pflag && !o->output_count) {
        snprintf (out, outsz, "%" PRIu64 "-blocks", o->block_size);
        return;
    }
    n = o->block_size;
    if (n == 0) {
        snprintf (out, outsz, "0B-blocks");
        return;
    }
    q1000 = q1024 = n;
    do {
        div1000 = q1000 % 1000 == 0;
        q1000 /= 1000;
        div1024 = q1024 % 1024 == 0;
        q1024 /= 1024;
    } while (div1000 && div1024);
    base1024 = 0;
    if (div1000 < div1024)
        base1024 = 1;
    if (div1024 < div1000)
        base1024 = 0;
    bdf_header_amount (n, base1024, !base1024, num, sizeof num);
    snprintf (out, outsz, "%s-blocks", num);
}

static void
bdf_field_geom (int field, int *min_width, int *align_right)
{
    switch (field) {
    case BDF_OUT_SOURCE: *min_width = 14; *align_right = 0; break;
    case BDF_OUT_FSTYPE: *min_width = 4; *align_right = 0; break;
    case BDF_OUT_SIZE:
    case BDF_OUT_USED:
    case BDF_OUT_AVAIL:
    case BDF_OUT_ITOTAL:
    case BDF_OUT_IUSED:
    case BDF_OUT_IAVAIL:
        *min_width = 5; *align_right = 1; break;
    case BDF_OUT_PCENT:
    case BDF_OUT_IPCENT:
        *min_width = 4; *align_right = 1; break;
    default:
        *min_width = 0; *align_right = 0; break;
    }
}

static void
bdf_header_text (int field, const bdf_opts *o, char *out, size_t outsz)
{
    switch (field) {
    case BDF_OUT_SOURCE: snprintf (out, outsz, "Filesystem"); break;
    case BDF_OUT_FSTYPE: snprintf (out, outsz, "Type"); break;
    case BDF_OUT_SIZE:
        if (o->hflag || o->Hflag)
            snprintf (out, outsz, "Size");
        else
            bdf_blocks_header (o, out, outsz);
        break;
    case BDF_OUT_USED: snprintf (out, outsz, "Used"); break;
    case BDF_OUT_AVAIL:
        if (o->output_count || o->hflag || o->Hflag)
            snprintf (out, outsz, "Avail");
        else
            snprintf (out, outsz, "Available");
        break;
    case BDF_OUT_PCENT:
        snprintf (out, outsz, "%s", (o->Pflag && !o->output_count && !o->hflag && !o->Hflag) ? "Capacity" : "Use%");
        break;
    case BDF_OUT_FILE: snprintf (out, outsz, "File"); break;
    case BDF_OUT_TARGET: snprintf (out, outsz, "Mounted on"); break;
    case BDF_OUT_ITOTAL: snprintf (out, outsz, "Inodes"); break;
    case BDF_OUT_IUSED: snprintf (out, outsz, "IUsed"); break;
    case BDF_OUT_IAVAIL: snprintf (out, outsz, "IFree"); break;
    case BDF_OUT_IPCENT: snprintf (out, outsz, "IUse%%"); break;
    default: snprintf (out, outsz, "?"); break;
    }
}

static void
bdf_output_value (const bdf_row *row, const bdf_opts *o, int field, char *out, size_t outsz)
{
    switch (field) {
    case BDF_OUT_SOURCE: snprintf (out, outsz, "%s", row->fs); break;
    case BDF_OUT_FSTYPE: snprintf (out, outsz, "%s", row->type); break;
    case BDF_OUT_SIZE: bdf_format_space (row->total, o, out, outsz); break;
    case BDF_OUT_USED: bdf_format_space (row->used, o, out, outsz); break;
    case BDF_OUT_AVAIL: bdf_format_space (row->avail, o, out, outsz); break;
    case BDF_OUT_PCENT:
        if (row->used || row->avail) snprintf (out, outsz, "%d%%", row->use_pct);
        else snprintf (out, outsz, "-");
        break;
    case BDF_OUT_FILE: snprintf (out, outsz, "%s", row->file); break;
    case BDF_OUT_TARGET: snprintf (out, outsz, "%s", row->path); break;
    case BDF_OUT_ITOTAL: snprintf (out, outsz, "%" PRIu64, row->inodes); break;
    case BDF_OUT_IUSED: snprintf (out, outsz, "%" PRIu64, row->iused); break;
    case BDF_OUT_IAVAIL: snprintf (out, outsz, "%" PRIu64, row->ifree); break;
    case BDF_OUT_IPCENT:
        if (row->iused || row->ifree) snprintf (out, outsz, "%d%%", row->iuse_pct);
        else snprintf (out, outsz, "-");
        break;
    default: snprintf (out, outsz, "?"); break;
    }
}

/* GNU df column minima (coreutils 9.7 field_data) and one-space separation.
   Numeric columns are right-aligned. The width is the minimum grown to the
   widest rendered cell, including the header and a --total row. The last
   column is not padded. */
#define BDF_TABLE_COLS 16

typedef struct {
    int field;
    int align_right;
    int width;
} bdf_col;

typedef struct {
    char *text;
    int width;
} bdf_cell;

typedef struct {
    bdf_col cols[BDF_TABLE_COLS];
    int ncols;
    bdf_cell *cells;
    int nrows;
    int cap;
} bdf_table;

static void
bdf_table_free (bdf_table *t)
{
    if (!t->cells)
        return;
    for (size_t i = 0; i < (size_t) t->nrows * t->ncols; i++)
        free (t->cells[i].text);
    free (t->cells);
    t->cells = NULL;
    t->nrows = t->cap = 0;
}

/* One table row per line, even for a name containing a newline. Keep
   unprintable multibyte data intact, but do not try to pad that cell. */
static int
bdf_width (char *s)
{
    mbstate_t state = { 0 };
    int width = 0;
    char *end = s;
    for (; *end; end++)
        if ((unsigned char) *end < ' ' || *end == 127)
            *end = '?';
    while (s < end) {
        if ((unsigned char) *s < 128) {
            width++;
            s++;
        } else {
            wchar_t wc;
            size_t n = mbrtowc (&wc, s, end - s, &state);
            if (n == (size_t) -1 || n == (size_t) -2 || !n)
                return -1;
            int columns = bos_wcwidth (wc);
            if (columns < 0)
                return -1;
            width += columns;
            s += n;
        }
    }
    return width;
}

/* On success the table takes the row's strings. */
static int
bdf_table_store (bdf_table *t, char **src)
{
    if (t->nrows == t->cap) {
        int ncap = t->cap ? t->cap * 2 : 8;
        bdf_cell *nv = realloc (t->cells, (size_t) ncap * t->ncols * sizeof *nv);
        if (!nv)
            return -1;
        t->cells = nv;
        t->cap = ncap;
    }
    bdf_cell *dst = t->cells + (size_t) t->nrows * t->ncols;
    for (int i = 0; i < t->ncols; i++) {
        dst[i].text = src[i];
        dst[i].width = bdf_width (src[i]);
        if (dst[i].width > t->cols[i].width)
            t->cols[i].width = dst[i].width;
    }
    t->nrows++;
    return 0;
}

static int
bdf_table_begin (bdf_table *t, const bdf_opts *o)
{
    int fields[BDF_TABLE_COLS];
    int n = 0;
    char *headers[BDF_TABLE_COLS];
    char text[64];
    int rc;

    if (o->output_count) {
        n = o->output_count;
        if (n > BDF_TABLE_COLS)
            n = BDF_TABLE_COLS;
        for (int i = 0; i < n; i++)
            fields[i] = o->output_fields[i];
    } else {
        fields[n++] = BDF_OUT_SOURCE;
        if (o->Tflag)
            fields[n++] = BDF_OUT_FSTYPE;
        if (o->iflag) {
            fields[n++] = BDF_OUT_ITOTAL;
            fields[n++] = BDF_OUT_IUSED;
            fields[n++] = BDF_OUT_IAVAIL;
            fields[n++] = BDF_OUT_IPCENT;
        } else {
            fields[n++] = BDF_OUT_SIZE;
            fields[n++] = BDF_OUT_USED;
            fields[n++] = BDF_OUT_AVAIL;
            fields[n++] = BDF_OUT_PCENT;
        }
        fields[n++] = BDF_OUT_TARGET;
    }
    t->ncols = n;
    for (int i = 0; i < n; i++) {
        int min_width = 0, align_right = 0;
        bdf_field_geom (fields[i], &min_width, &align_right);
        t->cols[i].field = fields[i];
        t->cols[i].align_right = align_right;
        t->cols[i].width = min_width;
    }
    for (int i = 0; i < n; i++) {
        bdf_header_text (fields[i], o, text, sizeof text);
        headers[i] = strdup (text);
        if (!headers[i]) {
            while (i > 0)
                free (headers[--i]);
            t->ncols = 0;
            return -1;
        }
    }
    rc = bdf_table_store (t, headers);
    if (rc < 0) {
        for (int i = 0; i < n; i++)
            free (headers[i]);
        t->ncols = 0;
    }
    return rc;
}

static void
bdf_cell_text (const bdf_row *row, const bdf_opts *o, int field, char *out, size_t outsz)
{
    if (!o->output_count && o->iflag && (o->hflag || o->Hflag)) {
        uint64_t n = 0;
        int inode = 1;
        if (field == BDF_OUT_ITOTAL)
            n = row->inodes;
        else if (field == BDF_OUT_IUSED)
            n = row->iused;
        else if (field == BDF_OUT_IAVAIL)
            n = row->ifree;
        else
            inode = 0;
        if (inode) {
            bdf_human (n, o->Hflag, out, outsz);
            return;
        }
    }
    bdf_output_value (row, o, field, out, outsz);
}

static int
bdf_table_add_row (bdf_table *t, const bdf_opts *o, const bdf_row *row)
{
    char *src[BDF_TABLE_COLS];
    int rc;

    for (int i = 0; i < t->ncols; i++) {
        int field = t->cols[i].field;
        if (field == BDF_OUT_SOURCE || field == BDF_OUT_FSTYPE
            || field == BDF_OUT_FILE || field == BDF_OUT_TARGET) {
            const char *s = "";
            if (field == BDF_OUT_SOURCE)
                s = row->fs ? row->fs : "";
            else if (field == BDF_OUT_FSTYPE)
                s = row->type ? row->type : "";
            else if (field == BDF_OUT_FILE)
                s = row->file ? row->file : "";
            else
                s = row->path ? row->path : "";
            src[i] = strdup (s);
        } else {
            char val[64];
            bdf_cell_text (row, o, field, val, sizeof val);
            src[i] = strdup (val);
        }
        if (!src[i]) {
            while (i > 0)
                free (src[--i]);
            return -1;
        }
    }
    rc = bdf_table_store (t, src);
    if (rc < 0)
        for (int i = 0; i < t->ncols; i++)
            free (src[i]);
    return rc;
}

static void
bdf_table_print (const bdf_table *t)
{
    for (int r = 0; r < t->nrows; r++) {
        const bdf_cell *cells = t->cells + (size_t) r * (size_t) t->ncols;
        for (int c = 0; c < t->ncols; c++) {
            int fill = cells[c].width < 0 ? 0 : t->cols[c].width - cells[c].width;
            if (c)
                putchar (' ');
            if (fill < 0)
                fill = 0;
            if (t->cols[c].align_right)
                for (; 0 < fill; fill--)
                    putchar (' ');
            fputs (cells[c].text, stdout);
            if (c + 1 < t->ncols)
                for (; 0 < fill; fill--)
                    putchar (' ');
        }
        putchar ('\n');
    }
}

static void
bdf_total_add (bdf_row *total, const bdf_row *row)
{
    total->fs = "total";
    total->type = "-";
    total->path = "-";
    total->file = "-";
    total->total += row->total;
    total->used += row->used;
    total->avail += row->avail;
    total->inodes += row->inodes;
    total->iused += row->iused;
    total->ifree += row->ifree;
    if (total->used + total->avail > 0)
        total->use_pct = (int) ((total->used * 100 + total->used + total->avail - 1) /
                                (total->used + total->avail));
    if (total->iused + total->ifree > 0)
        total->iuse_pct = (int) ((total->iused * 100 + total->iused + total->ifree - 1) /
                                 (total->iused + total->ifree));
}

static int
bdf_one (const char *path, const char *fs, const char *type, const char *target,
         const bdf_opts *o, bdf_table *table, int *header_emitted, bdf_row *total)
{
    bdf_row row;

    if (bdf_fill_row (path, fs, type, &row) < 0)
        return -1;
    row.path = target;
    if (table->ncols == 0 && bdf_table_begin (table, o) < 0)
        return -1;
    if (bdf_table_add_row (table, o, &row) < 0)
        return -1;
    *header_emitted = 1;
    if (total)
        bdf_total_add (total, &row);
    return 0;
}

static int
bdf_emit (bdf_table *table, const bdf_opts *o, int header_emitted, bdf_row *total)
{
    int rc = 0;

    if (o->output_count) {
        int has_source = 0;
        for (int i = 0; i < o->output_count; i++)
            has_source |= o->output_fields[i] == BDF_OUT_SOURCE;
        if (!has_source)
            total->path = "total";
    }
    if (header_emitted && o->totalflag && bdf_table_add_row (table, o, total) < 0)
        rc = -1;
    bdf_table_print (table);
    bdf_table_free (table);
    return rc;
}

/* df -a: the mount entry that owns a device number (GNU's devlist). */
typedef struct { dev_t dev; size_t index; } bdf_owner;

static void
bdf_owner_add (bdf_owner *owners, size_t *n, dev_t dev, size_t index)
{
    if (!owners) return;
    owners[*n].dev = dev;
    owners[*n].index = index;
    (*n)++;
}

enum { DF_OUTPUT = BOS_OPT_FIRST, DF_SYNC, DF_NO_SYNC, DF_TOTAL };

static int
df_main (bos_getopt *g, int nargs)
{
    const char *types[nargs + 1], *excluded[nargs + 1];
    bdf_opts o = {0};
    o.type_filter = types;
    o.exclude_type = excluded;
    o.block_size = 1024;
    int c, do_sync = 0;

    while ((c = bos_getopt_next (g)) != -1) {
        struct bos_block_size b = { .size = c == 'm' ? 1024 * 1024 : 1024 };
        switch (c) {
        case 'a': o.aflag = 1; break;
        case 'B':
            if (bos_block_size_arg (g->optarg, g->longname ? "--block-size" : "-B", &b) < 0)
                return EXECUTION_FAILURE;
            /* FALLTHROUGH */
        case 'k':
        case 'm': bdf_use_block_size (&o, &b); break;
        case 'h': o.hflag = 1; o.Hflag = 0; break;
        case 'H': o.Hflag = 1; o.hflag = 0; break;
        case 'l': o.lflag = 1; break;
        case 'i': o.iflag = 1; break;
        case 'P': o.Pflag = 1; break;
        case 'T': o.Tflag = 1; break;
        case 'F':
        case 't': o.type_filter[o.ntype++] = g->optarg; break;
        case 'x': o.exclude_type[o.nexclude++] = g->optarg; break;
        case DF_SYNC: do_sync = 1; break;
        case DF_NO_SYNC: do_sync = 0; break;
        case DF_TOTAL: o.totalflag = 1; break;
        case DF_OUTPUT: break;
        case 'v': break;        /* System V's; accepted, as GNU df does */
        case BOS_OPT_HELP: bdf_print_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("df (bash-os) 1.0"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
        /* The formats that --output rules out, at the later of the two. */
        int output = c == DF_OUTPUT || o.output_count || o.output_all;
        if (output && (o.iflag || o.Pflag || o.Tflag)) {
            bdf_diag ("options -%c and --output are mutually exclusive",
                      o.iflag ? 'i' : o.Pflag ? 'P' : 'T');
            bos_try_help ("df");
            return EXECUTION_FAILURE;
        }
        if (c == DF_OUTPUT) {
            int result = bdf_parse_output (g->optarg, &o);
            if (result == -2) bos_try_help ("df");
            else if (result < 0) builtin_error ("--output: invalid field list");
            if (result < 0) return EXECUTION_FAILURE;
        }
    }

    /* A type both selected and excluded is an error before any file
       system is looked at, as GNU df. GNU keeps the -t list newest first,
       so the messages come in that order (a2-106). */
    {
        int clash = 0;
        for (int i = o.ntype - 1; i >= 0; i--)
            for (int j = 0; j < o.nexclude; j++)
                if (strcmp (o.type_filter[i], o.exclude_type[j]) == 0) {
                    bdf_diag ("file system type %s both selected and excluded",
                              bos_q (o.type_filter[i]));
                    clash = 1;
                    break;
                }
        if (clash)
            return EXECUTION_FAILURE;
    }

    if (do_sync)
        sync ();

    if (o.output_all && o.output_count == 0) {
        static const int all[] = { BDF_OUT_SOURCE, BDF_OUT_FSTYPE, BDF_OUT_ITOTAL,
            BDF_OUT_IUSED, BDF_OUT_IAVAIL, BDF_OUT_IPCENT, BDF_OUT_SIZE, BDF_OUT_USED,
            BDF_OUT_AVAIL, BDF_OUT_PCENT, BDF_OUT_FILE, BDF_OUT_TARGET };
        for (size_t i = 0; i < sizeof all / sizeof all[0]; i++)
            if (bdf_output_add (&o, all[i]) < 0)
                return EXECUTION_FAILURE;
    }

    /* Without a size option, DF_BLOCK_SIZE, BLOCK_SIZE, then BLOCKSIZE set
       the unit, as GNU df; the first one set decides, and an invalid value
       leaves the default: 1024 bytes, or 512 under POSIXLY_CORRECT. -P keeps
       that default (x1-112). */
    if (!o.block_explicit && !o.hflag && !o.Hflag) {
        const char *spec = NULL;
        struct bos_block_size b;
        if (getenv ("POSIXLY_CORRECT"))
            o.block_size = 512;
        if (!o.Pflag) {
            spec = getenv ("DF_BLOCK_SIZE");
            if (!spec) spec = getenv ("BLOCK_SIZE");
            if (!spec) spec = getenv ("BLOCKSIZE");
        }
        if (spec && bos_parse_block_size (spec, &b) == 0)
            bdf_use_block_size (&o, &b);
    }

    int header_emitted = 0;
    int rc = EXECUTION_SUCCESS;
    bdf_row total = {0};
    bdf_row *totalp = o.totalflag ? &total : NULL;
    bdf_table table = {0};
    struct mt_table kernel = { 0 };

    /* All operands use the same snapshot. Keep the original field bytes
       for matching and replace control characters only in the output. */
    if (mt_read_table (&kernel, "/proc/self/mountinfo", NULL, '7') < 0) {
        int error = errno;
        mt_free (&kernel);
        if (!g->noperands) {
            bdf_diag ("cannot read table of mounted file systems: %s", strerror (error));
            return EXECUTION_FAILURE;
        }
    }
    if (g->noperands > 0) {
        /* Per-path mode. */
        for (int i = 0; i < g->noperands; i++) {
            const char *name = g->operands[i];
            struct stat st;
            if (stat (name, &st) < 0) {
                bdf_name_error (name, errno);
                rc = EXECUTION_FAILURE;
                continue;
            }
            const struct mt_row *m = bdf_find_mount_info (&kernel, name, st.st_dev);
            const char *display_fs = m ? m->source : name;
            const char *display_type = m ? m->type : "";
            const char *display_path = m ? m->target : name;
            if (o.lflag && bdf_is_remote (display_fs, display_type))
                continue;
            if (!bdf_type_selected (&o, display_type))
                continue;
            if (bdf_type_excluded (&o, display_type))
                continue;
            if (bdf_one (name, display_fs, display_type, display_path,
                         &o, &table, &header_emitted, totalp) < 0)
                rc = EXECUTION_FAILURE;
        }
        mt_free (&kernel);
        if (!header_emitted && rc == EXECUTION_SUCCESS) {
            bdf_diag ("no file systems processed");
            rc = EXECUTION_FAILURE;
        }
        if (bdf_emit (&table, &o, header_emitted, &total) < 0)
            rc = EXECUTION_FAILURE;
        return rc;
    }

    typedef struct {
        const char *source, *path, *type, *root;
        dev_t dev;
        int selected;
    } mount_row;
    size_t count = kernel.count;
    mount_row *mounts = count ? calloc (count, sizeof *mounts) : NULL;
    if (count && !mounts) {
        mt_free (&kernel);
        return EXECUTION_FAILURE;
    }
    for (size_t i = 0; i < count; i++) {
        const struct mt_row *m = &kernel.row[i];
        mounts[i] = (mount_row) { m->source, m->target, m->type, m->root,
                                 makedev (m->major, m->minor), 1 };
    }

    /* -a: per device, the mount entry GNU's filter_mount_list keeps. */
    bdf_owner *owners = count ? calloc (count, sizeof *owners) : NULL;
    size_t nowners = 0;
    if (count && !owners) rc = EXECUTION_FAILURE;
    for (size_t i = 0; i < count && (owners || !o.aflag); i++) {
        mount_row *m = &mounts[i];
        struct stat st;
        if ((o.lflag && bdf_is_remote (m->source, m->type))
            || (!o.aflag && bdf_dummy (m->type))
            || !bdf_type_selected (&o, m->type)
            || bdf_type_excluded (&o, m->type)) {
            m->selected = 0;
            if (o.aflag) bdf_owner_add (owners, &nowners, m->dev, i);
            continue;
        }
        if (stat (m->path, &st) == 0) m->dev = st.st_dev;
        else {
            if (o.aflag) bdf_owner_add (owners, &nowners, m->dev, i);
            continue;
        }
        if (o.aflag) {
            /* GNU filter_mount_list(devices_only): no entry is dropped, but a
               later entry can take over a device's owner record, and two
               remote entries with different sources each get one. */
            bdf_owner *seen = NULL;
            for (size_t j = nowners; j-- > 0; )
                if (owners[j].dev == m->dev) { seen = &owners[j]; break; }
            if (!seen) { bdf_owner_add (owners, &nowners, m->dev, i); continue; }
            mount_row *prev = &mounts[seen->index];
            if (!o.totalflag && bdf_is_remote (prev->source, prev->type)
                && bdf_is_remote (m->source, m->type)
                && strcmp (prev->source, m->source) != 0)
                bdf_owner_add (owners, &nowners, m->dev, i);
            else if ((strchr (m->source, '/') && !strchr (prev->source, '/'))
                     || (strlen (prev->path) > strlen (m->path)
                         && !(strlen (prev->root) < strlen (m->root)))
                     || (strcmp (prev->source, m->source) != 0
                         && strcmp (m->path, prev->path) == 0))
                seen->index = i;
            continue;
        }
        for (size_t j = 0; j < i; j++) {
            mount_row *prev = &mounts[j];
            if (!prev->selected || prev->dev != m->dev) continue;
            if (!o.totalflag && bdf_is_remote (prev->source, prev->type)
                && bdf_is_remote (m->source, m->type)
                && strcmp (prev->source, m->source) != 0) continue;
            if ((strchr (m->source, '/') && !strchr (prev->source, '/'))
                || (strlen (m->path) < strlen (prev->path)
                    && strlen (m->root) <= strlen (prev->root))
                || (strcmp (m->source, prev->source) != 0
                    && strcmp (m->path, prev->path) == 0)) {
                /* Keep the original position of the winning device. */
                mount_row tmp = *prev; *prev = *m; *m = tmp;
            }
            m->selected = 0;
            break;
        }
    }
    for (size_t i = 0; i < count; i++) {
        mount_row *m = &mounts[i];
        if (m->selected && m->path[0] == '/') {
            struct statvfs vfs;
            if (!o.aflag && statvfs (m->path, &vfs) == 0 && vfs.f_blocks == 0)
                continue;
            const char *display_type = m->type;
            if (o.aflag) {
                /* Overmounted entries have no usable statistics for their
                   original device. Like GNU df, look up the mount entry that
                   currently owns the device the mount point resolves to (an
                   overmounted ancestor hides it too) and report the type as
                   unknown when that entry names another source. */
                struct stat now;
                if (stat (m->path, &now) == 0) {
                    const mount_row *owner = NULL;
                    for (size_t j = nowners; j-- > 0; )
                        if (owners[j].dev == now.st_dev) { owner = &mounts[owners[j].index]; break; }
                    if (owner && strcmp (owner->source, m->source) != 0
                        && (!bdf_is_remote (owner->source, owner->type)
                            || !bdf_is_remote (m->source, m->type)))
                        display_type = "-";
                }
            }
            if (bdf_one (m->path, m->source, display_type, m->path,
                         &o, &table, &header_emitted, totalp) < 0)
                rc = EXECUTION_FAILURE;
        }
    }
    mt_free (&kernel);
    free (mounts);
    free (owners);
    if (!header_emitted && rc == EXECUTION_SUCCESS) {
        bdf_diag ("no file systems processed");
        rc = EXECUTION_FAILURE;
    }
    if (bdf_emit (&table, &o, header_emitted, &total) < 0)
        rc = EXECUTION_FAILURE;
    return rc;
}

int
df_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "all", BOS_NO_ARG, 'a' },
        { "block-size", BOS_REQ_ARG, 'B' },
        { "inodes", BOS_NO_ARG, 'i' },
        { "human-readable", BOS_NO_ARG, 'h' },
        { "si", BOS_NO_ARG, 'H' },
        { "local", BOS_NO_ARG, 'l' },
        { "output", BOS_OPT_ARG, DF_OUTPUT },
        { "portability", BOS_NO_ARG, 'P' },
        { "print-type", BOS_NO_ARG, 'T' },
        { "sync", BOS_NO_ARG, DF_SYNC },
        { "no-sync", BOS_NO_ARG, DF_NO_SYNC },
        { "total", BOS_NO_ARG, DF_TOTAL },
        { "type", BOS_REQ_ARG, 't' },
        { "exclude-type", BOS_REQ_ARG, 'x' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "df", "aB:iF:hHklmPTt:vx:", longopts, list);
    int rc = df_main (&g, list_length ((GENERIC_LIST *) list));
    bos_getopt_free (&g);
    return rc;
}

char *df_doc[] = {
    "Report filesystem disk space usage.",
    "",
    "    bashdf [-ahHiklmPT] [-B SIZE] [-t TYPE] [-x TYPE] [FILE...]",
    "",
    "    -a   show all filesystems",
    "    -h   human-readable sizes (powers of 1024)",
    "    -H   SI human-readable sizes (powers of 1000)",
    "    -B SIZE  scale block output by SIZE (for example 1, K, M, G)",
    "    -i   list inode usage",
    "    -k   1024-byte blocks (POSIX default)",
    "    -m   1M-byte blocks",
    "    -l   limit listing to local filesystems",
    "    -P   POSIX output format",
    "    -t TYPE  limit listing to filesystem type",
    "    -T   print filesystem type",
    "    -x TYPE  exclude filesystem type",
    "    --help     show usage and exit",
    "    --version  show version and exit",
    "    --all         show all filesystems",
    "    --human-readable  human-readable sizes (powers of 1024)",
    "    --si            SI human-readable sizes (powers of 1000)",
    "    --block-size=SIZE  scale block output by SIZE",
    "    --output[=LIST] select output columns (source,size,used,avail,pcent,target,...)",
    "    --total       show a grand-total row",
    "    --sync        flush file system buffers before reading usage",
    "    --no-sync     read usage without flushing first (the default)",
    "    --local       limit listing to local filesystems",
    "    --type=TYPE   limit listing to filesystem type",
    "    --exclude-type=TYPE  exclude filesystem type",
    "    --print-type  print filesystem type",
    "    --inodes      list inode usage (same as -i)",
    "",
    "No FILE: enumerate /proc/mounts. Pseudo-filesystems",
    "(proc/sysfs/cgroup/etc.) are filtered out.",
    (char *)NULL
};

struct builtin bashdf_struct = {
    "bashdf",
    df_builtin,
    BUILTIN_ENABLED,
    df_doc,
    "bashdf [-ahHiklmPT] [-B SIZE] [-t TYPE] [-x TYPE] [FILE...]",
    0
};
