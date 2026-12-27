/* SPDX-License-Identifier: MIT */
/* wipefs.c — list or erase filesystem, swap and partition-table signatures.
 *
 *   wipefs device              # table of detected signatures
 *   wipefs -a device           # erase every detected signature
 *   wipefs -a -n device        # report what -a would erase, write nothing
 *   wipefs -o OFFSET device    # erase the signature at OFFSET
 *
 * Output, option handling and the order of signatures follow util-linux
 * wipefs(8): a DEVICE OFFSET TYPE UUID LABEL table when listing, and one
 * "N bytes were erased at offset ..." line per erased magic string.
 * libblkid supplies the signature types and magic ranges.
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <libgen.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/fs.h>

#include "loadables.h"
#include "blkid-tags.h"
#include "gnu-longopt.h"
#include <sys/file.h>
#include <limits.h>
#include <ctype.h>

struct wsig {
    unsigned long long offset;
    size_t len;
    char type[64], usage[64];
    int is_pt, nested;
    char uuid[128];
    char label[260];
};


static int
rd (int fd, unsigned long long off, void *buf, size_t len)
{
    return pread (fd, buf, len, (off_t) off) == (ssize_t) len;
}

/* Ask for the actual magic span, not a guessed offset for a type. Hide
   already reported bytes in the probe's buffers to find backup headers
   and alternate magic strings without changing the underlying device. */
static int
probe (int fd, unsigned long long size, struct wsig **result)
{
    int count = 0, capacity = 0;
    struct wsig *list = NULL;
    blkid_probe pr = blkid_new_probe ();
    if (!pr) return 0;
    if (blkid_probe_set_device (pr, fd, 0, 0)) goto done;
    blkid_probe_enable_partitions (pr, 1);
    blkid_probe_set_partitions_flags (pr, BLKID_PARTS_MAGIC | BLKID_PARTS_FORCE_GPT);
    blkid_probe_set_superblocks_flags (pr, BLKID_SUBLKS_DEFAULT | BLKID_SUBLKS_MAGIC | BLKID_SUBLKS_USAGE);
    while (!blkid_do_probe (pr)) {
        const char *type = bos_blkid_text (pr, "TYPE");
        int pt = !*type;
        if (pt) type = bos_blkid_text (pr, "PTTYPE");
        const char *pos = bos_blkid_text (pr, pt ? "PTMAGIC_OFFSET" : "SBMAGIC_OFFSET");
        size_t len;
        const char *magic;
        if (!*type || !*pos || blkid_probe_lookup_value (pr, pt ? "PTMAGIC" : "SBMAGIC", &magic, &len))
            continue;
        char *end;
        unsigned long long off = strtoull (pos, &end, 10);
        if (*end || off > size || !len || len > size - off) continue;
        for (int i = 0; i < count; i++)
            if (list[i].offset == off) goto done;
        if (capacity == count) {
            if (capacity >= 65536) { errno = EOVERFLOW; count = -1; break; }
            capacity = capacity ? capacity * 2 : 8;
            struct wsig *more = realloc (list, (size_t)capacity * sizeof *list);
            if (!more) { count = -1; break; }
            list = more;
        }
        struct wsig *s = &list[count++];
        snprintf (s->usage, sizeof s->usage, "%s", pt ? "partition-table" : bos_blkid_text (pr, "USAGE"));
        s->offset = off;
        s->len = len;
        s->is_pt = pt;
        s->nested = pt && !blkid_probe_is_wholedisk (pr);
        snprintf (s->type, sizeof s->type, "%s", type);
        snprintf (s->label, sizeof s->label, "%s", pt ? "" : bos_blkid_text (pr, "LABEL"));
        snprintf (s->uuid, sizeof s->uuid, "%s", pt ? "" : bos_blkid_text (pr, "UUID"));
        if (!blkid_probe_hide_range (pr, off, len))
            blkid_probe_step_back (pr);
    }
done:
    *result = list;
    blkid_free_probe (pr);
    return count;
}

static int
wipefs_try (void)
{
    fprintf (stderr, "Try 'wipefs --help' for more information.\n");
    return EXECUTION_FAILURE;
}

enum { DEVICE, OFFSET, TYPE, UUID, LABEL, LENGTH, USAGE, NCOL };
static const char *const titles[] = {"DEVICE","OFFSET","TYPE","UUID","LABEL","LENGTH","USAGE"};
struct wrow { char name[256], off[24], length[24]; struct wsig sig; };
struct wformat { int cols[64], n, headings, json, raw; };

static int
columns (struct wformat *f, const char *spec)
{
    if (!spec || *spec == '+') {
        const int normal[] = {DEVICE, OFFSET, TYPE, UUID, LABEL};
        const int csv[] = {OFFSET, UUID, LABEL, TYPE};
        f->n = f->raw ? 4 : 5;
        memcpy (f->cols, f->raw ? csv : normal, f->n * sizeof (int));
        if (!spec) return 0;
        spec++;
    }
    while (*spec) {
        size_t n = strcspn (spec, ",");
        int j;
        for (j = 0; j < NCOL; j++)
            if (strlen (titles[j]) == n && !strncasecmp (titles[j], spec, n)) break;
        if (j == NCOL || f->n == 64) {
            fprintf (stderr, "wipefs: unknown column: %.*s\n", (int)n, spec);
            return -1;
        }
        f->cols[f->n++] = j;
        spec += n;
        if (*spec) spec++;
    }
    return f->n ? 0 : -1;
}

static const char *
cell (const struct wrow *r, int col)
{
    if (!r) return titles[col];
    const char *values[] = {r->name, r->off, r->sig.type, r->sig.uuid,
                            r->sig.label, r->length, r->sig.usage};
    return values[col];
}

static void
json_string (const char *s)
{
    if (!*s) { fputs ("null", stdout); return; }
    putchar ('"');
    for (; *s; s++) {
        unsigned char ch = *s;
        if (ch < 32) printf ("\\u%04x", ch);
        else {
            if (ch == '"' || ch == '\\') putchar ('\\');
            putchar (ch);
        }
    }
    putchar ('"');
}

static void
print_table (const struct wrow *rows, size_t count, const struct wformat *f)
{
    int width[NCOL] = {0};
    int json = f->json && !f->raw;
    if (json) puts ("{\n   \"signatures\": [");
    if (!count && !json) return;
    for (int j = 0; j < NCOL; j++) {
        if (f->headings) width[j] = strlen (titles[j]);
        for (size_t i = 0; i < count; i++) {
            int len = strlen (cell (rows+i, j));
            if (width[j] < len) width[j] = len;
        }
    }
    if (!f->headings) {
        const int minimum[] = {5, 5, 4, 4, 5, 6, 5};
        for (int j = 0; j < NCOL; j++)
            if (width[j] && width[j] < minimum[j]) width[j] = minimum[j];
    }
    for (size_t i = (json || f->raw || !f->headings); i <= count; i++) {
        if (json) puts (i == 1 ? "      {" : ",{");
        for (int j = 0; j < f->n; j++) {
            int col = f->cols[j];
            const char *v = cell (i ? rows+i-1 : NULL, col);
            if (json) {
                fputs ("         \"", stdout);
                for (const char *p = titles[col]; *p; p++) putchar (tolower (*p));
                fputs ("\": ", stdout);
                if (col == LENGTH) fputs (v, stdout);
                else json_string (v);
                puts (j+1 < f->n ? "," : "");
            } else if (f->raw) {
                char encoded[1100];
                if (j) putchar (',');
                if (!blkid_encode_string (v, encoded, sizeof encoded)) fputs (encoded, stdout);
            } else {
                if (j) putchar (' ');
                printf ("%-*s", j+1 < f->n ? width[col] : 0, v);
            }
        }
        if (json) fputs ("      }", stdout);
        else putchar ('\n');
    }
    if (json) puts ("\n   ]\n}");
}

static int
save_magic (const char *dir, const char *dev, unsigned long long off,
            const unsigned char *magic, size_t len)
{
    const char *base = strrchr (dev, '/');
    char *path = xmalloc (strlen (dir) + strlen (dev) + 48);
    sprintf (path, "%s/wipefs-%s-0x%08llx.bak", dir, base ? base + 1 : dev, off);
    int fd = open (path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    int failed = fd < 0 || write (fd, magic, len) != (ssize_t)len;
    if (fd >= 0 && close (fd)) failed = 1;
    if (failed) fprintf (stderr, "wipefs: %s: failed to create a signature backup: %s\n", path, strerror (errno));
    free (path);
    return failed;
}

/* Zero one magic string and say so, in util-linux's words. */
static int
erase (int fd, const char *dev, const struct wsig *s, int noact, int quiet, const char *backup)
{
    unsigned char magic[4096], zero[4096] = { 0 };
    size_t len = s->len;
    if (len > sizeof magic) return -1;
    if (!rd (fd, s->offset, magic, len)) {
        fprintf (stderr, "wipefs: %s: failed to read signature: %s\n", dev, strerror (errno));
        return -1;
    }
    if (backup && save_magic (backup, dev, s->offset, magic, len)) return -1;
    if (!noact && pwrite (fd, zero, len, (off_t) s->offset) != (ssize_t) len) {
        fprintf (stderr, "wipefs: %s: failed to erase %s magic string at offset 0x%08llx: %s\n",
                       dev, s->type, s->offset, strerror (errno));
        return -1;
    }
    if (quiet) return 0;
    printf (len == 1 ? "%s: %zu byte was erased at offset 0x%08llx (%s): "
                     : "%s: %zu bytes were erased at offset 0x%08llx (%s): ",
            dev, len, s->offset, s->type);
    for (size_t i = 0; i < len; i++)
        printf (i + 1 < len ? "%02x " : "%02x\n", magic[i]);
    return 0;
}

static int
parse_offset (const char *s, unsigned long long *out)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull (s, &end, 0);
    if (errno || s == end || *s == '-') return -1;
    if (*end) {
        const char *units = "KMGTPEZY", *unit = strchr (units, toupper ((unsigned char)*end++));
        if (!unit || (*end && strcasecmp (end, "iB") && strcasecmp (end, "B"))) return -1;
        unsigned factor = !strcasecmp (end, "B") ? 1000 : 1024;
        for (int i = 0; i <= unit - units; i++) {
            if (n > ULLONG_MAX / factor) return -1;
            n *= factor;
        }
    }
    *out = n;
    return 0;
}

static int
selected (const char *types, const char *type)
{
    if (!types) return 1;
    int invert = !strncmp (types, "no", 2);
    while (*types) {
        if (invert && !strncmp (types, "no", 2)) types += 2;
        size_t n = strcspn (types, ",");
        if (strlen (type) == n && !strncasecmp (type, types, n)) return !invert;
        types += n;
        if (*types) types++;
    }
    return invert;
}

static int
wipefs_run (bos_getopt *g, unsigned long long *offsets)
{
    int all = 0, noact = 0, quiet = 0, force = 0, noffsets = 0, c;
    struct wformat fmt = { .headings = 1 };
    const char *backup = NULL, *types = NULL, *output = NULL, *lock = get_string_value ("LOCK_BLOCK_DEVICE");
    while ((c = bos_getopt_next (g)) != -1) {
        switch (c) {
        case 'a': all = 1; break;
        case 'b': backup = g->optarg ? g->optarg : ""; break;
        case 'n': noact = 1; break;
        case 'q': quiet = 1; break;
        case 'f': force = 1; break;
        case 'i': fmt.headings = 0; break;
        case 'p': fmt.raw = 1; break;
        case 'J': fmt.json = 1; break;
        case 't': types = g->optarg; break;
        case 'O': output = g->optarg; break;
        case BOS_OPT_FIRST: lock = g->optarg ? g->optarg : "yes"; break;
        case 'o':
            if (parse_offset (g->optarg, &offsets[noffsets])) {
                fprintf (stderr, "wipefs: invalid offset argument: '%s': Invalid argument\n", g->optarg);
                return 1;
            }
            noffsets++;
            break;
        case 'V': puts ("wipefs from util-linux 2.41.5"); return 0;
        case 'h': {
            if (!g->longname) {
                puts ("\nUsage:\n wipefs [options] <device>\n"
                      "\n -a, --all              erase every matching signature"
                      "\n -b, --backup[=DIR]     save original bytes in DIR or $HOME"
                      "\n -f, --force            allow in-use devices and nested tables"
                      "\n -i, --noheadings       omit column names"
                      "\n -J, --json             emit JSON"
                      "\n -n, --no-act           leave signatures unchanged"
                      "\n -o, --offset BYTES     select a signature by position"
                      "\n -O, --output LIST      select DEVICE,OFFSET,TYPE,UUID,LABEL,LENGTH,USAGE"
                      "\n -p, --parsable         comma-separated output"
                      "\n -q, --quiet            omit erase messages"
                      "\n -t, --types LIST       include types or exclude with a no prefix"
                      "\n     --lock[=MODE]      yes, no or nonblock"
                      "\n -h, --help             show usage"
                      "\n -V, --version          show release");
                return 0;
            }
            extern char *wipefs_doc[];
            for (char **p = wipefs_doc; *p; p++) puts (*p);
            return 0;
        }
        default: return 1;
        }
        if (!!output + all + !!noffsets > 1) {
            fputs ("wipefs: mutually exclusive arguments: --output --all --offset\n", stderr);
            return 1;
        }
    }
    if (!g->noperands) { fputs ("wipefs: no device specified\n", stderr); return wipefs_try (); }
    if (columns (&fmt, output)) return 1;
    if (backup && !*backup) {
        backup = get_string_value ("HOME");
        if (!backup) { fputs ("wipefs: failed to create a signature backup, $HOME undefined\n", stderr); return 1; }
    }
    if (backup && !all && !noffsets)
        fputs ("wipefs: The --backup option is meaningless in this context\n", stderr);
    int wipe = all || noffsets, rc = EXECUTION_SUCCESS;
    size_t nrows = 0, maxrows = 0;
    struct wrow *rows = NULL;
    for (int d = 0; d < g->noperands; d++) {
        const char *dev = g->operands[d];
        struct stat st;
        /* Erasing opens for writing even when -n keeps it from writing, and
           an in-use block device is refused unless forced. The first device
           that cannot be opened ends the command. */
        int flags = wipe ? O_RDWR : O_RDONLY;
        if (wipe && !force && stat (dev, &st) == 0 && S_ISBLK (st.st_mode)) flags |= O_EXCL;
        int fd = open (dev, flags | O_CLOEXEC);
        if (fd < 0 || fstat (fd, &st) < 0) {
            fprintf (stderr, "wipefs: error: %s: probing initialization failed: %s\n", dev, strerror (errno));
            if (fd >= 0) close (fd);
            rc = EXECUTION_FAILURE;
            break;
        }
        if (wipe && lock && strcmp (lock, "no") && strcmp (lock, "0")) {
            int nb = !strcmp (lock, "nonblock");
            if (!nb && strcmp (lock, "yes") && strcmp (lock, "1")) {
                fprintf (stderr, "wipefs: unsupported lock mode: %s\n", lock);
                close (fd);
                continue;
            }
            if (flock (fd, LOCK_EX | (nb ? LOCK_NB : 0))) {
                fprintf (stderr, "wipefs: %s: device already locked\n", dev);
                close (fd);
                continue;
            }
        }
        unsigned long long size = (unsigned long long) st.st_size;
        if (S_ISBLK (st.st_mode)) { uint64_t bytes = 0; if (ioctl (fd, BLKGETSIZE64, &bytes) == 0) size = bytes; }

        struct wsig *sigs = NULL;
        int count = probe (fd, size, &sigs), found = 0;
        if (count < 0) {
            fprintf (stderr, "wipefs: %s: %s\n", dev, strerror (errno));
            free (sigs);
            close (fd);
            rc = 1;
            break;
        }
        for (int i = 0; i < count; i++)
            if (selected (types, sigs[i].type)) sigs[found++] = sigs[i];
        count = found;
        if (!wipe) {
            close (fd);
            if (nrows + found > maxrows) {
                struct wrow *grown = realloc (rows, (size_t) (nrows + found + 16) * sizeof *rows);
                if (!grown) { free (sigs); fprintf (stderr, "wipefs: out of memory\n"); rc = EXECUTION_FAILURE; break; }
                rows = grown; maxrows = nrows + found + 16;
            }
            char *copy = strdup (dev);
            for (int i = 0; i < found; i++) {
                snprintf (rows[nrows].name, sizeof rows[nrows].name, "%s", copy ? basename (copy) : dev);
                snprintf (rows[nrows].off, sizeof rows[nrows].off, "0x%llx", sigs[i].offset);
                snprintf (rows[nrows].length, sizeof rows[nrows].length, "%zu", sigs[i].len);
                rows[nrows++].sig = sigs[i];
            }
            free (copy);
            free (sigs);
            continue;
        }
        int reread = 0, ignored = 0;
        for (int k = 0; k < noffsets; k++) {
            int known = 0;
            for (int i = 0; i < count; i++) if (sigs[i].offset == offsets[k]) known = 1;
            if (!known && !quiet) {
                fprintf (stderr, "wipefs: %s: offset 0x%llx not found\n", dev, offsets[k]);
            }
        }
        for (int i = 0; i < count; i++) {
            int wanted = all;
            for (int k = 0; k < noffsets; k++) if (sigs[i].offset == offsets[k]) wanted = 1;
            if (!wanted) continue;
            if (sigs[i].nested && !force) {
                fprintf (stderr, "wipefs: %s: ignoring nested \"%s\" partition table on non-whole disk device\n",
                               dev, sigs[i].type);
                ignored = 1;
                continue;
            }
            if (erase (fd, dev, &sigs[i], noact, quiet, backup) < 0) { rc = EXECUTION_FAILURE; break; }
            if (sigs[i].is_pt) reread = 1;
        }
        free (sigs);
        if (ignored) fprintf (stderr, "wipefs: Use the --force option to force erase.\n");
        if (!noact) fsync (fd);
        if (reread && !noact && S_ISBLK (st.st_mode)) {
            errno = 0;
            ioctl (fd, BLKRRPART);
            if (!quiet) printf ("%s: calling ioctl to re-read partition table: %s\n", dev, strerror (errno));
        }
        close (fd);
        if (rc) break;
    }
    if (!rc && !wipe) print_table (rows, nrows, &fmt);
    free (rows);
    if (fflush (stdout) == EOF) rc = EXECUTION_FAILURE;
    return rc;
}

int
wipefs_builtin (WORD_LIST *list)
{
    static const struct bos_longopt opts[] = {
        {"all",0,'a'}, {"backup",BOS_OPT_ARG,'b'}, {"force",0,'f'},
        {"noheadings",0,'i'}, {"json",0,'J'}, {"no-act",0,'n'},
        {"offset",BOS_REQ_ARG,'o'}, {"output",BOS_REQ_ARG,'O'},
        {"parsable",0,'p'}, {"quiet",0,'q'}, {"types",BOS_REQ_ARG,'t'},
        {"lock",BOS_OPT_ARG,BOS_OPT_FIRST}, {"version",0,'V'}, {"help",0,'h'}, {NULL,0,0}
    };
    bos_getopt g;
    bos_getopt_init (&g, "wipefs", "abfinJo:O:pqt:Vh", opts, list);
    size_t words = 0;
    for (WORD_LIST *w = list; w; w = w->next) words++;
    unsigned long long *offsets = xmalloc ((words+1) * sizeof *offsets);
    int rc = wipefs_run (&g, offsets);
    free (offsets);
    bos_getopt_free (&g);
    return rc;
}

char *wipefs_doc[] = {
    "List or erase filesystem, swap and partition-table signatures.",
    "",
    "    wipefs device          table of detected signatures",
    "    wipefs -a device       erase every detected signature",
    "    wipefs -o OFF device   erase the signature at offset OFF",
    "    -n  write nothing      -q  no erase messages    -f  erase a device in use",
    "    -i  no table heading   -p  parsable listing",
    "",
    "Recognises vfat, swap, xfs, ext2/3/4, iso9660, ntfs, btrfs, dos and gpt.",
    (char *) NULL
};

struct builtin wipefs_struct = {
    "wipefs",
    wipefs_builtin,
    BUILTIN_ENABLED,
    wipefs_doc,
    "wipefs [-anqfip] [-o OFFSET] device...",
    0
};
