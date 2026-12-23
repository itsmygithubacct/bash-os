/* SPDX-License-Identifier: MIT */
/* ncdu.c — ncurses-free disk usage analyzer (ncdu-style) for bash-os.
 *
 *   ncdu [OPTION]... [PATH]
 *
 * Scans PATH (default '.') recursively, aggregating disk usage up the tree,
 * then presents an interactive full-screen browser — or, in batch mode, a
 * deterministic du-compatible listing suitable for scripting and tests.
 *
 * bash-os ships no ncurses (it is not linkable in the static-musl build), so
 * the full-screen browser is built on the shared _bl_screen module — an
 * ncurses-subset cell/window model with a diff-optimized refresh (only the
 * changed cells are emitted) and 24-bit truecolor — plus _bl_key for input.
 * Scan/aggregation semantics follow GNU du (and ncdu): disk usage =
 * st_blocks*512, apparent = st_size, hardlinks (st_nlink>1) counted once.
 *
 * Modes:
 *   (default, on a tty)   interactive browser
 *   --print  / -p         du-compatible listing: "<bytes>\t<path>" per dir,
 *                         post-order; the operand line carries the grand total
 *   --total  / -t         print the single aggregated byte count of PATH
 *   -o FILE               write the scan to FILE ('-' = stdout) in ncdu's
 *                         JSON export format (major 1, minor 2) and exit
 *   -f FILE               read a saved scan instead of scanning; it can be
 *                         browsed, printed (-p/-t) or re-exported (-o)
 *   (non-tty stdout falls back to --print)
 *
 * Options:
 *   -a, --apparent-size   report apparent size (st_size) instead of disk usage
 *   -x, --one-file-system stay on the starting filesystem
 *   -p, --print           batch du-compatible listing (see above)
 *   -t, --total           batch grand-total only
 *   -e, --extended        exports include uid, gid, mode and mtime
 *   --exclude PATTERN     skip items matching PATTERN (repeatable)
 *   -X, --exclude-from FILE  skip items matching any pattern in FILE
 *   -0 -1 -2 -q           accepted for compatibility; no effect
 *   -h, --help            help; -V, --version
 *
 * Interactive keys:
 *   Up/Down       move selection            Right/Enter   descend into dir
 *   Left/Backspace ascend to parent         PgUp/PgDn     page
 *   Home/End      first / last              s             sort by size (default)
 *   n             sort by name              a             toggle apparent/disk
 *   q / ESC       quit
 *
 * Reference consulted (none ported verbatim): research/refs/ncdu/src/
 *   (dir_scan.c, dirlist.c, browser.c, util.c) and GNU coreutils du.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as top.c. When statically linked into
 * bash, the combined binary is governed by bash's GPL-3+.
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
#include <dirent.h>
#include <sys/stat.h>
#include <stdint.h>
#include <time.h>
#include <fnmatch.h>

#include "_bl_screen_screen.h"   /* ncurses-subset cell/diff TUI engine */
#include "_bl_key_bl_key.h"      /* BL_KEY_* codes returned by bls_getch */
#include "loadables.h"

/* --- options ------------------------------------------------------------ */
typedef struct {
    int apparent;     /* report st_size instead of st_blocks*512 */
    int one_fs;       /* -x: stay on the starting device */
    int extended;     /* -e: record uid/gid/mode/mtime in exports */
    char **excl;      /* --exclude / -X patterns */
    int nexcl, excap;
} ndu_opt;

/* "excluded" reasons of the ncdu 1.x export format (index 0 = none). */
static const char *const ndu_excl_names[] = { NULL, "pattern", "otherfs", "kernfs", "frmlnk" };
#define NDU_EXCL_PATTERN  1
#define NDU_EXCL_OTHERFS  2
#define NDU_NEXCL         5

/* --- tree node ---------------------------------------------------------- */
typedef struct ndu_node {
    char    *name;
    off_t    disk;    /* aggregated disk bytes (st_blocks*512), deduped */
    off_t    asize;   /* aggregated apparent bytes (st_size), deduped */
    off_t    own_disk;  /* this item's own st_blocks*512 (export "dsize") */
    off_t    own_asize; /* this item's own st_size (export "asize") */
    long     items;   /* count of descendant entries (excl. self) */
    int      is_dir;
    int      err;     /* saved errno for an incomplete scan (-1: imported) */
    int      notreg;  /* neither a regular file nor a directory */
    int      hlnk;    /* non-directory with more than one link */
    int      excl;    /* index into ndu_excl_names, 0 = scanned normally */
    int      has_ext; /* uid/gid/mode/mtime below are valid */
    uint64_t nlink, uid, gid, mode;
    int64_t  mtime;
    uint64_t dev;
    uint64_t ino;
    struct ndu_node  *parent;
    struct ndu_node **child;
    int      nchild, cap;
} ndu_node;

/* report value for a node, honoring --apparent-size */
static off_t
ndu_val (const ndu_node *n, const ndu_opt *o)
{
    return o->apparent ? n->asize : n->disk;
}

/* --- hardlink dedup set: open-addressing hash over (dev,ino) ------------ */
typedef struct { dev_t dev; ino_t ino; int used; } hlslot;
typedef struct { hlslot *s; size_t cap, n; } hlset;

static uint64_t
hl_hash (dev_t dev, ino_t ino)
{
    uint64_t h = (uint64_t) ino * 1099511628211ull;
    h ^= (uint64_t) dev + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
    return h ? h : 1;
}

/* Returns 1 if (dev,ino) was already present (caller should dedup), else
   inserts it and returns 0. On allocation failure returns 0 (no dedup). */
static int
hl_seen (hlset *t, dev_t dev, ino_t ino)
{
    if (t->cap == 0 || t->n * 10 >= t->cap * 7) {
        size_t ncap = t->cap ? t->cap * 2 : 256;
        hlslot *ns = (hlslot *) calloc (ncap, sizeof *ns);
        if (!ns) return 0;
        for (size_t i = 0; i < t->cap; i++) {
            if (!t->s[i].used) continue;
            uint64_t h = hl_hash (t->s[i].dev, t->s[i].ino) & (ncap - 1);
            while (ns[h].used) h = (h + 1) & (ncap - 1);
            ns[h] = t->s[i];
        }
        free (t->s); t->s = ns; t->cap = ncap;
    }
    uint64_t h = hl_hash (dev, ino) & (t->cap - 1);
    while (t->s[h].used) {
        if (t->s[h].dev == dev && t->s[h].ino == ino) return 1;
        h = (h + 1) & (t->cap - 1);
    }
    t->s[h].used = 1; t->s[h].dev = dev; t->s[h].ino = ino; t->n++;
    return 0;
}

/* --- node helpers ------------------------------------------------------- */
static ndu_node *
ndu_new (const char *name)
{
    ndu_node *n = (ndu_node *) calloc (1, sizeof *n);
    if (!n) return NULL;
    n->name = strdup (name ? name : "");
    if (!n->name) { free (n); return NULL; }
    return n;
}

static void
ndu_free (ndu_node *n)
{
    if (!n) return;
    for (int i = 0; i < n->nchild; i++) ndu_free (n->child[i]);
    free (n->child);
    free (n->name);
    free (n);
}

static int
ndu_add_child (ndu_node *p, ndu_node *c)
{
    if (p->nchild == p->cap) {
        int nc = p->cap ? p->cap * 2 : 8;
        ndu_node **nn = (ndu_node **) realloc (p->child, (size_t) nc * sizeof *nn);
        if (!nn) return -1;
        p->child = nn; p->cap = nc;
    }
    c->parent = p;
    p->child[p->nchild++] = c;
    return 0;
}

/* join "dir" + "/" + "name" into a fresh buffer (handles trailing slash). */
static char *
ndu_join (const char *dir, const char *name)
{
    size_t dl = strlen (dir), nl = strlen (name);
    int slash = (dl > 0 && dir[dl - 1] == '/') ? 0 : 1;
    char *p = (char *) malloc (dl + (size_t) slash + nl + 1);
    if (!p) return NULL;
    memcpy (p, dir, dl);
    if (slash) p[dl] = '/';
    memcpy (p + dl + slash, name, nl + 1);
    return p;
}

/* --- exclude patterns -------------------------------------------------- */
static int
ndu_excl_add (ndu_opt *o, const char *pat)
{
    if (o->nexcl == o->excap) {
        int nc = o->excap ? o->excap * 2 : 8;
        char **t = (char **) realloc (o->excl, (size_t) nc * sizeof *t);
        if (!t) return -1;
        o->excl = t; o->excap = nc;
    }
    if (!(o->excl[o->nexcl] = strdup (pat))) return -1;
    o->nexcl++;
    return 0;
}

/* One pattern per line; trailing CR/LF dropped, empty lines skipped, as
   ncdu reads its exclude files.  Returns 0 or an errno value. */
static int
ndu_excl_file (ndu_opt *o, const char *file)
{
    FILE *f = strcmp (file, "-") ? fopen (file, "r") : stdin;
    if (!f) return errno;
    char *line = NULL; size_t cap = 0; ssize_t len; int e = 0;
    while ((len = getline (&line, &cap, f)) >= 0) {
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0) continue;
        if (ndu_excl_add (o, line) != 0) { e = ENOMEM; break; }
    }
    if (!e && ferror (f)) e = errno ? errno : EIO;
    free (line);
    if (f != stdin) fclose (f);
    return e;
}

/* ncdu's rule: a pattern excludes an item when it matches the item's
   absolute path, or the part of it after any '/'.  So ".git" skips every
   .git, and "*.o" skips every object file. */
static int
ndu_excluded (const ndu_opt *o, const char *apath)
{
    for (int i = 0; i < o->nexcl; i++) {
        if (!fnmatch (o->excl[i], apath, 0)) return 1;
        for (const char *c = apath; *c; c++)
            if (*c == '/' && c[1] && c[1] != '/' && !fnmatch (o->excl[i], c + 1, 0))
                return 1;
    }
    return 0;
}

/* --- recursive scan ----------------------------------------------------- */
/* Scans `path` (whose basename to record is `name`), returns a node or NULL
   on OOM. dev_root is the starting device (for -x).  apath is the item's
   absolute path for exclude matching (NULL when there are no patterns). */
static ndu_node *
ndu_scan (const char *path, const char *name, const ndu_opt *o,
          hlset *seen, dev_t dev_root, const char *apath)
{
    struct stat st;
    if (lstat (path, &st) != 0) {
        int scan_errno = errno;
        ndu_node *n = ndu_new (name);
        if (n) n->err = scan_errno;
        return n;
    }

    ndu_node *n = ndu_new (name);
    if (!n) return NULL;
    n->dev = (uint64_t) st.st_dev;
    n->ino = (uint64_t) st.st_ino;
    n->nlink = (uint64_t) st.st_nlink;
    n->own_disk = (off_t) st.st_blocks * 512;
    n->own_asize = st.st_size;
    n->hlnk = !S_ISDIR (st.st_mode) && st.st_nlink > 1;
    n->notreg = !S_ISDIR (st.st_mode) && !S_ISREG (st.st_mode);
    n->has_ext = 1;
    n->uid = (uint64_t) st.st_uid;
    n->gid = (uint64_t) st.st_gid;
    n->mode = (uint64_t) st.st_mode;
    n->mtime = (int64_t) st.st_mtime;

    off_t own_disk = (off_t) st.st_blocks * 512;
    off_t own_asize = st.st_size;

    /* Hardlink dedup: a regular file with >1 link counts once. */
    if (!S_ISDIR (st.st_mode) && st.st_nlink > 1) {
        if (hl_seen (seen, st.st_dev, st.st_ino)) {
            own_disk = 0; own_asize = 0;
        }
    }

    if (!S_ISDIR (st.st_mode)) {
        n->disk = own_disk;
        n->asize = own_asize;
        return n;
    }

    n->is_dir = 1;
    n->disk = own_disk;     /* directory's own block usage counts (du does) */
    /* GNU du --apparent-size reports a directory's own apparent size as 0
       (only files contribute st_size); disk mode still counts dir blocks. */
    n->asize = 0;

    /* -x: do not descend into a different filesystem. */
    if (o->one_fs && st.st_dev != dev_root) {
        n->excl = NDU_EXCL_OTHERFS;
        return n;
    }

    DIR *d = opendir (path);
    if (!d) { n->err = errno; return n; }

    /* Read child names first, then closedir, then recurse — avoids holding
       an fd open per directory level (fd exhaustion on deep trees). */
    char **names = NULL; int ncap = 0, nn = 0;
    struct dirent *de;
    for (;;) {
        errno = 0;
        de = readdir (d);
        if (!de) { if (errno) n->err = errno; break; }
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        if (nn == ncap) {
            int c2 = ncap ? ncap * 2 : 16;
            char **t = (char **) realloc (names, (size_t) c2 * sizeof *t);
            if (!t) { n->err = ENOMEM; break; }
            names = t; ncap = c2;
        }
        names[nn] = strdup (de->d_name);
        if (!names[nn]) { n->err = ENOMEM; break; }
        nn++;
    }
    if (closedir (d) != 0 && !n->err) n->err = errno;

    for (int i = 0; i < nn; i++) {
        char *cp = ndu_join (path, names[i]);
        if (!cp) { n->err = ENOMEM; free (names[i]); continue; }
        char *ap = apath ? ndu_join (apath, names[i]) : NULL;
        if (apath && !ap) { n->err = ENOMEM; free (cp); free (names[i]); continue; }
        ndu_node *c;
        if (ap && ndu_excluded (o, ap)) {
            /* Excluded items are listed but not examined, as in ncdu. */
            c = ndu_new (names[i]);
            if (c) c->excl = NDU_EXCL_PATTERN;
        } else
            c = ndu_scan (cp, names[i], o, seen, dev_root, ap);
        free (ap);
        free (cp);
        free (names[i]);
        if (!c) { n->err = ENOMEM; continue; }
        /* failed lstat: no device.  A pattern-excluded item keeps dev 0,
           which ncdu 1.22 also exports for the items it never examines. */
        if (c->err && !c->dev) c->dev = n->dev;
        if (ndu_add_child (n, c) != 0) { ndu_free (c); n->err = ENOMEM; continue; }
        n->disk  += c->disk;
        n->asize += c->asize;
        n->items += c->items + 1;
    }
    free (names);
    return n;
}

/* Keep partial directory totals useful, while reporting every incomplete
   scan and returning failure instead of presenting it as complete usage. */
static int
ndu_report_errors (const ndu_node *n, const char *path)
{
    int rc = EXECUTION_SUCCESS;
    if (n->err) {
        builtin_error ("%s: %s", path, strerror (n->err));
        rc = EXECUTION_FAILURE;
    }
    for (int i = 0; i < n->nchild; i++) {
        char *cp = ndu_join (path, n->child[i]->name);
        if (!cp) {
            builtin_error ("out of memory reporting scan of %s", path);
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (ndu_report_errors (n->child[i], cp) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
        free (cp);
    }
    return rc;
}

/* --- batch: du-compatible per-directory listing (post-order) ----------- */
static void
ndu_print_dirs (FILE *fp, const ndu_node *n, const char *path, const ndu_opt *o)
{
    if (!n->is_dir) return;
    for (int i = 0; i < n->nchild; i++) {
        if (!n->child[i]->is_dir) continue;
        char *cp = ndu_join (path, n->child[i]->name);
        if (cp) { ndu_print_dirs (fp, n->child[i], cp, o); free (cp); }
    }
    fprintf (fp, "%lld\t%s\n", (long long) ndu_val (n, o), path);
}

/* ====================================================================== */
/* ncdu 1.x JSON export (-o) and import (-f)                              */
/* ====================================================================== */
/* File layout (format major 1, minor 2):
     [1,2,{"progname":...,"progver":...,"timestamp":N},
     [{ROOT INFO},ITEM,...]]
   A directory is an array whose first element is its info object, followed
   by its items; any other item is a bare info object.  Info objects carry
   the item's own sizes (not totals): name, asize, dsize, dev (when it
   differs from the parent's), ino/hlnkc/nlink for hard links, read_error,
   notreg, excluded, and with -e uid/gid/mode/mtime.  Readers must ignore
   keys they do not know. */

#define NDU_JSON_MAJOR   1
#define NDU_JSON_MINOR   2
#define NDU_PROGVER      "1.0"
#define NDU_MAX_DEPTH    8192

static void
ndu_json_str (FILE *fp, const char *s)
{
    putc ('"', fp);
    for (const unsigned char *p = (const unsigned char *) s; *p; p++) {
        switch (*p) {
            case '"':  fputs ("\\\"", fp); break;
            case '\\': fputs ("\\\\", fp); break;
            case '\n': fputs ("\\n", fp); break;
            case '\r': fputs ("\\r", fp); break;
            case '\b': fputs ("\\b", fp); break;
            case '\t': fputs ("\\t", fp); break;
            case '\f': fputs ("\\f", fp); break;
            default:
                if (*p < 0x20 || *p == 0x7f) fprintf (fp, "\\u%04x", *p);
                else putc (*p, fp);
        }
    }
    putc ('"', fp);
}

static void
ndu_export_info (FILE *fp, const ndu_node *n, uint64_t pdev, int ext)
{
    fputs ("{\"name\":", fp);
    ndu_json_str (fp, n->name);
    if (!n->excl) {
        if (n->own_asize > 0) fprintf (fp, ",\"asize\":%llu", (unsigned long long) n->own_asize);
        if (n->own_disk > 0)  fprintf (fp, ",\"dsize\":%llu", (unsigned long long) n->own_disk);
    }
    if (n->dev != pdev) fprintf (fp, ",\"dev\":%llu", (unsigned long long) n->dev);
    if (n->hlnk) {
        fprintf (fp, ",\"ino\":%llu,\"hlnkc\":true", (unsigned long long) n->ino);
        if (n->nlink > 1) fprintf (fp, ",\"nlink\":%llu", (unsigned long long) n->nlink);
    }
    if (ext && n->has_ext)
        fprintf (fp, ",\"uid\":%llu,\"gid\":%llu,\"mode\":%llu,\"mtime\":%lld",
                 (unsigned long long) n->uid, (unsigned long long) n->gid,
                 (unsigned long long) n->mode, (long long) n->mtime);
    if (n->err) fputs (",\"read_error\":true", fp);
    if (n->notreg && !n->err && !n->excl) fputs (",\"notreg\":true", fp);
    if (n->excl > 0 && n->excl < NDU_NEXCL) {
        fputs (",\"excluded\":", fp);
        ndu_json_str (fp, ndu_excl_names[n->excl]);
    }
    putc ('}', fp);
}

/* Iterative pre-order walk so deep trees cannot exhaust the C stack.
   Returns 0, or -1 when out of memory. */
static int
ndu_export_tree (FILE *fp, const ndu_node *root, int ext)
{
    const ndu_node *n = root;
    int idx = 0;                 /* next child of n to emit */
    int *stk = NULL; int sp = 0, scap = 0;

    putc ('[', fp);
    ndu_export_info (fp, n, 0, ext);
    for (;;) {
        if (idx < n->nchild) {
            const ndu_node *c = n->child[idx];
            fputs (",\n", fp);
            if (c->is_dir) {
                if (sp == scap) {
                    int nc = scap ? scap * 2 : 64;
                    int *t = (int *) realloc (stk, (size_t) nc * sizeof *t);
                    if (!t) { free (stk); return -1; }
                    stk = t; scap = nc;
                }
                stk[sp++] = idx + 1;
                putc ('[', fp);
                ndu_export_info (fp, c, n->dev, ext);
                n = c; idx = 0;
            } else {
                ndu_export_info (fp, c, n->dev, ext);
                idx++;
            }
            continue;
        }
        putc (']', fp);
        if (n == root) break;
        n = n->parent;
        idx = stk[--sp];
    }
    free (stk);
    return 0;
}

/* Write the whole export; returns 0 on success, an errno value otherwise. */
static int
ndu_export (const ndu_node *root, const char *file, int ext)
{
    FILE *fp = stdout;
    int tostdout = !strcmp (file, "-");
    if (!tostdout) {
        fp = fopen (file, "w");
        if (!fp) return errno ? errno : EIO;
    }
    clearerr (fp);
    fprintf (fp, "[%d,%d,{\"progname\":\"ncdu\",\"progver\":\"%s\",\"timestamp\":%lld},\n",
             NDU_JSON_MAJOR, NDU_JSON_MINOR, NDU_PROGVER, (long long) time (NULL));
    int e = ndu_export_tree (fp, root, ext) != 0 ? ENOMEM : 0;
    putc (']', fp);
    if ((fflush (fp) != 0 || ferror (fp)) && !e) e = errno ? errno : EIO;
    if (!tostdout) {
        if (fclose (fp) != 0 && !e) e = errno ? errno : EIO;
    } else
        clearerr (fp);
    return e;
}

/* --- import: a small strict JSON reader --------------------------------- */
typedef struct {
    const unsigned char *b;
    size_t n, i;
    const char *err;     /* first error message */
    size_t errpos;
} ndu_jp;

static int
ndu_jfail (ndu_jp *j, const char *msg)
{
    if (!j->err) { j->err = msg; j->errpos = j->i; }
    return -1;
}

static void
ndu_jws (ndu_jp *j)
{
    while (j->i < j->n && (j->b[j->i] == ' ' || j->b[j->i] == '\t'
                           || j->b[j->i] == '\n' || j->b[j->i] == '\r'))
        j->i++;
}

static int
ndu_jpeek (ndu_jp *j)
{
    ndu_jws (j);
    return j->i < j->n ? j->b[j->i] : -1;
}

static int
ndu_jexpect (ndu_jp *j, int c, const char *msg)
{
    if (ndu_jpeek (j) != c) return ndu_jfail (j, msg);
    j->i++;
    return 0;
}

static int
ndu_jlit (ndu_jp *j, const char *lit)
{
    size_t l = strlen (lit);
    if (j->n - j->i < l || memcmp (j->b + j->i, lit, l) != 0)
        return ndu_jfail (j, "invalid JSON value");
    j->i += l;
    return 0;
}

static int
ndu_jhex4 (ndu_jp *j, unsigned *v)
{
    if (j->n - j->i < 4) return ndu_jfail (j, "invalid \\u escape");
    unsigned r = 0;
    for (int k = 0; k < 4; k++) {
        int c = j->b[j->i + k], d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return ndu_jfail (j, "invalid \\u escape");
        r = r * 16 + (unsigned) d;
    }
    j->i += 4;
    *v = r;
    return 0;
}

/* Append UTF-8 for code point u to buf (grown as needed). */
static int
ndu_jput (char **buf, size_t *len, size_t *cap, const unsigned char *p, size_t k)
{
    if (*len + k + 1 > *cap) {
        size_t nc = (*cap) * 2 + k + 1;
        char *t = (char *) realloc (*buf, nc);
        if (!t) return -1;
        *buf = t; *cap = nc;
    }
    memcpy (*buf + *len, p, k);
    *len += k;
    return 0;
}

static size_t
ndu_utf8 (unsigned long u, unsigned char *o)
{
    if (u < 0x80) { o[0] = (unsigned char) u; return 1; }
    if (u < 0x800) { o[0] = 0xc0 | (u >> 6); o[1] = 0x80 | (u & 0x3f); return 2; }
    if (u < 0x10000) {
        o[0] = 0xe0 | (u >> 12); o[1] = 0x80 | ((u >> 6) & 0x3f);
        o[2] = 0x80 | (u & 0x3f); return 3;
    }
    o[0] = 0xf0 | (u >> 18); o[1] = 0x80 | ((u >> 12) & 0x3f);
    o[2] = 0x80 | ((u >> 6) & 0x3f); o[3] = 0x80 | (u & 0x3f); return 4;
}

/* Parse a string.  With out non-NULL, store a malloc'd copy; a decoded NUL
   is rejected because names are C strings.  Raw bytes >= 0x80 pass through
   unchanged (ncdu writes file names as their raw bytes). */
static int
ndu_jstring (ndu_jp *j, char **out)
{
    if (ndu_jpeek (j) != '"') return ndu_jfail (j, "expected string");
    j->i++;
    size_t cap = 32, len = 0;
    char *buf = (char *) malloc (cap);
    if (!buf) return ndu_jfail (j, "out of memory");
    for (;;) {
        if (j->i >= j->n) { free (buf); return ndu_jfail (j, "unterminated string"); }
        unsigned c = j->b[j->i];
        unsigned char tmp[4]; size_t tl;
        if (c == '"') { j->i++; break; }
        if (c < 0x20) { free (buf); return ndu_jfail (j, "control character in string"); }
        if (c != '\\') {
            /* copy a run of plain bytes */
            size_t s = j->i;
            while (j->i < j->n && j->b[j->i] != '"' && j->b[j->i] != '\\' && j->b[j->i] >= 0x20)
                j->i++;
            if (ndu_jput (&buf, &len, &cap, j->b + s, j->i - s) != 0) {
                free (buf); return ndu_jfail (j, "out of memory");
            }
            continue;
        }
        j->i++;
        if (j->i >= j->n) { free (buf); return ndu_jfail (j, "unterminated string"); }
        c = j->b[j->i++];
        switch (c) {
            case '"': case '\\': case '/': tmp[0] = (unsigned char) c; tl = 1; break;
            case 'b': tmp[0] = '\b'; tl = 1; break;
            case 'f': tmp[0] = '\f'; tl = 1; break;
            case 'n': tmp[0] = '\n'; tl = 1; break;
            case 'r': tmp[0] = '\r'; tl = 1; break;
            case 't': tmp[0] = '\t'; tl = 1; break;
            case 'u': {
                unsigned u, lo;
                if (ndu_jhex4 (j, &u) != 0) { free (buf); return -1; }
                unsigned long cp = u;
                if (u >= 0xd800 && u <= 0xdbff) {
                    if (j->n - j->i < 6 || j->b[j->i] != '\\' || j->b[j->i + 1] != 'u') {
                        free (buf); return ndu_jfail (j, "unpaired surrogate");
                    }
                    j->i += 2;
                    if (ndu_jhex4 (j, &lo) != 0) { free (buf); return -1; }
                    if (lo < 0xdc00 || lo > 0xdfff) { free (buf); return ndu_jfail (j, "unpaired surrogate"); }
                    cp = 0x10000 + (((unsigned long) u - 0xd800) << 10) + (lo - 0xdc00);
                } else if (u >= 0xdc00 && u <= 0xdfff) {
                    free (buf); return ndu_jfail (j, "unpaired surrogate");
                }
                if (cp == 0 && out) { free (buf); return ndu_jfail (j, "NUL byte in name"); }
                tl = ndu_utf8 (cp, tmp);
                break;
            }
            default:
                j->i--;
                free (buf); return ndu_jfail (j, "invalid escape in string");
        }
        if (ndu_jput (&buf, &len, &cap, tmp, tl) != 0) { free (buf); return ndu_jfail (j, "out of memory"); }
    }
    buf[len] = '\0';
    if (out) *out = buf; else free (buf);
    return 0;
}

/* Non-negative integer that fits in 63 bits (ncdu accepts no sign,
   fraction or exponent in the fields it reads). */
static int
ndu_juint (ndu_jp *j, uint64_t *v)
{
    int c = ndu_jpeek (j);
    if (c < '0' || c > '9') return ndu_jfail (j, "expected a non-negative integer");
    uint64_t r = 0;
    while (j->i < j->n && j->b[j->i] >= '0' && j->b[j->i] <= '9') {
        unsigned d = j->b[j->i] - '0';
        if (r > (UINT64_C (0x7fffffffffffffff) - d) / 10)
            return ndu_jfail (j, "integer out of range");
        r = r * 10 + d;
        j->i++;
    }
    if (j->i < j->n && (j->b[j->i] == '.' || j->b[j->i] == 'e' || j->b[j->i] == 'E'))
        return ndu_jfail (j, "expected a non-negative integer");
    *v = r;
    return 0;
}

static int
ndu_jbool (ndu_jp *j, int *v)
{
    int c = ndu_jpeek (j);
    if (c == 't') { *v = 1; return ndu_jlit (j, "true"); }
    if (c == 'f') { *v = 0; return ndu_jlit (j, "false"); }
    return ndu_jfail (j, "expected true or false");
}

/* Skip any JSON value (used for keys this reader does not know). */
static int
ndu_jskip (ndu_jp *j, int depth)
{
    if (depth > NDU_MAX_DEPTH) return ndu_jfail (j, "nesting too deep");
    int c = ndu_jpeek (j);
    switch (c) {
        case '"': return ndu_jstring (j, NULL);
        case 't': return ndu_jlit (j, "true");
        case 'f': return ndu_jlit (j, "false");
        case 'n': return ndu_jlit (j, "null");
        case '{': case '[': {
            int close = c == '{' ? '}' : ']';
            j->i++;
            if (ndu_jpeek (j) == close) { j->i++; return 0; }
            for (;;) {
                if (c == '{') {
                    if (ndu_jstring (j, NULL) != 0) return -1;
                    if (ndu_jexpect (j, ':', "expected ':'") != 0) return -1;
                }
                if (ndu_jskip (j, depth + 1) != 0) return -1;
                int d = ndu_jpeek (j);
                if (d == close) { j->i++; return 0; }
                if (d != ',') return ndu_jfail (j, c == '{' ? "expected ',' or '}'" : "expected ',' or ']'");
                j->i++;
            }
        }
        default:
            if (c == '-' || (c >= '0' && c <= '9')) {
                size_t s = j->i;
                if (j->b[j->i] == '-') j->i++;
                while (j->i < j->n && j->b[j->i] && strchr ("0123456789.eE+-", j->b[j->i])) j->i++;
                if (j->i == s || (j->i == s + 1 && j->b[s] == '-'))
                    return ndu_jfail (j, "invalid number");
                return 0;
            }
            return ndu_jfail (j, "invalid JSON value");
    }
}

/* Parse an info object into n.  *has_dev reports whether "dev" was given. */
static int
ndu_jinfo (ndu_jp *j, ndu_node *n, int *has_dev)
{
    size_t start = j->i;
    int have_name = 0, have_ext = 0;
    *has_dev = 0;
    if (ndu_jexpect (j, '{', "expected item information object") != 0) return -1;
    if (ndu_jpeek (j) == '}') { j->i++; }
    else for (;;) {
        char *key = NULL;
        if (ndu_jstring (j, &key) != 0) return -1;
        if (ndu_jexpect (j, ':', "expected ':'") != 0) { free (key); return -1; }
        uint64_t u = 0; int b = 0, r = 0;
        if (!strcmp (key, "name")) {
            char *nm = NULL;
            r = ndu_jstring (j, &nm);
            if (r == 0) { free (n->name); n->name = nm; have_name = 1; }
        }
        else if (!strcmp (key, "asize")) { r = ndu_juint (j, &u); n->own_asize = (off_t) u; }
        else if (!strcmp (key, "dsize")) { r = ndu_juint (j, &u); n->own_disk = (off_t) u; }
        else if (!strcmp (key, "dev"))   { r = ndu_juint (j, &u); n->dev = u; *has_dev = 1; }
        else if (!strcmp (key, "ino"))   { r = ndu_juint (j, &u); n->ino = u; }
        else if (!strcmp (key, "nlink")) { r = ndu_juint (j, &u); n->nlink = u; }
        else if (!strcmp (key, "uid"))   { r = ndu_juint (j, &u); n->uid = u; have_ext = 1; }
        else if (!strcmp (key, "gid"))   { r = ndu_juint (j, &u); n->gid = u; have_ext = 1; }
        else if (!strcmp (key, "mode"))  { r = ndu_juint (j, &u); n->mode = u; have_ext = 1; }
        else if (!strcmp (key, "mtime")) { r = ndu_juint (j, &u); n->mtime = (int64_t) u; have_ext = 1; }
        else if (!strcmp (key, "hlnkc"))      { r = ndu_jbool (j, &b); n->hlnk = b; }
        else if (!strcmp (key, "read_error")) { r = ndu_jbool (j, &b); n->err = b ? -1 : 0; }
        else if (!strcmp (key, "notreg"))     { r = ndu_jbool (j, &b); n->notreg = b; }
        else if (!strcmp (key, "excluded")) {
            char *ex = NULL;
            r = ndu_jstring (j, &ex);
            if (r == 0) {
                n->excl = NDU_EXCL_PATTERN;   /* unknown reasons read as "pattern" */
                for (int k = 1; k < NDU_NEXCL; k++)
                    if (!strcmp (ex, ndu_excl_names[k])) n->excl = k;
                free (ex);
            }
        }
        else r = ndu_jskip (j, 0);
        free (key);
        if (r != 0) return -1;
        int d = ndu_jpeek (j);
        if (d == '}') { j->i++; break; }
        if (d != ',') return ndu_jfail (j, "expected ',' or '}'");
        j->i++;
    }
    if (!have_name) {
        if (!j->err) { j->err = "no name field in item information object"; j->errpos = start; }
        return -1;
    }
    n->has_ext = have_ext;
    return 0;
}

/* Parse one item (object = file, array = directory) below parent (NULL for
   the root), computing totals the same way a scan does. */
static ndu_node *
ndu_jitem (ndu_jp *j, ndu_node *parent, int depth, hlset *seen)
{
    if (depth > NDU_MAX_DEPTH) { ndu_jfail (j, "nesting too deep"); return NULL; }
    int c = ndu_jpeek (j);
    int is_dir = c == '[';
    if (c != '[' && c != '{') { ndu_jfail (j, "expected item"); return NULL; }
    if (is_dir) j->i++;
    ndu_node *n = ndu_new ("");
    if (!n) { ndu_jfail (j, "out of memory"); return NULL; }
    int has_dev;
    if (ndu_jinfo (j, n, &has_dev) != 0) { ndu_free (n); return NULL; }
    if (!has_dev && parent) n->dev = parent->dev;
    n->is_dir = is_dir;
    n->parent = parent;
    if (!is_dir) {
        n->disk = n->own_disk;
        n->asize = n->own_asize;
        if (n->hlnk && hl_seen (seen, (dev_t) n->dev, (ino_t) n->ino)) {
            n->disk = 0; n->asize = 0;
        }
        return n;
    }
    n->disk = n->own_disk;
    n->asize = 0;            /* as in a scan: directories add no apparent size */
    for (;;) {
        int d = ndu_jpeek (j);
        if (d == ']') { j->i++; break; }
        if (d != ',') { ndu_jfail (j, "expected ',' or ']'"); ndu_free (n); return NULL; }
        j->i++;
        ndu_node *ch = ndu_jitem (j, n, depth + 1, seen);
        if (!ch) { ndu_free (n); return NULL; }
        if (ndu_add_child (n, ch) != 0) {
            ndu_free (ch); ndu_free (n); ndu_jfail (j, "out of memory"); return NULL;
        }
        n->disk  += ch->disk;
        n->asize += ch->asize;
        n->items += ch->items + 1;
    }
    return n;
}

/* Read FILE ("-" = standard input) and build the tree it describes. */
static ndu_node *
ndu_import (const char *file)
{
    int fd = STDIN_FILENO;
    if (strcmp (file, "-")) {
        fd = open (file, O_RDONLY | O_CLOEXEC);
        if (fd < 0) { builtin_error ("%s: %s", file, strerror (errno)); return NULL; }
    }
    size_t cap = 65536, len = 0;
    unsigned char *buf = (unsigned char *) malloc (cap);
    int rerr = buf ? 0 : ENOMEM;
    while (!rerr) {
        if (len == cap) {
            unsigned char *t = (unsigned char *) realloc (buf, cap * 2);
            if (!t) { rerr = ENOMEM; break; }
            buf = t; cap *= 2;
        }
        ssize_t r = read (fd, buf + len, cap - len);
        if (r < 0) { if (errno == EINTR) continue; rerr = errno; break; }
        if (r == 0) break;
        len += (size_t) r;
    }
    if (fd != STDIN_FILENO) close (fd);
    if (rerr) {
        builtin_error ("%s: %s", file, strerror (rerr));
        free (buf);
        return NULL;
    }

    ndu_jp j; memset (&j, 0, sizeof j);
    j.b = buf; j.n = len;
    ndu_node *root = NULL;
    uint64_t major = 0, minor = 0;
    hlset seen; memset (&seen, 0, sizeof seen);
    if (ndu_jexpect (&j, '[', "expected JSON array") == 0
        && ndu_juint (&j, &major) == 0) {
        if (major != NDU_JSON_MAJOR) {
            j.errpos = j.i; j.err = "incompatible major format version";
        } else if (ndu_jexpect (&j, ',', "expected ','") == 0
                   && ndu_juint (&j, &minor) == 0
                   && ndu_jexpect (&j, ',', "expected ','") == 0) {
            if (ndu_jpeek (&j) != '{')
                ndu_jfail (&j, "expected metadata object");
            else if (ndu_jskip (&j, 0) == 0
                     && ndu_jexpect (&j, ',', "expected ','") == 0) {
                if (ndu_jpeek (&j) != '[')
                    ndu_jfail (&j, "top-level item must be a directory");
                else if ((root = ndu_jitem (&j, NULL, 0, &seen)) != NULL) {
                    if (ndu_jexpect (&j, ']', "expected ']'") == 0
                        && ndu_jpeek (&j) != -1)
                        ndu_jfail (&j, "trailing data after export");
                    if (j.err) { ndu_free (root); root = NULL; }
                }
            }
        }
    }
    free (seen.s);
    if (!root) {
        size_t line = 1, col = 0;
        for (size_t k = 0; k < j.errpos && k < len; k++) {
            if (buf[k] == '\n') { line++; col = 0; } else col++;
        }
        builtin_error ("%s: line %zu byte %zu: %s", file, line, col,
                       j.err ? j.err : "invalid export");
    }
    free (buf);
    return root;
}

/* --- human-readable size (TUI only; ncdu-style, binary units) ---------- */
static void
ndu_human (off_t v, char *buf, size_t cap)
{
    static const char *u[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB" };
    double d = (double) v; int i = 0;
    while (d >= 1024.0 && i < 5) { d /= 1024.0; i++; }
    if (i == 0) snprintf (buf, cap, "%5lld   B", (long long) v);
    else        snprintf (buf, cap, "%6.1f %s", d, u[i]);
}

/* ====================================================================== */
/* Interactive browser                                                    */
/* ====================================================================== */

/* Terminal lifecycle, raw mode, winsize, alt-screen, cursor and the
   diff-optimized frame emit are all owned by the shared _bl_screen module;
   ncdu just draws cells and calls bls_refresh(). */

/* sort comparators over a node's child[] */
typedef enum { NDU_SORT_SIZE, NDU_SORT_NAME } ndu_sortmode;
static ndu_sortmode ndu_sort = NDU_SORT_SIZE;
static int          ndu_sort_apparent = 0;

static int
ndu_cmp (const void *pa, const void *pb)
{
    const ndu_node *a = *(const ndu_node *const *) pa;
    const ndu_node *b = *(const ndu_node *const *) pb;
    if (ndu_sort == NDU_SORT_NAME)
        return strcmp (a->name, b->name);
    off_t va = ndu_sort_apparent ? a->asize : a->disk;
    off_t vb = ndu_sort_apparent ? b->asize : b->disk;
    if (va < vb) return 1;          /* descending */
    if (va > vb) return -1;
    return strcmp (a->name, b->name);
}

static void
ndu_sort_children (ndu_node *n, ndu_sortmode mode, int apparent)
{
    ndu_sort = mode; ndu_sort_apparent = apparent;
    if (n->nchild > 1)
        qsort (n->child, (size_t) n->nchild, sizeof n->child[0], ndu_cmp);
}

/* Draw the browser frame for `cur` into the screen's stdscr cell buffer; the
   _bl_screen diff engine emits only what changed when bls_refresh() runs.
   A 24-bit truecolor header/footer bar + colored directory rows exercise the
   new color path; on the linux console these down-convert to the 16-color
   palette automatically. */
static void
ndu_render (bls_win *win, ndu_node *cur, int sel, int top, const ndu_opt *o)
{
    int cols = bls_cols (), rows = bls_lines ();
    if (cols > 1400) cols = 1400;
    int body = rows - 2;               /* minus header + footer */
    if (body < 1) body = 1;

    bls_erase (win);

    /* compose the current full path for the header */
    char path[768]; size_t pl = 0; path[0] = '\0';
    {
        ndu_node *chain[256]; int cn = 0;
        for (ndu_node *p = cur; p && cn < 256; p = p->parent) chain[cn++] = p;
        for (int i = cn - 1; i >= 0; i--) {
            const char *nm = chain[i]->name;
            size_t add = strlen (nm);
            if (pl + add + 2 >= sizeof path) break;
            if (pl > 0 && path[pl - 1] != '/') path[pl++] = '/';
            memcpy (path + pl, nm, add); pl += add; path[pl] = '\0';
        }
    }
    char tot[32]; ndu_human (ndu_val (cur, o), tot, sizeof tot);
    char hdr[1600], bar[1600];
    snprintf (hdr, sizeof hdr, " ncdu  %s  [%s%s]  %ld items",
              path, tot, o->apparent ? " apparent" : "", cur->items);
    snprintf (bar, sizeof bar, "%-*.*s", cols, cols, hdr);
    bls_attrset (win, BLS_A_BOLD);
    bls_setfg (win, BLS_RGB (16, 16, 24));
    bls_setbg (win, BLS_RGB (120, 170, 255));
    bls_mvaddstr (win, 0, 0, bar);

    /* largest child for the bar graph */
    off_t maxv = 1;
    for (int i = 0; i < cur->nchild; i++) {
        off_t v = ndu_val (cur->child[i], o);
        if (v > maxv) maxv = v;
    }

    int shown = 0;
    for (int i = top; i < cur->nchild && shown < body; i++, shown++) {
        ndu_node *c = cur->child[i];
        char sz[32]; ndu_human (ndu_val (c, o), sz, sizeof sz);
        int barw = 10;
        off_t v = ndu_val (c, o);
        int fill = (int) ((double) v / (double) maxv * barw + 0.5);
        if (fill > barw) fill = barw;
        if (fill < 0) fill = 0;
        char gb[16]; int bi = 0;
        gb[bi++] = '[';
        for (int k = 0; k < barw; k++) gb[bi++] = k < fill ? '#' : ' ';
        gb[bi++] = ']'; gb[bi] = '\0';
        char line[1600], fit[1600];
        snprintf (line, sizeof line, "%c%c%s %s %s%s",
                  c->err ? '!' : ' ', (i == sel ? '>' : ' '), sz, gb,
                  c->name, c->is_dir ? "/" : " ");
        snprintf (fit, sizeof fit, "%-*.*s", cols, cols, line);
        bls_attrset (win, i == sel ? BLS_A_REVERSE : BLS_A_NORMAL);
        bls_setbg (win, BLS_DEFAULT);
        bls_setfg (win, c->is_dir ? BLS_RGB (120, 200, 255) : BLS_DEFAULT);
        bls_mvaddstr (win, 1 + shown, 0, fit);
    }

    /* footer */
    snprintf (bar, sizeof bar, "%-*.*s", cols, cols,
        " up/dn move  right/enter open  left up  s size  n name  a apparent  q quit");
    bls_attrset (win, BLS_A_BOLD);
    bls_setfg (win, BLS_RGB (16, 16, 24));
    bls_setbg (win, BLS_RGB (120, 170, 255));
    bls_mvaddstr (win, rows - 1, 0, bar);

    bls_attrset (win, BLS_A_NORMAL);
    bls_setfg (win, BLS_DEFAULT); bls_setbg (win, BLS_DEFAULT);
    bls_move (win, rows - 1, 0);
    bls_refresh (win);
}

static int
ndu_browse (ndu_node *root, ndu_opt *o)
{
    bls_stop_key (1);
    if (bls_init () != 0) { builtin_error ("not a terminal"); return EXECUTION_FAILURE; }
    bls_win *win = bls_stdscr ();

    ndu_node *cur = root;
    ndu_sortmode mode = NDU_SORT_SIZE;
    ndu_sort_children (cur, mode, o->apparent);
    int sel = 0, top = 0;
    int rc = EXECUTION_SUCCESS;

    for (;;) {
        int body = bls_lines () - 2; if (body < 1) body = 1;
        if (sel < 0) sel = 0;
        if (cur->nchild > 0 && sel > cur->nchild - 1) sel = cur->nchild - 1;
        if (sel < top) top = sel;
        if (sel >= top + body) top = sel - body + 1;
        if (top < 0) top = 0;

        ndu_render (win, cur, sel, top, o);

        int k = bls_getch ();
        if (k == BLS_KEY_NONE) break;
        if (k == 0x03 || k == BL_KEY_ESC || k == 'q' || k == 'Q') break;

        switch (k) {
            case BL_KEY_UP:   if (sel > 0) sel--; break;
            case BL_KEY_DOWN: if (sel < cur->nchild - 1) sel++; break;
            case BL_KEY_PGUP: sel -= body; if (sel < 0) sel = 0; break;
            case BL_KEY_PGDN: sel += body; if (sel > cur->nchild - 1) sel = cur->nchild - 1; break;
            case BL_KEY_HOME: sel = 0; break;
            case BL_KEY_END:  sel = cur->nchild - 1; break;
            case BL_KEY_RIGHT:
            case BL_KEY_RET:
            case '\r': case '\n':
                if (cur->nchild > 0 && cur->child[sel]->is_dir
                    && cur->child[sel]->nchild > 0) {
                    cur = cur->child[sel];
                    ndu_sort_children (cur, mode, o->apparent);
                    sel = 0; top = 0;
                }
                break;
            case BL_KEY_LEFT:
            case BL_KEY_BS:
                if (cur->parent) {
                    ndu_node *child = cur;
                    cur = cur->parent;
                    /* restore selection to the directory we came from */
                    sel = 0;
                    for (int i = 0; i < cur->nchild; i++)
                        if (cur->child[i] == child) { sel = i; break; }
                    top = 0;
                }
                break;
            case 's': case 'S':
                mode = NDU_SORT_SIZE; ndu_sort_children (cur, mode, o->apparent);
                sel = 0; top = 0; break;
            case 'n':
                mode = NDU_SORT_NAME; ndu_sort_children (cur, mode, o->apparent);
                sel = 0; top = 0; break;
            case 'a': case 'A':
                o->apparent = !o->apparent;
                ndu_sort_children (cur, mode, o->apparent);
                break;
            default: break;
        }
    }

    bls_end ();
    return rc;
}

/* --- builtin entry ------------------------------------------------------ */
static void
ndu_help (void)
{
    puts ("Disk usage analyzer (ncdu-style, ncurses-free).");
    puts ("");
    puts ("    ncdu [OPTION]... [PATH]");
    puts ("    ncdu [OPTION]... -f FILE");
    puts ("");
    puts ("    -a, --apparent-size   report apparent size (st_size)");
    puts ("    -x, --one-file-system stay on the starting filesystem");
    puts ("    -p, --print           du-compatible listing (batch)");
    puts ("    -t, --total           print grand total only (batch)");
    puts ("    -o FILE               save the scan to FILE ('-' = stdout) as ncdu JSON");
    puts ("    -f FILE               load a saved scan from FILE ('-' = stdin)");
    puts ("    -e, --extended        include owner, mode and mtime in saved scans");
    puts ("    --exclude PATTERN     leave out items whose path matches PATTERN");
    puts ("    -X, --exclude-from FILE  leave out items matching a pattern in FILE");
    puts ("    -h, --help            show this help");
    puts ("    -V, --version         show version");
    puts ("");
    puts ("Keys: up/dn move, right/enter descend, left/backspace up, s/n sort, a apparent, q quit.");
}

static int
ndu_main (WORD_LIST *list, ndu_opt *o)
{
    int do_print = 0, do_total = 0, end_opts = 0;
    const char *path = NULL, *out_file = NULL, *in_file = NULL;

    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word;
        if (!end_opts && !strcmp (w, "--")) { end_opts = 1; continue; }
        if (!end_opts && (!strcmp (w, "-h") || !strcmp (w, "--help"))) { ndu_help (); return EXECUTION_SUCCESS; }
        if (!end_opts && (!strcmp (w, "-V") || !strcmp (w, "--version"))) {
            puts ("ncdu 1.0 (bash-loadable, ncurses-free)"); return EXECUTION_SUCCESS;
        }
        if (!end_opts && !strcmp (w, "--apparent-size")) { o->apparent = 1; continue; }
        if (!end_opts && !strcmp (w, "--one-file-system")) { o->one_fs = 1; continue; }
        if (!end_opts && !strcmp (w, "--print")) { do_print = 1; continue; }
        if (!end_opts && !strcmp (w, "--total")) { do_total = 1; continue; }
        if (!end_opts && !strcmp (w, "--extended")) { o->extended = 1; continue; }
        if (!end_opts && !strcmp (w, "--no-extended")) { o->extended = 0; continue; }
        /* --exclude PATTERN and --exclude-from FILE, the value attached
           with '=' or as the next word. */
        if (!end_opts && ((!strncmp (w, "--exclude", 9) && (!w[9] || w[9] == '='))
                          || (!strncmp (w, "--exclude-from", 14) && (!w[14] || w[14] == '=')))) {
            int from = w[9] == '-';
            const char *eq = strchr (w, '=');
            const char *arg = eq ? eq + 1 : NULL;
            if (!arg) {
                if (!p->next) {
                    builtin_error ("%s: option requires an argument", w);
                    builtin_usage (); return EX_USAGE;
                }
                p = p->next;
                arg = p->word->word;
            }
            if (from) {
                int e = ndu_excl_file (o, arg);
                if (e) { builtin_error ("cannot open %s: %s", arg, strerror (e)); return EXECUTION_FAILURE; }
            } else if (ndu_excl_add (o, arg) != 0) {
                builtin_error ("out of memory"); return EXECUTION_FAILURE;
            }
            continue;
        }
        /* short flags, combinable (-ax); -o FILE and -f FILE take an
           argument, attached (-ofile) or as the next word. */
        if (!end_opts && w[0] == '-' && w[1] && w[1] != '-') {
            for (const char *c = w + 1; *c; c++) {
                if (*c == 'a') o->apparent = 1;
                else if (*c == 'x') o->one_fs = 1;
                else if (*c == 'p') do_print = 1;
                else if (*c == 't') do_total = 1;
                else if (*c == 'e') o->extended = 1;
                else if (*c == '0' || *c == '1' || *c == '2' || *c == 'q') ;  /* UI-only */
                else if (*c == 'o' || *c == 'f' || *c == 'X') {
                    const char *arg = c[1] ? c + 1 : NULL;
                    if (!arg) {
                        if (!p->next) {
                            builtin_error ("-%c: option requires an argument", *c);
                            builtin_usage (); return EX_USAGE;
                        }
                        p = p->next;
                        arg = p->word->word;
                    }
                    if (*c == 'o') out_file = arg;
                    else if (*c == 'f') in_file = arg;
                    else {
                        int e = ndu_excl_file (o, arg);
                        if (e) { builtin_error ("cannot open %s: %s", arg, strerror (e)); return EXECUTION_FAILURE; }
                    }
                    break;
                }
                else {
                    builtin_error ("invalid option: %s", w);
                    builtin_usage (); return EX_USAGE;
                }
            }
            continue;
        }
        if (!end_opts && w[0] == '-' && w[1] == '-') {
            builtin_error ("invalid option: %s", w);
            builtin_usage (); return EX_USAGE;
        }
        if (path) { builtin_error ("only one PATH allowed"); return EX_USAGE; }
        path = w;
    }
    if (out_file && (do_print || do_total)) {
        builtin_error ("-o cannot be combined with -p or -t");
        return EX_USAGE;
    }
    if (in_file && path) {
        builtin_error ("-f reads a saved scan; no PATH may be given");
        return EX_USAGE;
    }

    ndu_node *root;
    int rc = EXECUTION_SUCCESS;
    if (in_file) {
        /* Import: the saved tree replaces a scan; its root name is the
           scanned directory as recorded by the exporter. */
        root = ndu_import (in_file);
        if (!root) return EXECUTION_FAILURE;
        path = root->name;
    } else {
        if (!path) path = ".";
        hlset seen; memset (&seen, 0, sizeof seen);
        struct stat rst;
        if (lstat (path, &rst) != 0) {
            builtin_error ("%s: %s", path, strerror (errno));
            return EXECUTION_FAILURE;
        }
        char *full = NULL;
        if (out_file) {
            /* An export names its root by absolute path and must be a
               directory (the format has no file-only form). */
            if (!S_ISDIR (rst.st_mode)) {
                builtin_error ("%s: %s", path, strerror (ENOTDIR));
                return EXECUTION_FAILURE;
            }
            full = realpath (path, NULL);
            if (!full) {
                builtin_error ("%s: %s", path, strerror (errno));
                return EXECUTION_FAILURE;
            }
        }
        /* Patterns are matched against absolute paths, as ncdu does. */
        char *apath = NULL;
        if (o->nexcl && !(apath = full ? strdup (full) : realpath (path, NULL)))
            apath = strdup (path);
        root = ndu_scan (path, full ? full : path, o, &seen, rst.st_dev, apath);
        free (apath);
        free (full);
        free (seen.s);
        if (!root) { builtin_error ("out of memory scanning %s", path); return EXECUTION_FAILURE; }
        /* Exports record unreadable entries as read_error, as ncdu does,
           instead of diagnosing them. */
        if (!out_file)
            rc = ndu_report_errors (root, path);
        /* The operand may have disappeared between the initial stat and scan.
           A failed stat has no usable total or listing row to print. */
        if (root->err && !root->is_dir) { ndu_free (root); return out_file ? EXECUTION_FAILURE : rc; }
    }

    if (out_file) {
        int e = ndu_export (root, out_file, o->extended);
        if (e) {
            builtin_error ("%s: %s", strcmp (out_file, "-") ? out_file : "write error", strerror (e));
            rc = EXECUTION_FAILURE;
        }
    } else if (do_total) {
        printf ("%lld\n", (long long) ndu_val (root, o));
    } else if (do_print || !isatty (STDOUT_FILENO)) {
        if (root->is_dir)
            ndu_print_dirs (stdout, root, path, o);
        else
            printf ("%lld\t%s\n", (long long) ndu_val (root, o), path);
    } else {
        if (!root->is_dir) {
            printf ("%lld\t%s\n", (long long) ndu_val (root, o), path);
        } else {
            if (ndu_browse (root, o) != EXECUTION_SUCCESS)
                rc = EXECUTION_FAILURE;
        }
    }

    ndu_free (root);
    return rc;
}

int
ncdu_builtin (WORD_LIST *list)
{
    ndu_opt o; memset (&o, 0, sizeof o);
    int rc = ndu_main (list, &o);
    for (int i = 0; i < o.nexcl; i++) free (o.excl[i]);
    free (o.excl);
    return rc;
}

char *ncdu_doc[] = {
    "Disk usage analyzer (ncdu-style, ncurses-free).",
    "",
    "    ncdu [OPTION]... [PATH]",
    "    ncdu [OPTION]... -f FILE",
    "",
    "Scans PATH (default '.') and presents an interactive full-screen browser",
    "(raw termios + ANSI, no ncurses). Disk usage follows GNU du: blocks*512,",
    "hardlinks counted once. Non-tty stdout falls back to a du-compatible listing.",
    "Scan errors are diagnosed and return failure; unavailable operands emit no row.",
    "-o saves the scan in ncdu's JSON export format instead (unreadable entries are",
    "marked read_error there); -f loads such a file in place of a scan.",
    "",
    "Options:",
    "    -a, --apparent-size   report apparent size (st_size)",
    "    -x, --one-file-system stay on the starting filesystem",
    "    -p, --print           du-compatible per-directory listing (batch)",
    "    -t, --total           print grand total bytes only (batch)",
    "    -o FILE               save the scan to FILE ('-' = stdout) as ncdu JSON",
    "    -f FILE               load a saved scan from FILE ('-' = stdin)",
    "    -e, --extended        include owner, mode and mtime in saved scans",
    "    --exclude PATTERN     leave out items whose path matches PATTERN",
    "    -X, --exclude-from FILE  leave out items matching a pattern in FILE",
    "    -h, --help            show this help",
    "    -V, --version         show version",
    "",
    "Keys: up/dn move, right/enter descend, left up, s/n sort, a apparent, q quit.",
    (char *) NULL
};

struct builtin ncdu_struct = {
    "ncdu",
    ncdu_builtin,
    BUILTIN_ENABLED,
    ncdu_doc,
    "ncdu [-aeptx] [--exclude PAT] [-X FILE] [-o FILE] [-f FILE | PATH]",
    0
};
