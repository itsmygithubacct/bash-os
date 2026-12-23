/* SPDX-License-Identifier: MIT */
/* hardlink: replace equal files by hard links to one of them. Written for
   bash-os from hardlink(1) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <regex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "util-size.h"

#ifndef FICLONE
#define FICLONE _IOW (0x94, 9, int)
#endif

#define HL_TEMPORARY ".hardlink-temporary"

/* A name, the length of what comes before its last component, and of the
   directory from the command line it was found in. */
typedef struct hl_name { struct hl_name *next; size_t top, base; int joined; char path[]; } hl_name;
typedef struct { struct stat st; int tree; hl_name *names; } hl_file;
enum { HL_REFLINK_NEVER, HL_REFLINK_AUTO, HL_REFLINK_ALWAYS };

static WORD_LIST *hl_words;
static const char *hl_prog, *hl_method;
static struct {
    int dir, name, first_tree, most, least, oldest, any_owner, any_mode, any_time, xattrs;
    int dry, list, zero, quiet, verbose, mount, reflink, skip_reflinks;
    uint64_t smallest, largest;
    regex_t *include, *exclude, *subtree;
    int includes, excludes, subtrees;
} hl;
static hl_file *hl_files;
static size_t hl_count, hl_room;
static struct { uint64_t files, linked, xattrs, compared, saved; } hl_done;

static int
hl_match (const regex_t *re, int n, const char *path)
{
    while (n-- > 0)
        if (!regexec (re++, path, 0, NULL, 0))
            return 1;
    return 0;
}

static void
hl_regex (regex_t **re, int *n, const char *text)
{
    *re = xrealloc (*re, (size_t) (*n + 1) * sizeof **re);
    int bad = regcomp (*re + *n, text, REG_NOSUB | REG_EXTENDED);
    if (bad) {
        char why[256];
        regerror (bad, *re + *n, why, sizeof why);
        builtin_error ("could not compile regular expression %s: %s", text, why);
        _exit (EXECUTION_FAILURE);
    }
    ++*n;
}

static const char *
hl_size (uint64_t n, char text[48])
{
    static const char units[] = "BKMGTPE";
    int u = 0;
    while (u < 6 && n >> (10 * (u + 1)))
        u++;
    if (!u)
        snprintf (text, 48, "%ju B", (uintmax_t) n);
    else {
        /* Two digits, rounded, without zeros at the end. */
        uint64_t rest = n & ((UINT64_C (1) << 10 * u) - 1), whole = n >> (10 * u);
        unsigned int part = (unsigned int) ((double) rest / (double) (UINT64_C (1) << 10 * u) * 100 + 0.5);
        if (part == 100) {
            whole++;
            part = 0;
        }
        if (!part)
            snprintf (text, 48, "%ju %ciB", (uintmax_t) whole, units[u]);
        else if (part % 10)
            snprintf (text, 48, "%ju.%02u %ciB", (uintmax_t) whole, part, units[u]);
        else
            snprintf (text, 48, "%ju.%u %ciB", (uintmax_t) whole, part / 10, units[u]);
    }
    return text;
}

static void
hl_add (const char *path, size_t top, int tree, const struct stat *st)
{
    if ((hl.excludes || hl.includes)
        && !(hl.excludes ? !hl_match (hl.exclude, hl.excludes, path) || hl_match (hl.include, hl.includes, path)
                         : hl_match (hl.include, hl.includes, path))) {
        if (hl.verbose > 1)
            printf ("Skipped (excluded) %s\n", path);
        return;
    }
    hl_done.files++;
    if ((uint64_t) st->st_size < hl.smallest || (hl.largest && (uint64_t) st->st_size > hl.largest)) {
        if (hl.verbose > 1)
            printf ("Skipped (%s than configured size) %s\n",
                    (uint64_t) st->st_size < hl.smallest ? "smaller" : "greater", path);
        return;
    }
    if (hl.verbose > 2)
        printf (" %5zu: [%ju/%ju/%ju] %s\n", hl_count + 1, (uintmax_t) st->st_dev, (uintmax_t) st->st_ino,
                (uintmax_t) st->st_nlink, path);
    if (hl_count == hl_room)
        hl_files = xrealloc (hl_files, (hl_room = hl_room * 2 + 64) * sizeof *hl_files);
    size_t n = strlen (path) + 1;
    hl_name *name = xmalloc (sizeof *name + n);
    memcpy (name->path, path, n);
    name->next = NULL;
    name->joined = 0;
    name->top = top;
    name->base = (size_t) (strrchr (path, '/') + 1 - path);
    if (name->top > name->base)
        name->top = name->base;
    hl_files[hl_count++] = (hl_file) { *st, tree, name };
}

static void
hl_scan (const char *path, size_t top, int tree, dev_t dev, int depth)
{
    struct stat st;
    if (lstat (path, &st))
        return;
    if (S_ISREG (st.st_mode)) {
        hl_add (path, top, tree, &st);
        return;
    }
    if (!S_ISDIR (st.st_mode) || (depth && hl.mount && st.st_dev != dev)
        || hl_match (hl.subtree, hl.subtrees, path))
        return;
    DIR *d = opendir (path);
    if (!d) {
        builtin_error ("cannot read %s: %s", path, strerror (errno));
        return;
    }
    size_t n = strlen (path);
    if (n && path[n - 1] == '/')
        n--;
    for (struct dirent *e; (e = readdir (d));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *next = xmalloc (n + strlen (e->d_name) + 2);
        memcpy (next, path, n);
        next[n] = '/';
        strcpy (next + n + 1, e->d_name);
        hl_scan (next, top, tree, st.st_dev, depth + 1);
        free (next);
    }
    closedir (d);
}

#define HL_ORDER(a, b) do { if ((a) != (b)) return (a) < (b) ? -1 : 1; } while (0)

static int
hl_order (const void *p, const void *q)
{
    const hl_file *a = p, *b = q;
    HL_ORDER (a->st.st_size, b->st.st_size);
    HL_ORDER (a->st.st_dev, b->st.st_dev);
    if (hl.most)
        HL_ORDER (b->st.st_nlink, a->st.st_nlink);
    else if (hl.least)
        HL_ORDER (a->st.st_nlink, b->st.st_nlink);
    if (hl.first_tree)
        HL_ORDER (b->tree, a->tree);
    const struct timespec *s = &a->st.st_mtim, *t = &b->st.st_mtim;
    if (hl.oldest) {
        const struct timespec *u = s;
        s = t;
        t = u;
    }
    HL_ORDER (t->tv_sec, s->tv_sec);
    HL_ORDER (t->tv_nsec, s->tv_nsec);
    HL_ORDER (a->st.st_ino, b->st.st_ino);
    return 0;
}

static int
hl_by_inode (const void *p, const void *q)
{
    const hl_file *a = *(hl_file *const *) p, *b = *(hl_file *const *) q;
    HL_ORDER (a->st.st_dev, b->st.st_dev);
    HL_ORDER (a->st.st_ino, b->st.st_ino);
    HL_ORDER (a, b);
    return 0;
}

/* Join the names of one inode; the one found last comes first. */
static void
hl_join (void)
{
    hl_file **by = xmalloc ((hl_count + 1) * sizeof *by);
    for (size_t i = 0; i < hl_count; i++)
        by[i] = hl_files + i;
    qsort (by, hl_count, sizeof *by, hl_by_inode);
    for (size_t i = 0, first = 0; i < hl_count; i++) {
        if (by[i]->st.st_ino != by[first]->st.st_ino || by[i]->st.st_dev != by[first]->st.st_dev)
            first = i;
        if (i == first)
            continue;
        hl_name *have = by[first]->names, *same = have;
        while (same && strcmp (same->path, by[i]->names->path))
            same = same->next;
        if (same)
            free (by[i]->names);
        else {
            by[i]->names->next = have;
            by[first]->names = by[i]->names;
            if (by[i]->tree < by[first]->tree)
                by[first]->tree = by[i]->tree;
        }
        by[i]->names = NULL;
    }
    free (by);
    size_t kept = 0;
    for (size_t i = 0; i < hl_count; i++)
        if (hl_files[i].names)
            hl_files[kept++] = hl_files[i];
    hl_count = kept;
}

static int
hl_same_name (const hl_name *a, const hl_name *b)
{
    if (hl.name && strcmp (a->path + a->base, b->path + b->base))
        return 0;
    return !hl.dir || (a->base - a->top == b->base - b->top && !memcmp (a->path + a->top, b->path + b->top, a->base - a->top));
}

/* The first name of KEEP that N may become a link to, or NULL. */
static const hl_name *
hl_partner (const hl_file *keep, const hl_name *n)
{
    const hl_name *k = keep->names;
    while (k && (k->joined || !hl_same_name (k, n)))
        k = k->next;
    return k;
}

static ssize_t
hl_list_xattrs (const char *path, char **list)
{
    ssize_t n = llistxattr (path, NULL, 0);
    *list = NULL;
    if (n <= 0)
        return n < 0 && (errno == ENOTSUP || errno == ENOSYS) ? 0 : n;
    *list = xmalloc ((size_t) n);
    return llistxattr (path, *list, (size_t) n);
}

static int
hl_name_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static int
hl_same_xattrs (const char *a, const char *b)
{
    char *list[2], **names[2] = { NULL, NULL };
    const char *path[2] = { a, b };
    size_t count[2] = { 0, 0 };
    int same = 1;
    hl_done.xattrs++;
    for (int k = 0; k < 2; k++) {
        ssize_t n = hl_list_xattrs (path[k], &list[k]);
        if (n < 0)
            same = 0;
        for (ssize_t i = 0; i < n; i += (ssize_t) strlen (list[k] + i) + 1) {
            names[k] = xrealloc (names[k], (count[k] + 1) * sizeof *names[k]);
            names[k][count[k]++] = list[k] + i;
        }
        if (count[k])
            qsort (names[k], count[k], sizeof *names[k], hl_name_order);
    }
    if (count[0] != count[1])
        same = 0;
    for (size_t i = 0; same && i < count[0]; i++) {
        char *value[2] = { NULL, NULL };
        ssize_t n[2] = { -1, -1 };
        if (strcmp (names[0][i], names[1][i])) {
            same = 0;
            break;
        }
        for (int k = 0; k < 2; k++)
            if ((n[k] = lgetxattr (path[k], names[k][i], NULL, 0)) >= 0) {
                value[k] = xmalloc ((size_t) n[k] + 1);
                n[k] = lgetxattr (path[k], names[k][i], value[k], (size_t) n[k]);
            }
        same = n[0] >= 0 && n[0] == n[1] && !memcmp (value[0], value[1], (size_t) n[0]);
        free (value[0]);
        free (value[1]);
    }
    for (int k = 0; k < 2; k++) {
        free (names[k]);
        free (list[k]);
    }
    return same;
}

static ssize_t
hl_read (int fd, char *buffer, size_t size)
{
    size_t have = 0;
    while (have < size) {
        ssize_t n = read (fd, buffer + have, size - have);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (!n)
            break;
        have += (size_t) n;
    }
    return (ssize_t) have;
}

static int
hl_same_content (const char *a, const char *b)
{
    static char one[1 << 16], two[1 << 16];
    int f = open (a, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), g = open (b, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), same = 0;
    hl_done.compared++;
    if (f >= 0 && g >= 0)
        for (;;) {
            ssize_t n = hl_read (f, one, sizeof one), m = hl_read (g, two, sizeof two);
            if (n < 0 || n != m || memcmp (one, two, (size_t) n))
                break;
            if (n < (ssize_t) sizeof one) {
                same = 1;
                break;
            }
        }
    if (f >= 0)
        close (f);
    if (g >= 0)
        close (g);
    return same;
}

static int
hl_equal (const hl_file *a, const hl_file *b)
{
    if ((!hl.any_owner && (a->st.st_uid != b->st.st_uid || a->st.st_gid != b->st.st_gid))
        || (!hl.any_mode && a->st.st_mode != b->st.st_mode)
        || (!hl.any_time && (a->st.st_mtim.tv_sec != b->st.st_mtim.tv_sec || a->st.st_mtim.tv_nsec != b->st.st_mtim.tv_nsec)))
        return 0;
    const hl_name *n = b->names;
    while (n && !hl_partner (a, n))
        n = n->next;
    if (!n)
        return 0;
    return (!hl.xattrs || hl_same_xattrs (a->names->path, b->names->path))
           && hl_same_content (a->names->path, b->names->path);
}

/* Make TEMPORARY a clone of FROM with the owner, mode and times of TO. */
static int
hl_clone (const char *from, const char *temporary, const struct stat *to)
{
    int f = open (from, O_RDONLY | O_CLOEXEC), g, rc = -1;
    if (f < 0)
        return -1;
    if ((g = open (temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) >= 0) {
        struct timespec times[2] = { to->st_atim, to->st_mtim };
        rc = ioctl (g, FICLONE, f) || (fchown (g, to->st_uid, to->st_gid) && geteuid () == 0)
             || fchmod (g, to->st_mode & 07777) || futimens (g, times) ? -1 : 0;
        int error = errno;
        close (g);
        if (rc)
            unlink (temporary);
        errno = error;
    }
    int error = errno;
    close (f);
    errno = error;
    return rc;
}

/* Replace the name TO, of the file OLD, by a link to FROM. LAST: no name of
   OLD is left then. */
static int
hl_link (const char *from, const hl_file *old, const char *to, int last)
{
    char size[48];
    int cloned = 0;
    if (hl.verbose)
        printf ("%s%sLinking %s to %s (-%s)\n", hl.dry ? "[DryRun] " : "", hl.reflink == HL_REFLINK_ALWAYS ? "Ref" : "",
                from, to, hl_size ((uint64_t) old->st.st_size, size));
    if (!hl.dry) {
        char *temporary = xmalloc (strlen (to) + sizeof HL_TEMPORARY);
        strcpy (stpcpy (temporary, to), HL_TEMPORARY);
        int bad = -1;
        if (hl.reflink)
            cloned = !(bad = hl_clone (from, temporary, &old->st));
        if (bad && hl.reflink != HL_REFLINK_ALWAYS)
            bad = link (from, temporary);
        if (bad)
            builtin_error ("cannot link %s to %s: %s", from, temporary, strerror (errno));
        else if ((bad = rename (temporary, to))) {
            builtin_error ("cannot rename %s to %s: %s", temporary, to, strerror (errno));
            unlink (temporary);
        }
        free (temporary);
        if (bad)
            return -1;
    }
    hl_done.linked++;
    if (last || cloned)
        hl_done.saved += (uint64_t) old->st.st_size;
    return 0;
}

/* The files from A up to B have the same size and device. */
static void
hl_group (hl_file *a, hl_file *b)
{
    for (hl_file *keep = a; keep < b; keep++) {
        if (!keep->names)
            continue;
        for (hl_file *f = keep + 1; f < b; f++) {
            if (!f->names || !hl_equal (keep, f))
                continue;
            uintmax_t left = f->st.st_nlink;
            hl_name *stay = NULL, **end = &stay;
            for (hl_name *n = f->names, *next; n; n = next) {
                next = n->next;
                const hl_name *from = hl_partner (keep, n);
                if (!from || (!hl.list && hl_link (from->path, f, n->path, left == 1))) {
                    n->next = NULL;
                    *end = n;
                    end = &n->next;
                    continue;
                }
                left--;
                n->joined = 1;
                n->next = keep->names->next;
                keep->names->next = n;
            }
            f->st.st_nlink = left;
            f->names = stay;
        }
        if (hl.list && keep->names->next)
            for (hl_name *n = keep->names; n; n = n->next)
                printf ("%016zu\t%s%c", (size_t) keep->names, n->path, hl.zero ? '\0' : '\n');
    }
}

static void
hl_summary (const struct timespec *start)
{
    struct timespec now;
    char size[48];
    clock_gettime (CLOCK_MONOTONIC, &now);
    long long took = (now.tv_sec - start->tv_sec) * 1000000LL + (now.tv_nsec - start->tv_nsec) / 1000;
    printf ("%-25s %s\n%-25s %s\n", "Mode:", hl.dry ? "dry-run" : "real", "Method:", hl_method);
    printf ("%-25s %ju\n%-25s %ju files\n", "Files:", (uintmax_t) hl_done.files, "Linked:", (uintmax_t) hl_done.linked);
    printf ("%-25s %ju xattrs\n%-25s %ju files\n", "Compared:", (uintmax_t) hl_done.xattrs, "Compared:",
            (uintmax_t) hl_done.compared);
    if (hl.reflink)
        printf ("%-25s 0 files\n", "Skipped reflinks:");
    printf ("%-25s %s\n%-25s %lld.%06lld seconds\n", "Saved:", hl_size (hl_done.saved, size), "Duration:",
            took / 1000000, took % 1000000);
}

static uint64_t
hl_parse (const char *text, const char *what)
{
    uint64_t n;
    int error = -bashos_parse_size (text, &n);
    if (error) {
        builtin_error ("failed to parse %s: '%s': %s", what, text, strerror (error));
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

static void
hl_main (int argc, char **unused)
{
    enum { SUBTREE = BOS_OPT_FIRST, REFLINK, SKIP_REFLINKS, MOUNT };
    static const struct bos_longopt longs[] = {
        { "content", BOS_NO_ARG, 'c' }, { "io-size", BOS_REQ_ARG, 'b' }, { "respect-dir", BOS_NO_ARG, 'd' },
        { "respect-name", BOS_NO_ARG, 'f' }, { "prioritize-trees", BOS_NO_ARG, 'F' }, { "include", BOS_REQ_ARG, 'i' },
        { "maximize", BOS_NO_ARG, 'm' }, { "minimize", BOS_NO_ARG, 'M' }, { "dry-run", BOS_NO_ARG, 'n' },
        { "list-duplicates", BOS_NO_ARG, 'l' }, { "zero", BOS_NO_ARG, 'z' }, { "ignore-owner", BOS_NO_ARG, 'o' },
        { "keep-oldest", BOS_NO_ARG, 'O' }, { "ignore-mode", BOS_NO_ARG, 'p' }, { "quiet", BOS_NO_ARG, 'q' },
        { "cache-size", BOS_REQ_ARG, 'r' }, { "minimum-size", BOS_REQ_ARG, 's' }, { "maximum-size", BOS_REQ_ARG, 'S' },
        { "ignore-time", BOS_NO_ARG, 't' }, { "verbose", BOS_NO_ARG, 'v' }, { "exclude", BOS_REQ_ARG, 'x' },
        { "exclude-subtree", BOS_REQ_ARG, SUBTREE }, { "mount", BOS_NO_ARG, MOUNT },
        { "respect-xattrs", BOS_NO_ARG, 'X' }, { "method", BOS_REQ_ARG, 'y' }, { "reflink", BOS_OPT_ARG, REFLINK },
        { "skip-reflinks", BOS_NO_ARG, SKIP_REFLINKS }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    const char *method = "sha256";
    struct timespec start;
    int option;
    bos_getopt g;
    (void) argc;
    (void) unused;
    clock_gettime (CLOCK_MONOTONIC, &start);
    memset (&hl, 0, sizeof hl);
    memset (&hl_done, 0, sizeof hl_done);
    hl_files = NULL;
    hl_count = hl_room = 0;
    hl.smallest = 1;
    bos_getopt_init (&g, hl_prog, "cb:dfFi:mMnlzoOpqr:s:S:tvx:Xy:Vh", longs, hl_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'c': hl.any_mode = hl.any_owner = hl.any_time = 1; break;
        case 'b': hl_parse (g.optarg, "I/O size"); break;
        case 'd': hl.dir = 1; break;
        case 'f': hl.name = 1; break;
        case 'F': hl.first_tree = 1; break;
        case 'i': hl_regex (&hl.include, &hl.includes, g.optarg); break;
        case 'm': hl.most = 1; break;
        case 'M': hl.least = 1; break;
        case 'n': hl.dry = 1; break;
        case 'l': hl.list = 1; break;
        case 'z': hl.zero = 1; break;
        case 'o': hl.any_owner = 1; break;
        case 'O': hl.oldest = 1; break;
        case 'p': hl.any_mode = 1; break;
        case 'q': hl.quiet = 1; break;
        case 'r': hl_parse (g.optarg, "cache size"); break;
        case 's': hl.smallest = hl_parse (g.optarg, "minimum size"); break;
        case 'S': hl.largest = hl_parse (g.optarg, "maximum size"); break;
        case 't': hl.any_time = 1; break;
        case 'v': hl.verbose++; break;
        case 'x': hl_regex (&hl.exclude, &hl.excludes, g.optarg); break;
        case SUBTREE: hl_regex (&hl.subtree, &hl.subtrees, g.optarg); break;
        case MOUNT: hl.mount = 1; break;
        case 'X': hl.xattrs = 1; break;
        case 'y': method = g.optarg; break;
        case REFLINK:
            hl.reflink = HL_REFLINK_AUTO;
            if (g.optarg && !strcmp (g.optarg, "never"))
                hl.reflink = HL_REFLINK_NEVER;
            else if (g.optarg && !strcmp (g.optarg, "always"))
                hl.reflink = HL_REFLINK_ALWAYS;
            else if (g.optarg && strcmp (g.optarg, "auto")) {
                builtin_error ("unsupported reflink mode; %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case SKIP_REFLINKS: hl.skip_reflinks = 1; break;
        case 'V':
            puts ("hardlink from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("hardlink"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (!g.noperands) {
        builtin_error ("no directory or file specified");
        _exit (EXECUTION_FAILURE);
    }
    if (hl.quiet && hl.verbose) {
        builtin_error ("mutually exclusive arguments: --quiet --verbose");
        _exit (EXECUTION_FAILURE);
    }
    if (hl.quiet || hl.list)
        hl.verbose = 0;
    hl_method = !strcmp (method, "sha256") || !strcmp (method, "sha1") ? method : "memcmp";
    if (hl.verbose && strcmp (hl_method, method) && strcmp (method, "memcmp"))
        printf ("cannot initialize %s method, use 'memcmp' fallback\n", method);
    if (hl.verbose > 2)
        puts ("Scanning [device/inode/links]:");
    for (int i = 0; i < g.noperands; i++) {
        char *path = realpath (g.operands[i], NULL);
        if (!path) {
            builtin_error ("cannot get realpath: %s: %s", g.operands[i], strerror (errno));
            continue;
        }
        hl_scan (path, strlen (path), i, 0, 0);
        free (path);
    }
    hl_join ();
    if (hl_count)
        qsort (hl_files, hl_count, sizeof *hl_files, hl_order);
    for (size_t a = 0, b; a < hl_count; a = b) {
        for (b = a + 1; b < hl_count && hl_files[b].st.st_size == hl_files[a].st.st_size
                        && hl_files[b].st.st_dev == hl_files[a].st.st_dev; b++)
            ;
        hl_group (hl_files + a, hl_files + b);
    }
    if (!hl.quiet && !hl.list)
        hl_summary (&start);
}

int
hardlink_builtin (WORD_LIST *list)
{
    hl_prog = bos_shim_prog_name ("hardlink");
    hl_words = list;
    return bos_run_apart_output (list, hl_main);
}

char *hardlink_doc[] = {
    "Replace equal files by hard links to one of them.",
    "",
    "Files are equal when contents, owner, mode and time of modification are.",
    "Of these the newest one is kept.",
    "",
    "What counts:",
    "  -c, --content           only the contents, as -pot",
    "  -p, --ignore-mode       not the mode",
    "  -o, --ignore-owner      not the owner and group",
    "  -t, --ignore-time       not the time",
    "  -X, --respect-xattrs    also the extended attributes",
    "  -f, --respect-name      also the last component of the name",
    "  -d, --respect-dir       also the directory below the one given",
    "Which one is kept:",
    "  -m, --maximize, -M, --minimize",
    "                          the one with the most, or fewest, links",
    "  -O, --keep-oldest       the oldest",
    "  -F, --prioritize-trees  prefer by the directory given",
    "Which files:",
    "  -i, --include REGEX, -x, --exclude REGEX, --exclude-subtree REGEX",
    "                          only these, not these, or no such directories",
    "  -s, --minimum-size SIZE, -S, --maximum-size SIZE",
    "                          of such sizes, with K, M, G...; at least 1",
    "  --mount                 stay on the same file system",
    "Other options:",
    "  -n, --dry-run           change nothing",
    "  -l, --list-duplicates   only list equal files; with -z, --zero ended by",
    "                          null characters",
    "  --reflink[=WHEN]        share the contents instead of a link; WHEN is",
    "                          auto, always or never",
    "  -y, --method NAME, -b, --io-size SIZE, -r, --cache-size SIZE,",
    "  --skip-reflinks         accepted; contents are always compared directly",
    "  -q, --quiet, -v, --verbose",
    "                          say nothing, or more each time -v is repeated",
    "  -h, --help, -V, --version",
    "",
    "Exit Status:",
    "0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin hardlink_struct = {
    "hardlink", hardlink_builtin, BUILTIN_ENABLED, hardlink_doc, "hardlink [OPTION]... DIRECTORY|FILE...", 0
};
