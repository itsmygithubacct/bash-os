/* SPDX-License-Identifier: MIT */
/* GNU-style tar interface to bash-os's ustar/PAX archive engine. */
#ifndef _GNU_SOURCE
#  define _GNU_SOURCE 1   /* fopencookie */
#endif
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fnmatch.h>
#include <fcntl.h>
#include <limits.h>
#include <time.h>
#include <dirent.h>
#include <netdb.h>
#include <pwd.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-mode.h"
#include "pax-stream.h"
#include "gzip-stream.h"
#include "date-parse.h"
#include "child-wait.h"
#include "trap.h"
#include "tar/tar-meter.h"

extern char *this_command_name;

/* ARCHIVE is GNU tar's HOST:FILE, a file on another machine (a ':' with no
   '/' before it, unless --force-local). There is no remote access here, and
   making a local file of that name would look like a backup that was sent
   away: report it as a tar without its remote shell does. Returns 0, or the
   exit status. */
static int tar_remote_archive(const char *archive)
{
    const char *colon = strchr(archive, ':');
    if (!colon || colon == archive || memchr(archive, '/', (size_t)(colon - archive))) return 0;
    const char *host = archive, *at = memchr(archive, '@', (size_t)(colon - archive));
    if (at) host = at + 1;
    char name[256];
    snprintf(name, sizeof name, "%.*s", (int)(colon - host), host);
    struct addrinfo *found = NULL;
    if (getaddrinfo(name, NULL, NULL, &found)) {
        builtin_error("Cannot connect to %s: resolve failed", name);
        return 128;
    }
    freeaddrinfo(found);
    builtin_error("Cannot execute remote shell: No such file or directory");
    builtin_error("%.*s\\%s: Cannot open: Input/output error", (int)(colon - archive), archive, colon);
    builtin_error("Error is not recoverable: exiting now");
    return 2;
}

/* A name or -C operand; on create each name takes the --exclude options and
   the --recursion/--no-recursion setting given before it (GNU positional). */
enum { TAR_NAME, TAR_DIRECTORY, TAR_EXCLUDE, TAR_LIST, TAR_EXCLUDE_LIST };
enum { TAR_NULL = 1, TAR_VERBATIM = 2, TAR_NO_UNQUOTE = 4 };
struct tar_arg {
    const char *text;
    int kind;
    size_t nexcludes;
    int no_recurse, unanchored, wildcards, exclude_flags, flags;
};

/* NAME has a ".." component. */
static int tar_has_dotdot(const char *name)
{
    for (const char *p = name; (p = strstr(p, "..")); p += 2)
        if ((p == name || p[-1] == '/') && (p[2] == '/' || !p[2])) return 1;
    return 0;
}

#define TAR_TRY "Try 'tar --help' or 'tar --usage' for more information.\n"

/* ---- -N/--newer/--after-date DATE and --newer-mtime DATE ------------------ */
struct tar_newer {
    int set, mtime_only, from_file, unknown;
    time_t sec;
    long nsec;
    const char *text, *option;
};

/* DATE as GNU tar reads it: a name starting with '/' or '.' is a file whose
   modification time is used; anything else is a date string (date -d's
   grammar). An unknown date is GNU's "Substituting" the earliest time.
   Returns 0, or -1 after GNU's diagnostics (exit 2). */
static int tar_newer_date(struct tar_newer *n, const char *option, const char *value, int mtime_only)
{
    n->set = 1; n->option = option; n->text = value; n->from_file = n->unknown = 0;
    n->mtime_only = mtime_only;
    if (*value == '/' || *value == '.') {
        struct stat st;
        if (stat(value, &st) < 0) {
            builtin_error("%s: Cannot stat: %s", value, strerror(errno));
            builtin_error("Date sample file not found");
            fputs(TAR_TRY, stderr);
            return -1;
        }
        n->sec = st.st_mtim.tv_sec; n->nsec = st.st_mtim.tv_nsec; n->from_file = 1;
        return 0;
    }
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    time_t t; long ns;
    if (bd_parse_date(value, &now, &t, &ns, 0) < 0) {
        builtin_error("Substituting %lld for unknown date format %s", LLONG_MIN + 1, bos_q(value));
        n->sec = (time_t)(LLONG_MIN + 1); n->nsec = 0; n->unknown = 1;
        return 0;
    }
    n->sec = t; n->nsec = ns;
    return 0;
}

/* GNU tar's note (with -v, and when listing) of how a date was read,
   unless it was written that way already. */
static void tar_newer_note(const struct tar_newer *n)
{
    if (!n->set || n->from_file || n->unknown) return;
    struct tm tm; time_t t = n->sec; char when[80];
    if (!(bashos_pax_style && bashos_pax_style->utc ? gmtime_r : localtime_r)(&t, &tm) || !strftime(when, 64, "%Y-%m-%d %H:%M:%S", &tm)) return;
    if (n->nsec) {
        char frac[16]; snprintf(frac, sizeof frac, ".%09ld", n->nsec);
        size_t l = strlen(frac);
        while (l > 1 && frac[l-1] == '0') frac[--l] = 0;
        strcat(when, frac);
    }
    if (strcmp(when, n->text)) builtin_error("Option %s: Treating date '%s' as %s", n->option, n->text, when);
}

/* ---- -g/--listed-incremental and -G/--incremental on create -------------- */
/* A directory of the snapshot file (format 2, as GNU tar 1.35 writes it):
   "GNU tar-VERSION-2\n", the dump's start "SEC\0NSEC\0", then per directory
   "NFS\0MTIME-SEC\0MTIME-NSEC\0DEV\0INO\0NAME\0" and its contents as
   "Cname\0" records (Y dumped, N not dumped, D directory) and "\0\0". */
struct tar_snapdir { char *name; unsigned long long dev, ino; };
struct tar_ent { char *name; char code; };
struct tar_node {
    char *path;              /* the walked path: the snapshot's name */
    struct stat st;
    struct tar_ent *e;
    size_t n;
    char *ren;               /* R/T/X records */
    size_t rlen, rcap;
    long parent;
    const char *old;         /* renamed from this snapshot name */
    int all;                 /* every entry is stored */
};
struct tar_incr {
    int any_device;             /* --no-check-device */
    int listed, old, verbose, level_set;
    long level;
    const char *snapshot;
    struct timespec start;
    int have_prev;
    struct timespec prev;
    struct tar_snapdir *dirs;
    size_t ndirs;
    char *out;               /* this dump's directory records */
    size_t olen, ocap;
    int failed;              /* an entry was reported and left out */
};

static int tar_buf(char **b, size_t *len, size_t *cap, const char *s, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t nc = *cap ? *cap * 2 : 256;
        while (nc < *len + n + 1) nc *= 2;
        char *p = realloc(*b, nc);
        if (!p) return -1;
        *b = p; *cap = nc;
    }
    memcpy(*b + *len, s, n); *len += n; (*b)[*len] = 0;
    return 0;
}

/* Keep list storage until the last member has been processed, just as for
   names from WORD_LIST. Expansion happens after checking the operation:
   an invalid invocation must not first consume standard input. */
struct tar_file_list {
    struct tar_file_list *next;
    const char *from;
    dev_t dev;
    ino_t ino;
    char *data;
};

struct tar_expansion {
    struct tar_file_list *lists;
    struct tar_arg *v;
    size_t len, cap;
    int error, stdin_used, conflict;
};

static int tar_push_arg(struct tar_expansion *x, struct tar_arg a)
{
    if (x->len == x->cap) {
        size_t cap = x->cap ? x->cap * 2 : 32;
        struct tar_arg *v = reallocarray(x->v, cap, sizeof *v);
        if (!v) { builtin_error("out of memory"); return -1; }
        x->v = v; x->cap = cap;
    }
    x->v[x->len++] = a;
    return 0;
}

static void tar_unquote(char *name)
{
    char *q = name;
    for (char *p = name; *p; p++) {
        if (*p == '\\' && p[1]) {
            const char *keys = "abfnrtv\\", *k = strchr(keys, p[1]);
            if (k) { *q++ = "\a\b\f\n\r\t\v\\"[k - keys]; p++; continue; }
            if (p[1] >= '0' && p[1] <= '7') {
                int value = 0;
                for (int i = 0; i < 3 && p[1] >= '0' && p[1] <= '7'; i++) value = value * 8 + *++p - '0';
                *q++ = value; continue;
            }
        }
        *q++ = *p;
    }
    *q = 0;
}

/* Recognize only positional list directives here. A file list is not a
   second command line and cannot change the operation or archive. */
static char *tar_directive(char *p, const char *longname, char opt)
{
    size_t n = strlen(longname);
    if (opt && p[0] == '-' && p[1] == opt) p += 2;
    else if (!strncmp(p, longname, n) && (p[n] == '=' || p[n] == ' ' || p[n] == '\t'))
        p += n + (p[n] == '=');
    else return NULL;
    return p + strspn(p, " \t");
}

static int tar_expand_list(struct tar_expansion *x, struct tar_arg arg, const char *from, unsigned depth)
{
    const char *file = arg.text;
    int exclude = arg.kind == TAR_EXCLUDE_LIST, standard = !strcmp(file, "-");
    if (standard && x->stdin_used) {
        x->conflict = 1;
        builtin_error("Options '-%c' and '-%c' both want standard input", x->stdin_used, exclude ? 'X' : 'T');
        fputs(TAR_TRY, stderr); return -1;
    }
    if (standard) x->stdin_used = exclude ? 'X' : 'T';
    if (depth >= 64) { builtin_error("%s: too many nested file lists", file); return -1; }
    FILE *f = standard ? stdin : fopen(file, "rb");
    struct stat st;
    if (!f || fstat(fileno(f), &st)) {
        builtin_error(exclude ? "%s: %s" : "%s: Cannot stat: %s", bashos_pax_tar_name(file, BASHOS_QUOTE_ESCAPE), strerror(errno));
        if (f && !standard) fclose(f);
        return -1;
    }
    for (struct tar_file_list *l = x->lists; l && !exclude; l = l->next) {
        if (l->from && l->dev == st.st_dev && l->ino == st.st_ino) {
            builtin_error("%s: file list requested from %s already read from %s", file, from, l->from);
            x->error = 1;
            if (!standard) fclose(f);
            return 0;
        }
    }
    struct tar_file_list *l = calloc(1, sizeof *l);
    if (!l) { if (!standard) fclose(f); builtin_error("out of memory"); return -1; }
    l->next = x->lists; x->lists = l;
    l->dev = st.st_dev; l->ino = st.st_ino; l->from = exclude ? NULL : from;
    char buf[8192];
    size_t len = 0, cap = 0, n;
    int failed = 0;
    while ((n = fread(buf, 1, sizeof buf, f))) {
        if (tar_buf(&l->data, &len, &cap, buf, n)) { failed = 1; break; }
    }
    if (ferror(f)) failed = 1;
    if (!standard && fclose(f)) failed = 1;
    if (failed) { builtin_error("%s: Cannot read: %s", file, strerror(errno)); return -1; }

    int nul = !exclude && (arg.flags & TAR_NULL);
    size_t num = 0;
    for (size_t at = 0; at < len; ) {
        char *line = l->data + at;
        num++;
        size_t size = nul ? strlen(line) : strcspn(line, "\n");
        at += size;
        if (at < len && !nul && !l->data[at] && !exclude) {
            builtin_error("%s: file name read contains nul character", file);
            nul = 1;
        }
        l->data[at++] = 0;
        if (!*line) continue;
        struct tar_arg a = arg;
        a.kind = exclude ? TAR_EXCLUDE : TAR_NAME;
        a.text = line;
        if (!exclude && !nul && !(arg.flags & TAR_VERBATIM)) {
            char *p = line + strspn(line, " \t");
            if (*p == '-') {
                char *value;
                if ((value = tar_directive(p, "--directory", 'C')) && *value) {
                    a.kind = TAR_DIRECTORY; a.text = value;
                } else if ((value = tar_directive(p, "--exclude", 0))) {
                    a.kind = TAR_EXCLUDE; a.text = value;
                } else if ((value = tar_directive(p, "--files-from", 'T')) && *value) {
                    a.text = value;
                    if (tar_expand_list(x, a, file, depth + 1)) return -1;
                    continue;
                } else if ((value = tar_directive(p, "--exclude-from", 'X')) && *value) {
                    a.kind = TAR_EXCLUDE_LIST; a.text = value;
                    if (tar_expand_list(x, a, file, depth + 1)) return -1;
                    continue;
                } else {
                    if (!strcmp(p, "--no-recursion")) arg.no_recurse = 1;
                    else if (!strcmp(p, "--recursion")) arg.no_recurse = 0;
                    else if (!strcmp(p, "--verbatim-files-from")) arg.flags |= TAR_VERBATIM;
                    else if (!strcmp(p, "--no-unquote")) arg.flags |= TAR_NO_UNQUOTE;
                    else if (!strcmp(p, "--unquote")) arg.flags &= ~TAR_NO_UNQUOTE;
                    else if (!strcmp(p, "--wildcards")) arg.wildcards = 1;
                    else if (!strcmp(p, "--no-wildcards")) arg.wildcards = 0;
                    else if (!strcmp(p, "--null")) arg.flags |= TAR_NULL;
                    else if (!strcmp(p, "--no-null")) arg.flags &= ~TAR_NULL;
                    else if (strcmp(p, "--")) {
                        builtin_error("%s:%zu: unrecognized option", file, num);
                        x->error = 1;
                    }
                    continue;
                }
            } else if (!(arg.flags & TAR_NO_UNQUOTE)) tar_unquote(line);
        }
        if (tar_push_arg(x, a)) return -1;
    }
    return 0;
}

/* The next NUL-terminated field of [*P, END), or NULL at the end. */
static const char *tar_field(const char **p, const char *end)
{
    if (*p >= end) return NULL;
    const char *z = memchr(*p, '\0', (size_t)(end - *p));
    if (!z) return NULL;
    const char *f = *p; *p = z + 1;
    return f;
}

static int tar_number(const char *s, unsigned long long *v)
{
    char *e; errno = 0;
    if (!s || !*s || *s == '-') return -1;
    *v = strtoull(s, &e, 10);
    return errno || *e ? -1 : 0;
}

static void tar_incr_free(struct tar_incr *in)
{
    for (size_t i = 0; i < in->ndirs; i++) free(in->dirs[i].name);
    free(in->dirs); free(in->out);
    in->dirs = NULL; in->ndirs = 0; in->out = NULL;
}

/* Read the snapshot file of the previous dump. A missing or empty file is a
   level-0 dump. Returns 0, or -1 after a fatal diagnostic. */
static int tar_snapshot_read(struct tar_incr *in)
{
    FILE *f = fopen(in->snapshot, "rb");
    if (!f) {
        if (errno == ENOENT || errno == ENOTDIR) return 0;
        builtin_error("%s: Cannot open: %s", in->snapshot, strerror(errno));
        return -1;
    }
    char *buf = NULL; size_t len = 0, cap = 0, got; char chunk[16384];
    while ((got = fread(chunk, 1, sizeof chunk, f)) > 0)
        if (tar_buf(&buf, &len, &cap, chunk, got) < 0) { fclose(f); free(buf); builtin_error("out of memory"); return -1; }
    int bad = ferror(f);
    fclose(f);
    if (bad) { builtin_error("%s: Read error: %s", in->snapshot, strerror(errno)); free(buf); return -1; }
    if (!len) { free(buf); return 0; }
    const char *end = buf + len, *nl = memchr(buf, '\n', len);
    if (!nl || len < 8 || strncmp(buf, "GNU tar-", 8)) {
        builtin_error("%s:1: Invalid time stamp: Invalid argument", in->snapshot);
        free(buf); return -1;
    }
    const char *dash = nl;
    while (dash > buf && dash[-1] != '-') dash--;
    long format = dash > buf + 8 ? strtol(dash, NULL, 10) : -1;
    if (format != 2) {
        builtin_error("%s: Unsupported incremental format version: %ld", in->snapshot, format);
        free(buf); return -1;
    }
    const char *p = nl + 1;
    unsigned long long sec, nsec;
    if (tar_number(tar_field(&p, end), &sec) < 0 || tar_number(tar_field(&p, end), &nsec) < 0 || nsec > 999999999ULL) {
        builtin_error("%s:2: Invalid time stamp", in->snapshot);
        free(buf); return -1;
    }
    in->prev.tv_sec = (time_t)sec; in->prev.tv_nsec = (long)nsec; in->have_prev = 1;
    while (p < end) {
        const char *nfs = tar_field(&p, end), *ms = tar_field(&p, end), *mn = tar_field(&p, end),
                   *dv = tar_field(&p, end), *ino = tar_field(&p, end), *name = tar_field(&p, end);
        unsigned long long v[4];
        if (!nfs || !name || tar_number(ms, &v[0]) < 0 || tar_number(mn, &v[1]) < 0 ||
            tar_number(dv, &v[2]) < 0 || tar_number(ino, &v[3]) < 0) {
            builtin_error("%s: Unexpected EOF in snapshot file", in->snapshot);
            free(buf); return -1;
        }
        const char *e;
        while ((e = tar_field(&p, end)) && *e) ;
        if (p < end && !*p) p++;
        struct tar_snapdir *g = realloc(in->dirs, (in->ndirs + 1) * sizeof *g);
        if (!g) { free(buf); builtin_error("out of memory"); return -1; }
        in->dirs = g;
        if (!(g[in->ndirs].name = strdup(name))) { free(buf); builtin_error("out of memory"); return -1; }
        g[in->ndirs].dev = v[2]; g[in->ndirs].ino = v[3];
        in->ndirs++;
    }
    free(buf);
    return 0;
}

/* The dump's start, on the kernel's coarse clock, which file times come from,
   once it has passed the fine clock's time on entry. Since Linux 6.13 a file
   can also get a fine time, ahead of the coarse clock. A file changed before
   has an older time either way, one changed while the dump runs this time or
   a later one. So the next level neither misses a change made just after the
   start (as a start read from the fine clock can) nor stores again one made
   just before it. */
static void tar_dump_start(struct timespec *start)
{
#ifdef CLOCK_REALTIME_COARSE
    struct timespec entry, now;
    if (clock_gettime(CLOCK_REALTIME, &entry) == 0 && clock_gettime(CLOCK_REALTIME_COARSE, &now) == 0) {
        for (int i = 0; i < 200 && (now.tv_sec < entry.tv_sec ||
                                    (now.tv_sec == entry.tv_sec && now.tv_nsec <= entry.tv_nsec)); i++) {
            struct timespec ms = { 0, 1000000 };
            nanosleep(&ms, NULL);
            if (clock_gettime(CLOCK_REALTIME_COARSE, &now)) break;
        }
        *start = now;
        return;
    }
#endif
    clock_gettime(CLOCK_REALTIME, start);
}

static int tar_snapshot_write(struct tar_incr *in)
{
    FILE *f = fopen(in->snapshot, "wb");
    if (!f) { builtin_error("%s: Cannot open: %s", in->snapshot, strerror(errno)); return -1; }
    fprintf(f, "GNU tar-1.35-2\n%lld", (long long)in->start.tv_sec); fputc(0, f);
    fprintf(f, "%ld", in->start.tv_nsec); fputc(0, f);
    if (in->olen) fwrite(in->out, 1, in->olen, f);
    int bad = ferror(f);
    if (fclose(f) || bad) { builtin_error("%s: Cannot write: %s", in->snapshot, strerror(errno)); return -1; }
    return 0;
}

/* Changed since the previous dump: data or status at or after its start. */
static int tar_changed(const struct stat *st, const struct timespec *t)
{
    return st->st_mtim.tv_sec > t->tv_sec || (st->st_mtim.tv_sec == t->tv_sec && st->st_mtim.tv_nsec >= t->tv_nsec) ||
           st->st_ctim.tv_sec > t->tv_sec || (st->st_ctim.tv_sec == t->tv_sec && st->st_ctim.tv_nsec >= t->tv_nsec);
}

static int tar_ent_cmp(const void *a, const void *b)
{
    return strcmp(((const struct tar_ent *)a)->name, ((const struct tar_ent *)b)->name);
}

struct tar_tree { struct tar_node *v; size_t n, cap; const char *root; };

static char *tar_join(const char *dir, const char *name)
{
    size_t n = strlen(dir) + strlen(name) + 2;
    char *p = malloc(n);
    if (p) snprintf(p, n, "%s%s%s", dir, dir[strlen(dir)-1] == '/' ? "" : "/", name);
    return p;
}

/* Where snapshot name OLD is after the renames FROM[i] -> TO[i] (i < N),
   each moving its whole tree: the longest one that OLD lies in applies. */
static char *tar_current(const char *old, const char *const *from, const char *const *to, size_t n)
{
    size_t best = 0; const char *dest = NULL;
    for (size_t i = 0; i < n; i++) {
        if (!from[i] || !to[i]) continue;
        size_t l = strlen(from[i]);
        if (l > best && !strncmp(old, from[i], l) && (old[l] == 0 || old[l] == '/')) { best = l; dest = to[i]; }
    }
    if (!dest) return strdup(old);
    size_t len = strlen(dest) + strlen(old + best) + 1;
    char *p = malloc(len);
    if (p) snprintf(p, len, "%s%s", dest, old + best);
    return p;
}

/* An entry -g/-G cannot read (WHAT: "open" or "stat"), as GNU tar reports
   it: an error, or with --ignore-failed-read a warning that
   --warning=no-failed-read silences. The dump goes on either way. */
static void tar_failed_read(const struct bashos_pax_write_context *w, struct tar_incr *in,
                            const char *what, const char *path, int err)
{
    if (!w->ignore_failed_read) {
        builtin_error("%s: Cannot %s: %s", path, what, strerror(err));
        in->failed = 1;
    } else if (!w->quiet_failed_read)
        builtin_error("%s: Warning: Cannot %s: %s", path, what, strerror(err));
}

/* Add directory PATH and, depth first in name order, the directories below
   it, deciding for each entry whether this dump stores it. As GNU tar does:
   a new directory, everything below one, and a directory that only moved
   with a renamed parent have all of their entries stored; a renamed
   directory (the same device and inode under another name, in this
   operand's tree) keeps the time rule and gets an R/T record. */
static int tar_walk(struct tar_tree *t, const char *path, const struct stat *st, long parent,
                    struct tar_incr *in, struct bashos_pax_write_context *w)
{
    if (t->n == t->cap) {
        size_t nc = t->cap ? t->cap * 2 : 32;
        struct tar_node *v = realloc(t->v, nc * sizeof *v);
        if (!v) { builtin_error("out of memory"); return 1; }
        t->v = v; t->cap = nc;
    }
    size_t me = t->n++;
    struct tar_node *node = &t->v[me];
    memset(node, 0, sizeof *node);
    node->parent = parent; node->st = *st;
    if (!(node->path = strdup(path))) { builtin_error("out of memory"); return 1; }
    int fresh = 1, all = parent >= 0 && t->v[parent].all;
    const char *old = NULL;
    size_t rl = strlen(t->root);
    for (size_t i = 0; in->have_prev && i < in->ndirs; i++) {
        if ((!in->any_device && in->dirs[i].dev != (unsigned long long)st->st_dev) || in->dirs[i].ino != (unsigned long long)st->st_ino) continue;
        if (!strcmp(in->dirs[i].name, path)) { fresh = 0; old = NULL; break; }
        const char *o = in->dirs[i].name;
        if (parent >= 0 && !old && !strncmp(o, t->root, rl) && o[rl] == '/') { old = o; fresh = 0; }
    }
    if (old) {
        /* Renamed, or only carried along by a renamed directory above. */
        const char **from = calloc(me + 1, sizeof *from), **to = calloc(me + 1, sizeof *to);
        if (!from || !to) { free(from); free(to); builtin_error("out of memory"); return 1; }
        for (size_t i = 0; i < me; i++) { from[i] = t->v[i].old; to[i] = t->v[i].path; }
        char *now = tar_current(old, from, to, me);
        free(from); free(to);
        if (!now) { builtin_error("out of memory"); return 1; }
        if (!strcmp(now, path)) { all = 1; old = NULL; }
        free(now);
    }
    node = &t->v[me];
    node->old = old;
    node->all = all || fresh;
    DIR *d = opendir(path);
    if (!d) {
        /* As GNU tar: the directory is left out and the dump goes on;
           --ignore-failed-read makes it a warning (--warning=no-failed-read
           a silent one). 2: the caller lists it as not dumped. */
        int err = errno;
        tar_failed_read(w, in, "open", path, err);
        free(node->path); t->n--;
        errno = err;
        return 2;
    }
    if (in->verbose && fresh) builtin_error("%s: Directory is new", path);
    if (in->verbose && old) builtin_error("%s: Directory has been renamed from %s", path, bos_q(old));
    if (w->one_fs && parent >= 0 && st->st_dev != t->v[parent].st.st_dev) {
        if (!w->quiet_xdev) builtin_error("%s: directory is on a different filesystem; not dumped", path);
        closedir(d); return 0;
    }
    const char *tag = NULL;
    int tagged = w->rule_files ? bashos_pax_tagged(w, path, &tag) : 0;
    struct dirent *de;
    struct tar_ent *e = NULL; size_t n = 0, cap = 0;
    int rc = 0;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (tagged == BASHOS_PAX_TAG_CONTENTS && strcmp(de->d_name, tag)) continue;
        if (n == cap) {
            struct tar_ent *g = realloc(e, (cap = cap ? cap * 2 : 32) * sizeof *g);
            if (!g) { rc = 1; break; }
            e = g;
        }
        if (!(e[n].name = strdup(de->d_name))) { rc = 1; break; }
        e[n++].code = 0;
    }
    struct pax_exclude_rule *previous = w->local_patterns;
    if (rc) builtin_error("out of memory");
    if (!rc && bashos_pax_enter_dir(w, dirfd(d)) < 0) { in->failed = 1; rc = w->fatal; }
    closedir(d);
    if (rc) { bashos_pax_leave_dir(w, previous); for (size_t i = 0; i < n; i++) free(e[i].name); free(e); return 1; }
    if (n) qsort(e, n, sizeof *e, tar_ent_cmp);
    node->e = e; node->n = n;
    int store_all = node->all;
    for (size_t i = 0; i < n; i++) {
        char *child = tar_join(path, e[i].name);
        if (!child) { builtin_error("out of memory"); rc = 1; break; }
        struct stat cs;
        /* An excluded entry is listed as not dumped, so that extraction
           keeps it. */
        if (tagged == BASHOS_PAX_TAG_UNDER || bashos_pax_excluded(w, child)) e[i].code = 'N';
        else if ((w->dereference ? stat : lstat)(child, &cs) < 0) {
            tar_failed_read(w, in, "stat", child, errno); e[i].code = 'N';
        } else if (S_ISDIR(cs.st_mode)) {
            int r = tar_walk(t, child, &cs, (long)me, in, w);
            e[i].code = r == 2 ? 'N' : 'D';
            if (r == 1) rc = 1;
        } else if (S_ISSOCK(cs.st_mode)) {
            builtin_error("%s: socket ignored", child); e[i].code = 'N';
        } else e[i].code = store_all || tagged || tar_changed(&cs, &in->prev) ? 'Y' : 'N';
        free(child);
    }
    bashos_pax_leave_dir(w, previous);
    return rc;
}

static int tar_rec(struct tar_node *node, char code, const char *name, struct bashos_pax_write_context *w)
{
    char *arc = *name ? bashos_pax_member_name(w, name) : strdup("");
    if (!arc) return -1;
    int bad = tar_buf(&node->ren, &node->rlen, &node->rcap, &code, 1) < 0 ||
              tar_buf(&node->ren, &node->rlen, &node->rcap, arc, strlen(arc) + 1) < 0;
    free(arc);
    return bad ? -1 : 0;
}

static int tar_inside(const char *path, const char *dir)
{
    size_t l = strlen(dir);
    return !strncmp(path, dir, l) && path[l] == '/';
}

/* The R/T records of every renamed directory of the tree, in the top
   directory's dumpdir (as GNU tar places them, so that they all happen
   before any directory below is cleaned), in an order that can be
   replayed: tree order, except that a rename waits until its target is
   free and its target's parent is in place; a cycle goes through a
   temporary name (X DIR, R SOURCE, T "", ..., R "", T TARGET). */
static int tar_renames(struct tar_tree *t, struct bashos_pax_write_context *w)
{
    size_t np = 0;
    for (size_t j = 0; j < t->n; j++) if (t->v[j].old) np++;
    if (!np) return 0;
    const char **old = calloc(np, sizeof *old), **to = calloc(np, sizeof *to),
               **doneold = calloc(np, sizeof *doneold), **doneto = calloc(np, sizeof *doneto);
    char **from = calloc(np, sizeof *from);
    int rc = !old || !to || !doneold || !doneto || !from ? -1 : 0;
    size_t k = 0, ndone = 0, left = np;
    for (size_t j = 0; j < t->n && !rc; j++) if (t->v[j].old) { old[k] = t->v[j].old; to[k] = t->v[j].path; k++; }
    long temp = -1;
    int xdone = 0;
    struct tar_node *top = &t->v[0];
    while (left && !rc) {
        /* Where each pending source is now. */
        for (size_t a = 0; a < np && !rc; a++) {
            free(from[a]); from[a] = NULL;
            if (to[a] && (long)a != temp && !(from[a] = tar_current(old[a], doneold, doneto, ndone))) rc = -1;
        }
        size_t pick = np;
        for (size_t a = 0; a < np && pick == np && !rc; a++) {
            if (!to[a]) continue;
            int wait = 0;
            for (size_t b = 0; b < np && !wait; b++)
                wait = b != a && to[b] && ((from[b] && !strcmp(from[b], to[a])) || tar_inside(to[a], to[b]));
            if (!wait) pick = a;
        }
        if (rc) break;
        if (pick < np) {
            rc |= tar_rec(top, 'R', (long)pick == temp ? "" : from[pick], w) | tar_rec(top, 'T', to[pick], w);
            if ((long)pick == temp) temp = -1;
            doneold[ndone] = old[pick]; doneto[ndone++] = to[pick];
            to[pick] = NULL; left--;
            continue;
        }
        /* Only cycles remain: move one source to the temporary name (one
           at a time; should that ever not be enough, keep tree order). */
        size_t a = 0;
        while (a < np && (!to[a] || (long)a == temp)) a++;
        if (a == np || temp >= 0) {
            for (a = 0; !to[a]; a++) ;
            rc |= tar_rec(top, 'R', (long)a == temp ? "" : from[a], w) | tar_rec(top, 'T', to[a], w);
            if ((long)a == temp) temp = -1;
            doneold[ndone] = old[a]; doneto[ndone++] = to[a];
            to[a] = NULL; left--;
            continue;
        }
        if (!xdone++) rc |= tar_rec(top, 'X', top->path, w);
        rc |= tar_rec(top, 'R', from[a], w) | tar_rec(top, 'T', "", w);
        temp = (long)a;
    }
    for (size_t a = 0; from && a < np; a++) free(from[a]);
    free(old); free(to); free(doneold); free(doneto); free(from);
    if (rc) builtin_error("out of memory");
    return rc ? 1 : 0;
}

/* One -g/-G operand: a directory tree as dumpdir members first, then the
   entries this dump stores; a file only when it changed since the previous
   dump. Appends the directories to the new snapshot. */
static int tar_incr_operand(FILE *out, const char *operand, struct tar_incr *in, struct bashos_pax_write_context *w)
{
    char *path = strdup(operand);
    if (!path) { builtin_error("out of memory"); return 1; }
    size_t pl = strlen(path);
    while (pl > 1 && path[pl-1] == '/') path[--pl] = 0;
    struct stat st;
    int rc = 0;
    in->failed = 0;
    if (bashos_pax_excluded(w, path)) { free(path); return 0; }
    if ((w->dereference || w->dereference_operands ? stat : lstat)(path, &st) < 0) {
        tar_failed_read(w, in, "stat", path, errno); free(path); return in->failed;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (!in->have_prev || tar_changed(&st, &in->prev)) rc = bashos_pax_write_member_context(out, path, w);
        free(path); return rc ? 1 : 0;
    }
    struct tar_tree t = { .root = path };
    rc = tar_walk(&t, path, &st, -1, in, w);
    /* An operand directory that cannot be read: GNU tar reports it a
       second time, when it would have dumped it. */
    if (rc == 2) { tar_failed_read(w, in, "open", path, errno); rc = 0; }
    if (!rc) rc = tar_renames(&t, w);
    for (size_t i = 0; i < t.n && !rc; i++) {
        struct tar_node *node = &t.v[i];
        char *dd = NULL; size_t dl = 0, dc = 0;
        int bad = tar_buf(&dd, &dl, &dc, "", 0) < 0;
        for (size_t j = 0; j < node->n && !bad; j++)
            bad = tar_buf(&dd, &dl, &dc, &node->e[j].code, 1) < 0 ||
                  tar_buf(&dd, &dl, &dc, node->e[j].name, strlen(node->e[j].name) + 1) < 0;
        /* The snapshot keeps the contents without the renames. */
        char num[128];
        snprintf(num, sizeof num, "0%c%lld%c%ld%c%llu%c%llu%c", 0, (long long)node->st.st_mtim.tv_sec, 0,
                 node->st.st_mtim.tv_nsec, 0, (unsigned long long)node->st.st_dev, 0,
                 (unsigned long long)node->st.st_ino, 0);
        size_t numlen = 0;
        for (int z = 0; z < 5; numlen++) if (!num[numlen]) z++;
        bad = bad || tar_buf(&in->out, &in->olen, &in->ocap, num, numlen) < 0 ||
              tar_buf(&in->out, &in->olen, &in->ocap, node->path, strlen(node->path) + 1) < 0 ||
              (dl && tar_buf(&in->out, &in->olen, &in->ocap, dd, dl) < 0) ||
              tar_buf(&in->out, &in->olen, &in->ocap, "\0", 2) < 0;
        bad = bad || (node->rlen && tar_buf(&dd, &dl, &dc, node->ren, node->rlen) < 0) ||
              tar_buf(&dd, &dl, &dc, "\0", 1) < 0;
        if (bad) { builtin_error("out of memory"); rc = 1; }
        else rc = bashos_pax_write_dumpdir(out, node->path, &node->st, dd, dl, w);
        free(dd);
    }
    int saved_no_recurse = w->no_recurse;
    w->no_recurse = 1;
    for (size_t i = 0; i < t.n && !rc; i++)
        for (size_t j = 0; j < t.v[i].n; j++) {
            if (t.v[i].e[j].code != 'Y') continue;
            char *child = tar_join(t.v[i].path, t.v[i].e[j].name);
            if (!child) { builtin_error("out of memory"); rc = 1; break; }
            /* A member that fails is reported; the others are still dumped. */
            if (bashos_pax_write_member_context(out, child, w)) in->failed = 1;
            free(child);
        }
    w->no_recurse = saved_no_recurse;
    for (size_t i = 0; i < t.n; i++) {
        for (size_t j = 0; j < t.v[i].n; j++) free(t.v[i].e[j].name);
        free(t.v[i].e); free(t.v[i].path); free(t.v[i].ren);
    }
    free(t.v); free(path);
    return rc ? rc : in->failed;
}

/* --owner=NAME[:UID] / --group=NAME[:GID] on create: the archived owner.
   As in GNU tar, a bare NAME with no local account is stored as given and
   each member keeps its own id. */
static int tar_set_owner(struct bashos_pax_write_context *w, const char *v, int group)
{
    char name[256] = ""; const char *id = NULL; int have_id = 1;
    const char *colon = strchr(v, ':');
    if (colon) { snprintf(name, sizeof name, "%.*s", (int)(colon - v), v); id = colon + 1; }
    else if (*v && strspn(v + (*v == '+'), "0123456789") == strlen(v + (*v == '+')) && v[*v == '+']) id = v + (*v == '+');
    else snprintf(name, sizeof name, "%s", v);
    unsigned long long n = 0;
    if (id) {
        if (tar_number(id, &n) < 0) goto bad;
        if (!colon) {
            if (group) { struct group *gr = getgrgid((gid_t)n); if (gr) snprintf(name, sizeof name, "%s", gr->gr_name); }
            else { struct passwd *pw = getpwuid((uid_t)n); if (pw) snprintf(name, sizeof name, "%s", pw->pw_name); }
        }
    } else if (group) { struct group *gr = getgrnam(name); if (gr) n = gr->gr_gid; else have_id = 0; }
    else { struct passwd *pw = getpwnam(name); if (pw) n = pw->pw_uid; else have_id = 0; }
    if (group) { w->override_gid = have_id; if (have_id) w->gid = (unsigned long)n; w->set_gname = 1; snprintf(w->gname, sizeof w->gname, "%s", name); }
    else { w->override_uid = have_id; if (have_id) w->uid = (unsigned long)n; w->set_uname = 1; snprintf(w->uname, sizeof w->uname, "%s", name); }
    return 0;
bad:
    builtin_error("%s: Invalid %s", v, group ? "group" : "owner");
    return -1;
}

/* --format=FORMAT / -H FORMAT, with GNU tar's diagnostic for a bad name. */
static const char *tar_format_name;
static int tar_set_format(struct bashos_pax_write_context *writer, const char *name)
{
    int format = bashos_pax_format(name);
    if (format < 0) {
        builtin_error("%s: Invalid archive format", bashos_pax_tar_name(name, BASHOS_QUOTE_ESCAPE));
        fputs(TAR_TRY, stderr);
        return -1;
    }
    writer->format = format;
    tar_format_name = name;
    /* ustar refuses what it cannot hold; posix stores the times exactly. */
    writer->strict_ustar = !strcmp(name, "ustar");
    writer->posix = !strcmp(name, "posix") || !strcmp(name, "pax");
    return 0;
}

/* -b N (blocks of 512 bytes) or --record-size=BYTES (BYTES_FORM): the
   archive's record size, as GNU tar checks it. */
/* --warning=KEYWORD: GNU tar's keywords, each also as no-KEYWORD. Only
   failed-read, cachedir and alone-zero-block (and all/none) change what
   this tar says: whether --ignore-failed-read's warnings, --exclude-tag-all's
   notices and the one for a lone zero block (QUIET_ZERO) are printed. */
static int tar_set_warning(struct bashos_pax_write_context *w, struct bashos_pax_read_options *r, int *quiet_zero, const char *value)
{
    static const char *const words[] = { "all", "alone-zero-block", "bad-dumpdir", "cachedir",
        "contiguous-cast", "file-changed", "file-ignored", "file-removed", "file-shrank",
        "file-unchanged", "filename-with-nuls", "ignore-archive", "ignore-newer", "new-directory",
        "rename-directory", "symlink-cast", "timestamp", "unknown-cast", "unknown-keyword", "xdev",
        "decompress-program", "existing-file", "xattr-write", "record-size", "failed-read",
        "missing-zero-blocks", "verbose", NULL };
    if (!strcmp(value, "none") || !strcmp(value, "no-all")) {
        w->quiet_failed_read = w->quiet_cachedir = w->quiet_xdev = *quiet_zero = r->quiet_newer = r->quiet_keyword = 1; r->warn_existing = 0; return 0;
    }
    if (!strcmp(value, "all")) {
        w->quiet_failed_read = w->quiet_cachedir = w->quiet_xdev = *quiet_zero = r->quiet_newer = r->quiet_keyword = 0; r->warn_existing = 1; return 0;
    }
    if (!strcmp(value, "no-alone-zero-block")) { *quiet_zero = 1; return 0; }
    if (!strcmp(value, "alone-zero-block")) { *quiet_zero = 0; return 0; }
    if (!strcmp(value, "no-failed-read")) { w->quiet_failed_read = 1; return 0; }
    if (!strcmp(value, "failed-read")) { w->quiet_failed_read = 0; return 0; }
    if (!strcmp(value, "no-cachedir")) { w->quiet_cachedir = 1; return 0; }
    if (!strcmp(value, "cachedir")) { w->quiet_cachedir = 0; return 0; }
    const char *k = strncmp(value, "no-", 3) ? value : value + 3;
    if (!strcmp(k, "xdev")) { w->quiet_xdev = k != value; return 0; }
    if (!strcmp(k, "unknown-keyword")) { r->quiet_keyword = k != value; return 0; }
    if (!strcmp(k, "ignore-newer")) { r->quiet_newer = k != value; return 0; }
    /* "verbose" stands for the ones that -v turns on. */
    if (!strcmp(k, "existing-file") || !strcmp(k, "verbose")) { r->warn_existing = k == value; return 0; }
    for (size_t i = 0; words[i]; i++) if (!strcmp(k, words[i])) return 0;
    int matches = 0;
    for (size_t i = 0; words[i]; i++) matches += !strncmp(k, words[i], strlen(k));
    builtin_error("%s argument %s for %s", matches > 1 ? "ambiguous" : "invalid", bos_q(k), bos_q("--warning"));
    bos_argmatch_list(words, NULL);
    return -1;
}

static int tar_set_record(size_t *record, const char *value, int bytes_form)
{
    char *end; errno = 0;
    unsigned long long n = strtoull(value, &end, 10);
    unsigned long long mult = 1;
    if (bytes_form && end != value && end[0] && !end[1]) {
        /* GNU: K=1024, M=1024^2, b=512. 1KiB and 1KB are not suffixes. */
        switch (*end) {
        case 'c': end++; break;
        case 'w': mult = 2; break;
        case 'b': case 'B': mult = 512; break;
        case 'k': case 'K': mult = 1024; break;
        case 'm': case 'M': mult = 1024ULL * 1024ULL; break;
        case 'g': case 'G': mult = 1024ULL * 1024ULL * 1024ULL; break;
        default: end = (char *)value; break;
        }
        if (mult != 1 && n <= ULLONG_MAX / mult) { end++; n *= mult; }
    }
    int ok = *value >= '0' && *value <= '9' && !*end && !errno;
    if (bytes_form) {
        if (!ok || n == 0) { builtin_error("%s: Invalid record size", value); fputs(TAR_TRY, stderr); return -1; }
        if (n % 512) { builtin_error("Record size must be a multiple of 512."); fputs(TAR_TRY, stderr); return -1; }
        n /= 512;
    }
    if (!ok || n == 0 || n > (SIZE_MAX / 512) || n > 0x7fffffffULL / 512) {
        builtin_error("%s: Invalid blocking factor", value); fputs(TAR_TRY, stderr); return -1;
    }
    *record = (size_t) n * 512;
    return 0;
}

/* A write-only stream that counts the bytes it passes on. */
/* ERR keeps the errno of the first archive write that failed (GNU tar's
   "ARCHIVE: Cannot write: REASON"); every later write fails too. */
struct tar_count { FILE *out; unsigned long long bytes; int err; unsigned long long records; int volumes; };
static ssize_t tar_count_write(void *cookie, const char *buf, size_t n)
{
    struct tar_count *c = cookie;
    if (c->err) { errno = c->err; return -1; }
    errno = 0;
    size_t w = fwrite(buf, 1, n, c->out);
    c->bytes += w;
    if (tar_meter_now && !c->volumes) {
        unsigned long long full = c->bytes / tar_meter_now->record;
        tar_meter_records((long) (full - c->records), 1, 0);
        c->records = full;
    }
    /* Some C libraries count bytes whose write failed: check ferror too. */
    if (w != n || ferror(c->out)) { c->err = errno ? errno : EIO; return -1; }
    return (ssize_t) n;
}

/* An archive read from a pipe, with the position that ftello needs. */
#ifdef __GLIBC__
typedef off64_t tar_cookie_off;
#else
typedef off_t tar_cookie_off;
#endif
#include "tar/tar-volume.h"
/* Reads never go past the end of a record, as what follows the archive in the
   pipe may be for another program. */
struct tar_source { int fd; tar_cookie_off pos; size_t record; };
static ssize_t tar_source_read(void *cookie, char *buf, size_t n)
{
    struct tar_source *s = cookie;
    ssize_t got;
    size_t left = s->record - (size_t) (s->pos % (tar_cookie_off) s->record);
    if (n > left) n = left;
    while ((got = bos_read(s->fd, buf, n)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
    if (got > 0) s->pos += got;
    return got;
}
/* The last record is read to its end, else who writes it may get SIGPIPE. */
static void tar_source_finish(struct tar_source *s)
{
    char rest[4096];
    while (s->pos % (tar_cookie_off) s->record && !bos_program_is_dead() && tar_source_read(s, rest, sizeof rest) > 0) ;
}
static int tar_source_seek(void *cookie, tar_cookie_off *off, int whence)
{
    struct tar_source *s = cookie;
    if (whence != SEEK_CUR || *off) { errno = ESPIPE; return -1; }
    *off = s->pos;
    return 0;
}

/* --totals and --checkpoint: an archive whose records are counted. AHEAD
   records have been met. In a file, whole records of data that nobody reads
   are passed over; a pipe (JUMPS 0) gives them all. */
struct tar_metered { int fd, jumps; off_t pos, ahead; char block[512]; };
static ssize_t tar_metered_read(void *cookie, char *buf, size_t n)
{
    struct tar_metered *s = cookie;
    ssize_t got;
    while ((got = bos_read(s->fd, buf, n)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
    if (got <= 0) return got;
    off_t record = (off_t) tar_meter_now->record, first = s->pos / record, end = (s->pos + got + record - 1) / record;
    if (first > s->ahead) { tar_meter_records((long) (first - s->ahead), 0, s->jumps); s->ahead = first; }
    if (end > s->ahead) { tar_meter_records((long) (end - s->ahead), 0, 0); s->ahead = end; }
    s->pos += got;
    return got;
}
static int tar_metered_seek(void *cookie, tar_cookie_off *off, int whence)
{
    struct tar_metered *s = cookie;
    if (whence == SEEK_CUR && !*off) { *off = s->pos; return 0; }
    off_t at = lseek(s->fd, (off_t) *off, whence);
    if (at < 0) return -1;
    *off = s->pos = at;
    return 0;
}
static FILE *tar_metered_open(struct tar_metered *s, int fd, int pipe)
{
    cookie_io_functions_t io = { .read = tar_metered_read, .seek = tar_metered_seek };
    s->fd = fd; s->jumps = !pipe; s->ahead = 0;
    s->pos = lseek(fd, 0, SEEK_CUR);
    if (s->pos < 0) { s->pos = 0; s->jumps = 0; }
    FILE *f = fopencookie(s, "rb", io);
    if (f) setvbuf(f, s->block, _IOFBF, sizeof s->block);
    return f;
}
/* -r, -u, -A and --delete work on a copy: what a tar that changes the
   archive in place would read and write is counted here. */
static long long tar_touched;
static void tar_touch(long long block)
{
    if (!tar_meter_now) return;
    long long record = block * 512 / (long long) tar_meter_now->record;
    if (record < tar_touched) return;
    tar_meter_records((long) (record - tar_touched), 0, 1);
    tar_meter_records(1, 0, 0);
    tar_touched = record + 1;
}
static void tar_meter_edited(off_t from, off_t end)
{
    if (!tar_meter_now) return;
    off_t record = (off_t) tar_meter_now->record;
    tar_meter_records((long) ((end + record - 1) / record - from / record), 1, 0);
}

/* The unfinished copy of an archive that is being changed. A signal that
   ends tar removes it, and then does what it would have done without this. */
static char *volatile tar_stage_name;
static const int tar_ends[] = { SIGINT, SIGTERM, SIGHUP };
#define TAR_ENDS ((int) (sizeof tar_ends / sizeof *tar_ends))
static struct sigaction tar_end_before[TAR_ENDS];
static void tar_ends_back(void)
{
    for (int i = 0; i < TAR_ENDS; i++) sigaction(tar_ends[i], &tar_end_before[i], NULL);
}
static void tar_end_by_signal(int sig)
{
    if (tar_stage_name) unlink(tar_stage_name);
    tar_ends_back();
    raise(sig);
}
static void tar_ends_watch(void)
{
    for (int i = 0; i < TAR_ENDS; i++) {
        sigaction(tar_ends[i], NULL, &tar_end_before[i]);
        /* ignored, or a trap of the shell this runs in: tar goes on after it */
        if (tar_end_before[i].sa_handler == SIG_IGN
            || (signal_is_trapped(tar_ends[i]) && tar_end_before[i].sa_handler != SIG_DFL)) continue;
        struct sigaction act = tar_end_before[i];
        act.sa_flags &= ~SA_SIGINFO;
        act.sa_handler = tar_end_by_signal;
        sigaction(tar_ends[i], &act, NULL);
    }
}

/* Keep the destination open and locked until a complete replacement is
   ready. The absolute path still denotes the archive after any -C, and
   resolving it once leaves a symbolic link to the archive intact. */
struct tar_edit {
    struct stat original, staged;
    char *target, *stage;
    FILE *out;
    unsigned long long limit;           /* -L: no longer than this */
    struct bashos_pax_scan scan;
};

static void tar_edit_clear(struct tar_edit *e)
{
    if (e->out) fclose(e->out);
    tar_stage_name = NULL;
    if (e->stage) unlink(e->stage);
    free(e->stage);
    free(e->target);
}

static int tar_edit_open(struct tar_edit *e, FILE *in, const char *archive)
{
    int fd = fileno(in);
    if (strcmp(archive, "-")) {
        if (flock(fd, LOCK_EX) || !(e->target = realpath(archive, NULL))) return -1;
    }
    if (fstat(fd, &e->original)) return -1;
    if (!S_ISREG(e->original.st_mode)) { errno = ESPIPE; return -1; }
    e->scan.size = e->original.st_size;
    if (!e->target) {
        e->out = tmpfile();
        return e->out ? 0 : -1;
    }
    static const char suffix[] = ".tar-XXXXXX";
    size_t n = strrchr(e->target, '/') + 1 - e->target;
    char *path = malloc(n + sizeof suffix);
    if (!path) return -1;
    memcpy(path, e->target, n);
    memcpy(path + n, suffix, sizeof suffix);
    int tmp = mkostemp(path, O_CLOEXEC);
    if (tmp < 0) { free(path); return -1; }
    e->stage = path;
    tar_stage_name = path;
    if (fstat(tmp, &e->staged)) { close(tmp); return -1; }
    e->out = fdopen(tmp, "w+b");
    if (!e->out) { close(tmp); return -1; }
    return 0;
}

static int tar_same_file(const struct stat *a, const struct stat *b)
{
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

/* Preserve user metadata and access ACLs without copying privilege
   attributes from the old inode to the new content. */
static int tar_copy_attributes(int src, int dst)
{
    ssize_t len = flistxattr(src, NULL, 0);
    if (len < 0) return errno == ENOTSUP ? 0 : -1;
    if (!len) return 0;
    char *names = malloc(len);
    if (!names) return -1;
    len = flistxattr(src, names, len);
    int failed = len < 0;
    for (ssize_t i = 0; !failed && i < len; i += strlen(names + i) + 1) {
        const char *key = names + i;
        if (strncmp(key, "user.", 5) && strcmp(key, "system.posix_acl_access")) continue;
        ssize_t n = fgetxattr(src, key, NULL, 0);
        void *value = n < 0 ? NULL : malloc(n ? n : 1);
        failed = !value || fgetxattr(src, key, value, n) != n || fsetxattr(dst, key, value, n, 0);
        free(value);
    }
    free(names);
    return failed ? -1 : 0;
}

static int tar_edit_install(struct tar_edit *e, FILE *in)
{
    struct stat *old = &e->original, now;
    FILE *out = e->out;
    int fd = fileno(out);
    if (fflush(out) || ferror(out)) return -1;
    if (e->limit && (unsigned long long) ftello(out) > e->limit) { errno = EFBIG; return -1; }
    if (!e->target) {
        off_t end = ftello(out);
        if (end < 0 || bashos_pax_copy_span(out, stdout, 0, end) || fflush(stdout)) return -1;
        return 0;
    }
    if (fstat(fd, &now)) return -1;
    if ((now.st_uid != old->st_uid || now.st_gid != old->st_gid) &&
        fchown(fd, old->st_uid, old->st_gid)) return -1;
    if (fchmod(fd, old->st_mode & 0777) || tar_copy_attributes(fileno(in), fd) || fsync(fd)) return -1;
    if (lstat(e->stage, &now) || !tar_same_file(&e->staged, &now)) { errno = ESTALE; return -1; }
    e->out = NULL;
    if (fclose(out)) return -1;
    /* A writer waiting on the old inode must not undo another rename. */
    if (lstat(e->target, &now)) return -1;
    if (!tar_same_file(old, &now) || old->st_size != now.st_size ||
        old->st_ctim.tv_sec != now.st_ctim.tv_sec || old->st_ctim.tv_nsec != now.st_ctim.tv_nsec) {
        errno = ESTALE;
        return -1;
    }
    if (rename(e->stage, e->target)) return -1;
    tar_stage_name = NULL;
    free(e->stage);
    e->stage = NULL;
    return 0;
}

/* After an end marker there may be other complete archives, visible with
   -i. Preserve those bytes too when the first archive grows or shrinks. */
static int tar_preserve_tail(FILE *in, FILE *out, const struct bashos_pax_scan *s)
{
    if (s->end == s->size) return 0;
    if (fseeko(in, s->end, SEEK_SET)) return -1;
    for (off_t at = s->end; at < s->size; at += 512) {
        unsigned char b[512];
        if (fread(b, 1, sizeof b, in) != sizeof b) { errno = EIO; return -1; }
        for (size_t j = 0; j < sizeof b; j++)
            if (b[j]) return bashos_pax_copy_span(in, out, at, s->size);
    }
    return 0;
}

static int tar_finish_record(FILE *out, size_t record)
{
    char zero[1024] = {0};
    if (fwrite(zero, 1, sizeof zero, out) != sizeof zero) return -1;
    off_t end = ftello(out);
    if (end < 0) return -1;
    size_t pad = (record - end % record) % record;
    while (pad) {
        size_t n = pad > sizeof zero ? sizeof zero : pad;
        if (fwrite(zero, 1, n, out) != n) return -1;
        pad -= n;
    }
    return ferror(out) ? -1 : 0;
}

/* -W re-reads the whole result, including old members. A difference is
   status 1. An archive read failure aborts a pending replacement. */
static int tar_verify(FILE *in, const struct bashos_pax_read_options *o, int verbose)
{
    if (fflush(in) || fseeko(in, 0, SEEK_SET)) {
        builtin_error("Cannot rewind: %s", strerror(errno)); return 2;
    }
    int differences = 0;
    struct bashos_pax_read_options check = {
        .tar_mode = 1, .compare = 1, .verify = 1, .verbose = verbose,
        .quoting = o->quoting, .numeric_owner = o->numeric_owner,
        .absolute_names = o->absolute_names, .dereference = o->dereference,
        .differences = &differences
    };
    if (!tar_meter_now) return bashos_pax_read(in, &check) ? 2 : !!differences;
    struct tar_metered source;
    int writing = tar_meter_now->writing;
    lseek(fileno(in), 0, SEEK_SET);
    FILE *f = tar_metered_open(&source, fileno(in), 0);
    if (!f) { builtin_error("archive: %s", strerror(errno)); return 2; }
    int bad = bashos_pax_read(f, &check);
    fclose(f);
    tar_meter_now->writing = writing;            /* the report is about what was written */
    return bad ? 2 : !!differences;
}

static int tar_concat(struct tar_edit *e, const struct tar_arg *args, size_t used,
                      struct bashos_pax_write_context *writer, int *missing)
{
    bashos_pax_style->label = NULL;
    for (size_t i = 0; i < used; i++) {
        const char *name = args[i].text;
        if (args[i].kind == TAR_DIRECTORY) {
            if (chdir(name)) {
                builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(name, BASHOS_QUOTE_ESCAPE), strerror(errno));
                builtin_error("Error is not recoverable: exiting now"); return -1;
            }
            continue;
        }
        writer->nexcludes = args[i].nexcludes;
        if (bashos_pax_excluded(writer, name)) continue;
        if (bashos_pax_style->confirm && !bashos_pax_confirm("add", name)) continue;
        FILE *in = fopen(name, "rb");
        if (!in) {
            builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(name, BASHOS_QUOTE_ESCAPE), strerror(errno));
            *missing = 1; continue;
        }
        struct stat src;
        if (fstat(fileno(in), &src) || !S_ISREG(src.st_mode) || tar_same_file(&e->original, &src)) {
            builtin_error("%s: expected a separate regular archive", name); fclose(in); return -1;
        }
        /* GNU -A retains each source's end blocks, so later sources
           require -i. Check the input before copying the whole file. */
        struct bashos_pax_scan scan = { .size = src.st_size };
        struct bashos_pax_read_options check = { .tar_mode = 1, .scan = &scan, .ignore_zeros = 1 };
        int bad = bashos_pax_read(in, &check) || src.st_size % 512 ||
                  bashos_pax_copy_span(in, e->out, 0, src.st_size);
        if (fclose(in) || bad) { builtin_error("%s: cannot concatenate archive", name); return -1; }
    }
    return 0;
}

/* Decompress IN to OUT as the program NAME does, in a process of its own. Its
   messages and what it wrote before an error are those of the program then.
   The status of waitpid, -1 for an error, or -2 when there is no such builtin. */
static int tar_decompress(int in, int out, const char *name)
{
    sh_builtin_func_t *run = builtin_address((char *)name);
    bos_child_wait guard;
    int status = -1;
    if (!run) return -2;
    if (bos_child_wait_begin(&guard) < 0) return -1;
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (!pid) {
        bos_child_wait_child(&guard);
        if (dup2(in, STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0) _exit(2);
        WORD_LIST *list = make_word_list(make_word("-d"), NULL);
        this_command_name = (char *)name;
        int rc = run(list);
        if (fflush(stdout) && !rc) rc = 1;
        _exit(rc);
    }
    if (pid > 0)
        while (bos_waitpid(pid, &status, 0) < 0 && errno == EINTR) ;
    else builtin_error("fork: %s", strerror(errno));
    bos_child_wait_end(&guard);
    return status;
}

/* What tar says at the end when the decompressor failed with STATUS. */
static void tar_child_failed(int status)
{
    if (WIFSIGNALED(status)) builtin_error("Child died with signal %d", WTERMSIG(status));
    else builtin_error("Child returned status %d", WEXITSTATUS(status));
    builtin_error("Error is not recoverable: exiting now");
}

/* Compressor selected by the final component of an archive name.
   Returns 'z', 'j', 'J' or 'Z' (zstd), or 0 when the suffix is not one of these.
   The match is case-sensitive and uses the name after the last '/'. */
static char tar_suffix_zip(const char *archive)
{
    const char *base;
    size_t n;
    int i;
    static const struct { const char *suffix; char zip; } known[] = {
        { ".taz", 'z' }, { ".tgz", 'z' }, { ".gz", 'z' },
        { ".tbz2", 'j' }, { ".tbz", 'j' }, { ".tz2", 'j' }, { ".bz2", 'j' },
        { ".txz", 'J' }, { ".xz", 'J' }, { ".lzma", 'J' }, { ".tlz", 'J' },
        { ".tzst", 'Z' }, { ".zst", 'Z' },
        { NULL, 0 }
    };
    if (!archive || !*archive || !strcmp(archive, "-")) return 0;
    base = strrchr(archive, '/');
    base = base ? base + 1 : archive;
    n = strlen(base);
    for (i = 0; known[i].suffix; i++) {
        size_t m = strlen(known[i].suffix);
        if (n > m && !memcmp(base + (n - m), known[i].suffix, m)) return known[i].zip;
    }
    return 0;
}

/* External compressor for a suffix this tar does not implement itself.
   .lzo is lzop, including a file named ".lzo". .lzop does not end in ".lzo".
   .lz is lzip, including a file named ".lz". .lzma and .tlz do not end in ".lz".
   .Z and .taZ are compress. .z and .taz are not. */
static const char *tar_suffix_program(const char *archive)
{
    const char *base;
    size_t n;
    if (!archive || !*archive || !strcmp(archive, "-")) return NULL;
    base = strrchr(archive, '/');
    base = base ? base + 1 : archive;
    n = strlen(base);
    if (n >= 4 && !memcmp(base + n - 4, ".lzo", 4)) return "lzop";
    if (n >= 3 && !memcmp(base + n - 3, ".lz", 3)) return "lzip";
    if (n >= 4 && !memcmp(base + n - 4, ".taZ", 4)) return "compress";
    if (n >= 2 && base[n - 2] == '.' && base[n - 1] == 'Z') return "compress";
    return NULL;
}

/* GNU tar accepts -z with the program name "gzip", -j with "bzip2", -J with
   "xz", and --zstd with "zstd". Any other program string conflicts with an
   explicit compressor. The whole string must match, so "gzip -1" does not. */
static int tar_program_matches_zip(const char *program, int zip)
{
    const char *name = zip == 'z' ? "gzip" : zip == 'j' ? "bzip2" : zip == 'J' ? "xz" : zip == 'Z' ? "zstd" : NULL;
    return name && program && !strcmp(program, name);
}

/* Whether word W is the long option NAME, alone or with "=VALUE". */
static int tar_long(const char *w, const char *name)
{
    size_t n = strlen(name);
    return !strncmp(w, name, n) && (!w[n] || w[n] == '=');
}

/* --exclude-vcs: the files and directories of version control systems. */
static const char *const tar_vcs_names[] = {
    "CVS", "RCS", "SCCS", ".git", ".gitignore", ".gitattributes", ".gitmodules", ".cvsignore", ".svn",
    ".arch-ids", "{arch}", "=RELEASE-ID", "=meta-update", "=update", ".bzr", ".bzrignore", ".bzrtags",
    ".hg", ".hgignore", ".hgtags", "_darcs", NULL
};

/* The options that say what becomes of files that are there already. */
static const struct { const char *name; int how; } tar_old_options[] = {
    { "keep-old-files", BASHOS_TAR_OLD_KEEP }, { "skip-old-files", BASHOS_TAR_OLD_SKIP },
    { "keep-newer-files", BASHOS_TAR_OLD_KEEP_NEWER }, { "unlink-first", BASHOS_TAR_OLD_UNLINK_FIRST },
    { "no-overwrite-dir", BASHOS_TAR_OLD_KEEP_DIR }, { "overwrite-dir", BASHOS_TAR_OLD_REPLACE },
    { "overwrite", BASHOS_TAR_OLD_REPLACE }, { NULL, 0 }
};

static const char *tar_old_option(const char *name)
{
    for (size_t i = 0; tar_old_options[i].name; i++)
        if (!strcmp(name, tar_old_options[i].name)) return tar_old_options[i].name;
    return NULL;
}

/* Further long options: ARG 0 takes no value, 1 needs one, 2 may have one
   after "=". Those that stand for a short option have its letter. */
enum { TAR_IGNORED = 1, TAR_FULL_TIME, TAR_UTC, TAR_CHECK_DEVICE, TAR_NO_CHECK_DEVICE, TAR_ATIME, TAR_HOLES,
       TAR_SPARSE_VERSION, TAR_TEST_LABEL, TAR_INDEX_FILE, TAR_QUOTE_CHARS, TAR_NO_QUOTE_CHARS, TAR_DEFAULTS,
       TAR_RANGES, TAR_USAGE, TAR_REMOVE,
       TAR_TOTALS, TAR_CHECKPOINT, TAR_CHECKPOINT_ACTION, TAR_BACKUP, TAR_SUFFIX,
       TAR_VOLNO };
static const struct tar_more { const char *name; int id, arg; } tar_more[] = {
    { "seek", 'n', 0 }, { "no-seek", TAR_IGNORED, 0 }, { "read-full-records", 'B', 0 },
    { "preserve-order", 's', 0 }, { "same-order", 's', 0 }, { "check-links", 'l', 0 }, { "block-number", 'R', 0 },
    { "interactive", 'w', 0 }, { "confirmation", 'w', 0 }, { "label", 'V', 1 }, { "starting-file", 'K', 1 },
    { "delay-directory-restore", TAR_IGNORED, 0 }, { "no-delay-directory-restore", TAR_IGNORED, 0 },
    { "selinux", TAR_IGNORED, 0 }, { "no-selinux", TAR_IGNORED, 0 }, { "restrict", TAR_IGNORED, 0 },
    { "rmt-command", TAR_IGNORED, 1 }, { "rsh-command", TAR_IGNORED, 1 },
    { "check-device", TAR_CHECK_DEVICE, 0 }, { "no-check-device", TAR_NO_CHECK_DEVICE, 0 },
    { "full-time", TAR_FULL_TIME, 0 }, { "utc", TAR_UTC, 0 }, { "atime-preserve", TAR_ATIME, 2 },
    { "hole-detection", TAR_HOLES, 1 }, { "sparse-version", TAR_SPARSE_VERSION, 1 },
    { "test-label", TAR_TEST_LABEL, 0 }, { "index-file", TAR_INDEX_FILE, 1 },
    { "quote-chars", TAR_QUOTE_CHARS, 1 }, { "no-quote-chars", TAR_NO_QUOTE_CHARS, 1 },
    { "show-defaults", TAR_DEFAULTS, 0 }, { "show-snapshot-field-ranges", TAR_RANGES, 0 }, { "usage", TAR_USAGE, 0 },
    { "multi-volume", 'M', 0 }, { "tape-length", 'L', 1 }, { "info-script", 'F', 1 }, { "new-volume-script", 'F', 1 },
    { "volno-file", TAR_VOLNO, 1 },
    { "backup", TAR_BACKUP, 2 }, { "suffix", TAR_SUFFIX, 1 },
    { "totals", TAR_TOTALS, 2 }, { "checkpoint", TAR_CHECKPOINT, 2 }, { "checkpoint-action", TAR_CHECKPOINT_ACTION, 1 },
    { "remove-files", TAR_REMOVE, 0 }, { NULL, 0, 0 }
};
static const struct tar_more *tar_find_more(const char *w)
{
    size_t n = strcspn(w, "=");
    if (n < 3 || w[0] != '-' || w[1] != '-') return NULL;
    for (const struct tar_more *m = tar_more; m->name; m++)
        if (strlen(m->name) == n - 2 && !strncmp(m->name, w + 2, n - 2)) return m;
    return NULL;
}

/* The words of TAR_OPTIONS, split at blanks; quotes and backslashes protect
   as in the shell, and nothing is expanded. -1: reported. */
static int tar_environment(WORD_LIST **out)
{
    const char *p = getenv("TAR_OPTIONS");
    WORD_LIST *words = NULL;
    *out = NULL;
    if (!p) return 0;
    char *word = malloc(strlen(p) + 1);
    if (!word) { builtin_error("out of memory"); return -1; }
    while (*(p += strspn(p, " \t\n"))) {
        size_t n = 0; char quote = 0;
        for (; *p && (quote || !strchr(" \t\n", *p)); p++) {
            if (quote ? *p == quote : *p == '\'' || *p == '"') quote = quote ? 0 : *p;
            else if (*p == '\\' && quote != '\'' && p[1]) word[n++] = *++p;
            else word[n++] = *p;
        }
        if (quote) {
            builtin_error("cannot split TAR_OPTIONS: missing closing quote");
            builtin_error("Error is not recoverable: exiting now");
            free(word); dispose_words(words); return -1;
        }
        word[n] = 0;
        words = make_word_list(make_word(word), words);
    }
    free(word);
    *out = REVERSE_LIST(words, WORD_LIST *);
    return 0;
}

/* Only one of them can hold; naming the same one again is fine. */
static int tar_set_old(const char **set, const char *name)
{
    name = tar_old_option(name);
    if (*set && strcmp(*set, name)) {
        builtin_error("'--%s' cannot be used with '--%s'", name, *set); fputs(TAR_TRY, stderr); return -1;
    }
    *set = name;
    return 0;
}

static int tar_run(WORD_LIST *list)
{
    size_t count = 0;
    WORD_LIST *environment, *command_line = list;
    if (tar_environment(&environment) < 0) return 2;
    for (WORD_LIST *p = list; p; p = p->next) count++;
    for (WORD_LIST *p = environment; p; p = p->next) count++;
    int in_environment = environment != NULL;
    if (environment) list = environment;
    struct tar_arg *args = calloc(count + 4 + sizeof tar_vcs_names / sizeof *tar_vcs_names, sizeof *args);
    if (!args) { builtin_error("out of memory"); dispose_words(environment); return 2; }
    struct bashos_pax_style look = {0};
    struct tar_meter meter = {0};
    struct tar_volume volume = { .home = -1, .number = 1, .first = 1 };
    FILE *volumes = NULL;
    char *full_label = NULL;
    int volume_counted = 0;
    int backup = 0; const char *backup_control = NULL;
    int check_links = 0, same_order = 0, old_or_owner = 0;
    const char *index_file = NULL;
    struct tar_expansion expanded = {0};
    const char **members = NULL, **excludes = NULL;
    unsigned char *member_unanchored = NULL, *member_wildcards = NULL, *exclude_anchored = NULL;
    int list_flags = 0, lists = 0;
    size_t exclude_count = 0; int backups = 0, vcs = 0;
    int absolute_names = 0;
    int occurrence_set = 0, quiet_zero = 0;
    struct bashos_pax_xform *xforms = NULL;
    size_t used = 0, member_count = 0;
    int mode = 0, zip = 0, verbose = 0, end_options = 0, first = !environment, no_recurse = 0;
    int auto_zip = 0, verify = 0;
    const char *compress_program = NULL;
    /* Member names stay anchored until --no-anchored; the flag is per name.
       --exclude patterns are unanchored until --anchored, as GNU's. */
    int names_unanchored = 0, excludes_anchored = 0, excludes_literal = 0;
    int saved = -1, rc = 0, child = -2;
    const char *archive = getenv("TAPE");
    int archive_set = 0, force_local = 0;
    char *derived_top = NULL;
    int derive_top = 0;
    FILE *stream = NULL, *temporary = NULL, *counter = NULL;
    struct bashos_pax_write_context writer = {0};
    struct tar_edit edit = {0};
    struct bashos_pax_read_options read_options = { .tar_mode = 1, .quoting = BASHOS_QUOTE_ESCAPE };
    /* -1: GNU tar's default, on for root and off for other users. */
    int same_owner = -1, same_permissions = -1, numeric_owner = 0;
    struct tar_newer newer = {0}, mtime = {0};
    struct tar_incr incr = {0};
    struct bashos_pax_dirs dirs = {0};
    size_t *member_dirs = NULL, ndirs = 0;
    const char *bad = NULL, *old_option = NULL;
    char bad_char = 0;
    size_t record = 10240;       /* GNU tar's default: 20 blocks of 512 bytes */
    writer.tar_words = 1;
    bashos_pax_style = &look;
    if (!archive || !*archive) archive = "-";
    tar_format_name = NULL;
    for (;; list = list->next) {
        if (!list && in_environment) { in_environment = end_options = 0; first = 1; list = command_line; }
        if (!list) break;
        const char *w = list->word->word, *opts = NULL, *value = NULL;
        const struct tar_more *more = end_options ? NULL : tar_find_more(w);
        char value_option = 0;
        struct tar_arg arg = { .no_recurse = no_recurse, .unanchored = names_unanchored,
            .wildcards = read_options.wildcards, .exclude_flags = excludes_anchored | excludes_literal,
            .flags = list_flags };
        int old_style = first && *w && w[0] != '-';
        first = 0;
        if (!end_options && !strcmp(w, "--")) { end_options = 1; continue; }
        if (!end_options && !strcmp(w, "--help")) {
            puts("Usage: tar -c|-t|-x|-d|-r|-u|-A|--delete [-azjJvhPSG] [-H FORMAT] [-f ARCHIVE] [-C DIR] [-g SNAPSHOT] [-N DATE] [FILE...]\nCreate, list, extract or compare (-d, --diff) archives, in GNU format unless --format names another. '-' means stdin/stdout.\n-h follows symbolic links; --format=FORMAT (-H) writes gnu, oldgnu, v7, ustar, posix.\n-a chooses gzip, bzip2, xz or zstd from the archive name when creating. -z, -j and -J compress with gzip, bzip2 and xz. --lzma compresses with xz. --lzip runs the lzip program. --lzop runs the lzop program. -Z and --compress run the compress program. --zstd compresses with zstd. --use-compress-program=COMMAND runs COMMAND, and COMMAND -d when reading. --force-local takes HOST:FILE as a file name.\n-O extracts to stdout; --strip-components=N removes leading path components.\n-p preserves permissions; --no-recursion archives only directory entries.\n--same-owner/--no-same-owner restore the archived owner (default for root);\n--numeric-owner uses archived ids rather than names.\n--exclude=PATTERN skips members; --exclude-vcs skips the files of version control systems\nand --exclude-vcs-ignores what their ignore files name; --exclude-caches stores only\nCACHEDIR.TAG of a cache directory, --exclude-tag=FILE the same for another marker\n(-under: not even that file, -all: not the directory either).\n--one-file-system does not enter directories on other file systems.\n--remove-files deletes what was stored once the whole archive is written.\n-V LABEL writes a volume label, or checks it when reading; --test-label shows it.\n--full-time, --utc, -R (--block-number), --quote-chars and --index-file=FILE change the listing.\n-w asks before each file; -K NAME begins at that member; -l reports links that are not stored.\n--backup[=CONTROL] renames a file before a member (or -c a new archive) takes its place; --suffix=S\nsets the ending, ~ by default.\n-M (--multi-volume) spreads an archive over several files: -L N ends one after N KiB, each -f names\nthe next, -F COMMAND (--info-script) prepares it, else tar asks; --volno-file=FILE keeps the count.\n--totals and --checkpoint[=N] with --checkpoint-action=ACTION (echo, dot, totals, exec, sleep, ...)\nreport how far the archive is.\nTAR_OPTIONS holds options that go before those given here.\n --wildcards makes member operands patterns.\n--no-anchored matches a member name after any '/'; --anchored restores that.\n-k, --keep-old-files fails for a file that exists; --skip-old-files passes over it;\n--keep-newer-files keeps one no older than the member. -U, --unlink-first removes it\nbefore extracting; --recursive-unlink removes a whole directory in the way.\n--no-overwrite-dir leaves the mode of existing directories alone; --overwrite writes into\nexisting files.\n--transform=s/RE/REPL/FLAGS rewrites member names; -P keeps a leading '/'.\n-S stores files with holes as sparse members; --acls stores and restores ACLs.\n-T, --files-from=LIST reads names from a file or - for stdin. --null reads NUL-separated names.\n-X, --exclude-from=LIST reads exclusion patterns.\n-W, --verify compares the completed archive with files on disk.\n-r, --append adds files to the end. -u, --update adds new or newer files.\n-A, --catenate and --concatenate join archives. --delete removes named members.\nThese operations require uncompressed input. --to-command=CMD pipes each\nregular member to CMD with GNU's TAR_* variables.\n-g, --listed-incremental=SNAPSHOT makes a level-0 dump when SNAPSHOT does not exist,\nthen dumps what changed since (GNU snapshot format 2); --level=0 forces a full dump.\n-G, --incremental makes a dump with directory contents; -G or -g on -x deletes what\nthe dumped directories no longer held, and -tvv -G lists their contents.\n-N, --newer, --after-date=DATE stores files changed (mtime or ctime) since DATE;\n--newer-mtime=DATE looks at mtime only; a DATE starting with / or . names a file.\n--owner=NAME[:UID], --group=NAME[:GID], --sort=name apply on create.\n-b N, --blocking-factor=N, --record-size=BYTES set the record size (default\n20 blocks of 512 bytes); a created archive fills its last record with zeros."); goto done;
        }
        if (!end_options && !strcmp(w, "--version")) { puts("tar (bash-os) " BASHOS_VERSION); goto done; }
        char short_option[2] = "";
        if (more) {
            const char *eq = strchr(w, '=');
            if (eq && !more->arg) {
                builtin_error("option '--%s' doesn't allow an argument", more->name);
                fputs(TAR_TRY, stderr); rc = 64; goto done;
            }
            if (eq) value = eq + 1;
            else if (more->arg == 1) { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            static const char *const atime_names[] = { "replace", "system", NULL }, *const hole_names[] = { "raw", "seek", NULL };
            static const int two[] = { 0, 1 };
            switch (more->id) {
            case TAR_IGNORED: continue;
            case TAR_FULL_TIME: look.full_time = 1; continue;
            case TAR_UTC: look.utc = 1; verbose = 2; read_options.warn_existing = 1; continue;
            case TAR_CHECK_DEVICE: case TAR_NO_CHECK_DEVICE: incr.any_device = more->id == TAR_NO_CHECK_DEVICE; continue;
            case TAR_ATIME:
                if (value && bos_argmatch(NULL, "--atime-preserve", value, atime_names, two) < 0) { rc = 2; goto done; }
                writer.reset_atime = 1; continue;
            case TAR_HOLES:
                if (bos_argmatch(NULL, "--hole-detection", value, hole_names, two) < 0) { rc = 2; goto done; }
                writer.sparse = 1; continue;
            case TAR_SPARSE_VERSION: {
                char *end;
                writer.sparse_major = strtoul(value, &end, 10); writer.sparse_minor = 0;
                if (*end == '.') writer.sparse_minor = strtoul(end + 1, &end, 10);
                if (*end || strchr(value, '-')) {
                    builtin_error("Invalid sparse version value"); fputs(TAR_TRY, stderr); rc = 2; goto done;
                }
                writer.sparse_set = writer.sparse = 1; continue;
            }
            case TAR_TEST_LABEL: if (mode && mode != 'L') goto conflict; mode = 'L'; continue;
            case TAR_INDEX_FILE: index_file = value; continue;
            case TAR_QUOTE_CHARS: case TAR_NO_QUOTE_CHARS:
                for (const unsigned char *c = (const unsigned char *)value; *c; c++)
                    if (more->id == TAR_QUOTE_CHARS) look.quote[*c / 8] |= 1u << (*c % 8);
                    else look.quote[*c / 8] &= ~(1u << (*c % 8));
                continue;
            case TAR_DEFAULTS:
                puts("--format=gnu -f- -b20 --quoting-style=escape --rmt-command=/usr/sbin/rmt --rsh-command=/usr/bin/rsh"); goto done;
            case TAR_RANGES: {
                static const char *const fields[][3] = { { "nfs", "0", "1" }, { "timestamp_sec", "-9223372036854775808", "9223372036854775807" },
                    { "timestamp_nsec", "0", "999999999" }, { "dev", "0", "18446744073709551615" }, { "ino", "0", "18446744073709551615" } };
                puts("This tar's snapshot file field ranges are\n   (field name      => [ min, max ]):\n");
                for (size_t i = 0; i < sizeof fields / sizeof *fields; i++)
                    printf("    %-15s => [ %s, %s ],\n", fields[i][0], fields[i][1], fields[i][2]);
                putchar('\n'); goto done;
            }
            case TAR_USAGE:
                puts("Usage: tar -c|-t|-x|-d|-r|-u|-A|--delete [-aBGhijJklmnOpPRsSUvwWzZ] [-b BLOCKS] [-C DIR]\n"
                     "            [-f ARCHIVE] [-g FILE] [-H FORMAT] [-I PROG] [-K MEMBER-NAME] [-N DATE]\n"
                     "            [-T FILE] [-V TEXT] [-X FILE] [--LONG-OPTION[=VALUE]]... [FILE]...");
                goto done;
            case TAR_TOTALS:
                if (value) {
                    int sig = tar_meter_signal(value);
                    if (sig < 0) { rc = 2; goto done; }
                    if (meter.nsignals < 8) meter.signals[meter.nsignals++] = sig;
                } else meter.totals = 1;
                meter.on = 1; continue;
            case TAR_BACKUP: backup = 1; backup_control = value; continue;
            case TAR_SUFFIX: backup = 1; look.backup_suffix = value; continue;
            case TAR_CHECKPOINT: if (tar_meter_checkpoint(&meter, value) < 0) { rc = 2; goto done; } continue;
            case TAR_CHECKPOINT_ACTION: if (tar_meter_action(&meter, value) < 0) { rc = 2; goto done; } continue;
            case TAR_REMOVE: writer.remove_files = 1; continue;
            case TAR_VOLNO: volume.number_file = value; continue;
            case 'L': if (tar_volume_length(&volume, value) < 0) { fputs(TAR_TRY, stderr); rc = 2; goto done; } continue;
            case 'F': volume.script = value; volume.on = 1; continue;
            case 'V': look.label = value; continue;
            case 'K': look.start = value; continue;
            default: short_option[0] = (char)more->id; opts = short_option; value = NULL; break;
            }
        }
        else if (!end_options && !strcmp(w, "--create")) opts = "c";
        else if (!end_options && !strcmp(w, "--verify")) opts = "W";
        else if (!end_options && !strcmp(w, "--append")) opts = "r";
        else if (!end_options && !strcmp(w, "--update")) opts = "u";
        else if (!end_options && (!strcmp(w, "--catenate") || !strcmp(w, "--concatenate"))) opts = "A";
        else if (!end_options && !strcmp(w, "--extract")) opts = "x";
        else if (!end_options && !strcmp(w, "--get")) opts = "x";
        else if (!end_options && !strcmp(w, "--list")) opts = "t";
        else if (!end_options && (!strcmp(w, "--diff") || !strcmp(w, "--compare"))) opts = "d";
        else if (!end_options && !strcmp(w, "--dereference")) opts = "h";
        else if (!end_options && !strcmp(w, "--hard-dereference")) { writer.hard_dereference = 1; continue; }
        else if (!end_options && !strcmp(w, "--posix")) { writer.format = BASHOS_PAX_FMT_DEFAULT; tar_format_name = "posix"; writer.posix = 1; writer.strict_ustar = 0; continue; }
        else if (!end_options && (!strcmp(w, "--old-archive") || !strcmp(w, "--portability"))) { writer.format = BASHOS_PAX_FMT_V7; tar_format_name = "v7"; continue; }
        else if (!end_options && (!strcmp(w, "--listed-incremental") || !strncmp(w, "--listed-incremental=", 21))) {
            if (w[20] == '=') value = w + 21;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            incr.listed = 1; incr.snapshot = value; continue;
        }
        else if (!end_options && !strcmp(w, "--incremental")) { incr.old = 1; continue; }
        else if (!end_options && (!strcmp(w, "--level") || !strncmp(w, "--level=", 8))) {
            if (w[7] == '=') value = w + 8;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            const char *digits = value + (*value == '-' || *value == '+');
            if (strspn(digits, "0123456789") != strlen(digits)) {
                builtin_error("Invalid incremental level value"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            incr.level_set = 1; incr.level = strtol(value, NULL, 10); continue;
        }
        else if (!end_options && (!strcmp(w, "--newer") || !strncmp(w, "--newer=", 8) ||
                                  !strcmp(w, "--after-date") || !strncmp(w, "--after-date=", 13) ||
                                  !strcmp(w, "--newer-mtime") || !strncmp(w, "--newer-mtime=", 14))) {
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            int mtime_only = !strncmp(w, "--newer-mtime", 13);
            if (tar_newer_date(&newer, mtime_only ? "--newer-mtime" : "--after-date", value, mtime_only) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--pax-option") || !strncmp(w, "--pax-option=", 13))) {
            if (w[12] == '=') value = w + 13;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (bashos_pax_keywords(&writer, value) < 0) { fputs(TAR_TRY, stderr); rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--owner-map") || !strncmp(w, "--owner-map=", 12))) {
            if (w[11] == '=') value = w + 12;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (bashos_pax_owner_map(&writer, value) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--group-map") || !strncmp(w, "--group-map=", 12))) {
            if (w[11] == '=') value = w + 12;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (bashos_pax_group_map(&writer, value) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--owner") || !strncmp(w, "--owner=", 8) ||
                                  !strcmp(w, "--group") || !strncmp(w, "--group=", 8))) {
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (tar_set_owner(&writer, value, w[2] == 'g') < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && tar_long(w, "--sort")) {
            if (w[6] == '=') value = w + 7;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            static const char *const names[] = { "none", "name", "inode", NULL };
            static const int values[] = { 0, 1, 2 };
            int sort = bos_argmatch(NULL, "--sort", value, names, values);
            if (sort < 0) { rc = 2; goto done; }
            writer.sort_names = sort == 1;
            continue;
        }
        else if (!end_options && (!strcmp(w, "--format") || !strncmp(w, "--format=", 9))) {
            if (w[8] == '=') value = w + 9;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (tar_set_format(&writer, value) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--gzip") || !strcmp(w, "--gunzip") || !strcmp(w, "--ungzip"))) opts = "z";
        else if (!end_options && (!strcmp(w, "--bzip2") || !strcmp(w, "--bunzip2"))) opts = "j";
        else if (!end_options && (!strcmp(w, "--xz") || !strcmp(w, "--lzma"))) opts = "J";
        else if (!end_options && !strcmp(w, "--lzip")) {
            if (zip || (compress_program && strcmp(compress_program, "lzip"))) {
                builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            compress_program = "lzip"; continue;
        }
        else if (!end_options && !strcmp(w, "--lzop")) {
            if (zip || (compress_program && strcmp(compress_program, "lzop"))) {
                builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            compress_program = "lzop"; continue;
        }
        else if (!end_options && (!strcmp(w, "--compress") || !strcmp(w, "--uncompress"))) {
            if (zip || (compress_program && strcmp(compress_program, "compress"))) {
                builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            compress_program = "compress"; continue;
        }
        else if (!end_options && !strcmp(w, "--zstd")) {
            if ((compress_program && !tar_program_matches_zip(compress_program, 'Z')) || (zip && zip != 'Z')) {
                builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            zip = 'Z'; continue;
        }
        else if (!end_options && (!strcmp(w, "--use-compress-program") || !strncmp(w, "--use-compress-program=", 23))) {
            const char *command;
            if (w[22] == '=') command = w + 23;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } command = list->word->word; }
            if ((zip && !tar_program_matches_zip(command, zip)) ||
                (compress_program && strcmp(compress_program, command))) {
                builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            compress_program = command; continue;
        }
        else if (!end_options && !strcmp(w, "--auto-compress")) { auto_zip = 1; continue; }
        else if (!end_options && !strcmp(w, "--no-auto-compress")) { auto_zip = 0; continue; }
        else if (!end_options && !strcmp(w, "--force-local")) { force_local = 1; continue; }
        else if (!end_options && !strcmp(w, "--verbose")) opts = "v";
        else if (!end_options && !strcmp(w, "--touch")) { read_options.fresh_mtime = 1; continue; }
        else if (!end_options && !strcmp(w, "--to-stdout")) opts = "O";
        else if (!end_options && (!strcmp(w, "--same-permissions") || !strcmp(w, "--preserve-permissions"))) opts = "p";
        else if (!end_options && !strcmp(w, "--no-same-permissions")) { same_permissions = 0; continue; }
        else if (!end_options && !strcmp(w, "--same-owner")) { same_owner = 1; continue; }
        else if (!end_options && !strcmp(w, "--no-same-owner")) { same_owner = 0; continue; }
        else if (!end_options && !strcmp(w, "--numeric-owner")) { read_options.numeric_owner = numeric_owner = 1; continue; }
        else if (!end_options && !strcmp(w, "--no-recursion")) { no_recurse = 1; continue; }
        else if (!end_options && (!strcmp(w, "--ignore-command-error") || !strcmp(w, "--no-ignore-command-error"))) {
            read_options.ignore_command_error = !strcmp(w, "--ignore-command-error"); continue;
        }
        else if (!end_options && (!strcmp(w, "--to-command") || !strncmp(w, "--to-command=", 13))) {
            if (w[12] == '=') value = w + 13;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            read_options.to_command = value; continue;
        }
        else if (!end_options && (!strcmp(w, "--ignore-case") || !strcmp(w, "--no-ignore-case"))) {
            read_options.ignore_case = !strcmp(w, "--ignore-case"); continue;
        }
        else if (!end_options && (!strcmp(w, "--show-transformed-names") || !strcmp(w, "--show-stored-names"))) {
            writer.show_transformed_names = 1;
            read_options.show_transformed_names = w[7] == 't';
            continue;
        }
        else if (!end_options && !strcmp(w, "--show-omitted-dirs")) { read_options.show_omitted_dirs = 1; continue; }
        else if (!end_options && !strcmp(w, "--recursion")) { no_recurse = 0; continue; }
        else if (!end_options && (!strcmp(w, "--wildcards-match-slash") || !strcmp(w, "--no-wildcards-match-slash"))) {
            read_options.no_match_slash = writer.no_match_slash = !strcmp(w, "--no-wildcards-match-slash"); continue;
        }
        else if (!end_options && !strcmp(w, "--wildcards")) { read_options.wildcards = 1; excludes_literal = 0; continue; }
        else if (!end_options && !strcmp(w, "--no-anchored")) { names_unanchored = 1; excludes_anchored = 0; continue; }
        else if (!end_options && !strcmp(w, "--anchored")) { names_unanchored = 0; excludes_anchored = 1; continue; }
        else if (!end_options && !strcmp(w, "--ignore-zeros")) { read_options.ignore_zeros = 1; continue; }
        else if (!end_options && !strcmp(w, "--ignore-failed-read")) { writer.ignore_failed_read = 1; continue; }
        else if (!end_options && (!strcmp(w, "--warning") || !strncmp(w, "--warning=", 10))) {
            if (w[9] == '=') value = w + 10;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (tar_set_warning(&writer, &read_options, &quiet_zero, value) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && tar_old_option(w + 2 * !strncmp(w, "--", 2))) {
            if (tar_set_old(&old_option, w + 2)) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && !strcmp(w, "--recursive-unlink")) { read_options.recursive_unlink = 1; continue; }
        else if (!end_options && !strcmp(w, "--keep-directory-symlink")) { read_options.keep_directory_symlink = 1; continue; }
        else if (!end_options && (!strcmp(w, "--quoting-style") || !strncmp(w, "--quoting-style=", 16))) {
            if (w[15] == '=') value = w + 16;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            /* The shell styles quote only what a shell would need; names
               are written as they are there, as before. */
            if (!strcmp(value, "escape")) read_options.quoting = BASHOS_QUOTE_ESCAPE;
            else if (!strcmp(value, "c")) read_options.quoting = BASHOS_QUOTE_C;
            else if (!strcmp(value, "locale")) read_options.quoting = BASHOS_QUOTE_LOCALE;
            else if (!strcmp(value, "clocale")) read_options.quoting = BASHOS_QUOTE_CLOCALE;
            else if (!strcmp(value, "c-maybe")) read_options.quoting = BASHOS_QUOTE_C_MAYBE;
            else if (!strcmp(value, "literal")) read_options.quoting = BASHOS_QUOTE_LITERAL;
            else if (!strcmp(value, "shell")) read_options.quoting = BASHOS_QUOTE_SHELL;
            else if (!strcmp(value, "shell-always")) read_options.quoting = BASHOS_QUOTE_SHELL_ALWAYS;
            else if (!strcmp(value, "shell-escape")) read_options.quoting = BASHOS_QUOTE_SHELL_ESCAPE;
            else if (!strcmp(value, "shell-escape-always")) read_options.quoting = BASHOS_QUOTE_SHELL_ESCAPE_ALWAYS;
            else {
                builtin_error("Unknown quoting style '%s'. Try 'tar --quoting-style=help' to get a list.", value);
                builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
            }
            continue;
        }
        else if (!end_options && !strcmp(w, "--no-wildcards")) { read_options.wildcards = 0; excludes_literal = BASHOS_PAX_EXCLUDE_LITERAL; continue; }
        else if (!end_options && !strcmp(w, "--absolute-names")) opts = "P";
        else if (!end_options && !strcmp(w, "--sparse")) opts = "S";
        else if (!end_options && !strcmp(w, "--xattrs")) {
            read_options.xattrs = writer.xattrs = 1;
            tar_set_format(&writer, "pax"); continue;
        }
        else if (!end_options && (!strcmp(w, "--xattrs-exclude") || !strncmp(w, "--xattrs-exclude=", 17) ||
                                  !strcmp(w, "--xattrs-include") || !strncmp(w, "--xattrs-include=", 17))) {
            int exc = w[9] == 'e';
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            size_t *n = exc ? &writer.nxattr_exclude : &writer.nxattr_include;
            const char **patterns = exc ? writer.xattr_exclude : writer.xattr_include;
            if (*n == 32) { builtin_error("too many xattr patterns"); rc = 2; goto done; }
            patterns[(*n)++] = value;
            read_options.xattrs = writer.xattrs = 1;
            tar_set_format(&writer, "pax");
            continue;
        }
        else if (!end_options && !strcmp(w, "--no-xattrs")) { read_options.xattrs = writer.xattrs = 0; continue; }
        else if (!end_options && !strcmp(w, "--acls")) { read_options.acls = writer.acls = 1; continue; }
        else if (!end_options && !strcmp(w, "--no-acls")) { read_options.acls = writer.acls = 0; continue; }
        else if (!end_options && !strcmp(w, "--delete")) {
            if (mode && mode != 'D') goto conflict;
            mode = 'D'; continue;
        }
        else if (!end_options && !strcmp(w, "--exclude-backups")) {
            if (!backups) {
                backups = 1;
                args[used++] = (struct tar_arg){ "*~", TAR_EXCLUDE };
                args[used++] = (struct tar_arg){ ".#*", TAR_EXCLUDE };
                args[used++] = (struct tar_arg){ "#*#", TAR_EXCLUDE };
            }
            continue;
        }
        else if (!end_options && !strcmp(w, "--exclude-vcs")) {
            for (size_t i = 0; !vcs && tar_vcs_names[i]; i++)
                args[used++] = (struct tar_arg){ tar_vcs_names[i], TAR_EXCLUDE };
            vcs = 1; continue;
        }
        else if (!end_options && !strcmp(w, "--exclude-vcs-ignores")) {
            /* The last one given is read first. */
            if (bashos_pax_add_rule_file(&writer, ".hgignore", BASHOS_PAX_IGNORE_HG) < 0 ||
                bashos_pax_add_rule_file(&writer, ".bzrignore", BASHOS_PAX_IGNORE_BZR) < 0 ||
                bashos_pax_add_rule_file(&writer, ".gitignore", BASHOS_PAX_IGNORE_GIT) < 0 ||
                bashos_pax_add_rule_file(&writer, ".cvsignore", BASHOS_PAX_IGNORE_CVS) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--exclude-caches") || !strcmp(w, "--exclude-caches-under") ||
                                  !strcmp(w, "--exclude-caches-all"))) {
            if (bashos_pax_add_rule_file(&writer, "CACHEDIR.TAG", BASHOS_PAX_TAG_CACHEDIR |
                    (!w[16] ? BASHOS_PAX_TAG_CONTENTS : w[17] == 'u' ? BASHOS_PAX_TAG_UNDER : BASHOS_PAX_TAG_ALL)) < 0) { rc = 2; goto done; }
            continue;
        }
        /* --exclude-ignore-recursive: in GNU tar 1.35 the same as
           --exclude-ignore, whose patterns also apply in subdirectories. */
        else if (!end_options && (tar_long(w, "--exclude-ignore") || tar_long(w, "--exclude-ignore-recursive") ||
                                  tar_long(w, "--exclude-tag") || tar_long(w, "--exclude-tag-under") || tar_long(w, "--exclude-tag-all"))) {
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (bashos_pax_add_rule_file(&writer, value, tar_long(w, "--exclude-tag") ? BASHOS_PAX_TAG_CONTENTS :
                    tar_long(w, "--exclude-tag-under") ? BASHOS_PAX_TAG_UNDER :
                    tar_long(w, "--exclude-tag-all") ? BASHOS_PAX_TAG_ALL : BASHOS_PAX_IGNORE) < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && !strcmp(w, "--one-file-system")) { writer.one_fs = 1; continue; }
        else if (!end_options && (!strcmp(w, "--exclude") || !strncmp(w, "--exclude=", 10))) {
            if (w[9] == '=') value = w + 10;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            arg.kind = TAR_EXCLUDE; arg.text = value; args[used++] = arg; continue;
        }
        else if (!end_options && (!strcmp(w, "--transform") || !strcmp(w, "--xform") ||
                                  !strncmp(w, "--transform=", 12) || !strncmp(w, "--xform=", 8))) {
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (bashos_pax_xform_add(&xforms, value) < 0) { fputs(TAR_TRY, stderr); rc = 2; goto done; }
            continue;
        }
        else if (!end_options && !strcmp(w, "--one-top-level")) { derive_top = 1; continue; }
        else if (!end_options && !strncmp(w, "--one-top-level=", 16)) {
            read_options.top_level = w + 16; derive_top = 0; continue;
        }
        else if (!end_options && (!strcmp(w, "--mode") || !strncmp(w, "--mode=", 7))) {
            int nomem = 0;
            if (w[6] == '=') value = w + 7;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            free((void *)writer.mode_changes);
            if (!(writer.mode_changes = bos_mode_compile(value, &nomem))) {
                builtin_error("Invalid mode given on option");
                builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
            }
            umask(writer.mode_umask = umask(0));
            continue;
        }
        else if (!end_options && !strcmp(w, "--clamp-mtime")) { writer.clamp_mtime = 1; continue; }
        else if (!end_options && (!strcmp(w, "--mtime") || !strncmp(w, "--mtime=", 8))) {
            if (w[7] == '=') value = w + 8;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (tar_newer_date(&mtime, "--mtime", value, 1) < 0) { rc = 2; goto done; }
            writer.override_mtime = 1; writer.mtime = mtime.sec; writer.mtime_nsec = mtime.nsec;
            continue;
        }
        else if (!end_options && (!strcmp(w, "--occurrence") || !strncmp(w, "--occurrence=", 13))) {
            /* --occurrence[=N]: each member operand selects only its Nth
               match in the archive (no N: the first; 0: every one). */
            occurrence_set = 1; read_options.occurrence = 1;
            if (w[12] == '=') {
                char *end; errno = 0;
                unsigned long long n = strtoull(w + 13, &end, 10);
                if (!w[13] || *end || errno || w[13] == '-' || n > ULONG_MAX) {
                    builtin_error("%s: Invalid number", w + 13);
                    builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
                }
                read_options.occurrence = (unsigned long) n;
            }
            continue;
        }
        else if (!end_options && (!strcmp(w, "--add-file") || !strncmp(w, "--add-file=", 11))) {
            if (w[10] == '=') value = w + 11;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            arg.text = value; args[used++] = arg; member_count++; continue;
        }
        else if (!end_options && !strcmp(w, "--null")) { list_flags |= TAR_NULL; continue; }
        else if (!end_options && !strcmp(w, "--no-null")) { list_flags &= ~(TAR_NULL | TAR_VERBATIM); continue; }
        else if (!end_options && !strcmp(w, "--verbatim-files-from")) { list_flags |= TAR_VERBATIM; continue; }
        else if (!end_options && !strcmp(w, "--no-verbatim-files-from")) { list_flags &= ~TAR_VERBATIM; continue; }
        else if (!end_options && !strcmp(w, "--no-unquote")) { list_flags |= TAR_NO_UNQUOTE; continue; }
        else if (!end_options && !strcmp(w, "--unquote")) { list_flags &= ~TAR_NO_UNQUOTE; continue; }
        else if (!end_options && !strcmp(w, "--files-from")) opts = "T";
        else if (!end_options && !strcmp(w, "--exclude-from")) opts = "X";
        else if (!end_options && !strncmp(w, "--files-from=", 13)) { value_option = 'T'; value = w + 13; }
        else if (!end_options && !strncmp(w, "--exclude-from=", 15)) { value_option = 'X'; value = w + 15; }
        else if (!end_options && !strcmp(w, "--file")) opts = "f";
        else if (!end_options && !strcmp(w, "--directory")) opts = "C";
        else if (!end_options && !strncmp(w, "--file=", 7)) { value_option = 'f'; value = w + 7; }
        else if (!end_options && !strncmp(w, "--directory=", 12)) { value_option = 'C'; value = w + 12; }
        else if (!end_options && (!strcmp(w, "--strip-components") || !strncmp(w, "--strip-components=", 19))) {
            value = w + 18;
            if (*value == '=') value++;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            char *end; errno = 0;
            unsigned long n = strtoul(value, &end, 10);
            if (!*value || *value == '-' || *end || errno || n > UINT_MAX) {
                builtin_error("%s: Invalid number of elements", value); fputs(TAR_TRY, stderr); rc = 2; goto done;
            }
            read_options.strip = (unsigned)n; continue;
        }
        else if (!end_options && (!strcmp(w, "--blocking-factor") || !strncmp(w, "--blocking-factor=", 18) ||
                                  !strcmp(w, "--record-size") || !strncmp(w, "--record-size=", 14))) {
            const char *eq = strchr(w, '=');
            if (eq) value = eq + 1;
            else { if (!(list = list->next)) { bad = w; goto missing_long; } value = list->word->word; }
            if (tar_set_record(&record, value, w[2] == 'r') < 0) { rc = 2; goto done; }
            continue;
        }
        else if (!end_options && w[0] == '-' && w[1] == '-') {
            /* A known option given an argument it does not take. */
            const char *eq = strchr(w, '=');
            static const char *const plain[] = {
                "--create", "--append", "--update", "--catenate", "--concatenate", "--extract", "--get", "--list", "--diff", "--compare", "--dereference", "--hard-dereference",
                "--posix", "--old-archive", "--portability", "--incremental", "--gzip", "--gunzip", "--ungzip", "--bzip2", "--xz", "--lzma", "--lzip", "--lzop", "--compress", "--zstd", "--auto-compress", "--force-local",
                "--verbose", "--verify", "--touch", "--to-stdout", "--same-permissions", "--preserve-permissions",
                "--no-same-permissions", "--same-owner", "--no-same-owner", "--numeric-owner",
                "--no-recursion", "--wildcards", "--no-wildcards", "--anchored", "--no-anchored", "--ignore-zeros", "--absolute-names", "--sparse",
                "--null", "--no-null", "--verbatim-files-from", "--no-verbatim-files-from", "--unquote", "--no-unquote",
                "--exclude-vcs", "--exclude-vcs-ignores", "--exclude-caches", "--exclude-caches-under", "--exclude-caches-all", "--exclude-backups", "--one-file-system", "--uncompress",
                "--keep-old-files", "--skip-old-files", "--keep-newer-files", "--unlink-first", "--recursive-unlink", "--no-overwrite-dir", "--overwrite-dir", "--overwrite",
                "--acls", "--no-acls", "--delete", "--help", "--version", NULL };
            for (int i = 0; eq && plain[i]; i++)
                if (strlen(plain[i]) == (size_t)(eq - w) && !strncmp(plain[i], w, (size_t)(eq - w))) {
                    builtin_error("option '%.*s' doesn't allow an argument", (int)(eq - w), w);
                    fputs(TAR_TRY, stderr); rc = 64; goto done;
                }
            bad = w; goto unknown_long;
        }
        else if (!end_options && w[0] == '-' && w[1]) opts = w + 1;
        else if (!end_options && old_style) opts = w;
        if (opts) {
            for (; *opts; opts++) {
                if (strchr("Acrutxd", *opts)) {
                    if (mode && mode != *opts) goto conflict;
                    mode = *opts;
                } else if (*opts == 'a') auto_zip = 1;
                else if (*opts == 'z' || *opts == 'j' || *opts == 'J') {
                    if ((compress_program && !tar_program_matches_zip(compress_program, *opts)) ||
                        (zip && zip != *opts)) {
                        builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
                    }
                    zip = *opts;
                }
                /* -Z is compress, not zstd. --zstd remains the zstd option. */
                else if (*opts == 'Z') {
                    if (zip || (compress_program && strcmp(compress_program, "compress"))) {
                        builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
                    }
                    compress_program = "compress";
                }
                else if (*opts == 'W') verify = 1;
                else if (*opts == 'v') { verbose++; read_options.warn_existing = 1; }
                else if (*opts == 'k' || *opts == 'U') {
                    if (tar_set_old(&old_option, *opts == 'k' ? "keep-old-files" : "unlink-first")) { rc = 2; goto done; }
                }
                else if (*opts == 'i') read_options.ignore_zeros = 1;
                else if (*opts == 'n' || *opts == 'B') ;   /* tapes only */
                else if (*opts == 's') same_order = 1;
                else if (*opts == 'l') check_links = 1;
                else if (*opts == 'R') look.block_number = 1;
                else if (*opts == 'M') volume.on = 1;
                else if (*opts == 'w') look.confirm = 1;
                else if (*opts == 'o') old_or_owner = 1;
                else if (*opts >= '0' && *opts <= '7') {
                    builtin_error("Options '-[0-7][lmh]' not supported by *this* tar");
                    fputs(TAR_TRY, stderr); rc = 64; goto done;
                }
                else if (*opts == 'G') incr.old = 1;
                else if (*opts == 'O') read_options.to_stdout = 1;
                else if (*opts == 'p') same_permissions = 1;
                else if (*opts == 'P') absolute_names = 1;
                else if (*opts == 'S') writer.sparse = 1;
                else if (*opts == 'h') writer.dereference = read_options.dereference = 1;
                else if (*opts == 'm') read_options.fresh_mtime = 1;
                else if (strchr("TXfCHgNbIVKLF", *opts)) {
                    char option = *opts;
                    if (!old_style && opts[1]) { value = opts + 1; opts += strlen(opts) - 1; }
                    else if (!(list = list->next)) {
                        if (old_style) {
                            builtin_error("Old option '%c' requires an argument.", option);
                            fputs(TAR_TRY, stderr); rc = 2; goto done;
                        }
                        bad = w; bad_char = option; goto missing_short;
                    } else value = list->word->word;
                    if (option == 'f') { if (tar_add_archive(&volume, value) < 0) { rc = 2; goto done; } archive = volume.names[0]; archive_set++; }
                    else if (option == 'I') {
                        if ((zip && !tar_program_matches_zip(value, zip)) ||
                            (compress_program && strcmp(compress_program, value))) {
                            builtin_error("Conflicting compression options"); fputs(TAR_TRY, stderr); rc = 2; goto done;
                        }
                        compress_program = value;
                    }
                    else if (option == 'b') { if (tar_set_record(&record, value, 0) < 0) { rc = 2; goto done; } }
                    else if (option == 'L') { if (tar_volume_length(&volume, value) < 0) { fputs(TAR_TRY, stderr); rc = 2; goto done; } }
                    else if (option == 'F') { volume.script = value; volume.on = 1; }
                    else if (option == 'V') look.label = value;
                    else if (option == 'K') look.start = value;
                    else if (option == 'g') { incr.listed = 1; incr.snapshot = value; }
                    else if (option == 'N') { if (tar_newer_date(&newer, "--after-date", value, 0) < 0) { rc = 2; goto done; } }
                    else if (option == 'H') { if (tar_set_format(&writer, value) < 0) { rc = 2; goto done; } }
                    else {
                        arg.text = value;
                        arg.kind = option == 'C' ? TAR_DIRECTORY : option == 'T' ? TAR_LIST : TAR_EXCLUDE_LIST;
                        if (option == 'T') lists++;
                        args[used++] = arg;
                    }
                } else { bad = w; bad_char = *opts; goto invalid_short; }
            }
        } else if (value_option == 'f') { if (tar_add_archive(&volume, value) < 0) { rc = 2; goto done; } archive = volume.names[0]; archive_set++; }
        else {
            arg.text = value_option ? value : w;
            if (value_option == 'C') arg.kind = TAR_DIRECTORY;
            else if (value_option == 'T') { arg.kind = TAR_LIST; lists++; }
            else if (value_option == 'X') arg.kind = TAR_EXCLUDE_LIST;
            else {
                if (in_environment) {
                    in_environment = 0;
                    builtin_error("non-option arguments in TAR_OPTIONS"); fputs(TAR_TRY, stderr); rc = 2; goto done;
                }
                member_count++;
            }
            args[used++] = arg;
        }
    }
    for (size_t i = 0; old_option && tar_old_options[i].name; i++)
        if (!strcmp(old_option, tar_old_options[i].name)) read_options.old_files = tar_old_options[i].how;
    read_options.overwrite = old_option && !strcmp(old_option, "overwrite");
    if (!mode) {
        builtin_error("You must specify one of the '-Acdtrux', '--delete' or '--test-label' options");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (old_or_owner) {
        if (mode == 'c') { writer.format = BASHOS_PAX_FMT_V7; tar_format_name = "v7"; writer.posix = 0; }
        else same_owner = 0;
    }
    if (look.start && mode != 't' && mode != 'x' && mode != 'd') {
        builtin_error("'--starting-file' cannot be used with '-%c'", mode); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (same_order && mode != 't' && mode != 'x' && mode != 'd' && mode != 'L') {
        builtin_error("'--same-order' cannot be used with '-%c'", mode); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (mode == 'c' && !member_count && !lists) {
        builtin_error("Cowardly refusing to create an empty archive");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (archive_set > 1 && !volume.on) {
        builtin_error("Multiple archive files require '-M' option"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    int adding = mode == 'r' || mode == 'u';
    int writing = mode == 'c' || adding;
    int editing = adding || mode == 'A' || mode == 'D';
    if (!read_options.occurrence) occurrence_set = 0;
    if (occurrence_set && !member_count && !lists) {
        builtin_error("--occurrence is meaningless without a file list");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    /* -K: the archive is read from that member on, which is an operand too. */
    if (look.start) {
        memmove(args + 1, args, used++ * sizeof *args);
        args[0] = (struct tar_arg){ .text = look.start }; member_count++;
    }
    if (occurrence_set && (mode == 'A' || mode == 'c' || adding)) {
        builtin_error("'--occurrence' cannot be used with '-%c'", mode);
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (verify && !writing && !editing) {
        builtin_error("'--verify' cannot be used with '-%c'", mode);
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (editing && !verify && (zip || compress_program)) {
        builtin_error(mode == 'A' ? "Cannot concatenate compressed archives" : "Cannot update compressed archives");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    /* On create, a recognized suffix replaces an explicit compressor,
       including --use-compress-program. A name with none of those suffixes
       keeps -z, -j, -J or the external program. Reading still follows the
       bytes, an explicit compressor, or that program. */
    if (auto_zip && mode == 'c') {
        char from_suffix = tar_suffix_zip(archive);
        const char *external = tar_suffix_program(archive);
        if (from_suffix) { zip = from_suffix; compress_program = NULL; }
        else if (external) compress_program = external;
    }
    if (verify && (zip || compress_program)) {
        builtin_error("Cannot verify compressed archives");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (volume.on) {
        const char *wrong = zip || compress_program ? "Cannot use multi-volume compressed archives" :
            verify ? "Cannot verify multi-volume archives" :
            mode == 'c' && tar_format_name && (!strcmp(tar_format_name, "ustar") || !strcmp(tar_format_name, "v7")) ?
                "GNU features wanted on incompatible archive format" :
            volume.length && volume.length < record ? "Volume length cannot be less than record size" :
            editing && archive_set > 1 ? "Only an archive of one volume can be changed" : NULL;
        if (wrong) { builtin_error("%s", wrong); fputs(TAR_TRY, stderr); rc = 2; goto done; }
        volume.length = (volume.length + record - 1) / record * record;
        edit.limit = volume.length;
        look.volumes = 1;
        if (!volume.nnames && tar_add_archive(&volume, archive) < 0) { rc = 2; goto done; }
        volume.writing = mode == 'c'; volume.mode = (char) mode; volume.record = record;
        volume.posix = tar_format_name && (!strcmp(tar_format_name, "posix") || !strcmp(tar_format_name, "pax")); volume.backup = backup;
        volume.format = mode == 'c' && tar_format_name ? tar_format_name : "gnu";
        volume.stream = &stream;
        if (mode == 'c' && look.label) {
            volume.label = look.label;
            if (asprintf(&full_label, "%s Volume 1", look.label) < 0) { full_label = NULL; rc = 2; goto done; }
            look.label = full_label;
        }
    }
    if (volume.number_file && tar_volume_load(&volume) < 0) { rc = 2; goto done; }
    volume_counted = volume.number_file != NULL;
    if ((adding || mode == 'A') && !strcmp(archive, "-")) {
        builtin_error("Options '-Aru' are incompatible with '-f -'");
        fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (verify && !strcmp(archive, "-")) {
        builtin_error("Cannot verify stdin/stdout archive");
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    if (derive_top) {
        const char *base = strrchr(archive, '/');
        base = base ? base + 1 : archive;
        const char *ext = strrchr(base, '.');
        static const char *const suffixes[] = {
            ".tar", ".gz", ".Z", ".bz2", ".xz", ".lzma", ".lz", ".lzo", ".zst",
            ".tgz", ".taz", ".tbz", ".tbz2", ".txz", ".tlz", ".tzst", NULL
        };
        size_t i = 0;
        while (ext && suffixes[i] && strcmp(ext, suffixes[i])) i++;
        if (!ext || !suffixes[i] || ext == base) {
            builtin_error("Cannot deduce top-level directory name; please set it explicitly with --one-top-level=DIR");
            fputs(TAR_TRY, stderr); rc = 2; goto done;
        }
        size_t len = (size_t)(ext - base);
        /* A separate compression suffix may follow ".tar". The combined
           suffixes (.tgz, .txz, etc.) already stand for the whole suffix. */
        if (ext[1] != 't' && len > 4 && !memcmp(base + len - 4, ".tar", 4)) len -= 4;
        derived_top = strndup(base, len);
        if (!derived_top) { builtin_error("out of memory"); rc = 2; goto done; }
        if (!strcmp(derived_top, ".") || !strcmp(derived_top, "..")) goto invalid;
        read_options.top_level = derived_top;
    }
    if (read_options.top_level && absolute_names) {
        builtin_error("'--one-top-level' cannot be used with '--absolute-names'"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    read_options.keywords = writer.keywords;
    if (writer.keywords && writing) {
        if (!tar_format_name) tar_set_format(&writer, "pax");
        if (!writer.posix) { builtin_error("--pax-option can be used only on POSIX archives"); fputs(TAR_TRY, stderr); rc = 2; goto done; }
    }
    if (writing && writer.acls && !tar_format_name) tar_set_format(&writer, "pax");
    if (writing && writer.acls && !writer.posix) {
        builtin_error("--acls can be used only on POSIX archives"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (writing && writer.xattrs && !writer.posix) {
        builtin_error("--xattrs can be used only on POSIX archives"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (writer.clamp_mtime && !writer.override_mtime) {
        builtin_error("--clamp-mtime needs a date specified using --mtime"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    /* -g, -G and -N as GNU tar checks them. */
    if (incr.listed && newer.set) {
        builtin_error("'--listed-incremental' cannot be used with '--newer'"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    int incremental_create = mode == 'c' && (incr.listed || incr.old);
    if (mode == 'c' && look.label && strlen(look.label) > 99) {
        builtin_error("%s: Volume label is too long (limit is 99 bytes)", look.label); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if ((incremental_create || writer.sparse || (mode == 'c' && look.label)) && tar_format_name &&
        (!strcmp(tar_format_name, "ustar") || !strcmp(tar_format_name, "v7"))) {
        builtin_error("GNU features wanted on incompatible archive format"); fputs(TAR_TRY, stderr); rc = 2; goto done;
    }
    if (incr.level_set && !incr.listed) builtin_error("--level is meaningless without --listed-incremental");
    /* bashy-box's tar.sh tells about the --mtime date it was given itself. */
    const char *as_tar = get_string_value("BASHOS_PAX_AS");
    if (verbose || mode == 't') { tar_newer_note(&newer); if (!as_tar || strcmp(as_tar, "tar")) tar_newer_note(&mtime); }
    read_options.incremental = incr.listed || incr.old;
    if (newer.set && !writing) {
        read_options.newer_set = 1; read_options.newer_sec = newer.sec; read_options.newer_nsec = newer.nsec;
    }
    /* GNU tar's own format unless --format names one. */
    if (writing && !tar_format_name) writer.format = BASHOS_PAX_FMT_GNU;
    if (incremental_create) {
        /* A dumpdir needs the gnu or posix format. -N does not apply inside
           new directories. */
        writer.incremental = 1;
        incr.verbose = verbose;
    } else if (newer.set && writing) {
        writer.newer_set = 1; writer.newer_ctime = !newer.mtime_only;
        writer.newer_sec = newer.sec; writer.newer_nsec = newer.nsec;
    }
    if (numeric_owner && writing) { writer.numeric_owner = writer.set_uname = writer.set_gname = 1; writer.uname[0] = writer.gname[0] = 0; }
    if (read_options.to_command) read_options.to_stdout = 0;
    if (!strcmp(archive, "-") && (mode == 't' || mode == 'x' || mode == 'd'))
        expanded.stdin_used = 'f';
    for (size_t i = 0; i < used; i++) {
        if (args[i].kind == TAR_LIST || args[i].kind == TAR_EXCLUDE_LIST) {
            if (tar_expand_list(&expanded, args[i], "command line", 0)) {
                if (!expanded.conflict) builtin_error("Error is not recoverable: exiting now");
                rc = 2; goto done;
            }
        } else if (tar_push_arg(&expanded, args[i])) { rc = 2; goto done; }
    }
    free(args); args = expanded.v; expanded.v = NULL;
    members = calloc(expanded.len + 1, sizeof *members);
    member_unanchored = calloc(expanded.len + 1, 1);
    member_wildcards = calloc(expanded.len + 1, 1);
    excludes = calloc(expanded.len + 1, sizeof *excludes);
    exclude_anchored = calloc(expanded.len + 1, 1);
    if (!members || !member_unanchored || !member_wildcards || !excludes || !exclude_anchored) {
        builtin_error("out of memory"); rc = 2; goto done;
    }
    member_count = used = 0;
    for (size_t i = 0; i < expanded.len; i++) {
        struct tar_arg a = args[i];
        if (a.kind == TAR_EXCLUDE) {
            exclude_anchored[exclude_count] = a.exclude_flags;
            excludes[exclude_count++] = a.text;
            continue;
        }
        if (a.kind == TAR_NAME) {
            member_unanchored[member_count] = a.unanchored;
            member_wildcards[member_count] = a.wildcards;
            members[member_count++] = a.text;
        }
        a.nexcludes = exclude_count;
        args[used++] = a;
    }
    read_options.no_recurse = no_recurse;
    read_options.archive = archive;
    read_options.excludes = excludes; read_options.nexcludes = exclude_count;
    read_options.exclude_anchored = exclude_anchored;
    read_options.absolute_names = absolute_names;
    read_options.xforms = xforms;
    writer.excludes = excludes; writer.nexcludes = exclude_count;
    writer.exclude_anchored = exclude_anchored;
    writer.xforms = xforms;
    writer.strip_slash = !absolute_names;
    read_options.same_owner = same_owner < 0 ? geteuid() == 0 : same_owner;
    read_options.preserve = same_permissions < 0 ? geteuid() == 0 : same_permissions;
    if (backup) {
        const char *control = backup_control ? backup_control : getenv("VERSION_CONTROL");
        look.backup = control && *control ? bos_argmatch(NULL, backup_control ? "--backup" : "$VERSION_CONTROL", control,
                                                         bos_backup_names, bos_backup_vals) : BOS_BACKUP_EXISTING;
        if (look.backup < 0) { look.backup = 0; rc = 2; goto done; }
    }
    if (index_file && !(look.out = fopen(index_file, "w"))) {
        builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(index_file, read_options.quoting), strerror(errno));
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    if (!index_file) look.out = read_options.to_stdout || (mode == 'c' && !strcmp(archive, "-")) ? stderr : stdout;
    /* The archive is on standard input: the answers come from the terminal. */
    if (look.confirm && mode == 'x' && !strcmp(archive, "-") && (look.tty = open("/dev/tty", O_RDONLY | O_CLOEXEC)) < 0) {
        builtin_error("/dev/tty: Cannot open: %s", strerror(errno));
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    look.label_only = mode == 'L';
    saved = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (saved < 0) { builtin_error("save working directory: %s", strerror(errno)); rc = 2; goto done; }
    if (!force_local && (rc = tar_remote_archive(archive))) goto done;
    if (!strcmp(archive, "-") && isatty(mode == 'c' ? 1 : 0)) {
        builtin_error("Refusing to %s (missing -f option?)", mode == 'c' ? "write archive contents to terminal" :
                      "read archive contents from terminal");
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    if (look.backup && mode == 'c' && strcmp(archive, "-")) {
        struct stat old;
        if ((stat(archive, &old) < 0 || S_ISREG(old.st_mode)) &&
            bashos_pax_backup(archive, verbose > 0 && !zip && !compress_program) < 0) {
            builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(errno));
            builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
        }
    }
    /* Open the archive before -C affects member paths. */
    if (!strcmp(archive, "-")) {
        int fd = dup(mode == 'c' ? 1 : 0);
        stream = fd < 0 ? NULL : fdopen(fd, mode == 'c' ? "wb" : "rb");
        if (!stream && fd >= 0) close(fd);
    } else stream = fopen(archive, mode == 'c' ? (verify ? "w+b" : "wb") : editing ? "r+b" : "rb");
    if (!stream && editing && errno == ENOENT) stream = fopen(archive, "w+bx");
    if (!stream && editing) {
        builtin_error("%s: Cannot read: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(EBADF));
        builtin_error("At beginning of tape, quitting now");
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    if (!stream) {
        builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(errno));
        builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
    }
    if (mode != 'c' && strcmp(archive, "-")) {
        struct stat ast;
        if (fstat(fileno(stream), &ast) == 0 && S_ISDIR(ast.st_mode)) {
            builtin_error("%s: Cannot read: Is a directory", bashos_pax_tar_name(archive, read_options.quoting));
            builtin_error("At beginning of tape, quitting now");
            builtin_error("Error is not recoverable: exiting now");
            rc = 2; goto done;
        }
    }
    if (meter.on) {
        meter.record = record; meter.archive = archive; meter.mode = (char) mode;
        meter.format = mode == 'c' && tar_format_name ? tar_format_name : "gnu";
        meter.writing = mode == 'c';
        tar_touched = 0;
        tar_meter_begin(&meter);
        meter.started = 1;
        look.closing = tar_meter_totals;
        if (editing) look.touch = tar_touch;
    }
    FILE *payload = stream;
    if (editing) {
        if (!strcmp(archive, "-")) {
            /* --delete is also a filter. Spool non-seekable input before
               exposing any output, as we do for a named archive. */
            char buf[32768]; size_t n;
            temporary = tmpfile();
            if (!temporary) goto edit_error;
            while ((n = fread(buf, 1, sizeof buf, stream)))
                if (fwrite(buf, 1, n, temporary) != n) goto edit_error;
            if (ferror(stream) || fseeko(temporary, 0, SEEK_SET)) goto edit_error;
            payload = temporary;
        }
        if (tar_edit_open(&edit, payload, archive)) goto edit_error;
        struct bashos_pax_read_options check = { .tar_mode = 1, .scan = &edit.scan };
        if (mode == 'D') {
            edit.scan.keep = edit.out;
            check = read_options;
            check.scan = &edit.scan;
            check.xforms = NULL;
            check.members = members; check.count = member_count;
            check.member_unanchored = member_unanchored;
            check.member_wildcards = member_wildcards;
        }
        if (mode == 'u') {
            writer.update = 1;
            edit.scan.update = &writer;
            check.xforms = xforms;
        }
        if (bashos_pax_read(payload, &check)) { rc = 2; goto done; }
        look.touch = NULL;
        off_t edit_from = edit.scan.end;
        int missing = edit.scan.missing;
        if (adding) {
            /* Existing members determine the archive format. For a new
               archive the requested format applies, with GNU as default. */
            if (edit.scan.end) {
                writer.format = edit.scan.format;
                writer.posix = edit.scan.posix;
                writer.strict_ustar = !writer.format && !writer.posix;
            }
            writer.stage = &edit.staged;
            if (bashos_pax_copy_span(stream, edit.out, 0, edit.scan.end)) goto edit_error;
            payload = edit.out;
        } else if (mode == 'D' && !edit.scan.dropped && !edit.target) {
            /* On a pipe GNU tar already passed complete records through
               before the first edit. Local extensions also force output. */
            off_t end = edit.scan.extended ? edit.scan.size : edit.scan.end / record * record;
            if (bashos_pax_copy_span(payload, stdout, 0, end)) goto edit_error;
        } else if (mode == 'D' && edit.scan.dropped && edit.target && read_options.ignore_zeros) {
            /* Refuse the overflowing backwards seek before any write.
               GNU tar can leave duplicate records behind on this error. */
            builtin_error("lseek: %s: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(EOVERFLOW));
            tar_failed_before(); rc = 2; goto done;
        } else if (mode != 'D' || edit.scan.dropped) {
            if (bashos_pax_copy_span(payload, edit.out, edit.scan.copied, edit.scan.end)) goto edit_error;
            if (mode == 'A' && tar_concat(&edit, args, used, &writer, &missing)) { rc = 2; goto done; }
            if (mode == 'D' || !edit.scan.size || ftello(edit.out) != edit.scan.end) {
                off_t kept = ftello(edit.out);
                if (tar_finish_record(edit.out, record) || tar_preserve_tail(payload, edit.out, &edit.scan)) goto edit_error;
                if (mode == 'D') {
                    /* From the first member that goes, all is read and written. */
                    if (tar_meter_now) tar_meter_now->both = 1;
                    off_t last = edit.scan.size < edit.scan.end + 512 ? edit.scan.size : edit.scan.end + 512;
                    off_t made = ftello(edit.out), gone = edit.scan.end - kept, unit = (off_t) record;
                    off_t next = edit.scan.first_drop / unit, stop = (made + unit - 1) / unit;
                    for (off_t at = edit.scan.first_drop / unit; at * unit < last; at++) {
                        tar_touch((long long) (at * unit / 512));
                        /* A record goes out once it is full. */
                        if (tar_meter_now && next < stop && (next + 1) * unit + gone <= (at + 1) * unit) { tar_meter_records(1, 1, 0); next++; }
                    }
                    if (tar_meter_now) tar_meter_records((long) (stop - next), 1, 0);
                } else tar_meter_edited(edit_from, ftello(edit.out));
                if (mode == 'A' && verify && (rc = tar_verify(edit.out, &read_options, verbose)) == 2) goto done;
                if (tar_edit_install(&edit, payload)) goto edit_error;
            } else if (verify) rc = tar_verify(payload, &read_options, verbose);
        }
        if (tar_meter_now && mode == 'D') tar_meter_now->both = 1;
        if (missing) { tar_failed_before(); rc = 2; }
        if (!adding) goto done;
    }
    /* A compressed archive in a file is recognized, as GNU tar does. On
       standard input it is not: the reader names the option to use. */
    /* Compress magic is still reported by the reader. Do not also run
       compress -d for that file: a missing compress is not the same as the
       "not a tar archive" path, and gzip is the other reader of those bytes. */
    int compress_magic = 0;
    if (!zip && !compress_program && !writing && archive && strcmp(archive, "-")) {
        unsigned char magic[262];
        ssize_t n = pread(fileno(stream), magic, sizeof magic, 0);
        if (n >= 2 && magic[0] == 0x1f && magic[1] == 0x9d) compress_magic = 1;
        if (n >= 4 && !(n == (ssize_t)sizeof magic && !memcmp(magic + 257, "ustar", 5))) {
            if (magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd) zip = 'Z';
            else if (n >= 6 && magic[0] == 0xfd && !memcmp(magic + 1, "7zXZ", 4) && magic[5] == 0) zip = 'J';
            else if (magic[0] == 0x1f && magic[1] == 0x8b) zip = 'z';
            else if (!memcmp(magic, "BZh", 3) && magic[3] >= '1' && magic[3] <= '9') zip = 'j';
            else if (!memcmp(magic, "LZIP", 4)) compress_program = "lzip";
            else if (magic[0] == 0x89 && !memcmp(magic + 1, "LZO", 3)) compress_program = "lzop";
        }
    }
    volume.home = saved;
    if (zip || compress_program) volume.on = 0;     /* found to be compressed: one volume */
    if (zip || compress_program) {
        temporary = tmpfile();
        if (!temporary) { builtin_error("temporary archive: %s", strerror(errno)); rc = 2; goto done; }
        payload = temporary;
        if (mode != 'c') {
            if (!compress_program)
                child = tar_decompress(fileno(stream), fileno(temporary),
                                       zip == 'j' ? "bzip2" : zip == 'J' ? "xz" : zip == 'Z' ? "zstd" : "gzip");
            if (child == -1) { rc = 2; goto done; }
            if (child > 0) {
                /* what came before the damage is still read */
                struct stat got;
                if (fstat(fileno(temporary), &got) || got.st_size < 512) { tar_child_failed(child); rc = 2; goto done; }
            }
            int z = child != -2 ? 0 :
                    compress_program ? bashos_pax_program(fileno(stream), fileno(temporary), compress_program, 1) :
                    zip == 'j' ? -bashos_pax_bzip2(fileno(stream), fileno(temporary), 0) :
                    zip == 'J' ? -bashos_pax_xz(fileno(stream), fileno(temporary), 0) :
                    zip == 'Z' ? -bashos_pax_zstd(fileno(stream), fileno(temporary), 0) :
                                 bgz_decode(fileno(stream), fileno(temporary), NULL);
            if (compress_program) { if (z < 0) { rc = 2; goto done; } }
            else if (z == BGZ_TRAILING_GARBAGE) { builtin_error("decompression OK, trailing garbage ignored"); child = 2 << 8; }
            else if (z && z != BGZ_TRAILING_ZEROS) { builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done; }
            if (fseek(temporary, 0, SEEK_SET)) { rc = 2; goto done; }
        }
    }
    struct tar_count tally = { stream, 0, 0, 0, 0 };
    int counted = 0;
    if (mode == 'c' && ((!zip && !compress_program) || meter.on)) {
        tally.out = payload;
        /* Count what goes to an archive that may not be seekable (a pipe),
           to fill its last record. A compressed archive is written to the
           temporary file first, so that file can be seeked and padded. */
        if (volume.on) {
            cookie_io_functions_t parts = { .write = tar_volume_write };
            if (!(volumes = fopencookie(&volume, "wb", parts))) { builtin_error("archive: %s", strerror(errno)); rc = 2; goto done; }
            setvbuf(volumes, NULL, _IONBF, 0);
            tally.out = volumes; tally.volumes = 1;
        }
        cookie_io_functions_t io = { NULL, tar_count_write, NULL, NULL };
        FILE *wrapped = fopencookie(&tally, "wb", io);
        if (!wrapped) { builtin_error("archive: %s", strerror(errno)); rc = 2; goto done; }
        payload = counter = wrapped; counted = 1;
    }
    struct tar_metered metered;
    if (!writing && volume.on) {
        cookie_io_functions_t io = { .read = tar_volume_read, .seek = tar_volume_tell };
        if (!(payload = counter = fopencookie(&volume, "rb", io))) { builtin_error("archive: %s", strerror(errno)); rc = 2; goto done; }
        setvbuf(payload, volume.buffer, _IOFBF, sizeof volume.buffer);
    }
    if (!writing && meter.on && !volume.on) {
        FILE *wrapped = tar_metered_open(&metered, fileno(payload), zip || compress_program);
        if (!wrapped) { builtin_error("archive: %s", strerror(errno)); rc = 2; goto done; }
        payload = counter = wrapped;
        look.seek_fd = metered.jumps ? metered.fd : 0;
    }
    struct tar_source source = { fileno(stream), 0, record };
    if (!writing && !meter.on && !volume.on && !zip && !compress_program && lseek(source.fd, 0, SEEK_CUR) < 0) {
        cookie_io_functions_t io = { .read = tar_source_read, .seek = tar_source_seek };
        FILE *wrapped = fopencookie(&source, "rb", io);
        if (!wrapped) { builtin_error("archive: %s", strerror(errno)); rc = 2; goto done; }
        payload = counter = wrapped;
    }
    if (writing) {
        writer.no_recurse = no_recurse;
        struct stat self;
        if (!zip && !compress_program && fstat(fileno(stream), &self) == 0 && S_ISREG(self.st_mode)) {
            writer.self_set = 1; writer.self_dev = self.st_dev; writer.self_ino = self.st_ino;
        }
        if (mode != 'c') look.label = NULL;     /* the scan above has checked it */
        writer.verbose_out = verbose ? look.out : NULL;
        if (counted) look.written = &tally.bytes;
        if (mode == 'c' && look.label) {
            if (bashos_pax_write_label(payload, look.label, &writer) < 0 && !tally.err) goto edit_error;
            if (verbose && writer.format != BASHOS_PAX_FMT_DEFAULT) {
                if (look.block_number) fputs("block 0: ", look.out);
                fprintf(look.out, "%s\n", bashos_pax_tar_name(look.label, read_options.quoting));
            }
        }
        writer.verbose_level = verbose; writer.quoting = read_options.quoting; writer.ugswidth = 19;
        /* lost: the archive itself is not whole; member_failed: only that
           some of what was asked for is not in it. */
        int warned = 0, member_failed = 0, lost = 0;
        writer.many_names = member_count > 1;
        if (incremental_create) {
            if (incr.listed) tar_dump_start(&incr.start);
            /* --level=0 makes a full dump whatever the snapshot holds. */
            if (incr.listed && !(incr.level_set && incr.level == 0) && tar_snapshot_read(&incr) < 0) {
                builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
            }
        }
        for (size_t i = 0; i < used; i++) {
            if (args[i].kind == TAR_DIRECTORY) {
                if (chdir(args[i].text)) {
                    builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(args[i].text, BASHOS_QUOTE_ESCAPE), strerror(errno));
                    builtin_error("Error is not recoverable: exiting now"); rc = 2; lost = 1;
                    if (adding) goto done;
                    break;
                }
                writer.cwd_moved = 1;
            } else {
                writer.nexcludes = args[i].nexcludes;
                writer.no_recurse = args[i].no_recurse;
                /* A name with a ".." component: the archive engine reports
                   the whole prefix instead (GNU's one line). */
                if (args[i].text[0] == '/' && !absolute_names && !xforms && !tar_has_dotdot(args[i].text) && !warned++)
                    builtin_error("Removing leading `/' from member names");
                /* GNU tar asks twice about an operand of -r and -u. */
                if (adding && look.confirm && !bashos_pax_confirm("add", args[i].text)) continue;
                off_t before = adding ? ftello(payload) : 0;
                if (before < 0) goto edit_error;
                if (incremental_create ? tar_incr_operand(payload, args[i].text, &incr, &writer) :
                    bashos_pax_write_member_context(payload, args[i].text, &writer)) {
                    rc = member_failed = 2;
                    /* Keep processing missing operands. A failure after
                       writing any part of an operand cancels the edit. */
                    if (adding && (ferror(payload) || ftello(payload) != before)) {
                        if (ferror(payload)) goto edit_error;
                        tar_failed_before();
                        goto done;
                    }
                }
                if (writer.fatal) { builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done; }
                /* An archive write error ends tar (GNU's fatal error). */
                if (tally.err) break;
            }
        }
        if (tally.err) goto write_failed;
        if (check_links) bashos_pax_missing_links(&writer);
        if (adding) {
            if (writer.changed) {
                if (member_failed) tar_failed_before();
                if (!rc) rc = 1;
                goto done;
            }
            if (fflush(payload) || ferror(payload)) goto edit_error;
            int changed = !edit.scan.size || ftello(payload) != edit.scan.end;
            if (changed && (tar_finish_record(payload, record) || tar_preserve_tail(stream, payload, &edit.scan)))
                goto edit_error;
            tar_meter_edited(edit.scan.end, changed ? ftello(payload) : edit.scan.end + 1024);
            if (verify) {
                int v = tar_verify(changed ? payload : stream, &read_options, verbose);
                if (v > rc) rc = v;
                if (v) lost = 1;
                if (v == 2) goto done;
            }
            if (changed && tar_edit_install(&edit, stream)) goto edit_error;
            if (!lost && bashos_pax_remove_stored(&writer) < 0) member_failed = rc = 2;
            if (member_failed) tar_failed_before();
            goto done;
        }
        /* The new snapshot, named from where tar started. */
        if (incr.listed && !(rc == 2 && !member_failed)) {
            if (fchdir(saved) || tar_snapshot_write(&incr) < 0) rc = member_failed = 2;
        }
        unsigned char zero[1024] = {0};
        if (fwrite(zero, 1, sizeof zero, payload) != sizeof zero) rc = 2, lost = 1;
        /* GNU tar writes whole records: zero-fill the last one. */
        if (fflush(payload)) rc = 2, lost = 1;
        off_t written = counted ? (off_t) tally.bytes : ftello(payload);
        if (written >= 0) {
            size_t pad = volume.on ? 0 : (record - (size_t) (written % (off_t) record)) % record;
            char *fill = pad ? calloc(1, pad) : NULL;
            if (pad && (!fill || fwrite(fill, 1, pad, payload) != pad)) rc = 2, lost = 1;
            free(fill);
        }
        if (fflush(payload) || ferror(payload)) rc = 2, lost = 1;
        /* The archive's buffered tail fails here, if anywhere. */
        if (counted && !tally.err) {
            errno = 0;
            if (fflush(tally.out) || ferror(tally.out) || (volume.on && tar_volume_finish(&volume) < 0)) tally.err = errno ? errno : EIO;
        }
        if (tally.err) goto write_failed;
        if (!rc && writer.changed) rc = 1;
        if (verify && !lost) {
            if (written > 0) look.base = (long long)((written + (off_t)record - 1) / (off_t)record * (off_t)record / 512);
            int v = tar_verify(stream, &read_options, verbose);
            if (v > rc) rc = v;
            if (v) lost = 1;
        }
        if (!lost && (zip || compress_program)) {
            int whole = fileno(temporary);
            bgz_as_child = 1;
            if (fseek(temporary, 0, SEEK_SET) ||
                (compress_program ? bashos_pax_program(whole, fileno(stream), compress_program, 0) :
                 zip == 'j' ? bashos_pax_bzip2(whole, fileno(stream), 1) :
                 zip == 'J' ? bashos_pax_xz(whole, fileno(stream), 1) :
                 zip == 'Z' ? bashos_pax_zstd(whole, fileno(stream), 1) :
                              bgz_encode(whole, fileno(stream), 6, NULL, 0))) rc = 2, lost = 1;
        }
        /* --remove-files: only now that the whole archive is out. */
        if (!lost && writer.nstored) {
            if (fflush(stream) || ferror(stream)) { tally.err = errno ? errno : EIO; goto write_failed; }
            if (bashos_pax_remove_stored(&writer) < 0) member_failed = rc = 2;
        }
        if (member_failed) tar_failed_before();
    } else {
        /* A -C after a member operand applies to the operands that follow it:
           the reader then changes directory for each member. */
        int positional = 0;
        for (size_t i = 1; i < used; i++) if (args[i].kind == TAR_DIRECTORY && args[i-1].kind == TAR_NAME) positional = 1;
        if (positional) {
            dirs.v = calloc(used + 1, sizeof *dirs.v);
            member_dirs = calloc(member_count + 1, sizeof *member_dirs);
            if (!dirs.v || !member_dirs) { builtin_error("out of memory"); rc = 2; goto done; }
            dirs.v[ndirs++] = (struct bashos_pax_dir){ ".", saved, -1 };
            for (size_t i = 0, m = 0; i < used; i++) {
                if (args[i].kind == TAR_DIRECTORY) dirs.v[ndirs++] = (struct bashos_pax_dir){ args[i].text, -1, -1 };
                else member_dirs[m++] = ndirs - 1;
            }
            read_options.dirs = &dirs; read_options.member_dirs = member_dirs;
        } else for (size_t i = 0; i < used; i++) if (args[i].kind == TAR_DIRECTORY && chdir(args[i].text)) {
            builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(args[i].text, BASHOS_QUOTE_ESCAPE), strerror(errno));
            builtin_error("Error is not recoverable: exiting now"); rc = 2; goto done;
        }
        read_options.extract = mode == 'x'; read_options.verbose = verbose;
        read_options.members = members; read_options.count = member_count;
        read_options.member_unanchored = member_unanchored;
        read_options.member_wildcards = member_wildcards;
        read_options.xattr_include = writer.xattr_include;
        read_options.nxattr_include = writer.nxattr_include;
        read_options.xattr_exclude = writer.xattr_exclude;
        read_options.nxattr_exclude = writer.nxattr_exclude;
        read_options.quiet_lone_zero = quiet_zero;
        int member_errors = 0, differences = 0;
        read_options.member_errors = &member_errors;
        /* -d: GNU tar exits 1 when files differ, 2 on trouble. */
        read_options.compare = mode == 'd';
        read_options.differences = &differences;
        int cut = 0;
        read_options.fatal = &cut;
        read_options.stream = zip || compress_program;
        read_options.quiet_end = child > 0;
        int read_failed = bashos_pax_read(payload, &read_options);
        if (!volume.on && !zip && !compress_program && lseek(source.fd, 0, SEEK_CUR) < 0 && errno == ESPIPE) {
            if (meter.on) source.pos = metered.pos;
            tar_source_finish(&source);
        }
        /* A name ending in .lz, .lzo, .Z or .taZ that is not a tar is given
           to that program's -d after the "not a tar archive" line, as GNU
           tar does. A ustar file keeps that name and is listed as it is.
           Compress magic stays with the reader. */
        if (read_failed && !zip && !compress_program && !compress_magic && tar_suffix_program(archive) &&
            strcmp(archive, "-") && fseek(stream, 0, SEEK_SET) == 0) {
            FILE *decoded = tmpfile();
            if (!decoded) rc = 2;
            else {
                int z = bashos_pax_program(fileno(stream), fileno(decoded), tar_suffix_program(archive), 1);
                if (z < 0) {
                    rc = 2;
                    member_errors = 0;
                    fclose(decoded);
                } else if (fseek(decoded, 0, SEEK_SET)) {
                    rc = 2;
                    fclose(decoded);
                } else {
                    member_errors = 0;
                    read_failed = bashos_pax_read(decoded, &read_options);
                    fclose(decoded);
                    rc = read_failed ? (read_failed == 141 ? 141 : 2) : 0;
                }
            }
        } else if (read_failed) rc = read_failed == 141 ? 141 : 2;
        if (mode == 'L' && !rc) {
            const char *label = look.found_label;
            int same = !member_count;
            for (size_t i = 0; label && i < member_count && !same; i++)
                same = member_wildcards[i] ? !fnmatch(members[i], label, 0) : !strcmp(members[i], label);
            if (label && !member_count && !verbose) fprintf(look.out, "%s\n", bashos_pax_tar_name(label, read_options.quoting));
            if (!same) { rc = 1; if (verbose) builtin_error("Archive label mismatch"); }
        }
        if ((mode == 't' || (mode == 'x' && read_options.verbose && !read_options.to_stdout)) && (fflush(stdout) || ferror(stdout))) {
            clearerr(stdout);
            builtin_error("stdout: write error");
            rc = 2;
        }
        if (child > 0) {
            if (!cut && rc != 141) { tar_child_failed(child); rc = 2; }
        }
        /* An extract failure already printed the closing line (pax.c). */
        else if (member_errors && !look.aborted && !(read_failed && mode == 'x'))
            tar_failed_before();
        else if (!rc && differences) rc = 1;
    }
    goto done;
edit_error:
    builtin_error("%s: Cannot update: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(errno ? errno : EIO));
    builtin_error("Error is not recoverable: exiting now"); rc = 2;
    goto done;
write_failed:
    if (volume.failed) { rc = 2; goto done; }       /* it has said why */
    /* A closed pipe uses the SIGPIPE status without a diagnostic, unless the
       script ignores the signal. */
    if (tally.err == EPIPE && !bashos_pax_pipe_ignored()) {
        clearerr(stdout);
        rc = 141;
        goto done;
    }
    tar_meter_totals();
    builtin_error("%s: Cannot write: %s", bashos_pax_tar_name(archive, read_options.quoting), strerror(tally.err));
    builtin_error("Error is not recoverable: exiting now"); rc = 2;
    goto done;
invalid:
    builtin_error("unsupported option, missing argument, or conflicting operation; try tar --help"); rc = 2;
    goto done;
conflict:
    builtin_error("You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option");
    fputs(TAR_TRY, stderr); rc = 2; goto done;
unknown_long:
    builtin_error("unrecognized option '%s'", bad); fputs(TAR_TRY, stderr); rc = 64; goto done;
invalid_short:
    builtin_error("invalid option -- '%c'", bad_char); fputs(TAR_TRY, stderr); rc = 64; goto done;
missing_short:
    if (bad[0] == '-' && bad[1] == '-') { bad_char = 0; goto missing_long; }
    builtin_error("option requires an argument -- '%c'", bad_char); fputs(TAR_TRY, stderr); rc = 64; goto done;
missing_long:
    builtin_error("option '%.*s' requires an argument", (int)strcspn(bad, "="), bad); fputs(TAR_TRY, stderr); rc = 64;
done:
    if (volume_counted && saved >= 0 && !volume.failed && fchdir(saved) == 0 && tar_volume_save(&volume) < 0) {
        tar_failed_before(); rc = 2;
    }
    free(look.backup_from); free(look.backup_to);
    if (!look.fatal) tar_meter_totals();
    tar_meter_end(&meter);
    if (in_environment && rc == 64) builtin_error("error parsing TAR_OPTIONS");
    bashos_pax_style = NULL;
    dispose_words(environment);
    if (index_file && look.out && fclose(look.out) && !rc) {
        builtin_error("%s: Cannot write: %s", bashos_pax_tar_name(index_file, read_options.quoting), strerror(errno)); rc = 2;
    }
    if (look.tty > 0) close(look.tty);
    free(look.found_label);
    tar_edit_clear(&edit);
    if ((expanded.error || writer.failed_option) && rc < 2) {
        tar_failed_before(); rc = 2;
    }
    free(expanded.v);
    while (expanded.lists) {
        struct tar_file_list *next = expanded.lists->next;
        free(expanded.lists->data); free(expanded.lists); expanded.lists = next;
    }
    free(derived_top);
    tar_incr_free(&incr);
    bashos_pax_write_clear(&writer);
    bashos_pax_xform_free(&xforms);
    free(excludes); free(exclude_anchored);
    if (counter && fclose(counter)) rc = 2;
    if (volumes) fclose(volumes);
    tar_volume_clear(&volume); free(full_label);
    if (temporary && fclose(temporary)) rc = 2;
    if (stream && fclose(stream)) rc = 2;
    for (size_t i = 0; i < ndirs; i++) {
        if (i && dirs.v[i].fd >= 0) close(dirs.v[i].fd);   /* v[0] is SAVED */
        if (dirs.v[i].top_fd >= 0) close(dirs.v[i].top_fd);
    }
    free(dirs.v); free(member_dirs);
    if (saved >= 0) {
        if (fchdir(saved)) { builtin_error("restore working directory: %s", strerror(errno)); rc = 2; }
        close(saved);
    }
    free(args); free(members); free(member_unanchored); free(member_wildcards);
    if (fflush(stdout) || ferror(stdout)) { clearerr(stdout); rc = 2; }
    return rc;
}

/* Where ^C comes back to the shell (at a prompt, or with a trap) the shell
   runs tar in a process of its own: see patches/interactive-utility-jobs.patch
   and utility-signal-context.patch. */
int tar_builtin(WORD_LIST *list)
{
    tar_ends_watch();
    int rc = tar_run(list);
    tar_ends_back();
    return rc;
}

char *tar_doc[] = {
    "Create (-c), list (-t), extract (-x) or compare (-d, --diff, --compare) ustar/PAX",
    "archives; -f selects the archive. -d reports what differs on disk as GNU tar does",
    "(\"NAME: Mod time differs\", ...; exit 1 when anything differs, 2 on errors).",
    "-h/--dereference archives (and compares) what symbolic links point to.",
    "--format=FORMAT or -H FORMAT: gnu, oldgnu, v7 as GNU tar writes them; ustar, posix",
    "and pax write ustar with pax headers only when needed. v7 archives are read too.",
    "Supports -C directory (for the operands after it), -a/--auto-compress, -z gzip, -j bzip2, -J xz, --lzma (xz), --lzip, --lzop, -Z/--compress, --zstd, --use-compress-program=COMMAND, -v, -O stdout, -p permissions, --strip-components.",
    "Extraction restores the archived owner and modes when run as root, as GNU tar does;",
    "--same-owner/--no-same-owner, -p/--no-same-permissions and --numeric-owner override.",
    "--mode=MODE stores the permissions that chmod MODE would give each file.",
    "--mtime=DATE gives every archived file that modification time (a DATE starting with",
    "'/' or '.' is a file whose time is used); --clamp-mtime only lowers later ones.",
    "--exclude=PATTERN, --wildcards, --no-anchored, --transform=s/RE/REPL/FLAGS, -P/--absolute-names,",
    "-S/--sparse (GNU's own sparse members, or PAX 1.0 ones with --format=posix) and --acls (SCHILY.acl.* records) as in GNU tar;",
    "a leading '/' is removed from member names unless -P. --delete removes members;",
    "--to-command=CMD pipes each regular member to CMD (TAR_FILENAME, TAR_SIZE, ...).",
    "Uses the pax engine. Unsupported options fail instead of being ignored.",
    "Preserves regular-file hardlinks with nonconflicting member names; supports FIFOs and devices.",
    "gzip, bzip2, xz and zstd archives are recognized when read from a file. On create, -a and",
    "--auto-compress choose gzip (.gz, .tgz, .taz), bzip2 (.bz2, .tbz2, .tbz, .tz2), xz",
    "(.xz, .txz, .lzma), zstd (.zst, .tzst), lzip (.lz), lzop (.lzo) or compress (.Z, .taZ)",
    "from the archive name. A built-in suffix replaces -z, -j or -J. .lz runs lzip, .lzo runs",
    "lzop, and .Z or .taZ runs compress. .z and .taz are not compress. A name without",
    "one of those suffixes keeps an explicit compressor, or is stored uncompressed.",
    "--use-compress-program=COMMAND runs COMMAND to write an archive and COMMAND -d to read one.",
    "-T/--files-from=LIST reads names, --null uses NUL separators, -X/--exclude-from=LIST reads exclusions.",
    "-W/--verify compares the completed archive with files on disk.",
    "-r/--append adds files and directory trees, including further copies of existing names.",
    "-u/--update adds a member if it is absent or newer than every copy already stored.",
    "-A/--catenate/--concatenate joins archives. Use -i to read past the first end marker.",
    "-r, -u, -A and --delete require uncompressed archives. HOST:FILE is a remote archive and is refused;",
    "--force-local takes it as a file name.",
    "-g/--listed-incremental=SNAPSHOT: a level-0 dump when SNAPSHOT does not exist, then",
    "dumps of what changed, in GNU's incremental format (dumpdir 'D' members, snapshot",
    "format 2, renamed directories); --level=0 forces a full dump. -G/--incremental makes",
    "a dump with directory contents. Extracting with -G (or -g /dev/null) applies renames and",
    "deletes files the dumped directories no longer held; -tvv -G lists directory contents.",
    "-N/--newer/--after-date=DATE (mtime or ctime), --newer-mtime=DATE: only files changed",
    "since DATE (a DATE starting with '/' or '.' is a file whose mtime is used); on -t/-x,",
    "only members not older than DATE. --owner, --group, --sort=name apply on create.",
    "--show-omitted-dirs reports each directory member -t, -x or -d passes over.",
    "-b N, --blocking-factor=N or --record-size=BYTES sets the record size (default 20",
    "blocks, 10240 bytes); as in GNU tar a created archive fills its last record with zeros.",
    "Option errors use GNU tar's wording; getopt errors exit 64, others 2.", NULL
};
struct builtin tar_struct = {
    "tar", tar_builtin, BUILTIN_ENABLED, tar_doc, "tar -c|-t|-x|-d|-r|-u|-A|--delete [-azjJvhPSG] [-H FORMAT] [-f ARCHIVE] [-C DIR] [-g SNAPSHOT] [-N DATE] [FILE...]", 0
};
