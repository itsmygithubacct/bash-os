/* SPDX-License-Identifier: MIT */
/* rsync: include and exclude rules, from options, files, the other side, and
   the merge files of each folder. */
#ifndef BASHOS_RSYNC_FILTER_H
#define BASHOS_RSYNC_FILTER_H

#include "rsync/rsync-io.h"

enum {
    F_INCLUDE = 1, F_DIR_ONLY = 2, F_ANCHORED = 4, F_ABSOLUTE = 8, F_WILD = 0x10, F_WILD2 = 0x20,
    F_TREE = 0x40, F_NOT = 0x80, F_SENDER = 0x100, F_RECEIVER = 0x200, F_MERGE = 0x400,
    F_PER_DIR = 0x800, F_WORDS = 0x1000, F_NO_INHERIT = 0x2000, F_EXCLUDE_SELF = 0x4000,
    F_ALL_EXCLUDE = 0x8000, F_ALL_INCLUDE = 0x10000, F_PERISHABLE = 0x20000, F_XATTR = 0x40000,
    F_CVS = 0x80000, F_CLEAR = 0x100000
};
#define F_SIDES (F_SENDER | F_RECEIVER)

typedef struct rs_rule {
    struct rs_rule *next;
    unsigned flags;
    char *pattern;              /* without the leading "/" and the trailing one */
    char *base;                 /* folder of the merge file that holds it, or NULL */
    int id;                     /* of a per-directory merge rule */
    char *scan;                 /* merge file name with a path: where to begin */
    char from;                  /* 'f': read from a file, 'c': of -C, 'C': both */
} rs_rule;

typedef struct { rs_rule *first, *last; } rs_rules;

/* The merge files of the folders down to the present one. */
typedef struct { char *dir; rs_rules *list; int lists; } rs_filter_dir;

static rs_rules rs_filters;
static int rs_filter_merges;            /* per-directory merge rules known */
static rs_filter_dir *rs_filter_dirs;
static int rs_filter_depth;
static const char *rs_filter_root = ""; /* where the names begin on this side */
static int rs_filter_xattr;             /* some rule is about attributes */

/* ----- patterns ----- */

static const char *
rs_bracket (const char *p, unsigned char c, int *hit)
{
    int not = 0, first = 1, in = 0;
    if (*p == '!' || *p == '^') {
        not = 1;
        p++;
    }
    for (; first || *p != ']'; first = 0) {
        unsigned char lo = (unsigned char) *p;
        if (!lo)
            return NULL;
        if (lo == '[' && p[1] == ':') {
            const char *end = strstr (p + 2, ":]");
            if (end) {
                char name[16];
                size_t n = (size_t) (end - p - 2);
                if (n >= sizeof name)
                    return NULL;
                memcpy (name, p + 2, n);
                name[n] = 0;
                wctype_t t = wctype (name);
                if (!t)
                    return NULL;
                if (c < 0x80 && iswctype (c, t))
                    in = 1;
                p = end + 2;
                continue;
            }
        }
        if (lo == '\\' && !(lo = (unsigned char) *++p))
            return NULL;
        p++;
        if (*p == '-' && p[1] && p[1] != ']') {
            unsigned char hi = (unsigned char) *++p;
            if (hi == '\\' && !(hi = (unsigned char) *++p))
                return NULL;
            p++;
            if (c >= lo && c <= hi)
                in = 1;
        } else if (c == lo)
            in = 1;
    }
    *hit = in != not && c != '/';
    return p + 1;
}

/* 1 match, 0 none, -1 none and no shorter rest of the text can match. */
static int
rs_glob_at (const char *p, const char *s)
{
    for (; *p; p++, s++) {
        if (*p == '*') {
            int deep = 0;
            while (*++p == '*')
                deep = 1;
            if (!*p)
                return deep || !strchr (s, '/') ? 1 : 0;
            for (;; s++) {
                int r = rs_glob_at (p, s);
                if (r)
                    return r;
                if (!*s)
                    return -1;
                if (!deep && *s == '/')
                    return 0;
            }
        }
        if (!*s)
            return -1;
        if (*p == '?') {
            if (*s == '/')
                return 0;
        } else if (*p == '[') {
            int hit = 0;
            const char *end = rs_bracket (p + 1, (unsigned char) *s, &hit);
            if (!end || !hit)
                return 0;
            p = end - 1;
        } else {
            if (*p == '\\' && p[1])
                p++;
            if (*p != *s)
                return 0;
        }
    }
    return !*s;
}

static int
rs_pattern_one (const rs_rule *r, const char *s)
{
    return r->flags & F_WILD ? rs_glob_at (r->pattern, s) == 1 : !strcmp (r->pattern, s);
}

static int
rs_rule_hits (const rs_rule *r, const char *path, int is_dir)
{
    char *own = NULL;
    int hit = 0;
    if (r->flags & F_DIR_ONLY && !is_dir)
        return 0;
    if (r->flags & F_ABSOLUTE) {
        own = *rs_filter_root ? rs_join (rs_filter_root, path) : rs_full (path);
        path = own + (*own == '/');
    } else if (r->base && r->flags & F_ANCHORED) {
        size_t n = strlen (r->base);
        if (n) {
            if (strncmp (path, r->base, n) || path[n] != '/')
                return 0;
            path += n + 1;
        }
    }
    if (r->flags & F_TREE && is_dir) {
        char *s = rs_fmt ("%s/", path);
        free (own);
        path = own = s;
    }
    if (!strchr (r->pattern, '/') && !(r->flags & (F_ANCHORED | F_WILD2))) {
        const char *base = strrchr (path, '/');
        hit = rs_pattern_one (r, base ? base + 1 : path);
    } else if (r->flags & F_ANCHORED)
        hit = rs_pattern_one (r, path);
    else {
        if (r->flags & F_WILD2 && r->pattern[0] == '*' && r->pattern[1] == '*') {
            char *s = rs_fmt ("/%s", path);
            hit = rs_pattern_one (r, s);
            free (s);
        }
        for (const char *s = path; s && !hit; s = strchr (s, '/'), s = s ? s + 1 : NULL)
            hit = rs_pattern_one (r, s);
    }
    free (own);
    return hit;
}

/* ----- making rules ----- */

static void
rs_rules_clear (rs_rules *l)
{
    for (rs_rule *r = l->first, *next; r; r = next) {
        next = r->next;
        free (r->pattern);
        free (r->base);
        free (r->scan);
        free (r);
    }
    l->first = l->last = NULL;
}

static char rs_rule_from;

static rs_rule *
rs_rule_add (rs_rules *l, const char *text, size_t n, unsigned flags, const char *base)
{
    rs_rule *r = rs_alloc (sizeof *r);
    r->from = rs_rule_from;
    char *p = rs_alloc (n + 1);
    memcpy (p, text, n);
    if (flags & F_PER_DIR) {
        char *slash = strrchr (p, '/');
        if (slash) {
            *slash = 0;
            r->scan = rs_dup (*p ? p : "/");
            memmove (p, slash + 1, strlen (slash + 1) + 1);
        }
        r->id = rs_filter_merges++;
    } else {
        if (*p == '/') {
            flags |= F_ANCHORED;
            memmove (p, p + 1, n--);
        }
        if (n > 1 && p[n - 1] == '/') {
            p[--n] = 0;
            flags |= F_DIR_ONLY;
        }
        if (strpbrk (p, "*?[")) {
            flags |= F_WILD;
            if (strstr (p, "**"))
                flags |= F_WILD2;
            if (n >= 4 && !strcmp (p + n - 4, "/***")) {
                flags |= F_TREE;
                p[n - 1] = 0;
            }
        }
    }
    if (flags & F_XATTR)
        rs_filter_xattr = 1;
    r->flags = flags;
    r->pattern = p;
    r->base = base ? rs_dup (base) : NULL;
    if (l->last)
        l->last->next = r;
    else
        l->first = r;
    l->last = r;
    return r;
}

static void rs_rules_file (rs_rules *l, const char *path, unsigned flags, const char *base, int must);
static void rs_rules_cvs (rs_rules *l, unsigned flags);

/* One rule in the long form ("- x", "merge file", "!"). FLAGS are those of the merge rule
   that the text comes from. Returns what is left of a line split into words. */
static const char *
rs_rule_parse (rs_rules *l, const char *s, size_t n, unsigned flags, const char *base)
{
    static const struct { const char *name; char c; } names[] = {
        { "exclude", '-' }, { "include", '+' }, { "merge", '.' }, { "dir-merge", ':' },
        { "hide", 'H' }, { "show", 'S' }, { "protect", 'P' }, { "risk", 'R' }, { "clear", '!' }
    };
    const char *start = s, *end = s + n;
    unsigned f = 0, outer = flags & (F_SIDES | F_PERISHABLE | F_ABSOLUTE | F_XATTR | F_NO_INHERIT | F_WORDS);
    char kind = 0;
#define RULE_BAD(code_line, ...) do { rs_msg (M_ERROR, __VA_ARGS__); rs_exit (RX_SYNTAX, code_line); } while (0)
    if (islower ((unsigned char) *s)) {
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            size_t k = strlen (names[i].name);
            if (k <= n && !strncmp (s, names[i].name, k)
                && (k == n || s[k] == ',' || s[k] == ' ' || s[k] == '_')) {
                kind = names[i].c;
                s += k;
                if (s < end && *s == ',')
                    s++;
                break;
            }
        }
    } else if (*s && strchr ("-+.:HSPR!", *s)) {
        kind = *s++;
        if (s < end && *s == ',')
            s++;
    }
    switch (kind) {
        case '+': f = F_INCLUDE; break;
        case '-': break;
        case '.': f = F_MERGE; break;
        case ':': f = F_MERGE | F_PER_DIR; break;
        case 'S': f = F_INCLUDE | F_SENDER; break;
        case 'H': f = F_SENDER; break;
        case 'R': f = F_INCLUDE | F_RECEIVER; break;
        case 'P': f = F_RECEIVER; break;
        case '!': f = F_CLEAR; break;
        default: RULE_BAD ("exclude.c(136)", "Unknown filter rule: %.*s\n", (int) n, start);
    }
    while (kind != '!' && s < end && *s != ' ' && *s != '_') {
        int bad = 0;
        if (flags & F_WORDS && isspace ((unsigned char) *s))
            break;
        switch (*s) {
            case '-': if (f & F_MERGE && !(f & F_ALL_INCLUDE)) f |= F_ALL_EXCLUDE; else bad = 1; break;
            case '+': if (f & F_MERGE && !(f & F_ALL_EXCLUDE)) f |= F_ALL_INCLUDE; else bad = 1; break;
            case '/': f |= F_ABSOLUTE; break;
            case '!': if (f & F_MERGE) bad = 1; else f |= F_NOT; break;
            case 'C':
                if (kind != '-' && !(f & F_MERGE)) bad = 1;
                else f |= F_ALL_EXCLUDE | F_WORDS | F_NO_INHERIT | F_CVS;
                break;
            case 'e': if (f & F_MERGE) f |= F_EXCLUDE_SELF; else bad = 1; break;
            case 'n': if (f & F_MERGE) f |= F_NO_INHERIT; else bad = 1; break;
            case 'w': if (f & F_MERGE) f |= F_WORDS; else bad = 1; break;
            case 'p': f |= F_PERISHABLE; break;
            case 's': f |= F_SENDER; break;
            case 'r': f |= F_RECEIVER; break;
            case 'x': f |= F_XATTR; break;
            default: bad = 1;
        }
        if (bad)
            RULE_BAD ("exclude.c(1379)", "invalid modifier '%c' at position %d in filter rule: %.*s\n",
                      *s, (int) (s - start), (int) n, start);
        s++;
    }
    if (outer & F_SIDES && f & F_SIDES)
        RULE_BAD ("exclude.c(1457)", "specified-side merge file contains specified-side filter: %.*s\n", (int) n, start);
    if (s < end && (*s == ' ' || *s == '_'))
        s++;
    const char *text = s;
    if (flags & F_WORDS)
        while (s < end && !isspace ((unsigned char) *s))
            s++;
    else
        s = end;
    size_t k = (size_t) (s - text);
    f |= outer & ~(unsigned) (F_NO_INHERIT | F_WORDS);
    if (f & F_CLEAR) {
        if (k)
            RULE_BAD ("exclude.c(1473)", "'!' rule has trailing characters: %.*s\n", (int) n, start);
        rs_rules_clear (l);
        return s;
    }
    if (kind == '-' && f & F_CVS) {
        if (k)
            RULE_BAD ("exclude.c(1481)", "filter rule has trailing characters: %.*s\n", (int) n, start);
        rs_rules_cvs (l, f & F_SIDES);
        return s;
    }
    if (f & F_CVS && !k) {
        text = ".cvsignore";
        k = strlen (text);
    }
    if (!k)
        RULE_BAD ("exclude.c(136)", "unexpected end of filter rule: %.*s\n", (int) n, start);
    if (f & F_EXCLUDE_SELF) {
        const char *b = text + k;
        while (b > text && b[-1] != '/')
            b--;
        rs_rule_add (l, b, (size_t) (text + k - b), f & F_SIDES, base);
    }
    if (f & F_MERGE && !(f & F_PER_DIR)) {
        char *name = rs_alloc (k + 1), *path;
        memcpy (name, text, k);
        path = base && *name != '/' ? rs_join (rs_filter_root, base) : NULL;
        char *whole = path ? rs_join (path, name) : rs_dup (name);
        rs_rules_file (l, whole, f, base, 1);
        free (whole);
        free (path);
        free (name);
        return s;
    }
    rs_rule_add (l, text, k, f, base);
    return s;
#undef RULE_BAD
}

/* A pattern as --exclude and the files of --exclude-from have it. */
static void
rs_rule_old (rs_rules *l, const char *s, size_t n, unsigned flags, const char *base)
{
    if (n >= 2 && (s[0] == '-' || s[0] == '+') && s[1] == ' ') {
        flags = s[0] == '+' ? flags | F_INCLUDE : flags & ~(unsigned) F_INCLUDE;
        s += 2;
        n -= 2;
    } else if (n == 1 && *s == '!') {
        rs_rules_clear (l);
        return;
    }
    if (n)
        rs_rule_add (l, s, n, flags & (F_INCLUDE | F_SIDES | F_PERISHABLE | F_ABSOLUTE | F_XATTR), base);
}

/* The lines of a file. FLAGS come from the rule that names it; without
   F_MERGE it is a file of --exclude-from or --include-from. */
static void
rs_rules_file (rs_rules *l, const char *path, unsigned flags, const char *base, int must)
{
    FILE *f = !strcmp (path, "-") && must ? stdin : fopen (path, "re");
    rs_buf b = { 0 };
    int c;
    if (!f) {
        if (!must)
            return;
        rs_msg (M_ERROR, "rsync: [%s] failed to open %sclude file %s: %s (%d)\n", rs_whoami (),
                flags & (F_INCLUDE | F_ALL_INCLUDE) ? "in" : "ex", path, strerror (errno), errno);
        rs_exit (RX_FILEIO, "exclude.c(1719)");
    }
    char was = rs_rule_from;
    rs_rule_from = was == 'c' || was == 'C' ? 'C' : 'f';
    do {
        c = getc (f);
        int split = c == EOF || (o.from0 ? !c : c == '\n' || c == '\r');
        if (!split) {
            char ch = (char) c;
            rs_add (&b, &ch, 1);
            continue;
        }
        const char *s = b.d ? b.d : "", *end = s + b.n;
        if (!(flags & F_WORDS) && b.n && (*s == '#' || *s == ';'))
            end = s;
        while (s < end) {
            if (flags & F_WORDS) {
                while (s < end && isspace ((unsigned char) *s))
                    s++;
                if (s == end)
                    break;
            }
            size_t n = (size_t) (end - s);
            if (!(flags & F_MERGE)) {
                rs_rule_old (l, s, n, flags, base);
                break;
            }
            if (flags & (F_ALL_EXCLUDE | F_ALL_INCLUDE)) {
                if (flags & F_WORDS)
                    for (n = 0; s + n < end && !isspace ((unsigned char) s[n]); )
                        n++;
                if (flags & F_CVS && n == 1 && *s == '!')
                    rs_rules_clear (l);
                else
                    rs_rule_add (l, s, n, (flags & F_ALL_INCLUDE ? F_INCLUDE : 0)
                                 | (flags & (F_SIDES | F_PERISHABLE | F_ABSOLUTE | F_XATTR)), base);
                s += n;
            } else
                s = rs_rule_parse (l, s, n, flags, base);
        }
        b.n = 0;
    } while (c != EOF);
    rs_rule_from = was;
    free (b.d);
    if (f != stdin)
        fclose (f);
}

static void
rs_rules_words (rs_rules *l, const char *s, unsigned flags)
{
    while (*s) {
        while (isspace ((unsigned char) *s))
            s++;
        size_t n = strcspn (s, " \t\n\r\v\f");
        if (n == 1 && *s == '!')
            rs_rules_clear (l);
        else if (n)
            rs_rule_add (l, s, n, flags, NULL);
        s += n;
    }
}

/* What CVS ignores, the user's own list, and $CVSIGNORE. */
static void
rs_rules_cvs (rs_rules *l, unsigned flags)
{
    static const char list[] =
        "RCS SCCS CVS CVS.adm RCSLOG cvslog.* tags TAGS .make.state .nse_depinfo *~ #* .#* ,* "
        "_$* *$ *.old *.bak *.BAK *.orig *.rej .del-* *.a *.olb *.o *.obj *.so *.exe *.Z *.elc "
        "*.ln core .svn/ .git/ .hg/ .bzr/";
    rs_rules own = { 0, 0 };
    const char *home = getenv ("HOME");
    char was = rs_rule_from;
    rs_rule_from = 'c';
    rs_rules_words (&own, list, flags | F_PERISHABLE);
    if (home && *home) {
        char *path = rs_fmt ("%s/.cvsignore", home);
        rs_rules_file (&own, path, F_MERGE | F_ALL_EXCLUDE | F_WORDS | F_CVS | F_PERISHABLE | flags, NULL, 0);
        free (path);
    }
    const char *env = getenv ("CVSIGNORE");
    if (env)
        rs_rules_words (&own, env, flags | F_PERISHABLE);
    rs_rule_from = was;
    if (!own.first)
        return;
    if (l->last)
        l->last->next = own.first;
    else
        l->first = own.first;
    l->last = own.last;
}

/* ----- using rules ----- */

static void
rs_filter_pop (int depth)
{
    while (rs_filter_depth > depth) {
        rs_filter_dir *d = &rs_filter_dirs[--rs_filter_depth];
        for (int i = 0; i < d->lists; i++)
            rs_rules_clear (&d->list[i]);
        free (d->list);
        free (d->dir);
    }
}

/* The sender goes from one argument to the next: forget the folders. */
static void
rs_filter_at (const char *root)
{
    if (!strcmp (rs_filter_root, root))
        return;
    rs_filter_pop (0);
    rs_filter_root = root;
}

/* Merge rules can come in while the merge files of a folder are read, so the
   lists of a folder grow as they need to. */
static rs_rules *
rs_filter_list (int depth, int id)
{
    rs_filter_dir *d = &rs_filter_dirs[depth];
    if (id >= d->lists) {
        d->list = rs_need (realloc (d->list, (size_t) (id + 1) * sizeof *d->list));
        memset (d->list + d->lists, 0, (size_t) (id + 1 - d->lists) * sizeof *d->list);
        d->lists = id + 1;
    }
    return &d->list[id];
}

static void
rs_filter_load (int depth, rs_rules *from)
{
    for (rs_rule *r = from->first; r; r = r->next) {
        if (!(r->flags & F_PER_DIR))
            continue;
        const char *dir = rs_filter_dirs[depth].dir;
        rs_rules got = { 0, 0 };
        if (!depth && r->scan) {
            /* begin above the transfer, at the folder that the rule names */
            char *root = *rs_filter_root ? rs_dup (rs_filter_root) : rs_full (".");
            char *start = *r->scan == '/' ? rs_dup (r->scan) : rs_join (root, r->scan);
            rs_clean_path (start, 1);
            size_t n = strcmp (start, "/") ? strlen (start) : 0;
            if (!strncmp (root, start, n) && (root[n] == '/' || !root[n]))
                for (size_t i = n; root[i]; i += 1 + strcspn (root + i + 1, "/")) {
                    if (!strcmp (root, "/"))
                        break;
                    char *path = rs_fmt ("%.*s/%s", (int) i, root, r->pattern);
                    rs_rules one = { 0, 0 };
                    rs_rules_file (&one, path, r->flags, "", 0);
                    free (path);
                    /* rules bound to that folder say nothing down here */
                    for (rs_rule *q = one.first, *next; q; q = next) {
                        next = q->next;
                        q->next = NULL;
                        if (q->flags & F_ANCHORED) {
                            free (q->pattern); free (q->base); free (q->scan); free (q);
                            continue;
                        }
                        q->next = got.first;
                        got.first = q;
                        if (!got.last)
                            got.last = q;
                    }
                }
            free (start);
            free (root);
        }
        char *folder = rs_join (rs_filter_root, *dir ? dir : ".");
        char *path = rs_join (folder, r->pattern);
        rs_rules here = { 0, 0 };
        rs_rules_file (&here, path, r->flags, dir, 0);
        if (here.last) {
            here.last->next = got.first;
            if (!got.last)
                got.last = here.last;
            got.first = here.first;
        }
        free (path);
        free (folder);
        *rs_filter_list (depth, r->id) = got;
        rs_filter_load (depth, rs_filter_list (depth, r->id));
    }
}

/* Have the merge files of DIR (relative, "" is the top) and those above. */
static void
rs_filter_enter (const char *dir, size_t n)
{
    int depth = 0;
    for (size_t at = 0;; depth++) {
        /* the part of DIR with DEPTH components is dir[0..at) */
        if (depth < rs_filter_depth) {
            const char *have = rs_filter_dirs[depth].dir;
            if (strlen (have) != at || strncmp (have, dir, at))
                rs_filter_pop (depth);
        }
        if (depth >= rs_filter_depth) {
            rs_filter_dirs = rs_need (realloc (rs_filter_dirs, (size_t) (depth + 1) * sizeof *rs_filter_dirs));
            rs_filter_dir *d = &rs_filter_dirs[depth];
            memset (d, 0, sizeof *d);
            d->dir = rs_fmt ("%.*s", (int) at, dir);
            rs_filter_depth++;
            rs_filter_load (depth, &rs_filters);
            for (int up = 0; up < depth; up++)
                for (int i = 0; i < rs_filter_dirs[up].lists; i++)
                    rs_filter_load (depth, &rs_filter_dirs[up].list[i]);
        }
        if (at >= n)
            break;
        if (at)
            at++;
        while (at < n && dir[at] != '/')
            at++;
    }
    rs_filter_pop (depth + 1);
}

/* The rule that decided last, and the merge file it is in. */
static const rs_rule *rs_hit;
static const char *rs_hit_file;

/* What the rules say: -1 left out, 1 let in, 0 nothing. */
static int
rs_rules_ask (const rs_rules *l, const char *path, int is_dir, unsigned side, int perish)
{
    for (const rs_rule *r = l->first; r; r = r->next) {
        if (r->flags & F_PER_DIR) {
            for (int d = rs_filter_depth - 1; d >= 0; d--) {
                if (r->id < rs_filter_dirs[d].lists) {
                    int v = rs_rules_ask (&rs_filter_dirs[d].list[r->id], path, is_dir, side, perish);
                    if (v) {
                        rs_hit_file = r->pattern;
                        return v;
                    }
                }
                if (r->flags & F_NO_INHERIT)
                    break;
            }
            continue;
        }
        unsigned sides = r->flags & F_SIDES;
        if (r->flags & F_XATTR || (sides && !(sides & side)) || (perish && r->flags & F_PERISHABLE))
            continue;
        if (!sides && o.del_excluded && side == F_RECEIVER)
            continue;
        if (rs_rule_hits (r, path, is_dir) != !!(r->flags & F_NOT)) {
            rs_hit = r;
            rs_hit_file = NULL;
            return r->flags & F_INCLUDE ? 1 : -1;
        }
    }
    return 0;
}

/* Is PATH (relative to the transfer) left out on this side? */
static int
rs_filtered (const char *path, int is_dir, unsigned side, int perish)
{
    if (!rs_filters.first)
        return 0;
    if (rs_filter_merges) {
        const char *slash = strrchr (path, '/');
        rs_filter_enter (path, slash ? (size_t) (slash - path) : 0);
    }
    rs_hit = NULL;
    return rs_rules_ask (&rs_filters, path, is_dir, side, perish) < 0;
}

/* The same, and say why with -vv. */
static int
rs_filtered_say (const char *path, int is_dir, unsigned side, int perish)
{
    int out = rs_filtered (path, is_dir, side, perish);
    const rs_rule *r = rs_hit;
    if (rs_filters.first && r && RS_DEBUG (D_FILTER)) {
        const char *what = side == F_SENDER ? (out ? "hid" : "show") : out ? "protect" : "risk";
        char *text = r->from == 'f' || r->from == 'C' ? rs_dup ("<rule from a file read earlier>")
                     : rs_fmt ("%s%s%s%s", r->flags & F_ANCHORED ? "/" : "", r->pattern, r->flags & F_TREE ? "*" : "",
                               r->flags & F_DIR_ONLY ? "/" : "");
        rs_msg (M_INFO, "[%s] %sing %s %s because of pattern %s%s%s%s\n", rs_whoami (), what, is_dir ? "directory" : "file", path, text,
                rs_hit_file ? " [per-dir " : r->from == 'c' || r->from == 'C' ? " [global CVS" : "", rs_hit_file ? rs_hit_file : "",
                rs_hit_file || r->from == 'c' || r->from == 'C' ? "]" : "");
        free (text);
    }
    return out;
}

static int
rs_xattr_filtered (const char *name, unsigned side)
{
    for (const rs_rule *r = rs_filters.first; r; r = r->next) {
        unsigned sides = r->flags & F_SIDES;
        if (!(r->flags & F_XATTR) || (sides && !(sides & side)))
            continue;
        if ((r->flags & F_WILD ? rs_glob_at (r->pattern, name) == 1 : !strcmp (r->pattern, name)) != !!(r->flags & F_NOT))
            return !(r->flags & F_INCLUDE);
    }
    return 0;
}

/* ----- over the wire ----- */

static rs_buf
rs_rule_text (const rs_rule *r)
{
    rs_buf b = { 0 };
    unsigned f = r->flags;
    rs_adds (&b, f & F_PER_DIR ? ":" : f & F_INCLUDE ? "+" : "-");
    if (f & F_ABSOLUTE) rs_adds (&b, "/");
    if (f & F_NOT) rs_adds (&b, "!");
    if (f & F_CVS) rs_adds (&b, "C");
    else {
        if (f & F_WORDS) rs_adds (&b, "w");
        if (f & F_NO_INHERIT) rs_adds (&b, "n");
        if (f & F_ALL_EXCLUDE) rs_adds (&b, "-");
        if (f & F_ALL_INCLUDE) rs_adds (&b, "+");
    }
    if (f & F_XATTR) rs_adds (&b, "x");
    if (f & F_SENDER) rs_adds (&b, "s");
    if (f & F_RECEIVER) rs_adds (&b, "r");
    if (f & F_PERISHABLE) rs_adds (&b, "p");
    rs_adds (&b, " ");
    if (f & F_ANCHORED)
        rs_adds (&b, "/");
    if (r->scan) {
        rs_adds (&b, r->scan);
        if (strcmp (r->scan, "/"))
            rs_adds (&b, "/");
    }
    rs_adds (&b, r->pattern);
    if (f & F_TREE) rs_adds (&b, "*");
    if (f & F_DIR_ONLY) rs_adds (&b, "/");
    return b;
}

/* Send the rules that matter to the other side; a zero ends them. */
static void
rs_filters_send (void)
{
    unsigned theirs = rs_role == ROLE_SENDER ? F_RECEIVER : F_SENDER;
    for (const rs_rule *r = rs_filters.first; r; r = r->next) {
        rs_buf b;
        unsigned f = r->flags;
        if ((f & F_SIDES && !(f & theirs)) || (!(f & F_SIDES) && o.del_excluded && theirs == F_RECEIVER))
            continue;
        if (r->base)
            continue;
        b = rs_rule_text (r);
        rs_w32 ((uint32_t) b.n);
        rs_write (b.d, b.n);
        free (b.d);
    }
    rs_w32 (0);
}

static void
rs_filters_receive (void)
{
    uint32_t n;
    while ((n = rs_r32 ())) {
        if (n >= 0x10000)
            rs_protocol_error ("filter rule is too long");
        char *s = rs_alloc (n + 1);
        rs_read (s, n);
        rs_rule_parse (&rs_filters, s, strlen (s), 0, NULL);
        free (s);
    }
}

/* -C: the merge files of CVS and its list come after all other rules. A
   client that receives keeps what the list names, --delete-excluded or not. */
static void
rs_filters_cvs (void)
{
    rs_rule_parse (&rs_filters, ":C", 2, 0, NULL);
    rs_rule_parse (&rs_filters, "-C", 2, !o.server && rs_role != ROLE_SENDER ? F_SIDES : 0, NULL);
}

#endif
