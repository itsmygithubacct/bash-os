/* SPDX-License-Identifier: MIT */
/* _git/transport.c — which objects one repository has and another needs.
 * See transport.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"

#include "odb.h"
#include "transport.h"

/* What the walk knows of an object, by its raw id. */
enum { WALK_FRESH = 1,          /* the roots reach it */
       WALK_HELD = 2,           /* the stops do, so it is not to be named */
       WALK_QUEUED = 4,         /* a commit waiting its turn */
       WALK_NAMED = 8 };        /* on the list already */

struct bgit_mark {
    unsigned char id[20];
    unsigned char used, flags;
};

struct bgit_marks {
    struct bgit_mark *at;
    size_t n, cap;              /* CAP is a power of two */
};

/* The mark of an id, made if it is new. NULL without memory. A mark moves
   when the next one is made, so no pointer to it is kept. */
static struct bgit_mark *
bgit_mark_of (struct bgit_marks *marks, const unsigned char id[20])
{
    if (marks->n * 2 >= marks->cap) {
        size_t cap = marks->cap ? marks->cap * 2 : 1024;
        struct bgit_mark *grown = calloc (cap, sizeof *grown);
        if (!grown) return NULL;
        for (size_t i = 0; i < marks->cap; i++) {
            if (!marks->at[i].used) continue;
            size_t k;
            memcpy (&k, marks->at[i].id, sizeof k);
            for (k &= cap - 1; grown[k].used; k = (k + 1) & (cap - 1)) ;
            grown[k] = marks->at[i];
        }
        free (marks->at);
        marks->at = grown;
        marks->cap = cap;
    }
    size_t k;
    memcpy (&k, id, sizeof k);
    for (k &= marks->cap - 1; marks->at[k].used; k = (k + 1) & (marks->cap - 1))
        if (!memcmp (marks->at[k].id, id, 20)) return &marks->at[k];
    memcpy (marks->at[k].id, id, 20);
    marks->at[k].used = 1;
    marks->n++;
    return &marks->at[k];
}

/* Raw ids in a row. */
struct bgit_ids {
    unsigned char (*at)[20];
    size_t n, cap;
};

static int
bgit_ids_add (struct bgit_ids *ids, const unsigned char id[20])
{
    if (ids->n == ids->cap) {
        size_t cap = ids->cap ? ids->cap * 2 : 256;
        void *grown = realloc (ids->at, cap * sizeof *ids->at);
        if (!grown) return -1;
        ids->at = grown;
        ids->cap = cap;
    }
    memcpy (ids->at[ids->n++], id, 20);
    return 0;
}

/* Commits waiting, the youngest one on top: a heap. */
struct bgit_due {
    long long when;
    unsigned char id[20];
};

struct bgit_walk {
    bgit_odb *odb;
    struct bgit_marks marks;
    struct bgit_due *due;
    size_t n_due, cap_due;
    size_t n_open;              /* waiting ones only the roots reach */
    struct bgit_ids commits;    /* reached by the roots, in the order found */
    struct bgit_ids edge;       /* trees where the stops' side begins */
    struct bgit_ids trees;      /* trees and blobs named as roots or stops */
    struct bgit_ids held;
    struct bgit_ids ends;       /* commits a shallow history ends with */
    struct bgit_ids found;
    char missing[41];
};

static void
bgit_walk_missing (struct bgit_walk *walk, const unsigned char id[20])
{
    if (!*walk->missing) bgit_sha_to_hex (id, walk->missing);
}

static int
bgit_due_push (struct bgit_walk *walk, long long when, const unsigned char id[20])
{
    if (walk->n_due == walk->cap_due) {
        size_t cap = walk->cap_due ? walk->cap_due * 2 : 256;
        void *grown = realloc (walk->due, cap * sizeof *walk->due);
        if (!grown) return -1;
        walk->due = grown;
        walk->cap_due = cap;
    }
    size_t at = walk->n_due++;
    while (at && walk->due[(at - 1) / 2].when < when) {
        walk->due[at] = walk->due[(at - 1) / 2];
        at = (at - 1) / 2;
    }
    walk->due[at].when = when;
    memcpy (walk->due[at].id, id, 20);
    return 0;
}

static void
bgit_due_pop (struct bgit_walk *walk, unsigned char id[20])
{
    memcpy (id, walk->due[0].id, 20);
    struct bgit_due last = walk->due[--walk->n_due];
    size_t at = 0;
    for (;;) {
        size_t below = at * 2 + 1;
        if (below >= walk->n_due) break;
        if (below + 1 < walk->n_due && walk->due[below + 1].when > walk->due[below].when) below++;
        if (walk->due[below].when <= last.when) break;
        walk->due[at] = walk->due[below];
        at = below;
    }
    walk->due[at] = last;
}

/* The next line of an object's header, or NULL at its end. */
static const char *
bgit_header_line (const char **at, const char *end, size_t *len)
{
    const char *line = *at;
    if (line >= end || *line == '\n') return NULL;
    const char *stop = memchr (line, '\n', (size_t) (end - line));
    if (!stop) stop = end;
    *len = (size_t) (stop - line);
    *at = stop < end ? stop + 1 : end;
    return line;
}

/* The id behind a word of the header, such as "tree ". */
static int
bgit_header_id (const char *line, size_t len, const char *word, unsigned char id[20])
{
    size_t n = strlen (word);
    char hex[41];
    if (len != n + 40 || memcmp (line, word, n)) return 0;
    memcpy (hex, line + n, 40);
    hex[40] = '\0';
    return bgit_hex_to_sha (hex, id) == 0;
}

static long long
bgit_commit_date (const char *data, size_t len)
{
    const char *at = data, *line;
    size_t n;
    while ((line = bgit_header_line (&at, data + len, &n))) {
        if (n < 10 || memcmp (line, "committer ", 10)) continue;
        const char *close = memrchr (line, '>', n);
        long long when = 0;
        for (close = close ? close + 1 : line + n; close < line + n && *close == ' '; close++) ;
        for (; close < line + n && *close >= '0' && *close <= '9' && when < (1LL << 50); close++)
            when = when * 10 + (*close - '0');
        return when;
    }
    return 0;
}

static int
bgit_read_raw (bgit_odb *odb, const unsigned char id[20], enum bgit_type *type,
               unsigned char **data, size_t *len)
{
    char hex[41];
    bgit_sha_to_hex (id, hex);
    return bgit_odb_read (odb, hex, type, data, len);
}

static int
bgit_has_raw (bgit_odb *odb, const unsigned char id[20])
{
    char hex[41];
    bgit_sha_to_hex (id, hex);
    return bgit_odb_has (odb, hex);
}

/* A commit is reached from the side SIDE. It waits when that is news. DATE
   is its own, or -1 to look it up. */
static int
bgit_walk_reach (struct bgit_walk *walk, const unsigned char id[20], int side, long long date)
{
    struct bgit_mark *mark = bgit_mark_of (&walk->marks, id);
    if (!mark) return -1;
    if (mark->flags & side) return 0;
    if (mark->flags & WALK_QUEUED) {
        if (side == WALK_HELD) walk->n_open--;      /* it was the roots' alone */
        mark->flags |= side;
        return 0;
    }
    /* What the stops hold is of no interest from the roots. */
    if (side == WALK_FRESH && (mark->flags & WALK_HELD)) {
        mark->flags |= side;
        return 0;
    }
    if (date < 0) {
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_read_raw (walk->odb, id, &type, &data, &len) < 0 || type != BGIT_COMMIT) {
            free (data);
            mark->flags |= side;
            if (side == WALK_FRESH) bgit_walk_missing (walk, id);
            return 0;
        }
        date = bgit_commit_date ((const char *) data, len);
        free (data);
    }
    mark->flags |= side | WALK_QUEUED;
    if (side == WALK_FRESH) walk->n_open++;
    return bgit_due_push (walk, date, id);
}

/* A root or a stop, which may be a tag of a tag of anything. */
static int
bgit_walk_start (struct bgit_walk *walk, const char *hex, int side)
{
    unsigned char id[20];
    if (!hex || bgit_hex_to_sha (hex, id) < 0) return 0;
    for (;;) {
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_read_raw (walk->odb, id, &type, &data, &len) < 0) {
            if (side == WALK_FRESH) bgit_walk_missing (walk, id);
            return 0;
        }
        if (type == BGIT_COMMIT) {
            long long date = bgit_commit_date ((const char *) data, len);
            free (data);
            return bgit_walk_reach (walk, id, side, date);
        }
        if (type != BGIT_TAG) {
            free (data);
            return bgit_ids_add (side == WALK_FRESH ? &walk->trees : &walk->held, id);
        }
        struct bgit_mark *mark = bgit_mark_of (&walk->marks, id);
        int known = !mark || (mark->flags & (WALK_HELD | WALK_NAMED)), rc = mark ? 0 : -1;
        if (!known && side == WALK_FRESH) {
            mark->flags |= WALK_NAMED;
            rc = bgit_ids_add (&walk->found, id);
        } else if (!known) mark->flags |= WALK_HELD;
        const char *at = (const char *) data, *line;
        size_t n;
        int more = 0;
        while ((line = bgit_header_line (&at, (const char *) data + len, &n)) && !more)
            more = bgit_header_id (line, n, "object ", id);
        free (data);
        if (rc < 0 || !more) return rc;
    }
}

static int
bgit_walk_is_end (const struct bgit_walk *walk, const unsigned char id[20])
{
    for (size_t i = 0; i < walk->ends.n; i++)
        if (!memcmp (walk->ends.at[i], id, 20)) return 1;
    return 0;
}

/* Go down both histories, the youngest commit first, until nothing waits
   that only the roots reach. */
static int
bgit_walk_commits (struct bgit_walk *walk)
{
    while (walk->n_due && walk->n_open) {
        unsigned char id[20];
        bgit_due_pop (walk, id);
        struct bgit_mark *mark = bgit_mark_of (&walk->marks, id);
        int held = (mark->flags & WALK_HELD) != 0;
        mark->flags &= (unsigned char) ~WALK_QUEUED;
        if (!held) walk->n_open--;
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_read_raw (walk->odb, id, &type, &data, &len) < 0) {
            if (!held) bgit_walk_missing (walk, id);
            continue;
        }
        if (!held && bgit_ids_add (&walk->commits, id) < 0) {
            free (data);
            return -1;
        }
        const char *at = (const char *) data, *line;
        size_t n;
        unsigned char parent[20];
        int rc = 0, end = bgit_walk_is_end (walk, id);
        while (rc == 0 && !end && (line = bgit_header_line (&at, (const char *) data + len, &n)))
            if (bgit_header_id (line, n, "parent ", parent))
                rc = bgit_walk_reach (walk, parent, held ? WALK_HELD : WALK_FRESH, -1);
        free (data);
        if (rc < 0) return -1;
    }
    return 0;
}

/* One tree or blob and all below it. Held ones are marked, without a word
   about what is not here; the others go on the list. */
static int
bgit_walk_tree (struct bgit_walk *walk, const unsigned char top[20], int side, int is_blob)
{
    struct bgit_ids pending;
    memset (&pending, 0, sizeof pending);
    int rc = bgit_ids_add (&pending, top), flag = side == WALK_FRESH ? WALK_NAMED : WALK_HELD;
    while (rc == 0 && pending.n) {
        unsigned char id[20];
        memcpy (id, pending.at[--pending.n], 20);
        struct bgit_mark *mark = bgit_mark_of (&walk->marks, id);
        if (!mark) { rc = -1; break; }
        if (mark->flags & (WALK_HELD | WALK_NAMED)) continue;
        mark->flags |= (unsigned char) flag;
        enum bgit_type type = BGIT_BLOB;
        unsigned char *data = NULL;
        size_t len = 0;
        if (is_blob ? !bgit_has_raw (walk->odb, id)
                    : bgit_read_raw (walk->odb, id, &type, &data, &len) < 0) {
            if (side == WALK_FRESH) bgit_walk_missing (walk, id);
            continue;
        }
        if (side == WALK_FRESH) rc = bgit_ids_add (&walk->found, id);
        if (type != BGIT_TREE) { free (data); continue; }
        const unsigned char *p = data, *end = data + len;
        while (rc == 0 && p < end) {
            const unsigned char *nul = memchr (p, '\0', (size_t) (end - p));
            if (!nul || end - nul < 21) {
                if (side == WALK_FRESH) bgit_walk_missing (walk, id);
                break;
            }
            const unsigned char *child = nul + 1;
            if (*p == '4' || (*p == '0' && p[1] == '4')) rc = bgit_ids_add (&pending, child);       /* a folder, 40000 */
            else if (nul - p < 6 || memcmp (p, "160000", 6)) {        /* not a submodule */
                struct bgit_mark *leaf = bgit_mark_of (&walk->marks, child);
                if (!leaf) rc = -1;
                else if (!(leaf->flags & (WALK_HELD | WALK_NAMED))) {
                    leaf->flags |= (unsigned char) flag;
                    if (side == WALK_FRESH) {
                        if (bgit_has_raw (walk->odb, child)) rc = bgit_ids_add (&walk->found, child);
                        else bgit_walk_missing (walk, child);
                    }
                }
            }
            p = nul + 21;
        }
        free (data);
    }
    free (pending.at);
    return rc;
}

/* The tree of a commit, and with PARENTS the ones of the commits before it
   that the stops hold. */
static int
bgit_walk_edge (struct bgit_walk *walk, const unsigned char id[20], unsigned char tree[20],
                int parents)
{
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    int found = 0;
    if (bgit_read_raw (walk->odb, id, &type, &data, &len) < 0) return 0;
    const char *at = (const char *) data, *line;
    size_t n;
    while (type == BGIT_COMMIT && (line = bgit_header_line (&at, (const char *) data + len, &n))) {
        unsigned char parent[20], its[20];
        if (bgit_header_id (line, n, "tree ", tree)) found = 1;
        else if (parents && bgit_header_id (line, n, "parent ", parent)) {
            struct bgit_mark *mark = bgit_mark_of (&walk->marks, parent);
            if (mark && (mark->flags & WALK_HELD) && !(mark->flags & WALK_NAMED)) {
                mark->flags |= WALK_NAMED;
                if (bgit_walk_edge (walk, parent, its, 0) > 0) bgit_ids_add (&walk->edge, its);
            }
        }
    }
    free (data);
    return found;
}

/* The commits a shallow history ends with: their parents are named, but not
   here. The list is in the file "shallow" beside the objects. */
static int
bgit_walk_ends (struct bgit_walk *walk)
{
    char path[4096], line[128];
    unsigned char id[20];
    if (!walk->odb->n_object_dirs ||
        snprintf (path, sizeof path, "%s/../shallow", walk->odb->object_dirs[0]) >= (int) sizeof path)
        return 0;
    FILE *file = fopen (path, "r");
    int rc = 0;
    while (file && rc == 0 && fgets (line, sizeof line, file)) {
        line[strcspn (line, "\n")] = '\0';
        if (bgit_hex_to_sha (line, id) == 0) rc = bgit_ids_add (&walk->ends, id);
    }
    if (file) fclose (file);
    return rc;
}

int
bgit_reachable_objects (bgit_odb *odb, const char *const *roots, size_t n_roots,
                        const char *const *stop, size_t n_stop,
                        char (**ids)[41], size_t *n_ids, char missing[41])
{
    struct bgit_walk walk;
    memset (&walk, 0, sizeof walk);
    walk.odb = odb;
    *ids = NULL;
    *n_ids = 0;
    int rc = bgit_walk_ends (&walk);
    for (size_t i = 0; rc == 0 && i < n_stop; i++) rc = bgit_walk_start (&walk, stop[i], WALK_HELD);
    for (size_t i = 0; rc == 0 && i < n_roots; i++) rc = bgit_walk_start (&walk, roots[i], WALK_FRESH);
    if (rc == 0) rc = bgit_walk_commits (&walk);

    /* One that the stops turned out to hold after all is not new. */
    size_t kept = 0;
    for (size_t i = 0; rc == 0 && i < walk.commits.n; i++) {
        struct bgit_mark *mark = bgit_mark_of (&walk.marks, walk.commits.at[i]);
        if (mark->flags & (WALK_HELD | WALK_NAMED)) continue;
        mark->flags |= WALK_NAMED;
        memmove (walk.commits.at[kept++], walk.commits.at[i], 20);
        rc = bgit_ids_add (&walk.found, walk.commits.at[kept - 1]);
    }
    walk.commits.n = kept;

    /* The files the stops hold where the new commits begin, then the new
       commits' own, the oldest first. */
    unsigned char (*trees)[20] = kept ? calloc (kept, 20) : NULL;
    unsigned char *has_tree = kept ? calloc (kept, 1) : NULL;
    if (kept && (!trees || !has_tree)) rc = -1;
    for (size_t i = 0; rc == 0 && i < kept; i++)
        has_tree[i] = (unsigned char) (bgit_walk_edge (&walk, walk.commits.at[i], trees[i], 1) > 0);
    if (rc == 0 && (kept || walk.trees.n)) {
        for (size_t i = 0; rc == 0 && i < walk.edge.n; i++)
            rc = bgit_walk_tree (&walk, walk.edge.at[i], WALK_HELD, 0);
        for (size_t i = 0; rc == 0 && i < walk.held.n; i++)
            rc = bgit_walk_tree (&walk, walk.held.at[i], WALK_HELD, 0);
    }
    for (size_t i = kept; rc == 0 && i-- > 0; )
        if (has_tree[i]) rc = bgit_walk_tree (&walk, trees[i], WALK_FRESH, 0);
        else bgit_walk_missing (&walk, walk.commits.at[i]);
    for (size_t i = 0; rc == 0 && i < walk.trees.n; i++)
        rc = bgit_walk_tree (&walk, walk.trees.at[i], WALK_FRESH, 0);

    char (*out)[41] = rc == 0 ? malloc ((walk.found.n ? walk.found.n : 1) * sizeof *out) : NULL;
    if (!out) rc = -1;
    else {
        for (size_t i = 0; i < walk.found.n; i++) bgit_sha_to_hex (walk.found.at[i], out[i]);
        *ids = out;
        *n_ids = walk.found.n;
    }
    if (missing) memcpy (missing, walk.missing, 41);
    free (trees);
    free (has_tree);
    free (walk.marks.at);
    free (walk.due);
    free (walk.commits.at);
    free (walk.edge.at);
    free (walk.trees.at);
    free (walk.held.at);
    free (walk.ends.at);
    free (walk.found.at);
    return rc;
}

int
bgit_connected (bgit_odb *odb, const char *const *roots, size_t n_roots,
                const char *const *stop, size_t n_stop, char missing[41])
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    if (bgit_reachable_objects (odb, roots, n_roots, stop, n_stop, &ids, &n, missing) < 0)
        return -1;
    free (ids);
    return !*missing;
}
