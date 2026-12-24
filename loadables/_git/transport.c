/* SPDX-License-Identifier: MIT */
/* _git/transport.c — moving objects between two repositories. See
 * transport.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <sys/stat.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"

#include "idset.h"
#include "lock.h"
#include "odb.h"
#include "pack.h"
#include "revision.h"
#include "transport.h"
#include "tree.h"

uint32_t
bgit_name_hash (const char *path)
{
    uint32_t hash = 0;
    for (; *path; path++) {
        unsigned char ch = (unsigned char) *path;
        if (isspace (ch)) continue;
        hash = (hash >> 2) + ((uint32_t) ch << 24);
    }
    return hash;
}

/* What the walk knows of an id. */
enum {
    BGIT_REACH_LEFT_OUT = 1,     /* the far end has it */
    BGIT_REACH_WANTED = 2,       /* a root leads to it */
    BGIT_REACH_TAKEN = 4,        /* a commit whose parents have been followed */
    BGIT_REACH_ABSENT = 8,       /* wanted, and not here */
};

/* A commit waiting for its turn, in a heap with the newest on top. */
struct bgit_reach_turn {
    long long date;
    size_t order;                /* of two of one date, the first to come */
    size_t which;                /* its place among the commits */
};

struct bgit_reach {
    bgit_odb *odb;
    bgit_idset commits;
    bgit_idset things;           /* tags, trees and blobs */
    struct bgit_reach_turn *heap;
    size_t n_heap, cap_heap, order;
    size_t n_wanted;             /* of those waiting, still to be sent */
    const struct bgit_cut *cut;  /* where the histories end besides, or NULL */
    char *missing;               /* where to name what is not here, or NULL */
    int said;                    /* what is wrong has been said */
    int pardon;                  /* what a promisor keeps is as good as here */
    const struct bgit_filter *filter;
    size_t *again;               /* commits found late to be left out */
    size_t n_again, cap_again;
    char (*ids)[41];
    uint32_t *names;
    size_t n, cap;
    char path[4096];             /* as much of it as there is room for */
};

/* How deep folders may stand in each other. */
#define BGIT_REACH_DEPTH 4096

/* Something wanted is not here. When the caller asked for its name the walk
   goes on; otherwise KIND of object is said to be bad, and it ends. */
static int
bgit_reach_missing (struct bgit_reach *walk, const unsigned char id[20],
                    const char *kind)
{
    char hex[41];
    bgit_sha_to_hex (id, hex);
    if (walk->pardon && bgit_odb_promised (walk->odb, id)) return 0;
    if (walk->missing) {
        if (!*walk->missing) memcpy (walk->missing, hex, 41);
        return 0;
    }
    fflush (stdout);
    fprintf (stderr, "error: Could not read %s\nfatal: bad %s %s\n", hex,
             kind, hex);
    walk->said = 1;
    return -1;
}

/* An object read by a walk on the far end's side. What is wrong there would
   not be noticed later: it would only leave something out. So its name is
   compared. */
static int
bgit_reach_true (const char *hex, enum bgit_type type,
                 const unsigned char *data, size_t len)
{
    char real[41];
    return bgit_write_object (NULL, bgit_type_name (type), data, len, 0,
                              real) == 0 && !strcmp (real, hex);
}

static int
bgit_reach_true_commit (bgit_odb *odb, const char *hex)
{
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (bgit_odb_read (odb, hex, &type, &data, &len) < 0) return 0;
    int is = type == BGIT_COMMIT && bgit_reach_true (hex, type, data, len);
    free (data);
    return is;
}

/* ---- filters -------------------------------------------------------------- */

/* The digits and unit of a number, as in "10k". Returns 0 or -1. */
static int
bgit_filter_number (const char *text, int units, unsigned long long *out)
{
    char *end = NULL;
    if (*text < '0' || *text > '9') return -1;
    errno = 0;
    *out = strtoull (text, &end, 10);
    int shift = 0;
    if (units && *end) {
        shift = strchr ("kK", *end) ? 10 : strchr ("mM", *end) ? 20 : strchr ("gG", *end) ? 30 : -1;
        if (shift < 0) return -1;
        end++;
    }
    if (*end || errno || (shift && *out > ~0ULL >> shift)) return -1;
    *out <<= shift;
    return 0;
}

/* One filter more into OUT: together they leave out what any of them does. */
static int
bgit_filter_add (const char *spec, struct bgit_filter *out, char *why, size_t whysz)
{
    unsigned long long number;
    if (!strcmp (spec, "blob:none")) out->no_blobs = 1;
    else if (!strncmp (spec, "blob:limit=", 11) && !bgit_filter_number (spec + 11, 1, &number)) {
        if (!out->by_size || number < out->size) out->size = number;
        out->by_size = 1;
    } else if (!strncmp (spec, "tree:", 5)) {
        if (bgit_filter_number (spec + 5, 1, &number)) {
            snprintf (why, whysz, "expected 'tree:<depth>'");
            return -1;
        }
        if (!out->by_depth || number < out->depth) out->depth = (unsigned long) number;
        out->by_depth = 1;
    } else if (!strncmp (spec, "sparse:oid=", 11)) out->sparse = 1;
    else if (!strncmp (spec, "sparse:path=", 12)) {
        snprintf (why, whysz, "sparse:path filters support has been dropped");
        return -1;
    } else if (!strncmp (spec, "object:type=", 12)) {
        unsigned kind = 0;
        for (int type = BGIT_BLOB; type <= BGIT_TAG; type++)
            if (!strcmp (spec + 12, bgit_type_name ((enum bgit_type) type))) kind = 1u << type;
        if (!kind) {
            snprintf (why, whysz, "'%s' for 'object:type=<type>' is not a valid object type", spec + 12);
            return -1;
        }
        out->kinds |= ~kind;
    } else if (!strncmp (spec, "combine:", 8)) {
        char *copy = strdup (spec + 8), *left = copy;
        int rc = copy ? 0 : -1;
        if (copy && !*copy) {
            snprintf (why, whysz, "expected something after combine:");
            rc = -1;
        }
        while (!rc && left) {
            char *part = strsep (&left, "+"), *to = part;
            /* What stands for something else is written %XX. */
            for (const char *from = part; *from; from++) {
                unsigned code;
                if (*from == '%' && from[1] && from[2] && sscanf (from + 1, "%2x", &code) == 1 && code) {
                    *to++ = (char) code;
                    from += 2;
                } else *to++ = *from;
            }
            *to = '\0';
            rc = bgit_filter_add (part, out, why, whysz);
        }
        free (copy);
        return rc;
    } else {
        snprintf (why, whysz, "invalid filter-spec '%s'", spec);
        return -1;
    }
    return 0;
}

int
bgit_filter_read (const char *spec, struct bgit_filter *out, char *why, size_t whysz)
{
    memset (out, 0, sizeof *out);
    *why = '\0';
    return bgit_filter_add (spec, out, why, whysz);
}

/* Whether a file has SIZE bytes or more; one that cannot be read has not. */
static int
bgit_filter_large (bgit_odb *odb, const unsigned char id[20], unsigned long long size)
{
    bgit_packed at;
    int type = 0;
    size_t len = 0;
    char hex[41];
    if (bgit_odb_locate (odb, id, &at) == 0) {
        /* A whole object says how long it is; of a delta that has to be worked out. */
        uint64_t many, next;
        if (bgit_pack_read_obj_header (at.pack, (size_t) at.end, at.off, &type, &many, &next) == 0 &&
            type == 3)
            return many >= size;
    }
    enum bgit_type is;
    unsigned char *data = NULL;
    bgit_sha_to_hex (id, hex);
    if (bgit_odb_read (odb, hex, &is, &data, &len) < 0) return 0;
    free (data);
    return len >= size;
}

int
bgit_filter_out (bgit_odb *odb, const struct bgit_filter *filter, const unsigned char id[20],
                 enum bgit_type type, unsigned long depth)
{
    if (!filter) return 0;
    if (filter->kinds & 1u << type) return 1;
    if (type != BGIT_BLOB && type != BGIT_TREE) return 0;
    if (filter->by_depth && depth >= filter->depth) return 1;
    return type == BGIT_BLOB && (filter->no_blobs ||
                                 (filter->by_size && bgit_filter_large (odb, id, filter->size)));
}

static int
bgit_reach_out (struct bgit_reach *walk, const unsigned char id[20],
                uint32_t name)
{
    if (walk->n == walk->cap) {
        size_t next = walk->cap ? walk->cap * 2 : 256;
        void *ids = realloc (walk->ids, next * sizeof *walk->ids);
        if (!ids) return -1;
        walk->ids = ids;
        uint32_t *names = realloc (walk->names, next * sizeof *names);
        if (!names) return -1;
        walk->names = names;
        walk->cap = next;
    }
    bgit_sha_to_hex (id, walk->ids[walk->n]);
    walk->names[walk->n++] = name;
    return 0;
}

static int
bgit_reach_before (const struct bgit_reach_turn *a,
                   const struct bgit_reach_turn *b)
{
    return a->date != b->date ? a->date > b->date : a->order < b->order;
}

static int
bgit_reach_wait (struct bgit_reach *walk, size_t which, long long date)
{
    if (walk->n_heap == walk->cap_heap) {
        size_t next = walk->cap_heap ? walk->cap_heap * 2 : 64;
        void *grown = realloc (walk->heap, next * sizeof *walk->heap);
        if (!grown) return -1;
        walk->heap = grown;
        walk->cap_heap = next;
    }
    struct bgit_reach_turn turn = { date, walk->order++, which };
    size_t at = walk->n_heap++;
    for (; at && bgit_reach_before (&turn, &walk->heap[(at - 1) / 2]);
         at = (at - 1) / 2)
        walk->heap[at] = walk->heap[(at - 1) / 2];
    walk->heap[at] = turn;
    return 0;
}

static size_t
bgit_reach_newest (struct bgit_reach *walk)
{
    size_t which = walk->heap[0].which, at = 0;
    struct bgit_reach_turn last = walk->heap[--walk->n_heap];
    for (size_t child; (child = 2 * at + 1) < walk->n_heap; at = child) {
        if (child + 1 < walk->n_heap &&
            bgit_reach_before (&walk->heap[child + 1], &walk->heap[child]))
            child++;
        if (!bgit_reach_before (&walk->heap[child], &last)) break;
        walk->heap[at] = walk->heap[child];
    }
    walk->heap[at] = last;
    return which;
}

/* A commit the walk has come to, by a way that says MARK of it. One that is
   not here ends that way when it is only the far end's. Otherwise something
   is lost, and that is said. */
static int
bgit_reach_commit (struct bgit_reach *walk, const unsigned char id[20],
                   int mark)
{
    int is_new;
    /* What came from a promisor is whole, or its far end has the rest. */
    if (walk->pardon && mark == BGIT_REACH_WANTED && bgit_odb_from_promisor (walk->odb, id)) return 0;
    long which = bgit_idset_add (&walk->commits, id, &is_new);
    if (which < 0) return -1;
    unsigned char *marks = &walk->commits.marks[which];
    if (is_new) {
        const bgit_commit_facts *facts = bgit_commit_get (walk->odb, id);
        char hex[41];
        bgit_sha_to_hex (id, hex);
        *marks = (unsigned char) mark;
        if (facts && mark != BGIT_REACH_WANTED &&
            !bgit_reach_true_commit (walk->odb, hex))
            facts = NULL;
        if (!facts) {
            *marks = BGIT_REACH_LEFT_OUT | BGIT_REACH_TAKEN |
                     (mark == BGIT_REACH_WANTED ? BGIT_REACH_ABSENT : 0);
            return mark == BGIT_REACH_WANTED
                   ? bgit_reach_missing (walk, id, "commit object") : 0;
        }
        if (mark == BGIT_REACH_WANTED) walk->n_wanted++;
        return bgit_reach_wait (walk, (size_t) which, facts->date);
    }
    if (mark == BGIT_REACH_WANTED || (*marks & BGIT_REACH_LEFT_OUT)) return 0;
    /* Taken for wanted until now. When its parents have been followed as
       wanted ones, they have to hear of it too. */
    *marks |= BGIT_REACH_LEFT_OUT;
    if (!(*marks & BGIT_REACH_TAKEN)) {
        walk->n_wanted--;
        return 0;
    }
    if (walk->n_again == walk->cap_again) {
        size_t next = walk->cap_again ? walk->cap_again * 2 : 64;
        size_t *grown = realloc (walk->again, next * sizeof *grown);
        if (!grown) return -1;
        walk->again = grown;
        walk->cap_again = next;
    }
    walk->again[walk->n_again++] = (size_t) which;
    return 0;
}

/* Whether a history ends with a commit for the side that came to it. Where this
   store itself ends is known to bgit_commit_get. */
static int
bgit_reach_is_end (const struct bgit_reach *walk, const unsigned char id[20],
                   int mark)
{
    const bgit_idset *ends = !walk->cut ? NULL
        : mark == BGIT_REACH_WANTED ? walk->cut->fresh : walk->cut->held;
    return ends && bgit_idset_find (ends, id) >= 0;
}

/* On from a commit to its parents. A commit that a shallow history ends with
   has none here. */
static int
bgit_reach_parents (struct bgit_reach *walk, size_t which)
{
    int mark = walk->commits.marks[which] & BGIT_REACH_LEFT_OUT
               ? BGIT_REACH_LEFT_OUT : BGIT_REACH_WANTED;
    if (bgit_reach_is_end (walk, walk->commits.ids[which], mark)) return 0;
    for (int i = 0; ; i++) {
        unsigned char parent[20];
        /* Asked for anew each time: reading a parent moves what is kept. */
        const bgit_commit_facts *facts =
            bgit_commit_get (walk->odb, walk->commits.ids[which]);
        if (!facts || i >= facts->n_parents) return 0;
        memcpy (parent, facts->parents[i], 20);
        if (bgit_reach_commit (walk, parent, mark) < 0) return -1;
    }
}

/* Everything in a tree. With OUT it is named; without, it is remembered as
   something the far end has. AT is how much of the path is in place, DEPTH how
   many trees this one stands in. Where a filter goes by depth, what was met too far
   down is looked at again when it turns up higher. */
enum { BGIT_REACH_NAMED = 128 };         /* a mark of THINGS; below it, 2 + how deep */

static int
bgit_reach_again (struct bgit_reach *walk, long which, int is_new, int depth)
{
    unsigned char *mark = &walk->things.marks[which];
    int seen = *mark & (BGIT_REACH_NAMED - 1), now = depth < 125 ? depth + 2 : 127;
    if (is_new || (walk->filter && (walk->filter->by_depth || seen == 127) && seen > now)) {
        *mark = (unsigned char) ((*mark & BGIT_REACH_NAMED) | now);
        return 1;
    }
    return 0;
}

static int
bgit_reach_tree (struct bgit_reach *walk, const unsigned char id[20],
                 size_t at, int depth, int out)
{
    int is_new;
    long which = bgit_idset_add (&walk->things, id, &is_new);
    if (which < 0) return -1;
    if (out ? !bgit_reach_again (walk, which, is_new, depth) : !is_new) return 0;
    if (depth > BGIT_REACH_DEPTH) return -1;
    if (walk->pardon && out && bgit_odb_from_promisor (walk->odb, id)) return 0;
    walk->path[at] = '\0';
    /* A tree that was asked for by its name comes whatever the filter says. */
    int left_out = out == 1 && bgit_filter_out (walk->odb, walk->filter, id, BGIT_TREE,
                                                (unsigned long) depth);
    if (out && !left_out && !(walk->things.marks[which] & BGIT_REACH_NAMED)) {
        walk->things.marks[which] |= BGIT_REACH_NAMED;
        if (bgit_reach_out (walk, id, bgit_name_hash (walk->path)) < 0) return -1;
    }
    if (out && walk->filter && walk->filter->by_depth && (unsigned long) (depth + 1) >= walk->filter->depth)
        return 0;                /* all below is too deep */
    char hex[41];
    enum bgit_type type = BGIT_UNKNOWN;
    unsigned char *data = NULL;
    bgit_tree_scan scan;
    memset (&scan, 0, sizeof scan);
    bgit_sha_to_hex (id, hex);
    if (bgit_odb_read (walk->odb, hex, &type, &data, &scan.len) < 0 ||
        type != BGIT_TREE ||
        (!out && !bgit_reach_true (hex, type, data, scan.len))) {
        free (data);
        return out ? bgit_reach_missing (walk, id, "tree object") : 0;
    }
    scan.data = data;
    scan.any_name = 1;           /* nothing is written under these names */
    if (at && at + 1 < sizeof walk->path) walk->path[at++] = '/';
    int rc = 0, got = 0;
    while (!rc && (got = bgit_tree_next (&scan)) == 1) {
        /* The kind is what counts of a mode; some old trees have odd rights
           beside it, which git takes. */
        uint32_t kind = scan.mode & 0170000;
        if (kind == 0160000) continue;         /* another repository's */
        size_t room = sizeof walk->path - 1 - at;
        size_t take = scan.name_len < room ? scan.name_len : room;
        memcpy (walk->path + at, scan.name, take);
        if (kind == 0040000)
            rc = bgit_reach_tree (walk, scan.sha, at + take, depth + 1, out ? 1 : 0);
        else {
            long leaf_at = bgit_idset_add (&walk->things, scan.sha, &is_new);
            if (leaf_at < 0) rc = -1;
            walk->path[at + take] = '\0';
            if (!rc && out) {
                is_new = bgit_reach_again (walk, leaf_at, is_new, depth + 1) &&
                         !(walk->things.marks[leaf_at] & BGIT_REACH_NAMED) &&
                         !bgit_filter_out (walk->odb, walk->filter, scan.sha, BGIT_BLOB,
                                           (unsigned long) depth + 1);
                if (is_new) walk->things.marks[leaf_at] |= BGIT_REACH_NAMED;
            }
            /* A caller that asks for what is missing hears of files too; for
               the others whoever reads them does. */
            if (!rc && is_new && out && walk->missing) {
                char leaf[41];
                bgit_sha_to_hex (scan.sha, leaf);
                if (!bgit_odb_has (walk->odb, leaf) &&
                    (bgit_odb_still || !bgit_odb_promised (walk->odb, scan.sha)))
                    rc = bgit_reach_missing (walk, scan.sha, "object");
            }
            if (!rc && is_new && out)
                rc = bgit_reach_out (walk, scan.sha,
                                     bgit_name_hash (walk->path));
        }
    }
    free (data);
    if (got < 0 && out) return bgit_reach_missing (walk, id, "tree object");
    return rc;
}

/* A place to start from, or one to stop at: a commit, a tree or a blob, or a
   tag of any of them. A tree or blob to be sent is left for a second time,
   LATE, since a commit that has it also says what it is called. */
static int
bgit_reach_start (struct bgit_reach *walk, const char *start, int mark,
                  int late)
{
    unsigned char id[20];
    int out = mark == BGIT_REACH_WANTED;
    char hex[41];
    if (!start || bgit_hex_to_sha (start, id) < 0) return 0;
    for (;;) {
        int is_new = 0;
        bgit_sha_to_hex (id, hex);
        if (walk->pardon && out && bgit_odb_from_promisor (walk->odb, id)) return 0;
        long known = late ? bgit_idset_find (&walk->things, id) : -1;
        /* What a filter left out below a commit is still asked for here. */
        if (known >= 0 && walk->filter && !(walk->things.marks[known] & BGIT_REACH_NAMED) &&
            walk->things.marks[known])
            walk->things.marks[known] = 127;
        else if (known >= 0) {
            /* A tree is gone into again: from here less of it is too deep. */
            int is = bgit_odb_type (walk->odb, id);
            if (is != BGIT_TAG && !(is == BGIT_TREE && walk->filter && walk->filter->by_depth)) return 0;
            known = -1;
        }
        int type = bgit_odb_type (walk->odb, id);
        if (type < 0) {
            return out ? bgit_reach_missing (walk, id, "object") : 0;
        }
        if (type == BGIT_COMMIT) return bgit_reach_commit (walk, id, mark);
        if (type != BGIT_TAG && out && !late) return 0;
        /* What it holds is counted from there. */
        if (type == BGIT_TREE) return bgit_reach_tree (walk, id, 0, out ? -1 : 0, out ? 2 : 0);
        long which = bgit_idset_add (&walk->things, id, &is_new);
        if (which < 0) return -1;
        if (out && (is_new || known >= 0)) {
            walk->things.marks[which] = BGIT_REACH_NAMED | 1;
            if (bgit_reach_out (walk, id, 0) < 0) return -1;
        }
        if (type != BGIT_TAG) return 0;
        enum bgit_type read_type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_odb_read (walk->odb, hex, &read_type, &data, &len) < 0 ||
            (!out && !bgit_reach_true (hex, read_type, data, len))) {
            free (data);
            return out ? bgit_reach_missing (walk, id, "object") : 0;
        }
        int on = len >= 47 && !memcmp (data, "object ", 7);
        if (on) {
            memcpy (hex, data + 7, 40);
            hex[40] = '\0';
            on = bgit_hex_to_sha (hex, id) == 0;
        }
        free (data);
        if (!on) return 0;
    }
}

/* An end of the far end's history that is none any more: what lies behind it is
   wanted, while the commit itself is there. */
static int
bgit_reach_open (struct bgit_reach *walk, const unsigned char id[20])
{
    for (int i = 0; ; i++) {
        unsigned char parent[20];
        const bgit_commit_facts *facts = bgit_commit_get (walk->odb, id);
        if (!facts || i >= facts->n_parents) return 0;
        memcpy (parent, facts->parents[i], 20);
        if (bgit_reach_commit (walk, parent, BGIT_REACH_WANTED) < 0) return -1;
    }
}

/* The tree of a commit the far end has, with all it holds. */
static int
bgit_reach_edge (struct bgit_reach *walk, const unsigned char id[20])
{
    unsigned char tree[20];
    const bgit_commit_facts *facts = bgit_commit_get (walk->odb, id);
    if (!facts || !facts->has_tree) return 0;
    memcpy (tree, facts->tree, 20);
    return bgit_reach_tree (walk, tree, 0, 0, 0);
}

/* How many commits of the far end are looked at after the last one that is
   wanted. Dates can be wrong: a commit with an old one, whose turn comes late,
   may turn out to have all of what was taken for wanted. */
#define BGIT_REACH_MORE 64

/* Go through the commits of both sides. TAKEN gets the places of those that
   were wanted when their turn came, the newest first; some may turn out to be
   left out later. */
static int
bgit_reach_history (struct bgit_reach *walk, const char *const *roots,
                    size_t n_roots, const char *const *stop, size_t n_stop,
                    size_t **taken, size_t *n_taken)
{
    size_t cap_taken = 0;
    int rc = 0;
    for (size_t i = 0; !rc && i < n_stop; i++)
        rc = bgit_reach_start (walk, stop[i], BGIT_REACH_LEFT_OUT, 0);
    for (size_t i = 0; !rc && i < n_roots; i++)
        rc = bgit_reach_start (walk, roots[i], BGIT_REACH_WANTED, 0);
    const bgit_idset *opened = walk->cut ? walk->cut->opened : NULL;
    for (size_t i = 0; !rc && opened && i < opened->n; i++)
        rc = bgit_reach_open (walk, opened->ids[i]);

    /* Newest first, and only as long as one that is wanted waits, and a few
       more: from there on both histories are the far end's. */
    int more = BGIT_REACH_MORE;
    while (!rc && walk->n_heap && (walk->n_wanted || more-- > 0)) {
        size_t which = bgit_reach_newest (walk);
        unsigned char *marks = &walk->commits.marks[which];
        *marks |= BGIT_REACH_TAKEN;
        if (!(*marks & BGIT_REACH_LEFT_OUT)) {
            walk->n_wanted--;
            if (*n_taken == cap_taken) {
                size_t next = cap_taken ? cap_taken * 2 : 256;
                size_t *grown = realloc (*taken, next * sizeof *grown);
                if (!grown) { rc = -1; break; }
                *taken = grown;
                cap_taken = next;
            }
            (*taken)[(*n_taken)++] = which;
        }
        rc = bgit_reach_parents (walk, which);
        while (!rc && walk->n_again)
            rc = bgit_reach_parents (walk, walk->again[--walk->n_again]);
    }
    return rc;
}

/* Whether a root names the commit ID, by itself or as a tag of it. */
static int
bgit_reach_is_root (const unsigned char id[20], const char *const *roots, size_t n_roots)
{
    char hex[41];
    bgit_sha_to_hex (id, hex);
    for (size_t i = 0; i < n_roots; i++)
        if (roots[i] && !strcmp (roots[i], hex)) return 1;
    return 0;
}

static int
bgit_reachable_with (bgit_odb *odb, const char *const *roots, size_t n_roots,
                    const char *const *stop, size_t n_stop,
                    const struct bgit_cut *cut, char (**ids)[41],
                    uint32_t **names, size_t *n_ids, char missing[41], int pardon)
{
    struct bgit_reach *walk = calloc (1, sizeof *walk);
    int still = bgit_odb_still;
    if (pardon || odb->far) bgit_odb_still = 1;
    size_t *taken = NULL, n_taken = 0;
    int rc = walk ? 0 : -1;
    *ids = NULL;
    *n_ids = 0;
    if (names) *names = NULL;
    if (walk) {
        walk->odb = odb;
        walk->cut = cut;
        walk->missing = missing;
        walk->pardon = pardon;
        walk->filter = cut ? cut->filter : NULL;
        if (missing) *missing = '\0';
    }
    if (!rc) rc = bgit_reach_history (walk, roots, n_roots, stop, n_stop, &taken,
                                      &n_taken);

    /* What stands at the edge is there already with all it holds, so its
       trees are gone through first; what is missing of it is not worth fetching. */
    int fetching = bgit_odb_still;
    bgit_odb_still = 1;
    for (size_t i = 0; !rc && i < n_taken; i++) {
        if (walk->commits.marks[taken[i]] & BGIT_REACH_LEFT_OUT) continue;
        for (int k = 0; !rc; k++) {
            unsigned char parent[20];
            const bgit_commit_facts *facts =
                bgit_commit_get (odb, walk->commits.ids[taken[i]]);
            if (!facts || k >= facts->n_parents) break;
            memcpy (parent, facts->parents[k], 20);
            long at = bgit_idset_find (&walk->commits, parent);
            if (at < 0 || !(walk->commits.marks[at] & BGIT_REACH_LEFT_OUT))
                continue;
            rc = bgit_reach_edge (walk, parent);
        }
    }
    for (size_t i = 0; !rc && cut && cut->opened && i < cut->opened->n; i++)
        rc = bgit_reach_edge (walk, cut->opened->ids[i]);
    bgit_odb_still = fetching;

    /* The commits, then what they hold, and last what a root named that no
       commit has. */
    for (size_t i = 0; !rc && i < n_taken; i++)
        if (!(walk->commits.marks[taken[i]] & BGIT_REACH_LEFT_OUT) &&
            (!walk->filter || !(walk->filter->kinds & 1u << BGIT_COMMIT) ||
             bgit_reach_is_root (walk->commits.ids[taken[i]], roots, n_roots)))
            rc = bgit_reach_out (walk, walk->commits.ids[taken[i]], 0);
    for (size_t i = 0; !rc && i < n_taken; i++) {
        if (walk->commits.marks[taken[i]] & BGIT_REACH_LEFT_OUT) continue;
        const bgit_commit_facts *facts =
            bgit_commit_get (odb, walk->commits.ids[taken[i]]);
        unsigned char tree[20];
        if (!facts || !facts->has_tree) {
            rc = bgit_reach_missing (walk, walk->commits.ids[taken[i]],
                                     "commit object");
            continue;
        }
        memcpy (tree, facts->tree, 20);
        rc = bgit_reach_tree (walk, tree, 0, 0, 1);
    }
    for (size_t i = 0; !rc && i < n_roots; i++)
        rc = bgit_reach_start (walk, roots[i], BGIT_REACH_WANTED, 1);

    free (taken);
    bgit_odb_still = still;
    if (walk) {
        if (!rc) {
            *ids = walk->ids;
            *n_ids = walk->n;
            if (names) *names = walk->names;
            else free (walk->names);
        } else {
            free (walk->ids);
            free (walk->names);
            if (!walk->said) {
                fflush (stdout);
                fprintf (stderr, "fatal: cannot list what is to be sent\n");
            }
        }
        bgit_idset_release (&walk->commits);
        bgit_idset_release (&walk->things);
        free (walk->heap);
        free (walk->again);
        free (walk);
    }
    return rc;
}

int
bgit_reachable_cut (bgit_odb *odb, const char *const *roots, size_t n_roots,
                    const char *const *stop, size_t n_stop,
                    const struct bgit_cut *cut, char (**ids)[41],
                    uint32_t **names, size_t *n_ids, char missing[41])
{
    return bgit_reachable_with (odb, roots, n_roots, stop, n_stop, cut, ids, names, n_ids, missing, 0);
}

int
bgit_commits_left_out (bgit_odb *odb, const char *const *roots, size_t n_roots,
                       const char *const *stop, size_t n_stop, bgit_idset *out)
{
    struct bgit_reach *walk = calloc (1, sizeof *walk);
    size_t *taken = NULL, n_taken = 0;
    char missing[41] = "";
    if (!walk) return -1;
    walk->odb = odb;
    walk->missing = missing;            /* what is not here ends a way */
    int rc = bgit_reach_history (walk, roots, n_roots, stop, n_stop, &taken,
                                 &n_taken);
    for (size_t i = 0; !rc && i < walk->commits.n; i++)
        /* A wanted one that is not here was not left out: whoever walks on to it
           has to say so. */
        if ((walk->commits.marks[i] & (BGIT_REACH_LEFT_OUT | BGIT_REACH_ABSENT)) ==
                BGIT_REACH_LEFT_OUT &&
            bgit_idset_add (out, walk->commits.ids[i], NULL) < 0)
            rc = -1;
    free (taken);
    bgit_idset_release (&walk->commits);
    bgit_idset_release (&walk->things);
    free (walk->heap);
    free (walk->again);
    free (walk);
    return rc;
}

int
bgit_reachable_objects (bgit_odb *odb, const char *const *roots, size_t n_roots,
                        const char *const *stop, size_t n_stop,
                        char (**ids)[41], uint32_t **names, size_t *n_ids,
                        char missing[41])
{
    return bgit_reachable_cut (odb, roots, n_roots, stop, n_stop, NULL, ids,
                               names, n_ids, missing);
}

int
bgit_connected (bgit_odb *odb, const char *const *roots, size_t n_roots,
                const char *const *stop, size_t n_stop,
                const struct bgit_cut *cut, char missing[41])
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    if (bgit_reachable_with (odb, roots, n_roots, stop, n_stop, cut, &ids, NULL,
                             &n, missing, bgit_odb_partial (odb)) < 0)
        return -1;
    free (ids);
    return !*missing;
}

/* One file of a store into another. 1 is a file that is no longer there. */
static int
bgit_link_file (const char *from, const char *to, int copy)
{
    if (!copy && (link (from, to) == 0 || errno == EEXIST)) return 0;
    if (access (from, F_OK) < 0 && errno == ENOENT) return 1;
    /* Another file system, or a file whose owner is somebody else. */
    int in = open (from, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), rc = -1;
    int out = in < 0 ? -1 : open (to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                                  0444);
    if (out >= 0) {
        char block[65536];
        ssize_t got = 0;
        rc = 0;
        while (!rc && (got = read (in, block, sizeof block)) != 0) {
            if (got < 0) {
                if (errno != EINTR) rc = -1;
                continue;
            }
            for (ssize_t at = 0; at < got && !rc;) {
                ssize_t put = write (out, block + at, (size_t) (got - at));
                if (put > 0) at += put;
                else if (put == 0 || errno != EINTR) rc = -1;
            }
        }
        if (close (out) < 0) rc = -1;
        if (!rc) bgit_share (to);
    } else if (in >= 0 && errno == EEXIST) rc = 0;
    int problem = errno;
    if (in >= 0) close (in);
    errno = problem;
    if (rc < 0) {
        fflush (stdout);
        fprintf (stderr, "fatal: failed to copy file to '%s': %s\n", to,
                 strerror (problem));
    }
    return rc;
}

/* Whether a name in the pack directory is part of a pack to be taken. Most are
   called pack-<checksum>, but git reads one of any name. */
static int
bgit_link_wants (const char *name)
{
    static const char *const ends[] = { ".pack", ".idx", ".rev", ".keep",
                                        ".bitmap", ".promisor", ".mtimes" };
    const char *dot = strrchr (name, '.');
    if (!dot || dot == name || *name == '.' || !strncmp (name, "tmp_", 4))
        return 0;
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++)
        if (!strcmp (dot, ends[i])) return 1;
    return 0;
}

/* Go through one directory of a store, objects/xx or objects/pack. Without
   INTO its files are looked at: 1 when all are what they should be, 0 when one
   is not. With INTO they are put there; 0 is then for one that has gone in the
   meantime. -1 is a failure. */
static int
bgit_link_directory (const char *objects, const char *name, const char *into, int copy)
{
    char path[4096], to[4096];
    int packs = !strcmp (name, "pack"), rc = 1;
    if (snprintf (path, sizeof path, "%s/%s", objects, name) >= (int) sizeof path)
        return 0;
    DIR *dir = opendir (path);
    if (!dir) return errno == ENOENT;
    if (into && (snprintf (to, sizeof to, "%s/%s", into, name) >= (int) sizeof to ||
                 (bgit_mkdir (to) < 0 && errno != EEXIST))) {
        closedir (dir);
        return -1;
    }
    for (struct dirent *entry; rc == 1 && (entry = bgit_readdir (dir));) {
        const char *file = entry->d_name;
        struct stat st;
        if (packs ? !bgit_link_wants (file)
                  : strlen (file) != 38 || !bgit_all_hex (file))
            continue;
        if (snprintf (path, sizeof path, "%s/%s/%s", objects, name, file) >=
            (int) sizeof path) { rc = into ? -1 : 0; break; }
        if (into) {
            int put = -1;
            if (snprintf (to, sizeof to, "%s/%s/%s", into, name, file) <
                (int) sizeof to)
                put = bgit_link_file (path, to, copy);
            if (put) rc = put < 0 ? -1 : 0;
            continue;
        }
        if (lstat (path, &st) < 0 || !S_ISREG (st.st_mode)) { rc = 0; break; }
        if (packs) continue;                   /* checked as a whole */
        char hex[41], real[41];
        unsigned char *data = NULL, digest[20];
        size_t len = 0;
        snprintf (hex, sizeof hex, "%s%s", name, file);
        if (bgit_read_loose_at (objects, hex, &data, &len) < 0) rc = 0;
        else if (bgit_sha1 (data, len, digest) < 0) rc = 0;
        else {
            bgit_sha_to_hex (digest, real);
            if (strcmp (hex, real)) rc = 0;
        }
        free (data);
    }
    closedir (dir);
    return rc;
}

static int
bgit_link_store (const char *objects, const char *into, int copy)
{
    int rc = bgit_link_directory (objects, "pack", into, copy);
    for (int i = 0; rc == 1 && i < 256; i++) {
        char name[3];
        snprintf (name, sizeof name, "%02x", i);
        rc = bgit_link_directory (objects, name, into, copy);
    }
    return rc;
}

int
bgit_link_objects (bgit_odb *from, const char *into, const char *const *roots,
                   size_t n_roots, int copy)
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    int rc = bgit_odb_packs_sound (from);
    for (size_t i = 0; rc == 1 && i < from->n_object_dirs; i++)
        rc = bgit_link_store (from->object_dirs[i], NULL, copy);
    for (size_t i = 0; rc == 1 && i < n_roots; i++)
        rc = bgit_odb_has (from, roots[i]);
    if (rc != 1) return 0;
    /* Whole files are not yet a whole history. That of a partial clone goes on at
       its far end. */
    char missing[41];
    if (bgit_odb_partial (from)) rc = bgit_connected (from, roots, n_roots, NULL, 0, NULL, missing);
    else if (bgit_reachable_objects (from, roots, n_roots, NULL, 0, &ids, NULL,
                                &n, NULL) < 0)
        return -1;
    for (size_t i = 0; rc == 1 && i < n; i++) rc = bgit_odb_has (from, ids[i]);
    for (size_t i = 0; rc == 1 && i < from->n_object_dirs; i++)
        rc = bgit_link_store (from->object_dirs[i], into, copy);
    /* A gc over there can have moved things while they were being linked, out
       of a folder not read yet into one that was. So what came is looked at. */
    if (rc == 1) {
        bgit_odb here;
        char *dir = strdup (into);
        memset (&here, 0, sizeof here);
        here.object_dirs = dir ? &dir : NULL;
        here.n_object_dirs = dir ? 1 : 0;
        here.quiet = 1;
        for (size_t i = 0; rc == 1 && i < n; i++) rc = bgit_odb_has (&here, ids[i]);
        here.object_dirs = NULL;
        here.n_object_dirs = 0;
        bgit_odb_release (&here);
        free (dir);
    }
    free (ids);
    return rc;
}

/* ---- how far down a shallow history goes --------------------------------- */

enum { PLAN_SEEN = 1, PLAN_THEIRS = 2, PLAN_WITHIN = 4, PLAN_NOT = 8,
       PLAN_TAKEN = 16 };

struct bgit_planning {
    bgit_odb *odb;
    bgit_idset known;            /* with the flags above as marks */
    bgit_idset within;           /* the commits looked at, in the order found */
};

static int
bgit_plan_flags (struct bgit_planning *plan, const unsigned char id[20], int add)
{
    long which = bgit_idset_add (&plan->known, id, NULL);
    if (which < 0) return -1;
    int before = plan->known.marks[which];
    plan->known.marks[which] |= (unsigned char) add;
    return before;
}

static int
bgit_ids_put (bgit_idset *ids, const unsigned char id[20])
{
    return bgit_idset_add (ids, id, NULL) < 0 ? -1 : 0;
}

/* The commits ROOTS stand for, tags followed, each once. */
static int
bgit_plan_roots (struct bgit_planning *plan, const char *const *roots, size_t n_roots,
                 bgit_idset *out)
{
    for (size_t i = 0; i < n_roots; i++) {
        unsigned char id[20];
        char commit[41];
        if (roots[i] && bgit_peel_to_type (plan->odb, roots[i], BGIT_COMMIT, commit) == 0 &&
            bgit_hex_to_sha (commit, id) == 0 && bgit_ids_put (out, id) < 0)
            return -1;
    }
    return 0;
}

/* Go down from FROM level by level, LAST levels or all of them when that is
   0. MARK is put on every commit that is not the last on its way; the last
   ones, and those this repository ends with, go to ENDS. With HOW, a commit it
   leaves out is not gone to. */
static int
bgit_plan_down (struct bgit_planning *plan, const bgit_idset *from, long last, int mark,
                const struct bgit_deepen *how, bgit_idset *ends)
{
    const bgit_idset *own = bgit_odb_ends (plan->odb);
    bgit_idset now, next;
    int rc = 0;
    memset (&now, 0, sizeof now);
    for (size_t i = 0; !rc && i < from->n; i++) {
        int before = bgit_plan_flags (plan, from->ids[i], PLAN_SEEN);
        rc = before < 0 ? -1 : before & PLAN_SEEN ? 0 : bgit_ids_put (&now, from->ids[i]);
    }
    for (long level = 1; !rc && now.n; level++) {
        memset (&next, 0, sizeof next);
        for (size_t i = 0; !rc && i < now.n; i++) {
            const unsigned char *id = now.ids[i];
            /* Nothing below asks for another commit while this one is used. */
            const bgit_commit_facts *facts = bgit_commit_get (plan->odb, id);
            int flags = bgit_plan_flags (plan, id, 0);
            if (flags < 0) rc = -1;
            if (rc || !facts ||
                (how && (flags & PLAN_NOT || (how->by_date && facts->date < how->since))))
                continue;
            if (bgit_ids_put (&plan->within, id) < 0 ||
                bgit_plan_flags (plan, id, how ? PLAN_TAKEN : 0) < 0)
                rc = -1;
            else if ((last && level >= last) || bgit_idset_find (own, id) >= 0)
                rc = ends ? bgit_ids_put (ends, id) : 0;
            else if (bgit_plan_flags (plan, id, mark) < 0) rc = -1;
            else
                for (int k = 0; !rc && k < facts->n_parents; k++) {
                    int before = bgit_plan_flags (plan, facts->parents[k], PLAN_SEEN);
                    rc = before < 0 ? -1 : before & PLAN_SEEN ? 0
                       : bgit_ids_put (&next, facts->parents[k]);
                }
        }
        bgit_idset_release (&now);
        now = next;
    }
    bgit_idset_release (&now);
    return rc;
}

static void
bgit_plan_forget (struct bgit_planning *plan, int flags)
{
    for (size_t i = 0; i < plan->known.n; i++) plan->known.marks[i] &= (unsigned char) ~flags;
    bgit_idset_release (&plan->within);
}

/* The commits that are left when some are not wanted, and of those the ones with
   a parent that is not: these are the ends. */
static int
bgit_plan_select (struct bgit_planning *plan, const bgit_idset *roots,
                  const struct bgit_deepen *how, bgit_idset *ends)
{
    int rc = 0;
    if (how->n_nots) {
        bgit_idset from, last;
        memset (&from, 0, sizeof from);
        memset (&last, 0, sizeof last);
        rc = bgit_plan_roots (plan, how->nots, how->n_nots, &from);
        if (!rc) rc = bgit_plan_down (plan, &from, 0, PLAN_NOT, NULL, &last);
        for (size_t i = 0; !rc && i < last.n; i++)
            if (bgit_plan_flags (plan, last.ids[i], PLAN_NOT) < 0) rc = -1;
        bgit_idset_release (&from);
        bgit_idset_release (&last);
        bgit_plan_forget (plan, PLAN_SEEN);
    }
    if (!rc) rc = bgit_plan_down (plan, roots, 0, PLAN_WITHIN, how, ends);
    for (size_t i = 0; !rc && i < plan->within.n; i++) {
        const unsigned char *id = plan->within.ids[i];
        const bgit_commit_facts *facts = bgit_commit_get (plan->odb, id);
        int cut = 0, flags = bgit_plan_flags (plan, id, 0);
        if (flags < 0) rc = -1;
        for (int k = 0; !rc && facts && flags & PLAN_WITHIN && !cut && k < facts->n_parents; k++) {
            int its = bgit_plan_flags (plan, facts->parents[k], 0);
            if (its < 0) rc = -1;
            cut = !(its & PLAN_TAKEN);
        }
        if (!rc && cut) rc = bgit_ids_put (ends, id);
    }
    return rc;
}

int
bgit_shallow_plan (bgit_odb *odb, const char *const *wants, size_t n_wants,
                   const char *const *theirs, size_t n_theirs, const struct bgit_deepen *how,
                   struct bgit_shallow *out)
{
    struct bgit_planning plan;
    bgit_idset roots, ends, from;
    int own = bgit_odb_ends (odb)->n > 0, none = 0;
    int whole = how && how->depth == BGIT_DEPTH_ALL;
    int all = whole && !how->relative && !own;
    memset (&plan, 0, sizeof plan);
    memset (&roots, 0, sizeof roots);
    memset (&ends, 0, sizeof ends);
    memset (&from, 0, sizeof from);
    memset (out, 0, sizeof *out);
    plan.odb = odb;
    int rc = bgit_plan_roots (&plan, theirs, n_theirs, &out->held);
    for (size_t i = 0; !rc && i < out->held.n; i++)
        if (bgit_plan_flags (&plan, out->held.ids[i], PLAN_THEIRS) < 0) rc = -1;
    if (!rc) rc = bgit_plan_roots (&plan, wants, n_wants, &roots);
    if (!rc && how && (how->by_date || how->n_nots)) {
        rc = bgit_plan_select (&plan, &roots, how, &ends);
        none = !rc && !plan.within.n;
    } else if (!rc && how && how->relative) {
        /* Counted from where theirs ends, also on branches that are not wanted
           now, as far as something that may be seen leads there. */
        rc = bgit_plan_roots (&plan, how->tips, how->n_tips, &roots);
        if (!rc) rc = bgit_plan_down (&plan, &roots, 0, 0, NULL, NULL);
        for (size_t i = 0; !rc && i < plan.within.n; i++) {
            int flags = bgit_plan_flags (&plan, plan.within.ids[i], 0);
            if (flags < 0 || (flags & PLAN_THEIRS && bgit_ids_put (&from, plan.within.ids[i]) < 0))
                rc = -1;
        }
        bgit_plan_forget (&plan, PLAN_SEEN);
        if (!rc)
            rc = bgit_plan_down (&plan, &from, whole ? 0 : how->depth + 1L, PLAN_WITHIN, NULL, &ends);
    } else if (!rc && !all && (how || own))
        rc = bgit_plan_down (&plan, &roots, !how || whole ? 0 : how->depth, PLAN_WITHIN, NULL, &ends);

    /* Tell what they do not know, and open what goes on now. */
    for (size_t i = 0; !rc && i < ends.n; i++)
        if (bgit_idset_find (&out->held, ends.ids[i]) < 0) rc = bgit_ids_put (&out->ends, ends.ids[i]);
    for (size_t i = 0; !rc && i < out->held.n; i++) {
        const unsigned char *id = out->held.ids[i];
        int flags = bgit_plan_flags (&plan, id, 0);
        if (flags < 0) rc = -1;
        else if (how && (all || flags & PLAN_WITHIN) && bgit_idset_find (&ends, id) < 0)
            rc = bgit_ids_put (&out->opened, id);
        else rc = bgit_ids_put (&out->fresh, id);
    }
    for (size_t i = 0; !rc && i < ends.n; i++) rc = bgit_ids_put (&out->fresh, ends.ids[i]);
    bgit_idset_release (&plan.known);
    bgit_idset_release (&plan.within);
    bgit_idset_release (&roots);
    bgit_idset_release (&ends);
    bgit_idset_release (&from);
    return rc ? rc : none;
}

void
bgit_shallow_release (struct bgit_shallow *plan)
{
    bgit_idset_release (&plan->held);
    bgit_idset_release (&plan->fresh);
    bgit_idset_release (&plan->ends);
    bgit_idset_release (&plan->opened);
}
