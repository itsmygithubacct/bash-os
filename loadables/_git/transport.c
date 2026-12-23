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
#include "odb.h"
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
    char *missing;               /* where to name what is not here, or NULL */
    int said;                    /* what is wrong has been said */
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

/* On from a commit to its parents. A commit that a shallow history ends with
   has none here. */
static int
bgit_reach_parents (struct bgit_reach *walk, size_t which)
{
    int mark = walk->commits.marks[which] & BGIT_REACH_LEFT_OUT
               ? BGIT_REACH_LEFT_OUT : BGIT_REACH_WANTED;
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
   many trees this one stands in. */
static int
bgit_reach_tree (struct bgit_reach *walk, const unsigned char id[20],
                 size_t at, int depth, int out)
{
    int is_new;
    long which = bgit_idset_add (&walk->things, id, &is_new);
    if (which < 0) return -1;
    if (!is_new) return 0;
    if (depth > BGIT_REACH_DEPTH) return -1;
    walk->path[at] = '\0';
    if (out && bgit_reach_out (walk, id, bgit_name_hash (walk->path)) < 0)
        return -1;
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
            rc = bgit_reach_tree (walk, scan.sha, at + take, depth + 1, out);
        else {
            if (bgit_idset_add (&walk->things, scan.sha, &is_new) < 0) rc = -1;
            walk->path[at + take] = '\0';
            /* A caller that asks for what is missing hears of files too; for
               the others whoever reads them does. */
            if (!rc && is_new && out && walk->missing) {
                char leaf[41];
                bgit_sha_to_hex (scan.sha, leaf);
                if (!bgit_odb_has (walk->odb, leaf))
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
        if (late && bgit_idset_find (&walk->things, id) >= 0 &&
            bgit_odb_type (walk->odb, id) != BGIT_TAG)
            return 0;
        int type = bgit_odb_type (walk->odb, id);
        if (type < 0) {
            return out ? bgit_reach_missing (walk, id, "object") : 0;
        }
        if (type == BGIT_COMMIT) return bgit_reach_commit (walk, id, mark);
        if (type != BGIT_TAG && out && !late) return 0;
        if (type == BGIT_TREE) return bgit_reach_tree (walk, id, 0, 0, out);
        if (bgit_idset_add (&walk->things, id, &is_new) < 0 ||
            (is_new && out && bgit_reach_out (walk, id, 0) < 0))
            return -1;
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

int
bgit_reachable_objects (bgit_odb *odb, const char *const *roots, size_t n_roots,
                        const char *const *stop, size_t n_stop,
                        char (**ids)[41], uint32_t **names, size_t *n_ids,
                        char missing[41])
{
    struct bgit_reach *walk = calloc (1, sizeof *walk);
    size_t *taken = NULL, n_taken = 0;
    int rc = walk ? 0 : -1;
    *ids = NULL;
    *n_ids = 0;
    if (names) *names = NULL;
    if (walk) {
        walk->odb = odb;
        walk->missing = missing;
        if (missing) *missing = '\0';
    }
    if (!rc) rc = bgit_reach_history (walk, roots, n_roots, stop, n_stop, &taken,
                                      &n_taken);

    /* What stands at the edge is there already with all it holds, so its
       trees are gone through first. */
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
            facts = bgit_commit_get (odb, parent);
            if (!facts || !facts->has_tree) continue;
            unsigned char tree[20];
            memcpy (tree, facts->tree, 20);
            rc = bgit_reach_tree (walk, tree, 0, 0, 0);
        }
    }

    /* The commits, then what they hold, and last what a root named that no
       commit has. */
    for (size_t i = 0; !rc && i < n_taken; i++)
        if (!(walk->commits.marks[taken[i]] & BGIT_REACH_LEFT_OUT))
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
bgit_connected (bgit_odb *odb, const char *const *roots, size_t n_roots,
                const char *const *stop, size_t n_stop, char missing[41])
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    if (bgit_reachable_objects (odb, roots, n_roots, stop, n_stop, &ids, NULL,
                                &n, missing) < 0)
        return -1;
    free (ids);
    return !*missing;
}

/* One file of a store into another. 1 is a file that is no longer there. */
static int
bgit_link_file (const char *from, const char *to)
{
    if (link (from, to) == 0 || errno == EEXIST) return 0;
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
    }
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
bgit_link_directory (const char *objects, const char *name, const char *into)
{
    char path[4096], to[4096];
    int packs = !strcmp (name, "pack"), rc = 1;
    if (snprintf (path, sizeof path, "%s/%s", objects, name) >= (int) sizeof path)
        return 0;
    DIR *dir = opendir (path);
    if (!dir) return errno == ENOENT;
    if (into && (snprintf (to, sizeof to, "%s/%s", into, name) >= (int) sizeof to ||
                 (mkdir (to, 0777) < 0 && errno != EEXIST))) {
        closedir (dir);
        return -1;
    }
    for (struct dirent *entry; rc == 1 && (entry = readdir (dir));) {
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
                put = bgit_link_file (path, to);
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
bgit_link_store (const char *objects, const char *into)
{
    int rc = bgit_link_directory (objects, "pack", into);
    for (int i = 0; rc == 1 && i < 256; i++) {
        char name[3];
        snprintf (name, sizeof name, "%02x", i);
        rc = bgit_link_directory (objects, name, into);
    }
    return rc;
}

int
bgit_link_objects (bgit_odb *from, const char *into, const char *const *roots,
                   size_t n_roots)
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    int rc = bgit_odb_packs_sound (from);
    for (size_t i = 0; rc == 1 && i < from->n_object_dirs; i++)
        rc = bgit_link_store (from->object_dirs[i], NULL);
    for (size_t i = 0; rc == 1 && i < n_roots; i++)
        rc = bgit_odb_has (from, roots[i]);
    if (rc != 1) return 0;
    /* Whole files are not yet a whole history. */
    if (bgit_reachable_objects (from, roots, n_roots, NULL, 0, &ids, NULL,
                                &n, NULL) < 0)
        return -1;
    for (size_t i = 0; rc == 1 && i < n; i++) rc = bgit_odb_has (from, ids[i]);
    for (size_t i = 0; rc == 1 && i < from->n_object_dirs; i++)
        rc = bgit_link_store (from->object_dirs[i], into);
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
