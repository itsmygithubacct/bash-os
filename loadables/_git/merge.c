/* SPDX-License-Identifier: MIT */
/* _git/merge.c — where two histories last agreed. See merge.h.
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

#include "diff.h"
#include "rename.h"
#include "loadables.h"

#include "index.h"
#include "merge.h"
#include "odb.h"
#include "tree.h"
#include "revision.h"
#include "xdiff.h"

#define BGIT_PARENT1 1u
#define BGIT_PARENT2 2u
#define BGIT_STALE   4u
#define BGIT_RESULT  8u

/* What is known about one commit during a walk. */
struct bgit_mark {
    char sha[41];
    unsigned flags;
    long long date;
    int used;
};

/* An open-addressed table of marks, so a big history costs one lookup a
   commit rather than a scan. */
struct bgit_marks {
    struct bgit_mark *slots;
    size_t size, count;
};

static size_t
bgit_mark_hash (const char *sha)
{
    size_t hash = 1469598103934665603ULL % 1000000007ULL;
    for (int i = 0; i < 40 && sha[i]; i++)
        hash = hash * 131 + (unsigned char) sha[i];
    return hash;
}

static int bgit_marks_grow (struct bgit_marks *marks);

static struct bgit_mark *
bgit_marks_at (struct bgit_marks *marks, const char *sha)
{
    if (marks->count * 2 >= marks->size && bgit_marks_grow (marks) < 0)
        return NULL;
    size_t mask = marks->size - 1;
    size_t at = bgit_mark_hash (sha) & mask;
    while (marks->slots[at].used) {
        if (!memcmp (marks->slots[at].sha, sha, 40)) return &marks->slots[at];
        at = (at + 1) & mask;
    }
    marks->slots[at].used = 1;
    memcpy (marks->slots[at].sha, sha, 40);
    marks->slots[at].sha[40] = '\0';
    marks->slots[at].flags = 0;
    marks->slots[at].date = 0;
    marks->count++;
    return &marks->slots[at];
}

static int
bgit_marks_grow (struct bgit_marks *marks)
{
    size_t next = marks->size ? marks->size * 2 : 256;
    struct bgit_mark *slots = calloc (next, sizeof *slots);
    if (!slots) return -1;
    struct bgit_mark *old = marks->slots;
    size_t old_size = marks->size;
    marks->slots = slots;
    marks->size = next;
    marks->count = 0;
    for (size_t i = 0; i < old_size; i++) {
        if (!old[i].used) continue;
        struct bgit_mark *mark = bgit_marks_at (marks, old[i].sha);
        if (!mark) { free (old); return -1; }
        mark->flags = old[i].flags;
        mark->date = old[i].date;
    }
    free (old);
    return 0;
}

static void
bgit_marks_release (struct bgit_marks *marks)
{
    free (marks->slots);
    memset (marks, 0, sizeof *marks);
}

/* The committer date a commit records, which is what orders the walk; 0 when
   it cannot be read. */
static long long
bgit_commit_date (bgit_odb *odb, const char *sha)
{
    unsigned char id[20];
    const bgit_commit_facts *facts = bgit_hex_to_sha (sha, id) < 0 ? NULL : bgit_commit_get (odb, id);
    return facts ? facts->date : 0;
}

/* Commits waiting to be walked: newest first, and among commits of the same
   date the one that arrived first, which is the order git's queue keeps. */
struct bgit_queue {
    struct { char sha[41]; long long date; unsigned long counter; } *items;
    size_t n, cap;
    unsigned long counter;
};

static int
bgit_queue_put (struct bgit_queue *queue, const char *sha, long long date)
{
    if (queue->n == queue->cap) {
        size_t next = queue->cap ? queue->cap * 2 : 64;
        void *grown = realloc (queue->items, next * sizeof *queue->items);
        if (!grown) return -1;
        queue->items = grown;
        queue->cap = next;
    }
    memcpy (queue->items[queue->n].sha, sha, 40);
    queue->items[queue->n].sha[40] = '\0';
    queue->items[queue->n].date = date;
    queue->items[queue->n].counter = queue->counter++;
    queue->n++;
    return 0;
}

static int
bgit_queue_get (struct bgit_queue *queue, char out[41])
{
    if (!queue->n) return -1;
    size_t best = 0;
    for (size_t i = 1; i < queue->n; i++) {
        if (queue->items[i].date > queue->items[best].date ||
            (queue->items[i].date == queue->items[best].date &&
             queue->items[i].counter < queue->items[best].counter))
            best = i;
    }
    memcpy (out, queue->items[best].sha, 41);
    memmove (queue->items + best, queue->items + best + 1,
             (queue->n - best - 1) * sizeof *queue->items);
    queue->n--;
    return 0;
}

/* Is anything left that is not already known to be stale? */
static int
bgit_queue_has_fresh (struct bgit_queue *queue, struct bgit_marks *marks)
{
    for (size_t i = 0; i < queue->n; i++) {
        struct bgit_mark *mark = bgit_marks_at (marks, queue->items[i].sha);
        if (mark && !(mark->flags & BGIT_STALE)) return 1;
    }
    return 0;
}

/* A list of ids, kept in the order they were added. */
struct bgit_ids {
    char (*ids)[41];
    size_t n, cap;
};

static int
bgit_ids_add (struct bgit_ids *list, const char *sha)
{
    if (list->n == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 8;
        void *grown = realloc (list->ids, next * sizeof *list->ids);
        if (!grown) return -1;
        list->ids = grown;
        list->cap = next;
    }
    memcpy (list->ids[list->n], sha, 40);
    list->ids[list->n][40] = '\0';
    list->n++;
    return 0;
}

static void
bgit_paint_gap (bgit_odb *odb, const char *sha)
{
    memcpy (odb->lost, sha, 41);
    fflush (stdout);
    fprintf (stderr, "error: Could not read %s\nerror: could not parse commit %s\n", sha, sha);
}

static size_t bgit_painted;     /* the commits all walks have looked at */

/* Paint down to the common ancestors, as git does: the commits carrying
   both marks, oldest ancestors dropped as stale. What comes out may be wrong
   when a commit on the way cannot be read. Without GAP that is said and is an
   error; else the first such commit behind TWOS goes there and the walk passes
   it by. */
static int
bgit_paint_down (bgit_odb *odb, const char *one, const char *const *twos,
                 int n_twos, struct bgit_ids *result, char *gap)
{
    struct bgit_marks marks;
    struct bgit_queue queue;
    memset (&marks, 0, sizeof marks);
    memset (&queue, 0, sizeof queue);
    int rc = -1;

    struct bgit_mark *mark = bgit_marks_at (&marks, one);
    if (!mark) goto done;
    mark->flags |= BGIT_PARENT1;
    if (bgit_queue_put (&queue, one, bgit_commit_date (odb, one)) < 0) goto done;
    for (int i = 0; i < n_twos; i++) {
        mark = bgit_marks_at (&marks, twos[i]);
        if (!mark) goto done;
        mark->flags |= BGIT_PARENT2;
        if (bgit_queue_put (&queue, twos[i], bgit_commit_date (odb, twos[i])) < 0)
            goto done;
    }

    while (bgit_queue_has_fresh (&queue, &marks)) {
        char current[41];
        if (bgit_queue_get (&queue, current) < 0) break;
        bgit_painted++;
        mark = bgit_marks_at (&marks, current);
        if (!mark) goto done;
        unsigned flags = mark->flags & (BGIT_PARENT1 | BGIT_PARENT2 | BGIT_STALE);
        if (flags == (BGIT_PARENT1 | BGIT_PARENT2)) {
            if (!(mark->flags & BGIT_RESULT)) {
                mark->flags |= BGIT_RESULT;
                if (bgit_ids_add (result, current) < 0) goto done;
            }
            flags |= BGIT_STALE;     /* its ancestors cannot be better */
        }
        char parents[BGIT_MAX_PARENTS][41];
        int count = bgit_commit_parents (odb, current, parents, BGIT_MAX_PARENTS);
        for (int i = 0; i < count; i++) {
            struct bgit_mark *parent = bgit_marks_at (&marks, parents[i]);
            if (!parent) goto done;
            if ((parent->flags & flags) == flags) continue;
            char none[1][41];
            if (bgit_commit_parents (odb, parents[i], none, 1) < 0) {
                if (!gap) {
                    bgit_paint_gap (odb, parents[i]);
                    goto done;
                }
                if (!*gap && flags & BGIT_PARENT2) memcpy (gap, parents[i], 41);
            }
            parent->flags |= flags;
            if (bgit_queue_put (&queue, parents[i],
                                bgit_commit_date (odb, parents[i])) < 0)
                goto done;
        }
    }
    rc = 0;
done:
    bgit_marks_release (&marks);
    free (queue.items);
    return rc;
}

static int
bgit_reaches (bgit_odb *odb, const char *ancestor, const char *commit, int whole)
{
    if (!memcmp (ancestor, commit, 40)) return 1;
    struct bgit_ids bases;
    memset (&bases, 0, sizeof bases);
    const char *twos[1] = { commit };
    char gap[41] = "";
    if (bgit_paint_down (odb, ancestor, twos, 1, &bases, whole ? NULL : gap) < 0) {
        free (bases.ids);
        return -1;
    }
    int found = 0;
    for (size_t i = 0; i < bases.n && !found; i++)
        if (!memcmp (bases.ids[i], ancestor, 40)) found = 1;
    free (bases.ids);
    /* A way that was found is one. That there is none cannot be told. */
    if (!found && *gap) {
        bgit_paint_gap (odb, gap);
        return -1;
    }
    return found;
}

int
bgit_is_ancestor (bgit_odb *odb, const char *ancestor, const char *commit)
{
    return bgit_reaches (odb, ancestor, commit, 0);
}

int
bgit_is_ancestor_whole (bgit_odb *odb, const char *ancestor, const char *commit)
{
    return bgit_reaches (odb, ancestor, commit, 1);
}

/* ---- the same question for many commits ---- */

#define BGIT_YES  1u
#define BGIT_NO   2u
#define BGIT_OPEN 4u            /* on the way that is being walked */

/* The commits that may be looked at in walks for one commit each, before the
   whole history is walked once. Few refs, or refs that are near to each other,
   never need that. */
#define BGIT_REACH_ALONE 20000

/* One side of the question that stays the same. */
struct bgit_reach {
    struct bgit_reach *next;
    char id[41];
    int tip;                    /* what is behind ID; else: what has ID behind it */
    int state;                  /* 0: a walk for each, 1: marks answer, -1: they cannot */
    size_t looked;
    struct bgit_marks marks;
};

/* Mark all that is behind the tip. -1: something cannot be read. */
static int
bgit_reach_behind (bgit_odb *odb, struct bgit_reach *reach)
{
    char (*parents)[41] = malloc (BGIT_MAX_PARENTS * sizeof *parents);
    struct bgit_ids todo;
    memset (&todo, 0, sizeof todo);
    struct bgit_mark *mark = bgit_marks_at (&reach->marks, reach->id);
    int rc = !parents || !mark || bgit_ids_add (&todo, reach->id) < 0 ? -1 : 0;
    if (!rc) mark->flags = BGIT_YES;
    while (!rc && todo.n) {
        int n = bgit_commit_parents (odb, todo.ids[--todo.n], parents, BGIT_MAX_PARENTS);
        if (n < 0) rc = -1;
        for (int i = 0; i < n && !rc; i++) {
            if (!(mark = bgit_marks_at (&reach->marks, parents[i]))) rc = -1;
            else if (!mark->flags) {
                mark->flags = BGIT_YES;
                rc = bgit_ids_add (&todo, parents[i]);
            }
        }
    }
    free (parents);
    free (todo.ids);
    return rc;
}

/* Has COMMIT the one of REACH behind it? What is found on the way is kept, so
   that each commit is looked at once for all questions. -1: something cannot
   be read. */
static int
bgit_reach_ahead (bgit_odb *odb, struct bgit_reach *reach, const char *commit)
{
    char (*parents)[41] = malloc (BGIT_MAX_PARENTS * sizeof *parents);
    struct bgit_ids way;
    memset (&way, 0, sizeof way);
    int rc = !parents || bgit_ids_add (&way, commit) < 0 ? -1 : 0;
    unsigned answer = 0;
    while (!rc && way.n) {
        const char *at = way.ids[way.n - 1];
        struct bgit_mark *mark = bgit_marks_at (&reach->marks, at);
        if (!mark) { rc = -1; break; }
        int onward = -1;
        answer = mark->flags & (BGIT_YES | BGIT_NO);
        if (!answer && !memcmp (at, reach->id, 40)) answer = BGIT_YES;
        if (!answer) {
            mark->flags = BGIT_OPEN;
            int n = bgit_commit_parents (odb, at, parents, BGIT_MAX_PARENTS);
            if (n < 0) { rc = -1; break; }
            for (int i = 0; i < n && !answer; i++) {
                struct bgit_mark *parent = bgit_marks_at (&reach->marks, parents[i]);
                if (!parent) { rc = -1; break; }
                if (parent->flags & BGIT_YES || !memcmp (parents[i], reach->id, 40)) answer = BGIT_YES;
                else if (!parent->flags && onward < 0) onward = i;
            }
            if (rc) break;
            if (!answer && onward < 0) answer = BGIT_NO;
        }
        if (answer) {
            /* the table may have grown since */
            if (!(mark = bgit_marks_at (&reach->marks, at))) { rc = -1; break; }
            mark->flags = answer;
            way.n--;
        } else rc = bgit_ids_add (&way, parents[onward]);
    }
    free (parents);
    free (way.ids);
    return rc ? -1 : answer == BGIT_YES;
}

int
bgit_reach_ask (struct bgit_reach **all, bgit_odb *odb, const char *ancestor,
                const char *commit, int tip, int whole)
{
    const char *id = tip ? commit : ancestor;
    struct bgit_reach *reach = *all;
    while (reach && (reach->tip != tip || memcmp (reach->id, id, 40))) reach = reach->next;
    if (!reach) {
        if (!(reach = calloc (1, sizeof *reach))) return -1;
        memcpy (reach->id, id, 40);
        reach->tip = tip;
        reach->next = *all;
        *all = reach;
    }
    if (!reach->state && reach->looked > BGIT_REACH_ALONE)
        reach->state = tip && bgit_reach_behind (odb, reach) < 0 ? -1 : 1;
    if (reach->state == 1) {
        unsigned char raw[20];
        /* A commit that cannot be read is said by the walk for it alone. */
        int found = bgit_hex_to_sha (ancestor, raw) < 0 || !bgit_commit_get (odb, raw) ||
                    bgit_hex_to_sha (commit, raw) < 0 || !bgit_commit_get (odb, raw) ? -1 : 0;
        if (!found && !tip) found = bgit_reach_ahead (odb, reach, commit);
        else if (!found) {
            struct bgit_mark *mark = bgit_marks_at (&reach->marks, ancestor);
            found = mark ? mark->flags == BGIT_YES : -1;
        }
        if (found >= 0) return found;
        reach->state = -1;
    }
    size_t before = bgit_painted;
    int found = whole ? bgit_is_ancestor_whole (odb, ancestor, commit) : bgit_is_ancestor (odb, ancestor, commit);
    reach->looked += bgit_painted - before;
    return found;
}

void
bgit_reach_free (struct bgit_reach **all)
{
    while (*all) {
        struct bgit_reach *reach = *all;
        *all = reach->next;
        bgit_marks_release (&reach->marks);
        free (reach);
    }
}

/* Drop any candidate another candidate already reaches. */
static int
bgit_remove_redundant (bgit_odb *odb, struct bgit_ids *list)
{
    if (list->n < 2) return 0;
    char *drop = calloc (list->n, 1);
    if (!drop) return -1;
    for (size_t i = 0; i < list->n; i++) {
        for (size_t j = 0; j < list->n; j++) {
            if (i == j || drop[i] || drop[j]) continue;
            int reaches = bgit_is_ancestor_whole (odb, list->ids[i], list->ids[j]);
            if (reaches < 0) { free (drop); return -1; }
            if (reaches) { drop[i] = 1; break; }
        }
    }
    size_t kept = 0;
    for (size_t i = 0; i < list->n; i++)
        if (!drop[i]) memcpy (list->ids[kept++], list->ids[i], 41);
    list->n = kept;
    free (drop);
    return 0;
}

int
bgit_merge_bases_many (bgit_odb *odb, const char *one, const char *const *twos,
                       int n_twos, char (**out)[41], size_t *n_out)
{
    *out = NULL;
    *n_out = 0;
    /* A commit named on both sides is its own base. */
    for (int i = 0; i < n_twos; i++)
        if (!memcmp (one, twos[i], 40)) {
            struct bgit_ids single;
            memset (&single, 0, sizeof single);
            if (bgit_ids_add (&single, one) < 0) return -1;
            *out = single.ids;
            *n_out = single.n;
            return 0;
        }

    struct bgit_ids result;
    memset (&result, 0, sizeof result);
    if (bgit_paint_down (odb, one, twos, n_twos, &result, NULL) < 0 ||
        bgit_remove_redundant (odb, &result) < 0) {
        free (result.ids);
        return -1;
    }
    *out = result.ids;
    *n_out = result.n;
    return 0;
}

int
bgit_merge_bases_octopus (bgit_odb *odb, const char *const *commits, int n,
                          char (**out)[41], size_t *n_out)
{
    *out = NULL;
    *n_out = 0;
    if (n < 1) return 0;
    struct bgit_ids carried;
    memset (&carried, 0, sizeof carried);
    if (bgit_ids_add (&carried, commits[0]) < 0) return -1;

    for (int i = 1; i < n; i++) {
        struct bgit_ids next;
        memset (&next, 0, sizeof next);
        for (size_t j = 0; j < carried.n; j++) {
            char (*bases)[41] = NULL;
            size_t n_bases = 0;
            const char *twos[1] = { carried.ids[j] };
            if (bgit_merge_bases_many (odb, commits[i], twos, 1, &bases,
                                       &n_bases) < 0) {
                free (next.ids);
                free (carried.ids);
                return -1;
            }
            for (size_t k = 0; k < n_bases; k++)
                if (bgit_ids_add (&next, bases[k]) < 0) {
                    free (bases);
                    free (next.ids);
                    free (carried.ids);
                    return -1;
                }
            free (bases);
        }
        free (carried.ids);
        carried = next;
    }
    if (bgit_remove_redundant (odb, &carried) < 0) {
        free (carried.ids);
        return -1;
    }
    *out = carried.ids;
    *n_out = carried.n;
    return 0;
}

int
bgit_independent (bgit_odb *odb, const char *const *commits, int n,
                  char (**out)[41], size_t *n_out)
{
    struct bgit_ids list;
    memset (&list, 0, sizeof list);
    for (int i = 0; i < n; i++)
        if (bgit_ids_add (&list, commits[i]) < 0) {
            free (list.ids);
            return -1;
        }
    if (bgit_remove_redundant (odb, &list) < 0) {
        free (list.ids);
        return -1;
    }
    *out = list.ids;
    *n_out = list.n;
    return 0;
}


/* ---- merging one file's three versions --------------------------------- */

/* Text being built a line at a time. */
struct bgit_text {
    char *data;
    size_t len, cap;
};

static int
bgit_text_add (struct bgit_text *text, const char *bytes, size_t len)
{
    if (text->len + len + 1 > text->cap) {
        size_t next = text->cap ? text->cap : 256;
        while (next < text->len + len + 1) next *= 2;
        char *grown = realloc (text->data, next);
        if (!grown) return -1;
        text->data = grown;
        text->cap = next;
    }
    memcpy (text->data + text->len, bytes, len);
    text->len += len;
    text->data[text->len] = '\0';
    return 0;
}

/* Copy lines [FROM, TO) of FILE, each with the newline it had. */
static int
bgit_text_lines (struct bgit_text *text, const bgit_xdiff_file *file,
                 size_t from, size_t to)
{
    for (size_t i = from; i < to && i < file->n; i++) {
        if (bgit_text_add (text, file->lines[i], file->lengths[i]) < 0) return -1;
        /* A file that ended without a newline keeps its last line ragged. */
        if (i + 1 == file->n && file->missing_newline) continue;
        if (bgit_text_add (text, "\n", 1) < 0) return -1;
    }
    return 0;
}

/* The same between conflict markers, which start on a line of their own. */
static int
bgit_text_side (struct bgit_text *text, const bgit_xdiff_file *file, size_t from, size_t to,
                int crlf)
{
    if (bgit_text_lines (text, file, from, to) < 0) return -1;
    return from < to && to == file->n && file->missing_newline
        ? bgit_text_add (text, "\r\n" + !crlf, crlf ? 2 : 1) : 0;
}

static int bgit_merge_compare (void);

/* Do two runs of lines say the same thing? */
static int
bgit_lines_equal (const bgit_xdiff_file *a, size_t a0, size_t a1,
                  const bgit_xdiff_file *b, size_t b0, size_t b1)
{
    int flags = bgit_merge_compare () & BGIT_XDIFF_WS_MASK;
    if (a1 - a0 != b1 - b0) return 0;
    if (flags) {
        for (size_t i = 0; i < a1 - a0; i++)
            if (!bgit_xdiff_alike (a, a0 + i, b, b0 + i, flags)) return 0;
        return 1;
    }
    for (size_t i = 0; i < a1 - a0; i++) {
        if (a->lengths[a0 + i] != b->lengths[b0 + i] ||
            (a->missing_newline && a0 + i + 1 == a->n) !=
            (b->missing_newline && b0 + i + 1 == b->n) ||
            memcmp (a->lines[a0 + i], b->lines[b0 + i], a->lengths[a0 + i]))
            return 0;
    }
    return 1;
}

/* One stretch of the result that is not the same on both sides: lines taken
   from one side, or a dispute. What lies between two of them is written as our
   side has it, so a change that both made alike needs no stretch. */
struct bgit_region {
    size_t base_start, base_end;
    size_t our_start, our_end;
    size_t their_start, their_end;
    enum { BGIT_TAKE_OURS, BGIT_TAKE_THEIRS, BGIT_CONFLICT } kind;
};

struct bgit_regions {
    struct bgit_region *list;
    size_t n, cap;
};

/* The changes of one side, in order, and which of them is the next one. */
struct bgit_side {
    const bgit_xdiff_change *changes;
    size_t n, next;
    long shift_end;             /* how much longer than the base that side is */
};

/* A view of part of one side, so two stretches can be compared without
   copying their lines. */
static bgit_xdiff_file
bgit_view (const bgit_xdiff_file *file, size_t from, size_t to)
{
    bgit_xdiff_file view;
    memset (&view, 0, sizeof view);
    view.lines = file->lines + from;
    view.lengths = file->lengths + from;
    view.hashes = file->hashes + from;
    view.n = to - from;
    for (size_t i = from; i < to; i++) view.len += file->lengths[i] + 1;
    view.missing_newline = to == file->n ? file->missing_newline : 0;
    return view;
}

/* How far a line of the base before the next change, or behind the last one,
   is from the same line on that side. */
static long
bgit_side_shift (const struct bgit_side *side)
{
    if (side->next == side->n) return side->shift_end;
    const bgit_xdiff_change *change = &side->changes[side->next];
    return (long) change->new_start - (long) change->old_start;
}

static int
bgit_regions_room (struct bgit_regions *regions)
{
    if (regions->n < regions->cap) return 0;
    size_t cap = regions->cap ? regions->cap * 2 : 16;
    struct bgit_region *grown = realloc (regions->list, cap * sizeof *grown);
    if (!grown) return -1;
    regions->list = grown;
    regions->cap = cap;
    return 0;
}

/* Join NEXT to PREV; two that were settled differently are a dispute. */
static void
bgit_region_join (struct bgit_region *prev, const struct bgit_region *next)
{
    prev->base_end = next->base_end;
    prev->our_end = next->our_end;
    prev->their_end = next->their_end;
    if (prev->kind != next->kind) prev->kind = BGIT_CONFLICT;
}

/* Add a stretch; one that begins on either side where the last one ends is
   part of that. */
static int
bgit_region_add (struct bgit_regions *regions, struct bgit_region region)
{
    if (regions->n) {
        struct bgit_region *last = &regions->list[regions->n - 1];
        if (region.our_start <= last->our_end || region.their_start <= last->their_end) {
            bgit_region_join (last, &region);
            return 0;
        }
    }
    if (bgit_regions_room (regions) < 0) return -1;
    regions->list[regions->n++] = region;
    return 0;
}

/* Go through the changes of both sides in the order of the base. */
static int
bgit_regions_find (struct bgit_regions *regions, const bgit_xdiff_file *our_file,
                   const bgit_xdiff_file *their_file, struct bgit_side *ours,
                   struct bgit_side *theirs)
{
    while (ours->next < ours->n || theirs->next < theirs->n) {
        const bgit_xdiff_change *a = ours->next < ours->n ? &ours->changes[ours->next] : NULL;
        const bgit_xdiff_change *b = theirs->next < theirs->n ? &theirs->changes[theirs->next] : NULL;
        size_t a_end = a ? a->old_start + a->old_count : 0;
        size_t b_end = b ? b->old_start + b->old_count : 0;
        struct bgit_region region;
        int our_done = 1, their_done = 1;

        if (a && (!b || a_end < b->old_start)) {        /* only we changed this */
            region.kind = BGIT_TAKE_OURS;
            region.base_start = a->old_start;
            region.base_end = a_end;
            their_done = 0;
        } else if (b && (!a || b_end < a->old_start)) { /* only they did */
            region.kind = BGIT_TAKE_THEIRS;
            region.base_start = b->old_start;
            region.base_end = b_end;
            our_done = 0;
        } else {
            region.kind = BGIT_CONFLICT;
            region.base_start = a->old_start < b->old_start ? a->old_start : b->old_start;
            region.base_end = a_end > b_end ? a_end : b_end;
            /* The one that reaches further may meet the next of the other. */
            our_done = a_end <= b_end;
            their_done = b_end <= a_end;
        }
        region.our_start = (size_t) ((long) region.base_start + bgit_side_shift (ours));
        region.their_start = (size_t) ((long) region.base_start + bgit_side_shift (theirs));
        int alike = region.kind == BGIT_CONFLICT && a->old_start == b->old_start && a_end == b_end &&
                    bgit_lines_equal (our_file, a->new_start, a->new_start + a->new_count,
                                      their_file, b->new_start, b->new_start + b->new_count);
        /* Behind a change the side is shifted by what that change adds. */
        long our_shift = region.kind == BGIT_TAKE_THEIRS ? bgit_side_shift (ours)
                       : (long) (a->new_start + a->new_count) - (long) a_end;
        long their_shift = region.kind == BGIT_TAKE_OURS ? bgit_side_shift (theirs)
                         : (long) (b->new_start + b->new_count) - (long) b_end;
        region.our_end = (size_t) ((long) region.base_end + our_shift);
        region.their_end = (size_t) ((long) region.base_end + their_shift);
        if (!alike && bgit_region_add (regions, region) < 0) return -1;
        ours->next += our_done;
        theirs->next += their_done;
    }
    return 0;
}

/* How lines are compared. Trees are merged with the histogram, single files and
   the letters of git am the ordinary way, as git does it. */
int bgit_merge_plain;
struct bgit_merge_way bgit_merge_way = { .marker = 7, .algorithm = -1 };
static int bgit_merge_flags;

static int
bgit_merge_compare (void)
{
    return bgit_merge_way.algorithm >= 0 ? bgit_merge_way.algorithm : bgit_merge_flags;
}

/* Compare the two sides of every dispute with each other: what they agree on
   is settled, and each stretch that is left is a dispute of its own. */
static int
bgit_regions_refine (struct bgit_regions *regions, const bgit_xdiff_file *our_file,
                     const bgit_xdiff_file *their_file)
{
    struct bgit_regions finer = { NULL, 0, 0 };
    for (size_t i = 0; i < regions->n; i++) {
        struct bgit_region region = regions->list[i];
        /* With one side empty there is nothing to compare. */
        if (region.kind != BGIT_CONFLICT || region.our_start == region.our_end ||
            region.their_start == region.their_end) {
            if (bgit_regions_room (&finer) < 0) goto fail;
            finer.list[finer.n++] = region;
            continue;
        }
        bgit_xdiff_file ours = bgit_view (our_file, region.our_start, region.our_end);
        bgit_xdiff_file theirs = bgit_view (their_file, region.their_start, region.their_end);
        bgit_xdiff_result compared;
        bgit_xdiff_change *changes = NULL;
        size_t n = 0;
        memset (&compared, 0, sizeof compared);
        if (bgit_xdiff_opts (&ours, &theirs, 0, bgit_merge_compare (), &compared) < 0) goto fail;
        int rc = bgit_xdiff_changes (&compared, ours.n, theirs.n, &changes, &n);
        bgit_xdiff_result_release (&compared);
        if (rc < 0) goto fail;
        for (size_t k = 0; k < n; k++) {
            struct bgit_region part = region;
            part.our_start = region.our_start + changes[k].old_start;
            part.our_end = part.our_start + changes[k].old_count;
            part.their_start = region.their_start + changes[k].new_start;
            part.their_end = part.their_start + changes[k].new_count;
            if (bgit_regions_room (&finer) < 0) {
                free (changes);
                goto fail;
            }
            finer.list[finer.n++] = part;
        }
        free (changes);
    }
    free (regions->list);
    *regions = finer;
    return 0;
fail:
    free (finer.list);
    return -1;
}

/* Whether a line from FROM to before TO has a letter or a digit. */
static int
bgit_lines_say_something (const bgit_xdiff_file *file, size_t from, size_t to)
{
    for (size_t i = from; i < to; i++)
        for (size_t k = 0; k < file->lengths[i]; k++) {
            unsigned char c = (unsigned char) file->lines[i][k];
            if ((c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z')) return 1;
        }
    return 0;
}

/* Two disputes with three or fewer settled lines between them read better as
   one: these lines cost no more than the markers that separate them. For
   merge-file that holds for any number of lines without a letter or digit. */
static void
bgit_regions_simplify (struct bgit_regions *regions, const bgit_xdiff_file *our_file)
{
    size_t kept = 0;
    for (size_t i = 0; i < regions->n; i++) {
        struct bgit_region *last = kept ? &regions->list[kept - 1] : NULL;
        const struct bgit_region *here = &regions->list[i];
        if (last && last->kind == BGIT_CONFLICT && here->kind == BGIT_CONFLICT &&
            (here->our_start - last->our_end <= 3 ||
             (bgit_merge_way.single && !bgit_lines_say_something (our_file, last->our_end,
                                                                  here->our_start))))
            bgit_region_join (last, here);
        else regions->list[kept++] = *here;
    }
    regions->n = kept;
}

/* zdiff3: lines that both sides begin or end a dispute with go out of it. */
static void
bgit_regions_trim (struct bgit_regions *regions, const bgit_xdiff_file *our_file,
                   const bgit_xdiff_file *their_file)
{
    for (size_t i = 0; i < regions->n; i++) {
        struct bgit_region *here = &regions->list[i];
        if (here->kind != BGIT_CONFLICT) continue;
        while (here->our_start < here->our_end && here->their_start < here->their_end &&
               bgit_lines_equal (our_file, here->our_start, here->our_start + 1,
                                 their_file, here->their_start, here->their_start + 1)) {
            here->our_start++;
            here->their_start++;
        }
        while (here->our_start < here->our_end && here->their_start < here->their_end &&
               bgit_lines_equal (our_file, here->our_end - 1, here->our_end,
                                 their_file, here->their_end - 1, here->their_end)) {
            here->our_end--;
            here->their_end--;
        }
    }
}

/* How line I of FILE ends: 1 with CR LF, 0 with LF, -1 when it cannot be
   said. A last line without an end is judged by the one before it. */
static int
bgit_line_crlf (const bgit_xdiff_file *file, size_t i)
{
    if (i >= file->n) return -1;
    if (file->missing_newline && i + 1 == file->n) {
        if (!i) return -1;
        i--;
    }
    return file->lengths[i] && file->lines[i][file->lengths[i] - 1] == '\r';
}

/* Whether the markers of a conflict end with CR LF: when the lines before it
   do on both sides, and the first line of the base. */
static int
bgit_marker_crlf (const bgit_xdiff_file *base, const bgit_xdiff_file *ours, size_t our_at,
                  const bgit_xdiff_file *theirs, size_t their_at)
{
    int crlf = bgit_line_crlf (ours, our_at ? our_at - 1 : 0);
    if (crlf) crlf = bgit_line_crlf (theirs, their_at ? their_at - 1 : 0);
    if (crlf) crlf = bgit_line_crlf (base, 0);
    return crlf > 0;
}

/* One line of a conflict: the marker, the LABEL if there is one, and the end. */
static int
bgit_text_marker (struct bgit_text *text, char mark, const char *label, int crlf)
{
    for (int i = 0; i < bgit_merge_way.marker + 2 * bgit_merge_way.depth; i++)
        if (bgit_text_add (text, &mark, 1) < 0) return -1;
    if (label && (bgit_text_add (text, " ", 1) < 0 ||
                  bgit_text_add (text, label, strlen (label)) < 0)) return -1;
    return bgit_text_add (text, "\r\n" + !crlf, crlf ? 2 : 1);
}

/* Write out one dispute between markers. */
static int
bgit_write_conflict (struct bgit_text *text, const bgit_xdiff_file *base_file,
                     const bgit_xdiff_file *our_file, const bgit_xdiff_file *their_file,
                     const struct bgit_region *region, const char *our_label,
                     const char *their_label, int crlf)
{
    if (bgit_text_marker (text, '<', our_label, crlf) < 0 ||
        bgit_text_side (text, our_file, region->our_start, region->our_end, crlf) < 0)
        return -1;
    if (bgit_merge_way.style != BGIT_STYLE_MERGE &&
        (bgit_text_marker (text, '|', bgit_merge_way.base_label, crlf) < 0 ||
         bgit_text_side (text, base_file, region->base_start, region->base_end, crlf) < 0))
        return -1;
    return bgit_text_marker (text, '=', NULL, crlf) < 0 ||
           bgit_text_side (text, their_file, region->their_start, region->their_end, crlf) < 0 ||
           bgit_text_marker (text, '>', their_label, crlf) < 0 ? -1 : 0;
}

enum bgit_merge_side bgit_merge_favor = BGIT_FAVOR_NONE;

int
bgit_merge_content (const char *base, size_t base_len,
                    const char *ours, size_t ours_len,
                    const char *theirs, size_t theirs_len,
                    const char *our_label, const char *their_label,
                    bgit_merge_result *result)
{
    memset (result, 0, sizeof *result);
    bgit_xdiff_file base_file, our_file, their_file;
    bgit_xdiff_result ours_diff, theirs_diff;
    bgit_xdiff_change *ours_changes = NULL, *theirs_changes = NULL;
    struct bgit_regions regions = { NULL, 0, 0 };
    struct bgit_side our_side = { 0 }, their_side = { 0 };
    struct bgit_text text;
    memset (&text, 0, sizeof text);
    int rc = -1;

    if (bgit_xdiff_load (&base_file, base, base_len) < 0) return -1;
    if (bgit_xdiff_load (&our_file, ours, ours_len) < 0) {
        bgit_xdiff_release (&base_file);
        return -1;
    }
    if (bgit_xdiff_load (&their_file, theirs, theirs_len) < 0) {
        bgit_xdiff_release (&base_file);
        bgit_xdiff_release (&our_file);
        return -1;
    }
    memset (&ours_diff, 0, sizeof ours_diff);
    memset (&theirs_diff, 0, sizeof theirs_diff);
    if (bgit_xdiff_opts (&base_file, &our_file, 0,
                         bgit_merge_compare (), &ours_diff) < 0 ||
        bgit_xdiff_opts (&base_file, &their_file, 0,
                         bgit_merge_compare (), &theirs_diff) < 0 ||
        bgit_xdiff_changes (&ours_diff, base_file.n, our_file.n,
                            &ours_changes, &our_side.n) < 0 ||
        bgit_xdiff_changes (&theirs_diff, base_file.n, their_file.n,
                            &theirs_changes, &their_side.n) < 0)
        goto done;
    our_side.changes = ours_changes;
    their_side.changes = theirs_changes;
    our_side.shift_end = (long) our_file.n - (long) base_file.n;
    their_side.shift_end = (long) their_file.n - (long) base_file.n;

    /* A side whose changes do not count, as they are only of spaces, gives way
       to the other one as a whole. */
    if (!our_side.n || !their_side.n) {
        const bgit_xdiff_file *all = our_side.n ? &our_file : &their_file;
        rc = bgit_text_lines (&text, all, 0, all->n) < 0 ? -1 : 0;
        goto done;
    }

    if (bgit_regions_find (&regions, &our_file, &their_file, &our_side, &their_side) < 0)
        goto done;
    if (bgit_merge_way.style == BGIT_STYLE_ZDIFF3)
        bgit_regions_trim (&regions, &our_file, &their_file);
    else if (bgit_merge_way.style == BGIT_STYLE_MERGE) {
        if (bgit_regions_refine (&regions, &our_file, &their_file) < 0) goto done;
        bgit_regions_simplify (&regions, &our_file);
    }

    size_t at = 0;          /* how far through our side has been written */
    for (size_t i = 0; i < regions.n; i++) {
        const struct bgit_region *here = &regions.list[i];
        int take_ours = here->kind == BGIT_TAKE_OURS, take_theirs = here->kind == BGIT_TAKE_THEIRS;
        int crlf = bgit_marker_crlf (&base_file, &our_file, here->our_start,
                                     &their_file, here->their_start);
        if (here->kind == BGIT_CONFLICT) {
            take_ours = bgit_merge_favor == BGIT_FAVOR_OURS || bgit_merge_favor == BGIT_FAVOR_UNION;
            take_theirs = bgit_merge_favor == BGIT_FAVOR_THEIRS || bgit_merge_favor == BGIT_FAVOR_UNION;
        }
        if (bgit_text_lines (&text, &our_file, at, here->our_start) < 0) goto done;
        if (!take_ours && !take_theirs) {
            result->conflicts++;
            if (bgit_write_conflict (&text, &base_file, &our_file, &their_file, here,
                                     our_label, their_label, crlf) < 0)
                goto done;
        }
        /* Of two sides one behind the other, the first ends its last line. */
        if (take_ours && (take_theirs
                          ? bgit_text_side (&text, &our_file, here->our_start, here->our_end, crlf)
                          : bgit_text_lines (&text, &our_file, here->our_start, here->our_end)) < 0)
            goto done;
        if (take_theirs &&
            bgit_text_lines (&text, &their_file, here->their_start, here->their_end) < 0)
            goto done;
        at = here->our_end;
    }
    if (bgit_text_lines (&text, &our_file, at, our_file.n) < 0) goto done;
    rc = 0;

done:
    if (rc == 0) {
        result->text = text.data ? text.data : calloc (1, 1);
        result->len = text.len;
        if (!result->text) rc = -1;
    } else free (text.data);
    free (regions.list);
    free (ours_changes);
    free (theirs_changes);
    bgit_xdiff_result_release (&ours_diff);
    bgit_xdiff_result_release (&theirs_diff);
    bgit_xdiff_release (&base_file);
    bgit_xdiff_release (&our_file);
    bgit_xdiff_release (&their_file);
    return rc;
}

/* ---- merging two trees -------------------------------------------------- */

void
bgit_merge_paths_free (bgit_merge_path *paths, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free (paths[i].path);
        free (paths[i].text);
        free (paths[i].note);
        free (paths[i].advice);
        free (paths[i].warning);
    }
    free (paths);
}

/* The entry for PATH in a tree that was read into index entries, which are
   in the order of their paths. */
static const bgit_index_entry *
bgit_entry_for_path (const bgit_index_entry *entries, size_t n, const char *path)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int order = strcmp (entries[middle].path, path);
        if (!order) return &entries[middle];
        if (order < 0) low = middle + 1;
        else high = middle;
    }
    return NULL;
}

/* Is the path the same in two trees — the same content and the same mode? */
static int
bgit_same_entry (const bgit_index_entry *a, const bgit_index_entry *b)
{
    if (!a || !b) return a == b;
    return a->mode == b->mode && !memcmp (a->sha, b->sha, 20);
}

static void
bgit_fill_side (const bgit_index_entry *entry, uint32_t *mode, char sha[41])
{
    if (!entry) { *mode = 0; sha[0] = '\0'; return; }
    *mode = entry->mode;
    bgit_sha_to_hex (entry->sha, sha);
}

/* Read one blob, or nothing at all for a side that has no such path. */
static int
bgit_blob_text (bgit_odb *odb, const bgit_index_entry *entry, char **text,
                size_t *len)
{
    *text = NULL;
    *len = 0;
    if (!entry) {
        *text = calloc (1, 1);
        return *text ? 0 : -1;
    }
    char sha[41];
    bgit_sha_to_hex (entry->sha, sha);
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t size = 0;
    if (bgit_odb_read (odb, sha, &type, &data, &size) < 0) return -1;
    *text = (char *) data;
    *len = size;
    return 0;
}

/* ---- names -------------------------------------------------------------- */

/* One path of the merge on its way to being settled: the file each side has
   for it, and the name that side knows it by. */
struct bgit_item {
    const char *path;
    const bgit_index_entry *base, *ours, *theirs;
    const char *our_name, *their_name;
    int absent;                 /* ours has it, by another name */
    int drop;                   /* ours has it here, and it is to go */
    char *note;
    enum { BGIT_ITEM_MERGE, BGIT_ITEM_STAGES, BGIT_ITEM_DELETED } how;
    int stale;                  /* and our side stands for more than our file */
    char sha[41];               /* BGIT_ITEM_STAGES: what to leave there */
    uint32_t mode;
    char *text;
    size_t len;
};

struct bgit_merge_ctx {
    bgit_odb *odb;
    const char *objects_dir, *our_label, *their_label;
    bgit_index_entry *base, *ours, *theirs;
    size_t n_base, n_ours, n_theirs;
    struct bgit_item *items;    /* by path; made with room to spare */
    size_t n_items;
    char **made;                /* names and entries made on the way */
    size_t n_made;
    bgit_merge_path *paths;
    size_t n_paths;
};

/* What one side renamed: FROM of the base is TO there. */
struct bgit_moves {
    bgit_diff_entry *entries;
    size_t n;
};

static char *
bgit_text_of (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0) text = NULL;
    va_end (args);
    return text;
}

/* Join MORE to *TEXT, taking MORE over. */
static int
bgit_note_add (char **text, char *more)
{
    if (!more) return -1;
    if (!*text) { *text = more; return 0; }
    char *whole = bgit_text_of ("%s%s", *text, more);
    free (more);
    if (!whole) return -1;
    free (*text);
    *text = whole;
    return 0;
}

static struct bgit_item *
bgit_item_at (struct bgit_merge_ctx *merge, const char *path)
{
    size_t low = 0, high = merge->n_items;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int order = strcmp (merge->items[middle].path, path);
        if (!order) return &merge->items[middle];
        if (order < 0) low = middle + 1;
        else high = middle;
    }
    return NULL;
}

int bgit_merge_rename_limit;

/* The base and the side that does not have the renames, for bgit_side_changed. */
struct bgit_other_side {
    const struct bgit_merge_ctx *merge;
    const bgit_index_entry *entries;
    size_t n;
};

static int
bgit_side_changed (void *ctx, const char *path)
{
    const struct bgit_other_side *other = ctx;
    const bgit_index_entry *was = bgit_entry_for_path (other->merge->base, other->merge->n_base, path);
    return was && !bgit_same_entry (was, bgit_entry_for_path (other->entries, other->n, path));
}

/* The renames of one side against the base. They only matter where the other
   side changed or deleted a file that is gone here, or added one, so nothing
   is compared otherwise. */
static int
bgit_moves_find (struct bgit_merge_ctx *merge, const bgit_index_entry *side,
                 size_t n_side, const bgit_index_entry *other, size_t n_other,
                 struct bgit_moves *moves)
{
    memset (moves, 0, sizeof *moves);
    int gone = 0, touched = 0, fresh = 0;
    for (size_t i = 0; i < merge->n_base; i++) {
        const bgit_index_entry *was = &merge->base[i];
        if (bgit_entry_for_path (side, n_side, was->path)) continue;
        gone = 1;
        if (!bgit_same_entry (was, bgit_entry_for_path (other, n_other, was->path)))
            touched = 1;
    }
    for (size_t i = 0; gone && !touched && i < n_other; i++)
        if (!bgit_entry_for_path (merge->base, merge->n_base, other[i].path)) touched = 1;
    for (size_t i = 0; gone && touched && !fresh && i < n_side; i++)
        fresh = !bgit_entry_for_path (merge->base, merge->n_base, side[i].path);
    if (!fresh) return 0;
    struct bgit_other_side against = { merge, other, n_other };
    bgit_rename_options how;
    memset (&how, 0, sizeof how);
    how.limit = bgit_merge_rename_limit;
    how.counts = bgit_side_changed;
    how.counts_ctx = &against;
    if (bgit_diff_entries (merge->base, merge->n_base, side, n_side, &moves->entries,
                           &moves->n) < 0 ||
        bgit_detect_moves (merge->odb, NULL, &how, &moves->entries, &moves->n) < 0)
        return -1;
    size_t kept = 0;
    for (size_t i = 0; i < moves->n; i++) {
        bgit_diff_entry *entry = &moves->entries[i];
        if (entry->status == 'R') {
            bgit_diff_entry held = moves->entries[kept];
            moves->entries[kept++] = *entry;
            *entry = held;
        }
    }
    for (size_t i = kept; i < moves->n; i++) {
        free (moves->entries[i].path);
        free (moves->entries[i].from);
    }
    moves->n = kept;
    return 0;
}

static const char *
bgit_moved_to (const struct bgit_moves *moves, const char *from)
{
    for (size_t i = 0; i < moves->n; i++)
        if (!strcmp (moves->entries[i].from, from)) return moves->entries[i].path;
    return NULL;
}

/* Whether any path in ENTRIES is below the directory of LEN bytes. */
static int
bgit_has_directory (const bgit_index_entry *entries, size_t n, const char *dir, size_t len)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int order = strncmp (entries[middle].path, dir, len);
        if (!order) order = (unsigned char) entries[middle].path[len] - '/';
        if (!order) return 1;
        if (order < 0) low = middle + 1;
        else high = middle;
    }
    return 0;
}

/* Where most files of the directory a new file PATH is in went, when one
   side moved all of it: the name the file would have there. */
static char *
bgit_directory_moved (const struct bgit_moves *moves, const bgit_index_entry *side,
                      size_t n_side, const char *path)
{
    for (size_t len = strlen (path); len-- > 0; ) {
        if (path[len] != '/') continue;
        if (bgit_has_directory (side, n_side, path, len)) return NULL;
        const char *best = NULL;
        size_t best_len = 0;
        int best_votes = 0, tie = 0;
        for (size_t i = 0; i < moves->n; i++) {
            const char *from = moves->entries[i].from, *to = moves->entries[i].path;
            if (strncmp (from, path, len) || from[len] != '/') continue;
            /* The rest of the name has to have come along. */
            const char *base_from = strrchr (from, '/'), *base_to = strrchr (to, '/');
            size_t deep = strlen (from) - strlen (base_from) - len;
            size_t to_dir = base_to ? (size_t) (base_to - to) : 0;
            if (to_dir < deep || strncmp (to + to_dir - deep, from + len, deep)) continue;
            to_dir -= deep;
            int votes = 0;
            for (size_t j = 0; j < moves->n; j++) {
                const char *of = moves->entries[j].from, *at = moves->entries[j].path;
                if (strncmp (of, path, len) || of[len] != '/') continue;
                const char *slash = strrchr (of, '/'), *end = strrchr (at, '/');
                size_t below = (size_t) (slash - of) - len;
                size_t its = end ? (size_t) (end - at) : 0;
                votes += its == to_dir + below && !strncmp (at, to, to_dir) &&
                         !strncmp (at + to_dir, of + len, below);
            }
            if (votes > best_votes) {
                best = to;
                best_len = to_dir;
                best_votes = votes;
                tie = 0;
            } else if (votes == best_votes && (best_len != to_dir ||
                                               strncmp (best, to, to_dir)))
                tie = 1;
        }
        if (!best_votes) continue;
        if (tie) return NULL;
        return best_len ? bgit_text_of ("%.*s%s", (int) best_len, best, path + len)
                        : strdup (path + len + 1);
    }
    return NULL;
}

/* Keep a string that items point to. */
static char *
bgit_keep (struct bgit_merge_ctx *merge, char *text)
{
    char **grown = text ? realloc (merge->made, (merge->n_made + 1) * sizeof *grown) : NULL;
    if (!grown) { free (text); return NULL; }
    merge->made = grown;
    return merge->made[merge->n_made++] = text;
}

/* A label as a part of a file name. */
static char *
bgit_name_beside (struct bgit_merge_ctx *merge, const char *path, const char *label)
{
    char *name = bgit_text_of ("%s~%s", path, label);
    if (!name) return NULL;
    for (char *at = name + strlen (path); *at; at++) if (*at == '/') *at = '_';
    for (int number = 0; bgit_item_at (merge, name); number++) {
        free (name);
        name = bgit_text_of ("%s~%s_%d", path, label, number);
        if (!name) return NULL;
        for (char *at = name + strlen (path); *at; at++) if (*at == '/') *at = '_';
    }
    return name;
}

static bgit_merge_path *
bgit_path_new (struct bgit_merge_ctx *merge, const char *name)
{
    bgit_merge_path *path = &merge->paths[merge->n_paths];
    memset (path, 0, sizeof *path);
    path->path = strdup (name);
    if (!path->path) return NULL;
    merge->n_paths++;
    return path;
}

void (*bgit_merge_rule_for) (const char *, struct bgit_merge_rule *);
int (*bgit_merge_drive) (const struct bgit_merge_rule *, const char *, const char *const[3],
                         const size_t[3], const char *const[3], int, char **, size_t *);

/* Merge the lines of one file. RESULT gets the text, and its id when the two
   sides could be settled. Returns 1 when they could not. */
static int
bgit_merge_lines (struct bgit_merge_ctx *merge, const struct bgit_item *item,
                  const char *name, bgit_merge_path *result)
{
    char *base = NULL, *ours = NULL, *theirs = NULL;
    size_t base_len = 0, our_len = 0, their_len = 0;
    int rc = -1;
    char *our_label = NULL, *their_label = NULL, *base_label = NULL;
    const char *base_name = bgit_merge_way.base_label ? bgit_merge_way.base_label : "";
    if (bgit_blob_text (merge->odb, item->base, &base, &base_len) < 0 ||
        bgit_blob_text (merge->odb, item->ours, &ours, &our_len) < 0 ||
        bgit_blob_text (merge->odb, item->theirs, &theirs, &their_len) < 0)
        goto done;
    result->lines = 1;
    struct bgit_merge_rule rule = { BGIT_RULE_TEXT, bgit_merge_way.marker, NULL };
    if (bgit_merge_rule_for) bgit_merge_rule_for (item->path, &rule);
    int named = strcmp (item->our_name, item->their_name);
    our_label = named ? bgit_text_of ("%s:%s", merge->our_label, item->our_name)
                      : strdup (merge->our_label);
    their_label = named ? bgit_text_of ("%s:%s", merge->their_label, item->their_name)
                        : strdup (merge->their_label);
    base_label = named ? bgit_text_of ("%s:%s", base_name,
                                       item->base ? item->base->path : item->our_name)
                       : strdup (base_name);
    if (!our_label || !their_label || !base_label) goto done;
#define BGIT_BINARY(text, len) memchr (text, 0, (len) < 8000 ? (len) : 8000)
    if (rule.how == BGIT_RULE_BINARY ||
        (rule.how != BGIT_RULE_DRIVER &&
         (BGIT_BINARY (base, base_len) || BGIT_BINARY (ours, our_len) ||
          BGIT_BINARY (theirs, their_len)))) {
        /* What is made on the way to a base stays as it was before both. */
        const bgit_index_entry *kept =
            bgit_merge_favor == BGIT_FAVOR_THEIRS ? item->theirs
            : bgit_merge_way.depth && item->base ? item->base : item->ours;
        bgit_sha_to_hex (kept->sha, result->sha);
        rc = bgit_merge_favor == BGIT_FAVOR_NONE;
        if (rc && !(result->warning = bgit_text_of (
                        "warning: Cannot merge binary files: %s (%s vs. %s)\n", name,
                        our_label, their_label)))
            rc = -1;
        goto done;
    }
#undef BGIT_BINARY
    bgit_merge_result merged;
    int wrong;
    if (rule.how == BGIT_RULE_DRIVER) {
        const char *const texts[3] = { base, ours, theirs };
        const size_t sizes[3] = { base_len, our_len, their_len };
        const char *const labels[3] = { base_label, our_label, their_label };
        merged.text = NULL;
        merged.len = 0;
        merged.conflicts = bgit_merge_drive (&rule, item->path, texts, sizes, labels,
                                             rule.marker + 2 * bgit_merge_way.depth,
                                             &merged.text, &merged.len);
        wrong = merged.conflicts < 0;
    } else {
        enum bgit_merge_side favor = bgit_merge_favor;
        int marker = bgit_merge_way.marker;
        if (rule.how == BGIT_RULE_UNION) bgit_merge_favor = BGIT_FAVOR_UNION;
        bgit_merge_way.marker = rule.marker;
        bgit_merge_way.base_label = base_label;
        if (!bgit_merge_plain) bgit_merge_flags |= BGIT_XDIFF_HISTOGRAM;
        wrong = bgit_merge_content (base, base_len, ours, our_len, theirs, their_len,
                                    our_label, their_label, &merged) < 0;
        bgit_merge_flags &= ~BGIT_XDIFF_HISTOGRAM;
        bgit_merge_way.base_label = base_name;
        bgit_merge_way.marker = marker;
        bgit_merge_favor = favor;
    }
    if (wrong) goto done;
    if (merged.conflicts) {
        result->text = merged.text;
        result->len = merged.len;
        rc = 1;
    } else {
        rc = bgit_write_object (merge->objects_dir, "blob",
                                (const unsigned char *) merged.text, merged.len, 1,
                                result->sha) < 0 ? -1 : 0;
        free (merged.text);
    }
done:
    free (base);
    free (ours);
    free (theirs);
    free (base_label);
    free (our_label);
    free (their_label);
    return rc;
}

int (*bgit_merge_submodule) (const char *, const char *, const char *, const char *, char[41],
                             char **, char **);

static uint32_t
bgit_merge_mode (const struct bgit_item *item)
{
    /* Whichever side changed the mode wins. */
    return item->base && item->ours->mode == item->base->mode ? item->theirs->mode
                                                              : item->ours->mode;
}

#define BGIT_KIND(entry) ((entry)->mode & 0170000)

/* Settle one item, as one path or as two. */
static int
bgit_item_settle (struct bgit_merge_ctx *merge, struct bgit_item *item)
{
    const bgit_index_entry *ours = item->ours, *theirs = item->theirs, *base = item->base;
    if (item->drop) {
        /* The file is known by another name now, and goes from here. */
        const bgit_index_entry *here = bgit_entry_for_path (merge->ours, merge->n_ours,
                                                            item->path);
        if (!ours && !theirs && !base && here) {
            bgit_merge_path *gone = bgit_path_new (merge, item->path);
            if (!gone) return -1;
            bgit_fill_side (here, &gone->our_mode, gone->our_sha);
            return 0;
        }
    }
    if (!ours && !theirs && !base) return 0;
    bgit_merge_path *result = bgit_path_new (merge, item->path);
    if (!result) return -1;
    result->absent = item->absent;
    result->note = item->note;
    item->note = NULL;
    bgit_fill_side (base, &result->base_mode, result->base_sha);
    bgit_fill_side (ours, &result->our_mode, result->our_sha);
    bgit_fill_side (theirs, &result->their_mode, result->their_sha);
    if (item->how == BGIT_ITEM_STAGES) {
        result->kind = BGIT_MERGE_OTHER;
        result->stale = item->stale;
        result->mode = item->mode;
        memcpy (result->sha, item->sha, 41);
        result->text = item->text;
        result->len = item->len;
        item->text = NULL;
        return 0;
    }
    if (item->how != BGIT_ITEM_DELETED) {
        const bgit_index_entry *settled = NULL;
        int done = 1;
        if (bgit_same_entry (ours, theirs)) settled = ours;      /* both agree */
        else if (bgit_same_entry (base, ours)) settled = theirs; /* only they touched it */
        else if (bgit_same_entry (base, theirs)) settled = ours; /* only we did */
        else done = 0;
        if (done) {
            bgit_fill_side (settled, &result->mode, result->sha);
            if (result->note) result->kind = BGIT_MERGE_OTHER;
            return 0;
        }
    }
    if (!ours || !theirs) {
        /* One side deleted what the other changed. The side that still has it
           keeps it in the working tree, as git leaves it. */
        result->kind = BGIT_MERGE_MODIFY_DELETE;
        result->deleted_in_ours = !ours;
        bgit_fill_side (ours ? ours : theirs, &result->mode, result->sha);
        if (item->how == BGIT_ITEM_DELETED && bgit_same_entry (base, ours ? ours : theirs))
            result->kind = BGIT_MERGE_OTHER;
        return 0;
    }
    if (BGIT_KIND (ours) != BGIT_KIND (theirs)) {
        /* A file here and a link there: the file gets another name, and the
           base goes with the one it is like. */
        int move_ours = BGIT_KIND (ours) == 0100000;
        char *name = bgit_name_beside (merge, item->path,
                                       move_ours ? merge->our_label : merge->their_label);
        if (!name) return -1;
        bgit_merge_path *second = bgit_path_new (merge, name);
        free (name);
        if (!second) return -1;
        result = second - 1;
        result->kind = second->kind = BGIT_MERGE_OTHER;
        int with_file = base && BGIT_KIND (base) == 0100000;
        bgit_fill_side (with_file ? base : NULL, &second->base_mode, second->base_sha);
        bgit_fill_side (with_file ? NULL : base, &result->base_mode, result->base_sha);
        if (move_ours) {
            bgit_fill_side (ours, &second->our_mode, second->our_sha);
            /* The file at this name is replaced; its stage is over there. */
            bgit_fill_side (NULL, &result->our_mode, result->our_sha);
        } else {
            bgit_fill_side (theirs, &second->their_mode, second->their_sha);
            bgit_fill_side (NULL, &result->their_mode, result->their_sha);
        }
        second->absent = 1;
        bgit_fill_side (move_ours ? theirs : ours, &result->mode, result->sha);
        bgit_fill_side (move_ours ? ours : theirs, &second->mode, second->sha);
        return bgit_note_add (&result->note, bgit_text_of (
            "CONFLICT (distinct types): %s had different types on each side; renamed "
            "one of them so each can be recorded somewhere.\n", item->path));
    }
    result->mode = bgit_merge_mode (item);
    if (BGIT_KIND (ours) == 0160000 && bgit_merge_submodule) {
        char one[41], two[41], old[41], *said = NULL;
        bgit_sha_to_hex (ours->sha, one);
        bgit_sha_to_hex (theirs->sha, two);
        if (base) bgit_sha_to_hex (base->sha, old);
        bgit_sha_to_hex (ours->sha, result->sha);
        int settled = bgit_merge_submodule (item->path, base ? old : NULL, one, two, result->sha,
                                            &said, &result->advice);
        if (!said || bgit_note_add (&result->note, said) < 0) return -1;
        if (!settled) result->kind = base ? BGIT_MERGE_CONTENT : BGIT_MERGE_ADD_ADD;
        return 0;
    }
    if (BGIT_KIND (ours) != 0100000) {
        /* Two links or two submodules cannot be mixed: ours stays. */
        if (bgit_merge_favor != BGIT_FAVOR_NONE) {
            bgit_fill_side (bgit_merge_favor == BGIT_FAVOR_OURS ? ours : theirs,
                            &result->mode, result->sha);
            return 0;
        }
        result->kind = base ? BGIT_MERGE_CONTENT : BGIT_MERGE_ADD_ADD;
        bgit_sha_to_hex (ours->sha, result->sha);
        return 0;
    }
    if (!memcmp (ours->sha, theirs->sha, 20) ||
        (base && !memcmp (base->sha, theirs->sha, 20))) {
        bgit_sha_to_hex (ours->sha, result->sha);
        return 0;
    }
    if (base && !memcmp (base->sha, ours->sha, 20)) {
        bgit_sha_to_hex (theirs->sha, result->sha);
        return 0;
    }
    int rc = bgit_merge_lines (merge, item, item->path, result);
    if (rc < 0) return -1;
    result->kind = !rc ? BGIT_MERGE_AUTO : base ? BGIT_MERGE_CONTENT : BGIT_MERGE_ADD_ADD;
    return 0;
}

/* Bring the files one side renamed together with what the other side did to
   them by the old name. */
static int
bgit_items_rename (struct bgit_merge_ctx *merge, const struct bgit_moves *mine,
                   const struct bgit_moves *other, int in_ours)
{
    const char *here = in_ours ? merge->our_label : merge->their_label;
    const char *there = in_ours ? merge->their_label : merge->our_label;
    for (size_t i = 0; i < mine->n; i++) {
        const char *from = mine->entries[i].from, *to = mine->entries[i].path;
        struct bgit_item *old = bgit_item_at (merge, from), *new = bgit_item_at (merge, to);
        if (!old || !new || !old->base) continue;
        const char *also = bgit_moved_to (other, from);
        const bgit_index_entry *left = in_ours ? old->theirs : old->ours;
        const bgit_index_entry *blocked = in_ours ? new->theirs : new->ours;
        if (also && !strcmp (also, to)) {
            if (!in_ours) continue;                 /* both did the same */
            new->base = old->base;
            old->base = NULL;
            continue;
        }
        if (also) {
            struct bgit_item *second = bgit_item_at (merge, also);
            if (!in_ours || blocked || !second || second->ours) continue;
            struct bgit_item both = { .base = old->base, .ours = new->ours,
                                      .theirs = second->theirs, .path = from,
                                      .our_name = to, .their_name = also };
            bgit_merge_path merged;
            memset (&merged, 0, sizeof merged);
            uint32_t mode = bgit_merge_mode (&both);
            int rc = 0;
            if (!memcmp (both.ours->sha, both.theirs->sha, 20) ||
                !memcmp (both.base->sha, both.theirs->sha, 20))
                bgit_sha_to_hex (both.ours->sha, merged.sha);
            else if (!memcmp (both.base->sha, both.ours->sha, 20))
                bgit_sha_to_hex (both.theirs->sha, merged.sha);
            else rc = bgit_merge_lines (merge, &both, from, &merged);
            if (rc < 0) return -1;
            struct bgit_item *sides[2] = { new, second };
            for (int s = 0; s < 2; s++) {
                bgit_index_entry *made = calloc (1, sizeof *made);
                if (!made || !bgit_keep (merge, (char *) made)) return -1;
                *made = *(s ? both.theirs : both.ours);
                if (!rc && bgit_hex_to_sha (merged.sha, made->sha) < 0) return -1;
                made->mode = mode;
                /* What our side holds is compared by its own id. */
                if (s) sides[s]->theirs = made;
                else {
                    sides[s]->stale = !bgit_same_entry (made, sides[s]->ours);
                    sides[s]->ours = made;
                }
                sides[s]->how = BGIT_ITEM_STAGES;
                sides[s]->mode = mode;
                memcpy (sides[s]->sha, merged.sha, 41);
                if (merged.text) {
                    sides[s]->text = malloc (merged.len + 1);
                    if (!sides[s]->text) return -1;
                    memcpy (sides[s]->text, merged.text, merged.len);
                    sides[s]->len = merged.len;
                }
            }
            free (merged.text);
            free (merged.warning);
            old->how = BGIT_ITEM_STAGES;
            old->mode = 0;
            if (bgit_note_add (&old->note, bgit_text_of (
                    "CONFLICT (rename/rename): %s renamed to %s in %s and to %s in %s.\n",
                    from, to, here, also, there)) < 0)
                return -1;
            continue;
        }
        if (blocked) {
            /* The other side has a file of its own by the new name. What it
               did to the old one goes into ours first. */
            if (left && memcmp (left->sha, old->base->sha, 20)) continue;
            if (in_ours) old->theirs = NULL;
            else old->ours = NULL, old->drop = 1;
            old->base = NULL;
            continue;
        }
        new->base = old->base;
        if (in_ours) {
            new->theirs = left;
            new->their_name = from;
            old->theirs = NULL;
        } else {
            new->ours = left;
            new->our_name = from;
            new->absent = 1;
            old->ours = NULL;
            old->drop = 1;
        }
        old->base = NULL;
        if (!left) {
            new->how = BGIT_ITEM_DELETED;
            if (bgit_note_add (&new->note, bgit_text_of (
                    "CONFLICT (rename/delete): %s renamed to %s in %s, but deleted in %s.\n",
                    from, to, here, there)) < 0)
                return -1;
        }
    }
    return 0;
}

static int
bgit_item_cmp (const void *a, const void *b)
{
    return strcmp (((const struct bgit_item *) a)->path,
                   ((const struct bgit_item *) b)->path);
}

/* Files one side added in a directory the other side renamed: git suggests
   the new directory, and leaves it to the user. */
static int
bgit_items_follow (struct bgit_merge_ctx *merge, const struct bgit_moves *moves,
                   const struct bgit_moves *adders, int in_ours)
{
    const bgit_index_entry *side = in_ours ? merge->ours : merge->theirs;
    size_t n_side = in_ours ? merge->n_ours : merge->n_theirs, n = merge->n_items;
    if (!moves->n) return 0;
    for (size_t i = 0; i < n; i++) {
        struct bgit_item *item = &merge->items[i];
        const bgit_index_entry *added = in_ours ? item->theirs : item->ours;
        if (item->base || !added || (in_ours ? item->ours : item->theirs)) continue;
        int renamed = 0;
        for (size_t j = 0; j < adders->n; j++)
            renamed |= !strcmp (adders->entries[j].path, item->path);
        if (renamed) continue;
        char *name = bgit_directory_moved (moves, side, n_side, item->path);
        if (!name) continue;
        if (bgit_item_at (merge, name)) { free (name); continue; }
        if (!bgit_keep (merge, name)) return -1;
        struct bgit_item *fresh = &merge->items[merge->n_items];
        memset (fresh, 0, sizeof *fresh);
        fresh->path = fresh->our_name = fresh->their_name = name;
        fresh->note = bgit_text_of (
            "CONFLICT (file location): %s added in %s inside a directory that was renamed "
            "in %s, suggesting it should perhaps be moved to %s.\n", item->path,
            in_ours ? merge->their_label : merge->our_label,
            in_ours ? merge->our_label : merge->their_label, name);
        if (!fresh->note) return -1;
        merge->n_items++;
        if (in_ours) {
            fresh->theirs = added;
            item->theirs = NULL;
        } else {
            fresh->ours = added;
            fresh->absent = 1;
            item->ours = NULL;
            item->drop = 1;
        }
        /* Kept in order, for names are looked up in it. */
        qsort (merge->items, merge->n_items, sizeof *merge->items, bgit_item_cmp);
        i = (size_t) -1;
        n = merge->n_items;
    }
    return 0;
}

static int
bgit_path_cmp (const void *a, const void *b)
{
    return strcmp (((const bgit_merge_path *) a)->path,
                   ((const bgit_merge_path *) b)->path);
}

/* A file and a directory of one name: the file gets a name beside it. */
static int
bgit_paths_part (struct bgit_merge_ctx *merge)
{
    size_t n = merge->n_paths;
    qsort (merge->paths, n, sizeof *merge->paths, bgit_path_cmp);
    for (size_t i = 0; i < n; i++) {
        bgit_merge_path *path = &merge->paths[i];
        if (!path->mode) continue;
        size_t len = strlen (path->path);
        int below = 0;
        for (size_t j = i + 1; j < n && !below; j++) {
            const char *other = merge->paths[j].path;
            if (strncmp (other, path->path, len)) break;
            below = other[len] == '/' && merge->paths[j].mode;
            if ((unsigned char) other[len] > '/') break;
        }
        if (!below) continue;
        int from_ours = path->our_mode != 0;
        const char *label = from_ours ? merge->our_label : merge->their_label;
        char *name = bgit_name_beside (merge, path->path, label);
        if (!name) return -1;
        bgit_merge_path *moved = bgit_path_new (merge, name);
        free (name);
        if (!moved) return -1;
        char *kept = moved->path;
        *moved = *path;
        moved->path = kept;
        path->note = path->warning = path->advice = path->text = NULL;
        path->len = 0;
        path->mode = 0;
        path->sha[0] = '\0';
        path->kind = BGIT_MERGE_CLEAN;
        path->lines = 0;
        moved->absent = 1;
        if (moved->kind == BGIT_MERGE_CLEAN || moved->kind == BGIT_MERGE_AUTO) {
            moved->kind = BGIT_MERGE_OTHER;
            moved->base_mode = 0;
            if (from_ours) moved->their_mode = 0;
        }
        if (bgit_note_add (&moved->note, bgit_text_of (
                "CONFLICT (file/directory): directory in the way of %s from %s; moving it "
                "to %s instead.\n", path->path, label, moved->path)) < 0)
            return -1;
    }
    qsort (merge->paths, merge->n_paths, sizeof *merge->paths, bgit_path_cmp);
    return 0;
}

int
bgit_merge_trees (bgit_odb *odb, const char *objects_dir, const char *base_tree,
                  const char *our_tree, const char *their_tree,
                  const char *our_label, const char *their_label,
                  bgit_merge_path **out, size_t *n_out)
{
    struct bgit_merge_ctx merge;
    struct bgit_moves ours = { NULL, 0 }, theirs = { NULL, 0 };
    memset (&merge, 0, sizeof merge);
    merge.odb = odb;
    merge.objects_dir = objects_dir;
    merge.our_label = our_label;
    merge.their_label = their_label;
    int rc = -1;

    if ((base_tree && bgit_read_tree (odb, base_tree, &merge.base, &merge.n_base) < 0) ||
        (our_tree && bgit_read_tree (odb, our_tree, &merge.ours, &merge.n_ours) < 0) ||
        (their_tree && bgit_read_tree (odb, their_tree, &merge.theirs,
                                       &merge.n_theirs) < 0))
        goto done;
    if (merge.n_base > 1)
        qsort (merge.base, merge.n_base, sizeof *merge.base, bgit_index_path_cmp);
    if (merge.n_ours > 1)
        qsort (merge.ours, merge.n_ours, sizeof *merge.ours, bgit_index_path_cmp);
    if (merge.n_theirs > 1)
        qsort (merge.theirs, merge.n_theirs, sizeof *merge.theirs, bgit_index_path_cmp);

    /* A path may leave a second one beside it, twice at the most. */
    size_t room = merge.n_base + merge.n_ours + merge.n_theirs;
    merge.items = calloc (2 * room + 1, sizeof *merge.items);
    merge.paths = calloc (8 * room + 1, sizeof *merge.paths);
    if (!merge.items || !merge.paths) goto done;

    /* Every path any of the three trees knows, in order, each seen once. */
    size_t i = 0, j = 0, k = 0;
    while (i < merge.n_ours || j < merge.n_theirs || k < merge.n_base) {
        const char *path = NULL;
        if (i < merge.n_ours) path = merge.ours[i].path;
        if (j < merge.n_theirs && (!path || strcmp (merge.theirs[j].path, path) < 0))
            path = merge.theirs[j].path;
        if (k < merge.n_base && (!path || strcmp (merge.base[k].path, path) < 0))
            path = merge.base[k].path;
        struct bgit_item *item = &merge.items[merge.n_items++];
        item->path = item->our_name = item->their_name = path;
        if (i < merge.n_ours && !strcmp (merge.ours[i].path, path))
            item->ours = &merge.ours[i++];
        if (j < merge.n_theirs && !strcmp (merge.theirs[j].path, path))
            item->theirs = &merge.theirs[j++];
        if (k < merge.n_base && !strcmp (merge.base[k].path, path))
            item->base = &merge.base[k++];
    }

    if (bgit_moves_find (&merge, merge.ours, merge.n_ours, merge.theirs, merge.n_theirs,
                         &ours) < 0 ||
        bgit_moves_find (&merge, merge.theirs, merge.n_theirs, merge.ours, merge.n_ours,
                         &theirs) < 0 ||
        bgit_items_rename (&merge, &ours, &theirs, 1) < 0 ||
        bgit_items_rename (&merge, &theirs, &ours, 0) < 0 ||
        bgit_items_follow (&merge, &ours, &theirs, 1) < 0 ||
        bgit_items_follow (&merge, &theirs, &ours, 0) < 0)
        goto done;
    /* What has to be merged line by line is read, so it is fetched at once. */
    unsigned char (*ids)[20] = bgit_odb_partial (odb) ? malloc ((3 * merge.n_items + 1) * sizeof *ids)
                                                      : NULL;
    size_t n_ids = 0;
    for (i = 0; ids && i < merge.n_items; i++) {
        const bgit_index_entry *side[3] = { merge.items[i].ours, merge.items[i].theirs,
                                            merge.items[i].base };
        if (!side[0] || !side[1] || bgit_same_entry (side[0], side[1]) ||
            bgit_same_entry (side[2], side[0]) || bgit_same_entry (side[2], side[1]))
            continue;
        for (int s = 0; s < 3; s++)
            if (side[s] && side[s]->mode != 0160000) memcpy (ids[n_ids++], side[s]->sha, 20);
    }
    bgit_odb_gather (odb, (const unsigned char (*)[20]) ids, n_ids);
    free (ids);
    for (i = 0; i < merge.n_items; i++)
        if (bgit_item_settle (&merge, &merge.items[i]) < 0) goto done;
    if (bgit_paths_part (&merge) < 0) goto done;

    /* What git says about each. */
    for (i = 0; i < merge.n_paths; i++) {
        bgit_merge_path *path = &merge.paths[i];
        if (path->lines &&
            bgit_note_add (&path->note, bgit_text_of ("Auto-merging %s\n", path->path)) < 0)
            goto done;
        if ((path->kind == BGIT_MERGE_CONTENT || path->kind == BGIT_MERGE_ADD_ADD) &&
            bgit_note_add (&path->note, bgit_text_of (
                "CONFLICT (%s): Merge conflict in %s\n",
                (path->mode & 0170000) == 0160000 ? "submodule"
                : path->kind == BGIT_MERGE_CONTENT ? "content" : "add/add",
                path->path)) < 0)
            goto done;
        const char *kept = path->deleted_in_ours ? their_label : our_label;
        if (path->kind == BGIT_MERGE_MODIFY_DELETE &&
            bgit_note_add (&path->note, bgit_text_of (
                "CONFLICT (modify/delete): %s deleted in %s and modified in %s.%s"
                "Version %s of %s left in tree.\n", path->path,
                path->deleted_in_ours ? our_label : their_label, kept,
                bgit_merge_plain ? " " : "  ", kept,
                path->path)) < 0)
            goto done;
    }
    rc = 0;

done:
    for (i = 0; i < merge.n_items; i++) {
        free (merge.items[i].note);
        free (merge.items[i].text);
    }
    for (i = 0; i < merge.n_made; i++) free (merge.made[i]);
    free (merge.made);
    free (merge.items);
    bgit_diff_free (ours.entries, ours.n);
    bgit_diff_free (theirs.entries, theirs.n);
    bgit_index_free_entries (merge.base, merge.n_base);
    bgit_index_free_entries (merge.ours, merge.n_ours);
    bgit_index_free_entries (merge.theirs, merge.n_theirs);
    if (rc < 0) {
        bgit_merge_paths_free (merge.paths, merge.n_paths);
        return -1;
    }
    *out = merge.paths;
    *n_out = merge.n_paths;
    return 0;
}
