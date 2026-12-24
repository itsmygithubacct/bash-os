/* SPDX-License-Identifier: MIT */
/* _git/rename.c — noticing that a file was renamed. See rename.h.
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

#include <sys/stat.h>

#include "diff.h"
#include "odb.h"
#include "rename.h"
#include "worktree.h"
#include "repo.h"

/* One run of bytes as git cuts them: up to a newline, or 64 bytes. */
struct bgit_chunk {
    unsigned long hash;      /* of the chunk's bytes */
    unsigned int length;     /* how many bytes it holds */
};

struct bgit_chunks {
    struct bgit_chunk *items;
    size_t n, cap;
    unsigned long size;
};

static int
bgit_chunk_cmp (const void *a, const void *b)
{
    const struct bgit_chunk *left = a, *right = b;
    if (left->hash < right->hash) return -1;
    if (left->hash > right->hash) return 1;
    return 0;
}

/* Cut a blob into chunks and count the bytes of each. In a text a CR before a
   newline is left out, so that other line ends do not make another file. */
static int
bgit_chunk_file (const unsigned char *data, size_t len, struct bgit_chunks *out)
{
    memset (out, 0, sizeof *out);
    out->size = (unsigned long) len;
    int text = !memchr (data, 0, len < 8000 ? len : 8000);
    const unsigned long seed = 1469598103934665603UL;
    unsigned long hash = seed;
    size_t run = 0;
    for (size_t i = 0; i < len; i++) {
        if (!text || data[i] != '\r' || i + 1 == len || data[i + 1] != '\n') {
            hash ^= data[i];
            hash *= 1099511628211UL;
            run++;
            if (data[i] != '\n' && run < 64 && i + 1 < len) continue;
        } else continue;
        if (out->n == out->cap) {
            size_t next = out->cap ? out->cap * 2 : 64;
            struct bgit_chunk *grown = realloc (out->items, next * sizeof *grown);
            if (!grown) { free (out->items); return -1; }
            out->items = grown;
            out->cap = next;
        }
        out->items[out->n].hash = hash;
        out->items[out->n].length = (unsigned int) run;
        out->n++;
        hash = seed;
        run = 0;
    }
    if (out->n > 1) qsort (out->items, out->n, sizeof *out->items, bgit_chunk_cmp);
    return 0;
}

/* How many of the source's bytes survive in chunks the destination has. */
static unsigned long
bgit_copied (const struct bgit_chunks *src, const struct bgit_chunks *dst)
{
    unsigned long copied = 0;
    size_t i = 0, j = 0;
    while (i < src->n && j < dst->n) {
        if (src->items[i].hash < dst->items[j].hash) { i++; continue; }
        if (src->items[i].hash > dst->items[j].hash) { j++; continue; }
        /* The same chunk on both sides: count it once, as often as the
           thinner side holds it. */
        unsigned long source_bytes = 0, dest_bytes = 0;
        unsigned long hash = src->items[i].hash;
        while (i < src->n && src->items[i].hash == hash)
            source_bytes += src->items[i++].length;
        while (j < dst->n && dst->items[j].hash == hash)
            dest_bytes += dst->items[j++].length;
        copied += source_bytes < dest_bytes ? source_bytes : dest_bytes;
    }
    return copied;
}

static int
bgit_read_blob (bgit_odb *odb, const char *sha, unsigned char **data, size_t *len)
{
    *data = NULL;
    *len = 0;
    if (!sha || !*sha) {
        *data = calloc (1, 1);
        return *data ? 0 : -1;
    }
    enum bgit_type type;
    return bgit_odb_read (odb, sha, &type, data, len);
}

/* The same, for a comparison that ends at the working tree: what is there
   has been hashed but not written down, so it is read from the file when
   the object store has not got it. */
static int
bgit_read_side (bgit_odb *odb, const bgit_repo *repo, const char *sha,
                const char *path, unsigned char **data, size_t *len)
{
    if (bgit_read_blob (odb, sha, data, len) == 0) return 0;
    if (!repo || !repo->work_tree || !path) return -1;
    char full[4096];
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
        (int) sizeof full)
        return -1;
    struct stat st;
    if (lstat (full, &st) < 0 || bgit_worktree_read (full, &st, 0, data, len) < 0)
        return -1;
    if (!strcmp (odb->lost, sha)) *odb->lost = '\0';    /* it was never in there */
    return 0;
}

/* One file of a search, cut up once and compared many times. */
struct bgit_side {
    int state;                     /* 1 when read, -1 when it cannot be */
    struct bgit_chunks chunks;
};

static int
bgit_score_chunks (const struct bgit_chunks *src, const struct bgit_chunks *dst,
                   int minimum)
{
    unsigned long max_size = src->size > dst->size ? src->size : dst->size;
    unsigned long delta = src->size + dst->size - max_size;
    delta = max_size - delta;
    /* Too different in size to be worth measuring: git gives up when the
       difference alone puts the score under the threshold. */
    if (!max_size || max_size * (unsigned long) (BGIT_RENAME_MAX_SCORE - minimum) <
                     delta * BGIT_RENAME_MAX_SCORE)
        return 0;
    return (int) (bgit_copied (src, dst) * BGIT_RENAME_MAX_SCORE / max_size);
}

static int
bgit_side_read (bgit_odb *odb, const bgit_repo *repo, const char *sha,
                const char *path, struct bgit_side *side)
{
    unsigned char *data = NULL;
    size_t len = 0;
    if (side->state) return side->state;
    side->state = -1;
    if (bgit_read_side (odb, repo, sha, path, &data, &len) < 0) return -1;
    if (bgit_chunk_file (data, len, &side->chunks) == 0) side->state = 1;
    free (data);
    return side->state;
}

int
bgit_similarity (bgit_odb *odb, const char *old_sha, const char *new_sha)
{
    if (old_sha && new_sha && *old_sha && !strcmp (old_sha, new_sha))
        return BGIT_RENAME_MAX_SCORE;
    struct bgit_side was, now;
    memset (&was, 0, sizeof was);
    memset (&now, 0, sizeof now);
    int score = 0;
    if (bgit_side_read (odb, NULL, old_sha, NULL, &was) > 0 &&
        bgit_side_read (odb, NULL, new_sha, NULL, &now) > 0)
        score = bgit_score_chunks (&was.chunks, &now.chunks, BGIT_RENAME_THRESHOLD);
    free (was.chunks.items);
    free (now.chunks.items);
    return score;
}

unsigned long
bgit_damage (const char *from, size_t from_len, const char *to, size_t to_len)
{
    struct bgit_chunks src, dst;
    if (bgit_chunk_file ((const unsigned char *) from, from_len, &src) < 0)
        return 0;
    if (bgit_chunk_file ((const unsigned char *) to, to_len, &dst) < 0) {
        free (src.items);
        return 0;
    }
    unsigned long copied = bgit_copied (&src, &dst);
    free (src.items);
    free (dst.items);
    return (unsigned long) from_len - copied + (unsigned long) to_len - copied;
}

/* A file another one can have come from: an entry of the list that went
   away or changed, or one of the files nothing happened to. */
struct bgit_source {
    const bgit_diff_entry *entry;
    int used;                 /* how many are from it, itself included */
    struct bgit_side side;
};

/* One possible pairing, while the best ones are being chosen. */
struct bgit_pair {
    size_t source, added;     /* its number, and the entry's */
    size_t order;
    int score, same_name;
};

static int
bgit_pair_cmp (const void *a, const void *b)
{
    const struct bgit_pair *left = a, *right = b;
    if (left->score != right->score) return right->score - left->score;
    if (left->same_name != right->same_name)
        return right->same_name - left->same_name;
    return left->order < right->order ? -1 : 1;
}

static const char *
bgit_last_name (const char *path)
{
    const char *slash = strrchr (path, '/');
    return slash ? slash + 1 : path;
}

static int
bgit_regular (uint32_t mode)
{
    return (mode & 0170000) == 0100000;
}

/* ADDED came from SOURCE. */
static int
bgit_pair_up (bgit_diff_entry *added, struct bgit_source *source, int score)
{
    char *from = strdup (source->entry->path);
    if (!from) return -1;
    free (added->from);
    added->from = from;
    added->status = 'R';
    added->score = score;
    added->old_mode = source->entry->old_mode;
    memcpy (added->old_sha, source->entry->old_sha, 41);
    source->used++;
    return 0;
}

/* What a search needs to read files with. */
struct bgit_search {
    bgit_odb *odb;
    const bgit_repo *repo;
    int minimum;
    int worktree_gone;             /* the working tree is the old side */
    struct bgit_side *added;       /* for each entry */
};

static int
bgit_score (const struct bgit_search *search, struct bgit_source *source,
            const bgit_diff_entry *added, size_t which)
{
    const bgit_diff_entry *was = source->entry;
    if (bgit_side_read (search->odb, search->repo, was->old_sha,
                        search->worktree_gone ? was->path : NULL, &source->side) < 0 ||
        bgit_side_read (search->odb, search->repo, added->new_sha,
                        search->worktree_gone ? NULL : added->path,
                        &search->added[which]) < 0)
        return 0;
    return bgit_score_chunks (&source->side.chunks, &search->added[which].chunks,
                              search->minimum);
}

/* A name only one file that is gone has, and only one that is new, is a good
   guess at a rename: where the two are alike enough, that settles it. */
static int
bgit_pair_names (const struct bgit_search *search, bgit_diff_entry *list,
                 size_t count, struct bgit_source *sources, size_t n_sources)
{
    int enough = search->minimum + (BGIT_RENAME_MAX_SCORE - search->minimum) / 2;
    for (size_t i = 0; i < n_sources; i++) {
        if (sources[i].used || !bgit_regular (sources[i].entry->old_mode)) continue;
        const char *name = bgit_last_name (sources[i].entry->path);
        size_t found = count, many = 0;
        for (size_t k = 0; k < n_sources && !many; k++)
            many = k != i && !sources[k].used &&
                   !strcmp (bgit_last_name (sources[k].entry->path), name);
        for (size_t k = 0; k < count && !many; k++) {
            if (list[k].status != 'A' ||
                strcmp (bgit_last_name (list[k].path), name))
                continue;
            many = found < count;
            found = k;
        }
        if (many || found == count || !bgit_regular (list[found].new_mode))
            continue;
        int score = bgit_score (search, &sources[i], &list[found], found);
        if (score >= enough && bgit_pair_up (&list[found], &sources[i], score) < 0)
            return -1;
    }
    return 0;
}

int
bgit_detect_moves (bgit_odb *odb, const bgit_repo *repo,
                   const bgit_rename_options *options,
                   bgit_diff_entry **entries, size_t *n)
{
    static const bgit_rename_options usual;
    if (!options) options = &usual;
    size_t count = *n, n_sources = 0, n_added = 0;
    bgit_diff_entry *list = *entries;
    int minimum = options->minimum ? options->minimum : BGIT_RENAME_THRESHOLD;
    for (size_t i = 0; i < count; i++) n_added += list[i].status == 'A';
    if (!n_added) return 0;
    int status = -1;

    struct bgit_source *sources =
        calloc (count + options->n_others + 1, sizeof *sources);
    struct bgit_pair *pairs = NULL;
    size_t n_pairs = 0, cap = 0;
    struct bgit_search search = { odb, repo, minimum, options->gone_in_worktree,
                                  calloc (count + 1, sizeof (struct bgit_side)) };
    if (!sources || !search.added) goto oom;
    for (size_t i = 0; i < count; i++) {
        int gone = list[i].status == 'D';
        if (!gone && (!options->copies || list[i].status == 'A' ||
                      list[i].status == 'U' || !*list[i].old_sha))
            continue;
        sources[n_sources].entry = &list[i];
        sources[n_sources++].used = !gone;
    }
    for (size_t i = 0; options->copies && i < options->n_others; i++) {
        sources[n_sources].entry = &options->others[i];
        sources[n_sources++].used = 1;
    }

    /* Content that is the same on both sides pairs first, as git pairs it,
       and the search for near matches never reconsiders those. One nothing
       came from yet is preferred, and then one of the same name. */
    for (size_t added = 0; added < count; added++) {
        if (list[added].status != 'A') continue;
        size_t best = 0;
        int best_worth = -1;
        for (size_t k = 0; k < n_sources && best_worth < 2; k++) {
            const bgit_diff_entry *was = sources[k].entry;
            if (strcmp (was->old_sha, list[added].new_sha) || !*was->old_sha ||
                (sources[k].used && !options->copies))
                continue;
            if ((!bgit_regular (was->old_mode) ||
                 !bgit_regular (list[added].new_mode)) &&
                was->old_mode != list[added].new_mode)
                continue;
            int worth = !sources[k].used +
                        !strcmp (bgit_last_name (was->path),
                                 bgit_last_name (list[added].path));
            if (worth > best_worth) { best = k; best_worth = worth; }
        }
        if (best_worth >= 0 &&
            bgit_pair_up (&list[added], &sources[best], BGIT_RENAME_MAX_SCORE) < 0)
            goto oom;
    }
    if (minimum >= BGIT_RENAME_MAX_SCORE) goto settle;
    if (bgit_odb_partial (odb)) {
        /* What may still be alike is read: all that is new, and where it may be from. */
        size_t new_ones = 0, many = 0;
        bgit_diff_entry *read = calloc (count + n_sources + 1, sizeof *read);
        for (size_t i = 0; read && i < count; i++)
            if (list[i].status == 'A' && bgit_regular (list[i].new_mode)) read[new_ones++] = list[i];
        many = new_ones;
        for (size_t k = 0; read && k < n_sources; k++)
            if ((!sources[k].used || options->copies) && bgit_regular (sources[k].entry->old_mode)) {
                read[many] = *sources[k].entry;
                read[many++].new_mode = 0;
            }
        if (new_ones && many > new_ones) bgit_diff_gather (odb, read, many);
        free (read);
    }
    if (!options->copies &&
        bgit_pair_names (&search, list, count, sources, n_sources) < 0)
        goto oom;

    /* Then the near matches, best first. Of each new file only the four best
       are kept in mind. */
    for (size_t added = 0; added < count; added++) {
        if (list[added].status != 'A' || !bgit_regular (list[added].new_mode))
            continue;
        size_t first = n_pairs;
        for (size_t k = 0; k < n_sources; k++) {
            const bgit_diff_entry *was = sources[k].entry;
            if ((sources[k].used && !options->copies) ||
                !bgit_regular (was->old_mode))
                continue;
            struct bgit_pair pair;
            pair.score = bgit_score (&search, &sources[k], &list[added], added);
            if (pair.score < minimum) continue;
            pair.source = k;
            pair.added = added;
            pair.same_name = !strcmp (bgit_last_name (was->path),
                                      bgit_last_name (list[added].path));
            size_t at = n_pairs;
            if (n_pairs - first == 4) {
                /* The poorest of the four makes room, if it is poorer. */
                at = first;
                for (size_t i = first + 1; i < n_pairs; i++)
                    if (bgit_pair_cmp (&pairs[i], &pairs[at]) > 0) at = i;
                if (pair.score < pairs[at].score ||
                    (pair.score == pairs[at].score &&
                     pair.same_name <= pairs[at].same_name))
                    continue;
            } else if (n_pairs == cap) {
                size_t next = cap ? cap * 2 : 32;
                struct bgit_pair *grown = realloc (pairs, next * sizeof *grown);
                if (!grown) goto oom;
                pairs = grown;
                cap = next;
            }
            pair.order = at;
            pairs[at] = pair;
            if (at == n_pairs) n_pairs++;
        }
    }
    if (n_pairs > 1) qsort (pairs, n_pairs, sizeof *pairs, bgit_pair_cmp);
    /* What is gone goes to one new file before anything is said to have been
       copied. */
    for (int again = 0; again <= !!options->copies; again++)
        for (size_t i = 0; i < n_pairs; i++) {
            bgit_diff_entry *added = &list[pairs[i].added];
            struct bgit_source *source = &sources[pairs[i].source];
            if (added->status != 'A' || (source->used && !again)) continue;
            if (bgit_pair_up (added, source, pairs[i].score) < 0) goto oom;
        }

settle:
    /* Where several files are from one that is gone, the last of them is
       what it was renamed to and the others are copies. */
    if (options->copies)
        for (size_t i = 0; i < count; i++) {
            if (list[i].status != 'R') continue;
            for (size_t k = 0; k < n_sources; k++)
                if (!strcmp (sources[k].entry->path, list[i].from)) {
                    if (--sources[k].used > 0) list[i].status = 'C';
                    break;
                }
        }
    /* The deletions that were paired away are no longer changes of their
       own. */
    size_t kept = 0;
    for (size_t i = 0; i < count; i++) {
        int away = 0;
        for (size_t k = 0; list[i].status == 'D' && k < count && !away; k++)
            away = list[k].from && list[k].status != 'D' && k != i &&
                   (list[k].status == 'R' || list[k].status == 'C') &&
                   !strcmp (list[k].from, list[i].path);
        if (away) {
            /* Out of the way now, dropped when nothing looks at it. */
            list[i].status = 0;
        }
    }
    for (size_t i = 0; i < count; i++) {
        if (!list[i].status) {
            free (list[i].path);
            free (list[i].from);
            continue;
        }
        list[kept++] = list[i];
    }
    *n = kept;
    status = 0;
oom:
    for (size_t i = 0; sources && i < n_sources; i++)
        free (sources[i].side.chunks.items);
    for (size_t i = 0; search.added && i < count; i++)
        free (search.added[i].chunks.items);
    free (search.added);
    free (pairs);
    free (sources);
    return status;
}

int
bgit_detect_renames_in (bgit_odb *odb, const bgit_repo *repo,
                        bgit_diff_entry **entries, size_t *n)
{
    return bgit_detect_moves (odb, repo, NULL, entries, n);
}

int
bgit_detect_renames (bgit_odb *odb, bgit_diff_entry **entries, size_t *n)
{
    return bgit_detect_renames_in (odb, NULL, entries, n);
}
