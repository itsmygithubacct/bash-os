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

/* The number git gives a chunk whose bytes were turned into ONE and TWO. Different
   chunks can get the same one, and then count as alike: a score is only git's
   own where this is, too. */
static unsigned long
bgit_chunk_number (uint32_t one, uint32_t two)
{
    return (uint32_t) (one + two * 97) % 107927;
}

/* Cut a blob into chunks and count the bytes of each. In a text a CR before a
   newline is left out, so that other line ends do not make another file. */
static int
bgit_chunk_file (const unsigned char *data, size_t len, struct bgit_chunks *out)
{
    memset (out, 0, sizeof *out);
    out->size = (unsigned long) len;
    int text = !memchr (data, 0, len < 8000 ? len : 8000);
    uint32_t one = 0, two = 0;
    size_t run = 0;
    for (size_t i = 0; i < len; i++) {
        if (!text || data[i] != '\r' || i + 1 == len || data[i + 1] != '\n') {
            /* Both together are turned by seven bits for each byte. */
            uint32_t was = one;
            one = (one << 7 ^ two >> 25) + data[i];
            two = two << 7 ^ was >> 25;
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
        out->items[out->n].hash = bgit_chunk_number (one, two);
        out->items[out->n].length = (unsigned int) run;
        out->n++;
        one = two = 0;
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
    /* No promisor is asked for what may only be the id of a file here. */
    int still = bgit_odb_still, here = repo && repo->work_tree && path;
    if (here) bgit_odb_still = 1;
    int rc = bgit_read_blob (odb, sha, data, len);
    bgit_odb_still = still;
    if (rc == 0 || !here) return rc == 0 ? 0 : -1;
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
    unsigned long copied = bgit_copied (&src, &dst), left = 0;
    for (size_t i = 0; i < dst.n; i++) left += dst.items[i].length;
    free (src.items);
    free (dst.items);
    return (unsigned long) from_len - copied + left - copied;
}

static int
bgit_regular (uint32_t mode)
{
    return (mode & 0170000) == 0100000;
}

/* The usual shares behind -B, and the least size it is for. */
#define BGIT_BREAK_AT 30000
#define BGIT_BREAK_STAYS 36000
#define BGIT_BREAK_SIZE 400

/* Is what became of a file as good as another file? GONE is how much of the old
   one is not there any more, on the scale of scores. */
static int
bgit_rewritten (bgit_odb *odb, const bgit_repo *repo, const bgit_diff_entry *entry,
                int worktree_gone, int least, int *gone)
{
    struct bgit_side was, now;
    int yes = 0;
    *gone = 0;
    if ((entry->old_mode ^ entry->new_mode) & 0170000 &&
        (bgit_regular (entry->old_mode) || bgit_regular (entry->new_mode))) {
        *gone = BGIT_RENAME_MAX_SCORE;
        return 1;
    }
    if (!strcmp (entry->old_sha, entry->new_sha)) return 0;
    memset (&was, 0, sizeof was);
    memset (&now, 0, sizeof now);
    if (bgit_side_read (odb, repo, entry->old_sha, worktree_gone ? entry->path : NULL,
                        &was) > 0 &&
        bgit_side_read (odb, repo, entry->new_sha, worktree_gone ? NULL : entry->path,
                        &now) > 0) {
        unsigned long old = was.chunks.size, new = now.chunks.size;
        unsigned long most = old > new ? old : new, fresh = 0;
        if (old && most >= BGIT_BREAK_SIZE) {
            unsigned long left = bgit_copied (&was.chunks, &now.chunks);
            for (size_t i = 0; i < now.chunks.n; i++) fresh += now.chunks.items[i].length;
            fresh -= left;
            if (left > old) left = old;
            if (fresh + left > new) fresh = left < new ? new - left : 0;
            unsigned long lost = old - left;
            *gone = (int) (lost * BGIT_RENAME_MAX_SCORE / old);
            /* A file of which much was taken out and little put in is still the
               same one, only shorter. */
            int shorter = old * (unsigned long) least < lost * BGIT_RENAME_MAX_SCORE &&
                          fresh * 20 < lost && fresh * 20 < left;
            yes = *gone > least ||
                  ((lost + fresh) * BGIT_RENAME_MAX_SCORE / most >= (unsigned long) least &&
                   !shorter);
        }
    }
    free (was.chunks.items);
    free (now.chunks.items);
    return yes;
}

/* Make two entries, one gone and one new, of each file that was rewritten. */
static int
bgit_take_apart (bgit_odb *odb, const bgit_repo *repo, const bgit_rename_options *options,
                 bgit_diff_entry **entries, size_t *n)
{
    int least = options->break_at ? options->break_at : BGIT_BREAK_AT;
    int stays = options->break_stays ? options->break_stays : BGIT_BREAK_STAYS;
    bgit_diff_entry *list = calloc (*n * 2 + 1, sizeof *list);
    size_t count = 0;
    if (!list) return -1;
    for (size_t i = 0; i < *n; i++) {
        const bgit_diff_entry *entry = &(*entries)[i];
        int gone = 0;
        bgit_diff_entry *old = &list[count++];
        *old = *entry;
        if ((entry->status != 'M' && entry->status != 'T') ||
            entry->old_mode == 0160000 || entry->new_mode == 0160000 ||
            !bgit_rewritten (odb, repo, entry, options->gone_in_worktree, least, &gone))
            continue;
        bgit_diff_entry *new = &list[count];
        *new = *entry;
        if (!(new->path = strdup (entry->path))) {
            /* Both lists name the same paths, so only the copies go. */
            for (size_t k = 0; k < count; k++)
                if (list[k].broken && list[k].status == 'A') free (list[k].path);
            free (list);
            return -1;
        }
        count++;
        old->status = 'D';
        new->status = 'A';
        old->broken = new->broken = 1;
        old->score = new->score = gone < stays ? 0 : gone;
        old->new_mode = new->old_mode = 0;
        *old->new_sha = *new->old_sha = '\0';
    }
    free (*entries);
    *entries = list;
    *n = count;
    return 0;
}

/* Join the halves again where the new one is not from another file. */
static void
bgit_put_together (bgit_diff_entry *list, size_t *n, int sought)
{
    size_t kept = 0;
    for (size_t i = 0; i < *n; i++) {
        bgit_diff_entry *old = &list[i];
        if (!old->broken || old->status != 'D') {
            old->broken = 0;
            list[kept++] = *old;
            continue;
        }
        bgit_diff_entry *new = &list[++i];
        if (new->status == 'A') {
            new->status = (old->old_mode ^ new->new_mode) & 0170000 ? 'T' : 'M';
            new->old_mode = old->old_mode;
            memcpy (new->old_sha, old->old_sha, 41);
        }
        new->broken = 0;
        new->hashed = sought;
        free (old->path);
        free (old->from);
        list[kept++] = *new;
    }
    *n = kept;
}

/* A file another one can have come from: an entry of the list that went
   away or changed, or one of the files nothing happened to. */
struct bgit_source {
    const bgit_diff_entry *entry;
    int used;                 /* how many are from it, itself included */
    int taken;                /* a new file was paired with it */
    int same;                 /* one of the same content */
    struct bgit_side side;
};

/* One possible pairing, while the best ones are being chosen. */
struct bgit_pair {
    size_t source, added;     /* its number, and the entry's */
    size_t order;
    int score, same_name;
};

static int
bgit_source_cmp (const void *a, const void *b)
{
    const struct bgit_source *left = a, *right = b;
    return strcmp (left->entry->path, right->entry->path);
}

static int
bgit_pair_cmp (const void *a, const void *b)
{
    const struct bgit_pair *left = a, *right = b;
    if (left->score != right->score) return right->score - left->score;
    if (left->same_name != right->same_name)
        return right->same_name - left->same_name;
    return left->order < right->order ? -1 : 1;
}

struct bgit_rename_cut bgit_rename_cut;

int
bgit_rename_limit (const bgit_config *cfg, const char *key)
{
    int limit = 0;
    const char *value = bgit_config_get (cfg, key);
    if (!value) value = bgit_config_get (cfg, "diff.renamelimit");
    if (!value || bgit_config_number (value, &limit)) return 0;
    return limit > 0 ? limit : -1;
}

static const char *
bgit_last_name (const char *path)
{
    const char *slash = strrchr (path, '/');
    return slash ? slash + 1 : path;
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
    source->taken = 1;
    return 0;
}

/* One of the sources or of the entries, by what it is looked for with. */
struct bgit_named {
    const char *name;
    size_t at;
};

static int
bgit_named_cmp (const void *a, const void *b)
{
    const struct bgit_named *left = a, *right = b;
    int order = strcmp (left->name, right->name);
    return order ? order : left->at < right->at ? -1 : 1;
}

/* The first of the N in LIST that has NAME, or would come after it. */
static size_t
bgit_named_first (const struct bgit_named *list, size_t n, const char *name)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp (list[middle].name, name) < 0) low = middle + 1;
        else high = middle;
    }
    return low;
}

/* What a search needs to read files with. */
struct bgit_search {
    bgit_odb *odb;
    const bgit_repo *repo;
    int minimum;
    int worktree_gone;             /* the working tree is the old side */
    const char *only;              /* the one new file that counts, or NULL */
    struct bgit_side *added;       /* for each entry */
};

/* Is ENTRY a new file that nothing was found for yet? */
static int
bgit_wanting (const struct bgit_search *search, const bgit_diff_entry *entry)
{
    return entry->status == 'A' && (!search->only || !strcmp (search->only, entry->path));
}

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
    struct bgit_named *gone = malloc ((n_sources + 1) * sizeof *gone),
                      *fresh = malloc ((count + 1) * sizeof *fresh);
    size_t n_gone = 0, n_fresh = 0;
    int status = gone && fresh ? 0 : -1;
    for (size_t i = 0; !status && i < n_sources; i++)
        if (!sources[i].used)
            gone[n_gone++] = (struct bgit_named) { bgit_last_name (sources[i].entry->path), i };
    for (size_t i = 0; !status && i < count; i++)
        if (bgit_wanting (search, &list[i]))
            fresh[n_fresh++] = (struct bgit_named) { bgit_last_name (list[i].path), i };
    if (n_gone > 1) qsort (gone, n_gone, sizeof *gone, bgit_named_cmp);
    if (n_fresh > 1) qsort (fresh, n_fresh, sizeof *fresh, bgit_named_cmp);
    for (size_t i = 0; !status && i < n_gone; i++) {
        const char *name = gone[i].name;
        struct bgit_source *source = &sources[gone[i].at];
        if ((i && !strcmp (gone[i - 1].name, name)) ||
            (i + 1 < n_gone && !strcmp (gone[i + 1].name, name)))
            continue;
        size_t k = bgit_named_first (fresh, n_fresh, name);
        if (k == n_fresh || strcmp (fresh[k].name, name) ||
            (k + 1 < n_fresh && !strcmp (fresh[k + 1].name, name)))
            continue;
        bgit_diff_entry *added = &list[fresh[k].at];
        if (!bgit_regular (source->entry->old_mode) || !bgit_regular (added->new_mode))
            continue;
        int score = bgit_score (search, source, added, fresh[k].at);
        if (score >= enough) status = bgit_pair_up (added, source, score);
    }
    free (gone);
    free (fresh);
    return status;
}

int
bgit_detect_moves (bgit_odb *odb, const bgit_repo *repo,
                   const bgit_rename_options *options,
                   bgit_diff_entry **entries, size_t *n)
{
    static const bgit_rename_options usual;
    if (!options) options = &usual;
    if (options->breaks && bgit_take_apart (odb, repo, options, entries, n) < 0) return -1;
    if (options->no_moves) {
        if (options->breaks) bgit_put_together (*entries, n, 0);
        return 0;
    }
    size_t count = *n, n_sources = 0, n_added = 0;
    bgit_diff_entry *list = *entries;
    int minimum = options->minimum ? options->minimum : BGIT_RENAME_THRESHOLD;
    int broken = 0, status = -1;
    for (size_t i = 0; i < count; i++) {
        n_added += list[i].status == 'A' &&
                   (!options->only || !strcmp (options->only, list[i].path));
        broken |= list[i].broken;
    }
    if (!n_added) return 0;
    /* A file that was taken apart may be where several others are from. */
    int wide = options->copies || broken;
    struct bgit_source *sources =
        calloc (count + options->n_others + 1, sizeof *sources);
    struct bgit_pair *pairs = NULL;
    struct bgit_named *same = NULL;
    size_t n_pairs = 0, cap = 0;
    struct bgit_search search = { odb, repo, minimum, options->gone_in_worktree, options->only,
                                  calloc (count + 1, sizeof (struct bgit_side)) };
    if (!sources || !search.added) goto oom;
    for (size_t i = 0; i < count; i++) {
        int gone = list[i].status == 'D';
        if (!gone && (!options->copies || list[i].status == 'A' ||
                      list[i].status == 'U' || !*list[i].old_sha))
            continue;
        sources[n_sources].entry = &list[i];
        /* One that is not shown as rewritten is still there. */
        sources[n_sources++].used = !gone || (list[i].broken && !list[i].score);
    }
    for (size_t i = 0; options->copies && i < options->n_others; i++) {
        sources[n_sources].entry = &options->others[i];
        sources[n_sources++].used = 1;
    }

    /* Of two that are as good the one whose path comes first is taken. */
    if (options->copies && options->n_others && n_sources > 1)
        qsort (sources, n_sources, sizeof *sources, bgit_source_cmp);

    /* To compare them git works out the ids of all that is new. */
    for (size_t i = 0; n_sources && i < count; i++)
        if (list[i].status == 'A' && !list[i].broken) list[i].hashed = 1;

    /* Content that is the same on both sides pairs first, as git pairs it,
       and the search for near matches never reconsiders those. One nothing
       came from yet is preferred, and then one of the same name. */
    same = malloc ((n_sources + 1) * sizeof *same);
    if (!same) goto oom;
    for (size_t k = 0; k < n_sources; k++)
        same[k] = (struct bgit_named) { sources[k].entry->old_sha, k };
    if (n_sources > 1) qsort (same, n_sources, sizeof *same, bgit_named_cmp);
    for (size_t added = 0; added < count; added++) {
        if (!bgit_wanting (&search, &list[added])) continue;
        size_t best = 0;
        int best_worth = -1;
        for (size_t at = bgit_named_first (same, n_sources, list[added].new_sha);
             *list[added].new_sha && at < n_sources && best_worth < 2 &&
             !strcmp (same[at].name, list[added].new_sha); at++) {
            size_t k = same[at].at;
            const bgit_diff_entry *was = sources[k].entry;
            if ((sources[k].used && !options->copies) || !*was->old_sha)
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
        if (best_worth < 0) continue;
        if (bgit_pair_up (&list[added], &sources[best], BGIT_RENAME_MAX_SCORE) < 0) goto oom;
        sources[best].same = 1;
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
            if ((!sources[k].used || wide) && bgit_regular (sources[k].entry->old_mode)) {
                read[many] = *sources[k].entry;
                read[many++].new_mode = 0;
            }
        /* A side that is the working tree is read from there. */
        int sides = !repo ? BGIT_DIFF_OLD | BGIT_DIFF_NEW
                  : options->gone_in_worktree ? BGIT_DIFF_NEW : BGIT_DIFF_OLD;
        if (new_ones && many > new_ones) bgit_diff_gather (odb, read, many, sides);
        free (read);
    }
    if (!wide &&
        bgit_pair_names (&search, list, count, sources, n_sources) < 0)
        goto oom;

    /* What is left is compared each with each, unless that is too much. Files that
       nothing happened to are the first to be left out of it. */
    int limit = options->limit ? options->limit : BGIT_RENAME_LIMIT;
    size_t left = 0, from = 0, n_near = n_sources;
    if (options->counts && limit > 0) {
        /* A file that kept its name and only went elsewhere is not looked at by git
           where that changes nothing for the merge; the new one still counts. */
        for (size_t k = 0; k < n_sources; k++) {
            int counts = options->counts (options->counts_ctx, sources[k].entry->path);
            if (sources[k].used) left += !counts && !sources[k].same;
            else from += counts;
        }
    } else
        for (size_t k = 0; k < n_sources; k++) from += options->copies || !sources[k].used;
    for (size_t i = 0; i < count; i++) left += bgit_wanting (&search, &list[i]);
    if (limit > 0 && left && from && left > (size_t) limit * (size_t) limit / from) {
        size_t needed = left > from ? left : from, others = options->copies ? options->n_others : 0;
        if ((size_t) bgit_rename_cut.needed < needed) bgit_rename_cut.needed = (int) needed;
        if (!others || left * (from - others) > (size_t) limit * (size_t) limit) goto settle;
        bgit_rename_cut.changed_only = 1;
        n_near -= others;
    }

    /* Then the near matches, best first. Of each new file only the four best
       are kept in mind. */
    for (size_t added = 0; added < count; added++) {
        if (!bgit_wanting (&search, &list[added]) || !bgit_regular (list[added].new_mode))
            continue;
        size_t first = n_pairs;
        for (size_t k = 0; k < n_near; k++) {
            const bgit_diff_entry *was = sources[k].entry;
            if ((sources[k].used && !wide) || !bgit_regular (was->old_mode))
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
        /* It is not needed again. */
        free (search.added[added].chunks.items);
        memset (&search.added[added], 0, sizeof search.added[added]);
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
    /* A file that was found again in itself has only changed. */
    for (size_t i = 0; broken && i < count; i++) {
        if (list[i].status != 'R' || strcmp (list[i].from, list[i].path)) continue;
        list[i].status = 'M';
        list[i].score = list[i - 1].score;
        free (list[i].from);
        list[i].from = NULL;
    }
    /* What was rewritten and is from nowhere else is one user more of itself. */
    for (size_t k = 0; broken && k < n_sources; k++)
        if (sources[k].entry >= list && sources[k].entry < list + count &&
            sources[k].entry->broken && sources[k].entry[1].status == 'A')
            sources[k].used++;
    /* Where several files are from one that is gone, the last of them is
       what it was renamed to and the others are copies. */
    if (wide)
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
    for (size_t k = 0; k < n_sources; k++)
        if (sources[k].taken && sources[k].entry->status == 'D' &&
            !sources[k].entry->broken)
            list[sources[k].entry - list].status = 0;
    for (size_t i = 0; i < count; i++) {
        if (!list[i].status) {
            free (list[i].path);
            free (list[i].from);
            continue;
        }
        list[kept++] = list[i];
    }
    *n = kept;
    if (broken) bgit_put_together (list, n, 1);
    status = 0;
oom:
    for (size_t i = 0; sources && i < n_sources; i++)
        free (sources[i].side.chunks.items);
    for (size_t i = 0; search.added && i < count; i++)
        free (search.added[i].chunks.items);
    free (search.added);
    free (pairs);
    free (same);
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
