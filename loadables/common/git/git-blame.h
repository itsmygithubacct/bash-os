/* SPDX-License-Identifier: MIT */
/* git-blame.h — git blame and git annotate: which commit wrote each line.

   A copy of the file in a commit is a suspect. It holds parts, runs of lines of
   the file that is asked about, and hands on to the copies in its parents what
   they had already; what is left is its own. Who is asked first, and the order
   of the parts, are Git's, as --incremental writes them down as they are found. */

struct git_blame_origin;

/* The pairs of neighbouring characters in a line in order, and how often each is there. */
struct git_blame_print { size_t n; struct git_blame_pair { unsigned short pair; int count; } *v; };

/* NUM lines from LNO of the file as shown, which are S_LNO on in the copy. */
struct git_blame_part {
    struct git_blame_part *next;
    long lno, num, s_lno;
    struct git_blame_origin *suspect;
    long score;                         /* how much there is in them, or 0 */
    int ignored, unblamable;            /* by way of a commit that is ignored */
};

struct git_blame_commit {
    char id[41], tree[41];
    long long date;
    int read, n_parents, n_children, n_paths;
    struct git_blame_commit **parents, **children;
    int left_out, told, looked;
    unsigned long number;               /* when it was put into the queue */
    struct git_blame_origin *origins;
    char *author, *mail, *when, *committer, *committer_mail, *committed, *summary;
};

/* The file as a commit has it. */
struct git_blame_origin {
    struct git_blame_origin *next, *previous;
    struct git_blame_commit *commit;
    char *path, blob[41];
    uint32_t mode;
    struct git_blame_part *parts;
    int guilty, loaded, keep;           /* KEEP: not to be read again */
    int references;                     /* for --score-debug */
    struct git_blame_print *prints;     /* of git-blame-ignore.h */
    size_t n_prints;
    unsigned char *data;
    bgit_xdiff_file file;
};

struct git_blame_age { long long until; char *color; };

struct git_blame {
    git_context *ctx;
    const char *path;
    /* what is asked for */
    int xdiff, textconv, first_parent, reverse, move, copy, porcelain, incremental, show_root;
    int blank, mark_ignored, mark_unblamable, compat, whole_ids, raw_time, name, number,
        score_shown, email, no_author, abbrev, color_lines, color_age, stats;
    long move_score, copy_score;
    long long since;                    /* or -1 */
    struct git_date_format date;
    char *repeated;
    struct git_blame_age *ages;
    size_t n_ages;
    /* the commits, by their ids */
    struct git_blame_commit **commits, **queue;
    size_t n_commits, room, n_queue, queue_room;
    unsigned long queued;
    bgit_idset out, ignore;
    /* the file as shown */
    unsigned char *held;
    bgit_xdiff_file text;
    struct git_blame_part *found;
    struct git_mailmap *mailmap;
    unsigned long blobs, patches, looks;
    /* the working tree beside HEAD, for the commit that is none */
    bgit_index_entry *index;
    size_t n_index;
    int have_index;
};

#define GIT_BLAME_NONE "0000000000000000000000000000000000000000"

/* ---- commits ---- */

static struct git_blame_commit **
git_blame_slot (struct git_blame *b, const char *id)
{
    size_t i = git_sha_hash (id) & (b->room - 1);
    while (b->commits[i] && strcmp (b->commits[i]->id, id)) i = (i + 1) & (b->room - 1);
    return &b->commits[i];
}

static struct git_blame_commit *
git_blame_commit (struct git_blame *b, const char *id)
{
    if (b->n_commits * 2 >= b->room) {
        struct git_blame_commit **old = b->commits;
        size_t n = b->room;
        b->room = n ? n * 2 : 1024;
        b->commits = xmalloc (b->room * sizeof *b->commits);
        memset (b->commits, 0, b->room * sizeof *b->commits);
        for (size_t i = 0; i < n; i++)
            if (old[i]) *git_blame_slot (b, old[i]->id) = old[i];
        free (old);
    }
    struct git_blame_commit **slot = git_blame_slot (b, id);
    if (!*slot) {
        *slot = xmalloc (sizeof **slot);
        memset (*slot, 0, sizeof **slot);
        memcpy ((*slot)->id, id, 41);
        b->n_commits++;
    }
    return *slot;
}

static int
git_blame_none (const struct git_blame_commit *commit)
{
    return *commit->id == '0' && !strcmp (commit->id, GIT_BLAME_NONE);
}

/* Its parents and its time. */
static void
git_blame_read (struct git_blame *b, struct git_blame_commit *commit)
{
    if (commit->read) return;
    commit->read = 1;
    unsigned char raw[20];
    const bgit_commit_facts *facts =
        bgit_hex_to_sha (commit->id, raw) < 0 ? NULL : bgit_commit_get (&b->ctx->odb, raw);
    if (!facts) return;
    commit->date = facts->date;
    if (facts->has_tree) bgit_sha_to_hex (facts->tree, commit->tree);
    int n = facts->n_parents;
    if (commit->parents || !n) return;      /* -S says others, or there is none */
    char (*ids)[41] = xmalloc ((size_t) n * sizeof *ids);
    for (int i = 0; i < n; i++) bgit_sha_to_hex (facts->parents[i], ids[i]);
    commit->parents = xmalloc ((size_t) n * sizeof *commit->parents);
    for (int i = 0; i < n; i++) commit->parents[i] = git_blame_commit (b, ids[i]);
    commit->n_parents = n;
    free (ids);
}

/* Which of the two is looked into first? */
static int
git_blame_sooner (const struct git_blame *b, const struct git_blame_commit *one,
                  const struct git_blame_commit *two)
{
    if (one->date != two->date) return b->reverse ? one->date < two->date : one->date > two->date;
    return one->number < two->number;
}

static void
git_blame_enqueue (struct git_blame *b, struct git_blame_commit *commit)
{
    if (b->n_queue == b->queue_room) {
        b->queue_room = b->queue_room ? b->queue_room * 2 : 64;
        b->queue = xrealloc (b->queue, b->queue_room * sizeof *b->queue);
    }
    git_blame_read (b, commit);
    commit->number = b->queued++;
    size_t i = b->n_queue++;
    while (i && git_blame_sooner (b, commit, b->queue[(i - 1) / 2])) {
        b->queue[i] = b->queue[(i - 1) / 2];
        i = (i - 1) / 2;
    }
    b->queue[i] = commit;
}

static struct git_blame_commit *
git_blame_dequeue (struct git_blame *b)
{
    if (!b->n_queue) return NULL;
    struct git_blame_commit *first = b->queue[0], *last = b->queue[--b->n_queue];
    size_t i = 0;
    for (;;) {
        size_t child = i * 2 + 1;
        if (child >= b->n_queue) break;
        if (child + 1 < b->n_queue && git_blame_sooner (b, b->queue[child + 1], b->queue[child]))
            child++;
        if (!git_blame_sooner (b, b->queue[child], last)) break;
        b->queue[i] = b->queue[child];
        i = child;
    }
    b->queue[i] = last;
    return first;
}

/* ---- the file in a commit ---- */

/* PATH in the commit; the one asked for last stands first. */
static struct git_blame_origin *
git_blame_origin (struct git_blame_commit *commit, const char *path, int *made)
{
    struct git_blame_origin **at = &commit->origins, *one;
    while ((one = *at) && strcmp (one->path, path)) at = &one->next;
    if (made) *made = !one;
    if (one) *at = one->next;
    else {
        one = xmalloc (sizeof *one);
        memset (one, 0, sizeof *one);
        one->path = savestring (path);
        one->commit = commit;
    }
    one->next = commit->origins;
    return commit->origins = one;
}

static void
git_blame_drop (struct git_blame_origin *one)
{
    if (!one->loaded || one->keep) return;
    bgit_xdiff_release (&one->file);
    free (one->data);
    one->data = NULL;
    one->loaded = 0;
}

/* Its text, cut into lines. 0, or -1. */
static int
git_blame_load (struct git_blame *b, struct git_blame_origin *one)
{
    enum bgit_type type;
    size_t len = 0;
    if (one->loaded) return 0;
    b->blobs++;
    if (bgit_odb_read (&b->ctx->odb, one->blob, &type, &one->data, &len) < 0) return -1;
    if (type != BGIT_BLOB ||
        (b->textconv && git_blob_as_text (one->path, one->blob, 0, &one->data, &len) < 0) ||
        bgit_xdiff_load_lines (&one->file, (const char *) one->data, len) < 0) {
        free (one->data);
        one->data = NULL;
        return -1;
    }
    one->loaded = 1;
    return 0;
}

/* ---- parts ---- */

/* Cut PART behind its first N lines; the rest is a new one, in no list yet. */
static struct git_blame_part *
git_blame_cut (struct git_blame_part *part, long n)
{
    struct git_blame_part *rest = xmalloc (sizeof *rest);
    *rest = *part;
    rest->next = NULL;
    rest->lno += n;
    rest->s_lno += n;
    rest->num -= n;
    part->num = n;
    part->score = rest->score = 0;
    return rest;
}

/* Two lists by their lines in the copy; of the same line those of ONE first. */
static struct git_blame_part *
git_blame_join (struct git_blame_part *one, struct git_blame_part *two)
{
    struct git_blame_part *first = NULL, **end = &first;
    while (one && two) {
        struct git_blame_part **from = one->s_lno <= two->s_lno ? &one : &two;
        *end = *from;
        *from = (*from)->next;
        end = &(*end)->next;
    }
    *end = one ? one : two;
    return first;
}

/* A list in that order. */
static struct git_blame_part *
git_blame_sort (struct git_blame_part *list, int final)
{
    if (!list || !list->next) return list;
    struct git_blame_part *half = list, *end = list->next;
    while (end && end->next) { half = half->next; end = end->next->next; }
    struct git_blame_part *two = half->next;
    half->next = NULL;
    list = git_blame_sort (list, final);
    two = git_blame_sort (two, final);
    if (!final) return git_blame_join (list, two);
    struct git_blame_part *first = NULL, **to = &first;
    while (list && two) {
        struct git_blame_part **from = list->lno <= two->lno ? &list : &two;
        *to = *from;
        *from = (*from)->next;
        to = &(*to)->next;
    }
    *to = list ? list : two;
    return first;
}

/* Letters and digits in the lines, and one. */
static long
git_blame_score (struct git_blame *b, struct git_blame_part *part)
{
    if (part->score) return part->score;
    long score = 1;
    for (long i = part->lno; i < part->lno + part->num && i < (long) b->text.n; i++)
        for (size_t k = 0; k < b->text.lengths[i]; k++) {
            unsigned char c = (unsigned char) b->text.lines[i][k];
            score += (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z');
        }
    return part->score = score;
}

/* PARTS are for ONE now: it is looked into when its time comes. */
static void
git_blame_give (struct git_blame *b, struct git_blame_origin *one, struct git_blame_part *parts)
{
    if (!parts) return;
    if (one->parts) { one->parts = git_blame_join (one->parts, parts); return; }
    int waits = 0;
    for (struct git_blame_origin *o = one->commit->origins; o && !waits; o = o->next)
        waits = o->parts != NULL;
    one->parts = parts;
    if (!waits) git_blame_enqueue (b, one->commit);
}

/* Parts for several copies, in any order. */
static void
git_blame_give_all (struct git_blame *b, struct git_blame_part *parts)
{
    while (parts) {
        struct git_blame_origin *one = parts->suspect;
        struct git_blame_part *mine = NULL, **mine_end = &mine, **at = &parts, *part;
        while ((part = *at)) {
            if (part->suspect != one) { at = &part->next; continue; }
            *at = part->next;
            *mine_end = part;
            mine_end = &part->next;
        }
        *mine_end = NULL;
        git_blame_give (b, one, git_blame_sort (mine, 0));
    }
}

/* ---- which parent had which line ---- */

#include "git/git-blame-ignore.h"

/* What a parent had is given to it. With PAST the commit is one to look past: its
   changes are given to the lines there that they are most like. */
static void
git_blame_pass (struct git_blame *b, struct git_blame_origin *one, struct git_blame_origin *before,
                int past)
{
    if (!one->parts || git_blame_load (b, before) < 0 || git_blame_load (b, one) < 0) return;
    b->patches++;
    bgit_xdiff_result result;
    bgit_xdiff_change *change = NULL;
    size_t n = 0;
    if (bgit_xdiff_opts (&before->file, &one->file, 0, b->xdiff, &result) < 0) return;
    int bad = bgit_xdiff_changes (&result, before->file.n, one->file.n, &change, &n) < 0;
    bgit_xdiff_result_release (&result);
    if (bad) return;

    struct git_blame_part *rest = one->parts, *kept = NULL, **kept_end = &kept,
                          *given = NULL, **given_end = &given;
    long away = 0;
    for (size_t i = 0; i <= n && rest; i++) {
        long from = i < n ? (long) change[i].new_start : LONG_MAX;
        long to = i < n ? from + (long) change[i].new_count : LONG_MAX;
        /* Up to FROM all is the same: what ends behind it is cut there. */
        struct git_blame_part *cut = NULL, **cut_end = &cut, *part;
        while ((part = rest) && part->s_lno < from) {
            rest = part->next;
            if (part->num > from - part->s_lno) {
                *cut_end = git_blame_cut (part, from - part->s_lno);
                cut_end = &(*cut_end)->next;
            }
            part->s_lno += away;
            part->suspect = before;
            *given_end = part;
            given_end = &part->next;
        }
        *cut_end = rest;
        rest = cut;
        /* And up to TO it is another. */
        struct git_blame_like *like =
            past && i < n ? git_blame_alike (before, (long) change[i].old_start,
                                             (long) change[i].old_count, one, from, to - from)
                          : NULL;
        cut = NULL;
        cut_end = &cut;
        while ((part = rest) && part->s_lno < to) {
            rest = part->next;
            if (part->num > to - part->s_lno) {
                *cut_end = git_blame_cut (part, to - part->s_lno);
                cut_end = &(*cut_end)->next;
            }
            while (like && part) {
                struct git_blame_part *more = NULL;
                long first = part->s_lno - from, count = 1;
                while (count < part->num && like[first + count].there == like[first].there &&
                       (!like[first].there || like[first + count].line == like[first].line + count))
                    count++;
                if (count < part->num) more = git_blame_cut (part, count);
                if (like[first].there) {
                    part->suspect = before;
                    part->s_lno = like[first].line;
                    part->ignored = 1;
                    *given_end = part;
                    given_end = &part->next;
                } else {
                    part->unblamable = 1;
                    *kept_end = part;
                    kept_end = &part->next;
                }
                part = more;
            }
            if (!like) {
                *kept_end = part;
                kept_end = &part->next;
            }
        }
        *cut_end = rest;
        rest = cut;
        free (like);
        if (i < n) away = (long) (change[i].old_start + change[i].old_count) - to;
    }
    *kept_end = NULL;
    *given_end = NULL;
    free (change);
    /* What was taken out of the old lines stays out of them so long. */
    git_blame_prints_drop (before);
    git_blame_prints_drop (one);
    one->parts = kept;
    git_blame_give (b, before, past ? git_blame_sort (given, 0) : given);
}

/* ---- the file in a parent ---- */

/* The index with the file as it is, for the commit that is none. */
static void
git_blame_have_index (struct git_blame *b)
{
    struct git_state state;
    if (b->have_index) return;
    b->have_index = 1;
    if (git_state_load (b->ctx, &state) < 0) return;
    b->index = state.index;
    b->n_index = state.n_index;
    state.index = NULL;
    state.n_index = 0;
    git_state_release (&state);
}

/* The changes from the commit BEFORE to that of ONE, by path. */
static int
git_blame_changes (struct git_blame *b, const struct git_blame_commit *before,
                   const struct git_blame_origin *one, bgit_diff_entry **entries, size_t *n)
{
    if (!git_blame_none (one->commit))
        return bgit_diff_trees (&b->ctx->odb, before->tree, one->commit->tree, entries, n);
    git_blame_have_index (b);
    size_t at = git_index_place (b->index, b->n_index, one->path);
    if (at < b->n_index && !strcmp (b->index[at].path, one->path)) {
        bgit_hex_to_sha (one->blob, b->index[at].sha);
        b->index[at].mode = one->mode;
    }
    return bgit_diff_tree_index (&b->ctx->odb, before->tree, b->index, b->n_index, entries, n);
}

/* The same path there, a file of the same kind. */
static struct git_blame_origin *
git_blame_there (struct git_blame *b, struct git_blame_commit *before,
                 const struct git_blame_origin *one)
{
    char blob[41];
    uint32_t mode = 0;
    for (struct git_blame_origin *o = before->origins; o; o = o->next)
        if (!strcmp (o->path, one->path)) return o;
    if (!*before->tree ||
        bgit_tree_find (&b->ctx->odb, before->tree, one->path, blob, &mode) < 0 ||
        (mode & 0170000) != (one->mode & 0170000))
        return NULL;
    struct git_blame_origin *made = git_blame_origin (before, one->path, NULL);
    memcpy (made->blob, blob, 41);
    made->mode = mode;
    return made;
}

/* Or the file that was given this name. */
static struct git_blame_origin *
git_blame_renamed (struct git_blame *b, struct git_blame_commit *before,
                   const struct git_blame_origin *one)
{
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    struct git_blame_origin *made = NULL;
    if (!*before->tree || git_blame_changes (b, before, one, &entries, &n) < 0) return NULL;
    int brought = 0, gone = 0;
    for (size_t i = 0; i < n; i++) {
        gone |= entries[i].status == 'D';
        brought |= entries[i].status == 'A' && !strcmp (entries[i].path, one->path);
    }
    if (brought && gone) {
        struct git_diff_format format;
        size_t kept = 0;
        /* Nothing else than this name is of interest on the new side. */
        for (size_t i = 0; i < n; i++)
            if (entries[i].status == 'D' || !strcmp (entries[i].path, one->path))
                entries[kept++] = entries[i];
            else { free (entries[i].path); free (entries[i].from); }
        n = kept;
        git_diff_format_init (&format);
        git_find_renames (b->ctx, &format, &entries, &n, git_blame_none (one->commit));
        for (size_t i = 0; i < n && !made; i++)
            if (entries[i].from && !strcmp (entries[i].path, one->path)) {
                made = git_blame_origin (before, entries[i].from, NULL);
                memcpy (made->blob, entries[i].old_sha, 41);
                made->mode = entries[i].old_mode;
            }
    }
    bgit_diff_free (entries, n);
    return made;
}

/* ---- lines that were moved or copied ---- */

/* A part in three: [0] and [2] stay, [1] was there before. */
struct git_blame_three { struct git_blame_part part[3]; };

/* Lines from AT up to END of PART are those from THERE on in BEFORE. Taken when
   that is as much as in BEST. */
static void
git_blame_better (struct git_blame *b, const struct git_blame_part *part, long at, long end,
                  long there, struct git_blame_origin *before, struct git_blame_three *best)
{
    struct git_blame_three now;
    memset (&now, 0, sizeof now);
    if (at >= end) return;
    if (at) {
        now.part[0] = *part;
        now.part[0].num = at;
    }
    now.part[1] = *part;
    now.part[1].lno += at;
    now.part[1].s_lno = there;
    now.part[1].num = end - at;
    now.part[1].suspect = before;
    if (end < part->num) {
        now.part[2] = *part;
        now.part[2].lno += end;
        now.part[2].s_lno += end;
        now.part[2].num -= end;
    }
    for (int i = 0; i < 3; i++) { now.part[i].next = NULL; now.part[i].score = 0; }
    if (best->part[1].suspect &&
        git_blame_score (b, &now.part[1]) < git_blame_score (b, &best->part[1]))
        return;
    *best = now;
}

/* The longest run of PART's lines that are in BEFORE as well. */
static void
git_blame_seek (struct git_blame *b, const struct git_blame_part *part,
                struct git_blame_origin *before, struct git_blame_three *best)
{
    bgit_xdiff_file some = b->text;
    some.lines += part->lno;
    some.lengths += part->lno;
    some.hashes += part->lno;
    some.missing_newline = b->text.missing_newline && part->lno + part->num == (long) b->text.n;
    some.n = (size_t) part->num;
    if (some.n) {
        some.text = some.lines[0];
        some.len = (size_t) (some.lines[some.n - 1] - some.text) + some.lengths[some.n - 1] +
                   !some.missing_newline;
    }
    bgit_xdiff_result result;
    bgit_xdiff_change *change = NULL;
    size_t n = 0;
    memset (best, 0, sizeof *best);
    if (bgit_xdiff_opts (&before->file, &some, 0, b->xdiff, &result) < 0) return;
    int bad = bgit_xdiff_changes (&result, before->file.n, some.n, &change, &n) < 0;
    bgit_xdiff_result_release (&result);
    if (bad) return;
    long at = 0, there = 0;
    for (size_t i = 0; i < n; i++) {
        git_blame_better (b, part, at, (long) change[i].new_start, there, before, best);
        there = (long) (change[i].old_start + change[i].old_count);
        at = (long) (change[i].new_start + change[i].new_count);
    }
    git_blame_better (b, part, at, part->num, there, before, best);
    free (change);
}

/* PART becomes the pieces of THREE: the middle goes to the end of GIVEN, the
   others to the end of LEFT. */
static void
git_blame_divide (struct git_blame_part *part, const struct git_blame_three *three,
                  struct git_blame_part ***given, struct git_blame_part ***left)
{
    static const int order[3] = { 0, 2, 1 };
    int used = 0;
    for (int k = 0; k < 3; k++) {
        const struct git_blame_part *piece = &three->part[order[k]];
        if (!piece->suspect) continue;
        struct git_blame_part *to = used++ ? xmalloc (sizeof *to) : part;
        struct git_blame_part ***end = order[k] == 1 ? given : left;
        *to = *piece;
        to->next = NULL;
        **end = to;
        *end = &to->next;
    }
}

/* Move what is not worth looking for from LIST to where SMALL is in a list of
   such. Returns the place behind it. */
static struct git_blame_part **
git_blame_small (struct git_blame *b, struct git_blame_part **list, struct git_blame_part **small,
                 long least)
{
    struct git_blame_part *part, *few = NULL, **end = &few;
    while ((part = *list)) {
        if (git_blame_score (b, part) > least) { list = &part->next; continue; }
        *list = part->next;
        *end = part;
        end = &part->next;
    }
    *end = *small;
    *small = few;
    return end == &few ? small : end;
}

static struct git_blame_part *
git_blame_turned (struct git_blame_part *list)
{
    struct git_blame_part *turned = NULL;
    while (list) {
        struct git_blame_part *next = list->next;
        list->next = turned;
        turned = list;
        list = next;
    }
    return turned;
}

/* -M: the lines that ONE has left, elsewhere in the same file before. */
static void
git_blame_moved (struct git_blame *b, struct git_blame_origin *one, struct git_blame_origin *before,
                 struct git_blame_part ***given, struct git_blame_part **small)
{
    struct git_blame_part *look = one->parts, *over = NULL;
    if (!look || git_blame_load (b, before) < 0) return;
    while (look) {
        struct git_blame_part *again = NULL, **end = &again, *next;
        for (struct git_blame_part *part = look; part; part = next) {
            struct git_blame_three three;
            next = part->next;
            git_blame_seek (b, part, before, &three);
            if (three.part[1].suspect && git_blame_score (b, &three.part[1]) > b->move_score)
                git_blame_divide (part, &three, given, &end);
            else { part->next = over; over = part; }
        }
        *end = NULL;
        small = git_blame_small (b, &again, small, b->move_score);
        look = again;
    }
    one->parts = git_blame_turned (over);
}

/* The files of a commit's tree, as changes that are none. */
static int
git_blame_all_files (struct git_blame *b, const struct git_blame_commit *before,
                     bgit_diff_entry **entries, size_t *n)
{
    bgit_index_entry *files = NULL;
    size_t n_files = 0;
    if (bgit_read_tree (&b->ctx->odb, before->tree, &files, &n_files) < 0) return -1;
    *entries = xmalloc ((n_files + 1) * sizeof **entries);
    memset (*entries, 0, (n_files + 1) * sizeof **entries);
    for (size_t i = 0; i < n_files; i++) {
        (*entries)[i].path = savestring (files[i].path);
        (*entries)[i].status = 'M';
        (*entries)[i].old_mode = files[i].mode;
        bgit_sha_to_hex (files[i].sha, (*entries)[i].old_sha);
    }
    *n = n_files;
    bgit_index_free_entries (files, n_files);
    return 0;
}

/* -C: the lines that ONE has left, in other files of BEFORE: those that the
   commit changed too, or all of them. SAME is the file there. */
static void
git_blame_copied (struct git_blame *b, struct git_blame_origin *one,
                  struct git_blame_commit *before, const struct git_blame_origin *same,
                  struct git_blame_part ***given, struct git_blame_part **small)
{
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    struct git_blame_part *look = one->parts, *over = NULL;
    if (!look || !*before->tree) return;
    int harder = b->copy > 2 || (b->copy > 1 && (!same || strcmp (same->path, one->path)));
    if ((harder ? git_blame_all_files (b, before, &entries, &n)
                : git_blame_changes (b, before, one, &entries, &n)) < 0)
        return;
    while (look) {
        struct git_blame_part *again = NULL, **end = &again, *next;
        size_t count = 0, k = 0;
        for (struct git_blame_part *part = look; part; part = part->next) count++;
        struct git_blame_three *best = xmalloc (count * sizeof *best);
        memset (best, 0, count * sizeof *best);
        for (size_t i = 0; i < n; i++) {
            if (entries[i].status == 'A' || (entries[i].old_mode & 0170000) == 0160000) continue;
            if (same && !strcmp (entries[i].path, same->path)) continue;
            int made, used = 0;
            struct git_blame_origin *other = git_blame_origin (before, entries[i].path, &made);
            memcpy (other->blob, entries[i].old_sha, 41);
            other->mode = entries[i].old_mode;
            if (git_blame_load (b, other) == 0) {
                k = 0;
                for (struct git_blame_part *part = look; part; part = part->next, k++) {
                    struct git_blame_three three;
                    git_blame_seek (b, part, other, &three);
                    if (!three.part[1].suspect ||
                        (best[k].part[1].suspect && git_blame_score (b, &three.part[1]) <
                                                        git_blame_score (b, &best[k].part[1])))
                        continue;
                    best[k] = three;
                    used = 1;
                }
            }
            git_blame_drop (other);
            if (made && !used) {
                before->origins = other->next;
                free (other->path);
                free (other);
            }
        }
        k = 0;
        for (struct git_blame_part *part = look; part; part = next, k++) {
            next = part->next;
            if (best[k].part[1].suspect && git_blame_score (b, &best[k].part[1]) > b->copy_score)
                git_blame_divide (part, &best[k], given, &end);
            else { part->next = over; over = part; }
        }
        *end = NULL;
        free (best);
        small = git_blame_small (b, &again, small, b->copy_score);
        look = again;
    }
    one->parts = git_blame_turned (over);
    bgit_diff_free (entries, n);
}

/* ---- one copy ---- */

/* All that others answer for goes to them. */
static void
git_blame_hand_on (struct git_blame *b, struct git_blame_origin *one)
{
    struct git_blame_commit *commit = one->commit;
    struct git_blame_commit **others = b->reverse ? commit->children : commit->parents;
    int n = b->reverse ? commit->n_children : commit->n_parents;
    if (!n) return;
    if (!b->reverse && b->first_parent && n > 1) n = 1;
    struct git_blame_origin **there = xmalloc ((size_t) n * sizeof *there);
    memset (there, 0, (size_t) n * sizeof *there);
    /* First by its name, then by the one that it had. */
    for (int renamed = 0; renamed < 2; renamed++)
        for (int i = 0; i < n; i++) {
            if (there[i]) continue;
            git_blame_read (b, others[i]);
            struct git_blame_origin *found = renamed ? git_blame_renamed (b, others[i], one)
                                                     : git_blame_there (b, others[i], one);
            if (!found) continue;
            if (!strcmp (found->blob, one->blob)) {
                /* The very same: all of it is there. */
                struct git_blame_part *parts = one->parts;
                for (struct git_blame_part *part = parts; part; part = part->next)
                    part->suspect = found;
                one->parts = NULL;
                if (one->loaded && !one->keep && !found->loaded && !strcmp (one->path, found->path)) {
                    found->data = one->data;
                    found->file = one->file;
                    found->loaded = 1;
                    one->data = NULL;
                    one->loaded = 0;
                }
                git_blame_give (b, found, parts);
                free (there);
                return;
            }
            int again = 0;
            for (int k = 0; k < i && !again; k++)
                again = there[k] && !strcmp (there[k]->blob, found->blob);
            if (!again) there[i] = found;
        }
    b->looks++;
    for (int i = 0; i < n && one->parts; i++) {
        if (!there[i]) continue;
        if (!one->previous) one->previous = there[i];
        git_blame_pass (b, one, there[i], 0);
    }
    unsigned char raw[20];
    if (one->parts && b->ignore.n && bgit_hex_to_sha (commit->id, raw) == 0 &&
        bgit_idset_find (&b->ignore, raw) >= 0)
        for (int i = 0; i < n && one->parts; i++)
            if (there[i]) git_blame_pass (b, one, there[i], 1);

    struct git_blame_part *given = NULL, **end = &given, *small = NULL;
    if (b->move && one->parts) {
        git_blame_small (b, &one->parts, &small, b->move_score);
        for (int i = 0; i < n && one->parts; i++)
            if (there[i]) git_blame_moved (b, one, there[i], &end, &small);
    }
    if (b->copy) {
        if (b->copy_score > b->move_score)
            git_blame_small (b, &one->parts, &small, b->copy_score);
        else if (b->copy_score < b->move_score) {
            one->parts = git_blame_join (one->parts, small);
            small = NULL;
            git_blame_small (b, &one->parts, &small, b->copy_score);
        }
        for (int i = 0; i < n && one->parts; i++)
            git_blame_copied (b, one, others[i], there[i], &end, &small);
    }
    *end = NULL;
    git_blame_give_all (b, given);
    if (small) {
        struct git_blame_part **last = &small;
        while (*last) last = &(*last)->next;
        *last = one->parts;
        one->parts = small;
    }
    for (int i = 0; i < n; i++)
        if (there[i] && !there[i]->parts) git_blame_drop (there[i]);
    free (there);
}

static void git_blame_tell_part (struct git_blame *b, struct git_blame_part *part);

/* Until no copy has a line that is not looked into. */
static void
git_blame_run (struct git_blame *b)
{
    struct git_blame_commit *commit;
    unsigned char raw[20];
    while ((commit = git_blame_dequeue (b)))
        for (;;) {
            struct git_blame_origin *one = commit->origins;
            while (one && !one->parts) one = one->next;
            if (!one) break;
            if (!git_blame_none (commit) && !b->reverse && !commit->looked) {
                commit->looked = 1;
                if ((b->out.n && bgit_hex_to_sha (commit->id, raw) == 0 &&
                     bgit_idset_find (&b->out, raw) >= 0) ||
                    (b->since != -1 && commit->date < b->since))
                    commit->left_out = 1;
            }
            if (b->reverse || !commit->left_out) git_blame_hand_on (b, one);
            if (!commit->n_parents && !b->show_root) commit->left_out = 1;
            git_blame_drop (one);
            if (!one->parts) continue;
            one->guilty = 1;
            struct git_blame_part *part = one->parts;
            for (;; part = part->next) {
                if (b->incremental) git_blame_tell_part (b, part);
                if (!part->next) break;
            }
            part->next = b->found;
            b->found = one->parts;
            one->parts = NULL;
        }
}

/* ---- what is shown ---- */

/* Who and when, read the first time. */
static void
git_blame_know (struct git_blame *b, struct git_blame_commit *commit)
{
    if (commit->author) return;
    struct git_commit *full = xmalloc (sizeof *full);
    memset (full, 0, offsetof (struct git_commit, author_name));
    if (git_commit_read (b->ctx, commit->id, full) < 0) {
        free (full);
        commit->author = savestring ("(unknown)");
        commit->mail = savestring ("(unknown)");
        commit->committer = savestring ("(unknown)");
        commit->committer_mail = savestring ("(unknown)");
        commit->when = savestring ("0 +0000");
        commit->committed = savestring ("0 +0000");
        commit->summary = savestring (commit->id);
        return;
    }
    git_mailmap_apply (b->mailmap, full->author_name, sizeof full->author_name,
                       full->author_email, sizeof full->author_email);
    git_mailmap_apply (b->mailmap, full->committer_name, sizeof full->committer_name,
                       full->committer_email, sizeof full->committer_email);
    commit->author = savestring (full->author_name);
    commit->committer = savestring (full->committer_name);
    if (asprintf (&commit->mail, "<%s>", full->author_email) < 0 ||
        asprintf (&commit->committer_mail, "<%s>", full->committer_email) < 0)
        abort ();
    commit->when = savestring (*full->author_date ? full->author_date : "0 +0000");
    commit->committed = savestring (*full->committer_date ? full->committer_date : "0 +0000");
    const char *line = full->message;
    for (size_t blank; (blank = strspn (line, " \t\r\f\v")), line[blank] == '\n'; )
        line += blank + 1;
    size_t len = strcspn (line, "\n");
    if (!len) { if (asprintf (&commit->summary, "(%s)", commit->id) < 0) abort (); }
    else commit->summary = strndup (line, len);
    git_commit_release (full);
    free (full);
}

static void
git_blame_header (const char *who, const char *name, const char *mail, const char *when)
{
    const char *zone = strchr (when, ' ');
    printf ("%s %s\n%s-mail %s\n%s-time %.*s\n%s-tz %s\n", who, name, who, mail, who,
            zone ? (int) (zone - when) : (int) strlen (when), when, who, zone ? zone + 1 : "+0000");
}

/* What is said of a commit, once or AGAIN. */
static int
git_blame_tell_commit (struct git_blame *b, struct git_blame_commit *commit, int again)
{
    if (commit->told && !again) return 0;
    commit->told = 1;
    git_blame_know (b, commit);
    git_blame_header ("author", commit->author, commit->mail, commit->when);
    git_blame_header ("committer", commit->committer, commit->committer_mail, commit->committed);
    printf ("summary %s\n", commit->summary);
    if (commit->left_out) puts ("boundary");
    return 1;
}

static void
git_blame_path (const char *path)
{
    char quoted[4 * 4096 + 3];
    fputs (bgit_quote_path (path, quoted, sizeof quoted), stdout);
}

static void
git_blame_tell_name (const struct git_blame_origin *one)
{
    if (one->previous) {
        printf ("previous %s ", one->previous->commit->id);
        git_blame_path (one->previous->path);
        putchar ('\n');
    }
    fputs ("filename ", stdout);
    git_blame_path (one->path);
    putchar ('\n');
}

static void
git_blame_tell_part (struct git_blame *b, struct git_blame_part *part)
{
    printf ("%s %ld %ld %ld\n", part->suspect->commit->id, part->s_lno + 1, part->lno + 1, part->num);
    git_blame_tell_commit (b, part->suspect->commit, 0);
    git_blame_tell_name (part->suspect);
    fflush (stdout);
}

static void
git_blame_line (const struct git_blame *b, long i)
{
    fwrite (b->text.lines[i], 1, b->text.lengths[i], stdout);
    putchar ('\n');
}

static void
git_blame_porcelain (struct git_blame *b)
{
    for (struct git_blame_part *part = b->found; part; part = part->next) {
        struct git_blame_commit *commit = part->suspect->commit;
        if (commit->n_paths) continue;
        for (struct git_blame_origin *o = commit->origins; o; o = o->next)
            commit->n_paths += o->guilty;
    }
    for (struct git_blame_part *part = b->found; part; part = part->next) {
        struct git_blame_commit *commit = part->suspect->commit;
        int all = b->porcelain > 1;
        printf ("%s %ld %ld %ld\n", commit->id, part->s_lno + 1, part->lno + 1, part->num);
        for (long i = 0; i < part->num; i++) {
            if (i) printf ("%s %ld %ld\n", commit->id, part->s_lno + 1 + i, part->lno + 1 + i);
            if ((!i || all) &&
                (git_blame_tell_commit (b, commit, all) || commit->n_paths > 1))
                git_blame_tell_name (part->suspect);
            putchar ('\t');
            git_blame_line (b, part->lno + i);
        }
    }
}

/* Names are UTF-8, whatever the locale says. */
static int
git_blame_wide (const char *text)
{
    return git_text_width (text, strlen (text));
}

/* How wide a time is with --date=, for a column. */
static int
git_blame_time_width (const struct git_blame *b)
{
    static const signed char width[] = {
        [GIT_DATE_DEFAULT] = 30, [GIT_DATE_RAW] = 16, [GIT_DATE_ISO] = 25,
        [GIT_DATE_ISO_STRICT] = 25, [GIT_DATE_SHORT] = 10, [GIT_DATE_RELATIVE] = 22,
        [GIT_DATE_HUMAN] = 16, [GIT_DATE_UNIX] = 10, [GIT_DATE_RFC2822] = 31 };
    if (b->raw_time) return 0;
    if (b->date.mode != GIT_DATE_STRFTIME) return width[b->date.mode];
    char out[512];
    git_format_date_as ("0 +0000", &b->date, out, sizeof out);
    return (int) strlen (out);
}

static int
git_blame_digits (long n)
{
    int digits = 1;
    for (; n >= 10; n /= 10) digits++;
    return digits;
}

/* The color for lines as old as COMMIT. */
static const char *
git_blame_heat (const struct git_blame *b, const struct git_blame_commit *commit)
{
    long long when = strtoll (commit->when, NULL, 10);
    size_t i = 0;
    while (i + 1 < b->n_ages && when > b->ages[i].until) i++;
    return b->ages[i].color;
}

static void
git_blame_show (struct git_blame *b)
{
    int names = b->name, who = 0, path = 0, wide = b->abbrev, time_width = git_blame_time_width (b);
    long last = 0, last_there = 0, score = 0;
    for (struct git_blame_part *part = b->found; part; part = part->next) {
        struct git_blame_origin *one = part->suspect;
        struct git_blame_commit *commit = one->commit;
        if (b->abbrev < 0 && !commit->told) {
            char id[41];
            if (git_blame_none (commit)) snprintf (id, sizeof id, "%.*s", git_abbrev_digits (b->ctx), commit->id);
            else git_abbrev (b->ctx, commit->id, git_abbrev_digits (b->ctx), id, sizeof id);
            if ((int) strlen (id) + 1 > wide) wide = (int) strlen (id) + 1;
        }
        if (strcmp (one->path, b->path)) names = 1;
        if ((int) strlen (one->path) > path) path = (int) strlen (one->path);
        if (!commit->told) {
            git_blame_know (b, commit);
            commit->told = 1;
            int width = git_blame_wide (b->email ? commit->mail : commit->author);
            if (width > who) who = width;
        }
        if (part->lno + part->num > last) last = part->lno + part->num;
        if (part->s_lno + part->num > last_there) last_there = part->s_lno + part->num;
        if (git_blame_score (b, part) > score) score = part->score;
    }
    for (struct git_blame_part *part = b->found; b->score_shown && part; part = part->next)
        for (struct git_blame_origin *one = part->suspect; one; one = one->previous)
            if (one->references++) break;
    int line_width = git_blame_digits (last), there_width = git_blame_digits (last_there),
        score_width = git_blame_digits (score);
    for (struct git_blame_part *part = b->found; part; part = part->next) {
        struct git_blame_commit *commit = part->suspect->commit;
        char when[512];
        if (b->raw_time) snprintf (when, sizeof when, "%s", commit->when);
        else {
            git_format_date_as (commit->when, &b->date, when, sizeof when);
            int have = git_blame_wide (when);
            size_t at = strlen (when);
            for (; have < time_width && at + 1 < sizeof when; have++) when[at++] = ' ';
            when[at] = '\0';
        }
        for (long i = 0; i < part->num; i++) {
            int width = b->whole_ids ? 40 : wide;
            const char *color = b->compat ? NULL
                              : b->color_lines && i ? b->repeated
                              : b->color_age ? git_blame_heat (b, commit) : NULL;
            if (color) fputs (color, stdout);
            int empty = commit->left_out && b->blank;
            if (commit->left_out && !b->blank && !b->compat) { width--; putchar ('^'); }
            if (part->unblamable && b->mark_unblamable) { width--; putchar ('*'); }
            if (part->ignored && b->mark_ignored) { width--; putchar ('?'); }
            if (empty) printf ("%*s", width, "");
            else printf ("%.*s", width, commit->id);
            const char *name = b->email ? commit->mail : commit->author;
            if (b->compat) {
                printf ("\t(%10s\t%10s\t%ld)", name, when, part->lno + 1 + i);
                git_blame_line (b, part->lno + i);
                continue;
            }
            if (b->score_shown)
                printf (" %*ld %02d", score_width, part->score, part->suspect->references);
            if (names) printf (" %-*s", path, part->suspect->path);
            if (b->number) printf (" %*ld", there_width, part->s_lno + 1 + i);
            if (!b->no_author)
                printf (" (%s%*s %10s", name, who - git_blame_wide (name), "", when);
            printf (" %*ld) ", line_width, part->lno + 1 + i);
            if (color) fputs ("\033[m", stdout);
            git_blame_line (b, part->lno + i);
        }
    }
}

/* Parts that go on from each other are one. */
static void
git_blame_merge_parts (struct git_blame *b)
{
    struct git_blame_part *part = b->found = git_blame_sort (b->found, 1), *next;
    while (part && (next = part->next)) {
        if (part->suspect == next->suspect && part->s_lno + part->num == next->s_lno &&
            part->lno + part->num == next->lno && part->ignored == next->ignored &&
            part->unblamable == next->unblamable) {
            part->num += next->num;
            part->score = 0;
            part->next = next->next;
            free (next);
        } else part = next;
    }
}

#include "git/git-blame-cmd.h"
