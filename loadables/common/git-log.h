/* SPDX-License-Identifier: MIT */
/* git-log.h — which commits a history shows, in what order, and the lines
 * drawn beside them.
 *
 * Included by git.c, whose own static helpers it uses.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_LOG_H
#define BASH_OS_GIT_LOG_H

/* ---- the commits of a walk ---------------------------------------------- */

enum {
    GIT_NODE_SEEN = 1,          /* waits, or has waited, for its turn */
    GIT_NODE_OUT = 2,           /* left out, with all that it comes from */
    GIT_NODE_NAMED_OUT = 4,     /* left out by name */
    GIT_NODE_SAME = 8,          /* says nothing about the paths */
    GIT_NODE_LEFT = 16,         /* on the left side of A...B */
    GIT_NODE_WAITING = 32,      /* in the queue */
    GIT_NODE_DONE = 64,         /* its parents have been looked at */
    GIT_NODE_LISTED = 128,      /* to be put in order */
    GIT_NODE_SHOWN = 256,
    GIT_NODE_CHILD_SHOWN = 512,
    GIT_NODE_EDGE = 1024,       /* shown only since a child of it was */
    GIT_NODE_HIDDEN = 2048,     /* on the side that was not asked for */
    GIT_NODE_JUDGED = 4096,     /* the filters have been asked */
    GIT_NODE_KEPT = 8192,       /* and let it through */
    GIT_NODE_REWRITTEN = 16384, /* `line` has been worked out */
    GIT_NODE_TWIN = 32768,      /* the other side has the same change */
    GIT_NODE_BELOW = 65536,     /* comes before one that --ancestry-path names */
    GIT_NODE_ABOVE = 131072,    /* comes from one of those, or is it */
    GIT_NODE_KNOWN = 262144     /* named, or a parent of one that was passed */
};

struct git_node {
    unsigned char sha[20];
    char id[41];
    unsigned flags;
    int n_born, n_parents, n_line;
    struct git_node **born;     /* the parents it has */
    struct git_node **parents;  /* those that the paths leave to be walked */
    struct git_node **line;     /* the nearest ones that are shown */
    struct git_node **children; /* of those that are walked, the last found first */
    int n_children;
    char *same_as;              /* for each parent, whether the paths are the same there */
    struct git_line_file *lines; /* those that are followed, with -L */
    long long date, sort_date;
    const char *source;         /* the name it was first reached from */
    int sides;                  /* of A...B: 1 behind A, 2 behind B, 4 behind a base */
    size_t unshown;             /* children that have to come before it */
    struct git_node *chain;     /* the next one in the same slot */
};

/* Commits that wait, newest first; of two of one date the one that came
   first. */
struct git_queue {
    struct { struct git_node *node; long long date; size_t turn; } *at;
    size_t n, cap, turns;
};

struct git_nodes { struct git_node **at; size_t n, cap; };

/* A word on the command line that names commits. */
struct git_history_word {
    const char *word;
    int kind;                   /* 0 for a revision, or the option it was */
    int out;                    /* behind ^ or --not */
};

enum { GIT_WORD_REVISION, GIT_WORD_RANGE, GIT_WORD_ALL, GIT_WORD_BRANCHES,
       GIT_WORD_TAGS, GIT_WORD_REMOTES, GIT_WORD_GLOB, GIT_WORD_EXCLUDE, GIT_WORD_REFLOGS };
enum { GIT_CHERRY_NO, GIT_CHERRY_PICK, GIT_CHERRY_MARK };
enum { GIT_ORDER_FOUND, GIT_ORDER_TOPO, GIT_ORDER_DATE, GIT_ORDER_AUTHOR };

struct git_line_file;

/* One ref whose log is walked, from the newest entry on. */
struct git_reflog_walk {
    char *name, *full;
    char **lines;
    size_t left;                /* entries still to come */
    size_t n;
    int by_date;
    struct git_node *node;              /* of the next entry, once that is known */
};

struct git_history {
    git_context *ctx;
    /* What was asked for. */
    struct git_history_word *words;
    int n_words, negated;
    int order, first_parent, full, sparse, parents, graph, boundary, reverse;
    int left_right, left_only, right_only, source, reflog;
    int cherry;                 /* what becomes of a change both sides have */
    int children, ancestry;
    const char **line_words;    /* what every -L says */
    int n_line_words, lines_stay;       /* with --no-renames in one file */
    int every_parent;           /* while they are asked for by name */
    int nothing;                /* walk, but show none */
    const struct git_diff_format *line_filter;  /* -S, -G or --diff-filter with -L */
    struct git_history_word *through;   /* the commits of --ancestry-path=C */
    int n_through;
    struct git_nodes path_ends; /* and the nodes they are */
    int apart;                  /* a -- stood behind the revisions */
    int no_walk;                /* 1 in the order of their dates, 2 as given */
    int one_by_one;             /* git show takes what is named, unless it walks */
    struct git_named { const char *name; char id[41]; } *named; /* all of that */
    int n_named;
    long limit, skip;
    struct git_log_filter *filter;
    const char *const *paths;
    int n_paths;
    /* The state of the walk. */
    struct git_node **slots;
    size_t n_slots, n_nodes;
    struct git_queue queue;
    size_t open;                /* how many in the queue are not left out */
    struct git_nodes tips, list, edges;
    size_t next;                /* in the list */
    int limited, listed, at_edges, turned, failed, any_out;
    struct git_reflog_walk *logs;
    int n_logs;
    const char *log_message, *log_who;     /* of the entry shown */
    char *log_selector, *log_short;
    int log_dated;                                    /* --date= was given */
    const struct git_date_format *log_date;
};

static void git_lines_release (struct git_line_file *file);
static int git_lines_pass (struct git_history *history, struct git_node *node);
static int git_lines_begin (struct git_history *history);

static int
git_nodes_add (struct git_nodes *nodes, struct git_node *node)
{
    if (nodes->n == nodes->cap) {
        nodes->cap = nodes->cap ? nodes->cap * 2 : 64;
        nodes->at = xrealloc (nodes->at, nodes->cap * sizeof *nodes->at);
    }
    nodes->at[nodes->n++] = node;
    return 0;
}

static int
git_queue_before (const struct git_queue *queue, size_t a, size_t b)
{
    return queue->at[a].date != queue->at[b].date
           ? queue->at[a].date > queue->at[b].date
           : queue->at[a].turn < queue->at[b].turn;
}

static void
git_queue_swap (struct git_queue *queue, size_t a, size_t b)
{
    __typeof__ (*queue->at) held = queue->at[a];
    queue->at[a] = queue->at[b];
    queue->at[b] = held;
}

static void
git_queue_add (struct git_queue *queue, struct git_node *node, long long date)
{
    if (queue->n == queue->cap) {
        queue->cap = queue->cap ? queue->cap * 2 : 64;
        queue->at = xrealloc (queue->at, queue->cap * sizeof *queue->at);
    }
    size_t i = queue->n++;
    queue->at[i].node = node;
    queue->at[i].date = date;
    queue->at[i].turn = queue->turns++;
    for (; i && git_queue_before (queue, i, (i - 1) / 2); i = (i - 1) / 2)
        git_queue_swap (queue, i, (i - 1) / 2);
}

static struct git_node *
git_queue_take (struct git_queue *queue)
{
    if (!queue->n) return NULL;
    struct git_node *first = queue->at[0].node;
    queue->at[0] = queue->at[--queue->n];
    for (size_t i = 0, child; (child = 2 * i + 1) < queue->n; i = child) {
        if (child + 1 < queue->n && git_queue_before (queue, child + 1, child)) child++;
        if (!git_queue_before (queue, child, i)) break;
        git_queue_swap (queue, i, child);
    }
    return first;
}

/* The node of a commit, made the first time it is asked for. NULL when it
   cannot be read as one. */
static struct git_node *
git_history_node (struct git_history *history, const unsigned char sha[20])
{
    size_t hash;
    memcpy (&hash, sha, sizeof hash);
    if (history->n_slots)
        for (struct git_node *node = history->slots[hash & (history->n_slots - 1)];
             node; node = node->chain)
            if (!memcmp (node->sha, sha, 20)) return node;
    if (history->n_nodes >= history->n_slots) {
        size_t want = history->n_slots ? history->n_slots * 4 : 1024;
        struct git_node **grown = xmalloc (want * sizeof *grown);
        memset (grown, 0, want * sizeof *grown);
        for (size_t i = 0; i < history->n_slots; i++)
            for (struct git_node *node = history->slots[i], *next; node; node = next) {
                size_t own;
                memcpy (&own, node->sha, sizeof own);
                next = node->chain;
                node->chain = grown[own & (want - 1)];
                grown[own & (want - 1)] = node;
            }
        free (history->slots);
        history->slots = grown;
        history->n_slots = want;
    }
    const bgit_commit_facts *facts = bgit_commit_get (&history->ctx->odb, sha);
    if (!facts) return NULL;
    struct git_node *node = xmalloc (sizeof *node);
    memset (node, 0, sizeof *node);
    memcpy (node->sha, sha, 20);
    bgit_sha_to_hex (sha, node->id);
    node->date = facts->date;
    node->n_born = -1;
    node->chain = history->slots[hash & (history->n_slots - 1)];
    history->slots[hash & (history->n_slots - 1)] = node;
    history->n_nodes++;
    return node;
}

static int git_node_counts (const struct git_node *node);

/* Has one of the first N parents of NODE all that the paths are about? Then
   that one alone matters, and what the others are is not asked. */
static int
git_history_led_by (struct git_history *history, const struct git_node *node, int n)
{
    char tree[41], older[41];
    if (!history->n_paths || history->full ||
        bgit_commit_tree (&history->ctx->odb, node->id, tree) < 0)
        return 0;
    for (int i = 0; i < n; i++)
        if (git_node_counts (node->born[i]) &&
            bgit_commit_tree (&history->ctx->odb, node->born[i]->id, older) == 0 &&
            !git_paths_differ (history->ctx, older, tree, history->paths, history->n_paths))
            return 1;
    return 0;
}

/* Find out a commit's parents. Returns 0, or -1 when one cannot be read,
   which is said. */
static int
git_history_open_as (struct git_history *history, struct git_node *node, int quiet)
{
    if (node->n_born >= 0) return 0;
    const bgit_commit_facts *facts = bgit_commit_get (&history->ctx->odb, node->sha);
    int n = facts ? facts->n_parents : 0;
    /* The facts go away with the next commit that is asked for. */
    unsigned char (*ids)[20] = n ? xmalloc ((size_t) n * 20) : NULL;
    if (n) memcpy (ids, facts->parents, (size_t) n * 20);
    node->born = n ? xmalloc ((size_t) n * sizeof *node->born) : NULL;
    for (int i = 0; i < n; i++) {
        node->born[i] = git_history_node (history, ids[i]);
        if (node->born[i]) continue;
        char id[41];
        bgit_sha_to_hex (ids[i], id);
        /* Only the entries matter there; and nobody asks for what is behind a
           commit that is left out, so a history cut short there is no fault. */
        if (((history->reflog || history->no_walk) && !history->n_paths) ||
            node->flags & GIT_NODE_OUT) {
            char *lost = history->ctx->odb.lost;
            if (!strcmp (lost, id)) *lost = '\0';
            memmove (ids[i], ids[i + 1], (size_t) (n - i - 1) * 20);
            n--;
            i--;
            continue;
        }
        if (!quiet && !history->every_parent && git_history_led_by (history, node, i)) {
            char *lost = history->ctx->odb.lost;
            if (!strcmp (lost, id)) *lost = '\0';
            n = i;
            break;
        }
        free (ids);
        if (quiet) {
            free (node->born);
            node->born = NULL;
            return -1;
        }
        fflush (stdout);
        fprintf (stderr, "error: Could not read %s\n", id);
        history->failed = history->reflog
            ? git_fatal ("cannot simplify commit %s (because of %s)", node->id, id)
            : git_fatal ("Failed to traverse parents of commit %s", node->id);
        return -1;
    }
    free (ids);
    node->n_born = node->n_parents = n;
    node->parents = node->born;
    return 0;
}

static int
git_history_open (struct git_history *history, struct git_node *node)
{
    return git_history_open_as (history, node, 0);
}

static void
git_history_release (struct git_history *history)
{
    for (size_t i = 0; i < history->n_slots; i++)
        for (struct git_node *node = history->slots[i], *next; node; node = next) {
            next = node->chain;
            if (node->line != node->parents) free (node->line);
            if (node->parents != node->born) free (node->parents);
            free (node->born);
            free (node->children);
            free (node->same_as);
            git_lines_release (node->lines);
            free (node);
        }
    free (history->slots);
    free (history->queue.at);
    free (history->tips.at);
    free (history->list.at);
    free (history->edges.at);
    for (int i = 0; i < history->n_logs; i++) {
        for (size_t j = 0; j < history->logs[i].n; j++) free (history->logs[i].lines[j]);
        free (history->logs[i].lines);
        free (history->logs[i].name);
        free (history->logs[i].full);
    }
    free (history->logs);
    free (history->log_selector);
    free (history->log_short);
    free (history->words);
    free (history->named);
    free (history->through);
    free (history->line_words);
    free (history->path_ends.at);
    memset (history, 0, sizeof *history);
}

/* Leave out a commit and those behind it, as far as they are known already.
   Known are the parents of a commit whose turn has come or that was named, not
   only the commit itself: dates that are out of order make that one step tell. */
static void
git_history_leave_out (struct git_history *history, struct git_node *node)
{
    struct git_nodes left = { 0 };
    git_nodes_add (&left, node);
    while (left.n) {
        node = left.at[--left.n];
        if (node->flags & GIT_NODE_OUT) continue;
        node->flags |= GIT_NODE_OUT;
        if (node->flags & GIT_NODE_WAITING) history->open--;
        /* What cannot be read is reported when its turn comes. */
        if (node->flags & GIT_NODE_KNOWN) git_history_open_as (history, node, 1);
        for (int i = 0; i < node->n_born; i++) git_nodes_add (&left, node->born[i]);
    }
    free (left.at);
}

/* The same for all behind a commit that is left out itself. */
static void
git_history_leave_out_behind (struct git_history *history, struct git_node *node)
{
    node->flags |= GIT_NODE_KNOWN;
    git_history_open_as (history, node, 1);
    for (int i = 0; i < node->n_born; i++) git_history_leave_out (history, node->born[i]);
}

static void
git_history_await (struct git_history *history, struct git_node *node)
{
    if (node->flags & GIT_NODE_SEEN) return;
    node->flags |= GIT_NODE_SEEN | GIT_NODE_WAITING;
    if (!(node->flags & GIT_NODE_OUT)) history->open++;
    git_queue_add (&history->queue, node, node->date);
}

/* ---- what the paths leave of it ------------------------------------------ */

/* Is this parent one the walk goes on to, or the very one a range ends at? */
static int
git_node_counts (const struct git_node *node)
{
    return !(node->flags & GIT_NODE_OUT) || node->flags & GIT_NODE_NAMED_OUT;
}

/* A commit is like its parents when it is like all of those that count, or,
   when none counts, like all of them. */
static void
git_history_judge (struct git_node *node, int n)
{
    int counting = 0, differs = 0, others_differ = 0;
    for (int i = 0; i < node->n_born; i++) {
        int counts = git_node_counts (node->born[i]);
        /* git counts the second one in even where only the first is asked. */
        if (i <= n) counting += counts;
        if (i >= n || node->same_as[i]) continue;
        if (counts) differs = 1;
        else others_differ = 1;
    }
    node->flags &= ~GIT_NODE_SAME;
    if (counting ? !differs : !others_differ) node->flags |= GIT_NODE_SAME;
}

/* Does a commit say anything about the paths, and which parents lead on? One
   that has them as a parent has came to be, as far as they go, by that parent
   alone, unless the full history is wanted. */
static void
git_history_simplify (struct git_history *history, struct git_node *node)
{
    if (!history->n_paths) return;
    git_context *ctx = history->ctx;
    char tree[41], older[41];
    if (bgit_commit_tree (&ctx->odb, node->id, tree) < 0) return;
    if (!bgit_odb_has (&ctx->odb, tree)) {
        history->failed = git_fatal ("unable to read tree (%s)", tree);
        return;
    }
    if (!node->n_born) {
        if (!git_paths_differ (ctx, NULL, tree, history->paths, history->n_paths))
            node->flags |= GIT_NODE_SAME;
        return;
    }
    if (history->sparse && node->n_born == 1) return;
    int n = history->first_parent ? 1 : node->n_born;
    free (node->same_as);
    node->same_as = xmalloc ((size_t) n);
    for (int i = 0; i < n; i++) {
        node->same_as[i] = bgit_commit_tree (&ctx->odb, node->born[i]->id, older) == 0 &&
                           !git_paths_differ (ctx, older, tree, history->paths, history->n_paths);
        if (node->same_as[i] && !history->full && git_node_counts (node->born[i])) {
            node->flags |= GIT_NODE_SAME;
            node->parents = xmalloc (sizeof *node->parents);
            node->parents[0] = node->born[i];
            node->n_parents = 1;
            return;
        }
    }
    git_history_judge (node, n);
}

/* What has been left out since does not count any more. A commit that has said
   nothing says nothing still. */
static void
git_history_judge_again (struct git_history *history)
{
    if (!history->n_paths || !history->full || history->first_parent || history->sparse) return;
    for (size_t i = 0; i < history->list.n; i++) {
        struct git_node *node = history->list.at[i];
        if (!(node->flags & (GIT_NODE_OUT | GIT_NODE_SAME)) && node->n_born > 1 && node->same_as)
            git_history_judge (node, node->n_born);
    }
}

/* The one parent a commit that says nothing stands for, or NULL. */
static struct git_node *
git_node_stands_for (const struct git_history *history, const struct git_node *node)
{
    if (node->n_parents == 1 || (node->n_parents && history->first_parent))
        return node->parents[0];
    struct git_node *only = NULL;
    for (int i = 0; i < node->n_parents; i++) {
        if (!git_node_counts (node->parents[i])) continue;
        if (only) return NULL;
        only = node->parents[i];
    }
    return only;
}

/* ---- walking ------------------------------------------------------------- */

/* Look behind a commit: its parents wait for their turn. */
static int
git_history_pass (struct git_history *history, struct git_node *node)
{
    if (node->flags & GIT_NODE_DONE) return 0;
    node->flags |= GIT_NODE_DONE;
    if (git_history_open (history, node) < 0) return -1;
    if (node->flags & GIT_NODE_OUT) {
        for (int i = 0; i < node->n_born; i++) {
            git_history_leave_out (history, node->born[i]);
            git_history_leave_out_behind (history, node->born[i]);
            git_history_await (history, node->born[i]);
        }
        return 0;
    }
    git_history_simplify (history, node);
    if (history->failed) return -1;
    if (history->no_walk) return 0;
    for (int i = 0; i < node->n_parents && !(i && history->first_parent); i++) {
        struct git_node *parent = node->parents[i];
        parent->flags |= GIT_NODE_KNOWN | (node->flags & GIT_NODE_LEFT);
        if (!parent->source) parent->source = node->source;
        git_history_await (history, parent);
    }
    return 0;
}

/* The parents as the history shown has them: in place of one that says
   nothing about the paths, the next one behind it that does. */
static void
git_history_rewrite (struct git_history *history, struct git_node *node)
{
    if (node->flags & GIT_NODE_REWRITTEN) return;
    node->flags |= GIT_NODE_REWRITTEN;
    node->line = node->parents;
    node->n_line = node->n_parents > 0 ? node->n_parents : 0;
    if ((!history->n_paths && !history->n_line_words) ||
        !(history->parents || history->graph || history->children) ||
        (history->sparse && !history->n_line_words))
        return;
    node->line = xmalloc ((size_t) (node->n_line + 1) * sizeof *node->line);
    node->n_line = 0;
    for (int i = 0; i < node->n_parents; i++) {
        struct git_node *parent = node->parents[i];
        /* What the paths make of it is known once its turn has come, or now;
           but the second parent of --first-parent has no turn. */
        int waits = !history->limited && !(i && history->first_parent);
        while (parent && (!waits || git_history_pass (history, parent) == 0) &&
               (parent->flags & (GIT_NODE_SAME | GIT_NODE_OUT)) == GIT_NODE_SAME) {
            struct git_node *behind = git_node_stands_for (history, parent);
            if (!behind && parent->n_parents > 0) break;
            parent = behind;
        }
        /* None of the lines that are followed came from there. */
        if (parent && history->n_line_words && !parent->lines) parent = NULL;
        for (int j = 0; parent && j < node->n_line; j++)
            if (node->line[j] == parent) parent = NULL;
        if (parent) node->line[node->n_line++] = parent;
    }
}

static struct git_node *
git_history_take (struct git_history *history)
{
    struct git_node *node = git_queue_take (&history->queue);
    if (!node) return NULL;
    node->flags &= ~GIT_NODE_WAITING;
    if (!(node->flags & GIT_NODE_OUT)) history->open--;
    return node;
}

static int
git_history_too_old (const struct git_history *history, const struct git_node *node)
{
    return history->filter->since >= 0 && node->date < history->filter->since;
}

/* Put NODES in an order in which no parent comes before its child. */
static void
git_history_sort (struct git_history *history, struct git_nodes *nodes)
{
    int order = history->order;
    struct git_queue queue = { 0 };
    struct git_nodes stack = { 0 };
    for (size_t i = 0; i < nodes->n; i++) {
        struct git_node *node = nodes->at[i];
        node->flags |= GIT_NODE_LISTED;
        node->unshown = 0;
        node->sort_date = node->date;
        struct git_commit commit;
        if (order == GIT_ORDER_AUTHOR &&
            git_commit_read (history->ctx, node->id, &commit) == 0) {
            node->sort_date = git_date_seconds (commit.author_date);
            git_commit_release (&commit);
        }
    }
    for (size_t i = 0; i < nodes->n; i++)
        for (int j = 0; j < nodes->at[i]->n_parents; j++)
            nodes->at[i]->parents[j]->unshown++;
    int by_date = order == GIT_ORDER_DATE || order == GIT_ORDER_AUTHOR;
    if (by_date) {
        for (size_t i = 0; i < nodes->n; i++)
            if (!nodes->at[i]->unshown)
                git_queue_add (&queue, nodes->at[i], nodes->at[i]->sort_date);
    } else
        for (size_t i = nodes->n; i-- > 0;)
            if (!nodes->at[i]->unshown) git_nodes_add (&stack, nodes->at[i]);
    size_t n = 0;
    while (by_date ? queue.n : stack.n) {
        struct git_node *node = by_date ? git_queue_take (&queue)
                                        : stack.at[--stack.n];
        node->flags &= ~GIT_NODE_LISTED;
        nodes->at[n++] = node;
        for (int j = 0; j < node->n_parents; j++) {
            struct git_node *parent = node->parents[j];
            if (--parent->unshown || !(parent->flags & GIT_NODE_LISTED)) continue;
            if (by_date) git_queue_add (&queue, parent, parent->sort_date);
            else git_nodes_add (&stack, parent);
        }
    }
    nodes->n = n;
    free (queue.at);
    free (stack.at);
}

/* A commit of one side and the id of its change. */
struct git_history_change { struct git_node *node; char id[41]; };

static int
git_history_change_order (const void *a, const void *b)
{
    return strcmp (((const struct git_history_change *) a)->id,
                   ((const struct git_history_change *) b)->id);
}

/* Mark the commits of A...B whose change the other side has as well. */
static void
git_history_find_twins (struct git_history *history)
{
    size_t sides[2] = { 0, 0 }, n = 0;
    for (size_t i = 0; i < history->list.n; i++)
        if (!(history->list.at[i]->flags & GIT_NODE_OUT))
            sides[(history->list.at[i]->flags & GIT_NODE_LEFT) != 0]++;
    if (!sides[0] || !sides[1]) return;
    struct git_history_change *changes = xmalloc ((sides[0] + sides[1]) * sizeof *changes);
    for (size_t i = 0; i < history->list.n; i++) {
        struct git_node *node = history->list.at[i];
        if (node->flags & GIT_NODE_OUT || node->n_born > 1) continue;
        changes[n].node = node;
        if (git_commit_patch_id (history->ctx, node->id, history->paths, history->n_paths,
                                 changes[n].id) == 0)
            n++;
    }
    qsort (changes, n, sizeof *changes, git_history_change_order);
    for (size_t i = 0, end; i < n; i = end) {
        int left = 0, right = 0;
        for (end = i; end < n && !strcmp (changes[i].id, changes[end].id); end++)
            if (changes[end].node->flags & GIT_NODE_LEFT) left = 1;
            else right = 1;
        for (size_t j = i; left && right && j < end; j++)
            changes[j].node->flags |= GIT_NODE_TWIN;
    }
    free (changes);
}

/* Leave only what lies on a way from one of the commits that --ancestry-path
   is about, or leads to one that it names. */
static void
git_history_keep_path (struct git_history *history)
{
    struct git_nodes *list = &history->list;
    for (size_t i = 0; i < history->path_ends.n; i++)
        history->path_ends.at[i]->flags |= GIT_NODE_ABOVE | (history->n_through ? GIT_NODE_BELOW : 0);
    /* Children come first as a rule, but the dates may be wrong. */
    for (int again = 1; again;) {
        again = 0;
        for (size_t i = 0; i < 2 * list->n; i++) {
            struct git_node *node = list->at[i < list->n ? list->n - 1 - i : i - list->n];
            if (node->flags & GIT_NODE_OUT) continue;
            for (int j = 0; j < node->n_parents; j++) {
                struct git_node *parent = node->parents[j];
                unsigned before = node->flags ^ parent->flags;
                node->flags |= parent->flags & GIT_NODE_ABOVE;
                parent->flags |= node->flags & GIT_NODE_BELOW;
                if (before != (node->flags ^ parent->flags)) again = 1;
            }
        }
    }
    for (size_t i = 0; i < list->n; i++)
        if (!(list->at[i]->flags & (GIT_NODE_ABOVE | GIT_NODE_BELOW)))
            list->at[i]->flags |= GIT_NODE_OUT;
}

static void
git_history_find_children (struct git_history *history)
{
    for (size_t i = history->no_walk ? history->list.n : 0; i < history->list.n; i++) {
        struct git_node *node = history->list.at[i];
        if (node->flags & GIT_NODE_OUT) continue;
        for (int j = 0; j < node->n_parents && !(j && history->first_parent); j++) {
            struct git_node *parent = node->parents[j];
            parent->children = xrealloc (parent->children, (size_t) (parent->n_children + 1) *
                                                           sizeof *parent->children);
            memmove (parent->children + 1, parent->children,
                     (size_t) parent->n_children++ * sizeof *parent->children);
            parent->children[0] = node;
        }
    }
}

/* How many commits that are left out are looked at beyond the oldest one
   that is not: a date that is wrong may hide a way that leads back. */
#ifndef GIT_HISTORY_BEYOND
#define GIT_HISTORY_BEYOND 64
#endif

/* Find all the commits before the first is shown, which is what an order, or
   leaving some out, asks for. */
static int
git_history_list (struct git_history *history)
{
    struct git_node *node;
    long long oldest = LLONG_MAX;
    int beyond = GIT_HISTORY_BEYOND;
    history->listed = 1;
    while ((node = git_history_take (history))) {
        if (git_history_too_old (history, node)) node->flags |= GIT_NODE_OUT;
        if (git_history_pass (history, node) < 0) return -1;
        if (node->flags & GIT_NODE_OUT) {
            if (!history->queue.n) break;
            if (history->open || history->queue.at[0].date >= oldest) beyond = GIT_HISTORY_BEYOND;
            else if (!--beyond) break;
            continue;
        }
        if (history->filter->until >= 0 && node->date > history->filter->until) continue;
        oldest = node->date;
        git_nodes_add (&history->list, node);
    }
    if (history->cherry) git_history_find_twins (history);
    if (history->ancestry) git_history_keep_path (history);
    git_history_judge_again (history);
    size_t n = 0;
    for (size_t i = 0; i < history->list.n; i++) {
        node = history->list.at[i];
        if (node->flags & GIT_NODE_OUT) continue;
        /* This one keeps its place in the order and among the children. */
        if (history->cherry == GIT_CHERRY_PICK && node->flags & GIT_NODE_TWIN)
            node->flags |= GIT_NODE_HIDDEN;
        int left = (node->flags & GIT_NODE_LEFT) != 0;
        if ((history->left_only && !left) || (history->right_only && left))
            node->flags |= GIT_NODE_HIDDEN;
        else history->list.at[n++] = node;
    }
    history->list.n = n;
    if (history->order) git_history_sort (history, &history->list);
    for (size_t i = 0; history->n_line_words && i < history->list.n; i++)
        if (git_lines_pass (history, history->list.at[i]) < 0) return -1;
    if (history->children) git_history_find_children (history);
    return 0;
}

/* Is this a commit to show, going by the paths and the filters? */
static int
git_history_shows (struct git_history *history, struct git_node *node)
{
    if (history->nothing || node->flags & (GIT_NODE_OUT | GIT_NODE_HIDDEN | GIT_NODE_SHOWN) ||
        git_history_too_old (history, node))
        return 0;
    if (node->flags & GIT_NODE_SAME && (!history->sparse || history->n_line_words)) {
        /* One that ties lines together stays where lines are shown. */
        if ((!history->parents && !history->graph && !history->children) ||
            history->n_line_words)
            return 0;
        int ties = 0;
        for (int i = 0; i < node->n_parents; i++) ties += git_node_counts (node->parents[i]);
        if (ties < 2) return 0;
    }
    const struct git_log_filter *filter = history->filter;
    if (!git_log_filtering (filter)) return 1;
    /* A merge that the paths have cut down to one parent is none any more. */
    if ((filter->min_parents >= 0 && node->n_parents < filter->min_parents) ||
        (filter->max_parents >= 0 && node->n_parents > filter->max_parents))
        return 0;
    if (!(node->flags & GIT_NODE_JUDGED)) {
        node->flags |= GIT_NODE_JUDGED;
        struct git_log_filter rest = *filter;
        rest.min_parents = rest.max_parents = -1;
        if (history->n_line_words) rest.pickaxe = rest.diff_grep = NULL;
        if (git_log_keeps_id (history->ctx, &rest, node->id))
            node->flags |= GIT_NODE_KEPT;
    }
    return (node->flags & GIT_NODE_KEPT) != 0;
}

static struct git_node *git_history_reflog_next (struct git_history *history);

/* The next commit to show, counting neither --skip nor a limit. */
static struct git_node *
git_history_step (struct git_history *history)
{
    for (;;) {
        struct git_node *node;
        if (history->failed) return NULL;
        if (history->reflog) {
            node = git_history_reflog_next (history);
            if (!node) return NULL;
            if (git_history_open (history, node) < 0) return NULL;
            if (!(node->flags & GIT_NODE_DONE)) {
                node->flags |= GIT_NODE_DONE;
                git_history_simplify (history, node);
            }
        } else if (history->limited) {
            if (!history->listed && git_history_list (history) < 0) return NULL;
            if (history->next == history->list.n) return NULL;
            node = history->list.at[history->next++];
        } else {
            node = git_history_take (history);
            if (!node) return NULL;
            if (git_history_too_old (history, node)) continue;
            if (git_history_pass (history, node) < 0) return NULL;
        }
        if (!git_history_shows (history, node)) continue;
        git_history_rewrite (history, node);
        return node;
    }
}

/* The next commit in the order found, with those at the edge at the end. */
static struct git_node *
git_history_forward (struct git_history *history)
{
    struct git_node *node = NULL;
    while (!history->at_edges && history->limit) {
        node = git_history_step (history);
        if (!node) break;
        if (history->skip > 0) { history->skip--; continue; }
        if (history->limit > 0) history->limit--;
        if (!history->reflog) node->flags |= GIT_NODE_SHOWN;
        for (int i = 0; history->boundary && i < node->n_line; i++) {
            struct git_node *parent = node->line[i];
            if (parent->flags & (GIT_NODE_CHILD_SHOWN | GIT_NODE_SHOWN) ||
                (parent->flags & GIT_NODE_HIDDEN && parent->flags & GIT_NODE_TWIN))
                continue;
            parent->flags |= GIT_NODE_CHILD_SHOWN;
            git_nodes_add (&history->edges, parent);
        }
        return node;
    }
    if (!history->boundary || history->failed) return NULL;
    if (!history->at_edges) {
        struct git_nodes edges = { 0 };
        history->at_edges = 1;
        history->next = 0;
        for (size_t i = history->edges.n; i-- > 0;) {
            node = history->edges.at[i];
            if (node->flags & (GIT_NODE_SHOWN | GIT_NODE_EDGE)) continue;
            node->flags |= GIT_NODE_EDGE;
            /* One that was only ever a second parent has none that git knows of. */
            if (node->flags & GIT_NODE_KNOWN) {
                /* What is behind it only matters where that is shown. */
                int needed = history->parents || history->graph || history->children;
                if (git_history_open_as (history, node, !needed) < 0) {
                    if (needed) return NULL;
                    *history->ctx->odb.lost = '\0';
                }
            }
            git_nodes_add (&edges, node);
        }
        free (history->edges.at);
        history->edges = edges;
        git_history_sort (history, &history->edges);
    }
    if (history->next == history->edges.n) return NULL;
    node = history->edges.at[history->next++];
    git_history_rewrite (history, node);
    return node;
}

/* The next commit to show, or NULL; history->failed says whether that is
   since something went wrong. */
static struct git_node *
git_history_next (struct git_history *history)
{
    if (!history->reverse) return git_history_forward (history);
    if (!history->turned) {
        struct git_nodes all = { 0 };
        struct git_node *node;
        while ((node = git_history_forward (history))) git_nodes_add (&all, node);
        if (history->failed) { free (all.at); return NULL; }
        free (history->list.at);
        history->list = all;
        history->turned = 1;
        history->next = all.n;
    }
    return history->next ? history->list.at[--history->next] : NULL;
}

/* The one just given was not shown after all, so it does not count. */
static void
git_history_unshown (struct git_history *history)
{
    if (history->limit >= 0 && !history->reverse) history->limit++;
}

/* The sign before a commit's id, or "". */
static const char *
git_history_mark (const struct git_history *history, const struct git_node *node)
{
    return node->flags & GIT_NODE_EDGE ? "-" : node->flags & GIT_NODE_TWIN ? "="
         : history->cherry == GIT_CHERRY_MARK && !history->left_right && !history->graph ? "+"
         : !history->left_right ? ""
         : node->flags & GIT_NODE_LEFT ? "<" : ">";
}

/* ---- where it begins ----------------------------------------------------- */

static void
git_history_init (struct git_history *history, git_context *ctx,
                  struct git_log_filter *filter)
{
    memset (history, 0, sizeof *history);
    history->ctx = ctx;
    history->filter = filter;
    history->limit = -1;
}

static void
git_history_word (struct git_history *history, const char *word, int kind, int out)
{
    history->words = xrealloc (history->words, (size_t) (history->n_words + 1) *
                                               sizeof *history->words);
    history->words[history->n_words].word = word;
    history->words[history->n_words].kind = kind;
    history->words[history->n_words++].out = out ^ history->negated;
}

/* A number that a limit is, or -1 for the status in *BAD. */
static long
git_history_number (const char *text, int *bad)
{
    char *end;
    errno = 0;
    long value = strtol (text, &end, 10);
    if (!*text || *end || errno || value > INT_MAX || value < INT_MIN)
        *bad = git_fatal ("'%s': not an integer", text);
    return value;
}

/* So many are to be shown. A number makes git walk after all. */
static void
git_history_limit (struct git_history *history, const char *text, int *bad)
{
    history->limit = git_history_number (text, bad);
    history->no_walk = 0;
}

/* Take W if it is about which commits are shown and in what order. Returns
   how many words that took; *BAD is a status when it is not well made. */
static int
git_history_option (struct git_history *history, const char *w, const char *next,
                    int *bad)
{
    static const struct { const char *name; size_t field; int value; } flags[] = {
#define FLAG(name, field, value) { name, offsetof (struct git_history, field), value }
        FLAG ("--topo-order", order, GIT_ORDER_TOPO),
        FLAG ("--date-order", order, GIT_ORDER_DATE),
        FLAG ("--author-date-order", order, GIT_ORDER_AUTHOR),
        FLAG ("--first-parent", first_parent, 1),
        FLAG ("--full-history", full, 1), FLAG ("--sparse", sparse, 1),
        FLAG ("--dense", sparse, 0), FLAG ("--parents", parents, 1),
        FLAG ("--graph", graph, 1), FLAG ("--no-graph", graph, 0),
        FLAG ("--boundary", boundary, 1), FLAG ("--reverse", reverse, 1),
        FLAG ("--left-right", left_right, 1), FLAG ("--source", source, 1),
        FLAG ("--children", children, 1), FLAG ("--ancestry-path", ancestry, 1),
        FLAG ("--no-walk", no_walk, 1), FLAG ("--no-walk=sorted", no_walk, 1),
        FLAG ("--no-walk=unsorted", no_walk, 2), FLAG ("--do-walk", no_walk, 0),
        FLAG ("--walk-reflogs", reflog, 1), FLAG ("-g", reflog, 1),
#undef FLAG
    };
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++)
        if (!strcmp (w, flags[i].name)) {
            int *field = (int *) ((char *) history + flags[i].field);
            *field = field == &history->reverse ? !*field : flags[i].value;
            return 1;
        }
    /* These get in each other's way. --cherry is --right-only --cherry-mark
       and leaves the merges out, which the filter has seen to. */
    static const char together[] = "options '%s' and '%s' cannot be used together";
    int cherry = !strcmp (w, "--cherry");
    if (!strcmp (w, "--left-only")) {
        if (history->right_only) *bad = git_fatal (together, w, "--right-only/--cherry");
        history->left_only = 1;
        return 1;
    }
    if (cherry || !strcmp (w, "--right-only")) {
        if (history->left_only) *bad = git_fatal (together, w, "--left-only");
        history->right_only = 1;
        if (cherry) {
            history->cherry = GIT_CHERRY_MARK;
            history->filter->max_parents = 1;
        }
        return 1;
    }
    if (!strcmp (w, "--cherry-mark") || !strcmp (w, "--cherry-pick")) {
        int kind = w[9] == 'm' ? GIT_CHERRY_MARK : GIT_CHERRY_PICK;
        if (history->cherry && history->cherry != kind)
            *bad = git_fatal (together, w, kind == GIT_CHERRY_MARK ? "--cherry-pick"
                                                                  : "--cherry-mark");
        history->cherry = kind;
        return 1;
    }
    if (!strcmp (w, "-L") && !next) {
        fprintf (stderr, "error: switch `L' requires a value\n");
        *bad = GIT_EXIT_USAGE;
        return 1;
    }
    if (!strncmp (w, "-L", 2)) {
        history->line_words = xrealloc (history->line_words,
                                        (size_t) (history->n_line_words + 1) *
                                        sizeof *history->line_words);
        history->line_words[history->n_line_words++] = w[2] ? w + 2 : next;
        return w[2] ? 1 : 2;
    }
    if (!strncmp (w, "--ancestry-path=", 16)) {
        history->ancestry = 1;
        history->through = xrealloc (history->through, (size_t) (history->n_through + 1) *
                                                       sizeof *history->through);
        history->through[history->n_through++].word = w + 16;
        return 1;
    }
    static const struct { const char *name; int kind; } refs[] = {
        { "--all", GIT_WORD_ALL }, { "--branches", GIT_WORD_BRANCHES },
        { "--tags", GIT_WORD_TAGS }, { "--remotes", GIT_WORD_REMOTES }
    };
    for (size_t i = 0; i < sizeof refs / sizeof *refs; i++) {
        size_t len = strlen (refs[i].name);
        if (strncmp (w, refs[i].name, len) || (w[len] && (!i || w[len] != '='))) continue;
        git_history_word (history, w[len] ? w + len + 1 : "", refs[i].kind, 0);
        return 1;
    }
    if (!strncmp (w, "--no-walk=", 10)) {
        fflush (stdout);
        fprintf (stderr, "error: invalid argument to --no-walk\n");
        return 0;
    }
    if (!strcmp (w, "-n") && !next) {
        fflush (stdout);
        fprintf (stderr, "error: -n requires an argument\n");
        *bad = GIT_EXIT_FATAL;
        return 1;
    }
    if (!strcmp (w, "--reflog")) git_history_word (history, "", GIT_WORD_REFLOGS, 0);
    else if (!strncmp (w, "--glob=", 7)) git_history_word (history, w + 7, GIT_WORD_GLOB, 0);
    else if (!strcmp (w, "--glob") && next) {
        git_history_word (history, next, GIT_WORD_GLOB, 0);
        return 2;
    }
    else if (!strncmp (w, "--exclude=", 10))
        git_history_word (history, w + 10, GIT_WORD_EXCLUDE, 0);
    else if (!strcmp (w, "--exclude") && next) {
        git_history_word (history, next, GIT_WORD_EXCLUDE, 0);
        return 2;
    }
    else if (!strcmp (w, "--not")) history->negated = !history->negated;
    else if (!strncmp (w, "--max-count=", 12))
        git_history_limit (history, w + 12, bad);
    else if ((!strcmp (w, "-n") || !strcmp (w, "--max-count")) && next) {
        git_history_limit (history, next, bad);
        return 2;
    }
    else if (!strncmp (w, "-n", 2) && w[2])
        git_history_limit (history, w + 2, bad);
    else if (!strncmp (w, "--skip=", 7)) history->skip = git_history_number (w + 7, bad);
    else if (!strcmp (w, "--skip") && next) {
        history->skip = git_history_number (next, bad);
        return 2;
    }
    else if (w[0] == '-' && git_all_digits (w + 1))
        git_history_limit (history, w + 1, bad);
    else return 0;
    return 1;
}

/* Take a word that is no option: a revision or a range of them. */
static void
git_history_revision (struct git_history *history, const char *w)
{
    if (*w == '^' && w[1]) git_history_word (history, w, GIT_WORD_REVISION, 1);
    /* Two dots make a range — unless there is a file of that name, which is
       how `git log ../file` reads. */
    else if (git_range_dots (w) && !git_path_exists (w))
        git_history_word (history, w, GIT_WORD_RANGE, 0);
    else git_history_word (history, w, GIT_WORD_REVISION, 0);
}

/* The settings that do not go together: a status, or 0. */
static int
git_history_check (const struct git_history *history)
{
    static const char together[] = "options '%s' and '%s' cannot be used together";
    if (history->reverse && history->reflog)
        return git_fatal (together, "--reverse", "--walk-reflogs");
    if (history->graph && history->reverse)
        return git_fatal (together, "--graph", "--reverse");
    if (history->children && (history->parents || history->graph))
        return git_fatal (together, "--parents", "--children");
    if (history->reflog && (history->graph || history->order || history->cherry ||
                            history->children || history->ancestry))
        return git_fatal ("cannot combine --walk-reflogs with history-limiting options");
    return 0;
}

/* For git show: NAME is one of the objects to show. */
static void
git_history_named (struct git_history *history, const char *name, const char *id)
{
    if (!history->one_by_one) return;
    history->named = xrealloc (history->named, (size_t) (history->n_named + 1) *
                                               sizeof *history->named);
    history->named[history->n_named].name = name;
    memcpy (history->named[history->n_named++].id, id, 41);
}

/* The commit that WORD names, or NULL. *NOTHING when it names something
   that is no commit. */
static struct git_node *
git_history_find (struct git_history *history, const char *word, int *nothing)
{
    char id[41], commit[41];
    unsigned char sha[20];
    *nothing = 0;
    if (git_resolve (history->ctx, word, id, NULL) < 0) return NULL;
    if (bgit_peel_to_type (&history->ctx->odb, id, BGIT_COMMIT, commit) < 0 ||
        bgit_hex_to_sha (commit, sha) < 0) {
        /* That it is there is not enough: it has to be read as something else. */
        *nothing = bgit_peel_to_type (&history->ctx->odb, id, BGIT_TREE, commit) == 0 ||
                   bgit_peel_to_type (&history->ctx->odb, id, BGIT_BLOB, commit) == 0;
        return NULL;
    }
    return git_history_node (history, sha);
}

static void
git_history_begin_at (struct git_history *history, struct git_node *node,
                      const char *source, int out)
{
    node->flags |= GIT_NODE_KNOWN;
    if (out) {
        node->flags |= GIT_NODE_NAMED_OUT | GIT_NODE_OUT;
        history->any_out = 1;
    }
    if (!node->source) node->source = source;
    git_nodes_add (&history->tips, node);
}

/* The commits of "A^@", "A^!" and "A^-2": 1 when WORD is of that kind, 0
   when not, -1 when it names nothing. */
static int
git_history_of_parents (struct git_history *history, const char *word, int out)
{
    const char *mark = strrchr (word, '^');
    if (!mark || mark == word || !strchr ("@!-", mark[1]) || !mark[1]) return 0;
    if (mark[1] != '-' && mark[2]) return 0;
    if (mark[1] == '-' && mark[2] && !git_all_digits (mark + 2)) return 0;
    char base[4096];
    if ((size_t) snprintf (base, sizeof base, "%.*s", (int) (mark - word), word) >= sizeof base)
        return -1;
    int nothing;
    struct git_node *node = git_history_find (history, base, &nothing);
    history->every_parent = 1;
    int unread = !node || git_history_open (history, node) < 0;
    history->every_parent = 0;
    if (unread) return -1;
    /* They are said to come from the commit that they are the parents of. */
    const char *source = savestring (base);
    int only = mark[1] == '-' ? mark[2] ? atoi (mark + 2) : 1 : 0;
    if (mark[1] == '-' && (only < 1 || only > node->n_born)) return -1;
    for (int i = 0; i < node->n_born; i++)
        if (!only || only == i + 1) {
            git_history_begin_at (history, node->born[i], source,
                                  mark[1] == '@' ? out : !out);
            git_history_named (history, word, node->born[i]->id);
        }
    if (mark[1] != '@') git_history_begin_at (history, node, source, out);
    return 1;
}

/* Get to know the commits behind two that were named, down to where nothing is
   left that only one of them has. What is seen here counts as known in the
   walk later on, as it does where git looks for the bases. */
static void
git_history_get_to_know (struct git_history *history, struct git_node *a, struct git_node *b)
{
    struct git_queue queue = { 0 };
    struct git_nodes seen = { 0 };
    struct git_node *both[2] = { a, b };
    for (int i = 0; i < 2; i++) {
        if (!both[i]->sides) git_nodes_add (&seen, both[i]);
        both[i]->sides |= i + 1;
        git_queue_add (&queue, both[i], both[i]->date);
    }
    for (;;) {
        int open = 0;
        for (size_t i = 0; i < queue.n && !open; i++) open = !(queue.at[i].node->sides & 4);
        if (!open) break;
        struct git_node *node = git_queue_take (&queue);
        int sides = node->sides == 3 ? 7 : node->sides;
        node->flags |= GIT_NODE_KNOWN;
        git_history_open_as (history, node, 1);
        for (int i = 0; i < node->n_born; i++) {
            struct git_node *parent = node->born[i];
            if ((parent->sides & sides) == sides) continue;
            if (!parent->sides) git_nodes_add (&seen, parent);
            parent->sides |= sides;
            parent->flags |= GIT_NODE_KNOWN;
            git_queue_add (&queue, parent, parent->date);
        }
    }
    for (size_t i = 0; i < seen.n; i++) seen.at[i]->sides = 0;
    free (seen.at);
    free (queue.at);
}

/* A..B, what B has and A does not, and A...B, what only one of them has.
   Either side may be left out, and then means HEAD. */
static int
git_history_range (struct git_history *history, const char *word, int out)
{
    char *range = savestring (word), *dots = git_range_dots (range);
    int both = dots[2] == '.', nothing, rc = -1;
    *dots = '\0';
    char *right = dots + 2 + both;
    const char *left = *range ? range : "HEAD";
    struct git_node *from = git_history_find (history, left, &nothing);
    /* A tree or a file in front of two dots leaves no commit out. */
    int apart = !from && nothing && !both;
    struct git_node *to = from || apart ? git_history_find (history, *right ? right : "HEAD", &nothing)
                                        : NULL;
    if (!to) goto done;
    if (apart) history->any_out = 1;        /* it is a range all the same */
    rc = 0;
    if (both) {
        const char *others[] = { to->id };
        char (*bases)[41] = NULL;
        size_t n = 0;
        if (bgit_merge_bases_many (&history->ctx->odb, from->id, others, 1, &bases, &n) < 0) {
            rc = -1;
            goto done;
        }
        for (size_t i = 0; i < n; i++) {
            struct git_node *base = git_history_find (history, bases[i], &nothing);
            if (base) git_history_begin_at (history, base, NULL, !out);
        }
        free (bases);
        git_history_get_to_know (history, from, to);
        from->flags |= GIT_NODE_LEFT;
        history->any_out = 1;
    }
    /* What it is said to come from is the word behind the dots; the names
       last as long as the command does. */
    if (from) git_history_begin_at (history, from, both ? savestring (left) : NULL, both ? out : !out);
    git_history_begin_at (history, to, *right ? savestring (right) : "HEAD", out);
done:
    free (range);
    return rc;
}

static int git_history_reflog_add (struct git_history *history, const char *word);

/* Every ref an option such as --branches=PATTERN stands for. */
static int
git_history_refs (struct git_history *history, const struct git_history_word *word,
                  int first_word, int this_word)
{
    static const char *const folders[] = {
        [GIT_WORD_ALL] = "refs/", [GIT_WORD_BRANCHES] = "refs/heads/",
        [GIT_WORD_TAGS] = "refs/tags/", [GIT_WORD_REMOTES] = "refs/remotes/",
        [GIT_WORD_GLOB] = "refs/"
    };
    const char *folder = folders[word->kind];
    size_t skipped = word->kind == GIT_WORD_ALL || word->kind == GIT_WORD_GLOB
                     ? 0 : strlen (folder);
    char pattern[4096] = "";
    if (*word->word) {
        int whole = word->kind == GIT_WORD_GLOB && !strncmp (word->word, "refs/", 5);
        /* A name without a wildcard stands for all that is under it. */
        const char *tail = strpbrk (word->word, "*?[") ? ""
                         : word->word[strlen (word->word) - 1] == '/' ? "*" : "/*";
        if ((size_t) snprintf (pattern, sizeof pattern, "%s%s%s", whole ? "" : folder,
                               word->word, tail) >= sizeof pattern)
            return git_fatal ("pattern too long");
    }
    bgit_ref *refs = NULL;
    size_t n = 0;
    if (git_refs_whole (&history->ctx->repo, folder, &refs, &n, skipped) < 0)
        return GIT_EXIT_FATAL;
    for (size_t i = 0; i <= n; i++) {
        /* --all has HEAD at its end. */
        if (i == n && word->kind != GIT_WORD_ALL) break;
        const char *name = i == n ? "HEAD" : refs[i].name;
        if (*pattern && !bgit_glob (pattern, name, 0)) continue;
        int excluded = 0, nothing;
        for (int j = first_word; j < this_word; j++)
            if (history->words[j].kind == GIT_WORD_EXCLUDE &&
                bgit_glob (history->words[j].word, i == n ? name : name + skipped, 0))
                excluded = 1;
        if (excluded) continue;
        struct git_node *node = git_history_find (history, name, &nothing);
        char full[41];
        /* A HEAD without a commit yet is no fault. */
        if (!node && !nothing &&
            (i < n || git_resolve (history->ctx, name, full, NULL) == 0)) {
            git_fatal ("bad object %s", i < n ? name + skipped : name);
            bgit_refs_free (refs, n);
            return GIT_EXIT_FATAL;
        }
        if (node && history->reflog)
            git_history_reflog_add (history, i == n ? name : name + skipped);
        const char *source = node || nothing ? savestring (i == n ? name : name + skipped)
                                             : NULL;
        if (node) git_history_begin_at (history, node, source, word->out);
        char named[41];
        if (source && git_resolve (history->ctx, name, named, NULL) == 0)
            git_history_named (history, source, named);
    }
    bgit_refs_free (refs, n);
    return 0;
}

static size_t git_reflog_all (git_context *ctx, char ***names);

/* The commits in the reflog NAME of REPO. Returns how many there were. */
static int
git_history_reflog_ids (struct git_history *history, const bgit_repo *repo, const char *name, int out)
{
    static const char none[] = "0000000000000000000000000000000000000000";
    git_context *ctx = history->ctx;
    char **lines = NULL;
    size_t n_lines = 0;
    int pruned = 0, found = 0, nothing;
    if (bgit_reflog_lines (repo, name, &lines, &n_lines)) n_lines = 0;
    for (size_t j = 0; j < n_lines; j++) {
        char ids[2][41];
        bgit_reflog_ids (lines[j], ids[0], ids[1]);
        for (int k = 0; k < 2; k++) {
            if (!*ids[k] || !strcmp (ids[k], none)) continue;
            struct git_node *node = git_history_find (history, ids[k], &nothing);
            if (node) {
                git_history_begin_at (history, node, "", out);
                found++;
                continue;
            }
            *ctx->odb.lost = '\0';
            if (nothing || pruned++) continue;
            fflush (stdout);
            fprintf (stderr, "warning: reflog of '%s' references pruned commits\n", name);
        }
        free (lines[j]);
    }
    free (lines);
    return found;
}

/* Every commit that a reflog names, also the HEAD of another working tree:
   --reflog. */
static int
git_history_reflogs (struct git_history *history, int out)
{
    git_context *ctx = history->ctx;
    char **names = NULL, trees[4200], dir[4500];
    size_t n = git_reflog_all (ctx, &names);
    int found = 0;
    for (size_t i = 0; i < n; i++) {
        found += git_history_reflog_ids (history, &ctx->repo, names[i], out);
        xfree (names[i]);
    }
    free (names);
    bgit_repo other = ctx->repo;
    if (strcmp (ctx->repo.git_dir, ctx->repo.common_dir)) {
        other.git_dir = ctx->repo.common_dir;
        found += git_history_reflog_ids (history, &other, "HEAD", out);
    }
    snprintf (trees, sizeof trees, "%s/worktrees", ctx->repo.common_dir);
    DIR *handle = bgit_opendir (trees);
    struct dirent *entry;
    other.git_dir = dir;
    while (handle && (entry = bgit_readdir (handle)))
        if (entry->d_name[0] != '.' &&
            snprintf (dir, sizeof dir, "%s/%s", trees, entry->d_name) < (int) sizeof dir &&
            strcmp (dir, ctx->repo.git_dir))
            found += git_history_reflog_ids (history, &other, "HEAD", out);
    if (handle) closedir (handle);
    return found;
}

/* ---- the log of a ref in place of a history ------------------------------- */

/* Set out along the log of what WORD names. Returns 0, or a status. */
static int
git_history_reflog_add (struct git_history *history, const char *word)
{
    static const char *const places[] = { "", "refs/", "refs/tags/", "refs/heads/",
                                          "refs/remotes/" };
    git_context *ctx = history->ctx;
    struct git_reflog_walk walk = { 0 };
    const char *mark = strstr (word, "@{");
    walk.name = savestring (word);
    if (mark) walk.name[mark - word] = '\0';
    if (!strcmp (walk.name, "@")) {
        free (walk.name);
        walk.name = savestring ("HEAD");
    }
    /* What @{u} and @{push} stand for is a ref with a log of its own. */
    if (mark && !isdigit ((unsigned char) mark[2]) && strchr ("uUpP", mark[2])) {
        char id[41], *of = NULL;
        if (git_resolve (ctx, word, id, &of) == 0 && of && !strncmp (of, "refs/remotes/", 13)) {
            free (walk.name);
            walk.name = savestring (of);
            mark = NULL;
        }
        free (of);
    }
    if (!*walk.name) {
        char *on = NULL;
        free (walk.name);
        walk.name = bgit_symref_read (&ctx->repo, "HEAD", &on) == 0 && on ? on
                                                                         : savestring ("HEAD");
    }
    for (int i = 0; i < 5 && !walk.full; i++) {
        char id[41], *full = xmalloc (strlen (walk.name) + 16);
        sprintf (full, "%s%s", places[i], walk.name);
        if ((!i && strcmp (full, "HEAD") && strncmp (full, "refs/", 5)) ||
            bgit_ref_resolve (&ctx->repo, full, id, NULL) != 0)
            free (full);
        else walk.full = full;
    }
    if (!walk.full || bgit_reflog_lines (&ctx->repo, walk.full, &walk.lines, &walk.n) != 0)
        walk.n = 0;
    if (!walk.n && walk.full) {
        /* HEAD without a log of its own: that of the branch it stands for */
        char *on = NULL;
        if (bgit_symref_read (&ctx->repo, walk.full, &on) == 0 && on) {
            free (walk.lines);
            walk.lines = NULL;
            if (bgit_reflog_lines (&ctx->repo, on, &walk.lines, &walk.n) != 0) walk.n = 0;
        }
        free (on);
    }
    walk.left = walk.n;
    walk.by_date = history->log_dated;
    if (mark && isdigit ((unsigned char) mark[2]) && mark[2 + strspn (mark + 2, "0123456789")] == '}') {
        unsigned long back = strtoul (mark + 2, NULL, 10);
        if (back >= walk.n && walk.n)
            return git_fatal ("log for '%s' only has %zu entries", walk.name, walk.n);
        walk.left = back < walk.n ? walk.n - back : 0;
    } else if (mark) {
        char *text = savestring (mark + 2);
        text[strcspn (text, "}")] = '\0';
        long long when = git_approxidate (text);
        free (text);
        walk.by_date = 1;
        while (walk.left) {
            const char *close = strstr (walk.lines[walk.left - 1], "> ");
            if (!close || strtoll (close + 2, NULL, 10) <= when) break;
            walk.left--;
        }
    }
    history->logs = xrealloc (history->logs, (size_t) (history->n_logs + 1) *
                                             sizeof *history->logs);
    history->logs[history->n_logs++] = walk;
    /* The entry that is named to begin at is asked for by its id as well. */
    if (mark && walk.left && strlen (walk.lines[walk.left - 1]) >= 82) {
        char id[41];
        memcpy (id, walk.lines[walk.left - 1] + 41, 40);
        id[40] = '\0';
        if (strspn (id, "0") < 40 && !bgit_odb_has (&ctx->odb, id))
            return git_fatal ("bad object %s", word);
    }
    return 0;
}

/* The commit of the entry WALK comes to next; NULL when there is none left, or
   history->failed says why it cannot be shown. */
static struct git_node *
git_history_reflog_peek (struct git_history *history, struct git_reflog_walk *walk)
{
    for (; !walk->node && walk->left; walk->left--) {
        const char *line = walk->lines[walk->left - 1];
        unsigned char sha[20];
        char id[41];
        /* A step to nothing is one half of a rename. */
        if (strlen (line) < 82 || strspn (line + 41, "0") >= 40) continue;
        memcpy (id, line + 41, 40);
        id[40] = '\0';
        if (bgit_hex_to_sha (id, sha) < 0) continue;
        if ((walk->node = git_history_node (history, sha))) break;
        if (bgit_odb_stored (&history->ctx->odb, id)) {
            history->failed = git_fatal ("unable to read %s", id);
            break;
        }
        /* What a log speaks of may be gone long since. */
        if (!strcmp (history->ctx->odb.lost, id)) *history->ctx->odb.lost = '\0';
    }
    return walk->node;
}

/* The next entry of all the logs that are walked, the newest first. */
static struct git_node *
git_history_reflog_next (struct git_history *history)
{
    struct git_reflog_walk *best = NULL;
    long long newest = 0;
    for (int i = 0; i < history->n_logs; i++) {
        struct git_reflog_walk *walk = &history->logs[i];
        if (!git_history_reflog_peek (history, walk)) {
            if (history->failed) return NULL;
            continue;
        }
        const char *close = strstr (walk->lines[walk->left - 1], "> ");
        long long when = close ? strtoll (close + 2, NULL, 10) : 0;
        if (!best || when > newest) { best = walk; newest = when; }
    }
    if (!best) return NULL;
    size_t number = best->n - best->left;
    const char *line = best->lines[--best->left];
    struct git_node *node = best->node;
    best->node = NULL;
    const char *close = strstr (line, "> "), *message = strchr (line, '\t');
    char at[128];
    if (best->by_date && close) git_format_date_as (close + 2, history->log_date, at, sizeof at);
    else snprintf (at, sizeof at, "%zu", number);
    static const char *const folders[] = { "refs/heads/", "refs/tags/", "refs/remotes/",
                                           "refs/" };
    const char *shorter = best->name;
    for (int i = 0; i < 4 && shorter == best->name; i++)
        if (!strncmp (shorter, folders[i], strlen (folders[i])))
            shorter += strlen (folders[i]);
    free (history->log_selector);
    free (history->log_short);
    history->log_selector = xmalloc (strlen (best->name) + strlen (at) + 8);
    history->log_short = xmalloc (strlen (shorter) + strlen (at) + 8);
    sprintf (history->log_selector, "%s@{%s}", best->name, at);
    sprintf (history->log_short, "%s@{%s}", shorter, at);
    history->log_message = message ? message + 1 : "";
    history->log_who = line + 82;
    return node;
}

/* WORD names nothing: say so, and for "REVISION:PATH" say which half of it. */
static int
git_history_no_such (git_context *ctx, const char *word)
{
    const char *colon = git_rev_colon (word);
    char left[4096], id[41];
    if (!colon || colon == word || strstr (word, "^{") || strstr (word, "@{") ||
        (size_t) snprintf (left, sizeof left, "%.*s", (int) (colon - word), word) >= sizeof left)
        return git_fatal_ambiguous (word);
    if (git_resolve (ctx, left, id, NULL) < 0)
        return git_fatal ("invalid object name '%s'.", left);
    return git_rev_lacks (ctx, left, word);
}

/* A word that is not a revision but names a file is a path, which is how git
   reads `git log <file>`. The file is looked for from where the command was
   run, as git looks for it. */
static int
git_history_paths (struct git_history *history, const char **paths, int *n_paths)
{
    int first = *n_paths;
    for (int i = 0; i < history->n_words && !history->apart;) {
        const struct git_history_word *at = &history->words[i];
        char probe[41];
        if (at->kind != GIT_WORD_REVISION && at->kind != GIT_WORD_RANGE) { i++; continue; }
        if (*n_paths > first) {
            /* After the first path there are only paths. */
            if (git_word_path_too (at->word)) return GIT_EXIT_FATAL;
        } else if (at->kind != GIT_WORD_REVISION || *at->word == '^' ||
                   git_resolve (history->ctx, at->word, probe, NULL) == 0 ||
                   !git_word_is_path (at->word)) {
            i++;
            continue;
        }
        paths[(*n_paths)++] = at->word;
        memmove (history->words + i, history->words + i + 1,
                 (size_t) (--history->n_words - i) * sizeof *history->words);
    }
    return 0;
}

/* Find what the words name and get ready to walk. Returns 0, or a status. */
static int
git_history_begin (struct git_history *history)
{
    git_context *ctx = history->ctx;
    int bad = git_history_check (history), nothing = 0;
    if (bad) return bad;
    if ((history->graph || history->n_line_words) && !history->order)
        history->order = GIT_ORDER_TOPO;

    if (history->ancestry) history->full = 1;
    int said = 0;
    for (int i = 0; i < history->n_words; i++)
        if (history->words[i].kind != GIT_WORD_EXCLUDE) said = 1;
    /* Reflogs without a commit are as good as none asked for. */
    int only_logs = said;
    for (int i = 0; i < history->n_words; i++)
        if (history->words[i].kind != GIT_WORD_REFLOGS) only_logs = 0;
        else if (git_history_reflogs (history, history->words[i].out)) said = 2;
    if (!said || (only_logs && said < 2)) {
        struct git_node *node = git_history_find (history, "HEAD", &nothing);
        if (!node) {
            char *branch = NULL, id[41];
            if (git_resolve (ctx, "HEAD", id, NULL) == 0) return git_fatal ("bad object HEAD");
            if (bgit_symref_read (&ctx->repo, "HEAD", &branch) != 0 || !branch)
                return git_fatal_ambiguous ("HEAD");
            if (bgit_ref_read (&ctx->repo, branch, id) < 0) {
                bad = git_fatal ("your current branch appears to be broken");
                git_state_broken_hint (ctx, branch);
            } else
                bad = git_fatal ("your current branch '%s' does not have any commits yet",
                                 branch + (strncmp (branch, "refs/heads/", 11) ? 0 : 11));
            free (branch);
            return bad;
        }
        git_history_begin_at (history, node, "HEAD", 0);
        git_history_named (history, "HEAD", node->id);
        if (history->reflog) git_history_reflog_add (history, "HEAD");
    }
    int first_word = 0;
    for (int i = 0; i < history->n_words; i++) {
        struct git_history_word word = history->words[i];
        if (word.kind == GIT_WORD_EXCLUDE) continue;
        if (word.kind == GIT_WORD_RANGE) {
            if (history->reflog) return git_fatal ("cannot walk reflogs for %.*s",
                                                   (int) (git_range_dots (word.word) - word.word),
                                                   word.word);
            if (git_history_range (history, word.word, word.out) < 0)
                return history->failed ? history->failed
                     : history->apart ? git_fatal ("bad revision '%s'", word.word)
                     : git_fatal_ambiguous (word.word);
        } else if (word.kind == GIT_WORD_REFLOGS) {
            continue;           /* they are there already */
        } else if (word.kind != GIT_WORD_REVISION) {
            bad = git_history_refs (history, &word, first_word, i);
            if (bad) return bad;
            first_word = i + 1;
        } else {
            const char *name = word.word + (*word.word == '^');
            int kind = git_history_of_parents (history, name, word.out);
            if (!kind) {
                /* For its log a ref is named with the entry to begin at. */
                char *ref = savestring (name), *entry = strstr (ref, "@{");
                if (history->reflog && entry) *entry = '\0';
                struct git_node *node = git_history_find (history, *ref ? ref : "HEAD",
                                                          &nothing);
                /* The entry can be whole where the tip is not. */
                if (!node && history->reflog && entry) {
                    *ctx->odb.lost = '\0';
                    node = git_history_find (history, name, &nothing);
                }
                free (ref);
                if ((node || nothing) && !history->apart && git_word_either (ctx, word.word))
                    return GIT_EXIT_FATAL;
                if (node) git_history_begin_at (history, node, name, word.out);
                char named[41];
                if ((node || nothing) && git_resolve (ctx, name, named, NULL) == 0)
                    git_history_named (history, name, named);
                else if (!nothing) kind = -1;
                if (node && history->reflog) {
                    if (word.out) return git_fatal ("cannot walk reflogs for %s", name);
                    bad = git_history_reflog_add (history, name);
                    if (bad) return bad;
                }
            }
            char id[41];
            if (kind < 0)
                return history->failed ? history->failed
                     : git_resolve (ctx, name, id, NULL) == 0 ? git_fatal ("bad object %s", name)
                     : *word.word == '^' || history->apart ? git_fatal ("bad revision '%s'", word.word)
                     : git_history_no_such (ctx, word.word);
        }
    }
    /* What is left out is only known to be once all has been seen. */
    if (history->any_out) history->no_walk = 0;
    if (history->graph && history->no_walk)
        return git_fatal ("options '%s' and '%s' cannot be used together", "--no-walk",
                          "--graph");
    /* What needs all of a history is put off until that is walked, and with it
       git puts off the paths. */
    if (history->no_walk &&
        (history->order || history->children || history->ancestry || history->cherry))
        history->n_paths = 0;
    if (history->one_by_one && history->no_walk) {
        history->tips.n = 0;
        return 0;
    }
    if (history->n_line_words) {
        bad = git_lines_begin (history);
        if (bad) return bad;
    }
    for (int i = 0; i < history->n_through; i++) {
        struct git_node *node = git_history_find (history, history->through[i].word, &nothing);
        if (!node) {
            fflush (stdout);
            fprintf (stderr, "error: could not get commit for --ancestry-path argument %s\n",
                     history->through[i].word);
            return GIT_EXIT_FATAL;
        }
        git_nodes_add (&history->path_ends, node);
    }
    for (size_t i = 0; history->ancestry && !history->n_through && i < history->tips.n; i++)
        if (history->tips.at[i]->flags & GIT_NODE_NAMED_OUT)
            git_nodes_add (&history->path_ends, history->tips.at[i]);
    if (history->ancestry && !history->path_ends.n)
        return git_fatal ("--ancestry-path given but there are no bottom commits");
    for (size_t i = 0; i < history->tips.n; i++)
        if (history->tips.at[i]->flags & GIT_NODE_NAMED_OUT)
            git_history_leave_out_behind (history, history->tips.at[i]);
    history->limited = history->any_out || history->order || history->ancestry ||
                       (history->children && !history->no_walk);
    if (history->reflog && history->limited)
        return git_fatal ("cannot combine --walk-reflogs with history-limiting options");
    if (history->no_walk == 2) {
        history->limited = history->listed = 1;
        for (size_t i = 0; i < history->tips.n; i++) {
            struct git_node *node = history->tips.at[i];
            if (node->flags & GIT_NODE_SEEN) continue;
            node->flags |= GIT_NODE_SEEN;
            if (git_history_pass (history, node) < 0) return history->failed;
            git_nodes_add (&history->list, node);
        }
    } else
        for (size_t i = 0; i < history->tips.n; i++)
            git_history_await (history, history->tips.at[i]);
    return 0;
}

#include "git-graph.h"
#include "git-lines.h"

/* Let the commit's own output say what the walk knows of it; with NULL, no
   more of that. */
static void
git_history_describe (struct git_history *history, struct git_node *node)
{
    free (git_walked.parents);
    free (git_walked.children);
    memset (&git_walked, 0, sizeof git_walked);
    git_expand_source = NULL;
    git_expand_selector = git_expand_selector_full = NULL;
    git_expand_message = git_expand_who = NULL;
    if (!node) return;
    const char *mark = git_history_mark (history, node);
    git_walked.mark = *mark && !history->graph ? mark : NULL;
    git_walked.sign = node->flags & GIT_NODE_EDGE ? "-" : node->flags & GIT_NODE_TWIN ? "="
                    : node->flags & GIT_NODE_LEFT ? "<" : ">";
    git_walked.with_parents = history->parents;
    if (history->children) {
        git_walked.with_parents = 1;
        git_walked.children = xmalloc ((size_t) (node->n_children + 1) *
                                       sizeof *git_walked.children);
        git_walked.n_children = node->n_children;
        for (int i = 0; i < node->n_children; i++)
            memcpy (git_walked.children[i], node->children[i]->id, 41);
    }
    git_walked.source = history->source ? node->source : NULL;
    git_expand_source = node->source;
    /* A merge that the paths cut down is said to have the one parent left. */
    if (node->line != node->born) {
        git_walked.parents = xmalloc ((size_t) (node->n_line + 1) * sizeof *git_walked.parents);
        git_walked.n_parents = node->n_line;
        for (int i = 0; i < node->n_line; i++)
            memcpy (git_walked.parents[i], node->line[i]->id, 41);
    }
    if (!history->reflog) return;
    git_expand_selector = history->log_short;
    git_expand_selector_full = history->log_selector;
    git_expand_message = history->log_message;
    git_expand_who = history->log_who;
}

/* ---- rev-list ------------------------------------------------------------- */

/* The ids of a history, for scripts to read. */
static int
git_history_ids (git_context *ctx, WORD_LIST *args, const char *usage)
{
    int count_only = 0, quiet = 0, timestamp = 0, abbrev_commit = 0, abbrev = GIT_ABBREV;
    int n_paths = 0, no_more = 0, bad = 0;
    struct git_log_filter filter;
    git_log_filter_init (&filter);
    struct git_history history;
    git_history_init (&history, ctx, &filter);
    const char *paths[git_words (args)];
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *taken = p->next ? p->next->word->word : NULL;
        int took;
        if (no_more) paths[n_paths++] = w;
        else if (!strcmp (w, "--")) no_more = history.apart = 1;
        else if (!strcmp (w, "--count")) count_only = 1;
        else if (!strcmp (w, "--quiet")) quiet = 1;
        else if (!strcmp (w, "--timestamp")) timestamp = 1;
        else if (!strcmp (w, "--abbrev-commit")) abbrev_commit = 1;
        else if (!strcmp (w, "--no-abbrev-commit")) abbrev_commit = 0;
        else if (!strncmp (w, "--abbrev=", 9)) abbrev = atoi (w + 9);
        else if (git_log_filter_option (&filter, w, &taken)) {
            if (!taken && p->next) p = p->next;
        }
        else if ((took = git_history_option (&history, w, taken, &bad))) {
            if (bad) return bad;
            if (took == 2) p = p->next;
        }
        else if (w[0] == '-' && w[1]) return git_usage (usage);
        else git_history_revision (&history, w);
    }
    if (!history.n_words || history.graph || history.reflog || history.source ||
        history.n_line_words)
        return git_usage (usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (git_history_paths (&history, paths, &n_paths)) return GIT_EXIT_FATAL;
    if (!history.n_words) return git_usage (usage);
    if (git_paths_from_here (ctx, paths, n_paths) < 0) return git_fatal ("too many paths");
    history.paths = paths;
    history.n_paths = n_paths;
    bad = git_history_begin (&history);
    struct git_node *node;
    long left = 0, right = 0, twins = 0;
    while (!bad && (node = git_history_next (&history))) {
        if (node->flags & GIT_NODE_TWIN) twins++;
        else if (node->flags & GIT_NODE_LEFT) left++;
        else right++;
        if (count_only || quiet) continue;
        char id[41];
        if (timestamp) printf ("%lld ", node->date);
        fputs (git_history_mark (&history, node), stdout);
        struct git_node *const *kin = history.children ? node->children : node->line;
        int n_kin = history.children ? node->n_children : history.parents ? node->n_line : 0;
        for (int i = -1; i < n_kin; i++) {
            const struct git_node *one = i < 0 ? node : kin[i];
            /* Only the commit's own id is ever shortened. */
            if (abbrev_commit && i < 0) git_abbrev (ctx, one->id, abbrev, id, sizeof id);
            else memcpy (id, one->id, sizeof id);
            printf ("%s%s", i < 0 ? "" : " ", id);
        }
        putchar ('\n');
    }
    if (!bad) bad = history.failed;
    if (!bad && count_only) {
        if (history.left_right) printf ("%ld\t%ld", left, right);
        else printf ("%ld", left + right);
        if (history.cherry == GIT_CHERRY_MARK) printf ("\t%ld", twins);
        putchar ('\n');
    }
    git_history_release (&history);
    return bad;
}

#endif
