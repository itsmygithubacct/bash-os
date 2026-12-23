/* SPDX-License-Identifier: MIT */
/* git-graph.h — the lines `git log --graph` draws beside the commits.
 *
 * Every line that has not reached its commit yet is a strand and has a column
 * of its own, two characters wide. A commit ends the strand that leads to it
 * and begins one for each parent, unless there is one to that parent already.
 * Between two commits the strands are therefore on their way from the columns
 * they had to those they will have: an edge says where one stands and where it
 * is bound, and each row brings it one step nearer.
 *
 * Included by git-log.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_GRAPH_H
#define BASH_OS_GIT_GRAPH_H

struct git_strand { const struct git_node *to; int paint; };
struct git_edge { int x, column; };

enum git_graph_stage {
    GIT_GRAPH_REST,             /* all strands go straight down */
    GIT_GRAPH_CUT,              /* the commit before was not drawn to its end */
    GIT_GRAPH_ROOM,             /* making room for a merge of many */
    GIT_GRAPH_COMMIT,
    GIT_GRAPH_FORK,             /* the row below a merge */
    GIT_GRAPH_CLOSE             /* strands move up to one another */
};

struct git_graph {
    struct git_history *history;
    const char *prefix;                     /* in front of each line, or NULL */
    struct git_strand *before, *after;      /* the columns above and below */
    int n_before, n_after, cap;
    struct git_edge *edges, *trail;         /* and those of the last closing row */
    int n_edges, n_trail;
    const struct git_node *commit;
    const struct git_node **parents;        /* those that are shown */
    int n_parents, cap_parents;
    int at, at_last;                        /* the commit's column */
    int lean;                               /* 0 when its first line leads left */
    int added, added_last;                  /* columns that a merge adds */
    int width;                              /* of a row, padded to that */
    int room;                               /* rows of room made so far */
    enum git_graph_stage stage, last;
    int paint;                              /* the colour given last */
    char **paints;
    int n_paints;
    struct git_text row;
    int drawn;                              /* characters in it that show */
};

/* The colours of the strands: color.log.graph's list, or the usual ones. */
static void
git_graph_paints (git_context *ctx, struct git_graph *graph)
{
    static const char *const usual[] = {
        "red", "green", "yellow", "blue", "magenta", "cyan", "bold red", "bold green",
        "bold yellow", "bold blue", "bold magenta", "bold cyan"
    };
    const char *list = bgit_config_get (&ctx->cfg, "log.graphcolors");
    char *held = savestring (list ? list : ""), *rest = held, *word;
    graph->paints = xmalloc ((strlen (held) + 13) * sizeof *graph->paints);
    while (list && (word = strsep (&rest, ","))) {
        while (isspace ((unsigned char) *word)) word++;
        char *paint = git_color_text (word);
        if (paint) graph->paints[graph->n_paints++] = paint;
        else fprintf (stderr, "warning: ignored invalid color '%s' in log.graphColors\n", word);
    }
    free (held);
    for (int i = 0; !list && i < 12; i++)
        graph->paints[graph->n_paints++] = git_color_text (usual[i]);
    graph->paint = graph->n_paints ? graph->n_paints - 1 : 0;
}

static void
git_graph_init (struct git_graph *graph, struct git_history *history)
{
    memset (graph, 0, sizeof *graph);
    graph->history = history;
    if (git_painting) git_graph_paints (history->ctx, graph);
}

static void
git_graph_release (struct git_graph *graph)
{
    free (graph->before);
    free (graph->after);
    free (graph->edges);
    free (graph->trail);
    free (graph->parents);
    for (int i = 0; i < graph->n_paints; i++) free (graph->paints[i]);
    free (graph->paints);
    free (graph->row.s);
    memset (graph, 0, sizeof *graph);
}

/* ---- the next commit ------------------------------------------------------ */

/* The column below of a strand to NODE, which is made when there is none. */
static int
git_graph_column (struct git_graph *graph, const struct git_node *node)
{
    for (int i = 0; i < graph->n_after; i++)
        if (graph->after[i].to == node) return i;
    struct git_strand *strand = &graph->after[graph->n_after];
    strand->to = node;
    strand->paint = graph->paint;
    for (int i = 0; i < graph->n_before; i++)
        if (graph->before[i].to == node) strand->paint = graph->before[i].paint;
    return graph->n_after++;
}

/* Where the edge at X is bound, or -1. */
static int
git_graph_edge_at (const struct git_edge *edges, int n, int x)
{
    for (int i = 0; i < n; i++) if (edges[i].x == x) return edges[i].column;
    return -1;
}

/* Lead a strand to NODE on from where the row has got to. */
static void
git_graph_lead (struct git_graph *graph, const struct git_node *node, int from_commit)
{
    int column = git_graph_column (graph, node), x = graph->width;
    if (from_commit && graph->n_parents > 1 && graph->lean < 0) {
        /* The first line of a merge goes left when its strand is there. */
        int far = graph->at - column;
        graph->lean = far > 0 ? 0 : 1;
        graph->added = graph->n_parents + graph->lean - 2;
        if (!graph->lean) x -= far > 1 ? 2 * far - 3 : 1;
        graph->width += 2 * graph->lean;
    } else if (graph->added > 0 &&
               git_graph_edge_at (graph->edges, graph->n_edges, x - 2) == column) {
        /* A line of the merge runs into its neighbour at once. */
        graph->added = -1;
        return;
    } else graph->width += 2;
    int i = graph->n_edges++;
    for (; i && graph->edges[i - 1].x > x; i--) graph->edges[i] = graph->edges[i - 1];
    graph->edges[i].x = x;
    graph->edges[i].column = column;
}

static int
git_graph_wants_room (const struct git_graph *graph)
{
    return graph->n_parents >= 3 && graph->at < graph->n_before - 1 &&
           graph->room < 2 * (graph->n_parents + graph->lean - 3);
}

static int
git_graph_shows (const struct git_graph *graph, struct git_node *node)
{
    return (graph->history->boundary && node->flags & GIT_NODE_CHILD_SHOWN) ||
           git_history_shows (graph->history, node);
}

/* Go on to NODE. */
static void
git_graph_next (struct git_graph *graph, struct git_node *node)
{
    if (graph->cap_parents < node->n_line) {
        graph->cap_parents = node->n_line * 2;
        graph->parents = xrealloc (graph->parents, (size_t) graph->cap_parents *
                                                   sizeof *graph->parents);
    }
    graph->n_parents = 0;
    for (int i = 0; i < node->n_line && !(i && graph->history->first_parent); i++)
        if (git_graph_shows (graph, node->line[i])) graph->parents[graph->n_parents++] = node->line[i];

    int most = graph->n_after + node->n_line + 2;
    if (graph->cap < most) {
        graph->cap = most * 2;
        size_t cap = (size_t) graph->cap;
        graph->before = xrealloc (graph->before, cap * sizeof *graph->before);
        graph->after = xrealloc (graph->after, cap * sizeof *graph->after);
        graph->edges = xrealloc (graph->edges, 2 * cap * sizeof *graph->edges);
        graph->trail = xrealloc (graph->trail, 4 * cap * sizeof *graph->trail);
    }
    struct git_strand *held = graph->before;
    graph->before = graph->after;
    graph->after = held;
    graph->n_before = graph->n_after;
    graph->n_after = graph->n_edges = graph->width = graph->room = 0;
    graph->commit = node;
    graph->at_last = graph->at;
    graph->added_last = graph->added;
    graph->added = 0;
    graph->lean = 0;

    int found = 0;
    for (int i = 0; i <= graph->n_before; i++) {
        if (i == graph->n_before && found) break;
        const struct git_node *to = i < graph->n_before ? graph->before[i].to : node;
        if (to != node) { git_graph_lead (graph, to, 0); continue; }
        found = 1;
        graph->at = i;
        graph->lean = -1;
        for (int j = 0; j < graph->n_parents; j++) {
            /* A strand of its own has a colour of its own. */
            if ((graph->n_parents > 1 || i == graph->n_before) && graph->n_paints)
                graph->paint = (graph->paint + 1) % graph->n_paints;
            git_graph_lead (graph, graph->parents[j], 1);
        }
        if (!graph->n_parents) graph->width += 2;
        if (graph->lean < 0) graph->lean = 0;
    }
    graph->stage = graph->stage != GIT_GRAPH_REST ? GIT_GRAPH_CUT
                 : git_graph_wants_room (graph) ? GIT_GRAPH_ROOM : GIT_GRAPH_COMMIT;
}

/* ---- its rows -------------------------------------------------------------- */

static void
git_graph_put (struct git_graph *graph, const struct git_strand *strand, char c)
{
    const char *paint = strand && graph->n_paints ? graph->paints[strand->paint] : "";
    git_text_put (&graph->row, paint);
    git_text_add (&graph->row, &c, 1);
    if (*paint) git_text_put (&graph->row, "\033[m");
    graph->drawn++;
}

static void
git_graph_space (struct git_graph *graph, int count)
{
    while (count-- > 0) git_graph_put (graph, NULL, ' ');
}

static void
git_graph_go (struct git_graph *graph, enum git_graph_stage stage)
{
    graph->last = graph->stage;
    graph->stage = stage;
}

/* Are all edges where they are bound, or one step to the right of it? */
static int
git_graph_settled (const struct git_graph *graph)
{
    for (int i = 0; i < graph->n_edges; i++)
        if (graph->edges[i].x / 2 != graph->edges[i].column) return 0;
    return 1;
}

static void
git_graph_rest_row (struct git_graph *graph)
{
    for (int i = 0; i < graph->n_after; i++) {
        git_graph_put (graph, &graph->after[i], '|');
        git_graph_space (graph, 1);
    }
}

/* Before a merge of more than three lines the strands to its right step
   aside. */
static void
git_graph_room_row (struct git_graph *graph)
{
    for (int i = 0; i < graph->n_before; i++) {
        int right = i > graph->at;
        int bent = right && (graph->room ||
                             (graph->last == GIT_GRAPH_FORK && graph->at_last < i));
        git_graph_put (graph, &graph->before[i], bent ? '\\' : '|');
        if (i == graph->at) git_graph_space (graph, graph->room);
        git_graph_space (graph, 1);
    }
    graph->room++;
    if (!git_graph_wants_room (graph)) git_graph_go (graph, GIT_GRAPH_COMMIT);
}

static void
git_graph_commit_row (struct git_graph *graph)
{
    const struct git_node *commit = graph->commit;
    int n = graph->n_before > graph->at ? graph->n_before : graph->at + 1;
    for (int i = 0; i < n; i++) {
        const struct git_strand *strand = &graph->before[i];
        if (i == graph->at) {
            const char *mark = git_history_mark (graph->history, commit);
            git_graph_put (graph, NULL, *mark == '-' ? 'o' : *mark ? *mark : '*');
            /* The third and further parents of a merge are reached by a line
               straight to the right. */
            int far = graph->n_parents > 2 ? graph->n_parents + graph->lean - 3 : 0;
            for (int j = 0; j < far; j++) {
                int column = git_graph_edge_at (graph->edges, graph->n_edges,
                                                2 * (graph->at + j + 2));
                const struct git_strand *to = column < 0 ? NULL : &graph->after[column];
                git_graph_put (graph, to, '-');
                git_graph_put (graph, to, j == far - 1 ? '.' : '-');
            }
        } else if (i > graph->at && graph->added > 0) {
            int bent = graph->added > 1 ||
                       (graph->last == GIT_GRAPH_FORK && graph->added_last > 0 &&
                        graph->at_last < i);
            git_graph_put (graph, strand, bent ? '\\' : '|');
        } else {
            /* One that came from the right in the row above and goes on to
               the left does so without standing straight between. */
            int slides = graph->last == GIT_GRAPH_CLOSE &&
                         git_graph_edge_at (graph->trail, graph->n_trail, 2 * i + 1) == i &&
                         git_graph_edge_at (graph->edges, graph->n_edges, 2 * i) < i;
            git_graph_put (graph, strand, slides ? '/' : '|');
        }
        git_graph_space (graph, 1);
    }
    git_graph_go (graph, graph->n_parents > 1 ? GIT_GRAPH_FORK
                       : git_graph_settled (graph) ? GIT_GRAPH_REST : GIT_GRAPH_CLOSE);
}

static void
git_graph_fork_row (struct git_graph *graph)
{
    int n = graph->n_before > graph->at ? graph->n_before : graph->at + 1;
    const struct git_strand *first = NULL;     /* once the first parent's is passed */
    for (int i = 0; i < n; i++) {
        const struct git_strand *strand = &graph->before[i];
        if (i == graph->at) {
            /* One line for each parent: left or down, down, and right. */
            for (int j = 0, way = graph->lean; j < graph->n_parents; j++) {
                git_graph_put (graph, &graph->after[git_graph_column (graph, graph->parents[j])],
                               "/|\\"[way]);
                if (way < 2) way++;
                else if (graph->added > 0 || j < graph->n_parents - 1) git_graph_space (graph, 1);
            }
            if (!graph->added) git_graph_space (graph, 1);
        } else if (i > graph->at) {
            git_graph_put (graph, strand, graph->added > 0 ? '\\' : '|');
            git_graph_space (graph, 1);
        } else {
            git_graph_put (graph, strand, '|');
            /* A strand further left is reached along the ground, and next to
               the commit the slash takes the place of the gap. */
            if (graph->lean || i != graph->at - 1) {
                if (first) git_graph_put (graph, first, '_');
                else git_graph_space (graph, 1);
            }
            if (strand->to == graph->parents[0]) first = strand;
        }
    }
    git_graph_go (graph, git_graph_settled (graph) ? GIT_GRAPH_REST : GIT_GRAPH_CLOSE);
}

/* Bring every edge a step nearer: one to the left, or two over another one
   that stands there. The first that moves may go the whole way at once along
   the ground, since nothing is between. */
static void
git_graph_close_row (struct git_graph *graph)
{
    int n = 0, lead = -1, ground = -1;
    /* What is left of an edge that has gone along the ground is its far end. */
    graph->n_trail = 0;
    for (int i = 0; i < graph->n_edges; i++) {
        struct git_edge edge = graph->edges[i];
        int home = 2 * edge.column;
        if (edge.x != home) {
            int beside = n && graph->edges[n - 1].x == edge.x - 1;
            if (beside && graph->edges[n - 1].column == edge.column) continue;
            int reach = edge.x - 2;
            edge.x -= beside ? 2 : 1;
            if (lead < 0) {
                lead = edge.x;
                ground = edge.column;
                for (int x = home + 3; x < reach; x += 2) {
                    graph->trail[graph->n_trail].x = x;
                    graph->trail[graph->n_trail++].column = edge.column;
                }
            }
        }
        graph->edges[n++] = edge;
        graph->trail[graph->n_trail++] = edge;
    }
    /* The row, and what of it leads on. */
    int kept = 0, along = 0, last = 0;
    for (int i = 0; i < graph->n_trail; i++)
        if (graph->trail[i].x > last) last = graph->trail[i].x;
    for (int x = 0; x <= last; x++) {
        int column = git_graph_edge_at (graph->trail, graph->n_trail, x), stays = 1;
        if (column < 0) { git_graph_space (graph, 1); continue; }
        char c = '/';
        if (2 * column == x) c = '|';
        else if (column == ground && x != lead) {
            c = '_';
            along = 1;
            stays = x == 2 * column + 3;
        } else if (along && x <= lead) stays = 0;
        git_graph_put (graph, &graph->after[column], c);
        if (stays) {
            graph->edges[kept].x = x;
            graph->edges[kept++].column = column;
        }
    }
    graph->n_edges = kept;
    if (git_graph_settled (graph)) git_graph_go (graph, GIT_GRAPH_REST);
}

/* The next row, into graph->row. Returns 1 when it is the commit's. */
static int
git_graph_row (struct git_graph *graph)
{
    enum git_graph_stage stage = graph->stage;
    graph->row.n = 0;
    graph->drawn = 0;
    git_text_add (&graph->row, "", 0);
    switch (stage) {
    case GIT_GRAPH_REST: git_graph_rest_row (graph); break;
    case GIT_GRAPH_CUT:
        git_text_put (&graph->row, "...");
        graph->drawn = 3;
        git_graph_go (graph, git_graph_wants_room (graph) ? GIT_GRAPH_ROOM : GIT_GRAPH_COMMIT);
        break;
    case GIT_GRAPH_ROOM: git_graph_room_row (graph); break;
    case GIT_GRAPH_COMMIT: git_graph_commit_row (graph); break;
    case GIT_GRAPH_FORK: git_graph_fork_row (graph); break;
    case GIT_GRAPH_CLOSE: git_graph_close_row (graph); break;
    }
    git_graph_space (graph, graph->width - graph->drawn);
    return stage == GIT_GRAPH_COMMIT;
}

/* A row beside a line that belongs to no commit: the next one, but the
   commit's own row waits. */
static void
git_graph_aside (struct git_graph *graph)
{
    if (graph->stage != GIT_GRAPH_COMMIT) { git_graph_row (graph); return; }
    graph->row.n = 0;
    graph->drawn = 0;
    git_text_add (&graph->row, "", 0);
    for (int i = 0; i < graph->n_before; i++) {
        git_graph_put (graph, &graph->before[i], '|');
        git_graph_space (graph, i == graph->at && graph->n_parents > 2
                                ? 2 * (graph->n_parents - 2) : 1);
    }
    git_graph_space (graph, graph->width - graph->drawn);
    graph->last = GIT_GRAPH_REST;
}

/* ---- text beside it ---------------------------------------------------------- */

static void
git_graph_flush (struct git_graph *graph)
{
    if (graph->prefix) fputs (graph->prefix, stdout);
    fwrite (graph->row.s, 1, graph->row.n, stdout);
}

/* The line between two commits, before the second is shown. */
static void
git_graph_gap (struct git_graph *graph)
{
    git_graph_aside (graph);
    git_graph_flush (graph);
}

/* A commit's message, from its own row on. */
static void
git_graph_message (struct git_graph *graph, const char *text, size_t len)
{
    const char *end = text + len;
    if (graph->stage != GIT_GRAPH_REST)
        for (;;) {
            int own = git_graph_row (graph);
            git_graph_flush (graph);
            if (own) break;
            putchar ('\n');
        }
    else {
        git_graph_row (graph);
        git_graph_flush (graph);
    }
    while (text < end) {
        const char *nl = memchr (text, '\n', (size_t) (end - text));
        size_t line = nl ? (size_t) (nl - text) + 1 : (size_t) (end - text);
        fwrite (text, 1, line, stdout);
        text += line;
        if (text == end) break;
        git_graph_row (graph);
        git_graph_flush (graph);
    }
    if (graph->stage == GIT_GRAPH_REST) return;
    int ended = len && end[-1] == '\n';
    if (!ended) putchar ('\n');
    for (;;) {
        git_graph_row (graph);
        git_graph_flush (graph);
        if (graph->stage == GIT_GRAPH_REST) break;
        putchar ('\n');
    }
    if (ended) putchar ('\n');
}

/* What stands below the message: the diff. */
static void
git_graph_below (struct git_graph *graph, const char *text, size_t len)
{
    const char *end = text + len;
    while (text < end) {
        const char *nl = memchr (text, '\n', (size_t) (end - text));
        size_t line = nl ? (size_t) (nl - text) + 1 : (size_t) (end - text);
        git_graph_aside (graph);
        git_graph_flush (graph);
        fwrite (text, 1, line, stdout);
        text += line;
    }
}

/* The commit is written into memory first, and each part of it is set beside
   the graph as it is done. */
static struct {
    struct git_graph *graph;
    FILE *out;
    char *text;
    size_t len, done;
    int open_line;                      /* the message has not ended its last */
} git_graph_held;

static void
git_graph_part (enum git_part part)
{
    fflush (git_graph_held.out);
    const char *text = git_graph_held.text + git_graph_held.done;
    size_t len = git_graph_held.len - git_graph_held.done;
    git_graph_held.done = git_graph_held.len;
    if (part == GIT_PART_MESSAGE) {
        git_graph_message (git_graph_held.graph, text, len);
        git_graph_held.open_line = !len || text[len - 1] != '\n';
    } else if (part == GIT_PART_END && git_graph_held.open_line)
        fwrite (text, 1, len, stdout);
    else git_graph_below (git_graph_held.graph, text, len);
}

static FILE *
git_graph_capture (struct git_graph *graph)
{
    memset (&git_graph_held, 0, sizeof git_graph_held);
    git_graph_held.graph = graph;
    git_graph_held.out = open_memstream (&git_graph_held.text, &git_graph_held.len);
    if (git_graph_held.out) git_part_done = git_graph_part;
    return git_graph_held.out;
}

static void
git_graph_captured (void)
{
    git_part_done = NULL;
    fclose (git_graph_held.out);
    free (git_graph_held.text);
    memset (&git_graph_held, 0, sizeof git_graph_held);
}

/* How much of a line the graph takes. Colours count as if they were seen,
   which is how git reckons. */
static int
git_graph_beside (void)
{
    const struct git_graph *graph = git_graph_held.graph;
    if (!graph) return 0;
    int wide = graph->width > 2 * graph->n_after ? graph->width : 2 * graph->n_after;
    for (int i = 0; graph->n_paints && i < graph->n_after; i++) {
        const char *paint = graph->paints[graph->after[i].paint];
        if (*paint) wide += (int) strlen (paint) + 3;
    }
    return wide;
}

#endif
