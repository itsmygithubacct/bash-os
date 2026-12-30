/* SPDX-License-Identifier: MIT */
/* git-lines.h — the history of a few lines: git log -L.
 *
 * Every commit is given the lines that are followed as they stand in it. It
 * says something about them when a change to its parent touches them; to the
 * parent go the lines that they came from.
 *
 * Included by git-log.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_LINES_H
#define BASH_OS_GIT_LINES_H

/* Both are found further along: the settings of a patch, and what an -L names,
   which blame has as well. */
static int git_diff_options (git_context *ctx, const struct git_diff_format *format,
                             bgit_patch_options *options);
static int (*git_diff_instead) (git_context *ctx, FILE *out,
                                const struct git_diff_format *format);
static int git_blame_range (const char *text, const bgit_xdiff_file *file,
                            const char *path, long last, long *first, long *end);

/* Lines START to END, the first being 0 and END the one behind the last. */
struct git_span { long start, end; };

struct git_line_file {
    char *path;
    char *asked;                /* what -L calls it, which they are ordered by */
    struct git_span *at;        /* in order, with something between them */
    size_t n;
    struct git_line_file *next;
};

static void
git_lines_release (struct git_line_file *file)
{
    for (struct git_line_file *next; file; file = next) {
        next = file->next;
        free (file->path);
        free (file->asked);
        free (file->at);
        free (file);
    }
}

static int
git_line_file_order (const struct git_line_file *file, const char *asked, const char *path)
{
    int order = strcmp (file->asked, asked);
    return order ? order : strcmp (file->path, path);
}

/* Follow lines START to END of PATH too, which was ASKED for by that name. */
static void
git_lines_add (struct git_line_file **list, const char *asked, const char *path, long start,
               long end)
{
    if (start >= end) return;
    while (*list && git_line_file_order (*list, asked, path) < 0) list = &(*list)->next;
    struct git_line_file *file = *list;
    if (!file || git_line_file_order (file, asked, path)) {
        file = xmalloc (sizeof *file);
        memset (file, 0, sizeof *file);
        file->path = savestring (path);
        file->asked = savestring (asked);
        file->next = *list;
        *list = file;
    }
    size_t first = 0, last;
    while (first < file->n && file->at[first].end < start) first++;
    for (last = first; last < file->n && file->at[last].start <= end; last++) {
        if (file->at[last].start < start) start = file->at[last].start;
        if (file->at[last].end > end) end = file->at[last].end;
    }
    if (first == last)
        file->at = xrealloc (file->at, (file->n + 1) * sizeof *file->at);
    memmove (file->at + first + 1, file->at + last, (file->n - last) * sizeof *file->at);
    file->n = file->n + 1 - (last - first);
    file->at[first].start = start;
    file->at[first].end = end;
}

/* One file of a commit beside the one it was in a parent. */
struct git_line_pair {
    char *from;                 /* its name there; NULL when it was not */
    int same;                   /* nothing else about it is filled in then */
    unsigned char *old_data, *new_data;
    bgit_xdiff_file old, new;
    bgit_xdiff_change *changes;
    size_t n;
};

static void
git_line_pair_release (struct git_line_pair *pair)
{
    bgit_xdiff_release (&pair->old);
    bgit_xdiff_release (&pair->new);
    free (pair->old_data);
    free (pair->new_data);
    free (pair->changes);
    free (pair->from);
}

static int
git_line_load (git_context *ctx, const char *blob, unsigned char **data, bgit_xdiff_file *file)
{
    enum bgit_type type;
    size_t len = 0;
    if (*blob && (bgit_odb_read (&ctx->odb, blob, &type, data, &len) < 0 || type != BGIT_BLOB)) {
        git_fatal ("Cannot read blob %s", blob);
        return -1;
    }
    return bgit_xdiff_load_lines (file, *data ? (const char *) *data : "", len);
}

/* Compare PATH in NODE with PARENT, which is NULL for a first commit. Returns
   0, or -1 with the reason said. */
static int
git_line_compare (struct git_history *history, const struct git_node *node,
                  const struct git_node *parent, const char *path, struct git_line_pair *pair)
{
    git_context *ctx = history->ctx;
    char tree[41], older[41], blob[41], was[41] = "";
    memset (pair, 0, sizeof *pair);
    if (bgit_commit_tree (&ctx->odb, node->id, tree) < 0 ||
        bgit_tree_find (&ctx->odb, tree, path, blob, NULL) < 0) {
        git_fatal ("There is no path %s in the commit", path);
        return -1;
    }
    if (parent && bgit_commit_tree (&ctx->odb, parent->id, older) == 0) {
        if (bgit_tree_find (&ctx->odb, older, path, was, NULL) == 0)
            pair->from = savestring (path);
        else if (!history->lines_stay &&
                 (pair->from = git_blame_renamed_from (ctx, parent->id, node->id, path, 2)) &&
                 bgit_tree_find (&ctx->odb, older, pair->from, was, NULL) < 0)
            *was = '\0';
    }
    if (pair->from && !strcmp (was, blob)) { pair->same = 1; return 0; }
    bgit_xdiff_result result;
    memset (&result, 0, sizeof result);
    if (git_line_load (ctx, was, &pair->old_data, &pair->old) < 0 ||
        git_line_load (ctx, blob, &pair->new_data, &pair->new) < 0 ||
        bgit_xdiff_opts (&pair->old, &pair->new, 0, 0, &result) < 0 ||
        bgit_xdiff_changes (&result, pair->old.n, pair->new.n, &pair->changes, &pair->n) < 0) {
        bgit_xdiff_result_release (&result);
        git_line_pair_release (pair);
        memset (pair, 0, sizeof *pair);
        return -1;
    }
    bgit_xdiff_result_release (&result);
    return 0;
}

static int
git_span_touches (const struct git_span *span, const bgit_xdiff_change *change)
{
    long start = (long) change->new_start, end = start + (long) change->new_count;
    /* Lines that went away have to have been between two of them. */
    return start == end ? span->start < start && start < span->end
                        : span->start < end && start < span->end;
}

/* Where SPAN came from. Returns whether a change touches it. */
static int
git_span_before (const struct git_line_pair *pair, const struct git_span *span,
                 struct git_span *old)
{
    *old = *span;
    if (pair->same) return 0;
    int touched = 0, start_set = 0, end_set = 0;
    long before = 0, before_end = 0;    /* how far apart the sides are there */
    for (size_t i = 0; i < pair->n; i++) {
        const bgit_xdiff_change *change = &pair->changes[i];
        long start = (long) change->new_start, end = start + (long) change->new_count;
        long apart = (long) (change->old_start + change->old_count) - end;
        touched |= git_span_touches (span, change);
        if (end <= span->start) before = apart;
        else if (start <= span->start) {
            old->start = (long) change->old_start;
            start_set = 1;
        }
        if (end <= span->end - 1) before_end = apart;
        else if (start <= span->end - 1) {
            old->end = (long) (change->old_start + change->old_count);
            end_set = 1;
        }
    }
    if (!start_set) old->start = span->start + before;
    if (!end_set) old->end = span->end + before_end;
    return touched;
}

/* Do -S, -G or --diff-filter take the change of PATH out of what -L goes by?
   As git has it they only do in a commit where one of the followed files is
   new or has a new name, for only then does it look at the files as a whole;
   and what is taken out counts as if nothing had happened to it. */
static int
git_lines_left_out (struct git_history *history, const struct git_node *node,
                    const struct git_node *parent, const char *path)
{
    git_context *ctx = history->ctx;
    char tree[41], older[41] = "", id[41];
    int any = 0;
    if (!history->line_filter || history->lines_stay) return 0;
    if (parent && bgit_commit_tree (&ctx->odb, parent->id, older) < 0) return 0;
    for (const struct git_line_file *file = node->lines; file && !any; file = file->next)
        any = !*older || bgit_tree_find (&ctx->odb, older, file->path, id, NULL) < 0;
    if (!any) return 0;
    bgit_diff_entry *entry = xmalloc (sizeof *entry);
    memset (entry, 0, sizeof *entry);
    entry->path = savestring (path);
    entry->status = 'A';
    entry->new_mode = 0100644;
    if (bgit_commit_tree (&ctx->odb, node->id, tree) < 0 ||
        bgit_tree_find (&ctx->odb, tree, path, entry->new_sha, NULL) < 0) {
        bgit_diff_free (entry, 1);
        return 0;
    }
    if (*older && bgit_tree_find (&ctx->odb, older, path, entry->old_sha, NULL) == 0)
        entry->status = 'M';
    else if (*older && (entry->from = git_blame_renamed_from (ctx, parent->id, node->id, path, 2)) &&
             bgit_tree_find (&ctx->odb, older, entry->from, entry->old_sha, NULL) == 0)
        entry->status = 'R';
    if (entry->status != 'A') entry->old_mode = 0100644;
    size_t n = 1;
    if (entry->status != 'M' || strcmp (entry->old_sha, entry->new_sha)) {
        git_pickaxe_changes (ctx, history->line_filter, entry, &n, 0);
        git_filter_changes (history->line_filter, entry, &n);
    }
    bgit_diff_free (entry, n);
    return !n;
}

/* Find out what NODE says of its lines and hand them on. */
static int
git_lines_pass (struct git_history *history, struct git_node *node)
{
    int n = history->first_parent && node->n_born > 1 ? 1 : node->n_born;
    int changed = 0;
    if (!node->lines) {
        node->flags |= GIT_NODE_SAME;
        return 0;
    }
    if (!n) {                                   /* here they all came to be */
        int left = 0;
        for (const struct git_line_file *file = node->lines; file; file = file->next)
            left += !git_lines_left_out (history, node, NULL, file->path);
        if (!left) node->flags |= GIT_NODE_SAME;
        return 0;
    }
    struct git_line_file **before = xmalloc ((size_t) n * sizeof *before);
    memset (before, 0, (size_t) n * sizeof *before);
    for (int i = 0; i < n; i++) {
        int touched = 0;
        for (const struct git_line_file *file = node->lines; file; file = file->next) {
            struct git_line_pair pair;
            if (git_lines_left_out (history, node, node->born[i], file->path)) {
                char older[41], id[41];
                if (bgit_commit_tree (&history->ctx->odb, node->born[i]->id, older) == 0 &&
                    bgit_tree_find (&history->ctx->odb, older, file->path, id, NULL) == 0)
                    for (size_t j = 0; j < file->n; j++)
                        git_lines_add (&before[i], file->asked, file->path, file->at[j].start,
                                       file->at[j].end);
                continue;
            }
            if (git_line_compare (history, node, node->born[i], file->path, &pair) < 0) {
                for (int j = 0; j < n; j++) git_lines_release (before[j]);
                free (before);
                history->failed = GIT_EXIT_FATAL;
                return -1;
            }
            for (size_t j = 0; j < file->n; j++) {
                struct git_span old;
                if (git_span_before (&pair, &file->at[j], &old)) touched = 1;
                if (pair.from) git_lines_add (&before[i], file->asked, pair.from,
                                               old.start, old.end);
            }
            if (!pair.from) touched = 1;
            git_line_pair_release (&pair);
        }
        if (touched) { changed = 1; continue; }
        /* This parent has all of them, so the others do not matter. */
        if (n > 1) {
            node->parents = xmalloc (sizeof *node->parents);
            node->parents[0] = node->born[i];
            node->n_parents = 1;
        }
        for (int j = 0; j < i; j++) {
            git_lines_release (before[j]);
            before[j] = NULL;
        }
        changed = 0;
        break;
    }
    if (!changed) node->flags |= GIT_NODE_SAME;
    for (int i = 0; i < n; i++) {
        for (const struct git_line_file *file = before[i]; file; file = file->next)
            for (size_t j = 0; j < file->n; j++)
                git_lines_add (&node->born[i]->lines, file->asked, file->path,
                               file->at[j].start, file->at[j].end);
        git_lines_release (before[i]);
    }
    free (before);
    return 0;
}

/* Read what every -L names, in the one commit that the history begins at. */
static int
git_lines_begin (struct git_history *history)
{
    git_context *ctx = history->ctx;
    struct git_node *tip = NULL;
    for (size_t i = 0; i < history->tips.n; i++) {
        struct git_node *node = history->tips.at[i];
        if (node->flags & GIT_NODE_OUT) continue;
        if (tip) return git_fatal ("More than one commit to dig from: %s and %s?",
                                   node->source, tip->source);
        tip = node;
    }
    if (!tip) return git_fatal ("No commit specified?");
    struct git_line_file *seen = NULL;      /* how far each file has been read */
    int bad = 0;
    for (int i = 0; i < history->n_line_words && !bad; i++) {
        const char *word = history->line_words[i], *start = word + (*word == '^');
        const char *colon = start + (*start == ':');
        /* A pattern may have a colon in it. */
        for (int inside = 0; *colon && (inside || *colon != ':'); colon++) {
            if (*colon == '\\' && colon[1]) colon++;
            else if (*colon == '/' && *start != ':') inside = !inside;
        }
        if (!*colon || !colon[1])
            bad = git_fatal ("-L argument not 'start,end:file' or ':funcname:file': %s", word);
        if (bad) break;
        const char *path = colon + 1;
        char tree[41], blob[41], *range = savestring (word);
        range[colon - word] = '\0';
        if (git_names_from_here (ctx, &path, 1) < 0 ||
            bgit_commit_tree (&ctx->odb, tip->id, tree) < 0 ||
            bgit_tree_find (&ctx->odb, tree, path, blob, NULL) < 0)
            bad = git_fatal ("There is no path %s in the commit", path);
        unsigned char *data = NULL;
        bgit_xdiff_file file;
        memset (&file, 0, sizeof file);
        if (!bad && git_line_load (ctx, blob, &data, &file) < 0) bad = GIT_EXIT_FATAL;
        if (!bad) {
            long first, end, last = 0;
            const struct git_line_file *known = seen;
            while (known && strcmp (known->path, path)) known = known->next;
            if (known) last = known->at[0].end;
            struct bgit_diff_rule rule;
            bgit_diff_rule_of (path, 0100644, &rule);
            bgit_xdiff_headings = rule.headings;
            bad = git_blame_range (range, &file, path, last, &first, &end);
            bgit_xdiff_headings = NULL;
            if (bad < 0)
                bad = git_fatal ("-L argument not 'start,end:file' or ':funcname:file': %s", word);
            if (!bad) {
                git_lines_add (&tip->lines, path, path, first - 1, end);
                for (struct git_line_file **at = &seen; *at; at = &(*at)->next)
                    if (!strcmp ((*at)->path, path)) {
                        struct git_line_file *old = *at;
                        *at = old->next;
                        old->next = NULL;
                        git_lines_release (old);
                        break;
                    }
                git_lines_add (&seen, path, path, 0, end);
            }
        }
        bgit_xdiff_release (&file);
        free (data);
        free (range);
    }
    git_lines_release (seen);
    return bad;
}

/* ---- showing them -------------------------------------------------------- */

static struct { struct git_history *history; struct git_node *node; } git_lines_now;

static int git_lines_show (git_context *ctx, FILE *out,
                           const struct git_diff_format *format);

/* show -L: the lines of one commit, with no history behind it. */
static int
git_lines_of_one (struct git_history *history, const char *word, const char *id,
                  const struct git_diff_format *diff)
{
    unsigned char sha[20];
    bgit_hex_to_sha (id, sha);
    struct git_node *node = git_history_node (history, sha);
    if (!node) return git_fatal ("Non commit %s?", word);
    if (git_history_open (history, node) < 0) return history->failed;
    /* The lines are shown as they stand there, not beside its parent. */
    if (node->n_born == 1) node->n_born = 0;
    git_history_begin_at (history, node, word, 0);
    history->lines_stay = diff->no_renames;
    int bad = git_lines_begin (history);
    git_lines_now.history = history;
    git_lines_now.node = node;
    git_diff_instead = git_lines_show;
    return bad;
}

static void
git_line_put (FILE *out, const bgit_patch_options *options, char sign,
              const bgit_xdiff_file *file, long at)
{
    fputs (options->line_prefix, out);
    bgit_paint_line (out, options->paint, sign == '+' ? 1 : sign == '-' ? 2 : 4, sign,
                     file->lines[at], file->lengths[at], 0);
    putc ('\n', out);
    if (file->missing_newline && at == (long) file->n - 1)
        fprintf (out, "%s\\ No newline at end of file\n", options->line_prefix);
}

/* A span whole, with what was in its place. */
static void
git_line_hunk (FILE *out, const bgit_patch_options *options, const struct git_line_pair *pair,
               const struct git_span *span, const struct git_span *old)
{
    const char *frag = options->paint ? options->paint->frag : "";
    fprintf (out, "%s%s@@ -%ld,%ld +%ld,%ld @@%s\n", options->line_prefix, frag,
             old->end ? old->start + 1 : 0, old->end - old->start, span->start + 1,
             span->end - span->start, *frag ? BGIT_PAINT_END : "");
    long at = span->start;
    for (size_t i = 0; i < pair->n; i++) {
        const bgit_xdiff_change *change = &pair->changes[i];
        if (!git_span_touches (span, change)) continue;
        long start = (long) change->new_start, end = start + (long) change->new_count;
        for (; at < start; at++) git_line_put (out, options, ' ', &pair->new, at);
        for (size_t j = 0; j < change->old_count; j++)
            git_line_put (out, options, '-', &pair->old, (long) (change->old_start + j));
        for (; at < end && at < span->end; at++) git_line_put (out, options, '+', &pair->new, at);
    }
    for (; at < span->end; at++) git_line_put (out, options, ' ', &pair->new, at);
}

/* What the commit being shown changed about its lines. A merge has only its
   message: it is shown where its parents tell different things. */
static int
git_lines_show (git_context *ctx, FILE *out, const struct git_diff_format *format)
{
    struct git_node *node = git_lines_now.node;
    bgit_patch_options options;
    if (git_diff_options (ctx, format, &options) < 0) return -1;
    options.line_prefix = format->line_prefix ? format->line_prefix : "";
    bgit_patch_paint paint;
    if (options.paint) {
        paint = *options.paint;
        paint.show_space = 0;
        options.paint = &paint;
    }
    const char *meta = options.paint ? options.paint->meta : "", *end = *meta ? BGIT_PAINT_END : "";
    fprintf (out, "%s\n", options.line_prefix);
    if (node->n_born > 1 || node->flags & GIT_NODE_OUT) return 1;
    for (const struct git_line_file *file = node->lines; file; file = file->next) {
        struct git_line_pair pair;
        if (git_lines_left_out (git_lines_now.history, node,
                                node->n_born ? node->born[0] : NULL, file->path))
            continue;
        if (git_line_compare (git_lines_now.history, node, node->n_born ? node->born[0] : NULL,
                              file->path, &pair) < 0)
            return -1;
        int named = 0;
        for (size_t i = 0; i < file->n; i++) {
            struct git_span old = { 0, 0 };
            if (!git_span_before (&pair, &file->at[i], &old) && pair.from) continue;
            if (!pair.from) old.start = old.end = 0;
            char first[8400], second[8400];
            const char *from = pair.from ? pair.from : file->path;
            if (!named++) {
                fprintf (out, "%s%sdiff --git %s %s%s\n", options.line_prefix, meta,
                         bgit_quote_two (options.prefix_old, from, first, sizeof first),
                         bgit_quote_two (options.prefix_new, file->path, second, sizeof second),
                         end);
                fprintf (out, "%s%s--- %s%s\n", options.line_prefix, meta,
                         pair.from ? first : "/dev/null", end);
                fprintf (out, "%s%s+++ %s%s\n", options.line_prefix, meta, second, end);
            }
            git_line_hunk (out, &options, &pair, &file->at[i], &old);
        }
        git_line_pair_release (&pair);
    }
    return 1;
}

#endif
