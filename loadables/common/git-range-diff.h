/* SPDX-License-Identifier: MIT */
/* git-range-diff.h - git range-diff: what became of a series of commits.
   Included by git.c only.

   Every commit of the two ranges is written as a text: who made it, its message,
   its notes, and what it changes, without the places in the files and without the
   ids. Commits with the same changes belong together. The others are paired so that
   the differences between their texts, and the changes that stay without a partner,
   are the least in all. A pair that is not the same is shown as a diff of the two
   texts.

   --- LICENSE ---
   MIT License - same boilerplate as binhex.c. */
#ifndef BASH_OS_GIT_RANGE_DIFF_H
#define BASH_OS_GIT_RANGE_DIFF_H

struct git_ranged {
    char id[41];
    char *text, *subject;
    size_t len, changes;                /* where in the text the changes begin */
    unsigned long long hash;            /* of the changes */
    int size;                           /* how many lines the changes have */
    int partner;                        /* in the other range, or -1 */
};

struct git_range {
    struct git_ranged *at;
    int n;
};

struct git_range_look {
    struct git_diff_format format;
    int factor, plain_color, left_only, right_only;
};

static const char *
git_range_line (const char *at, const char *end, size_t *len)
{
    const char *nl = memchr (at, '\n', (size_t) (end - at));
    *len = nl ? (size_t) (nl - at) : (size_t) (end - at);
    return nl ? nl + 1 : end;
}

/* The line that begins the changes of one file. */
static void
git_range_file (struct git_text *out, const bgit_diff_entry *entry, int side)
{
    const char *from = entry->from ? entry->from : entry->path;
    int gone = side < 0 || entry->status == 'D', fresh = side > 0 || entry->status == 'A';
    git_text_put (out, "\n ## ");
    if (gone) git_text_printf (out, "%s (deleted)", from);
    else if (fresh) git_text_printf (out, "%s (new)", entry->path);
    else {
        if (strcmp (from, entry->path)) git_text_printf (out, "%s => ", from);
        git_text_put (out, entry->path);
        if (entry->old_mode != entry->new_mode)
            git_text_printf (out, " (mode change %06o => %06o)", entry->old_mode, entry->new_mode);
    }
    git_text_put (out, " ##\n");
}

/* The changes of one file, from its patch. */
static int
git_range_change (git_context *ctx, struct git_text *out, const struct git_diff_format *format,
                  const bgit_diff_entry *entry, int *size)
{
    char *patch = NULL;
    size_t len = 0;
    FILE *to = open_memstream (&patch, &len);
    if (!to) return -1;
    int rc = git_diff_emit (ctx, to, format, entry, 1, 0, ""), part = 0;
    if (fclose (to) || rc < 0) {
        free (patch);
        return -1;
    }
    const char *name = entry->status == 'D' && entry->from ? entry->from : entry->path;
    const char *end = patch + len;
    /* A file that becomes a link is a patch in two parts. */
    int twice = entry->status == 'T', inside = 0;
    if (!len) git_range_file (out, entry, 0);
    for (const char *at = patch, *next; at < end; at = next) {
        size_t n;
        next = git_range_line (at, end, &n);
        /* The weight of a change: its lines, and one for each file and part. */
        if (inside || (n > 10 && !strncmp (at, "diff --git", 10)) ||
            (n > 3 && !strncmp (at, "@@ ", 3)) || (n > 7 && !strncmp (at, "Binary ", 7)))
            ++*size;
        if (n > 10 && !strncmp (at, "diff --git", 10)) {
            git_range_file (out, entry, !twice ? 0 : part++ ? 1 : -1);
            inside = 0;
        } else if (n > 2 && !strncmp (at, "@@ ", 3)) {
            const char *more = n > 4 ? memmem (at + 3, n - 3, " @@ ", 4) : NULL;
            inside = 1;
            git_text_put (out, "@@");
            if (more) {
                git_text_printf (out, " %s: ", name);
                git_text_add (out, more + 4, n - (size_t) (more + 4 - at));
            }
            git_text_put (out, "\n");
        } else if (inside || (n > 7 && !strncmp (at, "Binary ", 7)) ||
                   (n > 10 && !strncmp (at, "Submodule ", 10))) {
            if (!n || !strchr (" +-", *at)) git_text_put (out, " ");
            git_text_add (out, at, n);
            git_text_put (out, "\n");
        }
    }
    free (patch);
    return 0;
}

/* The text of a commit. */
static int
git_range_read (git_context *ctx, struct git_ranged *one, const struct git_diff_format *format,
                const char *const *paths, int n_paths)
{
    struct git_commit commit;
    struct git_pretty pretty;
    struct git_date_format date;
    struct git_diff_format none;
    struct git_text text = { NULL, 0, 0 };
    char *head = NULL;
    size_t len = 0, n = 0;
    bgit_diff_entry *entries = NULL;
    if (git_commit_read (ctx, one->id, &commit) < 0) return -1;
    git_pretty_init (&pretty);
    pretty.kind = GIT_PRETTY_MEDIUM;
    memset (&date, 0, sizeof date);
    git_diff_format_init (&none);
    none.no_patch = 1;
    FILE *to = open_memstream (&head, &len);
    if (to) git_print_commit (ctx, to, &commit, &pretty, &date, 0, 0, &none, NULL, 0);
    int rc = !to || fclose (to) ? -1 : 0, message = 0;
    git_text_add (&text, "", 0);
    for (const char *at = head, *end = head + len, *next; !rc && at < end; at = next) {
        size_t size;
        next = git_range_line (at, end, &size);
        if (!message) {
            if (!strncmp (at, "Author: ", 8)) {
                git_text_put (&text, " ## Metadata ##\n");
                git_text_add (&text, at, size);
                git_text_put (&text, "\n\n ## Commit message ##\n");
            }
            message = !size;
        } else if (size > 5 && !strncmp (at, "Notes", 5)) {
            git_text_put (&text, "\n ## ");
            git_text_add (&text, at, size - 1);
            git_text_put (&text, " ##\n");
        } else {
            while (size && isspace ((unsigned char) at[size - 1])) size--;
            git_text_add (&text, at, size);
            git_text_put (&text, "\n");
        }
    }
    free (head);
    one->changes = text.n;
    if (!rc) rc = git_commit_changes (ctx, &commit, paths, n_paths, &entries, &n);
    if (rc >= 0) git_find_renames (ctx, format, &entries, &n, 0);
    for (size_t i = 0; i < n && rc >= 0; i++) rc = git_range_change (ctx, &text, format, &entries[i], &one->size);
    bgit_diff_free (entries, n);
    size_t room = strlen (commit.message) + 1;
    one->subject = xmalloc (room);
    git_subject (&commit, one->subject, room);
    git_commit_release (&commit);
    one->text = text.s;
    one->len = text.n;
    one->partner = -1;
    /* Past the empty line in front; without any changes the rest has to be the same. */
    one->changes = one->changes < text.n ? one->changes + 1 : 0;
    one->hash = 14695981039346656037ULL;
    for (size_t i = one->changes; i < text.n; i++)
        one->hash = (one->hash ^ (unsigned char) text.s[i]) * 1099511628211ULL;
    return rc < 0 ? -1 : 0;
}

/* The commits of WORD, the oldest first, and their texts. */
static int
git_range_list (git_context *ctx, struct git_range *range, const char *word,
                const struct git_diff_format *format, const char *const *paths, int n_paths)
{
    const char *words[n_paths + 6];
    int n_words = 0;
    char *text = NULL;
    size_t len = 0;
    words[n_words++] = "rev-list";
    words[n_words++] = "--no-merges";
    words[n_words++] = "--reverse";
    words[n_words++] = "--date-order";
    words[n_words++] = word;
    words[n_words++] = "--";
    for (int i = 0; i < n_paths; i++) words[n_words++] = paths[i];
    FILE *out = open_memstream (&text, &len);
    int rc = out ? git_run_in_to (NULL, words, n_words, 0, out, 0) : -1;
    if (out && fclose (out)) rc = -1;
    range->at = xmalloc ((len / 41 + 1) * sizeof *range->at);
    for (size_t at = 0; !rc && at + 40 < len; at += 41) {
        struct git_ranged *one = &range->at[range->n++];
        memset (one, 0, sizeof *one);
        snprintf (one->id, sizeof one->id, "%.40s", text + at);
        if (git_range_read (ctx, one, format, paths, n_paths) < 0) rc = -1;
    }
    free (text);
    if (!rc) return 0;
    fflush (stdout);
    fprintf (stderr, "error: could not parse log for '%s'\n", word);
    return -1;
}

static void
git_range_release (struct git_range *range)
{
    for (int i = 0; i < range->n; i++) {
        free (range->at[i].text);
        free (range->at[i].subject);
    }
    free (range->at);
}

/* How long a diff between the changes of two commits is. */
static int
git_range_distance (const struct git_ranged *a, const struct git_ranged *b)
{
    bgit_xdiff_file one, two;
    bgit_xdiff_result result;
    long size = -1;
    if (bgit_xdiff_load_lines (&one, a->text + a->changes, a->len - a->changes) < 0) return -1;
    if (bgit_xdiff_load_lines (&two, b->text + b->changes, b->len - b->changes) == 0) {
        if (bgit_xdiff_opts (&one, &two, 3, 0, &result) == 0) {
            size = (long) result.added;
            for (size_t i = 0; i < result.n_hunks; i++) size += (long) result.hunks[i].old_count + 1;
            bgit_xdiff_result_release (&result);
        }
        bgit_xdiff_release (&two);
    }
    bgit_xdiff_release (&one);
    return size > INT_MAX ? INT_MAX : (int) size;
}

/* The cheapest way to give every row a column of its own: COST has N times N
   numbers, and COLUMN gets the row that each column went to. This is the method of
   R. Jonker and A. Volgenant (Computing 38, 1987): the columns take their cheapest
   rows, the rows left over bid for a column, and whoever is still without one gets
   it along the shortest way. Where two answers cost the same, the order of these
   steps decides, so it is part of what the command prints. */
static int
git_range_assign (const int *cost, int n, int *column)
{
    size_t room = (size_t) n + 1;
    long long *price = calloc (room, sizeof *price), *way = calloc (room, sizeof *way);
    int *row = malloc (room * sizeof *row), *loose = malloc (room * sizeof *loose);
    int *from = malloc (room * sizeof *from), *list = malloc (room * sizeof *list);
    char *often = calloc (room, 1);
    int ok = price && way && row && loose && from && list && often, n_loose = 0;
#define GIT_RANGE_REST(i, j) (cost[(size_t) (i) * (size_t) n + (size_t) (j)] - price[j])
    if (ok) for (int i = 0; i < n; i++) row[i] = -1;
    for (int j = n - 1; ok && j >= 0; j--) {
        int best = 0;
        for (int i = 1; i < n; i++) if (GIT_RANGE_REST (i, j) < GIT_RANGE_REST (best, j)) best = i;
        price[j] = cost[(size_t) best * (size_t) n + (size_t) j];
        column[j] = row[best] < 0 ? best : -1;
        if (row[best] < 0) row[best] = j;
        else often[best] = 1;
    }
    /* A row with one column makes it dearer for the others by what it would lose. */
    for (int i = 0; ok && i < n; i++) {
        if (row[i] < 0) loose[n_loose++] = i;
        else if (!often[i] && n > 1) {
            long long least = LLONG_MAX;
            for (int j = 0; j < n; j++)
                if (j != row[i] && GIT_RANGE_REST (i, j) < least) least = GIT_RANGE_REST (i, j);
            price[row[i]] -= least;
        }
    }
    for (int round = 0; ok && round < 2 && n > 1; round++) {
        int k = 0, had = n_loose;
        n_loose = 0;
        while (k < had) {
            int i = loose[k++], first = 0, second = -1;
            long long least = GIT_RANGE_REST (i, 0), next = LLONG_MAX;
            for (int j = 1; j < n; j++) {
                long long now = GIT_RANGE_REST (i, j);
                if (now >= next) continue;
                if (now > least) {
                    next = now;
                    second = j;
                } else {
                    next = least;
                    second = first;
                    least = now;
                    first = j;
                }
            }
            int out = column[first];
            if (least < next) price[first] -= next - least;
            else if (out >= 0) {
                first = second;
                out = column[first];
            }
            row[i] = first;
            column[first] = i;
            if (out < 0) continue;
            row[out] = -1;
            if (least < next) loose[--k] = out;
            else loose[n_loose++] = out;
        }
    }
    /* LIST holds the columns: up to LOW they are done, up to HIGH as near as any. */
    for (int f = 0; ok && f < n_loose; f++) {
        int low = 0, high = 0, last = 0, end = -1;
        long long near = 0;
        for (int j = 0; j < n; j++) {
            way[j] = GIT_RANGE_REST (loose[f], j);
            from[j] = loose[f];
            list[j] = j;
        }
        while (end < 0) {
            if (low == high) {
                last = low;
                near = way[list[high++]];
                for (int k = high; k < n; k++) {
                    int j = list[k];
                    if (way[j] > near) continue;
                    if (way[j] < near) {
                        high = low;
                        near = way[j];
                    }
                    list[k] = list[high];
                    list[high++] = j;
                }
                for (int k = low; k < high && end < 0; k++) if (column[list[k]] < 0) end = list[k];
                if (end >= 0) break;
            }
            int at = list[low++], i = column[at];
            long long more = GIT_RANGE_REST (i, at) - near;
            for (int k = high; k < n; k++) {
                int j = list[k];
                long long now = GIT_RANGE_REST (i, j) - more;
                if (now >= way[j]) continue;
                way[j] = now;
                from[j] = i;
                if (now > near) continue;
                if (column[j] < 0) {
                    end = j;
                    break;
                }
                list[k] = list[high];
                list[high++] = j;
            }
        }
        for (int k = 0; k < last; k++) price[list[k]] += way[list[k]] - near;
        for (int i = -1; i != loose[f]; ) {
            i = from[end];
            column[end] = i;
            int before = row[i];
            row[i] = end;
            end = before;
        }
    }
#undef GIT_RANGE_REST
    free (price);
    free (way);
    free (row);
    free (loose);
    free (from);
    free (list);
    free (often);
    return ok ? 0 : -1;
}

/* Find who belongs to whom. */
static int
git_range_match (struct git_range *a, struct git_range *b, int factor)
{
    /* Dearer than anything, and small enough for the sums. */
    enum { NEVER = 1 << 30 };
    int rc = 0, left = 0;
    /* Of several with the same changes the last is taken. */
    for (int j = 0; j < b->n; j++) {
        struct git_ranged *two = &b->at[j];
        for (int i = a->n; i-- > 0 && two->partner < 0;) {
            struct git_ranged *one = &a->at[i];
            if (one->partner >= 0 || one->hash != two->hash ||
                one->len - one->changes != two->len - two->changes ||
                memcmp (one->text + one->changes, two->text + two->changes, two->len - two->changes))
                continue;
            one->partner = j;
            two->partner = i;
        }
        left += two->partner < 0;
    }
    if (!left || a->n == b->n - left) return 0;
    size_t n = (size_t) a->n + (size_t) b->n;
    int *cost = n < 20000 ? calloc (n * n, sizeof *cost) : NULL;
    int *column = malloc (n * sizeof *column);
    if (!cost || !column) rc = -1;
    for (size_t i = 0; i < n && !rc; i++)
        for (size_t j = 0; j < n && !rc; j++) {
            const struct git_ranged *one = i < (size_t) a->n ? &a->at[i] : NULL;
            const struct git_ranged *two = j < (size_t) b->n ? &b->at[j] : NULL;
            long long now = 0;
            if (one && two) {
                if (one->partner >= 0 || two->partner >= 0) now = one->partner == (int) j ? 0 : NEVER;
                else if ((now = git_range_distance (one, two)) < 0) rc = -1;
            } else if (one) now = one->partner >= 0 ? 0 : (long long) one->size * factor / 100;
            else if (two) now = two->partner >= 0 ? 0 : (long long) two->size * factor / 100;
            cost[j * n + i] = now > NEVER ? NEVER : (int) now;
        }
    if (!rc) rc = git_range_assign (cost, (int) n, column);
    for (int i = 0; i < a->n && !rc; i++)
        if (column[i] < b->n && a->at[i].partner < 0) {
            a->at[i].partner = column[i];
            b->at[column[i]].partner = i;
        }
    free (cost);
    free (column);
    return rc;
}

/* What stands behind the @@ of a part: the name of the last title above it. */
static void
git_range_title (const bgit_xdiff_file *file, size_t start, const char **title, size_t *len)
{
    *title = NULL;
    for (size_t i = start; i-- > 0;) {
        const char *line = file->lines[i];
        size_t n = file->lengths[i];
        if (n > 7 && !strncmp (line, " ## ", 4) && !strncmp (line + n - 3, " ##", 3)) {
            *title = line + 4;
            *len = n - 7;
        } else {
            size_t at = n > 2 && !strncmp (line, "@@ ", 3) ? 3 :
                n > 3 && !strncmp (line + 1, "@@ ", 3) ? 4 : 0;
            if (!at) continue;
            *title = line + at;
            *len = n - at;
        }
        if (*len > 80) *len = 80;
        while (*len && isspace ((unsigned char) (*title)[*len - 1])) --*len;
        *len = bgit_whole_characters (*title, *len);
        return;
    }
}

/* A line in the colours for a diff of diffs: the sign outside is shown reversed,
   and the line behind it as the sign inside has it, faint where it is gone and
   bright where it is new. */
static void
git_range_dual (FILE *out, char sign, const char *line, size_t len)
{
    static const enum git_paint shades[3][3] = {
        { PAINT_CONTEXT, PAINT_OLD, PAINT_NEW },
        { PAINT_CONTEXT_DIM, PAINT_OLD_DIM, PAINT_NEW_DIM },
        { PAINT_CONTEXT_BOLD, PAINT_OLD_BOLD, PAINT_NEW_BOLD }
    };
    const char *color = "";
    char inner = len ? *line : 0;
    if (inner) color = inner == '@' ? git_paint (PAINT_FRAG)
        : git_paint (shades[sign == '-' ? 1 : sign == '+' ? 2 : 0][inner == '-' ? 1 : inner == '+' ? 2 : 0]);
    if (sign == ' ') fprintf (out, "%s ", color);
    else {
        fprintf (out, "\033[7m%s%c%s", git_paint (sign == '-' ? PAINT_OLD : PAINT_NEW), sign, BGIT_PAINT_END);
        if (!len) return;
        fputs (color, out);
    }
    fwrite (line, 1, len, out);
    fputs (BGIT_PAINT_END, out);
}

static int
git_range_patch (git_context *ctx, FILE *out, const struct git_range_look *look,
                 const struct git_ranged *a, const struct git_ranged *b)
{
    const struct git_diff_format *format = &look->format;
    bgit_patch_options options;
    bgit_xdiff_file one, two;
    bgit_xdiff_result result;
    if (git_diff_options (ctx, format, &options) < 0) return -1;
    if (bgit_xdiff_load_lines (&one, a->text, a->len) < 0) return -1;
    int rc = bgit_xdiff_load_lines (&two, b->text, b->len);
    int flags = options.ignore_ws | (options.no_indent ? 0 : BGIT_XDIFF_INDENT_HEURISTIC) |
        (options.function_context ? BGIT_XDIFF_FUNCTION_CONTEXT : 0) |
        (options.ignore_blank_lines ? BGIT_XDIFF_IGNORE_BLANK_LINES : 0) |
        (options.algorithm == BGIT_DIFF_ALGORITHM_MINIMAL ? BGIT_XDIFF_MINIMAL :
         options.algorithm == BGIT_DIFF_ALGORITHM_PATIENCE ? BGIT_XDIFF_PATIENCE :
         options.algorithm == BGIT_DIFF_ALGORITHM_HISTOGRAM ? BGIT_XDIFF_HISTOGRAM : 0);
    if (rc < 0 || bgit_xdiff_full (&one, &two, options.context, options.inter_context, flags, &result) < 0) {
        bgit_xdiff_release (&one);
        if (!rc) bgit_xdiff_release (&two);
        return -1;
    }
    if (format->name_only) fputs ("    b\n", out);
    if (format->stat || format->shortstat) {
        bgit_diff_entry entry;
        memset (&entry, 0, sizeof entry);
        entry.status = 'R';
        entry.from = (char *) "a";
        entry.path = (char *) "b";
        entry.old_mode = entry.new_mode = 0100644;
        bgit_diffstat_entry count = { &entry, result.added, result.removed, 0 };
        bgit_diffstat_layout layout = format->stat_layout;
        layout.paint = options.paint;
        if (format->stat) bgit_diffstat_write (out, &count, 1, "    ", &layout);
        if (format->shortstat) bgit_shortstat_write (out, &count, 1, "    ");
        if (format->patch) fputs ("    \n", out);
    }
    int dual = options.paint && !look->plain_color;
    for (size_t h = 0; h < result.n_hunks && format->patch; h++) {
        const bgit_xdiff_hunk *hunk = &result.hunks[h];
        const char *title;
        size_t len, i = hunk->old_start, j = hunk->new_start;
        git_range_title (&one, hunk->old_start, &title, &len);
        fprintf (out, "    %s%s@@%s", dual ? "\033[7m" : "", git_paint (PAINT_FRAG), git_unpaint (PAINT_FRAG));
        if (title) {
            fprintf (out, " %s", options.paint ? BGIT_PAINT_END : "");
            fputs (git_paint (PAINT_FUNC), out);
            fwrite (title, 1, len, out);
            if (options.paint) fputs (BGIT_PAINT_END, out);
        }
        fputc ('\n', out);
        while (i < hunk->old_start + hunk->old_count || j < hunk->new_start + hunk->new_count) {
            int gone = i < hunk->old_start + hunk->old_count && result.old_changed[i];
            int fresh = !gone && j < hunk->new_start + hunk->new_count && result.new_changed[j];
            const bgit_xdiff_file *from = gone ? &one : &two;
            size_t at = gone ? i : j;
            char sign = gone ? '-' : fresh ? '+' : ' ';
            fputs ("    ", out);
            if (dual) git_range_dual (out, sign, from->lines[at], from->lengths[at]);
            else bgit_paint_line (out, options.paint, gone ? 2 : fresh ? 1 : 4, sign, from->lines[at],
                                  from->lengths[at], 0);
            fputc ('\n', out);
            i += !fresh;
            j += !gone;
        }
    }
    bgit_xdiff_result_release (&result);
    bgit_xdiff_release (&one);
    bgit_xdiff_release (&two);
    return 0;
}

/* The line for a pair, or for a commit alone, where the other is NULL. */
static void
git_range_head (git_context *ctx, FILE *out, int width, int abbrev, int at_a, const struct git_ranged *a,
                int at_b, const struct git_ranged *b, int same)
{
    char one[41], two[41], none[41];
    const struct git_ranged *any = a ? a : b;
    if (a) git_abbrev (ctx, a->id, abbrev, one, sizeof one);
    if (b) git_abbrev (ctx, b->id, abbrev, two, sizeof two);
    snprintf (none, sizeof none, "%.*s", (int) strlen (a ? one : two),
              "----------------------------------------");
    int mixed = a && b && !same;
    fputs (git_paint (!b || mixed ? PAINT_OLD : !a ? PAINT_NEW : PAINT_COMMIT), out);
    if (a) fprintf (out, "%*d:  %s ", width, at_a + 1, one);
    else fprintf (out, "%*s:  %s ", width, "-", none);
    if (mixed) fprintf (out, "%s%s", git_unpaint (PAINT_OLD), git_paint (PAINT_COMMIT));
    fputc (!b ? '<' : !a ? '>' : same ? '=' : '!', out);
    if (mixed) fprintf (out, "%s%s", git_unpaint (PAINT_COMMIT), git_paint (PAINT_NEW));
    if (b) fprintf (out, " %*d:  %s", width, at_b + 1, two);
    else fprintf (out, " %*s:  %s", width, "-", none);
    if (mixed) fprintf (out, "%s%s", git_unpaint (PAINT_NEW), git_paint (PAINT_COMMIT));
    fprintf (out, " %s%s\n", any->subject ? any->subject : "", git_unpaint (PAINT_COMMIT));
}

static int
git_range_show (git_context *ctx, FILE *out, const struct git_range_look *look,
                const struct git_range *a, const struct git_range *b)
{
    int width = snprintf (NULL, 0, "%d", 1 + (a->n > b->n ? a->n : b->n)), i = 0, j = 0;
    int abbrev = look->format.abbrev ? look->format.abbrev : -1;
    char *shown = calloc ((size_t) a->n + 1, 1);
    int rc = shown ? 0 : -1;
    while (!rc && (i < a->n || j < b->n)) {
        /* The order is that of the right side. What is only on the left comes as
           soon as all before it has been shown. */
        if (i < a->n && shown[i]) i++;
        else if (i < a->n && a->at[i].partner < 0) {
            if (!look->right_only) git_range_head (ctx, out, width, abbrev, i, &a->at[i], 0, NULL, 0);
            i++;
        } else if (j < b->n && b->at[j].partner < 0) {
            if (!look->left_only) git_range_head (ctx, out, width, abbrev, 0, NULL, j, &b->at[j], 0);
            j++;
        } else if (j < b->n) {
            int k = b->at[j].partner;
            const struct git_ranged *one = &a->at[k], *two = &b->at[j];
            int same = one->len == two->len && !memcmp (one->text, two->text, two->len);
            git_range_head (ctx, out, width, abbrev, k, one, j, two, same);
            if (!same) rc = git_range_patch (ctx, out, look, one, two);
            else if (look->format.name_only) fputs ("    b\n", out);
            else if (look->format.patch && (look->format.stat || look->format.shortstat)) fputs ("    \n", out);
            shown[k] = 1;
            j++;
        } else break;
    }
    free (shown);
    return rc;
}

/* Is WORD a range: something to show and something to leave out? */
static int
git_range_word (git_context *ctx, const char *word)
{
    struct git_diff_sides sides;
    int in = 0, out = 0;
    memset (&sides, 0, sizeof sides);
    int bad = git_diff_side_word (ctx, word, &sides) < 0;
    for (int i = 0; i < sides.n; i++) {
        int both = 0;
        for (int k = 0; k < sides.n; k++)
            both |= sides.against[k] && !strcmp (sides.ids[i], sides.ids[k]);
        if (both) out = 1;
        else in = 1;
    }
    free (sides.ids);
    free (sides.against);
    free (sides.parent);
    if (bad) {
        git_fatal_ambiguous (word);
        return -1;
    }
    return in && out;
}

static int
git_range_commit (git_context *ctx, const char *word)
{
    char id[41], commit[41];
    return git_resolve (ctx, word, id, NULL) == 0 &&
        bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) == 0;
}

static int
git_cmd_range_diff (git_context *ctx, WORD_LIST *args)
{
    static const char usage[] =
        "git range-diff [<options>] <old-base>..<old-tip> <new-base>..<new-tip>\n"
        "   or: git range-diff [<options>] <old-tip>...<new-tip>\n"
        "   or: git range-diff [<options>] <base> <old-tip> <new-tip>";
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    int n_words = 0, dashes = -1, only_paths = 0, took, notes = 1, dual = 0;
    const char *words[git_words (args) + 1], *value, *notes_ref = NULL;
    struct git_range_look look;
    struct git_range a = { NULL, 0 }, b = { NULL, 0 };
    memset (&look, 0, sizeof look);
    git_diff_format_init (&look.format);
    look.factor = 60;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (only_paths || *w != '-' || !w[1]) {
            words[n_words++] = w;
            continue;
        }
        value = !strncmp (w, "--creation-factor=", 18) ? w + 18 :
            !strcmp (w, "--creation-factor") && p->next ? (p = p->next)->word->word : NULL;
        if (value) {
            char *end;
            long factor = strtol (value, &end, 10);
            if (!*value || *end || factor > INT_MAX || factor < INT_MIN)
                return git_usage_error ("option `creation-factor' expects a numerical value");
            look.factor = (int) factor;
        } else if (!strcmp (w, "--")) {
            only_paths = 1;
            dashes = n_words;
        } else if (!strcmp (w, "--dual-color")) {
            look.plain_color = 0;
            dual = 1;
        }
        else if (!strcmp (w, "--no-dual-color")) {
            look.plain_color = 1;
            dual = 0;
        }
        else if (!strcmp (w, "--left-only")) look.left_only = 1;
        else if (!strcmp (w, "--right-only")) look.right_only = 1;
        else if (!strcmp (w, "--no-left-only")) look.left_only = 0;
        else if (!strcmp (w, "--no-right-only")) look.right_only = 0;
        else if (!strcmp (w, "--no-notes")) notes = 0;
        else if (!strcmp (w, "--notes")) notes = 1;
        else if (!strncmp (w, "--notes=", 8)) {
            notes = 1;
            notes_ref = w + 8;
        } else if ((took = git_diff_format_option (&look.format, w, p->next ? p->next->word->word : NULL))) {
            if (took < 0) return GIT_EXIT_USAGE;
            if (took == 2) p = p->next;
        } else return git_usage (usage);
    }
    struct git_diff_format *format = &look.format, inner;
    if (dual) format->color = 1;     /* asked for by name it is not left to the terminal */
    int bad = git_diff_format_done (format);
    if (!bad) bad = git_diff_format_settle (ctx, format);
    if (bad) return bad;
    if (format->word_diff || format->raw || format->name_status || format->numstat || format->summary ||
        format->dirstat || format->check || format->reverse || format->pickaxe || format->zero)
        return git_fatal ("only -p, -s, --stat, --shortstat and --name-only are supported here");
    if (!format->stat && !format->shortstat && !format->name_only && !format->no_patch) format->patch = 1;
    if (look.left_only && look.right_only) {
        fprintf (stderr, "error: options '--left-only' and '--right-only' cannot be used together\n");
        return 255;
    }

    /* What is asked for: a base and two ends, two ranges, or two ends. */
    const char *first = NULL, *second = NULL;
    char *made[2] = { NULL, NULL };
    int n_revs = 0, is;
    if (dashes == 3 || (dashes < 0 && n_words > 2 && git_range_commit (ctx, words[0]) &&
                        git_range_commit (ctx, words[1]) && git_range_commit (ctx, words[2]))) {
        for (int i = 0; i < 3; i++)
            if (!git_range_commit (ctx, words[i])) {
                fprintf (stderr, "fatal: not a revision: '%s'\n\n", words[i]);
                return git_usage (usage);
            }
        for (int i = 0; i < 2; i++)
            if (asprintf (&made[i], "%s..%s", words[0], words[i + 1]) < 0) made[i] = NULL;
        n_revs = 3;
    } else if (dashes == 2 || (dashes < 0 && n_words > 1)) {
        for (int i = 0; i < 2; i++) {
            if ((is = git_range_word (ctx, words[i])) < 0) return GIT_EXIT_FATAL;
            if (is) continue;
            if (dashes < 0) break;
            fprintf (stderr, "fatal: not a commit range: '%s'\n\n", words[i]);
            return git_usage (usage);
        }
        if (is) {
            first = words[0];
            second = words[1];
            n_revs = 2;
        }
    }
    if (!n_revs && (dashes == 1 || (dashes < 0 && n_words))) {
        const char *dots = strstr (words[0], "...");
        if (dots) {
            const char *left = dots == words[0] ? "HEAD" : words[0], *right = dots[3] ? dots + 3 : "HEAD";
            int len = dots == words[0] ? 4 : (int) (dots - words[0]);
            if (asprintf (&made[0], "%s..%.*s", right, len, left) < 0) made[0] = NULL;
            if (asprintf (&made[1], "%.*s..%s", len, left, right) < 0) made[1] = NULL;
            n_revs = 1;
        } else if (dashes == 1) {
            fprintf (stderr, "fatal: not a symmetric range: '%s'\n\n", words[0]);
            return git_usage (usage);
        }
    }
    if (!n_revs) {
        fprintf (stderr, "fatal: need two commit ranges\n\n");
        return git_usage (usage);
    }
    if (!first) {
        first = made[0];
        second = made[1];
    }
    if (!first || !second) return git_fatal ("out of memory");

    *git_notes_showing = '\0';
    if (notes) git_notes_ref (ctx, notes_ref, git_notes_showing, sizeof git_notes_showing);
    git_diff_format_init (&inner);
    git_diff_format_settle (ctx, &inner);
    inner.patch = inner.no_prefix = 1;
    inner.submodule = GIT_SUBMODULE_SHORT;
    int rc = git_range_list (ctx, &a, first, &inner, words + n_revs, n_words - n_revs);
    if (!rc) rc = git_range_list (ctx, &b, second, &inner, words + n_revs, n_words - n_revs);
    if (!rc) {
        rc = git_range_match (&a, &b, look.factor);
        if (!rc) rc = git_paint_start (ctx, "diff", format->color);
        if (!rc) rc = git_range_show (ctx, stdout, &look, &a, &b);
        if (rc < 0) fputs ("error: cannot compare the two ranges\n", stderr);
    }
    git_range_release (&a);
    git_range_release (&b);
    free (made[0]);
    free (made[1]);
    return rc ? 255 : 0;
}

#endif
