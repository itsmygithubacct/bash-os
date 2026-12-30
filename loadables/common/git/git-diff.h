/* SPDX-License-Identifier: MIT */
/* git-diff.h — the parts of `git diff` that go past two sides and a patch:
 * where copies are looked for, how the damage is spread over the folders, and
 * the diff of one file against several others at once, which is how a merge
 * and an unfinished one are shown. Only git.c includes this.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_COMMON_GIT_DIFF_H
#define BASH_OS_COMMON_GIT_DIFF_H

#include "regex-any.h"

/* ---- options ------------------------------------------------------------ */

/* The score behind -M, -C and their long forms, on git's scale: a percentage,
   a decimal number, or digits that stand behind a decimal point. -1 for
   anything else. */
static int
git_diff_score (const char *text)
{
    unsigned long number = 0, scale = 1;
    int dot = 0, percent = 0;
    if (!*text) return 0;
    for (; *text; text++) {
        if (*text == '.' && !dot) { dot = 1; scale = 1; }
        else if (*text == '%') {
            percent = 1;
            scale = dot ? scale * 100 : 100;
            text++;
            break;
        }
        else if (*text < '0' || *text > '9') return -1;
        else if (scale < 100000) {
            number = number * 10 + (unsigned long) (*text - '0');
            scale *= 10;
        }
    }
    if (*text) return -1;
    (void) percent;
    if (number >= scale) return BGIT_RENAME_MAX_SCORE;
    return (int) (BGIT_RENAME_MAX_SCORE * number / scale);
}

/* What stands behind --dirstat= or -X. */
static void
git_diff_dirstat_option (struct git_diff_format *format, const char *text)
{
    format->dirstat = 1;
    while (*text) {
        size_t len = strcspn (text, ",");
        const char *digits = text;
        if (len == 7 && !strncmp (text, "changes", len)) format->dirstat_by = 0;
        else if (len == 5 && !strncmp (text, "lines", len)) format->dirstat_by = 'l';
        else if (len == 5 && !strncmp (text, "files", len)) format->dirstat_by = 'f';
        else if (len == 10 && !strncmp (text, "cumulative", len))
            format->dirstat_cumulative = 1;
        else if (len == 13 && !strncmp (text, "noncumulative", len))
            format->dirstat_cumulative = 0;
        else {
            char *end;
            long whole = isdigit ((unsigned char) *text) ? strtol (digits, &end, 10)
                                                         : -1;
            int tenth = 0;
            if (whole >= 0 && *end == '.' && isdigit ((unsigned char) end[1])) {
                tenth = end[1] - '0';
                for (end++; isdigit ((unsigned char) *end); end++) ;
            }
            if (whole < 0 || end != text + len) {
                fflush (stdout);
                fprintf (stderr, "fatal: Failed to parse --dirstat/-X option "
                                 "parameter:\n  %s dirstat %s '%.*s'\n\n",
                         whole < 0 ? "Unknown" : "Failed to parse",
                         whole < 0 ? "parameter" : "cut-off percentage",
                         (int) len, text);
                exit (GIT_EXIT_FATAL);
            }
            format->dirstat_least = (int) (whole > 1000 ? 1000 : whole) * 10 + tenth;
        }
        text += len;
        if (*text) text++;
    }
}

/* Which kinds of line --ws-error-highlight marks, or -1. */
static int
git_diff_space_kinds (const char *text)
{
    int kinds = 0;
    while (*text) {
        size_t len = strcspn (text, ",");
        if (len == 4 && !strncmp (text, "none", len)) kinds = 0;
        else if (len == 7 && !strncmp (text, "default", len)) kinds = 1;
        else if (len == 3 && !strncmp (text, "all", len)) kinds = 7;
        else if (len == 3 && !strncmp (text, "new", len)) kinds |= 1;
        else if (len == 3 && !strncmp (text, "old", len)) kinds |= 2;
        else if (len == 7 && !strncmp (text, "context", len)) kinds |= 4;
        else return -1;
        text += len;
        if (*text) text++;
    }
    return kinds;
}

/* Take W if it is one of these: 0 when it is not, else how many words it
   took, like git_diff_format_option, which asks here last. */
static int
git_diff_more_option (struct git_diff_format *format, const char *w)
{
    int score;
    if (!strcmp (w, "--color")) format->color = 1;
    else if (!strcmp (w, "--no-color")) format->color = 0;
    else if (!strncmp (w, "--color=", 8)) {
        format->color = git_color_when (w + 8);
        if (format->color < 0 || !w[8] || (format->color == 2 && strcasecmp (w + 8, "auto")) ||
            (!format->color && strcasecmp (w + 8, "never"))) {
            fflush (stdout);
            fprintf (stderr, "error: option `color' expects \"always\", \"auto\", "
                             "or \"never\"\n");
            exit (GIT_EXIT_USAGE);
        }
    }
    else if (!strcmp (w, "-a") || !strcmp (w, "--text")) format->text = 1;
    else if (!strcmp (w, "--binary")) format->patch = format->binary = 1;
    else if (!strcmp (w, "--patch-with-stat")) format->patch = format->stat = 1;
    else if (!strcmp (w, "--patch-with-raw")) format->patch = format->raw = 1;
    else if (!strcmp (w, "--compact-summary"))
        format->stat = format->stat_layout.compact = 1;
    else if (!strcmp (w, "--no-compact-summary")) format->stat_layout.compact = 0;
    else if (!strcmp (w, "-X") || !strcmp (w, "--dirstat")) format->dirstat = 1;
    else if (!strncmp (w, "-X", 2)) git_diff_dirstat_option (format, w + 2);
    else if (!strncmp (w, "--dirstat=", 10))
        git_diff_dirstat_option (format, w + 10);
    else if (!strcmp (w, "--cumulative")) {
        format->dirstat = format->dirstat_cumulative = 1;
    }
    else if (!strcmp (w, "--dirstat-by-file") ||
             !strncmp (w, "--dirstat-by-file=", 18)) {
        format->dirstat = 1;
        format->dirstat_by = 'f';
        if (w[17]) git_diff_dirstat_option (format, w + 18);
    }
    else if (!strcmp (w, "--color-words") || !strncmp (w, "--color-words=", 14)) {
        format->color = 1;
        format->word_diff = 3;
        if (w[13]) format->word_regex = w + 14;
    }
    else if (!strncmp (w, "--word-diff-regex=", 18)) {
        format->word_regex = w + 18;
        if (!format->word_diff) format->word_diff = 1;
    }
    else if (!strncmp (w, "-M", 2) || !strncmp (w, "--find-renames=", 15)) {
        if ((score = git_diff_score (w + (w[1] == 'M' ? 2 : 15))) < 0) return 0;
        format->renames_set = 1;
        format->no_renames = 0;
        if (format->copies == 1) format->copies = 0;
        format->least_alike = score;
    }
    else if (!strncmp (w, "-C", 2) || !strcmp (w, "--find-copies") ||
             !strncmp (w, "--find-copies=", 14)) {
        score = git_diff_score (w[1] == 'C' ? w + 2 : w[13] ? w + 14 : "");
        if (score < 0) return 0;
        format->renames_set = 1;
        format->no_renames = 0;
        format->copies = format->copies ? 2 : 1;
        format->least_alike = score;
    }
    else if (!strcmp (w, "--find-copies-harder")) {
        format->renames_set = 1;
        format->no_renames = 0;
        format->copies = 2;
    }
    else if (!strcmp (w, "-D") || !strcmp (w, "--irreversible-delete"))
        format->headers_only = 1;
    else if (!strncmp (w, "--ws-error-highlight=", 21)) {
        format->show_space = git_diff_space_kinds (w + 21);
        format->show_space_set = 1;
        if (format->show_space < 0) {
            fflush (stdout);
            fprintf (stderr, "error: unknown value after ws-error-highlight=%s\n",
                     w + 21);
            exit (GIT_EXIT_USAGE);
        }
    }
    else if (!strncmp (w, "--src-prefix=", 13)) format->prefix_old = w + 13;
    else if (!strncmp (w, "--dst-prefix=", 13)) format->prefix_new = w + 13;
    else if (!strcmp (w, "--default-prefix")) {
        format->no_prefix = 0;
        format->prefix_old = "a/";
        format->prefix_new = "b/";
    }
    else if (!strncmp (w, "--line-prefix=", 14)) format->line_prefix = w + 14;
    else if (!strcmp (w, "--indent-heuristic")) format->no_indent = 0;
    else if (!strcmp (w, "--no-indent-heuristic")) format->no_indent = 1;
    /* A merge, and a file whose merge was not finished: against all sides at
       once, whole or only where it is like none of them. */
    else if (!strcmp (w, "-c") || !strcmp (w, "--cc")) {
        format->merges = w[1] == 'c' ? GIT_MERGES_COMBINED : GIT_MERGES_DENSE;
        format->merges_patch = 1;
    }
    else if (!strcmp (w, "--dd")) {
        format->merges = GIT_MERGES_FIRST;
        format->merges_patch = 1;
    }
    else if (!strcmp (w, "--no-diff-merges")) format->merges = GIT_MERGES_OFF;
    else if (!strncmp (w, "--diff-merges=", 14)) {
        static const struct { const char *name; int merges; } ways[] = {
            { "off", GIT_MERGES_OFF }, { "none", GIT_MERGES_OFF },
            { "on", GIT_MERGES_EACH }, { "m", GIT_MERGES_EACH },
            { "separate", GIT_MERGES_EACH }, { "1", GIT_MERGES_FIRST },
            { "first-parent", GIT_MERGES_FIRST },
            { "c", GIT_MERGES_COMBINED }, { "combined", GIT_MERGES_COMBINED },
            { "cc", GIT_MERGES_DENSE }, { "dense-combined", GIT_MERGES_DENSE }
        };
        size_t i = 0;
        while (i < sizeof ways / sizeof *ways && strcmp (w + 14, ways[i].name)) i++;
        if (i == sizeof ways / sizeof *ways)
            exit (git_fatal ("invalid value for '--diff-merges': '%s'", w + 14));
        format->merges = ways[i].merges;
        format->merges_patch = 0;
        format->merges_only = format->merges != GIT_MERGES_OFF;
    }
    else if (!strncmp (w, "--ignore-submodules", 19) && (!w[19] || w[19] == '='))
        format->no_submodules = !w[19] || !strcmp (w + 20, "all");
    /* Already how this build behaves. */
    else if (!strcmp (w, "--submodule") || !strncmp (w, "--submodule=", 12)) {
        format->submodule = w[11] ? git_submodule_form_named (w + 12) : GIT_SUBMODULE_LOG;
        if (!format->submodule) {
            fflush (stdout);
            fprintf (stderr, "error: failed to parse --submodule option parameter: '%s'\n",
                     w + 12);
            exit (GIT_EXIT_USAGE);
        }
    }
    else if (!strcmp (w, "--ita-visible-in-index")) format->ita_visible = 1;
    else if (!strcmp (w, "--ita-invisible-in-index")) format->ita_visible = 0;
    else if (!strncmp (w, "--output=", 9)) git_diff_output (w + 9);
    else return 0;
    return 1;
}

/* The number KEY, in small letters, is set to has to be one. */
static int
git_setting_number (git_context *ctx, const char *key)
{
    int number, bad;
    const char *value = bgit_config_get (&ctx->cfg, key);
    if (!value || !(bad = bgit_config_number (value, &number))) return 0;
    return git_fatal ("bad numeric config value '%s' for '%s': %s", value, key,
                      bad == 1 ? "invalid unit" : "out of range");
}

/* Say what a search for renames has left out, once the changes are shown. */
static void
git_renames_cut (FILE *out, const char *key)
{
    if (!bgit_rename_cut.needed) return;
    fflush (stdout);
    fprintf (out, bgit_rename_cut.changed_only
             ? "warning: only found copies from modified paths due to too many files.\n"
             : "warning: exhaustive rename detection was skipped due to too many files.\n");
    fprintf (out, "warning: you may want to set your %s variable to at least %d and retry "
                     "the command.\n", key, bgit_rename_cut.needed);
    memset (&bgit_rename_cut, 0, sizeof bgit_rename_cut);
}

/* What the settings say where no option did, once they can be read, and the
   colours. Returns 0, or a status. */
static int
git_diff_format_settle (git_context *ctx, struct git_diff_format *format)
{
    const char *value;
    int bad = git_paint_start (ctx, "diff", format->color);
    if (!bad) bad = git_setting_number (ctx, "diff.renamelimit");
    if (bad) return bad;
    if (!format->renames_set &&
        (value = bgit_config_get (&ctx->cfg, "diff.renames"))) {
        int yes = git_option_bool (value, strlen (value));
        if (!strcasecmp (value, "copies") || !strcasecmp (value, "copy"))
            format->copies = 1;
        else format->no_renames = !yes;
    }
    if (!format->submodule && (value = bgit_config_get (&ctx->cfg, "diff.submodule")) &&
        !(format->submodule = git_submodule_form_named (value))) {
        fflush (stdout);
        fprintf (stderr, "warning: Unknown value for 'diff.submodule' config variable: "
                         "'%s'\n", value);
    }
    if (!format->context_set &&
        (value = bgit_config_get (&ctx->cfg, "diff.context")) &&
        git_all_digits (value))
        format->context = atoi (value);
    if ((bad = git_diff_order_settle (ctx, format))) return bad;
    if (!format->show_space_set &&
        (value = bgit_config_get (&ctx->cfg, "diff.wsErrorHighlight"))) {
        int kinds = git_diff_space_kinds (value);
        if (kinds >= 0) format->show_space = kinds;
    }
    if (!format->word_regex)
        format->word_usual = bgit_config_get (&ctx->cfg, "diff.wordRegex");
    if (!format->prefix_old && !format->prefix_new && !format->no_prefix) {
        value = bgit_config_get (&ctx->cfg, "diff.noprefix");
        if (value && git_option_bool (value, strlen (value)) == 1)
            format->no_prefix = 1;
        else {
            format->prefix_old = bgit_config_get (&ctx->cfg, "diff.srcPrefix");
            format->prefix_new = bgit_config_get (&ctx->cfg, "diff.dstPrefix");
        }
    }
    if (format->dirstat && !format->dirstat_by && format->dirstat_least == 30 &&
        !format->dirstat_cumulative &&
        (value = bgit_config_get (&ctx->cfg, "diff.dirstat")))
        git_diff_dirstat_option (format, value);
    return 0;
}

/* The colours of a patch, from the table all colours come from. */
static const bgit_patch_paint *
git_diff_paint (const struct git_diff_format *format)
{
    static bgit_patch_paint paint;
    if (!git_painting) return NULL;
    paint.meta = git_paint (PAINT_META);
    paint.frag = git_paint (PAINT_FRAG);
    paint.func = git_paint (PAINT_FUNC);
    paint.old = git_paint (PAINT_OLD);
    paint.fresh = git_paint (PAINT_NEW);
    paint.context = git_paint (PAINT_CONTEXT);
    paint.space = git_paint (PAINT_SPACE);
    paint.show_space = format->show_space;
    for (int i = 0; i < 8; i++) paint.moved[i / 4][i % 4] = git_paint (PAINT_MOVED + i);
    return &paint;
}

/* ---- copies -------------------------------------------------------------- */

/* The old side of the comparison being made, whole, for a search that also
   looks at the files nothing happened to. */
static bgit_diff_entry *git_whole_old;
static size_t git_n_whole_old;

static void
git_whole_old_forget (void)
{
    bgit_diff_free (git_whole_old, git_n_whole_old);
    git_whole_old = NULL;
    git_n_whole_old = 0;
}

static void
git_whole_old_add (const bgit_index_entry *entries, size_t n)
{
    git_whole_old_forget ();
    git_whole_old = xmalloc ((n + 1) * sizeof *git_whole_old);
    memset (git_whole_old, 0, (n + 1) * sizeof *git_whole_old);
    for (size_t i = 0; i < n; i++) {
        if ((entries[i].flags >> 12) & 3) continue;
        bgit_diff_entry *entry = &git_whole_old[git_n_whole_old];
        entry->path = strdup (entries[i].path);
        if (!entry->path) return;
        entry->old_mode = entries[i].mode;
        bgit_sha_to_hex (entries[i].sha, entry->old_sha);
        git_n_whole_old++;
    }
}

static void
git_whole_old_tree (git_context *ctx, const struct git_diff_format *format,
                    const char *tree)
{
    bgit_index_entry *files = NULL;
    size_t n = 0;
    git_whole_old_forget ();
    if (format->copies < 2 || format->reverse || !tree || !*tree) return;
    if (bgit_read_tree (&ctx->odb, tree, &files, &n) == 0)
        git_whole_old_add (files, n);
    bgit_index_free_entries (files, n);
}

static int
git_find_moves (git_context *ctx, const struct git_diff_format *format,
                bgit_diff_entry **entries, size_t *n, int from_worktree)
{
    bgit_rename_options how;
    memset (&how, 0, sizeof how);
    how.minimum = format->least_alike;
    how.copies = format->copies != 0;
    how.no_moves = format->no_renames;
    how.breaks = format->breaks;
    how.break_at = format->break_at;
    how.break_stays = format->break_stays;
    how.gone_in_worktree = from_worktree && format->reverse;
    how.limit = format->rename_limit > 0 ? format->rename_limit : -1;
    if (!format->rename_limit_set) how.limit = bgit_rename_limit (&ctx->cfg, "diff.renamelimit");
    bgit_diff_entry *others = NULL;
    if (format->copies > 1 && git_n_whole_old) {
        /* Those that are changed stand in the list themselves; both are
           sorted by their paths, but renames are not in yet. */
        others = xmalloc (git_n_whole_old * sizeof *others);
        size_t at = 0;
        for (size_t i = 0; i < git_n_whole_old; i++) {
            while (at < *n && strcmp ((*entries)[at].path, git_whole_old[i].path) < 0)
                at++;
            if (at < *n && !strcmp ((*entries)[at].path, git_whole_old[i].path))
                continue;
            others[how.n_others++] = git_whole_old[i];
        }
        how.others = others;
    }
    int rc = bgit_detect_moves (&ctx->odb, from_worktree ? &ctx->repo : NULL, &how,
                                entries, n);
    free (others);
    return rc;
}

/* -R shows the change as it would be to undo: the sides change places. */
static void
git_diff_turn (bgit_diff_entry *entries, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        bgit_diff_entry was = entries[i];
        if (was.status == 'U') continue;
        memcpy (entries[i].old_sha, was.new_sha, 41);
        memcpy (entries[i].new_sha, was.old_sha, 41);
        entries[i].old_mode = was.new_mode;
        entries[i].new_mode = was.old_mode;
        entries[i].status = was.status == 'A' ? 'D' : was.status == 'D' ? 'A'
                                                                       : was.status;
    }
}

/* ---- dirstat ------------------------------------------------------------- */

struct git_damaged { const char *path; unsigned long damage; };

static int
git_damaged_cmp (const void *a, const void *b)
{
    return strcmp (((const struct git_damaged *) a)->path,
                   ((const struct git_damaged *) b)->path);
}

struct git_dirstat {
    FILE *out;
    const char *prefix;
    const struct git_diff_format *format;
    const struct git_damaged *files;
    size_t n, at;
    unsigned long all;
};

/* Everything under the first LEN bytes of the path the walk stands at. What
   it comes to is said here, and handed up unless it has been said. */
static unsigned long
git_dirstat_folder (struct git_dirstat *walk, size_t len)
{
    const char *base = walk->files[walk->at].path;
    unsigned long sum = 0;
    int single = 0, folders = 0;
    while (walk->at < walk->n &&
           !strncmp (walk->files[walk->at].path, base, len)) {
        const char *slash = strchr (walk->files[walk->at].path + len, '/');
        if (slash) {
            sum += git_dirstat_folder (walk, (size_t) (slash + 1 -
                                                       walk->files[walk->at].path));
            folders++;
        } else {
            sum += walk->files[walk->at++].damage;
            single = 1;
        }
    }
    /* The top has no name, and where all is from one folder further down,
       that one has said so. */
    if (!len || (!single && folders == 1) || !sum) return sum;
    int share = (int) (sum * 1000 / walk->all);
    if (share < walk->format->dirstat_least) return sum;
    fprintf (walk->out, "%s%4d.%01d%% %.*s\n", walk->prefix, share / 10, share % 10,
             (int) len, base);
    return walk->format->dirstat_cumulative ? sum : 0;
}

static int
git_dirstat_show (git_context *ctx, FILE *out, const struct git_diff_format *format,
                  const bgit_diff_entry *entries, size_t n,
                  const bgit_patch_options *options)
{
    struct git_damaged *files = xmalloc ((n + 1) * sizeof *files);
    size_t n_files = 0, n_staged = 0;
    unsigned long all = 0;
    int from_worktree = options->new_from_worktree || options->old_from_worktree;
    bgit_index_entry *staged = NULL;
    if (from_worktree && git_index_load (ctx, &staged, &n_staged) < 0) {
        free (files);
        return -1;
    }
    if (format->dirstat_by == 'l') {
        bgit_diffstat_entry *counted = NULL;
        size_t n_counted = 0;
        if (bgit_diffstat (&ctx->odb, &ctx->repo, entries, n, options, &counted,
                           &n_counted) < 0) {
            free (files);
            return -1;
        }
        for (size_t i = 0; i < n_counted; i++) {
            unsigned long lines = counted[i].added + counted[i].removed;
            /* Of what has no lines, so many bytes stand for one. */
            if (counted[i].binary) lines = (lines + 63) / 64;
            files[n_files].path = counted[i].entry->path;
            all += files[n_files++].damage = lines;
        }
        free (counted);
    } else for (size_t i = 0; i < n; i++) {
        unsigned long damage = 0;
        /* A file that is not merged counts whole. */
        if (entries[i].status == 'U') {
            char *data = NULL;
            size_t len = 0;
            if (!entries[i].new_mode ||
                bgit_read_worktree_file (&ctx->repo, entries[i].path, &data, &len) < 0)
                continue;
            damage = format->dirstat_by == 'f' ? 1 : len;
            free (data);
        } else if (entries[i].status == 'A' || entries[i].status == 'D' ||
                   strcmp (entries[i].old_sha, entries[i].new_sha) ||
                   /* That it is the same is not known without the index. */
                   (from_worktree && !git_diff_id_known (staged, n_staged, &entries[i],
                                                         format->reverse))) {
            char *side[2] = { NULL, NULL };
            size_t len[2] = { 0, 0 };
            if (format->dirstat_by != 'f') {
                for (int k = 0; k < 2; k++)
                    if (bgit_patch_content (&ctx->odb, &ctx->repo, &entries[i], k,
                                            options, &side[k], &len[k]) < 0) {
                        free (side[0]);
                        free (files);
                        return -1;
                    }
                /* What is new counts whole, carriage returns too. */
                damage = entries[i].status == 'A' ? len[1]
                         : bgit_damage (side[0], len[0], side[1], len[1]);
                free (side[0]);
                free (side[1]);
            }
            if (!damage) damage = 1;
        }
        files[n_files].path = entries[i].path;
        all += files[n_files++].damage = damage;
    }
    /* Under --relative the folders are those below it. */
    size_t under = bgit_relative_to ? strlen (bgit_relative_to) : 0;
    for (size_t i = 0; under && i < n_files; i++)
        if (!strncmp (files[i].path, bgit_relative_to, under)) files[i].path += under;
    if (all) {
        if (n_files > 1) qsort (files, n_files, sizeof *files, git_damaged_cmp);
        struct git_dirstat walk = { out, options->line_prefix, format, files,
                                    n_files, 0, all };
        git_dirstat_folder (&walk, 0);
    }
    free (files);
    bgit_index_free_entries (staged, n_staged);
    return 0;
}

/* ---- one file against several -------------------------------------------- */

/* An id shortened, or as many zeros for one there is none of. */
static void
git_zero_abbrev (git_context *ctx, const char *sha, int digits, char out[41])
{
    if (digits < 0) digits = bgit_odb_abbrev_auto (&ctx->odb);
    if (*sha) git_abbrev (ctx, sha, digits, out, 41);
    else snprintf (out, 41, "%.*s", digits,
                   "0000000000000000000000000000000000000000");
}

/* A file as a merge left it, and what it was in each parent. */
struct git_combined {
    const char *path;
    uint32_t mode;                     /* 0 where it is gone */
    char sha[41];                      /* empty for one not written down */
    int from_worktree;
    int n;
    struct git_combined_side {
        uint32_t mode;
        char sha[41];
        char status;
    } *was;                            /* one for each parent */
};

static struct git_combined_side *
git_combined_sides (int n)
{
    struct git_combined_side *sides = xmalloc ((size_t) n * sizeof *sides);
    memset (sides, 0, (size_t) n * sizeof *sides);
    return sides;
}

/* A line some of the parents had and the result has not, waiting in front of
   the line of the result it stood before. */
struct git_lost {
    const char *line;
    size_t len;
    uint64_t from;                     /* a bit for each parent */
};

struct git_lost_list { struct git_lost *lines; size_t n; };

static int
git_lost_same (const struct git_lost *a, const struct git_lost *b, int ignore_ws)
{
    if (!ignore_ws) return a->len == b->len && !memcmp (a->line, b->line, a->len);
    size_t i = 0, k = 0, end_a = a->len, end_b = b->len;
    if (ignore_ws & ~BGIT_XDIFF_IGNORE_CR_AT_EOL) {
        while (end_a && isspace ((unsigned char) a->line[end_a - 1])) end_a--;
        while (end_b && isspace ((unsigned char) b->line[end_b - 1])) end_b--;
    } else {
        if (end_a && a->line[end_a - 1] == '\r') end_a--;
        if (end_b && b->line[end_b - 1] == '\r') end_b--;
    }
    while (i < end_a || k < end_b) {
        int space_a = i < end_a && isspace ((unsigned char) a->line[i]);
        int space_b = k < end_b && isspace ((unsigned char) b->line[k]);
        if ((space_a || space_b) && (ignore_ws & BGIT_XDIFF_IGNORE_WS)) {
            while (i < end_a && isspace ((unsigned char) a->line[i])) i++;
            while (k < end_b && isspace ((unsigned char) b->line[k])) k++;
            if (i == end_a && k == end_b) return 1;
        } else if (space_a && space_b && (ignore_ws & BGIT_XDIFF_IGNORE_WS_CHANGE)) {
            while (i < end_a && isspace ((unsigned char) a->line[i])) i++;
            while (k < end_b && isspace ((unsigned char) b->line[k])) k++;
            continue;
        }
        if (i >= end_a || k >= end_b || a->line[i++] != b->line[k++]) return 0;
    }
    return 1;
}

/* Add what another parent lost at the same place. Lines both lost, in the
   same order, are said once: the longest such run of them is looked for. */
static void
git_lost_join (struct git_lost_list *list, const struct git_lost *more, size_t n,
               int ignore_ws)
{
    size_t have = list->n;
    struct git_lost *joined = xmalloc ((have + n + 1) * sizeof *joined);
    unsigned *best = have && n ? calloc ((have + 1) * (n + 1), sizeof *best) : NULL;
    size_t i = have, k = n, at = have + n;
#define BEST(a, b) best[(a) * (n + 1) + (b)]
    if (best)
        for (size_t a = 1; a <= have; a++)
            for (size_t b = 1; b <= n; b++)
                BEST (a, b) = git_lost_same (&list->lines[a - 1], &more[b - 1],
                                             ignore_ws)
                              ? BEST (a - 1, b - 1) + 1
                              : BEST (a, b - 1) >= BEST (a - 1, b)
                              ? BEST (a, b - 1) : BEST (a - 1, b);
    while (i || k) {
        if (best && i && k && git_lost_same (&list->lines[i - 1], &more[k - 1],
                                             ignore_ws)) {
            joined[--at] = list->lines[--i];
            joined[at].from |= more[--k].from;
        } else if (!i || (k && (!best || BEST (i, k - 1) >= BEST (i - 1, k))))
            joined[--at] = more[--k];
        else joined[--at] = list->lines[--i];
    }
#undef BEST
    free (best);
    free (list->lines);
    list->n = have + n - at;
    memmove (joined, joined + at, list->n * sizeof *joined);
    list->lines = joined;
}

/* The parts of the result to show. Line N_LINES stands for its end, where
   lines can be lost too. */
struct git_combined_view {
    size_t n_lines;
    uint64_t *fresh;                   /* the parents that lack the line */
    struct git_lost_list *lost;
    char *change, *shown, *quiet;      /* quiet: what was lost there is not said */
};

/* Where the run of changes that begins at FROM ends: at the first line none
   is at, one sooner when only something lost before it marked the last. */
static size_t
git_combined_end (const struct git_combined_view *view, size_t from, size_t *real)
{
    size_t end = from;
    while (end <= view->n_lines && view->change[end]) end++;
    *real = end > from && !view->fresh[end - 1] ? end - 1 : end;
    return end;
}

static int
git_combined_choose (struct git_combined_view *view, int n_parents, size_t context,
                     int dense)
{
    size_t stop = view->n_lines + 1;
    uint64_t all = n_parents >= 64 ? ~(uint64_t) 0 : ((uint64_t) 1 << n_parents) - 1;
    int any = 0;
    for (size_t i = 0; i < stop; i++)
        view->change[i] = view->fresh[i] || view->lost[i].n;
    /* A group of changes that all are to the same parents, and not to all of
       them, only says that another parent was taken as it is. */
    for (size_t i = 0; dense && i < stop;) {
        if (!view->change[i]) { i++; continue; }
        size_t end = i, real;
        for (;;) {
            size_t next;
            end = git_combined_end (view, end, &real);
            for (next = end; next < stop && next < real + context &&
                             !view->change[next]; next++) ;
            if (next >= stop || next >= real + context) break;
            end = next;
        }
        uint64_t seen = 0;
        int differ = 0;
        for (size_t k = i; k < end; k++) {
            if (view->fresh[k]) {
                if (seen && seen != view->fresh[k]) differ = 1;
                seen = view->fresh[k];
            }
            for (size_t l = 0; l < view->lost[k].n; l++) {
                if (seen && seen != view->lost[k].lines[l].from) differ = 1;
                seen = view->lost[k].lines[l].from;
            }
        }
        if (!differ && seen != all) memset (view->change + i, 0, end - i);
        i = end;
    }
    for (size_t i = 0; i < stop;) {
        if (!view->change[i]) { i++; continue; }
        any = 1;
        size_t from = i > context ? i - context : 0, real, next;
        for (size_t k = from; k < i; k++) {
            if (!view->shown[k]) view->quiet[k] = 1;
            view->shown[k] = 1;
        }
        size_t end = git_combined_end (view, i, &real);
        memset (view->shown + i, 1, end - i);
        for (next = end; next < stop && next < real + context; next++) {
            if (view->change[next]) break;
            view->shown[next] = 1;
        }
        i = next > end ? next : end;
    }
    return any;
}

static void
git_combined_range (FILE *out, const struct git_combined_view *view, int parent,
                    size_t from, size_t to, size_t less)
{
    uint64_t bit = (uint64_t) 1 << parent;
    size_t start = 1, count = 0;
    for (size_t i = 0; i < to; i++) {
        size_t here = i < view->n_lines && !(view->fresh[i] & bit);
        for (size_t l = 0; l < view->lost[i].n; l++)
            here += (view->lost[i].lines[l].from & bit) != 0;
        if (i < from) start += here;
        else count += here;
    }
    fprintf (out, " -%zu,%zu", start, count - less);
}

static void
git_combined_hunks (FILE *out, const struct git_combined *file,
                    const struct git_combined_view *view, const bgit_xdiff_file *result,
                    const bgit_patch_options *options)
{
    const bgit_patch_paint *paint = options->paint;
    const char *plain = paint ? BGIT_PAINT_END : "";
    size_t stop = view->n_lines + 1;
    for (size_t at = 0; at < stop;) {
        long title = -1;
        for (; at < stop && !view->shown[at]; at++)
            if (at < view->n_lines && result->lengths[at] &&
                (isalpha ((unsigned char) result->lines[at][0]) ||
                 result->lines[at][0] == '_' || result->lines[at][0] == '$'))
                title = (long) at;
        if (at >= stop) break;
        size_t end = at;
        while (end < stop && view->shown[end]) end++;
        /* With no context asked for, a line that is there only to have the
           lost ones before it is not counted. */
        size_t count = end - at - (end == stop), less = 0;
        if (!options->context)
            for (size_t i = at; i < end && i < view->n_lines; i++)
                less += !view->fresh[i];
        fprintf (out, "%s%s", options->line_prefix, paint ? paint->frag : "");
        for (int i = 0; i <= file->n; i++) fputc ('@', out);
        for (int i = 0; i < file->n; i++)
            git_combined_range (out, view, i, at, end, less);
        fprintf (out, " +%zu,%zu ", at + 1, count - less);
        for (int i = 0; i <= file->n; i++) fputc ('@', out);
        size_t len = title < 0 ? 0 : result->lengths[title];
        if (len > 40) len = 40;
        while (len && isspace ((unsigned char) result->lines[title][len - 1])) len--;
        /* git stops one short of the last character it found. */
        if (len > 1) {
            fprintf (out, "%s%s %s%s", plain, paint ? paint->context : "", plain,
                     paint ? paint->func : "");
            fwrite (result->lines[title], 1, len - 1, out);
        }
        fprintf (out, "%s\n", plain);
        for (; at < end; at++) {
            for (size_t l = 0; !view->quiet[at] && l < view->lost[at].n; l++) {
                const struct git_lost *lost = &view->lost[at].lines[l];
                fprintf (out, "%s%s", options->line_prefix, paint ? paint->old : "");
                for (int i = 0; i < file->n; i++)
                    fputc (lost->from >> i & 1 ? '-' : ' ', out);
                fwrite (lost->line, 1, lost->len, out);
                fprintf (out, "%s\n", plain);
            }
            if (at == view->n_lines) continue;
            if (!view->fresh[at] && !options->context) continue;
            fprintf (out, "%s%s", options->line_prefix, !paint ? ""
                     : view->fresh[at] ? paint->fresh : paint->context);
            for (int i = 0; i < file->n; i++)
                fputc (view->fresh[at] >> i & 1 ? '+' : ' ', out);
            fwrite (result->lines[at], 1, result->lengths[at], out);
            fprintf (out, "%s\n", plain);
        }
    }
}

static void
git_combined_meta (FILE *out, const bgit_patch_options *options, const char *format,
                   ...)
{
    va_list args;
    fprintf (out, "%s%s", options->line_prefix,
             options->paint ? options->paint->meta : "");
    va_start (args, format);
    vfprintf (out, format, args);
    va_end (args);
    fprintf (out, "%s\n", options->paint ? BGIT_PAINT_END : "");
}

static void
git_combined_header (git_context *ctx, FILE *out, const struct git_combined *file,
                     const bgit_patch_options *options, int dense, int mode_differs,
                     int named)
{
    char quoted[8320], ids[BGIT_MAX_PARENTS * 42 + 64], id[41];
    size_t at = 0;
    int added = file->mode != 0;
    git_combined_meta (out, options, "diff --%s %s", dense ? "cc" : "combined",
                       bgit_quote_path (file->path, quoted, sizeof quoted));
    for (int i = 0; i < file->n; i++) {
        added = added && file->was[i].status == 'A';
        git_zero_abbrev (ctx, file->was[i].sha, options->abbrev, id);
        at += (size_t) snprintf (ids + at, sizeof ids - at, "%s%s", i ? "," : "", id);
    }
    git_zero_abbrev (ctx, file->sha, options->abbrev, id);
    git_combined_meta (out, options, "index %s..%s", ids, id);
    if (mode_differs && added)
        git_combined_meta (out, options, "new file mode %06o", file->mode);
    else if (mode_differs) {
        at = 0;
        for (int i = 0; i < file->n; i++)
            at += (size_t) snprintf (ids + at, sizeof ids - at, "%s%06o",
                                     i ? "," : "", file->was[i].mode);
        if (file->mode) snprintf (ids + at, sizeof ids - at, "..%06o", file->mode);
        /* git leaves this one line without the colour it ends. */
        if (!file->mode) git_combined_meta (out, options, "deleted file mode %s", ids);
        else fprintf (out, "%smode %s%s\n", options->line_prefix, ids,
                      options->paint ? BGIT_PAINT_END : "");
    }
    if (!named) return;
    git_combined_meta (out, options, "--- %s", added ? "/dev/null"
                       : bgit_quote_two (options->prefix_old, file->path, quoted,
                                         sizeof quoted));
    git_combined_meta (out, options, "+++ %s", !file->mode ? "/dev/null"
                       : bgit_quote_two (options->prefix_new, file->path, quoted,
                                         sizeof quoted));
}

/* What one side of the file holds. */
static int
git_combined_read (git_context *ctx, const struct git_combined *file, int side,
                   const bgit_patch_options *asked, const struct bgit_diff_rule *rule,
                   char **data, size_t *len, bgit_xdiff_file *lines)
{
    bgit_patch_options options;
    bgit_diff_entry entry;
    bgit_patch_options_init (&options);
    memset (&entry, 0, sizeof entry);
    entry.path = (char *) file->path;
    entry.new_mode = side < 0 ? file->mode : file->was[side].mode;
    entry.status = entry.new_mode ? 'M' : 'D';
    memcpy (entry.new_sha, side < 0 ? file->sha : file->was[side].sha, 41);
    options.new_from_worktree = side < 0 && file->from_worktree;
    if (bgit_patch_content (&ctx->odb, &ctx->repo, &entry, 1, &options, data, len) < 0)
        return -1;
    bgit_diff_side one = { file->path, entry.new_sha, entry.new_mode,
                           options.new_from_worktree };
    options.textconv = asked->textconv;
    /* -a counts for a patch against one version only, as with Git; for this
       one the attribute diff makes text of a binary file. */
    int text = bgit_patch_as_text (&options, rule, &one, data, len);
    return text < 0 ? -1 : bgit_patch_load (lines, *data, *len, &options, rule, text);
}

/* One file of a merge as a patch against all its parents. */
static int
git_combined_patch (git_context *ctx, FILE *out, const struct git_combined *file,
                    const bgit_patch_options *options, int dense)
{
    char *data = NULL, *was[BGIT_MAX_PARENTS] = { NULL };
    size_t len = 0, was_len = 0;
    bgit_xdiff_file result, parent[BGIT_MAX_PARENTS];
    struct git_combined_view view;
    int binary = 0, mode_differs = 0, status = 0, n = 0;
    memset (&view, 0, sizeof view);
    struct bgit_diff_rule rule;
    bgit_diff_rule_of (file->path, file->mode ? file->mode : file->was[0].mode, &rule);
    if (git_combined_read (ctx, file, -1, options, &rule, &data, &len, &result) < 0) {
        free (data);
        return -1;
    }
    binary = result.binary;
    for (; n < file->n; n++) {
        if (git_combined_read (ctx, file, n, options, &rule, &was[n], &was_len,
                               &parent[n]) < 0) {
            free (was[n]);
            status = -1;
            goto done;
        }
        binary |= parent[n].binary;
        mode_differs |= file->was[n].mode != file->mode;
    }
    if (binary) {
        git_combined_header (ctx, out, file, options, dense, mode_differs, 0);
        fprintf (out, "%sBinary files differ\n", options->line_prefix);
        goto done;
    }
    size_t stop = result.n + 1;
    view.n_lines = result.n;
    view.fresh = calloc (stop, sizeof *view.fresh);
    view.lost = calloc (stop, sizeof *view.lost);
    view.change = calloc (stop, 1);
    view.shown = calloc (stop, 1);
    view.quiet = calloc (stop, 1);
    if (!view.fresh || !view.lost || !view.change || !view.shown || !view.quiet) {
        status = -1;
        goto done;
    }
    int flags = options->ignore_ws | BGIT_XDIFF_TRIM_TAIL |
                (options->no_indent ? 0 : BGIT_XDIFF_INDENT_HEURISTIC) |
                (options->algorithm == BGIT_DIFF_ALGORITHM_MINIMAL ? BGIT_XDIFF_MINIMAL
                 : options->algorithm == BGIT_DIFF_ALGORITHM_PATIENCE
                 ? BGIT_XDIFF_PATIENCE
                 : options->algorithm == BGIT_DIFF_ALGORITHM_HISTOGRAM
                 ? BGIT_XDIFF_HISTOGRAM : 0);
    for (int p = 0; p < file->n; p++) {
        bgit_xdiff_result lines;
        bgit_xdiff_change *runs = NULL;
        size_t n_runs = 0;
        uint64_t bit = (uint64_t) 1 << p;
        if (bgit_xdiff_opts (&parent[p], &result, 0, flags, &lines) < 0) {
            status = -1;
            goto done;
        }
        if (bgit_xdiff_changes (&lines, parent[p].n, result.n, &runs, &n_runs) < 0)
            status = -1;
        for (size_t r = 0; r < n_runs; r++) {
            for (size_t i = 0; i < runs[r].new_count; i++)
                view.fresh[runs[r].new_start + i] |= bit;
            if (!runs[r].old_count) continue;
            struct git_lost *gone = xmalloc (runs[r].old_count * sizeof *gone);
            for (size_t i = 0; i < runs[r].old_count; i++) {
                gone[i].line = parent[p].lines[runs[r].old_start + i];
                gone[i].len = parent[p].lengths[runs[r].old_start + i];
                gone[i].from = bit;
            }
            git_lost_join (&view.lost[runs[r].new_start], gone, runs[r].old_count,
                           options->ignore_ws);
            free (gone);
        }
        free (runs);
        bgit_xdiff_result_release (&lines);
        if (status) goto done;
    }
    int any = git_combined_choose (&view, file->n, (size_t) options->context, dense);
    if (any || mode_differs || file->from_worktree)
        git_combined_header (ctx, out, file, options, dense, mode_differs, 1);
    if (any) git_combined_hunks (out, file, &view, &result, options);
done:
    for (size_t i = 0; view.lost && i <= view.n_lines; i++) free (view.lost[i].lines);
    free (view.lost);
    free (view.fresh);
    free (view.change);
    free (view.shown);
    free (view.quiet);
    for (int i = 0; i < n; i++) {
        bgit_xdiff_release (&parent[i]);
        free (was[i]);
    }
    bgit_xdiff_release (&result);
    free (data);
    return status;
}

/* The lines for a script: --raw, --name-status and --name-only. */
static void
git_combined_line (git_context *ctx, FILE *out, const struct git_combined *file,
                   const struct git_diff_format *format, const char *prefix)
{
    char quoted[8192], id[41];
    char gap = format->zero ? '\0' : '\t', end = format->zero ? '\0' : '\n';
    fputs (prefix, out);
    if (format->raw) {
        int digits = format->abbrev ? format->abbrev : git_abbrev_digits (ctx);
        for (int i = 0; i < file->n; i++) fputc (':', out);
        for (int i = 0; i < file->n; i++) fprintf (out, "%06o ", file->was[i].mode);
        fprintf (out, "%06o", file->mode);
        for (int i = 0; i <= file->n; i++) {
            git_zero_abbrev (ctx, i < file->n ? file->was[i].sha : file->sha, digits, id);
            fprintf (out, " %s", id);
        }
        fputc (' ', out);
    }
    if (format->raw || format->name_status) {
        for (int i = 0; i < file->n; i++) fputc (file->was[i].status, out);
        fputc (gap, out);
    }
    fprintf (out, "%s%c", format->zero ? file->path
             : bgit_quote_path (file->path, quoted, sizeof quoted), end);
}

/* Show FILES in the forms asked for; the ones that count have been done. */
static int
git_combined_emit (git_context *ctx, FILE *out, const struct git_diff_format *format,
                   const struct git_combined *files, size_t n, int dense,
                   int said_something, const char *prefix)
{
    bgit_patch_options options;
    if (git_diff_options (ctx, format, &options) < 0) return -1;
    /* Of the lines for a script git gives the prefix only to the raw ones. */
    const char *before = prefix;
    if (format->line_prefix) {
        prefix = format->line_prefix;
        before = format->raw ? prefix : "";
    }
    options.line_prefix = prefix;
    /* How short the ids are is only for the lines here, not for the patch. */
    if (format->full_index) options.abbrev = format->full_index;
    int lines = format->raw || format->name_only || format->name_status;
    struct git_combined *ordered = NULL;
    if (n && format->order && *format->order) {
        ordered = xmalloc (n * sizeof *ordered);
        memcpy (ordered, files, n * sizeof *ordered);
        if (git_diff_put_in_order (format->order, ordered, n, sizeof *ordered) < 0) {
            free (ordered);
            return -1;
        }
        files = ordered;
    }
    for (size_t i = 0; lines && i < n; i++)
        git_combined_line (ctx, out, &files[i], format, before);
    int bad = 0;
    if (format->patch && n && (lines || said_something)) fprintf (out, "%s\n", prefix);
    for (size_t i = 0; format->patch && i < n && !bad; i++)
        bad = git_combined_patch (ctx, out, &files[i], &options, dense) < 0;
    free (ordered);
    return bad ? -1 : 0;
}

/* The files a merge left unlike every parent. */
static void git_combined_free (struct git_combined *files, size_t n);

static int
git_combined_files (git_context *ctx, const struct git_commit *commit,
                    const struct git_diff_format *format, const char *const *paths,
                    int n_paths, struct git_combined **out, size_t *n_out)
{
    struct git_combined *files = NULL;
    size_t n = 0;
    /* They are joined by their names, and put in order after that. */
    struct git_diff_format plain = *format;
    plain.order = plain.begin = NULL;
    for (int p = 0; p < commit->n_parents; p++) {
        bgit_diff_entry *entries = NULL;
        size_t n_entries = 0;
        if (git_parent_changes (ctx, commit, p, format, paths, n_paths, &entries,
                                &n_entries) < 0) {
            git_combined_free (files, n);
            return -1;
        }
        git_find_renames (ctx, &plain, &entries, &n_entries, 0);
        if (!p) {
            files = xmalloc ((n_entries + 1) * sizeof *files);
            memset (files, 0, (n_entries + 1) * sizeof *files);
        }
        size_t kept = 0, at = 0;
        for (size_t i = 0; p ? i < n : i < n_entries; i++) {
            const bgit_diff_entry *entry = NULL;
            if (!p) {
                entry = &entries[i];
                files[i].path = strdup (entry->path);
                files[i].mode = entry->status == 'D' ? 0 : entry->new_mode;
                files[i].n = commit->n_parents;
                files[i].was = git_combined_sides (commit->n_parents);
                if (files[i].mode) memcpy (files[i].sha, entry->new_sha, 41);
            } else {
                while (at < n_entries && strcmp (entries[at].path, files[i].path) < 0)
                    at++;
                if (at < n_entries && !strcmp (entries[at].path, files[i].path))
                    entry = &entries[at];
            }
            if (!entry) {
                free ((void *) files[i].path);
                free (files[i].was);
                continue;
            }
            files[i].was[p].status = entry->status;
            if (entry->status != 'A') {
                files[i].was[p].mode = entry->old_mode;
                memcpy (files[i].was[p].sha, entry->old_sha, 41);
            }
            if (kept != i) files[kept] = files[i];
            kept++;
        }
        n = kept;
        bgit_diff_free (entries, n_entries);
    }
    *out = files;
    *n_out = n;
    return 0;
}

static void
git_combined_free (struct git_combined *files, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free ((void *) files[i].path);
        free (files[i].was);
    }
    free (files);
}

/* A merge as -c and --cc show it: what is counted is counted against the
   first parent, and the rest is against all of them. Returns whether there
   was anything, or -1. */
static int
git_combined_commit (git_context *ctx, FILE *out, const struct git_commit *commit,
                     const struct git_diff_format *format, int dense,
                     const char *const *paths, int n_paths, const char *separator,
                     int said_nothing)
{
    struct git_combined *files = NULL;
    size_t n = 0;
    if (git_combined_files (ctx, commit, format, paths, n_paths, &files, &n) < 0)
        return -1;
    /* Under the name of a commit there is a blank line whatever the format. */
    if (!said_nothing && (!separator || !strcmp (separator, "---\n")))
        separator = "\n";
    if (separator) fprintf (out, "%s%c", format->line_prefix ? format->line_prefix : "",
                            format->zero ? '\0' : *separator);
    int counts = format->stat || format->numstat || format->shortstat ||
                 format->summary || format->dirstat;
    int rc = 0;
    if (counts) {
        struct git_diff_format counted = *format;
        bgit_diff_entry *entries = NULL;
        size_t n_entries = 0;
        counted.patch = counted.raw = counted.name_only = counted.name_status = 0;
        counted.check = 0;
        if (git_parent_changes (ctx, commit, 0, format, paths, n_paths, &entries,
                                &n_entries) < 0)
            rc = -1;
        else {
            git_find_renames (ctx, format, &entries, &n_entries, 0);
            if (n_entries)
                rc = git_diff_emit (ctx, out, &counted, entries, n_entries, 0, "");
            counts = n_entries > 0;
            bgit_diff_free (entries, n_entries);
        }
    }
    if (!rc && n) rc = git_combined_emit (ctx, out, format, files, n, dense, counts, "");
    git_combined_free (files, n);
    return rc < 0 ? -1 : n || counts;
}

/* A commit and what it changed, a merge once for each parent it is unlike
   where the format asks for that. */
static void
git_print_commit_all (git_context *ctx, FILE *out, const struct git_commit *commit,
                      const struct git_pretty *pretty,
                      const struct git_date_format *date, int decorate,
                      int show_signature, const struct git_diff_format *diff,
                      const char *const *paths, int n_paths)
{
    int shown = 0;
    git_diff_parent = 0;
    if (commit->n_parents > 1 && diff->merges == GIT_MERGES_EACH &&
        (git_diff_wanted (diff) || diff->looks))
        for (int i = 0; i < commit->n_parents; i++) {
            bgit_diff_entry *entries = NULL;
            size_t n = 0;
            if (git_parent_changes (ctx, commit, i, diff, paths, n_paths, &entries,
                                    &n) < 0)
                continue;
            git_find_renames (ctx, diff, &entries, &n, 0);
            bgit_diff_free (entries, n);
            if (!n) continue;
            if (shown++ && !pretty->ends) fputc (diff->zero ? '\0' : '\n', out);
            git_diff_parent = i;
            git_from_parent = commit->parents[i];
            git_print_commit (ctx, out, commit, pretty, date, decorate,
                              show_signature, diff, paths, n_paths);
            git_from_parent = NULL;
            git_diff_parent = 0;
        }
    if (!shown)
        git_print_commit (ctx, out, commit, pretty, date, decorate, show_signature,
                          diff, paths, n_paths);
}

/* What the words after `git diff` stand for, once ranges and the parents of
   a commit have been written out. */
struct git_diff_sides {
    char (*ids)[41];
    char *against;                     /* one that was named to compare with */
    int n;
    char *parent;                      /* one that a commit was named for */
    int ranges;                        /* words with two or three dots */
};

static void
git_diff_side (struct git_diff_sides *sides, const char *id, int against, int parent)
{
    sides->ids = xrealloc (sides->ids, (size_t) (sides->n + 1) * sizeof *sides->ids);
    sides->against = xrealloc (sides->against, (size_t) sides->n + 1);
    sides->parent = xrealloc (sides->parent, (size_t) sides->n + 1);
    memcpy (sides->ids[sides->n], id, 41);
    sides->parent[sides->n] = (char) parent;
    sides->against[sides->n++] = (char) against;
}

/* What git_diff_base has to say but a number of bases. */
enum { GIT_BASE_NO_COMMIT = -2, GIT_BASE_UNREAD = -1 };

/* Where two histories parted: how many such commits there are, the first of
   them in BASE, or one of the above. */
static int
git_diff_base (git_context *ctx, const char *one, const char *two, char base[41])
{
    char commit[2][41];
    char (*bases)[41] = NULL;
    const char *others[1] = { commit[1] };
    size_t n = 0;
    if (bgit_peel_to_type (&ctx->odb, one, BGIT_COMMIT, commit[0]) < 0 ||
        bgit_peel_to_type (&ctx->odb, two, BGIT_COMMIT, commit[1]) < 0)
        return GIT_BASE_NO_COMMIT;
    if (bgit_merge_bases_many (&ctx->odb, commit[0], others, 1, &bases, &n) < 0)
        return GIT_BASE_UNREAD;
    if (n) memcpy (base, bases[0], 41);
    free (bases);
    return n > 9 ? 9 : (int) n;
}

/* Take one word: 0, or -1 when it names nothing. */
static int
git_diff_side_word (git_context *ctx, const char *word, struct git_diff_sides *sides)
{
    char id[41], commit[41], other[41], *copy = strdup (word), *mark;
    int rc = -1;
    if (!copy) return -1;
    if (git_resolve (ctx, *word == '^' ? word + 1 : word, id, NULL) == 0) {
        git_diff_side (sides, id, *word == '^', 0);
        rc = 0;
    } else if ((mark = git_range_dots (copy)) != NULL) {
        int three = mark[2] == '.';
        const char *after = mark + 2 + three;
        *mark = '\0';
        if (git_resolve (ctx, *copy ? copy : "HEAD", id, NULL) == 0 &&
            git_resolve (ctx, *after ? after : "HEAD", other, NULL) == 0) {
            char base[41];
            int found = three ? git_diff_base (ctx, id, other, base) : 1;
            if (found == GIT_BASE_NO_COMMIT)
                exit (git_fatal ("Invalid symmetric difference expression %s", word));
            if (!found) exit (git_fatal ("%s: no merge base", word));
            if (found > 1) {
                char shown[41];
                git_abbrev (ctx, base, 0, shown, sizeof shown);
                fprintf (stderr, "warning: %s: multiple merge bases, using %s\n", word, shown);
            }
            if (found > 0) {
                git_diff_side (sides, three ? base : id, 1, 0);
                git_diff_side (sides, other, 0, 0);
                sides->ranges++;
                rc = 0;
            }
        }
    } else if ((mark = strrchr (copy, '^')) != NULL && mark[1] &&
               strchr ("@!-", mark[1]) && (!mark[2] || mark[1] == '-')) {
        struct git_commit whose;
        int which = mark[1] == '-' && mark[2] ? atoi (mark + 2) : 1;
        char kind = mark[1];
        *mark = '\0';
        if (git_resolve (ctx, copy, id, NULL) == 0 &&
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) == 0 &&
            git_commit_read (ctx, commit, &whose) == 0) {
            rc = kind == '-' && (which < 1 || which > whose.n_parents) ? -1 : 0;
            for (int i = 0; i < whose.n_parents && !rc; i++)
                if (kind != '-' || i + 1 == which)
                    git_diff_side (sides, whose.parents[i], kind != '@', 1);
            if (kind != '@' && !rc) git_diff_side (sides, commit, 0, 0);
            git_commit_release (&whose);
        }
    }
    free (copy);
    return rc;
}

/* Two blobs named by themselves, such as HEAD~:file and HEAD:file. Returns 1
   with the one change that is, or 0 when they are none. */
static int
git_diff_blobs (git_context *ctx, const struct git_diff_sides *sides,
                const char *const *words, bgit_diff_entry **entries, size_t *n)
{
    char held[2][4096];
    const char *path[2];
    for (int i = 0; i < 2; i++) {
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_odb_read (&ctx->odb, sides->ids[i], &type, &data, &len) < 0) return 0;
        free (data);
        if (type != BGIT_BLOB) return 0;
        path[i] = git_rev_path (ctx, words[i], held[i], sizeof held[i]);
    }
    bgit_diff_entry *entry = xmalloc (sizeof *entry);
    memset (entry, 0, sizeof *entry);
    entry->status = 'M';
    entry->old_mode = entry->new_mode = 0100644;
    memcpy (entry->old_sha, sides->ids[0], 41);
    memcpy (entry->new_sha, sides->ids[1], 41);
    entry->path = savestring (path[1]);
    if (strcmp (path[0], path[1])) entry->from = savestring (path[0]);
    *entries = entry;
    *n = strcmp (entry->old_sha, entry->new_sha) != 0;
    return 1;
}

/* `git diff` with more than two of them: the first that was named for itself,
   and not as a parent, is shown against all the rest. */
static int
git_diff_several (git_context *ctx, const struct git_diff_format *format,
                  const struct git_diff_sides *sides, const char *const *paths,
                  int n_paths)
{
    struct git_commit merge;
    int first = 0;
    memset (&merge, 0, sizeof merge);
    while (first < sides->n && sides->parent[first]) first++;
    if (first == sides->n) return git_fatal ("no merge given, only parents.");
    if (sides->n - 1 > BGIT_MAX_PARENTS) return git_fatal ("too many revisions");
    if (bgit_peel_to_type (&ctx->odb, sides->ids[first], BGIT_TREE, merge.tree) < 0)
        return git_fatal ("bad revision");
    for (int i = 0; i < sides->n; i++)
        if (i != first)
            memcpy (merge.parents[merge.n_parents++], sides->ids[i], 41);
    struct git_diff_format how = *format;
    if (!git_diff_wanted (&how) && !how.no_patch) how.patch = 1;
    if (git_combined_commit (ctx, stdout, &merge, &how, how.merges != GIT_MERGES_COMBINED,
                             paths, n_paths, NULL, 1) >= 0)
        return 0;
    int lost = git_something_lost (ctx);
    return lost ? lost : git_fatal ("cannot compare");
}

/* ---- a merge that is not finished ---------------------------------------- */

static uint32_t
git_worktree_mode (git_context *ctx, const char *path, char sha[41])
{
    bgit_index_entry one, *now = NULL;
    size_t n = 0;
    uint32_t mode = 0;
    memset (&one, 0, sizeof one);
    one.path = (char *) path;
    one.mode = 0100644;
    *sha = '\0';
    if (bgit_worktree_entries (&ctx->repo, &ctx->odb, NULL, &one, 1, &now, &n) == 0 &&
        n) {
        mode = now[0].mode;
        bgit_sha_to_hex (now[0].sha, sha);
    }
    bgit_index_free_entries (now, n);
    return mode;
}

/* `git diff --cc REVISION`: a file that is in the revision's tree (WAS), in the
   index and in the working tree is shown against the first two at once, and
   leaves the list of the others. All lists are in the order of their paths. */
static void
git_worktree_sides (git_context *ctx, const struct git_state *state,
                    const bgit_index_entry *was, size_t n_was,
                    const bgit_index_entry *now, size_t n_now,
                    const char *const *paths, int n_paths,
                    bgit_diff_entry *entries, size_t *n,
                    struct git_combined **files, size_t *n_files)
{
    size_t kept = 0, at = 0, w = 0, next = 0;
    struct git_combined *found = xmalloc ((state->n_index + 1) * sizeof *found);
    memset (found, 0, (state->n_index + 1) * sizeof *found);
    *n_files = 0;
    for (size_t i = 0; i < state->n_index; i++) {
        const bgit_index_entry *side[2] = { &state->index[i], NULL };
        const char *path = side[0]->path;
        while (at < n_was && strcmp (was[at].path, path) < 0) at++;
        while (w < n_now && strcmp (now[w].path, path) < 0) w++;
        if ((side[0]->flags >> 12) & 3 || side[0]->mode == 0160000 ||
            at == n_was || strcmp (was[at].path, path) ||
            w == n_now || strcmp (now[w].path, path) ||
            (n_paths && !git_path_named (path, paths, n_paths)))
            continue;
        side[1] = &was[at];
        if (now[w].mode == side[0]->mode && !memcmp (now[w].sha, side[0]->sha, 20) &&
            !memcmp (side[0]->sha, side[1]->sha, 20))
            continue;
        struct git_combined *file = &found[(*n_files)++];
        file->path = strdup (path);
        file->n = 2;
        file->was = git_combined_sides (2);
        file->mode = now[w].mode;
        file->from_worktree = 1;
        for (int k = 0; k < 2; k++) {
            file->was[k].mode = side[k]->mode;
            file->was[k].status = 'M';
            bgit_sha_to_hex (side[k]->sha, file->was[k].sha);
        }
    }
    for (size_t i = 0; i < *n; i++) {
        while (next < *n_files && strcmp (found[next].path, entries[i].path) < 0) next++;
        if (next == *n_files || strcmp (found[next].path, entries[i].path))
            entries[kept++] = entries[i];
        else { free (entries[i].path); free (entries[i].from); }
    }
    *n = kept;
    *files = found;
}

/* The unmerged paths in ENTRIES, as `git diff` has them. With STAGE 1 to 3
   the file is compared with that side; with 0 it is only named; with -1 one
   both sides have is taken out of the list and into *FILES, to be shown
   against the two at once. With ALWAYS a file that is like the side it is
   compared with is in the list all the same: diff-files does not look. */
static int
git_unmerged_sides (git_context *ctx, const struct git_state *state, int stage,
                    int always, bgit_diff_entry **entries, size_t *n, struct git_combined **files,
                    size_t *n_files)
{
    size_t kept = 0, count = *n, at = 0;
    bgit_diff_entry *list = *entries;
    bgit_diff_entry *next = xmalloc ((2 * count + 1) * sizeof *next);
    struct git_combined *found = xmalloc ((count + 1) * sizeof *found);
    memset (found, 0, (count + 1) * sizeof *found);
    *n_files = 0;
    for (size_t i = 0; i < count; i++) {
        if (list[i].status != 'U') { next[kept++] = list[i]; continue; }
        const char *path = list[i].path;
        const bgit_index_entry *side[4] = { NULL };
        while (at < state->n_index && strcmp (state->index[at].path, path) < 0) at++;
        for (size_t k = at; k < state->n_index &&
                            !strcmp (state->index[k].path, path); k++)
            side[(state->index[k].flags >> 12) & 3] = &state->index[k];
        /* What stands behind the entry is how the file differs from ours. */
        int followed = i + 1 < count && !strcmp (list[i + 1].path, path);
        if (stage < 0 && side[2] && side[3]) {
            struct git_combined *file = &found[(*n_files)++];
            char sha[41];
            file->path = path;
            list[i].path = NULL;
            file->n = 2;
            file->was = git_combined_sides (2);
            file->mode = git_worktree_mode (ctx, path, sha);
            file->from_worktree = 1;
            for (int k = 0; k < 2; k++) {
                file->was[k].mode = side[k + 2]->mode;
                file->was[k].status = file->mode ? 'M' : 'D';
                bgit_sha_to_hex (side[k + 2]->sha, file->was[k].sha);
            }
            free (list[i].from);
        } else next[kept++] = list[i];
        if (followed && (stage >= 0 ? stage != 2 : !list[i].path)) {
            i++;
            free (list[i].path);
            free (list[i].from);
        }
        int from = stage < 0 ? 2 : stage;
        if (from && (from != 2 || (always && !followed)) && side[from] &&
            next[kept ? kept - 1 : 0].path == path) {
            bgit_diff_entry *entry = &next[kept];
            memset (entry, 0, sizeof *entry);
            entry->old_mode = side[from]->mode;
            bgit_sha_to_hex (side[from]->sha, entry->old_sha);
            entry->new_mode = git_worktree_mode (ctx, path, entry->new_sha);
            entry->status = entry->new_mode ? 'M' : 'D';
            if (always) *entry->new_sha = '\0';
            if ((always || entry->new_mode != entry->old_mode ||
                 strcmp (entry->old_sha, entry->new_sha)) &&
                (entry->path = strdup (path)))
                kept++;
        }
    }
    free (list);
    *entries = next;
    *n = kept;
    *files = found;
    return 0;
}

#endif /* BASH_OS_COMMON_GIT_DIFF_H */
