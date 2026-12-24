/* SPDX-License-Identifier: MIT */
/* git-diff-order.h — in which order `git diff` shows the files, which rewritten
 * files it takes apart, and which lines it marks as moved: the options for that,
 * their settings, and the order itself. Only git.c includes this.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_COMMON_GIT_DIFF_ORDER_H
#define BASH_OS_COMMON_GIT_DIFF_ORDER_H

/* What stands behind --color-moved= or in diff.colorMoved, or -1. */
static int
git_diff_moved_named (const char *text)
{
    static const struct { const char *name; int mode; } modes[] = {
        { "no", 0 }, { "plain", BGIT_MOVED_PLAIN }, { "blocks", BGIT_MOVED_BLOCKS },
        { "zebra", BGIT_MOVED_ZEBRA }, { "default", BGIT_MOVED_ZEBRA },
        { "dimmed-zebra", BGIT_MOVED_DIMMED }, { "dimmed_zebra", BGIT_MOVED_DIMMED }
    };
    int yes = git_option_bool (text, strlen (text));
    if (yes == 0) return 0;
    if (yes == 1) return BGIT_MOVED_ZEBRA;
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++)
        if (!strcmp (text, modes[i].name)) return modes[i].mode;
    fflush (stdout);
    fprintf (stderr, "error: color moved setting must be one of 'no', 'default', "
                     "'blocks', 'zebra', 'dimmed-zebra', 'plain'\n");
    return -1;
}

/* The white space overlooked among moved lines, or -1. */
static int
git_diff_moved_spaces (const char *text)
{
    static const struct { const char *name; int bit; } ways[] = {
        { "ignore-space-change", BGIT_XDIFF_IGNORE_WS_CHANGE },
        { "ignore-space-at-eol", BGIT_XDIFF_IGNORE_WS_AT_EOL },
        { "ignore-all-space", BGIT_XDIFF_IGNORE_WS },
        { "allow-indentation-change", BGIT_MOVED_INDENT }
    };
    int bits = 0, bad = 0;
    while (*text) {
        size_t len = strcspn (text, ","), i = 0;
        const char *word = text;
        text += len + (text[len] != 0);
        while (len && isspace ((unsigned char) *word)) { word++; len--; }
        while (len && isspace ((unsigned char) word[len - 1])) len--;
        if (len == 2 && !strncmp (word, "no", 2)) { bits = 0; continue; }
        while (i < sizeof ways / sizeof *ways &&
               (strlen (ways[i].name) != len || strncmp (word, ways[i].name, len)))
            i++;
        if (i < sizeof ways / sizeof *ways) { bits |= ways[i].bit; continue; }
        fflush (stdout);
        fprintf (stderr, "error: unknown color-moved-ws mode '%.*s', possible values are "
                         "'ignore-space-change', 'ignore-space-at-eol', "
                         "'ignore-all-space', 'allow-indentation-change'\n",
                 (int) len, word);
        bad = 1;
    }
    if (bits & BGIT_MOVED_INDENT && bits != BGIT_MOVED_INDENT) {
        fflush (stdout);
        fprintf (stderr, "error: color-moved-ws: allow-indentation-change cannot be "
                         "combined with other whitespace modes\n");
        bad = 1;
    }
    return bad ? -1 : bits;
}

/* The two shares behind -B: how much of a file has to be new for it to be taken
   apart, and how much has to be gone for it to stay so. */
static int
git_diff_breaks (struct git_diff_format *format, const char *text)
{
    char first[64];
    size_t len = strcspn (text, "/");
    if (len >= sizeof first) return -1;
    memcpy (first, text, len);
    first[len] = '\0';
    int apart = git_diff_score (first);
    int stays = text[len] ? git_diff_score (text + len + 1) : 0;
    if (apart < 0 || stays < 0) return -1;
    format->breaks = 1;
    format->break_at = apart;
    format->break_stays = stays;
    return 0;
}

/* Lines that --anchored= keeps where they are, the last one NULL. */
static void
git_diff_anchor (struct git_diff_format *format, const char *text)
{
    size_t n = 0;
    while (format->anchors && format->anchors[n]) n++;
    const char **more = xmalloc ((n + 2) * sizeof *more);
    if (n) memcpy (more, format->anchors, n * sizeof *more);
    more[n] = text;
    more[n + 1] = NULL;
    free (format->anchors);
    format->anchors = more;
    format->algorithm = BGIT_DIFF_ALGORITHM_PATIENCE;
    format->algorithm_set = 1;
}

/* The value of the option NAME, behind an equals sign in W or as the next word;
   NULL where W is another one. TOOK says how many words that was. */
static const char *
git_diff_valued (const char *w, const char *next, const char *name, int *took)
{
    size_t len = strlen (name);
    if (strncmp (w, name, len)) return NULL;
    *took = 1 + !w[len];
    return w[len] == '=' ? w + len + 1 : w[len] ? NULL : next;
}

/* Take W, like git_diff_format_option, which asks here before the last. */
static int
git_diff_order_option (struct git_diff_format *format, const char *w, const char *next)
{
    const char *value;
    int took = 1;
    if (!strncmp (w, "-B", 2) || !strcmp (w, "--break-rewrites") ||
        !strncmp (w, "--break-rewrites=", 17)) {
        if (git_diff_breaks (format, w[1] == 'B' ? w + 2 : w[16] ? w + 17 : "") < 0) {
            fflush (stdout);
            fprintf (stderr, "error: break-rewrites expects <n>/<m> form\n");
            exit (GIT_EXIT_USAGE);
        }
    }
    else if (!strncmp (w, "-O", 2) && (w[2] || next)) {
        format->order = w[2] ? w + 2 : next;
        format->order_set = 1;
        return w[2] ? 1 : 2;
    }
    else if ((value = git_diff_valued (w, next, "--anchored", &took)))
        git_diff_anchor (format, value);
    else if (!strcmp (w, "--color-moved")) format->moved = BGIT_MOVED_ZEBRA;
    else if (!strcmp (w, "--no-color-moved")) format->moved = 0;
    else if (!strncmp (w, "--color-moved=", 14)) {
        if ((format->moved = git_diff_moved_named (w + 14)) < 0) {
            fprintf (stderr, "error: bad --color-moved argument: %s\n", w + 14);
            exit (GIT_EXIT_USAGE);
        }
    }
    else if (!strcmp (w, "--no-color-moved-ws")) format->moved_spaces = 0;
    else if ((value = git_diff_valued (w, next, "--color-moved-ws", &took))) {
        if ((format->moved_spaces = git_diff_moved_spaces (value)) < 0) {
            fprintf (stderr, "error: invalid mode '%s' in --color-moved-ws\n", value);
            exit (GIT_EXIT_USAGE);
        }
    }
    else if ((value = git_diff_valued (w, next, "--rotate-to", &took))) {
        format->begin = value;
        format->begin_skips = 0;
    }
    else if ((value = git_diff_valued (w, next, "--skip-to", &took))) {
        format->begin = value;
        format->begin_skips = 1;
    }
    else return 0;
    return took;
}

/* What the settings say where no option did. Returns 0, or a status. */
static int
git_diff_order_settle (git_context *ctx, struct git_diff_format *format)
{
    const char *value;
    if (format->moved < 0) {
        format->moved = 0;
        if ((value = bgit_config_get (&ctx->cfg, "diff.colorMoved")) &&
            (format->moved = git_diff_moved_named (value)) < 0)
            return git_fatal ("unable to parse 'diff.colormoved' from command-line config");
    }
    if (format->moved_spaces < 0) {
        format->moved_spaces = 0;
        if ((value = bgit_config_get (&ctx->cfg, "diff.colorMovedWS")) &&
            (format->moved_spaces = git_diff_moved_spaces (value)) < 0)
            return git_fatal ("unable to parse 'diff.colormovedws' from command-line config");
    }
    if (!format->order_set && (value = bgit_config_get (&ctx->cfg, "diff.orderFile"))) {
        /* In the setting a name is one from the top of the working tree. */
        if (*value && *value != '/' && *value != '~' && ctx->repo.work_tree) {
            size_t size = strlen (ctx->repo.work_tree) + strlen (value) + 2;
            char *whole = xmalloc (size);
            snprintf (whole, size, "%s/%s", ctx->repo.work_tree, value);
            value = whole;
        }
        format->order = value;
        format->order_set = 1;
    }
    return 0;
}

/* ---- the order ------------------------------------------------------------ */

/* The patterns of the file that names the order, one on a line. */
struct git_diff_patterns { char *text; const char **lines; size_t n; };

static int
git_diff_patterns_read (struct git_diff_patterns *patterns, const char *file)
{
    memset (patterns, 0, sizeof *patterns);
    char *home = NULL;
    if (*file == '~' && file[1] == '/' && getenv ("HOME")) {
        size_t size = strlen (getenv ("HOME")) + strlen (file) + 1;
        home = xmalloc (size);
        snprintf (home, size, "%s%s", getenv ("HOME"), file + 1);
        file = home;
    }
    FILE *in = fopen (file, "r");
    size_t len = 0, cap = 0;
    int bad = !in;
    while (!bad) {
        if (cap - len < 4096) {
            cap = cap ? cap * 2 : 8192;
            patterns->text = xrealloc (patterns->text, cap);
        }
        size_t got = fread (patterns->text + len, 1, cap - len - 1, in);
        len += got;
        if (!got) break;
    }
    if (in && ferror (in)) bad = 1;
    int why = errno;
    if (in) fclose (in);
    if (bad) {
        fflush (stdout);
        fprintf (stderr, "fatal: failed to read orderfile '%s': %s\n", file, strerror (why));
        free (patterns->text);
        free (home);
        return -1;
    }
    free (home);
    patterns->text[len] = '\0';
    patterns->lines = xmalloc ((len / 2 + 2) * sizeof *patterns->lines);
    for (char *line = patterns->text; line < patterns->text + len; ) {
        char *end = strchr (line, '\n');
        if (end) *end = '\0';
        if (*line && *line != '#') patterns->lines[patterns->n++] = line;
        line = end ? end + 1 : patterns->text + len;
    }
    return 0;
}

/* The first pattern that fits PATH or a folder it is in. */
static size_t
git_diff_place (const struct git_diff_patterns *patterns, const char *path)
{
    char part[4200];
    for (size_t i = 0; i < patterns->n; i++) {
        snprintf (part, sizeof part, "%s", path);
        for (char *slash; *part; *slash = '\0') {
            if (bgit_glob (patterns->lines[i], part, 0)) return i;
            if (!(slash = strrchr (part, '/'))) break;
        }
    }
    return patterns->n;
}

struct git_diff_placed { size_t place, was; };

static int
git_diff_placed_cmp (const void *a, const void *b)
{
    const struct git_diff_placed *one = a, *two = b;
    if (one->place != two->place) return one->place < two->place ? -1 : 1;
    return one->was < two->was ? -1 : one->was > two->was;
}

/* Put N things of SIZE bytes, each of which begins with its path, in the order of
   the file. Returns 0, or -1. */
static int
git_diff_put_in_order (const char *file, void *things, size_t n, size_t size)
{
    struct git_diff_patterns patterns;
    if (git_diff_patterns_read (&patterns, file) < 0) return -1;
    struct git_diff_placed *placed = xmalloc ((n + 1) * sizeof *placed);
    char *was = xmalloc (n * size + 1);
    memcpy (was, things, n * size);
    for (size_t i = 0; i < n; i++) {
        placed[i].was = i;
        placed[i].place = git_diff_place (&patterns, *(char **) (was + i * size));
    }
    qsort (placed, n, sizeof *placed, git_diff_placed_cmp);
    for (size_t i = 0; i < n; i++)
        memcpy ((char *) things + i * size, was + placed[i].was * size, size);
    free (was);
    free (placed);
    free (patterns.lines);
    free (patterns.text);
    return 0;
}

/* Put the changes in the order they are wanted in. What is wrong with that ends the
   command, before anything is shown. */
static void
git_diff_put_forward (const struct git_diff_format *format, bgit_diff_entry *entries, size_t *n)
{
    if (!*n) return;
    if (format->order && *format->order &&
        git_diff_put_in_order (format->order, entries, *n, sizeof *entries) < 0)
        exit (GIT_EXIT_FATAL);
    if (!format->begin) return;
    /* In a log, where many commits do not have the path, the next one does. */
    size_t first = 0;
    for (; first < *n; first++) {
        int after = strcmp (entries[first].path, format->begin);
        if (!after || (after > 0 && !format->begin_strict)) break;
    }
    if (first == *n) {
        if (format->begin_strict)
            exit (git_fatal ("No such path '%s' in the diff", format->begin));
        return;
    }
    bgit_diff_entry *before = xmalloc ((first + 1) * sizeof *before);
    memcpy (before, entries, first * sizeof *before);
    memmove (entries, entries + first, (*n - first) * sizeof *entries);
    *n -= first;
    if (format->begin_skips)
        for (size_t i = 0; i < first; i++) {
            free (before[i].path);
            free (before[i].from);
        }
    else {
        memcpy (entries + *n, before, first * sizeof *before);
        *n += first;
    }
    free (before);
}

#endif /* BASH_OS_COMMON_GIT_DIFF_ORDER_H */
