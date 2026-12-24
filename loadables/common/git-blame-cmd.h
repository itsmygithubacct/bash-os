/* SPDX-License-Identifier: MIT */
/* git-blame-cmd.h — the words and the settings of git blame.

   Included by git-blame.h. */

#ifndef BASH_OS_GIT_BLAME_CMD_H
#define BASH_OS_GIT_BLAME_CMD_H

static const char git_blame_usage[] =
    "git blame [-bcefhlnpstw] [-L (<start>[,<end>] | :<function>)] [-M[<score>]]\n"
    "           [-C[<score>]] [-S <file>] [--root] [--date=<format>] [--abbrev=<n>]\n"
    "           [--line-porcelain | --incremental] [--reverse] [--first-parent]\n"
    "           [--since=<date>] [--contents <file>] [--ignore-rev <rev>]\n"
    "           [--ignore-revs-file <file>] [--color-lines] [--color-by-age]\n"
    "           [--minimal] [--score-debug] [--show-stats] [<rev> | <rev>..<rev>]\n"
    "           [--] <file>";

/* Those that may be shortened, as in git_long_options. */
static const char git_blame_options[] =
    "incremental root show-stats progress score-debug show-name show-number porcelain "
    "line-porcelain show-email ignore-rev= ignore-revs-file= color-lines color-by-age minimal "
    "contents= abbrev?";

static int git_whole_option (const char *options, WORD_LIST *p);

/* Is W one of them, or the beginning of one? */
static int
git_blame_option (const char *w)
{
    w += strncmp (w, "--no-", 5) ? 2 : 5;
    size_t len = strcspn (w, "=");
    for (const char *at = git_blame_options; at; at = strchr (at, ' ')) {
        at += *at == ' ';
        if (!strncmp (at, w, len)) return 1;
    }
    return 0;
}

/* Options that say which commits log is to show, or how. Blame takes them, and
   goes its own way. */
static int
git_blame_idle (const char *w)
{
    static const char *const idle[] = {
        "--topo-order", "--date-order", "--author-date-order", "--merges", "--no-merges",
        "--dense", "--sparse", "--parents", "--boundary", "--full-history", "--stat", "--patch",
        "--raw", "--no-patch", "--patience", "--histogram", "--indent-heuristic", "--textconv",
        "--no-indent-heuristic", "--ignore-space-change", "--ignore-all-space",
        "--ignore-space-at-eol", "--max-count=", "--skip=", "--until=", "--before=", "--min-age=",
        "--grep=", "--author=", "--committer=", "--diff-algorithm=", "--no-color", "--color",
        "--no-ext-diff", "--ext-diff", "--no-renames", "--find-renames", "-i", "-z", "-a", "-R", "-E", "-F", "-P",
        NULL };
    for (int i = 0; idle[i]; i++) {
        size_t len = strlen (idle[i]);
        if (idle[i][len - 1] == '=' ? !strncmp (w, idle[i], len) : !strcmp (w, idle[i])) return 1;
    }
    return 0;
}

/* The score behind -M or -C; anything else than a number is none. */
static long
git_blame_least (const char *text, long usual)
{
    char *end = NULL;
    long score = strtol (text, &end, 10);
    return *text && !*end && score > 0 ? score : usual;
}

/* NAME as Git takes a file here: from the top of the working tree. In static
   memory for one at a time. */
static const char *
git_blame_file (const git_context *ctx, const char *name)
{
    static char full[8192];
    if (*name == '/' || !ctx->repo.work_tree || !ctx->prefix || !*ctx->prefix ||
        (size_t) snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, name) >= sizeof full)
        return name;
    return full;
}

static void
git_blame_skip (struct git_blame *b, const char *id)
{
    unsigned char raw[20];
    if (bgit_hex_to_sha (id, raw) == 0) bgit_idset_add (&b->ignore, raw, NULL);
}

/* A file with an id in each line; a # begins a remark. */
static int
git_blame_skip_file (struct git_blame *b, const char *file, const char *name)
{
    unsigned char *data = NULL;
    size_t len = 0;
    int bad = 0;
    struct stat st;
    if (stat (file, &st) < 0 || S_ISDIR (st.st_mode) || bgit_state_slurp (file, &data, &len) < 0)
        return git_fatal ("could not open object name list: %s", name);
    for (size_t at = 0; at < len && !bad; ) {
        size_t end = at;
        while (end < len && data[end] != '\n') end++;
        size_t next = end + 1;
        for (size_t i = at; i < end; i++) if (data[i] == '#') end = i;
        while (end > at && isspace (data[end - 1])) end--;
        while (at < end && isspace (data[at])) at++;
        if (at < end) {
            char *line = strndup ((char *) data + at, end - at);
            unsigned char raw[20];
            if (end - at != 40 || bgit_hex_to_sha (line, raw) < 0)
                bad = git_fatal ("invalid object name: %s", line);
            else {
                /* It may be the name of a tag. */
                char id[41];
                git_blame_skip (b, bgit_peel_to_type (&b->ctx->odb, line, BGIT_COMMIT, id) < 0
                                       ? line : id);
            }
            free (line);
        }
        at = next;
    }
    free (data);
    return bad;
}

/* -S: "commit parent parent..." in each line, in place of what the commits say. */
static int
git_blame_grafts (struct git_blame *b, const char *file, const char *name)
{
    unsigned char *data = NULL;
    size_t len = 0;
    FILE *f = fopen (file, "r");
    if (!f || (fclose (f), bgit_state_slurp (file, &data, &len)) < 0)
        return git_fatal ("reading graft file '%s' failed: %s", name, strerror (errno));
    for (size_t at = 0; at < len; ) {
        size_t end = at;
        while (end < len && data[end] != '\n') end++;
        size_t size = end - at;
        const char *line = (char *) data + at;
        at = end + 1;
        while (size && isspace ((unsigned char) line[size - 1])) size--;
        if (!size || *line == '#') continue;
        int bad = (size + 1) % 41 != 0;
        unsigned char raw[20];
        char id[41] = "";
        for (size_t i = 0; !bad && i < size; i += 41) {
            memcpy (id, line + i, 40);
            bad = bgit_hex_to_sha (id, raw) < 0 || (i + 40 < size && line[i + 40] != ' ');
        }
        if (bad) {
            fflush (stdout);
            fprintf (stderr, "error: bad graft data: %.*s\n", (int) size, line);
            continue;
        }
        memcpy (id, line, 40);
        struct git_blame_commit *commit = git_blame_commit (b, id);
        int n = (int) (size / 41);
        free (commit->parents);
        commit->parents = xmalloc ((size_t) (n + 1) * sizeof *commit->parents);
        for (int i = 0; i < n; i++) {
            memcpy (id, line + 41 * (i + 1), 40);
            commit->parents[i] = git_blame_commit (b, id);
        }
        commit->n_parents = n;
    }
    free (data);
    return 0;
}

/* The colors, as the settings have them. */
static int
git_blame_colors (struct git_blame *b)
{
    const char *kind = bgit_config_get (&b->ctx->cfg, "blame.coloring");
    const char *value = bgit_config_get (&b->ctx->cfg, "color.blame.repeatedLines");
    if (kind && !b->color_lines && !b->color_age) {
        if (!strcmp (kind, "repeatedLines")) b->color_lines = 1;
        else if (!strcmp (kind, "highlightRecent")) b->color_age = 1;
        else if (strcmp (kind, "none")) {
            fflush (stdout);
            fprintf (stderr, "warning: invalid value for '%s': '%s'\n", "blame.coloring", kind);
        }
    }
    b->repeated = git_color_text (value ? value : "cyan");
    if (!b->repeated) {
        fflush (stdout);
        fprintf (stderr, "error: invalid color value: %s\n", value);
        fprintf (stderr, "warning: invalid value for '%s': '%s'\n", "color.blame.repeatedLines", value);
        b->repeated = git_color_text ("cyan");
    }
    value = bgit_config_get (&b->ctx->cfg, "color.blame.highlightRecent");
    if (!value) value = "blue,12 month ago,white,1 month ago,red";
    if (!b->color_age) return 0;
    char *held = savestring (value), *rest = held, *word;
    for (int is_date = 0; (word = strsep (&rest, ",")); is_date = !is_date) {
        while (isspace ((unsigned char) *word)) word++;
        size_t len = strlen (word);
        while (len && isspace ((unsigned char) word[len - 1])) word[--len] = '\0';
        if (is_date) { b->ages[b->n_ages - 1].until = git_approxidate (word); continue; }
        b->ages = xrealloc (b->ages, (b->n_ages + 1) * sizeof *b->ages);
        b->ages[b->n_ages].until = LLONG_MAX;
        b->ages[b->n_ages].color = git_color_text (word);
        if (!b->ages[b->n_ages++].color) {
            fflush (stdout);
            fprintf (stderr, "error: invalid color value: %s\n", word);
            return git_fatal ("expecting a color: %s", word);
        }
    }
    int whole = b->n_ages && b->ages[b->n_ages - 1].until == LLONG_MAX;
    free (held);
    return whole ? 0 : git_fatal ("must end with a color");
}

/* ---- revisions ---- */

struct git_blame_revs {
    char (*ids[2])[41];                 /* wanted, and left out */
    const char **names;                 /* of the wanted ones, or of both in turn */
    const char **left_names;
    size_t n[2];
};

static int
git_blame_rev_add (struct git_blame *b, struct git_blame_revs *revs, const char *name,
                   const char *shown, int left_out)
{
    char id[41], commit[41];
    if (git_resolve (b->ctx, name, id, NULL) < 0) return -1;
    if (bgit_peel_to_type (&b->ctx->odb, id, BGIT_COMMIT, commit) < 0)
        return git_fatal ("Non commit %s?", shown);
    size_t n = revs->n[left_out]++;
    const char ***names = left_out ? &revs->left_names : &revs->names;
    revs->ids[left_out] = xrealloc (revs->ids[left_out], (n + 1) * sizeof *revs->ids[left_out]);
    *names = xrealloc (*names, (n + 1) * sizeof **names);
    memcpy (revs->ids[left_out][n], commit, 41);
    (*names)[n] = savestring (shown);
    return 0;
}

/* One word: a revision, "^A", "A..B", "A...B", "A^!", "A^@" or "A^-". TURNED is what
   --not does. */
static int
git_blame_rev (struct git_blame *b, struct git_blame_revs *revs, const char *word, int turned)
{
    git_context *ctx = b->ctx;
    int bad = 0, caret = *word == '^';
    char *held = savestring (word + caret), *mark = git_range_dots (held);
    size_t len = strlen (held);
    git_resolve_quiet++;
    if (mark && !caret) {
        int both = mark[2] == '.';
        const char *right = mark + 2 + both;
        *mark = '\0';
        const char *left = *held ? held : "HEAD";
        if (!*right) right = "HEAD";
        if ((bad = git_blame_rev_add (b, revs, left, left, both ? turned : !turned)) == 0)
            bad = git_blame_rev_add (b, revs, right, right, turned);
        if (!bad && both) {
            size_t n = 0;
            char (*bases)[41] = NULL;
            const char *two = revs->ids[turned][revs->n[turned] - 1];
            if (bgit_merge_bases_many (&ctx->odb, revs->ids[turned][revs->n[turned] - 2], &two, 1,
                                       &bases, &n) == 0)
                while (n--) git_blame_rev_add (b, revs, bases[n], bases[n], !turned);
            free (bases);
        }
    } else if (!caret && len > 2 && (mark = strrchr (held, '^')) && mark != held &&
               (!strcmp (mark, "^!") || !strcmp (mark, "^@") || (mark[1] == '-' && (!mark[2] || git_all_digits (mark + 2))))) {
        int nth = mark[1] == '-' ? (mark[2] ? atoi (mark + 2) : 1) : 0;
        *mark = '\0';
        int only = mark[1] == '@', n = 0;
        char id[41], commit[41];
        if (git_resolve (ctx, held, id, NULL) < 0 ||
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0)
            bad = -1;
        else if (!only) bad = git_blame_rev_add (b, revs, held, held, turned);
        if (!bad) {
            char (*parents)[41] = git_parents_kept (ctx, commit, &n);
            if (nth > n || (mark[1] == '-' && !nth)) bad = -1;
            for (int i = 0; i < n && !bad; i++)
                if (!nth || nth == i + 1)
                    bad = git_blame_rev_add (b, revs, parents[i], parents[i], only ? turned : !turned);
            free (parents);
        }
    } else bad = git_blame_rev_add (b, revs, held, held, caret ? !turned : turned);
    git_resolve_quiet--;
    free (held);
    return bad < 0 ? git_fatal ("bad revision '%s'", word) : bad;
}

/* --reverse: every commit from FIRST on that is no part of what is left out gets
   to know its children, the eldest first. */
static int
git_blame_children (struct git_blame *b, const char *first, const char *last)
{
    struct git_blame_commit **all = NULL, *commit = git_blame_commit (b, last);
    size_t n = 0, room = 0;
    unsigned char raw[20];
    b->queued = 0;
    b->reverse = 0;                     /* from the newest down, for now */
    commit->looked = 1;
    git_blame_enqueue (b, commit);
    while ((commit = git_blame_dequeue (b))) {
        if (bgit_hex_to_sha (commit->id, raw) == 0 && bgit_idset_find (&b->out, raw) >= 0) continue;
        if (n == room) {
            room = room ? room * 2 : 256;
            all = xrealloc (all, room * sizeof *all);
        }
        all[n++] = commit;
        for (int i = 0; i < commit->n_parents && !(b->first_parent && i); i++)
            if (!commit->parents[i]->looked) {
                commit->parents[i]->looked = 1;
                git_blame_enqueue (b, commit->parents[i]);
            }
    }
    b->reverse = 1;
    for (size_t i = n; i-- > 0;)
        for (int k = 0; k < all[i]->n_parents && !(b->first_parent && k); k++) {
            struct git_blame_commit *parent = all[i]->parents[k];
            if (!(parent->n_children & (parent->n_children - 1)))
                parent->children = xrealloc (parent->children,
                                             (size_t) (parent->n_children ? parent->n_children * 2 : 1) *
                                                 sizeof *parent->children);
            parent->children[parent->n_children++] = all[i];
        }
    free (all);
    commit = git_blame_commit (b, first);
    git_blame_read (b, commit);
    if (b->first_parent && !commit->n_children && strcmp (first, last))
        return git_fatal ("--reverse --first-parent together require range along first-parent chain");
    return 0;
}

/* ---- the file as it is now ---- */

/* The time, as a commit made now would have it. */
static void
git_blame_now (char *out, size_t size)
{
    time_t moment = time (NULL);
    struct tm local;
    long offset = 0;
    if (localtime_r (&moment, &local)) offset = local.tm_gmtoff;
    long away = offset < 0 ? -offset : offset;
    snprintf (out, size, "%lld %c%02ld%02ld", (long long) moment, offset < 0 ? '-' : '+',
              away / 3600, (away % 3600) / 60);
}

/* A commit that is none, with the file of the working tree or CONTENTS, on top
   of HEAD and of what is being merged. Returns its copy, or NULL with *BAD. */
static struct git_blame_origin *
git_blame_unwritten (struct git_blame *b, const char *head, const char *contents, int *bad)
{
    git_context *ctx = b->ctx;
    struct git_blame_commit *commit = git_blame_commit (b, GIT_BLAME_NONE);
    unsigned char *data = NULL, raw[20];
    size_t len = 0, n = 1;
    struct stat st;
    char (*parents)[41] = xmalloc (sizeof *parents), when[64];
    uint32_t mode = 0100644;
    memcpy (parents[0], head, 41);
    unsigned char *merging = NULL;
    size_t merging_len = 0;
    char path[4200];
    if (!contents && git_state_file (ctx, "MERGE_HEAD", path, sizeof path) == 0 &&
        lstat (path, &st) == 0 && bgit_state_slurp (path, &merging, &merging_len) == 0)
        for (size_t at = 0; at + 40 <= merging_len; ) {
            parents = xrealloc (parents, (n + 1) * sizeof *parents);
            memcpy (parents[n], merging + at, 40);
            parents[n++][40] = '\0';
            while (at < merging_len && merging[at] != '\n') at++;
            at++;
        }
    free (merging);
    commit->read = 1;
    commit->parents = xmalloc (n * sizeof *commit->parents);
    for (size_t i = 0; i < n; i++) commit->parents[i] = git_blame_commit (b, parents[i]);
    commit->n_parents = (int) n;

    *bad = 0;
    if (contents && !strcmp (contents, "-")) {
        size_t room = 0;
        for (ssize_t got = 1; got > 0; len += (size_t) got) {
            if (len + 65536 > room) data = xrealloc (data, room = room * 2 + 65536);
            got = read (STDIN_FILENO, data + len, room - len);
            if (got < 0) *bad = git_fatal ("failed to read from stdin: %s", strerror (errno));
            if (got <= 0) break;
        }
    } else if (contents) {
        const char *there = git_blame_file (ctx, contents);
        if (stat (there, &st) < 0)
            *bad = git_fatal ("Cannot stat '%s': %s", contents, strerror (errno));
        else if (bgit_state_slurp (there, &data, &len) < 0)
            *bad = git_fatal ("cannot open or read '%s': %s", contents, strerror (errno));
    } else {
        int known = 0;
        for (size_t i = 0; i < n && !known; i++) known = git_blame_known (ctx, parents[i], b->path);
        if (!known) *bad = git_fatal ("no such path '%s' in HEAD", b->path);
        else if (snprintf (path, sizeof path, "%s/%s", ctx->repo.work_tree, b->path) >=
                     (int) sizeof path || lstat (path, &st) < 0)
            *bad = git_fatal ("Cannot lstat '%s': %s", b->path, strerror (errno));
        else if (S_ISREG (st.st_mode) ? access (path, R_OK) < 0 : !S_ISLNK (st.st_mode))
            *bad = S_ISREG (st.st_mode)
                   ? git_fatal ("cannot open or read '%s': %s", b->path, strerror (errno))
                   : git_fatal ("unsupported file type %s", b->path);
        else if (bgit_read_worktree_file (&ctx->repo, b->path, (char **) &data, &len) < 0 ||
                 (b->textconv && git_blob_as_text (b->path, "", 1, &data, &len) < 0))
            *bad = git_fatal ("cannot open or read '%s': %s", b->path, strerror (errno));
        if (S_ISLNK (st.st_mode)) mode = 0120000;
    }
    free (parents);
    if (*bad) { free (data); return NULL; }
    if (contents) git_convert_in (b->path, BGIT_CONVERT_NAMED, &data, &len);

    git_blame_now (when, sizeof when);
    commit->author = savestring (contents ? "External file (--contents)" : "Not Committed Yet");
    commit->mail = savestring (contents ? "<external.file>" : "<not.committed.yet>");
    commit->committer = savestring (commit->author);
    commit->committer_mail = savestring (commit->mail);
    commit->when = savestring (when);
    commit->committed = savestring (when);
    commit->date = strtoll (when, NULL, 10);
    if (asprintf (&commit->summary, "Version of %s from %s", b->path,
                  !contents ? b->path : strcmp (contents, "-") ? contents : "standard input") < 0)
        abort ();
    struct git_blame_origin *one = git_blame_origin (commit, b->path, NULL);
    git_blame_have_index (b);
    size_t at = git_index_place (b->index, b->n_index, b->path);
    if (at < b->n_index && !strcmp (b->index[at].path, b->path)) mode = b->index[at].mode;
    one->mode = mode;
    if (bgit_object_id (BGIT_BLOB, data ? data : (const unsigned char *) "", len, raw) < 0 ||
        bgit_xdiff_load_lines (&one->file, data ? (char *) data : "", len) < 0) {
        free (data);
        *bad = GIT_EXIT_FATAL;
        return NULL;
    }
    bgit_sha_to_hex (raw, one->blob);
    one->data = data;
    one->loaded = one->keep = 1;
    return one;
}

static void
git_blame_release (struct git_blame *b)
{
    for (size_t i = 0; i < b->room; i++) {
        struct git_blame_commit *commit = b->commits[i];
        if (!commit) continue;
        for (struct git_blame_origin *one = commit->origins, *next; one; one = next) {
            next = one->next;
            one->keep = 0;
            git_blame_drop (one);
            free (one->path);
            free (one);
        }
        free (commit->parents);
        free (commit->children);
        free (commit->author);
        free (commit->mail);
        free (commit->when);
        free (commit->committer);
        free (commit->committer_mail);
        free (commit->committed);
        free (commit->summary);
        free (commit);
    }
    for (struct git_blame_part *part = b->found, *next; part; part = next) {
        next = part->next;
        free (part);
    }
    for (size_t i = 0; i < b->n_ages; i++) free (b->ages[i].color);
    free (b->ages);
    free (b->repeated);
    free (b->commits);
    free (b->queue);
    bgit_index_free_entries (b->index, b->n_index);
    bgit_idset_release (&b->out);
    bgit_idset_release (&b->ignore);
    bgit_xdiff_release (&b->text);
    free (b->held);
    git_mailmap_release (b->mailmap);
}

/* The value of the option NAME in P or in the word behind it, or NULL. */
static const char *
git_blame_value (WORD_LIST **p, const char *name)
{
    const char *w = (*p)->word->word;
    size_t len = strlen (name);
    if (strncmp (w, name, len) || (w[len] && w[len] != '=')) return NULL;
    if (w[len]) return w + len + 1;
    if (!(*p)->next) return NULL;
    *p = (*p)->next;
    return (*p)->word->word;
}

static int
git_cmd_blame (git_context *ctx, WORD_LIST *args)
{
    struct git_blame b;
    struct git_blame_revs revs;
    size_t room = git_words (args), n_words = 0, n_ranges = 0, n_skip = 0, n_files = 0;
    const char **words = xmalloc (room * sizeof *words), **ranges = xmalloc (room * sizeof *ranges),
               **skip = xmalloc (room * sizeof *skip), **files = xmalloc (room * sizeof *files);
    int *turned = xmalloc (room * sizeof *turned), turn = 0;
    const char *contents = NULL, *grafts = NULL, *date = NULL, *since = NULL, *w, *value;
    int no_more = 0, abbrev = -1, bad = 0;
    size_t before = 0;
    memset (&b, 0, sizeof b);
    memset (&revs, 0, sizeof revs);
    b.ctx = ctx;
    b.textconv = 1;
    b.move_score = 20;
    b.copy_score = 40;
    b.since = -1;
    b.xdiff = BGIT_XDIFF_TRIM_TAIL;
    if (git_context_open (ctx) != 0) { bad = GIT_EXIT_FATAL; goto done; }
#define SETTING(name) bgit_config_bool (&ctx->cfg, "blame." name, 0)
    b.show_root = SETTING ("showRoot");
    b.blank = SETTING ("blankBoundary");
    b.email = SETTING ("showEmail");
    b.mark_ignored = SETTING ("markIgnoredLines");
    b.mark_unblamable = SETTING ("markUnblamableLines");
#undef SETTING
    if (bgit_config_bool (&ctx->cfg, "diff.indentHeuristic", 1)) b.xdiff |= BGIT_XDIFF_INDENT_HEURISTIC;
    const char **all = NULL;
    for (size_t i = 0, n = bgit_config_get_all (&ctx->cfg, "blame.ignoreRevsFile", &all); i < n; i++) {
        if (!*all[i]) { n_files = 0; continue; }
        files = xrealloc (files, (n_files + 1 + room) * sizeof *files);
        files[n_files++] = all[i];
    }
    free (all);
    size_t n_set = n_files;
    date = bgit_config_get (&ctx->cfg, "blame.date");
    if (git_date_format_set (&b.date, "iso") < 0 ||
        (date && (bad = git_date_format_read (&b.date, date)) != 0))
        goto done;

    for (WORD_LIST *p = args; p && !bad; p = p->next) {
        w = p->word->word;
        if (!no_more && !strcmp (w, "--")) { no_more = 1; before = n_words; continue; }
        if (no_more || w[0] != '-' || !w[1]) {
            turned[n_words] = turn;
            words[n_words++] = w;
            continue;
        }
        if (w[1] != '-') {
            char c = w[1];
            const char *rest = w + 2;
            if ((c == 'L' || c == 'S') && !*rest) {
                if (!p->next) { bad = git_usage (git_blame_usage); break; }
                rest = (p = p->next)->word->word;
            }
            if (c == 'L') ranges[n_ranges++] = rest;
            else if (c == 'S') grafts = rest;
            else if (c == 'M') { b.move = 1; b.move_score = git_blame_least (rest, b.move_score); }
            else if (c == 'C') {
                b.move = 1;
                b.copy++;
                b.copy_score = git_blame_least (rest, b.copy_score);
            }
            else if (git_blame_idle (w)) continue;
            else if (*rest) bad = git_usage (git_blame_usage);
            else if (c == 'b') b.blank = 1;
            else if (c == 'c') b.compat = 1;
            else if (c == 'e') b.email = 1;
            else if (c == 'f') b.name = 1;
            else if (c == 'l') b.whole_ids = 1;
            else if (c == 'n') b.number = 1;
            else if (c == 'p') b.porcelain = b.porcelain ? b.porcelain : 1;
            else if (c == 's') b.no_author = 1;
            else if (c == 't') b.raw_time = 1;
            else if (c == 'w') b.xdiff |= BGIT_XDIFF_IGNORE_WS;
            else bad = git_usage (git_blame_usage);
            continue;
        }
        /* First what choosing revisions has, which is written in full. */
        if (!strcmp (w, "--not")) { turn = !turn; continue; }
        if (!strcmp (w, "--reverse")) { b.reverse = 1; continue; }
        if (!strcmp (w, "--first-parent")) { b.first_parent = 1; continue; }
        if (!strcmp (w, "--no-textconv")) { b.textconv = 0; continue; }
        if (!strcmp (w, "--textconv")) { b.textconv = 1; continue; }
        if ((value = git_blame_value (&p, "--encoding"))) { git_encoding_wanted = value; continue; }
        if (!strncmp (w, "--max-age=", 10)) { b.since = strtoll (w + 10, NULL, 10); continue; }
        if ((value = git_blame_value (&p, "--since")) || (value = git_blame_value (&p, "--after"))) {
            since = value;
            continue;
        }
        if ((value = git_blame_value (&p, "--date"))) {
            bad = git_date_format_read (&b.date, value);
            continue;
        }
        if (git_blame_idle (w)) continue;
        if (!git_blame_option (w)) {
            fflush (stdout);
            fprintf (stderr, "error: unknown option `%s'\n", w);
            bad = git_usage (git_blame_usage);
            break;
        }
        if ((bad = git_whole_option (git_blame_options, p)) != 0) break;
        w = p->word->word;
        int no = !strncmp (w, "--no-", 5), yes = !no;
        const char *name = w + (no ? 5 : 2);
        value = strchr (w, '=');
        if (!strcmp (name, "incremental")) b.incremental = yes;
        else if (!strcmp (name, "root")) b.show_root = yes;
        else if (!strcmp (name, "show-stats")) b.stats = yes;
        else if (!strcmp (name, "progress")) ;
        else if (!strcmp (name, "score-debug")) b.score_shown = yes;
        else if (!strcmp (name, "show-name")) b.name = yes;
        else if (!strcmp (name, "show-number")) b.number = yes;
        else if (!strcmp (name, "porcelain")) b.porcelain = yes ? (b.porcelain ? b.porcelain : 1) : 0;
        else if (!strcmp (name, "line-porcelain")) b.porcelain = yes ? 2 : 0;
        else if (!strcmp (name, "show-email")) b.email = yes;
        else if (!strcmp (name, "color-lines")) b.color_lines = yes;
        else if (!strcmp (name, "color-by-age")) b.color_age = yes;
        else if (!strcmp (name, "minimal"))
            b.xdiff = yes ? b.xdiff | BGIT_XDIFF_MINIMAL : b.xdiff & ~BGIT_XDIFF_MINIMAL;
        else if (!strncmp (name, "contents", 8)) contents = yes ? value + 1 : NULL;
        else if (!strncmp (name, "ignore-revs-file", 16)) {
            if (no || !value[1]) n_files = n_set = 0;
            else files[n_files++] = value + 1;
        }
        else if (!strncmp (name, "ignore-rev", 10)) {
            if (no) n_skip = 0;
            else skip[n_skip++] = value + 1;
        }
        else if (!strncmp (name, "abbrev", 6)) {
            char *end = NULL;
            abbrev = no ? 0 : value ? (int) strtol (value + 1, &end, 10) : -1;
            if (value && (!value[1] || *end)) {
                fflush (stdout);
                fprintf (stderr, "error: option `abbrev' expects a numerical value\n");
                bad = GIT_EXIT_USAGE;
            } else if (value && abbrev && abbrev < 4) abbrev = 4;
        }
        else bad = git_usage (git_blame_usage);
    }
    if (bad) goto done;
    if (!strcmp (ctx->repo.work_tree ? "" : "bare", "bare") && n_words == 1 && !no_more) {
        char id[41];
        git_resolve_quiet++;
        int is_rev = git_resolve (ctx, words[0], id, NULL) == 0;
        git_resolve_quiet--;
        if (is_rev) { bad = git_fatal ("missing <path> to blame"); goto done; }
    }
    /* Which of the words is the file? */
    size_t file = n_words - 1;
    if (no_more) {
        size_t after = n_words - before;
        if (after == 2 && !before) file = 0;
        else if (after != 1) { bad = git_usage (git_blame_usage); goto done; }
    } else if (!n_words) { bad = git_usage (git_blame_usage); goto done; }
    else if (n_words == 2) {
        char id[41];
        git_resolve_quiet++;
        if (git_resolve (ctx, words[1], id, NULL) == 0) file = 0;
        git_resolve_quiet--;
    }
    if (b.incremental || b.porcelain) { b.color_lines = b.color_age = 0; }
    else if ((bad = git_blame_colors (&b)) != 0) goto done;
    b.abbrev = abbrev < 0 ? -1 : !abbrev ? 40 : abbrev < 40 ? abbrev + 1 : abbrev;
    if (since) b.since = git_approxidate (since);

    for (size_t i = 0; i < n_words && !bad; i++)
        if (i != file) bad = git_blame_rev (&b, &revs, words[i], turned[i]);
    if (bad) goto done;
    char from_top[4096], blob[41], first[41];
    const char *shown = NULL;
    b.path = git_file_named (ctx, words[file], from_top, sizeof from_top);

    if (grafts && (bad = git_blame_grafts (&b, git_blame_file (ctx, grafts), grafts)) != 0) goto done;
    struct git_blame_origin *start = NULL;
    if (b.reverse) {
        if (contents) bad = git_fatal ("--contents and --reverse do not blend well.");
        else if (revs.n[1] > 1)
            bad = git_fatal ("More than one commit to dig up from, %s and %s?", revs.left_names[1],
                             revs.left_names[0]);
        /* "A" is short for "A..HEAD". */
        else if (!revs.n[1] && revs.n[0] == 1) {
            const char *name = revs.names[0];
            revs.n[0] = 0;
            if ((bad = git_blame_rev_add (&b, &revs, name, name, 1)) == 0)
                bad = git_blame_rev_add (&b, &revs, "HEAD", "HEAD", 0);
        }
        else for (size_t i = 0; !bad && revs.n[1] == 1 && i < revs.n[0]; i++)
            if (!strcmp (revs.ids[0][i], revs.ids[1][0]))
                bad = git_fatal ("More than one commit to dig up from, %s and %s?", revs.names[i],
                                 revs.left_names[0]);
        if (!bad && !revs.n[1]) bad = git_fatal ("No commit to dig up from?");
        if (!bad && revs.n[0] != 1 && b.first_parent)
            bad = git_fatal ("--reverse and --first-parent together require specified latest commit");
        if (bad) goto done;
        shown = revs.left_names[0];
        memcpy (first, revs.ids[1][0], 41);
    } else {
        /* A wanted one that is left out as well is not wanted. */
        size_t kept = 0;
        for (size_t i = 0; i < revs.n[0]; i++) {
            int out = 0;
            for (size_t k = 0; k < revs.n[1] && !out; k++)
                out = !strcmp (revs.ids[0][i], revs.ids[1][k]);
            if (out) { free ((char *) revs.names[i]); continue; }
            memmove (revs.ids[0][kept], revs.ids[0][i], 41);
            revs.names[kept++] = revs.names[i];
        }
        revs.n[0] = kept;
        if (revs.n[0] > 1) {
            bad = git_fatal ("More than one commit to dig from %s and %s?", revs.names[1], revs.names[0]);
            goto done;
        }
        if (!revs.n[0]) {
            char id[41];
            git_resolve_quiet++;
            int none = git_resolve (ctx, "HEAD", id, NULL) < 0 ||
                       bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, first) < 0;
            git_resolve_quiet--;
            if (none) { bad = git_fatal ("no such ref: HEAD"); goto done; }
        } else memcpy (first, revs.ids[0][0], 41);
        shown = revs.n[0] ? revs.names[0] : "HEAD";
        if (!contents && !revs.n[0] && git_inside_git_dir (ctx) && git_tree_open (ctx) != 0) {
            bad = GIT_EXIT_FATAL;
            goto done;
        }
        if (contents || (!revs.n[0] && ctx->repo.work_tree)) {
            start = git_blame_unwritten (&b, first, contents, &bad);
            if (!start) goto done;
        }
    }
    if (revs.n[1]) {
        const char **stop = xmalloc (revs.n[1] * sizeof *stop);
        const char **roots = xmalloc ((revs.n[0] + 1) * sizeof *roots);
        roots[0] = first;
        for (size_t i = 0; i < revs.n[0]; i++) roots[i] = revs.ids[0][i];
        for (size_t i = 0; i < revs.n[1]; i++) {
            unsigned char raw[20];
            stop[i] = revs.ids[1][i];
            if (bgit_hex_to_sha (stop[i], raw) == 0) bgit_idset_add (&b.out, raw, NULL);
        }
        int rc = bgit_commits_left_out (&ctx->odb, roots, revs.n[0] ? revs.n[0] : 1, stop, revs.n[1],
                                        &b.out);
        free (stop);
        free (roots);
        if (rc < 0) { bad = GIT_EXIT_FATAL; goto done; }
    }
    for (size_t i = 0; i < n_files && !bad; i++) {
        char *whole = i < n_set ? bgit_config_home (files[i]) : NULL;
        bad = git_blame_skip_file (&b, git_blame_file (ctx, whole ? whole : files[i]),
                                   whole ? whole : files[i]);
        free (whole);
    }
    for (size_t i = 0; i < n_skip && !bad; i++) {
        char id[41], commit[41];
        git_resolve_quiet++;
        if (git_resolve (ctx, skip[i], id, NULL) < 0 ||
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) < 0)
            bad = git_fatal ("cannot find revision %s to ignore", skip[i]);
        else git_blame_skip (&b, commit);
        git_resolve_quiet--;
    }
    if (bad) goto done;
    if (b.reverse && (bad = git_blame_children (&b, first, revs.n[0] ? revs.ids[0][0] : first)) != 0)
        goto done;
    if (b.reverse) git_blame_commit (&b, first)->left_out = 1;
    if (!start) {
        struct git_blame_commit *commit = git_blame_commit (&b, first);
        uint32_t mode = 0;
        git_blame_read (&b, commit);
        if (!*commit->tree || bgit_tree_find (&ctx->odb, commit->tree, b.path, blob, &mode) < 0 ||
            (mode & 0170000) == 0040000) {
            bad = git_fatal ("no such path %s in %s", b.path, shown);
            goto done;
        }
        start = git_blame_origin (commit, b.path, NULL);
        memcpy (start->blob, blob, 41);
        start->mode = mode;
        if (git_blame_load (&b, start) < 0) {
            bad = git_fatal ("cannot read blob %s for path %s", blob, b.path);
            goto done;
        }
    }

    /* The file as it is shown is wanted to the end, whoever wrote its lines. */
    b.held = xmalloc (start->file.len + 1);
    memcpy (b.held, start->file.text, start->file.len);
    if (bgit_xdiff_load_lines (&b.text, (const char *) b.held, start->file.len) < 0) {
        bad = GIT_EXIT_FATAL;
        goto done;
    }
    char *wanted = xmalloc (b.text.n + 1);
    memset (wanted, !n_ranges, b.text.n);
    wanted[b.text.n] = 0;
    long last = 0;
    struct bgit_diff_rule rule;
    bgit_diff_rule_of (b.path, 0100644, &rule);
    bgit_xdiff_headings = rule.headings;
    for (size_t i = 0; i < n_ranges && !bad; i++) {
        long from, end;
        bad = git_blame_range (ranges[i], &b.text, b.path, last, &from, &end);
        for (long k = from; !bad && k <= end; k++) wanted[k - 1] = 1;
        if (!bad) last = end;
    }
    bgit_xdiff_headings = NULL;
    if (bad < 0) bad = git_usage (git_blame_usage);
    struct git_blame_part *parts = NULL, **parts_end = &parts;
    for (long i = 0; i < (long) b.text.n && !bad; i++) {
        long from = i;
        while (wanted[i]) i++;
        if (i == from) continue;
        struct git_blame_part *part = xmalloc (sizeof *part);
        memset (part, 0, sizeof *part);
        part->lno = part->s_lno = from;
        part->num = i - from;
        part->suspect = start;
        *parts_end = part;
        parts_end = &part->next;
    }
    free (wanted);
    if (bad) goto done;
    b.mailmap = git_mailmap_load (ctx);
    git_blame_give (&b, start, parts);
    git_blame_run (&b);
    if (git_something_lost (ctx)) { bad = GIT_EXIT_FATAL; goto done; }
    if (!b.incremental) {
        git_blame_merge_parts (&b);
        if (b.porcelain) git_blame_porcelain (&b);
        else git_blame_show (&b);
    }
    if (b.stats)
        printf ("num read blob: %lu\nnum get patch: %lu\nnum commits: %lu\n", b.blobs, b.patches,
                b.looks);
done:
    git_blame_release (&b);
    for (int k = 0; k < 2; k++) {
        const char **names = k ? revs.left_names : revs.names;
        for (size_t i = 0; names && i < revs.n[k]; i++) free ((char *) names[i]);
        free (names);
        free (revs.ids[k]);
    }
    free (words);
    free (ranges);
    free (skip);
    free (files);
    free (turned);
    return bad;
}

#endif /* BASH_OS_GIT_BLAME_CMD_H */
