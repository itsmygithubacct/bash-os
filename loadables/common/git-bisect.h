/* SPDX-License-Identifier: MIT */
/* git-bisect.h - git bisect: halving a history to find where it went wrong.
   Included by git.c only. */
#ifndef BASH_OS_GIT_BISECT_H
#define BASH_OS_GIT_BISECT_H

/* While a transcript is being replayed the verdicts are only recorded: git
   works out where to go once, at the end, rather than after every line. */
static int git_bisect_replaying;

/* A bisection is kept in the git directory: where to go back to, what the
   two ends are called, what has been said so far, and which commit is out
   for testing. The verdicts themselves are refs — refs/bisect/bad and one
   refs/bisect/good-<id> for each, or by the terms that were chosen — which is what makes a bisection survive
   anything that reads the repository between two runs. */
struct git_bisect {
    git_context *ctx;
    char bad_term[64], good_term[64];
    char bad[41];                   /* "" while none is known */
    char (*good)[41];
    size_t n_good;
    char (*skipped)[41];
    size_t n_skipped;
    int have_terms;                 /* they are written down */
    int first_parent, no_checkout;
    WORD_LIST *paths;               /* only commits that change these count */
};

static void
git_bisect_release (struct git_bisect *state)
{
    free (state->good);
    free (state->skipped);
    dispose_words (state->paths);
    memset (state, 0, sizeof *state);
}

/* One of the bisection's own files, by name. */
static int
git_bisect_path (git_context *ctx, const char *name, char *out, size_t outsz)
{
    return snprintf (out, outsz, "%s/%s", ctx->repo.git_dir, name) <
           (int) outsz ? 0 : -1;
}

static int
git_bisect_write (git_context *ctx, const char *name, const char *text)
{
    return git_write_state_file (ctx, name, text);
}

static int
git_bisect_read_line (git_context *ctx, const char *name, char *out,
                      size_t outsz)
{
    char path[4096];
    if (git_bisect_path (ctx, name, path, sizeof path) < 0) return -1;
    FILE *f = bgit_fopen (path, "r");
    if (!f) return -1;
    if (!bgit_fgets (out, (int) outsz, f)) { fclose (f); return -1; }
    fclose (f);
    size_t len = strlen (out);
    while (len && (out[len - 1] == '\n' || out[len - 1] == '\r')) out[--len] = '\0';
    return 0;
}

static void
git_bisect_remove (git_context *ctx, const char *name)
{
    char path[4096];
    if (git_bisect_path (ctx, name, path, sizeof path - 5) < 0) return;
    unlink (path);
    strcat (path, ".new");
    unlink (path);
}

/* Add a line to the transcript, which `git bisect log` prints and
   `git bisect replay` reads back. */
static void
git_bisect_note (git_context *ctx, const char *format, ...)
{
    char path[4096];
    if (git_bisect_path (ctx, "BISECT_LOG", path, sizeof path) < 0) return;
    FILE *f = fopen (path, "a");
    if (!f) git_unwritten (path, errno);
    va_list args;
    va_start (args, format);
    vfprintf (f, format, args);
    va_end (args);
    int bad = ferror (f);
    if (fclose (f) || bad) git_unwritten (path, errno);
}

/* 1 while a bisection is under way. */
static int
git_bisect_running (git_context *ctx)
{
    char path[4096];
    struct stat st;
    return git_bisect_path (ctx, "BISECT_START", path, sizeof path) == 0 &&
           stat (path, &st) == 0;
}

static int
git_bisect_has (git_context *ctx, const char *name)
{
    char path[4096];
    return git_bisect_path (ctx, name, path, sizeof path) == 0 && access (path, F_OK) == 0;
}

/* Words as git_sq_quote writes them, taken apart again: 'it'\''s' 'b'. NULL with
   *WRONG set when it is anything else. */
static WORD_LIST *
git_sq_words (const char *text, int *wrong)
{
    WORD_LIST *words = NULL;
    char *word = xmalloc (strlen (text) + 1);
    *wrong = 0;
    for (;;) {
        while (*text == ' ' || *text == '\t') text++;
        if (!*text) break;
        size_t n = 0;
        while (*text == '\'' || (*text == '\\' && (text[1] == '\'' || text[1] == '!'))) {
            if (*text++ == '\\') { word[n++] = *text++; continue; }
            while (*text && *text != '\'') word[n++] = *text++;
            if (!*text) { *wrong = 1; break; }
            text++;
        }
        if (*wrong || (*text && *text != ' ' && *text != '\t')) { *wrong = 1; break; }
        word[n] = '\0';
        words = make_word_list (make_word (word), words);
    }
    free (word);
    if (!*wrong) return REVERSE_LIST (words, WORD_LIST *);
    dispose_words (words);
    return NULL;
}

/* What the two ends are called, which --term-old and --term-new can
   change. */
static void
git_bisect_terms (git_context *ctx, struct git_bisect *state)
{
    snprintf (state->bad_term, sizeof state->bad_term, "bad");
    snprintf (state->good_term, sizeof state->good_term, "good");
    char path[4096];
    if (git_bisect_path (ctx, "BISECT_TERMS", path, sizeof path) < 0) return;
    FILE *f = bgit_fopen (path, "r");
    if (!f) return;
    state->have_terms = 1;
    char line[64];
    if (bgit_fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = '\0';
        if (*line) snprintf (state->bad_term, sizeof state->bad_term, "%s", line);
    }
    if (bgit_fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = '\0';
        if (*line) snprintf (state->good_term, sizeof state->good_term, "%s", line);
    }
    fclose (f);
}

/* The verdicts so far, read from the refs that hold them. */
static int
git_bisect_load (git_context *ctx, struct git_bisect *state)
{
    memset (state, 0, sizeof *state);
    state->ctx = ctx;
    git_bisect_terms (ctx, state);
    char path[4096];
    unsigned char *names = NULL;
    size_t len = 0;
    int wrong;
    if (git_bisect_path (ctx, "BISECT_NAMES", path, sizeof path) == 0 &&
        bgit_state_slurp (path, &names, &len) < 0) {
        int why = errno;
        /* With other paths another commit would be found. */
        if (git_bisect_running (ctx)) {
            fflush (stdout);
            fprintf (stderr, "fatal: could not open '.git/BISECT_NAMES' for reading: %s\n",
                     strerror (why));
            fflush (stderr);
            bgit_lock_release_all ();
            _exit (GIT_EXIT_FATAL);
        }
    }
    char *line = strndup (names ? (char *) names : "", names ? strcspn ((char *) names, "\n") : 0);
    free (names);
    state->paths = line ? git_sq_words (line, &wrong) : NULL;
    free (line);
    if (state->paths && !strcmp (state->paths->word->word, "--")) {
        WORD_LIST *dashes = state->paths;
        state->paths = dashes->next;
        dashes->next = NULL;
        dispose_words (dashes);
    }
    state->first_parent = git_bisect_has (ctx, "BISECT_FIRST_PARENT");
    state->no_checkout = git_bisect_has (ctx, "BISECT_HEAD");
    bgit_ref *refs = NULL;
    size_t n = 0, term = strlen (state->good_term);
    if (bgit_refs_list (&ctx->repo, "refs/bisect/", &refs, &n) != 0) return 0;
    for (size_t i = 0; i < n; i++) {
        const char *name = refs[i].name + strlen ("refs/bisect/");
        if (!strcmp (name, state->bad_term)) memcpy (state->bad, refs[i].sha, 41);
        else if (!strncmp (name, state->good_term, term) && name[term] == '-') {
            char (*grown)[41] = realloc (state->good,
                                         (state->n_good + 1) * sizeof *grown);
            if (!grown) break;
            state->good = grown;
            memcpy (state->good[state->n_good++], refs[i].sha, 41);
        } else if (!strncmp (name, "skip-", 5)) {
            char (*grown)[41] = realloc (state->skipped,
                                         (state->n_skipped + 1) * sizeof *grown);
            if (!grown) break;
            state->skipped = grown;
            memcpy (state->skipped[state->n_skipped++], refs[i].sha, 41);
        }
    }
    bgit_refs_free (refs, n);
    return 0;
}

/* How many steps git says are roughly left, which is its own estimate over
   the size of the set rather than a logarithm outright. */
static int
git_bisect_steps (int all)
{
    if (all < 3) return 0;
    int n = 0;
    while ((1 << (n + 1)) <= all) n++;
    int e = 1 << n;
    int x = all - e;
    return e < 3 * x ? n : n - 1;
}

/* The commits still in question, in the order git rev-list has them: reachable
   from the bad one, not reachable from any good one. INSIDE has for each those
   of its parents that are in the list too. With paths, SAME marks those that do
   not change them, and a merge stands for the one parent it has them from. */
struct git_bisect_list {
    char (*ids)[41];
    int **inside, *held;
    char *same;
    size_t n, n_same;
};

static void
git_bisect_list_free (struct git_bisect_list *list)
{
    for (size_t k = 0; list->inside && k < list->n; k++) free (list->inside[k]);
    free (list->ids);
    free (list->inside);
    free (list->held);
    free (list->same);
    memset (list, 0, sizeof *list);
}

static int
git_bisect_candidates (struct git_bisect *state, struct git_bisect_list *list)
{
    git_context *ctx = state->ctx;
    struct git_walk walk, known;
    memset (list, 0, sizeof *list);
    if (!*state->bad) return 0;
    memset (&walk, 0, sizeof walk);
    memset (&known, 0, sizeof known);
    const char *bad = state->bad;
    const char **good = xmalloc ((state->n_good + 1) * sizeof *good);
    for (size_t i = 0; i < state->n_good; i++) good[i] = state->good[i];
    walk.first_parent = state->first_parent;
    int rc = git_walk_start (ctx, &walk, &bad, 1, good, (int) state->n_good);
    size_t cap = 0;
    char id[41];
    int got = 0;
    while (rc >= 0 && (got = git_walk_take (ctx, &walk, id)) > 0)
        rc = git_ids_add (&list->ids, &list->n, &cap, id);
    free (good);
    if (rc < 0 || got < 0) {
        git_walk_release (&walk);
        git_bisect_list_free (list);
        return -1;
    }
    const char *paths[git_words (state->paths)];
    for (WORD_LIST *p = state->paths; p; p = p->next) paths[walk.n_paths++] = p->word->word;
    walk.paths = paths;
    size_t n = list->n;
    list->inside = xmalloc ((n + 1) * sizeof *list->inside);
    list->held = xmalloc ((n + 1) * sizeof *list->held);
    list->same = xmalloc (n + 1);
    for (size_t k = 0; k < n; k++) git_walk_seen (&known, list->ids[k]);
    for (size_t k = 0; k < n; k++) {
        int count;
        char (*parents)[41] = git_parents_kept (ctx, list->ids[k], &count);
        if (state->first_parent && count > 1) count = 1;
        list->same[k] = walk.n_paths && !git_walk_simplify (ctx, &walk, list->ids[k], parents, &count);
        list->inside[k] = xmalloc ((size_t) (count + 1) * sizeof *list->inside[k]);
        list->held[k] = 0;
        for (int i = 0; i < count; i++) {
            long at = git_walk_find (&known, parents[i]);
            if (at >= 0) list->inside[k][list->held[k]++] = (int) at;
        }
        free (parents);
    }
    git_walk_release (&known);
    /* What only a way led to that the paths do not come by is no candidate. */
    if (walk.n_paths && n) {
        int *place = xmalloc (n * sizeof *place), *pending = xmalloc (n * sizeof *pending);
        size_t kept = 0, waiting = 0;
        for (size_t k = 0; k < n; k++) place[k] = -1;
        for (size_t k = 0; k < n; k++)
            if (!strcmp (list->ids[k], state->bad)) { place[k] = 0; pending[waiting++] = (int) k; }
        while (waiting) {
            int here = pending[--waiting];
            for (int i = 0; i < list->held[here]; i++)
                if (place[list->inside[here][i]] < 0) {
                    place[list->inside[here][i]] = 0;
                    pending[waiting++] = list->inside[here][i];
                }
        }
        for (size_t k = 0; k < n; k++) if (!place[k]) place[k] = (int) kept++;
        for (size_t k = 0; k < n; k++) {
            int to = place[k];
            if (to < 0) { free (list->inside[k]); continue; }
            memmove (list->ids[to], list->ids[k], 41);
            list->inside[to] = list->inside[k];
            list->held[to] = list->held[k];
            list->same[to] = list->same[k];
            for (int i = 0; i < list->held[to]; i++) list->inside[to][i] = place[list->inside[to][i]];
            list->n_same += (size_t) list->same[to];
        }
        list->n = kept;
        free (place);
        free (pending);
    }
    git_walk_release (&walk);
    return 0;
}

struct git_bisect_weighed { char id[41]; int distance; };

static int
git_bisect_weighed_order (const void *a, const void *b)
{
    const struct git_bisect_weighed *x = a, *y = b;
    return x->distance != y->distance ? (x->distance < y->distance ? 1 : -1)
                                      : strcmp (x->id, y->id);
}

static int git_bisect_subject (git_context *ctx, const char *id, char *out, size_t outsz);

/* What the first bad commit may be when every one that is left was skipped:
   the ones that would have told most come first, the bad one last. */
static void
git_bisect_name_left (const struct git_bisect *state, const struct git_bisect_list *list,
                      const int *weights)
{
    struct git_bisect_weighed *left = xmalloc (list->n * sizeof *left);
    size_t n = 0;
    int all = (int) (list->n - list->n_same);
    for (size_t i = 0; i < list->n; i++) {
        if (list->same[i]) continue;
        memcpy (left[n].id, list->ids[i], 41);
        left[n].distance = weights[i] < all - weights[i] ? weights[i] : all - weights[i];
        if (!strcmp (list->ids[i], state->bad)) left[n].distance = -1;
        n++;
    }
    qsort (left, n, sizeof *left, git_bisect_weighed_order);
    printf ("There are only 'skip'ped commits left to test.\n"
            "The first %s commit could be any of:\n", state->bad_term);
    git_bisect_note (state->ctx, "# only skipped commits left to test\n");
    for (size_t i = 0; i < n; i++) printf ("%s\n", left[i].id);
    /* The log has all of them, whatever the paths. */
    for (size_t i = 0; i < list->n; i++) {
        char subject[4096] = "";
        git_bisect_subject (state->ctx, list->ids[i], subject, sizeof subject);
        git_bisect_note (state->ctx, "# possible first %s commit: [%s] %s\n", state->bad_term,
                         list->ids[i], subject);
    }
    printf ("We cannot bisect more!\n");
    free (left);
}

static enum { GIT_BISECT_GOES_ON, GIT_BISECT_FOUND, GIT_BISECT_SKIPPED } git_bisect_end;

/* How many of the candidates the merge AT reaches, itself included. */
static int
git_bisect_reached (const struct git_bisect_list *list, int at, int *pending,
                    int *marks)
{
    int n_pending = 0, reached = 0;
    pending[n_pending++] = at;
    marks[at] = at + 1;
    while (n_pending) {
        int here = pending[--n_pending];
        reached += !list->same[here];
        for (int i = 0; i < list->held[here]; i++)
            if (marks[list->inside[here][i]] != at + 1) {
                marks[list->inside[here][i]] = at + 1;
                pending[n_pending++] = list->inside[here][i];
            }
    }
    return reached;
}

/* Which of the candidates to test next: the one that halves the set best.

   Each commit's weight is how many of the set it reaches, itself included.
   A commit with a single parent in the set takes its parent's weight and one
   more; only where two lines of history meet does the count have to be made
   by walking, so that what they share is not counted twice. The merges are
   counted first, from the oldest on, then the rest, and the first to halve
   the set is taken as it is. Without one, the best is, and of two alike the
   older, or once something was skipped the one with the lower id. Returns -1 when there is none, and -2 after saying so when what is
   left has all been skipped. */
static long
git_bisect_choose (struct git_bisect *state, const struct git_bisect_list *list, int *weight_out)
{
    size_t n = list->n;
    int all = (int) (n - list->n_same);
    char (*ids)[41] = list->ids;
    *weight_out = 0;
    if (!all) return -1;
    int *weights = xmalloc (n * sizeof *weights);
    int *pending = xmalloc (n * sizeof *pending), *marks = xmalloc (n * sizeof *marks);
    char *skipped = xmalloc (n);
    long best = -1, half = -1, end = -1;
    for (size_t k = 0; k < n; k++) {
        weights[k] = list->held[k] ? -1 : !list->same[k];
        marks[k] = 0;
        skipped[k] = 0;
        if (!strcmp (ids[k], state->bad)) end = (long) k;
        for (size_t i = 0; i < state->n_skipped && !skipped[k]; i++)
            skipped[k] = !strcmp (ids[k], state->skipped[i]);
    }
#define GIT_BISECT_HALVES(k) (!state->n_skipped && !list->same[k] && (long) (k) != end && \
                              abs (2 * weights[k] - all) <= 1)
    for (size_t k = n; k-- > 0 && half < 0;)
        if (list->held[k] > 1) {
            weights[k] = git_bisect_reached (list, (int) k, pending, marks);
            if (GIT_BISECT_HALVES (k)) half = (long) k;
        }
    for (int more = 1; more && half < 0;) {
        more = 0;
        for (size_t k = n; k-- > 0 && half < 0;)
            if (weights[k] < 0 && weights[list->inside[k][0]] >= 0) {
                weights[k] = weights[list->inside[k][0]] + !list->same[k];
                more = 1;
                if (GIT_BISECT_HALVES (k)) half = (long) k;
            }
    }
#undef GIT_BISECT_HALVES
    if (half >= 0) {
        best = half;
        *weight_out = weights[half];
    } else {
        int best_distance = -1, any_distance = -1;
        long any = -1;
        for (size_t k = n; k-- > 0;) {
            if ((long) k == end || list->same[k]) continue;
            int distance = weights[k] < all - weights[k] ? weights[k] : all - weights[k];
            /* What is left is said as if nothing had been skipped. */
            if (distance > any_distance ||
                (state->n_skipped && distance == any_distance && strcmp (ids[k], ids[any]) < 0)) {
                any_distance = distance;
                any = (long) k;
                *weight_out = weights[k];
            }
            if (!skipped[k] &&
                (distance > best_distance ||
                 (state->n_skipped && distance == best_distance &&
                  strcmp (ids[k], ids[best]) < 0))) {
                best_distance = distance;
                best = (long) k;
            }
        }
        if (best < 0 && (any >= 0 || (end >= 0 && skipped[end]))) {
            git_bisect_name_left (state, list, weights);
            git_bisect_end = GIT_BISECT_SKIPPED;
            best = -2;
        }
    }
    free (weights);
    free (pending);
    free (marks);
    free (skipped);
    return best;
}

/* Put the working tree on a commit without saying anything about it, which
   is what bisect does between one verdict and the next. */
static int
git_bisect_checkout (git_context *ctx, const char *commit)
{
    struct git_state state;
    git_index_locks = 1;
    if (git_state_load (ctx, &state) < 0) return -1;
    int rc = git_switched (ctx, &state, git_switch_to (ctx, &state, commit, 1, 0));
    git_state_release (&state);
    return rc ? -1 : 0;
}

/* The subject line of a commit, for the lines bisect prints about one. */
static int
git_bisect_subject (git_context *ctx, const char *id, char *out, size_t outsz)
{
    struct git_commit commit;
    if (git_commit_read (ctx, id, &commit) < 0) return -1;
    git_subject (&commit, out, outsz);
    git_commit_release (&commit);
    return 0;
}

/* Put COMMIT out for testing. */
static int
git_bisect_test (struct git_bisect *state, const char *commit)
{
    git_context *ctx = state->ctx;
    char subject[4096] = "", text[64];
    git_bisect_subject (ctx, commit, subject, sizeof subject);
    snprintf (text, sizeof text, "%s\n", commit);
    git_bisect_write (ctx, "BISECT_EXPECTED_REV", text);
    fflush (stdout);
    if (state->no_checkout) {
        if (bgit_ref_set (&ctx->repo, "BISECT_HEAD", commit, NULL) < 0) return GIT_EXIT_FATAL;
    } else if (git_bisect_checkout (ctx, commit) < 0) return 1;
    printf ("[%s] %s\n", commit, subject);
    return 0;
}

/* What the two ends have in common has to be good, or the answer the bisection
   would give means nothing. Where a good commit is not behind the bad one, this
   puts the place they part from out for testing. Asked until the answer is yes.
   Returns 0 when it is, -1 with a commit put out, or a status. */
static int
git_bisect_ends_fit (struct git_bisect *state)
{
    git_context *ctx = state->ctx;
    char path[4096], (*bases)[41] = NULL, expected[64] = "";
    size_t n = 0;
    int behind = 1, status = 0;
    if (git_bisect_path (ctx, "BISECT_ANCESTORS_OK", path, sizeof path) < 0)
        return GIT_EXIT_FATAL;
    if (access (path, F_OK) == 0) return 0;
    const char **good = xmalloc (state->n_good * sizeof *good);
    for (size_t i = 0; i < state->n_good; i++) {
        good[i] = state->good[i];
        int is = behind ? bgit_is_ancestor (&ctx->odb, good[i], state->bad) : 0;
        if (is < 0) status = GIT_EXIT_FATAL;
        if (is <= 0) behind = 0;
    }
    if (!behind && !status &&
        bgit_merge_bases_many (&ctx->odb, state->bad, good, state->n_good, &bases, &n) < 0)
        status = GIT_EXIT_FATAL;
    free (good);
    struct git_text all = { NULL, 0, 0 };
    git_text_put (&all, "");
    for (size_t i = 0; i < state->n_good; i++)
        git_text_printf (&all, "%s%s", i ? " " : "", state->good[i]);
    git_bisect_read_line (ctx, "BISECT_EXPECTED_REV", expected, sizeof expected);
    for (size_t i = 0; i < n && !status; i++) {
        size_t k = 0;
        if (!strcmp (bases[i], state->bad)) {
            fflush (stdout);
            status = 3;
            if (strcmp (expected, state->bad)) {
                fprintf (stderr, "Some %s revs are not ancestors of the %s rev.\n"
                                 "git bisect cannot work properly in this case.\n"
                                 "Maybe you mistook %s and %s revs?\n",
                         state->good_term, state->bad_term, state->good_term,
                         state->bad_term);
                status = 1;
            } else if (!strcmp (state->bad_term, "bad") && !strcmp (state->good_term, "good"))
                fprintf (stderr, "The merge base %s is bad.\nThis means the bug has been "
                                 "fixed between %s and [%s].\n", state->bad, state->bad, all.s);
            else if (!strcmp (state->bad_term, "new") && !strcmp (state->good_term, "old"))
                fprintf (stderr, "The merge base %s is new.\nThe property has changed "
                                 "between %s and [%s].\n", state->bad, state->bad, all.s);
            else
                fprintf (stderr, "The merge base %s is %s.\nThis means the first '%s' commit "
                                 "is between %s and [%s].\n", state->bad, state->bad_term,
                         state->good_term, state->bad, all.s);
            break;
        }
        while (k < state->n_good && strcmp (state->good[k], bases[i])) k++;
        if (k < state->n_good) continue;
        for (k = 0; k < state->n_skipped && strcmp (state->skipped[k], bases[i]);) k++;
        if (k < state->n_skipped) {
            fflush (stdout);
            fprintf (stderr, "warning: the merge base between %s and [%s] must be skipped.\n"
                             "So we cannot be sure the first %s commit is between %s and %s.\n"
                             "We continue anyway.\n", state->bad, all.s, state->bad_term,
                     bases[i], state->bad);
            continue;
        }
        printf ("Bisecting: a merge base must be tested\n");
        status = git_bisect_test (state, bases[i]);
        if (!status) status = -1;
    }
    free (bases);
    free (all.s);
    if (!status) git_bisect_write (ctx, "BISECT_ANCESTORS_OK", "");
    return status;
}

/* Say what is still to be told before there is something to test; 1 when there
   is nothing missing. */
static int
git_bisect_waits (struct git_bisect *state)
{
    char text[128];
    /* These say good and bad whatever the two ends have been called, which is
       what git says. */
    if (*state->bad && state->n_good) return 0;
    if (!*state->bad && !state->n_good)
        snprintf (text, sizeof text, "waiting for both good and bad commits");
    else if (!*state->bad)
        snprintf (text, sizeof text, "waiting for bad commit, %zu good commit%s known",
                  state->n_good, state->n_good == 1 ? "" : "s");
    else snprintf (text, sizeof text, "waiting for good commit(s), bad commit known");
    printf ("status: %s\n", text);
    git_bisect_note (state->ctx, "# status: %s\n", text);
    return 1;
}

/* Either put the next commit out for testing or name the first bad one. */
static int
git_bisect_step (struct git_bisect *state)
{
    git_context *ctx = state->ctx;
    git_bisect_end = GIT_BISECT_GOES_ON;
    int sure = state->n_good ? git_bisect_ends_fit (state) : 0;
    if (sure) return sure < 0 ? 0 : sure;

    struct git_bisect_list list;
    if (git_bisect_candidates (state, &list) < 0) return GIT_EXIT_FATAL;
    int weight = 0, all = (int) (list.n - list.n_same);
    long best = git_bisect_choose (state, &list, &weight);
    char chosen[41] = "";
    if (best >= 0) memcpy (chosen, list.ids[best], 41);
    size_t n = list.n;
    int changed = 0;            /* does the bad one itself change the paths? */
    for (size_t k = 0; k < n; k++)
        if (!strcmp (list.ids[k], state->bad)) changed = !list.same[k];
    git_bisect_list_free (&list);
    if (best == -2) return 2;
    if (!n) {
        /* Even the bad one is reached from a good one. */
        printf ("%s was both %s and %s\n", state->bad, state->good_term, state->bad_term);
        return 1;
    }
    if (best < 0 && !changed) {
        fflush (stdout);
        fprintf (stderr, "No testable commit found.\nMaybe you started with bad path arguments?\n");
        return 4;
    }
    if (best < 0) {
        /* Nothing left to try: the bad commit is the first one. */
        char subject[4096] = "";
        git_bisect_subject (ctx, state->bad, subject, sizeof subject);
        git_bisect_end = GIT_BISECT_FOUND;
        printf ("%s is the first %s commit\n", state->bad, state->bad_term);
        git_bisect_note (ctx, "# first %s commit: [%s] %s\n",
                         state->bad_term,
                         state->bad, subject);
        struct git_commit commit;
        if (git_commit_read (ctx, state->bad, &commit) == 0) {
            struct git_diff_format diff;
            git_diff_format_init (&diff);
            diff.stat = 1;
            diff.summary = 1;
            diff.merges = GIT_MERGES_FIRST;
            struct git_date_format date;
            git_date_format_set (&date, "default");
            struct git_pretty pretty;
            git_pretty_init (&pretty);
            git_print_commit (ctx, stdout, &commit, &pretty, &date,
                              GIT_DECORATE_NO, 0, &diff, NULL, 0);
            git_commit_release (&commit);
        }
        return 0;
    }
    int left = all - weight - 1;
    int steps = git_bisect_steps (all);
    printf ("Bisecting: %d revision%s left to test after this (roughly %d "
            "step%s)\n", left, left == 1 ? "" : "s", steps,
            steps == 1 ? "" : "s");
    return git_bisect_test (state, chosen);
}

/* What follows a verdict: the next step, or what is missing for one. */
static int
git_bisect_go_on (struct git_bisect *state)
{
    git_bisect_end = GIT_BISECT_GOES_ON;
    return git_bisect_waits (state) ? 0 : git_bisect_step (state);
}

/* What `git bisect run` runs. git hands the words to the system; here they
   go through this shell, so that a builtin can be the test — which is the
   only kind of command there is in a tree with nothing else in it. */
static int git_sq_quote (const char *word, char *out, size_t outsz);

static char *
git_quoted_words (WORD_LIST *words)
{
    struct git_text line = { NULL, 0, 0 };
    git_text_put (&line, "");
    for (WORD_LIST *p = words; p; p = p->next) {
        size_t room = strlen (p->word->word) * 4 + 3;
        char *quoted = xmalloc (room);
        git_sq_quote (p->word->word, quoted, room);
        if (p != words) git_text_put (&line, " ");
        git_text_put (&line, quoted);
        free (quoted);
    }
    return line.s;
}

static int
git_bisect_run_words (WORD_LIST *words)
{
    char *script = git_quoted_words (words);
    fflush (stdout);
    fflush (stderr);
    pid_t child = fork ();
    if (child < 0) return -1;
    if (!child) {
        git_restore_caller_pipe ();
        array_needs_making = 1;
        maybe_make_export_env ();
        const char *argv[6];
        int n = 0;
        argv[n++] = "bash";
        argv[n++] = "--noprofile";
        argv[n++] = "--norc";
        argv[n++] = "-c";
        argv[n++] = script;
        argv[n] = NULL;
        execve ("/proc/self/exe", (char *const *) argv, export_env);
        _exit (127);
    }
    free (script);
    int status = 0;
    while (bos_waitpid (child, &status, 0) < 0 && errno == EINTR) ;
    if (!WIFEXITED (status)) return 128 + (WIFSIGNALED (status) ? WTERMSIG (status) : 0);
    return WEXITSTATUS (status);
}

/* A command that cannot be run ends with 126 or 127. So does one that is only
   not there in the commits that are bad; whether it runs on a good one tells
   the two apart. Returns 0 when it does. */
static int
git_bisect_run_known (struct git_bisect *state, WORD_LIST *words, int status)
{
    char subject[4096] = "", now[41];
    if (!state->n_good || bgit_ref_resolve (&state->ctx->repo, "HEAD", now, NULL) < 0)
        return -1;
    const char *places[2] = { state->good[0], now };
    int again = -1;
    for (int i = 0; i < 2; i++) {
        *subject = '\0';
        git_bisect_subject (state->ctx, places[i], subject, sizeof subject);
        if (git_bisect_checkout (state->ctx, places[i]) < 0) return -1;
        printf ("[%s] %s\n", places[i], subject);
        if (i) break;
        char *shown = git_quoted_words (words);
        printf ("running %s\n", shown);
        free (shown);
        again = git_bisect_run_words (words);
        fflush (stdout);
        if (again < 0 || again >= 128)
            fprintf (stderr, "error: unable to verify %s on good revision\n",
                     words->word->word);
        else if (again == status)
            fprintf (stderr, "error: bogus exit code %d for good revision\n", status);
        fflush (stderr);
    }
    return again < 0 || again >= 128 || again == status ? -1 : 0;
}

/* Record a verdict as the ref that holds it, and say so in the log: BAD is 1,
   0 for a good one, -1 for a skipped one. NAME, if any, is how the command that
   gave it goes into the log. */
static int
git_bisect_verdict (struct git_bisect *state, int bad, const char *id, const char *name)
{
    char ref[4096], subject[4096] = "", (*grown)[41];
    const char *term = bad < 0 ? "skip" : bad ? state->bad_term : state->good_term;
    if (bad > 0) snprintf (ref, sizeof ref, "refs/bisect/%s", term);
    else snprintf (ref, sizeof ref, "refs/bisect/%s-%s", term, id);
    if (bgit_ref_set (&state->ctx->repo, ref, id, NULL) < 0) return GIT_EXIT_FATAL;
    git_bisect_subject (state->ctx, id, subject, sizeof subject);
    git_bisect_note (state->ctx, "# %s: [%s] %s\n", term, id, subject);
    if (name) git_bisect_note (state->ctx, "git bisect %s %s\n", term, name);
    if (bad > 0) {
        memcpy (state->bad, id, 41);
        return 0;
    }
    char (**list)[41] = bad ? &state->skipped : &state->good;
    size_t *n = bad ? &state->n_skipped : &state->n_good;
    for (size_t i = 0; i < *n; i++) if (!strcmp ((*list)[i], id)) return 0;
    grown = realloc (*list, (*n + 1) * sizeof *grown);
    if (!grown) return GIT_EXIT_FATAL;
    *list = grown;
    memcpy (grown[(*n)++], id, 41);
    return 0;
}

/* Remove what was written down of a bisection. */
static void
git_bisect_clean (git_context *ctx)
{
    static const char *const names[] = {
        "BISECT_START", "BISECT_TERMS", "BISECT_NAMES", "BISECT_LOG", "BISECT_EXPECTED_REV",
        "BISECT_ANCESTORS_OK", "BISECT_HEAD", "BISECT_FIRST_PARENT", "BISECT_RUN"
    };
    bgit_ref *refs = NULL;
    size_t n = 0;
    if (bgit_refs_list (&ctx->repo, "refs/bisect/", &refs, &n) == 0) {
        for (size_t i = 0; i < n; i++)
            bgit_ref_delete (&ctx->repo, refs[i].name, NULL, NULL);
        bgit_refs_free (refs, n);
    }
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) git_bisect_remove (ctx, names[i]);
}

/* Check out where the bisection started, or TARGET. */
static int
git_bisect_back (git_context *ctx, const char *target)
{
    struct git_state state;
    if (git_state_load (ctx, &state) < 0) return -1;
    int rc = git_switched (ctx, &state, git_switch_to_saying (ctx, &state, target, 0, 0, 1));
    git_state_release (&state);
    fflush (stdout);
    return rc;
}

/* Take the bisection down: the refs, the files, and back to where it
   started. */
static int
git_bisect_reset (git_context *ctx, const char *target)
{
    char where[4096] = "", id[41], commit[41];
    if (target) {
        git_resolve_quiet++;
        int known = git_resolve (ctx, target, id, NULL) == 0 &&
                    bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) == 0;
        git_resolve_quiet--;
        if (!known) {
            fprintf (stderr, "error: '%s' is not a valid commit\n", target);
            return 1;
        }
    } else {
        git_bisect_read_line (ctx, "BISECT_START", where, sizeof where);
        if (*where) target = where;
    }
    if (target && !git_bisect_has (ctx, "BISECT_HEAD") && git_bisect_back (ctx, target)) {
        fprintf (stderr, "error: could not check out original HEAD '%s'. Try 'git bisect "
                         "reset <commit>'.\n", target);
        return 1;
    }
    git_bisect_clean (ctx);
    return 0;
}

static int
git_bisect_error (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs ("error: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    return 1;
}

static int
git_word_among (const char *word, const char *const *words)
{
    while (*words && strcmp (*words, word)) words++;
    return *words != NULL;
}

/* May the two ends be called this? Writes it down when they may. */
static int
git_bisect_terms_write (git_context *ctx, struct git_bisect *state)
{
    static const char *const commands[] = {
        "help", "start", "skip", "next", "reset", "visualize", "view", "replay", "log", "run",
        "terms", NULL
    };
    static const char *const news[] = { "bad", "new", NULL }, *const olds[] = { "good", "old", NULL };
    char text[160];
    if (!strcmp (state->bad_term, state->good_term))
        return git_bisect_error ("please use two different terms");
    for (int old = 0; old < 2; old++) {
        const char *term = old ? state->good_term : state->bad_term;
        snprintf (text, sizeof text, "refs/bisect/%s", term);
        if (!bgit_ref_name_ok (text)) return git_bisect_error ("'%s' is not a valid term", term);
        if (git_word_among (term, commands))
            return git_bisect_error ("can't use the builtin command '%s' as a term", term);
        if (git_word_among (term, old ? news : olds))
            return git_bisect_error ("can't change the meaning of the term '%s'", term);
    }
    snprintf (text, sizeof text, "%s\n%s\n", state->bad_term, state->good_term);
    state->have_terms = 1;
    return git_bisect_write (ctx, "BISECT_TERMS", text) < 0 ? GIT_EXIT_FATAL : 0;
}

/* The word of a verdict settles what the ends are called, when that is still
   open. Returns 1 for an end, 0 for another word. */
static int
git_bisect_word (git_context *ctx, struct git_bisect *state, const char *word)
{
    int is_new = !strcmp (word, "new") || !strcmp (word, "old");
    if (!state->have_terms && (is_new || !strcmp (word, "bad") || !strcmp (word, "good"))) {
        strcpy (state->bad_term, is_new ? "new" : "bad");
        strcpy (state->good_term, is_new ? "old" : "good");
        git_bisect_terms_write (ctx, state);
    }
    return state->have_terms && (!strcmp (word, state->bad_term) || !strcmp (word, state->good_term));
}

/* Begin a bisection. All that is wrong with the words comes before anything
   moves. */
static int
git_bisect_start (git_context *ctx, WORD_LIST *args)
{
    struct git_bisect state;
    char (*ids)[41] = xmalloc (git_words (args) * sizeof *ids), id[41], text[4200];
    size_t n = 0;
    int dashes = 0, terms = 0, rc = 0, no_checkout = ctx->repo.work_tree == NULL, first_parent = 0;
    WORD_LIST *p = args;
    memset (&state, 0, sizeof state);
    state.ctx = ctx;
    strcpy (state.bad_term, "bad");
    strcpy (state.good_term, "good");
    for (WORD_LIST *q = args; q; q = q->next) dashes |= !strcmp (q->word->word, "--");
    for (; p && !rc; p = p->next) {
        const char *w = p->word->word, *value = NULL;
        if (!strcmp (w, "--")) break;
        if (!strncmp (w, "--term-", 7)) {
            static const char *const names[] = { "new", "bad", "old", "good" };
            size_t len = strcspn (w + 7, "=");
            int which = 0;
            while (which < 4 && (strlen (names[which]) != len || strncmp (names[which], w + 7, len))) which++;
            if (which < 4) {
                if (w[7 + len]) value = w + 8 + len;
                else if (p->next) value = (p = p->next)->word->word;
                else {
                    rc = git_bisect_error ("'' is not a valid term");
                    break;
                }
                char *term = which < 2 ? state.bad_term : state.good_term;
                if (snprintf (term, sizeof state.bad_term, "%s", value) >= (int) sizeof state.bad_term)
                    rc = git_bisect_error ("'%s' is not a valid term", value);
                terms = 1;
                continue;
            }
        }
        if (!strcmp (w, "--no-checkout")) no_checkout = 1;
        else if (!strcmp (w, "--first-parent")) first_parent = 1;
        else if (!strncmp (w, "--", 2)) rc = git_bisect_error ("unrecognized option: '%s'", w);
        else {
            /* What is no commit is a path, and so is all behind it. */
            enum bgit_type type = BGIT_COMMIT;
            git_resolve_quiet++;
            int known = git_resolve (ctx, w, id, NULL) == 0;
            int commit = known && bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, ids[n]) == 0;
            git_resolve_quiet--;
            if (commit) { n++; continue; }
            if (known && bgit_object_type (&ctx->odb, id, &type) == 0 && type == BGIT_TREE)
                git_bisect_error ("%s^{commit}: expected commit type, but the object dereferences "
                                  "to %s type", w, bgit_type_name (type));
            if (!dashes) break;
            rc = git_fatal ("'%s' does not appear to be a valid revision", w);
        }
    }
    if (rc) { free (ids); return rc; }

    char where[4096] = "", head[41];
    git_bisect_read_line (ctx, "BISECT_START", where, sizeof where);
    if (*where) {
        if (!no_checkout && git_bisect_back (ctx, where)) {
            free (ids);
            return git_bisect_error ("checking out '%s' failed. Try 'git bisect start "
                                     "<valid-branch>'.", where);
        }
    } else {
        /* Where to go back to: the branch that is checked out, or the commit
           if HEAD is detached. */
        char *symref = NULL;
        if (bgit_ref_resolve (&ctx->repo, "HEAD", head, &symref) != 0) {
            free (symref);
            free (ids);
            return git_bisect_error ("bad HEAD - strange symbolic ref");
        }
        snprintf (where, sizeof where, "%s", symref && !strncmp (symref, "refs/heads/", 11)
                                             ? symref + 11 : head);
        free (symref);
    }
    git_bisect_clean (ctx);
    snprintf (text, sizeof text, "%s\n", where);
    git_bisect_write (ctx, "BISECT_START", text);
    if (first_parent) git_bisect_write (ctx, "BISECT_FIRST_PARENT", "\n");
    if (no_checkout && bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL) == 0)
        bgit_ref_set (&ctx->repo, "BISECT_HEAD", head, NULL);
    struct git_text line = { NULL, 0, 0 };
    git_text_put (&line, "");
    /* git writes them down when there are two words or more, the -- counted. */
    if (p && p->next) {
        char *quoted = git_quoted_words (p);
        git_text_printf (&line, " %s", quoted);
        free (quoted);
    }
    git_text_put (&line, "\n");
    git_bisect_write (ctx, "BISECT_NAMES", line.s);
    free (line.s);
    for (size_t i = 0; i < n && !rc; i++) rc = git_bisect_verdict (&state, !i, ids[i], NULL);
    int begun = 0;
    if (!rc && (terms || n)) rc = git_bisect_terms_write (ctx, &state);
    if (!rc) {
        /* The transcript keeps the command as it was given, so that a replay
           does the same thing again. */
        char *quoted = git_quoted_words (args);
        git_bisect_note (ctx, "git bisect start%s%s\n", args ? " " : "", quoted);
        free (quoted);
        git_bisect_release (&state);
        git_bisect_load (ctx, &state);
        begun = 1;
        rc = git_bisect_go_on (&state);
    }
    git_bisect_release (&state);
    free (ids);
    if (rc && begun) git_bisect_clean (ctx);
    return rc;
}

/* `git bisect terms`: what the two ends are called. */
static int
git_bisect_say_terms (const struct git_bisect *state, const char *which)
{
    if (!state->have_terms) return git_bisect_error ("no terms defined");
    if (!which)
        printf ("Your current terms are %s for the old state\nand %s for the new state.\n",
                state->good_term, state->bad_term);
    else if (!strcmp (which, "--term-good") || !strcmp (which, "--term-old"))
        printf ("%s\n", state->good_term);
    else if (!strcmp (which, "--term-bad") || !strcmp (which, "--term-new"))
        printf ("%s\n", state->bad_term);
    else return git_bisect_error ("invalid argument %s for 'git bisect terms'.\nSupported options "
                                  "are: --term-good|--term-old and --term-bad|--term-new.", which);
    return 0;
}

/* Take the commits that a verdict names, a range among them for skip, into
   *IDS. */
static int
git_bisect_named (struct git_bisect *state, WORD_LIST *words, int ranges, char (**ids)[41], size_t *n)
{
    git_context *ctx = state->ctx;
    size_t cap = 0;
    char id[41], commit[41];
    for (; words; words = words->next) {
        const char *w = words->word->word, *dots = ranges ? strstr (w, "..") : NULL;
        if (dots) {
            char *from = savestring (w);
            from[dots - w] = '\0';
            const char *start = dots[2] ? dots + 2 : "HEAD", *end = *from ? from : "HEAD";
            char (*list)[41] = NULL;
            size_t count = 0;
            git_resolve_quiet++;
            int rc = git_collect_commits (ctx, &start, 1, &end, 1, 0, -1, &list, &count);
            git_resolve_quiet--;
            free (from);
            for (size_t i = 0; !rc && i < count; i++) rc = git_ids_add (ids, n, &cap, list[i]);
            free (list);
            if (rc < 0)
                return git_fatal ("ambiguous argument '%s': unknown revision or path not in the "
                                  "working tree.\nUse '--' to separate paths from revisions, like "
                                  "this:\n'git <command> [<revision>...] -- [<file>...]'", w);
            continue;
        }
        git_resolve_quiet++;
        int known = git_resolve (ctx, w, id, NULL) == 0 &&
                    bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, commit) == 0;
        git_resolve_quiet--;
        if (!known) return git_bisect_error ("Bad rev input: %s", w);
        if (git_ids_add (ids, n, &cap, commit) < 0) return GIT_EXIT_FATAL;
    }
    return 0;
}

/* good, bad or skip, of the commits in WORDS or the one that is out. */
static int
git_bisect_judge (struct git_bisect *state, const char *verb, WORD_LIST *words)
{
    git_context *ctx = state->ctx;
    int bad = !strcmp (verb, "skip") ? -1 : !strcmp (verb, state->bad_term), rc;
    char (*ids)[41] = NULL, expected[64] = "";
    size_t n = 0;
    if (bad == 1 && words && words->next)
        return git_bisect_error ("'git bisect %s' can take only one argument.", verb);
    rc = words ? git_bisect_named (state, words, bad < 0, &ids, &n) : 0;
    if (!rc && !n) {            /* a range may have none */
        WORD_LIST *here = make_word_list (make_word (state->no_checkout ? "BISECT_HEAD" : "HEAD"), NULL);
        rc = git_bisect_named (state, here, 0, &ids, &n);
        dispose_words (here);
    }
    git_bisect_read_line (ctx, "BISECT_EXPECTED_REV", expected, sizeof expected);
    for (size_t i = 0; i < n && !rc; i++) {
        rc = git_bisect_verdict (state, bad, ids[i], ids[i]);
        /* Of another commit than the one that was out: what was asked about the
           ends has to be asked again. */
        if (*expected && strcmp (expected, ids[i])) {
            *expected = '\0';
            git_bisect_remove (ctx, "BISECT_EXPECTED_REV");
            git_bisect_remove (ctx, "BISECT_ANCESTORS_OK");
        }
    }
    free (ids);
    if (rc) return rc;
    git_bisect_release (state);         /* in the order of the refs again */
    git_bisect_load (ctx, state);
    return git_bisect_go_on (state);
}

/* Do again what a transcript says. */
static int
git_bisect_replay (git_context *ctx, const char *file)
{
    FILE *in = fopen (file, "r");
    if (!in) return git_bisect_error ("cannot read file '%s' for replaying", file);
    int rc = git_bisect_reset (ctx, NULL);
    char *line = NULL;
    size_t room = 0;
    struct git_bisect state;
    while (!rc && bgit_getline (&line, &room, in) > 0) {
        char *word = line + strspn (line, " \t"), *rest;
        if (strncmp (word, "git", 3) || (word[3] != ' ' && word[3] != '-') ||
            strncmp (word + 4, "bisect", 6) || !strchr (" \t\r\n", word[10])) continue;
        word += 10;
        word += strspn (word, " \t\r\n");
        if (!*word) continue;
        size_t len = strcspn (word, " \t\r\n");
        rest = word + len;
        if (*rest) *rest++ = '\0';
        rest += strspn (rest, " \t\r\n");
        for (len = strlen (rest); len && strchr (" \t\r\n", rest[len - 1]);) rest[--len] = '\0';
        if (!strcmp (word, "start")) {
            int wrong;
            WORD_LIST *words = git_sq_words (rest, &wrong);
            rc = git_bisect_start (ctx, words);
            dispose_words (words);
            continue;
        }
        git_bisect_load (ctx, &state);
        if (git_bisect_word (ctx, &state, word) || !strcmp (word, "skip")) {
            WORD_LIST *words = make_word_list (make_word (rest), NULL);
            char (*ids)[41] = NULL;
            size_t n = 0;
            rc = git_bisect_named (&state, words, 0, &ids, &n);
            if (!rc) rc = git_bisect_verdict (&state, !strcmp (word, "skip") ? -1
                                              : !strcmp (word, state.bad_term), ids[0], rest);
            free (ids);
            dispose_words (words);
        } else if (!strcmp (word, "terms")) rc = git_bisect_say_terms (&state, *rest ? rest : NULL);
        else rc = git_bisect_error ("'%s'?? what are you talking about?", word);
        git_bisect_release (&state);
    }
    free (line);
    fclose (in);
    if (rc) return rc;
    git_bisect_load (ctx, &state);
    rc = git_bisect_go_on (&state);
    git_bisect_release (&state);
    return rc;
}

static int git_run (WORD_LIST *list);

/* What is still in question, by git log or the command that is given. */
static int
git_bisect_view (struct git_bisect *state, WORD_LIST *args)
{
    WORD_LIST *words = NULL;
    char name[48];
    int paths = 0;
    if (!*state->bad || !state->n_good) return 1;
    if (!args || args->word->word[0] == '-') words = make_word_list (make_word ("log"), words);
    for (; args; args = args->next) {
        paths |= !strcmp (args->word->word, "--");
        words = make_word_list (make_word (args->word->word), words);
    }
    if (!paths) {
        words = make_word_list (make_word (state->bad), words);
        for (size_t i = 0; i < state->n_good; i++) {
            snprintf (name, sizeof name, "^%s", state->good[i]);
            words = make_word_list (make_word (name), words);
        }
    }
    words = REVERSE_LIST (words, WORD_LIST *);
    int rc = git_run (words);
    dispose_words (words);
    return rc;
}

/* A verdict of `git bisect run`: what it prints comes when it is done, behind
   what the checkout and its hook have to say. */
static int
git_bisect_told (struct git_bisect *state, const char *verdict)
{
    fflush (stdout);
    FILE *kept = tmpfile ();
    int out = kept ? fcntl (1, F_DUPFD_CLOEXEC, 10) : -1;
    if (out >= 0) dup2 (fileno (kept), 1);
    int rc = git_bisect_judge (state, verdict, NULL);
    fflush (stdout);
    if (out >= 0) {
        char text[4096];
        size_t n;
        dup2 (out, 1);
        close (out);
        rewind (kept);
        while ((n = fread (text, 1, sizeof text, kept)) > 0) fwrite (text, 1, n, stdout);
        fflush (stdout);
    }
    if (kept) fclose (kept);
    return rc;
}

/* Test one commit after the other by a command, until the answer is found. */
static int
git_bisect_run (git_context *ctx, struct git_bisect *state, WORD_LIST *words)
{
    int rc = !*state->bad || !state->n_good, first = 1;
    char *shown = git_quoted_words (words);
    while (!rc) {
        printf ("running %s\n", shown);
        fflush (stdout);
        int status = git_bisect_run_words (words);
        if (first && (status == 126 || status == 127) &&
            git_bisect_run_known (state, words, status) < 0) {
            rc = 1;
            break;
        }
        first = 0;
        if (status < 0 || status >= 128) {
            /* The test itself broke, which says nothing of the commit. */
            git_bisect_error ("bisect run failed: exit code %d from %s is < 0 or >= 128",
                              status, shown);
            rc = status < 0 ? 1 : 256 - status;
            break;
        }
        const char *verdict = status == 125 ? "skip" : status ? state->bad_term : state->good_term;
        rc = git_bisect_told (state, verdict);
        if (git_bisect_end == GIT_BISECT_SKIPPED) {
            git_bisect_error ("bisect run cannot continue any more");
            rc = 2;
        } else if (git_bisect_end == GIT_BISECT_FOUND) {
            printf ("bisect found first %s commit\n", "bad");
            rc = 0;
            break;
        } else if (rc)
            git_bisect_error ("bisect run failed: 'git bisect %s' exited with error code %d",
                              verdict, -rc);
    }
    free (shown);
    return rc;
}

static int
git_cmd_bisect (git_context *ctx, WORD_LIST *args)
{
    const char *usage =
        "git bisect start [--term-(new|bad)=<term>] [--term-(old|good)=<term>] [--no-checkout] "
        "[--first-parent] [<bad> [<good>...]] [--] [<path>...]\n"
        "   or: git bisect (bad|new|<term>) [<rev>]\n"
        "   or: git bisect (good|old|<term>) [<rev>...]\n"
        "   or: git bisect skip [(<rev>|<range>)...]\n"
        "   or: git bisect (next | log | reset [<commit>] | replay <file>)\n"
        "   or: git bisect terms [--term-(good|old) | --term-(bad|new)]\n"
        "   or: git bisect (visualize | view) [<log option>...]\n"
        "   or: git bisect run <cmd> [<arg>...]";
    if (!args || args->word->word[0] == '-') {
        fflush (stdout);
        if (args) fprintf (stderr, "error: unknown option `%s'\n", args->word->word + strspn (args->word->word, "-"));
        else fprintf (stderr, "fatal: need a command\n\n");
        return git_usage (usage);
    }
    const char *verb = args->word->word;
    WORD_LIST *rest = args->next;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;

    if (!strcmp (verb, "start")) return git_bisect_start (ctx, rest);
    if (!strcmp (verb, "reset"))
        return rest && rest->next
            ? git_bisect_error ("'git bisect reset' requires either no argument or a commit")
            : git_bisect_reset (ctx, rest ? rest->word->word : NULL);
    if (!strcmp (verb, "replay"))
        return rest ? git_bisect_replay (ctx, rest->word->word)
                    : git_bisect_error ("no logfile given");
    if (!strcmp (verb, "log")) {
        char path[4096];
        unsigned char *text = NULL;
        size_t len = 0;
        if (git_bisect_path (ctx, "BISECT_LOG", path, sizeof path) < 0 || access (path, R_OK) < 0)
            return git_bisect_error ("We are not bisecting.");
        if (bgit_slurp_file (path, &text, &len) == 0) fwrite (text, 1, len, stdout);
        free (text);
        return 0;
    }
    if (!strcmp (verb, "terms") && rest && rest->next)
        return git_bisect_error ("'git bisect terms' requires 0 or 1 argument");
    if (!strcmp (verb, "next") && rest)
        return git_bisect_error ("'git bisect next' requires 0 arguments");
    if (!strcmp (verb, "run") && !rest)
        return git_bisect_error ("'git bisect run' failed: no command provided.");

    struct git_bisect state;
    int running = git_bisect_running (ctx), rc = 1;
    git_bisect_load (ctx, &state);
    if (!strcmp (verb, "terms")) rc = git_bisect_say_terms (&state, rest ? rest->word->word : NULL);
    else if (!strcmp (verb, "visualize") || !strcmp (verb, "view")) rc = git_bisect_view (&state, rest);
    else if (!strcmp (verb, "run")) rc = running ? git_bisect_run (ctx, &state, rest) : 1;
    else {
        int had_terms = state.have_terms;
        int known = git_bisect_word (ctx, &state, verb) || !strcmp (verb, "skip");
        if (!known && had_terms && strcmp (verb, "next")) {
            git_bisect_error ("Invalid command: you're currently in a %s/%s bisect",
                              state.bad_term, state.good_term);
            fprintf (stderr, "fatal: unknown command: '%s'\n\n", verb);
            rc = git_usage (usage);
        } else if (!running) {
            fflush (stdout);
            fprintf (stderr, "You need to start by \"git bisect start\"\n\n");
        } else if (known) rc = git_bisect_judge (&state, verb, rest);
        else if (strcmp (verb, "next") || !had_terms) ;
        else if (!*state.bad)
            git_bisect_error ("You need to give me at least one %s and %s revision.\nYou can use "
                              "\"git bisect %s\" and \"git bisect %s\" for that.", "bad|new",
                              "good|old", "bad|new", "good|old");
        else {
            if (!state.n_good) {
                fflush (stdout);
                fprintf (stderr, "warning: bisecting only with a %s commit\n", state.bad_term);
            }
            rc = git_bisect_step (&state);
        }
    }
    git_bisect_release (&state);
    return rc;
}

#endif
