/* SPDX-License-Identifier: MIT */
/* common/git/git-update-ref.h — git update-ref: refs by name, one or many at once.
 *
 * With --stdin each line is an order: update, create, delete, verify, the same
 * for symbolic refs, and start, prepare, commit and abort around them. All of
 * them come true or none. With -z what follows the name of a ref ends in NUL.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

static const char *git_unquote (char *line);

static const char git_update_ref_usage[] =
    "git update-ref [-m <reason>] [--no-deref] [--create-reflog] (-d <ref> [<old>] | <ref> <new> [<old>] "
    "| --stdin [-z])";

/* Say so behind SAYS, and return 1, when NAME is none that a ref can be written
   or, with GONE, deleted under. Merge and fetch keep more than an id in theirs. */
static int
git_ref_refused (const char *name, int gone, const char *says)
{
    int pseudo = !strcmp (name, "FETCH_HEAD") || !strcmp (name, "MERGE_HEAD");
    if (!pseudo && bgit_ref_writable (name) && (gone || bgit_ref_name_ok (name))) return 0;
    fflush (stdout);
    fprintf (stderr, "%srefusing to update %s '%s'\n", says, pseudo ? "pseudoref" : "ref with bad name", name);
    return 1;
}

/* Whether NAME may hold SHA. */
static int
git_update_ref_check (const bgit_changes *set, const char *name, const char *sha)
{
    git_context *ctx = set->data;
    unsigned char raw[20];
    int type;
    if (bgit_hex_to_sha (sha, raw) < 0 || (type = bgit_odb_type (&ctx->odb, raw)) < 0) {
        fflush (stdout);
        fprintf (stderr, "%scannot update ref '%s': trying to write ref '%s' with nonexistent object %s\n",
                 set->says, name, name, sha);
        return -1;
    }
    if (type == BGIT_COMMIT || (strncmp (name, "refs/heads/", 11) && strcmp (name, "HEAD"))) return 0;
    fflush (stdout);
    fprintf (stderr, "%scannot update ref '%s': trying to write non-commit object %s to branch '%s'\n",
             set->says, name, sha, name);
    return -1;
}

/* What is read from standard input, order by order. */
struct git_ref_orders {
    git_context *ctx;
    bgit_changes set;
    int nul;                    /* -z */
    int itself, itself_once;    /* --no-deref, and `option no-deref` */
    char *line, *more;          /* the order, and with -z what belongs to it */
    size_t line_room, more_room;
    ssize_t len;
    const char *verb;
    char *name;                 /* the ref it is about */
    enum { GIT_REFS_OPEN, GIT_REFS_STARTED, GIT_REFS_PREPARED, GIT_REFS_CLOSED } state;
};

/* The next word behind AT, which is at the blank in front of it or at the end
   of the line; NULL when there is none. *AT goes behind it. *BAD: it was said
   what is wrong. With WHAT it is a fault that the input ends here. */
static char *
git_ref_word (struct git_ref_orders *in, char **at, const char *what, int *bad)
{
    if (in->nul) {
        ssize_t got = bgit_getdelim (&in->more, &in->more_room, '\0', stdin);
        if (got <= 0) {
            if (what) *bad = git_fatal ("%s %s: unexpected end of input when reading %s", in->verb, in->name, what);
            return NULL;
        }
        return strdup (in->more);
    }
    char *p = *at;
    if (!*p && what) *bad = git_fatal ("%s %s: unexpected end of input when reading %s", in->verb, in->name, what);
    if (*p && *p != ' ' && *p != '\n') *bad = git_fatal ("%s %s: expected SP but got: %s", in->verb, in->name, p);
    if (*p != ' ') return NULL;
    char *start = ++p;
    if (*p == '"') {
        char *said = strdup (p);
        const char *end = git_unquote (p);
        if (!end) *bad = git_fatal ("badly quoted argument: %s", said ? said : "");
        else if (*end && !isspace ((unsigned char) *end))
            *bad = git_fatal ("unexpected character after quoted argument: %s", said ? said : "");
        free (said);
        if (*bad) return NULL;
        *at = (char *) end;
        return strdup (start);
    }
    while (*p && !isspace ((unsigned char) *p)) p++;
    *at = p;
    return strndup (start, (size_t) (p - start));
}

static int
git_ref_all_zero (const char *text)
{
    return strlen (text) == 40 && strspn (text, "0") == 40;
}

/* The object that is meant by the next word, into SHA; "" stands for no object.
   Returns 1, 0 when there is no such word, or -1 when *BAD is set. */
static int
git_ref_id (struct git_ref_orders *in, char **at, char sha[41], const char *what, int *bad)
{
    char *word = git_ref_word (in, at, what, bad);
    int is_new = !strcmp (what, "<new-oid>"), rc = 1;
    if (*bad) { free (word); return -1; }
    if (!word) return 0;
    if (!*word || git_ref_all_zero (word)) {
        rc = *word || !in->nul;
        *sha = '\0';
        if (!rc && is_new && !strcmp (in->verb, "update")) {
            fflush (stdout);
            fprintf (stderr, "warning: update %s: missing <new-oid>, treating as zero\n", in->name);
            rc = 1;
        }
    } else if (git_resolve (in->ctx, word, sha, NULL) < 0 || !*sha) {
        *bad = git_fatal ("%s %s: invalid %s: %s", in->verb, in->name, what, word);
        rc = -1;
    }
    free (word);
    return rc;
}

/* A word that names a ref. */
static char *
git_ref_name (struct git_ref_orders *in, char **at, const char *what, int *bad)
{
    char *word = git_ref_word (in, at, NULL, bad);
    if (*bad || !word || (what && !*word)) { free (word); return NULL; }
    if (bgit_ref_name_ok (word) && strcmp (word, "@")) return word;
    *bad = git_fatal ("invalid ref format: %s", word);
    free (word);
    return NULL;
}

static bgit_change *
git_ref_change (struct git_ref_orders *in, int what)
{
    bgit_change *one = bgit_changes_add (&in->set, in->name);
    if (!one) return NULL;
    one->what = what;
    one->itself = in->itself || in->itself_once;
    in->itself_once = 0;
    return one;
}

/* One order about a ref: AT is behind the blank of its verb. */
static int
git_ref_order (struct git_ref_orders *in, char *at)
{
    char new_sha[41] = "", old_sha[41] = "", *target = NULL, *old_target = NULL, *kind = NULL;
    int bad = 0, had_old = 0;
    const char *verb = in->verb;
    /* The name goes to the end with -z, and to a blank without. */
    if (in->nul) in->name = strdup (at);
    else { at--; in->name = git_ref_word (in, &at, NULL, &bad); }
    if (bad) return bad;
    if (!in->name || !*in->name) return git_fatal ("%s: missing <ref>", verb);
    if (!bgit_ref_name_ok (in->name) || !strcmp (in->name, "@"))
        return git_fatal ("invalid ref format: %s", in->name);
    bgit_change *one = NULL;

    if (!strcmp (verb, "update") || !strcmp (verb, "create")) {
        int got = git_ref_id (in, &at, new_sha, "<new-oid>", &bad);
        if (bad) return bad;
        if (!got) return git_fatal ("%s %s: missing <new-oid>", verb, in->name);
        if (*verb == 'c') {
            if (!*new_sha) return git_fatal ("create %s: zero <new-oid>", in->name);
            had_old = 1;
        } else had_old = git_ref_id (in, &at, old_sha, "<old-oid>", &bad);
        if (bad) return bad;
        one = git_ref_change (in, *new_sha ? BGIT_CHANGE_SET : BGIT_CHANGE_DELETE);
    } else if (!strcmp (verb, "delete") || !strcmp (verb, "verify")) {
        had_old = git_ref_id (in, &at, old_sha, "<old-oid>", &bad);
        if (bad) return bad;
        if (*verb == 'd' && had_old && !*old_sha) return git_fatal ("delete %s: zero <old-oid>", in->name);
        if (*verb == 'v') had_old = 1;
        one = git_ref_change (in, *verb == 'd' ? BGIT_CHANGE_DELETE : BGIT_CHANGE_VERIFY);
    } else {
        const char *which = verb + 7;
        int itself = in->itself || in->itself_once;
        if ((*which == 'd' || *which == 'v') && !itself)
            return git_fatal ("%s: cannot operate with deref mode", verb);
        if (*which == 'c' || *which == 'u') {
            target = git_ref_name (in, &at, "<new-target>", &bad);
            if (bad) return bad;
            if (!target) return git_fatal ("%s %s: missing <new-target>", verb, in->name);
        }
        if (*which == 'c') had_old = 1;
        else if (*which == 'u') {
            kind = git_ref_word (in, &at, NULL, &bad);
            if (!bad && kind && *kind) {
                char *old = git_ref_word (in, &at, NULL, &bad);
                if (bad) ;
                else if (!old || !*old) bad = git_fatal ("%s %s: expected old value", verb, in->name);
                else if (!strcmp (kind, "oid")) {
                    had_old = 1;
                    if (git_ref_all_zero (old)) ;
                    else if (git_resolve (in->ctx, old, old_sha, NULL) < 0)
                        bad = git_fatal ("%s %s: invalid oid: %s", verb, in->name, old);
                } else if (strcmp (kind, "ref"))
                    bad = git_fatal ("%s %s: invalid arg '%s' for old value", verb, in->name, kind);
                else if (!bgit_ref_name_ok (old)) bad = git_fatal ("%s %s: invalid ref: %s", verb, in->name, old);
                else { old_target = old; old = NULL; }
                free (old);
            }
            free (kind);
        } else {
            old_target = git_ref_name (in, &at, "<old-target>", &bad);
            if (*which == 'v' && !old_target) had_old = 1;
        }
        if (bad) { free (target); free (old_target); return bad; }
        one = git_ref_change (in, *which == 'd' ? BGIT_CHANGE_DELETE : *which == 'v' ? BGIT_CHANGE_VERIFY
                                  : BGIT_CHANGE_SYMREF);
    }
    if (!one) { free (target); free (old_target); return git_fatal ("out of memory"); }
    if (one->what != BGIT_CHANGE_VERIFY && git_ref_refused (in->name, one->what == BGIT_CHANGE_DELETE, "fatal: ")) {
        free (target); free (old_target);
        return GIT_EXIT_FATAL;
    }
    one->new_target = target;
    one->old_target = old_target;
    one->old = had_old;
    memcpy (one->new_sha, new_sha, 41);
    memcpy (one->old_sha, old_sha, 41);
    if (!in->nul && *at != '\n') return git_fatal ("%s %s: extra input: %s", verb, in->name, at);
    return 0;
}

static void
git_refs_let_go (struct git_ref_orders *in)
{
    bgit_changes_free (&in->set);
}

static int
git_refs_done (const char *what)
{
    printf ("%s: ok\n", what);
    return fflush (stdout) == 0 ? 0 : GIT_EXIT_FATAL;
}

/* start, prepare, commit or abort. */
static int
git_refs_step (struct git_ref_orders *in, const char *verb)
{
    if (*verb == 's') {
        if (in->state == GIT_REFS_STARTED) return git_fatal ("cannot restart ongoing transaction");
        in->state = GIT_REFS_STARTED;
    } else if (*verb == 'p') {
        in->set.says = "fatal: prepare: ";
        if (bgit_changes_prepare (&in->set) < 0) return GIT_EXIT_FATAL;
        in->state = GIT_REFS_PREPARED;
    } else {
        int rc = 0;
        in->set.says = "fatal: commit: ";
        if (*verb == 'c')
            rc = (in->state != GIT_REFS_PREPARED && bgit_changes_prepare (&in->set) < 0) ||
                 bgit_changes_commit (&in->set) < 0;
        git_refs_let_go (in);
        if (rc) return GIT_EXIT_FATAL;
        in->state = GIT_REFS_CLOSED;
    }
    return git_refs_done (verb);
}

static int
git_refs_orders (struct git_ref_orders *in)
{
    static const char *const about[] = { "update", "create", "delete", "verify", "symref-update", "symref-create",
                                         "symref-delete", "symref-verify", NULL };
    static const char *const steps[] = { "start", "prepare", "commit", "abort", NULL };
    int rc = 0;
    clearerr (stdin);
    while (!rc && (in->len = bgit_getdelim (&in->line, &in->line_room, in->nul ? '\0' : '\n', stdin)) > 0) {
        char *line = in->line, end = in->nul ? '\0' : '\n';
        size_t n = strcspn (line, " \n");
        if (*line == end) return git_fatal ("empty command in input");
        if (isspace ((unsigned char) *line)) return git_fatal ("whitespace before command: %s", line);
        const char *verb = NULL;
        int step = 0;
        for (int i = 0; about[i] && line[n] == ' '; i++)
            if (strlen (about[i]) == n && !strncmp (about[i], line, n)) verb = about[i];
        for (int i = 0; steps[i] && !verb && line[n] == end; i++)
            if (strlen (steps[i]) == n && !strncmp (steps[i], line, n)) verb = steps[i], step = 1;
        int option = !verb && !strncmp (line, "option ", 7);
        if (!verb && !option) return git_fatal ("unknown command: %s", line);
        if (in->state == GIT_REFS_PREPARED && !(step && strchr ("ca", *verb)))
            return git_fatal ("prepared transactions can only be closed");
        if (in->state == GIT_REFS_CLOSED && !(step && *verb == 's')) return git_fatal ("transaction is closed");
        if (option) {
            if (strncmp (line + 7, "no-deref", 8) || line[15] != end) return git_fatal ("option unknown: %s", line + 7);
            in->itself_once = 1;
        } else if (step) rc = git_refs_step (in, verb);
        else {
            in->verb = verb;
            rc = git_ref_order (in, line + n + 1);
            free (in->name);
            in->name = NULL;
        }
    }
    if (rc) return rc;
    if (ferror (stdin)) return git_fatal ("cannot read standard input: %s", strerror (errno));
    /* What was begun and not ended does not count. */
    if (in->state == GIT_REFS_OPEN && in->set.n)
        rc = bgit_changes_prepare (&in->set) < 0 || bgit_changes_commit (&in->set) < 0 ? GIT_EXIT_FATAL : 0;
    return rc;
}

static int
git_cmd_update_ref (git_context *ctx, WORD_LIST *args)
{
    const char *usage = git_update_ref_usage, *message = NULL, *given[3] = { NULL, NULL, NULL };
    int gone = 0, itself = 0, logs = 0, from_stdin = 0, nul = 0, n = 0, no_more = 0;

    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || *w != '-' || !w[1]) {
            if (n == 3) return git_usage (usage);
            given[n++] = w;
        } else if (!strcmp (w, "--") || !strcmp (w, "--end-of-options")) no_more = 1;
        else if (!strcmp (w, "-d") || !strcmp (w, "--delete")) gone = 1;
        else if (!strcmp (w, "-m") && p->next) { message = p->next->word->word; p = p->next; }
        else if (!strncmp (w, "-m", 2) && w[2]) message = w + 2;
        else if (!strcmp (w, "--no-deref") || !strcmp (w, "--deref")) itself = w[2] == 'n';
        else if (!strcmp (w, "--create-reflog") || !strcmp (w, "--no-create-reflog")) logs = w[2] == 'c';
        else if (!strcmp (w, "--stdin") || !strcmp (w, "--no-stdin")) from_stdin = w[2] == 's';
        else if (!strcmp (w, "-z")) nul = 1;
        else return git_usage (usage);
    }
    if (message && !*message) return git_fatal ("Refusing to perform update with empty message.");
    if (from_stdin ? n || gone : nul || (gone ? n < 1 || n > 2 : n < 2)) return git_usage (usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;

    struct git_ref_orders in;
    memset (&in, 0, sizeof in);
    in.ctx = ctx;
    in.nul = nul;
    in.itself = itself;
    in.set.repo = &ctx->repo;
    in.set.message = message ? message : "";
    in.set.logs = logs;
    in.set.data = ctx;
    in.set.check = git_update_ref_check;
    if (from_stdin) {
        int rc = git_refs_orders (&in);
        git_refs_let_go (&in);
        free (in.line); free (in.more); free (in.name);
        return rc;
    }

    char says[4200], new_id[41] = "", old_id[41] = "";
    const char *new = gone ? NULL : given[1], *old = gone ? given[1] : given[2];
    if (new && !git_ref_all_zero (new) && git_resolve (ctx, new, new_id, NULL) < 0)
        return git_fatal ("%s: not a valid SHA1", new);
    if (old && *old && !git_ref_all_zero (old) && git_resolve (ctx, old, old_id, NULL) < 0)
        return git_fatal ("%s: not a valid old SHA1", old);
    snprintf (says, sizeof says, "fatal: update_ref failed for ref '%s': ", given[0]);
    in.set.says = gone ? "error: " : says;
    if (git_ref_refused (given[0], !*new_id, in.set.says)) return gone ? 1 : GIT_EXIT_FATAL;
    bgit_change *one = bgit_changes_add (&in.set, given[0]);
    if (!one) return git_fatal ("out of memory");
    one->what = *new_id ? BGIT_CHANGE_SET : BGIT_CHANGE_DELETE;
    one->itself = itself;
    memcpy (one->new_sha, new_id, 41);
    memcpy (one->old_sha, old_id, 41);
    one->old = old && (!gone || *old_id);
    /* This is a way to repair a damaged one, unless it is to hold OLD. */
    in.set.mend = !gone && !old;
    int rc = bgit_changes_prepare (&in.set) < 0 || bgit_changes_commit (&in.set) < 0;
    bgit_changes_free (&in.set);
    return !rc ? 0 : gone ? 1 : GIT_EXIT_FATAL;
}
