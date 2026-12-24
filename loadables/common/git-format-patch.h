/* SPDX-License-Identifier: MIT */
/* git-format-patch.h - git format-patch: commits as letters that `git am` takes.
   Included by git.c only. */
#ifndef BASH_OS_GIT_FORMAT_PATCH_H
#define BASH_OS_GIT_FORMAT_PATCH_H

/* A subject as a file name: what git keeps of it is letters, digits, dots
   and underscores, with a single dash for every run of anything else. */
static void
git_patch_name (const char *subject, char *out, size_t outsz)
{
    size_t at = 0;
    int gap = 0;
    for (const char *p = subject; *p && at + 1 < outsz; p++) {
        unsigned char c = (unsigned char) *p;
        if ((c < 128 && isalnum (c)) || c == '.' || c == '_') {
            if (gap && at && at + 1 < outsz) out[at++] = '-';
            gap = 0;
            if (at + 1 < outsz) out[at++] = (char) c;
            while (c == '.' && p[1] == '.') p++;
        } else
            gap = 1;
    }
    while (at && (out[at - 1] == '.' || out[at - 1] == '-')) at--;
    out[at] = '\0';
}

enum { GIT_THREAD_NONE, GIT_THREAD_SHALLOW, GIT_THREAD_DEEP };
enum { GIT_ATTACH_NO, GIT_ATTACHED, GIT_INLINE };
enum { GIT_COVER_MESSAGE, GIT_COVER_DEFAULT, GIT_COVER_SUBJECT, GIT_COVER_AUTO, GIT_COVER_NONE };

struct git_letters {
    git_context *ctx;
    char (*ids)[41];                    /* oldest first */
    size_t n;
    int to_stdout, quiet, numbered, plain_names, keep_subject, zero_commit, signoff, mboxrd;
    int cover, cover_from, thread, attach, encode, force_from;
    long start, name_max;
    const char *version, *prefix, *rfc, *directory, *suffix, *output, *signature, *about;
    char *signature_text;
    char sender[GIT_WHO_SIZE];          /* --from, or empty */
    char committer[GIT_WHO_SIZE], committer_date[64], signer[GIT_WHO_SIZE + 80];
    struct git_text headers;            /* To, Cc and what else there is */
    char **known;                       /* the letters this one goes with */
    size_t n_known;
    char message_id[512];
    char boundary[256];
    char base[41];
    char (*needed)[41];                 /* patch ids of what lies between */
    size_t n_needed;
    struct git_diff_format diff;
    const char **paths;
    int n_paths;
    char notes[8][512];
    int n_notes;
    FILE *one;                          /* where all letters go, or NULL */
};

/* The name of the file for letter NUMBER about SUBJECT. */
static void
git_letter_name (const struct git_letters *all, const char *subject, size_t number, char *out,
                 size_t size)
{
    if (all->plain_names) {
        snprintf (out, size, "%zu", number);
        return;
    }
    char name[4096];
    /* The number is always there. */
    size_t end = strlen (all->suffix), most = 4;
    if ((size_t) all->name_max > end + 5) most = (size_t) all->name_max - end - 1;
    git_patch_name (subject, name, sizeof name);
    snprintf (out, size, "%s%s%s%04zu-%s", all->version ? "v" : "",
              all->version ? all->version : "", all->version ? "-" : "", number, name);
    for (char *p = out; *p; p++) if (*p == '/') *p = '-';
    if (strlen (out) > most) out[most] = '\0';
    size_t len = strlen (out);
    snprintf (out + len, size - len, "%s", all->suffix);
}

/* Where a letter goes: the one place for all, or a file of its own, whose path
   goes to PATH. */
static FILE *
git_letter_open (struct git_letters *all, const char *name, size_t which, char *path, size_t size)
{
    *path = '\0';
    if (all->one) {
        /* One stream of mail has a blank line between its messages. */
        if (which) fputc ('\n', all->one);
        return all->one;
    }
    const char *directory = all->directory ? all->directory : "";
    size_t len = strlen (directory);
    if (snprintf (path, size, "%s%s%s", directory, len && directory[len - 1] != '/' ? "/" : "",
                  name) >= (int) size) {
        git_fatal ("the name of the patch is too long");
        return NULL;
    }
    FILE *out = fopen (path, "w");
    if (!out) {
        fflush (stdout);
        fprintf (stderr, "error: cannot open patch file %s: %s\n", path, strerror (errno));
        git_fatal ("failed to create output files");
    }
    return out;
}

/* LOST: take the letter back, for it is not whole. */
static int
git_letter_close (struct git_letters *all, FILE *out, const char *path, int lost)
{
    if (out == all->one) return lost;
    int bad = ferror (out);
    if (fclose (out) || bad) lost = git_fatal ("could not write '%s'", path);
    else if (!lost && !all->quiet) printf ("%s\n", path);
    if (lost) unlink (path);
    return lost;
}

/* What stands in brackets before the subject of letter NUMBER. */
static void
git_letter_mark (const struct git_letters *all, size_t number, struct git_text *out)
{
    size_t last = all->n + (size_t) all->start - 1;
    git_text_put (out, "");
    if (all->keep_subject) return;
    int named = *all->prefix || all->version;
    struct git_text label = { NULL, 0, 0 };
    git_text_put (&label, all->prefix);
    if (all->version) git_text_printf (&label, "%sv%s", *all->prefix ? " " : "", all->version);
    if (all->numbered)
        git_text_printf (out, "[%s%s%0*zu/%zu] ", label.s, named ? " " : "",
                         snprintf (NULL, 0, "%zu", last), number, last);
    else if (named) git_text_printf (out, "[%s] ", label.s);
    free (label.s);
}

/* The lines that tie a letter to those before it. BASE names this one. */
static void
git_letter_thread (struct git_letters *all, const char *base, size_t which, struct git_text *out)
{
    git_text_put (out, "");
    if (all->thread) {
        if (*all->message_id &&
            (all->thread == GIT_THREAD_DEEP || !all->n_known || (all->cover && which == 1))) {
            all->known = xrealloc (all->known, (all->n_known + 1) * sizeof *all->known);
            all->known[all->n_known++] = savestring (all->message_id);
        }
        const char *mail = strrchr (all->committer, '<');
        size_t len = mail ? strcspn (mail + 1, ">") : 0;
        snprintf (all->message_id, sizeof all->message_id, "%s.%lld.git.%.*s", base,
                  (long long) time (NULL), (int) len, mail ? mail + 1 : "");
        git_text_printf (out, "Message-ID: <%s>\n", all->message_id);
    }
    if (!all->n_known) return;
    git_text_printf (out, "In-Reply-To: <%s>\n", all->known[all->n_known - 1]);
    for (size_t i = 0; i < all->n_known; i++)
        git_text_printf (out, "%s<%s>\n", i ? "\t" : "References: ", all->known[i]);
}

/* TEXT, with a > before each line that a mailbox would take for a new letter. */
static void
git_letter_text (const struct git_letters *all, const char *text, FILE *out)
{
    while (*text) {
        size_t len = strcspn (text, "\n");
        if (all->mboxrd && !strncmp (text + strspn (text, ">"), "From ", 5)) fputc ('>', out);
        size_t shown = len;
        while (shown && isspace ((unsigned char) text[shown - 1])) shown--;
        fwrite (text, 1, shown, out);
        fputc ('\n', out);
        text += len + (text[len] == '\n');
    }
}

static void
git_letter_end (const struct git_letters *all, FILE *out)
{
    if (all->attach) fprintf (out, "\n--%s--\n\n\n", all->boundary);
    else if (all->signature && *all->signature)
        fprintf (out, "-- \n%s%s\n", all->signature,
                 all->signature[strlen (all->signature) - 1] == '\n' ? "" : "\n");
}

/* What the series is made for: the commit, and the changes before the first. */
static void
git_letter_base (const struct git_letters *all, FILE *out)
{
    if (!*all->base) return;
    fprintf (out, "\nbase-commit: %s\n", all->base);
    for (size_t i = 0; i < all->n_needed; i++)
        fprintf (out, "prerequisite-patch-id: %s\n", all->needed[i]);
}

static int
git_text_eight_bit (const char *s)
{
    for (; *s; s++) if ((unsigned char) *s >= 128) return 1;
    return 0;
}

static int
git_letter_write (struct git_letters *all, size_t at, size_t which)
{
    git_context *ctx = all->ctx;
    struct git_commit commit;
    const char *id = all->ids[at];
    if (git_commit_read (ctx, id, &commit) < 0) return git_fatal ("unable to read %s", id);
    int has_text = *git_body (&commit) != '\0';
    if (all->signoff) {
        size_t len = strlen (commit.message);
        while (len && commit.message[len - 1] == '\n') len--;
        commit.message = xrealloc (commit.message, len + 2);
        strcpy (commit.message + len, len ? "\n" : "");
        len += len != 0;
        char *longer = git_message_add_line (commit.message, &len, all->signer);
        commit.message = longer;
        if (!longer) {
            git_commit_release (&commit);
            return git_fatal ("out of memory");
        }
    }
    char subject[4096], name[4600], path[4096];
    size_t number = at + (size_t) all->start;
    /* The name has the first line only. */
    const char *first = commit.message + strspn (commit.message, "\n");
    snprintf (subject, sizeof subject, "%.*s", (int) strcspn (first, "\n"), first);
    git_letter_name (all, subject, number, name, sizeof name);
    FILE *out = git_letter_open (all, name, at, path, sizeof path);
    if (!out) {
        git_commit_release (&commit);
        return GIT_EXIT_FATAL;
    }
    struct git_text head = { NULL, 0, 0 }, mark = { NULL, 0, 0 }, thread = { NULL, 0, 0 };
    git_letter_mark (all, number, &mark);
    git_letter_thread (all, id, which, &thread);
    struct git_mail_more more = {
        .thread = thread.s, .headers = all->headers.s, .boundary = all->attach ? all->boundary : NULL,
        .sender = *all->sender ? all->sender : NULL, .force_from = all->force_from,
        .plain = !all->encode, .zero = all->zero_commit, .whole_subject = all->keep_subject
    };
    int in_text = git_mail_headers (ctx, &commit, mark.s, &more, &head);
    fputs (head.s, out);
    free (head.s);
    free (mark.s);
    free (thread.s);
    /* In a part of its own the text has another line before it. */
    if (all->attach && has_text && !in_text) fputc ('\n', out);
    git_letter_text (all, git_body (&commit), out);

    char *changes = NULL, *patch = NULL, *notes = NULL;
    size_t len = 0, patch_len = 0;
    struct git_diff_format diff = all->diff;
    FILE *held = open_memstream (&changes, &len);
    int failed = !held;
    if (all->attach) diff.patch = 0;
    if (held && git_diff_wanted (&diff))
        failed = git_commit_diff (ctx, held, &commit, &diff, all->paths, all->n_paths, NULL, 1) < 0;
    if (held && fclose (held)) failed = 1;
    if (all->attach && !failed) {
        diff = all->diff;
        diff.stat = diff.summary = diff.shortstat = diff.numstat = diff.dirstat = diff.raw = 0;
        held = open_memstream (&patch, &patch_len);
        failed = !held ||
                 git_commit_diff (ctx, held, &commit, &diff, all->paths, all->n_paths, NULL, 1) < 0;
        if (held && fclose (held)) failed = 1;
    }
    /* A patch without the change is none. */
    int status = git_something_lost (ctx);
    if (failed && !status) status = git_fatal ("unable to show the changes of %s", id);
    if (!status) {
        struct git_text note = { NULL, 0, 0 };
        for (int i = 0; i < all->n_notes; i++) {
            strcpy (git_notes_showing, all->notes[i]);
            git_pretty_notes (ctx, id, &note);
        }
        *git_notes_showing = '\0';
        notes = note.s;
        if (notes && *notes) fprintf (out, "---\n%s\n", notes);
        else if (len || patch_len) fputs (all->diff.stat ? "---\n" : "\n", out);
        fwrite (changes, 1, len, out);
        /* It is a part of its own only behind an overview. */
        if (patch_len && len) {
            fprintf (out, "\n\n--%s\nContent-Type: text/x-patch; name=\"%s\"\n"
                          "Content-Transfer-Encoding: 8bit\nContent-Disposition: %s; "
                          "filename=\"%s\"\n\n", all->boundary, name,
                     all->attach == GIT_INLINE ? "inline" : "attachment", name);
        }
        if (patch_len) fwrite (patch, 1, patch_len, out);
        if (!at && !all->cover) git_letter_base (all, out);
        git_letter_end (all, out);
    }
    free (notes);
    free (changes);
    free (patch);
    git_commit_release (&commit);
    return git_letter_close (all, out, path, status);
}

/* The branch whose description belongs to the series: the one that was named, or
   the one that is checked out. */
static const char *
git_letters_description (git_context *ctx, const char *named)
{
    char key[4300], id[41];
    char *on = NULL;
    const char *said = NULL;
    if (named && strcmp (named, "HEAD")) {
        snprintf (key, sizeof key, "refs/heads/%s", named);
        if (bgit_ref_read (&ctx->repo, key, id) == 0) on = savestring (named);
    } else if (bgit_symref_read (&ctx->repo, "HEAD", &on) == 0 && on &&
               !strncmp (on, "refs/heads/", 11))
        memmove (on, on + 11, strlen (on + 11) + 1);
    if (on) {
        snprintf (key, sizeof key, "branch.%s.description", on);
        said = bgit_config_get (&ctx->cfg, key);
    }
    free (on);
    return said;
}

/* TEXT in lines of up to WIDTH, the first after FIRST spaces and the others after
   REST. */
static void
git_letter_wrapped (FILE *out, const char *text, int width, int first, int rest)
{
    int column = fprintf (out, "%*s", first, "");
    for (int words = 0; *text; words++) {
        size_t gap = strspn (text, " "), len = strcspn (text + gap, " ");
        int wide = (int) git_text_width (text + gap, len);
        if (words && column + (int) gap + wide > width) column = fprintf (out, "\n%*s", rest, "") - 1;
        else column += fprintf (out, "%.*s", (int) gap, text);
        fwrite (text + gap, 1, len, out);
        column += wide;
        text += gap + len;
    }
    fputc ('\n', out);
}

/* The letter before the others, for the sender to fill in: who made what, and
   what all of it changes since ORIGIN. */
static int
git_letter_cover (struct git_letters *all, const char *origin, const char *branch)
{
    git_context *ctx = all->ctx;
    const char *subject = "*** SUBJECT HERE ***", *blurb = "*** BLURB HERE ***";
    char *described = NULL, *line = NULL, *file_text = NULL;
    const char *said = NULL;
    if (all->about) {
        unsigned char *data = NULL;
        size_t len = 0;
        if (access (all->about, R_OK) < 0 || bgit_slurp_file (all->about, &data, &len) < 0)
            return git_fatal ("unable to read branch description file '%s': %s", all->about,
                              strerror (errno));
        file_text = xmalloc (len + 1);
        memcpy (file_text, data, len);
        file_text[len] = '\0';
        free (data);
        said = file_text;
    } else if (all->cover_from != GIT_COVER_NONE) said = git_letters_description (ctx, branch);
    if (said && *said && all->cover_from != GIT_COVER_NONE) {
        described = savestring (said);
        blurb = described;
        if (all->cover_from == GIT_COVER_SUBJECT || all->cover_from == GIT_COVER_AUTO) {
            /* The first paragraph is the subject, unless it is too long for one. */
            char *rest = strstr (described, "\n\n");
            size_t len = rest ? (size_t) (rest - described) : strlen (described);
            while (len && described[len - 1] == '\n') len--;
            if (all->cover_from == GIT_COVER_SUBJECT || len <= 100) {
                line = xmalloc (len + 1);
                memcpy (line, described, len);
                line[len] = '\0';
                for (char *p = line; *p; p++) if (*p == '\n') *p = ' ';
                subject = line;
                blurb = rest ? rest + strspn (rest, "\n") : "";
            }
        }
    }
    char name[4600], path[4096];
    git_letter_name (all, "cover-letter", 0, name, sizeof name);
    FILE *out = git_letter_open (all, name, 0, path, sizeof path);
    if (!out) {
        free (described);
        free (file_text);
        free (line);
        return GIT_EXIT_FATAL;
    }
    struct git_shortlog log = { NULL, 0, 0 };
    int status = 0, eight = git_text_eight_bit (blurb);
    for (size_t i = 0; i < all->n && !status; i++) {
        struct git_commit commit;
        char title[4096];
        if (git_commit_read (ctx, all->ids[i], &commit) < 0) {
            status = git_fatal ("unable to read %s", all->ids[i]);
            break;
        }
        eight |= git_text_eight_bit (commit.message) || git_text_eight_bit (commit.author_name) ||
                 git_text_eight_bit (commit.committer_name);
        git_subject (&commit, title, sizeof title);
        /* The mark of an earlier letter goes. */
        const char *said_there = title, *close;
        if (!strncmp (title, "[PATCH", 6) && (close = strchr (title, ']')))
            said_there = close + 1 + strspn (close + 1, " ");
        if (git_shortlog_add (&log, commit.author_name, said_there) < 0)
            status = git_fatal ("out of memory");
        git_commit_release (&commit);
    }
    /* The letter is from who writes it, now. */
    struct git_commit self;
    git_commit_clear (&self);
    self.message = savestring (subject);
    strcpy (self.id, all->ids[all->n - 1]);
    char date[64] = "";
    git_split_ident (all->committer, strlen (all->committer), self.author_name,
                     sizeof self.author_name, self.author_email, sizeof self.author_email,
                     date, sizeof date);
    snprintf (self.author_date, sizeof self.author_date, "%s", all->committer_date);
    struct git_text head = { NULL, 0, 0 }, mark = { NULL, 0, 0 }, thread = { NULL, 0, 0 };
    git_letter_mark (all, 0, &mark);
    git_letter_thread (all, "cover", 0, &thread);
    struct git_mail_more more = {
        .thread = thread.s, .headers = all->headers.s, .plain = !all->encode,
        .zero = all->zero_commit, .eight_bit = eight
    };
    git_mail_headers (ctx, &self, mark.s, &more, &head);
    fputs (head.s, out);
    free (head.s);
    free (mark.s);
    free (thread.s);
    free (self.message);
    fputs (blurb, out);
    if (*blurb && blurb[strlen (blurb) - 1] != '\n') fputc ('\n', out);
    fputc ('\n', out);
    qsort (log.authors, log.n, sizeof *log.authors, git_shortlog_by_name);
    for (size_t i = 0; i < log.n; i++) {
        fprintf (out, "%s (%zu):\n", log.authors[i].who, log.authors[i].n);
        for (size_t k = 0; k < log.authors[i].n; k++)
            git_letter_wrapped (out, log.authors[i].subjects[k], 72, 2, 4);
        fputc ('\n', out);
    }
    git_shortlog_release (&log);
    if (!status && origin && *origin) {
        char old[41], new_tree[41];
        bgit_diff_entry *entries = NULL;
        size_t n = 0;
        struct git_diff_format diff = all->diff;
        git_diff_format_clear (&diff);
        diff.stat = diff.summary = 1;
        diff.patch = 0;
        if (bgit_peel_to_type (&ctx->odb, origin, BGIT_TREE, old) < 0 ||
            bgit_peel_to_type (&ctx->odb, all->ids[all->n - 1], BGIT_TREE, new_tree) < 0 ||
            git_diff_paths (ctx, old, new_tree, all->paths, all->n_paths, 0, &entries, &n) < 0)
            status = git_fatal ("unable to show what the series changes");
        else {
            git_find_renames (ctx, &diff, &entries, &n, 0);
            if (git_diff_emit (ctx, out, &diff, entries, n, 0, "") < 0) status = GIT_EXIT_FATAL;
            if (n) fputc ('\n', out);
        }
        bgit_diff_free (entries, n);
        if (!status) status = git_something_lost (ctx);
    }
    git_letter_base (all, out);
    int attached = all->attach;
    all->attach = GIT_ATTACH_NO;
    git_letter_end (all, out);
    all->attach = attached;
    free (described);
    free (file_text);
    free (line);
    return git_letter_close (all, out, path, status);
}

static int
git_letters_word (const char *word, const char *const *words)
{
    while (*words && strcmp (*words, word)) words++;
    return *words != NULL;
}

/* Is W a word of rev-list that chooses commits? 2 when the next word is part of it. */
static int
git_letters_choose (const char *w)
{
    static const char *const alone[] = {
        "--all", "--merges", "--no-merges", "--first-parent", "--reverse", "--topo-order",
        "--date-order", "--author-date-order", "--not", "--cherry-pick", "--right-only", "--left-only",
        "--full-history", "--simplify-by-decoration", "-i", "--regexp-ignore-case", "-E",
        "--extended-regexp", "-F", "--fixed-strings", "--all-match", "--invert-grep", "-P",
        "--perl-regexp", "--branches", "--tags", "--remotes", "--sparse", NULL
    };
    static const char *const valued[] = {
        "--max-count", "--skip", "--since", "--after", "--until", "--before", "--author",
        "--committer", "--grep", "--max-parents", "--min-parents", "--branches", "--tags",
        "--remotes", "--glob", "--exclude", NULL
    };
    if (git_letters_word (w, alone)) return 1;
    for (int i = 0; valued[i]; i++) {
        size_t len = strlen (valued[i]);
        if (!strncmp (w, valued[i], len) && w[len] == '=') return 1;
        if (!strcmp (w, valued[i])) return 2;
    }
    return 0;
}

/* Ask rev-list for the commits: the last line that begins with '-' is the commit
   the series starts from, and TWO is set when there are several such. */
static int
git_letters_list (const char **words, int n_words, char (**ids)[41], size_t *n, char origin[41])
{
    char *text = NULL, *at;
    size_t len = 0, cap = 0;
    FILE *out = open_memstream (&text, &len);
    if (!out) return git_fatal ("out of memory");
    int rc = git_run_in_to (NULL, words, n_words, 0, out, 0), bounds = 0;
    if (fclose (out)) rc = GIT_EXIT_FATAL;
    *origin = '\0';
    for (at = text; at && *at && !rc;) {
        char *end = strchr (at, '\n');
        if (!end) break;
        *end = '\0';
        if (*at == '-') {
            snprintf (origin, 41, "%s", at + 1);
            bounds++;
        } else if (git_ids_add (ids, n, &cap, at) < 0) rc = git_fatal ("out of memory");
        at = end + 1;
    }
    free (text);
    if (bounds != 1) *origin = '\0';
    for (size_t i = 0; i < *n / 2; i++) {
        char held[41];
        memcpy (held, (*ids)[i], 41);
        memcpy ((*ids)[i], (*ids)[*n - 1 - i], 41);
        memcpy ((*ids)[*n - 1 - i], held, 41);
    }
    return rc;
}

/* The patch id of a commit that does not depend on the order of its files: the sum
   of those of each file. */
static int
git_commit_stable_id (git_context *ctx, const char *id, char out[41])
{
    struct git_commit commit;
    struct git_patch_id_stream all;
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    if (git_commit_read (ctx, id, &commit) < 0) return -1;
    int rc = git_commit_changes (ctx, &commit, NULL, 0, &entries, &n);
    git_commit_release (&commit);
    if (rc >= 0) {
        struct git_diff_format diff;
        git_diff_format_init (&diff);
        git_find_renames (ctx, &diff, &entries, &n, 0);
    }
    git_patch_id_stream_init (&all);
    for (size_t i = 0; i < n && rc >= 0; i++) {
        char *text = NULL;
        size_t len = 0;
        FILE *out_text = open_memstream (&text, &len);
        rc = out_text ? git_patch_id_text (ctx, out_text, &entries[i]) : -1;
        if (out_text && fclose (out_text)) rc = -1;
        if (rc >= 0 && (git_patch_id_append (&all, text, len, 0, 0) < 0 ||
                        git_patch_id_finish_file (&all) < 0)) rc = -1;
        free (text);
    }
    bgit_diff_free (entries, n);
    free (all.text);
    bgit_sha_to_hex (all.sum, out);
    return rc < 0 ? -1 : 0;
}

/* What the series is made for: the commit WORD names, or with "auto" where the
   branch left the one it follows. */
static int
git_letters_base (struct git_letters *all, const char *word)
{
    git_context *ctx = all->ctx;
    char id[41], ref[4200], (*bases)[41] = NULL;
    size_t n = 0;
    if (!strcmp (word, "auto")) {
        if (git_upstream_ref (ctx, "", 0, ref, sizeof ref) <= 0 ||
            bgit_ref_read (&ctx->repo, ref, id) != 0)
            return git_fatal ("failed to get upstream, if you want to record base commit "
                              "automatically,\nplease use git branch --set-upstream-to to track "
                              "a remote branch.\nOr you could specify base commit by "
                              "--base=<base-commit-id> manually");
        const char *last = all->ids[all->n - 1];
        if (bgit_merge_bases_many (&ctx->odb, id, &last, 1, &bases, &n) < 0 || n != 1) {
            free (bases);
            return git_fatal ("could not find exact merge base");
        }
        memcpy (all->base, bases[0], 41);
        free (bases);
    } else if (git_resolve (ctx, word, id, NULL) < 0 ||
               bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, all->base) < 0)
        return git_fatal ("unknown commit %s", word);
    for (size_t i = 0; i < all->n; i++) {
        if (!strcmp (all->ids[i], all->base))
            return git_fatal ("base commit shouldn't be in revision list");
        if (bgit_is_ancestor (&ctx->odb, all->base, all->ids[i]) <= 0)
            return git_fatal ("base commit should be the ancestor of revision list");
    }
    const char *newest = all->ids[all->n - 1], *base = all->base;
    char (*between)[41] = NULL;
    if (git_collect_commits (ctx, &newest, 1, &base, 1, 0, -1, &between, &n) < 0)
        return git_fatal ("cannot read the history");
    all->needed = xmalloc ((n + 1) * sizeof *all->needed);
    for (size_t i = n; i-- > 0;) {
        size_t k = 0;
        unsigned char raw[20];
        while (k < all->n && strcmp (all->ids[k], between[i])) k++;
        const bgit_commit_facts *facts = bgit_hex_to_sha (between[i], raw) == 0
                                         ? bgit_commit_get (&ctx->odb, raw) : NULL;
        if (k < all->n || !facts || facts->n_parents > 1) continue;
        if (git_commit_stable_id (ctx, between[i], all->needed[all->n_needed]) < 0) {
            free (between);
            return git_fatal ("cannot get patch id");
        }
        all->n_needed++;
    }
    free (between);
    return 0;
}

/* One header for all the values of KEY, those that format.headers has under NAME,
   and those in GIVEN. */
static void
git_letters_addressed (git_context *ctx, struct git_text *out, const char *key, const char *name,
                       const char *const *given, int n_given, int fresh)
{
    const char **set = NULL, **headers = NULL;
    size_t n = fresh ? 0 : bgit_config_get_all (&ctx->cfg, key, &set), all = 0, len = strlen (name);
    size_t n_headers = fresh ? 0 : bgit_config_get_all (&ctx->cfg, "format.headers", &headers);
    for (size_t i = 0; i < n + n_headers + (size_t) n_given; i++) {
        const char *one = i < n ? set[i] : i < n + n_headers ? headers[i - n] : given[i - n - n_headers];
        if (i >= n && i < n + n_headers) {
            if (strncasecmp (one, name, len) || one[len] != ':') continue;
            one += len + 1 + strspn (one + len + 1, " ");
        }
        git_text_printf (out, "%s%s%s", all ? ",\n    " : name, all ? "" : ": ", one);
        all++;
    }
    if (all) git_text_put (out, "\n");
    free (set);
    free (headers);
}

static void
git_letters_notes (struct git_letters *all, const char *ref)
{
    if (all->n_notes < 8)
        git_notes_ref (all->ctx, ref, all->notes[all->n_notes++], sizeof *all->notes);
}

static int
git_letters_thread_word (const char *word)
{
    if (!strcmp (word, "deep")) return GIT_THREAD_DEEP;
    if (!*word || !strcmp (word, "shallow")) return GIT_THREAD_SHALLOW;
    return -1;
}

static int
git_letters_cover_word (const char *word)
{
    static const char *const words[] = { "message", "default", "subject", "auto", "none" };
    for (int i = 0; i < 5; i++) if (!strcmp (words[i], word)) return i;
    git_fatal ("%s: invalid cover from description mode", word);
    return -1;
}

/* --from=IDENT: "Name <mail>" and nothing else. */
static int
git_letters_sender (struct git_letters *all, const char *given)
{
    const char *open = given ? strchr (given, '<') : NULL;
    if (given && (!open || !strchr (open, '>')))
        return git_fatal ("invalid ident line: %s", given);
    if (given) snprintf (all->sender, sizeof all->sender, "%.*s", (int) (strchr (open, '>') + 1 - given),
                         given);
    else git_ident_who (all->committer, all->sender, sizeof all->sender);
    return 0;
}

static int
git_usage_error (const char *what)
{
    fflush (stdout);
    fprintf (stderr, "error: %s\n", what);
    return GIT_EXIT_USAGE;
}

static int
git_config_words_bool (const char *value, int *out)
{
    if (!strcasecmp (value, "true") || !strcasecmp (value, "yes") || !strcasecmp (value, "on") ||
        !strcmp (value, "1") || !*value) return *out = 1, 0;
    if (!strcasecmp (value, "false") || !strcasecmp (value, "no") || !strcasecmp (value, "off") ||
        !strcmp (value, "0")) return *out = 0, 0;
    return -1;
}

static int
git_cmd_format_patch (git_context *ctx, WORD_LIST *args)
{
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    struct git_letters all;
    int n_args = git_words (args) + 8, yes;
    const char *chosen[n_args], *paths[n_args], *to[n_args], *cc[n_args], *extra[n_args];
    const char *value, *from = NULL, *base = NULL, *reply = NULL, *signature_file = NULL;
    const char *positive = NULL, *attach = NULL;
    const char *named[n_args];
    int n_named = 0;
    int n_chosen = 0, n_to = 0, n_cc = 0, n_extra = 0, no_to = 0, no_cc = 0, no_extra = 0;
    int numbered = -1, root = 0, limited = 0, plain = 0, use_from = 0, only_new = 0, words = 0;
    int cover = -1, given_directory = 0, n_revs = 0, n_ranges = 0, prefixed = 0, no_more = 0;
    memset (&all, 0, sizeof all);
    all.ctx = ctx;
    all.paths = paths;
    all.start = 1;
    all.prefix = bgit_config_get (&ctx->cfg, "format.subjectprefix");
    if (!all.prefix) all.prefix = "PATCH";
    all.suffix = bgit_config_get (&ctx->cfg, "format.suffix");
    if (!all.suffix) all.suffix = ".patch";
    all.directory = bgit_config_get (&ctx->cfg, "format.outputdirectory");
    all.signoff = bgit_config_bool (&ctx->cfg, "format.signoff", 0);
    all.encode = bgit_config_bool (&ctx->cfg, "format.encodeemailheaders", 1);
    all.mboxrd = bgit_config_bool (&ctx->cfg, "format.mboxrd", 0);
    all.force_from = bgit_config_bool (&ctx->cfg, "format.forceinbodyfrom", 0);
    all.signature = bgit_config_get (&ctx->cfg, "format.signature");
    if (!all.signature) signature_file = bgit_config_get (&ctx->cfg, "format.signaturefile");
    if (!all.signature) all.signature = GIT_VERSION_STRING + strlen ("git version ");
    if ((value = bgit_config_get (&ctx->cfg, "format.numbered"))) {
        if (git_config_words_bool (value, &yes) == 0) numbered = yes;
    }
    if ((value = bgit_config_get (&ctx->cfg, "format.coverletter")) && strcasecmp (value, "auto"))
        cover = git_config_words_bool (value, &yes) == 0 && yes;
    else if (value) cover = -2;
    if ((value = bgit_config_get (&ctx->cfg, "format.thread"))) {
        if (git_config_words_bool (value, &yes) == 0) all.thread = yes ? GIT_THREAD_SHALLOW : 0;
        else if ((all.thread = git_letters_thread_word (value)) < 0) all.thread = 0;
    }
    if ((value = bgit_config_get (&ctx->cfg, "format.attach"))) {
        all.attach = *value ? GIT_ATTACHED : GIT_ATTACH_NO;
        attach = *value ? value : NULL;
    }
    if ((value = bgit_config_get (&ctx->cfg, "format.from"))) {
        if (git_config_words_bool (value, &yes)) from = value, yes = 1;
        use_from = yes;
    }
    if ((value = bgit_config_get (&ctx->cfg, "format.useautobase"))) {
        if (!strcasecmp (value, "whenable")) base = "whenAble";
        else if (git_config_words_bool (value, &yes) == 0 && yes) base = "auto";
    }
    value = bgit_config_get (&ctx->cfg, "format.filenamemaxlength");
    all.name_max = value && git_all_digits (value) ? atol (value) : 64;
    if ((value = bgit_config_get (&ctx->cfg, "format.coverfromdescription")) &&
        (all.cover_from = git_letters_cover_word (value)) < 0)
        return GIT_EXIT_FATAL;
    all.n_notes = 0;
    if ((value = bgit_config_get (&ctx->cfg, "format.notes"))) {
        if (git_config_words_bool (value, &yes)) git_letters_notes (&all, value);
        else if (yes) git_letters_notes (&all, NULL);
    }
    git_diff_format_init (&all.diff);
    all.diff.binary = 1;
    chosen[n_chosen++] = "rev-list";
    chosen[n_chosen++] = "--no-merges";
    chosen[n_chosen++] = "--boundary";

    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *next = p->next ? p->next->word->word : NULL;
        if (no_more) paths[all.n_paths++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (w[0] != '-' || !w[1]) {
            char id[41];
            if (all.n_paths) { paths[all.n_paths++] = w; continue; }
            git_resolve_quiet++;
            int known = strstr (w, "..") || w[0] == '^' || git_resolve (ctx, w, id, NULL) == 0;
            git_resolve_quiet--;
            if (!known && git_word_is_path (w)) { paths[all.n_paths++] = w; continue; }
            if (!known) return git_fatal_ambiguous (w);
            named[n_named++] = w;
            chosen[n_chosen++] = w;
            n_revs++;
            if (strstr (w, "..")) {
                n_ranges++;
                positive = strstr (w, "..") + 2 + (strstr (w, "...") != NULL);
                if (!*positive) positive = NULL;
            } else if (*w != '^') positive = w;
        }
        else if (!strcmp (w, "--stdout")) all.to_stdout = 1;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) all.quiet = 1;
        else if (!strncmp (w, "--encoding=", 11)) git_encoding_wanted = w + 11;
        else if ((value = git_option_value (&p, "-o", "--output-directory"))) {
            if (given_directory) return git_fatal ("two output directories?");
            all.directory = value;
            given_directory = 1;
        }
        else if (w[0] == '-' && w[1] == 'o' && w[2]) all.directory = w + 2, given_directory = 1;
        else if ((value = git_option_value (&p, NULL, "--output"))) all.output = value;
        else if (!strcmp (w, "--numbered") || !strcmp (w, "-n")) numbered = 1;
        else if (!strcmp (w, "--no-numbered") || !strcmp (w, "-N")) numbered = 0;
        else if (!strcmp (w, "--numbered-files")) all.plain_names = 1;
        else if (!strcmp (w, "--no-numbered-files")) all.plain_names = 0;
        else if (!strcmp (w, "--root")) root = 1;
        else if (!strcmp (w, "--no-binary")) all.diff.binary = 0;
        else if (!strcmp (w, "-p") || !strcmp (w, "--no-stat")) plain = 1;
        else if (!strcmp (w, "-s") || !strcmp (w, "--signoff")) all.signoff = 1;
        else if (!strcmp (w, "--no-signoff")) all.signoff = 0;
        else if (!strcmp (w, "-k") || !strcmp (w, "--keep-subject")) all.keep_subject = 1;
        else if (!strcmp (w, "--cover-letter")) cover = 1;
        else if (!strcmp (w, "--no-cover-letter")) cover = 0;
        else if ((value = git_option_value (&p, NULL, "--cover-from-description"))) {
            if ((all.cover_from = git_letters_cover_word (value)) < 0) return GIT_EXIT_FATAL;
        }
        else if ((value = git_option_value (&p, NULL, "--description-file"))) all.about = value;
        else if ((value = git_option_value (&p, NULL, "--start-number"))) {
            if (!git_all_digits (value))
                return git_usage_error ("option `start-number' expects a numerical value");
            all.start = atol (value);
        } else if ((value = git_option_value (&p, "-v", "--reroll-count"))) all.version = value;
        else if (w[0] == '-' && w[1] == 'v' && w[2]) all.version = w + 2;
        else if ((value = git_option_value (&p, NULL, "--subject-prefix"))) {
            all.prefix = value;
            prefixed = 1;
        }
        else if (!strcmp (w, "--rfc")) all.rfc = "RFC";
        else if (!strncmp (w, "--rfc=", 6)) all.rfc = w + 6;
        else if (!strcmp (w, "--no-rfc")) all.rfc = NULL;
        else if ((value = git_option_value (&p, NULL, "--suffix"))) all.suffix = value;
        else if ((value = git_option_value (&p, NULL, "--filename-max-length"))) {
            if (!git_all_digits (value))
                return git_usage_error ("option `filename-max-length' expects a numerical value");
            all.name_max = atol (value);
        }
        else if ((value = git_option_value (&p, NULL, "--signature"))) {
            all.signature = value;
            signature_file = NULL;
        }
        else if (!strcmp (w, "--no-signature")) all.signature = signature_file = NULL;
        else if ((value = git_option_value (&p, NULL, "--signature-file"))) signature_file = value;
        else if ((value = git_option_value (&p, NULL, "--to"))) to[n_to++] = value;
        else if (!strcmp (w, "--no-to")) n_to = 0, no_to = 1;
        else if ((value = git_option_value (&p, NULL, "--cc"))) cc[n_cc++] = value;
        else if (!strcmp (w, "--no-cc")) n_cc = 0, no_cc = 1;
        else if ((value = git_option_value (&p, NULL, "--add-header"))) extra[n_extra++] = value;
        else if (!strcmp (w, "--no-add-header")) n_extra = n_to = n_cc = 0, no_extra = no_to = no_cc = 1;
        else if (!strcmp (w, "--from")) from = NULL, use_from = 1;
        else if (!strncmp (w, "--from=", 7)) from = w + 7, use_from = 1;
        else if (!strcmp (w, "--no-from")) use_from = 0;
        else if (!strcmp (w, "--force-in-body-from")) all.force_from = 1;
        else if (!strcmp (w, "--no-force-in-body-from")) all.force_from = 0;
        else if ((value = git_option_value (&p, NULL, "--in-reply-to"))) reply = value;
        else if (!strcmp (w, "--thread")) all.thread = GIT_THREAD_SHALLOW;
        else if (!strncmp (w, "--thread=", 9)) {
            if ((all.thread = git_letters_thread_word (w + 9)) < 0)
                return git_usage ("git format-patch [<options>] [<since> | <revision-range>]");
        }
        else if (!strcmp (w, "--no-thread")) all.thread = GIT_THREAD_NONE;
        else if (!strcmp (w, "--attach") || !strncmp (w, "--attach=", 9)) {
            all.attach = GIT_ATTACHED;
            attach = w[8] ? w + 9 : NULL;
        }
        else if (!strcmp (w, "--inline") || !strncmp (w, "--inline=", 9)) {
            all.attach = GIT_INLINE;
            attach = w[8] ? w + 9 : NULL;
        }
        else if (!strcmp (w, "--no-attach")) all.attach = GIT_ATTACH_NO;
        else if (!strcmp (w, "--zero-commit")) all.zero_commit = 1;
        else if (!strcmp (w, "--no-zero-commit")) all.zero_commit = 0;
        else if (!strcmp (w, "--encode-email-headers")) all.encode = 1;
        else if (!strcmp (w, "--no-encode-email-headers")) all.encode = 0;
        else if ((value = git_option_value (&p, NULL, "--base"))) base = value;
        else if (!strcmp (w, "--no-base")) base = NULL;
        else if (!strcmp (w, "--ignore-if-in-upstream")) only_new = 1;
        else if (!strcmp (w, "--notes")) git_letters_notes (&all, NULL);
        else if (!strncmp (w, "--notes=", 8)) git_letters_notes (&all, w + 8);
        else if (!strcmp (w, "--no-notes")) all.n_notes = 0;
        else if (!strcmp (w, "--always") || !strcmp (w, "--progress") ||
                 !strcmp (w, "--no-progress")) ;
        else if (!strcmp (w, "--name-only") || !strcmp (w, "--name-status") ||
                 !strcmp (w, "--check") || !strcmp (w, "--remerge-diff"))
            return git_fatal ("%s does not make sense", w);
        else if (!strncmp (w, "--interdiff", 11) || !strncmp (w, "--range-diff", 12) ||
                 !strncmp (w, "--creation-factor", 17) || !strcmp (w, "--graph"))
            return git_fatal ("%.*s is not supported here", (int) strcspn (w, "="), w);
        else if (w[0] == '-' && git_all_digits (w + 1)) chosen[n_chosen++] = w, limited = 1;
        else if ((words = git_letters_choose (w))) {
            chosen[n_chosen++] = w;
            limited |= !strncmp (w, "--max-count", 11);
            if (words == 2) {
                if (!next) return git_fatal ("option '%s' requires a value", w);
                p = p->next;
                chosen[n_chosen++] = next;
            }
        }
        else if ((words = git_diff_format_option (&all.diff, w, next))) {
            if (words == 2) p = p->next;
        }
        else return git_fatal ("unrecognized argument: %s", w);
    }
    if (numbered == 1 && all.keep_subject)
        return git_fatal ("options '-n' and '-k' cannot be used together");
    if ((prefixed || all.rfc) && all.keep_subject)
        return git_fatal ("options '--subject-prefix/--rfc' and '-k' cannot be used together");
    if (all.keep_subject) numbered = 0;
    if (all.to_stdout + (all.output != NULL) + given_directory > 1)
        return git_fatal (all.to_stdout + (all.output != NULL) + given_directory == 3
                          ? "options '--stdout', '--output', and '--output-directory' cannot be used together"
                          : "options '%s' and '%s' cannot be used together",
                          all.to_stdout ? "--stdout" : "--output",
                          all.output && all.to_stdout ? "--output" : "--output-directory");
    /* diff.noprefix is not for letters, which have a setting of their own. */
    int bare = all.diff.no_prefix;
    if (git_diff_format_settle (ctx, &all.diff) != 0) return GIT_EXIT_FATAL;
    if (!bare) all.diff.no_prefix = bgit_config_bool (&ctx->cfg, "format.noprefix", 0);
    if (!plain && !all.diff.stat && !all.diff.shortstat && !all.diff.numstat && !all.diff.summary &&
        !all.diff.dirstat && !all.diff.raw)
        all.diff.stat = all.diff.summary = 1;
    all.diff.patch = 1;
    all.diff.no_patch = 0;
    if (!all.diff.stat_layout.width) all.diff.stat_layout.width = 72;
    struct git_text prefix = { NULL, 0, 0 };
    if (all.rfc && *all.rfc) {
        if (*all.rfc == '-') git_text_printf (&prefix, "%s %s", all.prefix, all.rfc + 1);
        else git_text_printf (&prefix, "%s %s", all.rfc, all.prefix);
        all.prefix = prefix.s;
    }
    if (signature_file) {
        unsigned char *data = NULL;
        size_t len = 0;
        if (access (signature_file, R_OK) < 0 || bgit_slurp_file (signature_file, &data, &len) < 0)
            return git_fatal ("unable to read signature file '%s': %s", signature_file,
                              strerror (errno));
        all.signature_text = xmalloc (len + 1);
        memcpy (all.signature_text, data, len);
        all.signature_text[len] = '\0';
        free (data);
        all.signature = all.signature_text;
    }

    /* One commit alone is where the series starts; with a count it is its end. */
    char (*ids)[41] = NULL, origin[41], after[4200];
    if (!n_revs) {
        chosen[n_chosen++] = "HEAD";
        if (!limited && !root) chosen[n_chosen++] = "^HEAD";
    } else if (n_revs == 1 && !limited && !root && positive && !n_ranges) {
        for (int i = 0; i < n_chosen; i++)
            if (chosen[i] == positive) {
                snprintf (after, sizeof after, "^%s", positive);
                chosen[i] = after;
            }
        chosen[n_chosen++] = "HEAD";
        positive = NULL;
    }
    if (only_new) {
        char range[8400];
        if (n_revs != 1 || n_ranges != 1) return git_fatal ("need exactly one range");
        for (int i = 0; i < n_chosen; i++) {
            const char *dots = strstr (chosen[i], "..");
            if (!dots || chosen[i][0] == '-') continue;
            snprintf (range, sizeof range, "%.*s...%s", (int) (dots - chosen[i]), chosen[i],
                      dots[2] == '.' ? dots + 3 : dots + 2);
            chosen[i] = savestring (range);
        }
        chosen[n_chosen++] = "--cherry-pick";
        chosen[n_chosen++] = "--right-only";
    }
    const char *asked[n_chosen + all.n_paths + 2];
    int n_asked = 0;
    for (int i = 0; i < n_chosen; i++) asked[n_asked++] = chosen[i];
    for (int i = 0; i < n_named && !no_more; i++)
        if (git_word_either (ctx, named[i])) return GIT_EXIT_FATAL;
    /* HEAD, which nobody wrote, is not to be taken for a file. */
    if (all.n_paths || no_more || git_path_exists ("HEAD")) asked[n_asked++] = "--";
    for (int i = 0; i < all.n_paths; i++) asked[n_asked++] = paths[i];
    int status = git_letters_list (asked, n_asked, &ids, &all.n, origin);
    if (status) {
        free (ids);
        return status < 0 || status == 1 ? GIT_EXIT_FATAL : status;
    }
    if (!all.to_stdout && !all.output && all.directory &&
        (bgit_mkdir_parents (all.directory) < 0 ||
         (mkdir (all.directory, 0777) < 0 && errno != EEXIST)))
        return git_fatal ("could not create directory '%s': %s", all.directory, strerror (errno));
    if (!all.n) return 0;
    all.ids = ids;
    if (git_paths_from_here (ctx, paths, all.n_paths) < 0) return git_fatal ("too many paths");

    if (git_identity (ctx, 1, all.committer, sizeof all.committer)) return GIT_EXIT_FATAL;
    const char *stamp = strrchr (all.committer, '>');
    snprintf (all.committer_date, sizeof all.committer_date, "%s", stamp && stamp[1] ? stamp + 2 : "");
    char who[GIT_WHO_SIZE];
    git_ident_who (all.committer, who, sizeof who);
    snprintf (all.signer, sizeof all.signer, "Signed-off-by: %s\n", who);
    if (use_from && (status = git_letters_sender (&all, from))) return status;
    all.numbered = numbered >= 0 ? numbered : all.n > 1;
    all.cover = cover == -2 ? all.n > 1 : cover == 1;
    if (all.cover && numbered != 0 && !all.keep_subject) all.numbered = 1;
    if (!no_extra) {
        const char **set = NULL;
        size_t n = bgit_config_get_all (&ctx->cfg, "format.headers", &set);
        for (size_t i = 0; i < n; i++) {
            size_t len = strlen (set[i]);
            while (len && set[i][len - 1] == '\n') len--;
            if (!strncasecmp (set[i], "to:", 3) || !strncasecmp (set[i], "cc:", 3)) continue;
            if (len) git_text_printf (&all.headers, "%.*s\n", (int) len, set[i]);
        }
        free (set);
    }
    for (int i = 0; i < n_extra; i++) git_text_printf (&all.headers, "%s\n", extra[i]);
    git_letters_addressed (ctx, &all.headers, "format.to", "To", to, n_to, no_to);
    git_letters_addressed (ctx, &all.headers, "format.cc", "Cc", cc, n_cc, no_cc);
    if (reply) {
        size_t len;
        while (*reply == '<' || isspace ((unsigned char) *reply)) reply++;
        for (len = strlen (reply); len && (reply[len - 1] == '>' ||
                                           isspace ((unsigned char) reply[len - 1])); len--) ;
        all.known = xmalloc (sizeof *all.known);
        all.known[all.n_known++] = strndup (reply, len);
    }
    snprintf (all.boundary, sizeof all.boundary, "------------%s",
              attach ? attach : GIT_VERSION_STRING + strlen ("git version "));
    if (base && !strcmp (base, "whenAble")) {
        char ref[4200];
        base = git_upstream_ref (ctx, "", 0, ref, sizeof ref) > 0 ? "auto" : NULL;
    }
    if (base && (status = git_letters_base (&all, base))) return status;

    if (all.to_stdout) all.one = stdout;
    else if (all.output) {
        all.one = fopen (all.output, "w");
        if (!all.one)
            return git_fatal ("could not open '%s' for writing: %s", all.output, strerror (errno));
    }
    size_t which = 0;
    if (all.cover) {
        status = git_letter_cover (&all, origin, positive);
        which++;
    }
    for (size_t i = 0; i < all.n && !status; i++) status = git_letter_write (&all, i, which++);
    if (all.output) {
        int bad = ferror (all.one);
        if ((fclose (all.one) || bad) && !status)
            status = git_fatal ("could not write '%s'", all.output);
    }
    for (size_t i = 0; i < all.n_known; i++) free (all.known[i]);
    free (all.known);
    free (all.needed);
    free (all.headers.s);
    free (all.signature_text);
    free (prefix.s);
    free (ids);
    return status;
}

#endif
