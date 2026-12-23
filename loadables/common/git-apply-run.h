/* SPDX-License-Identifier: MIT */
/* git-apply-run.h - `git apply` from its options to the files.
 *
 * Included by git.c. All that a patch does is worked out first and written
 * next to the places where it is to go. Only when all of it is on the disk do
 * the new files take the places of the old ones, and then what goes away is
 * removed. So a patch that does not fit, a full disk or a folder that may not
 * be written leaves everything as it was.
 */
#ifndef BASH_OS_GIT_APPLY_RUN_H
#define BASH_OS_GIT_APPLY_RUN_H

/* The texts of the patches: the files and hunks point into them. */
struct git_apply_texts {
    char **text;
    size_t n;
};

/* What one file is to become, waiting next to its place. */
struct git_apply_waiting {
    char *full;                         /* the place, NULL when there is none */
    int held;                           /* there is a file that waits */
    int placed;
    bgit_lock lock;
    unsigned char sha[20];
    struct stat st;
    int known;                          /* and ST says how it was written */
};

static int
git_apply_spaces (struct git_apply_want *want, const char *word)
{
    static const struct { const char *name; int how; } known[] = {
        { "warn", 'w' }, { "nowarn", 'n' }, { "error", 'e' }, { "error-all", 'a' },
        { "strip", 'f' }, { "fix", 'f' } };
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (!strcmp (word, known[i].name)) {
            want->spaces = known[i].how;
            want->all_spaces |= known[i].how == 'a';
            return 0;
        }
    return git_apply_wrong ("unrecognized whitespace option '%s'", word);
}

static int
git_apply_pass_spaces (struct git_apply_want *want, const char *word)
{
    static const char *const off[] = { "no", "false", "never", "none" };
    want->spaces_pass = !strcmp (word, "change");
    for (size_t i = 0; i < sizeof off / sizeof *off; i++)
        if (!strcmp (word, off[i])) return 0;
    return want->spaces_pass ? 0 : git_apply_wrong ("unrecognized whitespace ignore option '%s'", word);
}

/* The folder of --directory, with its slash. It is not made simpler: what is no
   plain way down from the top is refused with the names it is put in front of. */
static void
git_apply_root (struct git_apply_want *want, const char *given)
{
    size_t len = strlen (given);
    char *root = xmalloc (len + 2);
    strcpy (root, given);
    if (len && root[len - 1] != '/') strcpy (root + len, "/");
    free (want->root);
    want->root = root;
}

static void
git_apply_limit (struct git_apply_want *want, char kind, const char *pattern)
{
    char *limit = xmalloc (strlen (pattern) + 2);
    *limit = kind;
    strcpy (limit + 1, pattern);
    want->limits = xrealloc (want->limits, (size_t) (want->n_limits + 1) * sizeof *want->limits);
    want->limits[want->n_limits++] = limit;
    if (kind == '+') want->only = 1;
}

static void
git_apply_want_release (struct git_apply_want *want)
{
    for (int i = 0; i < want->n_limits; i++) free ((char *) want->limits[i]);
    free (want->limits);
    free (want->root);
}

static void
git_apply_want_start (struct git_apply_want *want)
{
    memset (want, 0, sizeof *want);
    want->strip = want->spaces_pass = -1;
    want->context = -1;
}

/* What the messages call the patch, where it has another name than its file. */
static const char *git_apply_input;

/* Read the options. Returns 0, or the status. */
static int
git_apply_options (WORD_LIST *args, struct git_apply_want *want, const char **names, int *n_names)
{
    const char *usage = "git apply [--check] [--stat] [--numstat] [--summary] [-z] [--apply] "
                        "[-R] [-p<n>] [--directory=<folder>] [--include=<pattern>] "
                        "[--exclude=<pattern>] [--index | --cached | -N] "
                        "[-3 [--ours | --theirs | --union]] [--reject] [-C<n>] "
                        "[--whitespace=<action>] [--ignore-whitespace] [--unidiff-zero] "
                        "[--inaccurate-eof] [--recount] [--allow-overlap] [--no-add] "
                        "[--allow-empty] [-v | -q] [<patch>...]";
    struct { const char *name; int *on; int value; } flags[] = {
        { "check", &want->check, 1 }, { "stat", &want->stat, 1 },
        { "numstat", &want->numstat, 1 }, { "summary", &want->summary, 1 },
        { "reverse", &want->reverse, 1 }, { "index", &want->with_index, 1 },
        { "cached", &want->cached, 1 }, { "allow-empty", &want->allow_empty, 1 },
        { "unidiff-zero", &want->loose, 1 }, { "apply", &want->apply, 1 },
        { "3way", &want->threeway, 1 }, { "reject", &want->reject, 1 },
        { "allow-overlap", &want->overlap, 1 }, { "inaccurate-eof", &want->no_eof, 1 },
        { "recount", &want->recount, 1 }, { "intent-to-add", &want->intent, 1 },
        { "ignore-whitespace", &want->spaces_pass, 1 },
        { "ignore-space-change", &want->spaces_pass, 1 },
        { "ours", &want->favor, BGIT_FAVOR_OURS }, { "theirs", &want->favor, BGIT_FAVOR_THEIRS },
        { "union", &want->favor, BGIT_FAVOR_UNION } };
    static const char short_names[][2] = { "R", "3", "N", "z", "v", "q" };
    static const char *const long_names[] = { "--reverse", "--3way", "--intent-to-add", "-z",
                                              "--verbose", "--quiet" };
    int no_more = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *value;
        if (no_more || *w != '-' || !w[1]) { names[(*n_names)++] = w; continue; }
        if (!strcmp (w, "--")) { no_more = 1; continue; }
        for (size_t i = 0; i < sizeof short_names / sizeof *short_names; i++)
            if (w[1] == *short_names[i] && !w[2]) w = long_names[i];
        if (w[1] == 'p' || w[1] == 'C') {
            char *end;
            long number = strtol (w + 2, &end, 10);
            if (w[1] == 'C' && (!w[2] || *end)) {
                fflush (stdout);
                fprintf (stderr, "error: switch `C' expects a numerical value\n");
                return GIT_EXIT_USAGE;
            }
            if (w[1] == 'p') want->strip = number > INT_MAX ? INT_MAX : number < 0 ? 0 : (int) number;
            else want->context = number < 0 ? -1 : number;
            continue;
        }
        if (!strcmp (w, "-z")) { want->nul = 1; continue; }
        if (!strcmp (w, "--add")) { want->no_add = 0; continue; }
        if (!strcmp (w, "--no-add")) { want->no_add = 1; continue; }
        if (!strcmp (w, "--verbose")) { want->loud = want->loud < 0 ? 1 : want->loud + 1; continue; }
        if (!strcmp (w, "--quiet")) { want->loud = want->loud > 0 ? -1 : want->loud - 1; continue; }
        if (!strcmp (w, "--no-verbose") || !strcmp (w, "--no-quiet")) { want->loud = 0; continue; }
        if (!strcmp (w, "--no-directory")) {
            free (want->root);
            want->root = NULL;
            continue;
        }
        if ((value = git_option_value (&p, NULL, "--directory"))) git_apply_root (want, value);
        else if ((value = git_option_value (&p, NULL, "--include")))
            git_apply_limit (want, '+', value);
        else if ((value = git_option_value (&p, NULL, "--exclude")))
            git_apply_limit (want, '-', value);
        else if ((value = git_option_value (&p, NULL, "--whitespace"))) {
            if (git_apply_spaces (want, value) < 0) return GIT_EXIT_USAGE;
        } else {
            int on = strncmp (w, "--no-", 5) != 0, known = 0;
            for (size_t i = 0; i < sizeof flags / sizeof *flags && !known; i++)
                if (!strcmp (w + (on ? 2 : 5), flags[i].name)) {
                    *flags[i].on = on ? flags[i].value : 0;
                    known = 1;
                }
            if (!known) return git_usage (usage);
        }
    }
    return 0;
}

/* Turn the N files of a patch around, for -R: the two sides change places, and
   so does every line. What came last goes first. */
static void
git_apply_turn (struct git_apply_file *files, size_t n)
{
#define SWAP(type, one, two) do { type held = one; one = two; two = held; } while (0)
    for (size_t i = 0; i < n; i++) {
        struct git_apply_file *file = &files[i];
        char id[41];
        SWAP (char *, file->old_path, file->new_path);
        SWAP (int, file->is_new, file->is_delete);
        SWAP (unsigned, file->old_mode, file->new_mode);
        SWAP (size_t, file->added, file->removed);
        SWAP (unsigned char *, file->bytes[0], file->bytes[1]);
        SWAP (size_t, file->n_bytes[0], file->n_bytes[1]);
        SWAP (int, file->is_delta[0], file->is_delta[1]);
        memcpy (id, file->old_id, 41);
        memcpy (file->old_id, file->new_id, 41);
        memcpy (file->new_id, id, 41);
        memcpy (id, file->base_id, 41);
        memcpy (file->base_id, file->made_id, 41);
        memcpy (file->made_id, id, 41);
        for (size_t h = 0; h < file->n_hunks; h++) {
            struct git_apply_hunk *hunk = &file->hunks[h];
            SWAP (long, hunk->old_start, hunk->new_start);
            SWAP (long, hunk->old_count, hunk->new_count);
            for (size_t k = 0; k < hunk->n_lines; k++)
                if (hunk->lines[k].sign == '+') hunk->lines[k].sign = '-';
                else if (hunk->lines[k].sign == '-') hunk->lines[k].sign = '+';
        }
    }
    for (size_t i = 0; i < n / 2; i++) SWAP (struct git_apply_file, files[i], files[n - 1 - i]);
#undef SWAP
}

/* What --stat, --numstat and --summary print. */
static void
git_apply_tell (const struct git_apply_want *want, const struct git_apply_file *files, size_t n)
{
    if (want->stat) git_apply_stat (files, n);
    if (want->numstat)
        for (size_t i = 0; i < n; i++) {
            const char *name = files[i].new_path ? files[i].new_path : files[i].old_path;
            char *quoted = want->nul ? savestring (name ? name : "") : git_apply_quoted (name ? name : "");
            if (files[i].is_binary) printf ("-\t-\t%s", quoted);
            else printf ("%zu\t%zu\t%s", files[i].added, files[i].removed, quoted);
            putchar (want->nul ? '\0' : '\n');
            free (quoted);
        }
    for (size_t i = 0; want->summary && i < n; i++) {
        if (files[i].is_new || files[i].is_delete) {
            unsigned mode = files[i].is_new ? files[i].new_mode : files[i].old_mode;
            char shown[16] = "";
            if (mode) snprintf (shown, sizeof shown, " mode %06o", mode);
            printf (" %s%s %s\n", files[i].is_new ? "create" : "delete", shown,
                    files[i].is_new ? files[i].new_path : files[i].old_path);
        }
        else if (files[i].is_rename && !files[i].quiet) git_apply_renamed ("rename", &files[i]);
        else if (files[i].is_copy) git_apply_renamed ("copy", &files[i]);
        else if (files[i].rewritten)
            printf (" rewrite %s (%d%%)\n", files[i].new_path, files[i].rewritten);
        if (!files[i].is_new && !files[i].is_delete && files[i].old_mode && files[i].new_mode &&
            files[i].old_mode != files[i].new_mode) {
            printf (" mode change %06o => %06o", files[i].old_mode, files[i].new_mode);
            /* The line before it has the names already. */
            if (!files[i].is_rename && !files[i].is_copy)
                printf (" %s", files[i].new_path ? files[i].new_path : files[i].old_path);
            putchar ('\n');
        }
    }
}

/* What a file is before the patch: in BEFORE, for the caller to free, with its
   mode settled. NAME is the one in the repository and SOURCE the one on the disk.
   Returns 0, 1 having said why it cannot be had, or GIT_EXIT_FATAL. */
static int
git_apply_before (git_context *ctx, const struct git_apply_want *want, struct git_state *state,
                  const struct git_apply_plan *plan, struct git_apply_file *file,
                  const char *name, const char *source, int settle, unsigned char **before,
                  size_t *before_len)
{
    if (want->cached || (want->with_index && git_apply_restores (state, name, source))) {
        bgit_index_entry *entry = git_index_lookup (state->index, state->n_index, name);
        char hex[41];
        enum bgit_type type;
        if (!entry) {
            git_apply_wrong ("%s: does not exist in index", name);
            return 1;
        }
        if (settle && git_apply_modes (file, entry->mode)) return 1;
        bgit_sha_to_hex (entry->sha, hex);
        if (entry->mode == 0160000) *before = git_apply_submodule (file, entry, before_len);
        else if (bgit_odb_read (&ctx->odb, hex, &type, before, before_len) < 0)
            return git_fatal ("cannot read %s", name);
        return 0;
    }
    /* Whether it is there at all is asked first, so that the complaint is
       git's one and not the reader's too. */
    struct stat st;
    bgit_index_entry *left = want->with_index
        ? git_index_lookup (state->index, state->n_index, name) : NULL;
    if (left && (left->flags2 & BGIT_SKIP_WORKTREE) && lstat (source, &st) < 0) {
        /* A file that a sparse checkout leaves out comes back first. */
        left->flags2 &= ~BGIT_SKIP_WORKTREE;
        bgit_checkout_entry (&ctx->repo, &ctx->odb, left, NULL);
    }
    if (lstat (source, &st) < 0) {
        if (want->with_index && !left) git_apply_wrong ("%s: does not exist in index", name);
        else git_apply_wrong ("%s: No such file or directory", name);
        return 1;
    }
    if (want->with_index && (!left || (left->mode == 0160000 ? !S_ISDIR (st.st_mode)
                             : bgit_checkout_edited (&ctx->repo, &ctx->odb, left)))) {
        git_apply_wrong ("%s: does not %s index", name, left ? "match" : "exist in");
        return 1;
    }
    const bgit_index_entry *known =
        want->with_index || bgit_no_filemode || bgit_no_symlinks || S_ISDIR (st.st_mode)
        ? git_index_lookup (state->index, state->n_index, name) : NULL;
    unsigned was = bgit_worktree_mode_over (&st, known ? known->mode : 0);
    if (!known && bgit_no_filemode && S_ISREG (st.st_mode) && S_ISREG (file->old_mode))
        was = file->old_mode;
    if (S_ISDIR (st.st_mode) &&
        (file->old_mode == 0160000 || (known && known->mode == 0160000) ||
         (!file->old_mode && git_apply_clears (plan, source, name))))
        was = 0160000;
    if (settle && git_apply_modes (file, was)) return 1;
    if (was != 0160000) {
        file->seen = st;
        file->is_seen = settle ? 1 : 2;
    }
    if (!S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode) && !S_ISDIR (st.st_mode)) {
        /* To open a pipe would wait for somebody to write into it. */
        git_apply_wrong ("failed to read %s", name);
        git_apply_wrong ("%s: patch does not apply", name);
        return 1;
    }
    if (was == 0160000) {
        *before = git_apply_submodule (file, want->with_index ? known : NULL, before_len);
        return 0;
    }
    const char *source_name;
    int parent = bgit_worktree_parent (source, 0, &source_name);
    int fd = -1, rc = -1;
    if (parent < 0 && (errno == ELOOP || errno == ENOTDIR)) {
        if (want->with_index) git_apply_wrong ("%s: does not match index", name);
        else {
            git_apply_wrong ("reading from '%s' beyond a symbolic link", name);
            git_apply_wrong ("%s: patch does not apply", name);
        }
        return 1;
    }
    if (want->with_index && parent >= 0) {
        close (parent);
        /* The file is as it was staged, so the index says what is in it. */
        char hex[41];
        enum bgit_type type;
        bgit_sha_to_hex (left->sha, hex);
        return bgit_odb_read (&ctx->odb, hex, &type, before, before_len) < 0
               ? git_fatal ("cannot read %s", name) : 0;
    }
    if (parent >= 0 && S_ISLNK (st.st_mode)) {
        *before = xmalloc (4096);
        ssize_t got = readlinkat (parent, source_name, (char *) *before, 4096);
        if (got >= 0 && got < 4096) {
            *before_len = (size_t) got;
            rc = 0;
        }
    } else if (parent >= 0) {
        fd = openat (parent, source_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        rc = fd < 0 ? -1 : bgit_slurp_fd (fd, before, before_len);
        if (!rc && bgit_convert_in && S_ISREG (st.st_mode) && was != 0120000)
            bgit_convert_in (source, file->crlf ? BGIT_CONVERT_CRLF : BGIT_CONVERT_AGAIN, before,
                             before_len);
    }
    if (parent >= 0) close (parent);
    if (fd >= 0) close (fd);
    if (!rc) return 0;
    git_apply_wrong ("unable to open or read %s", name);
    git_apply_wrong ("failed to read %s", name);
    git_apply_wrong ("%s: patch does not apply", name);
    free (*before);
    *before = NULL;
    return 1;
}

/* Put what is in TEXT into the repository, or with --check find only its id. */
static int
git_apply_object (git_context *ctx, const struct git_apply_want *want, const char *text, size_t len,
                  char id[41])
{
    return bgit_write_object (want->check && !want->apply ? NULL : ctx->odb.object_dirs[0], "blob",
                              (const unsigned char *) (text ? text : ""), len,
                              !want->check || want->apply, id);
}

/* -3: apply the patch to the file it was made for, and merge what that did into
   the file at hand. Returns 0, or -1 when there is no such way. */
static int
git_apply_merge (git_context *ctx, struct git_apply_want *want, struct git_apply_file *file,
                 const char *name, const unsigned char *before, size_t before_len, char **out,
                 size_t *out_len)
{
    char base_id[41], base_sha[41] = "", our_sha[41], their_sha[41];
    unsigned char *base = NULL;
    char *made = NULL;
    size_t base_len = 0, made_len = 0;
    enum bgit_type type;
    if (file->is_delete || S_ISDIR (file->mode) || file->mode == 0160000 ||
        (file->is_new && !file->merge_only) ||
        (file->is_rename && !file->added && !file->removed && !file->is_binary))
        return -1;
    if (!file->is_new) {
        int quiet = ctx->odb.quiet, found;
        ctx->odb.quiet = 1;
        found = *file->base_id && bgit_odb_resolve (&ctx->odb, file->base_id, base_id) == 0 &&
                bgit_odb_read (&ctx->odb, base_id, &type, &base, &base_len) == 0 && type == BGIT_BLOB;
        ctx->odb.quiet = quiet;
        if (!found) {
            free (base);
            return git_apply_wrong ("repository lacks the necessary blob to perform 3-way merge.");
        }
        strcpy (base_sha, base_id);
    }
    int rc = file->is_binary
        ? git_apply_binary (ctx, file, name, base, base_len, &made, &made_len)
        : git_apply_hunks (want, file, file->old_path ? file->old_path : name, base ? (char *) base : "", base_len, &made, &made_len);
    if (rc < 0 || git_apply_object (ctx, want, (const char *) before, before_len, our_sha) < 0 ||
        git_apply_object (ctx, want, made, made_len, their_sha) < 0) {
        free (base);
        free (made);
        return -1;
    }
    int conflict = 0;
    if (!strcmp (base_sha, our_sha) || !strcmp (our_sha, their_sha)) {
        *out = made;
        *out_len = made_len;
        made = NULL;
    } else {
        const char *ours = before ? (const char *) before : "";
        bgit_merge_result merged = { 0 };
        int binary = memchr (ours, 0, before_len) || memchr (made, 0, made_len) ||
                     (base && memchr (base, 0, base_len)) || S_ISLNK (file->mode);
        if (!strcmp (base_sha, their_sha)) binary = -1;     /* nothing was changed */
        if (binary) {
            int theirs = binary > 0 && want->favor == BGIT_FAVOR_THEIRS;
            merged.text = xmalloc ((theirs ? made_len : before_len) + 1);
            merged.len = theirs ? made_len : before_len;
            memcpy (merged.text, theirs ? made : ours, merged.len);
            merged.text[merged.len] = '\0';
            conflict = binary > 0 && !theirs && want->favor != BGIT_FAVOR_OURS;
            if (conflict && !git_apply_silent && !S_ISLNK (file->mode)) {
                fflush (stdout);
                fprintf (stderr, "warning: Cannot merge binary files: %s (ours vs. theirs)\n", name);
            }
        } else {
            struct bgit_merge_way way = bgit_merge_way;
            enum bgit_merge_side favor = bgit_merge_favor;
            bgit_merge_way.marker = 7;
            bgit_merge_way.single = 0;
            bgit_merge_way.base_label = "base";
            bgit_merge_favor = (enum bgit_merge_side) want->favor;
            rc = git_conflict_style (ctx) < 0 ? -1
                : bgit_merge_content (base ? (char *) base : "", base_len, ours, before_len, made,
                                      made_len, "ours", "theirs", &merged);
            bgit_merge_way = way;
            bgit_merge_favor = favor;
            conflict = merged.conflicts;
        }
        if (rc < 0) {
            free (base);
            free (made);
            if (!git_apply_silent) fputs ("Failed to perform three-way merge...\n", stderr);
            return -1;
        }
        *out = merged.text;
        *out_len = merged.len;
    }
    if (conflict) {
        file->conflict = 1;
        memcpy (file->sides[0], file->is_new ? "" : base_sha, file->is_new ? 1 : 41);
        memcpy (file->sides[1], our_sha, 41);
        memcpy (file->sides[2], their_sha, 41);
    }
    if (!git_apply_silent) {
        fflush (stdout);
        fprintf (stderr, "Applied patch to '%s' %s.\n", name, conflict ? "with conflicts" : "cleanly");
    }
    free (base);
    free (made);
    return 0;
}

/* Write what is to become the file FULL next to it, or as far up as there is a
   folder. Nothing that is there changes. */
static int
git_apply_wait (struct git_apply_waiting *put, const char *data, size_t len, unsigned mode)
{
    char place[4096 + 32];
    const char *name;
    int parent;
    static unsigned count;
    if (snprintf (place, sizeof place, "%s", put->full) >= 4096) { errno = ENAMETOOLONG; return -1; }
    while ((parent = bgit_worktree_parent (place, 0, &name)) < 0) {
        /* The folder is not there yet, or a file stands there that is to go. */
        char *slash = strrchr (place, '/');
        if ((errno != ENOENT && errno != ENOTDIR && errno != ELOOP) || !slash || slash == place) return -1;
        *slash = '\0';
    }
    size_t at = (size_t) (name - place);
    struct timespec now;
    clock_gettime (CLOCK_REALTIME, &now);
    int rc = -1;
    for (int again = 0; again < 100; again++) {
        snprintf (place + at, sizeof place - at, ".apply-%x%x%x",
                  (unsigned) getpid () & 0xffffffu, (unsigned) now.tv_nsec & 0xfffffu, count++);
        /* Looked after from before it is there, for a signal just then. */
        bgit_lock_adopt (&put->lock, put->full, place);
        if (mode == 0120000 && !bgit_no_symlinks) rc = symlinkat (data, parent, place + at);
        else rc = openat (parent, place + at, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                          mode == 0100755 ? 0777 : 0666);
        if (rc >= 0) break;
        int why = errno;
        bgit_lock_done (&put->lock);
        errno = why;
        if (why != EEXIST) break;
    }
    if (rc < 0) {
        int why = errno;
        close (parent);
        errno = why;
        return -1;
    }
    put->held = 1;
    if (mode != 0120000 || bgit_no_symlinks) {
        int fd = rc, why = 0;
        for (size_t off = 0; off < len && !why; ) {
            ssize_t wrote = write (fd, data + off, len - off);
            if (wrote > 0) off += (size_t) wrote;
            else if (!wrote || errno != EINTR) why = wrote ? errno : ENOSPC;
        }
        if (!why && git_apply_synced && bgit_sync (fd, BGIT_SYNC_LOOSE) < 0) why = errno;
        put->known = fstat (fd, &put->st) == 0 && (size_t) put->st.st_size == len;
        if (close (fd) < 0 && !why) why = errno;
        rc = why ? -1 : 0;
        close (parent);
        errno = why;
        return rc;
    }
    put->known = fstatat (parent, place + at, &put->st, AT_SYMLINK_NOFOLLOW) == 0;
    close (parent);
    return 0;
}

/* Move what waits to its place. Returns 0, 1 when a folder or a file above it is
   in the way that is to go first, or -1. */
static int
git_apply_settle (struct git_apply_waiting *put, int again)
{
    const char *from_name, *name;
    struct stat st;
    int from = bgit_worktree_parent (put->lock.lock_path, 0, &from_name), to = -1, rc = -1;
    if (from >= 0) to = bgit_worktree_parent (put->full, 1, &name);
    if (to >= 0) {
        if (fstatat (to, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR (st.st_mode)) {
            if (!again) { close (from); close (to); return 1; }
            git_apply_empty_dir (put->full);
        }
        rc = renameat (from, from_name, to, name);
    }
    int why = errno;
    if (rc < 0 && to < 0 && !again && (why == ENOTDIR || why == ELOOP)) rc = 1;
    if (!rc) {
        bgit_lock_done (&put->lock);
        put->placed = 1;
        /* Only what is still as it was written here is known to the index. */
        if (put->known && fstatat (to, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            st.st_ino == put->st.st_ino && st.st_size == put->st.st_size &&
            st.st_mtim.tv_sec == put->st.st_mtim.tv_sec &&
            st.st_mtim.tv_nsec == put->st.st_mtim.tv_nsec) put->st = st;
        else put->known = 0;
    }
    if (from >= 0) close (from);
    if (to >= 0) close (to);
    errno = why;
    return rc;
}

/* Why the last patch could not be written, though it fits; 0 when that was not it. */
static int git_apply_blocked;

/* Say that the file NAME cannot be written. */
static int
git_apply_unwritten (const char *name, unsigned mode)
{
    git_apply_blocked = errno;
    git_apply_wrong ("unable to write file '%s' mode %o: %s", name, mode, strerror (errno));
    return GIT_EXIT_FATAL;
}

/* Note in the index what became of FILE. */
static int
git_apply_note (git_context *ctx, const struct git_apply_want *want, struct git_state *state,
                const struct git_apply_file *file, const struct git_apply_waiting *put)
{
    const char *name = file->new_path ? file->new_path : file->old_path;
    size_t len = strlen (name);
    bgit_index_entry entry;
    memset (&entry, 0, sizeof entry);
    entry.mode = file->mode;
    entry.flags = (uint16_t) (len > 0xFFF ? 0xFFF : len);
    if (want->intent) {
        char id[41];
        entry.flags |= 0x4000;
        entry.flags2 = 0x2000;
        if (bgit_write_object (ctx->odb.object_dirs[0], "blob", (const unsigned char *) "", 0, 1,
                               id) < 0 || bgit_hex_to_sha (id, entry.sha) < 0) return -1;
    } else memcpy (entry.sha, put->sha, 20);
    if (!file->conflict) {
        if (put->known && !want->intent) {
            bgit_index_entry_set_stat (&entry, &put->st);
            entry.mode = file->mode;
        }
        if (!(entry.path = strdup (name))) return -1;
        return git_index_put (&state->index, &state->n_index, &state->cap_index, &entry);
    }
    bgit_index_remove_path (&state->index, &state->n_index, (char *) name);
    size_t at = git_index_place (state->index, state->n_index, name);
    if (state->n_index + 3 > state->cap_index) {
        state->cap_index = state->n_index + 32;
        state->index = xrealloc (state->index, state->cap_index * sizeof *state->index);
    }
    for (int side = 0; side < 3; side++) {
        if (!*file->sides[side]) continue;
        bgit_index_entry stage = entry;
        stage.flags = (uint16_t) ((side + 1) << 12 | (len > 0xFFF ? 0xFFF : len));
        if (bgit_hex_to_sha (file->sides[side], stage.sha) < 0 || !(stage.path = strdup (name))) return -1;
        memmove (&state->index[at + 1], &state->index[at],
                 (state->n_index - at) * sizeof *state->index);
        state->index[at++] = stage;
        state->n_index++;
    }
    return 0;
}

/* Hold as much of the disk as the index will need, so that it can still be written
   once the files are changed. Returns -1, having said why, when there is no room. */
static int
git_apply_reserve (git_context *ctx, const struct git_state *state,
                   const struct git_apply_file *files, size_t n, struct git_apply_waiting *room)
{
    char path[4096], place[4200];
    if (git_index_path (ctx, path, sizeof path) < 0) return -1;
    off_t need = 4096;
    for (size_t i = 0; i < state->n_index; i++) need += 80 + (off_t) strlen (state->index[i].path);
    for (size_t i = 0; i < n; i++)
        need += 3 * (80 + (off_t) strlen (files[i].new_path ? files[i].new_path : files[i].old_path));
    snprintf (place, sizeof place, "%s.apply-%ld", path, (long) getpid ());
    int fd = open (place, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return git_apply_wrong ("could not write the index: %s", strerror (errno));
    bgit_lock_adopt (&room->lock, path, place);
    room->held = 1;
    int why = posix_fallocate (fd, 0, need);
    close (fd);
    if (!why || why == EINVAL || why == EOPNOTSUPP) return 0;
    bgit_lock_rollback (&room->lock);
    room->held = 0;
    git_apply_blocked = why;
    return git_apply_wrong ("could not write the index: %s", strerror (why));
}

/* Did somebody change a file that the patch is to replace or to take away since it
   was read? ONLY is the name to look at, or NULL for all of them. */
static int
git_apply_meanwhile (git_context *ctx, const struct git_apply_file *files, size_t n, const char *only)
{
    int found = 0;
    for (size_t i = 0; i < n; i++) {
        const struct git_apply_file *file = &files[i];
        const char *name = file->is_seen == 2 ? file->new_path : file->old_path;
        char full[4096];
        if (file->left || !file->is_seen || !name || file->is_copy || (only && strcmp (only, name))) continue;
        found |= git_apply_full_path (ctx, name, full, sizeof full) == 0 &&
                 git_apply_changed (file, full, name);
    }
    return found;
}

/* Everything is worked out: write it. Returns the status. */
static int
git_apply_write (git_context *ctx, const struct git_apply_want *want, struct git_state *state,
                 struct git_apply_plan *plan, struct git_apply_file *files, size_t n,
                 char *const *results, const size_t *result_lens)
{
    struct git_apply_waiting *puts = xmalloc ((n + 1) * sizeof *puts);
    int status = 0, changed = 0;
    memset (puts, 0, (n + 1) * sizeof *puts);

    /* Next to its place, and into the repository. A file that the patch has twice
       is there once, as it is in the end. */
    for (size_t i = n; i-- > 0 && !status; ) {
        struct git_apply_file *file = &files[i];
        const char *target = file->new_path ? file->new_path : file->old_path;
        char full[4096];
        if (file->left || file->is_delete) continue;
        int later = 0;
        for (size_t j = i + 1; j < n && !later && plan->twice; j++)
            later = !files[j].left && !files[j].is_delete && files[j].new_path &&
                    !strcmp (files[j].new_path, target);
        if (later) continue;
        if (want->with_index) {
            char sha[41];
            if (file->mode == 0160000) git_apply_commit_id (results[i], puts[i].sha);
            else if (bgit_write_object (ctx->odb.object_dirs[0], "blob",
                                        (const unsigned char *) results[i], result_lens[i], 1,
                                        sha) < 0) status = GIT_EXIT_FATAL;
            else bgit_hex_to_sha (sha, puts[i].sha);
        }
        if (want->cached || status) continue;
        if (git_apply_full_path (ctx, target, full, sizeof full) < 0) {
            status = git_apply_unwritten (target, file->mode);
            break;
        }
        puts[i].full = savestring (full);
        if (file->mode == 0160000) continue;
        unsigned char *shown = (unsigned char *) results[i];
        size_t shown_len = result_lens[i];
        if (bgit_convert_out && S_ISREG (file->mode)) {
            shown = xmalloc (shown_len + 1);
            memcpy (shown, results[i], shown_len);
            bgit_convert_out (full, NULL, 0, &shown, &shown_len);
        }
        if (git_apply_wait (&puts[i], (char *) shown, shown_len, file->mode) < 0)
            status = git_apply_unwritten (target, file->mode);
        if (shown != (unsigned char *) results[i]) free (shown);
    }

    int noting = want->with_index || want->intent;
    struct git_apply_waiting room;
    memset (&room, 0, sizeof room);
    if (!status && noting && !want->left_over && !git_apply_onto &&
        git_apply_reserve (ctx, state, files, n, &room) < 0) status = GIT_EXIT_FATAL;

    if (!status && !want->cached && git_apply_meanwhile (ctx, files, n, NULL)) status = 1;

    /* The new files first, so that what a name is taken from is never the only
       place that has it, then what goes away, then what stood in its way. */
    for (int again = 0; again < 2 && !status; again++) {
        for (size_t i = 0; i < n && !status; i++) {
            struct git_apply_waiting *put = &puts[i];
            const char *target = files[i].new_path ? files[i].new_path : files[i].old_path;
            struct stat st;
            if (put->placed || !put->full) continue;
            if (!put->held) {
                if (again && !(lstat (put->full, &st) == 0 && S_ISDIR (st.st_mode)) &&
                    git_apply_folder (put->full) < 0) status = GIT_EXIT_FATAL;
                if (again && !status && lstat (put->full, &st) == 0) {
                    put->st = st;
                    put->known = 1;
                }
                continue;
            }
            if (!again && git_apply_meanwhile (ctx, files, n, target)) { status = 1; break; }
            int rc = git_apply_settle (put, again);
            if (rc < 0) status = git_apply_unwritten (target, files[i].mode);
            else if (!rc) changed = 1;
        }
        for (size_t i = 0; !again && i < n && !status; i++) {
            const char *from = files[i].old_path;
            char source[4096];
            struct stat st;
            if (files[i].left || !from || !(files[i].is_delete || files[i].is_rename)) continue;
            /* One file may have been renamed to several names. */
            char *done = &plan->done[git_apply_gone (plan, from) - 1];
            if (*done) continue;
            *done = 1;
            unsigned made = git_apply_made (plan, from);
            if (want->with_index && !made)
                bgit_index_remove_path (&state->index, &state->n_index, (char *) from);
            if (want->cached || (made && made != 0160000 && files[i].was_mode != 0160000)) continue;
            if (!made && git_apply_meanwhile (ctx, files, n, from)) { status = 1; break; }
            if (git_apply_full_path (ctx, from, source, sizeof source) < 0 ||
                (git_apply_there (source, &st) &&
                 git_apply_remove (from, source, files[i].was_mode) < 0))
                status = git_fatal ("cannot remove '%s': %s", from, strerror (errno));
            else changed = 1;
        }
    }
    for (size_t i = n; i-- > 0; ) if (puts[i].held && !puts[i].placed) bgit_lock_rollback (&puts[i].lock);
    if (status && changed && !want->cached)
        git_apply_wrong ("the patch is applied in part: see 'git status'");

    for (size_t i = 0; i < n && !status && noting; i++) {
        if (files[i].left || files[i].is_delete || (want->intent && !files[i].is_new) ||
            (!want->cached && !puts[i].full)) continue;
        int later = 0;
        for (size_t j = i + 1; j < n && !later && plan->twice && want->cached; j++)
            later = !files[j].left && !files[j].is_delete && files[j].new_path &&
                    !strcmp (files[j].new_path, files[i].new_path);
        if (!later && git_apply_note (ctx, want, state, &files[i], &puts[i]) < 0) status = GIT_EXIT_FATAL;
    }
    if (room.held) bgit_lock_rollback (&room.lock);
    /* With hunks left over the index stays as it was, as with Git. */
    if (!status && noting && !want->left_over && !git_apply_onto && git_index_store (ctx, state->index, state->n_index) < 0)
        status = GIT_EXIT_FATAL;
    for (size_t i = 0; i < n; i++) free (puts[i].full);
    free (puts);
    return status;
}

/* Work out what one file of the patch becomes. EARLIER is the one before it that
   had the same file, or NULL. Returns 0, 1 having said why it does not fit, or
   GIT_EXIT_FATAL. */
static int
git_apply_work_out (git_context *ctx, struct git_apply_want *want, struct git_state *state,
                    const struct git_apply_plan *plan, struct git_apply_file *files, size_t i,
                    char **results, size_t *result_lens)
{
    struct git_apply_file *file = &files[i];
    const char *target = file->new_path ? file->new_path : file->old_path;
    const char *from = file->old_path ? file->old_path : target;
    char full[4096] = "", source[4096] = "";
    unsigned char *before = NULL;
    size_t before_len = 0;
    if (!want->cached) {
        if (git_apply_full_path (ctx, target, full, sizeof full) < 0)
            return git_fatal ("path too long: '%s'", target);
        if (git_apply_full_path (ctx, from, source, sizeof source) < 0)
            return git_fatal ("path too long: '%s'", from);
    }
    /* What the patch has made of this file already, if it did. */
    const struct git_apply_file *earlier = NULL;
    int moves = file->old_path && file->new_path && strcmp (file->old_path, file->new_path);
    int look = !moves && (plan->twice || !file->new_path || git_apply_gone (plan, from));
    for (size_t j = i; j > 0 && !earlier && look; j--)
        if ((files[j - 1].new_path && !strcmp (files[j - 1].new_path, from)) ||
            (files[j - 1].old_path && !files[j - 1].is_copy &&
             !strcmp (files[j - 1].old_path, from)))
            earlier = &files[j - 1];
    int taken = earlier && (!earlier->new_path || strcmp (earlier->new_path, from));
    if (file->maybe_new) {
        struct stat st;
        if (earlier ? taken : want->cached ? !git_index_lookup (state->index, state->n_index, from)
                                           : lstat (source, &st) < 0) {
            file->is_new = 1;
            free (file->old_path);
            file->old_path = NULL;
        }
    }
    if (!file->is_new) {
        if (earlier) {
            size_t at = (size_t) (earlier - files);
            if (taken) {
                git_apply_wrong ("path %s has been renamed/deleted", from);
                return 1;
            }
            if (!earlier->mode) return 1;               /* it did not work out */
            if (git_apply_modes (file, earlier->mode)) return 1;
            before_len = result_lens[at];
            before = xmalloc (before_len + 1);
            if (before_len) memcpy (before, results[at], before_len);
        } else {
            int rc = git_apply_before (ctx, want, state, plan, file, from, source, 1, &before,
                                       &before_len);
            if (rc) return rc;
        }
    } else {
        file->mode = file->new_mode ? file->new_mode : 0100644;
        if (S_ISDIR (file->mode)) {
            git_apply_wrong ("new mode (%o) of %s is that of a folder", file->mode, target);
            return 1;
        }
    }
    if (file->is_new || moves) {
        int silent = git_apply_silent;
        git_apply_silent |= want->threeway;
        int in_way = git_apply_in_way (plan, state, full, target, file->mode, want->with_index,
                                       want->cached);
        git_apply_silent = silent;
        if (in_way && want->threeway) {
            /* The file that is there is what the patch is merged with. */
            file->merge_only = 1;
            git_apply_say ("Performing three-way merge...\n");
            free (before);
            before = NULL;
            before_len = 0;
            int rc = git_apply_before (ctx, want, state, plan, file, target, full, 0, &before, &before_len);
            if (rc) {
                if (rc == 1) git_apply_wrong ("cannot read the current contents of '%s'", target);
                if (rc == 1) git_apply_wrong ("%s: patch does not apply", from);
                return rc;
            }
        }
        else if (in_way) {
            free (before);
            return 1;
        }
    }
    int rc = 0;
    if (want->threeway) {
        rc = git_apply_merge (ctx, want, file, target, before, before_len, &results[i], &result_lens[i]);
        if (!rc) { free (before); return 0; }
        if (!file->merge_only) git_apply_say ("Falling back to direct application...\n");
    }
    if (file->merge_only) rc = -1;
    else if (file->is_binary)
        rc = git_apply_binary (ctx, file, target, before, before_len, &results[i], &result_lens[i]);
    else rc = git_apply_hunks (want, file, from, before ? (const char *) before : "", before_len,
                               &results[i], &result_lens[i]);
    free (before);
    if (rc < 0) {
        git_apply_wrong ("%s: patch does not apply", from);
        return 1;
    }
    if (file->is_delete && !file->is_binary && result_lens[i]) {
        git_apply_wrong ("removal patch leaves file contents");
        git_apply_wrong ("%s: patch does not apply", from);
        return 1;
    }
    if (!file->is_delete && file->mode == 0160000 && (want->with_index || file->n_hunks)) {
        unsigned char sha[20];
        if (git_apply_commit_id (results[i], sha) < 0) {
            git_apply_wrong ("corrupt patch for submodule %s", target);
            return GIT_EXIT_FATAL;
        }
    }
    return 0;
}

/* Are such mistakes a reason not to apply the patch? */
static int
git_apply_spaces_refused (const struct git_apply_want *want)
{
    return want->spaces == 'e' || want->spaces == 'a';
}

/* Say at the end how many mistakes of whitespace there were. Returns whether they
   are a reason not to apply the patch. */
static int
git_apply_spaces_told (const struct git_apply_want *want)
{
    int refuse = git_apply_spaces_refused (want);
    if (!want->wrong || git_apply_silent) return want->wrong && refuse;
    fflush (stdout);
    if (!want->all_spaces && want->wrong > GIT_APPLY_SHOWN)
        fprintf (stderr, "warning: squelched %ld whitespace error%s\n", want->wrong - GIT_APPLY_SHOWN,
                 want->wrong - GIT_APPLY_SHOWN == 1 ? "" : "s");
    if (!refuse && want->repaired && want->apply)
        fprintf (stderr, "warning: %ld line%s applied after fixing whitespace errors.\n",
                 want->repaired, want->repaired == 1 ? "" : "s");
    else fprintf (stderr, "%s: %ld line%s whitespace errors.\n", refuse ? "error" : "warning",
                  want->wrong, want->wrong == 1 ? " adds" : "s add");
    return refuse;
}

static int
git_apply_go (git_context *ctx, struct git_apply_want *want, const char *const *names, int n_names,
              struct git_apply_texts *texts, struct git_apply_file **files, size_t *n)
{
    static const char *const from_input[] = { "-" };
    if (!n_names) { names = from_input; n_names = 1; }
    if (want->reject && want->threeway)
        return git_apply_wrong ("options '%s' and '%s' cannot be used together", "--reject",
                                "--3way"), GIT_EXIT_FATAL;
    if (want->favor && !want->threeway)
        return git_fatal ("--ours, --theirs, and --union require --3way");
    /* Outside a repository a patch is applied to the files that are there. */
    int outside = !git_context_find (ctx);
    if (outside && (want->with_index || want->cached || want->threeway)) {
        git_apply_wrong ("'%s' outside a repository", want->threeway ? "--3way"
                                                    : want->with_index ? "--index" : "--cached");
        return GIT_EXIT_FATAL;
    }
    if (!outside && git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (outside && bgit_config_load (&ctx->cfg, NULL, git_overrides, git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    if (want->threeway || want->cached) want->with_index = 1;
    if (want->reject) {
        if (!want->loud) want->loud = 1;
    }
    int told = want->stat || want->numstat || want->summary;
    if (!told && !want->check) want->apply = 1;
    if (want->with_index || outside || !want->apply) want->intent = 0;
    git_apply_silent = want->loud < 0;
    git_apply_blocked = 0;
    const char *set = bgit_config_get (&ctx->cfg, "apply.whitespace");
    int chosen = want->spaces;
    if (set && git_apply_spaces (want, set) < 0) return GIT_EXIT_FATAL;
    if (chosen) want->spaces = chosen;
    if (!want->spaces) want->spaces = want->apply ? 'w' : 'n';
    set = bgit_config_get (&ctx->cfg, "apply.ignorewhitespace");
    if (want->spaces_pass < 0) {
        want->spaces_pass = 0;
        if (set && git_apply_pass_spaces (want, set) < 0) return GIT_EXIT_FATAL;
    }
    git_protect_windows = outside || bgit_config_bool (&ctx->cfg, "core.protectNTFS", 1);
    want->rule_for = outside ? NULL : bgit_space_rule_for;
    want->rule = git_space_rule_read (outside ? bgit_config_get (&ctx->cfg, "core.whitespace") : NULL,
                                      BGIT_SPACE_USUAL);

    size_t left_out = 0;
    for (int i = 0; i < n_names; i++) {
        unsigned char *data = NULL;
        size_t len = 0;
        int in = !strcmp (names[i], "-"), fd = in ? STDIN_FILENO : open (names[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0 || bgit_slurp_fd (fd, &data, &len) < 0) {
            git_apply_wrong ("can't open patch '%s': %s", names[i], strerror (errno));
            if (fd > STDIN_FILENO) close (fd);
            return GIT_EXIT_FATAL;
        }
        if (fd > STDIN_FILENO) close (fd);
        texts->text = xrealloc (texts->text, (texts->n + 1) * sizeof *texts->text);
        texts->text[texts->n++] = (char *) data;
        struct git_apply_file *more = NULL;
        size_t n_more = 0, out = 0;
        if (git_apply_parse (data ? (char *) data : "", len, want->strip,
                             told && !want->apply && !want->check, want->reverse,
                             outside || git_apply_top ? "" : ctx->prefix, want,
                             git_apply_input ? git_apply_input : in ? "<stdin>" : names[i], &more, &n_more, &out) < 0)
            return GIT_EXIT_FATAL;
        if (!n_more && !out && !want->allow_empty) {
            git_apply_release (more, n_more);
            git_apply_wrong ("No valid patches in input (allow with \"--allow-empty\")");
            return GIT_EXIT_FATAL;
        }
        if (want->reverse) git_apply_turn (more, n_more);
        *files = xrealloc (*files, (*n + n_more + 1) * sizeof **files);
        if (n_more) memcpy (*files + *n, more, n_more * sizeof *more);
        *n += n_more;
        free (more);
        left_out += out;
    }
    if (want->wrong && git_apply_spaces_refused (want)) want->apply = 0;
    if (!*n || (!want->apply && !want->check)) {
        git_apply_tell (want, *files, *n);
        return git_apply_spaces_told (want) ? GIT_EXIT_FATAL : 0;
    }
    if (git_apply_onto) want->with_index = want->cached = 1;
    else if ((want->with_index || want->intent) && want->apply) git_index_locks = 1;
    struct git_state state;
    memset (&state, 0, sizeof state);
    if (git_apply_onto) {
        state = *git_apply_onto;
        memset (git_apply_onto, 0, sizeof state);
    } else if (!outside && git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;

    /* Everything is worked out before anything is written, which is what
       makes --check the same run without the writing. */
    char **results = calloc (*n, sizeof *results);
    size_t *result_lens = calloc (*n, sizeof *result_lens);
    int status = results && result_lens ? 0 : GIT_EXIT_FATAL;
    size_t fought = 0;                  /* files left with a conflict */
    struct git_apply_plan plan;
    git_apply_plan_make (&plan, *files, *n);
    for (size_t i = 0; i < *n && status != GIT_EXIT_FATAL; i++) {
        struct git_apply_file *file = &(*files)[i];
        if (want->loud > 0) {
            char *shown = git_apply_shown (file);
            git_apply_say ("Checking patch %s...\n", shown);
            free (shown);
        }
        /* A path that does not start at the repository is refused before
           anything at all is read of it. */
        const char *paths[] = { file->old_path, file->new_path };
        for (int side = 0; side < 2 && !status; side++)
            if (paths[side] && !git_apply_path_ok (paths[side])) {
                git_apply_wrong ("invalid path '%s'", paths[side]);
                status = GIT_EXIT_FATAL;
            }
        if (status == GIT_EXIT_FATAL) break;
        int rc = git_apply_work_out (ctx, want, &state, &plan, *files, i, results, result_lens);
        if (rc) { file->mode = 0; file->left = 1; }
        if (rc == GIT_EXIT_FATAL || !status) status = rc ? rc : status;
    }
    /* With all of it known: a file does not go below another, or in the place
       of a folder. */
    for (size_t i = 0; i < *n && (!status || (want->reject && status == 1)); i++)
        if (!(*files)[i].left && !(*files)[i].is_delete && (*files)[i].new_path) {
            int rc = git_apply_place (ctx, &plan, &state, (*files)[i].new_path, want->with_index,
                                      want->cached);
            if (rc) status = rc == 1 && want->reject ? GIT_EXIT_FATAL : rc;
        }
    if (want->check && !want->apply && want->reject && status == 1) status = 0;
    /* Blank lines at the end of a file are only seen in it. */
    if (want->wrong && git_apply_spaces_refused (want)) want->apply = 0;
    for (size_t i = 0; i < *n; i++) {
        want->left_over |= (*files)[i].left;
        for (size_t h = 0; h < (*files)[i].n_hunks; h++) want->left_over |= (*files)[i].hunks[h].rejected;
    }
    if (want->apply && (!status || (want->reject && status == 1))) {
        int rc = git_apply_write (ctx, want, &state, &plan, *files, *n, results, result_lens);
        if (rc) status = rc;
        for (size_t i = 0; i < *n && !rc; i++) {
            char full[4096] = "";
            const struct git_apply_file *file = &(*files)[i];
            const char *name = file->new_path ? file->new_path : file->old_path;
            if (file->left || (git_apply_silent && !want->reject) || want->loud == 0) continue;
            if (git_apply_full_path (ctx, name, full, sizeof full) == 0 &&
                git_apply_rejects (want, file, full)) status = 1;
        }
        const char **names = xmalloc ((*n + 1) * sizeof *names);
        for (size_t i = 0; i < *n && !rc; i++)
            if ((*files)[i].conflict)
                names[fought++] = (*files)[i].new_path ? (*files)[i].new_path : (*files)[i].old_path;
        qsort (names, fought, sizeof *names, git_apply_name_order);
        for (size_t i = 0; i < fought; i++)
            if (!i || strcmp (names[i - 1], names[i])) git_apply_say ("U %s\n", names[i]);
        if (fought) status = 1;
        free (names);
    }
    if (!status) git_apply_tell (want, *files, *n);
    if ((!status || fought) && git_apply_spaces_told (want)) status = GIT_EXIT_FATAL;
    for (size_t i = 0; results && i < *n; i++) free (results[i]);
    free (results);
    free (result_lens);
    free (plan.gone);
    free (plan.done);
    free (plan.made);
    if (git_apply_onto) *git_apply_onto = state;
    else git_state_release (&state);
    return status;
}

static int
git_cmd_apply (git_context *ctx, WORD_LIST *args)
{
    struct git_apply_want want;
    struct git_apply_texts texts = { 0 };
    struct git_apply_file *files = NULL;
    size_t n = 0;
    int n_names = 0;
    const char **names = xmalloc (((size_t) git_words (args) + 1) * sizeof *names);
    git_apply_want_start (&want);
    git_apply_silent = 0;
    int status = git_apply_options (args, &want, names, &n_names);
    if (!status) status = git_apply_go (ctx, &want, names, n_names, &texts, &files, &n);
    git_apply_silent = 0;
    git_apply_release (files, n);
    for (size_t i = 0; i < texts.n; i++) free (texts.text[i]);
    free (texts.text);
    git_apply_want_release (&want);
    free (names);
    return status;
}

#endif /* BASH_OS_GIT_APPLY_RUN_H */
