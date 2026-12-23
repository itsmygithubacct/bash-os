/* git-clone-more.h — git clone and git init: templates, borrowed objects
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

/* ---- templates ------------------------------------------------------------ */

/* Copy what is in the folder FROM to TO, without what begins with a dot and
   without touching what is there. Returns a status. */
static int
git_template_copy (const char *from, const char *to)
{
    DIR *dir = opendir (from);
    struct dirent *entry;
    int status = 0;
    if (!dir) return git_fatal ("cannot opendir '%s': %s", from, strerror (errno));
    while (!status && (entry = readdir (dir))) {
        char source[4200], target[4200], link[4096];
        struct stat st, there;
        if (entry->d_name[0] == '.') continue;
        if (snprintf (source, sizeof source, "%s/%s", from, entry->d_name) >= (int) sizeof source ||
            snprintf (target, sizeof target, "%s/%s", to, entry->d_name) >= (int) sizeof target) {
            status = git_fatal ("path too long: %s/%s", from, entry->d_name);
            break;
        }
        if (lstat (source, &st) < 0) {
            status = git_fatal ("cannot stat template '%s': %s", source, strerror (errno));
            break;
        }
        int is_there = lstat (target, &there) == 0;
        if (S_ISDIR (st.st_mode)) {
            if (!is_there && bgit_mkdir (target) < 0)
                status = git_fatal ("cannot mkdir %s: %s", target, strerror (errno));
            else if (!is_there || S_ISDIR (there.st_mode)) status = git_template_copy (source, target);
        } else if (is_there) ;
        else if (S_ISLNK (st.st_mode)) {
            ssize_t len = readlink (source, link, sizeof link - 1);
            if (len >= 0) link[len] = '\0';
            if (len < 0 || symlink (link, target) < 0)
                status = git_fatal ("cannot symlink '%s' '%s': %s", link, target, strerror (errno));
        } else if (S_ISREG (st.st_mode)) {
            unsigned char *data = NULL;
            size_t len = 0;
            int bad = bgit_slurp_file (source, &data, &len) < 0, fd = -1;
            if (!bad) fd = open (target, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
                                 st.st_mode & 0100 ? 0777 : 0666);
            bad = bad || fd < 0;
            for (size_t at = 0; !bad && at < len; ) {
                ssize_t put = write (fd, data + at, len - at);
                if (put < 0 && errno == EINTR) continue;
                if (put <= 0) bad = 1;
                else at += (size_t) put;
            }
            if (fd >= 0 && close (fd) < 0) bad = 1;
            free (data);
            if (bad) status = git_fatal ("cannot copy '%s' to '%s': %s", source, target, strerror (errno));
            else bgit_share (target);
        } else {
            fflush (stdout);
            fprintf (stderr, "ignoring template %s\n", source);
        }
    }
    closedir (dir);
    return status;
}

/* ---- what clone is told in one word --------------------------------------- */

/* Take apart what stands together behind one dash, as in -qb NAME: a new list of
   words, which the caller disposes of. */
static WORD_LIST *
git_clone_words (WORD_LIST *args)
{
    static const char *const takes[] = {
        "--branch", "--origin", "--config", "--reference", "--reference-if-able", "--template",
        "--separate-git-dir", "--upload-pack", "--jobs", "--filter", "--depth", "--shallow-since",
        "--shallow-exclude", "--ref-format", "--server-option", "--bundle-uri", NULL
    };
    WORD_LIST *out = NULL;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        int value = 0;
        if (!strcmp (w, "--")) {
            for (; p->next; p = p->next) out = make_word_list (make_word (p->word->word), out);
        } else if (w[0] == '-' && w[1] && w[1] != '-') {
            const char *at = w + 1;
            for (; *at && strchr ("qvlsn", *at) && at[1]; at++) {
                char one[3] = { '-', *at, 0 };
                out = make_word_list (make_word (one), out);
            }
            if (strchr ("bocuj", *at)) {
                char one[3] = { '-', *at, 0 };
                out = make_word_list (make_word (one), out);
                if (at[1]) out = make_word_list (make_word ((char *) at + 1), out);
                else value = 1;
            } else {
                char *rest = xmalloc (strlen (at) + 2);
                sprintf (rest, "-%s", at);
                out = make_word_list (make_word (rest), out);
                free (rest);
            }
            if (value && p->next) {
                p = p->next;
                out = make_word_list (make_word (p->word->word), out);
            }
            continue;
        } else
            for (int i = 0; takes[i] && !value; i++) value = !strcmp (w, takes[i]);
        out = make_word_list (make_word (p->word->word), out);
        if (value && p->next) {
            p = p->next;
            out = make_word_list (make_word (p->word->word), out);
        }
    }
    return REVERSE_LIST (out, WORD_LIST *);
}

/* Is SPEC a way to leave objects out that --filter knows? */
static int
git_filter_ok (const char *spec)
{
    if (!strcmp (spec, "blob:none")) return 1;
    if (!strncmp (spec, "blob:limit=", 11)) {
        size_t digits = strspn (spec + 11, "0123456789");
        const char *unit = spec + 11 + digits;
        return digits && (!*unit || (strchr ("kKmMgG", *unit) && !unit[1]));
    }
    if (!strncmp (spec, "tree:", 5)) return git_all_digits (spec + 5) && spec[5];
    if (!strncmp (spec, "sparse:oid=", 11)) return spec[11] != 0;
    if (!strncmp (spec, "object:type=", 12))
        return !strcmp (spec + 12, "blob") || !strcmp (spec + 12, "tree") ||
               !strcmp (spec + 12, "commit") || !strcmp (spec + 12, "tag");
    if (strncmp (spec, "combine:", 8)) return 0;
    char *parts = savestring (spec + 8), *left = NULL;
    int ok = *parts != 0;
    for (char *part = strtok_r (parts, "+", &left); part && ok; part = strtok_r (NULL, "+", &left))
        ok = git_filter_ok (part);
    free (parts);
    return ok;
}

/* ---- borrowed objects ----------------------------------------------------- */

/* The repositories --reference names, and what they have. */
struct git_borrowed {
    char **stores;                      /* their folders of objects */
    size_t n_stores;
    char (*tips)[41];                   /* what their refs name */
    size_t n_tips, cap_tips;
};

static void
git_borrowed_release (struct git_borrowed *from)
{
    for (size_t i = 0; i < from->n_stores; i++) free (from->stores[i]);
    free (from->stores);
    free (from->tips);
}

/* Take the repository PATH in. With MAYBE one that will not do is passed over.
   Returns a status. */
static int
git_borrow_from (struct git_borrowed *from, const char *path, int maybe)
{
    char whole[4200], inner[4300], store[PATH_MAX], why[4400] = "";
    bgit_repo repo;
    struct stat st;
    int open = 0;
    if (git_clone_source (path, whole, sizeof whole) == 0) {
        open = bgit_repo_open (whole, &repo) == 0;
        snprintf (inner, sizeof inner, "%s.git", whole);
        if (!open && lstat (whole, &st) < 0) open = bgit_repo_open (inner, &repo) == 0;
    }
    if (!open) snprintf (why, sizeof why, "reference repository '%s' is not a local repository.", path);
    else {
        snprintf (inner, sizeof inner, "%s/shallow", repo.common_dir);
        if (stat (inner, &st) == 0 && st.st_size > 0)
            snprintf (why, sizeof why, "reference repository '%s' is shallow", path);
        snprintf (inner, sizeof inner, "%s/objects", repo.common_dir);
        if (!*why && (!realpath (inner, store) || strchr (store, '\n')))
            snprintf (why, sizeof why, "reference repository '%s' has no objects", path);
    }
    if (!*why) {
        bgit_ref *refs = NULL;
        size_t n = 0;
        from->stores = xrealloc (from->stores, (from->n_stores + 1) * sizeof *from->stores);
        from->stores[from->n_stores++] = savestring (store);
        if (bgit_refs_list (&repo, "refs/", &refs, &n) == 0)
            for (size_t i = 0; i < n; i++)
                git_ids_add (&from->tips, &from->n_tips, &from->cap_tips, refs[i].sha);
        bgit_refs_free (refs, n);
    }
    if (open) bgit_repo_release (&repo);
    if (!*why) return 0;
    if (!maybe) return git_fatal ("%s", why);
    fflush (stdout);
    fprintf (stderr, "info: Could not add alternate for '%s': %s\n", path, why);
    return 0;
}

/* Write where objects are borrowed into the new repository INSIDE. */
static int
git_borrowed_note (const struct git_borrowed *from, const char *inside)
{
    char path[4300];
    if (!from->n_stores) return 0;
    snprintf (path, sizeof path, "%s/objects/info/alternates", inside);
    FILE *out = fopen (path, "w");
    int bad = !out;
    for (size_t i = 0; !bad && i < from->n_stores; i++) bad = fprintf (out, "%s\n", from->stores[i]) < 0;
    if (out && fclose (out)) bad = 1;
    return bad ? git_fatal ("cannot write objects/info/alternates: %s", strerror (errno)) : 0;
}

/* --dissociate: have all that is borrowed here, and only then stop to borrow. */
static int
git_borrow_no_more (git_context *ctx)
{
    char list[4300], away[4400];
    snprintf (list, sizeof list, "%s/info/alternates", ctx->odb.object_dirs[0]);
    snprintf (away, sizeof away, "%s.old", list);
    if (access (list, F_OK) < 0) return 0;
    int status = git_repack_run (ctx, 1, 1, GIT_EXPIRE_ALL);
    if (status) return status;
    if (rename (list, away) < 0) return git_fatal ("cannot unlink alternates: %s", strerror (errno));
    bgit_odb_release (&ctx->odb);
    if (bgit_odb_open (&ctx->repo, &ctx->odb) < 0) status = GIT_EXIT_FATAL;
    /* Each object that a ref reaches has to be here by now. */
    bgit_ref *refs = NULL;
    size_t n = 0;
    if (!status && bgit_refs_list (&ctx->repo, "refs/", &refs, &n) < 0) status = GIT_EXIT_FATAL;
    const char **roots = xmalloc ((n + 2) * sizeof *roots);
    char head[41];
    size_t n_roots = 0;
    for (size_t i = 0; i < n; i++) roots[n_roots++] = refs[i].sha;
    if (bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL) == 0) roots[n_roots++] = head;
    if (!status && n_roots) status = git_fetched_whole (ctx, roots, n_roots, NULL, 0, NULL, 0);
    free (roots);
    bgit_refs_free (refs, n);
    if (status) rename (away, list);
    else unlink (away);
    return status;
}

/* --sparse: only the files at the top, until more are asked for. */
static int
git_clone_sparse (const char *inside, int bare)
{
    char path[4300];
    if (bare) {
        git_fatal ("this operation must be run in a work tree");
        fprintf (stderr, "error: failed to initialize sparse-checkout\n");
        return 1;
    }
    snprintf (path, sizeof path, "%s/config", inside);
    if (bgit_config_set_file (path, "extensions.worktreeConfig", "true", 0) < 0) return GIT_EXIT_FATAL;
    snprintf (path, sizeof path, "%s/config.worktree", inside);
    if (bgit_config_set_file (path, "core.sparseCheckout", "true", 0) < 0 ||
        bgit_config_set_file (path, "core.sparseCheckoutCone", "true", 0) < 0)
        return GIT_EXIT_FATAL;
    snprintf (path, sizeof path, "%s/info", inside);
    if (bgit_mkdir (path) < 0 && errno != EEXIST)
        return git_fatal ("cannot mkdir %s: %s", path, strerror (errno));
    snprintf (path, sizeof path, "%s/info/sparse-checkout", inside);
    if (git_write_file (path, "/*\n!/*/\n") < 0)
        return git_fatal ("cannot write %s: %s", path, strerror (errno));
    return 0;
}
