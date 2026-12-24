/* SPDX-License-Identifier: MIT */
/* git diff between two files or folders that no index has to know: outside of
   a repository, or with --no-index. */

#ifndef BASH_OS_GIT_NOINDEX_H
#define BASH_OS_GIT_NOINDEX_H

/* NAME, read from the folder this runs in, as a path of the repository. Returns
   -1 when it lies outside of it. */
static int
git_path_inside (const git_context *ctx, const char *name, char *path, size_t size)
{
    int up = 0, deep = 0;
    if (*name == '/') {
        size_t top = ctx->repo.work_tree ? strlen (ctx->repo.work_tree) : 0;
        if (!top || strncmp (name, ctx->repo.work_tree, top) || (name[top] && name[top] != '/'))
            return -1;
        return git_path_join_prefix ("", name + top, path, size);
    }
    for (const char *p = ctx->prefix; *p; p++) deep += *p == '/';
    for (const char *p = name; *p; ) {
        size_t len = strcspn (p, "/");
        if (len == 2 && !strncmp (p, "..", 2)) up++;
        else if (len && !(len == 1 && *p == '.')) up--;
        if (up > deep) return -1;
        p += len + (p[len] == '/');
    }
    return git_path_join_prefix (ctx->prefix, name, path, size);
}

struct git_apart {
    git_context *ctx;
    bgit_diff_entry *entries;
    size_t n, cap;
};

/* One side of a comparison: what stands at a name. */
struct git_apart_side {
    const char *name;           /* NULL for nothing */
    uint32_t mode;
    int piped;                  /* read from a pipe: git gives such a side no id */
    unsigned char *data;
    size_t len;
};

/* What is at NAME. One that was GIVEN may be a pipe, such as the shell makes for
   <(COMMAND), or "-" for standard input. Returns -1 having said why not. */
static int
git_apart_look (const char *name, int given, struct git_apart_side *side)
{
    struct stat st, behind;
    memset (side, 0, sizeof *side);
    if (given && !strcmp (name, "/dev/null")) return 0;
    side->name = name;
    side->mode = 0100644;
    side->piped = given && !strcmp (name, "-");
    if (side->piped) return 0;
    if (lstat (name, &st) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: Could not access '%s'\n", name);
        return -1;
    }
    if (given && stat (name, &behind) == 0 && S_ISFIFO (behind.st_mode)) {
        side->piped = 1;
        return 0;
    }
    if (S_ISDIR (st.st_mode)) side->mode = 040000;
    else if (S_ISLNK (st.st_mode)) side->mode = 0120000;
    else if (S_ISREG (st.st_mode)) side->mode = st.st_mode & 0100 ? 0100755 : 0100644;
    else {
        fflush (stdout);
        fprintf (stderr, "error: '%s' is neither a file nor a link\n", name);
        return -1;
    }
    return 0;
}

static int
git_apart_read (struct git_apart_side *side)
{
    int rc = 0;
    if (!side->name) return 0;
    if (side->mode == 0120000) {
        side->data = xmalloc (PATH_MAX);
        ssize_t got = readlink (side->name, (char *) side->data, PATH_MAX);
        rc = got < 0 ? -1 : 0;
        side->len = got < 0 ? 0 : (size_t) got;
    } else {
        int fd = strcmp (side->name, "-") ? open (side->name, O_RDONLY | O_CLOEXEC)
                                          : STDIN_FILENO;
        rc = fd < 0 ? -1 : bgit_slurp_fd (fd, &side->data, &side->len);
        if (fd > STDIN_FILENO) close (fd);
    }
    if (rc) {
        fflush (stdout);
        fprintf (stderr, "error: open(\"%s\"): %s\nfatal: cannot hash %s\n", side->name,
                 strerror (errno), side->name);
    }
    return rc;
}

static int
git_apart_note (struct git_apart *apart, char status, struct git_apart_side *old,
                struct git_apart_side *new)
{
    if (apart->n == apart->cap) {
        apart->cap = apart->cap ? apart->cap * 2 : 32;
        apart->entries = xrealloc (apart->entries, apart->cap * sizeof *apart->entries);
    }
    bgit_diff_entry *entry = &apart->entries[apart->n++];
    memset (entry, 0, sizeof *entry);
    entry->status = status;
    entry->path = savestring (new ? new->name : old->name);
    if (old && new) entry->from = savestring (old->name);
    if (old) entry->old_mode = old->mode;
    if (new) entry->new_mode = new->mode;
    if (old && old->piped) snprintf (entry->old_sha, sizeof entry->old_sha, "%040d", 1);
    if (new && new->piped) snprintf (entry->new_sha, sizeof entry->new_sha, "%040d", 2);
    if (old && bgit_odb_lend (&apart->ctx->odb, old->data, old->len, entry->old_sha,
                              old->piped) < 0)
        return -1;
    return new ? bgit_odb_lend (&apart->ctx->odb, new->data, new->len, entry->new_sha,
                                new->piped) : 0;
}

static int git_apart_folder (struct git_apart *apart, const char *one, const char *two);

/* Compare the two sides, of which one may be nothing. */
static int
git_apart_pair (struct git_apart *apart, struct git_apart_side *old, struct git_apart_side *new)
{
    int folders = (old->mode == 040000) + (new->mode == 040000), rc = 0;
    if (folders == 2) return git_apart_folder (apart, old->name, new->name);
    if (folders) {
        /* A file on one side, a folder on the other. */
        struct git_apart_side nothing = { 0 };
        rc = old->mode == 040000 ? git_apart_folder (apart, old->name, NULL)
             : old->name ? git_apart_pair (apart, old, &nothing) : 0;
        if (rc) return rc;
        return new->mode == 040000 ? git_apart_folder (apart, NULL, new->name)
               : new->name ? git_apart_pair (apart, &nothing, new) : 0;
    }
    if (git_apart_read (old) < 0 || git_apart_read (new) < 0) rc = -1;
    else if (!old->name && !new->name) ;
    else if (!old->name || !new->name)
        rc = git_apart_note (apart, new->name ? 'A' : 'D', old->name ? old : NULL,
                             new->name ? new : NULL);
    else if ((old->mode == 0120000) != (new->mode == 0120000)) {
        rc = git_apart_note (apart, 'D', old, NULL);
        if (!rc) rc = git_apart_note (apart, 'A', NULL, new);
    } else if (old->mode != new->mode || old->len != new->len ||
               memcmp (old->data, new->data, old->len))
        rc = git_apart_note (apart, 'M', old, new);
    free (old->data);
    free (new->data);
    old->data = new->data = NULL;
    return rc;
}

static int
git_apart_list (const char *folder, char ***names, size_t *n)
{
    *names = NULL;
    *n = 0;
    if (!folder) return 0;
    DIR *handle = opendir (folder);
    if (!handle) {
        fflush (stdout);
        fprintf (stderr, "error: Could not read directory '%s': %s\n", folder,
                 strerror (errno));
        return -1;
    }
    struct dirent *entry;
    size_t cap = 0;
    while ((entry = bgit_readdir (handle))) {
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        if (*n == cap) {
            cap = cap ? cap * 2 : 32;
            *names = xrealloc (*names, cap * sizeof **names);
        }
        (*names)[(*n)++] = savestring (entry->d_name);
    }
    closedir (handle);
    if (*n > 1) qsort (*names, *n, sizeof **names, git_names_order);
    return 0;
}

static char *
git_apart_below (const char *folder, const char *name)
{
    size_t len = strlen (folder);
    char *path = xmalloc (len + strlen (name) + 2);
    sprintf (path, "%s%s%s", folder, len && folder[len - 1] == '/' ? "" : "/", name);
    return path;
}

static int
git_apart_folder (struct git_apart *apart, const char *one, const char *two)
{
    char **names[2];
    size_t n[2] = { 0, 0 }, at[2] = { 0, 0 };
    int rc = git_apart_list (one, &names[0], &n[0]);
    if (git_apart_list (two, &names[1], &n[1]) < 0) rc = -1;
    while (!rc && (at[0] < n[0] || at[1] < n[1])) {
        int order = at[0] == n[0] ? 1 : at[1] == n[1] ? -1
                    : strcmp (names[0][at[0]], names[1][at[1]]);
        struct git_apart_side old = { 0 }, new = old;
        char *here = order <= 0 ? git_apart_below (one, names[0][at[0]++]) : NULL;
        char *there = order >= 0 ? git_apart_below (two, names[1][at[1]++]) : NULL;
        if ((here && git_apart_look (here, 0, &old) < 0) ||
            (there && git_apart_look (there, 0, &new) < 0))
            rc = -1;
        else rc = git_apart_pair (apart, &old, &new);
        free (here);
        free (there);
    }
    for (int side = 0; side < 2; side++) {
        for (size_t i = 0; i < n[side]; i++) free (names[side][i]);
        free (names[side]);
    }
    return rc;
}

/* Names in the order the folders were gone through. */
static size_t git_apart_skip[2];

static int
git_apart_order (const void *a, const void *b)
{
    const bgit_diff_entry *x = a, *y = b;
    const char *one = x->path + git_apart_skip[x->status != 'D'];
    const char *two = y->path + git_apart_skip[y->status != 'D'];
    while (*one && *one == *two) one++, two++;
    if (*one == *two) return (x->status != 'D') - (y->status != 'D');
    return *one == '/' && *two ? -1 : *two == '/' && *one ? 1
           : (unsigned char) *one - (unsigned char) *two;
}

/* Tell the entries in the one form FORMAT has left in it. NAMES says what the
   side that is not there is called: 0 for the way a patch does it, 1 for the
   new name of each, 2 for the old one, 3 for both. */
static int
git_apart_tell (git_context *ctx, const struct git_diff_format *format,
                const bgit_diff_entry *entries, size_t n, int names, int hide)
{
    static char nothing[] = "/dev/null", none[] = "0000000000000000000000000000000000000000";
    bgit_diff_entry *told = xmalloc ((n + 1) * sizeof *told);
    for (size_t i = 0; i < n; i++) {
        told[i] = entries[i];
        if (names == 1 && told[i].status == 'D') told[i].path = nothing;
        if (names == 2 && told[i].status == 'M' && told[i].from) told[i].path = told[i].from;
        if (names == 3 && told[i].status == 'A') told[i].from = nothing;
        if (names == 3 && told[i].status == 'D') {
            told[i].from = told[i].path;
            told[i].path = nothing;
        }
        /* A patch has one slash between its prefix and a name. */
        if (!names && !format->summary) {
            while (told[i].path[0] == '/' && told[i].path[1]) told[i].path++;
            while (told[i].from && told[i].from[0] == '/' && told[i].from[1]) told[i].from++;
        }
        if (hide && (hide > 1 || told[i].status == 'M')) {
            strcpy (told[i].old_sha, none);
            strcpy (told[i].new_sha, none);
        }
    }
    int rc = git_diff_emit (ctx, stdout, format, told, n, 0, "");
    free (told);
    return rc;
}

/* Compare ONE with TWO. Returns the status of the command. */
static int
git_diff_apart (git_context *ctx, const struct git_diff_format *format, const char *one,
                const char *two)
{
    git_diff_files_only = 1;
    struct git_apart apart = { .ctx = ctx };
    struct git_apart_side old, new;
    char *joined = NULL;
    if (!ctx->open && bgit_config_load (&ctx->cfg, NULL, git_overrides, git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    if (!ctx->open) git_diff_attr_alone (&ctx->cfg);
    if (git_apart_look (one, 1, &old) < 0 || git_apart_look (two, 1, &new) < 0) return 1;
    /* A file and a folder: the file of that name in the folder is meant. */
    if (old.name && new.name && (old.mode == 040000) != (new.mode == 040000)) {
        int first = old.mode == 040000;
        const char *file = first ? two : one, *slash = strrchr (file, '/');
        joined = git_apart_below (first ? one : two, slash ? slash + 1 : file);
        if (git_apart_look (joined, 1, first ? &old : &new) < 0) {
            free (joined);
            return 1;
        }
    }
    git_apart_skip[0] = old.name ? strlen (old.name) : 0;
    git_apart_skip[1] = new.name ? strlen (new.name) : 0;
    int rc = git_apart_pair (&apart, &old, &new);
    int gone = 0, come = 0;
    for (size_t i = 0; i < apart.n; i++) {
        gone |= apart.entries[i].status == 'D';
        come |= apart.entries[i].status == 'A';
    }
    if (!rc && gone && come && old.mode == 040000) {
        struct git_diff_format ahead = *format;
        ahead.reverse = 0;
        git_find_renames (ctx, &ahead, &apart.entries, &apart.n, 0);
        qsort (apart.entries, apart.n, sizeof *apart.entries, git_apart_order);
    } else if (!rc) git_filter_changes (format, apart.entries, &apart.n);

    struct git_diff_format turned = *format;
    if (format->reverse) {
        /* Turned round here, as both names go with their sides. */
        turned.reverse = 0;
        turned.prefix_old = format->prefix_new ? format->prefix_new : "b/";
        turned.prefix_new = format->prefix_old ? format->prefix_old : "a/";
        for (size_t i = 0; i < apart.n; i++) {
            bgit_diff_entry *entry = &apart.entries[i], was = *entry;
            entry->old_mode = was.new_mode;
            entry->new_mode = was.old_mode;
            memcpy (entry->old_sha, was.new_sha, 41);
            memcpy (entry->new_sha, was.old_sha, 41);
            if (was.from) { entry->from = was.path; entry->path = was.from; }
            else entry->status = was.status == 'A' ? 'D' : was.status == 'D' ? 'A' : was.status;
        }
        if (gone && come && old.mode == 040000) {
            size_t skip = git_apart_skip[0];
            git_apart_skip[0] = git_apart_skip[1];
            git_apart_skip[1] = skip;
            qsort (apart.entries, apart.n, sizeof *apart.entries, git_apart_order);
        }
    }

    /* Each form names the two sides in its own way, so each is told by
       itself, in the order git keeps. */
    struct git_diff_format plain = turned;
    plain.patch = plain.stat = plain.numstat = plain.shortstat = plain.summary = 0;
    plain.raw = plain.name_only = plain.name_status = plain.check = 0;
    int any = 0, status = 0;
    if (!rc && turned.check) {
        plain.check = 1;
        status = git_apart_tell (ctx, &plain, apart.entries, apart.n, 0, 0);
        rc = status < 0 ? -1 : 0;
    } else if (!rc) {
        if (turned.raw) {
            plain.raw = any = 1;
            rc = git_apart_tell (ctx, &plain, apart.entries, apart.n, 2,
                                 gone && come && !turned.no_renames ? 1 : 2);
            plain.raw = 0;
        }
        if (!rc && (turned.name_only || turned.name_status)) {
            plain.name_only = turned.name_only;
            plain.name_status = turned.name_status;
            any = 1;
            rc = git_apart_tell (ctx, &plain, apart.entries, apart.n,
                                 turned.name_status ? 2 : 1, 0);
            plain.name_only = plain.name_status = 0;
        }
        int counted = apart.n && (turned.stat || turned.numstat || turned.shortstat);
        if (!rc && (turned.stat || turned.numstat || turned.shortstat)) {
            plain.stat = turned.stat;
            plain.numstat = turned.numstat;
            plain.shortstat = turned.shortstat;
            any = 1;
            rc = git_apart_tell (ctx, &plain, apart.entries, apart.n, 3, 0);
            plain.stat = plain.numstat = plain.shortstat = 0;
        }
        if (!rc && turned.summary) {
            plain.summary = any = 1;
            rc = git_apart_tell (ctx, &plain, apart.entries, apart.n, 0, 0);
            plain.summary = 0;
            for (size_t i = 0; i < apart.n; i++)
                counted |= apart.entries[i].status != 'M' ||
                           apart.entries[i].old_mode != apart.entries[i].new_mode;
        }
        if (!rc && (turned.patch || (!any && !turned.no_patch))) {
            if (counted) putchar ('\n');
            plain.patch = 1;
            rc = git_apart_tell (ctx, &plain, apart.entries, apart.n, 0, 0);
        }
    }
    if (!rc && !status) status = git_diff_changed (ctx, format, apart.entries, apart.n, 0);
    else if (!rc) status |= git_diff_changed (ctx, format, apart.entries, apart.n, 0) > 0;
    bgit_diff_free (apart.entries, apart.n);
    free (joined);
    return rc ? GIT_EXIT_FATAL : status;
}

/* Whether the words of a command without --no-index mean two files all the same:
   outside of a repository, or where one of them is not in it. */
static int
git_diff_is_apart (git_context *ctx, const char *one, const char *two)
{
    const char *names[2] = { one, two };
    char path[4096];
    struct stat st;
    int outside = 0;
    for (int i = 0; i < 2; i++) {
        if (!strcmp (names[i], "-")) continue;
        if (lstat (names[i], &st) < 0) return 0;
        if (git_path_inside (ctx, names[i], path, sizeof path) < 0) outside = 1;
    }
    return outside;
}

#endif /* BASH_OS_GIT_NOINDEX_H */
