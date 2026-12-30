/* git-submodule-diff.h — a changed submodule as its log or its own patch
 *
 * What --submodule=log and --submodule=diff show in place of the two lines
 * with the ids: a heading, and under it the subjects of the commits between
 * the two or the changes of the files in there. Included by git.c.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

enum { GIT_SUBMODULE_SHORT = 1, GIT_SUBMODULE_LOG, GIT_SUBMODULE_DIFF };
static int git_submodule_form;       /* the one in force */

static int
git_submodule_form_named (const char *name)
{
    return !strcmp (name, "short") ? GIT_SUBMODULE_SHORT
         : !strcmp (name, "log") ? GIT_SUBMODULE_LOG
         : !strcmp (name, "diff") ? GIT_SUBMODULE_DIFF : 0;
}

/* --output: all that is printed from here on goes into FILE. */
static void
git_diff_output (const char *file)
{
    fflush (stdout);
    int fd = open (file, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0)
        exit (git_fatal ("could not open '%s' for writing: %s", file, strerror (errno)));
    if (fd != 1) {
        dup2 (fd, 1);
        close (fd);
    }
}

#define GIT_EMPTY_TREE_ID "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

/* Where the repository of the submodule at PATH is: in its folder, IN_PLACE,
   or where this one keeps those of its submodules. Returns 0, or -1. */
static int
git_submodule_place (git_context *ctx, const char *path, char *dir, size_t dirsz,
                     int *in_place)
{
    char head[41];
    *in_place = 0;
    if (ctx->repo.work_tree && !bgit_worktree_beyond_link (&ctx->repo, path)) {
        struct stat st;
        if (snprintf (dir, dirsz, "%s/%s", ctx->repo.work_tree, path) < (int) dirsz &&
            lstat (dir, &st) == 0 && S_ISDIR (st.st_mode) &&
            bgit_submodule_head (dir, head) == 0) {
            *in_place = 1;
            return 0;
        }
    }
    static bgit_config file;
    static int read_it;
    int found = -1;
    if (!ctx->repo.work_tree) return -1;
    if (!read_it++ &&
        snprintf (dir, dirsz, "%s/.gitmodules", ctx->repo.work_tree) < (int) dirsz &&
        access (dir, F_OK) == 0)
        bgit_config_read_file (&file, dir, 2);
    for (size_t i = 0; i < file.n && found < 0; i++) {
        const char *key = file.entries[i].key;
        size_t len = strlen (key);
        if (len < 16 || strncmp (key, "submodule.", 10) || strcmp (key + len - 5, ".path") ||
            !file.entries[i].value || strcmp (file.entries[i].value, path)) continue;
        char *name = xmalloc (len);
        snprintf (name, len, "%.*s", (int) len - 15, key + 10);
        if (git_submodule_name_ok (name) &&
            snprintf (dir, dirsz, "%s/modules/%s", ctx->repo.common_dir, name) < (int) dirsz &&
            access (dir, F_OK) == 0)
            found = 0;
        free (name);
    }
    return found;
}

/* The commits only one of the two sides has, each line as "> subject" or
   "< subject", in LINES. Returns 0, or -1 when one of them is not there. */
static int
git_submodule_commits (const char *dir, int in_place, const char *was,
                       const char *now, char **lines, size_t *len)
{
    char range[96], place[4200];
    int n = 0;
    const char *args[8];
    snprintf (range, sizeof range, "%s...%s", was, now);
    if (!in_place) {
        snprintf (place, sizeof place, "--git-dir=%s", dir);
        args[n++] = place;
    }
    args[n++] = "log";
    args[n++] = "--left-right";
    args[n++] = "--first-parent";
    args[n++] = "--no-color";
    args[n++] = "--format=%m %s";
    args[n++] = range;
    args[n++] = "--";
    FILE *out = open_memstream (lines, len);
    if (!out) return -1;
    int status = git_run_in_to (in_place ? dir : NULL, args, n, in_place ? 1 : 0, out, 1);
    fclose (out);
    return status ? -1 : 0;
}

/* Write the change ENTRY makes to a submodule. Called for each such change
   by what writes a patch. Returns 0, or -1. */
static int
git_submodule_change (void *context, FILE *out, const bgit_diff_entry *entry,
                      const bgit_patch_options *options, int dirt)
{
    git_context *ctx = context;
    static const char none[] = "0000000000000000000000000000000000000000";
    const char *lp = options->line_prefix;
    const char *was = entry->status == 'A' || !*entry->old_sha ? none : entry->old_sha;
    const char *now = entry->status == 'D' || !*entry->new_sha ? none : entry->new_sha;
    char from[41], to[41], dir[4200], *lines = NULL;
    size_t len = 0;
    const char *name = entry->path;
    int in_place, there = git_submodule_place (ctx, entry->path, dir, sizeof dir, &in_place) == 0;

    if (dirt & 1) fprintf (out, "%sSubmodule %s contains untracked content\n", lp, name);
    if (dirt & 2) fprintf (out, "%sSubmodule %s contains modified content\n", lp, name);
    int same = !strcmp (was, now), whole = was != none && now != none, apart = 1;
    if (!same) {
        const char *note = was == none ? " (new submodule)"
                         : now == none ? " (submodule deleted)" : NULL;
        if (!note && (!there || git_submodule_commits (dir, in_place, was, now,
                                                       &lines, &len) < 0))
            note = " (commits not present)";
        int left = 0, right = 0;
        for (char *at = lines; !note && at && *at; ) {
            if (*at == '<') left = 1; else right = 1;
            at = strchr (at, '\n');
            if (at) at++;
        }
        if (!note) apart = left && right;
        snprintf (from, sizeof from, "%.7s", was);
        snprintf (to, sizeof to, "%.7s", now);
        int digits = git_abbrev_digits (ctx);
        if (was != none) git_abbrev (ctx, was, digits, from, sizeof from);
        if (now != none) git_abbrev (ctx, now, digits, to, sizeof to);
        fprintf (out, "%sSubmodule %s %s%s%s%s\n", lp, name, from, apart ? "..." : "..", to,
                 note ? note : !apart && left ? " (rewind):" : ":");
        if (note && whole) {
            free (lines);
            return 0;
        }
    }
    if (git_submodule_form == GIT_SUBMODULE_LOG) {
        for (char *at = lines, *end; at && *at; at = end + 1) {
            if (!(end = strchr (at, '\n'))) break;
            const char *colour = !options->paint ? NULL
                               : *at == '<' ? options->paint->old : options->paint->fresh;
            if (colour && *colour)
                fprintf (out, "%s%s  %.*s%s\n", lp, colour, (int) (end - at), at,
                         BGIT_PAINT_END);
            else fprintf (out, "%s  %.*s\n", lp, (int) (end - at), at);
        }
        free (lines);
        return 0;
    }
    free (lines);
    if (!there) return 0;

    /* Its own patch, from its own repository. Changes that are not committed
       there are part of it. */
    char old_side[4300], new_side[4300], prefix[4300], place[4300];
    const char *args[12];
    int n = 0;
    if (!in_place) {
        snprintf (place, sizeof place, "--git-dir=%s", dir);
        args[n++] = place;
    }
    args[n++] = "diff";
    args[n++] = "--submodule=diff";
    args[n++] = options->paint ? "--color=always" : "--color=never";
    int below = *options->prefix_old || *options->prefix_new;
    snprintf (old_side, sizeof old_side, "--src-prefix=%s%s/", below ? options->prefix_old : "", name);
    snprintf (new_side, sizeof new_side, "--dst-prefix=%s%s/", below ? options->prefix_new : "", name);
    args[n++] = old_side;
    args[n++] = new_side;
    if (*lp) {
        snprintf (prefix, sizeof prefix, "--line-prefix=%s", lp);
        args[n++] = prefix;
    }
    int files = (dirt & 2) && in_place;
    if (files && options->old_from_worktree) args[n++] = "-R";
    if (files && options->old_from_worktree) args[n++] = now;
    else {
        args[n++] = was == none ? GIT_EMPTY_TREE_ID : was;
        if (!files) args[n++] = now == none ? GIT_EMPTY_TREE_ID : now;
    }
    fflush (out);
    if (git_run_in_to (in_place ? dir : NULL, args, n, in_place ? 1 : 0, out, 0))
        fprintf (out, "%s(diff failed)\n", lp);
    return 0;
}
