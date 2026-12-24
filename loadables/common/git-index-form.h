/* SPDX-License-Identifier: MIT */
/* git-index-form.h — in which form the index is written. Part of git.c.
 *
 * index.version, index.skipHash, core.splitIndex, splitIndex.*,
 * core.untrackedCache and feature.manyFiles, from git-config(1), and the
 * options of git-update-index(1) for the same.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

static int git_expiry_known (const char *text, time_t *out);
static const char *git_config_number (const char *text, long long most, long long *out);

/* What update-index was told, against the settings. */
static struct {
    int version;                        /* or 0 */
    int split, untracked;               /* 1 yes, -1 no, 0 not said */
    int again;                          /* --split-index: a new shared index */
} git_index_wish;

static git_context *git_index_form_ctx;
static struct bgit_index_form git_index_form_now;
static int git_index_form_known;

/* The version for a file that is not there yet. */
static int
git_index_new_version (const bgit_config *cfg, int many)
{
    const char *env = getenv ("GIT_INDEX_VERSION"), *text = env;
    long long version = 0;
    if (!env) {
        if (!(text = bgit_config_get (cfg, "index.version"))) return many ? 4 : 2;
        const char *why = git_config_number (text, INT_MAX, &version);
        if (why) {
            git_fatal ("bad numeric config value '%s' for 'index.version': %s", text, why);
            return -1;
        }
    } else if (!git_config_number (text, INT_MAX, &version)) ;
    if (version >= 2 && version <= 4) return (int) version;
    fflush (stdout);
    fprintf (stderr, "warning: %s set, but the value is invalid.\nUsing version 3\n",
             env ? "GIT_INDEX_VERSION" : "index.version");
    return 2;
}

static const struct bgit_index_form *
git_index_form (void)
{
    static char place[4200 + 80];
    struct bgit_index_form *form = &git_index_form_now;
    git_context *ctx = git_index_form_ctx;
    if (!ctx) return NULL;
    if (git_index_form_known) return form;
    git_index_form_known = 1;
    const bgit_config *cfg = &ctx->cfg;
    int many = bgit_config_bool (cfg, "feature.manyfiles", 0);
    memset (form, 0, sizeof *form);
    form->git_dir = ctx->repo.git_dir;
    form->version = git_index_wish.version;
    char path[4096];
    /* Only a file that is not there asks for it, and then it is said. */
    form->new_version = 2;
    if (!form->version && git_index_path (ctx, path, sizeof path) == 0 &&
        access (path, F_OK) != 0 &&
        (form->new_version = git_index_new_version (cfg, many)) < 0)
        form->refused = 1;
    form->split = git_index_wish.split ? git_index_wish.split > 0
                  : bgit_config_bool (cfg, "core.splitindex", -1);
    form->rebase = git_index_wish.again;
    form->percent = 20;
    const char *text = bgit_config_get (cfg, "splitindex.maxpercentchange");
    long long percent;
    if (text && form->split && !git_config_number (text, INT_MAX, &percent)) {
        if (percent >= 0 && percent <= 100) form->percent = (int) percent;
        else if (percent != -1) {
            fflush (stdout);
            fprintf (stderr, "error: splitIndex.maxPercentChange value '%lld' should be "
                             "between 0 and 100\n", percent);
        }
    }
    if (form->split) {
        text = bgit_config_get (cfg, "splitindex.sharedindexexpire");
        /* Of a time that is not understood nothing is removed. */
        form->expires = git_expiry_known (text ? text : "2.weeks.ago", &form->expire) == 0 &&
                        form->expire != 0;
    }
    form->skip_hash = bgit_config_bool (cfg, "index.skiphash", many);
    form->untracked = git_index_wish.untracked ? git_index_wish.untracked > 0
                      : bgit_config_bool (cfg, "core.untrackedcache", many ? 1 : -1);
    struct utsname system;
    if (ctx->repo.work_tree && uname (&system) == 0 &&
        snprintf (place, sizeof place, "Location %s, system %s", ctx->repo.work_tree,
                  system.sysname) < (int) sizeof place)
        form->place = place;
    else if (form->untracked > 0) form->untracked = -1;
    return form;
}

/* The files below a folder that a sparse index has as one entry. */
static int
git_index_folder (const char *tree, bgit_index_entry **out, size_t *n)
{
    return git_index_form_ctx ? bgit_read_tree (&git_index_form_ctx->odb, tree, out, n) : -1;
}

static void
git_index_form_use (git_context *ctx)
{
    bgit_index_folder_ask = git_index_folder;
    git_index_form_ctx = ctx;
    git_index_form_known = 0;
    bgit_index_form_ask = git_index_form;
}

/* The version the index has now, 0 for none. */
static int
git_index_version (git_context *ctx)
{
    char path[4096];
    unsigned char head[8];
    FILE *from = git_index_path (ctx, path, sizeof path) == 0 ? fopen (path, "re") : NULL;
    if (!from) return 0;
    int got = fread (head, 1, 8, from) == 8 && !memcmp (head, "DIRC", 4);
    fclose (from);
    return got ? (int) bgit_be32 (head, 4) : 0;
}

/* Does this folder get a new time when what is in it changes, and only then?
   The untracked cache goes by that. */
static int
git_untracked_test (git_context *ctx)
{
    char dir[4200], inner[4300], file[4300], deep[4400];
    static const char *const wrong[] = {
        "directory stat info does not change after adding a new file",
        "directory stat info does not change after adding a new directory",
        "directory stat info changes after updating a file",
        "directory stat info changes after adding a file inside subdirectory",
        "directory stat info does not change after deleting a file",
        "directory stat info does not change after deleting a directory" };
    snprintf (dir, sizeof dir, "%s/mtime-test-XXXXXX", ctx->repo.work_tree);
    if (!mkdtemp (dir)) return git_fatal ("Could not make temporary directory");
    snprintf (inner, sizeof inner, "%s/new-dir", dir);
    snprintf (file, sizeof file, "%s/newfile", dir);
    snprintf (deep, sizeof deep, "%s/new", inner);
    printf ("Testing mtime in '%s' ", ctx->repo.work_tree);
    struct stat before, now;
    int bad = -1, status = 0;
    for (int step = 0; step < 6 && bad < 0 && !status; step++) {
        int fd = -1, rc = lstat (dir, &before);
        nanosleep (&(struct timespec) { .tv_nsec = 20000000 }, NULL);
        if (!rc) switch (step) {
        case 0: rc = fd = open (file, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600); break;
        case 1: rc = mkdir (inner, 0700); break;
        case 2: rc = fd = open (file, O_WRONLY | O_APPEND | O_CLOEXEC);
                if (fd >= 0 && write (fd, "data", 4) != 4) rc = -1;
                break;
        case 3: rc = fd = open (deep, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600); break;
        case 4: rc = unlink (file); break;
        case 5: rc = unlink (deep) < 0 ? -1 : rmdir (inner); break;
        }
        if (fd >= 0) close (fd);
        if (rc < 0 || lstat (dir, &now) < 0) {
            status = git_fatal ("cannot test '%s': %s", dir, strerror (errno));
            break;
        }
        int moved = before.st_mtim.tv_sec != now.st_mtim.tv_sec ||
                    before.st_mtim.tv_nsec != now.st_mtim.tv_nsec;
        if (moved != (step != 2 && step != 3)) bad = step;
        else {
            putchar ('.');
            fflush (stdout);
        }
    }
    unlink (deep);
    rmdir (inner);
    unlink (file);
    rmdir (dir);
    if (status) return status;
    if (bad >= 0) {
        putchar ('\n');
        fflush (stdout);
        fprintf (stderr, "%s\n", wrong[bad]);
        return 1;
    }
    puts (" OK");
    return 0;
}

/* A warning when update-index is told what the settings undo at once. */
static void
git_index_wish_warn (const bgit_config *cfg, const char *key, const char *shown, int wish,
                     const char *what)
{
    if (!wish || bgit_config_bool (cfg, key, wish > 0) == (wish > 0)) return;
    fflush (stdout);
    fprintf (stderr, "warning: %s is set to %s; remove or change it, if you really want to "
                     "%s %s\n", shown, wish > 0 ? "false" : "true",
             wish > 0 ? "enable" : "disable", what);
}
