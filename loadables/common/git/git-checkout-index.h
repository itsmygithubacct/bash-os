/* git-checkout-index.h: git checkout-index, which writes files as the index has
   them. Included by git.c alone.

   Nothing is written over without -f. A folder that holds anything stays also
   with -f: nobody could get back what was in it. */
/* SPDX-License-Identifier: MIT */
#ifndef BASH_OS_GIT_CHECKOUT_INDEX_H
#define BASH_OS_GIT_CHECKOUT_INDEX_H

struct git_out {
    git_context *ctx;
    bgit_index_entry *entries;
    size_t n;
    int force, quiet, existing, temp, marked, stage;    /* stage 4 is all of them */
    int update, changed, nul;
    const char *prefix;
    char base[4096];                    /* where names begin: the top or the prefix */
};

/* Where the names of files begin, with the folders of --prefix made. */
static int
git_out_base (struct git_out *out)
{
    const char *top = out->ctx->repo.work_tree;
    if (!out->prefix) return snprintf (out->base, sizeof out->base, "%s/", top) <
                             (int) sizeof out->base ? 0 : -1;
    char folder[4096], real[4096];
    if (snprintf (folder, sizeof folder, "%s%s%s", *out->prefix == '/' ? "" : top,
                  *out->prefix == '/' ? "" : "/", out->prefix) >= (int) sizeof folder)
        return -1;
    char *rest = strrchr (folder, '/');
    char name[4096];
    strcpy (name, rest + 1);
    rest[1] = '\0';
    if (bgit_mkdir_parents (folder) < 0 || !realpath (folder, real)) return -1;
    return snprintf (out->base, sizeof out->base, "%s%s%s", real,
                     strcmp (real, "/") ? "/" : "", name) < (int) sizeof out->base ? 0 : -1;
}

/* The content of ENTRY as it goes into a file. */
static int
git_out_read (struct git_out *out, const bgit_index_entry *entry, unsigned char **data,
              size_t *len)
{
    char sha[41], full[4096];
    enum bgit_type type;
    bgit_sha_to_hex (entry->sha, sha);
    if (bgit_odb_read (&out->ctx->odb, sha, &type, data, len) < 0 || type != BGIT_BLOB) {
        fflush (stdout);
        fprintf (stderr, "error: unable to read sha1 file of %s (%s)\n", entry->path, sha);
        return -1;
    }
    if (bgit_convert_out && (entry->mode & 0170000) == 0100000 &&
        snprintf (full, sizeof full, "%s/%s", out->ctx->repo.work_tree, entry->path) <
            (int) sizeof full)
        bgit_convert_out (full, sha, 0, data, len);
    return 0;
}

/* Write ENTRY into a new file of its own; its name goes into NAME. */
static int
git_out_temporary (struct git_out *out, const bgit_index_entry *entry, char name[32])
{
    unsigned char *data = NULL;
    size_t len = 0;
    char full[4096];
    if (git_out_read (out, entry, &data, &len) < 0) return -1;
    strcpy (name, ".merge_file_XXXXXX");
    int fd = -1;
    if (snprintf (full, sizeof full, "%s/%s", out->ctx->repo.work_tree, name) < (int) sizeof full)
        fd = mkostemp (full, O_CLOEXEC);
    int bad = fd < 0;
    for (size_t off = 0; !bad && off < len; ) {
        ssize_t wrote = write (fd, data + off, len - off);
        if (wrote > 0) off += (size_t) wrote;
        else if (wrote == 0 || errno != EINTR) bad = 1;
    }
    if (fd >= 0 && close (fd) < 0) bad = 1;
    free (data);
    if (bad) {
        fflush (stdout);
        fprintf (stderr, "error: cannot write a temporary file for %s: %s\n", entry->path,
                 strerror (errno));
        if (fd >= 0) unlink (full);
        return -1;
    }
    strcpy (name, strrchr (full, '/') + 1);
    return 0;
}

/* Clear the way to FULL, whose name begins after BASE bytes: what is a file where
   a folder has to be goes with -f. Returns 0, or a status. */
static int
git_out_way (struct git_out *out, const char *full, size_t base)
{
    char part[4096];
    struct stat st;
    strcpy (part, full);
    for (char *slash = strchr (part + base, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        if (lstat (part, &st) < 0) return 0;
        if (!S_ISDIR (st.st_mode)) {
            if (!out->force)
                return git_fatal ("cannot create directory at '%s': File exists",
                                  out->prefix ? part : part + base);
            return bgit_worktree_unlink (part) < 0
                   ? git_fatal ("cannot remove '%s': %s", part + base, strerror (errno)) : 0;
        }
        *slash = '/';
    }
    return 0;
}

/* Write ENTRY where it belongs. Returns 0, 1 when it was left out, or a status. */
static int
git_out_write (struct git_out *out, bgit_index_entry *entry)
{
    char full[4096];
    struct stat st;
    size_t base = strlen (out->base);
    if (snprintf (full, sizeof full, "%s%s", out->base, entry->path) >= (int) sizeof full)
        return git_fatal ("path too long");
    int there = lstat (full, &st) == 0 &&
                (out->prefix || !git_path_beyond (out->ctx, entry->path));
    if (there) {
        bgit_index_entry seen = *entry;
        seen.flags &= (uint16_t) ~0x8000;
        seen.flags2 &= (uint16_t) ~0x4000;
        if (!out->prefix && !S_ISDIR (st.st_mode) &&
            bgit_worktree_matches (&out->ctx->odb, full, &seen, &st)) {
            if (out->update && entry->mode != 0160000) {
                uint32_t mode = entry->mode;
                bgit_index_entry_set_stat (entry, &st);
                entry->mode = mode;
                out->changed = 1;
            }
            return 0;
        }
        if (entry->mode == 0160000 && S_ISDIR (st.st_mode)) return 0;
        if (!out->force) {
            fflush (stdout);
            if (!out->quiet)
                fprintf (stderr, "%s%s already exists, no checkout\n",
                         out->prefix ? out->prefix : "", entry->path);
            return 1;
        }
        if (S_ISDIR (st.st_mode) && rmdir (full) < 0) {
            fflush (stdout);
            fprintf (stderr, "error: '%s' is a folder with files in it; it stays\n",
                     entry->path);
            return 1;
        }
    } else if (out->existing) return 0;
    int status = git_out_way (out, full, base);
    if (status) return status;
    if (entry->mode == 0160000) return mkdir (full, 0777) < 0 && errno != EEXIST;
    unsigned char *data = NULL;
    size_t len = 0;
    if (git_out_read (out, entry, &data, &len) < 0) return 1;
    int bad = bgit_checkout_write (full, data, len, entry->mode) < 0;
    free (data);
    if (bad) return 1;
    if (out->update && !out->prefix && lstat (full, &st) == 0) {
        uint32_t mode = entry->mode;
        bgit_index_entry_set_stat (entry, &st);
        entry->mode = mode;
        out->changed = 1;
    }
    return 0;
}

/* Write what the index has for the path of entry AT. NAMED says that it was asked
   for by name. Returns as git_out_write. */
static int
git_out_path (struct git_out *out, size_t at, int named)
{
    const char *path = out->entries[at].path;
    size_t end = at;
    bgit_index_entry *of[4] = { NULL, NULL, NULL, NULL };
    while (end < out->n && !strcmp (out->entries[end].path, path)) {
        of[(out->entries[end].flags >> 12) & 3] = &out->entries[end];
        end++;
    }
    bgit_index_entry *entry = out->stage > 0 && out->stage < 4 ? of[out->stage] : of[0];
    if (out->stage == 4) entry = of[1] ? of[1] : of[2] ? of[2] : of[3];
    if (!entry) {
        if (!named && !(out->stage == 0 && out->temp)) return 0;
        fflush (stdout);
        if (!out->quiet && !out->stage)
            fprintf (stderr, "git checkout-index: %s is unmerged\n", path);
        else if (!out->quiet && out->stage == 4)
            fprintf (stderr, "git checkout-index: %s has no stages\n", path);
        else if (!out->quiet)
            fprintf (stderr, "git checkout-index: %s does not exist at stage %d\n", path,
                     out->stage);
        return named;
    }
    if ((entry->flags2 & 0x4000) && !out->marked) {
        if (!named) return 0;
        fflush (stdout);
        if (!out->quiet)
            fprintf (stderr, "git checkout-index: %s has skip-worktree enabled; use "
                             "'--ignore-skip-worktree-bits' to checkout\n", path);
        return 1;
    }
    if (!out->temp) return git_out_write (out, entry);
    char names[4][32] = { "", ".", ".", "." };
    char shown[8192], here[8192];
    int first = out->stage == 4 ? 1 : 0, last = out->stage == 4 ? 3 : 0;
    for (int i = first; i <= last; i++) {
        const bgit_index_entry *one = out->stage == 4 ? of[i] : entry;
        if (one && one->mode != 0160000 && git_out_temporary (out, one, names[i]) < 0) return 1;
    }
    for (int i = first; i <= last; i++) printf ("%s%c", names[i], i < last ? ' ' : '\t');
    const char *from_here = git_path_from_here (out->ctx, path, here, sizeof here);
    if (out->nul) printf ("%s%c", from_here, 0);
    else printf ("%s\n", bgit_quote_path (from_here, shown, sizeof shown));
    return 0;
}

static int
git_out_named (struct git_out *out, const char *name)
{
    const char *from = name, *one[2] = { name, NULL };
    if (git_names_from_here (out->ctx, one, 1) < 0) return GIT_EXIT_FATAL;
    name = one[0];
    size_t low = 0, high = out->n;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strcmp (out->entries[mid].path, name) < 0) low = mid + 1;
        else high = mid;
    }
    if (low < out->n && !strcmp (out->entries[low].path, name)) return git_out_path (out, low, 1);
    fflush (stdout);
    if (!out->quiet)
        fprintf (stderr, "git checkout-index: %s is not in the cache\n", from);
    return 1;
}

static int
git_cmd_checkout_index (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git checkout-index [-u] [-q] [-a] [-f] [-n] [--prefix=<string>] "
                        "[--stage=<number>|all] [--temp] [--ignore-skip-worktree-bits] "
                        "[-z] [--stdin] [--] [<file>...]";
    struct git_out out = { .ctx = ctx };
    int all = 0, from_stdin = 0, no_more = 0, n_files = 0, status = 0;
    const char *files[git_words (args) + 1], *value;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) { files[n_files++] = w; continue; }
        if (!strcmp (w, "--")) no_more = 1;
        else if (!strcmp (w, "--all")) all = 1;
        else if (!strcmp (w, "--force")) out.force = 1;
        else if (!strcmp (w, "--quiet")) out.quiet = 1;
        else if (!strcmp (w, "--no-create")) out.existing = 1;
        else if (!strcmp (w, "--create")) out.existing = 0;
        else if (!strcmp (w, "--index")) out.update = 1;
        else if (!strcmp (w, "--stdin")) from_stdin = 1;
        else if (!strcmp (w, "--temp")) out.temp = 1;
        else if (!strcmp (w, "--ignore-skip-worktree-bits")) out.marked = 1;
        else if ((value = git_option_value (&p, NULL, "--prefix"))) out.prefix = value;
        else if ((value = git_option_value (&p, NULL, "--stage"))) {
            if (!strcmp (value, "all")) out.stage = 4, out.temp = 1;
            else if (value[0] >= '1' && value[0] <= '3' && !value[1]) out.stage = value[0] - '0';
            else return git_fatal ("stage should be between 1 and 3 or all");
        }
        else if (w[1] == '-') return git_usage (usage);
        else for (const char *flag = w + 1; *flag; flag++)
            switch (*flag) {
            case 'a': all = 1; break;
            case 'f': out.force = 1; break;
            case 'q': out.quiet = 1; break;
            case 'n': out.existing = 1; break;
            case 'u': out.update = 1; break;
            case 'z': out.nul = 1; break;
            default: return git_usage (usage);
            }
    }
    if (out.prefix && !*out.prefix) out.prefix = NULL;
    if (out.prefix || out.temp) out.update = 0;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!ctx->repo.work_tree) return git_fatal ("this operation must be run in a work tree");
    if (all && n_files)
        return git_fatal ("git checkout-index: don't mix '--all' and explicit filenames");
    if (from_stdin && n_files)
        return git_fatal ("git checkout-index: don't mix '--stdin' and explicit filenames");
    if (all && from_stdin)
        return git_fatal ("git checkout-index: don't mix '--all' and '--stdin'");
    /* Only one that is to be written is locked, and then before it is read. */
    git_index_locks = out.update;
    if (git_index_load (ctx, &out.entries, &out.n) < 0) return GIT_EXIT_FATAL;
    if (!out.temp && git_out_base (&out) < 0)
        status = git_fatal ("cannot use the prefix '%s': %s", out.prefix ? out.prefix : "",
                            strerror (errno));
    int left = 0;
    for (size_t i = 0; all && i < out.n && !status; i++) {
        if (i && !strcmp (out.entries[i - 1].path, out.entries[i].path)) continue;
        int rc = git_out_path (&out, i, 0);
        if (rc == 1) left = 1;
        else status = rc;
    }
    const char **named = files;
    int n_named = n_files;
    if (from_stdin && !status) {
        named = NULL;
        n_named = 0;
        status = git_paths_from_file ("-", out.nul, &named, &n_named);
    }
    for (int i = 0; i < n_named && !status; i++) {
        int rc = git_out_named (&out, named[i]);
        if (rc == 1) left = 1;
        else status = rc;
    }
    if (from_stdin) {
        for (int i = 0; i < n_named; i++) free ((char *) named[i]);
        if (named != files) free ((void *) named);
    }
    if (out.changed && git_index_store (ctx, out.entries, out.n) < 0) status = GIT_EXIT_FATAL;
    bgit_index_free_entries (out.entries, out.n);
    return status ? status : left;
}

#endif /* BASH_OS_GIT_CHECKOUT_INDEX_H */
