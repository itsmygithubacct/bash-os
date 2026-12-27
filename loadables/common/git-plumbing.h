/* SPDX-License-Identifier: MIT */
/* Commands sharing the same parsers as branch, status and commit. */

static int
git_optional_config (git_context *ctx)
{
    if (git_context_find (ctx)) return git_context_open (ctx);
    return bgit_config_load (&ctx->cfg, NULL, git_overrides, git_n_overrides) < 0;
}

static int
git_cmd_check_ref_format (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git check-ref-format [--normalize] [<options>] <refname>\n"
                        "   or: git check-ref-format --branch <branchname-shorthand>";
    if (args && !strcmp (args->word->word, "--branch") && args->next && !args->next->next) {
        const char *w = args->next->word->word, *name = w;
        if (!strncmp (w, "@{-", 3) && !git_optional_config (ctx) && ctx->open)
            name = git_branch_called (ctx, w);
        if (!git_branch_name_ok (name) || strstr (name, ".lock/"))
            return git_fatal ("'%s' is not a valid branch name", w);
        puts (name);
        return 0;
    }
    int normalize = 0, pattern = 0, single = 0;
    for (; args && *args->word->word == '-'; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--normalize") || !strcmp (w, "--print")) normalize = 1;
        else if (!strcmp (w, "--allow-onelevel")) single = 1;
        else if (!strcmp (w, "--no-allow-onelevel")) single = 0;
        else if (!strcmp (w, "--refspec-pattern")) pattern = 1;
        else return git_usage (usage);
    }
    if (!args || args->next) return git_usage (usage);
    char *name = savestring (args->word->word), *out = name;
    if (normalize) {
        for (char *p = name; *p; p++)
            if (*p != '/' || (out != name && out[-1] != '/')) *out++ = *p;
        *out = 0;
    }
    char *star = pattern ? strchr (name, '*') : NULL;
    if (star) *star = 'x';
    if (!bgit_ref_name_ok (name) || strstr (name, ".lock/") || !strcmp (name, "@") ||
        (!single && !strchr (name, '/'))) return 1;
    if (star) *star = '*';
    if (normalize) puts (name);
    return 0;
}

static int
git_cmd_stripspace (git_context *ctx, WORD_LIST *args)
{
    int mode = 0;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--strip-comments")) w = "-s";
        if (!strcmp (w, "--comment-lines")) w = "-c";
        if (!strcmp (w, "--") && !args->next) break;
        if (*w++ != '-' || !*w || strspn (w, "sc") != strlen (w))
            return git_usage ("git stripspace [-c | -s]");
        for (; *w; w++) {
            if (mode && mode != *w) {
                fprintf (stderr, "error: options '-%c' and '-%c' cannot be used together\n", *w, mode);
                return GIT_EXIT_USAGE;
            }
            mode = *w;
        }
    }
    if (mode && git_optional_config (ctx)) return GIT_EXIT_FATAL;
    const char *mark = bgit_config_get (&ctx->cfg, "core.commentString");
    if (!mark) mark = bgit_config_get (&ctx->cfg, "core.commentChar");
    if (mark && *mark && strcmp (mark, "auto")) snprintf (git_comment, sizeof git_comment, "%s", mark);
    unsigned char *data;
    size_t len;
    if (bgit_slurp_fd (0, &data, &len) < 0) return git_fatal ("could not read the input");
    if (mode != 'c') {
        char *s = xrealloc (data, len + 2);
        s[len] = 0;
        len = git_message_clean (s, len, mode == 's');
        fwrite (s, 1, len, stdout);
    } else {
        for (size_t i = 0; i < len; i++) {
            if (!i || data[i-1] == '\n') {
                fputs (git_comment, stdout);
                if (data[i] != '\t' && data[i] != '\n') putchar (' ');
            }
            putchar (data[i]);
        }
        if (len && data[len-1] != '\n') putchar ('\n');
    }
    return 0;
}

static int
git_cmd_column (git_context *ctx, WORD_LIST *args)
{
    struct git_columns c = { -1, 'c', 0 };
    int width = 0, pad = 1;
    const char *indent = "", *nl = "\n", *v;
    char key[512] = "column.ui";
    if (git_optional_config (ctx)) return GIT_EXIT_FATAL;
    if (args && (v = git_option_value (&args, NULL, "--command"))) {
        snprintf (key, sizeof key, "column.%s", v);
        args = args->next;
    }
    if (git_columns_settle (ctx, &c, key)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        int *number = NULL, raw;
        if (!strncmp (w, "--command", 9)) return git_fatal ("--command must be the first argument");
        if (!strcmp (w, "--mode") || !strncmp (w, "--mode=", 7)) {
            if (git_columns_read (&c, w[6] ? w+7 : "", 0)) return GIT_EXIT_USAGE;
        } else if ((v = git_option_value (&args, NULL, "--indent"))) indent = v;
        else if ((v = git_option_value (&args, NULL, "--nl"))) nl = v;
        else if ((v = git_option_value (&args, NULL, "--width"))) number = &width;
        else if ((v = git_option_value (&args, NULL, "--padding"))) number = &pad;
        else if ((v = git_option_value (&args, NULL, "--raw-mode"))) number = &raw;
        else return git_usage ("git column [<options>]");
        if (number) {
            char *end;
            long x = strtol (v, &end, 10);
            if (!*v || *end || x < 0 || x > INT_MAX/2) return GIT_EXIT_USAGE;
            *number = x;
            if (number == &raw) {
                c.on = (raw & 48) == 16 || ((raw & 48) == 32 && isatty (1));
                c.way = (raw & 15) == 15 ? 'p' : (raw & 1) ? 'r' : 'c';
                c.dense = !!(raw & 128);
            }
        }
    }
    char **lines = NULL, *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int n = 0;
    while ((len = getline (&line, &cap, stdin)) >= 0) {
        if (len && line[len-1] == '\n') {
            line[--len] = 0;
            if (len && line[len-1] == '\r') line[--len] = 0;
        }
        if (!c.on) { puts (line); continue; }
        if (n >= INT_MAX/sizeof *lines - 128 || len > INT_MAX/2) return GIT_EXIT_FATAL;
        if (!(n % 128)) lines = xrealloc (lines, (n + 128) * sizeof *lines);
        lines[n++] = savestring (line);
    }
    if (n) git_columns_output (&c, lines, n, indent, pad, -1, width ? width : git_screen_width () - 1, nl);
    return ferror (stdin) ? GIT_EXIT_FATAL : 0;
}

static void
git_map_contact (struct git_mailmap *map, char *contact)
{
    char *at = contact, *who = NULL, *addr;
    if (!git_mailmap_word (&at, &who, &addr)) addr = contact;
    const size_t room = 1 + strlen (contact) + strlen (addr) + 4096;
    char *name = xmalloc (room), *mail = xmalloc (room);
    strcpy (name, who ? who : "");
    strcpy (mail, addr);
    git_mailmap_apply (map, name, room, mail, room);
    printf ("%s%s<%s>\n", name, *name ? " " : "", mail);
    free (name);
    free (mail);
}

static int
git_cmd_check_mailmap (git_context *ctx, WORD_LIST *args)
{
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    struct git_mailmap *map = git_mailmap_load (ctx);
    int input = 0, end = 0, n = 0;
    const char *v;
    for (WORD_LIST *p = args; p; p = p->next) {
        char *w = p->word->word;
        if (end || *w != '-') { n++; continue; }
        if (!strcmp (w, "--")) end = 1;
        else if (!strcmp (w, "--stdin")) input = 1;
        else if (!strcmp (w, "--no-stdin")) input = 0;
        else if ((v = git_option_value (&p, NULL, "--mailmap-blob"))) git_mailmap_blob (ctx, map, v);
        else if ((v = git_option_value (&p, NULL, "--mailmap-file"))) {
            unsigned char *data;
            size_t len;
            if (!bgit_state_slurp (v, &data, &len)) git_mailmap_read (map, (char *) data, len);
        } else return git_usage ("git check-mailmap [<options>] <contact>...");
    }
    if (!n && !input) return git_fatal ("no contacts specified");
    end = 0;
    for (; args; args = args->next) {
        char *w = args->word->word;
        if (end || *w != '-') git_map_contact (map, savestring (w));
        else if (!strcmp (w, "--")) end = 1;
        else if (!strcmp (w, "--mailmap-blob") || !strcmp (w, "--mailmap-file")) args = args->next;
    }
    char *line = NULL;
    size_t size = 0;
    while (input && getline (&line, &size, stdin) >= 0) {
        line[strcspn (line, "\n")] = 0;
        git_map_contact (map, line);
        fflush (stdout);
    }
    return 0;
}

static int
git_cmd_get_tar_commit_id (git_context *ctx, WORD_LIST *args)
{
    unsigned char buf[1024];
    (void) ctx;
    if (args) return git_usage ("git get-tar-commit-id");
    if (fread (buf, 1, sizeof buf, stdin) != sizeof buf)
        return git_fatal ("git get-tar-commit-id: EOF before reading tar header: %s", strerror (ENOENT));
    if (buf[156] != 'g' || memcmp (buf+512, "52 comment=", 11)) return 1;
    fwrite (buf+523, 1, 41, stdout);
    return 0;
}

static int
git_cmd_hook (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git hook run [--ignore-missing] [--to-stdin=<path>] <hook-name> [-- <hook-args>]";
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    if (!args || strcmp (args->word->word, "run")) return git_usage (usage);
    const char *name = NULL, *path = NULL, *v;
    int ignore = 0;
    for (args = args->next; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--")) { args = args->next; break; }
        if (!strcmp (w, "--ignore-missing")) ignore = 1;
        else if (!strcmp (w, "--no-ignore-missing")) ignore = 0;
        else if ((v = git_option_value (&args, NULL, "--to-stdin"))) path = v;
        else if (*w == '-' || name) return git_usage (usage);
        else name = w;
    }
    if (!name || strchr (name, '/') || !strcmp (name, "..")) return git_usage (usage);
    if (!git_hook_there (ctx, name)) {
        if (!ignore) fprintf (stderr, "error: cannot find a hook named %s\n", name);
        return !ignore;
    }
    const char **argv = xmalloc ((list_length ((GENERIC_LIST *) args) + 1) * sizeof *argv);
    int n = 0;
    for (; args; args = args->next) argv[n++] = args->word->word;
    argv[n] = NULL;
    git_hook_input_path = path;
    return git_hook_status (ctx, name, argv, NULL, 0, NULL);
}

/* Files-backend verification visits loose names in directory order. A valid
   name may refer to an absent object. Object connectivity belongs to fsck. */
static int
git_verify_ref_dir (const char *root, const char *dir, int verbose, int depth)
{
    char path[8192];
    if (depth > 128 || snprintf (path, sizeof path, "%s/%s", root, dir) >= (int) sizeof path) return 255;
    DIR *d = opendir (path);
    if (!d) return errno == ENOENT ? 0 : 255;
    struct dirent *de;
    int status = 0;
    while ((de = readdir (d))) {
        const char *leaf = de->d_name;
        size_t len = strlen (leaf);
        if (!strcmp (leaf, ".") || !strcmp (leaf, "..") ||
            (len >= 5 && !strcmp (leaf + len - 5, ".lock"))) continue;
        char *name = xmalloc (strlen (dir) + len + 2);
        sprintf (name, "%s/%s", dir, leaf);
        struct stat st;
        if (fstatat (dirfd (d), leaf, &st, AT_SYMLINK_NOFOLLOW)) status = 255;
        else if (S_ISDIR (st.st_mode)) status |= git_verify_ref_dir (root, name, verbose, depth+1);
        else {
            if (verbose) fprintf (stderr, "Checking %s\n", name);
            if (!bgit_ref_name_ok (name) || strstr (name, ".lock/")) {
                fprintf (stderr, "error: %s: badRefName: invalid refname format\n", name);
                status = 255;
            }
        }
        free (name);
    }
    closedir (d);
    return status;
}

static int
git_cmd_refs (git_context *ctx, WORD_LIST *args)
{
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    if (args && !strcmp (args->word->word, "verify")) {
        int verbose = 0;
        for (args = args->next; args; args = args->next) {
            const char *w = args->word->word;
            if (*w != '-') return git_usage ("'git refs verify' takes no arguments");
            if (!strcmp (w, "--verbose")) verbose = 1;
            else if (!strcmp (w, "--no-verbose")) verbose = 0;
            else if (strcmp (w, "--strict") && strcmp (w, "--no-strict"))
                return git_usage ("git refs verify [--strict] [--verbose]");
        }
        if (verbose) fprintf (stderr, "Checking references consistency\n");
        return git_verify_ref_dir (ctx->repo.common_dir, "refs", verbose, 0);
    }
    if (args && !strcmp (args->word->word, "migrate")) {
        const char *format = NULL, *v;
        for (args = args->next; args; args = args->next) {
            if ((v = git_option_value (&args, NULL, "--ref-format"))) format = v;
            else if (strcmp (args->word->word, "--dry-run") && strcmp (args->word->word, "--no-dry-run"))
                return git_usage ("git refs migrate --ref-format=<format> [--dry-run]");
        }
        if (!format) return git_usage ("missing --ref-format=<format>");
        if (!strcmp (format, "files")) fprintf (stderr, "error: repository already uses 'files' format\n");
        else if (!strcmp (format, "reftable")) {
            char path[4200];
            snprintf (path, sizeof path, "%s/logs/HEAD", ctx->repo.git_dir);
            fprintf (stderr, "error: %s\n", !access (path, F_OK) ? "migrating reflogs is not supported yet" :
                     "reftable is not supported by this git");
        } else fprintf (stderr, "error: unknown ref storage format '%s'\n", format);
        return 255;
    }
    if (!args) fprintf (stderr, "error: need a subcommand\n");
    return git_usage ("git refs migrate --ref-format=<format> [--dry-run]\n   or: git refs verify [--strict] [--verbose]\n");
}

static int
git_cmd_difftool (git_context *ctx, WORD_LIST *args)
{
    const char *tool = NULL, *cmd = NULL, *v;
    int end = 0, trust = 0, prompt = -1;
    WORD_LIST *pass = NULL, **tail = &pass;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "--")) end = 1;
        if (!end) {
            if (!strcmp (w, "-y") || !strcmp (w, "--no-prompt")) { prompt = 0; continue; }
            if (!strcmp (w, "--prompt")) { prompt = 1; continue; }
            if (!strcmp (w, "--trust-exit-code")) { trust = 1; continue; }
            if (!strcmp (w, "--no-trust-exit-code")) { trust = 0; continue; }
            if ((v = git_option_value (&p, "-x", "--extcmd"))) {
                cmd = v; continue;
            }
            if ((v = git_option_value (&p, "-t", "--tool"))) {
                tool = v; continue;
            }
        }
        *tail = make_word_list (p->word, NULL);
        tail = &(*tail)->next;
    }
    if (git_optional_config (ctx)) return GIT_EXIT_FATAL;
    if (!tool) tool = bgit_config_get (&ctx->cfg, "diff.tool");
    if (!tool) tool = bgit_config_get (&ctx->cfg, "merge.tool");
    int external = cmd != NULL;
    if (!cmd && tool) {
        char key[4096];
        if (snprintf (key, sizeof key, "difftool.%s.cmd", tool) >= (int) sizeof key) return GIT_EXIT_FATAL;
        cmd = bgit_config_get (&ctx->cfg, key);
    }
    if (!cmd && tool) {
        git_child_variable ("GIT_DIFF_TOOL", tool);
        git_difftool_script = "echo \"Unknown merge tool $GIT_DIFF_TOOL\" >&2; exit 1";
        return git_cmd_diff (ctx, pass);
    }
    if (!cmd) {
        git_difftool_script = "echo 'no configured diff tool' >&2; exit 1";
        return git_cmd_diff (ctx, pass);
    }
    if (prompt < 0) prompt = bgit_config_bool (&ctx->cfg, "difftool.prompt", 1);
    if (prompt) git_difftool_prompt = external ? cmd : tool;
    /* Only the configured command is shell syntax. File names remain arguments
       of the external diff runner, including spaces and shell metacharacters. */
    char *script = xmalloc (strlen (cmd) + 256);
    sprintf (script, "export BASE=\"$1\" MERGED=\"$1\" LOCAL=\"$2\" REMOTE=\"$5\"; ( %s%s\n); %s",
             cmd, external ? " \"$LOCAL\" \"$REMOTE\"" : "", trust ? "exit $?" : "exit 0");
    git_difftool_script = script;
    return git_cmd_diff (ctx, pass);
}

static int
git_cmd_bugreport (git_context *ctx, WORD_LIST *args)
{
    const char *dir = NULL, *format = "%Y-%m-%d-%H%M", *v;
    for (; args; args = args->next) {
        if ((v = git_option_value (&args, "-o", "--output-directory"))) dir = v;
        else if ((v = git_option_value (&args, "-s", "--suffix"))) format = v;
        else if (!strcmp (args->word->word, "--no-suffix")) format = NULL;
        else return git_usage ("git bugreport [(-o | --output-directory) <path>] [(-s | --suffix) <format>]");
    }
    if (git_optional_config (ctx)) return GIT_EXIT_FATAL;
    char suffix[4096] = "", path[8192];
    time_t now = time (NULL);
    if (format && *format && !strftime (suffix, sizeof suffix, format, localtime (&now))) return GIT_EXIT_FATAL;
    if (snprintf (path, sizeof path, "%s%sgit-bugreport%s%s.txt", dir ? dir : "", dir ? "/" : "",
                  format ? "-" : "", suffix) >= (int) sizeof path) return git_fatal ("report path too long");
    int fd = bgit_mkdir_parents (path) < 0 ? -1 : open (path, O_CREAT|O_WRONLY|O_EXCL|O_CLOEXEC, 0666);
    if (fd < 0) return git_fatal ("unable to create '%s': %s", path, strerror (errno));
    FILE *out = fdopen (fd, "w");
    if (!out) { close (fd); return GIT_EXIT_FATAL; }
    struct utsname u = {0};
    uname (&u);
    fprintf (out, "How can we reproduce the problem?\n\nWhat did you expect?\n\n"
             "What happened?\n\nPlease remove any private details before sharing.\n\n"
             "[System Info]\ngit version:\n%s\ncpu: %s\nsizeof-long: %zu\nsizeof-size_t: %zu\n"
             "zlib: %s\nuname: %s %s %s %s\n\n[Enabled Hooks]\n", GIT_VERSION_STRING, u.machine,
             sizeof (long), sizeof (size_t), ZLIB_VERSION, u.sysname, u.release, u.version, u.machine);
    static const char *const hooks[] = {
        "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
        "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
        "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
        "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
        "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
        "post-index-change", NULL
    };
    if (ctx->open) {
        for (int i = 0; hooks[i]; i++) if (git_hook_there (ctx, hooks[i])) fprintf (out, "%s\n", hooks[i]);
    } else fputs ("not run from a git repository - no hooks to show\n", out);
    int failed = ferror (out);
    if (fclose (out) || failed) return git_fatal ("unable to write '%s'", path);
    fprintf (stderr, "Created new report at '%s'.\n", path);
    return git_edit_file (ctx, path, 0) < 0;
}

/* Tree ordering treats the end of a directory name as a slash. */
static int
git_mktree_compare (const void *a, const void *b)
{
    const bgit_index_entry *x = a, *y = b;
    size_t i = 0;
    while (x->path[i] && x->path[i] == y->path[i]) i++;
    int l = (unsigned char)x->path[i], r = (unsigned char)y->path[i];
    if (!l && x->mode == 040000) l = '/';
    if (!r && y->mode == 040000) r = '/';
    return l-r;
}

static int
git_cmd_mktree (git_context *ctx, WORD_LIST *args)
{
    int batch = 0, missing = 0, nul = 0;
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "-z")) nul = 1;
        else if (!strcmp (w, "--batch")) batch = 1;
        else if (!strcmp (w, "--missing")) missing = 1;
        else return git_usage ("git mktree [-z] [--missing] [--batch]");
    }
    char *line = NULL;
    size_t room = 0;
    do {
        bgit_index_entry *entries = NULL;
        size_t n = 0;
        ssize_t got;
        while ((got = getdelim (&line, &room, nul ? 0 : '\n', stdin)) >= 0) {
            if (line[got-1] == (nul ? 0 : '\n')) line[--got] = 0;
            if (!got && batch) break;
            char mode[8], type[10], id[41];
            int end = 0;
            if (memchr (line, 0, got) || sscanf (line, "%7[0-7] %9[a-z] %40[0-9A-Fa-f]%n",
                                               mode, type, id, &end) != 3 || line[end] != '\t' || strlen (id) != 40)
                return git_fatal ("input format error: %s", line);
            char *path = line+end+1;
            if (!nul && *path == '"') {
                const char *last = git_unquote (path);
                if (!last || *last) return git_fatal ("invalid quoted path");
            }
            bgit_index_entry e = {0};
            if (bgit_index_parse_mode (mode, &e.mode) || bgit_hex_to_sha (id, e.sha) ||
                (e.mode != 0100644 && e.mode != 0100755 && e.mode != 040000 && e.mode != 0120000 && e.mode != 0160000))
                return git_fatal ("input format error: %s", line);
            const char *want = git_tree_entry_type (mode);
            if (strcmp (type, want)) return git_fatal ("entry '%s' object type (%s) doesn't match mode type (%s)", path, type, want);
            enum bgit_type actual;
            if (bgit_object_type (&ctx->odb, id, &actual)) {
                if (!missing && e.mode != 0160000) return git_fatal ("entry '%s' object %s is unavailable", path, id);
            } else if (strcmp (type, bgit_type_name (actual)))
                return git_fatal ("entry '%s' object %s is a %s but specified type was (%s)", path, id, bgit_type_name (actual), type);
            if (strchr (path, '/')) return git_fatal ("path %s contains slash", path);
            if (!bgit_index_path_valid (path) || git_ref_all_zero (id)) return git_fatal ("invalid tree entry");
            if (n >= INT_MAX/sizeof *entries - 64) return GIT_EXIT_FATAL;
            if (!(n%64)) entries = xrealloc (entries, (n+64)*sizeof *entries);
            e.path = savestring (path);
            entries[n++] = e;
        }
        if (ferror (stdin)) return GIT_EXIT_FATAL;
        if (batch && !n && got < 0) break;
        if (n > 1) {
            qsort (entries, n, sizeof *entries, bgit_index_path_cmp);
            for (size_t i = 1; i < n; i++)
                if (!strcmp (entries[i-1].path, entries[i].path)) return git_fatal ("duplicate tree entry");
            qsort (entries, n, sizeof *entries, git_mktree_compare);
        }
        char *raw = NULL, tree[41];
        size_t bytes;
        FILE *out = open_memstream (&raw, &bytes);
        if (!out) return GIT_EXIT_FATAL;
        for (size_t i = 0; i < n; i++) {
            fprintf (out, "%o %s%c", entries[i].mode, entries[i].path, 0);
            fwrite (entries[i].sha, 1, 20, out);
        }
        int bad = ferror (out);
        if (fclose (out) || bad || bgit_write_object (ctx->odb.object_dirs[0], "tree",
                                                     (unsigned char *)raw, bytes, 1, tree)) return GIT_EXIT_FATAL;
        free (raw);
        bgit_index_free_entries (entries, n);
        puts (tree);
        fflush (stdout);
    } while (batch && !feof (stdin));
    return 0;
}

static int
git_cmd_unpack_file (git_context *ctx, WORD_LIST *args)
{
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    if (!args || args->next || !strcmp (args->word->word, "-h")) return git_usage ("git unpack-file <blob>");
    char id[41], path[] = ".merge_file_XXXXXX";
    enum bgit_type type;
    unsigned char *data;
    size_t len;
    if (git_resolve (ctx, args->word->word, id, NULL)) return git_fatal ("Not a valid object name %s", args->word->word);
    if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) || type != BGIT_BLOB)
        return git_fatal ("unable to read blob object %s", id);
    int fd = mkstemp (path);
    if (fd < 0) return git_fatal ("unable to create temporary file: %s", strerror (errno));
    size_t off = 0;
    while (off < len) {
        ssize_t wrote = write (fd, data+off, len-off);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) break;
        off += wrote;
    }
    if (close (fd) || off != len) {
        unlink (path);
        return git_fatal ("unable to write temporary file");
    }
    puts (path);
    return 0;
}

static int
git_cmd_show_index (git_context *ctx, WORD_LIST *args)
{
    (void) ctx;
    size_t hash = 20;
    const char *v;
    for (; args; args = args->next) {
        if (!(v = git_option_value (&args, NULL, "--object-format"))) return git_usage ("git show-index [--object-format=<hash-algorithm>]");
        if (!strcmp (v, "sha1")) hash = 20;
        else if (!strcmp (v, "sha256")) hash = 32;
        else return git_fatal ("unknown hash algorithm '%s'", v);
    }
    unsigned char *buf;
    size_t len;
    if (bgit_slurp_fd (0, &buf, &len) || len < 1024) return git_fatal ("unable to read header");
    int v2 = bgit_be32 (buf, 0) == 0xff744f63;
    if (v2 && bgit_be32 (buf, 4) != 2) return git_fatal ("unknown index version %u", bgit_be32 (buf, 4));
    size_t start = v2 ? 1032 : 1024;
    if (len < start) return git_fatal ("unable to read header");
    size_t n = bgit_be32 (buf, start-4);
    if (n > (len-start)/(hash+(v2 ? 8 : 4))) return git_fatal ("short read of index");
    for (size_t i = 0; i < n; i++) {
        size_t pos = start+i*(v2 ? hash : hash+4);
        unsigned long long offset = bgit_be32 (buf, v2 ? start+n*(hash+4)+i*4 : pos);
        if (v2 && (offset & 0x80000000)) {
            size_t base = start+n*(hash+8), slot = offset & 0x7fffffff;
            if (slot >= (len-base)/8) return git_fatal ("short read of offset");
            offset = ((uint64_t)bgit_be32 (buf, base+slot*8)<<32) | bgit_be32 (buf, base+slot*8+4);
        }
        printf ("%llu ", offset);
        for (size_t j = 0; j < hash; j++) printf ("%02x", buf[pos+(v2 ? 0 : 4)+j]);
        if (v2) printf (" (%08x)", bgit_be32 (buf, start+n*hash+i*4));
        putchar ('\n');
    }
    return 0;
}

static int
git_cmd_interpret_trailers (git_context *ctx, WORD_LIST *args)
{
    (void) ctx;
    int only = 0, input = 0, nf = 0, nt = 0, end = 0;
    struct git_trailer_format how = { .only = 1 };
    size_t count = list_length ((GENERIC_LIST *)args) + 1;
    const char **files = xmalloc (count*sizeof *files), **add = xmalloc (count*sizeof *add), *v;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (end || *w != '-') files[nf++] = w;
        else if (!strcmp (w, "--")) end = 1;
        else if (!strcmp (w, "--parse")) only = input = how.unfold = 1;
        else if (!strcmp (w, "--only-input")) input = 1;
        else if (!strcmp (w, "--only-trailers")) only = 1;
        else if (!strcmp (w, "--unfold")) how.unfold = 1;
        else if ((v = git_option_value (&args, NULL, "--trailer"))) add[nt++] = v;
        else return git_usage ("git interpret-trailers [--parse] [--trailer <key=value>] [<file>...]");
    }
    if (!nf) files[nf++] = NULL;
    for (int i = 0; i < nf; i++) {
        unsigned char *data;
        size_t len;
        if (files[i] ? bgit_slurp_file (files[i], &data, &len) : bgit_slurp_fd (0, &data, &len)) return GIT_EXIT_FATAL;
        char *text = xrealloc (data, len+2);
        text[len] = 0;
        if (nt && !input && len && text[len-1] != '\n') { text[len++] = '\n'; text[len] = 0; }
        for (int j = 0; !input && j < nt; j++) {
            text = git_message_trailer (text, &len, add[j]);
            if (!text) return GIT_EXIT_FATAL;
        }
        const char *from, *to;
        if (git_trailer_block (text, &from, &to)) {
            struct git_text out = {0};
            if (!only) fwrite (text, 1, from-text, stdout);
            git_trailers (text, &how, &out);
            if (out.s) fwrite (out.s, 1, out.n, stdout);
            free (out.s);
        } else if (!only) fwrite (text, 1, len, stdout);
        free (text);
    }
    return 0;
}

/* -h is available outside a repository. Only describe the implemented forms. */
static int
git_plumbing_help (const char *name)
{
    static const struct { const char *name, *usage, *note; } pages[] = {
        { "column", "git column [<options>]",
          "Read lines from stdin. Choose --mode=row, column or plain, optionally with dense.\n"
          "Use --width, --padding, --indent and --nl to control the layout." },
        { "refs", "git refs migrate --ref-format=<format> [--dry-run]\n"
                  "   or: git refs verify [--strict] [--verbose]", NULL },
        { "replay", "(EXPERIMENTAL!) git replay ([--contained] --onto <newbase> | --advance <branch>) <revision-range>...",
          "Reapply a linear range and print proposed ref changes." },
        { "bugreport", "git bugreport [(-o | --output-directory) <path>]\n"
                       "                     [(-s | --suffix) <format> | --no-suffix]",
          "Write a new report and open it in the configured editor." },
        { "commit-graph", "git commit-graph verify [--object-dir <dir>] [--shallow] [--[no-]progress]\n"
                          "   or: git commit-graph write [--object-dir <dir>] [--reachable | --stdin-commits]",
          "Check or write a single graph file. With no selection, write the packed commits." },
        { "difftool", "git difftool [<options>] [<commit> [<commit>]] [--] [<path>...]",
          "Choose a configured tool with -t or supply a command with -x. Use -y to skip prompts." },
        { "fast-export", "git fast-export [<rev-list-opts>]",
          "Write a stream for fast-import. Select a revision, range, --all, --branches or --tags." },
        { "check-mailmap", "git check-mailmap [<options>] <contact>...",
          "Look up names and addresses. Use --stdin to include input lines." },
        { "stripspace", "git stripspace [-s | --strip-comments]\n   or: git stripspace [-c | --comment-lines]",
          "Clean up blank lines and trailing spaces, remove comments or add comment prefixes." },
        { "hook", "git hook run [--ignore-missing] [--to-stdin=<path>] <hook-name> [-- <hook-args>]", NULL },
        { "show-index", "git show-index [--object-format=<hash-algorithm>]",
          "Read a pack index from stdin. Select sha1 or sha256." },
        { "interpret-trailers", "git interpret-trailers [--parse] [--trailer <key=value>] [<file>...]",
          "Read message trailers or append new ones. With no file, read stdin." },
        { "mktree", "git mktree [-z] [--missing] [--batch]",
          "Build a tree from ls-tree output. Use -z for NUL delimiters." },
        { "merge-tree", "git merge-tree [--write-tree] [<options>] <branch1> <branch2>",
          "Write the result tree without changing the checkout. Use --name-only to shorten conflict output." },
        { NULL, NULL, NULL }
    };
    for (int i = 0; pages[i].name; i++) {
        if (strcmp (name, pages[i].name)) continue;
        printf ("usage: %s\n\n", pages[i].usage);
        if (pages[i].note) printf ("%s\n\n", pages[i].note);
        return GIT_EXIT_USAGE;
    }
    return 0;
}
