/* SPDX-License-Identifier: MIT */
/* Read a fast-import stream without changing the worktree or the real index.
   Objects may be written as they arrive. A malformed stream never publishes
   any of its refs. The old value is checked under lock, even with --force. */
struct git_import_mark { unsigned long number; char id[41]; };
struct git_import {
    git_context *ctx;
    bgit_changes refs;
    struct git_import_mark *marks;
    size_t n;
    char *line;
    size_t room;
    int bad;
};

static char *
git_import_line (struct git_import *in)
{
    ssize_t n = getline (&in->line, &in->room, stdin);
    if (n < 0) { if (ferror (stdin)) in->bad = 1; return NULL; }
    if (memchr (in->line, 0, n) || n > 1048576) { in->bad = 1; return NULL; }
    if (n && in->line[n-1] == '\n') in->line[--n] = 0;
    return in->line;
}

static unsigned long
git_import_number (const char *s)
{
    if (!s || !isdigit ((unsigned char)*s)) return 0;
    char *end;
    errno = 0;
    unsigned long n = strtoul (s, &end, 10);
    return errno || *end ? 0 : n;
}

static size_t
git_import_position (struct git_import *in, unsigned long mark)
{
    size_t lo = 0, hi = in->n;
    while (lo < hi) {
        size_t mid = lo + (hi-lo)/2;
        if (in->marks[mid].number < mark) lo = mid+1;
        else hi = mid;
    }
    return lo;
}

static int
git_import_remember (struct git_import *in, unsigned long mark, const char *id)
{
    if (!mark) return 0;
    size_t pos = git_import_position (in, mark);
    if (pos < in->n && in->marks[pos].number == mark) return -1;
    if (in->n >= INT_MAX/sizeof *in->marks - 128) return -1;
    if (!(in->n % 128)) in->marks = xrealloc (in->marks, (in->n+128)*sizeof *in->marks);
    memmove (in->marks+pos+1, in->marks+pos, (in->n-pos)*sizeof *in->marks);
    in->n++;
    in->marks[pos].number = mark;
    memcpy (in->marks[pos].id, id, 41);
    return 0;
}

/* Marks files are shared between successive invocations. They may be
   sparse, and a very large number must not imply a very large array. */
static int
git_import_marks (struct git_import *in, const char *path, int optional, int exporting)
{
    FILE *file = fopen (path, "r");
    if (!file) {
        if (optional && errno == ENOENT) return 0;
        return git_fatal (exporting ? "could not open '%s' for reading: %s" : "cannot read '%s': %s",
                          path, strerror (errno));
    }
    char *line = NULL;
    size_t cap = 0;
    while (getline (&line, &cap, file) >= 0) {
        char *space = strchr (line, ' ');
        if (!space || *line != ':') goto invalid;
        *space++ = 0;
        space[strcspn (space, "\n")] = 0;
        unsigned long mark = git_import_number (line+1);
        enum bgit_type type;
        if (!mark || strlen (space) != 40 || !bgit_all_hex (space) ||
            bgit_object_type (&in->ctx->odb, space, &type)) goto invalid;
        if (exporting && type != BGIT_COMMIT) continue;
        if (git_import_remember (in, mark, space)) goto invalid;
    }
    free (line);
    int bad = ferror (file);
    return fclose (file) || bad ? GIT_EXIT_FATAL : 0;
invalid:
    fclose (file);
    return git_fatal ("invalid mark in '%s'", path);
}

static bgit_change *
git_import_ref (struct git_import *in, const char *name, int create)
{
    for (size_t i = 0; i < in->refs.n; i++)
        if (!strcmp (in->refs.all[i]->name, name)) return in->refs.all[i];
    if (!create || strncmp (name, "refs/", 5) || strlen (name) > 4000 ||
        !bgit_ref_name_ok (name) || strstr (name, ".lock/") || !bgit_ref_writable (name)) return NULL;
    char *target = NULL;
    if (!bgit_symref_read (&in->ctx->repo, name, &target)) return NULL;
    bgit_change *ref = bgit_changes_add (&in->refs, name);
    if (!ref) return NULL;
    ref->old = ref->itself = 1;
    ref->what = BGIT_CHANGE_SET;
    if (bgit_ref_read (&in->ctx->repo, name, ref->old_sha)) ref->old_sha[0] = 0;
    return ref;
}

static int
git_import_resolve (struct git_import *in, const char *s, char id[41], enum bgit_type want)
{
    if (*s == ':') {
        unsigned long mark = git_import_number (s+1);
        size_t i = git_import_position (in, mark);
        if (!mark || i == in->n || in->marks[i].number != mark) return -1;
        memcpy (id, in->marks[i].id, 41);
    } else {
        bgit_change *ref = git_import_ref (in, s, 0);
        if (ref && *ref->new_sha) memcpy (id, ref->new_sha, 41);
        else if (git_resolve (in->ctx, s, id, NULL)) return -1;
    }
    enum bgit_type type;
    return bgit_object_type (&in->ctx->odb, id, &type) || (want != BGIT_UNKNOWN && type != want) ? -1 : 0;
}

/* The LF after a counted data block is optional. A delimited block includes
   the LF of every line before its delimiter. */
static unsigned char *
git_import_data (struct git_import *in, const char *line, size_t *len)
{
    if (!line || strncmp (line, "data ", 5)) return NULL;
    const char *arg = line+5;
    if (!strncmp (arg, "<<", 2) && arg[2]) {
        char *end = savestring (arg+2), *s, *text = NULL;
        FILE *out = open_memstream (&text, len);
        if (!out) return NULL;
        while ((s = git_import_line (in)) && strcmp (s, end))
            if (fprintf (out, "%s\n", s) < 0) return NULL;
        free (end);
        if (fclose (out) || !s) return NULL;
        return (unsigned char *)text;
    }
    unsigned long n = git_import_number (arg);
    if ((!n && strcmp (arg, "0")) || n > INT_MAX-1) return NULL;
    unsigned char *data = malloc (n+1);
    if (!data || fread (data, 1, n, stdin) != n) return NULL;
    data[n] = 0;
    *len = n;
    int c = getc (stdin);
    if (c != '\n' && c != EOF) ungetc (c, stdin);
    return data;
}

static int
git_import_blob (struct git_import *in, const char *line, char id[41])
{
    size_t len;
    unsigned char *data = git_import_data (in, line, &len);
    if (!data) return -1;
    int rc = bgit_write_object (in->ctx->odb.object_dirs[0], "blob", data, len, 1, id);
    free (data);
    return rc;
}

static int
git_import_ident (const char *s)
{
    const char *lt = strchr (s, '<'), *gt = strchr (s, '>');
    if (!lt || !gt || gt < lt || strchr (lt+1, '<') || gt[1] != ' ' ||
        !isdigit ((unsigned char)gt[2])) return 0;
    const char *zone = gt+2+strspn (gt+2, "0123456789");
    return zone-gt <= 21 && *zone == ' ' && (zone[1] == '+' || zone[1] == '-') &&
           strspn (zone+2, "0123456789") == 4 && !zone[6];
}

static int
git_import_path (char *s)
{
    if (*s == '"') {
        if (strstr (s, "\\000")) return -1;
        const char *end = git_unquote (s);
        if (!end || *end) return -1;
    }
    if (!bgit_index_path_valid (s) || strlen (s) >= 4096) return -1;
    unsigned depth = 0;
    for (; *s; s++) if (*s == '/' && ++depth > 128) return -1;
    return 0;
}

/* M replaces any older file or directory at that path. D removes the
   subtree. Keep the in-memory index sorted for the common tree writer. */
static int
git_import_file (struct git_import *in, char *line, bgit_index_entry **entries, size_t *n, size_t *cap)
{
    int modify = *line == 'M';
    char *path = line+2, *object = NULL;
    bgit_index_entry entry = {0};
    if (modify) {
        char *space = strchr (path, ' ');
        if (!space) return -1;
        *space = 0;
        if (!strcmp (path, "644")) entry.mode = 0100644;
        else if (!strcmp (path, "755")) entry.mode = 0100755;
        else if (bgit_index_parse_mode (path, &entry.mode)) return -1;
        if (entry.mode != 0100644 && entry.mode != 0100755 && entry.mode != 0120000 && entry.mode != 0160000) return -1;
        object = space+1;
        path = strchr (object, ' ');
        if (!path) return -1;
        *path++ = 0;
    }
    if (git_import_path (path)) return -1;
    size_t len = strlen (path), out = 0;
    for (size_t i = 0; i < *n; i++) {
        char *old = (*entries)[i].path;
        size_t size = strlen (old);
        if ((!strncmp (old, path, len) && (!old[len] || old[len] == '/')) ||
            (modify && size < len && path[size] == '/' && !memcmp (old, path, size))) free (old);
        else (*entries)[out++] = (*entries)[i];
    }
    *n = out;
    if (!modify) return 0;
    entry.path = savestring (path);
    entry.flags = len;
    char id[41];
    if (entry.mode == 0160000 && strlen (object) == 40 && bgit_all_hex (object) && !git_ref_all_zero (object))
        memcpy (id, object, 41);
    else if (!strcmp (object, "inline")) {
        if (entry.mode == 0160000 || git_import_blob (in, git_import_line (in), id)) return -1;
    } else if (git_import_resolve (in, object, id, entry.mode == 0160000 ? BGIT_COMMIT : BGIT_BLOB)) return -1;
    if (bgit_hex_to_sha (id, entry.sha)) return -1;
    return git_index_put (entries, n, cap, &entry);
}

static int
git_import_record (struct git_import *in, bgit_change *ref, int tag, char **next)
{
    git_context *ctx = in->ctx;
    char *s = git_import_line (in), *author = NULL, *who = NULL;
    char parents[BGIT_MAX_PARENTS][41], tree[41], id[41];
    int np = 0;
    unsigned long mark = 0;
    if (s && !strncmp (s, "mark :", 6)) {
        mark = git_import_number (s+6);
        if (!mark) return -1;
        s = git_import_line (in);
    }
    if (tag) {
        if (!s || strncmp (s, "from ", 5) || git_import_resolve (in, s+5, parents[0], BGIT_COMMIT)) return -1;
        s = git_import_line (in);
    }
    if (s && !strncmp (s, "original-oid ", 13)) s = git_import_line (in);
    if (!ref) {
        if (git_import_blob (in, s, id) || git_import_remember (in, mark, id)) return -1;
        *next = git_import_line (in);
        return 0;
    }
    if (!tag && s && !strncmp (s, "author ", 7)) {
        if (!git_import_ident (s+7)) return -1;
        author = savestring (s+7);
        s = git_import_line (in);
    }
    if (!s || strncmp (s, tag ? "tagger " : "committer ", tag ? 7 : 10)) return -1;
    who = savestring (s+(tag ? 7 : 10));
    if (!git_import_ident (who)) return -1;
    size_t len;
    unsigned char *msg = git_import_data (in, git_import_line (in), &len);
    if (!msg || memchr (msg, 0, len)) return -1;
    s = git_import_line (in);
    if (!tag) {
        bgit_index_entry *entries = NULL;
        size_t n = 0, cap = 0;
        if (s && !strncmp (s, "from ", 5)) {
            if (git_import_resolve (in, s+5, parents[np++], BGIT_COMMIT)) return -1;
            s = git_import_line (in);
        } else if (*ref->new_sha) memcpy (parents[np++], ref->new_sha, 41);
        if (np && (bgit_commit_tree (&ctx->odb, parents[0], tree) ||
                   bgit_read_tree (&ctx->odb, tree, &entries, &n))) return -1;
        cap = n;
        while (s && !strncmp (s, "merge ", 6)) {
            if (np == BGIT_MAX_PARENTS || git_import_resolve (in, s+6, parents[np], BGIT_COMMIT)) return -1;
            for (int j = 0; j < np; j++) if (!strcmp (parents[np], parents[j])) return -1;
            np++;
            s = git_import_line (in);
        }
        while (s && *s) {
            if (!strcmp (s, "deleteall")) {
                bgit_index_free_entries (entries, n);
                entries = NULL;
                n = cap = 0;
            } else if (!strncmp (s, "M ", 2) || !strncmp (s, "D ", 2)) {
                if (git_import_file (in, s, &entries, &n, &cap)) return -1;
            } else break;
            s = git_import_line (in);
        }
        if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], entries, n, tree)) return -1;
        bgit_index_free_entries (entries, n);
    }
    char *body = NULL;
    size_t size;
    FILE *out = open_memstream (&body, &size);
    if (!out) return -1;
    if (tag) fprintf (out, "object %s\ntype commit\ntag %s\ntagger %s\n\n", parents[0], ref->name+10, who);
    else {
        fprintf (out, "tree %s\n", tree);
        for (int i = 0; i < np; i++) fprintf (out, "parent %s\n", parents[i]);
        fprintf (out, "author %s\ncommitter %s\n\n", author ? author : who, who);
    }
    int bad = fwrite (msg, 1, len, out) != len || ferror (out);
    if (fclose (out) || bad || bgit_write_object (ctx->odb.object_dirs[0], tag ? "tag" : "commit",
                                                 (unsigned char *)body, size, 1, ref->new_sha)) return -1;
    free (body);
    free (msg);
    free (author);
    free (who);
    *next = s;
    return git_import_remember (in, mark, ref->new_sha);
}

static int
git_cmd_fast_import (git_context *ctx, WORD_LIST *args)
{
    int force = 0, need_done = 0;
    const char *marks = NULL, *read_marks = NULL, *v;
    int optional = 0;
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--quiet") || !strcmp (w, "--date-format=raw")) continue;
        if (!strcmp (w, "--force")) force = 1;
        else if (!strcmp (w, "--done")) need_done = 1;
        else if ((v = git_option_value (&args, NULL, "--export-marks"))) marks = v;
        else if ((v = git_option_value (&args, NULL, "--import-marks"))) read_marks = v;
        else if ((v = git_option_value (&args, NULL, "--import-marks-if-exists"))) { read_marks = v; optional = 1; }
        else if (!strcmp (w, "-h")) return git_usage ("git fast-import [--quiet] [--force] [--done] [--export-marks=<file>]");
        else return git_fatal ("unknown option %s", w);
    }
    struct git_import in = { .ctx = ctx, .refs = { .repo = &ctx->repo, .message = "fast-import",
        .says = "error: ", .check = git_update_ref_check, .data = ctx } };
    if (read_marks && git_import_marks (&in, read_marks, optional, 0)) return GIT_EXIT_FATAL;
    char *s = git_import_line (&in);
    while (s) {
        if (!*s || *s == '#') ;
        else if (!strcmp (s, "done")) { need_done = 0; break; }
        else if (!strcmp (s, "feature done")) need_done = 1;
        else if (!strcmp (s, "feature force") && force) { /* Already requested on the command line. */ }
        else if (!strncmp (s, "progress ", 9)) { puts (s); fflush (stdout); }
        else if (!strncmp (s, "get-mark ", 9)) {
            char id[41];
            if (git_import_resolve (&in, s+9, id, BGIT_UNKNOWN)) goto invalid;
            puts (id);
            fflush (stdout);
        } else if (!strncmp (s, "reset ", 6)) {
            bgit_change *ref = git_import_ref (&in, s+6, 1);
            if (!ref) goto invalid;
            *ref->new_sha = 0;
            s = git_import_line (&in);
            if (!s || strncmp (s, "from ", 5)) continue;
            if (git_import_resolve (&in, s+5, ref->new_sha, BGIT_UNKNOWN)) goto invalid;
        } else if (!strcmp (s, "blob") || !strncmp (s, "commit ", 7) || !strncmp (s, "tag ", 4)) {
            int tag = *s == 't';
            bgit_change *ref = NULL;
            if (*s != 'b') {
                char name[4096];
                if (tag && snprintf (name, sizeof name, "refs/tags/%s", s+4) >= (int)sizeof name) goto invalid;
                ref = git_import_ref (&in, tag ? name : s+7, 1);
                if (!ref) goto invalid;
            }
            if (git_import_record (&in, ref, tag, &s)) goto invalid;
            continue;
        } else return git_fatal ("Unsupported command: %s", s);
        s = git_import_line (&in);
    }
    if (need_done) return git_fatal ("stream ends early");
    if (in.bad || ferror (stdin) || bgit_loose_settle () < 0) goto invalid;
    for (size_t i = 0; i < in.refs.n; i++) {
        bgit_change *ref = in.refs.all[i];
        if (!*ref->new_sha) return git_fatal ("ref deletion is not supported by fast-import");
        if (*ref->old_sha && strcmp (ref->old_sha, ref->new_sha) && !force &&
            bgit_is_ancestor (&ctx->odb, ref->old_sha, ref->new_sha) <= 0) {
            fprintf (stderr, "warning: Not updating %s (new tip %s does not contain %s)\n",
                     ref->name, ref->new_sha, ref->old_sha);
            return 1;
        }
    }
    bgit_lock lock;
    if (marks) {
        if (bgit_lock_acquire (&lock, marks)) return GIT_EXIT_FATAL;
        for (size_t i = 0; i < in.n; i++) {
            char line[80];
            int len = snprintf (line, sizeof line, ":%lu %s\n", in.marks[i].number, in.marks[i].id);
            if (bgit_lock_write (&lock, line, len)) { bgit_lock_rollback (&lock); return GIT_EXIT_FATAL; }
        }
    }
    int bad = in.refs.n && (bgit_changes_prepare (&in.refs) || bgit_changes_commit (&in.refs));
    bgit_changes_free (&in.refs);
    if (bad && marks) bgit_lock_rollback (&lock);
    if (bad) return 1;
    if (marks && bgit_lock_commit (&lock)) return GIT_EXIT_FATAL;
    return 0;
invalid:
    return git_fatal ("invalid fast-import stream");
}
