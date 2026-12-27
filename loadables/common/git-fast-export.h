/* SPDX-License-Identifier: MIT */
/* Marks are shared by blobs and commits, in stream order. Each tip supplies
   a source ref which follows its history back to the next named tip. */
struct git_export {
    git_context *ctx;
    bgit_idset marks;
    struct git_import previous;
    unsigned long high;
    int full, original, nodata, progress;
};

static unsigned long
git_export_number (const struct git_export *e, size_t i)
{
    return i < e->previous.n ? e->previous.marks[i].number : e->high + 1 + i - e->previous.n;
}

static unsigned long
git_export_mark (struct git_export *e, const char *id)
{
    unsigned char raw[20];
    if (bgit_hex_to_sha (id, raw)) return 0;
    long i = bgit_idset_find (&e->marks, raw);
    return i < 0 ? 0 : git_export_number (e, i);
}

static int
git_export_header (struct git_export *e, const char *id)
{
    unsigned char raw[20];
    if (bgit_hex_to_sha (id, raw) || bgit_idset_add (&e->marks, raw, NULL) < 0) return -1;
    if (e->marks.n - e->previous.n > ULONG_MAX - e->high) return -1;
    printf ("mark :%lu\n", git_export_number (e, e->marks.n-1));
    if (e->original) printf ("original-oid %s\n", id);
    return 0;
}

static void
git_export_end (struct git_export *e)
{
    putchar ('\n');
    size_t emitted = e->marks.n - e->previous.n;
    if (e->progress && !(emitted % e->progress)) printf ("progress %zu objects\n", emitted);
}

static int
git_export_changed (bgit_index_entry *old, size_t n, bgit_index_entry *entry)
{
    bgit_index_entry *was = git_index_lookup (old, n, entry->path);
    return !was || was->mode != entry->mode || memcmp (was->sha, entry->sha, 20);
}

static int
git_export_one (struct git_export *e, const char *id, const char *ref)
{
    struct git_commit c;
    git_context *ctx = e->ctx;
    if (git_commit_read (ctx, id, &c) || c.cut) return -1;
    bgit_index_entry *old = NULL, *now = NULL;
    size_t no = 0, nn = 0;
    char tree[41], hex[41], shown[16384];
    if (bgit_read_tree (&ctx->odb, c.tree, &now, &nn)) return -1;
    if (!e->full && c.n_parents && git_export_mark (e, c.parents[0]) &&
        (bgit_commit_tree (&ctx->odb, c.parents[0], tree) || bgit_read_tree (&ctx->odb, tree, &old, &no))) return -1;
    for (size_t i = 0; !e->nodata && i < nn; i++) {
        if (now[i].mode == 0160000 || !git_export_changed (old, no, now+i) ||
            bgit_idset_find (&e->marks, now[i].sha) >= 0) continue;
        bgit_sha_to_hex (now[i].sha, hex);
        enum bgit_type type;
        unsigned char *data;
        size_t len;
        if (bgit_odb_read (&ctx->odb, hex, &type, &data, &len) || type != BGIT_BLOB) return -1;
        puts ("blob");
        if (git_export_header (e, hex)) return -1;
        printf ("data %zu\n", len);
        fwrite (data, 1, len, stdout);
        free (data);
        git_export_end (e);
    }
    if (!c.n_parents) printf ("reset %s\n", ref);
    printf ("commit %s\n", ref);
    if (git_export_header (e, id)) return -1;
    printf ("author %s <%s> %s\ncommitter %s <%s> %s\ndata %zu\n%s",
            c.author_name, c.author_email, c.author_date, c.committer_name, c.committer_email,
            c.committer_date, strlen (c.message), c.message);
    int first = 1;
    for (int i = 0; i < c.n_parents; i++) {
        unsigned long mark = git_export_mark (e, c.parents[i]);
        if (mark) { printf ("%s :%lu\n", first ? "from" : "merge", mark); first = 0; }
    }
    if (e->full) puts ("deleteall");
    for (size_t i = 0; i < no; i++)
        if (!git_index_lookup (now, nn, old[i].path))
            printf ("D %s\n", bgit_quote_path_sp (old[i].path, shown, sizeof shown));
    for (size_t i = 0; i < nn; i++) {
        if (!git_export_changed (old, no, now+i)) continue;
        bgit_sha_to_hex (now[i].sha, hex);
        printf ("M %06o ", now[i].mode);
        if (e->nodata || now[i].mode == 0160000) fputs (hex, stdout);
        else printf (":%lu", git_export_mark (e, hex));
        printf (" %s\n", bgit_quote_path_sp (now[i].path, shown, sizeof shown));
    }
    git_export_end (e);
    git_commit_release (&c);
    bgit_index_free_entries (old, no);
    bgit_index_free_entries (now, nn);
    return ferror (stdout) ? -1 : 0;
}

static int
git_export_tag (struct git_export *e, bgit_ref *r, unsigned long mark)
{
    enum bgit_type type;
    unsigned char *data;
    size_t len;
    if (bgit_odb_read (&e->ctx->odb, r->sha, &type, &data, &len) || type != BGIT_TAG) return -1;
    char *s = xrealloc (data, len+1);
    s[len] = 0;
    char *body = strstr (s, "\n\n");
    if (!body || strncmp (r->name, "refs/tags/", 10)) return -1;
    *body = 0;
    body += 2;
    if (strstr (body, "-----BEGIN PGP SIGNATURE-----")) return -1;
    printf ("tag %s\nfrom :%lu\n", r->name+10, mark);
    if (e->original) printf ("original-oid %s\n", r->sha);
    char *tagger = strstr (s, "\ntagger ");
    if (tagger) puts (tagger+1);
    printf ("data %zu\n%s\n", strlen (body), body);
    free (s);
    return 0;
}

/* The marks file follows object hash order, unlike the stream. Measured
   with successive exports of fixed histories: the first four bytes select
   a slot, collisions go to the next slot, and resizing preserves scan order.
   Blob marks occupy slots too, though only commits are written to disk. */
static void
git_export_slot (const struct git_export *e, size_t *slots, size_t count, size_t i)
{
    uint32_t key;
    memcpy (&key, e->marks.ids[i], sizeof key);
    size_t at = key % count;
    while (slots[at]) if (++at == count) at = 0;
    slots[at] = i + 1;
}

static int
git_export_save (struct git_export *e, const char *path)
{
    size_t count = 1500;
    size_t *slots = calloc (count, sizeof *slots);
    if (!slots) return GIT_EXIT_FATAL;
    for (size_t i = 0; i < e->marks.n; i++) {
        if (i >= count * 2 / 3) {
            size_t next = count + count * 3 / 2;
            size_t *larger = calloc (next, sizeof *larger);
            if (!larger) return GIT_EXIT_FATAL;
            for (size_t j = 0; j < count; j++)
                if (slots[j]) git_export_slot (e, larger, next, slots[j]-1);
            free (slots);
            slots = larger;
            count = next;
        }
        git_export_slot (e, slots, count, i);
    }
    bgit_lock lock;
    if (bgit_lock_acquire (&lock, path)) return GIT_EXIT_FATAL;
    for (size_t j = 0; j < count; j++) {
        if (!slots[j]) continue;
        size_t i = slots[j]-1;
        if (bgit_odb_type (&e->ctx->odb, e->marks.ids[i]) != BGIT_COMMIT) continue;
        char hex[41], line[80];
        bgit_sha_to_hex (e->marks.ids[i], hex);
        int len = snprintf (line, sizeof line, ":%lu %s\n", git_export_number (e, i), hex);
        if (bgit_lock_write (&lock, line, len)) {
            bgit_lock_rollback (&lock);
            return GIT_EXIT_FATAL;
        }
    }
    free (slots);
    return bgit_lock_commit (&lock) ? GIT_EXIT_FATAL : 0;
}

static int
git_cmd_fast_export (git_context *ctx, WORD_LIST *args)
{
    struct git_export e = { .ctx = ctx };
    int all = 0, done = 0, optional = 0;
    const char *read_marks = NULL;
    const char *range = NULL, *stop = NULL, *v, *marks = NULL;
    const char *usage = "git fast-export [<rev-list-opts>]";
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--all")) all = 1;
        else if (!strcmp (w, "--branches")) all = 2;
        else if (!strcmp (w, "--tags")) all = 3;
        else if (!strcmp (w, "--full-tree")) e.full = 1;
        else if (!strcmp (w, "--no-data")) e.nodata = 1;
        else if (!strcmp (w, "--show-original-ids")) e.original = 1;
        else if (!strcmp (w, "--use-done-feature")) done = 1;
        else if ((v = git_option_value (&args, NULL, "--progress"))) e.progress = atoi (v);
        else if ((v = git_option_value (&args, NULL, "--export-marks"))) marks = v;
        else if ((v = git_option_value (&args, NULL, "--import-marks"))) read_marks = v;
        else if ((v = git_option_value (&args, NULL, "--import-marks-if-exists"))) { read_marks = v; optional = 1; }
        else if (*w == '-' || range) return git_usage (usage);
        else range = w;
    }
    if (!!all == !!range) return git_usage (usage);
    bgit_ref single = {0}, *refs = &single;
    size_t nr = 1;
    if (all) {
        const char *prefix = all == 2 ? "refs/heads/" : all == 3 ? "refs/tags/" : "refs/";
        if (bgit_refs_list (&ctx->repo, prefix, &refs, &nr)) return GIT_EXIT_FATAL;
    } else {
        const char *name = git_plumbing_range (range, &stop);
        if (git_resolve (ctx, name, single.sha, &single.name)) return git_fatal_ambiguous (range);
        if (!single.name) single.name = savestring (name);
        if (!strcmp (single.name, "HEAD")) {
            char *target = NULL;
            if (!bgit_symref_read (&ctx->repo, "HEAD", &target)) single.name = target;
        }
    }
    if (done) puts ("feature done");
    if (!nr) { if (done) puts ("done"); return 0; }
    if (nr > INT_MAX/sizeof (bgit_ref)) return GIT_EXIT_FATAL;
    const char **tips = xmalloc (nr * sizeof *tips);
    char (*peeled)[41] = xmalloc (nr * sizeof *peeled);
    for (size_t i = 0; i < nr; i++) {
        if (bgit_peel_to_type (&ctx->odb, refs[i].sha, BGIT_COMMIT, peeled[i])) return GIT_EXIT_FATAL;
        tips[i] = peeled[i];
    }
    size_t n;
    char (*ids)[41];
    e.previous.ctx = ctx;
    if (read_marks && git_import_marks (&e.previous, read_marks, optional, 1)) return GIT_EXIT_FATAL;
    const char **stops = xmalloc ((e.previous.n+1)*sizeof *stops);
    for (size_t i = 0; i < e.previous.n; i++) {
        unsigned char raw[20];
        stops[i] = e.previous.marks[i].id;
        e.high = e.previous.marks[i].number;
        if (bgit_hex_to_sha (stops[i], raw) || bgit_idset_add (&e.marks, raw, NULL) != (long)i)
            return git_fatal ("duplicate commit in marks file");
    }
    stops[e.previous.n] = stop;
    if (git_collect_commits (ctx, tips, nr, stops, e.previous.n + !!stop, 0, -1, &ids, &n))
        return GIT_EXIT_FATAL;
    /* git_topo_order starts with a stack. The first tip in date order
       supplies the source for a shared ancestor and is emitted last. */
    for (size_t i = 0; i < n/2; i++) {
        char swap[41];
        memcpy (swap, ids[i], 41);
        memcpy (ids[i], ids[n-1-i], 41);
        memcpy (ids[n-1-i], swap, 41);
    }
    if (git_topo_order (ctx, ids, n)) return GIT_EXIT_FATAL;
    bgit_idset order = {0};
    const char **sources = calloc (n+1, sizeof *sources);
    if (!sources) return GIT_EXIT_FATAL;
    unsigned char raw[20];
    for (size_t i = 0; i < n; i++) {
        if (bgit_hex_to_sha (ids[i], raw) || bgit_idset_add (&order, raw, NULL) != (long)i) return GIT_EXIT_FATAL;
    }
    for (size_t i = 0; i < nr; i++) {
        bgit_hex_to_sha (tips[i], raw);
        long j = bgit_idset_find (&order, raw);
        if (j >= 0 && !sources[j]) sources[j] = refs[i].name;
    }
    for (size_t i = 0; i < n; i++) {
        const bgit_commit_facts *c = bgit_commit_get (&ctx->odb, order.ids[i]);
        if (!c || !sources[i]) return GIT_EXIT_FATAL;
        for (int p = 0; p < c->n_parents; p++) {
            long j = bgit_idset_find (&order, c->parents[p]);
            if (j >= 0 && !sources[j]) sources[j] = sources[i];
        }
    }
    for (size_t i = n; i-- > 0;)
        if (git_export_one (&e, ids[i], sources[i])) return git_fatal ("cannot export commit %s", ids[i]);
    /* Finish lightweight refs before emitting annotated tags. */
    for (size_t i = nr; i-- > 0;) {
        if (strcmp (refs[i].sha, tips[i])) continue;
        bgit_hex_to_sha (tips[i], raw);
        long j = bgit_idset_find (&order, raw);
        unsigned long mark = git_export_mark (&e, tips[i]);
        if (mark && (j < 0 || sources[j] != refs[i].name))
            printf ("reset %s\nfrom :%lu\n\n", refs[i].name, mark);
    }
    for (size_t i = nr; i-- > 0;) {
        if (!strcmp (refs[i].sha, tips[i])) continue;
        unsigned long mark = git_export_mark (&e, tips[i]);
        if (mark && git_export_tag (&e, refs+i, mark)) return git_fatal ("cannot export tag %s", refs[i].name);
    }
    if (done) puts ("done");
    if (fflush (stdout) || ferror (stdout)) return GIT_EXIT_FATAL;
    return marks ? git_export_save (&e, marks) : 0;
}
