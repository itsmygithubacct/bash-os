/* SPDX-License-Identifier: MIT */
/* Single-file SHA-1 commit graphs. See gitformat-commit-graph(5). */
static void
git_graph_number (unsigned char *out, uint32_t x)
{
    out[0] = x >> 24;
    out[1] = x >> 16;
    out[2] = x >> 8;
    out[3] = x;
}

static int
git_graph_compare (const void *a, const void *b)
{
    return memcmp (a, b, 40);
}

/* Index parents by their position in the sorted OID list. Compute both
   generations in parent-first order, without recursing on the C stack. */
static unsigned char *
git_graph_encode (git_context *ctx, char (*ids)[41], size_t n, size_t *size, int v2)
{
    if (!n || n > (INT_MAX - 1200)/60) return NULL;
    qsort (ids, n, sizeof *ids, git_graph_compare);
    bgit_idset index = {0};
    for (size_t i = 0; i < n; i++) {
        unsigned char raw[20];
        if (bgit_hex_to_sha (ids[i], raw) < 0 || bgit_idset_add (&index, raw, NULL) != (long) i) return NULL;
    }
    unsigned chunks = v2 ? 4 : 3;
    size_t head = 8 + 12*(chunks+1), list = head + 1024, data = list + n*20, gen = data + n*36;
    size_t end = gen + (v2 ? 4*n : 0);
    unsigned char *buf = calloc (1, end+20);
    size_t *stack = malloc (n * sizeof *stack);
    uint64_t *corrected = calloc (n, sizeof *corrected);
    if (!buf || !stack || !corrected) return NULL;
    memcpy (buf, "CGPH\001\001", 6);
    buf[6] = chunks;
    const size_t offsets[] = {head, list, data, gen, end};
    for (unsigned j = 0; j <= chunks; j++) {
        if (j < chunks) memcpy (buf+8+12*j, "OIDFOIDLCDATGDA2"+4*j, 4);
        git_graph_number (buf+16+12*j, offsets[j]);
    }
    memcpy (buf+list, index.ids, n*20);
    size_t at = 0;
    for (int b = 0; b < 256; b++) {
        while (at < n && index.ids[at][0] <= b) at++;
        git_graph_number (buf+head+4*b, at);
    }
    for (size_t start = 0; start < n; start++) {
        if (index.marks[start] == 2) continue;
        size_t depth = 1;
        stack[0] = start;
        while (depth) {
            size_t i = stack[depth-1];
            index.marks[i] = 1;
            const bgit_commit_facts *c = bgit_commit_get (&ctx->odb, index.ids[i]);
            if (!c || !c->has_tree || c->n_parents > 2 || c->date < 0 || c->date >= (1LL<<34)) return NULL;
            unsigned char *rec = buf+data+36*i;
            memcpy (rec, c->tree, 20);
            unsigned level = 1;
            uint64_t date = c->date;
            int wait = 0;
            for (int p = 0; p < 2; p++) {
                unsigned char *slot = rec+20+4*p;
                if (p >= c->n_parents) { git_graph_number (slot, 0x70000000); continue; }
                long j = bgit_idset_find (&index, c->parents[p]);
                if (j < 0 || index.marks[j] == 1) return NULL;
                if (!index.marks[j]) {
                    if (depth == n) return NULL;
                    stack[depth++] = j;
                    wait = 1;
                    break;
                }
                git_graph_number (slot, j);
                unsigned next = 1 + (bgit_be32 (buf, data+36*j+28) >> 2);
                if (level < next) level = next;
                if (date <= corrected[j]) date = corrected[j]+1;
            }
            if (wait) continue;
            corrected[i] = date;
            if (v2 && date - c->date > INT_MAX) return NULL;
            if (v2) git_graph_number (buf+gen+4*i, date-c->date);
            git_graph_number (rec+28, (level<<2) | ((uint64_t)c->date>>32));
            git_graph_number (rec+32, c->date);
            index.marks[i] = 2;
            depth--;
        }
    }
    bgit_idset_release (&index);
    free (stack);
    free (corrected);
    if (bgit_sha1 (buf, end, buf+end) < 0) return NULL;
    *size = end+20;
    return buf;
}

/* Rebuild the metadata from the listed objects, including the trailer. */
static int
git_graph_verify (git_context *ctx, const char *path)
{
    unsigned char *buf;
    size_t len;
    if (access (path, F_OK)) return errno == ENOENT ? 0 : 1;
    if (bgit_state_slurp (path, &buf, &len) < 0 || len < 1100 || memcmp (buf, "CGPH\001\001", 6) ||
        (buf[6] != 3 && buf[6] != 4)) return 1;
    size_t list = 8+12*(buf[6]+1)+1024;
    if (len < list+20) return 1;
    size_t n = bgit_be32 (buf, list-4);
    if (!n || n > (len-list-20)/56) return 1;
    char (*ids)[41] = malloc (n * sizeof *ids);
    if (!ids) return 1;
    for (size_t i = 0; i < n; i++) bgit_sha_to_hex (buf+list+20*i, ids[i]);
    size_t size;
    unsigned char *want = git_graph_encode (ctx, ids, n, &size, buf[6] == 4);
    return !want || size != len || memcmp (buf, want, size) != 0;
}

static int
git_cmd_commit_graph (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git commit-graph verify [--object-dir <dir>] [--shallow] [--[no-]progress]\n"
                        "   or: git commit-graph write [--object-dir <dir>] [--append] [--reachable | --stdin-packs | --stdin-commits]";
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    int verify = args && !strcmp (args->word->word, "verify");
    if (!args || (!verify && strcmp (args->word->word, "write"))) return git_usage (usage);
    const char *dir = ctx->odb.object_dirs[0], *v;
    int reachable = 0, input = 0;
    for (args = args->next; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--no-progress") || !strcmp (w, "--progress") ||
            (verify && !strcmp (w, "--shallow"))) continue;
        if ((v = git_option_value (&args, NULL, "--object-dir"))) dir = v;
        else if (!verify && !strcmp (w, "--reachable")) reachable = 1;
        else if (!verify && !strcmp (w, "--stdin-commits")) input = 1;
        else if (!verify && (!strcmp (w, "--no-changed-paths") || !strcmp (w, "--no-split"))) continue;
        else return git_usage (usage);
    }
    if (input && reachable) return git_fatal ("use at most one of --reachable, --stdin-commits, or --stdin-packs");
    char path[8192];
    if (snprintf (path, sizeof path, "%s/info/commit-graph", dir) >= (int) sizeof path) return GIT_EXIT_FATAL;
    if (verify) return git_graph_verify (ctx, path);
    const bgit_idset *ends = bgit_odb_ends (&ctx->odb);
    if (ends && ends->n) return 0;
    char (*roots)[41] = NULL;
    size_t count = 0, cap = 0;
    if (input) {
        char *line = NULL;
        size_t room = 0;
        while (getline (&line, &room, stdin) >= 0) {
            line[strcspn (line, "\n")] = 0;
            if (strlen (line) != 40 || !bgit_all_hex (line)) {
                fprintf (stderr, "error: unexpected non-hex object ID: %s\n", line);
                return 1;
            }
            if (!bgit_odb_has (&ctx->odb, line)) {
                fprintf (stderr, "error: invalid object: %s\n", line);
                return 1;
            }
            if (git_ids_add (&roots, &count, &cap, line) < 0) return GIT_EXIT_FATAL;
        }
        if (ferror (stdin)) return GIT_EXIT_FATAL;
    } else if (reachable) {
        bgit_ref *refs;
        size_t nr;
        if (bgit_refs_list (&ctx->repo, "refs/", &refs, &nr) < 0) return GIT_EXIT_FATAL;
        for (size_t i = 0; i < nr; i++) {
            char id[41];
            if (!bgit_peel_to_type (&ctx->odb, refs[i].sha, BGIT_COMMIT, id) &&
                git_ids_add (&roots, &count, &cap, id) < 0) return GIT_EXIT_FATAL;
        }
    } else {
        char (*all)[41];
        size_t nr;
        if (bgit_odb_list (&ctx->odb, &all, &nr) < 0) return GIT_EXIT_FATAL;
        for (size_t i = 0; i < nr; i++) {
            enum bgit_type type;
            if (bgit_odb_packed (&ctx->odb, all[i]) && !bgit_object_type (&ctx->odb, all[i], &type) &&
                type == BGIT_COMMIT && git_ids_add (&roots, &count, &cap, all[i]) < 0) return GIT_EXIT_FATAL;
        }
    }
    if (!count) return 0;
    if (count > INT_MAX/sizeof (char *)) return GIT_EXIT_FATAL;
    const char **tips = xmalloc (count * sizeof *tips);
    for (size_t i = 0; i < count; i++) tips[i] = roots[i];
    char (*ids)[41];
    size_t n, size;
    if (git_collect_commits (ctx, tips, count, NULL, 0, 0, -1, &ids, &n)) return GIT_EXIT_FATAL;
    const char *version = bgit_config_get (&ctx->cfg, "commitGraph.generationVersion");
    unsigned char *buf = git_graph_encode (ctx, ids, n, &size, !version || strcmp (version, "1"));
    if (!buf) return git_fatal ("cannot encode commit graph");
    bgit_lock lock;
    if (bgit_mkdir_parents (path) < 0 || bgit_lock_acquire (&lock, path) < 0) return GIT_EXIT_FATAL;
    if (fchmod (lock.fd, 0444 & ~bgit_umask ()) || bgit_lock_write (&lock, buf, size) < 0 ||
        bgit_lock_commit_part (&lock, BGIT_SYNC_GRAPH) < 0) {
        bgit_lock_rollback (&lock);
        return git_fatal ("cannot write commit graph");
    }
    return 0;
}
