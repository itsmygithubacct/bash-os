/* SPDX-License-Identifier: MIT */
/* git-partial.h -- clones that leave objects at the far end: which remote keeps
 * them, and fetching what is missing when a command needs it. Included by git.c.
 *
 * --- LICENSE ---
 * MIT License -- same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_PARTIAL_H
#define BASH_OS_GIT_PARTIAL_H

/* Take SPEC, or say why not. *FILTER, when it holds one already, becomes both. */
static int
git_filter_take (const char **filter, const char *spec)
{
    struct bgit_filter read;
    char why[300];
    if (bgit_filter_read (spec, &read, why, sizeof why) < 0)
        return git_fatal ("%s", *why ? why : "invalid filter-spec");
    char *whole = NULL;
    if (*filter) {
        const char *before = *filter;
        const char *parts[2] = { before + (strncmp (before, "combine:", 8) ? 0 : 8),
                                 spec + (strncmp (spec, "combine:", 8) ? 0 : 8) };
        if (asprintf (&whole, "combine:%s+%s", parts[0], parts[1]) < 0) return git_fatal ("out of memory");
    } else if (!strncmp (spec, "blob:limit=", 11)) {
        if (asprintf (&whole, "blob:limit=%llu", read.size) < 0) return git_fatal ("out of memory");
    } else whole = savestring (spec);
    *filter = whole;
    return 0;
}

/* Is REMOTE one that keeps what is missing here? */
static int
git_is_promisor (const bgit_config *cfg, const char *remote)
{
    char key[4200];
    const char *named = bgit_config_get (cfg, "extensions.partialclone");
    if (named && !strcmp (named, remote)) return 1;
    snprintf (key, sizeof key, "remote.%s.partialclonefilter", remote);
    if (bgit_config_get (cfg, key)) return 1;
    snprintf (key, sizeof key, "remote.%s.promisor", remote);
    return bgit_config_bool (cfg, key, 0);
}

/* Write down that REMOTE keeps what FILTER leaves out. */
static int
git_promisor_note (git_context *ctx, const char *remote, const char *filter)
{
    char key[4200];
    snprintf (key, sizeof key, "remote.%s.promisor", remote);
    if (git_config_write (ctx, "core.repositoryformatversion", "1") < 0 ||
        git_config_write (ctx, key, "true") < 0)
        return GIT_EXIT_FATAL;
    snprintf (key, sizeof key, "remote.%s.partialclonefilter", remote);
    return git_config_write (ctx, key, filter) < 0 ? GIT_EXIT_FATAL : 0;
}

/* Have the connection leave out what FILTER says, where the far end can. */
static void
git_filter_ask (git_conn *conn, const char *filter)
{
    conn->io.filter = filter;
    if (!filter || conn->io.can_filter) return;
    fflush (stdout);
    fprintf (stderr, "warning: filtering not recognized by server, ignoring\n");
}

/* Keep a pack from a promisor, with NOTE in the file beside it. */
static int
git_store_promised (bgit_repo *repo, bgit_odb *odb, unsigned char *pack, size_t len, const char *note)
{
    git_pack_note = note;
    int rc = git_store_pack_into (repo, odb, pack, len, GIT_INDEX_PACK);
    git_pack_note = NULL;
    return rc < 0 ? git_fatal ("fetch-pack: invalid index-pack output") : 0;
}

/* The part of git_ask_promisors that a process of its own does: ask each promisor
   for what is still missing of the N ids. Returns 0 when all of it is here, and 2
   when there is no promisor. */
static int
git_promised_fetch (const char *common, const unsigned char (*ids)[20], size_t n)
{
    git_context sub;
    memset (&sub, 0, sizeof sub);
    if (bgit_repo_open (common, &sub.repo) < 0 || bgit_odb_open (&sub.repo, &sub.odb) < 0 ||
        bgit_config_load (&sub.cfg, &sub.repo, git_overrides, git_n_overrides) < 0)
        return -1;
    sub.odb.quiet = sub.open = 1;
    /* The address may be a path from the top of the files. */
    if (chdir (sub.repo.work_tree ? sub.repo.work_tree : common) < 0) return -1;
    char (*hex)[41] = malloc (n * sizeof *hex);
    const char **wants = malloc (n * sizeof *wants);
    if (!hex || !wants) return -1;
    const char *last = bgit_config_get (&sub.cfg, "extensions.partialclone");
    size_t left = n;
    int asked = 0;
    for (size_t i = 0; i <= sub.cfg.n && left; i++) {
        char remote[4096];
        if (i < sub.cfg.n) {
            /* "remote.NAME.promisor", or a filter for it. */
            const char *key = sub.cfg.entries[i].key, *dot = strrchr (key, '.');
            if (strncmp (key, "remote.", 7) || dot < key + 8 || (size_t) (dot - key) >= sizeof remote ||
                (strcmp (dot, ".promisor") && strcmp (dot, ".partialclonefilter")))
                continue;
            snprintf (remote, sizeof remote, "%.*s", (int) (dot - key - 7), key + 7);
            if (!git_is_promisor (&sub.cfg, remote) || (last && !strcmp (last, remote))) continue;
        } else if (last) snprintf (remote, sizeof remote, "%s", last);
        else break;
        const char *url = git_remote_url (&sub, remote), *program = NULL;
        if (!url || git_remote_program (&sub, remote, "uploadpack", NULL, &program)) continue;
        asked = 1;
        left = 0;
        for (size_t k = 0; k < n; k++) {
            bgit_sha_to_hex (ids[k], hex[left]);
            if (bgit_odb_has (&sub.odb, hex[left])) continue;
            wants[left] = hex[left];
            left++;
        }
        if (!left) break;
        git_conn conn;
        git_far_quiet = 1;
        if (git_far_end_open (&conn, &sub, url, program, 1) < 0) continue;
        conn.io.filter = "blob:none";    /* with a tree come the ones below it, no files */
        unsigned char *pack = NULL;
        size_t len = 0;
        int rc = bgit_proto_fetch (&conn.io, wants, left, NULL, 0, &pack, &len);
        if (rc < 0 && !conn.io.said) git_far_end_gone ();
        if (!rc && len) rc = git_store_promised (&sub.repo, &sub.odb, pack, len, "");
        free (pack);
        git_conn_close (&conn);
        for (size_t k = 0; !rc && k < left; k++) rc = !bgit_odb_has (&sub.odb, hex[k]);
        if (!rc) left = 0;
    }
    return !left ? 0 : asked ? -1 : 2;
}

/* The store needs these objects, which it does not have. A clone that cannot reach
   its far end cannot go on without them, so this does not come back then. */
static int
git_ask_promisors (bgit_odb *odb, const unsigned char (*ids)[20], size_t n)
{
    char held[16], hex[41];
    const char *lazy = bgit_env ("GIT_NO_LAZY_FETCH", held, sizeof held);
    if (!odb->common || (lazy && git_option_bool (lazy, strlen (lazy)) == 1)) return -1;
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) return -1;
    if (!pid) {
        bgit_lock_disown ();
        bgit_odb_still = 1;
        int none = open ("/dev/null", O_RDWR);
        if (none >= 0) {
            dup2 (none, 0);
            dup2 (none, 1);
            if (none > 2) close (none);
        }
        int rc = git_promised_fetch (odb->common, ids, n);
        fflush (stderr);
        _exit (rc < 0 ? 1 : rc);
    }
    int status = 0;
    while (waitpid (pid, &status, 0) < 0)
        if (errno != EINTR) { status = -1; break; }
    if (!status) return 0;
    bgit_odb_still = 1;
    if (WIFEXITED (status) && WEXITSTATUS (status) == 2) return -1;
    size_t k = 0;
    for (; k < n; k++) {
        bgit_sha_to_hex (ids[k], hex);
        if (!bgit_odb_has (odb, hex)) break;
    }
    if (k == n) return 0;
    git_fatal ("could not fetch %s from promisor remote", hex);
    fflush (stderr);
    bgit_lock_release_all ();
    _exit (GIT_EXIT_FATAL);
}

/* What a pack from a promisor is kept with: a line for each ref it was fetched for. */
struct git_promise {
    char *text;
    size_t len;
};

static void
git_promise_add (struct git_promise *promise, const char *id, const char *name)
{
    size_t more = strlen (id) + strlen (name) + 3;
    promise->text = xrealloc (promise->text, promise->len + more);
    promise->len += (size_t) snprintf (promise->text + promise->len, more, "%s %s\n", id, name);
}

/* ---- the server's side ---------------------------------------------------- */

/* Whether the settings let a client use the filter SPEC. Without a word on its
   kind it is uploadpackfilter.allow that counts. */
static int
git_filter_allowed (const bgit_config *cfg, const char *spec)
{
    static const char *const kinds[] = { "blob:none", "blob:limit", "tree", "sparse:oid", "object:type",
                                         "combine" };
    int all = bgit_config_bool (cfg, "uploadpackfilter.allow", 1);
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        size_t len = strlen (kinds[i]);
        char key[100];
        if (strncmp (spec, kinds[i], len) || !strchr ("=:", spec[len])) continue;
        snprintf (key, sizeof key, "uploadpackfilter.%s.allow", kinds[i]);
        if (!bgit_config_bool (cfg, key, all)) return 0;
        const char *deepest = i == 2 ? bgit_config_get (cfg, "uploadpackfilter.tree.maxdepth") : NULL;
        if (deepest && strtoul (spec + len + 1, NULL, 10) > strtoul (deepest, NULL, 10)) return 0;
        if (i < 5) return 1;
        char *copy = savestring (spec + len + 1), *left = copy;
        int fine = 1;
        while (left && fine) {
            char *part = strsep (&left, "+");
            fine = git_filter_allowed (cfg, part);
        }
        free (copy);
        return fine;
    }
    return all;
}

#endif /* BASH_OS_GIT_PARTIAL_H */
