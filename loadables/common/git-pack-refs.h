/* git-pack-refs.h: git pack-refs.

   Written for bash-os from observed behaviour and the manual. MIT. */

struct git_pack_refs {
    git_context *ctx;
    const char **with, **without;
    int n_with, n_without;
};

static int
git_pack_refs_choose (void *data, const char *name)
{
    const struct git_pack_refs *what = data;
    int fits = 0;
    for (int i = 0; i < what->n_with && !fits; i++) fits = !fnmatch (what->with[i], name, 0);
    for (int i = 0; i < what->n_without && fits; i++)
        fits = fnmatch (what->without[i], name, 0) != 0;
    return fits;
}

static int
git_pack_refs_peel (void *data, const char *sha, char out[41])
{
    const struct git_pack_refs *what = data;
    char at[41];
    memcpy (at, sha, 41);
    for (;;) {
        enum bgit_type type;
        unsigned char *text = NULL;
        size_t len = 0;
        if (!bgit_odb_has (&what->ctx->odb, at) ||
            bgit_odb_read (&what->ctx->odb, at, &type, &text, &len) < 0) return -1;
        if (type != BGIT_TAG) { free (text); break; }
        int ok = len > 48 && !memcmp (text, "object ", 7) && text[47] == '\n';
        if (ok) memcpy (at, text + 7, 40);
        free (text);
        if (!ok) return -1;
    }
    if (strcmp (at, sha)) memcpy (out, at, 41);
    return 0;
}

/* --auto: the more there are packed, the more loose ones are waited for. */
static size_t
git_pack_refs_least (void *data, const char *packed)
{
    struct stat st;
    size_t least = 0;
    (void) data;
    if (stat (packed, &st) == 0)
        for (off_t size = st.st_size / 100; size > 1; size >>= 1) least += 5;
    return least < 16 ? 16 : least;
}

static int
git_cmd_pack_refs (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git pack-refs [--all] [--no-prune] [--auto] [--include <pattern>]... "
                        "[--exclude <pattern>]...";
    int words = git_words (args), all = 0, few = 0;
    const char *with[words + 1], *without[words + 1];
    struct git_pack_refs what = { ctx, with, without, 0, 0 };
    struct bgit_refs_packing how = { &what, git_pack_refs_choose, git_pack_refs_peel, NULL, 1 };
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--all")) all = 1;
        else if (!strcmp (w, "--no-all")) all = 0;
        else if (!strcmp (w, "--prune")) how.prune = 1;
        else if (!strcmp (w, "--no-prune")) how.prune = 0;
        else if (!strcmp (w, "--auto")) few = 1;
        else if (!strcmp (w, "--no-auto")) few = 0;
        else if (!strncmp (w, "--include=", 10)) with[what.n_with++] = w + 10;
        else if (!strncmp (w, "--exclude=", 10)) without[what.n_without++] = w + 10;
        else if (!strcmp (w, "--no-include")) what.n_with = 0;
        else if (!strcmp (w, "--no-exclude")) what.n_without = 0;
        else if ((!strcmp (w, "--include") || !strcmp (w, "--exclude")) && args->next) {
            args = args->next;
            if (w[2] == 'i') with[what.n_with++] = args->word->word;
            else without[what.n_without++] = args->word->word;
        } else return git_usage (usage);
    }
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (all) with[what.n_with++] = "*";
    else if (!what.n_with) with[what.n_with++] = "refs/tags/*";
    if (few) how.least = git_pack_refs_least;
    return bgit_refs_pack (&ctx->repo, &how) < 0 ? GIT_EXIT_FATAL : 0;
}
