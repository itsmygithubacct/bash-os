/* SPDX-License-Identifier: MIT */
/* Shared by the two directions of the Git pack protocol. */
struct git_pack_options {
    const char *directory;
    int stateless, advertise, strict;
    unsigned timeout;
};

static int
git_pack_usage (int receive, FILE *out)
{
    if (receive)
        fputs ("usage: git receive-pack <git-dir>\n\n"
               "    -q, --[no-]quiet      suppress progress messages\n", out);
    else
        fputs ("usage: git-upload-pack [--[no-]strict] [--timeout=<n>] [--stateless-rpc]\n"
               "                       [--advertise-refs] <directory>\n\n"
               "    --[no-]strict         require the Git directory itself\n"
               "    --[no-]timeout <n>    limit idle time in seconds\n", out);
    fputs ("    --[no-]stateless-rpc  answer one request\n"
           "    --[no-]advertise-refs, --http-backend-info-refs\n"
           "                          send only the opening advertisement\n\n", out);
    return GIT_EXIT_USAGE;
}

static int
git_pack_options (WORD_LIST *args, int receive, struct git_pack_options *o)
{
    static const char *const names[] = {
        "stateless-rpc", "advertise-refs", "http-backend-info-refs", "strict", "timeout", "quiet"
    };
    int end = 0;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (end || *w != '-' || !w[1]) {
            if (o->directory) {
                if (receive) fputs ("fatal: too many arguments\n\n", stderr);
                return git_pack_usage (receive, stderr);
            }
            o->directory = w;
            continue;
        }
        if (!strcmp (w, "--")) { end = 1; continue; }
        if (w[1] != '-') {
            w++;
            if (receive) w += strspn (w, "q");
            if (!*w) continue;
            if (*w == 'h') return git_pack_usage (receive, stdout);
            fprintf (stderr, "error: unknown switch `%c'\n", *w);
            return git_pack_usage (receive, stderr);
        }
        w += 2;
        int neg = !strncmp (w, "no-", 3), match = -1;
        const char *key = w + (neg ? 3 : 0);
        size_t n = strcspn (key, "=");
        for (int i = 0; n && i < 6; i++) {
            if ((receive && (i == 3 || i == 4)) || (!receive && i == 5) ||
                strncmp (names[i], key, n)) continue;
            if (match >= 0) {
                fprintf (stderr, "error: ambiguous option: %s (could be --%s or --%s)\n",
                         w, names[match], names[i]);
                return git_pack_usage (receive, stdout);
            }
            match = i;
        }
        if (match < 0) {
            fprintf (stderr, "error: unknown option `%s'\n", w);
            return git_pack_usage (receive, stderr);
        }
        if (key[n] && (neg || match != 4)) {
            fprintf (stderr, "error: option `%.*s' takes no value\n", (int) (key + n - w), w);
            return GIT_EXIT_USAGE;
        }
        if (!match) o->stateless = !neg;
        if (match == 1 || match == 2) o->advertise = !neg;
        if (match == 3) o->strict = !neg;
        if (match == 4) {
            const char *value = neg ? "0" : key[n] ? key + n + 1 :
                                args->next ? (args = args->next)->word->word : NULL;
            char *tail;
            errno = 0;
            long seconds = value ? strtol (value, &tail, 10) : 0;
            if (!value || !*value || *tail || errno || seconds > INT_MAX || seconds < INT_MIN) {
                fprintf (stderr, "error: option `timeout' %s\n",
                         value ? "expects a numerical value" : "requires a value");
                return GIT_EXIT_USAGE;
            }
            o->timeout = seconds > 0 ? (unsigned) seconds : 0;
        }
    }
    if (o->directory) return 0;
    if (receive) fputs ("fatal: you must specify a directory\n\n", stderr);
    return git_pack_usage (receive, stderr);
}
