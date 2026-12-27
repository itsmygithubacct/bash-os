/* SPDX-License-Identifier: MIT */
/* Private transfer files, HTTP acquisition, and APT keyring selection.
   Included by apt.c in the bos_run_apart child. */
#ifndef BASHOS_APT_ACQUIRE_H
#define BASHOS_APT_ACQUIRE_H

extern int curl_builtin (WORD_LIST *);

static char *scratch;
static pid_t scratch_owner;
static unsigned serial;
static int refreshing;

static char *
work_file (const char *suffix)
{
    if (!scratch) {
        const char *dir = refreshing ? ac_dir ("Dir::State::lists") : "/tmp/";
        scratch = mkdtemp (dp_text ("%sapt-fetch.XXXXXX", dir));
        if (!scratch)
            fail ("Cannot create a private APT transfer directory");
        scratch_owner = getpid ();
    }
    return dp_text ("%s/%ld-%u%s", scratch, (long) getpid (), ++serial, suffix);
}

static void
discard_transfers (void)
{
    if (scratch && getpid () == scratch_owner) {
        DIR *dir = opendir (scratch);
        struct dirent *entry;
        while (dir && (entry = readdir (dir)))
            if (entry->d_name[0] != '.')
                unlinkat (dirfd (dir), entry->d_name, 0);
        if (dir)
            closedir (dir);
        rmdir (scratch);
        scratch = NULL;
    }
}

static int
network_uri (const char *uri)
{
    return !strncmp (uri, "https://", 8) || !strncmp (uri, "http://", 7);
}

static int
run_transfer (struct ac_words words)
{
    int fds[2], status;
    if (pipe2 (fds, O_CLOEXEC))
        fail ("Cannot open transfer status pipe");
    fflush (stdout);
    pid_t child = fork ();
    if (!child) {
        close (fds[0]);
        if (dup2 (fds[1], STDOUT_FILENO) < 0)
            _exit (1);
        close (fds[1]);
        WORD_LIST *list = NULL;
        for (size_t i = words.count; i; i--)
            list = make_word_list (make_word (words.at[i - 1]), list);
        int rc = curl_builtin (list);
        fflush (stdout);
        _exit (rc);
    }
    close (fds[1]);
    /* curl writes only the final three-digit status to this pipe. */
    char code[8] = { 0 };
    ssize_t n = read (fds[0], code, sizeof code - 1);
    close (fds[0]);
    if (child < 0 || waitpid (child, &status, 0) < 0 || n != 3)
        return 0;
    if (status && strcmp (code, "404"))
        return 0;
    return atoi (code);
}

/* The only protocol changes allowed are HTTP to HTTPS. Do not inherit a
   curlrc, enable URL expansion, or allow an insecure TLS connection. */
static const char *
transfer (const char *uri, const char *suffix, const char *previous, uint64_t limit)
{
    if (!network_uri (uri))
        return local_path (uri);
    int tls = uri[4] == 's';
    const char *method = tls ? "https" : "http";
    const char *host = uri + (tls ? 8 : 7);
    const char *authority = strndup (host, strcspn (host, "/"));
    if (!*authority || strchr (authority, '@') || strpbrk (uri, "\r\n\t "))
        fail ("Invalid repository URL");
    char *target = work_file (suffix);
    int retries = ac_number ("Acquire::Retries", 3);
    if (retries < 0 || retries > 100)
        fail ("Invalid Acquire::Retries value");
    const char *proxy = ac_find (dp_text ("Acquire::%s::Proxy::%.*s", method,
                                        (int) strcspn (authority, ":"), authority),
                                 ac_find (dp_text ("Acquire::%s::Proxy", method), NULL));
    int timeout = ac_number (dp_text ("Acquire::%s::Timeout", method), 120);
    int resume = 0;
    for (int attempt = 0; attempt <= retries; attempt++) {
        struct ac_words w = { 0 };
#define ARG(x) ac_push (&w, (x))
        ARG ("-q"); ARG ("--globoff"); ARG ("--silent"); ARG ("--fail");
        ARG ("--proto"); ARG ("=http,https");
        ARG ("--proto-redir"); ARG (tls ? "=https" : "=http,https");
        if (ac_bool (dp_text ("Acquire::%s::AllowRedirect", method), 1))
            ARG ("--location");
        ARG ("--max-redirs"); ARG ("10");
        ARG ("--max-time"); ARG (dp_text ("%d", timeout > 0 ? timeout : 120));
        ARG ("--max-filesize"); ARG (dp_text ("%llu", (unsigned long long) limit));
        if (proxy) {
            ARG ("--proxy"); ARG (!strcasecmp (proxy, "DIRECT") ? "" : proxy);
        }
        const char *ca = ac_find ("Acquire::https::CaInfo", NULL);
        if (ca) {
            ARG ("--cacert"); ARG (ca);
        }
        if (previous && !access (previous, R_OK)) {
            ARG ("--time-cond"); ARG (previous);
        } else if (resume) {
            ARG ("--continue-at"); ARG ("-");
        }
        ARG ("--remote-time"); ARG ("--output"); ARG (target);
        ARG ("--write-out"); ARG ("%{http_code}"); ARG ("--url"); ARG (uri);
#undef ARG
        int code = run_transfer (w);
        if (code == 304 && previous && !access (previous, R_OK))
            return previous;
        if (code == 404)
            return NULL;
        struct stat st;
        if ((code == 200 || code == 206) && !stat (target, &st) && S_ISREG (st.st_mode)
            && (uint64_t) st.st_size <= limit)
            return target;
        if (resume)
            unlink (target);
        resume = !resume && !previous && !stat (target, &st) && st.st_size > 0
            && (uint64_t) st.st_size < limit;
    }
    fail (dp_text ("Failed to fetch %s", uri));
}

/* /usr/share/keyrings is not a global trust store. Distribution and
   third-party keyrings there apply only to sources naming them. */
static struct ac_words
keyrings (const struct al_source *s)
{
    struct ac_words keys = { 0 };
    if (s->signed_by && !strncmp (s->signed_by, "-----BEGIN PGP PUBLIC KEY BLOCK-----", 36)) {
        char *path = work_file (".asc");
        FILE *out = fopen (path, "wx");
        if (!out)
            fail ("Cannot stage embedded signing key");
        char *lines = strdup (s->signed_by), *line;
        while ((line = strsep (&lines, "\n"))) {
            line += strspn (line, " \t");
            fprintf (out, "%s\n", !strcmp (line, ".") ? "" : line);
        }
        if (ferror (out) || fclose (out))
            fail ("Cannot write embedded signing key");
        ac_push (&keys, path);
    } else if (s->signed_by) {
        char *copy = strdup (s->signed_by), *path;
        while ((path = strsep (&copy, ", \t\r\n"))) {
            if (!*path)
                continue;
            if (*path != '/' || access (path, R_OK))
                fail ("Unsupported or unreadable Signed-By keyring");
            ac_push_new (&keys, path);
        }
    } else {
        char *folder = ac_dir ("Dir::Etc::trustedparts");
        DIR *dir = opendir (folder);
        struct dirent *entry;
        while (dir && (entry = readdir (dir))) {
            const char *name = entry->d_name, *dot = strrchr (name, '.');
            if (*name == '.' || !dot || (strcmp (dot, ".asc") && strcmp (dot, ".gpg"))
                || name[strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")])
                continue;
            ac_push (&keys, dp_text ("%s%s", folder, name));
        }
        if (dir)
            closedir (dir);
    }
    if (!keys.count || keys.count > 256)
        fail ("No usable repository signing keyrings");
    return keys;
}

#endif
