/* SPDX-License-Identifier: MIT */
/* common/git/git-http-settings.h: what http.* says about one request.
 *
 * Every request, also each one that a server sends on to, gets what counts for
 * its own address and nothing else: a check that is switched off, a certificate
 * or a header that is for one server is not for the next. What cannot be done
 * here but would make the connection safer is an error, not passed over.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_HTTP_SETTINGS_H
#define BASH_OS_GIT_HTTP_SETTINGS_H

/* The words for curl, and whether one of them is for nobody else to see. */
struct git_http_words {
    char **at;
    size_t n;
    int secret;
    char *cookies;              /* the file cookies are taken from, or NULL */
    int save;                   /* and whether they are written back to it */
};

static void
git_http_word (struct git_http_words *words, const char *option, const char *value)
{
    words->at = xrealloc (words->at, (words->n + 2) * sizeof *words->at);
    words->at[words->n++] = savestring (option);
    if (value) words->at[words->n++] = savestring (value);
}

static void
git_http_words_clear (struct git_http_words *words)
{
    while (words->n) free (words->at[--words->n]);
    free (words->at);
    free (words->cookies);
    memset (words, 0, sizeof *words);
}

/* The same server by the same way? */
static int
git_url_same_server (const struct git_url_form *a, const struct git_url_form *b)
{
    return !strcmp (a->scheme, b->scheme) && !strcmp (a->host, b->host) &&
           !strcmp (a->port, b->port);
}

static int
git_http_same_server (const char *one, const char *two)
{
    /* What is wrong behind the host does not matter here. */
    struct git_url_form a, b;
    const char *behind = strstr (one, "://");
    char *start = substring (one, 0, behind ? (int) (behind + 3 + strcspn (behind + 3, "/?#") - one) : 0);
    int same = git_url_form_make (&a, start, 0) == 0;
    free (start);
    behind = strstr (two, "://");
    start = substring (two, 0, behind ? (int) (behind + 3 + strcspn (behind + 3, "/?#") - two) : 0);
    if (git_url_form_make (&b, start, 0) < 0) same = 0;
    free (start);
    same = same && git_url_same_server (&a, &b);
    git_url_form_clear (&a);
    git_url_form_clear (&b);
    return same;
}

/* What the environment says in NAME, else http.KEY for FORM. A copy, or NULL. */
static char *
git_http_value (git_context *ctx, const struct git_url_form *form, const char *key,
                const char *name)
{
    const char *said = name ? getenv (name) : NULL;
    if (said) return savestring (said);
    const bgit_config_entry *entry = git_url_setting (&ctx->cfg, "http", key, form);
    return entry ? savestring (entry->value ? entry->value : "") : NULL;
}

/* http.KEY for FORM as a yes or no: 1, 0, OTHERWISE, or -1 with a message. */
static int
git_http_truth (git_context *ctx, const struct git_url_form *form, const char *key, int otherwise)
{
    const bgit_config_entry *entry = git_url_setting (&ctx->cfg, "http", key, form);
    int is = !entry ? otherwise : entry->value ? git_credential_truth (entry->value) : 1;
    if (is < 0) git_fatal ("bad boolean config value '%s' for '%s'", entry->value, entry->key);
    return is;
}

/* A file that is named in http.KEY or in the variable NAME: OPTION for curl. */
static int
git_http_file (git_context *ctx, const struct git_url_form *form, const char *key,
               const char *name, const char *option, struct git_http_words *words)
{
    char *value = git_http_value (ctx, form, key, name), path[4096];
    int rc = 0;
    if (value && *value) {
        rc = git_config_shown (ctx, "path", key, value, path, sizeof path);
        if (!rc && !strcmp (option, "--cert")) {
            /* A colon would begin the password here. */
            char *made = xmalloc (2 * strlen (path) + 1), *to = made;
            for (const char *p = path; *p; *to++ = *p++) if (strchr (":\\", *p)) *to++ = '\\';
            *to = '\0';
            git_http_word (words, option, made);
            free (made);
        } else if (!rc) git_http_word (words, option, path);
    }
    free (value);
    return rc;
}

/* The headers of http.extraHeader. An empty one takes back those before it. Away
   from the server that was named, one that is for all addresses and tells who
   the user is stays out, as curl does it. */
static void
git_http_headers (git_context *ctx, const struct git_url_form *form, int elsewhere,
                  struct git_http_words *words)
{
    struct git_url_fit best = { 0, 0, 0 }, fit;
    const char *name;
    size_t start = words->n;
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const bgit_config_entry *entry = &ctx->cfg.entries[i];
        if (!git_url_setting_fits (entry, "http", form, &name, &fit) ||
            strcmp (name, "extraheader") || !git_url_fits_no_worse (&fit, &best)) continue;
        best = fit;
        if (!entry->value || !*entry->value) {
            while (words->n > start) free (words->at[--words->n]);
            continue;
        }
        if (elsewhere && !fit.host && (!strncasecmp (entry->value, "Authorization:", 14) ||
                                       !strncasecmp (entry->value, "Cookie:", 7))) continue;
        if (*entry->value == '@') {
            /* curl would send the lines of a file of that name. */
            fflush (stdout);
            fprintf (stderr, "warning: http.extraHeader '%s' is no header and is left out\n", entry->value);
            continue;
        }
        git_http_word (words, "-H", entry->value);
    }
    if (words->n > start) words->secret = 1;
}

/* Take USER:PASSWORD out of the address of a proxy, and ask for the password
   where only the name is given. */
static int
git_http_proxy (git_context *ctx, const char *proxy, struct git_credential *login,
                struct git_http_words *words)
{
    char *whole = NULL;
    struct git_credential is;
    if (!*proxy) {
        git_http_word (words, "--proxy", "");
        return 0;
    }
    if (asprintf (&whole, "%s%s", strstr (proxy, "://") ? "" : "http://", proxy) < 0) return -1;
    git_http_word (words, "--proxy", git_url_shown (whole));
    if (git_credential_split (&is, git_url_shown (whole), 1, NULL) == 0) {
        struct git_credential named;
        int bad = git_credential_split (&named, whole, 1, NULL);
        free (is.path);
        is.path = NULL;
        is.username = named.username;
        is.password = named.password;
        named.username = named.password = NULL;
        git_credential_clear (&named);
        /* What was asked for is kept for the next request. */
        if (!bad && (!login->host || strcmp (login->host, is.host) ||
                     (is.username && (!login->username || strcmp (login->username, is.username))))) {
            git_credential_clear (login);
            *login = is;
            memset (&is, 0, sizeof is);
        }
    }
    git_credential_clear (&is);
    free (whole);
    if (!login->username || !login->wanted) return 0;
    if (!login->password && git_credential_fill (ctx, login) < 0) return -1;
    char *both = NULL;
    if (asprintf (&both, "%s:%s", login->username, login->password) < 0) return -1;
    git_http_word (words, "--proxy-user", both);
    free (both);
    words->secret = 1;
    return 0;
}

/* The proxy of a remote with the address URL, or NULL. */
static const char *
git_http_remote_proxy (git_context *ctx, const char *url)
{
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const bgit_config_entry *entry = &ctx->cfg.entries[i];
        size_t len = strlen (entry->key);
        if (strncmp (entry->key, "remote.", 7) || len < 12 ||
            strcmp (entry->key + len - 4, ".url") || !entry->value || strcmp (entry->value, url))
            continue;
        char *key = NULL;
        if (asprintf (&key, "%.*sproxy", (int) len - 3, entry->key) < 0) return NULL;
        const char *proxy = bgit_config_get (&ctx->cfg, key);
        free (key);
        if (proxy) return proxy;
    }
    return NULL;
}

/* What only makes a connection safer when it is done. */
static int
git_http_cannot (git_context *ctx, const struct git_url_form *form)
{
    static const char *const names[][2] = { { "pinnedpubkey", NULL },
                                            { "sslcipherlist", "GIT_SSL_CIPHER_LIST" } };
    for (size_t i = 0; i < 2; i++) {
        char *value = git_http_value (ctx, form, names[i][0], names[i][1]);
        int set = value && *value;
        free (value);
        if (set) return git_fatal ("http.%s is not supported here", names[i][0]);
    }
    return 0;
}

/* The words for a request to ADDRESS; NAMED is the one the user gave, whose
   remote may have a proxy, and PROXY gets the login of a proxy. 0, or -1 with a
   message. */
static int
git_http_settings (git_context *ctx, const char *address, const char *named,
                   struct git_credential *proxy, struct git_http_words *words)
{
    struct git_url_form form;
    int rc = -1, elsewhere = !git_http_same_server (address, named);
    char *value = NULL;
    git_http_words_clear (words);
    /* One that cannot be compared has the settings for all addresses. */
    git_url_form_make (&form, address, 0);
    int https = !strncasecmp (address, "https:", 6);
    int check = git_http_truth (ctx, &form, "sslverify", 1);
    if (check < 0 || (https && git_http_cannot (ctx, &form))) goto done;
    if (!check || getenv ("GIT_SSL_NO_VERIFY")) git_http_word (words, "--insecure", NULL);
    if (https) {
        if (git_http_file (ctx, &form, "sslcainfo", "GIT_SSL_CAINFO", "--cacert", words) < 0 ||
            git_http_file (ctx, &form, "sslcapath", "GIT_SSL_CAPATH", "--capath", words) < 0)
            goto done;
        size_t before = words->n;
        if (git_http_file (ctx, &form, "sslcert", "GIT_SSL_CERT", "--cert", words) < 0 ||
            (words->n > before &&
             git_http_file (ctx, &form, "sslkey", "GIT_SSL_KEY", "--key", words) < 0)) goto done;
        if ((value = git_http_value (ctx, &form, "sslversion", "GIT_SSL_VERSION")) && *value) {
            static const char *const known[] = { "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3" };
            size_t i = 0;
            while (i < 5 && strcmp (known[i], value)) i++;
            if (i < 5) {
                char option[16];
                snprintf (option, sizeof option, "--%s", value);
                git_http_word (words, option, NULL);
            } else {
                fflush (stdout);
                fprintf (stderr, "warning: unsupported ssl version %s: using default\n", value);
            }
        }
        free (value);
        value = NULL;
    }
    const char *from = git_http_remote_proxy (ctx, named);
    value = from ? savestring (from) : git_http_value (ctx, &form, "proxy", NULL);
    if (value && git_http_proxy (ctx, value, proxy, words) < 0) goto done;
    free (value);
    value = git_http_value (ctx, &form, "proxyauthmethod", "GIT_HTTP_PROXY_AUTHMETHOD");
    if (value && *value && strcmp (value, "anyauth") && strcmp (value, "basic")) {
        fflush (stdout);
        fprintf (stderr, "warning: unsupported proxy authentication method %s: using basic\n", value);
    }
    free (value);
    value = git_http_value (ctx, &form, "useragent", "GIT_HTTP_USER_AGENT");
    char agent[64];
    snprintf (agent, sizeof agent, "git/%s", GIT_VERSION_STRING + strlen ("git version "));
    git_http_word (words, "-A", value ? value : agent);
    free (value);
    value = git_http_value (ctx, &form, "lowspeedlimit", "GIT_HTTP_LOW_SPEED_LIMIT");
    char *span = git_http_value (ctx, &form, "lowspeedtime", "GIT_HTTP_LOW_SPEED_TIME");
    if (value && span && atol (value) > 0 && atol (span) > 0) {
        git_http_word (words, "--speed-limit", value);
        git_http_word (words, "--speed-time", span);
    }
    free (span);
    free (value);
    value = NULL;
    /* An empty name is for cookies that are only kept as long as this runs. */
    int save = git_http_truth (ctx, &form, "savecookies", 0);
    if (save < 0) goto done;
    char *file = git_http_value (ctx, &form, "cookiefile", NULL);
    struct git_http_words named_file = { NULL, 0, 0, NULL, 0 };
    if (file && !strcmp (file, "-")) {
        fflush (stdout);
        fprintf (stderr, "warning: http.cookieFile set to '-' is passed over\n");
        free (file);
        file = NULL;
    }
    if (file && *file &&
        git_http_file (ctx, &form, "cookiefile", NULL, "--cookie", &named_file) < 0) {
        free (file);
        goto done;
    }
    if (file) words->cookies = savestring (named_file.n ? named_file.at[1] : "");
    words->save = save && file && *file;
    free (file);
    git_http_words_clear (&named_file);
    git_http_headers (ctx, &form, elsewhere, words);
    rc = 0;
done:
    free (value);
    git_url_form_clear (&form);
    return rc;
}

#endif
