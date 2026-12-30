/* SPDX-License-Identifier: MIT */
/* common/git/git-credential.h: the name and password for an http address.
 *
 * They come from the address, from the helpers of credential.helper, or from
 * whoever is asked (git-credential-ask.h). This file has the settings and the
 * helper `store`: a file with one address to a line, %XX for the bytes an
 * address cannot hold. What a far end accepted is written there and what it
 * refused is taken out. Which entry is for which address decides who gets a
 * password, so all is compared after decoding, and nothing is ever cut.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_CREDENTIAL_H
#define BASH_OS_GIT_CREDENTIAL_H

struct git_credential {
    char *protocol, *host, *path, *username, *password;
    char *expiry, *refresh;     /* what a helper says of the password */
    char *asked;                /* the far end's WWW-Authenticate, as lines */
    char **helpers;             /* once the settings were looked up */
    size_t n_helpers;
    int ready, with_path;
    int raw_prompt, allow_cr, not_asking;
    int wanted;                 /* the far end asked for a name and password */
    int quit;                   /* a helper wants no further attempt */
    int settled;                /* the helpers know how it went */
    int by_user;                /* the user typed it into a command */
};

static void
git_credential_clear (struct git_credential *cred)
{
    while (cred->n_helpers) free (cred->helpers[--cred->n_helpers]);
    free (cred->helpers);
    free (cred->expiry);
    free (cred->refresh);
    free (cred->asked);
    free (cred->protocol);
    free (cred->host);
    free (cred->path);
    free (cred->username);
    free (cred->password);
    memset (cred, 0, sizeof *cred);
}

static char *
git_credential_decode (const char *from, size_t n)
{
    char *made = xmalloc (n + 1), *to = made;
    for (size_t i = 0; i < n; ) {
        unsigned byte = 0;
        if (from[i] == '%' && i + 2 < n && isxdigit ((unsigned char) from[i + 1]) &&
            isxdigit ((unsigned char) from[i + 2]) &&
            sscanf ((char[]) { from[i + 1], from[i + 2], 0 }, "%x", &byte) == 1 && byte) {
            *to++ = (char) byte;
            i += 3;
        } else *to++ = from[i++];
    }
    *to = '\0';
    return made;
}

/* Take URL apart. WHOLE is for an address to go to, where the host is behind
   the last @ in front of the path, as for what makes the connection; in a line
   of the store it is behind the first. Returns 0, -1 where it is no address,
   or with a newline in a part the name of that part in BAD and -1. */
static int
git_credential_split (struct git_credential *cred, const char *url, int whole,
                      const char **bad)
{
    memset (cred, 0, sizeof *cred);
    const char *from = strstr (url, "://");
    if (!from || from == url) return -1;
    cred->protocol = git_credential_decode (url, (size_t) (from - url));
    from += 3;
    size_t len = strcspn (from, "/?#");
    const char *at = memchr (from, '@', len), *colon;
    for (const char *p = from; whole && p < from + len; p++) if (*p == '@') at = p;
    const char *host = at ? at + 1 : from;
    if (at) {
        colon = memchr (from, ':', (size_t) (at - from));
        cred->username = git_credential_decode (from, (size_t) ((colon ? colon : at) - from));
        if (colon) cred->password = git_credential_decode (colon + 1, (size_t) (at - colon - 1));
    }
    cred->host = git_credential_decode (host, (size_t) (from + len - host));
    const char *path = from + len;
    while (*path == '/') path++;
    if (*path) {
        cred->path = git_credential_decode (path, strlen (path));
        for (size_t n = strlen (cred->path); n > 1 && cred->path[n - 1] == '/'; )
            cred->path[--n] = '\0';
    }
    const char *const parts[] = { cred->username, cred->password, cred->protocol,
                                  cred->host, cred->path };
    static const char *const names[] = { "username", "password", "protocol", "host", "path" };
    for (size_t i = 0; i < 5; i++)
        if (parts[i] && strchr (parts[i], '\n')) {
            if (bad) *bad = names[i];
            return -1;
        }
    return 0;
}

/* Whether KEPT is for what WANT asks. What WANT does not say is any. */
static int
git_credential_fits (const struct git_credential *want, const struct git_credential *kept,
                     int password)
{
    const char *const a[] = { want->protocol, want->host, want->path, want->username,
                              password ? want->password : NULL };
    const char *const b[] = { kept->protocol, kept->host, kept->path, kept->username,
                              kept->password };
    for (size_t i = 0; i < 5; i++)
        if (a[i] && (!b[i] || strcmp (a[i], b[i]))) return 0;
    return 1;
}

static void
git_credential_encode (struct git_text *out, const char *text, const char *plain)
{
    for (; *text; text++) {
        unsigned char c = (unsigned char) *text;
        char piece[4];
        if ((c < 0x80 && isalnum (c)) || strchr ("-_.~", c) || strchr (plain, c))
            snprintf (piece, sizeof piece, "%c", c);
        else snprintf (piece, sizeof piece, "%%%02x", c);
        git_text_put (out, piece);
    }
}

/* Whether the settings credential.PATTERN.* are for CRED: a host may be given
   without the scheme, and a path stands for what is below it. A whole address is
   compared as for http.* (git-url-match.h). */
static int
git_credential_setting_fits (const char *pattern, const struct git_credential *cred,
                             const char *path)
{
    struct git_credential for_what;
    size_t n = strlen (pattern) + 8;
    char *made = xmalloc (n);
    struct git_url_form want, url;
    if (strstr (pattern, "://") && git_url_form_make (&want, pattern, 1) == 0) {
        struct git_text whole = { NULL, 0, 0 };
        struct git_url_fit how;
        const char *host = cred->host;
        int is = 0;
        git_text_printf (&whole, "%s://", cred->protocol);
        if (cred->username) {
            git_credential_encode (&whole, cred->username, "");
            git_text_printf (&whole, "@");
        }
        git_text_printf (&whole, "%s/", host);
        if (path) git_credential_encode (&whole, path, "/!*'();:@&=+$,[]");
        /* A host with other bytes would be read as something else here. */
        if (!host[strspn (host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._:[]")] &&
            git_url_form_make (&url, whole.s, 0) == 0) {
            is = git_url_fits (&want, &url, &how);
            git_url_form_clear (&url);
        }
        git_url_form_clear (&want);
        free (whole.s);
        free (made);
        return is;
    }
    int bare = !strstr (pattern, "://");
    snprintf (made, n, "%s%s", bare ? "any://" : "", pattern);
    int fits = git_credential_split (&for_what, made, 0, NULL) == 0;
    free (made);
    if (fits && !bare) fits = !strcasecmp (for_what.protocol, cred->protocol);
    if (fits && *for_what.host)
        fits = !strcasecmp (for_what.host, cred->host);
    if (fits && for_what.username)
        fits = cred->username && !strcmp (for_what.username, cred->username);
    if (fits && for_what.path) {
        size_t len = strlen (for_what.path);
        fits = path && !strncmp (for_what.path, path, len) && (!path[len] || path[len] == '/');
    }
    git_credential_clear (&for_what);
    return fits;
}

/* The value of the setting NAME in ENTRY, when it is one for CRED. */
static const char *
git_credential_setting (const bgit_config_entry *entry, const char *name,
                        const struct git_credential *cred, const char *path)
{
    const char *key = entry->key;
    size_t len = strlen (key), n = strlen (name);
    if (strncmp (key, "credential.", 11) || len < 11 + n || strcmp (key + len - n, name))
        return NULL;
    if (len > 11 + n) {
        if (key[len - n - 1] != '.') return NULL;
        char *pattern = xmalloc (len);
        snprintf (pattern, len, "%.*s", (int) (len - n - 12), key + 11);
        int fits = git_credential_setting_fits (pattern, cred, path);
        free (pattern);
        if (!fits) return NULL;
    }
    return entry->value ? entry->value : "";
}

/* A yes or no: 1, 0, or -1 for anything else. */
static int
git_credential_truth (const char *value)
{
    static const char *const yes[] = { "true", "yes", "on" }, *const no[] = { "false", "no", "off", "" };
    for (size_t i = 0; i < 3; i++) if (!strcasecmp (value, yes[i])) return 1;
    for (size_t i = 0; i < 4; i++) if (!strcasecmp (value, no[i])) return 0;
    char *end;
    long number = strtol (value, &end, 10);
    return *end ? -1 : number != 0;
}

/* Take from the settings what is for CRED: the helpers, the name to ask for,
   and whether the path counts, which it does for other than http anyway. */
static void
git_credential_settle (git_context *ctx, struct git_credential *cred)
{
    if (cred->ready) return;
    cred->ready = 1;
    char *path = cred->path;
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const bgit_config_entry *entry = &ctx->cfg.entries[i];
        const char *value = git_credential_setting (entry, "username", cred, path);
        if (value && !cred->username) cred->username = savestring (value);
        static const char *const names[] = { "usehttppath", "sanitizeprompt",
                                             "protectprotocol", "interactive" };
        for (int k = 0; k < 4; k++) {
            if (!(value = git_credential_setting (entry, names[k], cred, path))) continue;
            int is = entry->value ? git_credential_truth (value) : 1;
            if (k == 0) cred->with_path = is > 0;
            else if (k == 1) cred->raw_prompt = is == 0;
            else if (k == 2) cred->allow_cr = is == 0;
            else cred->not_asking = is == 0 || !strcasecmp (value, "never");
        }
        value = git_credential_setting (entry, "helper", cred, path);
        if (!value) continue;
        if (!*value)
            /* An empty one takes back those before it. */
            while (cred->n_helpers) free (cred->helpers[--cred->n_helpers]);
        else {
            cred->helpers = xrealloc (cred->helpers, (cred->n_helpers + 1) * sizeof *cred->helpers);
            cred->helpers[cred->n_helpers++] = savestring (value);
        }
    }
    if (strncasecmp (cred->protocol, "http", 4)) cred->with_path = 1;
    if (!cred->with_path) {
        free (cred->path);
        cred->path = NULL;
    }
}

/* What a `store` or `cache` is told beside what to do. */
struct git_credential_options {
    char *file, *socket;
    long timeout;
};

/* The words of `store` or `cache` behind its name: options, and at most one
   other word, given back in OP. Returns 0, or -1 for what is not known. */
static int
git_credential_options (char *const *words, size_t n, int cache,
                        struct git_credential_options *opts, const char **op)
{
    static const char *const names[] = { "--file", "--socket", "--timeout" };
    memset (opts, 0, sizeof *opts);
    opts->timeout = 900;
    for (size_t i = 0; i < n; i++) {
        char *value = NULL;
        if (*words[i] != '-') {
            if (!op || *op) return -1;
            *op = words[i];
            continue;
        }
        int k;
        for (k = cache ? 1 : 0; k < (cache ? 3 : 1); k++) {
            size_t len = strlen (names[k]);
            if (strncmp (words[i], names[k], len)) continue;
            if (words[i][len] == '=') value = words[i] + len + 1;
            else if (!words[i][len] && i + 1 < n) value = words[++i];
            break;
        }
        if (!value) return -1;
        if (k == 0) opts->file = value;
        else if (k == 1) opts->socket = value;
        else {
            char *end;
            opts->timeout = strtol (value, &end, 10);
            if (!*value || *end) return -1;
        }
    }
    return 0;
}

/* The files of a `store`, NULL behind the last. */
static char **
git_credential_files (const struct git_credential_options *opts)
{
    char **files = xmalloc (3 * sizeof *files);
    size_t n = 0;
    if (opts->file) files[n++] = savestring (opts->file);
    else {
        /* What getenv gives holds until it is asked again. */
        const char *home = getenv ("HOME");
        char *made, *other = NULL;
        if (home && asprintf (&made, "%s/.git-credentials", home) > 0) files[n++] = made;
        if (home && asprintf (&made, "%s/.config/git/credentials", home) > 0) other = made;
        const char *base = getenv ("XDG_CONFIG_HOME");
        if (base && *base && asprintf (&made, "%s/git/credentials", base) > 0) {
            free (other);
            other = made;
        }
        if (other) files[n++] = other;
    }
    files[n] = NULL;
    return files;
}

/* Look for CRED in FILE and complete it from the first line that fits. */
static int
git_credential_look (const char *file, struct git_credential *cred)
{
    FILE *in = fopen (file, "r");
    if (!in) return 0;
    char *line = NULL;
    size_t room = 0;
    ssize_t len;
    int found = 0;
    while (!found && (len = bgit_getline (&line, &room, in)) >= 0) {
        if (len && line[len - 1] == '\n') line[len - 1] = '\0';
        struct git_credential kept;
        if (git_credential_split (&kept, line, 0, NULL) == 0 && kept.username &&
            kept.password && git_credential_fits (cred, &kept, 0)) {
            free (cred->username);
            free (cred->password);
            cred->username = kept.username;
            cred->password = kept.password;
            kept.username = kept.password = NULL;
            found = 1;
        }
        git_credential_clear (&kept);
    }
    free (line);
    fclose (in);
    return found;
}

/* Write FILE anew without the lines CRED is for: with ADD, CRED takes their
   place at the top, and otherwise only a line with the same password goes. */
static void
git_credential_write (const char *file, const struct git_credential *cred, int add)
{
    struct git_text out = { NULL, 0, 0 };
    git_text_put (&out, "");
    if (add) {
        git_credential_encode (&out, cred->protocol, "");
        git_text_put (&out, "://");
        git_credential_encode (&out, cred->username, "");
        git_text_put (&out, ":");
        git_credential_encode (&out, cred->password, "");
        git_text_put (&out, "@");
        git_credential_encode (&out, cred->host ? cred->host : "", "");
        if (cred->path) {
            git_text_put (&out, "/");
            git_credential_encode (&out, cred->path, "!*'();:@&=+$,/?#[]");
        }
        git_text_put (&out, "\n");
    }
    char *real = realpath (file, NULL);
    if (!real) real = savestring (file);
    bgit_lock lock;
    if (bgit_lock_try (&lock, real, 1000) < 0) {
        int why = errno;
        fflush (stdout);
        if (why == EEXIST)
            fprintf (stderr, "fatal: unable to get credential storage lock in 1000 ms: %s\n",
                     strerror (why));
        else fprintf (stderr, "fatal: unable to write credential store: %s\n", strerror (why));
        free (real);
        free (out.s);
        return;
    }
    /* Nobody else is to read it, whatever it was before. */
    int bad = fchmod (lock.fd, 0600) < 0 ? errno : 0;
    struct git_text old = { NULL, 0, 0 };
    git_text_put (&old, "");
    FILE *in = fopen (real, "r");
    if (!in && errno != ENOENT) bad = errno;
    char *line = NULL;
    size_t room = 0;
    ssize_t len;
    while (in && !bad && (len = bgit_getline (&line, &room, in)) >= 0) {
        if (len && line[len - 1] == '\n') line[len - 1] = '\0';
        git_text_put (&old, line);
        git_text_put (&old, "\n");
        struct git_credential kept;
        if (git_credential_split (&kept, line, 0, NULL) < 0 || !kept.username ||
            !kept.password || !git_credential_fits (cred, &kept, !add)) {
            git_text_put (&out, line);
            git_text_put (&out, "\n");
        }
        git_credential_clear (&kept);
    }
    if (in && !bad && ferror (in)) bad = EIO;
    if (in) fclose (in);
    free (line);
    struct stat st;
    int same = !bad && !strcmp (old.s, out.s) && stat (real, &st) == 0 &&
               (st.st_mode & 07777) == 0600;
    if (!bad && !same && bgit_lock_write (&lock, out.s, strlen (out.s)) < 0) bad = errno ? errno : EIO;
    if (bad || same) bgit_lock_rollback (&lock);
    else if (bgit_lock_commit (&lock) < 0) bad = errno ? errno : EIO;
    if (bad) {
        fflush (stdout);
        fprintf (stderr, "fatal: unable to write credential store: %s\n", strerror (bad));
    }
    free (real);
    free (old.s);
    free (out.s);
}

/* The helper `store`, told to do OP for CRED. */
static void
git_credential_store (const struct git_credential_options *opts, const char *op,
                      struct git_credential *cred)
{
    char **files = git_credential_files (opts);
    const char *into = NULL;
    int found = 0;
    /* An entry that names nothing is for every line there is. It comes from a
       caller that had nothing to say, and takes nothing away. */
    int named = cred->protocol || cred->host || cred->path || cred->username;
    for (size_t i = 0; files[i]; i++) {
        if (!strcmp (op, "get")) {
            if (!found) found = git_credential_look (files[i], cred);
        } else if (access (files[i], F_OK) == 0) {
            if (!strcmp (op, "erase")) {
                if (named) git_credential_write (files[i], cred, 0);
            } else if (!into) into = files[i];
        }
    }
    /* What is new goes into the first file that exists. */
    if (!strcmp (op, "store") && files[0] && cred->protocol && (cred->host || cred->path) &&
        cred->username && cred->password)
        git_credential_write (into ? into : files[0], cred, 1);
    for (size_t i = 0; files[i]; i++) free (files[i]);
    free (files);
}

#endif
