/* SPDX-License-Identifier: MIT */
/* common/git/git-url-match.h: settings that are for some addresses only.
 *
 * `http.<address>.<name>` and `credential.<address>.<name>` count for what lies
 * below that address. Both are brought into one form first, so that spelling
 * makes no difference, and then compared part by part: the scheme, the host
 * (a * is any one part of its name), the port, the path up to a slash, and the
 * name where the setting has one. An address that is none is for nothing.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_URL_MATCH_H
#define BASH_OS_GIT_URL_MATCH_H

struct git_url_form {
    char *scheme, *user, *host, *port, *path;    /* user NULL: none is given */
};

/* How well a setting fits, the greater the better, in this order. */
struct git_url_fit {
    size_t host, path;
    int user;
};

static void
git_url_form_clear (struct git_url_form *form)
{
    free (form->scheme);
    free (form->user);
    free (form->host);
    free (form->port);
    free (form->path);
    memset (form, 0, sizeof *form);
}

/* The N bytes at FROM with %XX only where it has to be, or NULL. */
static char *
git_url_plain (const char *from, size_t n)
{
    char *made = xmalloc (3 * n + 1), *to = made;
    for (size_t i = 0; i < n; i++) {
        unsigned byte = (unsigned char) from[i];
        int coded = byte == '%';
        if (coded) {
            if (n - i < 3 || !isxdigit ((unsigned char) from[i + 1]) ||
                !isxdigit ((unsigned char) from[i + 2])) {
                free (made);
                return NULL;
            }
            sscanf ((char[]) { from[i + 1], from[i + 2], 0 }, "%x", &byte);
            i += 2;
        }
        int plain = byte < 0x80 && (isalnum ((int) byte) || strchr ("-._~", (int) byte)) && byte;
        if (plain || (!coded && byte > ' ' && byte < 0x7f && !strchr ("\"<>\\^`{|}", (int) byte)))
            *to++ = (char) byte;
        else to += sprintf (to, "%%%02X", byte);
    }
    *to = '\0';
    return made;
}

/* Take the . and .. out of PATH, which begins with a slash. -1: it leads out. */
static int
git_url_undot (char *path)
{
    char *to = path, *p = path;
    while (*p) {
        size_t len = 1 + strcspn (p + 1, "/");
        int more = p[len] == '/';
        if (len == 2 && p[1] == '.') {
            if (!more) *to++ = '/';
        } else if (len == 3 && p[1] == '.' && p[2] == '.') {
            if (to == path) return -1;
            while (*--to != '/') ;
            if (!more) *to++ = '/';
        } else {
            memmove (to, p, len);
            to += len;
        }
        p += len;
    }
    *to = '\0';
    return 0;
}

/* Bring URL into its form; STAR: a host may have a * in it. 0, or -1. */
static int
git_url_form_make (struct git_url_form *form, const char *url, int star)
{
    memset (form, 0, sizeof *form);
    size_t n = 0;
    while (isalnum ((unsigned char) url[n]) || (n && url[n] && strchr ("+.-", url[n]))) n++;
    if (!isalpha ((unsigned char) *url) || strncmp (url + n, "://", 3)) return -1;
    form->scheme = substring (url, 0, (int) n);
    for (char *p = form->scheme; *p; p++) *p = (char) tolower ((unsigned char) *p);
    const char *from = url + n + 3, *end = from + strcspn (from, "/?#");
    const char *at = memchr (from, '@', (size_t) (end - from));
    if (at) {
        const char *colon = memchr (from, ':', (size_t) (at - from));
        if (!(form->user = git_url_plain (from, (size_t) ((colon ? colon : at) - from)))) goto bad;
        from = at + 1;
    }
    const char *stop = end;
    if (*from == '[') stop = memchr (from, ']', (size_t) (end - from));
    else if ((stop = memchr (from, ':', (size_t) (end - from))) == NULL) stop = end;
    if (!stop) goto bad;
    if (*from == '[') stop++;
    if (stop == from && strcmp (form->scheme, "file")) goto bad;
    form->host = substring (from, 0, (int) (stop - from));
    for (char *p = form->host; *p; p++) {
        *p = (char) tolower ((unsigned char) *p);
        if (!isalnum ((unsigned char) *p) && !strchr (*from == '[' ? "[:]." : "-._", *p) &&
            !(star && *p == '*')) goto bad;
    }
    long port = 0;
    if (stop < end) {
        if (*stop++ != ':') goto bad;
        for (; stop < end; stop++) {
            if (!isdigit ((unsigned char) *stop) || port > 65535) goto bad;
            port = port * 10 + (*stop - '0');
        }
        if (port > 65535 || (!port && end[-1] != ':')) goto bad;
    }
    if (port == (!strcmp (form->scheme, "http") ? 80 : !strcmp (form->scheme, "https") ? 443 : 0))
        port = 0;
    char number[16] = "";
    if (port) snprintf (number, sizeof number, "%ld", port);
    form->port = savestring (number);
    /* What is behind the path belongs to it here, but has no . and .. */
    size_t len = strcspn (end, "?#");
    char *path = git_url_plain (end, len), *rest = git_url_plain (end + len, strlen (end + len));
    if (path && rest && git_url_undot (path) == 0) {
        form->path = xmalloc (strlen (path) + strlen (rest) + 2);
        sprintf (form->path, "%s%s%s", *path ? "" : "/", path, rest);
    }
    free (path);
    free (rest);
    if (form->path) return 0;
bad:
    git_url_form_clear (form);
    return -1;
}

/* Whether what is set for WANT counts for URL, and how well it FITS. */
static int
git_url_fits (const struct git_url_form *want, const struct git_url_form *url,
              struct git_url_fit *fit)
{
    /* An address that is none has no settings of its own. */
    if (!url->scheme) return 0;
    if (strcmp (want->scheme, url->scheme) || strcmp (want->port, url->port) ||
        (want->user && (!url->user || strcmp (want->user, url->user)))) return 0;
    const char *w = want->host, *h = url->host;
    while (*w || *h) {
        size_t a = strcspn (w, "."), b = strcspn (h, ".");
        if (!(a == 1 && *w == '*' && *h) && (a != b || strncmp (w, h, a))) return 0;
        w += a + (w[a] == '.');
        h += b + (h[b] == '.');
    }
    size_t n = strlen (want->path);
    if (n && want->path[n - 1] == '/') n--;
    if (strncmp (want->path, url->path, n) || (url->path[n] && url->path[n] != '/')) return 0;
    fit->host = strlen (want->host);
    fit->path = n + 1;
    fit->user = want->user != NULL;
    return 1;
}

/* Whether ENTRY is a setting of SECTION that counts for URL. NAME gets its name
   behind the last dot. */
static int
git_url_setting_fits (const bgit_config_entry *entry, const char *section,
                      const struct git_url_form *url, const char **name,
                      struct git_url_fit *fit)
{
    size_t n = strlen (section);
    const char *key = entry->key, *last = strrchr (key, '.');
    memset (fit, 0, sizeof *fit);
    if (strncmp (key, section, n) || key[n] != '.') return 0;
    *name = last + 1;
    if (last == key + n) return 1;
    struct git_url_form want;
    char *pattern = substring (key, (int) n + 1, (int) (last - key));
    int fits = git_url_form_make (&want, pattern, 1) == 0 && git_url_fits (&want, url, fit);
    git_url_form_clear (&want);
    free (pattern);
    return fits;
}

/* Whether what fits as NEW does takes the place of what fitted as OLD: where
   both do as well, the later one counts. */
static int
git_url_fits_no_worse (const struct git_url_fit *new, const struct git_url_fit *old)
{
    if (new->host != old->host) return new->host > old->host;
    if (new->path != old->path) return new->path > old->path;
    return new->user >= old->user;
}

/* The setting SECTION.NAME that counts for URL, or NULL. */
static const bgit_config_entry *
git_url_setting (const bgit_config *cfg, const char *section, const char *name,
                 const struct git_url_form *url)
{
    const bgit_config_entry *found = NULL;
    struct git_url_fit best = { 0, 0, 0 }, fit;
    const char *is;
    for (size_t i = 0; i < cfg->n; i++)
        if (git_url_setting_fits (&cfg->entries[i], section, url, &is, &fit) &&
            !strcmp (is, name) && git_url_fits_no_worse (&fit, &best)) {
            found = &cfg->entries[i];
            best = fit;
        }
    return found;
}

#endif
