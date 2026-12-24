/* SPDX-License-Identifier: MIT */
/* _git/ignore.c — .gitignore matching. See ignore.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "loadables.h"

#include "config.h"
#include "ignore.h"
#include "repo.h"

#define WILD "*?[\\"

/* Does C fit the bracket expression that begins behind P's '['? *END is left
   behind its ']'. Bytes, whatever the locale is. Returns -1 for one that is not
   closed or names a class there is none of: such a pattern fits nothing. */
static int
bgit_wild_class (const char *p, unsigned char c, int icase, const char **end)
{
    static const struct { const char *name; int (*is) (int); } classes[] = {
        { "alnum", isalnum }, { "alpha", isalpha }, { "blank", isblank },
        { "cntrl", iscntrl }, { "digit", isdigit }, { "graph", isgraph },
        { "lower", islower }, { "print", isprint }, { "punct", ispunct },
        { "space", isspace }, { "upper", isupper }, { "xdigit", isxdigit } };
    int negate = *p == '!' || *p == '^', fits = 0;
    int from = -1;                      /* what a range may begin with */
    if (icase && c >= 'A' && c <= 'Z') c += 32;
    unsigned char other = icase && c >= 'a' && c <= 'z' ? (unsigned char) (c - 32) : c;
    const char *first = p += negate;
    for (; *p != ']' || p == first; p++) {
        if (!*p) return -1;
        if (*p == '-' && from >= 0 && p[1] && p[1] != ']') {
            p++;
            if (*p == '\\' && !*++p) return -1;
            unsigned char to = (unsigned char) *p;
            fits |= (c >= from && c <= to) || (other >= from && other <= to);
            from = -1;
            continue;
        }
        if (*p == '[' && p[1] == ':') {
            const char *close = strchr (p + 2, ']');
            if (!close) return -1;
            if (close > p + 2 && close[-1] == ':') {
                size_t len = (size_t) (close - p - 3), k = 0;
                while (k < 12 && (strlen (classes[k].name) != len ||
                                  strncmp (classes[k].name, p + 2, len))) k++;
                if (k == 12) return -1;
                fits |= c < 128 && (classes[k].is (c) || classes[k].is (other));
                p = close;
                from = -1;
                continue;
            }
        }
        if (*p == '\\' && !*++p) return -1;
        from = (unsigned char) *p;
        fits |= c == from;
    }
    *end = p + 1;
    return fits != negate;
}

/* A path against a pattern. With PATHS '*', '?' and brackets stop at a '/',
   and "**" between slashes or at an end stands for any folders; without it a
   '*' takes slashes too. The latest star of each kind is all there is to go
   back to: what an earlier one could give, the later one can take. */
static int
bgit_wild_at (const char *pattern, const char *s, int paths, int icase)
{
    const char *p = pattern, *star = NULL, *star_at = NULL, *deep = NULL, *deep_at = NULL;
    for (;;) {
        if (*p == '*') {
            int whole = p == pattern || p[-1] == '/', many = p[1] == '*';
            while (*p == '*') p++;
            const char *rest = p + (p[0] == '\\' && p[1] == '/');
            if (paths && many && whole && (!*p || *rest == '/')) {
                if (!*p) return 1;
                if (rest > p) {                 /* "**\/": one at least */
                    if (!(s = strchr (s, '/'))) return 0;
                    s++;
                }
                deep = p = rest + 1;
                deep_at = s;
                star = NULL;
            } else {
                if (!*p && !paths) return 1;
                star = p;
                star_at = s;
            }
            continue;
        }
        if (!*p && !*s) return 1;
        const char *next = p + 1;
        int fits = 0;
        if (*p && *s) {
            if (*p == '?') fits = !paths || *s != '/';
            else if (*p == '[') {
                fits = bgit_wild_class (p + 1, (unsigned char) *s, icase, &next);
                if (fits < 0) return 0;
                if (paths && *s == '/') fits = 0;
            } else {
                const char *c = p + (*p == '\\');
                fits = *c == *s || (icase && *c && tolower ((unsigned char) *c) ==
                                                   tolower ((unsigned char) *s));
                next = c + (*c != '\0');
            }
        }
        if (fits) {
            p = next;
            s++;
        } else if (star && *star_at && !(paths && *star_at == '/')) {
            p = star;
            s = ++star_at;
        } else if (deep && (deep_at = strchr (deep_at, '/'))) {
            p = deep;
            s = ++deep_at;
            star = NULL;
        } else return 0;
    }
}

int
bgit_wild (const char *pattern, const char *path)
{
    return bgit_wild_at (pattern, path, 1, 0);
}

int
bgit_wild_rule (const char *pattern, const char *path, int icase)
{
    size_t plain = strcspn (pattern, WILD);
    if (icase ? strncasecmp (pattern, path, plain) : strncmp (pattern, path, plain)) return 0;
    return bgit_wild_at (pattern + plain, path + plain, 1, icase);
}

int
bgit_glob (const char *pattern, const char *name, int icase)
{
    if (*pattern == '*' && !pattern[1 + strcspn (pattern + 1, WILD)]) {     /* "*.o" */
        size_t have = strlen (name), need = strlen (pattern + 1);
        return have >= need && !(icase ? strcasecmp (name + have - need, pattern + 1)
                                       : strcmp (name + have - need, pattern + 1));
    }
    return bgit_wild_at (pattern, name, 0, icase);
}

static int
bgit_ignore_push (bgit_ignore *ignore, const char *line, const char *source,
                  long number, const char *base, int rank)
{
    char pattern[4096];
    snprintf (pattern, sizeof pattern, "%s", line);
    /* Blanks at the end do not count unless escaped; a tab does. */
    char *blanks = NULL;
    for (char *c = pattern; *c; c++) {
        if (*c == ' ') { if (!blanks) blanks = c; continue; }
        blanks = NULL;
        if (*c == '\\' && !*++c) break;
    }
    if (blanks) *blanks = '\0';
    /* Keep the line as written: check-ignore -v reports it, slash and all. */
    char raw[4096];
    snprintf (raw, sizeof raw, "%s", pattern);
    int negated = 0, directory_only = 0, anchored = 0;
    char *p = pattern;
    if (*p == '!') { negated = 1; p++; }
    size_t len = strlen (p);
    if (len && p[len - 1] == '/') { directory_only = 1; p[--len] = '\0'; }
    if (!len) return 0;
    if (*p == '/') { anchored = 1; p++; len--; }
    else if (strchr (p, '/')) anchored = 1;
    if (!len) return 0;

    if (ignore->n == ignore->cap) {
        size_t next = ignore->cap ? ignore->cap * 2 : 32;
        bgit_ignore_rule *grown = realloc (ignore->rules, next * sizeof *grown);
        if (!grown) return -1;
        ignore->rules = grown;
        ignore->cap = next;
    }
    bgit_ignore_rule *rule = &ignore->rules[ignore->n];
    memset (rule, 0, sizeof *rule);
    rule->pattern = strdup (p);
    rule->text = strdup (raw);
    rule->source = strdup (source);
    rule->base = strdup (base);
    rule->base_len = strlen (base);
    rule->plain = strcspn (p, WILD);
    rule->line = number;
    rule->rank = rank;
    rule->negated = negated;
    rule->directory_only = directory_only;
    rule->anchored = anchored;
    if (!rule->pattern || !rule->text || !rule->source || !rule->base) {
        free (rule->pattern); free (rule->text);
        free (rule->source); free (rule->base);
        return -1;
    }
    rule->first = ignore->n && !strcmp (rule[-1].base, base) ? rule[-1].first : ignore->n;
    ignore->n++;
    return 0;
}

int bgit_ignore_blind;

/* Read one exclude file. SOURCE is the name to report, BASE the directory
   its patterns are relative to. */
static int
bgit_ignore_read (bgit_ignore *ignore, const char *path, const char *source,
                  const char *base, int rank)
{
    FILE *f = fopen (path, "r");
    if (!f) {
        int why = errno;
        if (why != ENOENT && why != ENOTDIR) {
            static char said[4096];
            bgit_ignore_blind++;
            if (!strcmp (said, source)) return 1;
            snprintf (said, sizeof said, "%s", source);
            fflush (stdout);
            fprintf (stderr, "warning: unable to access '%s': %s\n", source, strerror (why));
        }
        errno = why;
        return 1;
    }
    /* A line has to be whole: the rest of a long one would be a rule that
       nobody wrote. */
    char *line = NULL;
    size_t room = 0;
    long number = 0;
    while (bgit_getline (&line, &room, f) >= 0) {
        number++;
        size_t len = strlen (line);
        if (len && line[len - 1] == '\n') line[--len] = '\0';
        if (len && line[len - 1] == '\r') line[--len] = '\0';
        if (!len || line[0] == '#') continue;
        if (bgit_ignore_push (ignore, line, source, number, base, rank) < 0) {
            free (line);
            fclose (f);
            return -1;
        }
    }
    free (line);
    fclose (f);
    return 0;
}

int
bgit_ignore_load (bgit_ignore *ignore, const bgit_repo *repo,
                  const bgit_config *cfg)
{
    memset (ignore, 0, sizeof *ignore);
    /* Weakest first: core.excludesFile, then info/exclude, then the
       worktree's own files, deeper directories last. */
    const char *excludes = cfg ? bgit_config_get (cfg, "core.excludesfile") : NULL;
    const char *home = getenv ("HOME"), *xdg = getenv ("XDG_CONFIG_HOME");
    char user[4096] = "";
    if (excludes && excludes[0] == '~' && excludes[1] == '/' && home)
        snprintf (user, sizeof user, "%s/%s", home, excludes + 2);
    else if (excludes) snprintf (user, sizeof user, "%s", excludes);
    else if (xdg && *xdg) snprintf (user, sizeof user, "%s/git/ignore", xdg);
    else if (home) snprintf (user, sizeof user, "%s/.config/git/ignore", home);
    /* git goes to the top of the working tree first: a relative name is from
       there, and is said as it was written. */
    char full[8200];
    snprintf (full, sizeof full, "%s%s%s", *user != '/' && repo->work_tree ? repo->work_tree : "",
              *user != '/' && repo->work_tree ? "/" : "", user);
    if (*user) bgit_ignore_read (ignore, full, user, "", 0);
    char path[4096];
    snprintf (path, sizeof path, "%s/info/exclude", repo->common_dir);
    bgit_ignore_read (ignore, path, ".git/info/exclude", "", 0);
    ignore->per_directory = ".gitignore";
    return bgit_ignore_add_dir (ignore, repo, "");
}

int
bgit_ignore_add_pattern (bgit_ignore *ignore, const char *pattern)
{
    if (!*pattern || *pattern == '#') return 0;
    return bgit_ignore_push (ignore, pattern, "--exclude option", 0, "", 2);
}

int
bgit_ignore_add_file (bgit_ignore *ignore, const char *path)
{
    return bgit_ignore_read (ignore, path, path, "", 0) ? -1 : 0;
}

int
bgit_ignore_add_dir (bgit_ignore *ignore, const bgit_repo *repo,
                     const char *relative)
{
    const char *name = ignore->per_directory;
    if (!repo->work_tree || !name) return 0;
    char path[4096], source[4096];
    if (relative && *relative) {
        /* Of a folder that is closed nothing can be named, nor taken away. */
        snprintf (path, sizeof path, "%s/%s", repo->work_tree, relative);
        if (access (path, X_OK) < 0 && errno == EACCES) return 0;
        snprintf (path, sizeof path, "%s/%s/%s", repo->work_tree, relative,
                  name);
        snprintf (source, sizeof source, "%s/%s", relative, name);
    } else {
        snprintf (path, sizeof path, "%s/%s", repo->work_tree, name);
        snprintf (source, sizeof source, "%s", name);
    }
    int rc = bgit_ignore_read (ignore, path, source,
                              relative && *relative ? relative : "", 1);
    return rc < 0 ? -1 : 0;
}

/* Forget the rules read last that are not for a folder above PATH. */
static void
bgit_ignore_leave (bgit_ignore *ignore, const char *path)
{
    while (ignore->n) {
        bgit_ignore_rule *rule = &ignore->rules[ignore->n - 1];
        size_t len = rule->base_len;
        if (!len || (!strncmp (path, rule->base, len) && path[len] == '/')) return;
        free (rule->pattern);
        free (rule->text);
        free (rule->source);
        free (rule->base);
        ignore->n--;
    }
}

int
bgit_ignore_enter (bgit_ignore *ignore, const bgit_repo *repo, const char *relative)
{
    bgit_ignore_leave (ignore, relative);
    return bgit_ignore_add_dir (ignore, repo, relative);
}

int
bgit_ignore_add_once (bgit_ignore *ignore, const bgit_repo *repo, const char *relative)
{
    for (size_t k = 0; k < ignore->n; k++)
        if (!strcmp (ignore->rules[k].base, relative)) return 0;
    return bgit_ignore_add_dir (ignore, repo, relative);
}

void
bgit_ignore_on_the_way (bgit_ignore *ignore, const bgit_repo *repo, const char *path)
{
    bgit_ignore_leave (ignore, path);
    for (const char *slash = strchr (path, '/'); slash; slash = strchr (slash + 1, '/')) {
        char dir[4096];
        if (slash - path >= (long) sizeof dir) break;
        snprintf (dir, sizeof dir, "%.*s", (int) (slash - path), path);
        bgit_ignore_add_once (ignore, repo, dir);
    }
}

void
bgit_ignore_release (bgit_ignore *ignore)
{
    if (!ignore) return;
    for (size_t i = 0; i < ignore->n; i++) {
        free (ignore->rules[i].pattern);
        free (ignore->rules[i].text);
        free (ignore->rules[i].source);
        free (ignore->rules[i].base);
    }
    free (ignore->rules);
    memset (ignore, 0, sizeof *ignore);
}

/* NAME is the last part of PATH. */
static int
bgit_ignore_rule_matches (const bgit_ignore_rule *rule, const char *path,
                          const char *name, int is_dir)
{
    if (rule->directory_only && !is_dir) return 0;
    const char *pattern = rule->pattern, *at = path;
    if (rule->base_len) {
        if (strncmp (path, rule->base, rule->base_len) || path[rule->base_len] != '/') return 0;
        at = path + rule->base_len + 1;
    }
    /* Without a slash, a pattern is for a name at any depth. */
    if (!rule->anchored) at = name;
    if (strncmp (at, pattern, rule->plain)) return 0;
    at += rule->plain;
    pattern += rule->plain;
    if (!*pattern) return !*at;
    if (!rule->anchored && *pattern == '*' && !pattern[1 + strcspn (pattern + 1, WILD)]) {
        size_t have = strlen (at), need = strlen (pattern + 1);     /* "*.o" */
        return have >= need && !strcmp (at + have - need, pattern + 1);
    }
    return bgit_wild_at (pattern, at, 1, 0);
}

/* The last rule that has anything to say about this path, which is the one
   that decides. */
static const bgit_ignore_rule *
bgit_ignore_last (const bgit_ignore *ignore, const char *path, int is_dir)
{
    const bgit_ignore_rule *last = NULL;
    const char *slash = strrchr (path, '/'), *name = slash ? slash + 1 : path;
    for (size_t i = ignore->n; i--;) {
        const bgit_ignore_rule *rule = &ignore->rules[i];
        /* Of another directory: none of the rules beside it can match. */
        if (rule->base_len && (strncmp (path, rule->base, rule->base_len) || path[rule->base_len] != '/'))
            i = rule->first;
        else if ((!last || rule->rank > last->rank) && bgit_ignore_rule_matches (rule, path, name, is_dir))
            last = rule;
    }
    return last;
}

int
bgit_ignore_match (const bgit_ignore *ignore, const char *path, int is_dir,
                   const bgit_ignore_rule **matched)
{
    /* Each directory on the way down first: once one is excluded, nothing
       under it can be brought back, and git names that rule as the one
       that covers the path. */
    char held[4096];
    size_t len = strlen (path);
    if (len < sizeof held) {
        memcpy (held, path, len + 1);
        for (char *slash = strchr (held, '/'); slash;
             slash = strchr (slash + 1, '/')) {
            *slash = '\0';
            const bgit_ignore_rule *above = bgit_ignore_last (ignore, held, 1);
            *slash = '/';
            if (above && !above->negated) {
                if (matched) *matched = above;
                return 1;
            }
        }
    }
    const bgit_ignore_rule *last = bgit_ignore_last (ignore, path, is_dir);
    if (matched) *matched = last;
    return last && !last->negated;
}

/* ---- sparse checkouts -------------------------------------------------- */

int bgit_sparse_wanted;

const bgit_sparse *
bgit_sparse_of (const bgit_repo *repo)
{
    static bgit_sparse known;
    static int read;
    if (read && !strcmp (known.git_dir, repo->git_dir)) return &known;
    bgit_ignore_release (&known.rules);
    memset (&known, 0, sizeof known);
    read = 1;
    snprintf (known.git_dir, sizeof known.git_dir, "%s", repo->git_dir);
    known.on = bgit_sparse_wanted > 0;
    char path[4096];
    if (known.on && snprintf (path, sizeof path, "%s/info/sparse-checkout",
                              repo->git_dir) < (int) sizeof path)
        known.chosen = bgit_ignore_read (&known.rules, path, path, "", 0) == 0;
    return &known;
}

/* The last pattern that matches the file decides, or else the last one that
   matches the directory it is in, and so on; without any it is left out. */
int
bgit_sparse_out (const bgit_sparse *sparse, const char *path)
{
    if (!sparse->chosen) return 0;
    char part[4096];
    if (snprintf (part, sizeof part, "%s", path) >= (int) sizeof part) return 0;
    for (int directory = 0; ; directory = 1) {
        const bgit_ignore_rule *rule = bgit_ignore_last (&sparse->rules, part, directory);
        if (rule) return rule->negated;
        char *slash = strrchr (part, '/');
        if (!slash) return 1;
        *slash = '\0';
    }
}
