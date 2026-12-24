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

/* gitignore's globbing: '*' and '?' stop at '/', '**' does not, and a
   bracket expression works as in a shell. */
int
bgit_wild (const char *p, const char *s)
{
    while (*p) {
        if (*p == '*') {
            if (p[1] == '*') {
                const char *rest = p + 2;
                if (*rest == '/') rest++;
                if (!*rest) return 1;          /* "a/**" takes everything */
                /* Any number of whole directories may come first. */
                for (const char *t = s;; ) {
                    if (bgit_wild (rest, t)) return 1;
                    const char *slash = strchr (t, '/');
                    if (!slash) return 0;
                    t = slash + 1;
                }
            }
            p++;
            for (const char *t = s;; t++) {
                if (bgit_wild (p, t)) return 1;
                if (!*t || *t == '/') return 0;
            }
        }
        if (*p == '?') {
            if (!*s || *s == '/') return 0;
            p++; s++;
            continue;
        }
        if (*p == '[') {
            if (!*s || *s == '/') return 0;
            const char *class = p + 1;
            int negate = 0;
            if (*class == '!' || *class == '^') { negate = 1; class++; }
            int matched = 0, first = 1;
            while (*class && (*class != ']' || first)) {
                first = 0;
                if (class[1] == '-' && class[2] && class[2] != ']') {
                    if ((unsigned char) *s >= (unsigned char) class[0] &&
                        (unsigned char) *s <= (unsigned char) class[2])
                        matched = 1;
                    class += 3;
                    continue;
                }
                if (*class == *s) matched = 1;
                class++;
            }
            if (*class != ']') return 0;        /* unterminated: no match */
            if (matched == negate) return 0;
            p = class + 1;
            s++;
            continue;
        }
        if (*p == '\\' && p[1]) p++;
        if (*p != *s) return 0;
        p++; s++;
    }
    return *s == '\0';
}

static int
bgit_ignore_push (bgit_ignore *ignore, const char *line, const char *source,
                  long number, const char *base, int rank)
{
    char pattern[4096];
    snprintf (pattern, sizeof pattern, "%s", line);
    /* Trailing whitespace is ignored unless it was escaped. */
    size_t full = strlen (pattern);
    while (full > 1 && (pattern[full - 1] == ' ' || pattern[full - 1] == '\t') &&
           pattern[full - 2] != '\\')
        pattern[--full] = '\0';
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
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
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
    if (*user) bgit_ignore_read (ignore, user, user, "", 0);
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

int
bgit_ignore_add_once (bgit_ignore *ignore, const bgit_repo *repo, const char *relative)
{
    for (size_t k = 0; k < ignore->n; k++)
        if (!strcmp (ignore->rules[k].base, relative)) return 0;
    return bgit_ignore_add_dir (ignore, repo, relative);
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

static int
bgit_ignore_rule_matches (const bgit_ignore_rule *rule, const char *path,
                          int is_dir)
{
    if (rule->directory_only && !is_dir) return 0;
    const char *relative = path;
    if (*rule->base) {
        size_t len = strlen (rule->base);
        if (strncmp (path, rule->base, len) != 0 || path[len] != '/') return 0;
        relative = path + len + 1;
    }
    if (rule->anchored)
        return bgit_wild (rule->pattern, relative);
    /* Without a slash, a pattern matches a name at any depth. */
    for (const char *at = relative;;) {
        if (bgit_wild (rule->pattern, at)) return 1;
        const char *slash = strchr (at, '/');
        if (!slash) return 0;
        at = slash + 1;
    }
}

/* The last rule that has anything to say about this path, which is the one
   that decides. */
static const bgit_ignore_rule *
bgit_ignore_last (const bgit_ignore *ignore, const char *path, int is_dir)
{
    const bgit_ignore_rule *last = NULL;
    for (size_t i = 0; i < ignore->n; i++)
        if ((!last || ignore->rules[i].rank >= last->rank) &&
            bgit_ignore_rule_matches (&ignore->rules[i], path, is_dir))
            last = &ignore->rules[i];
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
