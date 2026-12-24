/* SPDX-License-Identifier: MIT */
/* _git/config.c — git's configuration files. See config.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <limits.h>
#include <ctype.h>
#include <pwd.h>
#include <time.h>
#include <sys/stat.h>

#include "loadables.h"

#include "config.h"
#include "ignore.h"
#include "lock.h"
#include "repo.h"

#define BGIT_CONFIG_INCLUDE_DEPTH 10

/* Which file is read, and how. */
struct bgit_config_source {
    const char *path;           /* NULL for what the command line says */
    int level, own;             /* OWN: what only this worktree is told */
    int depth;                  /* how many files include this one */
    int follow;                 /* read the files it includes */
};

static int
bgit_config_add (bgit_config *cfg, const char *key, const char *value,
                 const struct bgit_config_source *from, int line)
{
    if (cfg->n == cfg->cap) {
        size_t next = cfg->cap ? cfg->cap * 2 : 32;
        bgit_config_entry *grown = realloc (cfg->entries, next * sizeof *grown);
        if (!grown) return -1;
        cfg->entries = grown;
        cfg->cap = next;
    }
    bgit_config_entry *e = &cfg->entries[cfg->n];
    e->key = strdup (key);
    e->value = value ? strdup (value) : NULL;
    e->origin = from->path ? strdup (from->path) : NULL;
    e->level = from->level;
    e->own = from->own;
    e->line = line;
    if (!e->key || (value && !e->value) || (from->path && !e->origin)) {
        free (e->key); free (e->value); free (e->origin);
        return -1;
    }
    cfg->n++;
    return 0;
}

typedef struct { char *data; size_t len, cap; } bgit_buf;

static int
bgit_buf_putc (bgit_buf *b, char c)
{
    if (b->len + 2 > b->cap) {
        size_t next = b->cap ? b->cap * 2 : 64;
        char *grown = realloc (b->data, next);
        if (!grown) return -1;
        b->data = grown;
        b->cap = next;
    }
    b->data[b->len++] = c;
    b->data[b->len] = '\0';
    return 0;
}

static int bgit_config_read_from (bgit_config *cfg, const struct bgit_config_source *from);

/* ---- names of files ------------------------------------------------------ */

/* The start of the names that git writes as seen from the top of the working
   tree, and what stands there in its place. */
static char bgit_config_top[4096], bgit_config_top_as[4096];

static void
bgit_config_shown_for (const bgit_repo *repo)
{
    char held[4096], here[4096];
    const char *given = bgit_env ("GIT_DIR", held, sizeof held);
    *bgit_config_top = *bgit_config_top_as = '\0';
    if (!repo || !repo->git_dir) return;
    size_t len = strlen (repo->git_dir);
    size_t top = repo->work_tree ? strlen (repo->work_tree) : 0;
    if (given) {
        snprintf (bgit_config_top, sizeof bgit_config_top, "%s/", repo->git_dir);
        snprintf (bgit_config_top_as, sizeof bgit_config_top_as, "%.4090s%s", given,
                  given[strlen (given) - 1] == '/' ? "" : "/");
    } else if (getcwd (here, sizeof here) && !strcmp (here, repo->git_dir))
        snprintf (bgit_config_top, sizeof bgit_config_top, "%s/", repo->git_dir);
    else if (top && len == top + 5 && !strncmp (repo->git_dir, repo->work_tree, top) &&
             !strcmp (repo->git_dir + top, "/.git"))
        snprintf (bgit_config_top, sizeof bgit_config_top, "%s/", repo->work_tree);
}

const char *
bgit_config_shown_path (const char *path, char *out, size_t outsz)
{
    size_t len = strlen (bgit_config_top);
    if (len && !strncmp (path, bgit_config_top, len))
        snprintf (out, outsz, "%s%s", bgit_config_top_as, path + len);
    else snprintf (out, outsz, "%s", path);
    return out;
}

/* Say that LINE of the file cannot be read. Returns -1. */
static int
bgit_config_bad_line (const struct bgit_config_source *from, int line)
{
    char shown[8192];
    fflush (stdout);
    if (!from->path) fprintf (stderr, "fatal: unable to parse command-line config\n");
    else if (!strcmp (from->path, "-"))
        fprintf (stderr, "fatal: bad config line %d in standard input\n", line);
    else if (!strncmp (from->path, "blob:", 5))
        fprintf (stderr, "error: bad config line %d in blob %s\n"
                         "fatal: error processing config file(s)\n", line, from->path + 5);
    else fprintf (stderr, "fatal: bad config line %d in file %s\n", line,
                  bgit_config_shown_path (from->path, shown, sizeof shown));
    return -1;
}

char *
bgit_config_home (const char *value)
{
    char held[4096];
    const char *slash = strchrnul (value, '/'), *home = NULL;
    if (*value != '~') return strdup (value);
    if (slash == value + 1) home = bgit_env ("HOME", held, sizeof held);
    else {
        char *user = strndup (value + 1, (size_t) (slash - value - 1));
        const struct passwd *who = user ? getpwnam (user) : NULL;
        free (user);
        if (who) home = who->pw_dir;
    }
    if (!home) return NULL;
    char *out = malloc (strlen (home) + strlen (slash) + 1);
    if (out) sprintf (out, "%s%s", home, slash);
    return out;
}

/* ---- files that are read under a condition ------------------------------- */

static const bgit_repo *bgit_config_repo;       /* the one the settings are for */
static bgit_config *bgit_config_remotes;        /* the addresses of its remotes */
static int bgit_config_gathering;               /* they are being looked for */

/* PATTERN against TEXT, with or without regard to case. */
static int
bgit_config_wild (const char *pattern, const char *text, int icase)
{
    char *a = strdup (pattern), *b = strdup (text);
    for (char *p = a; icase && p && *p; p++) *p = (char) tolower ((unsigned char) *p);
    for (char *p = b; icase && p && *p; p++) *p = (char) tolower ((unsigned char) *p);
    int fits = a && b && bgit_wild (a, b);
    free (a);
    free (b);
    return fits;
}

/* Is the repository in the place that PATTERN names? One that begins with "~/"
   or "./" is taken from the home or from the file that names it, and a relative
   one fits anywhere; with a slash at the end it is for all below it. */
static int
bgit_config_in_place (const char *pattern, const struct bgit_config_source *from, int icase)
{
    if (!bgit_config_repo || !bgit_config_repo->git_dir) return 0;
    char *start = NULL, *rest = NULL, *real = realpath (bgit_config_repo->git_dir, NULL);
    int fits = 0;
    if (!strncmp (pattern, "~/", 2)) {
        char *home = bgit_config_home ("~/");
        start = home ? realpath (home, NULL) : NULL;
        free (home);
        pattern += 2;
        if (!start) goto out;
    } else if (!strncmp (pattern, "./", 2)) {
        if (!from->path || !(start = realpath (from->path, NULL))) goto out;
        *strrchr (start, '/') = '\0';
        pattern += 2;
    }
    size_t len = strlen (pattern), begins = start ? strlen (start) : 0;
    while (begins && start[begins - 1] == '/') begins--;
    if (!(rest = malloc (len + 8))) goto out;
    sprintf (rest, "%s%s%s", start || *pattern == '/' ? "" : "**/", pattern,
             !len || pattern[len - 1] == '/' ? "**" : "");
    const char *const places[] = { real, bgit_config_repo->git_dir };
    for (int i = 0; i < 2 && !fits; i++) {
        const char *at = places[i];
        if (!at) continue;
        if (start && ((icase ? strncasecmp (at, start, begins) : strncmp (at, start, begins)) ||
                      at[begins] != '/'))
            continue;
        fits = bgit_config_wild (rest, at + (start ? begins + 1 : 0), icase);
    }
out:
    free (start);
    free (rest);
    free (real);
    return fits;
}

/* Is the branch that is checked out one that fits PATTERN? */
static int
bgit_config_on_branch (const char *pattern)
{
    char path[4096], line[4096] = "";
    if (!bgit_config_repo || !bgit_config_repo->git_dir) return 0;
    if (snprintf (path, sizeof path, "%s/HEAD", bgit_config_repo->git_dir) >= (int) sizeof path)
        return 0;
    FILE *head = bgit_fopen (path, "r");
    if (!head) return 0;
    if (!bgit_fgets (line, sizeof line, head)) *line = '\0';
    fclose (head);
    line[strcspn (line, "\r\n")] = '\0';
    if (strncmp (line, "ref: refs/heads/", 16)) return 0;
    size_t len = strlen (pattern);
    char *all = malloc (len + 3);
    if (!all) return 0;
    sprintf (all, "%s%s", pattern, len && pattern[len - 1] == '/' ? "**" : "");
    int fits = bgit_wild (all, line + 16);
    free (all);
    return fits;
}

/* Has a remote an address that fits PATTERN? All files are gone through for
   that once, as the remote may be named in one that comes later. */
static int
bgit_config_has_remote (const char *pattern)
{
    if (bgit_config_gathering) return 0;
    if (!bgit_config_remotes) {
        const bgit_repo *repo = bgit_config_repo;
        bgit_config *all = calloc (1, sizeof *all);
        if (!all) return 0;
        bgit_config_gathering = 1;
        bgit_config_load (all, repo, bgit_config_given, bgit_config_n_given);
        bgit_config_gathering = 0;
        bgit_config_repo = repo;
        bgit_config_remotes = all;
    }
    for (size_t i = 0; i < bgit_config_remotes->n; i++) {
        const bgit_config_entry *entry = &bgit_config_remotes->entries[i];
        size_t len = strlen (entry->key);
        if (len > 11 && !strncmp (entry->key, "remote.", 7) &&
            !strcmp (entry->key + len - 4, ".url") && entry->value &&
            bgit_wild (pattern, entry->value))
            return 1;
    }
    return 0;
}

/* Does the CONDITION of an includeIf hold? One that is not known does not. */
static int
bgit_config_condition (const char *condition, const struct bgit_config_source *from)
{
    if (!strncmp (condition, "gitdir:", 7)) return bgit_config_in_place (condition + 7, from, 0);
    if (!strncmp (condition, "gitdir/i:", 9)) return bgit_config_in_place (condition + 9, from, 1);
    if (!strncmp (condition, "onbranch:", 9)) return bgit_config_on_branch (condition + 9);
    if (!strncmp (condition, "hasconfig:remote.*.url:", 23))
        return bgit_config_has_remote (condition + 23);
    return 0;
}

/* The setting KEY, on LINE, may name another file, which is read here. */
static int
bgit_config_include (bgit_config *cfg, const char *key, const char *value,
                     const struct bgit_config_source *from, int line)
{
    size_t len = strlen (key);
    if (!from->follow) return 0;
    if (strcmp (key, "include.path")) {
        if (len < 15 || strncmp (key, "includeif.", 10) || strcmp (key + len - 5, ".path"))
            return 0;
        char *condition = strndup (key + 10, len - 15);
        int holds = condition && bgit_config_condition (condition, from);
        free (condition);
        if (!holds) return 0;
    }
    if (!value) {
        fflush (stdout);
        fprintf (stderr, "error: missing value for 'include.path'\n");
        return bgit_config_bad_line (from, line);
    }
    char *named = bgit_config_home (value), *path = NULL;
    if (!named) {
        fflush (stdout);
        fprintf (stderr, "error: could not expand include path '%s'\n", value);
        return bgit_config_bad_line (from, line);
    }
    if (*named == '/' || !from->path) path = named;
    else {
        const char *slash = strrchr (from->path, '/');
        size_t dir = slash ? (size_t) (slash - from->path) + 1 : 0;
        path = malloc (dir + strlen (named) + 1);
        if (path) sprintf (path, "%.*s%s", (int) dir, from->path, named);
        free (named);
    }
    if (!path) return -1;
    struct bgit_config_source next = *from;
    next.path = path;
    next.depth++;
    int rc = 0;
    if (next.depth > BGIT_CONFIG_INCLUDE_DEPTH) {
        char shown[8192];
        fflush (stdout);
        fprintf (stderr, "fatal: exceeded maximum include depth (%d) while including\n\t%s\n",
                 BGIT_CONFIG_INCLUDE_DEPTH, bgit_config_shown_path (path, shown, sizeof shown));
        rc = -1;
    } else if (bgit_config_read_from (cfg, &next) < 0) rc = -1;
    free (path);
    return rc;
}

/* ---- reading -------------------------------------------------------------- */

/* The text of a file, from which a line end is taken as one character. */
struct bgit_config_text {
    const char *at;
    int line;                   /* of the character that was read last */
    int ended;                  /* it was the end of that line */
};

static int
bgit_config_next (struct bgit_config_text *text)
{
    text->line += text->ended;
    text->ended = 0;
    if (!*text->at) return EOF;
    if (*text->at == '\r' && text->at[1] == '\n') text->at++;
    if (*text->at == '\n') text->ended = 1;
    return (unsigned char) *text->at++;
}

/* The heading of a section behind its '[': OUT gets the name as it stands
   before the names of its settings, with a dot behind it. */
static int
bgit_config_read_heading (struct bgit_config_text *text, bgit_buf *out)
{
    int c;
    out->len = 0;
    while ((c = bgit_config_next (text)) != ']') {
        if (c == ' ' || c == '\t') break;
        if (c == EOF || !(isalnum (c) || c == '-' || c == '.')) return -1;
        if (bgit_buf_putc (out, (char) tolower (c)) < 0) return -1;
    }
    if (c != ']') {
        while (c == ' ' || c == '\t') c = bgit_config_next (text);
        if (c != '"' || bgit_buf_putc (out, '.') < 0) return -1;
        while ((c = bgit_config_next (text)) != '"') {
            if (c == '\\') c = bgit_config_next (text);
            if (c == EOF || c == '\n' || bgit_buf_putc (out, (char) c) < 0) return -1;
        }
        if (bgit_config_next (text) != ']') return -1;
    }
    return out->len ? bgit_buf_putc (out, '.') : -1;
}

/* What stands behind the '=', up to the end of the line. */
static int
bgit_config_read_value (struct bgit_config_text *text, bgit_buf *out)
{
    int quoted = 0, comment = 0, trailing = 0;
    size_t kept = 0;            /* what stays when only spaces follow */
    out->len = 0;
    for (;;) {
        int c = bgit_config_next (text);
        if (c == EOF || c == '\n') break;
        if (comment) continue;
        if (!quoted && isspace (c)) {
            if (!trailing) kept = out->len;
            trailing = 1;
            if (out->len && bgit_buf_putc (out, (char) c) < 0) return -1;
            continue;
        }
        if (!quoted && (c == '#' || c == ';')) { comment = 1; continue; }
        trailing = 0;
        if (c == '"') { quoted = !quoted; continue; }
        if (c == '\\') {
            c = bgit_config_next (text);
            if (c == EOF) break;
            if (c == '\n') continue;
            if (c == 't') c = '\t';
            else if (c == 'b') c = '\b';
            else if (c == 'n') c = '\n';
            else if (c != '\\' && c != '"') return -1;
        }
        if (bgit_buf_putc (out, (char) c) < 0) return -1;
    }
    if (quoted) return -1;
    if (trailing) out->len = kept;
    return bgit_buf_putc (out, '\0');
}

/* Go through one file's text. */
static int
bgit_config_parse (bgit_config *cfg, const char *data, const struct bgit_config_source *from)
{
    struct bgit_config_text text = { data, 1, 0 };
    bgit_buf section = {0}, key = {0}, value = {0};
    int rc = 0, bad = 0, headed = 0;
    if (!strncmp (data, "\xef\xbb\xbf", 3)) text.at += 3;
    while (!rc && !bad) {
        int c = bgit_config_next (&text);
        if (c == EOF) break;
        if (isspace (c)) continue;
        if (c == '#' || c == ';') {
            while (c != '\n' && c != EOF) c = bgit_config_next (&text);
            continue;
        }
        if (c == '[') {
            bad = bgit_config_read_heading (&text, &section) < 0;
            headed = 1;
            continue;
        }
        if (!isalpha (c) || !headed) { bad = 1; break; }
        key.len = 0;
        for (size_t i = 0; i < section.len && !rc; i++) rc = bgit_buf_putc (&key, section.data[i]);
        while (!rc && (isalnum (c) || c == '-')) {
            rc = bgit_buf_putc (&key, (char) tolower (c));
            c = bgit_config_next (&text);
        }
        if (rc || (rc = bgit_buf_putc (&key, '\0'))) break;
        while (c == ' ' || c == '\t') c = bgit_config_next (&text);
        int has_value = c == '=';
        if (has_value) bad = bgit_config_read_value (&text, &value) < 0;
        else bad = c != '\n' && c != EOF;
        if (bad) break;
        int line = text.line;
        rc = bgit_config_add (cfg, key.data, has_value ? value.data : NULL, from, line);
        if (!rc) rc = bgit_config_include (cfg, key.data, has_value ? value.data : NULL, from, line);
    }
    if (bad) rc = bgit_config_bad_line (from, text.line);
    free (section.data);
    free (key.data);
    free (value.data);
    return rc;
}

static int
bgit_config_read_from (bgit_config *cfg, const struct bgit_config_source *from)
{
    FILE *f = !strcmp (from->path, "-") ? stdin : fopen (from->path, "r");
    /* One of the user or the system that is closed to this program counts for nothing. */
    int why = errno, users = !from->depth && (from->level == 0 || from->level == 1);
    if (!f && (why != EACCES || !users)) bgit_told (from->path, why);
    if (!f) return 1;
    size_t cap = 4096, len = 0, got;
    char *text = malloc (cap);
    while (text && (got = fread (text + len, 1, cap - len - 1, f)) > 0) {
        len += got;
        if (len + 1 < cap) continue;
        char *grown = realloc (text, cap *= 2);
        if (!grown) free (text);
        text = grown;
    }
    int failed = ferror (f);
    if (failed) bgit_ended (f, errno);
    if (f != stdin) fclose (f);
    else clearerr (f);
    if (!text) return -1;
    text[len] = '\0';
    /* A folder can be opened, but not read. */
    int rc = failed ? 1 : bgit_config_parse (cfg, text, from);
    free (text);
    return rc;
}

int
bgit_config_system_file (char *out, size_t outsz)
{
    const char *env = getenv ("GIT_CONFIG_SYSTEM");
    return snprintf (out, outsz, "%s", env ? env : "/etc/gitconfig") < (int) outsz ? 0 : -1;
}

int
bgit_config_no_system (void)
{
    const char *value = getenv ("GIT_CONFIG_NOSYSTEM");
    if (!value || !*value || !strcasecmp (value, "false") || !strcasecmp (value, "no") ||
        !strcasecmp (value, "off"))
        return 0;
    if (!strcasecmp (value, "true") || !strcasecmp (value, "yes") || !strcasecmp (value, "on"))
        return 1;
    char *end = NULL;
    errno = 0;
    long number = strtol (value, &end, 0);
    if (end == value || errno) return -1;
    if (*end && (end[1] || !strchr ("kKmMgG", *end))) return -1;
    long most = INT_MAX;                        /* with the letter counted in */
    if (*end) most >>= strchr ("kK", *end) ? 10 : strchr ("mM", *end) ? 20 : 30;
    return number < -most || number > most ? -1 : number != 0;
}

/* The user's other file, which ~/.gitconfig goes before. */
static int
bgit_config_xdg_file (char *out, size_t outsz)
{
    char held[4096];
    const char *dir = bgit_env ("XDG_CONFIG_HOME", held, sizeof held);
    if (dir) return snprintf (out, outsz, "%s/git/config", dir) < (int) outsz ? 0 : -1;
    dir = bgit_env ("HOME", held, sizeof held);
    return dir && snprintf (out, outsz, "%s/.config/git/config", dir) < (int) outsz ? 0 : -1;
}

int
bgit_config_read_file (bgit_config *cfg, const char *path, int level)
{
    struct bgit_config_source from = { .path = path, .level = level, .follow = 1 };
    return bgit_config_read_from (cfg, &from);
}

/* The file at PATH without those it includes. */
int
bgit_config_read_alone (bgit_config *cfg, const char *path, int level)
{
    struct bgit_config_source from = { .path = path, .level = level };
    return bgit_config_read_from (cfg, &from);
}

int
bgit_config_read_for (bgit_config *cfg, const bgit_repo *repo, const char *path, int level)
{
    bgit_config_repo = repo;
    int rc = bgit_config_read_file (cfg, path, level);
    bgit_config_repo = NULL;
    return rc;
}

int
bgit_config_read_text (bgit_config *cfg, const char *name, const char *text, int level, int follow)
{
    struct bgit_config_source from = { .path = name, .level = level, .follow = follow };
    return bgit_config_parse (cfg, text, &from);
}

int
bgit_config_global_file (char *out, size_t outsz)
{
    char held[4096];
    const char *env = getenv ("GIT_CONFIG_GLOBAL");
    if (env)                                    /* set to nothing: no file */
        return snprintf (out, outsz, "%s", env) < (int) outsz ? 0 : -1;
    const char *home = bgit_env ("HOME", held, sizeof held);
    if (!home) return -1;
    if (snprintf (out, outsz, "%s/.gitconfig", home) >= (int) outsz) return -1;
    char other[4096];
    if (access (out, R_OK) < 0 && bgit_config_xdg_file (other, sizeof other) == 0 &&
        access (other, R_OK) == 0)
        return snprintf (out, outsz, "%s", other) < (int) outsz ? 0 : -1;
    return 0;
}

int
bgit_config_repo_file (const bgit_repo *repo, char *out, size_t outsz)
{
    if (!repo) return -1;
    return snprintf (out, outsz, "%s/config", repo->common_dir) < (int) outsz
           ? 0 : -1;
}

int
bgit_repo_format (const bgit_repo *repo, char *why, size_t whysz)
{
    char path[4096], unknown[1024] = "", newer[1024] = "";
    bgit_config cfg;
    memset (&cfg, 0, sizeof cfg);
    *why = '\0';
    if (bgit_config_repo_file (repo, path, sizeof path) < 0) return 0;
    bgit_config_shown_for (repo);
    /* What it includes has no say in this. */
    int got = bgit_config_read_alone (&cfg, path, 2), rc = 0;
    if (got) {
        bgit_config_release (&cfg);
        /* A line that cannot be read has been named already. */
        return got > 0 ? 0 : 1;
    }
    const char *text = bgit_config_get (&cfg, "core.repositoryformatversion");
    char *end = NULL;
    long version = text ? strtol (text, &end, 10) : 0;
    if (text && (!*text || *end)) {
        snprintf (why, whysz, "bad numeric config value '%s' for "
                  "'core.repositoryformatversion' in file %s: invalid unit", text, path);
        rc = 1;
    } else if (version > 1) {
        snprintf (why, whysz, "Expected git repo version <= 1, found %ld", version);
        rc = 1;
    }
    for (size_t i = 0; i < cfg.n && rc != 1; i++) {
        const char *name = cfg.entries[i].key, *value = cfg.entries[i].value;
        if (strncmp (name, "extensions.", 11)) continue;
        name += 11;
        /* These count in the oldest format as well. */
        if (!strcmp (name, "noop") || !strcmp (name, "preciousobjects") ||
            !strcmp (name, "worktreeconfig"))
            continue;
        if (!strcmp (name, "partialclone")) {
            rc = 2;
            snprintf (why, whysz, "this build's git cannot work in a partial clone "
                      "(extensions.partialClone)");
            continue;
        }
        int format = !strcmp (name, "objectformat");
        int storage = !strcmp (name, "refstorage");
        int known = format || storage || !strcmp (name, "noop-v1") ||
                    !strcmp (name, "compatobjectformat");
        /* An old repository may use other names for its own purposes. */
        if (version < 1 && !known) continue;
        char *list = version < 1 ? newer : known ? NULL : unknown;
        if (list) {
            size_t at = strlen (list);
            snprintf (list + at, sizeof unknown - at, "\n\t%s", name);
            continue;
        }
        if ((format && value && !strcmp (value, "sha1")) ||
            (storage && value && !strcmp (value, "files")) || !strcmp (name, "noop-v1"))
            continue;
        if ((format && (!value || strcmp (value, "sha256"))) ||
            (storage && (!value || strcmp (value, "reftable")))) {
            snprintf (why, whysz, "invalid value for 'extensions.%s': '%s'", name,
                      value ? value : "");
            rc = 1;
        } else {
            snprintf (why, whysz, "this build's git cannot work in a repository with "
                      "extensions.%s = %s", name, value ? value : "true");
            rc = 2;
        }
    }
    if (rc != 1 && *unknown) {
        snprintf (why, whysz, "unknown repository extension%s found:%s",
                  strchr (unknown + 1, '\n') ? "s" : "", unknown);
        rc = 1;
    } else if (rc != 1 && *newer) {
        snprintf (why, whysz, "repo version is 0, but v1-only extension%s found:%s",
                  strchr (newer + 1, '\n') ? "s" : "", newer);
        rc = 1;
    }
    bgit_config_release (&cfg);
    return rc;
}

/* The repository's own word on a yes or no: -c cannot take it back. */
static int
bgit_config_own_bool (const bgit_config *cfg, const char *key)
{
    bgit_config own = { NULL, 0, 0 };
    for (size_t i = 0; i < cfg->n; i++)
        if (cfg->entries[i].level == 2 && !strcmp (cfg->entries[i].key, key)) {
            own.entries = &cfg->entries[i];
            own.n = own.cap = 1;
        }
    return own.n && bgit_config_bool (&own, key, 1);
}

/* An extension counts only where the repository names its version. */
int
bgit_config_apart (const bgit_config *cfg)
{
    int named = 0;
    for (size_t i = 0; i < cfg->n; i++)
        named |= cfg->entries[i].level == 2 &&
                 !strcmp (cfg->entries[i].key, "core.repositoryformatversion");
    return named && bgit_config_own_bool (cfg, "extensions.worktreeconfig");
}

int
bgit_repo_precious (const bgit_config *cfg)
{
    return bgit_config_own_bool (cfg, "extensions.preciousobjects");
}

const char *const *bgit_config_given;
size_t bgit_config_n_given;

/* Read the file at PATH for bgit_config_load. */
static int
bgit_config_load_file (bgit_config *cfg, const char *path, int level, int own, int follow)
{
    struct bgit_config_source from = { .path = path, .level = level, .own = own, .follow = follow };
    return bgit_config_read_from (cfg, &from) < 0 ? -1 : 0;
}

int
bgit_config_load (bgit_config *cfg, const bgit_repo *repo,
                  const char *const *overrides, size_t n_overrides)
{
    return bgit_config_load_how (cfg, repo, overrides, n_overrides, 1);
}

int
bgit_config_load_how (bgit_config *cfg, const bgit_repo *repo,
                      const char *const *overrides, size_t n_overrides, int follow)
{
    int rc = 0;
    memset (cfg, 0, sizeof *cfg);
    bgit_config_repo = repo;
    bgit_config_shown_for (repo);
    char path[4096], other[4096] = "";
    if (bgit_config_no_system () != 1 && bgit_config_system_file (path, sizeof path) == 0)
        rc = bgit_config_load_file (cfg, path, 0, 0, follow);
    if (!rc && !getenv ("GIT_CONFIG_GLOBAL") && bgit_config_xdg_file (other, sizeof other) == 0)
        rc = bgit_config_load_file (cfg, other, 1, 0, follow);
    if (!rc && bgit_config_global_file (path, sizeof path) == 0 && strcmp (path, other))
        rc = bgit_config_load_file (cfg, path, 1, 0, follow);
    if (!rc && repo && bgit_config_repo_file (repo, path, sizeof path) == 0)
        rc = bgit_config_load_file (cfg, path, 2, 0, follow);
    /* What only this worktree is told, where the repository says so. */
    if (!rc && repo && bgit_config_apart (cfg) &&
        snprintf (path, sizeof path, "%s/config.worktree", repo->git_dir) < (int) sizeof path)
        rc = bgit_config_load_file (cfg, path, 2, 1, follow);
    for (size_t i = 0; !rc && i < n_overrides; i++) {
        const char *end = strchrnul (overrides[i], '\n');
        char *key = strndup (overrides[i], (size_t) (end - overrides[i]));
        if (!key) { rc = -1; break; }
        /* A subsection keeps its case; the rest is folded. */
        char *first = strchr (key, '.'), *last = strrchr (key, '.');
        for (char *p = key; *p; p++)
            if (!first || p < first || p > last) *p = (char) tolower ((unsigned char) *p);
        struct bgit_config_source from = { .level = 3, .follow = follow };
        const char *value = *end ? end + 1 : NULL;
        rc = bgit_config_add (cfg, key, value, &from, 0);
        if (!rc) rc = bgit_config_include (cfg, key, value, &from, 0);
        free (key);
    }
    if (!bgit_config_gathering && bgit_config_remotes) {
        bgit_config_release (bgit_config_remotes);
        free (bgit_config_remotes);
        bgit_config_remotes = NULL;
    }
    bgit_config_repo = NULL;
    return rc;
}

void
bgit_config_release (bgit_config *cfg)
{
    if (!cfg) return;
    for (size_t i = 0; i < cfg->n; i++) {
        free (cfg->entries[i].key);
        free (cfg->entries[i].value);
        free (cfg->entries[i].origin);
    }
    free (cfg->entries);
    memset (cfg, 0, sizeof *cfg);
}

/* git matches a section and a variable without regard to case, and a
   subsection — whatever stands between the first dot and the last —
   exactly. Keys are stored that way, so a key being looked for is folded
   the same way before it is compared. */
static void
bgit_config_fold (const char *key, char *out, size_t outsz)
{
    snprintf (out, outsz, "%s", key);
    char *first = strchr (out, '.');
    char *last = strrchr (out, '.');
    for (char *p = out; *p; p++) {
        if (first && p >= first && p < last) continue;   /* the subsection */
        *p = (char) tolower ((unsigned char) *p);
    }
}

/* The last entry set for KEY, or NULL. */
static const bgit_config_entry *
bgit_config_find (const bgit_config *cfg, const char *key)
{
    char wanted[4096];
    bgit_config_fold (key, wanted, sizeof wanted);
    const bgit_config_entry *found = NULL;
    for (size_t i = 0; i < cfg->n; i++)
        if (strcmp (cfg->entries[i].key, wanted) == 0)
            found = &cfg->entries[i];
    return found;
}

const char *
bgit_config_get (const bgit_config *cfg, const char *key)
{
    /* A key with no value reads as empty, as `git config --get` prints it;
       only the boolean reading calls it true. */
    const bgit_config_entry *found = bgit_config_find (cfg, key);
    return found ? (found->value ? found->value : "") : NULL;
}

size_t
bgit_config_get_all (const bgit_config *cfg, const char *key,
                     const char ***values)
{
    char wanted[4096];
    bgit_config_fold (key, wanted, sizeof wanted);
    size_t n = 0;
    for (size_t i = 0; i < cfg->n; i++)
        if (strcmp (cfg->entries[i].key, wanted) == 0) n++;
    if (!n) { *values = NULL; return 0; }
    const char **out = calloc (n, sizeof *out);
    if (!out) { *values = NULL; return 0; }
    size_t w = 0;
    for (size_t i = 0; i < cfg->n; i++)
        if (strcmp (cfg->entries[i].key, wanted) == 0)
            out[w++] = cfg->entries[i].value ? cfg->entries[i].value : "";
    *values = out;
    return n;
}

int
bgit_config_number (const char *value, int *number)
{
    char *end = NULL;
    errno = 0;
    long long amount = value ? strtoll (value, &end, 0) : 0;
    if (!value || end == value) return 1;
    int shift = 0;
    if (*end) {
        const char *at = strchr ("kmg", tolower ((unsigned char) *end));
        if (!at || end[1]) return 1;
        shift = 10 * (*at == 'k' ? 1 : *at == 'm' ? 2 : 3);
    }
    long long most = INT_MAX >> shift;
    if (errno == ERANGE || amount > most || amount < -most) return 2;
    *number = (int) (amount * (1LL << shift));
    return 0;
}

int
bgit_config_bool (const bgit_config *cfg, const char *key, int fallback)
{
    const bgit_config_entry *entry = bgit_config_find (cfg, key);
    if (!entry) return fallback;
    if (!entry->value) return 1;          /* a key alone means true */
    const char *value = entry->value;
    if (!*value) return 0;
    if (!strcasecmp (value, "true") || !strcasecmp (value, "yes") ||
        !strcasecmp (value, "on") || !strcmp (value, "1"))
        return 1;
    if (!strcasecmp (value, "false") || !strcasecmp (value, "no") ||
        !strcasecmp (value, "off") || !strcmp (value, "0"))
        return 0;
    return fallback;
}

/* ---- writing ----------------------------------------------------------- */

/* What is wrong with KEY as the name of a setting: 0 nothing, 1 a letter that
   cannot be read back, 2 no section or no name. The first part has letters,
   digits and '-', and so has the last, which begins with a letter. */
int
bgit_config_key_wrong (const char *key)
{
    static const char other[] = "0123456789-",
        letters[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *first = strchr (key, '.'), *last = strrchr (key, '.');
    if (!first || first == key || !last[1]) return 2;
    if (strchr (key, '\n') || !strchr (letters, last[1])) return 1;
    for (const char *p = key; *p; p++) {
        if (p == first) p = last;
        else if (!strchr (letters, *p) && !strchr (other, *p)) return 1;
    }
    return 0;
}

/* VALUE as it is written in a file, for the caller to free, or NULL. Quotes keep
   a space at an end and what would begin a comment; the rest does with a
   backslash. */
static char *
bgit_config_quote (const char *value)
{
    char *out = malloc (2 * strlen (value) + 3), *w = out;
    if (!out) return NULL;
    int needs = *value && (*value == ' ' || value[strlen (value) - 1] == ' ' ||
                           strpbrk (value, "#;\r") != NULL);
    if (needs) *w++ = '"';
    for (const char *p = value; *p; p++) {
        char plain = *p == '\n' ? 'n' : *p == '\t' ? 't' : *p == '\b' ? 'b' : *p;
        if (plain != *p || *p == '"' || *p == '\\') *w++ = '\\';
        *w++ = plain;
    }
    if (needs) *w++ = '"';
    *w = '\0';
    return out;
}

/* What follows the heading of a section on LINE, or NULL when it has none. NAME
   gets the name of the section with a dot behind it, as names of settings
   have it. */
static const char *
bgit_config_heading_of (const char *line, bgit_buf *name)
{
    line += strspn (line, " \t");
    if (*line != '[') return NULL;
    struct bgit_config_text text = { line + 1, 1, 0 };
    return bgit_config_read_heading (&text, name) < 0 ? NULL : text.at;
}

/* Lock the file PATH names, or the one it is a link to, whose name goes to
   REAL: from before it is read until the new one is there. */
static int
bgit_config_lock (bgit_lock *lock, const char *path, char *real, size_t size)
{
    char *found = realpath (path, NULL), shown[8192];
    struct stat st;
    int fits = snprintf (real, size, "%s", found ? found : path) < (int) size;
    free (found);
    if (!fits) return -1;
    /* A folder that is not there is not made for it. */
    char *slash = strrchr (real, '/');
    if (slash && slash > real) *slash = '\0';
    int placed = !slash || slash == real || access (real, F_OK) == 0;
    if (slash && slash > real) *slash = '/';
    if (!placed || bgit_lock_try (lock, real, 0) < 0) {
        int why = placed ? errno : ENOENT;
        fflush (stdout);
        fprintf (stderr, "error: could not lock config file %s: %s\n",
                 bgit_config_shown_path (path, shown, sizeof shown), strerror (why));
        return -1;
    }
    /* What only its owner may read stays so. */
    if (stat (real, &st) == 0 && fchmod (lock->fd, st.st_mode & 07777) < 0) {
        fprintf (stderr, "error: chmod on %s failed: %s\n", lock->lock_path, strerror (errno));
        bgit_lock_rollback (lock);
        return -1;
    }
    return 0;
}

/* Does the setting on LINE go on in the next one? A backslash at the end says
   so, but not one in a comment. */
static int
bgit_config_goes_on (const char *line)
{
    int quoted = 0;
    for (; *line; line++) {
        if (*line == '\\') {
            if (line[1] == '\r' && line[2] == '\n') line++;
            if (!*++line) return 0;
            if (*line == '\n' && !line[1]) return 1;
        }
        else if (*line == '"') quoted = !quoted;
        else if (!quoted && (*line == '#' || *line == ';')) return 0;
    }
    return 0;
}

static void bgit_config_heading (const char *name, char *out, size_t size);

/* A file to be changed, in pieces: a setting with all its lines, a heading, or a
   line with neither. A setting that stands behind a heading is a piece of its
   own; JOINED says that it goes on in the line of the one before. */
struct bgit_config_piece {
    char *text;
    int joined, last;           /* LAST: the file ended with it */
};

struct bgit_config_pieces {
    struct bgit_config_piece *all;
    size_t n, cap;
};

static int
bgit_config_piece_put (struct bgit_config_pieces *file, size_t at, const char *text, size_t len,
                       int joined)
{
    if (file->n == file->cap) {
        size_t next = file->cap ? file->cap * 2 : 64;
        struct bgit_config_piece *grown = realloc (file->all, next * sizeof *grown);
        if (!grown) return -1;
        file->all = grown;
        file->cap = next;
    }
    char *held = strndup (text, len);
    if (!held) return -1;
    memmove (file->all + at + 1, file->all + at, (file->n++ - at) * sizeof *file->all);
    file->all[at] = (struct bgit_config_piece) { held, joined, 0 };
    return 0;
}

static void
bgit_config_piece_drop (struct bgit_config_pieces *file, size_t at)
{
    free (file->all[at].text);
    memmove (file->all + at, file->all + at + 1, (--file->n - at) * sizeof *file->all);
}

static void
bgit_config_pieces_free (struct bgit_config_pieces *file)
{
    for (size_t i = 0; i < file->n; i++) free (file->all[i].text);
    free (file->all);
}

/* Read F into pieces. Returns 0, or -1 with errno set. */
static int
bgit_config_pieces_read (struct bgit_config_pieces *file, FILE *f)
{
    char *line = NULL;
    size_t room = 0;
    ssize_t len;
    bgit_buf name = {0};
    int rc = 0;
    while (!rc && (len = bgit_getline (&line, &room, f)) >= 0) {
        if (strlen (line) != (size_t) len) { errno = EILSEQ; rc = -1; break; }
        struct bgit_config_piece *before = file->n ? &file->all[file->n - 1] : NULL;
        if (before && bgit_config_goes_on (before->text)) {
            size_t have = strlen (before->text);
            char *longer = realloc (before->text, have + (size_t) len + 1);
            if (!longer) { rc = -1; break; }
            strcpy (longer + have, line);
            before->text = longer;
            continue;
        }
        const char *at = line, *rest;
        int joined = 0;
        while (!rc && (rest = bgit_config_heading_of (at, &name)) &&
               !strchr ("#;", rest[strspn (rest, " \t\r\n")])) {
            rc = bgit_config_piece_put (file, file->n, at, (size_t) (rest - at), joined);
            joined = 1;
            at = rest;
        }
        if (!rc) rc = bgit_config_piece_put (file, file->n, at, strlen (at), joined);
    }
    if (ferror (f)) rc = -1;
    if (file->n) file->all[file->n - 1].last = 1;
    int saved = errno;
    free (line);
    free (name.data);
    errno = saved;
    return rc;
}

/* Is the piece TEXT the setting NAME? */
static int
bgit_config_is_key (const char *text, const char *name)
{
    size_t n = strlen (name);
    text += strspn (text, " \t\r\v\f");
    if (strncasecmp (text, name, n)) return 0;
    text += n + strspn (text + n, " \t\r");
    return !*text || strchr ("=\n#;", *text);
}

/* Is this one of the values that are meant? One without a value fits only what
   is to have none of them. */
static int
bgit_config_value_fits (const struct bgit_config_change *change, const regex_t *pattern,
                        const char *text)
{
    if (!change->pattern) return 1;
    char *whole = malloc (strlen (text) + 8);
    bgit_config one;
    memset (&one, 0, sizeof one);
    if (!whole) return 0;
    sprintf (whole, "[a]\n%s", text);
    int fits = 0;
    if (bgit_config_read_text (&one, "", whole, 2, 0) == 0 && one.n) {
        const char *value = one.entries[0].value;
        if (change->fixed) fits = value && !strcmp (value, change->pattern);
        else fits = (value && !regexec (pattern, value, 0, NULL, 0)) != (*change->pattern == '!');
    }
    bgit_config_release (&one);
    free (whole);
    return fits;
}

int
bgit_config_pattern (regex_t *compiled, const char *pattern)
{
    return regcomp (compiled, pattern + (*pattern == '!'), REG_EXTENDED) ? -1 : 0;
}

/* The lines that are to be there for the settings that CHANGE makes. */
static char *
bgit_config_lines (const struct bgit_config_change *change, const char *name)
{
    char *made = NULL;
    size_t len = 0;
    FILE *out = open_memstream (&made, &len);
    for (size_t i = 0; out && i < change->n_values; i++) {
        char *quoted = bgit_config_quote (change->values[i]);
        fprintf (out, "\t%s = %s%s\n", name, quoted ? quoted : "",
                 change->comment ? change->comment : "");
        free (quoted);
    }
    if (out && fclose (out)) { free (made); made = NULL; }
    return made;
}

static int
bgit_config_blank (const char *text)
{
    return !text[strspn (text, " \t\r\n")];
}

/* A setting of SECTION stood before the piece AT and is gone. If it was the last
   thing under its heading, that goes too, with the empty lines behind it; but
   one that a comment stands before stays. NAME is room to work in. Returns where
   something was taken out, or the greatest number there is. */
static size_t
bgit_config_tidy (struct bgit_config_pieces *file, size_t at, bgit_buf *name, const char *section)
{
    size_t from = at, to = at, heading = at;
    int own = 1;
    /* An empty heading of the same section is as good as none. */
    for (; own && from > 0; from -= own != 0) {
        const char *text = file->all[from - 1].text;
        const char *rest = bgit_config_heading_of (text, name);
        own = !rest ? bgit_config_blank (text)
              : strcmp (name->data, section) || !bgit_config_blank (rest) ? 0 : 2;
        if (own == 2) heading = from - 1;
    }
    if (heading == at) return SIZE_MAX;
    size_t before = heading;
    while (before > 0 && bgit_config_blank (file->all[before - 1].text)) before--;
    if (before > 0) {
        const char *text = file->all[before - 1].text;
        if (strchr ("#;", text[strspn (text, " \t\r\n")])) return SIZE_MAX;
    }
    for (own = 1; own && to < file->n; to += own != 0) {
        const char *text = file->all[to].text;
        const char *rest = bgit_config_heading_of (text, name);
        if (rest && strcmp (name->data, section)) break;
        own = bgit_config_blank (rest ? rest : text);
    }
    if (to < file->n && !bgit_config_heading_of (file->all[to].text, name)) return SIZE_MAX;
    while (to > heading) bgit_config_piece_drop (file, --to);
    return heading;
}

/* Change the pieces of a file as CHANGE says. Returns a status of
   bgit_config_change_file. */
static int
bgit_config_change_pieces (struct bgit_config_pieces *file, const struct bgit_config_change *change,
                           const regex_t *pattern)
{
    enum bgit_config_how how = change->how;
    const char *name = strrchr (change->key, '.') + 1;
    size_t section = (size_t) (name - change->key), n = 0, end = 0;
    char *wanted = strndup (change->key, section), *made = bgit_config_lines (change, name);
    size_t *fitting = calloc (file->n + 1, sizeof *fitting);
    int rc = -1, inside = 0, headed = 0;
    bgit_buf heading = {0};
    if (!wanted || !made || !fitting) goto out;
    for (char *p = wanted; *p != '.'; p++) *p = (char) tolower ((unsigned char) *p);

    for (size_t i = 0; i < file->n; i++) {
        const char *text = file->all[i].text;
        if (bgit_config_heading_of (text, &heading)) {
            inside = heading.len == section && !memcmp (heading.data, wanted, section);
            if (inside) { headed = 1; end = i + 1; }
            continue;
        }
        if (!inside || strchr ("#;", text[strspn (text, " \t\r\n")])) continue;
        end = i + 1;
        if (how != BGIT_CONFIG_ADD && bgit_config_is_key (text, name) &&
            bgit_config_value_fits (change, pattern, text))
            fitting[n++] = i;
    }
    if (n > 1 && (how == BGIT_CONFIG_SET || how == BGIT_CONFIG_UNSET)) {
        rc = BGIT_CONFIG_SEVERAL;
        goto out;
    }
    int removing = how == BGIT_CONFIG_UNSET || how == BGIT_CONFIG_UNSET_ALL;
    if (removing && !n) { rc = BGIT_CONFIG_NONE; goto out; }
    if (n) {
        for (size_t i = n; i-- > 0; ) {
            bgit_config_piece_drop (file, fitting[i]);
            /* The new one stands where the last one was; a list, at the first. */
            if (!removing && *made && i == (how == BGIT_CONFIG_LIST ? 0 : n - 1) &&
                bgit_config_piece_put (file, fitting[i], made, strlen (made), 0) < 0) goto out;
        }
        /* Where a heading went with all that was under it, nothing is left to do. */
        size_t gone = SIZE_MAX;
        for (size_t i = n; removing && i-- > 0; ) {
            size_t at = fitting[i] - i;
            if (at > gone) continue;
            size_t now = bgit_config_tidy (file, at, &heading, wanted);
            if (now < gone) gone = now;
        }
    } else if (*made) {
        if (!headed) {
            size_t size = 2 * section + 8;
            char *title = malloc (size), *typed = strndup (change->key, section - 1);
            if (title && typed) {
                bgit_config_heading (typed, title, size - 1);
                strcat (title, "\n");
            }
            int put = title && typed
                      ? bgit_config_piece_put (file, file->n, title, strlen (title), 0) : -1;
            free (title);
            free (typed);
            if (put < 0) goto out;
            end = file->n;
        }
        if (bgit_config_piece_put (file, end, made, strlen (made), 0) < 0) goto out;
    }
    rc = 0;
out:
    free (wanted);
    free (made);
    free (fitting);
    free (heading.data);
    return rc;
}

int
bgit_config_change_file (const char *path, const struct bgit_config_change *change)
{
    char real[4096], shown[8192];
    struct bgit_config_pieces file = { NULL, 0, 0 };
    regex_t pattern;
    int with_pattern = change->pattern && !change->fixed, rc = -1;
    if (bgit_config_key_wrong (change->key)) {
        builtin_error ("invalid key: %s", change->key);
        return -1;
    }
    if (with_pattern && bgit_config_pattern (&pattern, change->pattern) < 0) return BGIT_CONFIG_PATTERN;
    bgit_lock lock;
    if (bgit_config_lock (&lock, path, real, sizeof real) < 0) goto out;
    /* What cannot be read is not changed either. */
    bgit_config before;
    memset (&before, 0, sizeof before);
    int read = bgit_config_read_alone (&before, path, 2);
    bgit_config_release (&before);
    if (read < 0) { rc = BGIT_CONFIG_UNREADABLE; goto unlock; }
    FILE *f = fopen (real, "r");
    if ((!f && errno != ENOENT) || (f && bgit_config_pieces_read (&file, f) < 0)) {
        int why = errno;
        fflush (stdout);
        fprintf (stderr, "error: could not read config file %s: %s\n",
                 bgit_config_shown_path (path, shown, sizeof shown), strerror (why));
        if (f) fclose (f);
        goto unlock;
    }
    if (f) fclose (f);
    if ((rc = bgit_config_change_pieces (&file, change, with_pattern ? &pattern : NULL))) goto unlock;
    int open_line = 0;
    for (size_t i = 0; i < file.n && !rc; i++) {
        const struct bgit_config_piece *piece = &file.all[i];
        size_t len = strlen (piece->text);
        if (open_line && !piece->joined) rc = bgit_lock_write (&lock, "\n", 1);
        if (!rc && len) rc = bgit_lock_write (&lock, piece->text, len);
        if (len) open_line = piece->text[len - 1] != '\n';
        if (!rc && open_line && i + 1 == file.n && !piece->last) rc = bgit_lock_write (&lock, "\n", 1);
    }
    rc = rc < 0 ? -1 : bgit_lock_commit (&lock);
unlock:
    if (rc) bgit_lock_rollback (&lock);
    bgit_config_pieces_free (&file);
out:
    if (with_pattern) regfree (&pattern);
    return rc;
}

int
bgit_config_set_file (const char *path, const char *key, const char *value,
                      int multiple)
{
    struct bgit_config_change change = { .how = multiple ? BGIT_CONFIG_ADD : BGIT_CONFIG_SET_ALL,
                                         .key = key, .values = &value, .n_values = 1 };
    return bgit_config_change_file (path, &change) ? -1 : 0;
}

int
bgit_config_unset_file (const char *path, const char *key)
{
    struct bgit_config_change change = { .how = BGIT_CONFIG_UNSET_ALL, .key = key };
    int rc = bgit_config_change_file (path, &change);
    return rc && rc != BGIT_CONFIG_NONE ? -1 : 0;
}

int
bgit_config_set_all_file (const char *path, const char *key, const char *const *values, size_t n)
{
    struct bgit_config_change change = { .how = BGIT_CONFIG_LIST, .key = key, .values = values,
                                         .n_values = n };
    return n ? bgit_config_change_file (path, &change) ? -1 : 0 : bgit_config_unset_file (path, key);
}

int
bgit_config_remove_section_file (const char *path, const char *section)
{
    return bgit_config_move_section_file (path, section, NULL, 0);
}

/* One of the zones git writes: "Z", "+hh", "+hhmm" or "+hh:mm". Returns the
   offset in seconds and how many characters it read, or -1; 1 for a number
   that is no zone, which is to be passed over. */
static int
bgit_date_zone (const char *text, long *offset, size_t *read)
{
    static const struct { const char *name; int hours; } zones[] = {
        { "IDLW", -12 }, { "NT", -11 }, { "CAT", -10 }, { "HST", -10 }, { "HDT", -9 },
        { "YST", -9 }, { "PST", -8 }, { "YDT", -8 }, { "MST", -7 }, { "PDT", -7 }, { "MDT", -6 }, { "CST", -6 },
        { "CDT", -5 }, { "EST", -5 }, { "EDT", -4 }, { "AST", -3 }, { "ADT", -2 },
        { "WAT", -1 }, { "GMT", 0 }, { "UTC", 0 }, { "WET", 0 }, { "BST", 1 },
        { "CET", 1 }, { "FWT", 1 }, { "MET", 1 }, { "MEWT", 1 }, { "CEST", 2 },
        { "EET", 2 }, { "FST", 2 }, { "MESZ", 2 }, { "MEST", 2 }, { "EEST", 3 },
        { "WAST", 7 }, { "CCT", 8 }, { "JST", 9 }, { "EAST", 10 }, { "GST", 10 },
        { "EADT", 11 }, { "IDLE", 12 }, { "NZST", 12 }, { "NZT", 12 }, { "NZDT", 13 }
    };
    size_t word = 0;
    while (isalpha ((unsigned char) text[word])) word++;
    for (size_t i = 0; word > 1 && i < sizeof zones / sizeof *zones; i++)
        if (strlen (zones[i].name) == word && !strncasecmp (text, zones[i].name, word)) {
            /* "GMT+0200" is what stands behind the name. */
            if (!zones[i].hours && bgit_date_zone (text + word, offset, read) == 0 &&
                *read >= 5) {
                *read += word;
                return 0;
            }
            *offset = zones[i].hours * 3600L;
            *read = word;
            return 0;
        }
    if ((*text == 'Z' || *text == 'z') && word == 1) {
        *offset = 0;
        *read = 1;
        return 0;
    }
    if (*text != '+' && *text != '-') return -1;
    int sign = *text == '-' ? -1 : 1;
    const char *at = text + 1;
    if (!isdigit ((unsigned char) *at)) return -1;
    long value = 0, minutes = 0;
    size_t digits = strspn (at, "0123456789");
    if (digits <= 4) value = atol (at);
    at += digits;
    if (*at == ':' && isdigit ((unsigned char) at[1])) {
        size_t more = strspn (at + 1, "0123456789");
        minutes = more == 2 && digits == 2 ? atol (at + 1) : 60;
        at += 1 + more;
    } else if (digits == 4) {
        minutes = value % 100;
        value /= 100;
    } else if (digits != 2) minutes = 60;
    *read = (size_t) (at - text);
    if (value > 23 || minutes > 59) return 1;
    *offset = sign * (value * 3600 + minutes * 60);
    return 0;
}

/* The month a name stands for, 1 to 12, or 0. */
static int
bgit_date_month (const char *text)
{
    static const char *const names[] = { "jan", "feb", "mar", "apr", "may",
                                         "jun", "jul", "aug", "sep", "oct",
                                         "nov", "dec" };
    for (int i = 0; i < 12; i++)
        if (tolower ((unsigned char) text[0]) == names[i][0] &&
            tolower ((unsigned char) text[1]) == names[i][1] &&
            tolower ((unsigned char) text[2]) == names[i][2])
            return i + 1;
    return 0;
}

/* Write a moment the way git writes one in an object: the seconds since the
   epoch, then the zone it was named in. */
static void
bgit_date_written (long long seconds, long offset, char *out, size_t outsz)
{
    long away = offset < 0 ? -offset : offset;
    snprintf (out, outsz, "%lld %c%02ld%02ld", seconds,
              offset < 0 ? '-' : '+', away / 3600, (away % 3600) / 60);
}

/* The parts of a date as RFC 2822 and ISO 8601 have them. */
static int
bgit_date_usual (const char *text, struct tm *when, int *zoned, long *offset)
{
    int year = 0, month = 0, day = 0, hour = -1, minute = 0, second = 0;
    const char *at = text;
    /* RFC 2822 starts with the day of the week, which says nothing. */
    if (isalpha ((unsigned char) at[0]) && isalpha ((unsigned char) at[1]) &&
        isalpha ((unsigned char) at[2]) && !bgit_date_month (at)) {
        while (*at && *at != ' ') at++;
        while (*at == ' ') at++;
    }
    if (isdigit ((unsigned char) at[0]) && isdigit ((unsigned char) at[1]) &&
        isdigit ((unsigned char) at[2]) && isdigit ((unsigned char) at[3])) {
        /* A year first: YYYY-MM-DD, with any of -, . or / between. */
        year = atoi (at);
        at += 4;
        if (*at != '-' && *at != '.' && *at != '/') return -1;
        at++;
        if (!isdigit ((unsigned char) *at)) return -1;
        month = atoi (at);
        while (isdigit ((unsigned char) *at)) at++;
        if (*at != '-' && *at != '.' && *at != '/') return -1;
        at++;
        if (!isdigit ((unsigned char) *at)) return -1;
        day = atoi (at);
        while (isdigit ((unsigned char) *at)) at++;
        /* Where the first of the two cannot be a month, it is the day: git
           reads the numbers for what they can be. */
        if (month > 12 && day <= 12) {
            int held = month;
            month = day;
            day = held;
        }
    } else if (isdigit ((unsigned char) at[0])) {
        /* A day first, with the month by name: DD Mon YYYY. */
        day = atoi (at);
        while (isdigit ((unsigned char) *at)) at++;
        while (*at == ' ') at++;
        month = bgit_date_month (at);
        if (!month || day < 1 || day > 31) return -1;
        while (isalpha ((unsigned char) *at)) at++;
        while (*at == ' ') at++;
        if (!isdigit ((unsigned char) *at)) return -1;
        year = atoi (at);
        while (isdigit ((unsigned char) *at)) at++;
    } else return -1;

    while (*at == ' ' || *at == 'T' || *at == 't') at++;
    if (!isdigit ((unsigned char) *at)) return -1;   /* a day is not a date */
    hour = atoi (at);
    while (isdigit ((unsigned char) *at)) at++;
    if (*at != ':') return -1;
    at++;
    if (!isdigit ((unsigned char) *at)) return -1;
    minute = atoi (at);
    while (isdigit ((unsigned char) *at)) at++;
    if (*at == ':') {
        at++;
        if (!isdigit ((unsigned char) *at)) return -1;
        second = atoi (at);
        while (isdigit ((unsigned char) *at)) at++;
    }
    while (*at == ' ') at++;
    if (hour > 24 || minute > 59 || second > 60) return -1;
    /* A clock of twelve hours is read below. */
    for (const char *word = at; *word; word++)
        if ((word == at || !isalpha ((unsigned char) word[-1])) && strchr ("aApP", *word) &&
            (word[1] == 'm' || word[1] == 'M') && !isalpha ((unsigned char) word[2]))
            return -1;

    if (*at) {
        size_t read = 0;
        int zone = bgit_date_zone (at, offset, &read);
        if (zone == 0) *zoned = 1;
        else if (zone < 0) {
            /* A zone nobody knows by that name says nothing. */
            while (isalnum ((unsigned char) at[read])) read++;
            if (!read) return -1;
        }
        at += read;
        while (*at == ' ' || *at == '\t') at++;
        /* Mail repeats the zone's name behind its number. */
        if (*at == '(') at += strcspn (at, ")") + (strchr (at, ')') != NULL);
        while (*at == ' ' || *at == '\t') at++;
        if (*at) return -1;
    }
    memset (when, 0, sizeof *when);
    when->tm_year = year;
    when->tm_mon = month;
    when->tm_mday = day;
    when->tm_hour = hour;
    when->tm_min = minute;
    when->tm_sec = second;
    return 0;
}

/* A date whose parts stand in some other order, as in "Tue Nov 14 22:13:20 2023
   +0100" or "11/14/2023 10:13 pm". Words that say nothing are passed over.
   Returns 0 with the parts filled in; it takes a month, a year and a time.
   A number of nine digits and more is a moment, put into STAMP. */
static int
bgit_date_loose (const char *at, struct tm *when, int *zoned, long *offset,
                 long long *stamp)
{
    int numbers = 0, year = 0, month = 0, day = 0, hour = -1, minute = 0, second = 0, half = 0;
    char before = ' ';
    while (*at) {
        size_t read = 0;
        if (isalpha ((unsigned char) *at)) {
            while (isalpha ((unsigned char) at[read])) read++;
            int named = read >= 3 ? bgit_date_month (at) : 0;
            if (named && !month) month = named;
            else if (read == 2 && !strncasecmp (at, "am", 2)) half = 1;
            else if (read == 2 && !strncasecmp (at, "pm", 2)) half = 2;
            else if ((read > 1 || hour >= 0) && bgit_date_zone (at, offset, &read) == 0)
                *zoned = 1;
        } else if (isdigit ((unsigned char) *at)) {
            char *end;
            long first = strtol (at, &end, 10);
            size_t digits = (size_t) (end - at);
            if (first >= 100000000) *stamp = first;
            else if (*end == ':' && isdigit ((unsigned char) end[1]) && hour < 0) {
                char *next;
                long minutes = strtol (end + 1, &next, 10), seconds = 0;
                if (*next == ':' && isdigit ((unsigned char) next[1]))
                    seconds = strtol (next + 1, &next, 10);
                /* What is no time may have one behind its first number. */
                if (first > 24 || minutes > 59 || seconds > 60) end++;
                else {
                    hour = (int) first;
                    minute = (int) minutes;
                    second = (int) seconds;
                    end = next;
                    if (*end == '.') end += 1 + strspn (end + 1, "0123456789");
                }
            } else if (strchr ("-/.", *end) && *end && isdigit ((unsigned char) end[1])) {
                char mark = *end;
                long next = strtol (end + 1, &end, 10), last = 0;
                if (*end != mark || !isdigit ((unsigned char) end[1])) return -1;
                last = strtol (end + 1, &end, 10);
                int by_day = mark == '.' || (first > 12 && next <= 12);
                year = (int) (first > 70 ? first : last);
                month = (int) (first > 70 ? next : by_day ? next : first);
                day = (int) (first > 70 ? last : by_day ? first : next);
                if (month > 12) { int held = month; month = day; day = held; }
                numbers = 1;
            } else if (digits == 8 && !year) {
                year = (int) (first / 10000);
                month = (int) (first / 100 % 100);
                day = (int) (first % 100);
            } else if (hour < 0 && (before == 'T' || before == 't') && !(digits & 1) &&
                       digits <= 6) {
                long value = first * (digits == 2 ? 10000 : digits == 4 ? 100 : 1);
                hour = (int) (value / 10000);
                minute = (int) (value / 100 % 100);
                second = (int) (value % 100);
            } else if (digits == 4 && year < 100) year = (int) first;
            else if (digits <= 2 && !day && first >= 1 && first <= 31) day = (int) first;
            else if (digits == 2 && !year && first >= 70) year = (int) first;
            read = (size_t) (end - at);
        } else if (*at == '+' || *at == '-') {
            if (bgit_date_zone (at, offset, &read) == 0) *zoned = 1;
        } else if (*at == '(') read = strcspn (at, ")");
        if (!read) read = 1;
        before = at[read - 1];
        at += read;
    }
    if (half && hour >= 0) hour = hour % 12 + (half == 2 ? 12 : 0);
    if (*stamp >= 0) return 0;
    if (!year || !month || (!day && numbers) || hour < 0) return -1;
    /* Without a day it is two days before the first, as git counts. */
    if (!day) day = -1;
    memset (when, 0, sizeof *when);
    when->tm_year = year;
    when->tm_mon = month;
    when->tm_mday = day;
    when->tm_hour = hour;
    when->tm_min = minute;
    when->tm_sec = second;
    return 0;
}

/* The last moment of 2099, which is where git's calendar ends. */
#define BGIT_DATE_LAST 4102444799LL

/* A date and time named exactly, which is all git accepts for an author or
   committer line: the raw form it writes itself, "@<seconds>", a date and
   time with -, . or / between the parts of the day and an optional zone, or
   the RFC 2822 form with the month by name. A day with no time of it, and
   anything relative, is not a date git takes here. Returns 0 and fills OUT
   with "<seconds> <+hhmm>", or -1. */
int
bgit_date_raw (const char *text, char *out, size_t outsz)
{
    while (*text == ' ' || *text == '\t') text++;
    if (!*text) return -1;

    /* The raw form, an @ in front, is taken as it stands. */
    if (*text == '@' && isdigit ((unsigned char) text[1])) {
        char *end;
        errno = 0;
        long long seconds = strtoll (text + 1, &end, 10);
        if (*end == ' ' && (end[1] == '+' || end[1] == '-') &&
            strspn (end + 2, "0123456789") == 4 && !end[6]) {
            if (errno) return -1;
            snprintf (out, outsz, "%lld %s", seconds, end + 1);
            return 0;
        }
    }

    struct tm when;
    long offset = 0;
    int named_zone = 0;
    long long seconds, stamp = -1;
    if (bgit_date_usual (text, &when, &named_zone, &offset) < 0) {
        named_zone = 0;
        if (bgit_date_loose (text, &when, &named_zone, &offset, &stamp) < 0) return -1;
    }
    if (stamp >= 0) {
        time_t then = (time_t) stamp;
        struct tm here;
        if (stamp > BGIT_DATE_LAST) return -1;
        if (!named_zone && localtime_r (&then, &here)) offset = here.tm_gmtoff;
        bgit_date_written (stamp, offset, out, outsz);
        return 0;
    }
    int year = when.tm_year, month = when.tm_mon;
    if (year >= 70 && year < 100) year += 1900;
    if (year < 1970 || month < 1 || month > 12 || !when.tm_mday || when.tm_mday > 31 ||
        when.tm_hour > 24 || when.tm_min > 59 || when.tm_sec > 60)
        return -1;
    when.tm_year = year - 1900;
    when.tm_mon = month - 1;
    when.tm_isdst = -1;
    if (named_zone) {
        /* The wall clock was that zone's, so the moment is that many
           seconds the other way. */
        seconds = (long long) timegm (&when) - offset;
    } else {
        time_t local = mktime (&when);
        if (local == (time_t) -1) return -1;
        seconds = (long long) local;
        struct tm here;
        if (localtime_r (&local, &here)) offset = here.tm_gmtoff;
    }
    if (seconds < 0 || seconds > BGIT_DATE_LAST) return -1;
    bgit_date_written (seconds, offset, out, outsz);
    return 0;
}

int
bgit_ident (const bgit_config *cfg, int committer, char *out, size_t outsz)
{
    char held_name[4096], held_email[4096], held_date[64];
    const char *name = bgit_env (committer ? "GIT_COMMITTER_NAME"
                                           : "GIT_AUTHOR_NAME",
                                 held_name, sizeof held_name);
    const char *email = bgit_env (committer ? "GIT_COMMITTER_EMAIL"
                                            : "GIT_AUTHOR_EMAIL",
                                  held_email, sizeof held_email);
    const char *date = bgit_env (committer ? "GIT_COMMITTER_DATE"
                                           : "GIT_AUTHOR_DATE",
                                 held_date, sizeof held_date);
    /* A part of a name is another name. */
    if ((name && strlen (name) + 1 >= sizeof held_name) ||
        (email && strlen (email) + 1 >= sizeof held_email)) return -1;
    if (!name && cfg) name = bgit_config_get (cfg, "user.name");
    if (!email && cfg) email = bgit_config_get (cfg, "user.email");
    if (!name || !*name) name = "bash-os";
    if (!email || !*email) email = "bash-os@localhost";

    char when[64];
    if (date && *date) {
        /* git takes a moment named exactly and nothing else, and says so
           rather than going on with the wrong one. */
        if (bgit_date_raw (date, when, sizeof when) < 0) return -2;
        return snprintf (out, outsz, "%s <%s> %s", name, email, when) <
               (int) outsz ? 0 : -1;
    }
    time_t now = time (NULL);
    struct tm local;
    long offset = 0;
    if (localtime_r (&now, &local)) offset = local.tm_gmtoff;
    long absolute = offset < 0 ? -offset : offset;
    snprintf (when, sizeof when, "%lld %c%02ld%02ld", (long long) now,
              offset < 0 ? '-' : '+', absolute / 3600, (absolute % 3600) / 60);
    return snprintf (out, outsz, "%s <%s> %s", name, email, when) <
           (int) outsz ? 0 : -1;
}

/* A section's heading as it is written: [branch "name"]. */
static void
bgit_config_heading (const char *name, char *out, size_t size)
{
    const char *dot = strchr (name, '.');
    size_t at = (size_t) snprintf (out, size, "[%.*s", dot ? (int) (dot - name)
                                                           : (int) strlen (name), name);
    if (dot) {
        at += (size_t) snprintf (out + at, size - at, " \"");
        for (dot++; *dot && at + 4 < size; dot++) {
            if (*dot == '"' || *dot == '\\') out[at++] = '\\';
            out[at++] = *dot;
        }
        out[at++] = '"';
    }
    snprintf (out + at, size - at, "]");
}

int
bgit_config_move_section_file (const char *path, const char *from, const char *to,
                               int copy)
{
    char heading[8600];
    size_t name = strlen (from);
    bgit_buf here = {0};
    if (to) bgit_config_heading (to, heading, sizeof heading);

    char real[4096];
    bgit_lock lock;
    if (access (path, F_OK) < 0) return 1;
    if (bgit_config_lock (&lock, path, real, sizeof real) < 0) return -1;
    FILE *in = bgit_fopen (real, "r");
    if (!in) {
        char shown[8192];
        int why = errno;
        fprintf (stderr, "error: could not read config file %s: %s\n",
                 bgit_config_shown_path (path, shown, sizeof shown), strerror (why));
        bgit_lock_rollback (&lock);
        return -1;
    }
    char *text = NULL, *again = NULL, *line = NULL;
    size_t text_len = 0, again_len = 0, cap = 0;
    ssize_t len;
    FILE *out = open_memstream (&text, &text_len);
    FILE *second = open_memstream (&again, &again_len);
    int found = 0, inside = 0, rc = -1;
    if (!out || !second) goto done;
    while ((len = bgit_getline (&line, &cap, in)) > 0) {
        const char *at = line + strspn (line, " \t");
        if (*at == '[') {
            /* A copy stands right behind the section it is of. */
            if (inside && copy) {
                fflush (second);
                fwrite (again, 1, again_len, out);
                rewind (second);
            }
            const char *rest = bgit_config_heading_of (line, &here);
            /* The first part is to be written the same way, as git wants it. */
            size_t part = strcspn (from, ".");
            inside = rest && here.len == name + 1 && !strncmp (at + 1, from, part) &&
                     !strncmp (here.data + part, from + part, name - part);
            if (inside) {
                found = 1;
                if (!to) continue;
                fprintf (copy ? second : out, "%s%s", heading, rest);
                if (copy) fwrite (line, 1, (size_t) len, out);
                continue;
            }
        }
        if (inside && !to) continue;
        fwrite (line, 1, (size_t) len, out);
        if (inside && copy) fwrite (line, 1, (size_t) len, second);
    }
    fflush (second);
    if (inside && copy) fwrite (again, 1, again_len, out);
    if (ferror (in) || fflush (out)) goto done;
    rc = 1;
    if (!found) goto done;
    rc = bgit_lock_write (&lock, text, text_len) < 0 ? -1 : bgit_lock_commit (&lock);
done:
    bgit_lock_rollback (&lock);
    fclose (in);
    if (out) fclose (out);
    if (second) fclose (second);
    free (line);
    free (text);
    free (again);
    free (here.data);
    return rc;
}
