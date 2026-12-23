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
#include <time.h>
#include <sys/stat.h>

#include "loadables.h"

#include "config.h"
#include "lock.h"
#include "repo.h"

#define BGIT_CONFIG_INCLUDE_DEPTH 10

static char *
bgit_config_join (const char *a, const char *b)
{
    size_t n = strlen (a) + 1 + strlen (b) + 1;
    char *out = malloc (n);
    if (out) snprintf (out, n, "%s/%s", a, b);
    return out;
}

static int
bgit_config_add (bgit_config *cfg, const char *key, const char *value, int level)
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
    e->level = level;
    if (!e->key || (value && !e->value)) {
        free (e->key); free (e->value);
        return -1;
    }
    cfg->n++;
    return 0;
}

/* A growing string, for values assembled from escapes and continuations. */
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

static int bgit_config_parse_with (bgit_config *cfg, const char *path, const char *text,
                                   int level, int depth, char *names, size_t room);

/* Parse one file's text. Sections, subsections, values with quotes,
   escapes, comments and continuations, and include.path. */
static int
bgit_config_parse (bgit_config *cfg, const char *path, const char *text,
                   int level, int depth)
{
    /* No name in the text is longer than the text. */
    size_t room = strlen (text) + 4;
    char *names = calloc (room, 7);
    if (!names) return -1;
    int rc = bgit_config_parse_with (cfg, path, text, level, depth, names, room);
    free (names);
    return rc;
}

/* The work behind it, with room for seven names of ROOM bytes in NAMES. */
static int
bgit_config_parse_with (bgit_config *cfg, const char *path, const char *text,
                        int level, int depth, char *names, size_t room)
{
    char *name = names, *subsection = names + room, *key = names + 2 * room;
    char *section = names + 3 * room, *full = names + 5 * room;
    const char *p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        if (*p == '#' || *p == ';') {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (*p == '[') {
            p++;
            size_t n = 0;
            while (*p && *p != ']' && *p != '"' && !isspace ((unsigned char) *p)) {
                if (n + 1 < room)
                    name[n++] = (char) tolower ((unsigned char) *p);
                p++;
            }
            name[n] = '\0';
            while (*p == ' ' || *p == '\t') p++;
            size_t sn = 0;
            *subsection = '\0';
            if (*p == '"') {
                p++;
                while (*p && *p != '"') {
                    if (*p == '\\' && p[1]) p++;
                    if (sn + 1 < room) subsection[sn++] = *p;
                    p++;
                }
                subsection[sn] = '\0';
                if (*p == '"') p++;
                while (*p == ' ' || *p == '\t') p++;
            }
            if (*p != ']') {
                builtin_error ("bad config line in %s", path);
                return -1;
            }
            p++;
            if (sn)
                snprintf (section, 2 * room, "%s.%s.", name, subsection);
            else
                snprintf (section, 2 * room, "%s.", name);
            continue;
        }
        /* A key, and the value that may follow it. */
        size_t kn = 0;
        while (*p && (isalnum ((unsigned char) *p) || *p == '-')) {
            if (kn + 1 < room)
                key[kn++] = (char) tolower ((unsigned char) *p);
            p++;
        }
        key[kn] = '\0';
        if (!kn) {
            builtin_error ("bad config line in %s", path);
            return -1;
        }
        while (*p == ' ' || *p == '\t') p++;
        bgit_buf value = {0};
        int has_value = 0;
        if (*p == '=') {
            has_value = 1;
            p++;
            while (*p == ' ' || *p == '\t') p++;
            int quoted = 0;
            size_t trailing = 0;   /* unquoted whitespace, dropped if the value ends */
            while (*p) {
                if (*p == '\n') { p++; break; }
                if (*p == '\\') {
                    p++;
                    if (*p == '\n') { p++; continue; }   /* continuation */
                    char c = *p;
                    char decoded = c == 'n' ? '\n' : c == 't' ? '\t'
                                 : c == 'b' ? '\b' : c;
                    if (!c) break;
                    for (size_t i = 0; i < trailing; i++) bgit_buf_putc (&value, ' ');
                    trailing = 0;
                    if (bgit_buf_putc (&value, decoded) < 0) { free (value.data); return -1; }
                    p++;
                    continue;
                }
                if (*p == '"') { quoted = !quoted; p++; continue; }
                if (!quoted && (*p == '#' || *p == ';')) {
                    while (*p && *p != '\n') p++;
                    break;
                }
                if (!quoted && (*p == ' ' || *p == '\t')) { trailing++; p++; continue; }
                for (size_t i = 0; i < trailing; i++) bgit_buf_putc (&value, ' ');
                trailing = 0;
                if (bgit_buf_putc (&value, *p) < 0) { free (value.data); return -1; }
                p++;
            }
        } else {
            while (*p && *p != '\n') {
                if (*p == '#' || *p == ';') break;
                if (!isspace ((unsigned char) *p)) {
                    builtin_error ("bad config line in %s", path);
                    free (value.data);
                    return -1;
                }
                p++;
            }
            while (*p && *p != '\n') p++;
        }
        snprintf (full, 2 * room, "%s%s", section, key);
        if (bgit_config_add (cfg, full, has_value ? (value.data ? value.data : "") : NULL,
                             level) < 0) {
            free (value.data);
            return -1;
        }
        /* include.path pulls in another file at this point. */
        if (strcmp (full, "include.path") == 0 && value.data && depth < BGIT_CONFIG_INCLUDE_DEPTH) {
            char *included;
            if (value.data[0] == '/') {
                included = strdup (value.data);
            } else if (value.data[0] == '~' && value.data[1] == '/' && getenv ("HOME")) {
                included = bgit_config_join (getenv ("HOME"), value.data + 2);
            } else {
                char dir[4096];
                snprintf (dir, sizeof dir, "%s", path);
                char *slash = strrchr (dir, '/');
                if (slash) *slash = '\0'; else snprintf (dir, sizeof dir, ".");
                included = bgit_config_join (dir, value.data);
            }
            if (included) {
                char *text2 = NULL;
                FILE *f = bgit_fopen (included, "r");
                if (f) {
                    size_t cap = 4096, len = 0;
                    text2 = malloc (cap);
                    if (text2) {
                        size_t got;
                        while ((got = fread (text2 + len, 1, cap - len - 1, f)) > 0) {
                            len += got;
                            if (len + 1 >= cap) {
                                cap *= 2;
                                char *grown = realloc (text2, cap);
                                if (!grown) break;
                                text2 = grown;
                            }
                        }
                        bgit_ended (f, errno);
                        text2[len] = '\0';
                    }
                    fclose (f);
                }
                if (text2) bgit_config_parse (cfg, included, text2, level, depth + 1);
                free (text2);
                free (included);
            }
        }
        free (value.data);
    }
    return 0;
}

static int
bgit_config_read_at (bgit_config *cfg, const char *path, int level, int depth)
{
    FILE *f = fopen (path, "r");
    /* One of the user that is closed to this program counts for nothing. */
    if (!f && errno == EACCES && level != 0 && level != 1) bgit_fopen (path, "r");
    else if (!f && errno != EACCES) bgit_fopen (path, "r");
    if (!f) return 1;
    size_t cap = 4096, len = 0;
    char *text = malloc (cap);
    if (!text) { fclose (f); return -1; }
    size_t got;
    while ((got = fread (text + len, 1, cap - len - 1, f)) > 0) {
        len += got;
        if (len + 1 >= cap) {
            cap *= 2;
            char *grown = realloc (text, cap);
            if (!grown) { free (text); fclose (f); return -1; }
            text = grown;
        }
    }
    bgit_ended (f, errno);
    text[len] = '\0';
    fclose (f);
    int rc = bgit_config_parse (cfg, path, text, level, depth);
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
    return bgit_config_read_at (cfg, path, level, 0);
}

/* The file at PATH without those it includes. */
int
bgit_config_read_alone (bgit_config *cfg, const char *path, int level)
{
    return bgit_config_read_at (cfg, path, level, BGIT_CONFIG_INCLUDE_DEPTH);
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
    int got = bgit_config_read_file (&cfg, path, 2), rc = 0;
    if (got) {
        bgit_config_release (&cfg);
        if (got > 0) return 0;
        snprintf (why, whysz, "cannot read the configuration of the repository");
        return 1;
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

int
bgit_repo_precious (const bgit_config *cfg)
{
    return bgit_config_own_bool (cfg, "extensions.preciousobjects");
}

const char *const *bgit_config_given;
size_t bgit_config_n_given;

int
bgit_config_load (bgit_config *cfg, const bgit_repo *repo,
                  const char *const *overrides, size_t n_overrides)
{
    memset (cfg, 0, sizeof *cfg);
    char path[4096];
    if (bgit_config_no_system () != 1 && bgit_config_system_file (path, sizeof path) == 0)
        bgit_config_read_file (cfg, path, 0);
    char other[4096] = "";
    if (!getenv ("GIT_CONFIG_GLOBAL") && bgit_config_xdg_file (other, sizeof other) == 0)
        bgit_config_read_file (cfg, other, 1);
    if (bgit_config_global_file (path, sizeof path) == 0 && strcmp (path, other))
        bgit_config_read_file (cfg, path, 1);
    if (repo && bgit_config_repo_file (repo, path, sizeof path) == 0)
        bgit_config_read_file (cfg, path, 2);
    /* What only this worktree is told, where the repository says so. */
    if (repo && bgit_config_own_bool (cfg, "extensions.worktreeconfig") &&
        snprintf (path, sizeof path, "%s/config.worktree", repo->git_dir) < (int) sizeof path)
        bgit_config_read_file (cfg, path, 2);
    for (size_t i = 0; i < n_overrides; i++) {
        const char *end = strchrnul (overrides[i], '\n');
        char *key = strndup (overrides[i], (size_t) (end - overrides[i]));
        if (!key) return -1;
        /* A subsection keeps its case; the rest is folded. */
        char *first = strchr (key, '.'), *last = strrchr (key, '.');
        for (char *p = key; *p; p++)
            if (!first || p < first || p > last) *p = (char) tolower ((unsigned char) *p);
        int rc = bgit_config_add (cfg, key, *end ? end + 1 : NULL, 3);
        free (key);
        if (rc < 0) return -1;
    }
    return 0;
}

void
bgit_config_release (bgit_config *cfg)
{
    if (!cfg) return;
    for (size_t i = 0; i < cfg->n; i++) {
        free (cfg->entries[i].key);
        free (cfg->entries[i].value);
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

/* Split "section.subsection.key" into its parts. The subsection, if any, is
   everything between the first and last dot. */
static int
bgit_config_split (const char *key, char *section, size_t section_sz,
                   char *subsection, size_t subsection_sz,
                   char *name, size_t name_sz)
{
    const char *first = strchr (key, '.');
    const char *last = strrchr (key, '.');
    if (bgit_config_key_wrong (key)) return -1;
    size_t sn = (size_t) (first - key);
    if (sn >= section_sz) return -1;
    memcpy (section, key, sn);
    section[sn] = '\0';
    for (char *p = section; *p; p++) *p = (char) tolower ((unsigned char) *p);
    /* The variable's name keeps the case it was typed in, as git writes it;
       matching is case-insensitive either way. */
    snprintf (name, name_sz, "%s", last + 1);
    if (first == last) {
        subsection[0] = '\0';
    } else {
        size_t len = (size_t) (last - first - 1);
        if (len >= subsection_sz) return -1;
        memcpy (subsection, first + 1, len);
        subsection[len] = '\0';
    }
    return 0;
}

/* A value needs quoting when it has edge whitespace or a comment character. */
static void
bgit_config_quote (const char *value, char *out, size_t outsz)
{
    /* Quotes keep a space at an end and what would begin a comment; the rest
       does with a backslash. */
    int needs = *value && (value[0] == ' ' || value[strlen (value) - 1] == ' ' ||
                           strpbrk (value, "#;\r") != NULL);
    size_t w = 0;
    if (needs && w + 1 < outsz) out[w++] = '"';
    for (const char *p = value; *p && w + 3 < outsz; p++) {
        if (*p == '"' || *p == '\\') { out[w++] = '\\'; out[w++] = *p; }
        else if (*p == '\n') { out[w++] = '\\'; out[w++] = 'n'; }
        else if (*p == '\t') { out[w++] = '\\'; out[w++] = 't'; }
        else out[w++] = *p;
    }
    if (needs && w + 1 < outsz) out[w++] = '"';
    out[w] = '\0';
}

/* If LINE is the header of the section we want, what follows it on the line,
   else NULL. A quote and a backslash in the name stand behind a backslash
   there; a bracket stands as it is. */
static const char *
bgit_config_section_rest (const char *line, const char *section,
                          const char *subsection)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '[') return NULL;
    p++;
    size_t n = strlen (section);
    if (strncasecmp (p, section, n) != 0) return NULL;
    p += n;
    while (*p == ' ' || *p == '\t') p++;
    if (*subsection) {
        if (*p != '"') return NULL;
        p++;
        for (; *subsection; subsection++, p++) {
            if (*p == '"') return NULL;
            if (*p == '\\' && p[1]) p++;
            if (*p != *subsection) return NULL;
        }
        if (*p != '"') return NULL;
        p++;
        while (*p == ' ' || *p == '\t') p++;
    }
    return *p == ']' ? p + 1 : NULL;
}

static int
bgit_config_is_section (const char *line, const char *section, const char *subsection)
{
    return bgit_config_section_rest (line, section, subsection) != NULL;
}

/* Is LINE "name = ..." for the key we want? */
static int
bgit_config_is_key (const char *line, const char *name)
{
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    size_t n = strlen (name);
    if (strncasecmp (p, name, n) != 0) return 0;
    p += n;
    while (*p == ' ' || *p == '\t') p++;
    return *p == '=' || *p == '\n' || *p == '\0';
}

/* Lock the file PATH names, or the one it is a link to, whose name goes to
   REAL: from before it is read until the new one is there. */
static int
bgit_config_lock (bgit_lock *lock, const char *path, char *real, size_t size)
{
    char *found = realpath (path, NULL);
    struct stat st;
    int fits = snprintf (real, size, "%s", found ? found : path) < (int) size;
    free (found);
    if (!fits) return -1;
    if (bgit_lock_try (lock, real, 0) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: could not lock config file %s: %s\n", path, strerror (errno));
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

/* Rewrite PATH with the key set, added or removed. */
static int
bgit_config_edit (const char *path, const char *key, const char *value,
                  int multiple, int remove)
{
    char section[256], subsection[512], name[256];
    if (bgit_config_split (key, section, sizeof section, subsection,
                           sizeof subsection, name, sizeof name) < 0) {
        builtin_error ("invalid key: %s", key);
        return -1;
    }
    char **lines = NULL, *buf = NULL, *quoted = NULL, *made = NULL;
    size_t n = 0, cap = 0, room = 0;
    char real[4096];
    bgit_lock lock;
    if (bgit_config_lock (&lock, path, real, sizeof real) < 0) return -1;
    FILE *f = fopen (real, "r");
    if (!f && errno != ENOENT) {
        fprintf (stderr, "error: could not read config file %s: %s\n", path, strerror (errno));
        goto oom;
    }
    if (f) {
        while (bgit_getline (&buf, &room, f) >= 0) {
            if (n == cap) {
                size_t next = cap ? cap * 2 : 64;
                char **grown = realloc (lines, next * sizeof *grown);
                if (!grown) { fclose (f); goto oom; }
                lines = grown;
                cap = next;
            }
            /* A setting over several lines is one here: it stays or goes whole. */
            if (n && bgit_config_goes_on (lines[n - 1])) {
                size_t have = strlen (lines[n - 1]);
                char *longer = realloc (lines[n - 1], have + strlen (buf) + 1);
                if (!longer) { fclose (f); goto oom; }
                strcpy (longer + have, buf);
                lines[n - 1] = longer;
                continue;
            }
            lines[n] = strdup (buf);
            if (!lines[n]) { fclose (f); goto oom; }
            n++;
        }
        fclose (f);
    }

    if (value) {
        size_t size = 2 * strlen (value) + 8;
        if (!(quoted = malloc (size)) ||
            !(made = malloc (size + strlen (name) + 8))) goto oom;
        bgit_config_quote (value, quoted, size);
        sprintf (made, "\t%s = %s\n", name, quoted);
    }

    int in_section = 0, done = 0;
    size_t section_end = 0;
    int section_seen = 0;
    for (size_t i = 0; i < n; i++) {
        const char *line = lines[i];
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '[') {
            in_section = bgit_config_is_section (line, section, subsection);
            if (in_section) { section_seen = 1; section_end = i + 1; }
            continue;
        }
        if (!in_section) continue;
        section_end = i + 1;
        if (!bgit_config_is_key (line, name)) continue;
        if (remove) {
            free (lines[i]);
            memmove (lines + i, lines + i + 1, (n - i - 1) * sizeof *lines);
            n--; i--;
            done = 1;
            /* The heading goes with the last setting under it. */
            const char *next = i + 1 < n ? lines[i + 1] : "[";
            while (*next == ' ' || *next == '\t') next++;
            const char *rest = bgit_config_section_rest (lines[i], section, subsection);
            if (*next == '[' && rest && rest[strspn (rest, " \t\r\n")] == '\0') {
                free (lines[i]);
                memmove (lines + i, lines + i + 1, (n - i - 1) * sizeof *lines);
                n--; i--;
                in_section = 0;
            }
            continue;
        }
        if (multiple) continue;   /* --add leaves existing values alone */
        free (lines[i]);
        lines[i] = strdup (made);
        if (!lines[i]) goto oom;
        done = 1;
    }

    if (!remove && (!done || multiple)) {
        size_t at;
        /* What is added starts a line of its own. */
        size_t last = n ? strlen (lines[n - 1]) : 0;
        if (last && lines[n - 1][last - 1] != '\n') {
            char *whole = realloc (lines[n - 1], last + 2);
            if (!whole) goto oom;
            strcpy (whole + last, "\n");
            lines[n - 1] = whole;
        }
        if (section_seen) {
            at = section_end;
        } else {
            char where[sizeof section + sizeof subsection], header[2 * sizeof where];
            snprintf (where, sizeof where, *subsection ? "%s.%s" : "%s%s", section, subsection);
            bgit_config_heading (where, header, sizeof header - 1);
            strcat (header, "\n");
            if (n == cap) {
                size_t next = cap ? cap * 2 : 8;
                char **grown = realloc (lines, next * sizeof *grown);
                if (!grown) goto oom;
                lines = grown;
                cap = next;
            }
            lines[n] = strdup (header);
            if (!lines[n]) goto oom;
            n++;
            at = n;
        }
        if (n == cap) {
            size_t next = cap ? cap * 2 : 8;
            char **grown = realloc (lines, next * sizeof *grown);
            if (!grown) goto oom;
            lines = grown;
            cap = next;
        }
        memmove (lines + at + 1, lines + at, (n - at) * sizeof *lines);
        lines[at] = strdup (made);
        if (!lines[at]) goto oom;
        n++;
    }

    for (size_t i = 0; i < n; i++)
        if (bgit_lock_write (&lock, lines[i], strlen (lines[i])) < 0) goto oom;
    int rc = bgit_lock_commit (&lock);
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines); free (buf); free (quoted); free (made);
    return rc;
oom:
    bgit_lock_rollback (&lock);
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines); free (buf); free (quoted); free (made);
    return -1;
}

int
bgit_config_set_file (const char *path, const char *key, const char *value,
                      int multiple)
{
    return bgit_config_edit (path, key, value, multiple, 0);
}

int
bgit_config_unset_file (const char *path, const char *key)
{
    return bgit_config_edit (path, key, NULL, 0, 1);
}

int
bgit_config_remove_section_file (const char *path, const char *name)
{
    /* The section's name may carry a subsection: "remote.origin" is
       [remote "origin"], as git reads it here. */
    char section[256];
    const char *dot = strchr (name, '.'), *subsection = dot ? dot + 1 : "";
    if ((size_t) snprintf (section, sizeof section, "%.*s",
                           (int) (dot ? (size_t) (dot - name) : strlen (name)), name) >=
        sizeof section)
        return 1;
    for (char *at = section; *at; at++) *at = (char) tolower ((unsigned char) *at);

    FILE *f = bgit_fopen (path, "r");
    if (!f) return 1;
    char **lines = NULL;
    size_t n = 0, cap = 0;
    char *buf = NULL;
    size_t room = 0;
    while (bgit_getline (&buf, &room, f) >= 0) {
        if (n == cap) {
            size_t next = cap ? cap * 2 : 64;
            char **grown = realloc (lines, next * sizeof *grown);
            if (!grown) { fclose (f); goto oom; }
            lines = grown;
            cap = next;
        }
        lines[n] = strdup (buf);
        if (!lines[n]) { fclose (f); goto oom; }
        n++;
    }
    fclose (f);

    int inside = 0, found = 0;
    size_t kept = 0;
    for (size_t i = 0; i < n; i++) {
        const char *at = lines[i];
        while (*at == ' ' || *at == '\t') at++;
        if (*at == '[') {
            inside = bgit_config_is_section (lines[i], section, subsection);
            if (inside) found = 1;
        }
        if (inside) { free (lines[i]); continue; }
        lines[kept++] = lines[i];
    }
    n = kept;
    int rc = 0;
    if (found) {
        FILE *out = fopen (path, "w");
        if (!out) rc = -1;
        else {
            for (size_t i = 0; i < n; i++) fputs (lines[i], out);
            if (fclose (out) != 0) rc = -1;
        }
    }
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines);
    free (buf);
    return rc < 0 ? -1 : (found ? 0 : 1);
oom:
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines);
    free (buf);
    return -1;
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
    char section[256], subsection[4200], heading[8600];
    const char *dot = strchr (from, '.');
    snprintf (section, sizeof section, "%.*s", dot ? (int) (dot - from)
                                                   : (int) strlen (from), from);
    snprintf (subsection, sizeof subsection, "%s", dot ? dot + 1 : "");
    bgit_config_heading (to, heading, sizeof heading);

    char real[4096];
    bgit_lock lock;
    if (access (path, F_OK) < 0) return 1;
    if (bgit_config_lock (&lock, path, real, sizeof real) < 0) return -1;
    FILE *in = bgit_fopen (real, "r");
    if (!in) {
        fprintf (stderr, "error: could not read config file %s: %s\n", path, strerror (errno));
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
            const char *rest = bgit_config_section_rest (line, section, subsection);
            inside = rest != NULL;
            if (inside) {
                found = 1;
                fprintf (copy ? second : out, "%s%s", heading, rest);
                if (copy) fwrite (line, 1, (size_t) len, out);
                continue;
            }
        }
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
    return rc;
}
