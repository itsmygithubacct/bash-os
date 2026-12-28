/* SPDX-License-Identifier: MIT */
/* _git/repo.c — finding a repository and its object directories.
 *
 * See repo.h. Nothing here prints: callers report "not a git repository"
 * themselves, because each command words it differently.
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
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <strings.h>

#include "config.h"
#include "repo.h"

static char *
bgit_join (const char *a, const char *b)
{
    size_t la = strlen (a);
    int slash = la > 0 && a[la - 1] == '/';
    size_t n = la + (slash ? 0 : 1) + strlen (b) + 1;
    char *out = malloc (n);
    if (!out) return NULL;
    snprintf (out, n, "%s%s%s", a, slash ? "" : "/", b);
    return out;
}

static int
bgit_is_dir (const char *path)
{
    struct stat st;
    return path && stat (path, &st) == 0 && S_ISDIR (st.st_mode);
}

static int
bgit_is_file (const char *path)
{
    struct stat st;
    return path && stat (path, &st) == 0 && S_ISREG (st.st_mode);
}

void (*bgit_unread) (const char *path, int why);

static int
bgit_not_there (int why)
{
    return why == ENOENT || why == ENOTDIR || why == EISDIR || why == ENAMETOOLONG;
}

void
bgit_told (const char *path, int why)
{
    if (!bgit_not_there (why) && bgit_unread) bgit_unread (path, why);
    errno = why;
}

/* The name of an open file or folder, for a message. */
static void
bgit_unread_fd (int fd, int why)
{
    char link[64], name[4096];
    if (!bgit_unread) return;
    snprintf (link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink (link, name, sizeof name - 1);
    if (n < 0) n = snprintf (name, sizeof name, "a file");
    name[n] = '\0';
    bgit_unread (name, why);
}

FILE *
bgit_fopen (const char *path, const char *how)
{
    FILE *file = fopen (path, how);
    int why = errno;
    if (!file) bgit_told (path, why);
    return file;
}

int
bgit_state_slurp (const char *path, unsigned char **out, size_t *len)
{
    struct stat st;
    FILE *file = bgit_fopen (path, "re");
    *out = NULL;
    *len = 0;
    if (!file) return -1;
    size_t room = fstat (fileno (file), &st) == 0 && st.st_size > 0 ? (size_t) st.st_size + 2 : 4096;
    for (;;) {
        unsigned char *more = realloc (*out, room);
        if (!more) break;
        *out = more;
        *len += fread (*out + *len, 1, room - *len - 1, file);
        if (*len < room - 1) {
            int why = errno, bad = ferror (file);
            if (bad) bgit_told (path, why);
            fclose (file);
            (*out)[*len] = '\0';
            if (!bad) return 0;
            free (*out);
            *out = NULL;
            errno = why;
            return -1;
        }
        room *= 2;
    }
    fclose (file);
    free (*out);
    *out = NULL;
    errno = ENOMEM;
    bgit_told (path, ENOMEM);
    return -1;
}

FILE *
bgit_attr_fopen (const char *path)
{
    static char said[4096];
    FILE *file = fopen (path, "re");
    int why = errno;
    if (!file && why != EACCES) bgit_told (path, why);
    else if (!file && strcmp (said, path)) {
        snprintf (said, sizeof said, "%s", path);
        char here[4096];
        size_t len = getcwd (here, sizeof here) ? strlen (here) : 0;
        if (len > 1 && !strncmp (path, here, len) && path[len] == '/') path += len + 1;
        fflush (stdout);
        fprintf (stderr, "warning: unable to access '%s': %s\n", path, strerror (why));
    }
    return file;
}

DIR *
bgit_opendir (const char *path)
{
    DIR *dir = opendir (path);
    int why = errno;
    if (!dir) bgit_told (path, why);
    return dir;
}

struct dirent *
bgit_readdir (DIR *dir)
{
    errno = 0;
    struct dirent *entry = readdir (dir);
    if (!entry && errno && errno != ENOENT) bgit_unread_fd (dirfd (dir), errno);
    return entry;
}

/* A stream that came to an end because of an error. One that is no plain file
   is for its reader to judge. */
void
bgit_ended (FILE *file, int why)
{
    struct stat st;
    if (ferror (file) && fileno (file) >= 0 && fstat (fileno (file), &st) == 0 &&
        S_ISREG (st.st_mode))
        bgit_unread_fd (fileno (file), why);
}

ssize_t
bgit_getdelim (char **line, size_t *room, int end, FILE *file)
{
    ssize_t n = getdelim (line, room, end, file);
    if (n < 0) bgit_ended (file, errno);
    return n;
}

ssize_t
bgit_getline (char **line, size_t *room, FILE *file) { return bgit_getdelim (line, room, '\n', file); }

char *
bgit_fgets (char *out, int size, FILE *file)
{
    char *got = fgets (out, size, file);
    if (!got || ferror (file)) bgit_ended (file, errno);
    return got;
}

/* Whether the file HEAD can be read and names a ref or a commit. Another one is
   that of no repository. */
static int
bgit_is_head (const char *path)
{
    char line[4096], link[4096];
    struct stat st;
    ssize_t n = readlink (path, link, sizeof link - 1);
    if (n > 5 && !memcmp (link, "refs/", 5)) return 1;
    if (!path || stat (path, &st) != 0 || !S_ISREG (st.st_mode)) return 0;
    FILE *f = fopen (path, "r");
    if (!f && errno != EACCES && bgit_unread) bgit_unread (path, errno);
    if (!f) return 0;
    int got = bgit_fgets (line, sizeof line, f) != NULL;
    fclose (f);
    if (!got) return 0;
    if (!strncmp (line, "ref:", 4)) {
        const char *at = line + 4;
        while (*at == ' ' || *at == '\t') at++;
        return !strncmp (at, "refs/", 5);
    }
    return strspn (line, "0123456789abcdefABCDEF") >= 40;
}

/* Read a small file, trimming trailing newlines. NULL if unreadable. */
static char *
bgit_read_line_file (const char *path)
{
    FILE *f = bgit_fopen (path, "r");
    if (!f) return NULL;
    char buf[4096];
    if (!bgit_fgets (buf, sizeof buf, f)) { fclose (f); return NULL; }
    fclose (f);
    size_t n = strlen (buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    return strdup (buf);
}

/* A .git *file* says "gitdir: PATH". Relative paths are relative to the
   directory holding the file, as git resolves them. */
static char *
bgit_gitfile_target (const char *gitfile)
{
    char *line = bgit_read_line_file (gitfile);
    if (!line) return NULL;
    const char *prefix = "gitdir:";
    if (strncmp (line, prefix, strlen (prefix)) != 0) { free (line); return NULL; }
    char *value = line + strlen (prefix);
    while (*value && isspace ((unsigned char) *value)) value++;
    if (!*value) { free (line); return NULL; }
    char *target;
    if (value[0] == '/') {
        target = strdup (value);
    } else {
        char *copy = strdup (gitfile);
        if (!copy) { free (line); return NULL; }
        char *slash = strrchr (copy, '/');
        if (slash) *slash = '\0';
        else { free (copy); copy = strdup ("."); }
        target = copy ? bgit_join (copy, value) : NULL;
        free (copy);
    }
    free (line);
    if (!target) return NULL;
    char *resolved = realpath (target, NULL);
    if (resolved) { free (target); return resolved; }
    return target;
}

/* A linked worktree's git directory holds "commondir", pointing at the main
   repository's git directory, which owns refs and objects. */
static char *
bgit_common_dir (const char *git_dir)
{
    char *path = bgit_join (git_dir, "commondir");
    if (!path) return NULL;
    char *line = bgit_read_line_file (path);
    free (path);
    if (!line) return strdup (git_dir);
    char *common;
    if (line[0] == '/') {
        common = strdup (line);
    } else {
        common = bgit_join (git_dir, line);
    }
    free (line);
    if (!common) return NULL;
    char *resolved = realpath (common, NULL);
    if (resolved) { free (common); return resolved; }
    return common;
}

static int
bgit_repo_fill (const char *git_dir, const char *work_tree, bgit_repo *out)
{
    memset (out, 0, sizeof *out);
    char *resolved = realpath (git_dir, NULL);
    out->git_dir = resolved ? resolved : strdup (git_dir);
    if (!out->git_dir) return -1;
    out->common_dir = bgit_common_dir (out->git_dir);
    if (!out->common_dir) { bgit_repo_release (out); return -1; }
    /* A directory named .git is not enough. Linked worktrees keep HEAD
       locally and the object/ref directories under commondir. */
    char *head = bgit_join (out->git_dir, "HEAD");
    char *refs = bgit_join (out->common_dir, "refs");
    char *objects = bgit_join (out->common_dir, "objects");
    const char *object_override = getenv ("GIT_OBJECT_DIRECTORY");
    int valid = bgit_is_head (head) && bgit_is_dir (refs) &&
                bgit_is_dir (object_override && *object_override ?
                             object_override : objects);
    free (head); free (refs); free (objects);
    if (!valid) { bgit_repo_release (out); return -1; }
    const char *env_work = getenv ("GIT_WORK_TREE");
    if (env_work && *env_work) work_tree = env_work;
    if (work_tree && *work_tree) {
        char *w = realpath (work_tree, NULL);
        out->work_tree = w ? w : strdup (work_tree);
        if (!out->work_tree) { bgit_repo_release (out); return -1; }
    } else {
        out->bare = 1;
    }
    return 0;
}

int
bgit_repo_open (const char *git_dir, bgit_repo *out)
{
    if (!git_dir || !*git_dir) return -1;
    /* A directory holding .git is a worktree; .git itself is the git dir. */
    char *inner = bgit_join (git_dir, ".git");
    if (!inner) return -1;
    if (bgit_is_dir (inner)) {
        int rc = bgit_repo_fill (inner, git_dir, out);
        free (inner);
        return rc;
    }
    if (bgit_is_file (inner)) {
        char *target = bgit_gitfile_target (inner);
        free (inner);
        if (!target) return -1;
        int rc = bgit_repo_fill (target, git_dir, out);
        free (target);
        return rc;
    }
    free (inner);
    if (!bgit_is_dir (git_dir)) return -1;
    /* A bare repository, or a git directory named directly. */
    char *head = bgit_join (git_dir, "HEAD");
    int looks_like_repo = bgit_is_head (head);
    free (head);
    if (!looks_like_repo) return -1;
    return bgit_repo_fill (git_dir, NULL, out);
}

const char *
bgit_env (const char *name, char *out, size_t outsz)
{
    const char *value = getenv (name);
    if (!value || !*value) return NULL;
    snprintf (out, outsz, "%s", value);
    return out;
}

char bgit_repo_refused[20000];
int bgit_repo_own_work;

/* Whether PATH belongs to the user this runs as; for root, to the one who
   called sudo as well. A link counts for itself. */
static int
bgit_is_own (const char *path)
{
    struct stat st;
    uid_t user = geteuid ();
    if (lstat (path, &st) < 0) return 0;
    if (!user && st.st_uid) {
        char held[64], *end = NULL;
        const char *caller = bgit_env ("SUDO_UID", held, sizeof held);
        errno = 0;
        unsigned long id = caller ? strtoul (caller, &end, 10) : 0;
        if (caller && !*end && !errno) user = (uid_t) id;
    }
    return st.st_uid == user;
}

/* Quote PATH for the shell where it needs it, onto the end of OUT. */
static void
bgit_put_quoted (char *out, size_t size, const char *path)
{
    size_t at = strlen (out);
    int plain = *path && !path[strspn (path, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                             "0123456789+,-./:=@_^")];
    if (plain) {
        snprintf (out + at, size - at, "%s", path);
        return;
    }
    if (at + 3 > size) return;
    out[at++] = '\'';
    for (; *path && at + 7 < size; path++) {
        if (*path == '\'' || *path == '!') at += (size_t) sprintf (out + at, "'\\%c'", *path);
        else out[at++] = *path;
    }
    out[at++] = '\'';
    out[at] = '\0';
}

/* Whether safe.directory of the system, the user or the command line names
   PLACE. What the repository says for itself does not count. */
static int
bgit_is_declared_safe (const char *place)
{
    static int said;
    bgit_config cfg;
    int safe = 0;
    char *real = realpath (place, NULL);
    if (bgit_config_load (&cfg, NULL, bgit_config_given, bgit_config_n_given) < 0) {
        free (real);
        return 0;
    }
    for (size_t i = 0; i < cfg.n; i++) {
        if (strcmp (cfg.entries[i].key, "safe.directory")) continue;
        const char *value = cfg.entries[i].value;
        char path[8192], home[4096];
        if (!value || !*value) { safe = 0; continue; }
        if (!strcmp (value, "*")) { safe = 1; continue; }
        if (*value == '~') {
            size_t name = strcspn (value, "/");
            const char *base = NULL;
            if (name == 1) base = bgit_env ("HOME", home, sizeof home);
            else {
                snprintf (path, sizeof path, "%.*s", (int) name - 1, value + 1);
                struct passwd *who = getpwnam (path);
                if (who) base = who->pw_dir;
            }
            if (!base) {
                snprintf (bgit_repo_refused, sizeof bgit_repo_refused,
                          "failed to expand user dir in: '%s'", value);
                safe = 0;
                break;
            }
            snprintf (path, sizeof path, "%s%s", base, value + name);
        } else if (snprintf (path, sizeof path, "%s", value) >= (int) sizeof path) continue;
        if (!strncmp (path, "%(prefix)/", 10)) continue;
        if (*path != '/' && strcmp (path, ".")) {
            if (!said) fprintf (stderr, "warning: safe.directory '%s' not absolute\n", value);
            continue;
        }
        size_t len = strlen (path);
        int below = len > 1 && !strcmp (path + len - 2, "/*");
        if (below) path[len - 1] = '\0';
        char *allowed = real ? realpath (path, NULL) : NULL;
        if (!allowed) continue;
        len = strlen (allowed);
        if (!below) safe |= !strcmp (allowed, real);
        else safe |= !strncmp (allowed, real, len) && (real[len] == '/' || len == 1);
        free (allowed);
    }
    said = 1;
    bgit_config_release (&cfg);
    free (real);
    return safe;
}

/* Whether a repository may be used: its .git file, working tree and git
   directory, as far as they are given, belong to the user, or it is declared
   safe. Its settings name programs, so nothing of it is read before. Returns
   0, or -1 with the reason in bgit_repo_refused. NAMED is what to call it. */
static int
bgit_check_owner (const char *git_file, const char *work_tree, const char *git_dir,
                  const char *named)
{
    char held[16];
    const char *test = bgit_env ("GIT_TEST_ASSUME_DIFFERENT_OWNER", held, sizeof held);
    int others = test && (atoi (test) || !strcasecmp (test, "true") || !strcasecmp (test, "yes") ||
                          !strcasecmp (test, "on"));
    if (bgit_repo_own_work) return 0;
    if (!others && (!git_file || bgit_is_own (git_file)) &&
        (!work_tree || bgit_is_own (work_tree)) &&
        bgit_is_own (git_dir))
        return 0;
    if (bgit_is_declared_safe (work_tree ? work_tree : git_dir)) return 0;
    if (*bgit_repo_refused) return -1;
    snprintf (bgit_repo_refused, sizeof bgit_repo_refused,
              "detected dubious ownership in repository at '%s'\n"
              "To add an exception for this directory, call:\n\n"
              "\tgit config --global --add safe.directory ", named);
    bgit_put_quoted (bgit_repo_refused, sizeof bgit_repo_refused, named);
    return -1;
}

/* Whether the bare repository DIR, met on the way up, may be used as far as
   safe.bareRepository goes. The .git folder of a working tree, and what is
   below it, is no such one. */
static int
bgit_check_bare (const char *dir)
{
    bgit_config cfg;
    if (bgit_config_load (&cfg, NULL, bgit_config_given, bgit_config_n_given) < 0) return 0;
    int rc = 0;
    size_t len = strlen (dir);
    for (size_t i = 0; i < cfg.n && !rc; i++) {
        const char *value = cfg.entries[i].value;
        if (strcmp (cfg.entries[i].key, "safe.barerepository") ||
            (value && (!strcmp (value, "explicit") || !strcmp (value, "all")))) continue;
        snprintf (bgit_repo_refused, sizeof bgit_repo_refused,
                  "bad config variable 'safe.barerepository'");
        rc = -1;
    }
    const char *rule = bgit_config_get (&cfg, "safe.barerepository");
    if (!rc && rule && !strcmp (rule, "explicit") &&
        !(len > 5 && !strcmp (dir + len - 5, "/.git")) && !strstr (dir, "/.git/modules/") &&
        !strstr (dir, "/.git/worktrees/")) {
        snprintf (bgit_repo_refused, sizeof bgit_repo_refused,
                  "cannot use bare repository '%s' (safe.bareRepository is 'explicit')", dir);
        rc = -1;
    }
    bgit_config_release (&cfg);
    return rc;
}

/* Strict server lookup accepts a gitfile or an actual Git directory.
   Check ownership before testing the repository layout. */
char *
bgit_repo_strict_dir (const char *path)
{
    *bgit_repo_refused = 0;
    int file = bgit_is_file (path);
    char *dir = file ? bgit_gitfile_target (path) : strdup (path);
    if (!dir) {
        if (file) snprintf (bgit_repo_refused, sizeof bgit_repo_refused,
                            "invalid gitfile format: %s", path);
        return NULL;
    }
    char *head = bgit_join (dir, "HEAD");
    int ok = !bgit_check_owner (file ? path : NULL, NULL, dir, path) &&
             head && bgit_is_head (head);
    free (head);
    if (!ok) { free (dir); return NULL; }
    return dir;
}

int
bgit_repo_enter (const char *git_dir, bgit_repo *out)
{
    *bgit_repo_refused = '\0';
    /* A slash at the end would lead past a link, whose owner counts. */
    size_t len = strlen (git_dir);
    while (len > 1 && git_dir[len - 1] == '/') len--;
    char *place = strndup (git_dir, len), *inner = place ? bgit_join (place, ".git") : NULL;
    int rc = inner ? bgit_repo_open (place, out) : -1;
    if (!rc) {
        int file = bgit_is_file (inner);
        const char *found = file ? out->git_dir : bgit_is_dir (inner) ? inner : place;
        if (bgit_check_owner (file ? inner : NULL, NULL, found, found) < 0) {
            bgit_repo_release (out);
            rc = -2;
        }
    }
    free (inner);
    free (place);
    return rc;
}

/* Take "//", "." and ".." out of PATH, which begins with a slash, and a slash
   at its end; links are left as they are. */
static void
bgit_tidy_path (char *path)
{
    char *to = path;
    for (const char *from = path; *from; ) {
        while (*from == '/') from++;
        size_t len = strcspn (from, "/");
        if (len == 2 && !strncmp (from, "..", 2)) {
            while (to > path && *--to != '/') ;
        } else if (len && !(len == 1 && *from == '.')) {
            *to++ = '/';
            memmove (to, from, len);
            to += len;
        }
        from += len;
    }
    *to = '\0';
}

/* How long the longest name in GIT_CEILING_DIRECTORIES is that DIR, a real
   path, lies below; -1 when it lies below none. That folder and those above
   it are not looked at. Behind an empty name the rest are not followed when
   they are links. */
static long
bgit_ceiling (const char *dir)
{
    const char *set = getenv ("GIT_CEILING_DIRECTORIES");
    char *held = set ? strdup (set) : NULL;
    long longest = -1;
    int follow = 1;
    for (char *name = held, *next; name; name = next) {
        if ((next = strchr (name, ':')) != NULL) *next++ = '\0';
        if (!*name) follow = 0;
        if (*name != '/') continue;
        char *real = follow ? realpath (name, NULL) : strdup (name);
        if (!real) continue;
        bgit_tidy_path (real);                  /* "/" becomes "" */
        size_t len = strlen (real);
        if (!strncmp (real, dir, len) && dir[len] == '/' && dir[len + 1] &&
            (long) len > longest)
            longest = (long) len;
        free (real);
    }
    free (held);
    return longest;
}

int
bgit_repo_discover (const char *start, bgit_repo *out)
{
    *bgit_repo_refused = '\0';
    char held_dir[4096], held_work[4096];
    const char *env_dir = bgit_env ("GIT_DIR", held_dir, sizeof held_dir);
    if (env_dir) {
        const char *work = bgit_env ("GIT_WORK_TREE", held_work,
                                     sizeof held_work);
        if (bgit_is_dir (env_dir))
            return bgit_repo_fill (env_dir, work ? work : ".", out);
        char *target = bgit_is_file (env_dir) ? bgit_gitfile_target (env_dir) : NULL;
        int rc = target ? bgit_repo_fill (target, work ? work : ".", out) : -1;
        free (target);
        return rc;
    }
    char *cur = realpath (start && *start ? start : ".", NULL);
    if (!cur) return -1;
    long ceiling = bgit_ceiling (cur);
    for (;;) {
        char *candidate = bgit_join (cur, ".git");
        if (!candidate) { free (cur); return -1; }
        if (bgit_is_dir (candidate)) {
            int rc = bgit_repo_fill (candidate, cur, out);
            if (!rc && bgit_check_owner (NULL, cur, candidate, cur) < 0) {
                bgit_repo_release (out);
                rc = -1;
            }
            free (candidate); free (cur);
            return rc;
        }
        if (bgit_is_file (candidate)) {
            char *target = bgit_gitfile_target (candidate);
            if (!target) { free (candidate); free (cur); return -1; }
            int rc = bgit_repo_fill (target, cur, out);
            if (!rc && bgit_check_owner (candidate, cur, target, cur) < 0) {
                bgit_repo_release (out);
                rc = -1;
            }
            free (candidate); free (target); free (cur);
            return rc;
        }
        free (candidate);
        /* A bare repository given as the starting directory. */
        char *head = bgit_join (cur, "HEAD");
        char *objects = bgit_join (cur, "objects");
        int bare = bgit_is_head (head) && bgit_is_dir (objects);
        free (head); free (objects);
        if (bare) {
            int rc = bgit_repo_fill (cur, NULL, out);
            if (!rc && (bgit_check_bare (cur) < 0 || bgit_check_owner (NULL, NULL, cur, cur) < 0)) {
                bgit_repo_release (out);
                rc = -1;
            }
            free (cur);
            return rc;
        }
        char *slash = strrchr (cur, '/');
        if (!slash || slash == cur || slash - cur <= ceiling) { free (cur); return -1; }
        *slash = '\0';
    }
}

void
bgit_repo_release (bgit_repo *repo)
{
    if (!repo) return;
    free (repo->git_dir);
    free (repo->common_dir);
    free (repo->work_tree);
    memset (repo, 0, sizeof *repo);
}

static int
bgit_dirs_push (char ***dirs, size_t *n, size_t *cap, char *path)
{
    if (!path) return -1;
    for (size_t i = 0; i < *n; i++)
        if (strcmp ((*dirs)[i], path) == 0) { free (path); return 0; }
    if (*n == *cap) {
        size_t next = *cap ? *cap * 2 : 4;
        char **grown = realloc (*dirs, next * sizeof **dirs);
        if (!grown) { free (path); return -1; }
        *dirs = grown;
        *cap = next;
    }
    (*dirs)[(*n)++] = path;
    return 0;
}

/* Take the quotes off a path as git writes one with odd bytes in it. NULL when
   it does not end in a quote, or for want of memory. */
static char *
bgit_alternate_unquote (const char *from)
{
    char *made = malloc (strlen (from) + 1), *to = made;
    if (!made) return NULL;
    for (from++; *from && *from != '"'; from++) {
        if (*from != '\\') { *to++ = *from; continue; }
        const char *names = "abfnrtv\\\"", *bytes = "\a\b\f\n\r\t\v\\\"", *at;
        if (from[1] >= '0' && from[1] <= '3' && from[2] >= '0' && from[2] <= '7' &&
            from[3] >= '0' && from[3] <= '7') {
            *to++ = (char) ((from[1] - '0') * 64 + (from[2] - '0') * 8 + from[3] - '0');
            from += 3;
        } else if (from[1] && (at = strchr (names, from[1]))) {
            *to++ = bytes[at - names];
            from++;
        } else break;
    }
    if (*from == '"' && !from[1]) {
        *to = '\0';
        return made;
    }
    free (made);
    return NULL;
}

static int bgit_add_alternates (const char *objects, char ***dirs, size_t *n, size_t *cap,
                                int depth);

/* Add what LIST names, and what that borrows from in its turn. Its parts end
   with END; a relative one is taken from BASE, or from here without it. */
static int
bgit_alternates_named (const char *list, char end, const char *base, char ***dirs,
                       size_t *n, size_t *cap, int depth)
{
    if (depth > 5) {
        fflush (stdout);
        fprintf (stderr, "error: %s: ignoring alternate object stores, nesting too deep\n",
                 base);
        return 0;
    }
    while (*list) {
        size_t len = strcspn (list, (char[]) { end, 0 });
        char *name = strndup (list, len), *path = NULL, *real, *plain;
        list += len + (list[len] != '\0');
        if (!name) return -1;
        if (*name == '"' && (plain = bgit_alternate_unquote (name))) {
            free (name);
            name = plain;
        }
        if (!*name || (*name == '#' && len)) { free (name); continue; }
        path = *name == '/' || !base ? strdup (name) : bgit_join (base, name);
        free (name);
        if (!path) return -1;
        struct stat st, other;
        real = realpath (path, NULL);
        if (!real || stat (real, &st) < 0 || !S_ISDIR (st.st_mode)) {
            /* Without its last part it may be there still. */
            size_t whole = strlen (path);
            while (whole > 1 && path[whole - 1] == '/') path[--whole] = '\0';
            char *slash = strrchr (path, '/');
            int above = real != NULL || !slash || slash == path;
            if (!above) {
                *slash = '\0';
                above = access (path, F_OK) == 0;
                *slash = '/';
            }
            fflush (stdout);
            fprintf (stderr, above ? "error: object directory %s does not exist; check "
                                     ".git/objects/info/alternates\n"
                                   : "error: unable to normalize alternate object path: %s\n",
                     path);
            free (real);
            free (path);
            continue;
        }
        free (path);
        /* The one it began with, or one that was named before, ends a circle. */
        int known = 0;
        for (size_t i = 0; i < *n && !known; i++)
            known = stat ((*dirs)[i], &other) == 0 && other.st_dev == st.st_dev &&
                    other.st_ino == st.st_ino;
        if (known) { free (real); continue; }
        size_t at = *n;
        if (bgit_dirs_push (dirs, n, cap, real) < 0) return -1;
        char *next = *n > at ? strdup ((*dirs)[at]) : NULL;
        int rc = next ? bgit_add_alternates (next, dirs, n, cap, depth + 1) : -1;
        free (next);
        if (rc < 0) return -1;
    }
    return 0;
}

/* What the object folder OBJECTS borrows from. */
static int
bgit_add_alternates (const char *objects, char ***dirs, size_t *n, size_t *cap, int depth)
{
    char *file = bgit_join (objects, "info/alternates"), *list = NULL;
    size_t room = 0;
    if (!file) return -1;
    FILE *f = fopen (file, "r");
    int why = errno;
    if (!f && why != EACCES) bgit_told (file, why);
    if (!f && why == EACCES && bgit_unread) {
        fflush (stdout);
        fprintf (stderr, "warning: unable to access '%s': %s\n", file, strerror (why));
    }
    free (file);
    if (!f) return 0;
    ssize_t len = getdelim (&list, &room, '\0', f);
    if (len < 0) bgit_ended (f, errno);
    fclose (f);
    int rc = len > 0 ? bgit_alternates_named (list, '\n', objects, dirs, n, cap, depth) : 0;
    free (list);
    return rc;
}

int
bgit_repo_object_dirs (const bgit_repo *repo, char ***dirs_out, size_t *n_out)
{
    char **dirs = NULL;
    size_t n = 0, cap = 0;
    const char *env = getenv ("GIT_OBJECT_DIRECTORY");
    char *objects = (env && *env) ? strdup (env)
                                  : bgit_join (repo->common_dir, "objects");
    if (!objects) return -1;
    if (bgit_dirs_push (&dirs, &n, &cap, objects) < 0) {
        bgit_repo_free_object_dirs (dirs, n);
        return -1;
    }
    const char *others = getenv ("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    if ((others && bgit_alternates_named (others, ':', NULL, &dirs, &n, &cap, 0) < 0) ||
        bgit_add_alternates (dirs[0], &dirs, &n, &cap, 0) < 0) {
        bgit_repo_free_object_dirs (dirs, n);
        return -1;
    }
    *dirs_out = dirs;
    *n_out = n;
    return 0;
}

void
bgit_repo_free_object_dirs (char **dirs, size_t n)
{
    for (size_t i = 0; i < n; i++) free (dirs[i]);
    free (dirs);
}
