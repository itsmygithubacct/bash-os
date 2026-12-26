/* SPDX-License-Identifier: MIT */
/* _git/refs.c — refs, packed-refs, symbolic refs and the reflog. See refs.h.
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
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>
#include <signal.h>
#include <search.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <dirent.h>

#include "loadables.h"

#include "lock.h"
#include "odb.h"
#include "refs.h"
#include "repo.h"

#define BGIT_SYMREF_DEPTH 8

int
bgit_ref_name_ok (const char *name)
{
    if (!name || !*name) return 0;
    size_t n = strlen (name);
    if (name[0] == '/' || name[n - 1] == '/' || name[n - 1] == '.') return 0;
    if (strstr (name, "..") || strstr (name, "@{") || strstr (name, "//"))
        return 0;
    if (n >= 5 && strcmp (name + n - 5, ".lock") == 0) return 0;
    int component_start = 1;
    for (const unsigned char *p = (const unsigned char *) name; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return 0;
        if (strchr (" ~^:?*[\\", *p)) return 0;
        if (component_start && *p == '.') return 0;
        component_start = (*p == '/');
    }
    return 1;
}

/* HEAD and the in-progress state belong to one worktree; everything else is
   shared through commondir. */
static int
bgit_ref_per_worktree (const char *refname)
{
    static const char *const names[] = {
        "HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD",
        "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE", NULL
    };
    for (int i = 0; names[i]; i++)
        if (strcmp (refname, names[i]) == 0) return 1;
    return strncmp (refname, "refs/bisect/", 12) == 0 ||
           strncmp (refname, "refs/worktree/", 14) == 0 ||
           strncmp (refname, "refs/rewritten/", 15) == 0;
}

/* Whether REFNAME stays where refs are: no part of it is empty, "." or "..".
   A name can come from a file that others wrote, such as packed-refs. */
int
bgit_ref_inside (const char *refname)
{
    for (const char *part = refname; ; part++) {
        size_t len = strcspn (part, "/");
        if (!len || (*part == '.' && (len == 1 || (len == 2 && part[1] == '.')))) return 0;
        part += len;
        if (!*part) return 1;
    }
}

int
bgit_ref_writable (const char *refname)
{
    if (!bgit_ref_inside (refname)) return 0;
    return !strncmp (refname, "refs/", 5) ||
           strspn (refname, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == strlen (refname);
}

/* Whether a damaged file of REFNAME can only be a ref: COMMIT_EDITMSG is none,
   and one in refs/ or HEAD may be repaired. */
static int
bgit_ref_is_ref (const char *refname)
{
    return !strncmp (refname, "refs/", 5) || !strcmp (refname, "HEAD");
}

/* Every path of a ref and of its log is made here and in bgit_reflog_path, so
   that no name can lead to a file that is none. */
int
bgit_ref_path (const bgit_repo *repo, const char *refname, char *out, size_t outsz)
{
    if (!bgit_ref_inside (refname)) return -1;
    const char *base = bgit_ref_per_worktree (refname) ? repo->git_dir
                                                       : repo->common_dir;
    return snprintf (out, outsz, "%s/%s", base, refname) < (int) outsz ? 0 : -1;
}

/* The first line of a file, without its newline: "" of an empty one, which is
   not one that is missing. NULL for a folder, or if there is no such file. */
static char *
bgit_first_line (const char *path)
{
    FILE *f = bgit_fopen (path, "r");
    if (!f) return NULL;
    char buf[4096];
    struct stat st;
    if (!bgit_fgets (buf, sizeof buf, f)) {
        if (fstat (fileno (f), &st) < 0 || S_ISDIR (st.st_mode)) { fclose (f); return NULL; }
        *buf = '\0';
    }
    fclose (f);
    size_t n = strlen (buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    return strdup (buf);
}

/* The file of the packed refs, which stays where a link leads. */
static int
bgit_packed_file (const bgit_repo *repo, char *out, size_t outsz)
{
    if (snprintf (out, outsz, "%s/packed-refs", repo->common_dir) >= (int) outsz) return -1;
    struct stat st;
    char *real = lstat (out, &st) == 0 && S_ISLNK (st.st_mode) ? realpath (out, NULL) : NULL;
    int rc = real && snprintf (out, outsz, "%s", real) >= (int) outsz ? -1 : 0;
    free (real);
    return rc;
}

/* ---- the packed refs, all of them ---------------------------------------- */

struct bgit_packed {
    char *name;
    char sha[41], peeled[41];      /* PEELED: what a tag stands for, or "" */
    int loose;                     /* its file has this and is to go */
};

struct bgit_packed_list {
    struct bgit_packed *at;
    size_t n, cap;
};

static struct bgit_packed *
bgit_packed_add (struct bgit_packed_list *list, const char *name, const char *sha)
{
    if (list->n == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 64;
        struct bgit_packed *grown = realloc (list->at, next * sizeof *grown);
        if (!grown) return NULL;
        list->at = grown;
        list->cap = next;
    }
    struct bgit_packed *one = &list->at[list->n];
    memset (one, 0, sizeof *one);
    if (!(one->name = strdup (name))) return NULL;
    memcpy (one->sha, sha, 40);
    list->n++;
    return one;
}

static int
bgit_packed_compare (const void *a, const void *b)
{
    return strcmp (((const struct bgit_packed *) a)->name,
                   ((const struct bgit_packed *) b)->name);
}

/* The same, and of two with one name the first that was read. */
static int
bgit_packed_first (const void *a, const void *b)
{
    int order = bgit_packed_compare (a, b);
    return order ? order : ((const struct bgit_packed *) a)->loose - ((const struct bgit_packed *) b)->loose;
}

/* All that PATH holds, in order. *PEELED: it says of every tag what it stands
   for. A line that is none stops this with -2, since it would be lost. */
static int
bgit_packed_read (const char *path, struct bgit_packed_list *list, int *peeled)
{
    FILE *f = bgit_fopen (path, "r");
    *peeled = 1;
    if (!f && errno == ENOENT) return 0;
    if (!f) {
        builtin_error ("cannot read %s: %s", path, strerror (errno));
        return -1;
    }
    char *line = NULL;
    size_t room = 0;
    int rc = 0;
    *peeled = 0;
    while (!rc && bgit_getline (&line, &room, f) >= 0) {
        size_t len = strlen (line);
        int whole = len && line[len - 1] == '\n';
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (*line == '#') {
            if (strstr (line, " fully-peeled")) *peeled = 1;
        } else if (whole && *line == '^' && len == 41 && bgit_all_hex (line + 1) && list->n) {
            memcpy (list->at[list->n - 1].peeled, line + 1, 41);
        } else if (whole && len > 41 && line[40] == ' ') {
            line[40] = '\0';
            if (!bgit_all_hex (line)) rc = -2;
            else if (!bgit_packed_add (list, line + 41, line)) rc = -1;
        } else rc = -2;
    }
    if (rc == -2) {
        fflush (stdout);
        fprintf (stderr, "fatal: unexpected line in %s: %s\n", path, line);
    }
    if (ferror (f)) {
        builtin_error ("cannot read %s: %s", path, strerror (errno));
        rc = -1;
    }
    free (line);
    fclose (f);
    if (!rc && list->n) qsort (list->at, list->n, sizeof *list->at, bgit_packed_compare);
    return rc;
}

static void
bgit_packed_release (struct bgit_packed_list *list)
{
    for (size_t i = 0; i < list->n; i++) free (list->at[i].name);
    free (list->at);
    memset (list, 0, sizeof *list);
}

/* What was read last, kept as long as the file is the same one: a fetch asks for
   every ref there is, one after the other. */
static struct {
    char path[4096];
    struct stat st;
    struct bgit_packed_list list;
} bgit_packed_kept;

static void
bgit_packed_forget (void)
{
    bgit_packed_release (&bgit_packed_kept.list);
    *bgit_packed_kept.path = '\0';
}

/* Lines that are none are passed over here, and of two for a ref the first
   holds. Returns NULL where there is no file that can be read. */
static const struct bgit_packed_list *
bgit_packed_now (const bgit_repo *repo)
{
    char path[4096];
    struct stat st, *was = &bgit_packed_kept.st;
    if (snprintf (path, sizeof path, "%s/packed-refs", repo->common_dir) >= (int) sizeof path)
        return NULL;
    FILE *f = NULL;
    if (stat (path, &st) == 0 && !strcmp (path, bgit_packed_kept.path) &&
        st.st_dev == was->st_dev && st.st_ino == was->st_ino && st.st_size == was->st_size &&
        st.st_mtim.tv_sec == was->st_mtim.tv_sec && st.st_mtim.tv_nsec == was->st_mtim.tv_nsec &&
        st.st_ctim.tv_sec == was->st_ctim.tv_sec && st.st_ctim.tv_nsec == was->st_ctim.tv_nsec)
        return &bgit_packed_kept.list;
    bgit_packed_forget ();
    f = bgit_fopen (path, "r");
    if (!f) return NULL;
    struct timespec now;
    clock_gettime (CLOCK_REALTIME, &now);
    int known = fstat (fileno (f), was) == 0;
    struct bgit_packed_list *list = &bgit_packed_kept.list;
    char *line = NULL;
    size_t room = 0;
    int sorted = 1, whole = 1;
    while (whole && bgit_getline (&line, &room, f) >= 0) {
        size_t len = strlen (line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
        if (*line == '#' || *line == '^' || len < 42 || line[40] != ' ') continue;
        if (!bgit_packed_add (list, line + 41, line)) { whole = 0; break; }
        list->at[list->n - 1].loose = (int) (list->n - 1);
        if (list->n > 1 && strcmp (list->at[list->n - 2].name, line + 41) >= 0) sorted = 0;
    }
    if (ferror (f)) whole = 0;
    free (line);
    fclose (f);
    if (!whole) { bgit_packed_forget (); return NULL; }
    if (!sorted) {
        qsort (list->at, list->n, sizeof *list->at, bgit_packed_first);
        size_t kept = 0;
        for (size_t i = 0; i < list->n; i++)
            if (kept && !strcmp (list->at[kept - 1].name, list->at[i].name)) free (list->at[i].name);
            else list->at[kept++] = list->at[i];
        list->n = kept;
    }
    /* One written just now may be followed by another at the same time of the
       clock, which would look the same. It is read again. */
    long long age = (now.tv_sec - was->st_mtim.tv_sec) * 1000LL + (now.tv_nsec - was->st_mtim.tv_nsec) / 1000000;
    if (known && age > 50) snprintf (bgit_packed_kept.path, sizeof bgit_packed_kept.path, "%s", path);
    return list;
}

/* The place of the first of LIST that does not come before NAME. */
static size_t
bgit_packed_place (const struct bgit_packed_list *list, const char *name)
{
    size_t low = 0, high = list->n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp (list->at[middle].name, name) < 0) low = middle + 1;
        else high = middle;
    }
    return low;
}

/* Look REFNAME up among the packed refs: 0 when it is there, 1 when not. A ref
   that cannot be beside it is left in WAY, when asked. */
static int
bgit_packed_refs_look (const bgit_repo *repo, const char *refname, char full[41],
                       char *way, size_t way_size)
{
    const struct bgit_packed_list *list = bgit_packed_now (repo);
    if (!list) return 1;
    size_t at = bgit_packed_place (list, refname);
    if (at < list->n && !strcmp (list->at[at].name, refname)) {
        memcpy (full, list->at[at].sha, 41);
        return 0;
    }
    if (!way) return 1;
    /* A folder above it that is a ref, or else one inside. */
    char other[4096];
    if (snprintf (other, sizeof other, "%s/", refname) >= (int) sizeof other) return 1;
    size_t len = strlen (other);
    at = bgit_packed_place (list, other);
    int found = at < list->n && !strncmp (list->at[at].name, other, len);
    for (char *slash; !found && (slash = strrchr (other, '/')); ) {
        *slash = '\0';
        at = bgit_packed_place (list, other);
        found = at < list->n && !strcmp (list->at[at].name, other);
    }
    if (found) snprintf (way, way_size, "%s", list->at[at].name);
    return 1;
}

static const char bgit_ref_zeros[] = "0000000000000000000000000000000000000000";

static int
bgit_packed_refs_read (const bgit_repo *repo, const char *refname, char full[41])
{
    return bgit_packed_refs_look (repo, refname, full, NULL, 0);
}

int
bgit_ref_read (const bgit_repo *repo, const char *refname, char full[41])
{
    char path[4096];
    if (bgit_ref_path (repo, refname, path, sizeof path) < 0) return -1;
    char *line = bgit_first_line (path);
    if (!line)
        return bgit_packed_refs_read (repo, refname, full);
    if (strncmp (line, "ref:", 4) == 0) { free (line); return -1; }
    if (strlen (line) < 40 || !bgit_all_hex (line) || !strncmp (line, bgit_ref_zeros, 40)) {
        /* Not an object id: a malformed ref, which git also refuses. */
        if (!strncmp (line, bgit_ref_zeros, 40)) strcpy (full, bgit_ref_zeros);
        free (line);
        return -1;
    }
    memcpy (full, line, 40);
    full[40] = '\0';
    free (line);
    return 0;
}

int
bgit_symref_read (const bgit_repo *repo, const char *name, char **target)
{
    char path[4096];
    if (bgit_ref_path (repo, name, path, sizeof path) < 0) return -1;
    char *line = bgit_first_line (path);
    if (!line) return 1;
    if (strncmp (line, "ref:", 4) != 0) { free (line); return 1; }
    char *value = line + 4;
    while (*value && isspace ((unsigned char) *value)) value++;
    if (!*value) { free (line); return -1; }
    *target = strdup (value);
    free (line);
    return *target ? 0 : -1;
}

int
bgit_ref_resolve (const bgit_repo *repo, const char *name, char full[41],
                  char **symref)
{
    if (symref) *symref = NULL;
    if (bgit_all_hex (name) && strlen (name) == 40) {
        memcpy (full, name, 41);
        return 0;
    }
    char current[4096];
    if (snprintf (current, sizeof current, "%s", name) >= (int) sizeof current)
        return -1;
    for (int depth = 0; depth < BGIT_SYMREF_DEPTH; depth++) {
        char *target = NULL;
        int rc = bgit_symref_read (repo, current, &target);
        if (rc < 0) return -1;
        if (rc == 0) {
            if (symref) { free (*symref); *symref = strdup (target); }
            if (snprintf (current, sizeof current, "%s", target) >=
                (int) sizeof current) { free (target); return -1; }
            free (target);
            continue;
        }
        return bgit_ref_read (repo, current, full);
    }
    return -1;
}

/* Set by the git builtin from the configuration, for this command only. */
static char *bgit_ident_override;

void
bgit_refs_set_ident (const char *ident)
{
    free (bgit_ident_override);
    bgit_ident_override = ident ? strdup (ident) : NULL;
}

int
bgit_committer_ident (char *out, size_t outsz)
{
    if (bgit_ident_override)
        return snprintf (out, outsz, "%s", bgit_ident_override) < (int) outsz
               ? 0 : -1;
    char held_name[4096], held_email[4096], held_date[64];
    const char *name = bgit_env ("GIT_COMMITTER_NAME", held_name,
                                 sizeof held_name);
    const char *email = bgit_env ("GIT_COMMITTER_EMAIL", held_email,
                                  sizeof held_email);
    const char *date = bgit_env ("GIT_COMMITTER_DATE", held_date,
                                 sizeof held_date);
    if (!name || !*name) name = "bash-os";
    if (!email || !*email) email = "bash-os@localhost";

    char when[64];
    /* git's raw date form is "<seconds> <+hhmm>", which is what a reflog
       entry stores; anything else falls back to now. */
    if (date && *date) {
        long long seconds;
        char zone[8];
        if (sscanf (date, "%lld %5s", &seconds, zone) == 2 &&
            (zone[0] == '+' || zone[0] == '-')) {
            snprintf (when, sizeof when, "%lld %s", seconds, zone);
            return snprintf (out, outsz, "%s <%s> %s", name, email, when) <
                   (int) outsz ? 0 : -1;
        }
    }
    time_t now = time (NULL);
    struct tm local;
    long offset = 0;
    if (localtime_r (&now, &local))
        offset = local.tm_gmtoff;
    int sign = offset < 0 ? -1 : 1;
    long absolute = offset < 0 ? -offset : offset;
    snprintf (when, sizeof when, "%lld %c%02ld%02ld", (long long) now,
              sign < 0 ? '-' : '+', absolute / 3600, (absolute % 3600) / 60);
    return snprintf (out, outsz, "%s <%s> %s", name, email, when) <
           (int) outsz ? 0 : -1;
}

/* A reflog lives beside the ref, under logs/. */
int
bgit_reflog_path (const bgit_repo *repo, const char *refname, char *out,
                  size_t outsz)
{
    if (!bgit_ref_inside (refname)) return -1;
    const char *base = bgit_ref_per_worktree (refname) ? repo->git_dir
                                                       : repo->common_dir;
    return snprintf (out, outsz, "%s/logs/%s", base, refname) < (int) outsz
           ? 0 : -1;
}

int
bgit_mkdir_parents (const char *path)
{
    char buf[4096];
    if (snprintf (buf, sizeof buf, "%s", path) >= (int) sizeof buf) return -1;
    char *slash = strrchr (buf, '/');
    if (!slash || slash == buf) return 0;
    *slash = '\0';
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (bgit_mkdir (buf) < 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    return bgit_mkdir (buf) == 0 || errno == EEXIST ? 0 : -1;
}

/* Take away a folder that holds nothing but folders. */
static void
bgit_ref_empty_dirs (const char *path)
{
    DIR *dir = opendir (path);
    struct dirent *entry;
    while (dir && (entry = bgit_readdir (dir))) {
        char below[4096];
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        if (snprintf (below, sizeof below, "%s/%s", path, entry->d_name) < (int) sizeof below)
            bgit_ref_empty_dirs (below);
    }
    if (dir) closedir (dir);
    rmdir (path);
}

/* Where the file of a ref has its place, folders with nothing in them do not
   count. They are left when somebody could not make a ref below this one. */
void
bgit_ref_clear_place (const char *path)
{
    struct stat st;
    if (lstat (path, &st) == 0 && S_ISDIR (st.st_mode)) bgit_ref_empty_dirs (path);
}

int
bgit_ref_own (bgit_lock *lock, const char *path)
{
    int why = ENOENT;
    for (int tries = 0; why == ENOENT && tries < 10; tries++)
        why = bgit_lock_try (lock, path, bgit_wait_ref) == 0 ? 0 : errno;
    if (!why) bgit_ref_clear_place (path);
    return why;
}

const char *bgit_ref_says = "error: ";

/* The move of HEAD that bgit_ref_update has just written into its log along with the
   branch: whoever moved the branch need not write it again. */
static struct { int is; char from[41], to[41], *message; } bgit_head_logged;

static int
bgit_reflog_failed (const bgit_repo *repo, const char *refname, const char *path, int why)
{
    const char *dirs[] = { repo->git_dir, repo->common_dir };
    char shown[4200];
    snprintf (shown, sizeof shown, "%s", path);
    /* git names it as below .git. */
    for (int i = 0; i < 2; i++) {
        size_t len = strlen (dirs[i]);
        if (len > 5 && !strcmp (dirs[i] + len - 5, "/.git") && !strncmp (path, dirs[i], len)) {
            snprintf (shown, sizeof shown, "%s", path + len - 4);
            break;
        }
    }
    fflush (stdout);
    fprintf (stderr, "%scannot update the ref '%s': unable to append to '%s': %s\n",
             bgit_ref_says, refname, shown, strerror (why));
    return -1;
}

int bgit_logs_wanted = -1;

int
bgit_reflog_append (const bgit_repo *repo, const char *refname,
                    const char *old_sha, const char *new_sha,
                    const char *message)
{
    /* git keeps logs for HEAD, for refs under refs/heads, refs/remotes and
       refs/notes in a repository with a working tree, or as it is told by
       bgit_logs_wanted; for refs/stash, whose log is the stash stack, and
       where a log exists already in any case. */
    int wanted = bgit_logs_wanted < 0 ? !repo->bare : bgit_logs_wanted;
    char path[4096];
    const char zeroes[41] = "0000000000000000000000000000000000000000";
    if (!strcmp (refname, "HEAD") && bgit_head_logged.is) {
        bgit_head_logged.is = 0;
        if (!strcmp (bgit_head_logged.from, old_sha && *old_sha ? old_sha : zeroes) &&
            !strcmp (bgit_head_logged.to, new_sha && *new_sha ? new_sha : zeroes) &&
            bgit_head_logged.message &&
            !strcmp (bgit_head_logged.message, message ? message : "")) return 0;
    }
    if (bgit_reflog_path (repo, refname, path, sizeof path) < 0) return -1;
    /* No entry names an object that is not on the disk under its name yet: whoever
       ends the command here would leave a log that fsck calls invalid. */
    if (bgit_loose_settle () < 0) return -1;
    int always = wanted == 2 || strcmp (refname, "refs/stash") == 0 ||
                 (wanted && (strcmp (refname, "HEAD") == 0 ||
                             strncmp (refname, "refs/heads/", 11) == 0 ||
                             strncmp (refname, "refs/remotes/", 13) == 0 ||
                             strncmp (refname, "refs/notes/", 11) == 0));
    if (!always && access (path, F_OK) != 0) return 0;
    if (bgit_mkdir_parents (path) < 0) {
        builtin_error ("cannot create reflog directory for %s: %s", refname,
                       strerror (errno));
        return -1;
    }
    char ident[8400];
    if (bgit_committer_ident (ident, sizeof ident) < 0) return -1;
    /* Folders of logs that are gone are no hindrance. */
    struct stat st;
    if (stat (path, &st) == 0 && S_ISDIR (st.st_mode)) bgit_ref_empty_dirs (path);
    int fresh = access (path, F_OK) < 0;
    FILE *f = fopen (path, "a");
    if (f && fresh) bgit_share (path);
    if (!f) return bgit_reflog_failed (repo, refname, path, errno);
    off_t before = fstat (fileno (f), &st) == 0 ? st.st_size : -1;
    fprintf (f, "%s %s %s", old_sha && *old_sha ? old_sha : zeroes,
             new_sha && *new_sha ? new_sha : zeroes, ident);
    /* An entry is one line, whatever is in the message. */
    int gap = '\t';
    for (const char *p = message ? message : ""; *p; p++) {
        if (isspace ((unsigned char) *p)) {
            if (gap != '\t') gap = ' ';
            continue;
        }
        if (gap) putc (gap, f);
        gap = 0;
        putc (*p, f);
    }
    putc ('\n', f);
    int bad = fflush (f) || ferror (f), why = errno;
    /* Half a line would spoil the next one. */
    if (bad && before >= 0 && ftruncate (fileno (f), before) < 0) before = -1;
    if (fclose (f) && !bad) bad = 1, why = errno;
    return bad ? bgit_reflog_failed (repo, refname, path, why) : 0;
}

/* The id an entry ends at, which the next entry starts from. */
void
bgit_reflog_ids (const char *line, char old_id[41], char new_id[41])
{
    old_id[0] = new_id[0] = '\0';
    if (strlen (line) < 81) return;
    memcpy (old_id, line, 40);
    old_id[40] = '\0';
    memcpy (new_id, line + 41, 40);
    new_id[40] = '\0';
}

int
bgit_reflog_lines (const bgit_repo *repo, const char *refname, char ***lines,
                   size_t *n)
{
    char path[4096];
    if (bgit_reflog_path (repo, refname, path, sizeof path) < 0) return -1;
    FILE *f = bgit_fopen (path, "r");
    if (!f) return 1;
    char **out = NULL;
    size_t count = 0, cap = 0;
    /* An entry is one line, however long: a part of one would be an entry too
       many, and every number after it another commit's. */
    char *buf = NULL;
    size_t room = 0;
    while (bgit_getline (&buf, &room, f) >= 0) {
        size_t len = strlen (buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
        if (count == cap) {
            size_t next = cap ? cap * 2 : 16;
            char **grown = realloc (out, next * sizeof *grown);
            if (!grown) { fclose (f); goto oom; }
            out = grown;
            cap = next;
        }
        out[count] = strdup (buf);
        if (!out[count]) { fclose (f); goto oom; }
        count++;
    }
    free (buf);
    fclose (f);
    *lines = out;
    *n = count;
    return 0;
oom:
    free (buf);
    for (size_t i = 0; i < count; i++) free (out[i]);
    free (out);
    return -1;
}

char bgit_ref_mend[4096];

/* Check the caller's expectation of what the ref holds. */
static int
bgit_ref_check_old (const bgit_repo *repo, const char *refname,
                    const char *old_sha, char current[41], int *exists)
{
    int rc = bgit_ref_read (repo, refname, current);
    if (rc < 0 && !strcmp (refname, bgit_ref_mend)) rc = 1, *current = '\0';
    if (rc < 0) {
        fflush (stdout);
        fprintf (stderr, "error: cannot lock ref '%s': unable to resolve reference '%s': "
                 "reference broken\n", refname, refname);
        return -1;
    }
    *exists = (rc == 0);
    if (!old_sha) return 0;
    if (!*old_sha) {
        if (*exists) {
            builtin_error ("cannot lock ref '%s': reference already exists",
                           refname);
            return -1;
        }
        return 0;
    }
    if (!*exists) {
        builtin_error ("cannot lock ref '%s': unable to resolve reference '%s'",
                       refname, refname);
        return -1;
    }
    if (strcasecmp (current, old_sha) != 0) {
        builtin_error ("cannot lock ref '%s': is at %s but expected %s",
                       refname, current, old_sha);
        return -1;
    }
    return 0;
}

/* Lock REFNAME for a change; where HEAD is on it, HEAD first, for its log
   goes along. */
/* A ref can be neither made inside another one nor in place of a folder of
   them. Says so when REFNAME, which is not there, would be; takes away folders
   that are empty. */
static const char *bgit_room_says = "error: ";

static int
bgit_ref_no_room (const bgit_repo *repo, const char *refname)
{
    char way[4096] = "", path[4096], none[41];
    struct stat st;
    bgit_packed_refs_look (repo, refname, none, way, sizeof way);
    /* One that was packed and is gone since does not count. */
    if (*way && bgit_ref_read (repo, way, none) != 0) *way = '\0';
    if (!*way && bgit_ref_path (repo, refname, path, sizeof path) == 0 &&
        stat (path, &st) == 0 && S_ISDIR (st.st_mode)) {
        char inside[4200];
        bgit_ref *refs = NULL;
        size_t n = 0;
        snprintf (inside, sizeof inside, "%s/", refname);
        if (bgit_refs_list (repo, inside, &refs, &n) == 0 && n)
            snprintf (way, sizeof way, "%s", refs[0].name);
        bgit_refs_free (refs, n);
        if (!*way) bgit_ref_empty_dirs (path);
    }
    if (!*way) return 0;
    fflush (stdout);
    fprintf (stderr, "%scannot lock ref '%s': '%s' exists; cannot create '%s'\n", bgit_room_says, refname,
             way, refname);
    return 1;
}

static int
bgit_ref_lock (const bgit_repo *repo, const char *refname, bgit_lock *lock, bgit_lock *head)
{
    char path[4096], before[4200], lock_path[4200], *target = NULL;
    memset (lock, 0, sizeof *lock);
    memset (head, 0, sizeof *head);
    lock->fd = head->fd = -1;
    /* The name can come from HEAD or from a refspec. */
    if (!bgit_ref_writable (refname)) {
        fflush (stdout);
        fprintf (stderr, "error: refusing to update ref with bad name '%s'\n", refname);
        return -1;
    }
    int through = strcmp (refname, "HEAD") &&
                  bgit_symref_read (repo, "HEAD", &target) == 0 && target &&
                  !strcmp (target, refname);
    free (target);
    snprintf (before, sizeof before, "error: cannot lock ref '%s': ", through ? "HEAD" : refname);
    for (int i = !through; i < 2; i++) {
        if (bgit_ref_path (repo, i ? refname : "HEAD", path, sizeof path) < 0) {
            bgit_lock_rollback (head);
            return -1;
        }
        int why = bgit_ref_own (i ? lock : head, path);
        if (!why) continue;
        /* A folder of the name may be a ref. */
        char part[4096], none[41];
        snprintf (part, sizeof part, "%s", refname);
        for (char *slash; why == ENOTDIR && i && (slash = strrchr (part, '/')); ) {
            *slash = '\0';
            if (bgit_ref_read (repo, part, none) != 0) continue;
            fflush (stdout);
            fprintf (stderr, "%s'%s' exists; cannot create '%s'\n", before, part, refname);
            bgit_lock_rollback (head);
            return -1;
        }
        snprintf (lock_path, sizeof lock_path, "%s.lock", path);
        bgit_lock_complain (before, lock_path, why);
        bgit_lock_rollback (head);
        return -1;
    }
    return 0;
}

int
bgit_ref_update (const bgit_repo *repo, const char *refname,
                 const char *new_sha, const char *old_sha, const char *message)
{
    if (!bgit_ref_name_ok (refname)) {
        builtin_error ("invalid ref format: %s", refname);
        return -1;
    }
    if (!new_sha || strlen (new_sha) != 40 || !bgit_all_hex (new_sha)) {
        builtin_error ("invalid object name: %s", new_sha ? new_sha : "");
        return -1;
    }
    char current[41] = "";
    int exists = 0;
    bgit_lock lock, head;
    if (bgit_ref_lock (repo, refname, &lock, &head) < 0) return -1;
    char line[42];
    int len = snprintf (line, sizeof line, "%s\n", new_sha);
    int through = head.fd >= 0;
    bgit_head_logged.is = 0;
    int bad = bgit_ref_check_old (repo, refname, old_sha, current, &exists) < 0 ||
              (!exists && bgit_ref_no_room (repo, refname)) ||
              bgit_lock_write (&lock, line, (size_t) len) < 0 ||
              /* The objects first, then the logs, then the ref. */
              bgit_loose_settle_with (lock.fd, lock.lock_path, BGIT_SYNC_REF) < 0;
    /* A ref set to what it already held has not moved, and git's log of it
       records moves. HEAD is written elsewhere, where a checkout logs the
       move whether the id changed or not. The logs come first, HEAD's as well when
       it is on this branch: a move that cannot be noted is not made. */
    if (!bad && !(exists && !strcmp (current, new_sha))) {
        const char *from = exists ? current : NULL;
        bad = (through && bgit_reflog_append (repo, "HEAD", from, new_sha, message) < 0) ||
              bgit_reflog_append (repo, refname, from, new_sha, message) < 0;
        if (!bad && through) {
            bgit_head_logged.is = 1;
            snprintf (bgit_head_logged.from, sizeof bgit_head_logged.from, "%s",
                      from ? from : "0000000000000000000000000000000000000000");
            snprintf (bgit_head_logged.to, sizeof bgit_head_logged.to, "%s", new_sha);
            free (bgit_head_logged.message);
            bgit_head_logged.message = strdup (message ? message : "");
        }
    }
    if (bad || bgit_lock_commit (&lock) < 0) {
        bgit_lock_rollback (&lock);
        bgit_lock_rollback (&head);
        bgit_head_logged.is = 0;
        return -1;
    }
    bgit_lock_rollback (&head);
    return 0;
}

int
bgit_ref_set (const bgit_repo *repo, const char *refname, const char *new_sha,
              const char *old_sha)
{
    char current[41] = "";
    int exists = 0;
    if (!bgit_ref_name_ok (refname)) {
        builtin_error ("invalid ref name: %s", refname);
        return -1;
    }
    if (!new_sha || strlen (new_sha) != 40 || !bgit_all_hex (new_sha)) {
        builtin_error ("invalid object name: %s", new_sha ? new_sha : "");
        return -1;
    }
    bgit_lock lock, head;
    if (bgit_ref_lock (repo, refname, &lock, &head) < 0) return -1;
    char line[42];
    int len = snprintf (line, sizeof line, "%s\n", new_sha);
    int rc = bgit_ref_check_old (repo, refname, old_sha, current, &exists) < 0 ||
             (!exists && bgit_ref_no_room (repo, refname)) ||
             bgit_lock_write (&lock, line, (size_t) len) < 0 ||
             bgit_lock_commit_part (&lock, BGIT_SYNC_REF) < 0 ? -1 : 0;
    if (rc) bgit_lock_rollback (&lock);
    bgit_lock_rollback (&head);
    return rc;
}

int
bgit_reflog_replace (const bgit_repo *repo, const char *refname, const char *text, size_t len)
{
    char path[4096], lock_path[4200];
    bgit_lock lock;
    if (bgit_reflog_path (repo, refname, path, sizeof path) < 0) return -1;
    if (bgit_lock_try (&lock, path, bgit_wait_ref) < 0) {
        int why = errno;
        snprintf (lock_path, sizeof lock_path, "%s.lock", path);
        bgit_lock_complain ("error: ", lock_path, why);
        return -1;
    }
    /* The old log stays until the new one is written as a whole. */
    if (bgit_lock_write (&lock, text, len) < 0 || bgit_lock_commit (&lock) < 0) {
        bgit_lock_rollback (&lock);
        return -1;
    }
    bgit_share (path);
    return 0;
}

int
bgit_reflog_drop (const bgit_repo *repo, const char *refname, size_t index, const char *id)
{
    char **lines = NULL, *text = NULL, old_id[41], new_id[41];
    size_t n = 0, len = 0, at = 0;
    int rc = -1;
    bgit_lock lock, head;
    /* While the ref is locked nobody adds an entry that would be lost. */
    if (bgit_ref_lock (repo, refname, &lock, &head) < 0) return -1;
    bgit_lock_rollback (&head);
    if (bgit_reflog_lines (repo, refname, &lines, &n) != 0 || index >= n) goto done;
    at = n - 1 - index;             /* the reflog is oldest first */
    /* Somebody may have added one since INDEX was looked up. */
    bgit_reflog_ids (lines[at], old_id, new_id);
    if (id && strcmp (id, new_id)) goto done;
    if (n == 1) {
        /* The last entry: the ref goes with it. */
        bgit_lock_rollback (&lock);
        rc = bgit_ref_delete (repo, refname, id, NULL);
        goto done;
    }
    /* The entry after the one leaving now starts where it started. */
    if (at + 1 < n && *old_id && strlen (lines[at + 1]) >= 81) memcpy (lines[at + 1], old_id, 40);
    for (size_t i = 0; i < n; i++) len += strlen (lines[i]) + 1;
    if (!(text = malloc (len + 1))) goto done;
    len = 0;
    for (size_t i = 0; i < n; i++)
        if (i != at) len += (size_t) sprintf (text + len, "%s\n", lines[i]);
    /* The ref follows the newest entry left. All is written before the log
       changes, so that a full disk leaves both as they are. */
    bgit_reflog_ids (lines[at + 1 == n ? n - 2 : n - 1], old_id, new_id);
    if (*new_id) {
        char line[42];
        int put = snprintf (line, sizeof line, "%s\n", new_id);
        if (bgit_lock_write (&lock, line, (size_t) put) < 0) goto done;
    }
    if (bgit_reflog_replace (repo, refname, text, len) < 0) goto done;
    rc = *new_id ? bgit_lock_commit_part (&lock, BGIT_SYNC_REF) : 0;
done:
    bgit_lock_rollback (&lock);
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines);
    free (text);
    return rc;
}

int
bgit_symref_write (const bgit_repo *repo, const char *name, const char *target,
                   const char *message)
{
    if (!bgit_ref_name_ok (target)) {
        builtin_error ("invalid ref format: %s", target);
        return -1;
    }
    char before[41] = "";
    bgit_lock lock, head;
    if (bgit_ref_lock (repo, name, &lock, &head) < 0) return -1;
    bgit_lock_rollback (&head);
    char *held = NULL;
    int broken = !bgit_ref_is_ref (name) && bgit_symref_read (repo, name, &held) != 0 &&
                 bgit_ref_read (repo, name, before) < 0;
    free (held);
    if (broken) {
        fflush (stdout);
        fprintf (stderr, "error: cannot lock ref '%s': unable to resolve reference '%s': reference broken\n",
                 name, name);
        bgit_lock_rollback (&lock);
        return -1;
    }
    *before = '\0';
    int had = bgit_ref_resolve (repo, name, before, NULL) == 0;
    char line[4200];
    int len = snprintf (line, sizeof line, "ref: %s\n", target);
    if (len < 0 || len >= (int) sizeof line ||
        bgit_lock_write (&lock, line, (size_t) len) < 0 ||
        /* As git: only a ref that holds an id is waited for. */
        bgit_lock_commit (&lock) < 0) {
        bgit_lock_rollback (&lock);
        return -1;
    }
    if (!message) return 0;
    char after[41] = "";
    int now_has = bgit_ref_resolve (repo, name, after, NULL) == 0;
    return bgit_reflog_append (repo, name, had ? before : NULL,
                               now_has ? after : NULL, message);
}

/* Rewrite packed-refs without REFNAME, LOCK being held for it. */
static int
bgit_packed_refs_remove (const bgit_repo *repo, const char *refname, bgit_lock *lock)
{
    char path[4096];
    if (snprintf (path, sizeof path, "%s/packed-refs", repo->common_dir) >=
        (int) sizeof path)
        return -1;
    FILE *f = bgit_fopen (path, "r");
    if (!f && errno != ENOENT) {
        builtin_error ("cannot read %s: %s", path, strerror (errno));
        return -1;
    }
    if (!f) return 0;
    char **keep = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t room = 0;
    int dropped = 0, drop_peel = 0;
    while (bgit_getline (&line, &room, f) >= 0) {
        int is_peel = line[0] == '^';
        if (is_peel && drop_peel) { drop_peel = 0; continue; }
        drop_peel = 0;
        if (!is_peel && line[0] != '#') {
            size_t len = strcspn (line, "\r\n");
            if (len > 41 && line[40] == ' ' && len - 41 == strlen (refname) &&
                strncmp (line + 41, refname, len - 41) == 0) {
                dropped = 1;
                drop_peel = 1;
                continue;
            }
        }
        if (n == cap) {
            size_t next = cap ? cap * 2 : 64;
            char **grown = realloc (keep, next * sizeof *grown);
            if (!grown) { fclose (f); goto oom; }
            keep = grown;
            cap = next;
        }
        keep[n] = strdup (line);
        if (!keep[n]) { fclose (f); goto oom; }
        n++;
    }
    /* What was read in part only must not take the place of the whole. */
    int unread = ferror (f);
    fclose (f);
    if (unread) goto oom;
    free (line);
    line = NULL;
    if (!dropped) {
        for (size_t i = 0; i < n; i++) free (keep[i]);
        free (keep);
        return 0;
    }
    for (size_t i = 0; i < n; i++)
        if (bgit_lock_write (lock, keep[i], strlen (keep[i])) < 0) goto oom;
    int rc = bgit_lock_commit_part (lock, BGIT_SYNC_REF);
    bgit_packed_forget ();
    for (size_t i = 0; i < n; i++) free (keep[i]);
    free (keep);
    return rc;
oom:
    free (line);
    for (size_t i = 0; i < n; i++) free (keep[i]);
    free (keep);
    return -1;
}

static int
bgit_ref_remove (const bgit_repo *repo, const char *refname, const char *old_sha, int symbolic)
{
    char current[41] = "";
    int exists = 0;
    char path[4096], packed[4096], lock_path[4200];
    if (bgit_ref_path (repo, refname, path, sizeof path) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: refusing to update ref with bad name '%s'\n", refname);
        return -1;
    }
    if (bgit_packed_file (repo, packed, sizeof packed) < 0) return -1;
    bgit_lock lock, head, all;
    memset (&all, 0, sizeof all);
    all.fd = -1;
    if (bgit_ref_lock (repo, refname, &lock, &head) < 0) return -1;
    int rc = -1;
    if (bgit_lock_try (&all, packed, bgit_wait_packed) < 0) {
        int why = errno;
        snprintf (lock_path, sizeof lock_path, "%s.lock", packed);
        bgit_lock_complain ("error: ", lock_path, why);
        goto done;
    }
    /* One that names another ref goes itself, wherever it points. */
    char *target = NULL;
    if (symbolic && bgit_symref_read (repo, refname, &target) == 0) exists = 1;
    /* One of nothing but zeros may go, too, where nothing is said of its id. */
    else if (!old_sha && bgit_ref_read (repo, refname, current) < 0 &&
             !strcmp (current, bgit_ref_zeros)) exists = 1;
    else if (bgit_ref_check_old (repo, refname, old_sha, current, &exists) < 0) goto done;
    free (target);
    if (!exists) {
        builtin_error ("unable to delete '%s': reference does not exist",
                       refname);
        goto done;
    }
    /* Packed first: a loose ref that stays hides nothing, one that goes
       first would let an old value show. */
    if (bgit_packed_refs_remove (repo, refname, &all) < 0) goto done;
    if (unlink (path) < 0 && errno != ENOENT) {
        builtin_error ("cannot remove %s: %s", path, strerror (errno));
        goto done;
    }
    rc = 0;
done:
    bgit_lock_rollback (&all);
    bgit_lock_rollback (&lock);
    bgit_lock_rollback (&head);
    if (rc) return rc;
    char log[4096];   /* a deleted ref's log goes with it */
    if (bgit_reflog_path (repo, refname, log, sizeof log) == 0)
        unlink (log);
    return 0;
}

int
bgit_ref_delete (const bgit_repo *repo, const char *refname,
                 const char *old_sha, const char *message)
{
    (void) message;
    return bgit_ref_remove (repo, refname, old_sha, 0);
}

int
bgit_ref_delete_itself (const bgit_repo *repo, const char *refname)
{
    return bgit_ref_remove (repo, refname, NULL, 1);
}

struct bgit_ref_collect {
    bgit_ref *refs;
    size_t n, cap;
    const bgit_repo *repo;     /* to follow a symbolic ref while listing */
    int twice;                 /* a name may be there already, and holds */
};

static int
bgit_ref_collect_add (struct bgit_ref_collect *c, const char *name,
                      const char *sha)
{
    for (size_t i = 0; c->twice && i < c->n; i++)
        if (strcmp (c->refs[i].name, name) == 0) return 0;
    if (c->n == c->cap) {
        size_t next = c->cap ? c->cap * 2 : 32;
        bgit_ref *grown = realloc (c->refs, next * sizeof *grown);
        if (!grown) return -1;
        c->refs = grown;
        c->cap = next;
    }
    c->refs[c->n].name = strdup (name);
    if (!c->refs[c->n].name) return -1;
    memcpy (c->refs[c->n].sha, sha, 41);
    c->n++;
    return 0;
}

void (*bgit_refs_broken) (const char *name);
int bgit_refs_all;

/* NAME is a file among the refs that holds none. */
static int
bgit_ref_collect_broken (struct bgit_ref_collect *c, const char *name)
{
    if (bgit_refs_broken) bgit_refs_broken (name);
    return bgit_refs_all ? bgit_ref_collect_add (c, name, bgit_ref_zeros) : 0;
}

/* Walk refs/ under one git directory. */
static int
bgit_refs_walk (struct bgit_ref_collect *c, const char *base,
                const char *relative, const char *prefix)
{
    char dir[4096];
    if (snprintf (dir, sizeof dir, "%s/%s", base, relative) >= (int) sizeof dir)
        return -1;
    DIR *handle = bgit_opendir (dir);
    if (!handle) return 0;
    struct dirent *entry;
    int rc = 0;
    while ((entry = bgit_readdir (handle)) != NULL) {
        /* No ref begins with a dot or ends like the lock of one. */
        size_t end = strlen (entry->d_name);
        if (*entry->d_name == '.' || (end > 4 && !strcmp (entry->d_name + end - 5, ".lock")))
            continue;
        char name[4096];
        if (snprintf (name, sizeof name, "%s/%s", relative, entry->d_name) >=
            (int) sizeof name)
            continue;
        char path[4096];
        if (snprintf (path, sizeof path, "%s/%s", base, name) >= (int) sizeof path)
            continue;
        struct stat st;
        if (stat (path, &st) < 0) continue;
        if (S_ISDIR (st.st_mode)) {
            rc = bgit_refs_walk (c, base, name, prefix);
            if (rc < 0) break;
            continue;
        }
        size_t plen = strlen (prefix);
        if (plen && strncmp (name, prefix, plen) != 0) continue;
        if ((bgit_refs_broken || bgit_refs_all) && access (path, R_OK) < 0 && errno == EACCES) {
            if (bgit_ref_collect_broken (c, name) < 0) { rc = -1; break; }
            continue;
        }
        char *line = bgit_first_line (path);
        if (!line) {
            if (access (path, F_OK) == 0) rc = bgit_ref_collect_broken (c, name);
            if (rc < 0) break;
            continue;
        }
        if (strlen (line) >= 40 && bgit_all_hex (line) && strncmp (line, bgit_ref_zeros, 40)) {
            char sha[41];
            memcpy (sha, line, 40);
            sha[40] = '\0';
            if (bgit_ref_collect_add (c, name, sha) < 0) rc = -1;
        } else if (!strncmp (line, "ref: ", 5)) {
            /* A symbolic ref is listed too, standing for what it points
               at — refs/remotes/origin/HEAD is one, and git lists it. */
            char sha[41];
            if (bgit_ref_resolve (c->repo, name, sha, NULL) == 0 &&
                bgit_ref_collect_add (c, name, sha) < 0)
                rc = -1;
        } else rc = bgit_ref_collect_broken (c, name);
        free (line);
        if (rc < 0) break;
    }
    closedir (handle);
    return rc;
}

static int
bgit_ref_compare (const void *a, const void *b)
{
    return strcmp (((const bgit_ref *) a)->name, ((const bgit_ref *) b)->name);
}

int
bgit_refs_list (const bgit_repo *repo, const char *prefix, bgit_ref **out,
                size_t *n)
{
    struct bgit_ref_collect c = {0};
    c.repo = repo;
    const char *want = prefix ? prefix : "";
    if (bgit_refs_walk (&c, repo->common_dir, "refs", want) < 0) goto fail;
    c.twice = strcmp (repo->git_dir, repo->common_dir) != 0;
    if (c.twice && bgit_refs_walk (&c, repo->git_dir, "refs", want) < 0) goto fail;
    c.twice = 0;
    if (c.n > 1) qsort (c.refs, c.n, sizeof *c.refs, bgit_ref_compare);

    char packed[4096];
    const struct bgit_packed_list *list = bgit_packed_now (repo);
    if (!list && bgit_packed_file (repo, packed, sizeof packed) == 0 && access (packed, F_OK) == 0) {
        /* What is not known to be there would count as gone. */
        builtin_error ("cannot read %s: %s", packed, strerror (errno ? errno : EIO));
        goto fail;
    }
    size_t loose = c.n;
    for (size_t i = list ? bgit_packed_place (list, want) : 0; list && i < list->n; i++) {
        bgit_ref key = { .name = list->at[i].name };
        if (strncmp (key.name, want, strlen (want))) break;
        /* The file of a ref holds before what is packed. */
        if (loose && bsearch (&key, c.refs, loose, sizeof key, bgit_ref_compare)) continue;
        if (bgit_ref_collect_add (&c, key.name, list->at[i].sha) < 0) goto fail;
    }
    if (c.n > 1) qsort (c.refs, c.n, sizeof *c.refs, bgit_ref_compare);
    *out = c.refs;
    *n = c.n;
    return 0;
fail:
    bgit_refs_free (c.refs, c.n);
    return -1;
}

void
bgit_refs_free (bgit_ref *refs, size_t n)
{
    for (size_t i = 0; i < n; i++) free (refs[i].name);
    free (refs);
}

/* ---- packing them -------------------------------------------------------- */

/* The folders of REFNAME below refs/heads or the like that are empty now. */
static void
bgit_ref_leave_dirs (const bgit_repo *repo, const char *refname)
{
    char path[4096];
    if (bgit_ref_path (repo, refname, path, sizeof path) < 0) return;
    const char *kind = strchr (refname + 5, '/');
    if (!kind) return;
    char *keep = path + strlen (path) - strlen (kind);
    for (char *slash; (slash = strrchr (path, '/')) && slash > keep; ) {
        *slash = '\0';
        if (rmdir (path) < 0) return;
    }
}

/* Whether PACKED, which is locked, gives REFNAME the value SHA. Read again only
   when it is another file: *FD keeps the one that is in NOW from being taken
   for a new one with the same number. */
static int
bgit_packed_says (const char *packed, int *fd, struct bgit_packed_list *now,
                  const char *refname, const char *sha)
{
    struct stat was, is;
    int peeled;
    if (*fd < 0 || fstat (*fd, &was) < 0 || stat (packed, &is) < 0 ||
        was.st_ino != is.st_ino || was.st_dev != is.st_dev) {
        for (size_t i = 0; i < now->n; i++) free (now->at[i].name);
        now->n = 0;
        if (*fd >= 0) close (*fd);
        *fd = open (packed, O_RDONLY | O_CLOEXEC);
        if (*fd < 0 || bgit_packed_read (packed, now, &peeled) < 0) {
            if (*fd >= 0) close (*fd);
            *fd = -1;
            return 0;
        }
    }
    struct bgit_packed key = { .name = (char *) refname }, *one =
        now->n ? bsearch (&key, now->at, now->n, sizeof key, bgit_packed_compare) : NULL;
    return one && !strcmp (one->sha, sha);
}

/* Whether a link in one of its folders leads NAME somewhere else. refs/ itself
   may be a link, for a repository that shares all of them. */
static int
bgit_ref_through_link (const bgit_repo *repo, const char *name)
{
    char path[4096];
    struct stat st;
    if (bgit_ref_path (repo, name, path, sizeof path) < 0) return 1;
    char *start = path + strlen (path) - strlen (name);
    for (char *slash = strrchr (path, '/'); slash; slash = strrchr (path, '/')) {
        *slash = '\0';
        if (slash <= start || !strchr (start, '/')) return 0;
        if (lstat (path, &st) == 0 && S_ISLNK (st.st_mode)) return 1;
    }
    return 0;
}

/* Remove the files of the refs in LIST that PACKED speaks for. Since it was
   written the ref may have gone and come back, or another may have packed a
   value it had in between. So a file goes only while nobody else can write
   either of the two and both say the same. The ref is locked first, as by
   those who delete one. */
static int
bgit_refs_prune (const bgit_repo *repo, const char *packed, const struct bgit_packed_list *list)
{
    struct bgit_packed_list now = { NULL, 0, 0 };
    int fd = -1, rc = 0;
    for (size_t i = 0; i < list->n; i++) {
        const char *name = list->at[i].name;
        char path[4096], before[4200], lock_path[4200];
        bgit_lock own, all;
        if (!list->at[i].loose || bgit_ref_path (repo, name, path, sizeof path) < 0) continue;
        /* What lies behind a link may be the only copy that others have. */
        if (bgit_ref_through_link (repo, name)) continue;
        int why = bgit_ref_own (&own, path);
        if (why) {
            snprintf (before, sizeof before, "error: cannot lock ref '%s': ", name);
            snprintf (lock_path, sizeof lock_path, "%s.lock", path);
            bgit_lock_complain (before, lock_path, why);
            continue;
        }
        /* Where others keep it busy the file stays, which does no harm; those
           who want the ref wait no longer than for a moment. */
        if (bgit_lock_try (&all, packed, 20) == 0) {
            char *line = bgit_first_line (path);
            if (line && strlen (line) == 40 && bgit_packed_says (packed, &fd, &now, name, line) &&
                unlink (path) < 0) {
                builtin_error ("cannot remove %s: %s", path, strerror (errno));
                rc = -1;
            }
            free (line);
            bgit_lock_rollback (&all);
        }
        bgit_lock_rollback (&own);
        bgit_ref_leave_dirs (repo, name);
    }
    for (size_t i = 0; i < now.n; i++) free (now.at[i].name);
    free (now.at);
    if (fd >= 0) close (fd);
    return rc;
}

/* Put LIST in order into LOCK. PEELED: it says of every
   tag what it stands for. */
static int
bgit_packed_put (struct bgit_packed_list *list, bgit_lock *lock, int peeled)
{
    const char *head = peeled ? "# pack-refs with: peeled fully-peeled sorted \n"
                              : "# pack-refs with: sorted \n";
    if (list->n) qsort (list->at, list->n, sizeof *list->at, bgit_packed_compare);
    if (bgit_lock_write (lock, head, strlen (head)) < 0) return -1;
    for (size_t i = 0; i < list->n; i++) {
        const struct bgit_packed *one = &list->at[i];
        if (bgit_lock_write (lock, one->sha, 40) < 0 || bgit_lock_write (lock, " ", 1) < 0 ||
            bgit_lock_write (lock, one->name, strlen (one->name)) < 0 ||
            bgit_lock_write (lock, "\n", 1) < 0) return -1;
        if (*one->peeled && (bgit_lock_write (lock, "^", 1) < 0 ||
                             bgit_lock_write (lock, one->peeled, 40) < 0 ||
                             bgit_lock_write (lock, "\n", 1) < 0)) return -1;
    }
    return 0;
}

static int
bgit_packed_write (struct bgit_packed_list *list, bgit_lock *lock, int peeled)
{
    int rc = bgit_packed_put (list, lock, peeled) < 0 ? -1 : bgit_lock_commit_part (lock, BGIT_SYNC_REF);
    bgit_packed_forget ();
    return rc;
}

static int
bgit_packed_hold (const bgit_repo *repo, bgit_lock *lock, char packed[4096])
{
    char path[4200];
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
    if (bgit_packed_file (repo, packed, 4096) < 0) return -1;
    if (bgit_lock_try (lock, packed, bgit_wait_packed) == 0) return 0;
    int why = errno;
    snprintf (path, sizeof path, "%s.lock", packed);
    bgit_lock_complain ("fatal: ", path, why);
    return -1;
}

int
bgit_refs_new (const bgit_repo *repo, const bgit_ref *refs, size_t n,
               int (*peel) (void *, const char *, char [41]), void *data)
{
    char packed[4096], path[4096];
    struct bgit_packed_list list = { NULL, 0, 0 };
    bgit_lock lock;
    int rc = -1, peeled;
    char *alone = calloc (n + 1, 1);      /* those that need a file of their own */
    if (!alone || bgit_packed_hold (repo, &lock, packed) < 0) { free (alone); return -1; }
    if (bgit_packed_read (packed, &list, &peeled) < 0) goto done;
    size_t had = list.n;
    for (size_t i = 0; !peeled && i < had; i++) {
        *list.at[i].peeled = '\0';
        peel (data, list.at[i].sha, list.at[i].peeled);
    }
    for (size_t i = 0; i < n; i++) {
        struct stat st;
        char tag[41] = "";
        struct bgit_packed key = { .name = refs[i].name }, *one;
        /* What is wrong with one is said where it is written alone. */
        if (!bgit_ref_name_ok (refs[i].name) || strlen (refs[i].sha) != 40 || !bgit_all_hex (refs[i].sha) ||
            bgit_ref_per_worktree (refs[i].name) || bgit_ref_path (repo, refs[i].name, path, sizeof path) < 0 ||
            lstat (path, &st) == 0 || errno == ENOTDIR || peel (data, refs[i].sha, tag) < 0) {
            alone[i] = 1;
            continue;
        }
        one = had ? bsearch (&key, list.at, had, sizeof key, bgit_packed_compare) : NULL;
        if (!one && !(one = bgit_packed_add (&list, refs[i].name, refs[i].sha))) goto done;
        memcpy (one->sha, refs[i].sha, 41);
        memcpy (one->peeled, tag, 41);
    }
    /* None can be inside another one, nor there twice. */
    if (list.n) qsort (list.at, list.n, sizeof *list.at, bgit_packed_compare);
    for (size_t i = 0; i < list.n; i++) {
        char above[4096];
        const char *name = list.at[i].name;
        size_t at;
        if (i && !strcmp (list.at[i - 1].name, name)) {
            fflush (stdout);
            fprintf (stderr, "error: multiple updates for ref '%s' not allowed\n", name);
            goto done;
        }
        if (snprintf (above, sizeof above, "%s", name) >= (int) sizeof above) goto done;
        for (char *slash; (slash = strrchr (above, '/')); ) {
            *slash = '\0';
            at = bgit_packed_place (&list, above);
            if (at == list.n || strcmp (list.at[at].name, above)) continue;
            fflush (stdout);
            fprintf (stderr, "error: cannot lock ref '%s': '%s' exists; cannot create '%s'\n", name, above, name);
            goto done;
        }
    }
    rc = list.n ? bgit_packed_write (&list, &lock, 1) : 0;
done:
    bgit_lock_rollback (&lock);
    bgit_packed_release (&list);
    for (size_t i = 0; i < n && !rc; i++)
        if (alone[i]) rc = bgit_ref_set (repo, refs[i].name, refs[i].sha, NULL);
    free (alone);
    return rc;
}

int
bgit_packed_whole (const bgit_repo *repo)
{
    char packed[4096];
    struct bgit_packed_list list = { NULL, 0, 0 };
    int peeled, rc = bgit_packed_file (repo, packed, sizeof packed) < 0 ? -1
                   : bgit_packed_read (packed, &list, &peeled);
    bgit_packed_release (&list);
    return rc == 0;
}

int
bgit_refs_delete (const bgit_repo *repo, const bgit_ref *refs, size_t n, int how)
{
    const char *says = how & BGIT_DELETE_TRY ? "error: " : "error: could not delete references: ";
    char packed[4096], path[4096], before[4400], lock_path[4200], now[41];
    struct bgit_packed_list list = { NULL, 0, 0 };
    struct stat st;
    bgit_lock all;
    size_t held = 0, kept = 0;
    int rc = -1, peeled = 1;
    if (!n) return 0;
    memset (&all, 0, sizeof all);
    all.fd = -1;
    /* The list of the locks that are held goes through these: they stay put. */
    bgit_lock *own = calloc (n, sizeof *own);
    if (!own || bgit_packed_file (repo, packed, sizeof packed) < 0) goto done;
    /* A damaged file is told before anything else, and nothing is changed. */
    if ((rc = bgit_packed_read (packed, &list, &peeled)) < 0) goto done;
    bgit_packed_release (&list);
    rc = -1;
    for (; held < n; held++) {
        const char *name = refs[held].name;
        if (bgit_ref_path (repo, name, path, sizeof path) < 0) {
            fflush (stdout);
            fprintf (stderr, "%srefusing to update ref with bad name '%s'\n", says, name);
            goto done;
        }
        int why = bgit_ref_own (&own[held], path);
        if (!why) {
            /* There can be more of them than files that may be open. */
            close (own[held].fd);
            own[held].fd = -1;
            continue;
        }
        size_t twice = 0;
        while (why == EEXIST && twice < held && strcmp (refs[twice].name, name)) twice++;
        if (why == EEXIST && twice < held) {
            fflush (stdout);
            fprintf (stderr, "%smultiple updates for ref '%s' not allowed\n", says, name);
            goto done;
        }
        snprintf (before, sizeof before, "%scannot lock ref '%s': ", says, name);
        snprintf (lock_path, sizeof lock_path, "%s.lock", path);
        bgit_lock_complain (before, lock_path, why);
        goto done;
    }
    if (bgit_lock_try (&all, packed, bgit_wait_packed) < 0) {
        int why = errno;
        snprintf (lock_path, sizeof lock_path, "%s.lock", packed);
        bgit_lock_complain (says, lock_path, why);
        goto done;
    }
    /* Nobody else can change one of them from here on. */
    for (size_t i = 0; how & BGIT_DELETE_SAME && i < n; i++) {
        if (bgit_ref_read (repo, refs[i].name, now) != 0 || !strcmp (now, refs[i].sha)) continue;
        fflush (stdout);
        fprintf (stderr, "%scannot lock ref '%s': is at %s but expected %s\n", says, refs[i].name, now,
                 refs[i].sha);
        goto done;
    }
    if ((rc = bgit_packed_read (packed, &list, &peeled)) < 0 || how & BGIT_DELETE_TRY) goto done;
    rc = -1;
    for (size_t i = 0; list.n && i < n; i++) {
        struct bgit_packed key = { .name = refs[i].name }, *one =
            bsearch (&key, list.at, list.n, sizeof key, bgit_packed_compare);
        if (one) one->loose = 1;
    }
    for (size_t i = 0; i < list.n; i++)
        if (list.at[i].loose) free (list.at[i].name);
        else list.at[kept++] = list.at[i];
    /* Packed first: a loose ref that stays hides nothing, one that goes first
       would let an old value show. */
    size_t had = list.n;
    list.n = kept;
    if (kept < had && bgit_packed_write (&list, &all, peeled) < 0) goto done;
    rc = 0;
    for (size_t i = 0; i < n; i++) {
        if (bgit_ref_path (repo, refs[i].name, path, sizeof path) < 0) continue;
        if (unlink (path) < 0 && errno != ENOENT && !(lstat (path, &st) == 0 && S_ISDIR (st.st_mode))) {
            builtin_error ("cannot remove %s: %s", path, strerror (errno));
            rc = -1;
        } else if (bgit_reflog_path (repo, refs[i].name, path, sizeof path) == 0) unlink (path);
    }
done:
    bgit_lock_rollback (&all);
    /* The last one first, as they are listed. */
    for (size_t i = held; i-- > 0; ) bgit_lock_rollback (&own[i]);
    for (size_t i = 0; i < held; i++) bgit_ref_leave_dirs (repo, refs[i].name);
    bgit_packed_release (&list);
    free (own);
    return rc;
}

int
bgit_refs_pack (const bgit_repo *repo, const struct bgit_refs_packing *how)
{
    char packed[4096], path[4096];
    struct bgit_packed_list list = { NULL, 0, 0 };
    bgit_ref *refs = NULL;
    size_t n = 0, chosen = 0;
    int rc = -1, peeled;
    bgit_lock lock;
    if (bgit_packed_file (repo, packed, sizeof packed) < 0) return -1;
    if (bgit_lock_try (&lock, packed, bgit_wait_packed) < 0) {
        int why = errno;
        snprintf (path, sizeof path, "%s.lock", packed);
        bgit_lock_complain ("fatal: ", path, why);
        return -1;
    }
    if (bgit_packed_read (packed, &list, &peeled) < 0 ||
        bgit_refs_list (repo, "refs/", &refs, &n) < 0) goto done;
    size_t had = list.n;
    for (size_t i = 0; !peeled && i < had; i++) {
        *list.at[i].peeled = '\0';
        how->peel (how->data, list.at[i].sha, list.at[i].peeled);
    }
    for (size_t i = 0; i < n; i++) {
        struct stat st;
        const char *name = refs[i].name;
        /* Those of one working tree have to stay in its folder. */
        if (bgit_ref_per_worktree (name) || !how->choose (how->data, name) ||
            bgit_ref_path (repo, name, path, sizeof path) < 0 ||
            lstat (path, &st) < 0 || !S_ISREG (st.st_mode)) continue;
        char *line = bgit_first_line (path), tag[41] = "";
        int is_id = line && strlen (line) == 40 && bgit_all_hex (line);
        if (is_id && how->peel (how->data, line, tag) < 0) {
            fflush (stdout);
            fprintf (stderr, "error: %s does not point to a valid object!\n", name);
            is_id = 0;
        }
        if (is_id) {
            struct bgit_packed key = { .name = refs[i].name }, *one =
                had ? bsearch (&key, list.at, had, sizeof key, bgit_packed_compare) : NULL;
            if (!one) one = bgit_packed_add (&list, name, line);
            if (!one) { free (line); goto done; }
            memcpy (one->sha, line, 41);
            memcpy (one->peeled, tag, 41);
            one->loose = 1;
            chosen++;
        }
        free (line);
    }
    if (how->least && chosen < how->least (how->data, packed)) { rc = 0; goto done; }
    if (bgit_packed_write (&list, &lock, 1) < 0) goto done;
    rc = 0;
    if (how->prune) rc = bgit_refs_prune (repo, packed, &list);
done:
    bgit_lock_rollback (&lock);
    bgit_packed_release (&list);
    bgit_refs_free (refs, n);
    return rc;
}

#include "refs-change.h"
