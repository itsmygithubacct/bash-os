/* SPDX-License-Identifier: MIT */
/* /etc/shells for add-shell, remove-shell and update-shells. Written for
   bash-os from the manual pages and the observed behaviour of debianutils
   5.23. A new file takes the place of the old one in one step. */
#ifndef BASHOS_ETC_SHELLS_H
#define BASHOS_ETC_SHELLS_H

#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "temp-files.h"

extern char *this_command_name;

struct es_lines { char **v; size_t n, room; };

static void
es_push (struct es_lines *l, const char *text)
{
    if (l->n == l->room) l->v = xrealloc (l->v, (l->room = l->room ? 2 * l->room : 32) * sizeof *l->v);
    l->v[l->n++] = savestring (text);
}

static void
es_free (struct es_lines *l)
{
    for (size_t i = 0; i < l->n; i++) free (l->v[i]);
    free (l->v);
    memset (l, 0, sizeof *l);
}

static int
es_has (const struct es_lines *l, const char *text)
{
    for (size_t i = 0; i < l->n; i++)
        if (!strcmp (l->v[i], text)) return 1;
    return 0;
}

/* The lines of FILE. -1 with errno when it cannot be read. */
static int
es_read (const char *file, struct es_lines *l)
{
    FILE *in = fopen (file, "re");
    char *line = NULL;
    size_t size = 0;
    ssize_t n;
    if (!in) return -1;
    errno = 0;
    while ((n = getline (&line, &size, in)) > 0) {
        if (line[n - 1] == '\n') line[n - 1] = '\0';
        es_push (l, line);
    }
    int bad = ferror (in), error = errno;
    free (line);
    fclose (in);
    if (!bad) return 0;
    errno = error ? error : EIO;
    return -1;
}

static const char *
es_root (void)
{
    const char *root = get_string_value ("DPKG_ROOT");
    return root ? root : "";
}

/* ROOT/PATH in BUF; -1 when it is too long. */
static int
es_path (char *buf, const char *root, const char *path)
{
    int n = snprintf (buf, PATH_MAX, "%s%s", root, path);
    if (n >= 0 && n < PATH_MAX) return 0;
    errno = ENAMETOOLONG;
    return -1;
}

/* The other name of SHELL where its folder is a link, as /bin is one to
   /usr/bin: with the folder it leads to. NULL when that is the same name, or
   when there is no such folder below ROOT. */
static char *
es_other_name (const char *root, const char *shell)
{
    char dir[PATH_MAX], real[PATH_MAX], real_root[PATH_MAX], other[PATH_MAX];
    const char *base = strrchr (shell, '/');
    if (!base || !base[1] || (size_t) snprintf (dir, sizeof dir, "%s%.*s/", root, (int) (base - shell), shell) >= sizeof dir
        || !realpath (dir, real))
        return NULL;
    const char *below = real;
    if (*root) {
        if (!realpath (root, real_root)) return NULL;
        size_t n = strcmp (real_root, "/") ? strlen (real_root) : 0;
        if (strncmp (real, real_root, n) || (real[n] && real[n] != '/')) return NULL;
        below = real + n;
    }
    if (!strcmp (below, "/")) below = "";
    if ((size_t) snprintf (other, sizeof other, "%s%s", below, base) >= sizeof other || !strcmp (other, shell)) return NULL;
    return savestring (other);
}

/* Only one of these commands at a time changes FILE: who has made FILE.tmp,
   whose name goes into LOCK. It is taken before FILE is read, or a change of
   another command would be lost, and kept to the end. Another one that is at
   work is waited for a little; a file left by one that was killed stays. */
static int
es_lock (const char *file, char *lock)
{
    sigset_t before;
    struct timespec pause = { 0, 20000000 };
    int fd = -1;
    if (es_path (lock, file, ".tmp") == 0)
        for (int i = 0; ; i++) {
            bos_temp_hold (&before);
            fd = open (lock, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            int error = errno;
            if (fd >= 0) bos_temp_add (AT_FDCWD, lock);
            sigprocmask (SIG_SETMASK, &before, NULL);
            errno = error;
            if (fd >= 0 || error != EEXIST || i == 100) break;
            nanosleep (&pause, NULL);
            QUIT;
        }
    if (fd >= 0) {
        close (fd);
        return 0;
    }
    if (errno == EEXIST)
        builtin_error ("%s is there: another command is changing %s, or one was ended before it was done", lock, file);
    else builtin_error ("cannot write %s: %s", file, strerror (errno));
    return -1;
}

static void
es_unlock (const char *lock)
{
    unlink (lock);
    bos_temp_done (lock);
}

/* Put L in the place of FILE in one step. The mode and the owner stay; a new
   file gets MODE. */
static int
es_replace (const char *file, const struct es_lines *l, mode_t mode)
{
    char temp[PATH_MAX];
    struct stat st;
    int fd = -1;
    if (es_path (temp, file, ".XXXXXX") < 0 || (fd = bos_temp_open (temp)) < 0) goto failed;
    int there = stat (file, &st) == 0, error;
    FILE *out = fdopen (fd, "w");
    int bad = !out;
    for (size_t i = 0; !bad && i < l->n; i++) bad = fprintf (out, "%s\n", l->v[i]) < 0;
    if (!bad && there && (st.st_uid != geteuid () || st.st_gid != getegid ()))
        bad = fchown (fd, st.st_uid, st.st_gid) < 0;
    if (!bad) bad = fchmod (fd, there ? st.st_mode & 07777 : mode) < 0 || fflush (out) != 0 || fsync (fd) < 0;
    error = errno;
    if (out ? fclose (out) != 0 && !bad : close (fd) < 0) bad = 1, error = errno;
    if (!bad && rename (temp, file) < 0) bad = 1, error = errno;
    if (bad) unlink (temp);
    bos_temp_done (temp);
    if (!bad) return 0;
    errno = error;
failed:
    builtin_error ("cannot write %s: %s", file, strerror (errno));
    return -1;
}

/* add-shell (ADD is 1) and remove-shell. */
__attribute__ ((unused)) static int
es_change (WORD_LIST *list, int add)
{
    struct es_lines have = { 0 };
    const char *root = es_root ();
    char file[PATH_MAX], lock[PATH_MAX];
    int changed = 0, rc = EXECUTION_FAILURE;

    if (!list) {
        fflush (stdout);
        /* The scripts give their own names, and add-shell on its output. */
        fprintf (add ? stdout : stderr, "usage: %s%s shellname [shellname ...]\n",
                 strchr (this_command_name, '/') ? "" : "/usr/sbin/", this_command_name);
        return EXECUTION_FAILURE;
    }
    for (WORD_LIST *w = list; w; w = w->next)
        if (w->word->word[0] != '/' || strpbrk (w->word->word, "\n#")) {
            builtin_error ("'%s' is not the full name of a shell", w->word->word);
            return EXECUTION_FAILURE;
        }
    if (es_path (file, root, "/etc/shells") < 0) {
        builtin_error ("%s/etc/shells: %s", root, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (es_lock (file, lock) < 0) return EXECUTION_FAILURE;
    if (es_read (file, &have) < 0) {
        builtin_error ("cannot read %s: %s", file, strerror (errno));
        goto done;
    }
    for (WORD_LIST *w = list; w; w = w->next) {
        char *other = es_other_name (root, w->word->word);
        if (!other && *root) other = es_other_name ("", w->word->word);
        for (int i = 0; i < 2; i++) {
            const char *name = i ? other : w->word->word;
            if (!name) continue;
            if (add) {
                if (es_has (&have, name)) continue;
                es_push (&have, name);
                changed = 1;
            } else {
                size_t to = 0;
                for (size_t from = 0; from < have.n; from++)
                    if (strcmp (have.v[from], name)) have.v[to++] = have.v[from];
                    else free (have.v[from]);
                changed |= to != have.n;
                have.n = to;
            }
        }
        free (other);
    }
    if (!changed || es_replace (file, &have, 0644) == 0) rc = EXECUTION_SUCCESS;
done:
    es_unlock (lock);
    es_free (&have);
    return rc;
}

#endif
