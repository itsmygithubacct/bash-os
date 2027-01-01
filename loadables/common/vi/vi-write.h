/* SPDX-License-Identifier: MIT */
/* vi: putting a text into its file so that the old or the new one is there
   whenever the editor or the machine stops, and seeing that somebody else has
   changed the file since it was read. */
#ifndef BOS_VI_WRITE_H
#define BOS_VI_WRITE_H

#include "write-all.h"
#include <sys/xattr.h>

/* ---- was the file changed? ----------------------------------------- */

static uint64_t
ve_sum (const char *s, size_t n)
{
    uint64_t h = 0x9e3779b97f4a7c15u ^ n, w;
    for (; n >= 8; s += 8, n -= 8) {
        memcpy (&w, s, 8);
        h = (h ^ w) * 0xff51afd7ed558ccdu;
        h ^= h >> 32;
    }
    w = 0;
    if (n) memcpy (&w, s, n);
    h = (h ^ w) * 0xc4ceb9fe1a85ec53u;
    return h ^ h >> 29;
}

/* PATH, whose data are ST, has the contents that SUM is of: that is what the
   text in use was read from or written to. */
static void
ve_seen (const char *path, const struct stat *st, uint64_t sum)
{
    ve->was_read.name = ve_sum (path, strlen (path)) | 1;
    ve->was_read.time = st->st_mtim;
    ve->was_read.size = st->st_size;
    ve->was_read.sum = sum;
}

/* Has somebody else written to PATH since? */
static int
ve_changed_outside (const char *path, const struct stat *st)
{
    if (ve->was_read.name != (ve_sum (path, strlen (path)) | 1)) return 0;
    if (st->st_size == ve->was_read.size && st->st_mtim.tv_sec == ve->was_read.time.tv_sec
        && st->st_mtim.tv_nsec == ve->was_read.time.tv_nsec) return 0;
    if (st->st_size != ve->was_read.size) return 1;
    /* Only its time may be new. */
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 1;
    size_t have = 0, n = (size_t) st->st_size;
    char *s = malloc (n + 1);
    while (s && have < n) {
        ssize_t r = read (fd, s + have, n - have);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        have += (size_t) r;
    }
    close (fd);
    int same = s && have == n && ve_sum (s, n) == ve->was_read.sum;
    free (s);
    if (same) ve->was_read.time = st->st_mtim;
    return !same;
}

/* A question that is answered with y or n. */
static int
ve_yes (const char *question)
{
    int c;
    if (ve->screen) return vs_yes (question);
    for (;;) {
        if (!ve->silent) printf ("%s (y/n)? ", question);
        do c = ve_getc (); while (c == ' ' || c == '\t');
        int first = c;
        while (c != '\n' && c != EOF) c = ve_getc ();
        if (first == 'y' || first == 'Y') return 1;
        if (first == 'n' || first == 'N' || c == EOF) return 0;
    }
}

/* ---- writing ------------------------------------------------------- */

/* Does 'backupskip' name PATH? */
static int
ve_no_backup (const char *path)
{
    char *full = *path == '/' ? strdup (path) : NULL, *list = strdup (ve_opt ("backupskip"));
    if (!full && list) {
        char here[PATH_MAX];
        if (getcwd (here, sizeof here) && asprintf (&full, "%s/%s", here, path) < 0) full = NULL;
    }
    int skip = 0;
    char *rest = list;
    for (char *p; full && rest && !skip && (p = strsep (&rest, ","));)
        skip = *p && fnmatch (p, full, 0) == 0;
    free (full);
    free (list);
    return skip;
}

/* 'backup': keep the N bytes OLD of PATH beside it, with 'backupext'. An
   older backup goes away only when the new one is complete. */
static int
ve_keep_backup (const char *path, const char *old, size_t n, const struct stat *st)
{
    char *name, *temp = NULL;
    if (asprintf (&name, "%s%s", path, ve_opt ("backupext")) < 0) return -1;
    if (asprintf (&temp, "%s.XXXXXX", name) < 0) temp = NULL;
    int fd = temp ? mkstemp (temp) : -1, bad = fd < 0;
    if (!bad) {
        mode_t mode = st->st_mode & 0777;
        /* Without its group, the backup is not for more people than the file. */
        if (st->st_gid != getegid () && fchown (fd, (uid_t) -1, st->st_gid) < 0)
            mode &= ~070 | (mode & 7) << 3;
        bad = bos_write_all (fd, old, n) < 0 || fchmod (fd, mode) < 0;
        if (close (fd) < 0) bad = 1;
        if (!bad) bad = rename (temp, name) < 0;
        if (bad) unlink (temp);
    }
    free (temp);
    free (name);
    return bad ? -1 : 0;
}

/* Put DATA into a new file that then takes the place of PATH. Returns 0, 1
   when the new one could not have the owner, mode, links and the like of the
   old one, or -1 with errno set. PATH is untouched unless 0 is returned. */
static int
ve_write_beside (const char *path, const struct stat *st, const char *data, size_t n)
{
    struct stat own, new;
    if (lstat (path, &own) < 0 || !S_ISREG (own.st_mode) || own.st_nlink != 1
        || own.st_ino != st->st_ino || own.st_dev != st->st_dev
        || listxattr (path, NULL, 0) > 0) return 1;
    const char *base = strrchr (path, '/');
    int dir = base ? (int) (base + 1 - path) : 0;
    char *temp;
    if (asprintf (&temp, "%.*s.%.200s.XXXXXX", dir, path, path + dir) < 0) return 1;
    int fd = mkostemp (temp, O_CLOEXEC);
    if (fd < 0) { free (temp); return 1; }
    int rc = 0, e = 0;
    if (fstat (fd, &new) < 0 || flistxattr (fd, NULL, 0) > 0
        || ((new.st_uid != st->st_uid || new.st_gid != st->st_gid)
            && fchown (fd, st->st_uid, st->st_gid) < 0)) rc = 1;
    else if (bos_write_all (fd, data, n) < 0 || (ve_on ("fsync") && fsync (fd) < 0 && errno != EINVAL && errno != ENOTSUP)) {
        rc = -1;
        e = errno;
    } else if (fchmod (fd, st->st_mode & 07777) < 0 || fstat (fd, &new) < 0
               || new.st_uid != st->st_uid || new.st_gid != st->st_gid
               || (new.st_mode & 07777) != (st->st_mode & 07777)) rc = 1;
    if (close (fd) < 0 && !rc) { rc = -1; e = errno; }
    if (!rc && rename (temp, path) < 0) rc = 1;
    if (rc) unlink (temp);
    free (temp);
    errno = e;
    return rc;
}

/* Keep the N bytes OLD of PATH while it is written: in its folder, or in
   another one of 'backupdir'. Returns the name of the copy, or NULL. */
static char *
ve_copy_beside (const char *path, const char *old, size_t n)
{
    const char *base = strrchr (path, '/');
    int dir = base ? (int) (base + 1 - path) : 0;
    char *list = strdup (ve_opt ("backupdir")), *rest = list, *name = NULL;
    base = path + dir;
    for (char *d; rest && !name && (d = strsep (&rest, ","));) {
        char *home = NULL;
        if (*d == '~') home = bash_tilde_expand (d, 0);
        for (int k = 0; k < 100 && !name; k++) {
            char more[16] = "", *try;
            if (k) snprintf (more, sizeof more, ".%d", k);
            int beside = *d == '.' && (!d[1] || d[1] == '/');
            if ((beside ? asprintf (&try, "%.*s%s%s%.200s%s~", dir, path, d[1] ? d + 2 : "",
                                    d[1] && d[2] ? "/" : "", base, more)
                 : asprintf (&try, "%s/%.200s%s~", home ? home : d, base, more)) < 0) break;
            int fd = open (try, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
            int again = fd < 0 && errno == EEXIST;
            if (fd >= 0) {
                int bad = bos_write_all (fd, old, n) < 0;
                if (!bad && ve_on ("fsync")) (void) fdatasync (fd);
                if (close (fd) < 0) bad = 1;
                if (bad) unlink (try);
                else { name = try; break; }
            }
            free (try);
            if (!again) break;
        }
        free (home);
    }
    free (list);
    return name;
}

/* The contents of FD, which should be SIZE bytes, or NULL. */
static char *
ve_whole_file (int fd, size_t size)
{
    char *old = malloc (size + 1);
    size_t have = 0;
    while (old && have < size) {
        ssize_t r = read (fd, old + have, size - have);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        have += (size_t) r;
    }
    if (old && have != size) { free (old); old = NULL; }
    return old;
}

/* Write DATA over the regular file PATH. Returns 0, 1 after a message, or -1
   with errno set; the old contents are still there then. */
static int
ve_write_over (const char *path, const struct stat *st, const char *data, size_t n, int bang)
{
    size_t size = (size_t) st->st_size;
    int skip = ve_no_backup (path), keep = ve_on ("backup") && *ve_opt ("backupext") && !skip;
    int guard = !skip && (ve_on ("writebackup") || ve_on ("backup"));
    int fd = -1, e = 0, back = 0;
    char *old = NULL, *copy = NULL;
    if (keep) {
        fd = open (path, O_RDONLY | O_CLOEXEC);
        old = fd >= 0 ? ve_whole_file (fd, size) : NULL;
        if (fd >= 0) close (fd);
        if ((!old || ve_keep_backup (path, old, size, st) < 0) && !bang) goto refuse;
    }
    if (guard && strncmp (ve_opt ("backupcopy"), "yes", 3)) {
        int rc = ve_write_beside (path, st, data, n);
        if (rc == 0 || (rc < 0 && !bang)) { e = errno; free (old); errno = e; return rc; }
    }
    /* In place: with the old contents in memory, and in a second file. */
    int locked = access (path, W_OK) < 0;
    if (locked && chmod (path, (st->st_mode & 07777) | S_IWUSR | S_IRUSR) < 0) locked = 0;
    fd = open (path, O_RDWR | O_CLOEXEC);
    if (fd >= 0 && !old) old = ve_whole_file (fd, size);
    if (fd < 0) fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) e = errno;
    else {
        if (old && guard && size) copy = ve_copy_beside (path, old, size);
        if ((!old || (guard && size && !copy)) && !bang) {
            if (locked) (void) !fchmod (fd, st->st_mode & 07777);
            close (fd);
            goto refuse;
        }
        lseek (fd, 0, SEEK_SET);
        if (bos_write_all (fd, data, n) < 0 || ftruncate (fd, (off_t) n) < 0) {
            e = errno;
            if (old && lseek (fd, 0, SEEK_SET) == 0 && bos_write_all (fd, old, size) == 0
                && ftruncate (fd, st->st_size) == 0) back = 1;
        } else {
            back = 1;
            if (ve_on ("fsync")) (void) fdatasync (fd);
        }
        /* Writing takes the set-user-ID bits away. */
        if (locked || (st->st_mode & 06000 && st->st_uid == geteuid ()))
            (void) !fchmod (fd, st->st_mode & 07777);
        if (close (fd) < 0 && !e) { e = errno; back = 0; }
    }
    free (old);
    if (fd < 0 && locked) (void) !chmod (path, st->st_mode & 07777);
    if (copy && !back) {
        ve_error ("E514: Write error: %s; the old text is in %s", strerror (e), copy);
        free (copy);
        return 1;
    }
    if (copy) unlink (copy);
    free (copy);
    errno = e;
    return e ? -1 : 0;
refuse:
    free (old);
    ve_error ("E509: Cannot create backup file (add ! to override)");
    return 1;
}

enum ve_write_mode { VE_WRITE, VE_APPEND, VE_SAVEAS };

/* Write lines A to B. The file keeps its owner, mode and links; when writing
   fails, its old contents stay. */
static int
ve_write_file (const char *path, size_t a, size_t b, enum ve_write_mode mode, int bang,
               const ve_fileopts *fo)
{
    if (ve->nowrite) return ve_error ("E142: File not written: Writing is disabled by 'write' option");
    int own = ve->path && strcmp (path, ve->path) == 0;
    int append = mode == VE_APPEND;
    int remember = !append && (own || !ve->path || mode == VE_SAVEAS);
    int whole = a == 1 && b == ve->n;
    struct stat st;
    int exists = stat (path, &st) == 0;
    if (append && !exists && !bang)
        return ve_error ("E212: Can't open file for writing: %s", path);
    if (!append) {
        if (own && !bang && !whole) return ve_error ("E140: Use ! to write partial buffer");
        if (own && !bang && ve_on ("readonly"))
            return ve_error ("E45: 'readonly' option is set (add ! to override)");
        if (exists && !bang && !ve_on ("writeany") && (!own || ve->notedited || ve->isnew)) {
            if (S_ISDIR (st.st_mode)) return ve_error ("E17: \"%s\" is a directory", path);
            if (S_ISREG (st.st_mode) || S_ISLNK (st.st_mode))
                return ve_error ("E13: File exists (add ! to override)");
        }
    }
    if (exists && S_ISDIR (st.st_mode)) return ve_error ("E502: \"%s\" is a directory", path);
    if (exists && access (path, W_OK) < 0) {
        /* The owner may write with !, unless 'cpoptions' has W. */
        if (!bang || ve_cpo ('W') || errno != EACCES || st.st_uid != geteuid ())
            return ve_error ("E505: \"%s\" is read-only (add ! to override)", path);
    }
    int regular = exists && S_ISREG (st.st_mode);
    if (regular && own && !append && !bang && ve_changed_outside (path, &st)
        && !ve_yes ("WARNING: The file has been changed since reading it!!! Do you really want to write to it")) {
        ve->beeped = 0;
        ve_message ("\"%s\" not written", path);
        ve->err = 1;
        return -1;
    }
    char *data;
    size_t n;
    if (ve_file_bytes (a, b, b == ve->n, fo, &data, &n) < 0) return -1;
    int e = 0, opened = 1;
    int alone = own && append && exists && !ve_changed_outside (path, &st);
    if (regular && !append) {
        int rc = ve_write_over (path, &st, data, n, bang);
        if (rc > 0) { free (data); return -1; }
        if (rc < 0) { e = errno; if (e == EACCES || e == EPERM || e == ETXTBSY || e == EROFS) opened = 0; }
        else if (remember) remember = stat (path, &st) == 0;
    } else {
        mode_t was = st.st_mode & 07777;
        int locked = exists && access (path, W_OK) < 0 && chmod (path, was | S_IWUSR) == 0;
        int fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : 0), 0666);
        if (fd < 0) { e = errno; opened = 0; }
        else {
            if (bos_write_all (fd, data, n) < 0) e = errno;
            /* Another writer can change the new file while fsync waits. */
            if (!e && remember) remember = fstat (fd, &st) == 0;
            if (!e && !exists && ve_on ("fsync") && fsync (fd) < 0 && errno != EINVAL && errno != ENOTSUP) e = errno;
            if (close (fd) < 0 && !e) e = errno;
        }
        if (locked) (void) !chmod (path, was);
    }
    if (!e && remember) {
        /* The size and checksum must describe the same bytes. */
        st.st_size = n;
        ve_seen (path, &st, ve_sum (data, n));
        ve->isnew = 0;
    }
    if (!e && alone && stat (path, &st) == 0) ve_seen (path, &st, 0);
    free (data);
    if (e) return ve_error (opened ? "E514: Write error: %s" : "E212: Can't open file for writing: %s", strerror (e));
    ve->beeped = 0;
    ve_message ("\"%s\" %s%zuL, %zuB %s", path, exists ? "" : "[New] ",
                ve->empty ? 0 : b - a + 1, n, append ? "appended" : "written");
    if (whole && !append && (own || ve_cpo ('+'))) {
        ve->saved = ve->state;
        ve_opt_put ("modified", "0");
        if (own) ve->notedited = 0;
    }
    return 0;
}

#endif
