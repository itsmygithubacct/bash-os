/* SPDX-License-Identifier: MIT */
/* rsync: what the receiving side does to the disk apart from writing files:
   names that must stay below the destination, deleting, keeping backups. */
#ifndef BASHOS_RSYNC_DISK_H
#define BASHOS_RSYNC_DISK_H

#include "rsync/rsync-send.h"
#include <linux/openat2.h>
#include <sys/syscall.h>

static int rs_dest_new;                 /* the destination was made just now */
static const char *rs_local_name;       /* the one file goes under this name */

static const char *
rs_dest_name (const rs_file *f)
{
    return rs_local_name ? rs_local_name : f->name;
}

/* ----- the way to a file ----- */

/* Names of links that this transfer made: they lead where the sender likes,
   so nothing is written through them. */
static char **rs_links;
static uint32_t rs_links_n, rs_links_cap;

static uint32_t
rs_links_slot (const char *name, size_t n)
{
    uint32_t i = (uint32_t) xh3_sum64 (name, n, 0) & (rs_links_cap - 1);
    while (rs_links[i] && (strncmp (rs_links[i], name, n) || rs_links[i][n]))
        i = (i + 1) & (rs_links_cap - 1);
    return i;
}

static void
rs_links_add (const char *name)
{
    if (2 * (rs_links_n + 1) > rs_links_cap) {
        char **old = rs_links;
        uint32_t n = rs_links_cap;
        rs_links_cap = n ? 2 * n : 256;
        rs_links = rs_alloc (rs_links_cap * sizeof *rs_links);
        for (uint32_t i = 0; i < n; i++)
            if (old[i])
                rs_links[rs_links_slot (old[i], strlen (old[i]))] = old[i];
        free (old);
    }
    uint32_t i = rs_links_slot (name, strlen (name));
    if (!rs_links[i]) {
        rs_links[i] = rs_dup (name);
        rs_links_n++;
    }
}

/* Does the way to NAME leave the destination by a link? No option allows
   that: absolute links and links that go up and come back count as well. */
static int
rs_leads_out (const char *name)
{
    const char *slash = strrchr (name, '/');
    char dir[PATH_MAX];
    if (!slash || slash == name || !(o.keep_dirlinks || (o.relative && !o.implied_dirs)))
        return 0;
    if ((size_t) (slash - name) >= sizeof dir)
        return 1;
    memcpy (dir, name, (size_t) (slash - name));
    dir[slash - name] = 0;
    struct open_how how = { .flags = O_PATH | O_DIRECTORY | O_CLOEXEC, .resolve = RESOLVE_BENEATH };
    int fd = (int) syscall (SYS_openat2, AT_FDCWD, dir, &how, sizeof how);
    if (fd >= 0)
        close (fd);
    else if (errno == EXDEV) {
        errno = ELOOP;
        return 1;
    } else if (errno == ENOSYS || errno == EPERM) {
        /* An older kernel, or a container that does not allow the call: then
           no link is followed, for nothing says where it leads. */
        for (char *at = dir; at; ) {
            struct stat st;
            at = strchr (at + 1, '/');
            if (at)
                *at = 0;
            int link = *dir && lstat (dir, &st) == 0 && S_ISLNK (st.st_mode);
            if (at)
                *at = '/';
            if (link) {
                errno = ELOOP;
                return 1;
            }
        }
    }
    return 0;
}

/* May something be made at NAME? Its folders have to be real ones; links on
   the way are followed only where an option allows links that were there
   before, and never when this transfer made them. */
static int
rs_way_ok (const char *name, int asked)
{
    const char *slash = strrchr (name, '/');
    char dir[PATH_MAX];
    if (!slash)
        return 1;
    size_t n = (size_t) (slash - name);
    if (n >= sizeof dir)
        return 0;
    memcpy (dir, name, n);
    dir[n] = 0;
    struct open_how how = { .flags = O_PATH | O_DIRECTORY | O_CLOEXEC, .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH };
    int fd = (int) syscall (SYS_openat2, AT_FDCWD, dir, &how, sizeof how);
    if (fd >= 0) {
        close (fd);
        return 1;
    }
    if (errno == ENOENT)
        return 1;
    for (size_t at = 0; at < n; ) {
        struct stat st;
        size_t end = at + strcspn (dir + at, "/");
        char keep = dir[end];
        dir[end] = 0;
        if (lstat (dir, &st) == 0 && S_ISLNK (st.st_mode)
            && (!(o.keep_dirlinks || (o.relative && !o.implied_dirs)) || (rs_links_n && rs_links[rs_links_slot (dir, end)]))) {
            if (asked) {
                char *full = rs_full (name);
                rs_msg (M_ERROR_XFER, "rsync: [%s] not writing through the link \"%s\": \"%s\"\n", rs_whoami (), dir, full);
                free (full);
            }
            return 0;
        }
        dir[end] = keep;
        at = end + 1;
    }
    if (rs_leads_out (name)) {
        if (asked)
            rs_fail (M_ERROR_XFER, "open", name);
        return 0;
    }
    return 1;
}

/* ----- small things ----- */

/* Copy SRC to a new file DST. */
static int
rs_copy_file (const char *src, const char *dst, mode_t mode, int create)
{
    static char buf[256 * 1024];
    int in = open (src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), out;
    if (in < 0) {
        rs_fail (M_ERROR_XFER, "open", src);
        return -1;
    }
    if (create)
        unlink (dst);
    out = open (dst, O_WRONLY | O_CLOEXEC | O_CREAT | O_TRUNC | (create ? O_EXCL : 0) | O_NOFOLLOW, mode & 0700 ? mode & 0700 : 0600);
    if (out < 0) {
        rs_fail (M_ERROR_XFER, "open", dst);
        close (in);
        return -1;
    }
    for (;;) {
        ssize_t n = read (in, buf, sizeof buf), at = 0;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            rs_fail (M_ERROR_XFER, "read", src);
            break;
        }
        if (!n) {
            close (in);
            if (close (out) < 0) {
                rs_fail (M_ERROR_XFER, "close", dst);
                return -1;
            }
            return 0;
        }
        while (at < n) {
            ssize_t k = write (out, buf + at, (size_t) (n - at));
            if (k < 0 && errno == EINTR)
                continue;
            if (k < 0) {
                rs_fail (M_ERROR_XFER, "write", dst);
                goto bad;
            }
            at += k;
        }
    }
bad:
    close (in);
    close (out);
    unlink (dst);
    return -1;
}

/* Make the folders above PATH. */
static int
rs_make_way (const char *path, mode_t mode)
{
    char *p = rs_dup (path);
    int r = 0;
    for (char *s = p + 1; (s = strchr (s, '/')); s++) {
        *s = 0;
        if (mkdir (p, mode) == 0)
            r++;
        else if (errno != EEXIST) {
            struct stat st;
            int e = errno;
            if (stat (p, &st) < 0 || !S_ISDIR (st.st_mode)) {
                errno = e;
                r = -1;
                break;
            }
        }
        *s = '/';
    }
    free (p);
    return r;
}

static void
rs_count_deleted (mode_t mode)
{
    if (S_ISREG (mode)) rs_deleted.reg++;
    else if (S_ISDIR (mode)) rs_deleted.dir++;
    else if (S_ISLNK (mode)) rs_deleted.link++;
    else if (S_ISCHR (mode) || S_ISBLK (mode)) rs_deleted.dev++;
    else rs_deleted.special++;
}

static int64_t
rs_deleted_all (void)
{
    return rs_deleted.reg + rs_deleted.dir + rs_deleted.link + rs_deleted.dev + rs_deleted.special;
}

static void
rs_say_deleted (const char *name, int is_dir)
{
    rs_show_deleted (name, is_dir);
    if (o.server)
        rs_frame (M_DELETED, name, strlen (name) + (is_dir ? 1 : 0));
}

/* ----- backups ----- */

static int
rs_is_backup (const char *name)
{
    size_t n = strlen (name), k = strlen (o.suffix);
    const char *base = strrchr (name, '/');
    base = base ? base + 1 : name;
    return k && !o.backup_dir && strlen (base) > k && !strcmp (name + n - k, o.suffix);
}

static char *
rs_backup_name (const char *name)
{
    if (o.backup_dir)
        return rs_fmt ("%s/%s%s", o.backup_dir, name, o.suffix);
    return rs_fmt ("%s%s", name, o.suffix);
}

/* The folders of a backup look like the ones they stand for. */
static int
rs_backup_way (const char *to, const char *name)
{
    size_t top = strlen (o.backup_dir);
    if (rs_make_way (to, 0777) < 0)
        return -1;
    for (const char *s = name; (s = strchr (s, '/')); s++) {
        struct stat st;
        char *from = rs_fmt ("%.*s", (int) (s - name), name);
        char *dir = rs_fmt ("%.*s/%s", (int) top, to, from);
        if (lstat (from, &st) == 0 && S_ISDIR (st.st_mode)) {
            rs_file f = { .name = dir, .mode = st.st_mode, .uid = st.st_uid, .gid = st.st_gid,
                          .mtime = st.st_mtim.tv_sec, .nsec = (uint32_t) st.st_mtim.tv_nsec, .acl = -1, .dacl = -1, .xattr = -1 };
            if (chmod (dir, f.mode & 07777) == 0 && rs_am_root)
                if (lchown (dir, f.uid, f.gid) < 0)
                    rs_fail (M_ERROR_XFER, "chown", dir);
        }
        free (from);
        free (dir);
    }
    return 0;
}

/* Keep NAME as a backup. With COPY it stays where it is, too. 0: it failed. */
static int
rs_backup (const char *name, int copy)
{
    struct stat st, old;
    char *to = rs_backup_name (name);
    int ok = 0;
    if (lstat (name, &st) < 0) {
        free (to);
        return 1;
    }
    if (strlen (to) >= PATH_MAX) {
        rs_msg (M_ERROR, "backup filename too long\n");
        free (to);
        return 0;
    }
    if (lstat (to, &old) == 0) {
        if (S_ISDIR (old.st_mode) ? rmdir (to) < 0 : unlink (to) < 0) {
            rs_fail (M_ERROR_XFER, "make_backup: unlink", to);
            goto out;
        }
    } else if (o.backup_dir && errno == ENOENT)
        if (rs_backup_way (to, name) < 0) {
            rs_fail (M_ERROR_XFER, "mkdir", to);
            goto out;
        }
    if (S_ISREG (st.st_mode) && copy) {
        rs_file f = { .name = to, .mode = st.st_mode, .uid = st.st_uid, .gid = st.st_gid, .mtime = st.st_mtim.tv_sec,
                      .nsec = (uint32_t) st.st_mtim.tv_nsec, .acl = -1, .dacl = -1, .xattr = -1 };
        if (rs_copy_file (name, to, st.st_mode, 1) < 0)
            goto out;
        rs_set_attrs (to, &f, NULL, SA_ACCURATE, NULL);
        ok = 1;
    } else if (link (name, to) == 0) {
        /* the caller puts the new file over NAME, so it is never missing */
        ok = 1;
    } else if (rename (name, to) == 0)
        ok = 1;
    else if (errno == EXDEV && S_ISREG (st.st_mode)) {
        rs_file f = { .name = to, .mode = st.st_mode, .uid = st.st_uid, .gid = st.st_gid, .mtime = st.st_mtim.tv_sec,
                      .nsec = (uint32_t) st.st_mtim.tv_nsec, .acl = -1, .dacl = -1, .xattr = -1 };
        if (rs_copy_file (name, to, st.st_mode, 1) < 0)
            goto out;
        rs_set_attrs (to, &f, NULL, SA_ACCURATE, NULL);
        ok = 1;
    } else if (errno == EXDEV && S_ISLNK (st.st_mode)) {
        char t[PATH_MAX + 1];
        ssize_t n = readlink (name, t, PATH_MAX);
        t[n > 0 ? n : 0] = 0;
        ok = n > 0 && symlink (t, to) == 0;
        if (!ok)
            rs_fail (M_ERROR_XFER, "symlink", to);
    } else
        rs_fail (M_ERROR_XFER, "make_backup: rename", name);
    if (ok && o.info[I_BACKUP])
        rs_msg (M_INFO, "backed up %s to %s\n", name, to);
out:
    free (to);
    return ok;
}

/* ----- deleting ----- */

enum { DL_INSIDE = 1, DL_WAY = 2, DL_QUIET = 4, DL_NESTED = 8 };  /* what is in it, too; to make way */
enum { DR_OK, DR_LIMIT, DR_FAILED, DR_NOT_EMPTY };

typedef struct { char *name; mode_t mode; dev_t dev; } rs_entry;

static int
rs_entry_order (const void *x, const void *y)
{
    const rs_entry *a = x, *b = y;
    return rs_name_cmp (a->name, S_ISDIR (a->mode), b->name, S_ISDIR (b->mode));
}

/* What is in folder DIR here, in the usual order, without what the rules
   protect. INSIDE: the folder itself is to go. -1: it cannot be read. */
static int
rs_entries (const char *dir, rs_entry **out, int inside, int *held)
{
    DIR *d;
    struct dirent *e;
    int n = 0, cap = 0;
    int fd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (inside || !o.keep_dirlinks ? O_NOFOLLOW : 0));
    *out = NULL;
    if (fd < 0 || !(d = fdopendir (fd))) {
        if (errno != ENOENT) {
            rs_fail (M_ERROR_XFER, "opendir", dir);
            rs_io_error |= IOERR_GENERAL;       /* nothing more is deleted */
        }
        if (fd >= 0)
            close (fd);
        return -1;
    }
    while ((e = readdir (d))) {
        struct stat st;
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        if (fstatat (fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
            continue;
        char *name = rs_join (dir, e->d_name);
        if (rs_filtered_say (name, S_ISDIR (st.st_mode), F_RECEIVER, inside)) {
            if (held)
                ++*held;
            free (name);
            continue;
        }
        if (n == cap) {
            cap = cap ? 2 * cap : 64;
            *out = rs_need (realloc (*out, (size_t) cap * sizeof **out));
        }
        (*out)[n++] = (rs_entry) { name, st.st_mode, st.st_dev };
    }
    closedir (d);
    if (n)
        qsort (*out, (size_t) n, sizeof **out, rs_entry_order);
    return n;
}

static int
rs_is_empty (const char *dir)
{
    DIR *d = opendir (dir);
    struct dirent *e;
    int n = 0;
    while (d && (e = readdir (d)) && n < 3)
        n++;
    if (d)
        closedir (d);
    return n < 3;
}

static int rs_delete_item (const char *path, mode_t mode, int how);

static int
rs_delete_inside (const char *dir, int how)
{
    rs_entry *v;
    int held = 0, r = DR_OK, n;
    struct stat st;
    dev_t dev = lstat (dir, &st) == 0 ? st.st_dev : 0;
    n = rs_entries (dir, &v, 1, &held);
    if (held)
        r = DR_NOT_EMPTY;
    for (int i = n - 1; i >= 0; i--) {
        if (S_ISDIR (v[i].mode) && o.one_fs && v[i].dev != dev) {
            if (o.info[I_MOUNT])
                rs_msg (M_INFO, "cannot delete mount point: %s\n", v[i].name);
            r = DR_NOT_EMPTY;
        } else if (rs_delete_item (v[i].name, v[i].mode, how | DL_INSIDE | DL_NESTED) != DR_OK)
            r = DR_NOT_EMPTY;
        free (v[i].name);
    }
    free (v);
    rs_keepalive ();
    return r;
}

static int
rs_delete_item (const char *path, mode_t mode, int how)
{
    const char *what;
    int r, in = DR_OK, out = rs_leads_out (path);
    /* what is read-only is made writable first; a backup shows that */
    if (!(mode & S_IWUSR) && !S_ISLNK (mode) && !rs_am_root && !o.dry_run && !out)
        (void) !chmod (path, (mode & 07777) | S_IWUSR);
    if (S_ISDIR (mode) && how & DL_INSIDE) {
        in = rs_delete_inside (path, how & ~DL_WAY);
        if (in != DR_OK) {
            int limited = o.max_delete >= 0 && rs_deleted_all () >= o.max_delete;
            /* rsync says it once more for one below another */
            int twice = how & DL_NESTED && !limited && !o.dry_run;
            for (int i = twice && !out ? 0 : 1; i < 2 && !(how & DL_WAY) && in != DR_LIMIT; i++)
                rs_msg (M_INFO, "cannot delete non-empty directory: %s\n", path);
            if (twice && out)
                rs_msg (M_ERROR_XFER, "rsync: [%s] delete_file: rmdir(%s) failed: %s (%d)\n", rs_whoami (), path, strerror (ELOOP), ELOOP);
            /* and one below another counts for itself */
            if (how & DL_NESTED && limited)
                rs_del_skipped++;
            /* with -n rsync takes such a folder for deleted all the same */
            if (!o.dry_run || !(how & DL_NESTED) || limited)
                return in;
        }
    }
    if (o.max_delete >= 0 && rs_deleted_all () >= o.max_delete && !(how & DL_WAY)) {
        rs_del_skipped++;               /* the limit is not for what only makes way */
        return DR_LIMIT;
    }
    if (o.dry_run) {
        r = 0;
        if (S_ISDIR (mode) && !(how & DL_INSIDE) && !rs_is_empty (path)) {
            errno = ENOTEMPTY;
            r = -1;
        }
    } else if (out) {
        what = S_ISDIR (mode) ? "rmdir" : "unlink";
        errno = ELOOP;
        r = -1;
    } else if (S_ISDIR (mode)) {
        what = "rmdir";
        r = rmdir (path);
    } else if (o.backup && (o.backup_dir || !rs_is_backup (path))) {
        what = "make_backup";
        r = rs_backup (path, 0) ? 0 : -1;
        if (!r && unlink (path) < 0 && errno != ENOENT) {
            what = "unlink";
            r = -1;
        }
    } else {
        what = "unlink";
        r = unlink (path);
    }
    if (r == 0) {
        if (!(how & DL_WAY)) {
            rs_count_deleted (mode);
            rs_say_deleted (path, S_ISDIR (mode));
        }
        return in;
    }
    if (S_ISDIR (mode) && (errno == ENOTEMPTY || errno == EEXIST)) {
        if (!(how & DL_WAY))
            rs_msg (M_INFO, "cannot delete non-empty directory: %s\n", path);
        return DR_NOT_EMPTY;
    }
    if (errno == ENOENT)
        return DR_OK;
    rs_msg (M_ERROR_XFER, "rsync: [%s] delete_file: %s(%s) failed: %s (%d)\n", rs_whoami (), what, path, strerror (errno), errno);
    return DR_FAILED;
}

/* Something of another kind is where F belongs. 0: it is still there. */
static int
rs_clear_way (const char *path, mode_t mode, const char *new_kind)
{
    int how = DL_WAY | (o.force || o.del ? DL_INSIDE : 0);
    if (rs_delete_item (path, mode, how) == DR_OK)
        return 1;
    if (S_ISDIR (mode))
        rs_msg (M_INFO, "cannot delete non-empty directory: %s\n", path);
    rs_msg (M_ERROR_XFER, "could not make way for %s %s: %s\n", "new", new_kind, path);
    return 0;
}

typedef struct { char *name; mode_t mode; } rs_later;
static rs_later *rs_laters;             /* --delete-delay */
static int rs_laters_n, rs_laters_cap;

static int
rs_name_in (rs_file **v, int n, const char *name)
{
    /* the kind does not matter, so look at both places */
    for (int dir = 0; dir < 2; dir++) {
        int lo = 0, hi = n;
        while (lo < hi) {
            int m = (lo + hi) / 2;
            if (rs_name_cmp (v[m]->name, S_ISDIR (v[m]->mode), name, dir) < 0) lo = m + 1;
            else hi = m;
        }
        for (; lo < n && !strcmp (v[lo]->name, name); lo++)
            if (!(v[lo]->flags & FF_GONE))
                return 1;
    }
    return 0;
}

/* Delete in folder DIR what the list does not have. */
static void
rs_delete_in (const char *dir, const rs_list *l)
{
    rs_entry *v;
    struct stat st;
    if (rs_flist_dry > 1 || (rs_dest_new && o.del == DEL_BEFORE))
        return;                         /* it is new, or -n did not make it */
    if (rs_io_error & IOERR_GENERAL && !o.ignore_errors) {
        static int said;
        if (!said++)
            rs_msg (M_INFO, "IO error encountered -- skipping file deletion\n");
        return;
    }
    if ((o.keep_dirlinks || !strcmp (dir, ".") ? stat (dir, &st) : lstat (dir, &st)) < 0 || !rs_way_ok (dir, 0)
        || (!S_ISDIR (st.st_mode) && (!o.ignore_existing || o.del == DEL_BEFORE || o.del == DEL_AFTER)))
        return;
    if (S_ISLNK (st.st_mode)) {
        /* nothing is deleted through it, but one that leads to no folder is
           an error, after which nothing more is deleted */
        struct stat to;
        int r = stat (dir, &to);
        if (r == 0 ? S_ISDIR (to.st_mode) : errno == ENOENT)
            return;
        if (r == 0)
            errno = ENOTDIR;
        rs_fail (M_ERROR_XFER, "opendir", dir);
        rs_io_error |= IOERR_GENERAL;
        return;
    }
    int n = rs_entries (dir, &v, 0, NULL);
    for (int i = n - 1; i >= 0; i--) {
        if (S_ISDIR (v[i].mode) && o.one_fs && v[i].dev != st.st_dev) {
            if (o.info[I_MOUNT])
                rs_msg (M_INFO, "cannot delete mount point: %s\n", v[i].name);
        } else if (!rs_name_in (l->f, l->n, v[i].name)) {
            if (o.del == DEL_DELAY) {
                if (rs_laters_n == rs_laters_cap) {
                    rs_laters_cap = rs_laters_cap ? 2 * rs_laters_cap : 64;
                    rs_laters = rs_need (realloc (rs_laters, (size_t) rs_laters_cap * sizeof *rs_laters));
                }
                rs_laters[rs_laters_n++] = (rs_later) { v[i].name, v[i].mode };
                continue;
            }
            rs_delete_item (v[i].name, v[i].mode, DL_INSIDE);
        }
        free (v[i].name);
    }
    free (v);
}

/* --delete-before and --delete-after: all folders of the list. */
static void
rs_delete_all (rs_list *l)
{
    for (int i = 0; i < l->n; i++) {
        const rs_file *f = l->f[i];
        if (S_ISDIR (f->mode) && f->flags & FF_CONTENT && !(f->flags & (FF_GONE | FF_BAD_DIR))) {
            if (f->flags & FF_TOP && RS_DEBUG (D_DEL))
                rs_msg (M_INFO, "deleting in %s\n", f->name);
            rs_delete_in (f->name, l);
        }
        rs_keepalive ();
    }
}

#endif
