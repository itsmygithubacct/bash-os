/* SPDX-License-Identifier: MIT */
/* useradd, usermod, userdel, newusers and chage; a part of useradd.c. */
#ifndef BASHOS_ACCOUNTS_USERS_H
#define BASHOS_ACCOUNTS_USERS_H

#include <dirent.h>
#include <limits.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>

#define AC_BTRFS 0x9123683E

/* ---- trees of files ---- */

typedef struct ac_seen { struct ac_seen *next; dev_t dev; ino_t ino; char *path; } ac_seen;

typedef struct {
    const char *from, *to;      /* links into FROM are turned to TO */
    unsigned long uid, gid;     /* AC_NONE keeps the owner */
    unsigned long old_uid, old_gid;     /* only these change; AC_NONE: all */
    ac_seen *seen;
} ac_copy;

static void
ac_new_owner (const ac_copy *c, const struct stat *st, uid_t *uid, gid_t *gid)
{
    *uid = c->uid != AC_NONE && (c->old_uid == AC_NONE || c->old_uid == st->st_uid) ? (uid_t) c->uid : st->st_uid;
    *gid = c->gid != AC_NONE && (c->old_gid == AC_NONE || c->old_gid == st->st_gid) ? (gid_t) c->gid : st->st_gid;
}

static void
ac_copy_attributes (int from, int to)
{
    char names[4096], value[65536];
    ssize_t n = flistxattr (from, names, sizeof names);
    for (char *name = names; n > 0 && name < names + n; name += strlen (name) + 1) {
        ssize_t size = fgetxattr (from, name, value, sizeof value);
        if (size >= 0)
            (void) fsetxattr (to, name, value, (size_t) size, 0);
    }
}

/* Copy what the directory IN holds into the directory OUT. AT is the path
   below both. */
static int
ac_copy_tree (int in, int out, const char *at, ac_copy *c)
{
    int copy = openat (in, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC), bad = 0;
    DIR *dir = copy < 0 ? NULL : fdopendir (copy);
    struct dirent *entry;
    if (!dir)
        return -1;
    while (!bad && (entry = readdir (dir))) {
        const char *name = entry->d_name;
        struct stat st;
        uid_t uid;
        gid_t gid;
        if (!strcmp (name, ".") || !strcmp (name, ".."))
            continue;
        if (fstatat (in, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            bad = 1;
            break;
        }
        struct timespec times[2] = { st.st_atim, st.st_mtim };
        char *path = ac_text ("%s/%s", at, name);
        ac_new_owner (c, &st, &uid, &gid);
        if (S_ISDIR (st.st_mode)) {
            int from = openat (in, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), to = -1;
            if (from >= 0 && mkdirat (out, name, 0700) == 0)
                to = openat (out, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            bad = to < 0 || ac_copy_tree (from, to, path, c) < 0;
            if (!bad) {
                ac_copy_attributes (from, to);
                bad = fchown (to, uid, gid) < 0 || fchmod (to, st.st_mode & 07777) < 0 || futimens (to, times) < 0;
            }
            if (from >= 0)
                close (from);
            if (to >= 0)
                close (to);
            continue;
        }
        if (st.st_nlink > 1) {
            ac_seen *s = c->seen;
            while (s && (s->dev != st.st_dev || s->ino != st.st_ino))
                s = s->next;
            if (s) {
                bad = linkat (AT_FDCWD, s->path, out, name, 0) < 0;
                continue;
            }
            if (!(s = calloc (1, sizeof *s)))
                ac_die (1, "%s", strerror (ENOMEM));
            *s = (ac_seen) { c->seen, st.st_dev, st.st_ino, ac_text ("%s%s", c->to, path) };
            c->seen = s;
        }
        if (S_ISLNK (st.st_mode)) {
            char target[PATH_MAX];
            ssize_t n = readlinkat (in, name, target, sizeof target - 1);
            size_t head = strlen (c->from);
            if (n < 0) {
                bad = 1;
                break;
            }
            target[n] = 0;
            const char *new = !strncmp (target, c->from, head) && (target[head] == '/' || !target[head])
                                  ? ac_text ("%s%s", c->to, target + head) : target;
            bad = symlinkat (new, out, name) < 0 || fchownat (out, name, uid, gid, AT_SYMLINK_NOFOLLOW) < 0;
            (void) utimensat (out, name, times, AT_SYMLINK_NOFOLLOW);
        } else if (S_ISREG (st.st_mode)) {
            char buffer[65536];
            int from = openat (in, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            int to = from < 0 ? -1 : openat (out, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
            ssize_t n = -1;
            while (to >= 0 && (n = read (from, buffer, sizeof buffer)) > 0)
                for (ssize_t done = 0, w; done < n; done += w)
                    if ((w = write (to, buffer + done, (size_t) (n - done))) < 0) {
                        if (errno == EINTR) {
                            w = 0;
                            continue;
                        }
                        n = -1;
                        break;
                    }
            bad = n < 0;
            if (!bad) {
                ac_copy_attributes (from, to);
                /* The owner comes last: that takes the set-ID bits away. */
                bad = fchmod (to, st.st_mode & 07777) < 0 || fchown (to, uid, gid) < 0 || futimens (to, times) < 0;
            }
            if (from >= 0)
                close (from);
            if (to >= 0 && close (to) < 0)
                bad = 1;
        } else if (!S_ISSOCK (st.st_mode)) {
            bad = mknodat (out, name, st.st_mode & (S_IFMT | 07777), st.st_rdev) < 0
                  || fchownat (out, name, uid, gid, AT_SYMLINK_NOFOLLOW) < 0
                  || fchmodat (out, name, st.st_mode & 07777, 0) < 0;
            (void) utimensat (out, name, times, AT_SYMLINK_NOFOLLOW);
        }
    }
    int saved = errno;
    closedir (dir);
    errno = saved;
    return bad ? -1 : 0;
}

static int
ac_copy_home (const char *from, const char *to, ac_copy c)
{
    int in = open (from, O_RDONLY | O_DIRECTORY | O_CLOEXEC), out = open (to, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    c.from = from;
    c.to = to;
    int bad = in < 0 || out < 0 || ac_copy_tree (in, out, "", &c) < 0;
    if (in >= 0)
        close (in);
    if (out >= 0)
        close (out);
    return bad ? -1 : 0;
}

/* Remove what the directory NAME of DIR holds, and NAME itself. */
static int
ac_remove_tree (int dir, const char *name)
{
    int fd = openat (dir, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), bad = 0;
    DIR *d = fd < 0 ? NULL : fdopendir (fd);
    struct dirent *entry;
    if (!d)
        return -1;
    while ((entry = readdir (d))) {
        struct stat st;
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, ".."))
            continue;
        if (fstatat (dirfd (d), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0
            || (S_ISDIR (st.st_mode) ? ac_remove_tree (dirfd (d), entry->d_name)
                                     : unlinkat (dirfd (d), entry->d_name, 0)) < 0)
            bad = 1;
    }
    closedir (d);
    return unlinkat (dir, name, AT_REMOVEDIR) < 0 || bad ? -1 : 0;
}

/* Give the files of an old owner below NAME to the new one. */
static int
ac_own_tree (int dir, const char *name, const ac_copy *c)
{
    struct stat st;
    uid_t uid;
    gid_t gid;
    int bad = 0;
    if (fstatat (dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0)
        return -1;
    if (S_ISDIR (st.st_mode)) {
        int fd = openat (dir, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        DIR *d = fd < 0 ? NULL : fdopendir (fd);
        struct dirent *entry;
        if (!d)
            return -1;
        while ((entry = readdir (d)))
            if (strcmp (entry->d_name, ".") && strcmp (entry->d_name, "..")
                && ac_own_tree (dirfd (d), entry->d_name, c) < 0)
                bad = 1;
        closedir (d);
    }
    ac_new_owner (c, &st, &uid, &gid);
    if (uid != st.st_uid || gid != st.st_gid) {
        if (fchownat (dir, name, uid, gid, AT_SYMLINK_NOFOLLOW) < 0)
            bad = 1;
        else if ((st.st_mode & (S_ISUID | S_ISGID)) && !S_ISLNK (st.st_mode))
            bad |= fchmodat (dir, name, st.st_mode & 07777, 0) < 0;
    }
    return bad ? -1 : 0;
}

/* ---- options ---- */

typedef struct { const char *shorts; const struct bos_longopt *longs; char root; int prefix; } ac_options;

static void ac_usage (int) __attribute__ ((noreturn));
static void
ac_usage (int status)
{
    fflush (stdout);
    if (status)
        dup2 (2, 1);
    if (!bos_gnu_help (ac_prog))
        printf ("Usage: %s [options]\n", ac_prog);
    ac_exit (status);
}
#define ac_usage_die(status, ...) do { ac_say (__VA_ARGS__); ac_usage (status); } while (0)

static void
ac_change_root (const char *dir)
{
    if (*dir != '/')
        ac_die (3, "invalid chroot path '%s', only absolute paths are supported.", dir);
    if (access (dir, F_OK) < 0)
        ac_die (3, "cannot access chroot directory %s: %s", dir, strerror (errno));
    if (chdir (dir) < 0)
        ac_die (3, "cannot chdir to chroot directory %s: %s", dir, strerror (errno));
    if (chroot (dir) < 0 || chdir ("/") < 0)
        ac_die (3, "unable to chroot to directory %s: %s", dir, strerror (errno));
}

/* -R and -P are looked for first, each in a pass of its own over the words,
   as Debian's programs do it: a wrong option is reported by every pass. */
static void
ac_getopt (bos_getopt *g, WORD_LIST *list, const ac_options *o)
{
    for (int pass = 0; pass < (o->root ? 1 + o->prefix : 0); pass++) {
        const char *found = NULL;
        int c, want = pass ? 'P' : o->root;
        bos_getopt_init (g, ac_prog, o->shorts, o->longs, list);
        g->no_hint = 1;
        g->silent = !strcmp (ac_prog, "chpasswd");     /* it reports only once */
        while ((c = bos_getopt_next (g)) != -1)
            if (c == want) {
                if (found)
                    ac_die (3, "multiple --%s options", pass ? "prefix" : "root");
                found = g->optarg;
            }
        if (!found)
            continue;
        if (!pass)
            ac_change_root (found);
        else if (*found != '/')
            ac_die (3, "prefix must be an absolute path");
        else if (strcmp (found, "/"))
            ac_prefix = found;
    }
    bos_getopt_init (g, ac_prog, o->shorts, o->longs, list);
    g->no_hint = 1;
}

/* ---- useradd ---- */

static const char *const ad_keys[] = { "GROUP", "GROUPS", "HOME", "INACTIVE", "EXPIRE", "SHELL", "SKEL",
                                       "USRSKEL", "CREATE_MAIL_SPOOL", "LOG_INIT" };
enum { AD_GROUP, AD_GROUPS, AD_HOME, AD_INACTIVE, AD_EXPIRE, AD_SHELL, AD_SKEL, AD_USRSKEL, AD_SPOOL, AD_LOG, AD_KEYS };
static const char *ad_value[AD_KEYS] = { "100", "", "/home", "-1", "", "/bin/bash", "/etc/skel", "/usr/etc/skel", "no", "yes" };

static int
ad_key (const char *line)
{
    for (int i = 0; i < AD_KEYS; i++) {
        size_t n = strlen (ad_keys[i]);
        if (!strncmp (line, ad_keys[i], n) && line[n] == '=')
            return i;
    }
    return -1;
}

static void
ad_load (void)
{
    char *path = ac_path ("/etc/default/useradd"), *line = NULL;
    size_t size = 0;
    FILE *in = fopen (path, "re");
    while (in && getline (&line, &size, in) >= 0) {
        int key = ad_key (line);
        long days;
        if (key < 0)
            continue;
        const char *value = ac_text ("%.*s", (int) strcspn (strchr (line, '=') + 1, "\n"), strchr (line, '=') + 1);
        if (key == AD_GROUP) {
            ac_entry *g = ac_find_group (value);
            if (!g) {
                ac_say ("group '%s' does not exist", value);
                ac_say ("the %s= configuration in %s will be ignored", "GROUP", path);
                continue;
            }
            value = g->f[GR_GID];
        }
        if (key == AD_INACTIVE && !ac_days (value, &days)) {
            ac_say ("invalid numeric argument '%s'", value);
            ac_say ("the %s= configuration in %s will be ignored", "INACTIVE", path);
            value = "-1";
        }
        ad_value[key] = value;
    }
    free (line);
    if (in)
        fclose (in);
}

/* Write the defaults: each setting replaces its line, new ones go to the end. */
static int
ad_save (void)
{
    static const char path[] = "/etc/default/useradd";
    struct stat st = { .st_mode = 0644, .st_uid = geteuid (), .st_gid = getegid () };
    int written[AD_KEYS] = { 0 }, exists = 0;
    char *line = NULL;
    size_t size = 0;

    if (mkdir ("/etc/default", 0755) < 0 && errno != EEXIST)
        return -1;
    FILE *in = fopen (path, "re");
    if (in) {
        exists = fstat (fileno (in), &st) == 0;
        if (ac_backup (path, &st) < 0)
            return -1;
        st.st_mode = 0644;
    } else if (errno != ENOENT)
        return -1;
    FILE *out = ac_create ("/etc/default/useradd+", &st);
    if (!out)
        return -1;
    if (!exists)
        fputs ("# useradd defaults file\n", out);
    while (in && getline (&line, &size, in) >= 0) {
        int key = ad_key (line);
        line[strcspn (line, "\n")] = 0;
        if (key < 0)
            fprintf (out, "%s\n", line);
        else if (!written[key]++)
            fprintf (out, "%s=%s\n", ad_keys[key], ad_value[key]);
    }
    for (int i = 0; i < AD_KEYS; i++)
        if (!written[i])
            fprintf (out, "%s=%s\n", ad_keys[i], ad_value[i]);
    free (line);
    if (in)
        fclose (in);
    if (ac_finish (out) < 0 || rename ("/etc/default/useradd+", path) < 0) {
        unlink ("/etc/default/useradd+");
        return -1;
    }
    return 0;
}

/* The groups of -G: every one that is missing is named. */
static char *
ac_group_list (const char *text)
{
    char *list = ac_text ("%s", ""), *word;
    int missing = 0;
    for (const char *at = *text ? text : NULL; (word = ac_list_next (&at));) {
        ac_entry *g = ac_find_group (word);
        if (!g) {
            ac_say ("group '%s' does not exist", word);
            missing = 1;
        } else if (!ac_list_has (list, g->f[GR_NAME]))
            list = ac_list_add (list, g->f[GR_NAME]);
    }
    if (missing)
        ac_exit (6);
    return list;
}

static void
ac_check_shell (const char *shell)
{
    struct stat st;
    const char *path = shell;
    if (!ac_good_field (shell) || (*shell && *shell != '/' && *shell != '*'))
        ac_die (3, "invalid shell '%s'", shell);
    if (*shell && *shell != '*' && strcmp (shell, "/sbin/nologin") && strcmp (shell, "/usr/sbin/nologin")
        && (stat (path, &st) < 0 || S_ISDIR (st.st_mode) || access (path, X_OK) < 0))
        ac_say ("Warning: missing or non-executable shell '%s'", shell);
}

/* The mode of new home directories. */
static mode_t
ac_home_mode (void)
{
    long mask = ac_get_number ("UMASK", 022);
    return (mode_t) ac_get_number ("HOME_MODE", 0777 & ~(mask < 0 ? 022 : mask)) & 07777;
}

/* Create PATH with every directory above it. */
static int
ac_make_home (const char *path, mode_t mode, unsigned long uid, unsigned long gid)
{
    char *copy = ac_text ("%s", path);
    size_t n = strlen (copy);
    while (n > 1 && copy[n - 1] == '/')
        copy[--n] = 0;
    for (char *p = copy + 1; *p; p++)
        if (*p == '/' && p[-1] != '/') {
            *p = 0;
            if (mkdir (copy, 0755) == 0) {
                if (chown (copy, 0, 0) < 0 || chmod (copy, 0755) < 0)
                    return -1;
            } else if (errno != EEXIST)
                return -1;
            *p = '/';
        }
    if (mkdir (copy, 0700) < 0)
        return -1;
    return chown (copy, (uid_t) uid, (gid_t) gid) < 0 || chmod (copy, mode) < 0 ? -1 : 0;
}

static int
ac_on_btrfs (const char *path)
{
    char *copy = ac_text ("%s", path);
    struct statfs fs;
    while (statfs (copy, &fs) < 0) {
        char *slash = strrchr (copy, '/');
        if (!slash)
            return 0;
        slash[slash == copy] = 0;
        if (slash == copy && statfs (copy, &fs) < 0)
            return 0;
    }
    return fs.f_type == AC_BTRFS;
}

static void
ac_make_spool (const char *name, unsigned long uid, unsigned long gid)
{
    const char *dir = ac_get ("MAIL_DIR");
    if (!dir && ac_get ("MAIL_FILE"))
        return;
    char *path = ac_path (ac_text ("%s/%s", dir ? dir : "/var/mail", name));
    int fd = open (path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0);
    if (fd < 0) {
        ac_say ("%s: %s", path, strerror (errno));
        return;
    }
    ac_entry *mail = ac_find (AC_GROUP, "mail");
    if (!mail) {
        fflush (stdout);
        fputs ("Group 'mail' not found. Creating the user mailbox file with 0600 mode.\n", stderr);
    }
    if (fchown (fd, (uid_t) uid, mail ? (gid_t) ac_id (mail, GR_GID) : (gid_t) gid) < 0
        || fchmod (fd, mail ? 0660 : 0600) < 0)
        ac_say ("Setting mailbox file permissions: %s", strerror (errno));
    close (fd);
}

static void
ac_join (ac_entry *g, const char *user)
{
    if (!ac_list_has (g->f[GR_MEMBERS], user))
        ac_set (AC_GROUP, g, GR_MEMBERS, ac_list_add (g->f[GR_MEMBERS], user));
    ac_entry *s = ac_find (AC_GSHADOW, g->f[GR_NAME]);
    if (s && !ac_list_has (s->f[SG_MEMBERS], user))
        ac_set (AC_GSHADOW, s, SG_MEMBERS, ac_list_add (s->f[SG_MEMBERS], user));
}

/* A file about to change may name an entry only once. */
static ac_entry *
ac_change (int which, const char *name)
{
    ac_entry *e = ac_only (which, name);
    if (!e)
        ac_die (ac_db[which].fail, "failed to prepare the new %s entry '%s'", ac_db[which].path, name);
    return e;
}

static void
ac_take_all (int passwd, int shadow, int group, int gshadow, int subuid, int subgid)
{
    const int fail[AC_FILES] = { passwd, shadow, group, gshadow, subuid, subgid };
    for (int i = 0; i < AC_FILES; i++)
        ac_db[i].fail = fail[i] ? fail[i] : 1;
    for (int i = 0; i < AC_FILES; i++)
        if (fail[i])
            ac_take (i);
}

/* Read the files without a lock, to check words against. */
static void
ac_peek (int which)
{
    ac_db[which].fail = 1;
    if (!ac_db[which].open)
        ac_read (which);
}

/* Forget what was read before the lock was there. */
static void
ac_forget (void)
{
    for (int i = 0; i < AC_FILES; i++)
        ac_db[i].n = 0, ac_db[i].open = ac_db[i].exists = 0;
}

static void
ac_useradd (WORD_LIST *list)
{
    enum { BADNAME = BOS_OPT_FIRST, BTRFS, RANGE };
    static const struct bos_longopt longs[] = {
        { "badname", BOS_NO_ARG, BADNAME }, { "badnames", BOS_NO_ARG, BADNAME },
        { "base-dir", BOS_REQ_ARG, 'b' }, { "btrfs-subvolume-home", BOS_NO_ARG, BTRFS },
        { "comment", BOS_REQ_ARG, 'c' }, { "home-dir", BOS_REQ_ARG, 'd' }, { "defaults", BOS_NO_ARG, 'D' },
        { "expiredate", BOS_REQ_ARG, 'e' }, { "inactive", BOS_REQ_ARG, 'f' },
        { "add-subids-for-system", BOS_NO_ARG, 'F' }, { "gid", BOS_REQ_ARG, 'g' }, { "groups", BOS_REQ_ARG, 'G' },
        { "help", BOS_NO_ARG, 'h' }, { "skel", BOS_REQ_ARG, 'k' }, { "key", BOS_REQ_ARG, 'K' },
        { "no-log-init", BOS_NO_ARG, 'l' }, { "create-home", BOS_NO_ARG, 'm' }, { "no-create-home", BOS_NO_ARG, 'M' },
        { "no-user-group", BOS_NO_ARG, 'N' }, { "non-unique", BOS_NO_ARG, 'o' }, { "password", BOS_REQ_ARG, 'p' },
        { "system", BOS_NO_ARG, 'r' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "shell", BOS_REQ_ARG, 's' }, { "uid", BOS_REQ_ARG, 'u' }, { "user-group", BOS_NO_ARG, 'U' },
        { "selinux-user", BOS_REQ_ARG, 'Z' }, { "selinux-range", BOS_REQ_ARG, RANGE }, { NULL, 0, 0 }
    };
    static const ac_options options = { "b:c:d:De:f:Fg:G:hk:K:lmMNop:rR:P:s:u:UZ:", longs, 'R', 1 };
    const char *base = NULL, *comment = "", *home = NULL, *shell = NULL, *password = "!", *skel = NULL, *groups = "";
    const char *group = NULL, *expire_text = NULL;
    unsigned long uid = AC_NONE, gid = AC_NONE;
    long inactive = -1, expire = -1;
    int c, set[256] = { 0 }, badname = 0, btrfs = 0, range = 0;
    bos_getopt g;

    ac_getopt (&g, list, &options);
    ac_peek (AC_GROUP);
    ad_load ();
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c > 0 && c < 256)
            set[c] = 1;
        switch (c) {
        case 'b':
            if (*g.optarg != '/' || !ac_good_field (g.optarg))
                ac_die (3, "invalid base directory '%s'", g.optarg);
            base = g.optarg;
            break;
        case BADNAME:
            ac_say ("WARNING: --badname is deprecated and will be removed");
            badname = 1;
            break;
        case BTRFS: btrfs = 1; break;
        case 'c':
            if (!ac_good_field (g.optarg))
                ac_die (3, "invalid comment '%s'", g.optarg);
            comment = g.optarg;
            break;
        case 'd':
            if (*g.optarg != '/' || !ac_good_field (g.optarg))
                ac_die (3, "invalid home directory '%s'", g.optarg);
            home = g.optarg;
            break;
        case 'e':
            if ((expire = ac_date (g.optarg)) == -2)
                ac_die (3, "invalid date '%s'", g.optarg);
            expire_text = g.optarg;
            break;
        case 'f':
            if (!*g.optarg || !ac_days (g.optarg, &inactive))
                ac_die (3, "invalid numeric argument '%s'", g.optarg);
            break;
        case 'g': {
            ac_entry *e = ac_find_group (g.optarg);
            if (!e)
                ac_die (6, "group '%s' does not exist", g.optarg);
            gid = ac_id (e, GR_GID);
            group = e->f[GR_GID];
            break;
        }
        case 'G': groups = ac_group_list (g.optarg); break;
        case 'k': skel = g.optarg; break;
        case 'K': ac_setting_option (g.optarg); break;
        case 'p':
            if (!ac_good_field (g.optarg))
                ac_die (3, "invalid field '%s'", g.optarg);
            password = g.optarg;
            break;
        case 's':
            ac_check_shell (g.optarg);
            shell = g.optarg;
            break;
        case 'u':
            if (!ac_number (g.optarg, &uid))
                ac_die (3, "invalid user ID '%s'", g.optarg);
            break;
        case 'Z': ac_die (3, "-Z requires SELinux enabled kernel");
        case RANGE: range = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    }
    if (!set['m'] && !set['M'] && !set['r'])
        set['m'] = ac_get_yes ("CREATE_HOME");
    int own_group = !set['N'] && !set['g'] && (set['U'] || ac_get_yes ("USERGROUPS_ENAB"));
    if (set['o'] && !set['u'])
        ac_usage_die (2, "%s flag is only allowed with the %s flag", "-o", "-u");
    if (set['k'] && !set['m'])
        ac_usage_die (2, "%s flag is only allowed with the %s flag", "-k", "-m");
    if (set['U'] && set['g'])
        ac_usage_die (2, "options %s and %s conflict", "-U", "-g");
    if (set['U'] && set['N'])
        ac_usage_die (2, "options %s and %s conflict", "-U", "-N");
    if (set['m'] && set['M'])
        ac_usage_die (2, "options %s and %s conflict", "-m", "-M");
    if (range)
        ac_usage_die (2, "%s flag is only allowed with the %s flag", "--selinux-range", "--selinux-user");
    if (set['D']) {
        static const char others[] = "cdGkKlmMNoprRPuU";
        if (g.noperands)
            ac_usage (2);
        for (const char *p = others; *p; p++)
            if (set[(unsigned char) *p])
                ac_usage (2);
        if (!set['g'] && !set['b'] && !set['e'] && !set['f'] && !set['s']) {
            for (int i = 0; i < AD_KEYS; i++)
                printf ("%s=%s\n", ad_keys[i], ad_value[i]);
            ac_exit (0);
        }
        if (group)
            ad_value[AD_GROUP] = group;
        if (base)
            ad_value[AD_HOME] = base;
        if (expire_text)
            ad_value[AD_EXPIRE] = expire_text;
        if (set['f'])
            ad_value[AD_INACTIVE] = ac_text ("%ld", inactive);
        if (shell)
            ad_value[AD_SHELL] = shell;
        if (ad_save () < 0)
            ac_die (1, "cannot create new defaults file: %s", strerror (errno));
        ac_exit (0);
    }
    if (g.noperands != 1)
        ac_usage (2);
    const char *name = g.operands[0];
    if (!badname && !ac_good_name (name, AC_USER_MAX))
        ac_die (19, "invalid user name '%s': use --badname to ignore", name);
    if (!base)
        base = ad_value[AD_HOME];
    if (!home)
        home = ac_text ("%s/%s", base, name);
    if (!set['e'] && (expire = ac_date (ad_value[AD_EXPIRE])) == -2)
        expire = -1;
    if (!set['f'])
        ac_days (ad_value[AD_INACTIVE], &inactive);
    if (!shell)
        shell = ad_value[AD_SHELL];
    if (!set['g'])
        ac_number (ad_value[AD_GROUP], &gid);
    ac_peek (AC_PASSWD);
    if (ac_find (AC_PASSWD, name))
        ac_die (9, "user '%s' already exists", name);
    if (own_group && ac_find (AC_GROUP, name))
        ac_die (9, "group %s exists - if you want to add this user to that group, use -g.", name);

    long low = ac_get_number ("UID_MIN", 1000), high = ac_get_number ("UID_MAX", 60000);
    int own_ids = (!set['r'] || set['F'])
                  && (uid == AC_NONE || (uid >= (unsigned long) low && uid <= (unsigned long) high));
    int ranges = own_ids && ac_get_number ("SUB_UID_COUNT", 65536) > 0;
    int granges = own_ids && ac_get_number ("SUB_GID_COUNT", 65536) > 0;
    ac_forget ();
    ac_take_all (1, 1, 10, 10, ranges ? 16 : 0, granges ? 18 : 0);
    if (ac_find (AC_PASSWD, name))
        ac_die (9, "user '%s' already exists", name);

    if (uid == AC_NONE) {
        if (!ac_free_id (AC_PASSWD, set['r'], AC_NONE, &uid))
            ac_die (4, "can't create user");
    } else {
        if (!set['o'] && ac_find_id (AC_PASSWD, uid))
            ac_die (4, "UID %lu is not unique", uid);
        long top = ac_get_number ("SYS_UID_MAX", low - 1);
        fflush (stdout);
        if (!set['r'] && (uid < (unsigned long) low || uid > (unsigned long) high))
            fprintf (stderr, "%s warning: %s's uid %d outside of the UID_MIN %ld and UID_MAX %ld range.\n",
                     ac_prog, name, (int) uid, low, high);
        else if (set['r'] && uid > (unsigned long) top)
            fprintf (stderr, "%s warning: %s's uid %d is greater than SYS_UID_MAX %ld\n", ac_prog, name, (int) uid, top);
    }
    int shadowed = ac_db[AC_SHADOW].exists;
    if (own_group) {
        if (!ac_free_id (AC_GROUP, set['r'], uid, &gid))
            ac_die (4, "can't create group");
        ac_entry *e = ac_new (AC_GROUP);
        ac_set (AC_GROUP, e, GR_NAME, name);
        ac_set (AC_GROUP, e, GR_PASS, ac_db[AC_GSHADOW].exists ? "x" : "!");
        ac_set (AC_GROUP, e, GR_GID, ac_text ("%lu", gid));
        if (ac_db[AC_GSHADOW].exists) {
            e = ac_new (AC_GSHADOW);
            ac_set (AC_GSHADOW, e, SG_NAME, name);
            ac_set (AC_GSHADOW, e, SG_PASS, "!");
        }
    }
    if (ranges && ac_db[AC_SUBUID].exists)
        ac_range_new (AC_SUBUID, name);
    if (granges && ac_db[AC_SUBGID].exists)
        ac_range_new (AC_SUBGID, name);
    ac_entry *e = ac_new (AC_PASSWD);
    ac_set (AC_PASSWD, e, PW_NAME, name);
    ac_set (AC_PASSWD, e, PW_PASS, shadowed ? "x" : password);
    ac_set (AC_PASSWD, e, PW_UID, ac_text ("%lu", uid));
    ac_set (AC_PASSWD, e, PW_GID, ac_text ("%lu", gid));
    ac_set (AC_PASSWD, e, PW_GECOS, comment);
    ac_set (AC_PASSWD, e, PW_DIR, home);
    ac_set (AC_PASSWD, e, PW_SHELL, shell);
    if (shadowed) {
        e = ac_find (AC_SHADOW, name);
        if (e)
            ac_remove (AC_SHADOW, e);
        e = ac_new_shadow (name, password, !set['r']);
        ac_set_number (AC_SHADOW, e, SP_INACT, inactive);
        ac_set_number (AC_SHADOW, e, SP_EXPIRE, expire);
    }
    const char *at = *groups ? groups : NULL;
    for (char *word; (word = ac_list_next (&at));) {
        ac_change (AC_GROUP, word);
        ac_join (ac_find (AC_GROUP, word), name);
    }
    ac_log ("new user: name=%s, UID=%lu, GID=%lu, home=%s, shell=%s", name, uid, gid, home, shell);
    ac_commit ();

    if (set['m']) {
        const char *path = ac_path (home);
        if (access (path, F_OK) == 0) {
            ac_say ("warning: the home directory %s already exists.", path);
            ac_say ("Not copying any file from skel directory into it.");
        } else {
            if (btrfs && !ac_on_btrfs (path))
                ac_die (12, "home directory \"%s\" must be mounted on BTRFS", path);
            if (ac_make_home (path, ac_home_mode (), uid, gid) < 0)
                ac_die (12, "cannot create directory %s", path);
            const char *from = skel ? skel : ac_path (ad_value[AD_SKEL]);
            ac_copy copy = { .uid = uid, .gid = gid, .old_uid = AC_NONE, .old_gid = AC_NONE };
            if (access (from, F_OK) == 0)
                (void) ac_copy_home (from, path, copy);
            if (!skel && access (ac_path (ad_value[AD_USRSKEL]), F_OK) == 0)
                (void) ac_copy_home (ac_path (ad_value[AD_USRSKEL]), path, copy);
        }
    }
    if (!set['r'] && !strcasecmp (ad_value[AD_SPOOL], "yes"))
        ac_make_spool (name, uid, gid);
}

/* ---- usermod and userdel ---- */

/* A process of the user UID, or 0. */
static long
ac_busy (unsigned long uid)
{
    DIR *proc = opendir ("/proc");
    struct dirent *entry;
    long found = 0;
    while (proc && !found && (entry = readdir (proc))) {
        char line[256];
        unsigned long real, effective, saved;
        if (!isdigit ((unsigned char) *entry->d_name))
            continue;
        FILE *in = fopen (ac_text ("/proc/%s/status", entry->d_name), "re");
        while (in && fgets (line, sizeof line, in))
            if (sscanf (line, "Uid: %lu %lu %lu", &real, &effective, &saved) == 3) {
                if (real == uid || effective == uid || saved == uid)
                    found = atol (entry->d_name);
                break;
            }
        if (in)
            fclose (in);
    }
    if (proc)
        closedir (proc);
    return found;
}

static int
ac_parse_range (const char *text, unsigned long *first, unsigned long *last)
{
    char *end;
    if (!isdigit ((unsigned char) *text))
        return 0;
    errno = 0;
    *first = strtoul (text, &end, 10);
    if (errno || *end != '-' || !isdigit ((unsigned char) end[1]))
        return 0;
    *last = strtoul (end + 1, &end, 10);
    return !errno && !*end && *first <= *last && *last <= UINT32_MAX;
}

static char *
ac_spool (const char *name)
{
    const char *dir = ac_get ("MAIL_DIR");
    return ac_path (ac_text ("%s/%s", dir ? dir : "/var/mail", name));
}

/* A renamed user becomes the last one, before the lines for other sources. */
static void
ac_to_end (int which, ac_entry *e)
{
    ac_file *d = &ac_db[which];
    size_t at = 0, end;
    while (at < d->n && d->e[at] != e)
        at++;
    for (end = at; end + 1 < d->n && *d->e[end + 1]->text != '+' && *d->e[end + 1]->text != '-'; end++)
        d->e[end] = d->e[end + 1];
    if (at < d->n)
        d->e[end] = e;
}

static void
ac_usermod (WORD_LIST *list)
{
    enum { RANGE = BOS_OPT_FIRST };
    static const struct bos_longopt longs[] = {
        { "append", BOS_NO_ARG, 'a' }, { "badname", BOS_NO_ARG, 'b' }, { "badnames", BOS_NO_ARG, 'b' },
        { "comment", BOS_REQ_ARG, 'c' }, { "home", BOS_REQ_ARG, 'd' }, { "expiredate", BOS_REQ_ARG, 'e' },
        { "inactive", BOS_REQ_ARG, 'f' }, { "gid", BOS_REQ_ARG, 'g' }, { "groups", BOS_REQ_ARG, 'G' },
        { "help", BOS_NO_ARG, 'h' }, { "login", BOS_REQ_ARG, 'l' }, { "lock", BOS_NO_ARG, 'L' },
        { "move-home", BOS_NO_ARG, 'm' }, { "non-unique", BOS_NO_ARG, 'o' }, { "password", BOS_REQ_ARG, 'p' },
        { "remove", BOS_NO_ARG, 'r' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "shell", BOS_REQ_ARG, 's' }, { "uid", BOS_REQ_ARG, 'u' }, { "unlock", BOS_NO_ARG, 'U' },
        { "add-subuids", BOS_REQ_ARG, 'v' }, { "del-subuids", BOS_REQ_ARG, 'V' },
        { "add-subgids", BOS_REQ_ARG, 'w' }, { "del-subgids", BOS_REQ_ARG, 'W' },
        { "selinux-user", BOS_REQ_ARG, 'Z' }, { "selinux-range", BOS_REQ_ARG, RANGE }, { NULL, 0, 0 }
    };
    static const ac_options options = { "abc:d:e:f:g:G:hl:Lmop:rR:P:s:u:Uv:w:V:W:Z:", longs, 'R', 1 };
    struct { int option; unsigned long first, last; } *range = NULL;
    size_t ranges = 0;
    const char *arg[256] = { NULL }, *groups = "";
    unsigned long uid = AC_NONE, gid = AC_NONE;
    long inactive = -1, expire = -1;
    int c, set[256] = { 0 }, any = 0, selinux_range = 0;
    bos_getopt g;

    ac_getopt (&g, list, &options);
    ac_peek (AC_GROUP);
    ac_peek (AC_PASSWD);
    while ((c = bos_getopt_next (&g)) != -1) {
        any = 1;
        if (c > 0 && c < 256) {
            set[c] = 1;
            arg[c] = g.optarg;
        }
        switch (c) {
        case 'b': ac_say ("WARNING: -b, --badname and --badnames are deprecated and will be removed"); break;
        case 'c':
            if (!ac_good_field (g.optarg))
                ac_die (3, "invalid field '%s'", g.optarg);
            break;
        case 'd':
            if (!ac_good_field (g.optarg))
                ac_die (3, "invalid field '%s'", g.optarg);
            if (*g.optarg && *g.optarg != '/')
                ac_die (3, "homedir must be an absolute path");
            break;
        case 'e':
            if ((expire = ac_date (g.optarg)) == -2)
                ac_die (3, "invalid date '%s'", g.optarg);
            break;
        case 'f':
            if (!*g.optarg || !ac_days (g.optarg, &inactive))
                ac_die (3, "invalid numeric argument '%s'", g.optarg);
            break;
        case 'g': {
            ac_entry *e = ac_find_group (g.optarg);
            if (!e)
                ac_die (6, "group '%s' does not exist", g.optarg);
            gid = ac_id (e, GR_GID);
            break;
        }
        case 'G': groups = ac_group_list (g.optarg); break;
        case 'l':
            if (!set['b'] && !ac_good_name (g.optarg, AC_USER_MAX))
                ac_die (3, "invalid user name '%s': use --badname to ignore", g.optarg);
            break;
        case 's': ac_check_shell (g.optarg); break;
        case 'u':
            if (!ac_number (g.optarg, &uid))
                ac_die (3, "invalid user ID '%s'", g.optarg);
            break;
        case 'v': case 'V': case 'w': case 'W': {
            unsigned long first, last;
            if (!ac_parse_range (g.optarg, &first, &last))
                ac_die (3, "invalid subordinate %s range '%s'", c == 'v' || c == 'V' ? "uid" : "gid", g.optarg);
            range = realloc (range, (ranges + 1) * sizeof *range);
            if (!range)
                ac_die (1, "%s", strerror (ENOMEM));
            range[ranges].option = c;
            range[ranges].first = first;
            range[ranges++].last = last;
            break;
        }
        case 'Z': ac_die (3, "-Z requires SELinux enabled kernel");
        case RANGE: selinux_range = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    }
    if (g.noperands != 1)
        ac_usage (2);
    const char *name = g.operands[0];
    ac_entry *e = ac_find (AC_PASSWD, name);
    if (!e)
        ac_die (6, "user '%s' does not exist", name);
    if (!any)
        ac_usage_die (2, "no options");
    static const char needs[][2] = { { 'a', 'G' }, { 'r', 'G' } };
    for (int i = 0; i < 2; i++)
        if (set[(int) needs[i][0]] && !set[(int) needs[i][1]])
            ac_usage_die (2, "-%c flag is only allowed with the -%c flag", needs[i][0], needs[i][1]);
    if (set['a'] && set['r'])
        ac_usage_die (2, "-r and -a are mutually exclusive flags");
    if (set['L'] + set['p'] + set['U'] > 1)
        ac_usage_die (2, "the -L, -p, and -U flags are exclusive");
    if (set['o'] && !set['u'])
        ac_usage_die (2, "-o flag is only allowed with the -u flag");
    if (set['m'] && !set['d'])
        ac_usage_die (2, "-m flag is only allowed with the -d flag");
    if (selinux_range)
        ac_usage_die (2, "--selinux-range flag is only allowed with the --selinux-user flag");

    const char *old_home = ac_text ("%s", e->f[PW_DIR]);
    unsigned long old_uid = ac_id (e, PW_UID), old_gid = ac_id (e, PW_GID);
    /* What is so already is no change. */
    if (set['l'] && !strcmp (arg['l'], name))
        set['l'] = 0;
    if (set['d'] && !strcmp (arg['d'], old_home))
        set['d'] = set['m'] = 0;
    if (set['u'] && uid == old_uid)
        set['u'] = set['o'] = 0;
    if (set['g'] && gid == old_gid)
        set['g'] = 0;
    if (set['c'] && !strcmp (arg['c'], e->f[PW_GECOS]))
        set['c'] = 0;
    if (set['s'] && !strcmp (arg['s'], e->f[PW_SHELL]))
        set['s'] = 0;
    if (set['e'] || set['f']) {
        if (!ac_present (AC_SHADOW))
            ac_die (2, "shadow passwords required for -e and -f");
        if (ac_read (AC_SHADOW) == 0) {
            ac_entry *s = ac_find (AC_SHADOW, name);
            long have;
            if (set['e'] && s && ac_days (s->f[SP_EXPIRE], &have) && have == expire)
                set['e'] = 0;
            if (set['f'] && s && ac_days (s->f[SP_INACT], &have) && have == inactive)
                set['f'] = 0;
        }
    }
    for (size_t i = 0; i < ranges; i++) {
        int which = range[i].option == 'v' || range[i].option == 'V' ? AC_SUBUID : AC_SUBGID;
        if (!ac_present (which))
            ac_die (2, "%s does not exist, you cannot use the flags -%c or -%c", ac_db[which].path,
                    which == AC_SUBUID ? 'v' : 'w', which == AC_SUBUID ? 'V' : 'W');
    }
    if (!set['c'] && !set['d'] && !set['e'] && !set['f'] && !set['g'] && !set['G'] && !set['l'] && !set['L']
        && !set['p'] && !set['s'] && !set['u'] && !set['U'] && !ranges) {
        printf ("%s: no changes\n", ac_prog);
        ac_exit (0);
    }
    if (set['l'] && ac_find (AC_PASSWD, arg['l']))
        ac_die (9, "user '%s' already exists", arg['l']);
    if (set['u'] && !set['o'] && ac_find_id (AC_PASSWD, uid))
        ac_die (4, "UID '%lu' already exists", uid);
    if ((set['l'] || set['u'] || set['d']) && !ac_prefix) {
        long pid = ac_busy (old_uid);
        if (pid)
            ac_die (8, "user %s is currently used by process %ld", name, pid);
    }

    int uids = 0, gids = 0;
    for (size_t i = 0; i < ranges; i++)
        *(range[i].option == 'v' || range[i].option == 'V' ? &uids : &gids) = 1;
    int touch_groups = set['G'] || set['l'];
    ac_forget ();
    ac_take_all (1, 1, touch_groups ? 10 : 0, touch_groups ? 10 : 0, uids, gids);
    if (!ac_find (AC_PASSWD, name))
        ac_die (6, "user '%s' does not exist", name);
    e = ac_change (AC_PASSWD, name);
    ac_entry *s = ac_db[AC_SHADOW].exists ? ac_find (AC_SHADOW, name) : NULL;
    if (s)
        s = ac_change (AC_SHADOW, name);
    int shadowed = ac_db[AC_SHADOW].exists && (s || !strcmp (e->f[PW_PASS], "x"));
    if (shadowed && !s && (set['L'] || set['U'] || set['p'] || set['e'] || set['f']))
        s = ac_new_shadow (name, e->f[PW_PASS], 1);

    /* The password is where it is used from: in shadow, in passwd when that
       does not point there, and in both when both have one. */
    if (set['L'] || set['U'] || set['p']) {
        struct { int which, field; ac_entry *entry; } place[2] = {
            { AC_SHADOW, SP_PASS, s },
            { AC_PASSWD, PW_PASS, !s || strcmp (e->f[PW_PASS], "x") ? e : NULL }
        };
        for (int i = 0; i < 2; i++) {
            if (!place[i].entry)
                continue;
            const char *old = place[i].entry->f[place[i].field];
            if (set['L'] && *old != '!')
                ac_set (place[i].which, place[i].entry, place[i].field, ac_text ("!%s", old));
            else if (set['U'] && *old == '!') {
                if (!old[1]) {
                    ac_say ("unlocking the user's password would result in a passwordless account.\n"
                            "You should set a password with usermod -p to unlock this user's password.");
                    break;
                }
                ac_set (place[i].which, place[i].entry, place[i].field, old + 1);
            } else if (set['p'])
                ac_set (place[i].which, place[i].entry, place[i].field, arg['p']);
        }
        if (set['p'] && s)
            ac_set_number (AC_SHADOW, s, SP_LAST, ac_today ());
    }
    if (set['e'])
        ac_set_number (AC_SHADOW, s, SP_EXPIRE, expire);
    if (set['f'])
        ac_set_number (AC_SHADOW, s, SP_INACT, inactive);
    if (set['c'])
        ac_set (AC_PASSWD, e, PW_GECOS, arg['c']);
    if (set['d'])
        ac_set (AC_PASSWD, e, PW_DIR, arg['d']);
    if (set['s'])
        ac_set (AC_PASSWD, e, PW_SHELL, arg['s']);
    if (set['u'])
        ac_set (AC_PASSWD, e, PW_UID, ac_text ("%lu", uid));
    if (set['g'])
        ac_set (AC_PASSWD, e, PW_GID, ac_text ("%lu", gid));
    const char *now = set['l'] ? arg['l'] : name;
    if (set['l']) {
        ac_set (AC_PASSWD, e, PW_NAME, now);
        ac_to_end (AC_PASSWD, e);
        if (s) {
            ac_set (AC_SHADOW, s, SP_NAME, now);
            ac_to_end (AC_SHADOW, s);
        }
    }
    for (int which = AC_GROUP; touch_groups && which <= AC_GSHADOW; which++) {
        int members = which == AC_GROUP ? GR_MEMBERS : SG_MEMBERS;
        for (size_t i = 0; i < ac_db[which].n; i++) {
            ac_entry *x = ac_db[which].e[i];
            if (!x->valid)
                continue;
            int was = ac_list_has (x->f[members], name), listed = ac_list_has (groups, x->f[0]);
            int is = !set['G'] ? was : set['a'] ? was || listed : set['r'] ? was && !listed : listed;
            int admin = which == AC_GSHADOW && set['l'] && ac_list_has (x->f[SG_ADMINS], name);
            if ((was || is) && (was != is || set['l'])) {
                if (!ac_only (which, x->f[0]))
                    ac_die (10, "failed to prepare the new %s entry '%s'", ac_db[which].path, x->f[0]);
                char *rest = ac_list_drop (x->f[members], name);
                ac_set (which, x, members, is ? ac_list_add (rest, now) : rest);
            }
            if (admin)
                ac_set (which, x, SG_ADMINS, ac_list_add (ac_list_drop (x->f[SG_ADMINS], name), now));
        }
    }
    for (int remove = 1; remove >= 0; remove--)
        for (size_t i = 0; i < ranges; i++) {
            int o = range[i].option, which = o == 'v' || o == 'V' ? AC_SUBUID : AC_SUBGID;
            if (remove != (o == 'V' || o == 'W'))
                continue;
            if (remove)
                ac_range_remove (which, name, range[i].first, range[i].last);
            else if (!ac_range_has (which, name, range[i].first, range[i].last))
                ac_range_add (which, name, range[i].first, range[i].last - range[i].first + 1);
        }
    /* Files that an option is about are written even when nothing in them
       is new, so that their backups are the same as Debian's. */
    if (set['L'] || set['U'] || set['p']) {
        ac_db[AC_PASSWD].dirty = 1;
        ac_db[AC_SHADOW].dirty |= s != NULL;
    }
    ac_log ("change user '%s'", name);
    ac_commit ();

    int status = 0;
    char *home = ac_path (old_home), *new_home = set['d'] ? ac_path (arg['d']) : home;
    struct stat st;
    ac_copy owner = { .uid = set['u'] ? uid : AC_NONE, .gid = set['g'] ? gid : AC_NONE,
                      .old_uid = old_uid, .old_gid = old_gid };
    if (set['m']) {
        if (access (new_home, F_OK) == 0)
            ac_die (12, "directory %s exists", new_home);
        if (stat (home, &st) < 0)
            ac_say ("The previous home directory (%s) does not exist or is inaccessible. Move cannot be completed.", home);
        else if (!S_ISDIR (st.st_mode))
            ac_die (12, "The previous home directory (%s) was not a directory. It is not removed and no home directories are created.", home);
        else if (rename (home, new_home) == 0)
            ;
        else if (errno == EXDEV) {
            struct timespec times[2] = { st.st_atim, st.st_mtim };
            ac_copy copy = { .uid = AC_NONE, .gid = AC_NONE };
            if (mkdir (new_home, 0700) < 0 || ac_copy_home (home, new_home, copy) < 0) {
                (void) ac_remove_tree (AT_FDCWD, new_home);
                ac_die (12, "cannot rename directory %s to %s", home, new_home);
            }
            if (chown (new_home, st.st_uid, st.st_gid) < 0 || chmod (new_home, st.st_mode & 07777) < 0)
                ac_say ("Failed to change ownership of the home directory");
            (void) utimensat (AT_FDCWD, new_home, times, 0);
            if (ac_remove_tree (AT_FDCWD, home) < 0) {
                ac_say ("warning: failed to completely remove old home directory %s", home);
                status = 12;
            }
        } else
            ac_die (12, "cannot rename directory %s to %s", home, new_home);
    }
    if (set['l'] || set['u']) {
        char *mail = ac_spool (name);
        if (lstat (mail, &st) == 0) {
            if (st.st_uid != old_uid)
                fprintf (stderr, "%s: warning: %s not owned by %s\n", ac_prog, mail, name);
            else {
                if (set['u'] && fchownat (AT_FDCWD, mail, (uid_t) uid, (gid_t) -1, AT_SYMLINK_NOFOLLOW) < 0)
                    ac_say ("failed to change mailbox owner: %s", strerror (errno));
                if (set['l'] && rename (mail, ac_spool (now)) < 0)
                    ac_say ("failed to rename mailbox: %s", strerror (errno));
            }
        }
    }
    if ((set['u'] || set['g']) && stat (new_home, &st) == 0 && S_ISDIR (st.st_mode) && strcmp (old_home, "/")
        && *old_home && ac_own_tree (AT_FDCWD, new_home, &owner) < 0)
        ac_die (12, "Failed to change ownership of the home directory");
    ac_exit (status);
}

/* Whether a user has the primary group GID. */
static ac_entry *
ac_primary_of_any (unsigned long gid)
{
    ac_file *d = &ac_db[AC_PASSWD];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i]->valid && ac_id (d->e[i], PW_GID) == gid)
            return d->e[i];
    return NULL;
}

static void
ac_userdel (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "force", BOS_NO_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' }, { "remove", BOS_NO_ARG, 'r' },
        { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' }, { "selinux-user", BOS_NO_ARG, 'Z' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "fhrR:P:Z", longs, 'R', 1 };
    int c, force = 0, wipe = 0, status = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'f': force = 1; break;
        case 'r': wipe = 1; break;
        case 'Z': ac_die (3, "-Z requires SELinux enabled kernel");
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands != 1)
        ac_usage (2);
    const char *name = g.operands[0];
    ac_peek (AC_PASSWD);
    ac_entry *e = ac_find (AC_PASSWD, name);
    if (!e)
        ac_die (6, "user '%s' does not exist", name);
    if (!ac_prefix) {
        long pid = ac_busy (ac_id (e, PW_UID));
        if (pid) {
            ac_say ("user %s is currently used by process %ld", name, pid);
            if (!force)
                ac_exit (8);
        }
    }
    ac_forget ();
    ac_take_all (1, 1, 10, 10, 16, 18);
    if (!ac_find (AC_PASSWD, name))
        ac_die (6, "user '%s' does not exist", name);
    if (!(e = ac_only (AC_PASSWD, name)))
        ac_die (1, "cannot remove entry '%s' from %s", name, ac_db[AC_PASSWD].path);
    unsigned long uid = ac_id (e, PW_UID), gid = ac_id (e, PW_GID);
    char *home = ac_path (e->f[PW_DIR]), *mail = ac_spool (name);
    ac_remove (AC_PASSWD, e);
    if (ac_find (AC_SHADOW, name)) {
        if (!ac_only (AC_SHADOW, name))
            ac_die (1, "cannot remove entry '%s' from %s", name, ac_db[AC_SHADOW].path);
        ac_remove (AC_SHADOW, ac_find (AC_SHADOW, name));
    }
    for (int which = AC_GROUP; which <= AC_GSHADOW; which++)
        for (size_t i = 0; i < ac_db[which].n; i++) {
            ac_entry *x = ac_db[which].e[i];
            for (int k = which == AC_GROUP ? GR_MEMBERS : SG_ADMINS; x->valid && k <= 3; k++)
                if (ac_list_has (x->f[k], name)) {
                    if (!ac_only (which, x->f[0]))
                        ac_die (10, "failed to prepare the new %s entry '%s'", ac_db[which].path, x->f[0]);
                    ac_set (which, x, k, ac_list_drop (x->f[k], name));
                }
        }
    ac_entry *own = ac_get_yes ("USERGROUPS_ENAB") ? ac_find (AC_GROUP, name) : NULL;
    if (own) {
        if (ac_id (own, GR_GID) != gid)
            ac_say ("group %s not removed because it is not the primary group of user %s.", name, name);
        else if (*own->f[GR_MEMBERS])
            ac_say ("group %s not removed because it has other members.", name);
        else if (!force && ac_primary_of_any (gid))
            ac_say ("group %s is the primary group of another user and is not removed.", name);
        else {
            ac_remove (AC_GROUP, own);
            if ((own = ac_find (AC_GSHADOW, name)))
                ac_remove (AC_GSHADOW, own);
        }
    }
    ac_range_forget (AC_SUBUID, name);
    ac_range_forget (AC_SUBGID, name);
    ac_log ("delete user '%s'", name);
    ac_commit ();

    const char *command = ac_get ("USERDEL_CMD");
    if (command && *command && !ac_prefix) {
        fflush (stdout);
        pid_t pid = fork ();
        if (!pid) {
            execl (command, command, name, (char *) NULL);
            ac_say ("%s: %s", command, strerror (errno));
            _exit (127);
        }
        while (pid > 0 && waitpid (pid, NULL, 0) < 0 && errno == EINTR)
            ;
    }
    if (!wipe)
        return;
    struct stat st;
    if (lstat (mail, &st) < 0)
        ac_say ("%s mail spool (%s) not found", name, mail);
    else if (st.st_uid != uid && !force) {
        ac_say ("%s not owned by %s, not removing", mail, name);
        status = 12;
    } else if (unlink (mail) < 0) {
        ac_say ("warning: can't remove %s: %s", mail, strerror (errno));
        status = 12;
    }
    if (stat (home, &st) < 0)
        ac_say ("%s home directory (%s) not found", name, home);
    else if ((st.st_uid != uid && !force) || !strcmp (home, "/")) {
        ac_say ("%s not owned by %s, not removing", home, name);
        status = 12;
    } else {
        /* A home that is a link: what it names goes, then the link. */
        char *real = realpath (home, NULL);
        if (!real || !strcmp (real, "/") || ac_remove_tree (AT_FDCWD, real) < 0) {
            ac_say ("error removing directory %s", home);
            status = 12;
        } else if (lstat (home, &st) == 0 && S_ISLNK (st.st_mode))
            unlink (home);
    }
    ac_exit (status);
}

/* ---- chage ---- */

static char *
ag_date (long day, const char *none, int iso)
{
    char text[64];
    time_t t = (time_t) day * 86400;
    struct tm tm;
    if (day < 0)
        return ac_text ("%s", none);
    if (day > LONG_MAX / 86400 || !gmtime_r (&t, &tm) || !strftime (text, sizeof text, iso ? "%Y-%m-%d" : "%b %d, %Y", &tm))
        return ac_text ("%s", "future");
    return ac_text ("%s", text);
}

/* Ask for a new value; an empty answer keeps the old one. */
static int
ag_ask (const char *prompt, long *value, int date)
{
    char line[200];
    printf ("\t%s [%s]: ", prompt, date ? ag_date (*value, "-1", 1) : ac_text ("%ld", *value));
    fflush (stdout);
    if (!fgets (line, sizeof line, stdin))
        return 1;
    line[strcspn (line, "\n")] = 0;
    if (!*line)
        return 1;
    if (!date)
        return ac_days (line, value);
    *value = ac_date (line);
    return *value != -2;
}

static void
ac_chage (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "lastday", BOS_REQ_ARG, 'd' }, { "expiredate", BOS_REQ_ARG, 'E' }, { "help", BOS_NO_ARG, 'h' },
        { "inactive", BOS_REQ_ARG, 'I' }, { "list", BOS_NO_ARG, 'l' }, { "mindays", BOS_REQ_ARG, 'm' },
        { "maxdays", BOS_REQ_ARG, 'M' }, { "root", BOS_REQ_ARG, 'R' }, { "prefix", BOS_REQ_ARG, 'P' },
        { "warndays", BOS_REQ_ARG, 'W' }, { "iso8601", BOS_NO_ARG, 'i' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "d:E:hiI:lm:M:R:P:W:", longs, 'R', 1 };
    /* The options, in the order of the fields. */
    static const char letters[] = "..dmMWIE";
    long value[9];
    int c, set[9] = { 0 }, show = 0, iso = 0, some = 0;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'l': show = 1; break;
        case 'i': iso = 1; break;
        case 'd': case 'E': case 'm': case 'M': case 'W': case 'I': {
            int k = (int) (strchr (letters, c) - letters);
            if (c == 'd' || c == 'E') {
                if ((value[k] = ac_date (g.optarg)) == -2)
                    ac_usage_die (2, "invalid date '%s'", g.optarg);
            } else if (!*g.optarg || !ac_days (g.optarg, &value[k]))
                ac_usage_die (2, "invalid numeric argument '%s'", g.optarg);
            set[k] = some = 1;
            break;
        }
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (2);
        }
    if (g.noperands != 1)
        ac_usage (2);
    if (show && some)
        ac_usage_die (2, "do not include \"l\" with other flags");
    if (geteuid () && !show)
        ac_die (1, "Permission denied.");
    const char *name = g.operands[0];
    ac_db[AC_PASSWD].fail = ac_db[AC_SHADOW].fail = 1;
    if (!ac_present (AC_SHADOW))
        ac_die (15, "the shadow password file is not present");
    if (!show) {
        ac_lock (AC_PASSWD);
        ac_lock (AC_SHADOW);
    }
    ac_open (AC_PASSWD);
    ac_entry *e = ac_find (AC_PASSWD, name), *s;
    if (!e)
        ac_die (1, "user '%s' does not exist in %s", name, ac_db[AC_PASSWD].path);
    ac_open (AC_SHADOW);
    s = ac_find (AC_SHADOW, name);
    long now[9];
    for (int k = SP_LAST; k <= SP_EXPIRE; k++) {
        now[k] = -1;
        if (s)
            ac_days (s->f[k], &now[k]);
    }
    if (show && getuid () && ac_id (e, PW_UID) != getuid ())
        ac_die (1, "Permission denied.");
    if (show) {
        int must = now[SP_LAST] == 0, never = now[SP_LAST] < 0 || now[SP_MAX] < 0 || now[SP_MAX] >= 10000;
        const char *change = "password must be changed";
        printf ("Last password change\t\t\t\t\t: %s\n", must ? change : ag_date (now[SP_LAST], "never", iso));
        printf ("Password expires\t\t\t\t\t: %s\n",
                must ? change : never ? "never" : ag_date (now[SP_LAST] + now[SP_MAX], "never", iso));
        printf ("Password inactive\t\t\t\t\t: %s\n",
                must ? change : never || now[SP_INACT] < 0 ? "never"
                     : ag_date (now[SP_LAST] + now[SP_MAX] + now[SP_INACT], "never", iso));
        printf ("Account expires\t\t\t\t\t\t: %s\n", ag_date (now[SP_EXPIRE], "never", iso));
        printf ("Minimum number of days between password change\t\t: %ld\n", now[SP_MIN]);
        printf ("Maximum number of days between password change\t\t: %ld\n", now[SP_MAX]);
        printf ("Number of days of warning before password expires\t: %ld\n", now[SP_WARN]);
        ac_exit (0);
    }
    if (!some) {
        printf ("Changing the aging information for %s\n", name);
        printf ("Enter the new value, or press ENTER for the default\n");
        if (!ag_ask ("Minimum Password Age", &now[SP_MIN], 0) || !ag_ask ("Maximum Password Age", &now[SP_MAX], 0)
            || !ag_ask ("Last Password Change (YYYY-MM-DD)", &now[SP_LAST], 1)
            || !ag_ask ("Password Expiration Warning", &now[SP_WARN], 0)
            || !ag_ask ("Password Inactive", &now[SP_INACT], 0)
            || !ag_ask ("Account Expiration Date (YYYY-MM-DD)", &now[SP_EXPIRE], 1))
            ac_die (1, "error changing fields");
        for (int k = SP_LAST; k <= SP_EXPIRE; k++) {
            value[k] = now[k];
            set[k] = 1;
        }
    }
    if (s)
        s = ac_change (AC_SHADOW, name);
    else {
        s = ac_new (AC_SHADOW);
        ac_set (AC_SHADOW, s, SP_NAME, name);
        ac_set (AC_SHADOW, s, SP_PASS, e->f[PW_PASS]);
    }
    for (int k = SP_LAST; k <= SP_EXPIRE; k++)
        if (set[k])
            ac_set_number (AC_SHADOW, s, k, value[k]);
    ac_log ("changed password expiry for %s", name);
    ac_commit ();
}

/* ---- newusers ---- */

static void
ac_newusers (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "badname", BOS_NO_ARG, 'b' }, { "help", BOS_NO_ARG, 'h' }, { "system", BOS_NO_ARG, 'r' },
        { "root", BOS_REQ_ARG, 'R' }, { NULL, 0, 0 }
    };
    static const ac_options options = { "bhrR:", longs, 'R', 0 };
    typedef struct { char *home; unsigned long uid, gid; int line; } nu_home;
    int c, system = 0, badname = 0, line = 0;
    nu_home *homes = NULL;
    size_t made = 0, size = 0;
    char *text = NULL;
    bos_getopt g;
    ac_getopt (&g, list, &options);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'b': badname = 1; break;
        case 'r': system = 1; break;
        case 'h': ac_usage (0);
        case BOS_OPT_ERROR: ac_usage (1);
        }
    if (g.noperands > 1)
        ac_usage (1);
    FILE *in = stdin;
    if (g.noperands && !(in = fopen (g.operands[0], "re")))
        ac_die (1, "%s: %s", g.operands[0], strerror (errno));
    ac_take_all (1, 1, 1, 1, 1, 1);
    for (ssize_t n; (n = getline (&text, &size, in)) >= 0;) {
        char *f[7];
        int k = 0;
        line++;
        if (n && text[n - 1] == '\n')
            text[--n] = 0;
        f[k++] = text;
        for (char *p = text; *p; p++)
            if (*p == ':') {
                *p = 0;
                if (k < 7)
                    f[k] = p + 1;
                k++;
            }
        if (k != 7 || strlen (f[6]) != (size_t) (text + n - f[6]))
            ac_die (1, "line %d: invalid line", line);
        ac_entry *e = ac_find (AC_PASSWD, f[0]), *x;
        unsigned long uid, gid;
        if (e)
            uid = ac_id (e, PW_UID);
        else if (!*f[2]) {
            if (!ac_free_id (AC_PASSWD, system, AC_NONE, &uid))
                ac_die (1, "line %d: can't create user", line);
        } else if (isdigit ((unsigned char) *f[2])) {
            if (!ac_number (f[2], &uid)) {
                ac_say ("invalid user ID '%s'", f[2]);
                ac_die (1, "line %d: can't create user", line);
            }
        } else if ((x = ac_find (AC_PASSWD, f[2])))
            uid = ac_id (x, PW_UID);
        else {
            ac_say ("user '%s' does not exist", f[2]);
            ac_die (1, "line %d: can't create user", line);
        }
        /* The group: an existing one, or a new one of that name or number. */
        if (*f[3] || !e) {
            unsigned long number = AC_NONE;
            const char *name = f[0];
            if (*f[3] && isdigit ((unsigned char) *f[3])) {
                x = ac_number (f[3], &number) ? ac_find_id (AC_GROUP, number) : NULL;
                if (number == AC_NONE) {
                    ac_say ("invalid group ID '%s'", f[3]);
                    ac_die (1, "line %d: can't create group", line);
                }
            } else {
                name = *f[3] ? f[3] : f[0];
                x = ac_find (AC_GROUP, name);
            }
            if (x)
                gid = ac_id (x, GR_GID);
            else {
                if (!badname && !ac_good_name (name, AC_GROUP_MAX)) {
                    ac_say ("invalid group name '%s'", name);
                    ac_die (1, "line %d: can't create group", line);
                }
                if (number != AC_NONE)
                    gid = number;
                else if (!ac_free_id (AC_GROUP, system, uid, &gid))
                    ac_die (1, "line %d: can't create group", line);
                x = ac_new (AC_GROUP);
                ac_set (AC_GROUP, x, GR_NAME, name);
                ac_set (AC_GROUP, x, GR_PASS, ac_db[AC_GSHADOW].exists ? "x" : "*");
                ac_set (AC_GROUP, x, GR_GID, ac_text ("%lu", gid));
                if (ac_db[AC_GSHADOW].exists) {
                    x = ac_new (AC_GSHADOW);
                    ac_set (AC_GSHADOW, x, SG_NAME, name);
                    ac_set (AC_GSHADOW, x, SG_PASS, "*");
                }
            }
        } else
            gid = ac_id (e, PW_GID);
        if (!e) {
            if (!badname && !ac_good_name (f[0], AC_USER_MAX)) {
                ac_say ("invalid user name '%s': use --badname to ignore", f[0]);
                ac_die (1, "line %d: can't create user", line);
            }
            e = ac_new (AC_PASSWD);
            ac_set (AC_PASSWD, e, PW_NAME, f[0]);
            ac_set (AC_PASSWD, e, PW_PASS, "x");
            ac_set (AC_PASSWD, e, PW_UID, ac_text ("%lu", uid));
        } else
            e = ac_change (AC_PASSWD, f[0]);
        ac_set (AC_PASSWD, e, PW_GID, ac_text ("%lu", gid));
        if (*f[5] && *f[5] != '/')
            ac_die (1, "line %d: homedir must be an absolute path", line);
        for (int i = PW_GECOS; i <= PW_SHELL; i++)
            if (*f[i])
                ac_set (AC_PASSWD, e, i, f[i]);
        char *hash = ac_hash (f[1]);
        explicit_bzero (f[1], strlen (f[1]));
        if (ac_db[AC_SHADOW].exists) {
            ac_entry *s = ac_find (AC_SHADOW, f[0]);
            if (s) {
                s = ac_change (AC_SHADOW, f[0]);
                ac_set (AC_SHADOW, s, SP_PASS, hash);
                ac_set_number (AC_SHADOW, s, SP_LAST, ac_today ());
            } else
                ac_new_shadow (f[0], hash, 1);
        } else
            ac_set (AC_PASSWD, e, PW_PASS, hash);
        if (!system) {
            if (ac_db[AC_SUBUID].exists && ac_get_number ("SUB_UID_COUNT", 65536) > 0)
                ac_range_new (AC_SUBUID, f[0]);
            if (ac_db[AC_SUBGID].exists && ac_get_number ("SUB_GID_COUNT", 65536) > 0)
                ac_range_new (AC_SUBGID, f[0]);
        }
        if (*e->f[PW_DIR]) {
            if (!(homes = realloc (homes, (made + 1) * sizeof *homes)))
                ac_die (1, "%s", strerror (ENOMEM));
            homes[made++] = (nu_home) { ac_text ("%s", e->f[PW_DIR]), uid, gid, line };
        }
    }
    if (text)
        explicit_bzero (text, size);
    ac_commit ();
    for (size_t i = 0; i < made; i++) {
        if (access (homes[i].home, F_OK) == 0)
            continue;
        if (mkdir (homes[i].home, 0700) < 0)
            ac_say ("line %d: mkdir %s failed: %s", homes[i].line, homes[i].home, strerror (errno));
        else if (chown (homes[i].home, (uid_t) homes[i].uid, (gid_t) homes[i].gid) < 0
                 || chmod (homes[i].home, ac_home_mode ()) < 0)
            ac_say ("line %d: chown %s failed: %s", homes[i].line, homes[i].home, strerror (errno));
    }
}

#endif
