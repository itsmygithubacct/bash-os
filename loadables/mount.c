/* SPDX-License-Identifier: MIT */
/* mount: attach file systems and list them. Written for bash-os from
   mount(8), fstab(5), the kernel's documentation of its mount calls and the
   observed behaviour of util-linux 2.41. It runs in a process of its own,
   so that a change of namespace or an error does not touch the shell. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/loop.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <blkid/blkid.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "util-size.h"
#include "kernel-root.h"
#include "mount-table.h"

enum { MN_USAGE = 1, MN_SYSTEM = 2, MN_FAILED = 32, MN_SOME = 64 };

/* The numbers of the mount calls are the same on all machines; not every C
   library has names for them. */
enum { MN_OPEN_TREE = 428, MN_MOVE = 429, MN_FSOPEN = 430, MN_FSCONFIG = 431, MN_FSMOUNT = 432,
       MN_FSPICK = 433, MN_SETATTR = 442 };
enum { MN_SET_FLAG = 0, MN_SET_STRING = 1, MN_CREATE = 6, MN_RECONFIGURE = 7 };
enum { MN_EMPTY = 0x1000, MN_RECURSIVE = 0x8000, MN_CLONE = 1 };
enum { MA_RDONLY = 1, MA_NOSUID = 2, MA_NODEV = 4, MA_NOEXEC = 8, MA_ATIME = 0x70, MA_NOATIME = 0x10,
       MA_STRICT = 0x20, MA_NODIRATIME = 0x80, MA_IDMAP = 0x100000, MA_NOSYMFOLLOW = 0x200000 };
struct mn_attr { uint64_t set, clear, propagation, userns; };

/* ---- options ---- */

enum { MO_BIND = 1, MO_RBIND = 2, MO_MOVE = 4, MO_REMOUNT = 8 };

static const struct { const char *name; uint32_t set, clear; } mn_vfs[] = {
    { "ro", MA_RDONLY, 0 }, { "rw", 0, MA_RDONLY }, { "nosuid", MA_NOSUID, 0 }, { "suid", 0, MA_NOSUID },
    { "nodev", MA_NODEV, 0 }, { "dev", 0, MA_NODEV }, { "noexec", MA_NOEXEC, 0 }, { "exec", 0, MA_NOEXEC },
    { "noatime", MA_NOATIME, MA_ATIME }, { "atime", 0, MA_ATIME }, { "relatime", 0, MA_ATIME },
    { "norelatime", 0, MA_ATIME }, { "strictatime", MA_STRICT, MA_ATIME }, { "nostrictatime", 0, MA_ATIME },
    { "nodiratime", MA_NODIRATIME, 0 }, { "diratime", 0, MA_NODIRATIME },
    { "nosymfollow", MA_NOSYMFOLLOW, 0 }, { "symfollow", 0, MA_NOSYMFOLLOW }
};
/* Words that only mount and its helpers read. */
static const char *const mn_user[] = { "defaults", "auto", "noauto", "user", "nouser", "users", "nousers", "owner",
                                       "noowner", "group", "nogroup", "_netdev", "nofail", "comment", "loop",
                                       "offset", "sizelimit", "uhelper", "helper", "encryption", NULL };
static const struct { const char *name; unsigned long flag; } mn_share[] = {
    { "shared", MS_SHARED }, { "slave", MS_SLAVE }, { "private", MS_PRIVATE }, { "unbindable", MS_UNBINDABLE },
    { "rshared", MS_SHARED | MS_REC }, { "rslave", MS_SLAVE | MS_REC }, { "rprivate", MS_PRIVATE | MS_REC },
    { "runbindable", MS_UNBINDABLE | MS_REC }
};

struct mn_opts {
    int op, make_dir, fail_ok, no_auto, loop;
    unsigned mode;
    uint32_t set, clear;                /* of the mount */
    uint32_t rset, rclear;              /* ... and all below it */
    unsigned long share[16];
    int shares;
    char *fs[256];                      /* for the file system: "x" or "x=y" */
    int fs_count;
    const char *text;                   /* all of them, for helpers */
    char *loop_device;
    uint64_t offset, limit;
};

static struct {
    int all, fake, fork, internal, labels, verbose, exact, once, force_fstab, own_fstab;
    int from_fstab;                     /* the options of fstab: 0 ignore, 1 append, 2 prepend, 3 replace */
    const char *fstab, *types, *wanted, *prefix;
    char *was;                          /* the source of what is remounted */
    char *options;
} mn;

static WORD_LIST *mn_words;
static const char *mn_prog;

static int
mn_is (const char *s, size_t n, const char *name)
{
    return strlen (name) == n && !strncmp (s, name, n);
}

static int
mn_listed (const char *const *names, const char *s, size_t n)
{
    for (; *names; names++)
        if (mn_is (s, n, *names))
            return 1;
    return 0;
}

static void
mn_join (char **list, const char *more)
{
    size_t n = *list ? strlen (*list) : 0;
    if (!more || !*more)
        return;
    *list = xrealloc (*list, n + strlen (more) + 2);
    if (n)
        (*list)[n++] = ',';
    strcpy (*list + n, more);
}

static void
mn_attribute (struct mn_opts *o, uint32_t set, uint32_t clear, int below)
{
    uint32_t *s = below ? &o->rset : &o->set, *c = below ? &o->rclear : &o->clear;
    *s = (*s & ~clear) | set;
    *c = (*c & ~set) | clear;
}

/* Sort the words of TEXT into O; 0, or a status after a message. */
static int
mn_parse (struct mn_opts *o, const char *text)
{
    const char *s;
    size_t n;
    memset (o, 0, sizeof *o);
    o->mode = 0755;
    o->text = text;
    while (text && (s = mt_option (&text, &n))) {
        const char *eq = memchr (s, '=', n);
        size_t m = eq ? (size_t) (eq - s) : n;
        char *value = eq ? substring (eq + 1, 0, (int) (n - m - 1)) : NULL;
        size_t v = value ? strlen (value) : 0;
        if (v > 1 && value[0] == '"' && value[v - 1] == '"') {
            memmove (value, value + 1, v - 2);
            value[v - 2] = '\0';
        }
        int done = 0;
        for (size_t i = 0; !done && i < sizeof mn_vfs / sizeof *mn_vfs; i++)
            if (mn_is (s, m, mn_vfs[i].name)) {
                int fs = !value || !strcmp (value, "fs"), vfs = !value || strcmp (value, "fs");
                if (vfs)
                    mn_attribute (o, mn_vfs[i].set, mn_vfs[i].clear, value && !strcmp (value, "recursive"));
                if (i < 2 && fs && o->fs_count < 255)
                    o->fs[o->fs_count++] = substring (s, 0, (int) m);
                done = 1;
            }
        for (size_t i = 0; !done && !eq && i < sizeof mn_share / sizeof *mn_share; i++)
            if (mn_is (s, n, mn_share[i].name)) {
                if (o->shares < 16)
                    o->share[o->shares++] = mn_share[i].flag;
                done = 1;
            }
        if (done)
            ;
        else if (mn_is (s, n, "bind"))
            o->op |= MO_BIND;
        else if (mn_is (s, n, "rbind"))
            o->op |= MO_RBIND;
        else if (mn_is (s, n, "move"))
            o->op |= MO_MOVE;
        else if (mn_is (s, n, "remount"))
            o->op |= MO_REMOUNT;
        else if (mn_is (s, m, "X-mount.mkdir") || mn_is (s, m, "x-mount.mkdir")) {
            char *end = NULL;
            o->make_dir = 1;
            if (v) {
                o->mode = (unsigned) strtoul (value, &end, 8);
                if (*end || o->mode > 07777) {
                    builtin_error ("failed to parse mkdir mode: '%s'", value);
                    free (value);
                    return MN_USAGE;
                }
            }
        } else if ((n > 2 && (*s == 'x' || *s == 'X') && s[1] == '-') || mn_listed (mn_user, s, m)) {
            uint64_t *size = mn_is (s, m, "offset") ? &o->offset : mn_is (s, m, "sizelimit") ? &o->limit : NULL;
            if (size && (!value || bashos_parse_size (value, size))) {
                builtin_error ("failed to parse %.*s", (int) n, s);
                free (value);
                return MN_USAGE;
            }
            if (mn_is (s, m, "loop") || size)
                o->loop = 1;
            if (mn_is (s, m, "loop") && v)
                o->loop_device = savestring (value);
            o->fail_ok |= mn_is (s, n, "nofail");
            if (mn_is (s, n, "auto") || mn_is (s, n, "noauto"))
                o->no_auto = *s == 'n';
            if (mn_is (s, m, "user") || mn_is (s, n, "users"))
                mn_attribute (o, MA_NOSUID | MA_NODEV | MA_NOEXEC, 0, 0);
            else if (mn_is (s, n, "owner") || mn_is (s, n, "group"))
                mn_attribute (o, MA_NOSUID | MA_NODEV, 0, 0);
        } else if (o->fs_count < 255) {
            if (value) {
                char *whole = xmalloc (m + strlen (value) + 2);
                sprintf (whole, "%.*s=%s", (int) m, s, value);
                o->fs[o->fs_count++] = whole;
            } else
                o->fs[o->fs_count++] = substring (s, 0, (int) n);
        }
        free (value);
    }
    return 0;
}

/* ---- messages ---- */

static void
mn_more (void)
{
    fprintf (stderr, "       dmesg(1) may have more information after failed mount system call.\n");
}

/* Say why TARGET could not be used; CALL and FD are those of the call that
   failed, where the kernel may have left an explanation. */
static int
mn_failure (const char *source, const char *target, const char *type, const struct mn_opts *o,
            const char *call, int fd, int error)
{
    char text[512], reason[512] = "";
    struct stat st;
    ssize_t n;
    fflush (stdout);
    while (fd >= 0 && (n = read (fd, text, sizeof text - 1)) > 0) {
        text[n] = '\0';
        if (n > 2 && (*text == 'e' || *text == 'w') && text[1] == ' ') {
            text[strcspn (text, "\n")] = '\0';
            snprintf (reason, sizeof reason, "%s", text + 2);
        }
    }
    if (*reason) {
        size_t k = strlen (reason);
        builtin_error ("%s: %s() failed: %s%s", target, call, reason, reason[k - 1] == '.' ? "" : ".");
        mn_more ();
        return MN_FAILED;
    }
    if (geteuid () && !source && access (target, F_OK) && errno == ENOENT)
        builtin_error ("%s: mount point does not exist.", target);
    else if (geteuid ())
        builtin_error ("%s: must be superuser to use mount.", target);
    else if (error == EPERM || error == EACCES)
        builtin_error ("%s: permission denied.", target);
    else if (error == EBUSY && o->op & MO_REMOUNT)
        builtin_error ("%s: mount point is busy.", target);
    else if (error == EBUSY)
        builtin_error ("%s: %s already mounted or mount point busy.", target, source ? source : "none");
    else if (lstat (target, &st))
        builtin_error ("%s: mount point does not exist.", target);
    else if (stat (target, &st))
        builtin_error ("%s: mount point is a symbolic link to nowhere.", target);
    else if (error == ENOENT && source && stat (source, &st))
        builtin_error ("%s: special device %s does not exist.", target, source);
    else if (error == ENOTDIR && !S_ISDIR (st.st_mode))
        builtin_error ("%s: mount point is not a directory.", target);
    else if (error == EINVAL && o->op & MO_REMOUNT)
        builtin_error ("%s: mount point not mounted or bad option.", target);
    else if (error == EINVAL && o->shares && !source)
        builtin_error ("%s: not mount point or bad option.", target);
    else if (error == EINVAL)
        builtin_error ("%s: wrong fs type, bad option, bad superblock on %s, missing codepage or helper program, "
                       "or other error.", target, source ? source : "none");
    else if (error == ENODEV)
        builtin_error (type ? "%s: unknown filesystem type '%s'." : "%s: unknown filesystem type.", target, type);
    else if (error == ENOTBLK && source && !stat (source, &st))
        builtin_error ("%s: %s is not a block device%s", target, source,
                       S_ISREG (st.st_mode) ? "; try \"-o loop\"." : ".");
    else if (error == ENOTBLK)
        builtin_error ("%s: special device %s does not exist.", target, source ? source : "none");
    else if (error == ENXIO)
        builtin_error ("%s: %s is not a valid block device.", target, source ? source : "none");
    else if (error == EROFS)
        builtin_error ("%s: cannot mount %s read-only.", target, source ? source : "none");
    else if (error == ENOMEDIUM)
        builtin_error ("%s: no medium found on %s.", target, source ? source : "none");
    else if (error == EMFILE)
        builtin_error ("%s: mount table full.", target);
    else
        builtin_error ("%s: %s system call failed: %s.", target, call, strerror (error));
    mn_more ();
    return MN_FAILED;
}

/* ---- the calls ---- */

static long
mn_setattr (int fd, unsigned flags, uint64_t set, uint64_t clear, uint64_t propagation)
{
    struct mn_attr a = { set, clear, propagation, 0 };
    return syscall (MN_SETATTR, fd, "", MN_EMPTY | flags, &a, sizeof a);
}

/* Flags and propagation of the mount at FD. NULL, or the call that failed. */
static const char *
mn_finish_flags (int fd, const struct mn_opts *o, uint32_t extra_clear)
{
    uint32_t clear = o->clear | extra_clear;
    if (o->set & MA_ATIME)
        clear |= MA_ATIME;
    if ((o->set || clear) && mn_setattr (fd, 0, o->set, clear & ~(o->set & ~(uint32_t) MA_ATIME), 0) < 0)
        return "mount_setattr";
    if ((o->rset || o->rclear) && mn_setattr (fd, MN_RECURSIVE, o->rset, o->rclear, 0) < 0)
        return "mount_setattr";
    return NULL;
}

static const char *
mn_finish_shares (int fd, const struct mn_opts *o)
{
    for (int i = 0; i < o->shares; i++)
        if (mn_setattr (fd, o->share[i] & MS_REC ? MN_RECURSIVE : 0, 0, 0, o->share[i] & ~(unsigned long) MS_REC) < 0)
            return "mount_setattr";
    return NULL;
}

/* Give the options of the file system to FD. ro and rw go last. */
static int
mn_configure (int fd, const struct mn_opts *o)
{
    const char *access = NULL;
    for (int i = 0; i < o->fs_count; i++) {
        char *eq = strchr (o->fs[i], '=');
        if (!strcmp (o->fs[i], "ro") || !strcmp (o->fs[i], "rw")) {
            access = o->fs[i];
            continue;
        }
        long rc;
        if (eq) {
            *eq = '\0';
            rc = syscall (MN_FSCONFIG, fd, MN_SET_STRING, o->fs[i], eq + 1, 0);
            *eq = '=';
        } else
            rc = syscall (MN_FSCONFIG, fd, MN_SET_FLAG, o->fs[i], NULL, 0);
        if (rc < 0)
            return -1;
    }
    return access ? (int) syscall (MN_FSCONFIG, fd, MN_SET_FLAG, access, NULL, 0) : 0;
}

/* A new file system of TYPE: its mount, or -1 with *CALL and *FD, which is
   left open for the kernel's explanation. */
static int
mn_create (const char *source, const char *type, const struct mn_opts *o, const char **call, int *fd)
{
    *call = "fsopen";
    *fd = (int) syscall (MN_FSOPEN, type, 1);
    if (*fd < 0)
        return -1;
    *call = "fsconfig";
    if ((source && syscall (MN_FSCONFIG, *fd, MN_SET_STRING, "source", source, 0) < 0)
        || mn_configure (*fd, o) < 0 || syscall (MN_FSCONFIG, *fd, MN_CREATE, NULL, NULL, 0) < 0)
        return -1;
    *call = "fsmount";
    int m = (int) syscall (MN_FSMOUNT, *fd, 1, 0);
    if (m >= 0) {
        close (*fd);
        *fd = -1;
    }
    return m;
}

/* The types to try for a source whose type is not known, one at a time. */
static char *
mn_next_type (FILE **f, const char **pattern)
{
    static char line[128];
    size_t n;
    if (*pattern && strncmp (*pattern, "no", 2)) {
        const char *s = mt_option (pattern, &n);
        if (!s || n >= sizeof line)
            return NULL;
        memcpy (line, s, n);
        line[n] = '\0';
        return line;
    }
    if (!*f && !(*f = fopen ("/proc/filesystems", "re")))
        return NULL;
    while (fgets (line, sizeof line, *f)) {
        line[strcspn (line, "\n")] = '\0';
        if (*line == '\t' && mt_type_wanted (line + 1, *pattern))
            return line + 1;
    }
    return NULL;
}

static int
mn_no_device (const char *type)
{
    char line[128];
    int found = 0;
    FILE *f = type ? fopen ("/proc/filesystems", "re") : NULL;
    while (f && !found && fgets (line, sizeof line, f)) {
        line[strcspn (line, "\n")] = '\0';
        found = !strncmp (line, "nodev\t", 6) && !strcmp (line + 6, type);
    }
    if (f)
        fclose (f);
    return found;
}

/* ---- sources ---- */

static char *
mn_real (const char *name)
{
    char *s = mn.exact ? NULL : realpath (name, NULL);
    return s ? s : savestring (name);
}

/* The type of the file system on SOURCE, or NULL. */
static char *
mn_detect (const char *source, const struct mn_opts *o)
{
    const char *type;
    char *found = NULL;
    int fd = open (source, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return NULL;
    blkid_probe pr = blkid_new_probe ();
    if (pr && !blkid_probe_set_device (pr, fd, (blkid_loff_t) o->offset, (blkid_loff_t) o->limit)) {
        blkid_probe_enable_superblocks (pr, 1);
        blkid_probe_set_superblocks_flags (pr, BLKID_SUBLKS_TYPE);
        if (!blkid_do_safeprobe (pr) && !blkid_probe_lookup_value (pr, "TYPE", &type, NULL))
            found = savestring (type);
    }
    blkid_free_probe (pr);
    close (fd);
    return found;
}

/* Put FILE on a loop device, which goes away with the mount. */
static char *
mn_loop (const char *file, const struct mn_opts *o)
{
    int ro = (o->set & MA_RDONLY) != 0, saved, fd;
    char name[64];
    fd = open (file, (ro ? O_RDONLY : O_RDWR) | O_CLOEXEC);
    if (fd < 0 && !ro && (errno == EROFS || errno == EACCES))
        fd = open (file, (ro = 1, O_RDONLY) | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    for (int tries = 0; tries < 16; tries++) {
        if (o->loop_device)
            snprintf (name, sizeof name, "%s", o->loop_device);
        else {
            int control = open ("/dev/loop-control", O_RDWR | O_CLOEXEC);
            int nr = control < 0 ? -1 : ioctl (control, 0x4C82 /* LOOP_CTL_GET_FREE */);
            saved = errno;
            if (control >= 0)
                close (control);
            errno = saved;
            if (nr < 0)
                break;
            snprintf (name, sizeof name, "/dev/loop%d", nr);
        }
        int device = open (name, (ro ? O_RDONLY : O_RDWR) | O_CLOEXEC);
        if (device < 0)
            break;
        if (!ioctl (device, LOOP_SET_FD, fd)) {
            struct loop_info64 info;
            memset (&info, 0, sizeof info);
            info.lo_offset = o->offset;
            info.lo_sizelimit = o->limit;
            info.lo_flags = LO_FLAGS_AUTOCLEAR | (ro ? LO_FLAGS_READ_ONLY : 0);
            snprintf ((char *) info.lo_file_name, sizeof info.lo_file_name, "%s", file);
            if (!ioctl (device, LOOP_SET_STATUS64, &info)) {
                close (fd);
                /* DEVICE stays open until the mount holds it. */
                return savestring (name);
            }
            saved = errno;
            ioctl (device, LOOP_CLR_FD, 0);
            errno = saved;
        }
        saved = errno;
        close (device);
        errno = saved;
        if (errno != EBUSY || o->loop_device)
            break;
    }
    saved = errno;
    close (fd);
    errno = saved;
    return NULL;
}

static int
mn_make_dirs (const char *path, unsigned mode)
{
    char *copy = savestring (path);
    int rc = 0;
    for (char *p = copy + 1; !rc; p++)
        if (!*p || *p == '/') {
            char c = *p;
            *p = '\0';
            if (mkdir (copy, mode) && errno != EEXIST)
                rc = -1;
            else if (!c)
                break;
            *p = c;
        }
    free (copy);
    return rc;
}

/* Run /sbin/mount.TYPE; its status, or -1 when there is none. */
static int
mn_helper (const char *source, const char *target, const char *type, const struct mn_opts *o)
{
    static const char *const places[] = { "/sbin", "/sbin/fs.d", "/sbin/fs" };
    char path[PATH_MAX], flags[8] = "-";
    if (mn.internal || !type || strchr (type, '/') || !strcmp (type, "none") || o->op)
        return -1;
    for (int i = 0; i < 3; i++) {
        snprintf (path, sizeof path, "%s/mount.%s", places[i], type);
        if (access (path, X_OK))
            continue;
        const char *argv[10];
        int n = 0, status;
        argv[n++] = path;
        argv[n++] = source;
        argv[n++] = target;
        if (mn.fake)
            strcat (flags, "f");
        if (mn.verbose)
            strcat (flags, "v");
        if (flags[1])
            argv[n++] = flags;
        argv[n++] = "-o";
        argv[n++] = o->text && *o->text ? o->text : "rw";
        argv[n] = NULL;
        fflush (stdout);
        pid_t pid = fork ();
        if (!pid) {
            execv (path, (char *const *) argv);
            _exit (127);
        }
        while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
        return pid < 0 ? MN_SYSTEM : WIFEXITED (status) ? WEXITSTATUS (status) : MN_SYSTEM;
    }
    return -1;
}

/* ---- one mount ---- */

static int
mn_missing_tag (const char *source, const char *target)
{
    builtin_error ("%s: can't find %s.", target, source);
    return MN_USAGE;
}

static int
mn_one (const char *given, const char *where, const char *type, const char *options)
{
    struct mn_opts o;
    const char *call = NULL;
    char *source = NULL, *target, *found = NULL;
    int fd = -1, log = -1, rc, error;
    if ((rc = mn_parse (&o, options)))
        return rc;
    if (mn.prefix) {
        char *whole = xmalloc (strlen (mn.prefix) + strlen (where) + 2);
        sprintf (whole, "%s%s%s", mn.prefix, *where == '/' ? "" : "/", where);
        where = whole;
    }
    if (type && (!strcmp (type, "none") || !strcmp (type, "auto")))
        type = NULL;
    if (given && kr_tag (given) >= 0) {
        if (!(source = kr_resolve_tag (given)) && !(source = blkid_evaluate_spec (given, NULL)))
            return mn_missing_tag (given, where);
    } else if (given)
        source = mn_no_device (type) ? savestring (given) : mn_real (given);
    if (o.make_dir && access (where, F_OK) && !mn.fake && mn_make_dirs (where, o.mode)) {
        builtin_error ("%s: failed to create mount point: %s", where, strerror (errno));
        return MN_FAILED;
    }
    target = mn_real (where);
    if (mn.fake)
        goto good;

    if (o.op & (MO_BIND | MO_RBIND | MO_MOVE) && !(o.op & MO_REMOUNT)) {
        int below = o.op & MO_RBIND ? MN_RECURSIVE : 0;
        fd = (int) syscall (MN_OPEN_TREE, AT_FDCWD, source, O_CLOEXEC | (o.op & MO_MOVE ? 0 : MN_CLONE | below));
        if (fd < 0)
            call = "open_tree";
        else if (!(o.op & MO_MOVE))
            call = mn_finish_flags (fd, &o, 0);
    } else if (o.op & MO_REMOUNT && o.op & MO_BIND && !mn.was && !o.shares && !access (target, F_OK)
               && !(o.set | o.clear | o.rset | o.rclear)) {
        /* No mount, and nothing to change. */
        return 0;
    } else if (o.op & MO_REMOUNT || !source) {
        fd = (int) syscall (MN_OPEN_TREE, AT_FDCWD, target, O_CLOEXEC);
        if (fd < 0)
            call = "open_tree";
        else if (o.op & MO_REMOUNT) {
            if (!(o.op & MO_BIND)) {
                log = (int) syscall (MN_FSPICK, fd, "", 1 | 4 | 8);
                if (log < 0)
                    call = "fspick";
                else if (mn_configure (log, &o) < 0
                         || syscall (MN_FSCONFIG, log, MN_RECONFIGURE, NULL, NULL, 0) < 0)
                    call = "fsconfig";
            }
            if (!call)
                call = mn_finish_flags (fd, &o, o.op & MO_BIND ? MA_ATIME
                                        : MA_RDONLY | MA_NOSUID | MA_NODEV | MA_NOEXEC | MA_ATIME | MA_NOSYMFOLLOW);
        }
        if (!call)
            call = mn_finish_shares (fd, &o);
        if (call)
            goto bad;
        goto good;
    } else {
        struct stat st;
        int file = !stat (source, &st) && S_ISREG (st.st_mode);
        if (!type && (S_ISBLK (st.st_mode) || file))
            type = found = mn_detect (source, &o);
        if (o.loop || (file && type && !mn_no_device (type))) {
            char *device = mn_loop (source, &o);
            if (!device) {
                builtin_error ("%s: failed to setup loop device for %s.", target, source);
                return MN_FAILED;
            }
            free (source);
            source = device;
        }
        if (type && !strchr (type, ',') && strncmp (type, "no", 2)) {
            if ((rc = mn_helper (source, target, type, &o)) >= 0)
                return rc;
            fd = mn_create (source, type, &o, &call, &log);
        } else {
            FILE *f = NULL;
            const char *pattern = type;
            errno = ENODEV;
            for (char *t; fd < 0 && (t = mn_next_type (&f, &pattern));) {
                if (log >= 0)
                    close (log);
                fd = mn_create (source, t, &o, &call, &log);
                if (fd < 0 && errno != EINVAL && errno != ENODEV)
                    break;
            }
            if (!call)
                call = "fsopen";
            error = errno;
            if (f)
                fclose (f);
            errno = error;
        }
        if (fd >= 0)
            call = mn_finish_flags (fd, &o, 0);
    }
    if (!call && syscall (MN_MOVE, fd, "", AT_FDCWD, target, 4) < 0)
        call = "move_mount";
    if (!call)
        call = mn_finish_shares (fd, &o);
    if (call) {
bad:
        error = errno;
        /* With nofail a device that is not there is no error. */
        if (o.fail_ok && source && (error == ENOENT || error == ENOTBLK || error == ENXIO) && access (source, F_OK)
            && !access (target, F_OK))
            return 0;
        rc = mn_failure (source, target, type, &o, call, log, error);
        return rc;
    }
good:
    if (mn.verbose && !mn.all) {
        const char *s = source ? source : "none";
        if (o.op & MO_REMOUNT && o.op & MO_BIND)
            printf ("mount: %s bound on %s.\n", mn.was ? mn.was : "(null)", target);
        else if (o.op & MO_REMOUNT)
            printf ("mount: %s remounted.\n", target);
        else if (o.op & (MO_BIND | MO_RBIND))
            printf ("mount: %s bound on %s.\n", s, target);
        else if (o.op & MO_MOVE)
            printf ("mount: %s moved to %s.\n", s, target);
        else if (!source)
            printf ("mount: %s propagation flags changed.\n", target);
        else
            printf ("mount: %s mounted on %s.\n", s, target);
    }
    free (found);
    return 0;
}

/* ---- lists ---- */

static void
mn_plain (const char *s)
{
    for (; *s; s++)
        putchar (iscntrl ((unsigned char) *s) ? '?' : *s);
}

/* The label of a device: from udev, which knows it also for ordinary users,
   or from the device itself. */
static char *
mn_label (const struct mt_row *r)
{
    static const char key[] = "E:ID_FS_LABEL_ENC=";
    char name[64], *line = NULL, *label = NULL;
    size_t room = 0;
    struct stat st;
    if (stat (r->source, &st) || !S_ISBLK (st.st_mode))
        return NULL;
    snprintf (name, sizeof name, "/run/udev/data/b%u:%u", major (st.st_rdev), minor (st.st_rdev));
    FILE *f = fopen (name, "re");
    if (!f)
        return blkid_get_tag_value (NULL, "LABEL", r->source);
    while (!label && getline (&line, &room, f) >= 0)
        if (!strncmp (line, key, sizeof key - 1)) {
            char *to;
            line[strcspn (line, "\n")] = '\0';
            label = to = strdup (line + sizeof key - 1);
            /* udev writes unusual bytes as \xHH. */
            for (const char *s = label; s && *s; to++) {
                unsigned c;
                if (s[0] == '\\' && s[1] == 'x' && isxdigit ((unsigned char) s[2]) && isxdigit ((unsigned char) s[3])
                    && sscanf (s + 2, "%2x", &c) == 1) {
                    *to = (char) c;
                    s += 4;
                } else
                    *to = *s++;
            }
            if (to)
                *to = '\0';
        }
    free (line);
    fclose (f);
    return label;
}

static int
mn_list (void)
{
    struct mt_table t = { 0 };
    if (mt_read (&t, "/proc/self/mountinfo", NULL)) {
        builtin_error ("failed to read mtab: %s", strerror (errno));
        return MN_SYSTEM;
    }
    mt_read_utab (&t, "/run/mount/utab");
    for (size_t i = 0; i < t.count; i++) {
        struct mt_row *r = &t.row[i];
        const char *s, *rest = r->super;
        size_t n;
        if (!mt_type_wanted (r->type, mn.types))
            continue;
        char *root = strcmp (r->source, "/dev/root") ? NULL : kr_mount_root (r->major, r->minor);
        printf ("%s on ", root ? root : *r->source ? r->source : "none");
        free (root);
        mn_plain (r->target);
        printf (" type %s (%s", r->type, r->vfs);
        while ((s = mt_option (&rest, &n)))
            if (!mn_is (s, n, "rw") && !mn_is (s, n, "ro"))
                printf (",%.*s", (int) n, s);
        if (r->user)
            printf (",%s", r->user);
        putchar (')');
        if (mn.labels) {
            char *label = mn_label (r);
            if (label)
                printf (" [%s]", label);
            free (label);
        }
        putchar ('\n');
    }
    mt_free (&t);
    /* Unlike other output, this is an error on a closed one too. */
    if (fflush (stdout) || ferror (stdout)) {
        clearerr (stdout);
        builtin_error ("write error");
        return MN_USAGE;
    }
    return 0;
}

static void
mn_bad_line (const char *file, size_t line)
{
    builtin_error ("%s: parse error at line %zu -- ignored", file, line);
}

static int
mn_read_fstab (struct mt_table *t)
{
    struct stat st;
    if (!mn.own_fstab && access (mn.fstab, F_OK) && errno == ENOENT)
        return 0;                       /* as an empty one */
    if (stat (mn.fstab, &st) || !(S_ISREG (st.st_mode) || S_ISDIR (st.st_mode)) || mt_read (t, mn.fstab, mn_bad_line)) {
        builtin_error ("%s: failed to parse", mn.fstab);
        return MN_USAGE;
    }
    return 0;
}

/* The options of an entry of fstab together with those of the command. */
static char *
mn_merge (const char *entry)
{
    char *all = NULL;
    if (mn.from_fstab == 2)
        mn_join (&all, mn.options);
    if (mn.from_fstab == 1 || mn.from_fstab == 2 || (mn.from_fstab == 3 && !mn.options))
        mn_join (&all, entry);
    if (mn.from_fstab != 2)
        mn_join (&all, mn.options);
    return all;
}

/* A bound part of a file system does not count, but btrfs mounts have a
   subvolume as their root. */
static int
mn_mounted (const struct mt_table *now, const char *source, const char *target)
{
    char *dir = mn_real (target), *from = kr_tag (source) >= 0 ? kr_resolve_tag (source) : mn_real (source);
    int found = 0;
    for (size_t i = 0; from && !found && i < now->count; i++)
        found = !strcmp (now->row[i].target, dir) && (!strcmp (now->row[i].root, "/") || !strcmp (now->row[i].type, "btrfs"))
                && (!strcmp (now->row[i].source, from) || !strcmp (now->row[i].source, source));
    free (dir);
    free (from);
    return found;
}

/* Whether the directory SOURCE is bound on TARGET: the mount there then
   shows the same part of the same device as the one that SOURCE is in. */
static int
mn_bound (const struct mt_table *now, const char *source, const char *target)
{
    char *dir = mn_real (target), *from = mn_real (source);
    const struct mt_row *in = NULL;
    size_t length = 0;
    int found = 0;
    for (size_t i = 0; i < now->count; i++) {
        const char *t = now->row[i].target;
        size_t n = !strcmp (t, "/") ? 0 : strlen (t);
        if ((!in || n >= length) && !strncmp (t, from, n) && (from[n] == '/' || !from[n])) {
            in = &now->row[i];
            length = n;
        }
    }
    if (in) {
        const char *root = !strcmp (in->root, "/") ? "" : in->root, *rest = !strcmp (from + length, "/") ? "" : from + length;
        size_t n = strlen (root);
        for (size_t i = 0; !found && i < now->count; i++) {
            const struct mt_row *r = &now->row[i];
            const char *there = !strcmp (r->root, "/") ? "" : r->root;
            found = !strcmp (r->target, dir) && r->major == in->major && r->minor == in->minor && !strncmp (there, root, n)
                    && !strcmp (there + n, rest);
        }
    }
    free (dir);
    free (from);
    return found;
}

static int
mn_all (void)
{
    struct mt_table t = { 0 }, now = { 0 };
    int good = 0, bad = 0, rc;
    if ((rc = mn_read_fstab (&t)))
        return rc;
    mt_read (&now, "/proc/self/mountinfo", NULL);
    for (size_t i = 0; i < t.count; i++) {
        struct mt_row *r = &t.row[i];
        const char *state = NULL;
        if (!strcmp (r->type, "swap") || !strcmp (r->target, "none") || !strcmp (r->target, "swap")
            || mt_has_option (r->vfs, "noauto", 6) || !strcmp (r->target, "/")
            || !mt_type_wanted (r->type, mn.types) || !mt_options_wanted (r->vfs, mn.wanted))
            state = "ignored";
        else if (mt_has_option (r->vfs, "bind", 4) || mt_has_option (r->vfs, "rbind", 5)
                 ? mn_bound (&now, r->source, r->target) : mn_mounted (&now, r->source, r->target))
            state = "already mounted";
        if (!state) {
            char *all = mn_merge (r->vfs);
            if (mn.fork) {
                fflush (stdout);
                pid_t pid = fork ();
                if (!pid) {
                    rc = mn_one (r->source, r->target, r->type, all);
                    if (!rc && mn.verbose)
                        printf ("%-25s: successfully mounted\n", r->target);
                    fflush (stdout);
                    _exit (rc);
                }
                bad += pid < 0;
            } else if (!mn_one (r->source, r->target, r->type, all)) {
                good++;
                state = "successfully mounted";
            } else
                bad++;
            free (all);
        }
        if (state && mn.verbose)
            printf ("%-25s: %s\n", r->target, state);
    }
    for (int status; mn.fork && wait (&status) > 0;)
        if (status)
            bad++;
        else
            good++;
    mt_free (&t);
    mt_free (&now);
    return !bad ? 0 : good ? MN_SOME : MN_FAILED;
}

/* Mount what fstab (or, for a remount, the kernel) says about one name. */
static int
mn_from_table (const char *source, const char *target)
{
    const char *name = target ? target : source;
    struct mt_table t = { 0 };
    struct mt_row *found = NULL;
    int remount = mt_has_option (mn.options, "remount", 7), rc = mn_read_fstab (&t);
    char *real = mn_real (name);
    if (rc)
        return rc;
    if (geteuid () && !mn.options && !mn.types)
        name = real;
    for (int by_source = 0; by_source < 2 && !found; by_source++)
        for (size_t i = 0; i < t.count && !found; i++) {
            const char *s = by_source ? t.row[i].source : t.row[i].target;
            if ((by_source ? source != NULL : target != NULL) && (!strcmp (s, name) || !strcmp (s, real)))
                found = &t.row[i];
        }
    if (!found && remount) {
        mt_free (&t);
        mt_read (&t, "/proc/self/mountinfo", NULL);
        for (size_t i = t.count; i-- > 0 && !found;)
            if (!strcmp (t.row[i].target, real) || !strcmp (t.row[i].source, real))
                found = &t.row[i];
        if (found) {
            char *all = NULL;
            mn.was = found->source;
            mn_join (&all, found->super);
            mn_join (&all, found->vfs);
            rc = mn_one (NULL, found->target, found->type, mn_merge (all));
            return rc;
        }
        return mn_one (NULL, real, NULL, mn.options);
    }
    if (!found) {
        if (source && target)
            builtin_error ("%s: can't find in /etc/fstab.", name);
        else if (target)
            builtin_error ("%s: can't find mount point in /etc/fstab.", name);
        else
            builtin_error ("%s: can't find mount source %s in /etc/fstab.", name, name);
        return MN_USAGE;
    }
    char *all = mn_merge (found->vfs);
    return remount ? mn_one (NULL, found->target, found->type, all)
                   : mn_one (found->source, found->target, found->type, all);
}

/* ---- the command ---- */

enum { ML_SOURCE = BOS_OPT_FIRST, ML_TARGET, ML_PREFIX, ML_MODE, ML_FROM, ML_FORCE, ML_ONCE, ML_MAP, ML_SHARE };

static const struct bos_longopt mn_long[] = {
    { "all", BOS_NO_ARG, 'a' }, { "fake", BOS_NO_ARG, 'f' }, { "fstab", BOS_REQ_ARG, 'T' },
    { "fork", BOS_NO_ARG, 'F' }, { "help", BOS_NO_ARG, 'h' }, { "no-mtab", BOS_NO_ARG, 'n' },
    { "read-only", BOS_NO_ARG, 'r' }, { "ro", BOS_NO_ARG, 'r' }, { "verbose", BOS_NO_ARG, 'v' },
    { "version", BOS_NO_ARG, 'V' }, { "read-write", BOS_NO_ARG, 'w' }, { "rw", BOS_NO_ARG, 'w' },
    { "options", BOS_REQ_ARG, 'o' }, { "test-opts", BOS_REQ_ARG, 'O' }, { "types", BOS_REQ_ARG, 't' },
    { "uuid", BOS_REQ_ARG, 'U' }, { "label", BOS_REQ_ARG, 'L' }, { "bind", BOS_NO_ARG, 'B' },
    { "move", BOS_NO_ARG, 'M' }, { "rbind", BOS_NO_ARG, 'R' }, { "make-shared", BOS_NO_ARG, ML_SHARE },
    { "make-slave", BOS_NO_ARG, ML_SHARE + 1 }, { "make-private", BOS_NO_ARG, ML_SHARE + 2 },
    { "make-unbindable", BOS_NO_ARG, ML_SHARE + 3 }, { "make-rshared", BOS_NO_ARG, ML_SHARE + 4 },
    { "make-rslave", BOS_NO_ARG, ML_SHARE + 5 }, { "make-rprivate", BOS_NO_ARG, ML_SHARE + 6 },
    { "make-runbindable", BOS_NO_ARG, ML_SHARE + 7 }, { "map-groups", BOS_REQ_ARG, ML_MAP },
    { "map-users", BOS_REQ_ARG, ML_MAP + 1000 }, { "mkdir", BOS_OPT_ARG, 'm' },
    { "no-canonicalize", BOS_NO_ARG, 'c' }, { "internal-only", BOS_NO_ARG, 'i' },
    { "show-labels", BOS_NO_ARG, 'l' }, { "target", BOS_REQ_ARG, ML_TARGET },
    { "target-prefix", BOS_REQ_ARG, ML_PREFIX }, { "source", BOS_REQ_ARG, ML_SOURCE },
    { "onlyonce", BOS_NO_ARG, ML_ONCE }, { "options-mode", BOS_REQ_ARG, ML_MODE },
    { "options-source", BOS_REQ_ARG, ML_FROM }, { "options-source-force", BOS_NO_ARG, ML_FORCE },
    { "namespace", BOS_REQ_ARG, 'N' }, { NULL, 0, 0 }
};

static int
mn_enter (const char *name)
{
    char path[64];
    int fd;
    if (*name && !name[strspn (name, "0123456789")]) {
        snprintf (path, sizeof path, "/proc/%.20s/ns/mnt", name);
        name = path;
    }
    fd = open (name, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || setns (fd, CLONE_NEWNS)) {
        builtin_error ("failed to set target namespace to %s: %s", name, strerror (errno));
        return -1;
    }
    close (fd);
    return 0;
}

static char *
mn_tag (const char *name, const char *value)
{
    char *s = xmalloc (strlen (name) + strlen (value) + 4);
    sprintf (s, "%s=\"%s\"", name, value);
    return s;
}

static int
mn_command (void)
{
    static const char *const modes[] = { "ignore", "append", "prepend", "replace" };
    const char *source = NULL, *target = NULL, *space = NULL;
    int option, op = 0, shares = 0;
    char *shared = NULL, mode[64];
    bos_getopt g;
    memset (&mn, 0, sizeof mn);
    mn.fstab = "/etc/fstab";
    mn.from_fstab = 1;
    bos_getopt_init (&g, mn_prog, "aBcfFhilL:m::Mno:O:rRsU:vVwt:T:N:", mn_long, mn_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        int next = option == 'B' ? MO_BIND : option == 'M' ? MO_MOVE : option == 'R' ? MO_RBIND : 0;
        if (next && op && op != next) {
            builtin_error ("mutually exclusive arguments: --bind --move --rbind");
            return MN_USAGE;
        }
        op |= next;
        if (option >= ML_SHARE && option < ML_SHARE + 8) {
            mn_join (&shared, mn_share[option - ML_SHARE].name);
            shares++;
            continue;
        }
        switch (option) {
        case BOS_OPT_ERROR: return MN_USAGE;
        case 'a': mn.all = 1; break;
        case 'B': mn_join (&mn.options, "bind"); break;
        case 'M': mn_join (&mn.options, "move"); break;
        case 'R': mn_join (&mn.options, "rbind"); break;
        case 'c': mn.exact = 1; break;
        case 'f': mn.fake = 1; break;
        case 'F': mn.fork = 1; break;
        case 'i': mn.internal = 1; break;
        case 'l': mn.labels = 1; break;
        case 'n': case 's': break;
        case 'L': source = mn_tag ("LABEL", g.optarg); break;
        case 'U': source = mn_tag ("UUID", g.optarg); break;
        case 'm':
            snprintf (mode, sizeof mode, "X-mount.mkdir%s%.40s", g.optarg ? "=" : "", g.optarg ? g.optarg : "");
            mn_join (&mn.options, mode);
            break;
        case 'o':
            /* Blanks after a comma are a usual slip. */
            mn_join (&mn.options, *g.optarg == '=' ? g.optarg + 1 : g.optarg);
            break;
        case 'O': mn.wanted = g.optarg; break;
        case 'r': mn_join (&mn.options, "ro"); break;
        case 'w': mn_join (&mn.options, "rw"); break;
        case 't': mn.types = g.optarg; break;
        case 'T': mn.fstab = g.optarg; mn.own_fstab = 1; break;
        case 'N': space = g.optarg; break;
        case 'v': mn.verbose = 1; break;
        case ML_SOURCE: source = g.optarg; break;
        case ML_TARGET: target = g.optarg; break;
        case ML_PREFIX: mn.prefix = g.optarg; break;
        case ML_ONCE: mn.once = 1; break;
        case ML_FROM: break;
        case ML_FORCE: mn.force_fstab = 1; break;
        case ML_MODE:
            mn.from_fstab = -1;
            for (int i = 0; i < 4; i++)
                if (!strcmp (g.optarg, modes[i]))
                    mn.from_fstab = i;
            if (mn.from_fstab < 0) {
                builtin_error ("unsupported option to --options-mode: %s", g.optarg);
                return MN_USAGE;
            }
            break;
        case ML_MAP: case ML_MAP + 1000:
            builtin_error ("ID-mapped mounts are not supported");
            return MN_USAGE;
        case 'V':
            puts ("mount from util-linux 2.41 (bash-os)");
            return 0;
        case 'h':
            if (!bos_gnu_help ("mount"))
                builtin_help ();
            return 0;
        }
    }
    if (space && mn_enter (space))
        return MN_SYSTEM;
    int n = g.noperands;
    char **name = g.operands;
    if (!n && !source && !target && !mn.all) {
        if (mn.options || shares) {
            builtin_error ("bad usage");
            bos_try_help (mn_prog);
            return MN_USAGE;
        }
        return mn_list ();
    }
    if (mn.all) {
        if (n || source || target) {
            builtin_error ("bad usage");
            bos_try_help (mn_prog);
            return MN_USAGE;
        }
        return mn_all ();
    }
    if (n + (source != NULL) + (target != NULL) > 2) {
        builtin_error ("bad usage");
        bos_try_help (mn_prog);
        return MN_USAGE;
    }
    if (op && (source || mn.types)) {
        builtin_error ("bad usage");
        bos_try_help (mn_prog);
        return MN_USAGE;
    }
    if (op && n + (target != NULL) == 1 && kr_tag (target ? target : name[0]) < 0) {
        /* --bind and the others need two names; fstab is not searched. */
        const char *real = mn_real (target ? target : name[0]);
        struct mt_table t = { 0 };
        int rc = mn.own_fstab ? mn_read_fstab (&t) : 0;
        mt_free (&t);
        if (rc)
            return rc;
        if (!mn.fake) {
            builtin_error ("%s: mount failed: %s.", real, strerror (EINVAL));
            return MN_USAGE;
        }
        if (mn.verbose)
            printf ("mount: (null) bound on %s.\n", real);
        return 0;
    }
    if (n == 2) {
        source = name[0];
        target = name[1];
    } else if (n == 1 && source)
        target = name[0];
    else if (n == 1 && target)
        source = name[0];
    else if (n == 1 && shares && !op) {
        mn_join (&mn.options, shared);
        return mn_one (NULL, name[0], NULL, mn.options);
    } else if (n == 1) {
        mn_join (&mn.options, shared);
        return mn_from_table (name[0], name[0]);
    }
    mn_join (&mn.options, shared);
    if (!source || !target || mn.force_fstab)
        return mn_from_table (source, target);
    if (mn.once) {
        struct mt_table now = { 0 };
        mt_read (&now, "/proc/self/mountinfo", NULL);
        if (mn_mounted (&now, source, target)) {
            builtin_error ("%s: %s already mounted on %s.", target, source, target);
            return MN_FAILED;
        }
        mt_free (&now);
    }
    return mn_one (mt_has_option (mn.options, "remount", 7) ? NULL : source, target, mn.types, mn.options);
}

static void
mn_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    _exit (bos_finish_output (mn_command ()));
}

int
mount_builtin (WORD_LIST *list)
{
    mn_prog = bos_shim_prog_name ("mount");
    mn_words = list;
    return bos_run_apart_output (list, mn_main);
}

char *mount_doc[] = {
    "Attach a file system to a directory, or list what is mounted.",
    "",
    "Without operands all mounts are listed. With only a source or a directory",
    "the rest comes from /etc/fstab.",
    "",
    "Options:",
    "  -a, --all              mount everything in fstab that is not marked noauto",
    "  -c, --no-canonicalize  use the names as they are given",
    "  -f, --fake             do everything but the mount itself",
    "  -F, --fork             with -a: mount all at the same time",
    "  -i, --internal-only    do not run /sbin/mount.TYPE",
    "  -l, --show-labels      add the labels to the list",
    "  -L, --label LABEL      the file system with this label",
    "  -m, --mkdir[=MODE]     make the directory when it is missing",
    "  -n, --no-mtab          accepted; there is no mtab to write",
    "  -N, --namespace NS     work in the mount namespace of a process or file",
    "  -o, --options LIST     mount options, with commas between them",
    "  -O, --test-opts LIST   with -a: only entries with these options",
    "      --options-mode M   what to do with the options in fstab: ignore,",
    "                         append, prepend or replace",
    "      --options-source-force  read fstab also when both names are given",
    "      --onlyonce         refuse when it is mounted there already",
    "  -r, --read-only        as -o ro",
    "      --source SOURCE, --target DIRECTORY  say which name is which",
    "      --target-prefix PATH  put this before every directory",
    "  -t, --types LIST       the type, or the types to list or to use with -a",
    "  -T, --fstab FILE       read this file in place of /etc/fstab",
    "  -U, --uuid UUID        the file system with this UUID",
    "  -v, --verbose          say what was done",
    "  -w, --rw, --read-write  as -o rw",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Operations:",
    "  -B, --bind             show a directory at a second place",
    "  -M, --move             move a mount to another place",
    "  -R, --rbind            as --bind, with all mounts below it",
    "  --make-shared, --make-slave, --make-private, --make-unbindable",
    "                         how changes spread to and from a mount; with an r",
    "                         (--make-rshared) also for all below it",
    "",
    "Exit Status:",
    "0 for success, 1 for wrong use, 2 for a system error, 32 when a mount failed",
    "and 64 when some of several failed.",
    (char *) NULL
};

struct builtin mount_struct = {
    "mount", mount_builtin, BUILTIN_ENABLED, mount_doc,
    "mount [OPTION]... [SOURCE] [DIRECTORY]", 0
};
