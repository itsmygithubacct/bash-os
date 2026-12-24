/* SPDX-License-Identifier: MIT */
/* findmnt: list and find mounted file systems and the entries of fstab.
   Written for bash-os from the manual page, proc(5), fstab(5) and the observed
   behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <poll.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <blkid/blkid.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "text-table.h"
#include "table-filter.h"
#include "exported-env.h"
#include "utility-signal.h"

/* ---- columns ---- */

enum {
    FC_ACTION, FC_AVAIL, FC_FREQ, FC_FSROOT, FC_FSTYPE, FC_FSOPTS, FC_ID, FC_IAVAIL, FC_ITOTAL,
    FC_IUSED, FC_IPERCENT, FC_LABEL, FC_DEVICE, FC_OLD_OPTS, FC_OLD_TARGET, FC_OPTIONS,
    FC_FIELDS, FC_PARENT, FC_PARTLABEL, FC_PARTUUID, FC_PASSNO, FC_PROPAGATION, FC_SIZE,
    FC_SOURCE, FC_SOURCES, FC_TARGET, FC_TID, FC_UNIQUE, FC_USED, FC_PERCENT, FC_UUID,
    FC_VFSOPTS, FC_COUNT
};
/* TT_NUMBER with a type of its own: a number only with --bytes */
#define FC_AMOUNT 0x100

static const struct { const char *name; int hint; unsigned flags; const char *about; }
fm_columns[FC_COUNT] = {
    [FC_ACTION] = { "ACTION", 10, TT_FULL, "what happened, for --poll" },
    [FC_AVAIL] = { "AVAIL", 5, TT_RIGHT | FC_AMOUNT, "space that users can still fill" },
    [FC_FREQ] = { "FREQ", 1, TT_RIGHT | TT_NUMBER, "days between two dumps, from fstab" },
    [FC_FSROOT] = { "FSROOT", 0, TT_NOEXT, "the part of the file system that is mounted" },
    [FC_FSTYPE] = { "FSTYPE", 0, TT_TRUNC, "type of the file system" },
    [FC_FSOPTS] = { "FS-OPTIONS", 0, TT_TRUNC, "options of the file system itself" },
    [FC_ID] = { "ID", 2, TT_RIGHT | TT_NUMBER, "number of the mount" },
    [FC_IAVAIL] = { "INO.AVAIL", 5, TT_RIGHT, "inodes that are free" },
    [FC_ITOTAL] = { "INO.TOTAL", 5, TT_RIGHT, "all inodes" },
    [FC_IUSED] = { "INO.USED", 5, TT_RIGHT, "inodes in use" },
    [FC_IPERCENT] = { "INO.USE%", 0, TT_RIGHT, "inodes in use, in percent" },
    [FC_LABEL] = { "LABEL", 0, 0, "label of the file system" },
    [FC_DEVICE] = { "MAJ:MIN", 6, 0, "device number" },
    [FC_OLD_OPTS] = { "OLD-OPTIONS", 0, TT_TRUNC, "options before the change, for --poll" },
    [FC_OLD_TARGET] = { "OLD-TARGET", 0, 0, "place before the change, for --poll" },
    [FC_OPTIONS] = { "OPTIONS", 0, TT_TRUNC, "all options" },
    [FC_FIELDS] = { "OPT-FIELDS", 0, TT_TRUNC, "optional fields of the kernel's table" },
    [FC_PARENT] = { "PARENT", 2, TT_RIGHT | TT_NUMBER, "number of the mount below" },
    [FC_PARTLABEL] = { "PARTLABEL", 0, 0, "name of the partition" },
    [FC_PARTUUID] = { "PARTUUID", 36, 0, "UUID of the partition" },
    [FC_PASSNO] = { "PASSNO", 1, TT_RIGHT | TT_NUMBER, "turn for fsck at boot, from fstab" },
    [FC_PROPAGATION] = { "PROPAGATION", 0, 0, "how mounts below spread" },
    [FC_SIZE] = { "SIZE", 5, TT_RIGHT | FC_AMOUNT, "size of the file system" },
    [FC_SOURCE] = { "SOURCE", 0, TT_NOEXT, "device or other source" },
    [FC_SOURCES] = { "SOURCES", 0, TT_LINES, "every device it could come from" },
    [FC_TARGET] = { "TARGET", 0, TT_TREE | TT_NOEXT, "where it is mounted" },
    [FC_TID] = { "TID", 4, TT_RIGHT | TT_NUMBER, "the task whose table this is" },
    [FC_UNIQUE] = { "UNIQ-ID", 4, TT_RIGHT | TT_NUMBER, "number of the mount that is never used again" },
    [FC_USED] = { "USED", 5, TT_RIGHT | FC_AMOUNT, "space in use" },
    [FC_PERCENT] = { "USE%", 0, TT_RIGHT, "space in use, in percent" },
    [FC_UUID] = { "UUID", 36, 0, "UUID of the file system" },
    [FC_VFSOPTS] = { "VFS-OPTIONS", 0, TT_TRUNC, "options that hold for every file system" }
};

/* ---- state of a run ---- */

struct fm_fs {
    char *source, *target, *type, *options, *vfs, *own, *root, *fields;
    char *part[4];              /* label, UUID, partition label and UUID */
    char *old_target, *old_options;
    const char *action;
    int id, parent, freq, passno;
    unsigned major, minor;
    uint64_t unique;
    char kernel, sized, tagged, hidden, done, bare;     /* bare: no optional fields */
    struct statvfs space;
};

struct fm_table { struct fm_fs *fs; int count, room, wrong; };

enum { FM_KERNEL, FM_MTAB, FM_FSTAB };

static struct {
    const char *prog;
    struct fm_table table;
    int from, task;
    int column[TT_COLUMNS], columns;
    int all, df, invert, first, unique, shadowed, real, pseudo, backward, submounts;
    int raw_paths, real_paths, evaluate, no_root, bytes, every_vfs, listmount;
    long long id;
    uint64_t unique_id;
    const char *source, *target, *types, *options;
    int target_any;             /* --target: also a path below */
    char *real_source, *real_target;
    struct tf filter;
    int filtered, filter_error;
    char *spare;                /* text of the last fm_text */
} fm;

static char *
fm_format (const char *format, ...)
{
    va_list ap;
    char *s = NULL;
    va_start (ap, format);
    if (vasprintf (&s, format, ap) < 0)
        s = NULL;
    va_end (ap);
    return s;
}

static char *
fm_copy (const char *s)
{
    return s ? strdup (s) : NULL;
}

static void
fm_free_fs (struct fm_fs *f)
{
    char *all[] = { f->source, f->target, f->type, f->options, f->vfs, f->own, f->root, f->fields,
                    f->part[0], f->part[1], f->part[2], f->part[3], f->old_target, f->old_options };
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        free (all[i]);
}

static void
fm_free_table (struct fm_table *t)
{
    for (int i = 0; i < t->count; i++)
        fm_free_fs (&t->fs[i]);
    free (t->fs);
    memset (t, 0, sizeof *t);
}

/* ---- options ---- */

/* The option at *AT, without its value in *NAME; *AT goes to the next. A
   comma between quotes belongs to the value. */
static int
fm_option (const char **at, const char **start, size_t *name, size_t *len)
{
    const char *s = *at;
    int quoted = 0;
    while (*s == ',')
        s++;
    if (!*s)
        return 0;
    *start = s;
    *name = 0;
    for (; *s && (quoted || *s != ','); s++) {
        if (*s == '"')
            quoted = !quoted;
        else if (*s == '=' && !*name)
            *name = (size_t) (s - *start);
    }
    *len = (size_t) (s - *start);
    if (!*name)
        *name = *len;
    *at = s;
    return 1;
}

static int
fm_word_in (const char *const *list, const char *s, size_t n)
{
    for (; *list; list++)
        if (strlen (*list) == n && !strncmp (*list, s, n))
            return 1;
    return 0;
}

/* Which part of the system an option of fstab is for. */
enum { FM_VFS = 1, FM_OWN, FM_USER };

static int
fm_option_kind (const char *s, size_t name, size_t len)
{
    static const char *const vfs[] = {
        "ro", "rw", "exec", "noexec", "suid", "nosuid", "dev", "nodev", "sync", "async", "dirsync",
        "remount", "bind", "rbind", "noatime", "atime", "iversion", "noiversion", "diratime",
        "nodiratime", "relatime", "norelatime", "strictatime", "nostrictatime", "lazytime",
        "nolazytime", "symfollow", "nosymfollow", "mand", "nomand", "loud", "silent", "private",
        "rprivate", "slave", "rslave", "shared", "rshared", "unbindable", "runbindable", "move", NULL
    };
    static const char *const user[] = {
        "defaults", "auto", "noauto", "user", "nouser", "users", "nousers", "owner", "noowner",
        "group", "nogroup", "_netdev", "comment", "loop", "offset", "sizelimit", "encryption",
        "nofail", "uhelper", "helper", "verity.hashdevice", "verity.roothash", "verity.hashoffset",
        "verity.fecdevice", "verity.fecoffset", "verity.fecroots", "verity.roothashfile",
        "verity.roothashsig", "verity.oncorruption", NULL
    };
    if (name == len && fm_word_in (vfs, s, len))
        return FM_VFS;
    if (fm_word_in (user, s, name) || !strncmp (s, "x-", 2) || !strncmp (s, "X-", 2))
        return FM_USER;
    return FM_OWN;
}

/* The options in LIST of KIND. */
static char *
fm_some_options (const char *list, int kind)
{
    struct tt_text out = { 0 };
    const char *at = list ? list : "", *s;
    size_t name, len;
    while (fm_option (&at, &s, &name, &len))
        if (fm_option_kind (s, name, len) == kind) {
            if (out.n)
                tt_put (&out, ",", 1);
            tt_put (&out, s, len);
        }
    return out.s;
}

/* All options of a mount. The access comes first: "ro" when one of the
   kernel's two lists begins with it. */
static char *
fm_all_options (const char *vfs, const char *own)
{
    const char *const list[] = { vfs ? vfs : "", own ? own : "" };
    const char *drop[2] = { NULL, NULL }, *at, *s;
    struct tt_text out = { 0 };
    size_t name, len;
    int ro = 0;
    if (!strcmp (list[0], list[1]))
        return strdup (list[0]);
    for (int i = 0; i < 2; i++) {
        /* one word of each list goes: its "rw", or else its "ro" */
        for (at = list[i]; !drop[i] && fm_option (&at, &s, &name, &len);)
            if (len == 2 && !strncmp (s, "rw", 2))
                drop[i] = s;
        for (at = list[i]; !drop[i] && fm_option (&at, &s, &name, &len);)
            if (len == 2 && !strncmp (s, "ro", 2))
                drop[i] = s, ro = 1;
    }
    tt_put (&out, ro ? "ro" : "rw", 2);
    for (int i = 0; i < 2; i++)
        for (at = list[i]; fm_option (&at, &s, &name, &len);)
            if (s != drop[i]) {
                tt_put (&out, ",", 1);
                tt_put (&out, s, len);
            }
    return out.s;
}

/* Every option of the kind that holds for all file systems, set or not. BIT is
   the one of mount(2); an option without its opposite is only named when one
   of its bits is set. "user" and the like mean others. */
static char *
fm_vfs_state (const char *list)
{
    enum { REC = 1 << 14, UNBINDABLE = 1 << 17, PRIVATE = 1 << 18, SLAVE = 1 << 19, SHARED = 1 << 20 };
    static const struct { const char *off, *on; unsigned bit; } state[] = {
        { "rw", "ro", 1 }, { "exec", "noexec", 8 }, { "suid", "nosuid", 2 }, { "dev", "nodev", 4 },
        { "async", "sync", 16 }, { NULL, "dirsync", 128 }, { NULL, "remount", 32 },
        { NULL, "bind", 4096 }, { NULL, "rbind", 4096 | REC }, { "loud", "silent", 1 << 15 },
        { "nomand", "mand", 64 }, { "atime", "noatime", 1024 }, { "noiversion", "iversion", 1 << 23 },
        { "diratime", "nodiratime", 2048 }, { "norelatime", "relatime", 1 << 21 },
        { "nostrictatime", "strictatime", 1 << 24 }, { "nolazytime", "lazytime", 1 << 25 },
        { NULL, "unbindable", UNBINDABLE }, { NULL, "runbindable", UNBINDABLE | REC },
        { NULL, "private", PRIVATE }, { NULL, "rprivate", PRIVATE | REC }, { NULL, "slave", SLAVE },
        { NULL, "rslave", SLAVE | REC }, { NULL, "shared", SHARED }, { NULL, "rshared", SHARED | REC },
        { "symfollow", "nosymfollow", 256 }, { NULL, "move", 8192 }
    }, also[] = {
        { NULL, "user", 2 | 4 | 8 }, { NULL, "users", 2 | 4 | 8 }, { NULL, "owner", 2 | 4 },
        { NULL, "group", 2 | 4 }
    };
    struct tt_text out = { 0 };
    const char *at = list, *s;
    size_t name, len;
    unsigned set = 0;
    while (fm_option (&at, &s, &name, &len)) {
        for (size_t i = 0; i < sizeof state / sizeof *state; i++)
            if (len == strlen (state[i].on) && !strncmp (s, state[i].on, len))
                set |= state[i].bit;
            else if (state[i].off && len == strlen (state[i].off) && !strncmp (s, state[i].off, len))
                set &= ~state[i].bit;
        for (size_t i = 0; i < sizeof also / sizeof *also; i++)
            if (len == strlen (also[i].on) && !strncmp (s, also[i].on, len))
                set |= also[i].bit;
    }
    for (size_t i = 0; i < sizeof state / sizeof *state; i++) {
        const char *word = set & state[i].bit ? state[i].on : state[i].off;
        if (!word)
            continue;
        if (out.n)
            tt_put (&out, ",", 1);
        tt_put (&out, word, strlen (word));
    }
    return out.s;
}

/* Has LIST what PATTERN asks for: each option, with its value if one is
   given; noNAME: NAME must not be there; +NAME: just this name. */
static int
fm_options_match (const char *list, const char *pattern)
{
    const char *at = pattern, *p, *s;
    size_t pn, pl, name, len;
    while (fm_option (&at, &p, &pn, &pl)) {
        int no = 0, found = 0;
        if (*p == '+')
            p++, pn--, pl--;
        else if (pl > 2 && !strncmp (p, "no", 2))
            p += 2, pn -= 2, pl -= 2, no = 1;
        const char *in = list ? list : "";
        while (!found && fm_option (&in, &s, &name, &len))
            found = name == pn && !strncmp (s, p, pn)
                    && (pl == pn || (len == pl && !strncmp (s, p, pl)));
        if (found == no)
            return 0;
    }
    return 1;
}

/* Is TYPE in the LIST; a list that begins with "no" names what is not wanted. */
static int
fm_type_match (const char *type, const char *list)
{
    int no = !strncmp (list, "no", 2);
    if (no)
        list += 2;
    if (!type)
        return no;
    for (;;) {
        size_t n = strcspn (list, ",");
        int own = n > 2 && !strncmp (list, "no", 2) && strncmp (type, list, n);
        const char *s = own ? list + 2 : list;
        size_t k = own ? n - 2 : n;
        if (strlen (type) == k && !strncmp (type, s, k))
            return !(no || own);
        if (!list[n])
            return no;
        list += n + 1;
    }
}

/* File systems without a device or server behind them. */
static int
fm_is_pseudo (const char *type)
{
    static const char *const names[] = {
        "anon_inodefs", "apparmorfs", "autofs", "bdev", "binfmt_misc", "bpf", "cgroup", "cgroup2",
        "configfs", "cpuset", "debugfs", "devfs", "devpts", "devtmpfs", "dlmfs", "dmabuf", "drm",
        "efivarfs", "fuse", "fuse.archivemount", "fuse.avfsd", "fuse.dumpfs", "fuse.encfs",
        "fuse.gvfs-fuse-daemon", "fuse.gvfsd-fuse", "fuse.lxcfs", "fuse.portal", "fuse.rofiles-fuse",
        "fuse.vmware-vmblock", "fuse.xwmfs", "fusectl", "hugetlbfs", "ipathfs", "mqueue", "nfsd",
        "none", "nsfs", "overlay", "pidfs", "pipefs", "proc", "pstore", "ramfs", "resctrl", "rootfs",
        "rpc_pipefs", "securityfs", "selinuxfs", "smackfs", "sockfs", "spufs", "sysfs", "tmpfs",
        "tracefs", "vboxsf", "virtiofs", NULL
    };
    return type && fm_word_in (names, type, strlen (type));
}

static int
fm_is_net (const char *type)
{
    static const char *const names[] = {
        "cifs", "smb3", "smbfs", "nfs", "nfs3", "nfs4", "afs", "ncpfs", "glusterfs", "fuse.curlftpfs",
        "fuse.sshfs", "9p", "ceph", "acfs", NULL
    };
    return type && fm_word_in (names, type, strlen (type));
}

/* ---- reading the tables ---- */

/* The next word of *AT; with PLAIN \ooo becomes the character. NULL at the
   end; the caller frees it. */
static char *
fm_word (char **at, int plain)
{
    char *s = *at + strspn (*at, " \t"), *out, *to;
    size_t n = strcspn (s, " \t\n");
    *at = s + n;
    if (!n || !(out = strndup (s, n)))
        return NULL;
    if (plain) {
        to = out;
        for (char *p = out; *p; p++)
            if (*p == '\\' && p[1] >= '0' && p[1] <= '3' && p[2] >= '0' && p[2] <= '7'
                && p[3] >= '0' && p[3] <= '7') {
                *to++ = (char) ((p[1] - '0') << 6 | (p[2] - '0') << 3 | (p[3] - '0'));
                p += 3;
            } else
                *to++ = *p;
        *to = 0;
    }
    return out;
}

static int
fm_number (char **at, int *n)
{
    char *end, *s = *at + strspn (*at, " \t");
    if (!isdigit ((unsigned char) *s))
        return 0;
    long v = strtol (s, &end, 10);
    *at = end;
    *n = v > INT_MAX ? INT_MAX : (int) v;
    return *end == 0 || strchr (" \t\n:", *end) != NULL;
}

static int
fm_read_mount (char *line, struct fm_fs *f)
{
    int major_no, minor_no;
    f->kernel = 1;
    if (!fm_number (&line, &f->id) || !fm_number (&line, &f->parent)
        || !fm_number (&line, &major_no) || *line++ != ':' || !fm_number (&line, &minor_no))
        return 0;
    f->major = (unsigned) major_no;
    f->minor = (unsigned) minor_no;
    f->root = fm_word (&line, 1);
    f->target = fm_word (&line, 1);
    f->vfs = fm_word (&line, 1);
    if (!f->root || !f->target || !f->vfs)
        return 0;
    char *end = strstr (line, " - ");
    if (!end)
        return 0;
    char *s = line + strspn (line, " ");
    if (s < end)
        f->fields = strndup (s, (size_t) (end - s));
    line = end + 3;
    if (!(f->type = fm_word (&line, 1)))
        return 0;
    /* an empty source is two blanks */
    if (line[0] == ' ' && line[1] == ' ') {
        f->source = strdup ("");
        line++;
    } else
        f->source = fm_word (&line, 1);
    f->own = fm_word (&line, 1);
    if (!f->source)
        return 0;
    size_t n = strlen (f->target);
    static const char gone[] = " (deleted)";
    if (n > sizeof gone && !strcmp (f->target + n - (sizeof gone - 1), gone))
        f->target[n - (sizeof gone - 1)] = 0;
    if (!strcmp (f->source, "/dev/root")) {
        char name[64], link[PATH_MAX], *base;
        struct stat st;
        snprintf (name, sizeof name, "/sys/dev/block/%u:%u", f->major, f->minor);
        ssize_t k = readlink (name, link, sizeof link - 1);
        if (k <= 0 && stat ("/", &st) == 0) {
            snprintf (name, sizeof name, "/sys/dev/block/%u:%u", major (st.st_dev), minor (st.st_dev));
            k = readlink (name, link, sizeof link - 1);
        }
        if (k > 0) {
            link[k] = 0;
            base = strrchr (link, '/');
            free (f->source);
            f->source = fm_format ("/dev/%s", base ? base + 1 : link);
        }
    }
    f->options = fm_all_options (f->vfs, f->own);
    return 1;
}

static int
fm_read_fstab (char *line, struct fm_fs *f)
{
    f->source = fm_word (&line, 1);
    f->target = fm_word (&line, 1);
    f->type = fm_word (&line, 1);
    f->options = fm_word (&line, 1);
    if (!f->source || !f->target || !f->type)
        return 0;
    line += strspn (line, " \t");
    if (*line && *line != '\n') {
        if (!fm_number (&line, &f->freq))
            return 0;
        line += strspn (line, " \t");
        if (*line && *line != '\n' && !fm_number (&line, &f->passno))
            return 0;
    }
    f->vfs = fm_some_options (f->options, FM_VFS);
    f->own = fm_some_options (f->options, FM_OWN);
    return 1;
}

static struct fm_fs *
fm_more (struct fm_table *t)
{
    if (t->count == t->room) {
        int room = t->room ? t->room * 2 : 64;
        struct fm_fs *more = realloc (t->fs, (size_t) room * sizeof *more);
        if (!more)
            return NULL;
        t->fs = more;
        t->room = room;
    }
    memset (&t->fs[t->count], 0, sizeof *t->fs);
    return &t->fs[t->count];
}

/* Add the entries of file NAME to T. KIND is FM_FSTAB, or FM_KERNEL when the
   first line tells what it is. */
static int
fm_read (struct fm_table *t, const char *name, int kind)
{
    FILE *in = fopen (name, "re");
    char *line = NULL;
    size_t room = 0;
    int number = 0, mounts = -1;
    struct stat st;
    if (!in || (fstat (fileno (in), &st) == 0 && S_ISDIR (st.st_mode) && (errno = EISDIR))) {
        builtin_error ("can't read %s: %s", name, strerror (errno));
        if (in)
            fclose (in);
        return -1;
    }
    while (getline (&line, &room, in) > 0) {
        char *s = line + strspn (line, " \t");
        number++;
        if (!*s || *s == '\n' || *s == '#')
            continue;
        if (mounts < 0) {
            int a, b;
            char *p = s;
            mounts = kind != FM_FSTAB && fm_number (&p, &a) && fm_number (&p, &b);
        }
        struct fm_fs *f = fm_more (t);
        if (!f)
            break;
        if (mounts ? fm_read_mount (s, f) : fm_read_fstab (s, f))
            t->count++;
        else {
            builtin_error ("%s: parse error at line %d -- ignored", name, number);
            fm_free_fs (f);
            t->wrong++;
        }
    }
    free (line);
    fclose (in);
    return 0;
}

/* What mount(8) wrote down of the options that the kernel does not know. */
static void
fm_read_user_options (struct fm_table *t)
{
    FILE *in = fopen ("/run/mount/utab", "re");
    char *line = NULL;
    size_t room = 0;
    while (in && getline (&line, &room, in) > 0) {
        static const char *const keys[] = { "SRC", "TARGET", "ROOT", "OPTS", "ID" };
        char *value[5] = { NULL }, *at = line, *word;
        while ((word = fm_word (&at, 1))) {
            for (int k = 0; k < 5; k++) {
                size_t n = strlen (keys[k]);
                if (!strncmp (word, keys[k], n) && word[n] == '=' && !value[k])
                    value[k] = strdup (word + n + 1);
            }
            free (word);
        }
        for (int i = t->count - 1; value[3] && value[1] && i >= 0; i--) {
            struct fm_fs *f = &t->fs[i];
            if (strcmp (f->target, value[1]) || (value[0] && strcmp (f->source, value[0]))
                || (value[2] && f->root && strcmp (f->root, value[2]))
                || (value[4] && atoi (value[4]) != f->id))
                continue;
            char *more = fm_format ("%s,%s", f->options ? f->options : "", value[3]);
            free (f->options);
            f->options = more;
            break;
        }
        for (int k = 0; k < 5; k++)
            free (value[k]);
    }
    free (line);
    if (in)
        fclose (in);
}

#ifndef SYS_statmount
#  define SYS_statmount 457
#  define SYS_listmount 458
#endif

/* NAME as a pattern for itself. */
static const char *
fm_plus (const char *name)
{
    static char s[32];
    snprintf (s, sizeof s, "+%s", name);
    return s;
}

/* With this call the way access times are kept is always named, and last. */
static void
fm_unique_mount (struct fm_fs *f, uint64_t unique)
{
    static const char *const order[] = {
        "ro", "rw", "nosuid", "nodev", "noexec", "nodiratime", "nosymfollow", "noatime", "relatime", NULL
    };
    struct tt_text out = { 0 };
    int time = 0;
    for (int i = 0; order[i]; i++)
        if (fm_options_match (f->vfs, order[i][0] == 'n' ? fm_plus (order[i]) : order[i])) {
            if (out.n)
                tt_put (&out, ",", 1);
            tt_put (&out, order[i], strlen (order[i]));
            time |= i >= 7;
        }
    if (!time)
        tt_put (&out, ",strictatime", 12);
    f->unique = unique;
    if (out.s) {
        free (f->vfs);
        free (f->options);
        f->vfs = out.s;
        f->options = fm_all_options (f->vfs, f->own);
    }
}

/* The numbers that are never used again, from the calls of Linux 6.8. */
static int
fm_read_unique (struct fm_table *t)
{
    struct { uint32_t size, spare; uint64_t mount, param, space; } ask = { 24, 0, UINT64_MAX, 0, 0 };
    uint64_t ids[256];
    int found = 0;
    for (;;) {
        long n = syscall (SYS_listmount, &ask, ids, sizeof ids / sizeof *ids, 0);
        if (n < 0)
            return found ? 0 : -1;
        for (long i = 0; i < n; i++) {
            static union { uint64_t align[1024]; unsigned char b[8192]; } buf;
            struct { uint32_t size, spare; uint64_t mount, param; } one = { 24, 0, ids[i], 0x202 };
            uint32_t old;
            uint64_t known;
            if (syscall (SYS_statmount, &one, &buf, sizeof buf, 0) < 0)
                continue;
            /* after the header (8), the mask (8), the device (4+4), the magic
               number and flags (8+4), the type (4) and both long numbers (16) */
            memcpy (&old, buf.b + 56, sizeof old);
            memcpy (&known, buf.b + 8, sizeof known);
            for (int k = 0; k < t->count; k++) {
                struct fm_fs *f = &t->fs[k];
                if (f->id != (int) old)
                    continue;
                fm_unique_mount (f, ids[i]);
                found = 1;
                f->bare = 1;
                if (!(known & 0x200)) {
                    /* only Linux 6.13 and later tell the source this way */
                    free (f->source);
                    f->source = NULL;
                }
            }
        }
        if (n < (long) (sizeof ids / sizeof *ids))
            return 0;
        ask.param = ids[n - 1];
    }
}

/* ---- names of devices ---- */

static const char *const fm_tags[] = { "LABEL", "UUID", "PARTLABEL", "PARTUUID" };

/* Which tag begins S; its value, without quotes, goes to *VALUE for the caller
   to free. */
static int
fm_tag (const char *s, char **value)
{
    for (int i = 0; s && i < 4; i++) {
        size_t n = strlen (fm_tags[i]);
        if (strncmp (s, fm_tags[i], n) || s[n] != '=')
            continue;
        s += n + 1;
        n = strlen (s);
        if (n > 1 && (*s == '"' || *s == '\'') && s[n - 1] == *s)
            *value = strndup (s + 1, n - 2);
        else
            *value = strdup (s);
        return *value ? i : -1;
    }
    return -1;
}

/* The device that NAME=VALUE means; the caller frees it. */
static char *
fm_tag_device (int tag, const char *value)
{
    static const char *const folder[] = { "by-label", "by-uuid", "by-partlabel", "by-partuuid" };
    struct tt_text path = { 0 };
    char *real = NULL;
    tt_put (&path, "/dev/disk/", 10);
    tt_put (&path, folder[tag], strlen (folder[tag]));
    tt_put (&path, "/", 1);
    for (const char *s = value; *s; s++)
        if (isalnum ((unsigned char) *s) || strchr ("#+-.:=@_", *s) || (*s & 0x80))
            tt_put (&path, s, 1);
        else
            tt_hex (&path, (unsigned char) *s);
    if (path.s && *value)
        real = realpath (path.s, NULL);
    free (path.s);
    return real;
}

/* The device behind the source of F, or NULL; the caller frees it. */
static char *
fm_device (const struct fm_fs *f)
{
    char *value = NULL, *out = NULL;
    int tag = fm_tag (f->source, &value);
    if (tag >= 0)
        out = fm_tag_device (tag, value);
    else if (f->source && *f->source == '/')
        out = realpath (f->source, NULL);
    free (value);
    return out;
}

/* Labels and UUIDs of F from what udev knows of its device. */
static void
fm_read_tags (struct fm_fs *f)
{
    static const char *const keys[] = {
        "ID_FS_LABEL_ENC=", "ID_FS_UUID_ENC=", "ID_PART_ENTRY_NAME=", "ID_PART_ENTRY_UUID="
    };
    struct stat st;
    char *device, *value = NULL, *line = NULL, name[64];
    size_t room = 0;
    if (f->tagged)
        return;
    f->tagged = 1;
    int tag = fm_tag (f->source, &value);
    if (tag >= 0)
        f->part[tag] = value;
    if (!(device = fm_device (f)))
        return;
    int block = stat (device, &st) == 0 && S_ISBLK (st.st_mode);
    free (device);
    if (!block)
        return;
    snprintf (name, sizeof name, "/run/udev/data/b%u:%u", major (st.st_rdev), minor (st.st_rdev));
    FILE *in = fopen (name, "re");
    while (in && getline (&line, &room, in) > 0) {
        line[strcspn (line, "\n")] = 0;
        for (int i = 0; i < 4; i++) {
            size_t n = strlen (keys[i]);
            if (strncmp (line, "E:", 2) || strncmp (line + 2, keys[i], n) || f->part[i])
                continue;
            char *s = strdup (line + 2 + n), *to = s;
            for (char *p = s; p && *p; p++) {
                unsigned c;
                if (*p == '\\' && p[1] == 'x' && isxdigit ((unsigned char) p[2])
                    && isxdigit ((unsigned char) p[3]) && sscanf (p + 2, "%2x", &c) == 1) {
                    *to++ = (char) c;
                    p += 3;
                } else
                    *to++ = *p;
            }
            if (s)
                *to = 0;
            f->part[i] = s;
        }
    }
    free (line);
    if (in)
        fclose (in);
}

/* ---- values of the columns ---- */

/* N bytes in the largest unit that fits, with one digit after the point. */
static char *
fm_amount (uint64_t n)
{
    static const char unit[] = "BKMGTPE";
    int u = 0;
    if (fm.bytes)
        return fm_format ("%llu", (unsigned long long) n);
    while (u < 6 && n >> (10 * (u + 1)))
        u++;
    uint64_t whole = n >> (10 * u), rest = u ? n & ((UINT64_C (1) << (10 * u)) - 1) : 0, tenth = 0;
    if (rest) {
        /* in thousandths first, as the C library's rounding would differ */
        uint64_t part = u > 5 ? (rest >> 10) * 1000 >> (10 * (u - 1)) : rest * 1000 >> (10 * u);
        tenth = (part + 50) / 100;
        if (tenth == 10)
            whole++, tenth = 0;
    }
    if (!n)
        return strdup ("0");
    if (tenth) {
        const struct lconv *l = localeconv ();
        return fm_format ("%llu%s%llu%c", (unsigned long long) whole,
                          l && l->decimal_point && *l->decimal_point ? l->decimal_point : ".",
                          (unsigned long long) tenth, unit[u]);
    }
    return fm_format ("%llu%c", (unsigned long long) whole, unit[u]);
}

static char *
fm_percent (uint64_t used, uint64_t all)
{
    return all ? fm_format ("%.0f%%", (double) used / (double) all * 100) : strdup ("-");
}

static char *
fm_space (struct fm_fs *f, int column)
{
    if (!f->sized)
        f->sized = f->target && statvfs (f->target, &f->space) == 0 ? 1 : -1;
    if (f->sized < 0)
        return NULL;
    const struct statvfs *v = &f->space;
    uint64_t unit = v->f_frsize;
    switch (column) {
    case FC_SIZE: return fm_amount (v->f_blocks * unit);
    case FC_AVAIL: return fm_amount (v->f_bavail * unit);
    case FC_USED: return fm_amount ((v->f_blocks - v->f_bfree) * unit);
    case FC_PERCENT: return fm_percent (v->f_blocks - v->f_bfree, v->f_blocks);
    case FC_ITOTAL: return fm_format ("%llu", (unsigned long long) v->f_files);
    case FC_IAVAIL: return fm_format ("%llu", (unsigned long long) v->f_ffree);
    case FC_IUSED: return fm_format ("%llu", (unsigned long long) (v->f_files - v->f_ffree));
    }
    return fm_percent (v->f_files - v->f_ffree, v->f_files);
}

static char *
fm_source (const struct fm_fs *f)
{
    char *value = NULL, *s = NULL, *out;
    int tag = fm.evaluate ? fm_tag (f->source, &value) : -1;
    free (value);
    if (tag >= 0) {
        if (!(s = fm_device (f)))
            return NULL;
    } else if (fm.real_paths && f->source && *f->source == '/')
        s = realpath (f->source, NULL);
    if (!s)
        s = fm_copy (f->source);
    if (!s || !f->root || fm.no_root || !strcmp (f->root, "/"))
        return s;
    out = fm_format ("%s[%s]", s, f->root);
    free (s);
    return out;
}

static char *
fm_propagation (const struct fm_fs *f)
{
    int shared = 0, slave = 0, unbindable = 0;
    if (!f->kernel)
        return NULL;
    for (const char *s = f->fields ? f->fields : ""; *s; s += strspn (s, " ")) {
        shared |= !strncmp (s, "shared:", 7);
        slave |= !strncmp (s, "master:", 7);
        unbindable |= !strncmp (s, "unbindable", 10);
        s += strcspn (s, " ");
    }
    return fm_format ("%s%s%s", shared ? "shared" : "private", slave ? ",slave" : "",
                      unbindable ? ",unbindable" : "");
}

/* The text of COLUMN for F, or NULL; the caller frees it. ALIGNED: for the
   screen. */
static char *
fm_text (struct fm_fs *f, int column, int aligned)
{
    switch (column) {
    case FC_ACTION: return fm_copy (f->action);
    case FC_FREQ: return f->kernel ? NULL : fm_format ("%d", f->freq);
    case FC_PASSNO: return f->kernel ? NULL : fm_format ("%d", f->passno);
    case FC_FSROOT: return fm_copy (f->root);
    case FC_FSTYPE: return fm_copy (f->type);
    case FC_FSOPTS: return fm_copy (f->own);
    case FC_OPTIONS: return fm_copy (f->options);
    case FC_FIELDS: return f->bare ? NULL : fm_copy (f->fields);
    case FC_ID: return f->kernel ? fm_format ("%d", f->id) : NULL;
    case FC_PARENT: return f->kernel && f->parent ? fm_format ("%d", f->parent) : NULL;
    case FC_TID: return fm.task ? fm_format ("%d", fm.task) : NULL;
    case FC_UNIQUE:
        return f->unique ? fm_format ("%llu", (unsigned long long) f->unique) : NULL;
    case FC_DEVICE:
        return f->major || f->minor
               ? fm_format (aligned ? "%3u:%-3u" : "%u:%u", f->major, f->minor) : NULL;
    case FC_LABEL: fm_read_tags (f); return fm_copy (f->part[0]);
    case FC_UUID: fm_read_tags (f); return fm_copy (f->part[1]);
    case FC_PARTLABEL: fm_read_tags (f); return fm_copy (f->part[2]);
    case FC_PARTUUID: fm_read_tags (f); return fm_copy (f->part[3]);
    case FC_OLD_TARGET: return fm_copy (f->old_target);
    case FC_OLD_OPTS: return fm_copy (f->old_options);
    case FC_PROPAGATION: return fm_propagation (f);
    case FC_SOURCE: case FC_SOURCES: return fm_source (f);
    case FC_VFSOPTS: return fm.every_vfs && f->options ? fm_vfs_state (f->options) : fm_copy (f->vfs);
    case FC_TARGET: {
        char *real = fm.real_paths && f->target && *f->target == '/' ? realpath (f->target, NULL) : NULL;
        return real ? real : fm_copy (f->target);
    }
    }
    return fm_space (f, column);
}

static int
fm_column_named (const char *name, size_t n)
{
    for (int i = 0; i < FC_COUNT; i++)
        if (strlen (fm_columns[i].name) == n && !strncasecmp (fm_columns[i].name, name, n))
            return i;
    return -1;
}

static int
fm_filter_column (const char *name)
{
    int c = fm_column_named (name, strlen (name));
    if (c < 0)
        builtin_error ("unknown column: %s", name);
    return c;
}

static const char *
fm_filter_value (void *row, int column, int *is_number)
{
    *is_number = (fm_columns[column].flags & TT_NUMBER) != 0
                 || (fm.bytes && fm_columns[column].flags & FC_AMOUNT);
    char *s = fm_text (row, column, 0);
    /* two values are needed at the same time at most */
    static char *kept[8];
    static int at;
    at = (at + 1) % 8;
    free (kept[at]);
    kept[at] = s;
    return s;
}

/* ---- selection ---- */

/* The same path, however many slashes it has. */
static int
fm_same_path (const char *a, const char *b)
{
    while (*a && *b) {
        if (*a == '/' && *b == '/') {
            a += strspn (a, "/");
            b += strspn (b, "/");
            continue;
        }
        if (*a != *b)
            break;
        a++, b++;
    }
    return !a[strspn (a, "/")] && !b[strspn (b, "/")];
}

static int
fm_target_match (const struct fm_fs *f)
{
    if (!f->target)
        return 0;
    if (!strcmp (f->target, fm.target) || (*fm.target && fm_same_path (f->target, fm.target))
        || (fm.real_target && fm_same_path (f->target, fm.real_target)))
        return 1;
    if (f->kernel || !fm.real_target || *f->target != '/')
        return 0;
    char *real = realpath (f->target, NULL);
    int same = real && !strcmp (real, fm.real_target);
    free (real);
    return same;
}

static int
fm_source_match (const struct fm_fs *f)
{
    unsigned a, b;
    int n = 0, same;
    if (!f->source || !*fm.source)
        return 0;
    if (!strcmp (f->source, fm.source) || (fm.real_source && !strcmp (f->source, fm.real_source)))
        return 1;
    if (sscanf (fm.source, "%u:%u%n", &a, &b, &n) == 2 && !fm.source[n])
        return f->kernel && f->major == a && f->minor == b;
    if (fm.raw_paths || !fm.real_source)
        return 0;
    char *real = fm_device (f);
    same = real && !strcmp (real, fm.real_source);
    free (real);
    return same;
}

/* Is another file system mounted right over F? */
static int
fm_covered (const struct fm_table *t, const struct fm_fs *f)
{
    if (f->kernel && f->target)
        for (int i = 0; i < t->count; i++)
            if (&t->fs[i] != f && t->fs[i].parent == f->id && fm_same_path (t->fs[i].target, f->target))
                return 1;
    return 0;
}

static int
fm_wanted (const struct fm_table *t, struct fm_fs *f)
{
    int yes = (fm.id < 0 || (f->kernel && f->id == fm.id))
              && (!fm.unique_id || f->unique == fm.unique_id)
              && (!fm.real || fm.df || !fm_is_pseudo (f->type)) && (!fm.pseudo || fm_is_pseudo (f->type))
              && (!fm.df || fm.all || !fm_is_pseudo (f->type) || !strcmp (f->type, "tmpfs")
                  || !strcmp (f->type, "devtmpfs"))
              && (!fm.types || fm_type_match (f->type, fm.types))
              && (!fm.options || fm_options_match (f->options, fm.options))
              && (!fm.shadowed || fm_covered (t, f))
              && (!fm.target || fm_target_match (f)) && (!fm.source || fm_source_match (f));
    if (yes == fm.invert || f->hidden)
        return 0;
    if (fm.filtered) {
        int r = tf_test (&fm.filter, f);
        if (r < 0 && !fm.filter_error) {
            builtin_error ("failed to apply filter: %s", errno ? strerror (errno) : "Success");
            fm.filter_error = 1;
        }
        return r > 0;
    }
    return 1;
}

/* Of entries for the same place only the last one stays. */
static void
fm_hide_doubles (struct fm_table *t)
{
    char **real = calloc ((size_t) t->count + 1, sizeof *real);
    if (!real)
        return;
    for (int i = 0; i < t->count; i++)
        if (!t->fs[i].kernel && *t->fs[i].target == '/')
            real[i] = realpath (t->fs[i].target, NULL);
    for (int i = 0; i < t->count; i++) {
        const char *a = real[i] ? real[i] : t->fs[i].target;
        for (int k = i + 1; k < t->count && !t->fs[i].hidden; k++)
            t->fs[i].hidden = fm_same_path (a, real[k] ? real[k] : t->fs[k].target);
        /* what is mounted on it moves to the mount below */
        for (int k = 0; k < t->count && t->fs[i].hidden && t->fs[i].kernel; k++)
            if (k != i && t->fs[k].parent == t->fs[i].id)
                t->fs[k].parent = t->fs[i].parent;
    }
    for (int i = 0; i < t->count; i++)
        free (real[i]);
    free (real);
}

/* The directory of T nearest to PATH that something is mounted on. */
static char *
fm_mount_of (const struct fm_table *t, const char *path)
{
    char *real = realpath (path, NULL);
    while (real) {
        for (int i = 0; i < t->count; i++)
            if (fm_same_path (t->fs[i].target, real))
                return real;
        char *slash = strrchr (real, '/');
        if (!slash || !real[1])
            break;
        slash[slash == real] = 0;
    }
    free (real);
    return NULL;
}

/* ---- output ---- */

static int
fm_add (struct tt *out, struct fm_fs *f, int parent)
{
    int r = tt_add (out, parent);
    for (int c = 0; r >= 0 && c < out->ncols; c++)
        out->row[r].cell[c] = fm_text (f, fm.column[c], out->mode == TT_TABLE);
    f->done = 1;
    return r;
}

/* F and what is mounted on it; ALL: whether selected or not. Stops, with 0,
   when it comes to a mount that is shown already. */
static int
fm_branch (struct tt *out, struct fm_table *t, struct fm_fs *f, int parent, int all, int depth)
{
    if (f->done || out->failed || fm.filter_error || (fm.first && !all && out->nrows))
        return 0;
    f->done = 1;
    if (all ? !f->hidden : fm_wanted (t, f)) {
        int r = fm_add (out, f, parent);
        if (r < 0)
            return 0;
        parent = r;
        all |= fm.submounts;
    }
    for (int last = -1; depth < 4096;) {
        /* the mounts on it in the order of their numbers */
        struct fm_fs *next = NULL;
        for (int i = 0; i < t->count; i++) {
            struct fm_fs *k = &t->fs[i];
            if (k->parent == f->id && k != f && k->id > last && (!next || k->id < next->id))
                next = k;
        }
        if (!next)
            break;
        last = next->id;
        if (!fm_branch (out, t, next, parent, all, depth + 1))
            return 0;
    }
    return 1;
}

static void
fm_tree (struct tt *out, struct fm_table *t)
{
    struct fm_fs *root = NULL;
    for (int i = 0; i < t->count; i++)
        if (!t->fs[i].hidden && (!root || t->fs[i].parent < root->parent))
            root = &t->fs[i];
    if (root && !fm.submounts)
        fm_branch (out, t, root, -1, 0, 0);
    for (int i = 0; i < t->count && !fm.filter_error; i++)
        if (!t->fs[i].done && fm_wanted (t, &t->fs[i]))
            fm_branch (out, t, &t->fs[i], -1, 0, 0);
}

static void
fm_list (struct tt *out, struct fm_table *t)
{
    /* with nothing to look for the options that say how do nothing here */
    int any = fm.source || fm.target || fm.types || fm.options || fm.id >= 0 || fm.unique_id
              || fm.real || fm.pseudo || fm.df || fm.filtered;
    if (!any)
        fm.invert = fm.submounts = fm.shadowed = 0;
    for (int i = 0; i < t->count && !out->failed && !fm.filter_error; i++) {
        struct fm_fs *f = &t->fs[fm.backward ? t->count - 1 - i : i];
        if (f->done || !fm_wanted (t, f))
            continue;
        if (fm.submounts && f->kernel)
            fm_branch (out, t, f, -1, 0, 0);
        else
            fm_add (out, f, -1);
        if (fm.first)
            break;
    }
}

static void
fm_select (struct tt *out, struct fm_table *t)
{
    out->tree ? fm_tree (out, t) : fm_list (out, t);
}

/* ---- --poll ---- */

enum { FA_MOUNT = 1, FA_UMOUNT = 2, FA_MOVE = 4, FA_REMOUNT = 8 };

static int
fm_event (struct tt *out, struct fm_table *t, struct fm_fs *f, const char *action,
          const struct fm_fs *old)
{
    f->action = action;
    if (old) {
        free (f->old_target);
        free (f->old_options);
        f->old_target = fm_copy (old->target);
        f->old_options = !strcmp (action, "move") ? NULL : fm_copy (old->options);
        if (!strcmp (action, "remount")) {
            free (f->old_target);
            f->old_target = NULL;
        }
    }
    if (!fm_wanted (t, f))
        return 0;
    int r = fm_add (out, f, -1);
    if (r < 0)
        return 0;
    if (out->mode == TT_JSON) {
        tt_json_row (out, r, 0, 0);
        putchar ('\n');
    } else
        tt_print (out);
    fflush (stdout);
    return 1;
}

/* Tell what changes until a signal, an error or, with --first-only, the first
   event. */
static int
fm_poll (struct tt *out, const char *file, unsigned actions, int timeout)
{
    int fd = open (file, O_RDONLY | O_CLOEXEC), rc = EXECUTION_SUCCESS;
    if (fd < 0) {
        builtin_error ("can't read %s: %s", file, strerror (errno));
        return EXECUTION_FAILURE;
    }
    for (;;) {
        struct pollfd p = { fd, POLLPRI, 0 };
        struct fm_table now = { 0 };
        int n = poll (&p, 1, timeout), hit = 0;
        if (n == 0)
            break;
        if (n < 0) {
            if (errno == EINTR && !interrupt_state && !bos_program_is_dead ())
                continue;
            if (errno != EINTR) {
                builtin_error ("poll() failed: %s", strerror (errno));
                rc = EXECUTION_FAILURE;
            }
            break;
        }
        if (fm_read (&now, file, FM_KERNEL) < 0) {
            rc = EXECUTION_FAILURE;
            break;
        }
        struct fm_table *was = &fm.table;
        for (int i = 0; i < now.count && !(hit && fm.first); i++) {
            struct fm_fs *f = &now.fs[i], *old = NULL;
            for (int k = 0; k < was->count && !old; k++)
                if (was->fs[k].id == f->id && !strcmp (was->fs[k].root, f->root)
                    && was->fs[k].major == f->major && was->fs[k].minor == f->minor)
                    old = &was->fs[k];
            if (old)
                old->done = 1;
            if (!old)
                hit |= actions & FA_MOUNT && fm_event (out, &now, f, "mount", NULL);
            else if (strcmp (old->target, f->target))
                hit |= actions & FA_MOVE && fm_event (out, &now, f, "move", old);
            else if (strcmp (old->options ? old->options : "", f->options ? f->options : ""))
                hit |= actions & FA_REMOUNT && fm_event (out, &now, f, "remount", old);
        }
        for (int k = 0; k < was->count && !(hit && fm.first); k++)
            if (!was->fs[k].done)
                hit |= actions & FA_UMOUNT && fm_event (out, was, &was->fs[k], "umount", &was->fs[k]);
        for (int i = 0; i < now.count; i++)
            now.fs[i].done = 0;
        fm_free_table (was);
        *was = now;
        if ((hit && fm.first) || out->failed || fm.filter_error || interrupt_state
            || bos_program_is_dead () || ferror (stdout))
            break;
    }
    close (fd);
    return rc;
}

/* ---- --verify ---- */

static struct { int errors, warnings, verbose; const char *place; struct fm_table now; struct tt_text out; } fv;

/* One remark on the entry; KIND is E, W or, only with --verbose, a blank. */
static void
fv_say (char kind, const char *format, ...)
{
    va_list ap;
    if (kind == ' ' && !fv.verbose)
        return;
    if (fv.place) {
        tt_put (&fv.out, fv.place, strlen (fv.place));
        tt_put (&fv.out, "\n", 1);
    }
    fv.place = NULL;
    fv.errors += kind == 'E';
    fv.warnings += kind == 'W';
    char head[] = "   [ ] ", *text = NULL;
    head[4] = kind;
    va_start (ap, format);
    if (vasprintf (&text, format, ap) < 0)
        text = NULL;
    va_end (ap);
    tt_put (&fv.out, head, sizeof head - 1);
    if (text)
        tt_put (&fv.out, text, strlen (text));
    tt_put (&fv.out, "\n", 1);
    free (text);
}

static int
fv_has (const struct fm_fs *f, const char *option)
{
    return f->options && fm_options_match (f->options, option);
}

/* The real path of an entry's place. The first entry for the place decides
   how it is written. */
static char *
fv_real (struct fm_table *t, int at)
{
    int first = 0;
    while (first < at && !fm_same_path (t->fs[first].target, t->fs[at].target))
        first++;
    /* what is mounted now is taken as it is written */
    for (int i = 0; i < fv.now.count; i++)
        if (fm_same_path (fv.now.fs[i].target, t->fs[first].target))
            return fm_copy (t->fs[first].target);
    char *real = realpath (t->fs[first].target, NULL);
    return real ? real : fm_copy (t->fs[first].target);
}

static void
fv_target (struct fm_table *t, int at)
{
    struct fm_fs *f = &t->fs[at];
    struct stat st;
    char *real = fv_real (t, at);
    if (!real)
        return;
    for (int i = at + 1; i < t->count; i++) {
        char *other = fv_real (t, i);
        if (other && fm_same_path (other, real))
            fv_say ('W', "target specified more than once");
        else if (other) {
            size_t n = strlen (other);
            if (!strncmp (real, other, n) && real[n] == '/')
                fv_say ('E', "wrong order: %s specified before %s", real, other);
        }
        free (other);
    }
    if (strcmp (f->type, "swap")) {
        if (strcmp (real, f->target))
            fv_say ('W', "non-canonical target path (real: %s)", real);
        if (stat (f->target, &st) != 0) {
            int later = fv_has (f, "+noauto");
            fv_say (later ? 'W' : 'E', later ? "unreachable target: %s"
                    : "unreachable on boot required target: %s", strerror (errno));
        } else if (!S_ISDIR (st.st_mode) && !fv_has (f, "bind"))
            fv_say ('E', "target is not a directory");
        else
            fv_say (' ', "target exists");
    }
    free (real);
}

static void
fv_options (struct fm_fs *f)
{
    if (!strcmp (f->type, "swap"))
        return;
    char *user = fm_some_options (f->options, FM_USER);
    /* "defaults" alone says nothing */
    if (f->vfs && *f->vfs)
        fv_say (' ', "VFS options: %s", f->vfs);
    if (f->own && *f->own)
        fv_say (' ', "FS options: %s", f->own);
    char *s = user ? user : "";
    if (!strncmp (s, "defaults", 8) && (!s[8] || s[8] == ','))
        s += s[8] ? 9 : 8;
    if (*s)
        fv_say (' ', "userspace options: %s", s);
    free (user);
}

/* Does the source exist, and what is on it? */
static void
fv_source (struct fm_fs *f)
{
    struct stat st;
    const char *name = f->source ? f->source : "none", *type = NULL, *path;
    char *value = NULL, *device = NULL;
    int tag = fm_tag (name, &value), plain = fm_is_pseudo (f->type) || fm_is_net (f->type);
    if (tag >= 0) {
        device = fm_tag_device (tag, value);
        if (!device) {
            int later = fv_has (f, "+noauto");
            fv_say (later ? 'W' : 'E', later ? "unreachable: %s=%s"
                    : "unreachable on boot required source: %s=%s", fm_tags[tag], value);
            goto root;
        }
        fv_say (' ', "%s=%s translated to %s", fm_tags[tag], value, device);
    } else if (plain)
        fv_say (' ', "do not check %s source (pseudo/net)", name);
    path = device ? device : name;
    if (device || !plain) {
        if (stat (path, &st) != 0)
            fv_say ('W', "unreachable source: %s: %s", path, strerror (errno));
        else if ((S_ISDIR (st.st_mode) || S_ISREG (st.st_mode)) && !fv_has (f, "bind"))
            fv_say ('W', "non-bind mount source %s is a directory or regular file", path);
        else if (!S_ISDIR (st.st_mode) && !S_ISREG (st.st_mode) && !S_ISBLK (st.st_mode))
            fv_say ('W', "source %s is not a block device", path);
        else
            fv_say (' ', "source %s exists", path);
    }
    if (plain)
        fv_say (' ', "do not check %s FS type (pseudo/net)", name);
    else {
        errno = 0;
        blkid_probe pr = blkid_new_probe_from_filename (path);
        if (pr) {
            blkid_probe_enable_superblocks (pr, 1);
            blkid_probe_set_superblocks_flags (pr, BLKID_SUBLKS_TYPE);
            if (blkid_do_safeprobe (pr) != 0
                || blkid_probe_lookup_value (pr, "TYPE", &type, NULL) != 0)
                type = NULL;
        }
        if (!type)
            fv_say (strcmp (f->type, "auto") ? 'W' : 'E', "cannot detect on-disk filesystem type (%s)",
                    pr || !errno ? "reason unknown" : strerror (errno));
        else if (strcmp (f->type, "auto") && strcmp (f->type, type))
            fv_say ('W', "%s does not match with on-disk %s", f->type, type);
        else
            fv_say (' ', "FS type is %s", type);
        if (pr)
            blkid_free_probe (pr);
    }
root:
    if (!strcmp (f->target, "/") && f->passno != 1)
        fv_say ('W', "recommended root FS passno is 1 (current is %d)", f->passno);
    free (value);
    free (device);
}

static int
fm_verify (struct fm_table *t, int verbose)
{
    memset (&fv, 0, sizeof fv);
    fv.verbose = verbose;
    fm_read (&fv.now, "/proc/self/mountinfo", FM_KERNEL);
    for (int i = 0; i < t->count; i++) {
        struct fm_fs *f = &t->fs[i];
        if (!fm_wanted (t, f))
            continue;
        fv.place = f->target;
        fv_target (t, i);
        fv_options (f);
        fv_source (f);
    }
    fm_free_table (&fv.now);
    /* The numbers go to the standard error. In a file or pipe that gets both
       they come before the last block of remarks. */
    size_t first = isatty (STDOUT_FILENO) ? fv.out.n : fv.out.n - fv.out.n % 4096;
    fwrite (fv.out.s ? fv.out.s : "", 1, first, stdout);
    fflush (stdout);
    if (t->wrong || fv.errors || fv.warnings)
        fprintf (stderr, "\n%d parse error%s, %d error%s, %d warning%s\n", t->wrong,
                 t->wrong == 1 ? "" : "s", fv.errors, fv.errors == 1 ? "" : "s", fv.warnings,
                 fv.warnings == 1 ? "" : "s");
    fwrite (fv.out.s ? fv.out.s + first : "", 1, fv.out.n - first, stdout);
    if (!t->wrong && !fv.errors && !fv.warnings)
        puts ("Success, no errors or warnings detected");
    free (fv.out.s);
    return t->wrong || fv.errors ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* ---- the command ---- */

enum {
    FO_TREE = BOS_OPT_FIRST, FO_ALL_COLUMNS, FO_ID, FO_UNIQUE, FO_PSEUDO, FO_REAL, FO_SHADOWED,
    FO_VERBOSE, FO_VFS_ALL, FO_KERNEL, FO_LINK
};

static const struct bos_longopt fm_options[] = {
    { "all", BOS_NO_ARG, 'A' }, { "ascii", BOS_NO_ARG, 'a' }, { "bytes", BOS_NO_ARG, 'b' },
    { "canonicalize", BOS_NO_ARG, 'c' }, { "df", BOS_NO_ARG, 'D' }, { "dfi", BOS_NO_ARG, 'I' },
    { "direction", BOS_REQ_ARG, 'd' }, { "evaluate", BOS_NO_ARG, 'e' },
    { "filter", BOS_REQ_ARG, 'Q' }, { "first-only", BOS_NO_ARG, 'f' }, { "fstab", BOS_NO_ARG, 's' },
    { "help", BOS_NO_ARG, 'h' }, { "hyperlink", BOS_OPT_ARG, FO_LINK }, { "id", BOS_REQ_ARG, FO_ID },
    { "invert", BOS_NO_ARG, 'i' }, { "json", BOS_NO_ARG, 'J' }, { "kernel", BOS_OPT_ARG, FO_KERNEL },
    { "list", BOS_NO_ARG, 'l' }, { "list-columns", BOS_NO_ARG, 'H' },
    { "mountpoint", BOS_REQ_ARG, 'M' }, { "mtab", BOS_NO_ARG, 'm' },
    { "nocanonicalize", BOS_NO_ARG, 'C' }, { "nofsroot", BOS_NO_ARG, 'v' },
    { "noheadings", BOS_NO_ARG, 'n' }, { "notruncate", BOS_NO_ARG, 'u' },
    { "options", BOS_REQ_ARG, 'O' }, { "output", BOS_REQ_ARG, 'o' },
    { "output-all", BOS_NO_ARG, FO_ALL_COLUMNS }, { "pairs", BOS_NO_ARG, 'P' },
    { "poll", BOS_OPT_ARG, 'p' }, { "pseudo", BOS_NO_ARG, FO_PSEUDO }, { "raw", BOS_NO_ARG, 'r' },
    { "real", BOS_NO_ARG, FO_REAL }, { "shadowed", BOS_NO_ARG, FO_SHADOWED },
    { "shell", BOS_NO_ARG, 'y' }, { "source", BOS_REQ_ARG, 'S' }, { "submounts", BOS_NO_ARG, 'R' },
    { "tab-file", BOS_REQ_ARG, 'F' }, { "target", BOS_REQ_ARG, 'T' }, { "task", BOS_REQ_ARG, 'N' },
    { "timeout", BOS_REQ_ARG, 'w' }, { "tree", BOS_NO_ARG, FO_TREE }, { "types", BOS_REQ_ARG, 't' },
    { "uniq", BOS_NO_ARG, 'U' }, { "uniq-id", BOS_REQ_ARG, FO_UNIQUE },
    { "verbose", BOS_NO_ARG, FO_VERBOSE }, { "verify", BOS_NO_ARG, 'x' },
    { "version", BOS_NO_ARG, 'V' }, { "vfs-all", BOS_NO_ARG, FO_VFS_ALL }, { NULL, 0, 0 }
};

/* Options that exclude each other; the message names them all. */
static const struct { int option[5]; } fm_groups[] = {
    { { 'C', 'c' } }, { { 'C', 'e' } }, { { 'J', 'P', 'r', 'x' } }, { { 'M', 'T' } },
    { { 'N', 'k', 'm', 's' } }, { { 'P', 'l', 'r', 'x' } }, { { 'm', 'p', 's' } }, { { 'p', 'x' } },
    { { FO_PSEUDO, FO_REAL } }
};

static int
fm_excluded (int *seen, int option)
{
    for (size_t i = 0; i < sizeof fm_groups / sizeof *fm_groups; i++)
        for (int k = 0; k < 5 && fm_groups[i].option[k]; k++) {
            if (fm_groups[i].option[k] != option)
                continue;
            if (!seen[i] || seen[i] == option) {
                seen[i] = option;
                continue;
            }
            /* -m with --poll is accepted */
            if ((seen[i] == 'p' && option == 'm') || (seen[i] == 'm' && option == 'p'))
                continue;
            fprintf (stderr, "%s: mutually exclusive arguments:", fm.prog);
            for (int n = 0; n < 5 && fm_groups[i].option[n]; n++) {
                const char *name = NULL;
                for (int j = 0; fm_options[j].name && !name; j++)
                    if (fm_options[j].val == fm_groups[i].option[n])
                        name = fm_options[j].name;
                name ? fprintf (stderr, " --%s", name)
                     : fprintf (stderr, " -%c", fm_groups[i].option[n]);
            }
            putc ('\n', stderr);
            return 1;
        }
    return 0;
}

static int
fm_integer (const char *s, long long least, long long most, const char *what, long long *out)
{
    char *end;
    errno = 0;
    long long v = strtoll (s, &end, 10);
    if (end == s || *end || errno == ERANGE || v < least || v > most) {
        if (errno == ERANGE)
            builtin_error ("%s: '%s': %s", what, s, strerror (ERANGE));
        else
            builtin_error ("%s: '%s'", what, s);
        return -1;
    }
    *out = v;
    return 0;
}

static int
fm_set_columns (const char *list)
{
    if (*list == '+')
        list++;
    else
        fm.columns = 0;
    if (!*list)
        return -1;
    for (;;) {
        size_t n = strcspn (list, ",");
        int c = n ? fm_column_named (list, n) : -1;
        if (c < 0 || fm.columns == TT_COLUMNS) {
            if (n)
                builtin_error ("unknown column: %.*s", (int) n, list);
            else
                builtin_error ("unknown column: %s", list);
            return -1;
        }
        fm.column[fm.columns++] = c;
        if (!list[n])
            return 0;
        list += n + 1;
    }
}

static int
fm_poll_actions (const char *list, unsigned *out)
{
    static const char *const names[] = { "mount", "umount", "move", "remount" };
    for (;;) {
        size_t n = strcspn (list, ",");
        int k = 0;
        while (k < 4 && (strlen (names[k]) != n || strncasecmp (names[k], list, n)))
            k++;
        if (k == 4) {
            builtin_error ("unknown action: %.*s", (int) n, list);
            return -1;
        }
        *out |= 1u << k;
        if (!list[n])
            return 0;
        list += n + 1;
    }
}

static int
fm_list_columns (int json, int raw)
{
    static const struct tt_col heads[] = {
        { "HOLDER", 0, TT_RIGHT, 0, 0, 0, 0, 0 }, { "TYPE", 0, 0, 0, 0, 0, 0, 0 },
        { "DESCRIPTION", 0, 0, 0, 0, 0, 0, 0 }
    };
    struct tt t = { .title = "findmnt-columns", .ncols = 3, .no_heads = 1,
                    .mode = json ? TT_JSON : raw ? TT_RAW : TT_TABLE };
    memcpy (t.col, heads, sizeof heads);
    for (int i = 0; i < FC_COUNT; i++) {
        int r = tt_add (&t, -1);
        unsigned flags = fm_columns[i].flags;
        if (r < 0)
            break;
        t.row[r].cell[0] = strdup (fm_columns[i].name);
        t.row[r].cell[1] = strdup (flags & TT_NUMBER ? "<integer>"
                                   : flags & FC_AMOUNT ? "<string|number>" : "<string>");
        t.row[r].cell[2] = strdup (fm_columns[i].about);
    }
    tt_print (&t);
    tt_free (&t);
    return EXECUTION_SUCCESS;
}

int
findmnt_builtin (WORD_LIST *list)
{
    static const int plain[] = { FC_TARGET, FC_SOURCE, FC_FSTYPE, FC_OPTIONS },
        polled[] = { FC_ACTION, FC_TARGET, FC_SOURCE, FC_FSTYPE, FC_OPTIONS },
        space[] = { FC_SOURCE, FC_FSTYPE, FC_SIZE, FC_USED, FC_AVAIL, FC_PERCENT, FC_TARGET },
        inodes[] = { FC_SOURCE, FC_FSTYPE, FC_ITOTAL, FC_IUSED, FC_IAVAIL, FC_IPERCENT, FC_TARGET };
    const char *files[64], *columns = NULL, *filter = NULL;
    char task_file[64], *held = NULL;
    int option, rc = EXECUTION_FAILURE, nfiles = 0, list_only = 0, tree = 0, verify = 0, verbose = 0;
    int everything = 0, show_columns = 0, polling = 0, no_cut = 0, inode_view = 0;
    int seen[sizeof fm_groups / sizeof *fm_groups] = { 0 };
    unsigned actions = 0;
    long long number, timeout = -1;
    struct tt out = { .title = "filesystems" };
    bos_getopt g;

    memset (&fm, 0, sizeof fm);
    fm.prog = bos_shim_prog_name ("findmnt");
    fm.id = -1;
    fm.filter.column = fm_filter_column;
    fm.filter.value = fm_filter_value;
    out.ascii = tt_locale_ascii ();
    bos_getopt_init (&g, fm.prog, "AabCcDd:ehifF:HIJlM:mN:nO:o:p::PQ:kRrsS:T:t:uUvVw:xy", fm_options, list);
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *arg = g.optarg;
        if (fm_excluded (seen, option == FO_KERNEL ? 'k' : option))
            goto done;
        switch (option) {
        case 'A': fm.all = 1; break;
        case 'a': out.ascii = 1; break;
        case 'b': fm.bytes = 1; break;
        case 'C': fm.raw_paths = 1; break;
        case 'c': fm.real_paths = 1; break;
        case 'D': fm.df = 1; list_only = 1; break;
        case 'I': fm.df = 1; list_only = inode_view = 1; break;
        case 'd':
            if (strcmp (arg, "forward") && strcmp (arg, "backward")) {
                builtin_error ("unknown direction '%s'", arg);
                goto done;
            }
            fm.backward = *arg == 'b';
            break;
        case 'e': fm.evaluate = 1; break;
        case 'F':
            if (nfiles == (int) (sizeof files / sizeof *files)) {
                builtin_error ("too many files");
                goto done;
            }
            files[nfiles++] = arg;
            break;
        case 'f': fm.first = 1; break;
        case 'H': show_columns = 1; break;
        case 'i': fm.invert = 1; break;
        case 'J': out.mode = TT_JSON; break;
        case 'k': fm.from = FM_KERNEL; break;
        case FO_KERNEL:
            if (arg && !strcmp (arg, "listmount"))
                fm.listmount = 1;
            else if (arg && strcmp (arg, "mountinfo")) {
                builtin_error ("invalid --kernel argument");
                goto done;
            }
            break;
        case 'l': list_only = 1; break;
        case 'M': fm.target = arg; break;
        case 'm': fm.from = FM_MTAB; break;
        case 'N':
            if (fm_integer (arg, 1, INT_MAX, "invalid TID argument", &number) < 0)
                goto done;
            fm.task = (int) number;
            break;
        case 'n': out.no_heads = 1; break;
        case 'O': fm.options = arg; break;
        case 'o': columns = arg; break;
        case FO_ALL_COLUMNS: everything = 1; break;
        case 'P': out.mode = TT_PAIRS; list_only = 1; break;
        case 'p':
            polling = 1;
            if (arg && fm_poll_actions (arg, &actions) < 0)
                goto done;
            break;
        case 'Q': filter = arg; break;
        case 'R': fm.submounts = 1; break;
        case 'r': out.mode = TT_RAW; list_only = 1; break;
        case 'S': fm.source = arg; break;
        case 's': fm.from = FM_FSTAB; break;
        case 'T': fm.target = arg; fm.target_any = 1; break;
        case 't': fm.types = arg; break;
        case 'U': fm.unique = 1; break;
        case 'u': no_cut = 1; break;
        case 'v': fm.no_root = 1; break;
        case 'w':
            if (fm_integer (arg, INT_MIN, INT_MAX, "invalid timeout argument", &timeout) < 0)
                goto done;
            break;
        case 'x': verify = 1; break;
        case 'y': out.shell_names = 1; break;
        case FO_TREE: tree = 1; break;
        case FO_ID:
            if (fm_integer (arg, 0, INT_MAX, "invalid id argument", &fm.id) < 0)
                goto done;
            break;
        case FO_UNIQUE:
            if (fm_integer (arg, 0, LLONG_MAX, "invalid id argument", &number) < 0)
                goto done;
            fm.unique_id = (uint64_t) number;
            break;
        case FO_PSEUDO: fm.pseudo = 1; break;
        case FO_REAL: fm.real = 1; break;
        case FO_SHADOWED: fm.shadowed = 1; break;
        case FO_VERBOSE: verbose = 1; break;
        case FO_VFS_ALL: fm.every_vfs = 1; break;
        case FO_LINK:
            if (arg && strcmp (arg, "always") && strcmp (arg, "never") && strcmp (arg, "auto")) {
                builtin_error ("invalid hyperlink argument: '%s'", arg);
                goto done;
            }
            break;
        case 'V':
            puts ("findmnt from util-linux 2.41.5");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h': case BOS_OPT_HELP:
            if (!bos_gnu_help ("findmnt"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default:
            goto done;
        }
    }
    if (polling && tree)
        goto done;
    if (show_columns) {
        rc = fm_list_columns (out.mode == TT_JSON, out.mode == TT_RAW);
        goto done;
    }

    /* columns */
#define FM_DEFAULT(set) \
    (memcpy (fm.column, set, sizeof set), fm.columns = (int) (sizeof set / sizeof *set))
    if (everything) {
        for (int c = 0; c < FC_COUNT; c++)
            if ((c != FC_ACTION && c != FC_OLD_TARGET && c != FC_OLD_OPTS) || polling)
                fm.column[fm.columns++] = c;
    } else if (inode_view)
        FM_DEFAULT (inodes);
    else if (fm.df)
        FM_DEFAULT (space);
    else if (polling)
        FM_DEFAULT (polled);
    else
        FM_DEFAULT (plain);
    if (columns && fm_set_columns (columns) < 0)
        goto done;
    if (filter && *filter) {
        if (tf_parse (&fm.filter, filter) < 0) {
            if (fm.filter.wrong[0])
                builtin_error ("failed to parse \"%s\": %s", filter, fm.filter.wrong);
            else
                builtin_error ("failed to initialize filter");
            goto done;
        }
        fm.filtered = 1;
    }

    /* operands: a source, a place, or both */
    if (g.noperands > 2 || (g.noperands && (fm.target || fm.source))) {
        if (g.noperands && (fm.target || fm.source))
            builtin_error ("options --target and --source can't be used together with "
                           "command line element that is not an option");
        goto done;
    }
    const char *either = g.noperands == 1 ? g.operands[0] : NULL;
    if (g.noperands == 2) {
        fm.source = g.operands[0];
        fm.target = g.operands[1];
    } else if (either)
        fm.target = either;
    int chosen = fm.source || fm.target;

    /* the table */
    if (!nfiles) {
        const char *other = fm.from == FM_FSTAB || (verify && fm.from == FM_KERNEL && !seen[4])
                            ? bos_exported ("LIBMOUNT_FSTAB") : NULL;
        if (fm.from == FM_FSTAB || (verify && !seen[4])) {
            fm.from = FM_FSTAB;
            files[nfiles++] = other && *other ? other : "/etc/fstab";
        } else if (fm.task) {
            snprintf (task_file, sizeof task_file, "/proc/%d/mountinfo", fm.task);
            files[nfiles++] = task_file;
        } else
            files[nfiles++] = "/proc/self/mountinfo";
        if (!fm.task && fm.from != FM_FSTAB)
            fm.task = (int) getpid ();
    } else if (verify && fm.from == FM_KERNEL)
        fm.from = FM_FSTAB;
    for (int i = 0; i < nfiles; i++)
        if (fm_read (&fm.table, files[i], fm.from == FM_FSTAB ? FM_FSTAB : FM_KERNEL) < 0)
            goto done;
    if (fm.from == FM_MTAB)
        fm_read_user_options (&fm.table);
    if (fm.listmount && fm_read_unique (&fm.table) < 0) {
        builtin_error ("can't read %s: %s", "listmount", strerror (errno));
        goto done;
    }
    int kernel = fm.table.count && fm.table.fs[0].kernel;
    if (fm.unique)
        fm_hide_doubles (&fm.table);

    if (fm.target && !fm.raw_paths)
        fm.real_target = *fm.target ? realpath (fm.target, NULL) : strdup ("/");
    if (fm.source && !fm.raw_paths) {
        char *value = NULL;
        int tag = fm_tag (fm.source, &value);
        fm.real_source = tag >= 0 ? fm_tag_device (tag, value) : realpath (fm.source, NULL);
        free (value);
    }

    /* the form of the output */
    out.tree = tree ? kernel : kernel && !list_only && (!chosen || fm.submounts) && !polling;
    if (fm.backward && !chosen)
        fm.backward = out.tree ? 0 : fm.backward;
    if (out.mode == TT_JSON) {
        /* only the places are nested */
        int nested = 0;
        for (int c = 0; c < fm.columns; c++)
            nested |= fm.column[c] == FC_TARGET;
        out.flat = !nested;
    }
    out.ncols = fm.columns;
    for (int c = 0; c < fm.columns; c++) {
        unsigned flags = fm_columns[fm.column[c]].flags;
        if (flags & FC_AMOUNT && fm.bytes)
            flags |= TT_NUMBER;
        if (no_cut)
            flags &= ~(unsigned) TT_TRUNC;
        out.col[c].name = fm_columns[fm.column[c]].name;
        out.col[c].hint = fm_columns[fm.column[c]].hint;
        out.col[c].flags = flags;
    }
    if (out.mode == TT_TABLE)
        out.screen = tt_screen ();

    if (verify) {
        rc = fm_verify (&fm.table, verbose);
        goto done;
    }
    if (polling) {
        rc = fm_poll (&out, files[0], actions ? actions : 15, (int) timeout);
        goto done;
    }
    fm_select (&out, &fm.table);
    if (!out.nrows && fm.target_any && kernel && !fm.raw_paths && !fm.invert && !fm.filter_error) {
        /* no mount there: the one that holds it */
        held = fm_mount_of (&fm.table, fm.target);
        if (held) {
            for (int i = 0; i < fm.table.count; i++)
                fm.table.fs[i].done = 0;
            free (fm.real_target);
            fm.target = held;
            fm.real_target = NULL;
            fm_select (&out, &fm.table);
        }
    }
    if (either && (!out.nrows || fm.invert) && !fm.filter_error) {
        /* no such place: it may be a source */
        tt_free (&out);
        for (int i = 0; i < fm.table.count; i++)
            fm.table.fs[i].done = 0;
        fm.source = either;
        fm.target = NULL;
        if (!fm.raw_paths) {
            char *value = NULL;
            int tag = fm_tag (either, &value);
            fm.real_source = tag >= 0 ? fm_tag_device (tag, value) : realpath (either, NULL);
            free (value);
        }
        fm_select (&out, &fm.table);
    }
    if (fm.filter_error)
        goto done;
    if (out.failed) {
        builtin_error ("out of memory");
        goto done;
    }
    rc = out.nrows || (kernel && !list_only && !chosen) ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    if (rc == EXECUTION_SUCCESS)
        tt_print (&out);
done:
    tt_free (&out);
    tf_free (&fm.filter);
    fm_free_table (&fm.table);
    free (fm.real_source);
    free (fm.real_target);
    free (held);
    bos_getopt_free (&g);
    if (fflush (stdout) != 0 && errno != EPIPE)
        rc = EXECUTION_FAILURE;
    clearerr (stdout);
    QUIT;
    return rc;
}

char *findmnt_doc[] = {
    "List mounted file systems, or find the one of a device or path.",
    "",
    "One operand is a device or a place, two are a device and a place. Without",
    "one all file systems are shown as a tree.",
    "",
    "Where to look:",
    "  -s, --fstab              the entries of /etc/fstab",
    "  -m, --mtab               what is mounted, with the options of mount(8)",
    "  -k, --kernel[=HOW]       the kernel's table (this is the default); HOW is",
    "                           mountinfo or listmount",
    "  -N, --task ID            the table of another task",
    "  -F, --tab-file FILE      a table in FILE",
    "  -p, --poll[=LIST]        wait and tell what changes; LIST of mount, umount,",
    "                           move and remount",
    "  -w, --timeout MSEC       how long --poll waits",
    "  -x, --verify             look for mistakes in fstab (--verbose: say all)",
    "",
    "What to show:",
    "  -S, --source DEVICE      by name, MAJOR:MINOR, LABEL=, UUID=, PARTLABEL=, PARTUUID=",
    "  -T, --target PATH        the one that holds PATH",
    "  -M, --mountpoint DIR     only what is mounted on DIR itself",
    "  -t, --types LIST         of these types; noTYPE for all but those",
    "  -O, --options LIST       with these options; noOPTION: without it",
    "  -Q, --filter EXPR        for which EXPR is true, as in 'FSTYPE == \"xfs\"'",
    "      --id N, --uniq-id N  the mount with this number",
    "      --real, --pseudo     only with, or without, a device or server",
    "      --shadowed           only those hidden by another one on top",
    "  -U, --uniq               only the last one of several on the same place",
    "  -R, --submounts          also all that is mounted below",
    "  -f, --first-only         only the first one found",
    "  -d, --direction WORD     search forward or backward",
    "  -i, --invert             all that would not be shown",
    "  -A, --all                also what -D and -I leave out",
    "",
    "How to show it:",
    "  -o, --output LIST        these columns; +LIST adds some (-H lists them)",
    "      --output-all         every column",
    "  -D, --df  -I, --dfi      like df, and like df -i",
    "  -l, --list  --tree       as a list, or as a tree",
    "  -J, --json  -P, --pairs  -r, --raw",
    "                           for programs",
    "  -a, --ascii              draw the tree with ASCII characters",
    "  -b, --bytes              sizes in bytes",
    "  -n, --noheadings         no line with the names of the columns",
    "  -u, --notruncate         do not cut text to fit the terminal",
    "  -v, --nofsroot           sources without [/DIR]",
    "  -c, --canonicalize       paths without links; -C: compare them as they are",
    "  -e, --evaluate           LABEL= and the like as devices",
    "  -y, --shell              names of columns that a shell can use",
    "      --vfs-all            all options that hold for every file system",
    "  -H, --list-columns       list the columns",
    "  -h, --help  -V, --version",
    "",
    "Exit Status:",
    "0, or 1 when nothing was found or for an error.",
    (char *) NULL
};

struct builtin findmnt_struct = {
    "findmnt", findmnt_builtin, BUILTIN_ENABLED, findmnt_doc,
    "findmnt [OPTION]... [DEVICE] [MOUNTPOINT]", 0
};
