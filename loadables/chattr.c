/* SPDX-License-Identifier: MIT */
/* chattr.c — change ext2/3/4 file attributes, as a bash builtin.
 *
 *   chattr [-RVf] [-v VERSION] [-p PROJECT] [+-=]FLAGS FILE...
 *
 *   +flags   add the listed attributes
 *   -flags   remove the listed attributes
 *   =flags   set exactly the listed attributes
 *   -R       recurse into directories
 *   -V, -f   say what is set; be quiet about errors
 *   -v, -p   set the file's version (generation), project number
 *
 * Flags: a(append) i(immutable) A(no-atime) d(no-dump) s(secure-delete)
 *        u(undeletable) S(sync) D(dirsync) c(compress) j(data-journal)
 *        t(no-tail-merge) T(top-of-dir) e(extents) C(no-COW)
 *
 * Uses the FS_IOC_GETFLAGS / FS_IOC_SETFLAGS ioctls. Note that i/a require
 * CAP_LINUX_IMMUTABLE, and many filesystems (tmpfs) don't support these at
 * all (the ioctl returns ENOTTY / EOPNOTSUPP).
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include "loadables.h"

/* Self-contained ioctl + flag definitions: musl's headers may not pull all of
   these in, and the numeric ABI is stable. */
#ifndef FS_IOC_GETFLAGS
#  define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif
#ifndef FS_IOC_SETFLAGS
#  define FS_IOC_SETFLAGS _IOW('f', 2, long)
#endif

static const struct { unsigned int bit; char ch; } chattr_flagtab[] = {
    { 0x00000001u, 's' }, /* SECRM   */
    { 0x00000002u, 'u' }, /* UNRM    */
    { 0x00000004u, 'c' }, /* COMPR   */
    { 0x00000008u, 'S' }, /* SYNC    */
    { 0x00000010u, 'i' }, /* IMMUTABLE */
    { 0x00000020u, 'a' }, /* APPEND  */
    { 0x00000040u, 'd' }, /* NODUMP  */
    { 0x00000080u, 'A' }, /* NOATIME */
    { 0x00000400u, 'm' }, /* NOCOMPR */
    { 0x00004000u, 'j' }, /* JOURNAL_DATA */
    { 0x00008000u, 't' }, /* NOTAIL  */
    { 0x00010000u, 'D' }, /* DIRSYNC */
    { 0x00020000u, 'T' }, /* TOPDIR  */
    { 0x00080000u, 'e' }, /* EXTENT  */
    { 0x00800000u, 'C' }, /* NOCOW   */
    { 0x02000000u, 'x' }, /* DAX     */
    { 0x20000000u, 'P' }, /* PROJINHERIT */
    { 0x40000000u, 'F' }, /* CASEFOLD */
};
#define CHATTR_NFLAGS (sizeof chattr_flagtab / sizeof chattr_flagtab[0])

static int
char_to_bit (char c, unsigned int *bit)
{
    for (size_t i = 0; i < CHATTR_NFLAGS; i++)
        if (chattr_flagtab[i].ch == c) { *bit = chattr_flagtab[i].bit; return 0; }
    return -1;
}

/* The order in which -V shows them, as lsattr does. */
static const char chattr_order[] = "suSDiadAcEjItTeCxFNPVm";

struct chattr_change {
    unsigned int add, remove, set;
    int assignment, flags;              /* flags: any of + - = was given */
    int quiet, verbose;
    int have_version, have_project;
    unsigned int version, project;
};

/* struct fsxattr of <linux/fs.h>, which musl systems may lack. */
struct chattr_fsxattr { uint32_t xflags, extsize, nextents, projid, cowextsize; unsigned char pad[8]; };
#define CHATTR_GETXATTR _IOR ('X', 31, struct chattr_fsxattr)
#define CHATTR_SETXATTR _IOW ('X', 32, struct chattr_fsxattr)
#define CHATTR_SETVERSION _IOW ('v', 2, long)

static int
chattr_failed (const struct chattr_change *change, int error, const char *what, const char *name)
{
    if (!change->quiet)
        fprintf (stderr, "chattr: %s while %s %s\n", strerror (error), what, name);
    return -1;
}

static void
chattr_show (unsigned int flags, const char *name)
{
    printf ("Flags of %s set as ", name);
    for (const char *c = chattr_order; *c; c++) {
        unsigned int bit = *c == 'E' ? 0x800u : *c == 'I' ? 0x1000u : *c == 'N' ? 0x10000000u
                         : *c == 'V' ? 0x100000u : *c == 'm' ? 0x400u : 0;
        if (!bit) char_to_bit (*c, &bit);
        putchar (flags & bit ? *c : '-');
    }
    putchar ('\n');
}

/* -v and -p. */
static int
chattr_numbers (int fd, const char *display, const struct chattr_change *change)
{
    if (change->have_version) {
        if (change->verbose) printf ("Version of %s set as %u\n", display, change->version);
        if (ioctl (fd, CHATTR_SETVERSION, &change->version) < 0)
            return chattr_failed (change, errno, "setting version on", display);
    }
    if (change->have_project) {
        struct chattr_fsxattr x;
        if (change->verbose) printf ("Project of %s set as %u\n", display, change->project);
        int rc = ioctl (fd, CHATTR_GETXATTR, &x);
        if (rc == 0 && x.projid != change->project) {
            x.projid = change->project;
            rc = ioctl (fd, CHATTR_SETXATTR, &x);
        }
        if (rc < 0)
            return chattr_failed (change, errno == ENOTTY ? EOPNOTSUPP : errno, "setting project on", display);
    }
    return 0;
}

/* Descend through held directory descriptors; never reopen a child through a
   pathname whose parent can be replaced during recursive traversal. */
static int
apply_to_path_at (int parent, const char *name, const char *display,
                  const struct chattr_change *change, int recurse)
{
    struct stat st;
    if (fstatat (parent, name, &st, AT_SYMLINK_NOFOLLOW) < 0)
        return chattr_failed (change, errno, "trying to stat", display);
    if (!S_ISREG (st.st_mode) && !S_ISDIR (st.st_mode))
        return chattr_failed (change, EOPNOTSUPP, "reading flags on", display);
    int fd = openat (parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return chattr_failed (change, errno == ELOOP || errno == ENXIO ? EOPNOTSUPP : errno, "reading flags on", display);
    unsigned int flags = 0;
    int e = 0;
    if (fstat (fd, &st) < 0) e = errno;
    else if (!S_ISREG (st.st_mode) && !S_ISDIR (st.st_mode)) e = EOPNOTSUPP;
    else if (ioctl (fd, FS_IOC_GETFLAGS, &flags) < 0) e = errno == ENOTTY ? EOPNOTSUPP : errno;
    if (e) {
        close (fd);
        return chattr_failed (change, e, "reading flags on", display);
    }
    unsigned int newflags = change->assignment ? change->set :
        (flags & ~change->remove) | change->add;
    if (change->verbose) chattr_show (newflags, display);
    if (!change->assignment && !S_ISDIR (st.st_mode)) newflags &= ~0x00010000u;
    if (change->flags && ioctl (fd, FS_IOC_SETFLAGS, &newflags) < 0) {
        e = errno == ENOTTY ? EOPNOTSUPP : errno;
        if (!change->assignment) {
            close (fd);
            return chattr_failed (change, e, "setting flags on", display);
        }
        if (!change->quiet) fprintf (stderr, "%s: %s\n", display, strerror (e));
    }
    if (chattr_numbers (fd, display, change) < 0) { close (fd); return -1; }
    if (!recurse || !S_ISDIR (st.st_mode)) { close (fd); return 0; }
    DIR *dir = fdopendir (fd);
    if (!dir) {
        e = errno;
        close (fd);
        return chattr_failed (change, e, "reading directory", display);
    }
    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent *de = readdir (dir);
        if (!de) {
            if (errno) rc = chattr_failed (change, errno, "reading directory", display);
            break;
        }
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        size_t a = strlen (display), b = strlen (de->d_name);
        if (b > (size_t)-1 - 2 || a > (size_t)-1 - b - 2) { errno = ENAMETOOLONG; rc = -1; break; }
        char *child = malloc (a + b + 2);
        if (!child) { rc = -1; break; }
        memcpy (child, display, a); child[a] = '/';
        memcpy (child + a + 1, de->d_name, b + 1);
        if (apply_to_path_at (dirfd (dir), de->d_name, child, change, recurse) < 0) rc = -1;
        free (child);
    }
    if (closedir (dir) < 0) rc = -1;
    return rc;
}

static int
chattr_usage (void)
{
    fputs ("Usage: chattr [-RVf] [-+=aAcCdDeijPsStTuFx] [-p project] [-v version] files...\n", stderr);
    return EXECUTION_FAILURE;
}

int
chattr_builtin (WORD_LIST *list)
{
    int recurse = 0, have_add = 0, have_remove = 0;
    struct chattr_change change = { 0 };

    if (list && !strcmp (list->word->word, "--help")) {
        extern char *chattr_doc[];
        for (char **lp = chattr_doc; *lp; lp++) puts (*lp);
        return EXECUTION_SUCCESS;
    }
    /* The options and the flags come before the first file. */
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!*w || !strchr ("+-=", w[0])) break;
        unsigned int *mask = w[0] == '+' ? &change.add : w[0] == '-' ? &change.remove : &change.set;
        if (w[0] == '+') have_add = 1;
        if (w[0] == '=') change.assignment = 1;
        for (const char *c = w + 1; *c; c++) {
            unsigned int bit;
            if (w[0] == '-' && *c == 'R') { recurse = 1; continue; }
            if (w[0] == '-' && *c == 'V') { change.verbose = 1; continue; }
            if (w[0] == '-' && *c == 'f') { change.quiet = 1; continue; }
            if (w[0] == '-' && (*c == 'v' || *c == 'p')) {
                /* their number is always the next word */
                if (!list->next) return chattr_usage ();
                list = list->next;
                const char *number = list->word->word;
                char *end;
                unsigned long value = strtoul (number, &end, 0);
                if (!*number || *end) {
                    fprintf (stderr, "chattr: bad %s - %s\n\n", *c == 'v' ? "version" : "project", number);
                    return chattr_usage ();
                }
                if (*c == 'v') { change.have_version = 1; change.version = (unsigned int) value; }
                else { change.have_project = 1; change.project = (unsigned int) value; }
                continue;
            }
            if (char_to_bit (*c, &bit) < 0) return chattr_usage ();
            if (w[0] == '-') have_remove = 1;
            *mask |= bit;
        }
    }

    if (!list) return chattr_usage ();
    change.flags = change.assignment || have_add || have_remove;
    if (!change.flags && !change.have_version && !change.have_project) {
        fputs ("Must use '-v', =, - or +\n", stderr);
        return EXECUTION_FAILURE;
    }
    if (change.assignment && (have_add || have_remove)) {
        fputs ("= is incompatible with - and +\n", stderr);
        return EXECUTION_FAILURE;
    }
    if (change.add & change.remove) {
        fputs ("Can't both set and unset same flag.\n", stderr);
        return EXECUTION_FAILURE;
    }
    if (change.verbose) fputs ("chattr 1.47.2 (1-Jan-2025)\n", stderr);

    int rc = EXECUTION_SUCCESS;
    for (WORD_LIST *p = list; p; p = p->next)
        if (apply_to_path_at (AT_FDCWD, p->word->word, p->word->word, &change, recurse) < 0)
            rc = EXECUTION_FAILURE;
    return rc;
}

char *chattr_doc[] = {
    "Change file attributes on a Linux filesystem.",
    "",
    "    chattr [-RVf] [-v VERSION] [-p PROJECT] [+-=]FLAGS FILE...",
    "",
    "    +flags  add attributes      -flags  remove attributes",
    "    =flags  set exactly         -R      recurse into directories",
    "    -V      say what is set     -f      no messages about files",
    "    -v N    set the version     -p N    set the project number",
    "",
    "Flags: a append, i immutable, A no-atime, d no-dump, s secure-delete,",
    "       u undeletable, S sync, D dirsync, c compress, j data-journal,",
    "       t no-tail, T top-of-dir, e extents, C no-COW, x DAX, F casefold,",
    "       P project hierarchy.",
    "i and a require CAP_LINUX_IMMUTABLE; some filesystems support no flags.",
    (char *) NULL
};

struct builtin chattr_struct = {
    "chattr",
    chattr_builtin,
    BUILTIN_ENABLED,
    chattr_doc,
    "chattr [-RVf] [-v VERSION] [-p PROJECT] [+-=]FLAGS FILE...",
    0
};
