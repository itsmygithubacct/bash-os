/* SPDX-License-Identifier: MIT */
/* lsattr.c — list ext2/3/4 file attributes, as a bash builtin.
 *
 *   lsattr [-RVadlpv] [file...]
 *
 *   -d   list a directory itself, not its contents
 *   -a   include entries whose name starts with '.'
 *   -R   recurse into directories
 *   -l   flag names; -v, -p   also the version and the project number
 *
 * Prints "FLAGS path" per file, where FLAGS is the lsattr letter string
 * (dashes for unset attributes). Reads FS_IOC_GETFLAGS.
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
#include "gnu-longopt.h"

#ifndef FS_IOC_GETFLAGS
#  define FS_IOC_GETFLAGS _IOR('f', 1, long)
#endif

/* lsattr's fixed display order (e2fsprogs short form). */
static const struct { unsigned int bit; char ch; const char *name; } lsattr_flagtab[] = {
    { 0x00000001u, 's', "Secure_Deletion" },
    { 0x00000002u, 'u', "Undelete" },
    { 0x00000008u, 'S', "Synchronous_Updates" },
    { 0x00010000u, 'D', "Synchronous_Directory_Updates" },
    { 0x00000010u, 'i', "Immutable" },
    { 0x00000020u, 'a', "Append_Only" },
    { 0x00000040u, 'd', "No_Dump" },
    { 0x00000080u, 'A', "No_Atime" },
    { 0x00000004u, 'c', "Compression_Requested" },
    { 0x00000800u, 'E', "Encrypted" },
    { 0x00004000u, 'j', "Journaled_Data" },
    { 0x00001000u, 'I', "Indexed_directory" },
    { 0x00008000u, 't', "No_Tailmerging" },
    { 0x00020000u, 'T', "Top_of_Directory_Hierarchies" },
    { 0x00080000u, 'e', "Extents" },
    { 0x00800000u, 'C', "No_COW" },
    { 0x02000000u, 'x', "DAX" },
    { 0x40000000u, 'F', "Casefold" },
    { 0x10000000u, 'N', "Inline_Data" },
    { 0x20000000u, 'P', "Project_Hierarchy" },
    { 0x00100000u, 'V', "Verity" },
    { 0x00000400u, 'm', "Dont_Compress" },
};
#define LSATTR_NFLAGS (sizeof lsattr_flagtab / sizeof lsattr_flagtab[0])

/* struct fsxattr of <linux/fs.h>, which musl systems may lack. */
struct lsattr_fsxattr { uint32_t xflags, extsize, nextents, projid, cowextsize; unsigned char pad[8]; };
#define LSATTR_GETXATTR _IOR ('X', 31, struct lsattr_fsxattr)
#define LSATTR_GETVERSION _IOR ('v', 1, long)

struct lsattr_options { int dironly, show_all, recurse, names, version, project; };

static int
lsattr_failed (int error, const char *what, const char *path)
{
    fprintf (stderr, "lsattr: %s %s %s\n", strerror (error), what, path);
    return -1;
}

static int
print_one (const char *path, const struct lsattr_options *o)
{
    struct stat st;
    unsigned int flags = 0, version = 0;
    struct lsattr_fsxattr x = { 0 };
    const char *what = "While reading flags on";
    int fd = -1, failed = 0;

    /* Attribute queries apply to regular files and directories, not the
       targets of symlinks supplied as operands or found during a walk. */
    if (lstat (path, &st) < 0) return lsattr_failed (errno, what, path);
    if (!S_ISREG (st.st_mode) && !S_ISDIR (st.st_mode)) return lsattr_failed (EOPNOTSUPP, what, path);
    fd = open (path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return lsattr_failed (errno, what, path);
    if (ioctl (fd, FS_IOC_GETFLAGS, &flags) < 0)
        failed = errno == ENOTTY ? EOPNOTSUPP : errno;
    else if (o->project && ioctl (fd, LSATTR_GETXATTR, &x) < 0)
        failed = errno, what = "While reading project on";
    if (!failed && o->project) printf ("%5u ", x.projid);
    if (!failed && o->version && ioctl (fd, LSATTR_GETVERSION, &version) < 0)
        failed = errno, what = "While reading version on";
    close (fd);
    if (failed) return lsattr_failed (failed, what, path);

    if (o->version) printf ("%-10u ", version);
    if (o->names) printf ("%-28s ", path);
    int any = 0;
    for (size_t i = 0; i < LSATTR_NFLAGS; i++) {
        int set = (flags & lsattr_flagtab[i].bit) != 0;
        if (!o->names) putchar (set ? lsattr_flagtab[i].ch : '-');
        else if (set) printf ("%s%s", any++ ? ", " : "", lsattr_flagtab[i].name);
    }
    if (o->names) puts (any ? "" : "---");
    else printf (" %s\n", path);
    return 0;
}

static int
list_dir_contents (const char *path, const struct lsattr_options *o)
{
    DIR *d = opendir (path);
    if (!d) return lsattr_failed (errno, "while reading directory", path);
    struct dirent *de;
    while ((de = readdir (d))) {
        int dot_dir = !strcmp (de->d_name, ".") || !strcmp (de->d_name, "..");
        if (!o->show_all && de->d_name[0] == '.') continue;
        char child[4096];
        if (snprintf (child, sizeof child, "%s/%s", path, de->d_name) >= (int)sizeof child) {
            lsattr_failed (ENAMETOOLONG, "while trying to stat", path);
            continue;
        }
        /* e2fsprogs diagnoses individual entry failures without failing
           the enclosing directory operand. */
        print_one (child, o);
        if (o->recurse && !dot_dir) {
            struct stat st;
            if (lstat (child, &st) == 0 && S_ISDIR (st.st_mode)) {
                printf ("\n%s:\n", child);
                list_dir_contents (child, o);
                putchar ('\n');
            }
        }
    }
    closedir (d);
    return 0;
}

static int
list_path (const char *path, const struct lsattr_options *o)
{
    struct stat st;
    if (lstat (path, &st) < 0) return lsattr_failed (errno, "while trying to stat", path);
    if (S_ISDIR (st.st_mode) && !o->dironly)
        return list_dir_contents (path, o);
    return print_one (path, o);
}

int
lsattr_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = { { NULL, 0, 0 } };
    struct lsattr_options o = { 0 };
    int c, verbose = 0, rc = EXECUTION_SUCCESS;
    bos_getopt g;

    bos_getopt_init (&g, "lsattr", "RVadlpv", longopts, list);
    g.no_hint = g.short_only = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'R': o.recurse = 1; break;
        case 'V': verbose = 1; break;
        case 'a': o.show_all = 1; break;
        case 'd': o.dironly = 1; break;
        case 'l': o.names = 1; break;
        case 'p': o.project = 1; break;
        case 'v': o.version = 1; break;
        default:
            bos_getopt_free (&g);
            fputs ("Usage: lsattr [-RVadlpv] [files...]\n", stderr);
            return EXECUTION_FAILURE;
        }
    if (verbose) fputs ("lsattr 1.47.2 (1-Jan-2025)\n", stderr);
    for (int i = 0; i < g.noperands; i++)
        if (list_path (g.operands[i], &o) < 0) rc = EXECUTION_FAILURE;
    if (!g.noperands && list_path (".", &o) < 0) rc = EXECUTION_FAILURE;
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

char *lsattr_doc[] = {
    "List file attributes on a Linux filesystem.",
    "",
    "    lsattr [-RVadlpv] [file...]",
    "",
    "    -d  list a directory itself, not its contents",
    "    -a  include dot entries        -R  recurse into directories",
    "    -l  names instead of letters   -V  show the program's version",
    "    -v  the file's version         -p  the project number",
    "",
    "Prints the lsattr flag string (dashes for unset) and the path.",
    (char *) NULL
};

struct builtin lsattr_struct = {
    "lsattr",
    lsattr_builtin,
    BUILTIN_ENABLED,
    lsattr_doc,
    "lsattr [-RVadlpv] [file...]",
    0
};
