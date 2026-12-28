/* SPDX-License-Identifier: MIT */
/* File attributes for the Bash OS finfo builtin. */
#include <config.h>
/* Keep sizes, inode numbers and timestamps wide on 32-bit targets. */
#ifndef _FILE_OFFSET_BITS
# define _FILE_OFFSET_BITS 64
#endif
#if _FILE_OFFSET_BITS == 64 && !defined (_TIME_BITS)
# define _TIME_BITS 64
#endif
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <grp.h>
#include <pwd.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-mode.h"
#include "next-word.h"
#include "utility-signal.h"

#define FINFO_FIELDS "aAcCdfgGilmMnopsuU"
enum { FINFO_DATE_SIZE = 256, FINFO_PERMS_SIZE = sizeof "u=rwx,g=rwx,o=rwx" };

/* Only an entire decimal component denotes an open descriptor. In
   particular, /dev/fd/N/child is still a pathname. */
static int
finfo_lookup (const char *path, struct stat *st)
{
    static const char prefix[] = "/dev/fd/";
    if (strncmp (path, prefix, sizeof prefix - 1) != 0)
        return lstat (path, st);
    const char *p = path + sizeof prefix - 1;
    if (!*p || p[strspn (p, "0123456789")])
        return lstat (path, st);

    int fd = 0;
    while (*p) {
        int digit = *p++ - '0';
        if (fd > (INT_MAX - digit) / 10) {
            errno = EBADF;
            return -1;
        }
        fd = fd * 10 + digit;
    }
    return fstat (fd, st);
}

static const char *
finfo_type (mode_t mode)
{
    if (S_ISREG (mode))  return "S_IFREG";
    if (S_ISDIR (mode))  return "S_IFDIR";
    if (S_ISLNK (mode))  return "S_IFLNK";
    if (S_ISCHR (mode))  return "S_IFCHR";
    if (S_ISBLK (mode))  return "S_IFBLK";
    if (S_ISFIFO (mode)) return "S_IFFIFO";
    if (S_ISSOCK (mode)) return "S_IFSOCK";
    return "unknown";
}

/* Keep the three classes separate even when one has no permissions. */
static void
finfo_symbolic (mode_t mode, char out[static FINFO_PERMS_SIZE])
{
    char bits[10];
    bos_mode_string (mode, bits);
    for (int i = 0; i < 3; i++) {
        if (i) *out++ = ',';
        *out++ = "ugo"[i];
        *out++ = '=';
        for (int j = 0; j < 3; j++) {
            char ch = bits[3 * i + j];
            if (ch != '-') *out++ = ch;
        }
    }
    *out = '\0';
}

static const char *
finfo_user (uid_t uid)
{
    struct passwd *pw = getpwuid (uid);
    return pw ? pw->pw_name : "UNKNOWN";
}

static const char *
finfo_group (gid_t gid)
{
    struct group *gr = getgrgid (gid);
    return gr ? gr->gr_name : "UNKNOWN";
}

static int
finfo_date (time_t when, char out[static FINFO_DATE_SIZE])
{
    struct tm local;
    if (!localtime_r (&when, &local))
        return -1;
    if (!strftime (out, FINFO_DATE_SIZE, "%a %b %e %H:%M:%S %Y", &local)) {
        errno = EOVERFLOW;
        return -1;
    }
    return 0;
}

/* Do not size the read from st_size. Virtual links can report zero, and
   a link can change between the metadata lookup and the read. */
static int
finfo_target (const char *path, char target[static PATH_MAX + 1])
{
    ssize_t n = readlink (path, target, PATH_MAX + 1);
    if (n < 0)
        return -1;
    if (n > PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    target[n] = '\0';
    return 0;
}

/* Fetch the fallible parts of a summary before printing its first line. */
static int
finfo_summary (const struct stat *st)
{
    char perms[FINFO_PERMS_SIZE];
    char access_time[FINFO_DATE_SIZE], modify_time[FINFO_DATE_SIZE];
    char change_time[FINFO_DATE_SIZE];
    mode_t mode = st->st_mode;

    if (finfo_date (st->st_atime, access_time) < 0
        || finfo_date (st->st_mtime, modify_time) < 0
        || finfo_date (st->st_ctime, change_time) < 0)
        return -1;
    finfo_symbolic (mode, perms);
    /* The summary reports the device represented by the file. The -d
       field instead gives the device containing the file. */
    printf ("Device (major/minor): %ju (%u/%u)\n",
            (uintmax_t) st->st_rdev, (unsigned int) major (st->st_rdev),
            (unsigned int) minor (st->st_rdev));
    printf ("Inode: %ju\nMode: (%o) %s %s\nLink count: %ju\n",
            (uintmax_t) st->st_ino, (unsigned int) mode, finfo_type (mode),
            perms, (uintmax_t) st->st_nlink);
    if (ferror (stdout)) return 0;
    printf ("Uid of owner: %ju (%s)\n", (uintmax_t) st->st_uid, finfo_user (st->st_uid));
    printf ("Gid of owner: %ju (%s)\n", (uintmax_t) st->st_gid, finfo_group (st->st_gid));
    if (ferror (stdout)) return 0;
    printf ("Device type: %ju\nFile size: %jd\n",
            (uintmax_t) st->st_rdev, (intmax_t) st->st_size);
    printf ("File last access time: %s\nFile last modify time: %s\n"
            "File last status change time: %s\n", access_time, modify_time, change_time);
    return 0;
}

/* A negative result denotes an operand error. The caller checks stdout
   separately, since an output error stops the whole invocation. */
static int
finfo_show (const char *path, int field, mode_t mask)
{
    struct stat st;
    char perms[FINFO_PERMS_SIZE], date[FINFO_DATE_SIZE];
    time_t when;

    if (field == 'l') {
        char target[PATH_MAX + 1];
        if (finfo_target (path, target) < 0) return -1;
        puts (target);
        return 0;
    }
    if (finfo_lookup (path, &st) < 0) return -1;
    switch (field) {
    case 0: return finfo_summary (&st);
    case 's': printf ("%jd\n", (intmax_t) st.st_size); break;
    case 'd': printf ("%ju\n", (uintmax_t) st.st_dev); break;
    case 'i': printf ("%ju\n", (uintmax_t) st.st_ino); break;
    case 'f': printf ("%ju:%ju\n", (uintmax_t) st.st_dev, (uintmax_t) st.st_ino); break;
    case 'n': printf ("%ju\n", (uintmax_t) st.st_nlink); break;
    case 'u': printf ("%ju\n", (uintmax_t) st.st_uid); break;
    case 'U': puts (finfo_user (st.st_uid)); break;
    case 'g': printf ("%ju\n", (uintmax_t) st.st_gid); break;
    case 'G': puts (finfo_group (st.st_gid)); break;
    case 'o':
    case 'P':
        printf ("%o\n", (unsigned int) (st.st_mode & mask));
        break;
    case 'p':
        finfo_symbolic (st.st_mode, perms);
        puts (perms);
        break;
    case 'a': case 'A': case 'm': case 'M': case 'c': case 'C':
        if (field == 'a' || field == 'A') when = st.st_atime;
        else if (field == 'm' || field == 'M') when = st.st_mtime;
        else when = st.st_ctime;
        if (field == 'A' || field == 'M' || field == 'C') {
            if (finfo_date (when, date) < 0) return -1;
            puts (date);
        } else
            printf ("%jd\n", (intmax_t) when);
        break;
    }
    return 0;
}

/* Leave no pending bytes or error indicator for a later redirection. */
static int
finfo_flush (void)
{
    if (!ferror (stdout) && fflush (stdout) == 0 && !ferror (stdout))
        return EXECUTION_SUCCESS;
    int error = errno ? errno : EIO;
    __fpurge (stdout);
    clearerr (stdout);
    if (!bos_stopped ())
        builtin_error ("write error: %s", strerror (error));
    return EXECUTION_FAILURE;
}

int
finfo_builtin (WORD_LIST *list)
{
    int field = 0, status = EXECUTION_SUCCESS;
    mode_t mask = BOS_MODE_BITS;

    while (list) {
        const char *arg = list->word->word;
        if (arg[0] != '-' || !arg[1]) break;
        list = list->next;
        if (strcmp (arg, "--") == 0) break;
        if (strcmp (arg, "--help") == 0) {
            builtin_help ();
            return finfo_flush ();
        }
        if (strcmp (arg, "--version") == 0) {
            printf ("finfo (bash-os builtin, Bash %s)\n", dist_version);
            return finfo_flush ();
        }
        for (const char *opt = arg + 1; *opt; opt++) {
            field = (unsigned char) *opt;
            if (field == 'P') {
                const char *word = opt[1] ? opt + 1 : bos_next_word (&list);
                if (!word) {
                    builtin_error ("-P requires an octal mask");
                    return EXECUTION_FAILURE;
                }
                const char *end = word;
                int digits;
                long value = bos_mode_octal (&end, &digits);
                if (value < 0 || !digits || *end) {
                    builtin_error ("%s: invalid octal mask", *word ? word : "''");
                    return EXECUTION_FAILURE;
                }
                mask = (mode_t) value;
                break;
            }
            if (!strchr (FINFO_FIELDS, field)) {
                builtin_error ("%s: invalid option", arg);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (field == 'o') mask = BOS_MODE_BITS;
        }
    }
    if (!list) {
        builtin_usage ();
        return EXECUTION_FAILURE;
    }
    if (!field || field == 'A' || field == 'M' || field == 'C')
        tzset ();
    while (list) {
        const char *path = bos_next_word (&list);
        if (bos_stopped ()) return EXECUTION_FAILURE;
        if (finfo_show (path, field, mask) < 0) {
            int error = errno;
            if (!bos_stopped ())
                builtin_error ("%s: %s", *path ? path : "''", strerror (error));
            status = EXECUTION_FAILURE;
        } else if (finfo_flush () != EXECUTION_SUCCESS)
            return EXECUTION_FAILURE;
    }
    return status;
}

char *finfo_doc[] = {
    "Display information about file attributes.",
    "",
    "Print a summary for each FILE or select one field to print per line.",
    "The last field option takes effect. Use -- before a name starting with -.",
    "",
    "  -s           Size in bytes",
    "  -d, -i, -f   Device number, inode number, or device:inode",
    "  -n           Number of hard links",
    "  -l           Target text of a symbolic link",
    "  -u, -U       Owner ID or name",
    "  -g, -G       Group ID or name",
    "  -o, -p       Permissions in octal or as u=...,g=...,o=...",
    "  -P MASK      Permission bits selected by octal MASK (0 through 7777)",
    "  -a, -m, -c   Access, modification, or status change in epoch seconds",
    "  -A, -M, -C   The same times as local dates",
    "  --help       Show this help",
    "  --version    Show version information",
    "",
    "Attributes describe the link itself for symbolic links. For /dev/fd/N",
    "they describe the open descriptor N. The -l option reads the named link.",
    "Return 0 on success or 1 for a bad mask, a failed lookup or a write",
    "error. After a lookup failure, continue with the remaining files.",
    (char *) NULL
};

struct builtin finfo_struct = {
    "finfo", finfo_builtin, BUILTIN_ENABLED, finfo_doc,
    "finfo [-" FINFO_FIELDS " | -P MASK] [--] FILE...", 0
};
