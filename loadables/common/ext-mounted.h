/* SPDX-License-Identifier: MIT */
/* ext-mounted.h: whether a device or an image file is mounted, used as swap
   or held by the system. For the tools that write to filesystems.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASH_OS_EXT_MOUNTED_H
#define BASH_OS_EXT_MOUNTED_H

#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { XM_MOUNTED = 1, XM_ROOT = 2, XM_READONLY = 4, XM_SWAP = 8, XM_BUSY = 16 };

/* Whether NAME is the same device or file as the one PATH and ST tell of. */
static inline int
xm_same (const char *name, const char *path, const struct stat *st)
{
    struct stat other;

    if (strcmp (name, path) == 0)
        return 1;
    if (name[0] != '/' || stat (name, &other) < 0)
        return 0;
    if (S_ISBLK (st->st_mode))
        return S_ISBLK (other.st_mode) && other.st_rdev == st->st_rdev;
    return !S_ISBLK (other.st_mode) && other.st_dev == st->st_dev && other.st_ino == st->st_ino;
}

/* What the system does with PATH, a set of XM_ bits; the place where it is
   mounted goes to WHERE. */
static inline int
xm_use (const char *path, char *where, size_t size)
{
    struct stat st, root;
    struct mntent entry;
    char line[4096];
    FILE *file;
    int found = 0;

    if (size)
        *where = '\0';
    if (stat (path, &st) < 0)
        return 0;
    if ((file = fopen ("/proc/swaps", "re")) != NULL)
    {
        while (fgets (line, sizeof line, file))
        {
            line[strcspn (line, " \t\n")] = '\0';
            if (line[0] == '/' && xm_same (line, path, &st))
            {
                found = XM_MOUNTED | XM_SWAP;
                snprintf (where, size, "<swap>");
            }
        }
        fclose (file);
    }
    if (!found && (file = setmntent ("/proc/mounts", "re")) != NULL)
    {
        while (getmntent_r (file, &entry, line, sizeof line))
            if (xm_same (entry.mnt_fsname, path, &st))
            {
                found = XM_MOUNTED;
                if (hasmntopt (&entry, MNTOPT_RO))
                    found |= XM_READONLY;
                if (strcmp (entry.mnt_dir, "/") == 0)
                    found |= XM_ROOT;
                snprintf (where, size, "%s", entry.mnt_dir);
                break;
            }
        endmntent (file);
    }
    if (S_ISBLK (st.st_mode))
    {
        int fd;

        if (!found && stat ("/", &root) == 0 && root.st_dev == st.st_rdev)
        {
            found = XM_MOUNTED | XM_ROOT;
            snprintf (where, size, "/");
        }
        fd = open (path, O_RDONLY | O_EXCL | O_CLOEXEC);
        if (fd >= 0)
            close (fd);
        else if (errno == EBUSY)
            found |= XM_BUSY;
    }
    return found;
}

#endif
