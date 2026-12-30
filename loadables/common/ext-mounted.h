/* SPDX-License-Identifier: MIT */
/* ext-mounted.h: whether a device or an image file is mounted, used as swap
   or held by the system. For the tools that write to filesystems.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASH_OS_EXT_MOUNTED_H
#define BASH_OS_EXT_MOUNTED_H

#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/major.h>
#include <mntent.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "runtime.h"

enum { XM_MOUNTED = 1, XM_ROOT = 2, XM_READONLY = 4, XM_SWAP = 8, XM_BUSY = 16 };

/* What the system does with PATH, a set of XM_ bits; the place where it is
   mounted goes to WHERE. */
BOS_SHARED int xm_use (const char *path, char *where, size_t size);

/* In the shell only _runtime/ext-mounted.c compiles what follows. */
#if defined (BOS_BODIES) || defined (BOS_EXT_MOUNTED_HERE)

/* Whether the file that the system names in ENTRY, below /sys, is the one of ST. */
static int
xm_backs (const char *entry, const struct stat *st)
{
    struct stat other;
    char name[4096];
    FILE *file = fopen (entry, "re");
    size_t n;

    if (file == NULL)
        return 0;
    n = fread (name, 1, sizeof name - 1, file);
    fclose (file);
    if (n && name[n - 1] == '\n')
        n--;
    name[n] = '\0';
    return name[0] == '/' && stat (name, &other) == 0 && other.st_dev == st->st_dev && other.st_ino == st->st_ino;
}

/* Whether NAME is a loop device, or a partition of one, that shows the file
   of ST. The device itself knows best, but not everybody may open it; what
   /sys says anybody can read. */
static int
xm_loop (const char *name, const struct stat *st)
{
    static const char *const places[] = { "/sys/dev/block/%u:%u/loop/backing_file", "/sys/dev/block/%u:%u/../loop/backing_file" };
    struct stat device;
    char entry[128];

    if (!S_ISREG (st->st_mode))
        return 0;
    if (stat (name, &device) == 0)
    {
        if (!S_ISBLK (device.st_mode))
            return 0;
        if (major (device.st_rdev) == LOOP_MAJOR)
        {
            struct loop_info64 info;
            int fd = open (name, O_RDONLY | O_NONBLOCK | O_CLOEXEC), known;

            memset (&info, 0, sizeof info);
            known = fd >= 0 && ioctl (fd, LOOP_GET_STATUS64, &info) == 0;
            if (fd >= 0)
                close (fd);
            if (known && info.lo_inode == st->st_ino && info.lo_device == st->st_dev)
                return 1;
        }
        for (size_t i = 0; i < sizeof places / sizeof *places; i++)
        {
            snprintf (entry, sizeof entry, places[i], major (device.st_rdev), minor (device.st_rdev));
            if (xm_backs (entry, st))
                return 1;
        }
    }
    else if (strncmp (name, "/dev/loop", 9) == 0 && isdigit ((unsigned char) name[9]))
    {   /* no such node here, as in a container */
        size_t n = strspn (name + 9, "0123456789");

        if (n < 12)
        {
            snprintf (entry, sizeof entry, "/sys/block/loop%.*s/loop/backing_file", (int) n, name + 9);
            return xm_backs (entry, st);
        }
    }
    return 0;
}

/* Whether NAME is the same device or file as the one PATH and ST tell of, or
   a loop device that shows it. */
static int
xm_same (const char *name, const char *path, const struct stat *st)
{
    struct stat other;

    if (strcmp (name, path) == 0)
        return 1;
    if (name[0] != '/')
        return 0;
    if (xm_loop (name, st))
        return 1;
    if (stat (name, &other) < 0)
        return 0;
    if (S_ISBLK (st->st_mode))
        return S_ISBLK (other.st_mode) && other.st_rdev == st->st_rdev;
    return !S_ISBLK (other.st_mode) && other.st_dev == st->st_dev && other.st_ino == st->st_ino;
}

BOS_SHARED int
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
#endif
