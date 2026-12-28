/* SPDX-License-Identifier: MIT */
#include <ctype.h>
#include <limits.h>
#include <linux/blkpg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/ioctl.h>

static int
px_ioctl (int fd, int op, int n, long long start, long long length)
{
    struct blkpg_partition part = { .start = start, .length = length, .pno = n };
    struct blkpg_ioctl_arg arg = { .op = op, .datalen = sizeof part, .data = &part };
    return ioctl (fd, BLKPG, &arg);
}

/* Where sysfs has the block device DEV. */
static void
px_sysfs (char *path, size_t room, dev_t dev, const char *leaf)
{
    snprintf (path, room, "/sys/dev/block/%u:%u%s", major (dev), minor (dev), leaf);
}

/* Partition start and length in 512-byte sectors. Use the kernel's
   device name, which can differ from the path passed to the command. */
static inline int
px_geometry (dev_t dev, unsigned n, const char *field, unsigned long long *value)
{
    char dir[80], target[PATH_MAX], path[512];
    px_sysfs (dir,sizeof dir,dev,"");
    if (!realpath (dir,target)) return -1;
    char *base = strrchr (target,'/')+1;
    if (!*base) return -1;
    snprintf (path,sizeof path,"%s/%.255s%s%u/%s",dir,base,
              isdigit ((unsigned char)base[strlen (base)-1]) ? "p" : "",n,field);
    FILE *fp = fopen (path,"r");
    if (!fp) return -1;
    int rc = fscanf (fp,"%llu",value) == 1 ? 0 : -1;
    fclose (fp);
    return rc;
}
