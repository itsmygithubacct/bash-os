/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_KERNEL_ROOT_H
#define BASHOS_KERNEL_ROOT_H
/* Find the device behind the root filesystem, as libmount does. A kernel
   that mounts its root without an initramfs lists the source as /dev/root,
   a name that usually has no device node. */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#ifndef KERNEL_ROOT_CMDLINE
#  define KERNEL_ROOT_CMDLINE "/proc/cmdline"
#endif
#ifndef KERNEL_ROOT_SYSFS
#  define KERNEL_ROOT_SYSFS "/sys"
#endif
#ifndef KERNEL_ROOT_DEVDISK
#  define KERNEL_ROOT_DEVDISK "/dev/disk"
#endif

static const char *const kr_tags[][2] = {
    { "LABEL=", "by-label" }, { "UUID=", "by-uuid" },
    { "PARTLABEL=", "by-partlabel" }, { "PARTUUID=", "by-partuuid" },
    { "ID=", "by-id" },
};

/* The index of the tag SPEC starts with, or -1. */
static int
kr_tag (const char *spec)
{
    for (size_t i = 0; i < sizeof kr_tags / sizeof *kr_tags; i++)
        if (!strncmp (spec, kr_tags[i][0], strlen (kr_tags[i][0])))
            return (int) i;
    return -1;
}

/* LABEL=, UUID=, PARTLABEL=, PARTUUID= and ID= through the udev symlinks */
static char *
kr_resolve_tag (const char *spec)
{
    char path[PATH_MAX], val[NAME_MAX + 1];
    struct stat st;
    int tag = kr_tag (spec);

    if (tag < 0)
        return NULL;
    const char *v = spec + strlen (kr_tags[tag][0]);
    size_t n = strlen (v);
    if (n >= 2 && (v[0] == '"' || v[0] == '\'') && v[n - 1] == v[0]) {
        v++;
        n -= 2;
    }
    if (!n || n > NAME_MAX || memchr (v, '/', n))
        return NULL;
    memcpy (val, v, n);
    val[n] = '\0';
    snprintf (path, sizeof path, "%s/%s/%s", KERNEL_ROOT_DEVDISK, kr_tags[tag][1], val);
    /* libblkid accepts udev tag links only when they name a block device. */
    if (stat (path, &st) != 0 || !S_ISBLK (st.st_mode))
        return NULL;
    return realpath (path, NULL);
}

/* The sysfs name of a block device as /dev/NAME. */
static char *
kr_devno_path (unsigned maj, unsigned min)
{
    char path[PATH_MAX], buf[PATH_MAX];
    char *res = NULL;

    snprintf (path, sizeof path, "%s/dev/block/%u:%u/uevent", KERNEL_ROOT_SYSFS, maj, min);
    FILE *f = fopen (path, "re");
    if (!f)
        return NULL;
    while (fgets (buf, sizeof buf, f))
        if (!strncmp (buf, "DEVNAME=", 8)) {
            buf[strcspn (buf, "\n")] = '\0';
            size_t n = strlen (buf + 8) + 6;
            if ((res = malloc (n)))
                snprintf (res, n, "/dev/%s", buf + 8);
            break;
        }
    fclose (f);
    return res;
}

/* The device named by the first root= option on the kernel command line.
   *GIVEN says whether there was one, resolvable or not. */
static char *
kr_cmdline_root (int *given)
{
    FILE *f = fopen (KERNEL_ROOT_CMDLINE, "re");
    char *line = NULL, *spec = NULL, *res = NULL, *end, *save;
    size_t cap = 0;
    unsigned maj, min;

    *given = 0;
    if (!f)
        return NULL;
    if (getline (&line, &cap, f) > 0)
        for (char *tok = strtok_r (line, " \t\n", &save); tok && !spec;
             tok = strtok_r (NULL, " \t\n", &save))
            if (!strncmp (tok, "root=", 5))
                spec = tok + 5;
    fclose (f);
    if (spec && *spec) {
        *given = 1;
        if (*spec == '/') {
            if (!(res = realpath (spec, NULL)))
                res = strdup (spec);
        } else if (kr_tag (spec) >= 0)
            res = kr_resolve_tag (spec);
        else if (sscanf (spec, "%u:%u", &maj, &min) == 2)
            res = kr_devno_path (maj, min);
        else if (!spec[strspn (spec, "0123456789abcdefABCDEF")]) {
            /* the kernel's packed device number, such as 802 */
            errno = 0;
            unsigned long n = strtoul (spec, &end, 16);
            if (!errno && n <= 0xffffffffUL)
                res = kr_devno_path ((n & 0xfff00) >> 8, (n & 0xff) | ((n >> 12) & 0xfff00));
        }
    }
    free (line);
    return res;
}

/* Resolve a /dev/root mount source: the mount's own device number when it
   has a device node, otherwise root=. NULL when neither names a device. */
static char *
kr_mount_root (unsigned maj, unsigned min)
{
    struct stat st;
    int given;

    if (maj) {
        char *r = kr_devno_path (maj, min);
        if (r && stat (r, &st) == 0 && S_ISBLK (st.st_mode)
            && major (st.st_rdev) == maj && minor (st.st_rdev) == min)
            return r;
        free (r);
    }
    return kr_cmdline_root (&given);
}

#endif
