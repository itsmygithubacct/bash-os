/* SPDX-License-Identifier: MIT */
/* parent-dir.h: the directory that a path is in. */
#ifndef BASHOS_PARENT_DIR_H
#define BASHOS_PARENT_DIR_H

#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

/* Put it into DIR, "." for a bare name. -1 if it does not fit into ROOM bytes. */
static inline int
bos_parent_dir (const char *path, char *dir, size_t room)
{
    const char *slash = strrchr (path, '/');
    int n = !slash ? 1 : slash == path ? 1 : slash - path < (ptrdiff_t) room ? (int) (slash - path) : -1;
    if (n < 0 || (size_t) n >= room) return -1;
    memcpy (dir, slash ? path : ".", (size_t) n);
    dir[n] = '\0';
    return 0;
}

/* Make the directory that PATH is in durable. 0, or -1 with errno. */
static inline int
bos_fsync_parent (const char *path)
{
    char dir[512];
    if (bos_parent_dir (path, dir, sizeof dir) < 0) return -1;
    int fd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = fsync (fd);
    close (fd);
    return rc;
}
#endif
