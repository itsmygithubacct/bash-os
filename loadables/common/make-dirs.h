/* SPDX-License-Identifier: MIT */
/* Make a folder and those above it that are missing. One that is there already
   is no fault. 0, or -1 with errno. */
#ifndef BASHOS_MAKE_DIRS_H
#define BASHOS_MAKE_DIRS_H

#include "runtime.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

BOS_SHARED int bos_make_dirs (const char *path, mode_t mode);
/* Only the folders above PATH: everything in front of its last slash. */
BOS_SHARED int bos_make_parents (const char *path, mode_t mode);

#ifdef BOS_BODIES
static int
bos_make_path (const char *path, mode_t mode, int whole)
{
    char *copy = *path ? strdup (path) : NULL;
    int rc = copy ? 0 : -1;
    if (!*path) errno = ENOENT;
    for (char *p = copy; rc == 0 && *p;) {
        p += 1 + strcspn (p + 1, "/");
        char c = *p;
        if (!c && !whole) break;
        *p = '\0';
        if (mkdir (copy, mode) < 0 && errno != EEXIST) rc = -1;
        *p = c;
    }
    int wrong = errno;
    free (copy);
    errno = wrong;
    return rc;
}

BOS_SHARED int
bos_make_dirs (const char *path, mode_t mode)
{
    return bos_make_path (path, mode, 1);
}

BOS_SHARED int
bos_make_parents (const char *path, mode_t mode)
{
    return bos_make_path (path, mode, 0);
}
#endif

#endif
