/* SPDX-License-Identifier: MIT */
#include <dirent.h>
#include "small-file.h"

static int
attribute (const char *path, char *value, size_t size)
{
    return bos_read_line (AT_FDCWD, path, value, size) > 0 ? 0 : -1;
}

static int
change (const char *path, const char *value)
{
    int fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write (fd, value, strlen (value));
    int err = errno;
    close (fd);
    errno = err;
    return n == (ssize_t)strlen (value) ? 0 : -1;
}
