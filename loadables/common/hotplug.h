/* SPDX-License-Identifier: MIT */
#include <dirent.h>

static int
attribute (const char *path, char *value, size_t size)
{
    FILE *fp = fopen (path, "r");
    if (!fp) return -1;
    int ok = fgets (value, size, fp) != NULL;
    fclose (fp);
    if (ok) value[strcspn (value,"\n")] = 0;
    return ok ? 0 : -1;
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
