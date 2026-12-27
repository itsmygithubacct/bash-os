/* SPDX-License-Identifier: MIT */
/* The program that a builtin stands in for, when a job is handed to it. */
#ifndef BASHOS_PROGRAM_BEHIND_H
#define BASHOS_PROGRAM_BEHIND_H
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Whether PATH is a program other than bash-os. In an installation of
   bash-os it can be a link to the shell, or to a script that the shell runs
   and that calls the builtin again: executing it would never end. */
static int
bos_program_behind (const char *path)
{
    struct stat self, file;
    if (stat ("/proc/self/exe", &self) || stat (path, &file) || !S_ISREG (file.st_mode)
        || access (path, X_OK) || (file.st_dev == self.st_dev && file.st_ino == self.st_ino))
        return 0;
    char head[256];
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    ssize_t n = fd < 0 ? 0 : read (fd, head, sizeof head - 1);
    if (fd >= 0)
        close (fd);
    if (n < 3 || memcmp (head, "#!", 2))
        return 1;
    head[n] = 0;
    char *shell = head + 2 + strspn (head + 2, " \t");
    shell[strcspn (shell, " \t\r\n")] = 0;
    return stat (shell, &file) || file.st_dev != self.st_dev || file.st_ino != self.st_ino;
}
#endif
