/* SPDX-License-Identifier: MIT */
/* The decimal width of Linux process IDs for ps and dmesg. */
#ifndef BASHOS_PID_WIDTH_H
#define BASHOS_PID_WIDTH_H

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include "env.h"

/* A partial proc tree without a usable limit keeps the seven-digit default. */
static inline int
bos_pid_width (void)
{
    char path[1024], buf[32];
    int len = snprintf (path, sizeof path, "%s/sys/kernel/pid_max", bos_env ("BASHOS_PROC_ROOT", "/proc"));
    if (len < 0 || (size_t)len >= sizeof path) return 7;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 7;
    ssize_t n = read (fd, buf, sizeof buf);
    close (fd);
    if (n > 0 && buf[n - 1] == '\n') n--;
    if (n < 3 || n > 7 || buf[0] == '0') return 7;
    for (int i = 0; i < n; i++)
        if (buf[i] < '0' || buf[i] > '9') return 7;
    return (int)n;
}

#endif
