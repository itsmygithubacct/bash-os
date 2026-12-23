/* SPDX-License-Identifier: MIT */
/* Fault injection for production timestamp framing; only the named private log.
   And time for a service to run between one signal and the next. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int kill(pid_t pid, int sig)
{
  int rc = syscall(SYS_kill, pid, sig), saved = errno;
  if (sig == SIGTERM && getenv("SV_TEST_SLOW_TERM")) usleep(100000);
  errno = saved;
  return rc;
}

ssize_t write(int fd, const void *buf, size_t n)
{
  char link[64], path[1024];
  const char *target = getenv("SV_TEST_WRITE_TARGET");
  if (target && n)
    {
      snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
      ssize_t len = readlink(link, path, sizeof path - 1);
      if (len >= 0)
        {
          path[len] = 0;
          if (strcmp(path, target) == 0)
            {
              static unsigned calls;
              ++calls;
              if (calls % 3 == 1) { errno = EINTR; return -1; }
              if (n > 7) n = 7;
            }
        }
    }
  return syscall(SYS_write, fd, buf, n);
}
