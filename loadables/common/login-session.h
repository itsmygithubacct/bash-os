/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_LOGIN_SESSION_H
#define BASHOS_LOGIN_SESSION_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Login records for logname. The guest kernel has no audit login UID, so
   a root sshd leaves one record per session in a root-owned directory:
   the file is named by the session ID and holds the login UID and the
   start time of the session leader, which logname checks against /proc so
   a stale record never matches a later process that reuses the ID. An
   ordinary user cannot create or change one; logname also ignores any
   record that is not root-owned. The directory is fixed (logname has the
   same path), not taken from the environment. */
#define BOS_LOGIN_DIR "/var/run/bash-os-login"

/* Field 22 of /proc/PID/stat, or 0 when it cannot be read. */
static inline unsigned long long
bos_login_start (pid_t pid)
{
  char path[64], buf[1024];
  snprintf (path, sizeof path, "/proc/%ld/stat", (long) pid);
  int fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return 0;
  ssize_t n;
  do
    n = read (fd, buf, sizeof buf - 1);
  while (n < 0 && errno == EINTR);
  close (fd);
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  char *p = strrchr (buf, ')');
  if (!p)
    return 0;
  p++;
  /* p is at field 3; skip fields 3..21 */
  for (int field = 3; field < 22; field++)
    {
      while (*p == ' ')
        p++;
      while (*p && *p != ' ')
        p++;
    }
  while (*p == ' ')
    p++;
  if (*p < '0' || *p > '9')
    return 0;
  char *end;
  errno = 0;
  unsigned long long start = strtoull (p, &end, 10);
  return errno || *end != ' ' ? 0 : start;
}

#endif
