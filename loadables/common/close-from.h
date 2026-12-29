/* SPDX-License-Identifier: MIT */
/* Close inherited descriptors in a child before it runs another program. */
#ifndef BASHOS_CLOSE_FROM_H
#define BASHOS_CLOSE_FROM_H

#include "runtime.h"
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

BOS_SHARED int bos_close_from (unsigned first);

#ifdef BOS_BODIES
BOS_SHARED int
bos_close_from (unsigned first)
{
#ifdef SYS_close_range
  if (syscall (SYS_close_range, first, ~0U, 0U) == 0) return 0;
#endif
  /* Enumerate actual descriptors, including ones above a lowered rlimit. */
  DIR *d = opendir ("/proc/self/fd");
  if (!d) return -1;
  for (;;)
    {
      /* A read error is not end-of-directory: executing now could leak any
         descriptors not yet visited. Ignore errno left by an earlier close. */
      errno = 0;
      struct dirent *ent = readdir (d);
      if (!ent)
        {
          int saved = errno;
          closedir (d);
          if (saved) { errno = saved; return -1; }
          return 0;
        }
      char *end;
      long fd = strtol (ent->d_name, &end, 10);
      if (*ent->d_name && !*end && fd >= 0 && (unsigned long) fd >= first && fd != dirfd (d))
        close ((int) fd);
    }
}
#endif
#endif
