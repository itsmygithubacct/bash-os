/* SPDX-License-Identifier: MIT */
/* Test-only getrandom link wrapper: exercise production entropy reads using an
   owned regular-file fixture, a few bytes at a time and with interruptions.
   Linked only into the sanitizer test module. */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/random.h>
#include <unistd.h>

extern ssize_t __real_getrandom (void *, size_t, unsigned int);
ssize_t
__wrap_getrandom (void *to, size_t n, unsigned int flags)
{
  static int fd = -1, calls;
  const char *fixture = getenv ("SOL_COREUTILS_RANDOM_FIXTURE");
  ssize_t got;

  if (!fixture)
    return __real_getrandom (to, n, flags);
  if (++calls % 3 == 2)
    {
      errno = EINTR;
      return -1;
    }
  if (fd < 0 && (fd = open (fixture, O_RDONLY | O_CLOEXEC)) < 0)
    {
      /* As of a kernel without the call. /dev/urandom is there, and must not
         be taken instead. */
      errno = ENOSYS;
      return -1;
    }
  got = read (fd, to, n < 3001 ? n : 3001);
  if (got == 0)
    {
      errno = EIO;
      return -1;
    }
  return got;
}
