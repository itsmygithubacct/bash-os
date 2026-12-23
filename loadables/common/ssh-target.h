/* SPDX-License-Identifier: MIT */
/* The two ends of `ssh sftp put|get' on this host. What a file had goes only
   when the source can be read, and as both names may be of one file, that is
   written over in its place. Only for ssh.c. */
#ifndef BASHOS_SSH_TARGET_H
#define BASHOS_SSH_TARGET_H

/* The first bytes of the file to send, before anything is opened there. */
static ssize_t bssh_first_read (int fd, char *buf, size_t n)
{
  ssize_t r;
  while ((r = read (fd, buf, n)) < 0 && errno == EINTR && !bssh_interrupted ())
    ;
  return r;
}

typedef struct { int fd; uint64_t n; } bssh_target;     /* FD is -1 at first */

/* Write to the file PATH, which the first call opens, also with no bytes. */
static int bssh_target_write (bssh_target *t, const char *path, const char *p, size_t n)
{
  if (t->fd < 0 && (t->fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, 0666)) < 0)
    return -1;
  if (n && write_all (t->fd, p, n) < 0)
    return -1;
  t->n += n;
  return 0;
}

/* The end, also after an error: what the file had after the new bytes goes. */
static int bssh_target_end (bssh_target *t)
{
  struct stat st;
  int err = 0;
  if (t->fd < 0) return 0;
  if (fstat (t->fd, &st) < 0
      || (S_ISREG (st.st_mode) && (uint64_t) st.st_size > t->n && ftruncate (t->fd, (off_t) t->n) < 0))
    err = errno;
  if (close (t->fd) < 0 && !err) err = errno;
  t->fd = -1;
  errno = err;
  return err ? -1 : 0;
}

#endif
