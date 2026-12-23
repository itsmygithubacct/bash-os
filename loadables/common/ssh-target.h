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

/* What the server says of a file; KNOWN when all of it is there. */
typedef struct { int known; uint64_t size; uint32_t uid, gid, mode, mtime; } bssh_file;

/* Can this be the very file that the server speaks of, which is on this host
   then? It must not be emptied, and is written over in its place. Another one
   that agrees in all of this has the same content as good as always. */
static int bssh_same_file (const struct stat *st, const bssh_file *there)
{
  return there->known && there->size == (uint64_t) st->st_size && there->uid == st->st_uid
         && there->gid == st->st_gid && there->mode == st->st_mode && there->mtime == (uint32_t) st->st_mtime;
}

typedef struct
{
  int fd;                       /* -1 at first */
  uint64_t n;
  bssh_file from;               /* the source */
  int itself;                   /* it can be the same file */
} bssh_target;

/* Write to the file PATH, which the first call opens, also with no bytes. */
static int bssh_target_write (bssh_target *t, const char *path, const char *p, size_t n)
{
  struct stat st;
  if (t->fd < 0)
    {
      if ((t->fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, 0666)) < 0 || fstat (t->fd, &st) < 0)
        return -1;
      t->itself = bssh_same_file (&st, &t->from);
      if (!t->itself && S_ISREG (st.st_mode) && ftruncate (t->fd, 0) < 0)
        return -1;
    }
  if (n && write_all (t->fd, p, n) < 0)
    return -1;
  t->n += n;
  return 0;
}

/* The end. WHOLE when all has come: what the file had after that goes. */
static int bssh_target_end (bssh_target *t, int whole)
{
  struct stat st;
  int err = 0;
  if (t->fd < 0) return 0;
  if (t->itself && whole
      && (fstat (t->fd, &st) < 0 || ((uint64_t) st.st_size > t->n && ftruncate (t->fd, (off_t) t->n) < 0)))
    err = errno;
  if (close (t->fd) < 0 && !err) err = errno;
  t->fd = -1;
  errno = err;
  return err ? -1 : 0;
}

#endif
