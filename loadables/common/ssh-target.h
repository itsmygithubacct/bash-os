/* SPDX-License-Identifier: MIT */
/* The two ends of `ssh sftp put|get'. A target is opened when the source can
   be read, written over in its place, and cut at the end of the new data as
   copy-end.h decides. Only for ssh.c. */
#ifndef BASHOS_SSH_TARGET_H
#define BASHOS_SSH_TARGET_H

#include "copy-end.h"

/* ---- signals: the end of the target is seen to before they have their way ---- */

static const int bssh_copy_signals[] = { SIGINT, SIGTERM, SIGHUP };
enum { BSSH_COPY_SIGNALS = 3 };
static struct sigaction bssh_copy_before[BSSH_COPY_SIGNALS];
static volatile sig_atomic_t bssh_copy_signal;

static void bssh_copy_note (int sig)
{
  bssh_copy_signal = sig;
  if (++bssh_signals < 2) return;
  /* Again: nobody wants to wait for the good order. */
  for (int i = 0; i < BSSH_COPY_SIGNALS; i++)
    if (bssh_copy_signals[i] == sig)
      sigaction (sig, &bssh_copy_before[i], NULL);
  raise (sig);
}

static void bssh_copy_begin (void)
{
  struct sigaction note = { .sa_handler = bssh_copy_note };
  sigemptyset (&note.sa_mask);
  bssh_signals = bssh_copy_signal = 0;
  bssh_copying = 1;
  for (int i = 0; i < BSSH_COPY_SIGNALS; i++)
    {
      sigaction (bssh_copy_signals[i], NULL, &bssh_copy_before[i]);
      if (bssh_copy_before[i].sa_handler != SIG_IGN)
        sigaction (bssh_copy_signals[i], &note, NULL);
    }
}

static void bssh_copy_end (void)
{
  int sig = bssh_signals == 1 ? bssh_copy_signal : 0;
  for (int i = 0; i < BSSH_COPY_SIGNALS; i++)
    sigaction (bssh_copy_signals[i], &bssh_copy_before[i], NULL);
  bssh_copying = 0;
  if (sig) raise (sig);
}

static int bssh_copy_stopped (void)
{
  return bssh_signals || bssh_interrupted ();
}

/* ---- files here ---- */

static struct ce_side bssh_side_here (int fd)
{
  struct stat st;
  if (fstat (fd, &st) < 0) return (struct ce_side) { 0 };
  return (struct ce_side) { .has_size = 1, .has_time = 1, .size = (uint64_t) st.st_size, .time = st.st_mtime };
}

static void bssh_copy_mixed (const char *what, const char *name)
{
  builtin_error ("%s: " CE_MIXED_TEXT, what, name);
}

/* The first bytes of the file to send, before anything is opened there. */
static ssize_t bssh_first_read (int fd, char *buf, size_t n)
{
  ssize_t r;
  while ((r = read (fd, buf, n)) < 0 && errno == EINTR && !bssh_copy_stopped ())
    ;
  return r;
}

typedef struct
{
  int fd;                       /* -1 at first */
  uint64_t n;                   /* written */
  int had;                      /* a file with something in it */
} bssh_target;

/* Write to the file PATH, which the first call opens, also with no bytes. */
static int bssh_target_write (bssh_target *t, const char *path, const char *p, size_t n)
{
  struct stat st;
  if (t->fd < 0)
    {
      if ((t->fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, 0666)) < 0 || fstat (t->fd, &st) < 0)
        return -1;
      t->had = S_ISREG (st.st_mode) && st.st_size > 0;
    }
  while (n)
    {
      ssize_t w = write (t->fd, p, n);
      if (w < 0 && errno == EINTR) continue;
      if (w < 0) return -1;
      p += w;
      n -= (size_t) w;
      t->n += (uint64_t) w;
    }
  return 0;
}

static int bssh_target_end (bssh_target *t, enum ce_end last)
{
  int err = 0;
  if (t->fd < 0) return 0;
  if (last == CE_CUT && ftruncate (t->fd, (off_t) t->n) < 0) err = errno;
  if (close (t->fd) < 0 && !err) err = errno;
  t->fd = -1;
  errno = err;
  return err ? -1 : 0;
}

#endif
