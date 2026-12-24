/* SPDX-License-Identifier: MIT */
/* Where the output of a command on another machine goes: to this process's
   own output, a file or a variable, as it comes. Only for ssh.c. */
#ifndef BASHOS_SSH_OUTPUT_H
#define BASHOS_SSH_OUTPUT_H

#include "utility-signal.h"

extern volatile sig_atomic_t interrupt_state, terminating_signal;
extern int first_pending_trap (void);

/* How a command came to its end when it was not with its own status. */
enum { BSSH_WRONG = -1, BSSH_LOST = -2, BSSH_STOPPED = -3 };

typedef struct {
  int fd;                       /* -1: only gathered */
  int mine;                     /* opened here */
  const char *name;             /* for messages */
  int gather;                   /* for a variable: all of it is kept in ALL */
  int later;                    /* also the file with the input: written at the end */
  int shut;                     /* nothing can be written there any more */
  int wrong;                    /* and not only because its reader has gone */
  blob all;
} bssh_sink;

/* Signals that came while a file is copied (ssh-target.h): the first one ends
   the copy in good order, what is under way is still read. */
static volatile sig_atomic_t bssh_copying, bssh_signals;

/* Is the user, or the end of the shell, waiting for this to stop? */
static int bssh_interrupted (void)
{
  if (bssh_copying && bssh_signals == 1) return 0;
  int trap = first_pending_trap ();
  return interrupt_state || bos_program_is_dead () || trap == SIGINT || trap == SIGQUIT;
}

/* A reader that has gone is an error of one write here, and does not end the
   shell with a signal. */
static void bssh_no_sigpipe (struct sigaction *before)
{
  struct sigaction ignore = { .sa_handler = SIG_IGN };
  sigemptyset (&ignore.sa_mask);
  sigaction (SIGPIPE, &ignore, before);
}

/* No file or socket opened later may take the place of a closed standard
   descriptor, or the output would go there. HELD has those to close again. */
static void bssh_hold_standard (int held[3])
{
  for (int fd = 0; fd < 3; fd++)
    {
      held[fd] = -1;
      if (fcntl (fd, F_GETFD) < 0 && errno == EBADF)
        held[fd] = open ("/dev/null", (fd ? O_RDONLY : O_WRONLY) | O_CLOEXEC);
    }
}

static void bssh_free_standard (const int held[3])
{
  for (int i = 0; i < 3; i++)
    if (held[i] >= 0) close (held[i]);
}

static void bssh_sink_fail (bssh_sink *s, int error)
{
  s->shut = 1;
  if (error == EPIPE || error == EBADF)
    return;
  s->wrong = 1;
  builtin_error ("write %s: %s", s->name, strerror (error));
}

static int bssh_sink_write (bssh_sink *s, const char *p, size_t n)
{
  while (n)
    {
      ssize_t w = write (s->fd, p, n);
      if (w >= 0)
        {
          p += w;
          n -= (size_t) w;
        }
      else if (errno == EINTR)
        {
          if (bssh_interrupted ()) return 0;
        }
      else if (errno == EAGAIN)
        {
          struct pollfd room = { s->fd, POLLOUT, 0 };
          if (poll (&room, 1, 1000) < 0 && bssh_interrupted ()) return 0;
        }
      else
        {
          bssh_sink_fail (s, errno);
          return -1;
        }
    }
  return 0;
}

/* -1: from now on nothing is taken any more; said once. */
static int bssh_sink_give (bssh_sink *s, const char *p, size_t n)
{
  if (s->shut || !n)
    return 0;
  if ((s->gather || s->later) && blob_append (&s->all, p, n) < 0)
    {
      bssh_sink_fail (s, ENOMEM);
      return -1;
    }
  return s->fd < 0 || s->later ? 0 : bssh_sink_write (s, p, n);
}

/* The files of both sinks, not changed yet: that waits until the command
   runs. What is also its input is written when it has been read. */
static int bssh_sinks_open (bssh_sink s[2], const char *const file[2], const char *input)
{
  struct stat st[2], in;
  int has_input = input && stat (input, &in) == 0 && S_ISREG (in.st_mode);
  for (int i = 0; i < 2; i++)
    {
      s[i].name = file[i] ? file[i] : i ? "stderr" : "stdout";
      s[i].fd = file[i] ? open (file[i], O_WRONLY | O_CREAT | O_CLOEXEC, 0666)
                : s[i].gather ? -1 : i ? STDERR_FILENO : STDOUT_FILENO;
      if (!file[i]) continue;
      if (s[i].fd < 0 || fstat (s[i].fd, &st[i]) < 0)
        {
          builtin_error ("%s: %s", file[i], strerror (errno));
          return -1;
        }
      s[i].mine = 1;
      s[i].later = has_input && st[i].st_dev == in.st_dev && st[i].st_ino == in.st_ino;
    }
  /* One file for both gets both, one behind the other. */
  if (s[0].mine && s[1].mine && S_ISREG (st[0].st_mode)
      && st[0].st_dev == st[1].st_dev && st[0].st_ino == st[1].st_ino)
    {
      close (s[1].fd);
      s[1].fd = s[0].fd;
      s[1].mine = 0;
    }
  fflush (stdout);
  fflush (stderr);
  return 0;
}

static void bssh_sink_empty (bssh_sink *s)
{
  struct stat st;
  if (s->mine && fstat (s->fd, &st) == 0 && S_ISREG (st.st_mode) && ftruncate (s->fd, 0) < 0)
    bssh_sink_fail (s, errno);
}

/* The command runs: what the files had goes. */
static void bssh_sinks_begin (bssh_sink s[2])
{
  for (int i = 0; i < 2; i++)
    if (!s[i].later) bssh_sink_empty (&s[i]);
}

/* STARTED: the command ran, so the files are its own. 1: something could not
   be written. */
static int bssh_sinks_end (bssh_sink s[2], int started)
{
  for (int i = 0; i < 2 && started; i++)
    if (s[i].later && !s[i].shut)
      {
        bssh_sink_empty (&s[i]);
        if (!s[i].shut) bssh_sink_write (&s[i], s[i].all.p ? s[i].all.p : "", s[i].all.n);
      }
  for (int i = 1; i >= 0; i--)
    if (s[i].mine && close (s[i].fd) < 0 && !s[i].shut)
      bssh_sink_fail (&s[i], errno);
  return s[0].wrong || s[1].wrong;
}

/* What two pipes of a command give, up to the end of both, each to its sink.
   A pipe that nobody takes from is closed, and the command sees that. */
static int bssh_sinks_from_pipes (bssh_sink s[2], int out, int err)
{
  struct sigaction before;
  struct pollfd fds[2] = { { out, POLLIN, 0 }, { err, POLLIN, 0 } };
  char buf[16384];
  int stopped = 0;
  bssh_no_sigpipe (&before);
  while ((fds[0].fd >= 0 || fds[1].fd >= 0) && !(stopped = bssh_interrupted ()))
    {
      if (poll (fds, 2, 1000) <= 0) continue;
      for (int i = 0; i < 2; i++)
        {
          if (fds[i].fd < 0 || !fds[i].revents) continue;
          ssize_t r = read (fds[i].fd, buf, sizeof buf);
          if (r < 0 && errno == EINTR) continue;
          if (r <= 0 || bssh_sink_give (&s[i], buf, (size_t) r) < 0)
            {
              close (fds[i].fd);
              fds[i].fd = -1;
            }
        }
    }
  for (int i = 0; i < 2; i++)
    if (fds[i].fd >= 0) close (fds[i].fd);
  sigaction (SIGPIPE, &before, NULL);
  return stopped;
}

#endif
