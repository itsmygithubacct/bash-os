/* SPDX-License-Identifier: MIT */
/* What the two root services, `passwd serve' and `su --serve', share.

   No program is setuid, so an ordinary user's passwd, chsh, chfn, gpasswd,
   su, newgrp and sg ask a root service on a Unix socket.  The rules are the
   same for both (docs/password-service.md):

   - The caller is the single /etc/passwd entry with the uid that SO_PEERCRED
     reports.  Nothing a client sends names the caller.
   - The listener reads no client data.  It admits a connection by uid and
     forks; the child reads one request of fixed size.
   - One connection per uid is checked at a time, and one guess per account,
     whichever service it comes through.
   - An answer holds a code, never text.  */
#ifndef BASHOS_ACCOUNT_SERVICE_H
#define BASHOS_ACCOUNT_SERVICE_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>

#include "_bashauth_passwd_lookup.h"
#include "_monocypher_monocypher.h"

#define ASV_PLACES 8              /* connections checked at a time */
#define ASV_READ_SECONDS 10       /* to send a complete request */
#define ASV_REPLY_SECONDS 60
#define ASV_BUSY_TRIES 50         /* a tenth of a second apart */
#define ASV_OVERFLOW_UID 65534    /* a uid this namespace cannot name */
#define ASV_PASSWORD_MAX 4096
/* The failure record that login, passwd and su share. */
#define ASV_FAIL_MAX 5
#define ASV_FAIL_WINDOW 600
#define ASV_FAIL_SECONDS 900

enum {
  ASV_OK, ASV_DENIED, ASV_LOCKED, ASV_FAILED, ASV_BUSY,
  ASV_EXPIRED,      /* the account */
  ASV_MUST_CHANGE,  /* the password has expired */
  ASV_EARLY,        /* the password may not be changed yet */
  ASV_NO_ANSWER,    /* set by the client: the service went away */
  ASV_OWN           /* the first code of a service's own */
};

typedef struct { uint32_t code, value; } asv_reply;

/* Memory for passwords: not in core files, not swapped, zero at first. */
static void *
asv_map (size_t size)
{
  void *p = mmap (NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return NULL;
  (void) mlock (p, size);
  (void) madvise (p, size, MADV_DONTDUMP);
  return p;
}

static void
asv_unmap (void *p, size_t size)
{
  if (!p) return;
  crypto_wipe (p, size);
  munlock (p, size);
  munmap (p, size);
}

/* ---- A record of wrong guesses ---------------------------------------- */

typedef struct {
  char path[256];
  int guard;        /* held from the check until the outcome is recorded */
  int count;
  long last, until;
} asv_failures;

static void
asv_failures_close (asv_failures *f)
{
  if (f->guard >= 0) close (f->guard);
  f->guard = -1;
}

/* Read the record of KEY in DIR, after any other guess under it has finished.
   -1 if it cannot be kept; a service then refuses. */
static int
asv_failures_open (asv_failures *f, const char *dir, const char *key)
{
  char path[256];
  struct stat st;
  struct timespec pause = { .tv_nsec = 20000000 };
  *f = (asv_failures) { .guard = -1 };
  if ((size_t) snprintf (f->path, sizeof f->path, "%s/fail.%s", dir, key) >= sizeof f->path
      || (size_t) snprintf (path, sizeof path, "%s/.guard.%s", dir, key) >= sizeof path
      || (mkdir (dir, 0700) < 0 && errno != EEXIST))
    return -1;
  if (lstat (dir, &st) < 0 || !S_ISDIR (st.st_mode) || st.st_uid != geteuid ()
      || (st.st_mode & (S_IWGRP | S_IWOTH)))
    { errno = EPERM; return -1; }
  f->guard = open (path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (f->guard < 0) return -1;
  for (int tries = 0; flock (f->guard, LOCK_EX | LOCK_NB) < 0; tries++)
    {
      if ((errno != EWOULDBLOCK && errno != EINTR) || tries == 500)
        { asv_failures_close (f); return -1; }
      nanosleep (&pause, NULL);
    }
  FILE *in = fopen (f->path, "r");
  if (!in) return errno == ENOENT ? 0 : (asv_failures_close (f), -1);
  char line[128];
  while (fgets (line, sizeof line, in))
    if (!strncmp (line, "COUNT=", 6)) f->count = atoi (line + 6);
    else if (!strncmp (line, "LAST=", 5)) f->last = strtol (line + 5, NULL, 10);
    else if (!strncmp (line, "LOCKED_UNTIL=", 13)) f->until = strtol (line + 13, NULL, 10);
  fclose (in);
  return 0;
}

/* Seconds until another guess may be made.  A clock that was set back does
   not make the wait longer than a lockout is. */
static long
asv_failures_wait (const asv_failures *f)
{
  long left = f->until - (long) time (NULL);
  return left <= 0 ? 0 : left > ASV_FAIL_SECONDS ? ASV_FAIL_SECONDS : left;
}

static void
asv_failures_add (asv_failures *f)
{
  char tmp[sizeof f->path + 16];
  long now = (long) time (NULL);
  if (now - f->last > ASV_FAIL_WINDOW) f->count = 0;
  f->count++;
  f->until = f->count >= ASV_FAIL_MAX ? now + ASV_FAIL_SECONDS : 0;
  snprintf (tmp, sizeof tmp, "%s.tmp.XXXXXX", f->path);
  int fd = mkostemp (tmp, O_CLOEXEC);
  FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
  if (!out) { if (fd >= 0) { close (fd); unlink (tmp); } return; }
  fprintf (out, "COUNT=%d\nLAST=%ld\nLOCKED_UNTIL=%ld\n", f->count, now, f->until);
  int bad = fflush (out) || fsync (fd);
  if (fclose (out) || bad || rename (tmp, f->path) < 0) unlink (tmp);
}

static void
asv_failures_clear (asv_failures *f)
{
  (void) unlink (f->path);
}

/* ---- Account files ---------------------------------------------------- */

/* Read the one entry NAME of PATH and split it into exactly COUNT fields of
   *LINE, which the caller frees.  -1 if there is not exactly one. */
static int
asv_entry (const char *path, const char *name, char **line, char **field, int count)
{
  *line = NULL;
  FILE *f = *name && !strchr (name, ':') ? fopen (path, "r") : NULL;
  if (!f) return -1;
  char *row = NULL;
  size_t cap = 0, len = strlen (name);
  ssize_t n;
  int found = 0;
  while ((n = getline (&row, &cap, f)) >= 0)
    {
      if (strncmp (row, name, len) || row[len] != ':') continue;
      if (found++) break;
      if (n && row[n - 1] == '\n') row[--n] = '\0';
      if (strlen (row) != (size_t) n) break;
      *line = row;
      row = NULL;
      cap = 0;
    }
  int ok = found == 1 && !ferror (f) && *line;
  fclose (f);
  if (row) crypto_wipe (row, cap);
  free (row);
  if (ok)
    {
      char *rest = *line;
      for (int i = 0; i < count; i++) if (!(field[i] = strsep (&rest, ":"))) ok = 0;
      if (rest) ok = 0;
    }
  if (!ok) { free (*line); *line = NULL; }
  return ok ? 0 : -1;
}

/* The value of NAME in a file like login.defs, or null.  The caller frees it. */
static char *
asv_setting (const char *path, const char *name)
{
  FILE *f = fopen (path, "r");
  char *line = NULL, *value = NULL;
  size_t cap = 0, len = strlen (name);
  while (f && getline (&line, &cap, f) >= 0)
    if (!strncmp (line, name, len) && (line[len] == ' ' || line[len] == '\t'))
      {
        char *p = line + len + strspn (line + len, " \t");
        size_t n = strcspn (p, "\n");
        while (n && strchr (" \t\r", p[n - 1])) n--;
        free (value);
        value = strndup (p, n);
      }
  free (line);
  if (f) fclose (f);
  return value;
}

/* Whether SHELL is in PATH, /etc/shells.  Without that file the C library
   lists two. */
static int
asv_shell_listed (const char *path, const char *shell)
{
  FILE *f = *shell == '/' ? fopen (path, "r") : NULL;
  if (!f) return !strcmp (shell, "/bin/sh") || !strcmp (shell, "/bin/csh");
  char *line = NULL;
  size_t cap = 0;
  int found = 0;
  while (!found && getline (&line, &cap, f) >= 0)
    {
      line[strcspn (line, " \t\r\n")] = '\0';
      found = !strcmp (line, shell);
    }
  free (line);
  fclose (f);
  return found;
}

/* ---- The shadow entry ------------------------------------------------- */

/* Whether USER's account and password are still valid, from the shadow file
   open on FD.  PHC, if not null, receives the hash.  *DAYS is the number of
   days until the password expires if its owner is to be warned, or -1; with
   ASV_MUST_CHANGE it is 1 if an administrator asked for the change.
   ASV_DENIED: no entry, more than one, or one that cannot be read. */
static int
asv_shadow (int fd, const char *user, char *phc, size_t phcsz, int *days)
{
  int copy = fcntl (fd, F_DUPFD_CLOEXEC, 3);
  FILE *f = copy < 0 ? NULL : fdopen (copy, "r");
  if (!f) { if (copy >= 0) close (copy); return ASV_FAILED; }
  rewind (f);
  enum { LAST, MIN, MAX, WARN, INACTIVE, EXPIRE, DAYS };
  long long day[DAYS], today = time (NULL) / 86400;
  char *line = NULL;
  size_t cap = 0;
  int rows = 0, bad = 0;
  if (days) *days = -1;
  while (getline (&line, &cap, f) >= 0)
    {
      char *rest = line;
      line[strcspn (line, "\n")] = '\0';
      if (strcmp (strsep (&rest, ":"), user)) continue;
      rows++;
      const char *hash = strsep (&rest, ":");
      if (phc && (!hash || strlen (hash) >= phcsz)) bad = 1;
      else if (phc) strcpy (phc, hash);
      for (int i = 0; i < DAYS; i++)
        {
          char *text = strsep (&rest, ":");
          day[i] = -1;       /* an empty or missing field sets no limit */
          if (!text || !*text || !strcmp (text, "-1")) continue;
          if (strlen (text) > 9 || text[strspn (text, "0123456789")]) bad = 1;
          else day[i] = atoi (text);
        }
    }
  if (ferror (f)) bad = 1;
  if (line) crypto_wipe (line, cap);
  free (line);
  fclose (f);
  if (rows != 1 || bad) return ASV_DENIED;
  if (day[EXPIRE] >= 0 && today >= day[EXPIRE]) return ASV_EXPIRED;
  if (day[LAST] == 0) { if (days) *days = 1; return ASV_MUST_CHANGE; }
  if (day[LAST] < 0 || day[LAST] > today) return ASV_OK;
  long long age = today - day[LAST];
  if (day[MAX] >= 0 && day[INACTIVE] >= 0 && age >= day[MAX] + day[INACTIVE])
    return ASV_EXPIRED;
  if (day[MAX] >= 0 && age >= day[MAX]) return ASV_MUST_CHANGE;
  if (days && day[MAX] >= 0 && day[WARN] >= 0 && age >= day[MAX] - day[WARN])
    *days = (int) (day[MAX] - age);
  return age < day[MIN] ? ASV_EARLY : ASV_OK;
}

/* ---- Who is asking ---------------------------------------------------- */

/* Find the one account with this uid: -1 if there is none or several share
   it, or if its name is not the first entry of that name. */
static int
asv_unique_uid (const char *passwd, uid_t uid, bashos_auth_user *out)
{
  FILE *f = fopen (passwd, "r");
  if (!f) return -1;
  char *line = NULL, name[sizeof out->name] = "";
  size_t cap = 0;
  int found = 0;
  while (getline (&line, &cap, f) >= 0)
    {
      char *rest = line, *end, *first = strsep (&rest, ":");
      strsep (&rest, ":");
      char *id = strsep (&rest, ":");
      if (!id || *id < '0' || *id > '9') continue;
      errno = 0;
      if (strtoul (id, &end, 10) != uid || *end || errno) continue;
      found++;
      if (bashos_valid_user_name (first)) strcpy (name, first);
    }
  if (ferror (f)) found = 0;
  free (line);
  fclose (f);
  return found == 1 && *name && !bashos_lookup_user (name, out) && out->uid == uid ? 0 : -1;
}

#define ASV_SO_PEERPIDFD 77   /* Linux 6.5; an older C library may not have it */

/* 1 if the process that connected still exists, so that what was read about
   its pid before was about it; 0 if not, -1 if the kernel cannot tell. */
static int
asv_peer_alive (int fd)
{
  int pidfd = -1;
  socklen_t size = sizeof pidfd;
  if (getsockopt (fd, SOL_SOCKET, ASV_SO_PEERPIDFD, &pidfd, &size) < 0) return errno == ENOPROTOOPT ? -1 : 0;
  int alive = !syscall (SYS_pidfd_send_signal, pidfd, 0, NULL, 0);
  close (pidfd);
  return alive;
}

/* SO_PEERCRED gives the effective uid at connect time, in this process's
   terms.  Refuse besides a process that a setuid program would not have
   helped either: one that runs under more than one uid, in another user
   namespace or with no_new_privs.  This can only refuse: it never names an
   account. */
static int
asv_peer_is_plain (int fd, const struct ucred *peer)
{
  char path[64], ours[64], theirs[64], line[256];
  if (peer->pid <= 0) return 0;   /* not visible here */
  ssize_t n = readlink ("/proc/self/ns/user", ours, sizeof ours);
  if (n > 0)                      /* else a kernel without user namespaces */
    {
      snprintf (path, sizeof path, "/proc/%ld/ns/user", (long) peer->pid);
      if (readlink (path, theirs, sizeof theirs) != n || memcmp (ours, theirs, (size_t) n)) return 0;
    }
  snprintf (path, sizeof path, "/proc/%ld/status", (long) peer->pid);
  FILE *f = fopen (path, "r");
  if (!f) return 0;
  unsigned int id[4], fixed;
  int plain = 0;
  while (fgets (line, sizeof line, f))
    if (sscanf (line, "Uid: %u %u %u %u", &id[0], &id[1], &id[2], &id[3]) == 4)
      plain = id[0] == peer->uid && id[1] == peer->uid && id[2] == peer->uid && id[3] == peer->uid;
    else if (sscanf (line, "NoNewPrivs: %u", &fixed) == 1 && fixed)
      plain = 0;
  fclose (f);
  return plain && asv_peer_alive (fd);   /* an old kernel cannot tell */
}

static int
asv_peer (int fd, struct ucred *peer)
{
  socklen_t len = sizeof *peer;
  return getsockopt (fd, SOL_SOCKET, SO_PEERCRED, peer, &len) || len != sizeof *peer ? -1 : 0;
}

/* ---- Messages --------------------------------------------------------- */

/* Receive exactly SIZE bytes, and up to COUNT descriptors with them.  What
   else is sent is closed.  Returns -1, with none left open, unless SIZE
   bytes and either no or COUNT descriptors came. */
static int
asv_receive (int fd, void *data, size_t size, int *fds, int count)
{
  unsigned char *p = data;
  int have = 0, bad = 0;
  for (int i = 0; i < count; i++) fds[i] = -1;
  while (size)
    {
      union { struct cmsghdr align; char space[CMSG_SPACE (8 * sizeof (int))]; } control;
      struct iovec part = { p, size };
      struct msghdr m = { .msg_iov = &part, .msg_iovlen = 1 };
      if (count) { m.msg_control = &control; m.msg_controllen = sizeof control; }
      ssize_t n = recvmsg (fd, &m, MSG_CMSG_CLOEXEC);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { bad = 1; break; }
      for (struct cmsghdr *c = CMSG_FIRSTHDR (&m); c; c = CMSG_NXTHDR (&m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
          for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN (0)) / sizeof (int); i++)
            {
              int got;
              memcpy (&got, CMSG_DATA (c) + i * sizeof got, sizeof got);
              if (have < count) fds[have++] = got;
              else { close (got); bad = 1; }
            }
      if (m.msg_flags & MSG_CTRUNC) bad = 1;
      p += n;
      size -= (size_t) n;
    }
  if (!bad && (!have || have == count)) return 0;
  for (int i = 0; i < have; i++) { close (fds[i]); fds[i] = -1; }
  return -1;
}

static int
asv_send (int fd, const void *data, size_t size, const int *fds, int count)
{
  const unsigned char *p = data;
  while (size)
    {
      union { struct cmsghdr align; char space[CMSG_SPACE (8 * sizeof (int))]; } control = { 0 };
      struct iovec part = { (void *) p, size };
      struct msghdr m = { .msg_iov = &part, .msg_iovlen = 1 };
      if (count)
        {
          m.msg_control = &control;
          m.msg_controllen = CMSG_SPACE ((size_t) count * sizeof (int));
          struct cmsghdr *c = CMSG_FIRSTHDR (&m);
          c->cmsg_level = SOL_SOCKET;
          c->cmsg_type = SCM_RIGHTS;
          c->cmsg_len = CMSG_LEN ((size_t) count * sizeof (int));
          memcpy (CMSG_DATA (c), fds, (size_t) count * sizeof (int));
        }
      ssize_t n = sendmsg (fd, &m, MSG_NOSIGNAL);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return -1;
      count = 0;
      p += n;
      size -= (size_t) n;
    }
  return 0;
}

static void
asv_answer (int fd, int code, unsigned int value)
{
  asv_reply reply = { (uint32_t) code, value };
  (void) send (fd, &reply, sizeof reply, MSG_NOSIGNAL | MSG_DONTWAIT);
}

/* ---- The service ------------------------------------------------------ */

typedef struct {
  const char *name;       /* for messages */
  const char *socket;
  const char *passwd;     /* the account file */
  /* Answer one connection in a child of its own and _exit.  *STARTED is set
     to 1 when the rest is the user's session: it then no longer holds a
     place, only one of SESSIONS, of which a uid may have PER_UID. */
  void (*serve) (int fd, const struct ucred *peer, const bashos_auth_user *caller,
                 volatile unsigned char *started);
  int sessions, per_uid;
} asv_service;

typedef struct { pid_t pid; uid_t uid; } asv_child;

static volatile sig_atomic_t asv_stop;

static void
asv_signal (int sig)
{
  if (sig != SIGCHLD) asv_stop = 1;
}

/* Open the listening socket.  Its directory must belong to root alone and
   is locked while the service runs, so a second one cannot take its place. */
static int
asv_open (const asv_service *s, int *lock)
{
  struct sockaddr_un at = { .sun_family = AF_UNIX };
  char dir[sizeof at.sun_path];
  const char *slash = strrchr (s->socket, '/');
  struct stat st;
  if (strlen (s->socket) >= sizeof at.sun_path || !slash || slash == s->socket)
    { fprintf (stderr, "%s: %s: unusable socket path\n", s->name, s->socket); return -1; }
  strcpy (at.sun_path, s->socket);
  snprintf (dir, sizeof dir, "%.*s", (int) (slash - s->socket), s->socket);
  if ((mkdir (dir, 0755) < 0 && errno != EEXIST)
      || (*lock = open (dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0
      || fstat (*lock, &st) < 0)
    { fprintf (stderr, "%s: %s: %s\n", s->name, dir, strerror (errno)); return -1; }
  if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
    {
      fprintf (stderr, "%s: %s must belong to root and not be writable by others\n", s->name, dir);
      return -1;
    }
  if (fchmod (*lock, 0755) < 0 || flock (*lock, LOCK_EX | LOCK_NB) < 0)
    {
      fprintf (stderr, "%s: %s: %s\n", s->name, dir,
               errno == EWOULDBLOCK ? "the service is already running" : strerror (errno));
      return -1;
    }
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) { fprintf (stderr, "%s: socket: %s\n", s->name, strerror (errno)); return -1; }
  if (lstat (s->socket, &st) == 0 && S_ISSOCK (st.st_mode)) (void) unlink (s->socket);
  if (bind (fd, (struct sockaddr *) &at, sizeof at) < 0 || chmod (s->socket, 0666) < 0
      || listen (fd, 32) < 0)
    {
      fprintf (stderr, "%s: %s: %s\n", s->name, s->socket, strerror (errno));
      close (fd);
      return -1;
    }
  return fd;
}

/* Accept one connection and fork its child, or answer why not.  Nothing is
   read from the client here. */
static void
asv_accept (const asv_service *s, int listener, int lock, asv_child *child,
            volatile unsigned char *started, int size)
{
  struct ucred peer;
  bashos_auth_user caller;
  int fd = accept4 (listener, NULL, NULL, SOCK_CLOEXEC);
  if (fd < 0)
    {
      struct timespec pause = { .tv_nsec = 50000000 };
      /* Out of descriptors or memory: the connection is still waiting. */
      if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) nanosleep (&pause, NULL);
      return;
    }
  if (asv_peer (fd, &peer) < 0 || peer.uid == 0 || peer.uid == ASV_OVERFLOW_UID
      || asv_unique_uid (s->passwd, peer.uid, &caller) < 0)
    { asv_answer (fd, ASV_DENIED, 0); close (fd); return; }
  int slot = -1, checked = 0, same = 0, own = 0;
  for (int i = 0; i < size; i++)
    {
      if (!child[i].pid) { slot = i; continue; }
      if (!started[i]) checked++;
      if (child[i].uid != peer.uid) continue;
      own++;
      if (!started[i]) same++;
    }
  int full = slot < 0 || same || checked >= ASV_PLACES || (s->sessions && own >= s->per_uid);
  if (!full) started[slot] = 0;
  pid_t pid = full ? -1 : fork ();
  if (pid == 0)
    {
      const struct rlimit none = { 0, 0 };
      sigset_t blocked;
      close (listener);
      close (lock);
      signal (SIGALRM, SIG_DFL);
      sigfillset (&blocked);
      sigdelset (&blocked, SIGALRM);
      sigprocmask (SIG_SETMASK, &blocked, NULL);
      (void) setrlimit (RLIMIT_CORE, &none);
      (void) prctl (PR_SET_DUMPABLE, 0);
      /* SIGALRM, the only signal not blocked here, ends a client that does
         not send its request in time.  Nothing has been done before that. */
      alarm (ASV_READ_SECONDS);
      if (!asv_peer_is_plain (fd, &peer)) { asv_answer (fd, ASV_DENIED, 0); _exit (0); }
      s->serve (fd, &peer, &caller, &started[slot]);
      _exit (0);
    }
  if (pid < 0) asv_answer (fd, ASV_BUSY, 0);
  else child[slot] = (asv_child) { pid, peer.uid };
  close (fd);
}

/* Returns how many children still have something to finish. */
static int
asv_reap (asv_child *child, const volatile unsigned char *started, int size)
{
  int left = 0;
  for (int i = 0; i < size; i++)
    if (child[i].pid && waitpid (child[i].pid, NULL, WNOHANG) != 0) child[i].pid = 0;
    else if (child[i].pid && !started[i]) left++;
  return left;
}

/* Run the service in the foreground until a signal ends it. */
static int
asv_serve (const asv_service *s)
{
  int size = ASV_PLACES + s->sessions, lock = -1, listener;
  /* Shared with the children, each of which writes its own byte. */
  volatile unsigned char *started = mmap (NULL, (size_t) size, PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  asv_child *child = calloc ((size_t) size, sizeof *child);

  /* These signals are delivered only inside ppoll, and to the handler here:
     Bash's own would collect the children and forget them.  They come before
     the socket, which a signal at the start would leave behind otherwise. */
  static const int caught[] = { SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGQUIT };
  enum { CAUGHT = sizeof caught / sizeof *caught };
  struct sigaction action = { .sa_handler = asv_signal }, old[CAUGHT];
  sigset_t block, before, waiting;
  sigemptyset (&action.sa_mask);
  sigemptyset (&block);
  for (int i = 0; i < CAUGHT; i++) sigaddset (&block, caught[i]);
  sigprocmask (SIG_BLOCK, &block, &before);
  waiting = before;
  asv_stop = 0;
  for (int i = 0; i < CAUGHT; i++)
    {
      sigdelset (&waiting, caught[i]);
      sigaction (caught[i], &action, &old[i]);
    }

  int status = -1;
  if (started == MAP_FAILED || !child || (listener = asv_open (s, &lock)) < 0) goto done;
  status = 0;

  struct pollfd ready = { .fd = listener, .events = POLLIN };
  while (!asv_stop)
    {
      int n = ppoll (&ready, 1, NULL, &waiting);
      (void) asv_reap (child, started, size);
      if (n > 0 && !asv_stop) asv_accept (s, listener, lock, child, started, size);
    }
  (void) unlink (s->socket);
  close (listener);
  /* Let a change that has begun finish; the supervisor allows two seconds. */
  for (int i = 0; i < 180 && asv_reap (child, started, size); i++)
    {
      struct timespec pause = { .tv_nsec = 10000000 };
      nanosleep (&pause, NULL);
    }
done:
  if (lock >= 0) close (lock);
  if (started != MAP_FAILED) munmap ((void *) started, (size_t) size);
  free (child);
  for (int i = 0; i < CAUGHT; i++) sigaction (caught[i], &old[i], NULL);
  sigprocmask (SIG_SETMASK, &before, NULL);
  return status;
}

/* ---- The client ------------------------------------------------------- */

/* Connect to a service and make sure that root is listening. */
static int
asv_connect (const char *path)
{
  struct sockaddr_un at = { .sun_family = AF_UNIX };
  const struct timeval limit = { .tv_sec = ASV_REPLY_SECONDS };
  struct ucred peer;
  if (strlen (path) >= sizeof at.sun_path) { errno = ENAMETOOLONG; return -1; }
  strcpy (at.sun_path, path);
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), r;
  if (fd < 0) return -1;
  (void) setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
  do r = connect (fd, (struct sockaddr *) &at, sizeof at);
  while (r < 0 && errno == EINTR);
  if (!r && !(r = asv_peer (fd, &peer)) && peer.uid != 0) { errno = EPERM; r = -1; }
  if (r < 0) { int saved = errno; close (fd); errno = saved; return -1; }
  return fd;
}

/* Send one request, with COUNT descriptors, and wait for its answer.  With
   KEEP the connection of an ASV_OK answer is left open there.  There is no
   QUIT here, so an interrupt cannot leave the passwords behind or hide the
   outcome. */
static asv_reply
asv_ask (const char *path, const void *request, size_t size, const int *fds, int count, int *keep)
{
  asv_reply reply = { ASV_BUSY, 0 };
  for (int tries = 0; tries < ASV_BUSY_TRIES && reply.code == ASV_BUSY; tries++)
    {
      struct timespec pause = { .tv_nsec = 100000000 };
      if (tries) nanosleep (&pause, NULL);
      int fd = asv_connect (path);
      if (fd < 0) { reply.code = ASV_FAILED; break; }
      /* A request refused early is not read: the answer says why. */
      (void) asv_send (fd, request, size, fds, count);
      if (asv_receive (fd, &reply, sizeof reply, NULL, 0) < 0) reply.code = ASV_NO_ANSWER;
      if (keep && reply.code == ASV_OK) *keep = fd;
      else close (fd);
    }
  return reply;
}

#endif
