/* SPDX-License-Identifier: MIT */
/* nc.c — netcat scratch tool for bash-os (ML-T1-07).
 *
 * v1 verbs (operator-facing flags live in /bash-os/nc.sh):
 *   nc connect HOST PORT [-u] [-w SECS]
 *       TCP (default) or UDP client. After the connect, stdin and the
 *       socket are multiplexed via epoll: stdin → socket, socket →
 *       stdout. Closing stdin shuts the write half of the socket; an
 *       EOF/RDHUP on the socket ends the session.
 *
 *   nc listen PORT -s ADDR [-u] [-w SECS]
 *       TCP: bind + listen(1) + accept ONE peer, then multiplex.
 *       UDP: bind + recv datagrams to stdout. The first peer's source
 *       address is cached; stdin is sent back to that peer.
 *       v1 ALWAYS exits after the first connection (-k keep-listen is
 *       deferred). Listen mode requires explicit `-s ADDR`; there is no
 *       implicit wildcard or loopback bind.
 *
 *   nc scan HOST FIRST [LAST] [-w SECS]
 *       TCP `-z` port scan. Non-blocking connect against each port in
 *       [FIRST,LAST]; report one line per OPEN port (`PORT open`).
 *       Exits 0 iff at least one port was open. -w sets the per-port
 *       timeout (default 1s).
 *
 *   nc connect PATH -U [-u] [-w SECS]
 *   nc listen  PATH -U [-u] [-w SECS]
 *   nc scan    PATH -U
 *       Unix-domain sockets, as netcat-openbsd's -U: PATH is a socket
 *       file instead of HOST PORT. The listener replaces a stale socket
 *       file at PATH (any other kind of file is left alone and the bind
 *       fails) and leaves the socket file behind when it exits. With -u
 *       the socket is SOCK_DGRAM; the client autobinds an abstract
 *       address so the listener can reply. scan only tests that PATH
 *       accepts a stream connection and prints nothing.
 *
 * Multiplexing: epoll(7). poll's listen FDVAR machinery binds an fd
 * into the caller's shell so bash arithmetic redirections can drive
 * it; we don't need that here because the whole transfer happens
 * inside this builtin's invocation. The epoll wiring is the same.
 *
 * Anything else is the command line of Debian's nc: common/nc-debian.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as poll.c / strace.c.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <netdb.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "loadables.h"
#include "trap.h"
#include "utility-signal.h"

#define BASHNC_VERSION "0.2 (TCP/UDP/unix + -z scan; multiplex via epoll)"

#define BNC_IO_BUF 4096

static int
bnc_number (const char *s, int min, int max, int *out)
{
  char *end;
  if (!s || !*s) return -1;
  for (const char *p = s; *p; p++)
    if (*p < '0' || *p > '9') return -1;
  errno = 0;
  long n = strtol (s, &end, 10);
  if (errno || *end || n < min || n > max) return -1;
  *out = (int) n;
  return 0;
}

static int
bnc_wait_arg (const char *s, int *out)
{
  if (bnc_number (s, 0, INT_MAX / 1000, out) == 0) return 0;
  builtin_error ("-w needs seconds in 0..%d", INT_MAX / 1000);
  return -1;
}

/* A signal must not restart a finite idle/probe timeout. */
static int
bnc_wait (int epfd, struct epoll_event *events, int count, int timeout)
{
  struct timespec now;
  long long deadline = 0;
  if (timeout >= 0)
    {
      if (clock_gettime (CLOCK_MONOTONIC, &now) < 0) return -1;
      deadline = (long long) now.tv_sec * 1000 + now.tv_nsec / 1000000 + timeout;
    }
  for (;;)
    {
      int rc = epoll_wait (epfd, events, count, timeout);
      if (rc >= 0 || errno != EINTR || bos_program_is_dead ()) return rc;
      if (timeout >= 0)
        {
          if (clock_gettime (CLOCK_MONOTONIC, &now) < 0) return -1;
          long long remaining = deadline - (long long) now.tv_sec * 1000 - now.tv_nsec / 1000000;
          timeout = remaining > 0 ? (int) remaining : 0;
        }
    }
}

/* Resolve "HOST" + "PORT" (string) into a single sockaddr_storage.
 * type is SOCK_STREAM or SOCK_DGRAM. passive=1 means AI_PASSIVE for
 * server bind.
 */
static int
bnc_resolve (const char *host, const char *port, int type, int passive,
             struct sockaddr_storage *out, socklen_t *outlen, int *family)
{
  struct addrinfo hints, *res = NULL;
  memset (&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = type;
  if (passive) hints.ai_flags = AI_PASSIVE;

  int gai = getaddrinfo (host, port, &hints, &res);
  if (gai != 0)
    {
      builtin_error ("getaddrinfo %s:%s: %s",
                     host ? host : "(null)", port, gai == EAI_NONAME ? "Name or service not known" : gai_strerror (gai));
      return -1;
    }
  memcpy (out, res->ai_addr, res->ai_addrlen);
  *outlen = res->ai_addrlen;
  *family = res->ai_family;
  freeaddrinfo (res);
  return 0;
}

/* Set O_NONBLOCK on a fd. Returns 0 on success, -1 on failure. */
static int
bnc_set_nonblock (int fd, int on)
{
  int flags = fcntl (fd, F_GETFL);
  if (flags < 0) return -1;
  if (on) flags |= O_NONBLOCK;
  else    flags &= ~O_NONBLOCK;
  return fcntl (fd, F_SETFL, flags);
}

/* Fill a sockaddr_un for the socket file PATH (-U). */
static int
bnc_unix_addr (const char *path, struct sockaddr_un *sun, socklen_t *len)
{
  size_t n = strlen (path);
  memset (sun, 0, sizeof *sun);
  sun->sun_family = AF_UNIX;
  if (n == 0 || n >= sizeof sun->sun_path)
    {
      builtin_error ("%s: %s", path, strerror (n ? ENAMETOOLONG : ENOENT));
      return -1;
    }
  memcpy (sun->sun_path, path, n);
  *len = (socklen_t) (offsetof (struct sockaddr_un, sun_path) + n + 1);
  return 0;
}

/* A connected (stream) or autobound (datagram) socket for PATH, or -1. */
static int
bnc_unix_client (const char *path, int udp, struct sockaddr_un *sun, socklen_t *len)
{
  if (bnc_unix_addr (path, sun, len) < 0) return -1;
  int fd = socket (AF_UNIX, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
  if (fd < 0) { builtin_error ("socket: %s", strerror (errno)); return -1; }
  if (udp)
    {
      /* Binding only the family autobinds an abstract name (Linux), so the
       * listener sees a source address it can reply to. */
      sa_family_t fam = AF_UNIX;
      if (bind (fd, (struct sockaddr *) &fam, sizeof fam) < 0)
        { builtin_error ("bind: %s", strerror (errno)); close (fd); return -1; }
      return fd;
    }
  int rc;
  do rc = connect (fd, (struct sockaddr *) sun, *len);
  while (rc < 0 && errno == EINTR && !bos_program_is_dead ());
  if (rc < 0)
    { builtin_error ("%s: %s", path, strerror (errno)); close (fd); return -1; }
  return fd;
}

/* Write a buffer to fd until done or a fatal error. Loops over EINTR
 * and short writes. Returns 0 on success, -1 on error (errno set).
 * A socket uses MSG_NOSIGNAL. A pipe or other non-socket is written
 * with SIGPIPE ignored for this call only, then the caller's disposition
 * is restored, so a closed reader returns EPIPE instead of killing the
 * shell or running its PIPE trap. */
static int
bnc_write_all (int fd, const void *buf, size_t n, int socket_output)
{
  const unsigned char *p = buf;
  struct sigaction ignore, saved;
  int restore = 0;

  if (!socket_output)
    {
      memset (&ignore, 0, sizeof ignore);
      ignore.sa_handler = SIG_IGN;
      sigemptyset (&ignore.sa_mask);
      if (sigaction (SIGPIPE, &ignore, &saved) == 0)
        restore = 1;
    }

  int rc = 0;
  while (n > 0)
    {
      ssize_t w = socket_output ? send (fd, p, n, MSG_NOSIGNAL) : write (fd, p, n);
      if (w <= 0)
        {
          if (w < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
          if (w == 0) errno = EIO;
          rc = -1;
          break;
        }
      p += (size_t) w;
      n -= (size_t) w;
      if (n && bos_program_is_dead ())   /* the signal cut the write short */
        {
          errno = EINTR;
          rc = -1;
          break;
        }
    }
  if (restore)
    {
      int saved_errno = errno;
      sigaction (SIGPIPE, &saved, NULL);
      errno = saved_errno;
    }
  return rc;
}

/* TCP multiplex loop. Both halves are streamed bidirectionally:
 *   - stdin → sock (write half)
 *   - sock  → stdout (read half)
 * Closing stdin shuts the socket's write half via shutdown(SHUT_WR).
 * EOF or RDHUP on the socket ends the loop. */
/* -H keeps the socket's write half open at stdin EOF, as netcat-openbsd
   does without -N; -q SECS then ends the session SECS seconds after that
   EOF (0 at once), and a negative value waits for the peer (a1-120). */
static int bnc_hold, bnc_quit = -1;

static int
bnc_quit_arg (const char *s)
{
  char *end;
  errno = 0;
  long v = strtol (s, &end, 10);
  if (!*s || *end || errno || v > INT_MAX || v < INT_MIN) return -1;
  bnc_quit = v < 0 ? -1 : (int) v;
  return 0;
}

/* stdin reached EOF: half-close unless held, then pick the wait that
   follows. Returns 1 when the session should end now. */
static int
bnc_stdin_eof (int sock, int *wait_secs)
{
  if (!bnc_hold) shutdown (sock, SHUT_WR);
  if (bnc_quit == 0) return 1;
  if (bnc_quit > 0) *wait_secs = bnc_quit;
  return 0;
}

static int
bnc_tcp_pump (int sock, int wait_secs)
{
  int epfd = epoll_create1 (EPOLL_CLOEXEC);
  if (epfd < 0) { builtin_error ("epoll_create1: %s", strerror (errno)); return EXECUTION_FAILURE; }

  /* Register stdin (when it's a real fd). */
  int stdin_open = 1;
  struct epoll_event ev;
  ev.events = EPOLLIN | EPOLLRDHUP;
  ev.data.fd = STDIN_FILENO;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, STDIN_FILENO, &ev) < 0)
    {
      /* stdin may not be epoll-able (e.g. regular file) — treat as
       * already-readable: drain it in one shot below. */
      stdin_open = 0;
    }
  ev.events = EPOLLIN | EPOLLRDHUP;
  ev.data.fd = sock;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, sock, &ev) < 0)
    { builtin_error ("epoll_ctl sock: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }

  unsigned char buf[BNC_IO_BUF];

  /* If stdin isn't pollable, drain it up front before entering the
   * loop. This keeps `printf hi | nc connect ...` working when
   * stdin is a pipe-from-here-doc that's already EOF. */
  if (!stdin_open)
    {
      for (;;)
        {
          ssize_t n = read (STDIN_FILENO, buf, sizeof buf);
          if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
          if (n < 0)
            { builtin_error ("read stdin: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
          if (n == 0) break;
          if (bnc_write_all (sock, buf, (size_t) n, 1) < 0)
            { builtin_error ("write sock: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
        }
      if (bnc_stdin_eof (sock, &wait_secs)) { close (epfd); return EXECUTION_SUCCESS; }
    }

  while (1)
    {
      struct epoll_event ready[2];
      int n = bnc_wait (epfd, ready, 2, wait_secs > 0 ? wait_secs * 1000 : -1);
      if (n < 0) { builtin_error ("epoll_wait: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
      if (n == 0) { close (epfd); return EXECUTION_SUCCESS; }

      for (int i = 0; i < n; i++)
        {
          int fd = ready[i].data.fd;
          if (fd == STDIN_FILENO && stdin_open)
            {
              ssize_t r = read (STDIN_FILENO, buf, sizeof buf);
              if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
              if (r < 0)
                { builtin_error ("read stdin: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
              if (r > 0)
                {
                  if (bnc_write_all (sock, buf, (size_t) r, 1) < 0)
                    { builtin_error ("write sock: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
                }
              else
                {
                  /* HUP can accompany unread bytes. Only read's EOF ends
                   * this half, after every queued byte reaches the peer. */
                  epoll_ctl (epfd, EPOLL_CTL_DEL, STDIN_FILENO, NULL);
                  stdin_open = 0;
                  if (bnc_stdin_eof (sock, &wait_secs)) { close (epfd); return EXECUTION_SUCCESS; }
                }
            }
          else if (fd == sock)
            {
              ssize_t r = read (sock, buf, sizeof buf);
              if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
              if (r < 0)
                { builtin_error ("read sock: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
              if (r > 0)
                {
                  if (bnc_write_all (STDOUT_FILENO, buf, (size_t) r, 0) < 0)
                    { builtin_error ("write stdout: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
                }
              else
                {
                  /* The peer ended the session; an open stdin must not
                   * keep the caller's shell waiting for more input. */
                  close (epfd);
                  return EXECUTION_SUCCESS;
                }
            }
        }
    }
}

/* UDP receive-then-respond loop. Once a peer is heard, stdin can be
 * pushed back. Exits when stdin closes AND no more datagrams arrive
 * within a short trailing window — for v1 we exit on first stdin EOF
 * after the first datagram, matching busybox nc semantics. */
static int
bnc_udp_pump (int sock, const struct sockaddr_storage *peer_in,
              socklen_t peer_in_len, int wait_secs)
{
  struct sockaddr_storage peer;
  socklen_t peerlen = 0;
  int have_peer = 0;
  if (peer_in)
    { memcpy (&peer, peer_in, peer_in_len); peerlen = peer_in_len; have_peer = 1; }

  int epfd = epoll_create1 (EPOLL_CLOEXEC);
  if (epfd < 0) { builtin_error ("epoll_create1: %s", strerror (errno)); return EXECUTION_FAILURE; }

  struct epoll_event ev;
  ev.events = EPOLLIN | EPOLLRDHUP;
  ev.data.fd = sock;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, sock, &ev) < 0)
    { builtin_error ("epoll_ctl sock: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
  int stdin_open = 1;
  ev.events = EPOLLIN | EPOLLRDHUP;
  ev.data.fd = STDIN_FILENO;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, STDIN_FILENO, &ev) < 0)
    stdin_open = 0;

  /* Once stdin closes, give the socket up to after_eof_ms to surface
   * a trailing reply before exiting. UDP has no graceful FIN, so we
   * can't block forever; without this drain window a one-shot
   * `printf x | nc connect ... -u` would race ahead of the
   * server's response. -w SECS controls this drain; the default matches
   * the original busybox/toybox-style one-shot behavior. */
  int after_eof_ms = wait_secs > 0 ? wait_secs * 1000 : 1000;

  unsigned char buf[BNC_IO_BUF];
  if (!stdin_open)
    {
      while (1)
        {
          ssize_t r = read (STDIN_FILENO, buf, sizeof buf);
          if (r > 0)
            {
              if (have_peer)
                {
                  ssize_t w = sendto (sock, buf, (size_t) r, 0,
                                      (struct sockaddr *) &peer, peerlen);
                  if (w < 0)
                    { builtin_error ("sendto: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
                }
              continue;
            }
          if (r < 0 && errno == EINTR && !bos_program_is_dead ())
            continue;
          if (r < 0)
            { builtin_error ("read stdin: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
          break;
        }
    }

  while (1)
    {
      struct epoll_event ready[2];
      int timeout = stdin_open ? -1 : after_eof_ms;
      int n = bnc_wait (epfd, ready, 2, timeout);
      if (n < 0) { builtin_error ("epoll_wait: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
      if (n == 0) break;        /* drain window elapsed (stdin already closed) */

      for (int i = 0; i < n; i++)
        {
          int fd = ready[i].data.fd;
          if (fd == sock)
            {
              struct sockaddr_storage src;
              socklen_t srclen = sizeof src;
              ssize_t r = recvfrom (sock, buf, sizeof buf, 0,
                                    (struct sockaddr *) &src, &srclen);
              if (r < 0)
                { if (errno == EINTR && !bos_program_is_dead ()) continue;
                  builtin_error ("recvfrom: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
              if (!have_peer)
                { memcpy (&peer, &src, srclen); peerlen = srclen; have_peer = 1; }
              if (r > 0)
                if (bnc_write_all (STDOUT_FILENO, buf, (size_t) r, 0) < 0)
                  { builtin_error ("write stdout: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
            }
          else if (fd == STDIN_FILENO && stdin_open)
            {
              ssize_t r = read (STDIN_FILENO, buf, sizeof buf);
              if (r < 0 && errno == EINTR && !bos_program_is_dead ())
                continue;
              if (r < 0)
                { builtin_error ("read stdin: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
              if (r > 0 && have_peer)
                {
                  ssize_t w = sendto (sock, buf, (size_t) r, 0,
                                      (struct sockaddr *) &peer, peerlen);
                  if (w < 0)
                    { builtin_error ("sendto: %s", strerror (errno)); close (epfd); return EXECUTION_FAILURE; }
                }
              else if (r <= 0)
                {
                  /* Drop stdin from epoll; flip to drain-window mode.
                   * Don't exit yet — let the server's reply land. */
                  epoll_ctl (epfd, EPOLL_CTL_DEL, STDIN_FILENO, NULL);
                  stdin_open = 0;
                }
            }
        }
    }
  close (epfd);
  return EXECUTION_SUCCESS;
}

/* `nc connect HOST PORT [-u] [-w SECS]` */
static int
bnc_connect (WORD_LIST *args)
{
  const char *host = NULL;
  const char *port = NULL;
  int udp = 0, unix_socket = 0, verbose = 0;
  int wait_secs = 0;          /* 0 = no TCP timeout; default UDP drain window */
  bnc_hold = 0; bnc_quit = -1;
  for (WORD_LIST *p = args; p; p = p->next)
    {
      const char *w = p->word->word;
      if (strcmp (w, "-u") == 0) udp = 1;
      else if (strcmp (w, "-v") == 0) verbose = 1;
      else if (strcmp (w, "-U") == 0) unix_socket = 1;
      else if (strcmp (w, "-H") == 0) bnc_hold = 1;
      else if (strcmp (w, "-q") == 0)
        { if (!p->next || bnc_quit_arg (p->next->word->word) < 0)
            { builtin_error ("-q needs SECS"); return EX_USAGE; }
          p = p->next; }
      else if (strcmp (w, "-w") == 0)
        { if (!p->next) { builtin_error ("-w needs SECS"); return EX_USAGE; }
          p = p->next; if (bnc_wait_arg (p->word->word, &wait_secs) < 0) return EX_USAGE; }
      else if (!host) host = w;
      else if (!port) port = w;
      else { builtin_error ("connect: extra arg %s", w); return EX_USAGE; }
    }
  if (unix_socket)
    {
      if (!host) { builtin_error ("connect needs PATH -U [-u] [-w SECS]"); return EX_USAGE; }
      if (port) { builtin_error ("cannot use port with -U"); return EX_USAGE; }
      struct sockaddr_un sun;
      socklen_t sunlen;
      int fd = bnc_unix_client (host, udp, &sun, &sunlen);
      if (fd < 0) return EXECUTION_FAILURE;
      if (wait_secs > 0)
        {
          struct timeval tv = { .tv_sec = wait_secs, .tv_usec = 0 };
          if (setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) < 0)
            builtin_warning ("setsockopt SO_SNDTIMEO: %s", strerror (errno));
        }
      struct sockaddr_storage peer;
      memset (&peer, 0, sizeof peer);
      memcpy (&peer, &sun, sunlen);
      int rc = udp ? bnc_udp_pump (fd, &peer, sunlen, wait_secs) : bnc_tcp_pump (fd, wait_secs);
      close (fd);
      return rc;
    }
  if (!host || !port) { builtin_error ("connect needs HOST PORT [-u] [-w SECS]"); return EX_USAGE; }
  int port_number;
  if (bnc_number (port, 1, 65535, &port_number) < 0)
    { builtin_error ("connect: invalid port %s", port); return EX_USAGE; }

  struct sockaddr_storage ss;
  socklen_t sl;
  int fam;
  int sktype = udp ? SOCK_DGRAM : SOCK_STREAM;
  if (bnc_resolve (host, port, sktype, /*passive*/ 0, &ss, &sl, &fam) < 0)
    return EXECUTION_FAILURE;

  int fd = socket (fam, sktype | SOCK_CLOEXEC, 0);
  if (fd < 0) { builtin_error ("socket: %s", strerror (errno)); return EXECUTION_FAILURE; }

  if (wait_secs > 0)
    {
      struct timeval tv = { .tv_sec = wait_secs, .tv_usec = 0 };
      if (setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) < 0)
        builtin_warning ("setsockopt SO_SNDTIMEO: %s", strerror (errno));
      if (setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0)
        builtin_warning ("setsockopt SO_RCVTIMEO: %s", strerror (errno));
    }

  if (!udp)
    {
      if (connect (fd, (struct sockaddr *) &ss, sl) < 0)
        { builtin_error ("connect %s:%s: %s", host, port, strerror (errno));
          close (fd); return EXECUTION_FAILURE; }
      if (verbose) {
        struct servent *svc = getservbyport (htons (port_number), "tcp");
        fprintf (stderr, "Connection to %s %s port [tcp/%s] succeeded!\n", host, port,
                 svc ? svc->s_name : "*");
      }
      int rc = bnc_tcp_pump (fd, wait_secs);
      close (fd);
      return rc;
    }
  else
    {
      /* UDP "connect" is a sendto-target pin. We don't call connect(2)
       * because that would lock out unsolicited replies. Instead pass
       * the peer addr into the UDP pump. */
      int rc = bnc_udp_pump (fd, &ss, sl, wait_secs);
      close (fd);
      return rc;
    }
}

/* `nc listen PORT -s ADDR [-u] [-w SECS]` */
static int
bnc_listen (WORD_LIST *args)
{
  const char *port = NULL;
  const char *addr = NULL;
  int udp = 0, unix_socket = 0, verbose = 0;
  int wait_secs = 0;
  bnc_hold = 0; bnc_quit = -1;
  for (WORD_LIST *p = args; p; p = p->next)
    {
      const char *w = p->word->word;
      if (strcmp (w, "-u") == 0) udp = 1;
      else if (strcmp (w, "-v") == 0) verbose = 1;
      else if (strcmp (w, "-U") == 0) unix_socket = 1;
      else if (strcmp (w, "-H") == 0) bnc_hold = 1;
      else if (strcmp (w, "-q") == 0)
        { if (!p->next || bnc_quit_arg (p->next->word->word) < 0)
            { builtin_error ("-q needs SECS"); return EX_USAGE; }
          p = p->next; }
      else if (strcmp (w, "-s") == 0 || strcmp (w, "-a") == 0)
        { if (!p->next || p->next->word->word[0] == '-')
            { builtin_error ("%s needs ADDR", w); return EX_USAGE; }
          p = p->next; addr = p->word->word; }
      else if (strcmp (w, "-w") == 0)
        { if (!p->next) { builtin_error ("-w needs SECS"); return EX_USAGE; }
          p = p->next; if (bnc_wait_arg (p->word->word, &wait_secs) < 0) return EX_USAGE; }
      else if (!port) port = w;
      else { builtin_error ("listen: extra arg %s", w); return EX_USAGE; }
    }
  int sktype = udp ? SOCK_DGRAM : SOCK_STREAM;
  struct sockaddr_storage ss;
  socklen_t sl;
  int fam;
  if (unix_socket)
    {
      /* nc listen PATH -U: the operand is the socket file. */
      if (!port) { builtin_error ("listen needs PATH -U [-u] [-w SECS]"); return EX_USAGE; }
      if (addr) { builtin_error ("cannot use -s with -U"); return EX_USAGE; }
      struct sockaddr_un sun;
      if (bnc_unix_addr (port, &sun, &sl) < 0) return EXECUTION_FAILURE;
      /* Replace a stale socket file as netcat-openbsd does; never remove
       * a regular file or anything else that is not a socket. */
      struct stat st;
      if (lstat (port, &st) == 0 && S_ISSOCK (st.st_mode) && unlink (port) < 0)
        { builtin_error ("%s: %s", port, strerror (errno)); return EXECUTION_FAILURE; }
      memset (&ss, 0, sizeof ss);
      memcpy (&ss, &sun, sl);
      fam = AF_UNIX;
      addr = port;
    }
  else
    {
      if (!port) { builtin_error ("listen needs PORT -s ADDR [-u] [-w SECS]"); return EX_USAGE; }
      if (!addr) { builtin_error ("listen needs explicit -s ADDR"); return EX_USAGE; }
      int port_number;
      if (bnc_number (port, 1, 65535, &port_number) < 0)
        { builtin_error ("listen: invalid port %s", port); return EX_USAGE; }
      if (bnc_resolve (addr, port, sktype, /*passive*/ 1, &ss, &sl, &fam) < 0)
        return EXECUTION_FAILURE;
    }

  int fd = socket (fam, sktype | SOCK_CLOEXEC, 0);
  if (fd < 0) { builtin_error ("socket: %s", strerror (errno)); return EXECUTION_FAILURE; }
  int yes = 1;
  if (!unix_socket && setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) < 0)
    builtin_warning ("setsockopt SO_REUSEADDR: %s", strerror (errno));

  if (wait_secs > 0)
    {
      struct timeval tv = { .tv_sec = wait_secs, .tv_usec = 0 };
      if (setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0)
        builtin_warning ("setsockopt SO_RCVTIMEO: %s", strerror (errno));
      if (setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) < 0)
        builtin_warning ("setsockopt SO_SNDTIMEO: %s", strerror (errno));
    }

  if (bind (fd, (struct sockaddr *) &ss, sl) < 0)
    { if (unix_socket) builtin_error ("%s: %s", port, strerror (errno));
      else builtin_error ("bind %s:%s: %s", addr, port, strerror (errno));
      close (fd); return EXECUTION_FAILURE; }

  if (!udp)
    {
      if (listen (fd, 1) < 0)
        { builtin_error ("listen: %s", strerror (errno)); close (fd); return EXECUTION_FAILURE; }
      int cfd;
      struct sockaddr_storage peer;
      socklen_t plen = sizeof peer;
      if (verbose && !unix_socket) fprintf (stderr, "Listening on %s %s\n", addr, port);
      do { cfd = accept4 (fd, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC); }
      while (cfd < 0 && errno == EINTR && !bos_program_is_dead ());
      close (fd);                /* listener no longer needed for v1 */
      if (cfd < 0) { builtin_error ("accept: %s", strerror (errno)); return EXECUTION_FAILURE; }
      if (verbose && !unix_socket) {
        char h[NI_MAXHOST], service[NI_MAXSERV];
        if (!getnameinfo ((struct sockaddr *)&peer, plen, h, sizeof h, service, sizeof service, NI_NUMERICSERV))
          fprintf (stderr, "Connection received on %s %s\n", h, service);
      }
      int rc = bnc_tcp_pump (cfd, wait_secs);
      close (cfd);
      return rc;
    }
  else
    {
      int rc = bnc_udp_pump (fd, NULL, 0, wait_secs);
      close (fd);
      return rc;
    }
}

/* Non-blocking TCP probe for one port. Returns 1 if open, 0 if
 * closed/timeout, -1 on hard error. Uses a fresh socket per port. */
static int
bnc_probe_port (const char *host, int port, int wait_secs, char *addr, size_t addrlen)
{
  char portstr[8];
  snprintf (portstr, sizeof portstr, "%d", port);
  struct sockaddr_storage ss;
  socklen_t sl;
  int fam;
  if (bnc_resolve (host, portstr, SOCK_STREAM, 0, &ss, &sl, &fam) < 0)
    return -1;
  if (addr && getnameinfo ((struct sockaddr *) &ss, sl, addr, addrlen,
                           NULL, 0, NI_NUMERICHOST) != 0)
    return -1;
  int fd = socket (fam, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  if (bnc_set_nonblock (fd, 1) < 0) { close (fd); return -1; }

  int rc = connect (fd, (struct sockaddr *) &ss, sl);
  if (rc == 0) { close (fd); return 1; }              /* immediate connect (loopback fast path) */
  if (errno != EINPROGRESS) { close (fd); return 0; }

  /* Wait for writability with timeout — that's how non-blocking
   * connect signals completion. Then check SO_ERROR. */
  int epfd = epoll_create1 (EPOLL_CLOEXEC);
  if (epfd < 0) { close (fd); return -1; }
  struct epoll_event ev = { .events = EPOLLOUT, .data.fd = fd };
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, fd, &ev) < 0) { close (epfd); close (fd); return -1; }
  struct epoll_event ready[1];
  int timeout_ms = (wait_secs > 0 ? wait_secs : 1) * 1000;
  int n = bnc_wait (epfd, ready, 1, timeout_ms);
  close (epfd);
  if (n <= 0) { close (fd); if (!n) errno = ETIMEDOUT; return 0; }              /* timeout or error */

  int err = 0;
  socklen_t errlen = sizeof err;
  if (getsockopt (fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0)
    { close (fd); return -1; }
  close (fd);
  errno = err;
  return err == 0 ? 1 : 0;
}

/* `nc scan HOST FIRST [LAST] [-w SECS]` */
static int
bnc_scan (WORD_LIST *args)
{
  const char *host = NULL;
  int first = -1, last = -1;
  int wait_secs = 1;
  int unix_socket = 0, verbose = 0;
  for (WORD_LIST *p = args; p; p = p->next)
    {
      const char *w = p->word->word;
      if (strcmp (w, "-w") == 0)
        { if (!p->next) { builtin_error ("-w needs SECS"); return EX_USAGE; }
          p = p->next; if (bnc_wait_arg (p->word->word, &wait_secs) < 0) return EX_USAGE; }
      else if (strcmp (w, "-v") == 0) verbose = 1;
      else if (strcmp (w, "-U") == 0) unix_socket = 1;
      else if (unix_socket && host) { builtin_error ("cannot use port with -U"); return EX_USAGE; }
      else if (!host) host = w;
      else if (first < 0)
        { if (bnc_number (w, 1, 65535, &first) < 0) { builtin_error ("scan: invalid port %s", w); return EX_USAGE; } }
      else if (last < 0)
        { if (bnc_number (w, 1, 65535, &last) < 0) { builtin_error ("scan: invalid port %s", w); return EX_USAGE; } }
      else { builtin_error ("scan: extra arg %s", w); return EX_USAGE; }
    }
  if (unix_socket)
    {
      /* nc -zU PATH: succeed iff PATH accepts a stream connection. */
      if (!host || first >= 0) { builtin_error ("scan needs PATH -U"); return EX_USAGE; }
      struct sockaddr_un sun;
      socklen_t sunlen;
      int fd = bnc_unix_client (host, 0, &sun, &sunlen);
      if (fd < 0) return EXECUTION_FAILURE;
      close (fd);
      return EXECUTION_SUCCESS;
    }
  if (!host || first < 0)
    { builtin_error ("scan needs HOST FIRST [LAST] [-w SECS]"); return EX_USAGE; }
  if (last < 0) last = first;
  if (last < first)
    { builtin_error ("scan: LAST < FIRST"); return EX_USAGE; }
  if (first < 1 || last > 65535)
    { builtin_error ("scan: port range out of bounds"); return EX_USAGE; }

  int any_open = 0;
  for (int p = first; p <= last; p++)
    {
      char addr[NI_MAXHOST];
      int got = bnc_probe_port (host, p, wait_secs, verbose ? addr : NULL, sizeof addr);
      if (got == 1)
        {
          printf ("%d open", p);
          if (verbose) printf (" %s", addr);
          putchar ('\n');
          any_open = 1;
        }
      else if (got == 0 && verbose)
        fprintf (stderr, "nc: connect to %s port %d (tcp) failed: %s\n", host, p, strerror (errno));
    }
  fflush (stdout);
  return any_open ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

#include "nc-debian.h"

static int
bnc_version (void)
{
  printf ("nc %s\n", BASHNC_VERSION);
  return EXECUTION_SUCCESS;
}

int
nc_builtin (WORD_LIST *list)
{
  if (!list) return nd_command (list);
  const char *cmd = list->word->word;
  WORD_LIST *args = list->next;
  if (strcmp (cmd, "--version") == 0) return bnc_version ();
  if (strcmp (cmd, "connect")   == 0) return bnc_connect (args);
  if (strcmp (cmd, "listen")    == 0) return bnc_listen  (args);
  if (strcmp (cmd, "scan")      == 0) return bnc_scan    (args);
  return nd_command (list);
}

char *nc_doc[] = {
  "Connect to a host over TCP or UDP, wait for a connection, or test ports.",
  "",
  "    nc [OPTION]... HOST PORT...     connect, and join it to standard input and output",
  "    nc -l [OPTION]... [HOST] PORT   wait for one connection, or more with -k",
  "    nc -z [OPTION]... HOST PORT...  only see whether the ports are open",
  "    nc -U [OPTION]... PATH          the same with a Unix socket (-lU, -zU)",
  "",
  "A PORT is a number, a name or a range LOW-HIGH. The options are those of",
  "OpenBSD netcat, as on Debian:",
  "  -4 -6 IPv4 or IPv6 only   -u UDP                    -v say more",
  "  -n look up no names       -p PORT, -s ADDR own end  -w SECS time limit",
  "  -N close the sending side at the end of input       -q SECS end after it",
  "  -d do not read input      -C send CR LF line ends   -i SECS between lines",
  "  -W COUNT packets at most  -X 4|5|connect -x ADDR[:PORT] -P USER proxy",
  "`nc -h' lists all of them.",
  "",
  "Another form, with words, is for scripts of bash-os:",
  "    nc connect HOST PORT [-u] [-w SECS]   TCP/UDP client",
  "    nc listen  PORT -s ADDR [-u] [-w SECS]   bind + accept-one (TCP) / recv (UDP)",
  "    nc scan    HOST FIRST [LAST] [-w SECS]   TCP port scan",
  "    nc connect PATH -U [-u] [-w SECS]     unix-domain stream/datagram client",
  "    nc listen  PATH -U [-u] [-w SECS]     unix-domain listener on socket file PATH",
  "    nc scan    PATH -U                    test that PATH accepts a connection",
  "    nc --version",
  "There -w bounds TCP connect/accept, writes and idle reads (timeout returns 1);",
  "for UDP it sets the reply drain window after stdin EOF. Zero uses defaults.",
  "At stdin EOF a TCP session half-closes the socket; -H keeps it open.",
  "-q SECS ends the session SECS seconds after stdin EOF (0: at once).",
  "A listener needs `-s ADDR'.",
  "",
  "A listener on PATH replaces a socket left there, never another kind of file.",
  (char *) NULL
};

struct builtin nc_struct = {
  "nc",
  nc_builtin,
  BUILTIN_ENABLED,
  nc_doc,
  "nc [OPTION]... [HOST] [PORT]...",
  0
};
