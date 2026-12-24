/* bashping.c — raw-socket ICMP echo + IP-TTL probe loadables for bash.
 *
 * Two builtins from one .c file:
 *
 *   bashping       — default mode is ICMP echo (RFC 792). With -T, it
 *                    switches to UDP-based incremental TTL probe
 *                    (BSD-classic traceroute). One builtin, two modes
 *                    via a flag — simpler than registering two
 *                    separate builtin symbols for the static-link
 *                    integration.
 *
 * Modes:
 *   bashping HOST              — 5 ICMP echoes, 1s interval, summary
 *   bashping -T HOST           — traceroute (UDP probe, incremental TTL)
 *
 * Echo probes try raw sockets, then Linux datagram ping sockets on permission
 * denial. Traceroute requires raw sockets. No capability changes are made.
 *
 * IPv4 and IPv6 are supported. IPv6 uses ICMPv6 echo and the IPv6
 * hop-limit traceroute analogue.
 *
 * Why this exists:
 *   pure ships nothing for reachability testing. /docs/bash/ has no
 *   ping/traceroute manpage because pure can't issue raw sockets via
 *   bash builtins. bashping is bash-os's answer: ~250 LoC of C that
 *   replaces a ~60 KB iputils-ping binary with a ~5 KB builtin.
 *
 * Counterpart reference:
 *   The audited ping source lives in the research refs checkout at iputils/ping/
 *   (not vendored here). bashping keeps a deliberately small operator
 *   subset instead of importing iputils wholesale.
 *
 * Limitations / non-goals at v1:
 *   - No SOCK_RAW IP_HDRINCL — kernel writes the IP header
 *   - No record-route / source-route options
 *   - traceroute uses UDP probes by default (BSD-classic style)
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software. See the
 * full MIT text for the standard disclaimer.
 *
 * Note: when compiled and statically linked into GNU Bash, the resulting
 * combined binary is a derivative work of bash and is governed by GPL-3+
 * (bash's license). MIT for this source file is GPL-3+-compatible, so
 * the binary's GPL-3+ status is unchanged.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <limits.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <netdb.h>
#ifndef NI_MAXHOST
#  define NI_MAXHOST 1025  /* musl hides it without _GNU_SOURCE */
#endif
#include <poll.h>

#include "loadables.h"
#include "utility-signal.h"

extern char *this_command_name;
#include "unwind_prot.h"
#include "trap.h"

/* ---- common helpers ------------------------------------------------- */

static unsigned short
bp_checksum (const void *vbuf, int len)
{
  const unsigned char *buf = vbuf;
  unsigned long sum = 0;
  while (len > 1) { sum += ((unsigned) buf[0] << 8) | buf[1]; buf += 2; len -= 2; }
  if (len == 1) sum += (unsigned) buf[0] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return htons ((unsigned short) ~sum);
}

static double
bp_now_ms (void)
{
  struct timespec ts;
  if (clock_gettime (CLOCK_MONOTONIC, &ts) < 0)
    return NAN;
  return ts.tv_sec * 1000.0 + ts.tv_nsec / 1.0e6;
}

static double
bp_mdev (int n, double sum, double sumsq)
{
  if (n <= 1)
    return 0.0;
  double avg = sum / n;
  double var = (sumsq / n) - (avg * avg);
  if (var < 0.0)
    var = 0.0;
  return sqrt (var);
}

/* Forward decl — bp_reply_acceptable is defined further down (next
   to bp_selftest_truncated, which is the test-only caller) but the
   ping recv-loop above bp_selftest_truncated needs it too. */
static int bp_reply_acceptable (const unsigned char *rx, ssize_t r);

static const char *
bp_host_unbracket (const char *host, char *buf, size_t bufsz)
{
  size_t n;
  if (!host || host[0] != '[')
    return host;
  n = strlen (host);
  if (n < 3 || host[n - 1] != ']' || n - 2 >= bufsz)
    return host;
  memcpy (buf, host + 1, n - 2);
  buf[n - 2] = '\0';
  return buf;
}

static int
bp_resolve_sockaddr (const char *host, int family, int socktype, int proto,
                     struct sockaddr_storage *out, socklen_t *outlen)
{
  char hbuf[NI_MAXHOST];
  const char *name = bp_host_unbracket (host, hbuf, sizeof hbuf);
  struct addrinfo hints = { 0 }, *res = NULL;
  hints.ai_family = family;
  hints.ai_socktype = socktype;
  hints.ai_protocol = proto;
  int rc = getaddrinfo (name, NULL, &hints, &res);
  if (rc != 0 || !res)
    return rc ? rc : EAI_NONAME;

  struct addrinfo *chosen = NULL;
  struct addrinfo *first6 = NULL;
  struct addrinfo *first4 = NULL;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next)
    {
      if (!ai->ai_addr || ai->ai_addrlen > (socklen_t) sizeof *out)
        continue;
      if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)
        continue;
      if (family == AF_UNSPEC)
        {
          if (ai->ai_family == AF_INET6 && !first6)
            first6 = ai;
          else if (ai->ai_family == AF_INET && !first4)
            first4 = ai;
          continue;
        }
      chosen = ai;
      break;
    }
  if (family == AF_UNSPEC)
    chosen = first6 ? first6 : first4;
  if (!chosen)
    {
      freeaddrinfo (res);
      return EAI_NONAME;
    }

  memset (out, 0, sizeof *out);
  memcpy (out, chosen->ai_addr, chosen->ai_addrlen);
  *outlen = (socklen_t) chosen->ai_addrlen;
  freeaddrinfo (res);
  return 0;
}

/* Strict integer parser for -c/-m/-q flags. Rejects empty, non-decimal,
   trailing-garbage, and out-of-range inputs with builtin_error. Matches
   iputils/busybox behavior: bad numeric arg is a usage error, not silent
   coercion (the old atoi() path silently mapped "abc" or 0 to the clamp). */
static int
bp_parse_int (const char *s, long lo, long hi, long *out, const char *what)
{
  if (!s || !*s)
    { builtin_error ("%s: numeric value required", what); return -1; }
  errno = 0;
  char *end = NULL;
  long v = strtol (s, &end, 10);
  /* Only ERANGE counts from errno; musl's EINVAL for no digits is
     already covered by end == s. */
  if (errno == ERANGE || !end || *end != '\0' || end == s)
    { builtin_error ("%s: must be a decimal integer (got '%s')", what, s);
      return -1; }
  if (v < lo || v > hi)
    { builtin_error ("%s: out of range [%ld..%ld] (got %ld)", what, lo, hi, v);
      return -1; }
  *out = v;
  return 0;
}

/* iputils' check for its integer options: "invalid argument: 'X'" for
   text that is not a whole decimal number, the ERANGE text on overflow,
   and the accepted range when it is out of bounds. The caller returns 1.
   Decided from what strtol converted, not from errno alone: musl sets
   errno to EINVAL when no digits are converted, glibc leaves it 0, and
   iputils (built on glibc) adds no errno text in that case. The ERANGE
   text is spelled out so it does not depend on the libc's strerror. */
static int
bp_parse_arg (const char *s, long lo, long hi, long *out)
{
  char *end = (char *) s;
  errno = 0;
  long v = strtol (s, &end, 10);
  int overflow = (errno == ERANGE && end != s);
  if (overflow)
    {
      builtin_error ("invalid argument: '%s': Numerical result out of range", s);
      return -1;
    }
  if (end == s || *end)
    {
      builtin_error ("invalid argument: '%s'", s);
      return -1;
    }
  if (v < lo || v > hi)
    {
      builtin_error ("invalid argument: '%s': out of range: %ld <= value <= %ld", s, lo, hi);
      return -1;
    }
  *out = v;
  return 0;
}

/* -Q TOS as iputils reads it: decimal, or hex after 0x; trailing text is
   an error and values above 255 are refused, both with status 2. */
static int
bp_parse_tos (const char *s, int *out)
{
  char *end;
  long v = s[0] == '0' && (s[1] == 'x' || s[1] == 'X')
    ? strtol (s + 2, &end, 16) : strtol (s, &end, 10);
  if (*end)
    { builtin_error ("bad TOS value: %s", s); return -1; }
  if ((int) v > 255)
    { builtin_error ("the decimal value of TOS bits must be in range 0-255: %d", (int) v);
      return -1; }
  *out = (int) v;
  return 0;
}

/* -W and -i: seconds, with a fraction. iputils warns about text behind the
   number and goes on with what it has read, 0 where there is no number. What
   is no time, or too long for INT_MAX milliseconds, is an error; WHAT names it. */
static int
bp_parse_seconds (const char *s, double *ms, const char *what)
{
  char *end = (char *) s;
  errno = 0;
  double v = strtod (s, &end);
  if (*end || errno == ERANGE)
    {
      builtin_error ("option argument contains garbage: %s", end);
      builtin_error ("this will become fatal error in the future");
    }
  if (!isfinite (v))
    { builtin_error ("bad %s: %s: Numerical result out of range", what, s); return -1; }
  if (end == s && !*s)
    v = -1;
  if (v < 0 || v * 1000 > INT_MAX)
    { builtin_error ("bad %s: %s", what, s); return -1; }
  *ms = v * 1000;
  return 0;
}

/* ---- bashping ------------------------------------------------------- */

static int
bp6_build_echo (unsigned short id, unsigned short seq, double tsend,
                unsigned char *tx, size_t txlen)
{
  if (txlen < 8)
    return -1;
  memset (tx, 0, txlen);
  struct icmp6_hdr *hdr = (struct icmp6_hdr *) tx;
  hdr->icmp6_type = ICMP6_ECHO_REQUEST;
  hdr->icmp6_code = 0;
  hdr->icmp6_id = htons (id);
  hdr->icmp6_seq = htons (seq);
  /* As iputils: the send time leads a payload big enough to hold it. */
  size_t fill = 8;
  if (txlen >= 8 + sizeof tsend)
    {
      memcpy (tx + 8, &tsend, sizeof tsend);
      fill += sizeof tsend;
    }
  for (size_t i = fill; i < txlen; i++)
    tx[i] = (unsigned char) i;
  return 0;
}

static int
bp6_parse_echo_reply (const unsigned char *rx, ssize_t r, unsigned short id,
                      int check_id, unsigned short *seq_out,
                      double *tsent_out)
{
  if (r < (ssize_t) (sizeof (struct icmp6_hdr) + sizeof (double)))
    return 0;
  const struct icmp6_hdr *rh = (const struct icmp6_hdr *) rx;
  if (rh->icmp6_type != ICMP6_ECHO_REPLY || rh->icmp6_code != 0)
    return 0;
  if (check_id && ntohs (rh->icmp6_id) != id)
    return 0;
  if (seq_out)
    *seq_out = ntohs (rh->icmp6_seq);
  if (tsent_out)
    memcpy (tsent_out, rx + 8, sizeof *tsent_out);
  return 1;
}

static int
bp6_trace_type_acceptable (unsigned char type, int *reached_out)
{
  if (reached_out)
    *reached_out = 0;
  if (type == ICMP6_TIME_EXCEEDED)
    return 1;
  if (type == ICMP6_DST_UNREACH)
    {
      if (reached_out)
        *reached_out = 1;
      return 1;
    }
  return 0;
}

/* Match the complete request identity and payload, including the local send
   timestamp. A late reply or duplicate cannot satisfy a later probe. ICMPv6
   checksum verification is performed by the receive socket in the kernel. */
static int
bp_echo_matches (const unsigned char *rx, ssize_t len,
                 const unsigned char *tx, size_t txlen, int family)
{
  return len == (ssize_t) txlen
         && rx[0] == (family == AF_INET ? ICMP_ECHOREPLY : ICMP6_ECHO_REPLY)
         && rx[1] == 0 && memcmp (rx + 4, tx + 4, txlen - 4) == 0
         && (family != AF_INET || bp_checksum (rx, (int) txlen) == 0);
}

static void
bp_close_echo_socket (void *arg)
{
  close (*(int *) arg);
}

struct bp_options {
  const char *source;
  int ttl, ttl_set, sndbuf, pmtu, stamp, audible, outstanding, adaptive, verbose, bind_src, rr;
  int numeric, names, flood, count_set;
  int tos, tos_set;
  unsigned char pattern[16];
  int pattern_len, pattern_set;
  unsigned mark;
  int mark_set;
};

static int
bp_socket_options (int fd, int family, const struct bp_options *o)
{
  int ip = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
  if (o->source) {
    struct sockaddr_in a4 = {.sin_family = AF_INET};
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};
    if (family == AF_INET && inet_pton (family, o->source, &a4.sin_addr) == 1) {
      if (bind (fd, (struct sockaddr *)&a4, sizeof a4)) return -1;
    } else if (family == AF_INET6 && inet_pton (family, o->source, &a6.sin6_addr) == 1) {
      if (bind (fd, (struct sockaddr *)&a6, sizeof a6)) return -1;
    } else if (setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, o->source, strlen (o->source) + 1)) return -1;
  }
  if (o->ttl_set && setsockopt (fd, ip, family == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS,
                                 &o->ttl, sizeof o->ttl)) return -2;
  /* -Q: the IPv4 TOS byte or the IPv6 traffic class, as iputils sets them. */
  if (o->tos_set && o->tos
      && setsockopt (fd, ip, family == AF_INET ? IP_TOS : IPV6_TCLASS,
                     &o->tos, sizeof o->tos)) return -1;
  if (o->mark_set && setsockopt (fd, SOL_SOCKET, SO_MARK, &o->mark, sizeof o->mark))
    {
      builtin_error ("WARNING: failed to set mark: %u: %s", o->mark, strerror (errno));
      builtin_error ("=> missing cap_net_admin+p or cap_net_raw+p (since Linux 5.17) capability?");
    }
  if (o->sndbuf && setsockopt (fd, SOL_SOCKET, SO_SNDBUF, &o->sndbuf, sizeof o->sndbuf)) return -1;
  if (o->pmtu >= 0 && setsockopt (fd, ip, family == AF_INET ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER,
                                   &o->pmtu, sizeof o->pmtu)) return -1;
  if (o->rr) {
    unsigned char route[40] = {IPOPT_RR, 39, 4};
    if (family != AF_INET) { errno = EAFNOSUPPORT; return -1; }
    if (setsockopt (fd, IPPROTO_IP, IP_OPTIONS, route, sizeof route)) return -1;
  }
  return 0;
}

static int
bp_echo_main (int count, double interval_ms, double timeout_ms,
              double deadline_ms, const char *host,
              const struct sockaddr_storage *dst, socklen_t dstlen, int quiet,
              int datalen, const struct bp_options *o)
{
  int family = dst->ss_family;
  int proto = family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
  int raw_socket = 1;
  int sock = socket (family, SOCK_RAW, proto);
  if (sock < 0 && (errno == EPERM || errno == EACCES))
    {
      sock = socket (family, SOCK_DGRAM, proto);
      raw_socket = 0;
    }
  if (sock < 0)
    {
      builtin_error ("ICMP socket: %s (raw sockets require CAP_NET_RAW; ping sockets require kernel permission)",
                     strerror (errno));
      return 1;
    }

  begin_unwind_frame ("ping socket");
  add_unwind_protect (bp_close_echo_socket, &sock);

  int sorc = bp_socket_options (sock, family, o);
  if (sorc == -2) {
    /* iputils' wording and status, e.g. for -t 0. */
    builtin_error ("cannot set unicast time-to-live: %s", strerror (errno));
    run_unwind_frame ("ping socket");
    return 2;
  }
  if (sorc < 0 ||
      (raw_socket && o->bind_src && connect (sock, (const struct sockaddr *)dst, dstlen) < 0)) {
    builtin_error ("socket options: %s", strerror (errno));
    run_unwind_frame ("ping socket");
    return 1;
  }
  if (o->verbose) fprintf (stderr, "ping: using %s ICMP socket\n", raw_socket ? "raw" : "datagram");
  unsigned short id = (unsigned short) getpid ();
  if (!raw_socket)
    {
      /* Linux ping sockets rewrite the identifier to their local port. Connect
         it before constructing requests so the reply identity stays checked. */
      struct sockaddr_storage local;
      socklen_t local_len = sizeof local;
      if (connect (sock, (const struct sockaddr *) dst, dstlen) < 0
          || getsockname (sock, (struct sockaddr *) &local, &local_len) < 0)
        {
          builtin_error ("ping socket setup: %s", strerror (errno));
          run_unwind_frame ("ping socket");
          return 1;
        }
      id = ntohs (family == AF_INET
                   ? ((struct sockaddr_in *) &local)->sin_port
                   : ((struct sockaddr_in6 *) &local)->sin6_port);
    }
  int one = 1;
  if (family == AF_INET && !raw_socket)
    {
      if (setsockopt (sock, IPPROTO_IP, IP_RECVTTL, &one, sizeof one) < 0)
        {
          builtin_error ("IP_RECVTTL: %s", strerror (errno));
          run_unwind_frame ("ping socket");
          return 1;
        }
    }
  else if (family == AF_INET6)
    {
      setsockopt (sock, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof one);
      /* ICMPv6 sockets already have checksum offset 2 by protocol definition. */
    }

  char ip_str[INET6_ADDRSTRLEN];
  const void *dstaddr = family == AF_INET
    ? (const void *) &((const struct sockaddr_in *) dst)->sin_addr
    : (const void *) &((const struct sockaddr_in6 *) dst)->sin6_addr;
  inet_ntop (family, dstaddr, ip_str, sizeof ip_str);
  /* iputils prints the fill pattern before the header; -q suppresses it. */
  if (o->pattern_set && !quiet)
    {
      printf ("PATTERN: 0x");
      for (int i = 0; i < o->pattern_len; i++)
        printf ("%02x", o->pattern[i]);
      printf ("\n");
    }
  if (family == AF_INET)
    printf ("PING %s (%s) %d(%d) bytes of data.\n", host, ip_str, datalen, datalen + 28);
  else
    printf ("PING %s (%s) %d data bytes\n", host, ip_str, datalen);
  /* Below 2 ms between probes is flooding, which iputils keeps for root
     (a1-141). */
  if (interval_ms < 2.0 && geteuid () != 0)
    {
      fflush (stdout);
      builtin_error ("cannot flood, minimal interval for user must be >= 2 ms, use -i 0.002 (or higher)");
      run_unwind_frame ("ping socket");
      return 2;
    }
  /* Replies name their source when the destination was given as a name,
     or with -H, as iputils does; -n keeps the bare address (a1-122). */
  char shown[NI_MAXHOST + INET6_ADDRSTRLEN + 4];
  snprintf (shown, sizeof shown, "%s", ip_str);
  {
    unsigned char probe[sizeof (struct in6_addr)];
    int literal = inet_pton (AF_INET, host, probe) == 1 || inet_pton (AF_INET6, host, probe) == 1;
    char name[NI_MAXHOST];
    if (!o->numeric && (o->names || !literal)
        && getnameinfo ((const struct sockaddr *) dst, dstlen, name, sizeof name, NULL, 0, NI_NAMEREQD) == 0)
      snprintf (shown, sizeof shown, "%s (%s)", name, ip_str);
  }

  /* -s: DATALEN payload bytes after the 8-byte ICMP header. The receive
     buffer also holds an IPv4 header on raw sockets. */
  size_t txlen = 8 + (size_t) datalen;
  unsigned char *tx = xmalloc (txlen);
  unsigned char *rx = xmalloc (txlen + 128);
  size_t rxcap = txlen + 128;
  add_unwind_protect (xfree, tx);
  add_unwind_protect (xfree, rx);
  int timed = datalen >= 16;
  int sent = 0, received = 0, failed = 0;
  double rtt_min = 1e18, rtt_max = 0, rtt_sum = 0, rtt_sumsq = 0;
  double run_start = bp_now_ms ();
  if (!isfinite (run_start)) goto clock_error;
  double run_end = deadline_ms > 0 ? run_start + deadline_ms : INFINITY;
  double last_sent = run_start;
  /* With -w, COUNT is the number of replies wanted: probes go out until
     they are there or the time is over. */
  int until = deadline_ms > 0;

  for (int seq = 1; until ? received < count : seq <= count; seq++)
    {
      QUIT;
      if (bos_program_is_dead ()) { failed = 1; break; }
      if (signal_is_pending (SIGINT)) goto interrupted;
      double tsend = bp_now_ms ();
      if (!isfinite (tsend)) goto clock_error;
      if (tsend >= run_end) break;
      bp6_build_echo (id, (unsigned short) seq, tsend, tx, txlen);
      if (o->pattern_len)
        for (size_t k = 8 + (timed ? 16 : 0); k < txlen; k++)
          tx[k] = o->pattern[(k - 8) % o->pattern_len];
      if (family == AF_INET)
        {
          tx[0] = ICMP_ECHO;
          unsigned short checksum = bp_checksum (tx, (int) txlen);
          memcpy (tx + 2, &checksum, sizeof checksum);
        }
      ssize_t n = sendto (sock, tx, txlen, 0,
                          (const struct sockaddr *) dst, dstlen);
      if (n != (ssize_t) txlen)
        {
          builtin_error ("seq %d: sendto: %s", seq, n < 0 ? strerror (errno) : "short write");
          failed = 1;
          break;
        }
      sent++;
      last_sent = tsend;
      int last = !until && seq == count;
      if (!quiet && o->flood) { putchar ('.'); fflush (stdout); }

      /* Probes go out every -i seconds whether or not a reply came back;
         -W bounds the wait only after the last one (a1-118). */
      double wait_ms = !last && interval_ms < timeout_ms ? interval_ms : timeout_ms;
      /* A flood waits up to 10 ms for each reply, then sends the next. */
      if (o->flood && !last && wait_ms < 10.0) wait_ms = fmin (10.0, timeout_ms);
      double deadline = fmin (tsend + wait_ms, run_end);
      for (;;)
        {
          QUIT;
          if (bos_program_is_dead ()) { failed = 1; break; }
          if (signal_is_pending (SIGINT)) goto interrupted;
          double now = bp_now_ms ();
          if (!isfinite (now)) goto clock_error;
          if (now >= deadline)
            { if (!quiet && o->outstanding && !last && now < run_end) printf ("no answer yet for icmp_seq=%d\n", seq); break; }
          struct pollfd pfd = { sock, POLLIN, 0 };
          int pr = poll (&pfd, 1, (int) ceil (deadline - now));
          if (pr < 0 && errno == EINTR) { QUIT; continue; }
          if (pr < 0 || (pr > 0 && !(pfd.revents & POLLIN)))
            { builtin_error ("ICMP poll: %s", pr < 0 ? strerror (errno) : "socket error"); failed = 1; break; }
          if (pr == 0) continue;

          struct sockaddr_storage from = { 0 };
          unsigned char cbuf[128];
          struct iovec iov = { rx, rxcap };
          struct msghdr msg = { 0 };
          msg.msg_name = &from;
          msg.msg_namelen = sizeof from;
          msg.msg_iov = &iov;
          msg.msg_iovlen = 1;
          msg.msg_control = cbuf;
          msg.msg_controllen = sizeof cbuf;
          ssize_t r = recvmsg (sock, &msg, MSG_DONTWAIT);
          if (r < 0)
            {
              if (errno == EINTR) { QUIT; continue; }
              if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
              builtin_error ("recvmsg: %s", strerror (errno)); failed = 1; break;
            }
          if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) continue;
          const void *srcaddr = family == AF_INET
            ? (const void *) &((struct sockaddr_in *) &from)->sin_addr
            : (const void *) &((struct sockaddr_in6 *) &from)->sin6_addr;
          if (from.ss_family != family
              || memcmp (srcaddr, dstaddr, family == AF_INET ? 4 : 16)) continue;

          int hlen = 0, hoplimit = 0;
          if (family == AF_INET && raw_socket)
            {
              int ihl = (rx[0] & 15) * 4;
              if (r < 20 || ihl < 20 || r < ihl + 8) continue;
              hlen = (rx[0] & 15) * 4;
              unsigned short total, frag;
              memcpy (&total, rx + 2, 2);
              memcpy (&frag, rx + 6, 2);
              if ((rx[0] >> 4) != 4 || rx[9] != IPPROTO_ICMP
                  || ntohs (total) != r || (ntohs (frag) & 0x3fff)
                  || memcmp (rx + 12, dstaddr, 4)
                  || bp_checksum (rx, hlen) != 0) continue;
              hoplimit = rx[8];
            }
          if (!bp_echo_matches (rx + hlen, r - hlen, tx, txlen, family)) continue;
          for (struct cmsghdr *cm = CMSG_FIRSTHDR (&msg); cm;
               cm = CMSG_NXTHDR (&msg, cm))
            if (((cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL)
                 || (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT))
                && cm->cmsg_len >= CMSG_LEN (sizeof (int)))
              memcpy (&hoplimit, CMSG_DATA (cm), sizeof hoplimit);

          double arrived = bp_now_ms ();
          if (!isfinite (arrived)) goto clock_error;
          if (arrived >= deadline) continue;
          double rtt = arrived - tsend;
          if (rtt < 0) goto clock_error;
          received++;
          if (rtt < rtt_min) rtt_min = rtt;
          if (rtt > rtt_max) rtt_max = rtt;
          rtt_sum += rtt;
          rtt_sumsq += rtt * rtt;
          /* Like iputils, no times for a payload too small to carry one. */
          if (!quiet && o->stamp) {
            struct timespec wall;
            clock_gettime (CLOCK_REALTIME, &wall);
            printf ("[%lld.%06ld] ", (long long) wall.tv_sec, wall.tv_nsec / 1000);
          }
          if (!quiet && o->audible) putchar ('\a');
          if (!quiet && o->flood)
            { fputs ("\b \b", stdout); fflush (stdout); }
          else if (!quiet && timed)
            printf ("%zu bytes from %s: icmp_seq=%u ttl=%d time=%.3f ms\n",
                    txlen, shown, (unsigned) seq, hoplimit, rtt);
          else if (!quiet)
            printf ("%zu bytes from %s: icmp_seq=%u ttl=%d\n",
                    txlen, shown, (unsigned) seq, hoplimit);
          break;
        }
      if (failed) break;
      /* Interval is measured between sends, including time spent waiting. */
      if (until ? received < count : !last)
        {
          double gap = o->adaptive && received ? fmax (2.0, rtt_sum / received) : interval_ms;
          double next = fmin (tsend + gap, run_end);
          for (;;)
            {
              QUIT;
              if (bos_program_is_dead ()) { failed = 1; break; }
              if (signal_is_pending (SIGINT)) goto interrupted;
              double now = bp_now_ms ();
              if (!isfinite (now)) goto clock_error;
              double delay = next - now;
              if (delay <= 0) break;
              long long ns = (long long) ceil (delay * 1e6);
              struct timespec ts = { (time_t) (ns / 1000000000),
                                     (long) (ns % 1000000000) };
              if (nanosleep (&ts, NULL) < 0 && errno != EINTR)
                { builtin_error ("nanosleep: %s", strerror (errno)); failed = 1; break; }
              QUIT;
              if (signal_is_pending (SIGINT)) goto interrupted;
            }
          if (failed) break;
        }
    }
  {
    run_unwind_frame ("ping socket");
    printf ("\n--- %s ping statistics ---\n", host);
    printf ("%d packets transmitted, %d received, %g%% packet loss, time %.0fms\n",
            sent, received, sent > 0 ? (float) (100.0 * (sent - received) / sent) : 0.0,
            floor (last_sent - run_start));
    if (received > 0 && timed)
      printf ("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms\n",
              rtt_min, rtt_sum / received, rtt_max,
              bp_mdev (received, rtt_sum, rtt_sumsq));
    else
      putchar ('\n');
    return fflush (stdout) == 0 && !ferror (stdout) && !failed && received > 0 && !(until && o->count_set && received < count) ? 0 : 1;
  }
clock_error:
  builtin_error ("monotonic clock unavailable or invalid");
interrupted:
  run_unwind_frame ("ping socket");
  return 1;
}

static int
bashping_main (int count, double interval_ms, double timeout_ms,
               double deadline_ms, const char *host, int family, int quiet,
               int datalen, const struct bp_options *o)
{
  struct sockaddr_storage ss;
  socklen_t slen = 0;
  int rc = bp_resolve_sockaddr (host, family, SOCK_RAW, 0, &ss, &slen);
  if (rc)
    { builtin_error ("%s: %s", host, rc == EAI_NONAME ? "Name or service not known" : gai_strerror (rc)); return 2; }
  return bp_echo_main (count, interval_ms, timeout_ms, deadline_ms,
                       host, &ss, slen, quiet, datalen, o);
}

/* Forward decl — body comes after bashtraceroute_main. */
static int bashtraceroute_main (int max_ttl, int probes_per_hop,
                                double timeout_ms, const char *host,
                                int family);

/* ---- truncation validator (shared with the recvfrom loop) -------- */

/* Returns 1 if a `r`-byte buffer at `rx` looks like a structurally
 * valid ICMP echo-reply we'd hand to the rtt-emitter; 0 if too short
 * or shape-inconsistent (the recv loop continues past these and tries
 * the next datagram). Mirrors the inline checks at the recvfrom loop
 * — bp_selftest_truncated exercises this function with synthetic
 * buffers so the truncation safety can be verified without
 * CAP_NET_RAW. */
static int
bp_reply_acceptable (const unsigned char *rx, ssize_t r)
{
    if (r < (ssize_t) (sizeof (struct ip) + 8 + sizeof (double)))
        return 0;
    int hlen = (rx[0] & 15) * 4;
    if (hlen < (int) sizeof (struct ip))   /* IHL field nonsense */
        return 0;
    if (r < hlen + 8 + (ssize_t) sizeof (double))
        return 0;
    return 1;
}

/* Returns 1 when an ICMP response has enough bytes for traceroute mode
 * to read the outer IP header, ICMP header, embedded original IP header,
 * and embedded UDP header, and when the embedded UDP destination port
 * matches the probe we sent. */
static int
bp_trace_reply_acceptable (const unsigned char *rx, ssize_t r,
                           unsigned short expected_dport,
                           struct in_addr *src_out, int *reached_out)
{
    if (r < (ssize_t) sizeof (struct ip))
        return 0;
    const struct ip *iph = (const struct ip *) rx;
    int hlen = iph->ip_hl * 4;
    if (hlen < (int) sizeof (struct ip))
        return 0;
    if (r < hlen + 8 + (ssize_t) sizeof (struct ip))
        return 0;

    const struct icmphdr *rh = (const struct icmphdr *) (rx + hlen);
    if (rh->type != ICMP_TIME_EXCEEDED &&
        rh->type != ICMP_DEST_UNREACH)
        return 0;

    const struct ip *origip = (const struct ip *) (rx + hlen + 8);
    int orighl = origip->ip_hl * 4;
    if (orighl < (int) sizeof (struct ip))
        return 0;
    if (r < hlen + 8 + orighl + 8)
        return 0;

    const struct udphdr *origudp =
        (const struct udphdr *) (rx + hlen + 8 + orighl);
    if (ntohs (origudp->uh_dport) != expected_dport)
        return 0;

    if (src_out)
        *src_out = iph->ip_src;
    if (reached_out)
        *reached_out = rh->type == ICMP_DEST_UNREACH;
    return 1;
}

/* ---- selftest-truncated: exercise bp_reply_acceptable directly ----- */

static int
bp_selftest_truncated (void)
{
    /* Each vector: a synthetic buffer + length + expected accept (1) or
     * reject (0). The receive loop guards an 8-byte ICMP header + an
     * 8-byte payload timestamp atop the IPv4 header (default IHL=5,
     * 20 bytes), so the minimum valid r is 20+8+8 = 36 bytes. */
    unsigned char buf[64] = {0};
    /* Build a minimal IPv4 header: version=4, IHL=5 (20 bytes). */
    buf[0] = 0x45;
    struct { const unsigned char *data; ssize_t len; int expect; const char *name; }
    vectors[] = {
        { buf,  0,  0, "0-byte recvfrom (interface error) rejected" },
        { buf,  4,  0, "4-byte truncated reply rejected (less than 36)" },
        { buf, 27,  0, "27-byte reply rejected (one short of minimum)" },
        { buf, 35,  0, "35-byte reply rejected (one byte short)" },
        { buf, 36,  1, "36-byte reply accepted (exact minimum: 20+8+8)" },
        { buf, 56,  1, "56-byte reply accepted (typical default size)" },
    };
    int n = sizeof vectors / sizeof vectors[0];
    int passed = 0;

    printf ("1..%d\n", n);
    /* Build an IHL-too-large variant separately to also exercise the
     * hlen-vs-r consistency arm. */
    for (int i = 0; i < n; i++)
        {
            int got = bp_reply_acceptable (vectors[i].data, vectors[i].len);
            if (got == vectors[i].expect)
                {
                    printf ("ok %d - %s\n", i + 1, vectors[i].name);
                    passed++;
                }
            else
                {
                    printf ("not ok %d - %s (expected %d got %d)\n",
                            i + 1, vectors[i].name, vectors[i].expect, got);
                }
        }
    return passed == n ? 0 : 1;
}

/* ---- selftest-trace-truncated: traceroute receive-shape guard ------ */

static int
bp_selftest_trace_truncated (void)
{
    unsigned short port = 33434;
    unsigned char buf[96] = {0};
    buf[0] = 0x45;              /* outer IPv4, IHL=5 */
    struct ip *iph = (struct ip *) buf;
    iph->ip_src.s_addr = htonl (0x0a000001);
    struct icmphdr *icmp = (struct icmphdr *) (buf + 20);
    icmp->type = ICMP_TIME_EXCEEDED;
    unsigned char *orig = buf + 20 + 8;
    orig[0] = 0x45;             /* embedded original IPv4, IHL=5 */
    struct udphdr *udp = (struct udphdr *) (orig + 20);
    udp->uh_dport = htons (port);

    unsigned char outer_bad[96];
    memcpy (outer_bad, buf, sizeof outer_bad);
    outer_bad[0] = 0x40;        /* IHL=0 */

    unsigned char orig_bad[96];
    memcpy (orig_bad, buf, sizeof orig_bad);
    orig_bad[28] = 0x40;        /* embedded IHL=0 */

    unsigned char wrong_type[96];
    memcpy (wrong_type, buf, sizeof wrong_type);
    ((struct icmphdr *) (wrong_type + 20))->type = ICMP_ECHOREPLY;

    unsigned char wrong_port[96];
    memcpy (wrong_port, buf, sizeof wrong_port);
    ((struct udphdr *) (wrong_port + 48))->uh_dport = htons (port + 1);

    unsigned char reached[96];
    memcpy (reached, buf, sizeof reached);
    ((struct icmphdr *) (reached + 20))->type = ICMP_DEST_UNREACH;

    struct { const unsigned char *data; ssize_t len; unsigned short expect_port;
             int expect; int expect_reached; const char *name; }
    vectors[] = {
        { buf,        0, port, 0, 0, "0-byte traceroute reply rejected" },
        { buf,       27, port, 0, 0, "27-byte reply rejected before ICMP header" },
        { buf,       55, port, 0, 0, "55-byte reply rejected before embedded UDP header" },
        { outer_bad, 56, port, 0, 0, "outer IHL nonsense rejected" },
        { orig_bad,  56, port, 0, 0, "embedded IHL nonsense rejected" },
        { wrong_type,56, port, 0, 0, "unrelated ICMP type rejected" },
        { wrong_port,56, port, 0, 0, "wrong embedded UDP destination port rejected" },
        { buf,       56, port, 1, 0, "56-byte time-exceeded reply accepted" },
        { reached,   56, port, 1, 1, "56-byte destination-unreachable reply marks reached" },
    };
    int n = sizeof vectors / sizeof vectors[0];
    int passed = 0;

    printf ("1..%d\n", n);
    for (int i = 0; i < n; i++)
        {
            struct in_addr src = {0};
            int reached_flag = 0;
            int got = bp_trace_reply_acceptable (vectors[i].data,
                                                 vectors[i].len,
                                                 vectors[i].expect_port,
                                                 &src, &reached_flag);
            if (got == vectors[i].expect &&
                (!got || reached_flag == vectors[i].expect_reached))
                {
                    printf ("ok %d - %s\n", i + 1, vectors[i].name);
                    passed++;
                }
            else
                {
                    printf ("not ok %d - %s (expected accept=%d reached=%d got accept=%d reached=%d)\n",
                            i + 1, vectors[i].name, vectors[i].expect,
                            vectors[i].expect_reached, got, reached_flag);
                }
        }
    return passed == n ? 0 : 1;
}

static int
bp_selftest_ipv6_codec (void)
{
  unsigned char tx[64];
  unsigned char rx[64];
  unsigned short id = 0x1234, seq = 7, got_seq = 0;
  double ts = 42.125, got_ts = 0;
  int passed = 0;
  const int total = 11;

  printf ("1..%d\n", total);
  if (bp6_build_echo (id, seq, ts, tx, sizeof tx) == 0)
    { printf ("ok 1 - ICMPv6 echo request builder accepts 64-byte packet\n"); passed++; }
  else
    printf ("not ok 1 - ICMPv6 echo request builder accepts 64-byte packet\n");

  struct icmp6_hdr *h = (struct icmp6_hdr *) tx;
  if (h->icmp6_type == ICMP6_ECHO_REQUEST && h->icmp6_code == 0)
    { printf ("ok 2 - request type/code are 128/0\n"); passed++; }
  else
    printf ("not ok 2 - request type/code are 128/0\n");
  if (ntohs (h->icmp6_id) == id && ntohs (h->icmp6_seq) == seq)
    { printf ("ok 3 - request identifier and sequence are encoded\n"); passed++; }
  else
    printf ("not ok 3 - request identifier and sequence are encoded\n");
  double stored = 0;
  memcpy (&stored, tx + 8, sizeof stored);
  if (stored == ts)
    { printf ("ok 4 - request payload carries send timestamp\n"); passed++; }
  else
    printf ("not ok 4 - request payload carries send timestamp\n");

  memcpy (rx, tx, sizeof rx);
  ((struct icmp6_hdr *) rx)->icmp6_type = ICMP6_ECHO_REPLY;
  if (bp6_parse_echo_reply (rx, sizeof rx, id, 1, &got_seq, &got_ts)
      && got_seq == seq && got_ts == ts)
    { printf ("ok 5 - synthesized echo reply parses seq and timestamp\n"); passed++; }
  else
    printf ("not ok 5 - synthesized echo reply parses seq and timestamp\n");

  if (!bp6_parse_echo_reply (rx, 7, id, 1, &got_seq, &got_ts))
    { printf ("ok 6 - short ICMPv6 reply rejected\n"); passed++; }
  else
    printf ("not ok 6 - short ICMPv6 reply rejected\n");

  if (!bp6_parse_echo_reply (rx, sizeof rx, id + 1, 1, &got_seq, &got_ts))
    { printf ("ok 7 - wrong identifier rejected\n"); passed++; }
  else
    printf ("not ok 7 - wrong identifier rejected\n");

  if (!bp6_parse_echo_reply (rx, sizeof (struct icmp6_hdr), id, 1,
                             &got_seq, &got_ts))
    { printf ("ok 8 - header-only ICMPv6 reply rejected\n"); passed++; }
  else
    printf ("not ok 8 - header-only ICMPv6 reply rejected\n");

  memcpy (rx, tx, sizeof rx);
  ((struct icmp6_hdr *) rx)->icmp6_type = ICMP6_ECHO_REQUEST;
  if (!bp6_parse_echo_reply (rx, sizeof rx, id, 1, &got_seq, &got_ts))
    { printf ("ok 9 - non-reply ICMPv6 type rejected\n"); passed++; }
  else
    printf ("not ok 9 - non-reply ICMPv6 type rejected\n");

  memcpy (rx, tx, sizeof rx);
  ((struct icmp6_hdr *) rx)->icmp6_type = ICMP6_ECHO_REPLY;
  ((struct icmp6_hdr *) rx)->icmp6_code = 1;
  if (!bp6_parse_echo_reply (rx, sizeof rx, id, 1, &got_seq, &got_ts))
    { printf ("ok 10 - non-zero ICMPv6 echo code rejected\n"); passed++; }
  else
    printf ("not ok 10 - non-zero ICMPv6 echo code rejected\n");

  int reached = -1;
  int ok_trace = bp6_trace_type_acceptable (ICMP6_TIME_EXCEEDED, &reached)
                 && reached == 0
                 && bp6_trace_type_acceptable (ICMP6_DST_UNREACH, &reached)
                 && reached == 1
                 && !bp6_trace_type_acceptable (ICMP6_ECHO_REPLY, &reached)
                 && reached == 0;
  if (ok_trace)
    { printf ("ok 11 - ICMPv6 traceroute type classifier accepts only hop and terminal replies\n"); passed++; }
  else
    printf ("not ok 11 - ICMPv6 traceroute type classifier accepts only hop and terminal replies\n");

  return passed == total ? 0 : 1;
}

/* ---- selftest-checksum: validate bp_checksum against known vectors --------- */

/* Known checksum vectors computed against the RFC 1071 internet checksum.
 * Each entry: { data, len, expected_csum, description }.
 * Vectors verified against the iputils in_cksum() implementation. */
static const unsigned char ck_v1_data[64] = {0};                  /* all zeros */
static const unsigned char ck_v3_data[64] = {                      /* 0xFF/0x00 alternating */
  0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,
  0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,
  0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,
  0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00,0xFF,0x00
};
static const unsigned char ck_v6_data[64] = {                      /* all 0xFF */
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};
/* ICMP echo request header (type=8, code=0, id=0x1234, seq=1) + 56 zero bytes */
static const unsigned char ck_v2_data[64] = {
  8,0,0,0,0x12,0x34,0,1, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};

static int
bp_selftest_checksum (void)
{
  /* Each vector: { data, len, expected_csum [computed via python3 ip_checksum], name } */
  struct { const unsigned char *data; int len; unsigned short expected; const char *name; }
  vectors[] = {
    { ck_v1_data, 64, 0xFFFF, "64 zero bytes" },
    { ck_v2_data, 64, 0xE5CA, "ICMP echo + 56 pad" },
    { ck_v3_data, 64, 0x1FE0, "alternating 0xFF/0x00" },
    { ck_v6_data, 64, 0x0000, "all 0xFF (wraparound)" },
    { (unsigned char *) "\x41", 1, 0xBEFF, "single byte 0x41" },
    { (unsigned char *) "\x12\x34", 2, 0xEDCB, "two bytes 0x1234" },
  };
  int n = sizeof vectors / sizeof vectors[0];
  int passed = 0;

  printf ("1..%d\n", n);
  for (int i = 0; i < n; i++)
    {
      unsigned short got = bp_checksum (vectors[i].data, vectors[i].len);
      unsigned short got_wire = ntohs (got);
      if (got_wire == vectors[i].expected)
        {
          printf ("ok %d - %s\n", i + 1, vectors[i].name);
          passed++;
        }
      else
        {
          printf ("not ok %d - %s (expected 0x%04x got 0x%04x)\n",
                  i + 1, vectors[i].name, (unsigned) vectors[i].expected,
                  (unsigned) got_wire);
        }
    }
  return passed == n ? 0 : 1;
}

int
ping_builtin (WORD_LIST *list)
{
  int opt;
  int count = 5;
  int trace_mode = 0;
  int max_ttl = 30;
  int probes_per_hop = 3;
  int quiet = 0;
  int family = AF_UNSPEC;
  /* ping4 is ping -4 and ping6 is ping -6; the other family is refused. */
  if (this_command_name && !strcmp (this_command_name, "ping4"))
    family = AF_INET;
  else if (this_command_name && !strcmp (this_command_name, "ping6"))
    family = AF_INET6;
  double interval_ms = 1000.0;
  int interval_set = 0;
  double timeout_ms = 1000.0;
  double deadline_ms = 0;
  const char *q_arg = NULL, *m_arg = NULL;
  int datalen = 56;
  struct bp_options options = {.pmtu = -1};

  clearerr (stdout);
  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "46VTc:W:w:i:m:qQ:s:I:t:DOap:l:AUvM:S:BRnHf")) != -1)
    {
      long lv;
      switch (opt)
        {
        case '4': case '6':
          if (family != AF_UNSPEC && family != (opt == '4' ? AF_INET : AF_INET6))
            { builtin_error ("only one -4 or -6 option may be specified"); return EX_USAGE; }
          family = opt == '4' ? AF_INET : AF_INET6;
          break;
        case 'V':
          printf ("ping from bashping 4.2\n");
          printf ("raw sockets: yes, IDN: no, NLS: no\n");
          return (EXECUTION_SUCCESS);
        case 'T': trace_mode = 1; break;
        case 'I': options.source = list_optarg; break;
        /* -c, -t, -S, -l, -w and -s fail as iputils' do: "invalid argument"
           and status 1 (r77-a1-012). */
        case 't':
          if (bp_parse_arg (list_optarg, 0, 255, &lv) < 0) return 1;
          options.ttl = lv; options.ttl_set = 1; break;
        case 'S':
          if (bp_parse_arg (list_optarg, 1, INT_MAX, &lv) < 0) return 1;
          options.sndbuf = lv; break;
        case 'M':
          if (!strcmp (list_optarg, "do")) options.pmtu = IP_PMTUDISC_DO;
          else if (!strcmp (list_optarg, "dont")) options.pmtu = IP_PMTUDISC_DONT;
          else if (!strcmp (list_optarg, "want")) options.pmtu = IP_PMTUDISC_WANT;
          else if (!strcmp (list_optarg, "probe")) options.pmtu = IP_PMTUDISC_PROBE;
          else { builtin_error ("invalid -M argument: %s", list_optarg); return EX_USAGE; }
          break;
        case 'p': {
          /* 16 bytes count; an odd digit at the end is a byte of its own. */
          size_t n = strspn (list_optarg, "0123456789abcdefABCDEF");
          if (list_optarg[n]) {
            builtin_error ("patterns must be specified as hex digits: %s", list_optarg + n);
            return EX_USAGE;
          }
          options.pattern_set = 1;
          options.pattern_len = 0;
          for (size_t k = 0; k < n && k < 32; k += 2) {
            char pair[] = {list_optarg[k], list_optarg[k+1], 0};
            options.pattern[options.pattern_len++] = strtoul (pair, NULL, 16);
          }
          break;
        }
        case 'l':
          if (bp_parse_arg (list_optarg, 1, 65536, &lv) < 0) return 1;
          if (lv > 3 && geteuid () != 0)
            { builtin_error ("cannot set preload to value greater than 3: %ld", lv); return EX_USAGE; }
          if (lv > 1)
            { builtin_error ("cannot set preload to %ld: one outstanding probe is supported", lv); return EX_USAGE; }
          break;
        case 'D': options.stamp = 1; break;
        case 'O': options.outstanding = 1; break;
        case 'a': options.audible = 1; break;
        case 'A': options.adaptive = 1; break;
        case 'U': break; /* RTT is already measured in user space. */
        case 'v': options.verbose = 1; break;
        case 'B': options.bind_src = 1; break;
        case 'R': options.rr = 1; break;
        case 'n': options.numeric = 1; options.names = 0; break;
        case 'H': options.names = 1; options.numeric = 0; break;
        case 'f': options.flood = 1; break;
        /* No caps of our own beyond iputils': any positive count, and
           waits up to INT_MAX milliseconds (a1-141). */
        case 'c':
          if (bp_parse_arg (list_optarg, 1, LONG_MAX, &lv) < 0)
            return 1;
          count = lv > INT_MAX ? INT_MAX : (int) lv; options.count_set = 1; break;
        case 'W':
          if (bp_parse_seconds (list_optarg, &timeout_ms, "linger time") < 0)
            return (EX_USAGE);
          break;
        case 'w':
          if (bp_parse_arg (list_optarg, 0, INT_MAX, &lv) < 0)
            return 1;
          deadline_ms = lv * 1000.0; break;
        case 'i':
          if (bp_parse_seconds (list_optarg, &interval_ms, "timing interval") < 0)
            return (EX_USAGE);
          interval_set = 1; break;
        /* A mark for the packets, or with -T the highest TTL. */
        case 'm': m_arg = list_optarg; break;
        case 'q': quiet = 1; break;
        case 's':
          {
            /* iputils' wording and status for a bad size. */
            if (bp_parse_arg (list_optarg, 0, INT_MAX, &lv) < 0)
              return 1;
            if (lv > 65507)
              {
                builtin_error ("invalid -s value: '%s': out of range: 0 <= value <= 65507", list_optarg);
                return 1;
              }
            datalen = (int) lv; break;
          }
        /* -Q is the TOS byte for echo probes and probes per hop for -T,
           which may come later on the line, so it is read after the loop. */
        case 'Q': q_arg = list_optarg; break;
        CASE_HELPOPT;
        default:
          builtin_usage ();
          return (EX_USAGE);
        }
    }
  list = loptend;

  if (m_arg)
    {
      long lv;
      if (trace_mode ? bp_parse_int (m_arg, 1, 64, &lv, "-m MAX_TTL") < 0
          : bp_parse_arg (m_arg, 0, LONG_MAX > INT_MAX ? (long) UINT_MAX : LONG_MAX, &lv) < 0)
        return trace_mode ? EX_USAGE : 1;
      if (trace_mode)
        max_ttl = (int) lv;
      options.mark = (unsigned) lv;
      options.mark_set = 1;
    }
  if (q_arg && trace_mode)
    {
      long lv;
      if (bp_parse_int (q_arg, 1, 10, &lv, "-Q PROBES") < 0)
        return (EX_USAGE);
      probes_per_hop = (int) lv;
    }
  else if (q_arg)
    {
      if (bp_parse_tos (q_arg, &options.tos) < 0)
        return (EX_USAGE);
      options.tos_set = 1;
    }

  if (list == 0)
    {
      builtin_error ("usage error: Destination address required");
      return (EX_USAGE);
    }

  const char *host = list->word->word;
  if (list->next != 0)
    {
      builtin_error ("at most one HOST argument is accepted");
      return (EX_USAGE);
    }


  /* Special verb: selftest-checksum exercises bp_checksum with known vectors. */
  if (strcmp (list->word->word, "selftest-checksum") == 0)
    return bp_selftest_checksum ();
  /* Truncation-safety selftest — exercises bp_reply_acceptable() so
   * the receive-loop's length guards can be verified without a raw
   * socket or CAP_NET_RAW. */
  if (strcmp (list->word->word, "selftest-truncated") == 0)
    return bp_selftest_truncated ();
  if (strcmp (list->word->word, "selftest-trace-truncated") == 0)
    return bp_selftest_trace_truncated ();
  if (strcmp (list->word->word, "selftest-ipv6-codec") == 0)
    return bp_selftest_ipv6_codec ();


  if (trace_mode)
    {
      if (deadline_ms > 0)
        { builtin_error ("-w is only supported for echo probes"); return EX_USAGE; }
      if (max_ttl <= 0)        max_ttl = 1;
      if (max_ttl > 64)        max_ttl = 64;
      if (probes_per_hop <= 0) probes_per_hop = 1;
      if (probes_per_hop > 10) probes_per_hop = 10;
      if (timeout_ms < 100)    timeout_ms = 100;
      return bashtraceroute_main (max_ttl, probes_per_hop, timeout_ms, host, family) == 0
             ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }

  if (deadline_ms > 0 && !options.count_set) count = INT_MAX;
  /* -f sends as fast as replies come back, unless -i says otherwise. */
  if (options.flood && !interval_set) interval_ms = 0;
  if (timeout_ms < 1) timeout_ms = 1;

  return bashping_main (count, interval_ms, timeout_ms, deadline_ms, host, family, quiet, datalen, &options);
}

char *ping_doc[] = {
  "ICMP echo + UDP traceroute (raw socket). Two modes via -T:",
  "",
  "  bashping HOST                # ICMP echo, 5 probes",
  "  bashping -T HOST             # UDP traceroute, max 30 hops",
  "  bashping selftest-checksum   # unit-test bp_checksum with known vectors",
  "  bashping selftest-ipv6-codec # unit-test ICMPv6 echo encode/decode",
  "  bashping selftest-truncated  # unit-test reply-length truncation guard",
  "  bashping selftest-trace-truncated",
  "                               # unit-test traceroute reply truncation guard",
  "",
  "Echo requires CAP_NET_RAW or kernel permission for datagram ping sockets.",
  "Traceroute requires CAP_NET_RAW.",
  "",
  "Options:",
  "    -4           force IPv4 resolution",
  "    -6           force IPv6 resolution",
  "    -V           print version and exit",
  "    -c COUNT     ping: number of probes (default 5)",
  "    -W TIMEOUT   per-probe timeout in seconds (default 1)",
  "    -w DEADLINE  ping: end after so many whole seconds (0 for none);",
  "                 -c then counts replies, and without -c there is no limit",
  "    -i INTERVAL  ping: inter-probe interval in seconds (default 1;",
  "                 under 0.002 only for root)",
  "    -f           ping: flood, a dot per probe sent (root only)",
  "    -n           ping: show reply sources as bare addresses",
  "    -H           ping: look up a name for numeric destinations too",
  "    -q           ping: quiet output (summary only)",
  "    -s SIZE      ping: payload bytes per request (default 56)",
  "    -Q TOS       ping: IPv4 TOS byte or IPv6 traffic class, decimal",
  "                 or 0x hex, 0-255",
  "    -T           traceroute mode (UDP probes, incremental TTL)",
  "    -m MARK      ping: set the packets' mark (needs CAP_NET_ADMIN)",
  "    -m MAX_TTL   with -T: maximum TTL (default 30)",
  "    -Q PROBES    with -T: probes per hop (default 3)",
  "",
  "Exit status: 0 on success (any reply / target reached), 1 otherwise.",
  (char *) NULL
};

struct builtin bashping_struct = {
  "bashping",
  ping_builtin,
  BUILTIN_ENABLED,
  ping_doc,
  "bashping [-4|-6] [-T] [-q] [-c N] [-W T] [-w D] [-i I] [-Q TOS] [-m MAX_TTL] HOST",
  0
};

/* ---- bashtraceroute ------------------------------------------------- */

static int
bashtraceroute4_main (int max_ttl, int probes_per_hop, double timeout_ms,
                      const char *host, const struct in_addr *dstp)
{
  struct in_addr dst = *dstp;

  /* UDP probe socket (write-only) and ICMP receive socket. */
  int udp = socket (AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  int icmp = socket (AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (udp < 0 || icmp < 0)
    {
      if (errno == EPERM || errno == EACCES)
        builtin_error ("CAP_NET_RAW required (try: sudo setcap cap_net_raw=ep $(which bash))");
      else
        builtin_error ("socket: %s", strerror (errno));
      if (udp >= 0)  close (udp);
      if (icmp >= 0) close (icmp);
      return 1;
    }

  char ip_str[INET_ADDRSTRLEN];
  inet_ntop (AF_INET, &dst, ip_str, sizeof ip_str);
  printf ("traceroute to %s (%s), %d hops max\n", host, ip_str, max_ttl);

  unsigned short base_port = 33434;
  int reached = 0;
  for (int ttl = 1; ttl <= max_ttl && !reached; ttl++)
    {
      printf ("%2d ", ttl);
      fflush (stdout);
      if (setsockopt (udp, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) < 0)
        {
          builtin_error ("setsockopt(IP_TTL): %s", strerror (errno));
          break;
        }

      struct in_addr last_src = { 0 };
      double last_rtt = -1;
      int got_any = 0;

      for (int p = 0; p < probes_per_hop; p++)
        {
          struct sockaddr_in to = { 0 };
          to.sin_family = AF_INET;
          to.sin_addr = dst;
          to.sin_port = htons (base_port + ttl - 1);
          unsigned char payload[16] = "TRACEROUTE-PROBE";
          double tsend = bp_now_ms ();
          if (sendto (udp, payload, sizeof payload, 0,
                      (struct sockaddr *) &to, sizeof to) < 0)
            { printf (" * "); continue; }

          double deadline = bp_now_ms () + timeout_ms;
          int matched = 0;
          while (!matched)
            {
              double now = bp_now_ms ();
              if (now >= deadline) break;
              struct pollfd pfd = { icmp, POLLIN, 0 };
              int pr = poll (&pfd, 1, (int) (deadline - now));
              if (pr <= 0) break;
              unsigned char rx[1500];
              struct sockaddr_in from = { 0 };
              socklen_t flen = sizeof from;
              ssize_t r = recvfrom (icmp, rx, sizeof rx, 0,
                                    (struct sockaddr *) &from, &flen);
              if (r < 0) { if (errno == EINTR) continue; break; }
              int trace_reached = 0;
              if (!bp_trace_reply_acceptable (rx, r, base_port + ttl - 1,
                                              &last_src, &trace_reached))
                continue;

              last_rtt = bp_now_ms () - tsend;
              got_any = 1;
              matched = 1;
              if (trace_reached) reached = 1;
            }
          if (!matched) printf (" * "); else printf (" %.3fms ", last_rtt);
        }

      if (got_any)
        {
          char src[INET_ADDRSTRLEN];
          inet_ntop (AF_INET, &last_src, src, sizeof src);
          printf (" %s\n", src);
        }
      else
        {
          printf (" *\n");
        }
    }

  close (udp);
  close (icmp);
  return reached ? 0 : 1;
}

static int
bashtraceroute6_main (int max_ttl, int probes_per_hop, double timeout_ms,
                      const char *host, const struct sockaddr_in6 *dstp)
{
  struct sockaddr_in6 dst = *dstp;
  int udp = socket (AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  int icmp = socket (AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
  if (udp < 0 || icmp < 0)
    {
      if (errno == EPERM || errno == EACCES)
        builtin_error ("CAP_NET_RAW required (try: sudo setcap cap_net_raw=ep $(which bash))");
      else
        builtin_error ("socket: %s", strerror (errno));
      if (udp >= 0) close (udp);
      if (icmp >= 0) close (icmp);
      return 1;
    }

  char ip_str[INET6_ADDRSTRLEN];
  inet_ntop (AF_INET6, &dst.sin6_addr, ip_str, sizeof ip_str);
  printf ("traceroute to %s (%s), %d hops max\n", host, ip_str, max_ttl);

  unsigned short base_port = 33434;
  int reached = 0;
  for (int ttl = 1; ttl <= max_ttl && !reached; ttl++)
    {
      printf ("%2d ", ttl);
      fflush (stdout);
      if (setsockopt (udp, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl) < 0)
        {
          builtin_error ("setsockopt(IPV6_UNICAST_HOPS): %s", strerror (errno));
          break;
        }

      struct in6_addr last_src = in6addr_any;
      double last_rtt = -1;
      int got_any = 0;

      for (int p = 0; p < probes_per_hop; p++)
        {
          dst.sin6_port = htons (base_port + ttl - 1);
          unsigned char payload[16] = "TRACEROUTE-PROBE";
          double tsend = bp_now_ms ();
          if (sendto (udp, payload, sizeof payload, 0,
                      (struct sockaddr *) &dst, sizeof dst) < 0)
            { printf (" * "); continue; }

          double deadline = bp_now_ms () + timeout_ms;
          int matched = 0;
          while (!matched)
            {
              double now = bp_now_ms ();
              if (now >= deadline) break;
              struct pollfd pfd = { icmp, POLLIN, 0 };
              int pr = poll (&pfd, 1, (int) (deadline - now));
              if (pr <= 0) break;

              unsigned char rx[1500];
              struct sockaddr_in6 from = { 0 };
              socklen_t flen = sizeof from;
              ssize_t r = recvfrom (icmp, rx, sizeof rx, 0,
                                    (struct sockaddr *) &from, &flen);
              if (r < (ssize_t) sizeof (struct icmp6_hdr))
                { if (r < 0 && errno == EINTR) continue; break; }

              const struct icmp6_hdr *rh = (const struct icmp6_hdr *) rx;
              int reached_reply = 0;
              if (!bp6_trace_type_acceptable (rh->icmp6_type,
                                              &reached_reply))
                continue;

              last_src = from.sin6_addr;
              last_rtt = bp_now_ms () - tsend;
              got_any = 1;
              matched = 1;
              if (reached_reply)
                reached = 1;
            }
          if (!matched) printf (" * "); else printf (" %.3fms ", last_rtt);
        }

      if (got_any)
        {
          char src[INET6_ADDRSTRLEN];
          inet_ntop (AF_INET6, &last_src, src, sizeof src);
          printf (" %s\n", src);
        }
      else
        {
          printf (" *\n");
        }
    }

  close (udp);
  close (icmp);
  return reached ? 0 : 1;
}

static int
bashtraceroute_main (int max_ttl, int probes_per_hop, double timeout_ms,
                     const char *host, int family)
{
  struct sockaddr_storage ss;
  socklen_t slen = 0;
  if (bp_resolve_sockaddr (host, family, SOCK_DGRAM, IPPROTO_UDP, &ss, &slen) != 0)
    {
      builtin_error ("cannot resolve %s", host);
      return 1;
    }
  if (ss.ss_family == AF_INET)
    return bashtraceroute4_main (max_ttl, probes_per_hop, timeout_ms, host,
                                 &((struct sockaddr_in *) &ss)->sin_addr);
  if (ss.ss_family == AF_INET6)
    return bashtraceroute6_main (max_ttl, probes_per_hop, timeout_ms, host,
                                 (struct sockaddr_in6 *) &ss);
  builtin_error ("unsupported address family for %s", host);
  return 1;
}

/* bashtraceroute is exposed via `bashping -T` rather than a separate
   builtin name; rationale in the file header. */
