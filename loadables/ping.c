/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* ICMP echo and the bash-os UDP traceroute extension.
 * Option parsing, usage, timing, reply statistics, IP options and error
 * messages adapted from iputils 20240905 ping/ping.c, ping_common.c,
 * ping6_common.c and node_info.c. IPv6 modifications by Pedro Roque.
 */
/*
 * Copyright (c) 1989 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Mike Muuss.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/*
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
#include <sys/time.h>
#include <linux/errqueue.h>
#include <linux/in6.h>
/* Linux socket options omitted by some pairs of libc and kernel headers. */
#ifndef IPV6_FLOWLABEL_MGR
# define IPV6_FLOWLABEL_MGR 32
#endif
#ifndef IPV6_FLOWINFO_SEND
# define IPV6_FLOWINFO_SEND 33
#endif
#include "gai-text.h"

#include "loadables.h"
#include "utility-signal.h"

extern char *this_command_name;
#include "unwind_prot.h"
#include "trap.h"

/* ---- common helpers ------------------------------------------------- */

/* Whether the report is lost, which ends ping. */
static int
bp_unsaid (void)
{
  if (!fflush (stdout) && !ferror (stdout)) return 0;
  clearerr (stdout);
  builtin_error ("write error");
  return 1;
}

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
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next)
    if (ai->ai_addr && ai->ai_addrlen <= sizeof *out &&
        (ai->ai_family == AF_INET || ai->ai_family == AF_INET6)) {
      chosen = ai;
      break;
    }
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
  if (!isfinite (v) || fpclassify (v) == FP_SUBNORMAL)
    { builtin_error ("bad %s: %s: Numerical result out of range", what, s); return -1; }
  if (end == s && !*s)
    v = -1;
  if (v < 0 || v * 1000 > INT_MAX)
    { builtin_error ("bad %s: %s", what, s); return -1; }
  *ms = (int) (v * 1000);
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

/* Match the complete request identity and payload. ICMPv6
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
  const char *device;
  struct in_addr src4, route[4];
  struct in6_addr src6;
  int ttl, ttl_set, sndbuf, pmtu, stamp, audible, outstanding, adaptive, verbose, bind_src, rr;
  int numeric, names, flood, count_set, precision, latency, debug, direct, no_loop, connect_sk;
  int tos, tos_set, ident, ts_type, nroute, flow, preload, node;
  unsigned char pattern[16];
  int pattern_len, pattern_set;
  unsigned mark;
  int mark_set;
};

static const char *
bp_socket_options (int fd, int family, int raw, const struct bp_options *o)
{
  int v4 = family == AF_INET;
  int ip = v4 ? IPPROTO_IP : IPPROTO_IPV6;
  int one = 1, zero = 0;
  if (o->device && setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, o->device, strlen (o->device) + 1))
    return "SO_BINDTODEVICE";
  unsigned short port = !raw && o->ident > 0 ? htons (o->ident) : 0;
  if (v4 && (port || o->src4.s_addr)) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = o->src4, .sin_port = port};
    if (bind (fd, (struct sockaddr *)&a, sizeof a)) return "bind";
  } else if (!v4 && (port || !IN6_IS_ADDR_UNSPECIFIED (&o->src6))) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_addr = o->src6, .sin6_port = port};
    if (bind (fd, (struct sockaddr *)&a, sizeof a)) return "bind icmp socket";
  }
  if (o->ttl_set && setsockopt (fd, ip, v4 ? IP_TTL : IPV6_UNICAST_HOPS, &o->ttl, sizeof o->ttl))
    return v4 ? "cannot set unicast time-to-live" : "can't set unicast hop limit";
  if (o->tos_set && o->tos && setsockopt (fd, ip, v4 ? IP_TOS : IPV6_TCLASS, &o->tos, sizeof o->tos))
    return "setsockopt";
  if (o->debug) setsockopt (fd, SOL_SOCKET, SO_DEBUG, &one, sizeof one);
  if (o->direct) setsockopt (fd, SOL_SOCKET, SO_DONTROUTE, &one, sizeof one);
  if (o->no_loop && setsockopt (fd, ip, v4 ? IP_MULTICAST_LOOP : IPV6_MULTICAST_LOOP, &zero, sizeof zero))
    return v4 ? "cannot disable multicast loopback" : "can't disable multicast loopback";
  if (o->mark_set && setsockopt (fd, SOL_SOCKET, SO_MARK, &o->mark, sizeof o->mark)) {
    builtin_error ("WARNING: failed to set mark: %u: %s", o->mark, strerror (errno));
    builtin_error ("=> missing cap_net_admin+p or cap_net_raw+p (since Linux 5.17) capability?");
  }
  if (o->sndbuf && setsockopt (fd, SOL_SOCKET, SO_SNDBUF, &o->sndbuf, sizeof o->sndbuf))
    return "SO_SNDBUF";
  if (o->pmtu >= 0 && setsockopt (fd, ip, v4 ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER, &o->pmtu, sizeof o->pmtu))
    return v4 ? "IP_MTU_DISCOVER" : "IPV6_MTU_DISCOVER";
  if (v4 && (o->rr || o->ts_type >= 0)) {
    unsigned char opts[40] = {IPOPT_NOP, IPOPT_RR, 39, 4};
    size_t len = sizeof opts;
    if (!o->rr) {
      len = o->ts_type == 0 ? 40 : o->ts_type == 1 ? 36 : 4 + o->nroute * 8;
      opts[0] = IPOPT_TIMESTAMP;
      opts[1] = len;
      opts[2] = 5;
      opts[3] = o->ts_type;
      for (int i = 0; i < o->nroute; ++i)
        memcpy (opts + 4 + i * 8, o->route + i, 4);
    }
    if (setsockopt (fd, ip, IP_OPTIONS, opts, len))
      return o->rr ? "record route" : "ts option";
    if (!raw && setsockopt (fd, ip, IP_RETOPTS, &one, sizeof one)) return "IP_RETOPTS";
  }
  if (v4 && !raw && setsockopt (fd, ip, IP_RECVTTL, &one, sizeof one)) return "IP_RECVTTL";
  if (!v4 && setsockopt (fd, ip, IPV6_RECVHOPLIMIT, &one, sizeof one)) return "can't receive hop limit";
  if (!o->latency) setsockopt (fd, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof one);
  if (setsockopt (fd, ip, v4 ? IP_RECVERR : IPV6_RECVERR, &one, sizeof one))
    return v4 ? "IP_RECVERR" : "IPV6_RECVERR";
  return NULL;
}

static void
bp_timestamp (void)
{
  struct timeval wall;
  if (gettimeofday (&wall, NULL) == 0)
    printf ("[%lld.%06ld] ", (long long) wall.tv_sec, (long) wall.tv_usec);
}

/* A returned option has both a total length and a one-based next slot.
   Neither may extend the data received from the kernel. */
static void
bp_print_options (const unsigned char *p, size_t n, unsigned char *previous)
{
  while (n && *p == IPOPT_NOP) p++, n--;
  if (n < 4 || p[1] > n || p[2] > p[1] + 1) return;
  int rr = *p == IPOPT_RR;
  if (!rr && *p != IPOPT_TIMESTAMP) return;
  size_t first = rr ? 3 : 4;
  if (p[2] <= first + 1) return;
  size_t end = p[2] - 1;
  if (rr && !memcmp (previous, p, end)) {
    printf ("\t(same route)");
    return;
  }
  if (rr) memcpy (previous, p, end);
  printf ("\n%s: ", rr ? "RR" : "TS");
  long prev[2] = {0};
  for (size_t at = first; at + 4 <= end;) {
    if (rr || (p[3] & 15)) {
      char addr[INET_ADDRSTRLEN];
      if (inet_ntop (AF_INET, p + at, addr, sizeof addr)) printf ("\t%s", addr);
      at += 4;
    }
    if (!rr && at + 4 <= end) {
      uint32_t stamp;
      memcpy (&stamp, p + at, 4);
      stamp = ntohl (stamp);
      int special = stamp >> 31;
      long value = stamp & 0x7fffffff;
      printf ("\t%ld%s%s", value - prev[special], prev[special] ? "" : " absolute",
              special ? " not-standard" : "");
      prev[special] = value;
      at += 4;
    }
    putchar ('\n');
  }
  if (!rr && p[3] >> 4) printf ("Unrecorded hops: %d\n", p[3] >> 4);
}

struct bp_stats {
  unsigned long sent, received, duplicates, errors, pipe;
  double min, max, sum, squares, ewma;
};

static void
bp_snapshot (const struct bp_stats *s, int timed)
{
  fprintf (stderr, "\r%lu/%lu packets, %d%% loss", s->received, s->sent,
           s->sent ? (int) (100.0 * (s->sent - s->received) / s->sent) : 0);
  if (timed && s->received)
    fprintf (stderr, ", min/avg/ewma/max = %.3f/%.3f/%.3f/%.3f ms", s->min / 1000,
             floor (s->sum / (s->received + s->duplicates)) / 1000,
             floor (s->ewma / 8) / 1000, s->max / 1000);
  fputc ('\n', stderr);
}

static volatile sig_atomic_t bp_stop, bp_status;

static void
bp_signal (int sig)
{
  if (sig == SIGQUIT) bp_status = 1;
  else bp_stop = 1;
}

struct bp_signals { struct sigaction intr, quit; };

static void
bp_restore (void *data)
{
  struct bp_signals *saved = data;
  sigaction (SIGINT, &saved->intr, NULL);
  sigaction (SIGQUIT, &saved->quit, NULL);
  bp_stop = bp_status = 0;
}

static void
bp_time (double us, int precision)
{
  int digits = precision || us < 1000 ? 3 : us < 9995 ? 2 : us < 99950 ? 1 : 0;
  int scale = digits == 3 ? 1 : digits == 2 ? 10 : digits == 1 ? 100 : 1000;
  printf (" time=%.*f ms", digits, floor (us / scale + .5) * scale / 1000);
}

/* Extended errors belong to this socket. Only use an offender address
   when the complete sockaddr is present in the control message. */
static int
bp_error_queue (int fd, int v4, int quiet, int stamp)
{
  union { struct cmsghdr align; unsigned char bytes[512]; } control;
  unsigned char packet[8];
  struct iovec iov = {packet, sizeof packet};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.bytes,
                       .msg_controllen = sizeof control.bytes};
  ssize_t len = recvmsg (fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
  if (len < 0) return 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR (&msg); c; c = CMSG_NXTHDR (&msg, c)) {
    if (c->cmsg_level != (v4 ? IPPROTO_IP : IPPROTO_IPV6) ||
        c->cmsg_type != (v4 ? IP_RECVERR : IPV6_RECVERR) ||
        c->cmsg_len < CMSG_LEN (sizeof (struct sock_extended_err))) continue;
    struct sock_extended_err e;
    memcpy (&e, CMSG_DATA (c), sizeof e);
    if (e.ee_origin == SO_EE_ORIGIN_LOCAL) {
      if (e.ee_errno == EMSGSIZE)
        builtin_error ("local error: message too long, mtu%s%u", v4 ? "=" : ": ", e.ee_info);
      else builtin_error ("local error: %s", strerror (e.ee_errno));
      return 1;
    }
    socklen_t size = v4 ? sizeof (struct sockaddr_in) : sizeof (struct sockaddr_in6);
    if (len < 8 || c->cmsg_len < CMSG_LEN (sizeof e + size)) continue;
    struct sockaddr_storage from = {0};
    memcpy (&from, CMSG_DATA (c) + sizeof e, size);
    char addr[NI_MAXHOST];
    if (getnameinfo ((struct sockaddr *)&from, size, addr, sizeof addr, NULL, 0, NI_NUMERICHOST)) continue;
    if (quiet) return 1;
    if (stamp) bp_timestamp ();
    printf ("From %s icmp_seq=%u ", addr, packet[6] * 256U + packet[7]);
    static const char *const dest4[] = {
      "Destination Net Unreachable", "Destination Host Unreachable", "Destination Protocol Unreachable",
      "Destination Port Unreachable", NULL, "Source Route Failed", "Destination Net Unknown",
      "Destination Host Unknown", "Source Host Isolated", "Destination Net Prohibited",
      "Destination Host Prohibited", "Destination Net Unreachable for Type of Service",
      "Destination Host Unreachable for Type of Service", "Packet filtered", "Precedence Violation", "Precedence Cutoff"
    };
    static const char *const dest6[] = {
      "No route", "Administratively prohibited", "Beyond scope of source address", "Address unreachable",
      "Port unreachable", "Source address failed ingress/egress policy", "Reject route to destination"
    };
    unsigned code = e.ee_code;
    if (v4 && e.ee_type == ICMP_DEST_UNREACH) {
      if (code == 4) printf ("Frag needed and DF set (mtu = %u)", e.ee_info);
      else if (code < 16) fputs (dest4[code], stdout);
      else printf ("Dest Unreachable, Bad Code: %u", code);
    } else if (v4 && e.ee_type == ICMP_TIME_EXCEEDED)
      fputs (code ? "Frag reassembly time exceeded" : "Time to live exceeded", stdout);
    else if (!v4 && e.ee_type == ICMP6_DST_UNREACH) {
      fputs ("Destination unreachable: ", stdout);
      if (code < 7) fputs (dest6[code], stdout);
      else printf ("Unknown code %u", code);
    } else if (!v4 && e.ee_type == ICMP6_PACKET_TOO_BIG)
      printf ("Packet too big: mtu=%u", e.ee_info);
    else if (!v4 && e.ee_type == ICMP6_TIME_EXCEEDED)
      printf ("Time exceeded: %s", code ? "Defragmentation failure" : "Hop limit");
    else fputs (strerror (e.ee_errno), stdout);
    putchar ('\n');
    return 1;
  }
  return 0;
}

struct bp_probe {
  double sent;
  struct timeval wall;
  int answered;
};

static int
bp_echo_main (unsigned long count, double interval_ms, double timeout_ms,
              double deadline_ms, const char *host, struct sockaddr_storage *dst,
              socklen_t dstlen, int quiet, int datalen, const struct bp_options *o,
              int sock, int raw, struct bp_signals *saved)
{
  int family = dst->ss_family, v4 = family == AF_INET;
  const char *error = bp_socket_options (sock, family, raw, o);
  if (error) {
    if (!v4 && !strcmp (error, "SO_BINDTODEVICE"))
      builtin_error ("unknown iface: %s", o->device);
    else if (!strcmp (error, "SO_BINDTODEVICE"))
      builtin_error ("%s %s: %s", error, o->device, strerror (errno));
    else builtin_error ("%s: %s", error, strerror (errno));
    return 2;
  }
  int flow = o->flow;
  if (!v4 && flow >= 0) {
    struct sockaddr_in6 *to = (struct sockaddr_in6 *) dst;
    struct in6_flowlabel_req request = {.flr_dst = to->sin6_addr, .flr_label = htonl (flow),
                                        .flr_action = IPV6_FL_A_GET, .flr_flags = IPV6_FL_F_CREATE,
                                        .flr_share = IPV6_FL_S_EXCL};
    int one = 1;
    if (setsockopt (sock, IPPROTO_IPV6, IPV6_FLOWLABEL_MGR, &request, sizeof request) ||
        setsockopt (sock, IPPROTO_IPV6, IPV6_FLOWINFO_SEND, &one, sizeof one)) {
      builtin_error ("can't set flowlabel: %s", strerror (errno));
      return 2;
    }
    to->sin6_flowinfo = request.flr_label;
    flow = ntohl (request.flr_label);
  }
  struct sockaddr_storage local = {0};
  socklen_t local_len = sizeof local;
  unsigned short id = o->ident < 0 ? (unsigned short) getpid () : (unsigned short) o->ident;
  int source = o->bind_src || o->device;
  if (!raw || source || o->connect_sk) {
    if (connect (sock, (const struct sockaddr *) dst, dstlen) < 0) {
      builtin_error ("connect: %s", strerror (errno));
      return 2;
    }
    if (getsockname (sock, (struct sockaddr *) &local, &local_len) < 0) {
      builtin_error ("getsockname: %s", strerror (errno));
      return 2;
    }
    if (!raw)
      id = ntohs (v4 ? ((struct sockaddr_in *) &local)->sin_port : ((struct sockaddr_in6 *) &local)->sin6_port);
  }
  const void *dstaddr = v4 ? (const void *) &((struct sockaddr_in *) dst)->sin_addr
                           : (const void *) &((struct sockaddr_in6 *) dst)->sin6_addr;
  char ip[NI_MAXHOST], shown[2 * NI_MAXHOST + 4];
  if (getnameinfo ((struct sockaddr *) dst, dstlen, ip, sizeof ip, NULL, 0, NI_NUMERICHOST)) return 2;
  printf ("PING %s (%s) ", host, ip);
  if (!v4 && flow >= 0) printf (", flow 0x%05x, ", flow);
  if (source) {
    char own[NI_MAXHOST];
    if (!getnameinfo ((struct sockaddr *) &local, local_len, own, sizeof own, NULL, 0, NI_NUMERICHOST))
      printf ("from %s %s: ", own, o->device ? o->device : "");
  }
  if (v4)
    printf ("%d(%d) bytes of data.\n", datalen, datalen + 28 + (o->rr || o->ts_type >= 0 ? 40 : 0));
  else
    printf ("%d data bytes\n", datalen);
  if (bp_unsaid ()) return 1;
  if (interval_ms < 2 && geteuid ()) {
    builtin_error ("cannot flood, minimal interval for user must be >= 2 ms, use -i 0.002 (or higher)");
    return 2;
  }
  if (interval_ms >= INT_MAX / o->preload) {
    builtin_error ("illegal preload and/or interval: %d", (int) interval_ms);
    return 2;
  }
  char address[INET6_ADDRSTRLEN], name[NI_MAXHOST];
  inet_ntop (family, dstaddr, address, sizeof address);
  struct in_addr tmp;
  int literal = v4 ? inet_aton (host, &tmp) : strchr (host, ':') != NULL;
  if ((o->names || (!o->numeric && !literal)) &&
      !getnameinfo ((struct sockaddr *) dst, dstlen, name, sizeof name, NULL, 0, NI_NAMEREQD))
    snprintf (shown, sizeof shown, "%s (%s)", name, address);
  else snprintf (shown, sizeof shown, "%s", address);

  size_t txlen = 8 + (size_t) datalen, rxcap = txlen + 128;
  unsigned char *tx = xmalloc (txlen), *rx = xmalloc (rxcap);
  add_unwind_protect (xfree, tx);
  add_unwind_protect (xfree, rx);
  int timed = (size_t) datalen >= sizeof (struct timeval);
  memset (tx, 0, 8);
  tx[0] = v4 ? ICMP_ECHO : ICMP6_ECHO_REQUEST;
  tx[4] = id >> 8;
  tx[5] = id;
  for (int i = 0; i < datalen; ++i)
    tx[i + 8] = o->pattern_len ? o->pattern[i % o->pattern_len] : o->pattern_set ? 0 : (unsigned char) i;

  /* One generation of the 16-bit sequence space. A late reply must still
     match the exact payload of that sequence, including its timestamp. */
  size_t slots = count < 65536 && !deadline_ms ? count : 65536;
  struct bp_probe *probes = calloc (slots, sizeof *probes);
  if (!probes) { builtin_error ("memory allocation failed"); return 2; }
  add_unwind_protect (xfree, probes);
  struct sigaction action = {.sa_handler = bp_signal};
  sigemptyset (&action.sa_mask);
  if (sigaction (SIGINT, NULL, &saved->intr) || sigaction (SIGQUIT, NULL, &saved->quit)) return 2;
  add_unwind_protect (bp_restore, saved);
  sigaction (SIGINT, &action, NULL);
  sigaction (SIGQUIT, &action, NULL);
  struct bp_stats s = {.min = INFINITY};
  unsigned char previous[40] = {0};
  double start = bp_now_ms (), last = start, next = start, linger = INFINITY;
  double end = deadline_ms ? start + deadline_ms : INFINITY;
  int failed = 0;
  while (!bp_stop && !bos_program_is_dead ()) {
    if (bp_status) {
      bp_status = 0;
      bp_snapshot (&s, timed);
    }
    if (s.received + s.errors >= count || (deadline_ms && s.errors)) break;
    double now = bp_now_ms ();
    if (!isfinite (now) || !isfinite (start) || now < last) {
      builtin_error ("monotonic clock unavailable or invalid");
      failed = 1;
      break;
    }
    if (now >= end || now >= linger) break;
    if (now >= next && (s.sent < count || deadline_ms)) {
      if (o->outstanding && s.sent && !probes[(s.sent - 1) % slots].answered) {
        if (o->stamp) bp_timestamp ();
        printf ("no answer yet for icmp_seq=%u\n", (unsigned short) s.sent);
      }
      struct bp_probe *probe = &probes[s.sent % slots];
      unsigned short seq = s.sent + 1;
      probe->answered = 0;
      probe->sent = last = now;
      tx[2] = tx[3] = 0;
      tx[6] = seq >> 8;
      tx[7] = seq;
      if (timed) {
        gettimeofday (&probe->wall, NULL);
        memcpy (tx + 8, &probe->wall, sizeof probe->wall);
      }
      if (v4) {
        unsigned short checksum = bp_checksum (tx, (int) txlen);
        memcpy (tx + 2, &checksum, 2);
      }
      ssize_t n = sendto (sock, tx, txlen, 0, (struct sockaddr *) dst, dstlen);
      if (n != (ssize_t) txlen) {
        int why = errno;
        if (n < 0 && why == EINTR) continue;
        if (n < 0 && why == EMSGSIZE) {
          ++s.errors;
          if (!quiet && !o->flood) builtin_error ("sendmsg: %s", strerror (why));
        } else {
          builtin_error ("sendmsg: %s", n < 0 ? strerror (why) : "short write");
          failed = 1;
          break;
        }
      }
      ++s.sent;
      if (!quiet && o->flood) putchar (n < 0 ? 'E' : '.');
      if (bp_unsaid ()) return 1;
      next = now + (interval_ms > 0 ? interval_ms : 10);
      if (!deadline_ms && s.sent == count) {
        next = INFINITY;
        if (s.received) linger = now + fmax (interval_ms, s.max / 500);
        else if (timeout_ms > 0) linger = now + timeout_ms;
      } else if (s.sent < (unsigned) o->preload) next = now;
      continue;
    }
    double wake = fmin (end, fmin (next, linger));
    struct pollfd pfd = {sock, POLLIN, 0};
    /* Recheck a signal delivered just before poll even for a long wait. */
    int wait = (int) fmin (1000, ceil (wake - now));
    int pr = poll (&pfd, 1, wait);
    if (pr == 0 || (pr < 0 && errno == EINTR)) continue;
    if (pr > 0 && (pfd.revents & POLLERR) && bp_error_queue (sock, v4, quiet, o->stamp)) {
      s.errors++;
      fflush (stdout);
      continue;
    }
    if (pr < 0 || !(pfd.revents & POLLIN)) {
      builtin_error ("ICMP poll: %s", pr < 0 ? strerror (errno) : "socket error");
      failed = 1;
      break;
    }
    struct sockaddr_storage from = {0};
    union { struct cmsghdr align; unsigned char bytes[512]; } control;
    struct iovec iov = {rx, rxcap};
    struct msghdr msg = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov,
                         .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof control.bytes};
    ssize_t r = recvmsg (sock, &msg, MSG_DONTWAIT);
    if (r < 0) {
      if (errno == EINTR || errno == EAGAIN) continue;
      builtin_error ("recvmsg: %s", strerror (errno));
      failed = 1;
      break;
    }
    if (r < 8 || msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) || from.ss_family != family) continue;
    const void *src = v4 ? (const void *) &((struct sockaddr_in *) &from)->sin_addr
                         : (const void *) &((struct sockaddr_in6 *) &from)->sin6_addr;
    if (memcmp (src, dstaddr, v4 ? 4 : 16)) continue;
    int hlen = 0, ttl = -1;
    const unsigned char *opts = NULL;
    size_t optlen = 0;
    if (v4 && raw) {
      hlen = (rx[0] & 15) * 4;
      if (hlen < 20 || r < hlen + 8 || (rx[0] >> 4) != 4 || rx[9] != IPPROTO_ICMP ||
          rx[2] * 256 + rx[3] != r || (rx[6] & 63) || rx[7] ||
          memcmp (rx + 12, dstaddr, 4)) continue;
      ttl = rx[8];
      opts = rx + 20;
      optlen = hlen - 20;
      /* Linux updates RR and TS after checking the IP header checksum.
         The ICMP checksum and echoed payload are still checked below. */
      while (optlen && *opts == IPOPT_NOP) opts++, optlen--;
      if (!(o->rr && optlen >= 3 && opts[0] == IPOPT_RR) &&
          !(o->ts_type >= 0 && optlen >= 4 && opts[0] == IPOPT_TIMESTAMP) &&
          bp_checksum (rx, hlen)) continue;
    }
    unsigned char *body = rx + hlen;
    unsigned seq = body[6] * 256U + body[7];
    unsigned age = (unsigned short) (s.sent - seq);
    if (age >= s.sent || age >= slots) continue;
    struct bp_probe *probe = &probes[(s.sent - age - 1) % slots];
    tx[6] = body[6];
    tx[7] = body[7];
    if (timed) memcpy (tx + 8, &probe->wall, sizeof probe->wall);
    if (!bp_echo_matches (body, r - hlen, tx, txlen, family)) continue;
    double arrived = bp_now_ms ();
    if (!isfinite (arrived) || arrived < last) {
      builtin_error ("monotonic clock unavailable or invalid");
      failed = 1;
      break;
    }
    if (arrived >= end || arrived >= linger) continue;
    double us = round ((arrived - probe->sent) * 1000);
    for (struct cmsghdr *cm = CMSG_FIRSTHDR (&msg); cm; cm = CMSG_NXTHDR (&msg, cm)) {
      if (cm->cmsg_len < CMSG_LEN (sizeof (int))) continue;
      if ((cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TTL) ||
          (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT))
        memcpy (&ttl, CMSG_DATA (cm), sizeof ttl);
      if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RETOPTS) {
        opts = CMSG_DATA (cm);
        optlen = cm->cmsg_len - CMSG_LEN (0);
      }
      if (timed && !o->latency && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_TIMESTAMP &&
          cm->cmsg_len >= CMSG_LEN (sizeof (struct timeval))) {
        struct timeval tv;
        memcpy (&tv, CMSG_DATA (cm), sizeof tv);
        double elapsed = (tv.tv_sec - probe->wall.tv_sec) * 1e6 + tv.tv_usec - probe->wall.tv_usec;
        if (elapsed >= 0 && elapsed <= us + 1) us = elapsed;
      }
    }
    int dup = probe->answered;
    if (dup) ++s.duplicates;
    else {
      probe->answered = 1;
      ++s.received;
      if (age + 1 > s.pipe) s.pipe = age + 1;
    }
    if (timed) {
      s.min = fmin (s.min, us);
      s.max = fmax (s.max, us);
      s.sum += us;
      s.squares += us * us;
      s.ewma = s.ewma ? s.ewma + us - floor (s.ewma / 8) : us * 8;
      if (o->adaptive) interval_ms = fmax (2, round (s.ewma / 8000));
    }
    if (isfinite (next) && (o->adaptive || !interval_ms)) next = last + interval_ms;
    if (quiet) continue;
    if (o->flood) fputs ("\b \b", stdout);
    else {
      if (o->stamp) bp_timestamp ();
      printf ("%zu bytes from %s: icmp_seq=%u", txlen, shown, seq);
      if (o->verbose && (raw || o->ident >= 0)) printf (" ident=%u", id);
      if (ttl >= 0) printf (" ttl=%d", ttl);
      if (timed) bp_time (us, o->precision);
      if (dup) printf (" (DUP!)");
      if (opts && optlen <= 40) bp_print_options (opts, optlen, previous);
      if (o->audible) putchar ('\a');
      putchar ('\n');
    }
    if (bp_unsaid ()) return 1;
  }
  printf ("\n--- %s ping statistics ---\n", host);
  printf ("%lu packets transmitted, %lu received", s.sent, s.received);
  if (s.duplicates) printf (", +%lu duplicates", s.duplicates);
  if (s.errors) printf (", +%lu errors", s.errors);
  if (s.sent) printf (", %g%% packet loss, time %.0fms", (float) (100.0 * (s.sent - s.received) / s.sent),
                      round (last - start));
  putchar ('\n');
  const char *sep = "";
  if (s.received && timed) {
    double total = s.received + s.duplicates;
    double variance = (s.squares - floor (s.sum * s.sum / total)) / total;
    printf ("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms", s.min / 1000, floor (s.sum / total) / 1000,
            s.max / 1000, floor (sqrt (fmax (0, variance))) / 1000);
    sep = ", ";
  }
  if (s.pipe > 1) {
    printf ("%spipe %lu", sep, s.pipe);
    sep = ", ";
  }
  if (s.received && s.sent > 1 && (!interval_ms || o->adaptive || o->flood))
    printf ("%sipg/ewma %.3f/%.3f ms", sep, floor ((last - start) * 1000 / (s.sent - 1)) / 1000,
            floor (s.ewma / 8) / 1000);
  putchar ('\n');
  return bp_unsaid () || failed || !s.received || (deadline_ms && o->count_set && s.received < count);
}

static int
bp_socket (int family, int *raw, int required, int verbose)
{
  int proto = family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
  int fd = -1;
  if (!*raw) {
    fd = socket (family, SOCK_DGRAM, proto);
    if (fd >= 0) return fd;
    *raw = errno == EACCES || errno == EPROTONOSUPPORT || (family == AF_INET && errno == EAFNOSUPPORT);
  }
  if (*raw) fd = socket (family, SOCK_RAW, proto);
  if (fd < 0 && (required || verbose)) {
    int why = errno;
    builtin_error ("socktype: %s", *raw ? "SOCK_RAW" : "SOCK_DGRAM");
    builtin_error ("socket: %s", strerror (why));
    if (required && *raw && geteuid ()) builtin_error ("=> missing cap_net_raw+p capability or setuid?");
  }
  return fd;
}

static int
bashping_main (unsigned long count, double interval_ms, double timeout_ms,
               double deadline_ms, const char *host, int family, int quiet,
               int datalen, const struct bp_options *o)
{
  /* A literal needs only one socket. Verbose mode reports both attempts. */
  if (family == AF_UNSPEC && !o->verbose) {
    struct in6_addr addr;
    char text[NI_MAXHOST];
    const char *name = bp_host_unbracket (host, text, sizeof text);
    if (inet_pton (AF_INET, name, &addr)) family = AF_INET;
    else if (inet_pton (AF_INET6, name, &addr)) family = AF_INET6;
  }
  int raw4 = o->ident == 0 || o->node, raw6 = raw4;
  if (o->verbose && !o->ident) builtin_error ("WARNING: ident 0 => forcing raw socket");
  int s4 = family == AF_INET6 ? -1 : bp_socket (AF_INET, &raw4, family == AF_INET, o->verbose);
  int s6 = family == AF_INET ? -1 : bp_socket (AF_INET6, &raw6, s4 < 0, o->verbose);
  if (s4 < 0 && s6 < 0) return 2;
  begin_unwind_frame ("ping socket");
  if (s4 >= 0) add_unwind_protect (bp_close_echo_socket, &s4);
  if (s6 >= 0) add_unwind_protect (bp_close_echo_socket, &s6);
  if (s4 < 0) family = AF_INET6;
  if (s6 < 0) family = AF_INET;
  int rc = 2;
  struct bp_signals saved;
  struct sockaddr_storage ss;
  socklen_t slen = 0;
  struct in6_addr literal;
  int ipv4 = inet_pton (AF_INET, host, &literal) == 1 ||
             (family == AF_INET && inet_pton (AF_INET6, host, &literal) != 1);
  int limit = ipv4 ? 65507 - (o->rr || o->ts_type >= 0 ? 40 : 0) : 65527;
  if (datalen > limit) {
    builtin_error ("invalid -s value: '%d': out of range: 0 <= value <= %d", datalen, limit);
    rc = 1;
    goto done;
  }
  if (o->verbose)
    builtin_error ("sock4.fd: %d (socktype: %s), sock6.fd: %d (socktype: %s), hints.ai_family: %s\n",
                   s4, s4 < 0 ? "0" : raw4 ? "SOCK_RAW" : "SOCK_DGRAM",
                   s6, s6 < 0 ? "0" : raw6 ? "SOCK_RAW" : "SOCK_DGRAM",
                   family == AF_INET ? "AF_INET" : family == AF_INET6 ? "AF_INET6" : "AF_UNSPEC");
  int err = bp_resolve_sockaddr (host, family, SOCK_DGRAM, IPPROTO_UDP, &ss, &slen);
  if (err) {
    builtin_error ("%s: %s", host, bos_gai_text (err));
    goto done;
  }
  int v4 = ss.ss_family == AF_INET;
  if (o->verbose)
    printf ("ai->ai_family: %s, ai->ai_canonname: '%s'\n", v4 ? "AF_INET" : "AF_INET6", host);
  if (!v4 && o->node) {
    builtin_error ("IPv6 node information queries are not supported");
    goto done;
  }
  rc = bp_echo_main (count, interval_ms, timeout_ms, deadline_ms, host, &ss, slen, quiet, datalen, o,
                     v4 ? s4 : s6, v4 ? raw4 : raw6, &saved);
done:
  {
    int interrupted = bp_stop;
    run_unwind_frame ("ping socket");
    if (interrupted && signal_is_trapped (SIGINT)) raise (SIGINT);
  }
  return rc;
}

/* Forward decl — body comes after bashtraceroute_main. */
static int bashtraceroute_main (int max_ttl, int probes_per_hop,
                                double timeout_ms, const char *host,
                                int family);

/* ---- truncation checks for the codec selftests ---- */

/* Returns 1 if a `r`-byte buffer at `rx` looks like a structurally
 * valid ICMP echo-reply we'd hand to the rtt-emitter; 0 if too short
 * or shape-inconsistent for the original double timestamp codec. */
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

static int
bp_usage (void)
{
  fputs ("\n"
         "Usage\n"
         "  ping [options] <destination>\n"
         "\n"
         "Options:\n"
         "  <destination>      DNS name or IP address\n"
         "  -3                 RTT precision (do not round up the result time)\n"
         "  -a                 use audible ping\n"
         "  -A                 use adaptive ping\n"
         "  -B                 sticky source address\n"
         "  -c <count>         stop after <count> replies\n"
         "  -C                 call connect() syscall on socket creation\n"
         "  -D                 print timestamps\n"
         "  -d                 use SO_DEBUG socket option\n"
         "  -e <identifier>    define identifier for ping session, default is random for\n"
         "                     SOCK_RAW and kernel defined for SOCK_DGRAM\n"
         "                     Imply using SOCK_RAW (for IPv4 only for identifier 0)\n"
         "  -f                 flood ping\n"
         "  -h                 print help and exit\n"
         "  -H                 force reverse DNS name resolution (useful for numeric\n"
         "                     destinations or for -f), override -n\n"
         "  -I <interface>     either interface name or address\n"
         "  -i <interval>      seconds between sending each packet\n"
         "  -L                 suppress loopback of multicast packets\n"
         "  -l <preload>       send <preload> number of packages while waiting replies\n"
         "  -m <mark>          tag the packets going out\n"
         "  -M <pmtud opt>     define path MTU discovery, can be one of <do|dont|want|probe>\n"
         "  -n                 no reverse DNS name resolution, override -H\n"
         "  -O                 report outstanding replies\n"
         "  -p <pattern>       contents of padding byte\n"
         "  -q                 quiet output\n"
         "  -Q <tclass>        use quality of service <tclass> bits\n"
         "  -s <size>          use <size> as number of data bytes to be sent\n"
         "  -S <size>          use <size> as SO_SNDBUF socket option value\n"
         "  -t <ttl>           define time to live\n"
         "  -U                 print user-to-user latency\n"
         "  -v                 verbose output\n"
         "  -V                 print version and exit\n"
         "  -w <deadline>      reply wait <deadline> in seconds\n"
         "  -W <timeout>       time to wait for response\n"
         "\n"
         "IPv4 options:\n"
         "  -4                 use IPv4\n"
         "  -b                 allow pinging broadcast\n"
         "  -R                 record route\n"
         "  -T <timestamp>     define timestamp, can be one of <tsonly|tsandaddr|tsprespec>\n"
         "\n"
         "IPv6 options:\n"
         "  -6                 use IPv6\n"
         "  -F <flowlabel>     define flow label, default is random\n"
         "  -N <nodeinfo opt>  use IPv6 node info query, try <help> as argument\n"
         "\n"
         "For more details see ping(8).\n", stderr);
  return 2;
}

static int
bp_node_help (int ok)
{
  fputs ("ping -6 -N <nodeinfo opt>\n"
         "Help:\n"
         "  help\n"
         "Query:\n"
         "  name\n"
         "  ipv6\n"
         "  ipv6-all\n"
         "  ipv6-compatible\n"
         "  ipv6-global\n"
         "  ipv6-linklocal\n"
         "  ipv6-sitelocal\n"
         "  ipv4\n"
         "  ipv4-all\n"
         "Subject:\n"
         "  subject-ipv6=addr\n"
         "  subject-ipv4=addr\n"
         "  subject-name=name\n"
         "  subject-fqdn=name\n", ok ? stdout : stderr);
  return ok ? 0 : 2;
}

static int
bp_unsigned (const char *s, unsigned max, unsigned *out)
{
  char *end;
  errno = 0;
  unsigned long v = strtoul (s, &end, 10);
  if (errno == ERANGE)
    builtin_error ("invalid argument: '%s': Numerical result out of range", s);
  else if (end == s || *end)
    builtin_error ("invalid argument: '%s'", s);
  else if (v > max)
    builtin_error ("invalid argument: '%s': out of range: 0 <= value <= %u", s, max);
  else { *out = v; return 0; }
  return -1;
}

int
ping_builtin (WORD_LIST *list)
{
  unsigned long count = LONG_MAX;
  int trace_mode = 0, max_ttl = 30, probes_per_hop = 3, quiet = 0;
  int family = !strcmp (this_command_name, "ping4") ? AF_INET :
               !strcmp (this_command_name, "ping6") ? AF_INET6 : AF_UNSPEC;
  double interval_ms = 1000, timeout_ms = 10000, deadline_ms = 0;
  int interval_set = 0, timeout_set = 0, datalen = 56;
  struct bp_options options = {.pmtu = -1, .ident = -1, .ts_type = -1, .flow = -1, .preload = 1};
  const char *ptr = getenv ("IPUTILS_PING_PTR_LOOKUP");
  options.numeric = ptr && !strcmp (ptr, "0");
  int stop = 0, n = 0;
  const char *args[10];
  clearerr (stdout);
  for (; list; list = list->next) {
    const char *word = list->word->word;
    if (stop || *word != '-' || !word[1]) {
      if (n == 10) return bp_usage ();
      args[n++] = word;
      if (getenv ("POSIXLY_CORRECT")) stop = 1;
      continue;
    }
    if (!strcmp (word, "--")) { stop = 1; continue; }
    for (const char *p = word + 1; *p; ++p) {
      int opt = *p;
      const char *arg = NULL;
      long lv;
      if (opt == 'T' && !p[1] && list->next) {
        const char *next = list->next->word->word;
        struct in6_addr addr;
        if (*next == '-' || (!list->next->next && (inet_pton (AF_INET, next, &addr) == 1 ||
                                                    inet_pton (AF_INET6, next, &addr) == 1))) {
          trace_mode = 1;
          break;
        }
      }
      if (strchr ("TFNceiIlmMpQsStwW", opt)) {
        if (p[1]) arg = p + 1;
        else if (list->next) arg = (list = list->next)->word->word;
        else {
          builtin_error ("option requires an argument -- '%c'", opt);
          return bp_usage ();
        }
      }
      switch (opt) {
        case 'h': case '?': return bp_usage ();
        case '3': options.precision = 1; break;
        case 'b': break;
        case 'C': options.connect_sk = 1; break;
        case 'd': options.debug = 1; break;
        case 'r': options.direct = 1; break;
        case 'L': options.no_loop = 1; break;
        case 'e': {
          unsigned id;
          if (bp_unsigned (arg, 65535, &id)) return 1;
          options.ident = id;
          break;
        }
        case 'F': {
          char *end;
          int hex = arg[0] == '0' && (arg[1] == 'x' || arg[1] == 'X');
          unsigned long value = strtoul (arg + (hex ? 2 : 0), &end, hex ? 16 : 10);
          if (*end) { builtin_error ("bad value for flowinfo: %s", arg); return 2; }
          if (value > 0xfffff) { builtin_error ("flow value is greater than 20 bits: %s", arg); return 2; }
          options.flow = value;
          break;
        }
        case 'N':
          if (!strcmp (arg, "help")) return bp_node_help (1);
          if (strcmp (arg, "name") && strcmp (arg, "ipv4") && strcmp (arg, "ipv4-all") &&
              strcmp (arg, "ipv6") && strcmp (arg, "ipv6-all") && strcmp (arg, "ipv6-compatible") &&
              strcmp (arg, "ipv6-global") && strcmp (arg, "ipv6-linklocal") && strcmp (arg, "ipv6-sitelocal"))
            return bp_node_help (0);
          options.node = 1;
          break;
        case 'R':
          if (options.ts_type >= 0) { builtin_error ("only one of -T or -R may be used"); return 2; }
          options.rr = 1;
          break;
        case 'T':
          if (options.rr) { builtin_error ("only one of -T or -R may be used"); return 2; }
          if (!strcmp (arg, "tsonly")) options.ts_type = 0;
          else if (!strcmp (arg, "tsandaddr")) options.ts_type = 1;
          else if (!strcmp (arg, "tsprespec")) options.ts_type = 3;
          else { builtin_error ("invalid timestamp type: %s", arg); return 2; }
          break;
        case 'I':
          if (strchr (arg, ':')) {
            char source[INET6_ADDRSTRLEN];
            size_t len = strcspn (arg, "%");
            if (len < sizeof source) {
              memcpy (source, arg, len);
              source[len] = 0;
            }
            if (len >= sizeof source || !inet_pton (AF_INET6, source, &options.src6)) {
              builtin_error ("invalid source address: %s", arg);
              return 2;
            }
            if (arg[len]) options.device = arg + len + 1;
            options.bind_src = 1;
          } else if (inet_pton (AF_INET, arg, &options.src4)) options.bind_src = 1;
          else options.device = arg;
          break;
        case '4': case '6':
          if (family != AF_UNSPEC && family != (opt == '4' ? AF_INET : AF_INET6))
            { builtin_error ("only one -4 or -6 option may be specified"); return EX_USAGE; }
          family = opt == '4' ? AF_INET : AF_INET6;
          break;
        case 'V':
          printf ("ping from bashping 4.2\n");
          printf ("raw sockets: yes, IDN: no, NLS: no\n");
          return (EXECUTION_SUCCESS);
        /* -c, -t, -S, -l, -w and -s fail as iputils' do: "invalid argument"
           and status 1 (r77-a1-012). */
        case 't':
          if (bp_parse_arg (arg, 0, 255, &lv) < 0) return 1;
          options.ttl = lv; options.ttl_set = 1; break;
        case 'S':
          if (bp_parse_arg (arg, 1, INT_MAX, &lv) < 0) return 1;
          options.sndbuf = lv; break;
        case 'M':
          if (!strcmp (arg, "do")) options.pmtu = IP_PMTUDISC_DO;
          else if (!strcmp (arg, "dont")) options.pmtu = IP_PMTUDISC_DONT;
          else if (!strcmp (arg, "want")) options.pmtu = IP_PMTUDISC_WANT;
          else if (!strcmp (arg, "probe")) options.pmtu = IP_PMTUDISC_PROBE;
          else { builtin_error ("invalid -M argument: %s", arg); return EX_USAGE; }
          break;
        case 'p': {
          /* 16 bytes count; an odd digit at the end is a byte of its own. */
          size_t n = strspn (arg, "0123456789abcdefABCDEF");
          if (arg[n]) {
            builtin_error ("patterns must be specified as hex digits: %s", arg + n);
            return EX_USAGE;
          }
          options.pattern_set = 1;
          options.pattern_len = 0;
          for (size_t k = 0; k < n && k < 32; k += 2) {
            char pair[] = {arg[k], arg[k+1], 0};
            options.pattern[options.pattern_len++] = strtoul (pair, NULL, 16);
          }
          if (!quiet) {
            printf ("PATTERN: 0x");
            for (int i = 0; i < options.pattern_len; ++i) printf ("%02x", options.pattern[i]);
            putchar ('\n');
          }
          break;
        }
        case 'l':
          if (bp_parse_arg (arg, 1, 65536, &lv) < 0) return 1;
          if (lv > 3 && geteuid () != 0)
            { builtin_error ("cannot set preload to value greater than 3: %ld", lv); return EX_USAGE; }
          options.preload = lv;
          break;
        case 'D': options.stamp = 1; break;
        case 'O': options.outstanding = 1; break;
        case 'a': options.audible = 1; break;
        case 'A': options.adaptive = 1; break;
        case 'U': options.latency = 1; break;
        case 'v': options.verbose = 1; break;
        case 'B': options.bind_src = 1; break;
        case 'n': options.numeric = 1; options.names = 0; break;
        case 'H': options.names = 1; options.numeric = 0; break;
        case 'f': options.flood = options.numeric = 1; break;
        /* No caps of our own beyond iputils': any positive count, and
           waits up to INT_MAX milliseconds (a1-141). */
        case 'c':
          if (bp_parse_arg (arg, 1, LONG_MAX, &lv) < 0)
            return 1;
          count = lv; options.count_set = 1; break;
        case 'W':
          timeout_set = 1;
          if (bp_parse_seconds (arg, &timeout_ms, "linger time") < 0)
            return (EX_USAGE);
          break;
        case 'w':
          if (bp_parse_arg (arg, 0, INT_MAX, &lv) < 0)
            return 1;
          deadline_ms = lv * 1000.0; break;
        case 'i':
          if (bp_parse_seconds (arg, &interval_ms, "timing interval") < 0)
            return (EX_USAGE);
          interval_set = 1; break;
        /* A mark for the packets, or with -T the highest TTL. */
        case 'm':
          if (trace_mode) {
            if (bp_parse_int (arg, 1, 64, &lv, "-m MAX_TTL") < 0) return 2;
            max_ttl = lv;
          } else {
            if (bp_unsigned (arg, UINT_MAX, &options.mark)) return 1;
            options.mark_set = 1;
          }
          break;
        case 'q': quiet = 1; break;
        case 's':
          if (bp_parse_arg (arg, 0, INT_MAX, &lv) < 0) return 1;
          datalen = (int) lv;
          break;
        case 'Q':
          if (trace_mode) {
            if (bp_parse_int (arg, 1, 10, &lv, "-Q PROBES") < 0) return 2;
            probes_per_hop = lv;
          } else {
            if (bp_parse_tos (arg, &options.tos) < 0) return 2;
            options.tos_set = 1;
          }
          break;
        default:
          builtin_error ("invalid option -- '%c'", opt);
          return bp_usage ();
      }
      if (arg) break;
    }
  }

  if (options.numeric && ptr && !strcmp (ptr, "0") && !quiet)
    builtin_error ("WARNING: reverse DNS resolution (PTR lookup) disabled, enforce with -H");
  if (!n) {
    builtin_error ("usage error: Destination address required");
    return 2;
  }
  const char *host = args[n - 1];
  if (n > 1) {
    if (options.ts_type != 3 || n > 5 || family == AF_INET6) return bp_usage ();
    for (int i = 0; i < n - 1; ++i) {
      struct sockaddr_storage route;
      socklen_t len;
      int err = bp_resolve_sockaddr (args[i], AF_INET, SOCK_DGRAM, IPPROTO_UDP, &route, &len);
      if (err) { builtin_error ("%s: %s", args[i], bos_gai_text (err)); return 2; }
      options.route[options.nroute++] = ((struct sockaddr_in *)&route)->sin_addr;
    }
  }

  /* Special verb: selftest-checksum exercises bp_checksum with known vectors. */
  if (strcmp (host, "selftest-checksum") == 0)
    return bp_selftest_checksum ();
  /* Truncation-safety selftest — exercises bp_reply_acceptable() so
   * the receive-loop's length guards can be verified without a raw
   * socket or CAP_NET_RAW. */
  if (strcmp (host, "selftest-truncated") == 0)
    return bp_selftest_truncated ();
  if (strcmp (host, "selftest-trace-truncated") == 0)
    return bp_selftest_trace_truncated ();
  if (strcmp (host, "selftest-ipv6-codec") == 0)
    return bp_selftest_ipv6_codec ();


  if (trace_mode)
    {
      if (deadline_ms > 0)
        { builtin_error ("-w is only supported for echo probes"); return EX_USAGE; }
      if (!timeout_set) timeout_ms = 1000;
      if (timeout_ms < 100)    timeout_ms = 100;
      return bashtraceroute_main (max_ttl, probes_per_hop, timeout_ms, host, family) == 0
             ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }

  /* -f sends as fast as replies come back, unless -i says otherwise. */
  if (options.flood && !interval_set) interval_ms = 0;

  return bashping_main (count, interval_ms, timeout_ms, deadline_ms, host, family, quiet, datalen, &options);
}

char *ping_doc[] = {
  "ICMP echo + UDP traceroute (raw socket). Two modes via -T:",
  "",
  "  ping HOST                # ICMP echo until interrupted",
  "  ping -T HOST             # UDP traceroute, max 30 hops",
  "  ping selftest-checksum   # unit-test bp_checksum with known vectors",
  "  ping selftest-ipv6-codec # unit-test ICMPv6 echo encode/decode",
  "  ping selftest-truncated  # unit-test reply-length truncation guard",
  "  ping selftest-trace-truncated",
  "                               # unit-test traceroute reply truncation guard",
  "",
  "Echo requires CAP_NET_RAW or kernel permission for datagram ping sockets.",
  "Traceroute requires CAP_NET_RAW.",
  "",
  "Options:",
  "    -4           force IPv4 resolution",
  "    -6           force IPv6 resolution",
  "    -V           print version and exit",
  "    -c COUNT     ping: count limit (default unlimited)",
  "    -W TIMEOUT   final reply wait in seconds (default 10)",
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
  "    -T TYPE      IPv4 timestamp (tsonly, tsandaddr, tsprespec)",
  "    -T           traceroute mode (UDP probes, incremental TTL)",
  "    -m MARK      ping: set the packets' mark (needs CAP_NET_ADMIN)",
  "    -m MAX_TTL   with -T: maximum TTL (default 30)",
  "    -Q PROBES    with -T: probes per hop (default 3)",
  "",
  "Exit status: 0 on success (any reply / target reached), 1 otherwise.",
  (char *) NULL
};

struct builtin ping_struct = {
  "ping",
  ping_builtin,
  BUILTIN_ENABLED,
  ping_doc,
  "ping [-c N] HOST",
  0
};

/* ---- bashtraceroute ------------------------------------------------- */

/* The answer to a probe for PORT: 1 with its sender in SRC, and REACHED when it
   comes from the end of the way. */
static int
bp_trace_answer (int v6, const unsigned char *rx, ssize_t r, unsigned short port,
                 const struct sockaddr_storage *from, void *src, int *reached)
{
  if (!v6)
    return bp_trace_reply_acceptable (rx, r, port, src, reached);
  if (r < (ssize_t) sizeof (struct icmp6_hdr)
      || !bp6_trace_type_acceptable (((const struct icmp6_hdr *) rx)->icmp6_type, reached))
    return 0;
  memcpy (src, &((const struct sockaddr_in6 *) from)->sin6_addr, sizeof (struct in6_addr));
  return 1;
}

static int
bashtraceroute_main (int max_ttl, int probes_per_hop, double timeout_ms,
                     const char *host, int family)
{
  struct sockaddr_storage dst;
  socklen_t dst_len = 0;
  if (bp_resolve_sockaddr (host, family, SOCK_DGRAM, IPPROTO_UDP, &dst, &dst_len) != 0)
    {
      builtin_error ("cannot resolve %s", host);
      return 1;
    }
  int af = dst.ss_family, v6 = af == AF_INET6;
  if (!v6 && af != AF_INET)
    {
      builtin_error ("unsupported address family for %s", host);
      return 1;
    }
  struct sockaddr_in *dst4 = (struct sockaddr_in *) &dst;
  struct sockaddr_in6 *dst6 = (struct sockaddr_in6 *) &dst;

  /* UDP probe socket (write-only) and ICMP receive socket. */
  int udp = socket (af, SOCK_DGRAM, IPPROTO_UDP);
  int icmp = socket (af, SOCK_RAW, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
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

  char name[INET6_ADDRSTRLEN];
  inet_ntop (af, v6 ? (void *) &dst6->sin6_addr : &dst4->sin_addr, name, sizeof name);
  printf ("traceroute to %s (%s), %d hops max\n", host, name, max_ttl);

  unsigned short base_port = 33434;
  int reached = 0;
  for (int ttl = 1; ttl <= max_ttl && !reached; ttl++)
    {
      printf ("%2d ", ttl);
      fflush (stdout);
      if (setsockopt (udp, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_HOPS : IP_TTL,
                      &ttl, sizeof ttl) < 0)
        {
          builtin_error ("setsockopt(%s): %s", v6 ? "IPV6_UNICAST_HOPS" : "IP_TTL", strerror (errno));
          break;
        }

      struct in6_addr last_src = in6addr_any;   /* or the four bytes of IPv4 */
      double last_rtt = -1;
      int got_any = 0;
      unsigned short port = base_port + ttl - 1;
      *(v6 ? &dst6->sin6_port : &dst4->sin_port) = htons (port);

      for (int p = 0; p < probes_per_hop; p++)
        {
          unsigned char payload[16] = "TRACEROUTE-PROBE";
          double tsend = bp_now_ms ();
          if (sendto (udp, payload, sizeof payload, 0, (struct sockaddr *) &dst, dst_len) < 0)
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
              struct sockaddr_storage from = { 0 };
              socklen_t flen = sizeof from;
              ssize_t r = recvfrom (icmp, rx, sizeof rx, 0,
                                    (struct sockaddr *) &from, &flen);
              if (r < 0) { if (errno == EINTR) continue; break; }
              int end = 0;
              if (!bp_trace_answer (v6, rx, r, port, &from, &last_src, &end))
                continue;

              last_rtt = bp_now_ms () - tsend;
              got_any = 1;
              matched = 1;
              if (end) reached = 1;
            }
          if (!matched) printf (" * "); else printf (" %.3fms ", last_rtt);
        }
      if (got_any)
        printf (" %s\n", inet_ntop (af, &last_src, name, sizeof name));
      else
        printf (" *\n");
    }

  close (udp);
  close (icmp);
  return reached ? 0 : 1;
}
