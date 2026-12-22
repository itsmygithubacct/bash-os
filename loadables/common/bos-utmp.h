/* bos-utmp.h — the utmp/wtmp record as glibc lays it out on disk.
 *
 * Copyright (c) 2026 bash-os contributors. MIT licence; see LICENSE.
 *
 * bash-os builds statically against musl, whose struct utmp is 400 bytes
 * on x86_64 (a long ut_session and a 16-byte struct timeval). Debian's
 * files, and the tools that read them (last, who, w), use glibc's 384-byte
 * record (utmp(5)): 32-bit ut_session and 32-bit tv_sec/tv_usec. Each
 * loadable that reads or writes these files directly includes this after
 * <utmp.h>, so struct utmp means the glibc record everywhere (guest pass
 * 53, G252). With glibc it is the system's own struct, which is 400 bytes
 * on 64-bit targets such as aarch64 that never had a 32-bit time ABI to
 * share the files with.
 */
#ifndef BOS_UTMP_H
#define BOS_UTMP_H

#include <utmp.h>
#include <lastlog.h>
#include <stdint.h>
#include <sys/types.h>

#ifndef __GLIBC__
struct bos_utmp
{
  short ut_type;
  pid_t ut_pid;
  char ut_line[32];
  char ut_id[4];
  char ut_user[32];
  char ut_host[256];
  struct { short e_termination; short e_exit; } ut_exit;
  int32_t ut_session;
  struct { int32_t tv_sec; int32_t tv_usec; } ut_tv;
  int32_t ut_addr_v6[4];
  char bos_reserved[20];
};
#undef utmp
#define utmp bos_utmp

/* Likewise /var/log/lastlog: glibc has 32 bits for the time, musl 64. */
struct bos_lastlog
{
  int32_t ll_time;
  char ll_line[32];
  char ll_host[256];
};
#undef lastlog
#define lastlog bos_lastlog
#endif

#if !defined (__GLIBC__) || defined (__x86_64__)
_Static_assert (sizeof (struct utmp) == 384, "utmp record must be glibc's 384 bytes");
_Static_assert (sizeof (struct lastlog) == 292, "lastlog record must be glibc's 292 bytes");
#endif

#endif
