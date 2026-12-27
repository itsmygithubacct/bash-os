/* SPDX-License-Identifier: MIT */
/* Public configuration interfaces in the order reported by Debian getconf.
   Keep optional selectors conditional for systems with a smaller libc. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct gc_var { const char *name; enum { P, S, C } source; int selector; };
static const struct gc_var variables[] = {
#ifdef _PC_LINK_MAX
    { "LINK_MAX", P, _PC_LINK_MAX },
#endif
#ifdef _PC_LINK_MAX
    { "_POSIX_LINK_MAX", P, _PC_LINK_MAX },
#endif
#ifdef _PC_MAX_CANON
    { "MAX_CANON", P, _PC_MAX_CANON },
#endif
#ifdef _PC_MAX_CANON
    { "_POSIX_MAX_CANON", P, _PC_MAX_CANON },
#endif
#ifdef _PC_MAX_INPUT
    { "MAX_INPUT", P, _PC_MAX_INPUT },
#endif
#ifdef _PC_MAX_INPUT
    { "_POSIX_MAX_INPUT", P, _PC_MAX_INPUT },
#endif
#ifdef _PC_NAME_MAX
    { "NAME_MAX", P, _PC_NAME_MAX },
#endif
#ifdef _PC_NAME_MAX
    { "_POSIX_NAME_MAX", P, _PC_NAME_MAX },
#endif
#ifdef _PC_PATH_MAX
    { "PATH_MAX", P, _PC_PATH_MAX },
#endif
#ifdef _PC_PATH_MAX
    { "_POSIX_PATH_MAX", P, _PC_PATH_MAX },
#endif
#ifdef _PC_PIPE_BUF
    { "PIPE_BUF", P, _PC_PIPE_BUF },
#endif
#ifdef _PC_PIPE_BUF
    { "_POSIX_PIPE_BUF", P, _PC_PIPE_BUF },
#endif
#ifdef _PC_SOCK_MAXBUF
    { "SOCK_MAXBUF", P, _PC_SOCK_MAXBUF },
#endif
#ifdef _PC_ASYNC_IO
    { "_POSIX_ASYNC_IO", P, _PC_ASYNC_IO },
#endif
#ifdef _PC_CHOWN_RESTRICTED
    { "_POSIX_CHOWN_RESTRICTED", P, _PC_CHOWN_RESTRICTED },
#endif
#ifdef _PC_NO_TRUNC
    { "_POSIX_NO_TRUNC", P, _PC_NO_TRUNC },
#endif
#ifdef _PC_PRIO_IO
    { "_POSIX_PRIO_IO", P, _PC_PRIO_IO },
#endif
#ifdef _PC_SYNC_IO
    { "_POSIX_SYNC_IO", P, _PC_SYNC_IO },
#endif
#ifdef _PC_VDISABLE
    { "_POSIX_VDISABLE", P, _PC_VDISABLE },
#endif
#ifdef _SC_ARG_MAX
    { "ARG_MAX", S, _SC_ARG_MAX },
#endif
#ifdef _SC_ATEXIT_MAX
    { "ATEXIT_MAX", S, _SC_ATEXIT_MAX },
#endif
#ifdef _SC_CHAR_BIT
    { "CHAR_BIT", S, _SC_CHAR_BIT },
#endif
#ifdef _SC_CHAR_MAX
    { "CHAR_MAX", S, _SC_CHAR_MAX },
#endif
#ifdef _SC_CHAR_MIN
    { "CHAR_MIN", S, _SC_CHAR_MIN },
#endif
#ifdef _SC_CHILD_MAX
    { "CHILD_MAX", S, _SC_CHILD_MAX },
#endif
#ifdef _SC_CLK_TCK
    { "CLK_TCK", S, _SC_CLK_TCK },
#endif
#ifdef _SC_INT_MAX
    { "INT_MAX", S, _SC_INT_MAX },
#endif
#ifdef _SC_INT_MIN
    { "INT_MIN", S, _SC_INT_MIN },
#endif
#ifdef _SC_IOV_MAX
    { "IOV_MAX", S, _SC_IOV_MAX },
#endif
#ifdef _SC_LOGIN_NAME_MAX
    { "LOGNAME_MAX", S, _SC_LOGIN_NAME_MAX },
#endif
#ifdef _SC_LONG_BIT
    { "LONG_BIT", S, _SC_LONG_BIT },
#endif
#ifdef _SC_MB_LEN_MAX
    { "MB_LEN_MAX", S, _SC_MB_LEN_MAX },
#endif
#ifdef _SC_NGROUPS_MAX
    { "NGROUPS_MAX", S, _SC_NGROUPS_MAX },
#endif
#ifdef _SC_NL_ARGMAX
    { "NL_ARGMAX", S, _SC_NL_ARGMAX },
#endif
#ifdef _SC_NL_LANGMAX
    { "NL_LANGMAX", S, _SC_NL_LANGMAX },
#endif
#ifdef _SC_NL_MSGMAX
    { "NL_MSGMAX", S, _SC_NL_MSGMAX },
#endif
#ifdef _SC_NL_NMAX
    { "NL_NMAX", S, _SC_NL_NMAX },
#endif
#ifdef _SC_NL_SETMAX
    { "NL_SETMAX", S, _SC_NL_SETMAX },
#endif
#ifdef _SC_NL_TEXTMAX
    { "NL_TEXTMAX", S, _SC_NL_TEXTMAX },
#endif
#ifdef _SC_GETGR_R_SIZE_MAX
    { "NSS_BUFLEN_GROUP", S, _SC_GETGR_R_SIZE_MAX },
#endif
#ifdef _SC_GETPW_R_SIZE_MAX
    { "NSS_BUFLEN_PASSWD", S, _SC_GETPW_R_SIZE_MAX },
#endif
#ifdef _SC_NZERO
    { "NZERO", S, _SC_NZERO },
#endif
#ifdef _SC_OPEN_MAX
    { "OPEN_MAX", S, _SC_OPEN_MAX },
#endif
#ifdef _SC_PAGESIZE
    { "PAGESIZE", S, _SC_PAGESIZE },
#endif
#ifdef _SC_PAGE_SIZE
    { "PAGE_SIZE", S, _SC_PAGE_SIZE },
#endif
#ifdef _SC_PASS_MAX
    { "PASS_MAX", S, _SC_PASS_MAX },
#endif
#ifdef _SC_THREAD_DESTRUCTOR_ITERATIONS
    { "PTHREAD_DESTRUCTOR_ITERATIONS", S, _SC_THREAD_DESTRUCTOR_ITERATIONS },
#endif
#ifdef _SC_THREAD_KEYS_MAX
    { "PTHREAD_KEYS_MAX", S, _SC_THREAD_KEYS_MAX },
#endif
#ifdef _SC_THREAD_STACK_MIN
    { "PTHREAD_STACK_MIN", S, _SC_THREAD_STACK_MIN },
#endif
#ifdef _SC_THREAD_THREADS_MAX
    { "PTHREAD_THREADS_MAX", S, _SC_THREAD_THREADS_MAX },
#endif
#ifdef _SC_SCHAR_MAX
    { "SCHAR_MAX", S, _SC_SCHAR_MAX },
#endif
#ifdef _SC_SCHAR_MIN
    { "SCHAR_MIN", S, _SC_SCHAR_MIN },
#endif
#ifdef _SC_SHRT_MAX
    { "SHRT_MAX", S, _SC_SHRT_MAX },
#endif
#ifdef _SC_SHRT_MIN
    { "SHRT_MIN", S, _SC_SHRT_MIN },
#endif
#ifdef _SC_SSIZE_MAX
    { "SSIZE_MAX", S, _SC_SSIZE_MAX },
#endif
#ifdef _SC_TTY_NAME_MAX
    { "TTY_NAME_MAX", S, _SC_TTY_NAME_MAX },
#endif
#ifdef _SC_TZNAME_MAX
    { "TZNAME_MAX", S, _SC_TZNAME_MAX },
#endif
#ifdef _SC_UCHAR_MAX
    { "UCHAR_MAX", S, _SC_UCHAR_MAX },
#endif
#ifdef _SC_UINT_MAX
    { "UINT_MAX", S, _SC_UINT_MAX },
#endif
#ifdef _SC_UIO_MAXIOV
    { "UIO_MAXIOV", S, _SC_UIO_MAXIOV },
#endif
#ifdef _SC_ULONG_MAX
    { "ULONG_MAX", S, _SC_ULONG_MAX },
#endif
#ifdef _SC_USHRT_MAX
    { "USHRT_MAX", S, _SC_USHRT_MAX },
#endif
#ifdef _SC_WORD_BIT
    { "WORD_BIT", S, _SC_WORD_BIT },
#endif
#ifdef _SC_AVPHYS_PAGES
    { "_AVPHYS_PAGES", S, _SC_AVPHYS_PAGES },
#endif
#ifdef _SC_NPROCESSORS_CONF
    { "_NPROCESSORS_CONF", S, _SC_NPROCESSORS_CONF },
#endif
#ifdef _SC_NPROCESSORS_CONF
    { "NPROCESSORS_CONF", S, _SC_NPROCESSORS_CONF },
#endif
#ifdef _SC_NPROCESSORS_ONLN
    { "_NPROCESSORS_ONLN", S, _SC_NPROCESSORS_ONLN },
#endif
#ifdef _SC_NPROCESSORS_ONLN
    { "NPROCESSORS_ONLN", S, _SC_NPROCESSORS_ONLN },
#endif
#ifdef _SC_PHYS_PAGES
    { "_PHYS_PAGES", S, _SC_PHYS_PAGES },
#endif
#ifdef _SC_ARG_MAX
    { "_POSIX_ARG_MAX", S, _SC_ARG_MAX },
#endif
#ifdef _SC_ASYNCHRONOUS_IO
    { "_POSIX_ASYNCHRONOUS_IO", S, _SC_ASYNCHRONOUS_IO },
#endif
#ifdef _SC_CHILD_MAX
    { "_POSIX_CHILD_MAX", S, _SC_CHILD_MAX },
#endif
#ifdef _SC_FSYNC
    { "_POSIX_FSYNC", S, _SC_FSYNC },
#endif
#ifdef _SC_JOB_CONTROL
    { "_POSIX_JOB_CONTROL", S, _SC_JOB_CONTROL },
#endif
#ifdef _SC_MAPPED_FILES
    { "_POSIX_MAPPED_FILES", S, _SC_MAPPED_FILES },
#endif
#ifdef _SC_MEMLOCK
    { "_POSIX_MEMLOCK", S, _SC_MEMLOCK },
#endif
#ifdef _SC_MEMLOCK_RANGE
    { "_POSIX_MEMLOCK_RANGE", S, _SC_MEMLOCK_RANGE },
#endif
#ifdef _SC_MEMORY_PROTECTION
    { "_POSIX_MEMORY_PROTECTION", S, _SC_MEMORY_PROTECTION },
#endif
#ifdef _SC_MESSAGE_PASSING
    { "_POSIX_MESSAGE_PASSING", S, _SC_MESSAGE_PASSING },
#endif
#ifdef _SC_NGROUPS_MAX
    { "_POSIX_NGROUPS_MAX", S, _SC_NGROUPS_MAX },
#endif
#ifdef _SC_OPEN_MAX
    { "_POSIX_OPEN_MAX", S, _SC_OPEN_MAX },
#endif
#ifdef _SC_PII
    { "_POSIX_PII", S, _SC_PII },
#endif
#ifdef _SC_PII_INTERNET
    { "_POSIX_PII_INTERNET", S, _SC_PII_INTERNET },
#endif
#ifdef _SC_PII_INTERNET_DGRAM
    { "_POSIX_PII_INTERNET_DGRAM", S, _SC_PII_INTERNET_DGRAM },
#endif
#ifdef _SC_PII_INTERNET_STREAM
    { "_POSIX_PII_INTERNET_STREAM", S, _SC_PII_INTERNET_STREAM },
#endif
#ifdef _SC_PII_OSI
    { "_POSIX_PII_OSI", S, _SC_PII_OSI },
#endif
#ifdef _SC_PII_OSI_CLTS
    { "_POSIX_PII_OSI_CLTS", S, _SC_PII_OSI_CLTS },
#endif
#ifdef _SC_PII_OSI_COTS
    { "_POSIX_PII_OSI_COTS", S, _SC_PII_OSI_COTS },
#endif
#ifdef _SC_PII_OSI_M
    { "_POSIX_PII_OSI_M", S, _SC_PII_OSI_M },
#endif
#ifdef _SC_PII_SOCKET
    { "_POSIX_PII_SOCKET", S, _SC_PII_SOCKET },
#endif
#ifdef _SC_PII_XTI
    { "_POSIX_PII_XTI", S, _SC_PII_XTI },
#endif
#ifdef _SC_POLL
    { "_POSIX_POLL", S, _SC_POLL },
#endif
#ifdef _SC_PRIORITIZED_IO
    { "_POSIX_PRIORITIZED_IO", S, _SC_PRIORITIZED_IO },
#endif
#ifdef _SC_PRIORITY_SCHEDULING
    { "_POSIX_PRIORITY_SCHEDULING", S, _SC_PRIORITY_SCHEDULING },
#endif
#ifdef _SC_REALTIME_SIGNALS
    { "_POSIX_REALTIME_SIGNALS", S, _SC_REALTIME_SIGNALS },
#endif
#ifdef _SC_SAVED_IDS
    { "_POSIX_SAVED_IDS", S, _SC_SAVED_IDS },
#endif
#ifdef _SC_SELECT
    { "_POSIX_SELECT", S, _SC_SELECT },
#endif
#ifdef _SC_SEMAPHORES
    { "_POSIX_SEMAPHORES", S, _SC_SEMAPHORES },
#endif
#ifdef _SC_SHARED_MEMORY_OBJECTS
    { "_POSIX_SHARED_MEMORY_OBJECTS", S, _SC_SHARED_MEMORY_OBJECTS },
#endif
#ifdef _SC_SSIZE_MAX
    { "_POSIX_SSIZE_MAX", S, _SC_SSIZE_MAX },
#endif
#ifdef _SC_STREAM_MAX
    { "_POSIX_STREAM_MAX", S, _SC_STREAM_MAX },
#endif
#ifdef _SC_SYNCHRONIZED_IO
    { "_POSIX_SYNCHRONIZED_IO", S, _SC_SYNCHRONIZED_IO },
#endif
#ifdef _SC_THREADS
    { "_POSIX_THREADS", S, _SC_THREADS },
#endif
#ifdef _SC_THREAD_ATTR_STACKADDR
    { "_POSIX_THREAD_ATTR_STACKADDR", S, _SC_THREAD_ATTR_STACKADDR },
#endif
#ifdef _SC_THREAD_ATTR_STACKSIZE
    { "_POSIX_THREAD_ATTR_STACKSIZE", S, _SC_THREAD_ATTR_STACKSIZE },
#endif
#ifdef _SC_THREAD_PRIORITY_SCHEDULING
    { "_POSIX_THREAD_PRIORITY_SCHEDULING", S, _SC_THREAD_PRIORITY_SCHEDULING },
#endif
#ifdef _SC_THREAD_PRIO_INHERIT
    { "_POSIX_THREAD_PRIO_INHERIT", S, _SC_THREAD_PRIO_INHERIT },
#endif
#ifdef _SC_THREAD_PRIO_PROTECT
    { "_POSIX_THREAD_PRIO_PROTECT", S, _SC_THREAD_PRIO_PROTECT },
#endif
#ifdef _SC_THREAD_ROBUST_PRIO_INHERIT
    { "_POSIX_THREAD_ROBUST_PRIO_INHERIT", S, _SC_THREAD_ROBUST_PRIO_INHERIT },
#endif
#ifdef _SC_THREAD_ROBUST_PRIO_PROTECT
    { "_POSIX_THREAD_ROBUST_PRIO_PROTECT", S, _SC_THREAD_ROBUST_PRIO_PROTECT },
#endif
#ifdef _SC_THREAD_PROCESS_SHARED
    { "_POSIX_THREAD_PROCESS_SHARED", S, _SC_THREAD_PROCESS_SHARED },
#endif
#ifdef _SC_THREAD_SAFE_FUNCTIONS
    { "_POSIX_THREAD_SAFE_FUNCTIONS", S, _SC_THREAD_SAFE_FUNCTIONS },
#endif
#ifdef _SC_TIMERS
    { "_POSIX_TIMERS", S, _SC_TIMERS },
#endif
#ifdef _SC_TIMER_MAX
    { "TIMER_MAX", S, _SC_TIMER_MAX },
#endif
#ifdef _SC_TZNAME_MAX
    { "_POSIX_TZNAME_MAX", S, _SC_TZNAME_MAX },
#endif
#ifdef _SC_VERSION
    { "_POSIX_VERSION", S, _SC_VERSION },
#endif
#ifdef _SC_T_IOV_MAX
    { "_T_IOV_MAX", S, _SC_T_IOV_MAX },
#endif
#ifdef _SC_XOPEN_CRYPT
    { "_XOPEN_CRYPT", S, _SC_XOPEN_CRYPT },
#endif
#ifdef _SC_XOPEN_ENH_I18N
    { "_XOPEN_ENH_I18N", S, _SC_XOPEN_ENH_I18N },
#endif
#ifdef _SC_XOPEN_LEGACY
    { "_XOPEN_LEGACY", S, _SC_XOPEN_LEGACY },
#endif
#ifdef _SC_XOPEN_REALTIME
    { "_XOPEN_REALTIME", S, _SC_XOPEN_REALTIME },
#endif
#ifdef _SC_XOPEN_REALTIME_THREADS
    { "_XOPEN_REALTIME_THREADS", S, _SC_XOPEN_REALTIME_THREADS },
#endif
#ifdef _SC_XOPEN_SHM
    { "_XOPEN_SHM", S, _SC_XOPEN_SHM },
#endif
#ifdef _SC_XOPEN_UNIX
    { "_XOPEN_UNIX", S, _SC_XOPEN_UNIX },
#endif
#ifdef _SC_XOPEN_VERSION
    { "_XOPEN_VERSION", S, _SC_XOPEN_VERSION },
#endif
#ifdef _SC_XOPEN_XCU_VERSION
    { "_XOPEN_XCU_VERSION", S, _SC_XOPEN_XCU_VERSION },
#endif
#ifdef _SC_XOPEN_XPG2
    { "_XOPEN_XPG2", S, _SC_XOPEN_XPG2 },
#endif
#ifdef _SC_XOPEN_XPG3
    { "_XOPEN_XPG3", S, _SC_XOPEN_XPG3 },
#endif
#ifdef _SC_XOPEN_XPG4
    { "_XOPEN_XPG4", S, _SC_XOPEN_XPG4 },
#endif
#ifdef _SC_BC_BASE_MAX
    { "BC_BASE_MAX", S, _SC_BC_BASE_MAX },
#endif
#ifdef _SC_BC_DIM_MAX
    { "BC_DIM_MAX", S, _SC_BC_DIM_MAX },
#endif
#ifdef _SC_BC_SCALE_MAX
    { "BC_SCALE_MAX", S, _SC_BC_SCALE_MAX },
#endif
#ifdef _SC_BC_STRING_MAX
    { "BC_STRING_MAX", S, _SC_BC_STRING_MAX },
#endif
#ifdef _SC_CHARCLASS_NAME_MAX
    { "CHARCLASS_NAME_MAX", S, _SC_CHARCLASS_NAME_MAX },
#endif
#ifdef _SC_COLL_WEIGHTS_MAX
    { "COLL_WEIGHTS_MAX", S, _SC_COLL_WEIGHTS_MAX },
#endif
#ifdef _SC_EQUIV_CLASS_MAX
    { "EQUIV_CLASS_MAX", S, _SC_EQUIV_CLASS_MAX },
#endif
#ifdef _SC_EXPR_NEST_MAX
    { "EXPR_NEST_MAX", S, _SC_EXPR_NEST_MAX },
#endif
#ifdef _SC_LINE_MAX
    { "LINE_MAX", S, _SC_LINE_MAX },
#endif
#ifdef _SC_BC_BASE_MAX
    { "POSIX2_BC_BASE_MAX", S, _SC_BC_BASE_MAX },
#endif
#ifdef _SC_BC_DIM_MAX
    { "POSIX2_BC_DIM_MAX", S, _SC_BC_DIM_MAX },
#endif
#ifdef _SC_BC_SCALE_MAX
    { "POSIX2_BC_SCALE_MAX", S, _SC_BC_SCALE_MAX },
#endif
#ifdef _SC_BC_STRING_MAX
    { "POSIX2_BC_STRING_MAX", S, _SC_BC_STRING_MAX },
#endif
#ifdef _SC_2_CHAR_TERM
    { "POSIX2_CHAR_TERM", S, _SC_2_CHAR_TERM },
#endif
#ifdef _SC_COLL_WEIGHTS_MAX
    { "POSIX2_COLL_WEIGHTS_MAX", S, _SC_COLL_WEIGHTS_MAX },
#endif
#ifdef _SC_2_C_BIND
    { "POSIX2_C_BIND", S, _SC_2_C_BIND },
#endif
#ifdef _SC_2_C_DEV
    { "POSIX2_C_DEV", S, _SC_2_C_DEV },
#endif
#ifdef _SC_2_C_VERSION
    { "POSIX2_C_VERSION", S, _SC_2_C_VERSION },
#endif
#ifdef _SC_EXPR_NEST_MAX
    { "POSIX2_EXPR_NEST_MAX", S, _SC_EXPR_NEST_MAX },
#endif
#ifdef _SC_2_FORT_DEV
    { "POSIX2_FORT_DEV", S, _SC_2_FORT_DEV },
#endif
#ifdef _SC_2_FORT_RUN
    { "POSIX2_FORT_RUN", S, _SC_2_FORT_RUN },
#endif
#ifdef _SC_LINE_MAX
    { "_POSIX2_LINE_MAX", S, _SC_LINE_MAX },
#endif
#ifdef _SC_LINE_MAX
    { "POSIX2_LINE_MAX", S, _SC_LINE_MAX },
#endif
#ifdef _SC_2_LOCALEDEF
    { "POSIX2_LOCALEDEF", S, _SC_2_LOCALEDEF },
#endif
#ifdef _SC_RE_DUP_MAX
    { "POSIX2_RE_DUP_MAX", S, _SC_RE_DUP_MAX },
#endif
#ifdef _SC_2_SW_DEV
    { "POSIX2_SW_DEV", S, _SC_2_SW_DEV },
#endif
#ifdef _SC_2_UPE
    { "POSIX2_UPE", S, _SC_2_UPE },
#endif
#ifdef _SC_2_VERSION
    { "POSIX2_VERSION", S, _SC_2_VERSION },
#endif
#ifdef _SC_RE_DUP_MAX
    { "RE_DUP_MAX", S, _SC_RE_DUP_MAX },
#endif
#ifdef _CS_PATH
    { "PATH", C, _CS_PATH },
#endif
#ifdef _CS_PATH
    { "CS_PATH", C, _CS_PATH },
#endif
#ifdef _CS_LFS_CFLAGS
    { "LFS_CFLAGS", C, _CS_LFS_CFLAGS },
#endif
#ifdef _CS_LFS_LDFLAGS
    { "LFS_LDFLAGS", C, _CS_LFS_LDFLAGS },
#endif
#ifdef _CS_LFS_LIBS
    { "LFS_LIBS", C, _CS_LFS_LIBS },
#endif
#ifdef _CS_LFS_LINTFLAGS
    { "LFS_LINTFLAGS", C, _CS_LFS_LINTFLAGS },
#endif
#ifdef _CS_LFS64_CFLAGS
    { "LFS64_CFLAGS", C, _CS_LFS64_CFLAGS },
#endif
#ifdef _CS_LFS64_LDFLAGS
    { "LFS64_LDFLAGS", C, _CS_LFS64_LDFLAGS },
#endif
#ifdef _CS_LFS64_LIBS
    { "LFS64_LIBS", C, _CS_LFS64_LIBS },
#endif
#ifdef _CS_LFS64_LINTFLAGS
    { "LFS64_LINTFLAGS", C, _CS_LFS64_LINTFLAGS },
#endif
#ifdef _CS_V6_WIDTH_RESTRICTED_ENVS
    { "_XBS5_WIDTH_RESTRICTED_ENVS", C, _CS_V6_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _CS_V6_WIDTH_RESTRICTED_ENVS
    { "XBS5_WIDTH_RESTRICTED_ENVS", C, _CS_V6_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _SC_XBS5_ILP32_OFF32
    { "_XBS5_ILP32_OFF32", S, _SC_XBS5_ILP32_OFF32 },
#endif
#ifdef _CS_XBS5_ILP32_OFF32_CFLAGS
    { "XBS5_ILP32_OFF32_CFLAGS", C, _CS_XBS5_ILP32_OFF32_CFLAGS },
#endif
#ifdef _CS_XBS5_ILP32_OFF32_LDFLAGS
    { "XBS5_ILP32_OFF32_LDFLAGS", C, _CS_XBS5_ILP32_OFF32_LDFLAGS },
#endif
#ifdef _CS_XBS5_ILP32_OFF32_LIBS
    { "XBS5_ILP32_OFF32_LIBS", C, _CS_XBS5_ILP32_OFF32_LIBS },
#endif
#ifdef _CS_XBS5_ILP32_OFF32_LINTFLAGS
    { "XBS5_ILP32_OFF32_LINTFLAGS", C, _CS_XBS5_ILP32_OFF32_LINTFLAGS },
#endif
#ifdef _SC_XBS5_ILP32_OFFBIG
    { "_XBS5_ILP32_OFFBIG", S, _SC_XBS5_ILP32_OFFBIG },
#endif
#ifdef _CS_XBS5_ILP32_OFFBIG_CFLAGS
    { "XBS5_ILP32_OFFBIG_CFLAGS", C, _CS_XBS5_ILP32_OFFBIG_CFLAGS },
#endif
#ifdef _CS_XBS5_ILP32_OFFBIG_LDFLAGS
    { "XBS5_ILP32_OFFBIG_LDFLAGS", C, _CS_XBS5_ILP32_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_XBS5_ILP32_OFFBIG_LIBS
    { "XBS5_ILP32_OFFBIG_LIBS", C, _CS_XBS5_ILP32_OFFBIG_LIBS },
#endif
#ifdef _CS_XBS5_ILP32_OFFBIG_LINTFLAGS
    { "XBS5_ILP32_OFFBIG_LINTFLAGS", C, _CS_XBS5_ILP32_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_XBS5_LP64_OFF64
    { "_XBS5_LP64_OFF64", S, _SC_XBS5_LP64_OFF64 },
#endif
#ifdef _CS_XBS5_LP64_OFF64_CFLAGS
    { "XBS5_LP64_OFF64_CFLAGS", C, _CS_XBS5_LP64_OFF64_CFLAGS },
#endif
#ifdef _CS_XBS5_LP64_OFF64_LDFLAGS
    { "XBS5_LP64_OFF64_LDFLAGS", C, _CS_XBS5_LP64_OFF64_LDFLAGS },
#endif
#ifdef _CS_XBS5_LP64_OFF64_LIBS
    { "XBS5_LP64_OFF64_LIBS", C, _CS_XBS5_LP64_OFF64_LIBS },
#endif
#ifdef _CS_XBS5_LP64_OFF64_LINTFLAGS
    { "XBS5_LP64_OFF64_LINTFLAGS", C, _CS_XBS5_LP64_OFF64_LINTFLAGS },
#endif
#ifdef _SC_XBS5_LPBIG_OFFBIG
    { "_XBS5_LPBIG_OFFBIG", S, _SC_XBS5_LPBIG_OFFBIG },
#endif
#ifdef _CS_XBS5_LPBIG_OFFBIG_CFLAGS
    { "XBS5_LPBIG_OFFBIG_CFLAGS", C, _CS_XBS5_LPBIG_OFFBIG_CFLAGS },
#endif
#ifdef _CS_XBS5_LPBIG_OFFBIG_LDFLAGS
    { "XBS5_LPBIG_OFFBIG_LDFLAGS", C, _CS_XBS5_LPBIG_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_XBS5_LPBIG_OFFBIG_LIBS
    { "XBS5_LPBIG_OFFBIG_LIBS", C, _CS_XBS5_LPBIG_OFFBIG_LIBS },
#endif
#ifdef _CS_XBS5_LPBIG_OFFBIG_LINTFLAGS
    { "XBS5_LPBIG_OFFBIG_LINTFLAGS", C, _CS_XBS5_LPBIG_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_V6_ILP32_OFF32
    { "_POSIX_V6_ILP32_OFF32", S, _SC_V6_ILP32_OFF32 },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFF32_CFLAGS
    { "POSIX_V6_ILP32_OFF32_CFLAGS", C, _CS_POSIX_V6_ILP32_OFF32_CFLAGS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFF32_LDFLAGS
    { "POSIX_V6_ILP32_OFF32_LDFLAGS", C, _CS_POSIX_V6_ILP32_OFF32_LDFLAGS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFF32_LIBS
    { "POSIX_V6_ILP32_OFF32_LIBS", C, _CS_POSIX_V6_ILP32_OFF32_LIBS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFF32_LINTFLAGS
    { "POSIX_V6_ILP32_OFF32_LINTFLAGS", C, _CS_POSIX_V6_ILP32_OFF32_LINTFLAGS },
#endif
#ifdef _CS_V6_WIDTH_RESTRICTED_ENVS
    { "_POSIX_V6_WIDTH_RESTRICTED_ENVS", C, _CS_V6_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _CS_V6_WIDTH_RESTRICTED_ENVS
    { "POSIX_V6_WIDTH_RESTRICTED_ENVS", C, _CS_V6_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _SC_V6_ILP32_OFFBIG
    { "_POSIX_V6_ILP32_OFFBIG", S, _SC_V6_ILP32_OFFBIG },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFFBIG_CFLAGS
    { "POSIX_V6_ILP32_OFFBIG_CFLAGS", C, _CS_POSIX_V6_ILP32_OFFBIG_CFLAGS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFFBIG_LDFLAGS
    { "POSIX_V6_ILP32_OFFBIG_LDFLAGS", C, _CS_POSIX_V6_ILP32_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFFBIG_LIBS
    { "POSIX_V6_ILP32_OFFBIG_LIBS", C, _CS_POSIX_V6_ILP32_OFFBIG_LIBS },
#endif
#ifdef _CS_POSIX_V6_ILP32_OFFBIG_LINTFLAGS
    { "POSIX_V6_ILP32_OFFBIG_LINTFLAGS", C, _CS_POSIX_V6_ILP32_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_V6_LP64_OFF64
    { "_POSIX_V6_LP64_OFF64", S, _SC_V6_LP64_OFF64 },
#endif
#ifdef _CS_POSIX_V6_LP64_OFF64_CFLAGS
    { "POSIX_V6_LP64_OFF64_CFLAGS", C, _CS_POSIX_V6_LP64_OFF64_CFLAGS },
#endif
#ifdef _CS_POSIX_V6_LP64_OFF64_LDFLAGS
    { "POSIX_V6_LP64_OFF64_LDFLAGS", C, _CS_POSIX_V6_LP64_OFF64_LDFLAGS },
#endif
#ifdef _CS_POSIX_V6_LP64_OFF64_LIBS
    { "POSIX_V6_LP64_OFF64_LIBS", C, _CS_POSIX_V6_LP64_OFF64_LIBS },
#endif
#ifdef _CS_POSIX_V6_LP64_OFF64_LINTFLAGS
    { "POSIX_V6_LP64_OFF64_LINTFLAGS", C, _CS_POSIX_V6_LP64_OFF64_LINTFLAGS },
#endif
#ifdef _SC_V6_LPBIG_OFFBIG
    { "_POSIX_V6_LPBIG_OFFBIG", S, _SC_V6_LPBIG_OFFBIG },
#endif
#ifdef _CS_POSIX_V6_LPBIG_OFFBIG_CFLAGS
    { "POSIX_V6_LPBIG_OFFBIG_CFLAGS", C, _CS_POSIX_V6_LPBIG_OFFBIG_CFLAGS },
#endif
#ifdef _CS_POSIX_V6_LPBIG_OFFBIG_LDFLAGS
    { "POSIX_V6_LPBIG_OFFBIG_LDFLAGS", C, _CS_POSIX_V6_LPBIG_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_POSIX_V6_LPBIG_OFFBIG_LIBS
    { "POSIX_V6_LPBIG_OFFBIG_LIBS", C, _CS_POSIX_V6_LPBIG_OFFBIG_LIBS },
#endif
#ifdef _CS_POSIX_V6_LPBIG_OFFBIG_LINTFLAGS
    { "POSIX_V6_LPBIG_OFFBIG_LINTFLAGS", C, _CS_POSIX_V6_LPBIG_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_V7_ILP32_OFF32
    { "_POSIX_V7_ILP32_OFF32", S, _SC_V7_ILP32_OFF32 },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFF32_CFLAGS
    { "POSIX_V7_ILP32_OFF32_CFLAGS", C, _CS_POSIX_V7_ILP32_OFF32_CFLAGS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFF32_LDFLAGS
    { "POSIX_V7_ILP32_OFF32_LDFLAGS", C, _CS_POSIX_V7_ILP32_OFF32_LDFLAGS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFF32_LIBS
    { "POSIX_V7_ILP32_OFF32_LIBS", C, _CS_POSIX_V7_ILP32_OFF32_LIBS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFF32_LINTFLAGS
    { "POSIX_V7_ILP32_OFF32_LINTFLAGS", C, _CS_POSIX_V7_ILP32_OFF32_LINTFLAGS },
#endif
#ifdef _CS_V7_WIDTH_RESTRICTED_ENVS
    { "_POSIX_V7_WIDTH_RESTRICTED_ENVS", C, _CS_V7_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _CS_V7_WIDTH_RESTRICTED_ENVS
    { "POSIX_V7_WIDTH_RESTRICTED_ENVS", C, _CS_V7_WIDTH_RESTRICTED_ENVS },
#endif
#ifdef _SC_V7_ILP32_OFFBIG
    { "_POSIX_V7_ILP32_OFFBIG", S, _SC_V7_ILP32_OFFBIG },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFFBIG_CFLAGS
    { "POSIX_V7_ILP32_OFFBIG_CFLAGS", C, _CS_POSIX_V7_ILP32_OFFBIG_CFLAGS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFFBIG_LDFLAGS
    { "POSIX_V7_ILP32_OFFBIG_LDFLAGS", C, _CS_POSIX_V7_ILP32_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFFBIG_LIBS
    { "POSIX_V7_ILP32_OFFBIG_LIBS", C, _CS_POSIX_V7_ILP32_OFFBIG_LIBS },
#endif
#ifdef _CS_POSIX_V7_ILP32_OFFBIG_LINTFLAGS
    { "POSIX_V7_ILP32_OFFBIG_LINTFLAGS", C, _CS_POSIX_V7_ILP32_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_V7_LP64_OFF64
    { "_POSIX_V7_LP64_OFF64", S, _SC_V7_LP64_OFF64 },
#endif
#ifdef _CS_POSIX_V7_LP64_OFF64_CFLAGS
    { "POSIX_V7_LP64_OFF64_CFLAGS", C, _CS_POSIX_V7_LP64_OFF64_CFLAGS },
#endif
#ifdef _CS_POSIX_V7_LP64_OFF64_LDFLAGS
    { "POSIX_V7_LP64_OFF64_LDFLAGS", C, _CS_POSIX_V7_LP64_OFF64_LDFLAGS },
#endif
#ifdef _CS_POSIX_V7_LP64_OFF64_LIBS
    { "POSIX_V7_LP64_OFF64_LIBS", C, _CS_POSIX_V7_LP64_OFF64_LIBS },
#endif
#ifdef _CS_POSIX_V7_LP64_OFF64_LINTFLAGS
    { "POSIX_V7_LP64_OFF64_LINTFLAGS", C, _CS_POSIX_V7_LP64_OFF64_LINTFLAGS },
#endif
#ifdef _SC_V7_LPBIG_OFFBIG
    { "_POSIX_V7_LPBIG_OFFBIG", S, _SC_V7_LPBIG_OFFBIG },
#endif
#ifdef _CS_POSIX_V7_LPBIG_OFFBIG_CFLAGS
    { "POSIX_V7_LPBIG_OFFBIG_CFLAGS", C, _CS_POSIX_V7_LPBIG_OFFBIG_CFLAGS },
#endif
#ifdef _CS_POSIX_V7_LPBIG_OFFBIG_LDFLAGS
    { "POSIX_V7_LPBIG_OFFBIG_LDFLAGS", C, _CS_POSIX_V7_LPBIG_OFFBIG_LDFLAGS },
#endif
#ifdef _CS_POSIX_V7_LPBIG_OFFBIG_LIBS
    { "POSIX_V7_LPBIG_OFFBIG_LIBS", C, _CS_POSIX_V7_LPBIG_OFFBIG_LIBS },
#endif
#ifdef _CS_POSIX_V7_LPBIG_OFFBIG_LINTFLAGS
    { "POSIX_V7_LPBIG_OFFBIG_LINTFLAGS", C, _CS_POSIX_V7_LPBIG_OFFBIG_LINTFLAGS },
#endif
#ifdef _SC_ADVISORY_INFO
    { "_POSIX_ADVISORY_INFO", S, _SC_ADVISORY_INFO },
#endif
#ifdef _SC_BARRIERS
    { "_POSIX_BARRIERS", S, _SC_BARRIERS },
#endif
#ifdef _SC_BASE
    { "_POSIX_BASE", S, _SC_BASE },
#endif
#ifdef _SC_C_LANG_SUPPORT
    { "_POSIX_C_LANG_SUPPORT", S, _SC_C_LANG_SUPPORT },
#endif
#ifdef _SC_C_LANG_SUPPORT_R
    { "_POSIX_C_LANG_SUPPORT_R", S, _SC_C_LANG_SUPPORT_R },
#endif
#ifdef _SC_CLOCK_SELECTION
    { "_POSIX_CLOCK_SELECTION", S, _SC_CLOCK_SELECTION },
#endif
#ifdef _SC_CPUTIME
    { "_POSIX_CPUTIME", S, _SC_CPUTIME },
#endif
#ifdef _SC_THREAD_CPUTIME
    { "_POSIX_THREAD_CPUTIME", S, _SC_THREAD_CPUTIME },
#endif
#ifdef _SC_DEVICE_SPECIFIC
    { "_POSIX_DEVICE_SPECIFIC", S, _SC_DEVICE_SPECIFIC },
#endif
#ifdef _SC_DEVICE_SPECIFIC_R
    { "_POSIX_DEVICE_SPECIFIC_R", S, _SC_DEVICE_SPECIFIC_R },
#endif
#ifdef _SC_FD_MGMT
    { "_POSIX_FD_MGMT", S, _SC_FD_MGMT },
#endif
#ifdef _SC_FIFO
    { "_POSIX_FIFO", S, _SC_FIFO },
#endif
#ifdef _SC_PIPE
    { "_POSIX_PIPE", S, _SC_PIPE },
#endif
#ifdef _SC_FILE_ATTRIBUTES
    { "_POSIX_FILE_ATTRIBUTES", S, _SC_FILE_ATTRIBUTES },
#endif
#ifdef _SC_FILE_LOCKING
    { "_POSIX_FILE_LOCKING", S, _SC_FILE_LOCKING },
#endif
#ifdef _SC_FILE_SYSTEM
    { "_POSIX_FILE_SYSTEM", S, _SC_FILE_SYSTEM },
#endif
#ifdef _SC_MONOTONIC_CLOCK
    { "_POSIX_MONOTONIC_CLOCK", S, _SC_MONOTONIC_CLOCK },
#endif
#ifdef _SC_MULTI_PROCESS
    { "_POSIX_MULTI_PROCESS", S, _SC_MULTI_PROCESS },
#endif
#ifdef _SC_SINGLE_PROCESS
    { "_POSIX_SINGLE_PROCESS", S, _SC_SINGLE_PROCESS },
#endif
#ifdef _SC_NETWORKING
    { "_POSIX_NETWORKING", S, _SC_NETWORKING },
#endif
#ifdef _SC_READER_WRITER_LOCKS
    { "_POSIX_READER_WRITER_LOCKS", S, _SC_READER_WRITER_LOCKS },
#endif
#ifdef _SC_SPIN_LOCKS
    { "_POSIX_SPIN_LOCKS", S, _SC_SPIN_LOCKS },
#endif
#ifdef _SC_REGEXP
    { "_POSIX_REGEXP", S, _SC_REGEXP },
#endif
#ifdef _SC_REGEX_VERSION
    { "_REGEX_VERSION", S, _SC_REGEX_VERSION },
#endif
#ifdef _SC_SHELL
    { "_POSIX_SHELL", S, _SC_SHELL },
#endif
#ifdef _SC_SIGNALS
    { "_POSIX_SIGNALS", S, _SC_SIGNALS },
#endif
#ifdef _SC_SPAWN
    { "_POSIX_SPAWN", S, _SC_SPAWN },
#endif
#ifdef _SC_SPORADIC_SERVER
    { "_POSIX_SPORADIC_SERVER", S, _SC_SPORADIC_SERVER },
#endif
#ifdef _SC_THREAD_SPORADIC_SERVER
    { "_POSIX_THREAD_SPORADIC_SERVER", S, _SC_THREAD_SPORADIC_SERVER },
#endif
#ifdef _SC_SYSTEM_DATABASE
    { "_POSIX_SYSTEM_DATABASE", S, _SC_SYSTEM_DATABASE },
#endif
#ifdef _SC_SYSTEM_DATABASE_R
    { "_POSIX_SYSTEM_DATABASE_R", S, _SC_SYSTEM_DATABASE_R },
#endif
#ifdef _SC_TIMEOUTS
    { "_POSIX_TIMEOUTS", S, _SC_TIMEOUTS },
#endif
#ifdef _SC_TYPED_MEMORY_OBJECTS
    { "_POSIX_TYPED_MEMORY_OBJECTS", S, _SC_TYPED_MEMORY_OBJECTS },
#endif
#ifdef _SC_USER_GROUPS
    { "_POSIX_USER_GROUPS", S, _SC_USER_GROUPS },
#endif
#ifdef _SC_USER_GROUPS_R
    { "_POSIX_USER_GROUPS_R", S, _SC_USER_GROUPS_R },
#endif
#ifdef _SC_2_PBS
    { "POSIX2_PBS", S, _SC_2_PBS },
#endif
#ifdef _SC_2_PBS_ACCOUNTING
    { "POSIX2_PBS_ACCOUNTING", S, _SC_2_PBS_ACCOUNTING },
#endif
#ifdef _SC_2_PBS_LOCATE
    { "POSIX2_PBS_LOCATE", S, _SC_2_PBS_LOCATE },
#endif
#ifdef _SC_2_PBS_TRACK
    { "POSIX2_PBS_TRACK", S, _SC_2_PBS_TRACK },
#endif
#ifdef _SC_2_PBS_MESSAGE
    { "POSIX2_PBS_MESSAGE", S, _SC_2_PBS_MESSAGE },
#endif
#ifdef _SC_SYMLOOP_MAX
    { "SYMLOOP_MAX", S, _SC_SYMLOOP_MAX },
#endif
#ifdef _SC_STREAM_MAX
    { "STREAM_MAX", S, _SC_STREAM_MAX },
#endif
#ifdef _SC_AIO_LISTIO_MAX
    { "AIO_LISTIO_MAX", S, _SC_AIO_LISTIO_MAX },
#endif
#ifdef _SC_AIO_MAX
    { "AIO_MAX", S, _SC_AIO_MAX },
#endif
#ifdef _SC_AIO_PRIO_DELTA_MAX
    { "AIO_PRIO_DELTA_MAX", S, _SC_AIO_PRIO_DELTA_MAX },
#endif
#ifdef _SC_DELAYTIMER_MAX
    { "DELAYTIMER_MAX", S, _SC_DELAYTIMER_MAX },
#endif
#ifdef _SC_HOST_NAME_MAX
    { "HOST_NAME_MAX", S, _SC_HOST_NAME_MAX },
#endif
#ifdef _SC_LOGIN_NAME_MAX
    { "LOGIN_NAME_MAX", S, _SC_LOGIN_NAME_MAX },
#endif
#ifdef _SC_MQ_OPEN_MAX
    { "MQ_OPEN_MAX", S, _SC_MQ_OPEN_MAX },
#endif
#ifdef _SC_MQ_PRIO_MAX
    { "MQ_PRIO_MAX", S, _SC_MQ_PRIO_MAX },
#endif
#ifdef _SC_DEVICE_IO
    { "_POSIX_DEVICE_IO", S, _SC_DEVICE_IO },
#endif
#ifdef _SC_TRACE
    { "_POSIX_TRACE", S, _SC_TRACE },
#endif
#ifdef _SC_TRACE_EVENT_FILTER
    { "_POSIX_TRACE_EVENT_FILTER", S, _SC_TRACE_EVENT_FILTER },
#endif
#ifdef _SC_TRACE_INHERIT
    { "_POSIX_TRACE_INHERIT", S, _SC_TRACE_INHERIT },
#endif
#ifdef _SC_TRACE_LOG
    { "_POSIX_TRACE_LOG", S, _SC_TRACE_LOG },
#endif
#ifdef _SC_RTSIG_MAX
    { "RTSIG_MAX", S, _SC_RTSIG_MAX },
#endif
#ifdef _SC_SEM_NSEMS_MAX
    { "SEM_NSEMS_MAX", S, _SC_SEM_NSEMS_MAX },
#endif
#ifdef _SC_SEM_VALUE_MAX
    { "SEM_VALUE_MAX", S, _SC_SEM_VALUE_MAX },
#endif
#ifdef _SC_SIGQUEUE_MAX
    { "SIGQUEUE_MAX", S, _SC_SIGQUEUE_MAX },
#endif
#ifdef _PC_FILESIZEBITS
    { "FILESIZEBITS", P, _PC_FILESIZEBITS },
#endif
#ifdef _PC_ALLOC_SIZE_MIN
    { "POSIX_ALLOC_SIZE_MIN", P, _PC_ALLOC_SIZE_MIN },
#endif
#ifdef _PC_REC_INCR_XFER_SIZE
    { "POSIX_REC_INCR_XFER_SIZE", P, _PC_REC_INCR_XFER_SIZE },
#endif
#ifdef _PC_REC_MAX_XFER_SIZE
    { "POSIX_REC_MAX_XFER_SIZE", P, _PC_REC_MAX_XFER_SIZE },
#endif
#ifdef _PC_REC_MIN_XFER_SIZE
    { "POSIX_REC_MIN_XFER_SIZE", P, _PC_REC_MIN_XFER_SIZE },
#endif
#ifdef _PC_REC_XFER_ALIGN
    { "POSIX_REC_XFER_ALIGN", P, _PC_REC_XFER_ALIGN },
#endif
#ifdef _PC_SYMLINK_MAX
    { "SYMLINK_MAX", P, _PC_SYMLINK_MAX },
#endif
#ifdef _CS_GNU_LIBC_VERSION
    { "GNU_LIBC_VERSION", C, _CS_GNU_LIBC_VERSION },
#endif
#ifdef _CS_GNU_LIBPTHREAD_VERSION
    { "GNU_LIBPTHREAD_VERSION", C, _CS_GNU_LIBPTHREAD_VERSION },
#endif
#ifdef _PC_2_SYMLINKS
    { "POSIX2_SYMLINKS", P, _PC_2_SYMLINKS },
#endif
#ifdef _SC_LEVEL1_ICACHE_SIZE
    { "LEVEL1_ICACHE_SIZE", S, _SC_LEVEL1_ICACHE_SIZE },
#endif
#ifdef _SC_LEVEL1_ICACHE_ASSOC
    { "LEVEL1_ICACHE_ASSOC", S, _SC_LEVEL1_ICACHE_ASSOC },
#endif
#ifdef _SC_LEVEL1_ICACHE_LINESIZE
    { "LEVEL1_ICACHE_LINESIZE", S, _SC_LEVEL1_ICACHE_LINESIZE },
#endif
#ifdef _SC_LEVEL1_DCACHE_SIZE
    { "LEVEL1_DCACHE_SIZE", S, _SC_LEVEL1_DCACHE_SIZE },
#endif
#ifdef _SC_LEVEL1_DCACHE_ASSOC
    { "LEVEL1_DCACHE_ASSOC", S, _SC_LEVEL1_DCACHE_ASSOC },
#endif
#ifdef _SC_LEVEL1_DCACHE_LINESIZE
    { "LEVEL1_DCACHE_LINESIZE", S, _SC_LEVEL1_DCACHE_LINESIZE },
#endif
#ifdef _SC_LEVEL2_CACHE_SIZE
    { "LEVEL2_CACHE_SIZE", S, _SC_LEVEL2_CACHE_SIZE },
#endif
#ifdef _SC_LEVEL2_CACHE_ASSOC
    { "LEVEL2_CACHE_ASSOC", S, _SC_LEVEL2_CACHE_ASSOC },
#endif
#ifdef _SC_LEVEL2_CACHE_LINESIZE
    { "LEVEL2_CACHE_LINESIZE", S, _SC_LEVEL2_CACHE_LINESIZE },
#endif
#ifdef _SC_LEVEL3_CACHE_SIZE
    { "LEVEL3_CACHE_SIZE", S, _SC_LEVEL3_CACHE_SIZE },
#endif
#ifdef _SC_LEVEL3_CACHE_ASSOC
    { "LEVEL3_CACHE_ASSOC", S, _SC_LEVEL3_CACHE_ASSOC },
#endif
#ifdef _SC_LEVEL3_CACHE_LINESIZE
    { "LEVEL3_CACHE_LINESIZE", S, _SC_LEVEL3_CACHE_LINESIZE },
#endif
#ifdef _SC_LEVEL4_CACHE_SIZE
    { "LEVEL4_CACHE_SIZE", S, _SC_LEVEL4_CACHE_SIZE },
#endif
#ifdef _SC_LEVEL4_CACHE_ASSOC
    { "LEVEL4_CACHE_ASSOC", S, _SC_LEVEL4_CACHE_ASSOC },
#endif
#ifdef _SC_LEVEL4_CACHE_LINESIZE
    { "LEVEL4_CACHE_LINESIZE", S, _SC_LEVEL4_CACHE_LINESIZE },
#endif
#ifdef _SC_IPV6
    { "IPV6", S, _SC_IPV6 },
#endif
#ifdef _SC_RAW_SOCKETS
    { "RAW_SOCKETS", S, _SC_RAW_SOCKETS },
#endif
#ifdef _SC_IPV6
    { "_POSIX_IPV6", S, _SC_IPV6 },
#endif
#ifdef _SC_RAW_SOCKETS
    { "_POSIX_RAW_SOCKETS", S, _SC_RAW_SOCKETS },
#endif
    { NULL, S, 0 }
};

static int
gc_usage (void)
{
    fputs ("Usage: getconf [-v specification] variable_name [pathname]\n"
           "       getconf -a [pathname]\n", stderr);
    return 2;
}

static int
gc_show (const struct gc_var *v, const char *path, int all)
{
    if (all) printf ("%-35s", v->name);
    if (v->source == C) {
        size_t size = confstr (v->selector, NULL, 0);
        if (!size) { puts (all ? "" : "undefined"); return 0; }
        char *s = xmalloc (size);
        s[0] = 0;
        confstr (v->selector, s, size);
        if (strstr (v->name, "XBS5_WIDTH")) {
            char *p = s, *next;
            while ((next = strstr (p, "POSIX_V6_"))) {
                printf ("%.*sXBS5_", (int)(next - p), p);
                p = next + 9;
            }
            puts (p);
        } else puts (s);
        free (s);
        return 0;
    }
    errno = 0;
    long val = v->source == P ? pathconf (path, v->selector) : sysconf (v->selector);
    if (!strcmp (v->name, "ULONG_MAX")) printf ("%lu\n", ULONG_MAX);
    else if (val != -1) printf ("%ld\n", val);
    else if (!all && errno && v->source == P) {
        fprintf (stderr, "getconf: pathconf: %s: %s\n", path, strerror (errno));
        return 3;
    } else puts (all ? "" : "undefined");
    return 0;
}

int
getconf_builtin (WORD_LIST *list)
{
    if (list && !strcmp (list->word->word, "--help")) {
        puts ("Usage: getconf [-v SPEC] VAR\n  or:  getconf [-v SPEC] PATH_VAR PATH\n"
              "  or:  getconf -a [PATH]\n\nQuery a system or file limit, or list all values with -a.");
        return 0;
    }
    if (list && !strcmp (list->word->word, "--version")) {
        puts ("getconf (Debian GLIBC 2.41-12+deb13u6) 2.41");
        return 0;
    }
    if (list && !strncmp (list->word->word, "-v", 2)) {
        if (!list->word->word[2]) list = list->next;
        if (!list) return gc_usage ();
        list = list->next;
    }
    int ended = list && !strcmp (list->word->word, "--");
    if (ended) list = list->next;
    if (!list || (list->next && list->next->next)) return gc_usage ();
    const char *name = list->word->word;
    const char *path = list->next ? list->next->word->word : NULL;
    int all = !ended && !strcmp (name, "-a");
    for (const struct gc_var *v = variables; v->name; v++) {
        if (all) gc_show (v, path ? path : "/", 1);
        else if (!strcmp (v->name, name) ||
                 (!strncmp (v->name, "_POSIX_", 7) && !strcmp (v->name + 7, name))) {
            if ((v->source == P) != !!path) return gc_usage ();
            return gc_show (v, path, 0);
        }
    }
    if (all) return 0;
    /* Additional integer limits exposed by the original builtin. */
    if (!path) {
#define GC_LIMIT(n,fmt) if (!strcmp (name, #n)) { printf (fmt "\n", n); return 0; }
        GC_LIMIT (LONG_MIN, "%ld")
        GC_LIMIT (LONG_MAX, "%ld")
        GC_LIMIT (LLONG_MIN, "%lld")
        GC_LIMIT (LLONG_MAX, "%lld")
        GC_LIMIT (ULLONG_MAX, "%llu")
        GC_LIMIT (SIZE_MAX, "%zu")
#undef GC_LIMIT
        if (!strcmp (name, "INT_BIT")) { printf ("%zu\n", sizeof (int) * CHAR_BIT); return 0; }
    }
    fprintf (stderr, "getconf: Unrecognized variable `%s'\n", name);
    return 2;
}

char *getconf_doc[] = { "Query a configuration variable or list all variables with -a.", NULL };
struct builtin getconf_struct = {
    "getconf", getconf_builtin, BUILTIN_ENABLED, getconf_doc, "getconf [-v SPEC] VAR [PATH] | getconf -a [PATH]", 0
};
