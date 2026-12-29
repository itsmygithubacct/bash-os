/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Adapted from strace 4.25: set qualification (basic_filters.c,
 * filter_qualify.c), descriptor matching (pathtrace.c), thread exec
 * handoff (strace.c), request fields (ioctl.c), arrays and flags
 * (poll.c, io.c, net.c, msghdr.c, flock.c), stat timestamps
 * (print_struct_stat.c).
 *
 * Copyright (c) 2016 Dmitry V. Levin <ldv@altlinux.org>
 * Copyright (c) 2016-2018 The strace developers.
 * Copyright (c) 2011 Comtrol Corp.
 * Copyright (c) 2011-2018 The strace developers.
 * Copyright (c) 1991, 1992 Paul Kranenburg <pk@cs.few.eur.nl>
 * Copyright (c) 1993 Branko Lankester <branko@hacktic.nl>
 * Copyright (c) 1993, 1994, 1995, 1996 Rick Sladkey <jrs@world.std.com>
 * Copyright (c) 1996-1999 Wichert Akkerman <wichert@cistron.nl>
 * Copyright (c) 1999-2018 The strace developers.
 * Copyright (c) 1996-2001 Wichert Akkerman <wichert@cistron.nl>
 * Copyright (c) 1996-2000 Wichert Akkerman <wichert@cistron.nl>
 * Copyright (c) 2005-2016 Dmitry V. Levin <ldv@altlinux.org>
 * Copyright (c) 1999-2017 The strace developers.
 * Copyright (c) 1999-2003 Ulrich Drepper <drepper@redhat.com>
 * Copyright (c) 2004 David S. Miller <davem@nuts.davemloft.net>
 * Copyright (c) 2003-2005 Roland McGrath <roland@redhat.com>
 * Copyright (c) 2007 Jan Kratochvil <jan.kratochvil@redhat.com>
 * Copyright (c) 2009 Denys Vlasenko <dvlasenk@redhat.com>
 * Copyright (c) 2009-2010 Andreas Schwab <schwab@linux-m68k.org>
 * Copyright (c) 2012 H.J. Lu <hongjiu.lu@intel.com>
 * Copyright (c) 2016-2017 The strace developers.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* Native Linux syscall tracer. The tracer, its options and its wait queue
   live in a private process. Only tracees share the output stream. */
#include <config.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <time.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sched.h>
#include <regex.h>

#include <pwd.h>
#include <grp.h>
#include <elf.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/ioctl.h>
/* musl supplies the request constructors but not the field extractors.
   Use the target kernel's layout for both when decoding a request. */
#ifndef _IOC_DIR
# undef _IOC
# undef _IOC_NONE
# undef _IOC_READ
# undef _IOC_WRITE
# undef _IO
# undef _IOR
# undef _IOW
# undef _IOWR
# include <linux/ioctl.h>
#endif
#include <sys/un.h>
#include <arpa/inet.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"
static WORD_LIST *arguments;
#include "signal-names.h"
#include "elf-read.h"
#include "bashcred_privdrop.h"

typedef unsigned long Word;
typedef unsigned char Set[512];
typedef struct { const char *name, *fmt; } Call;
static Call calls[512];

static void
init_calls(void)
{
#ifdef __aarch64__
#define SC(x,a,n,f) if (a >= 0) calls[a] = (Call){#n,f};
#else
#define SC(x,a,n,f) if (x >= 0) calls[x] = (Call){#n,f};
#endif
#include "strace-calls.h"
#undef SC
}

#define EN(name) { #name, name }
static const struct { const char *name; int number; } en_table[] = {
    EN (EPERM), EN (ENOENT), EN (ESRCH), EN (EINTR), EN (EIO), EN (ENXIO), EN (E2BIG), EN (ENOEXEC), EN (EBADF), EN (ECHILD),
    EN (EAGAIN), EN (ENOMEM), EN (EACCES), EN (EFAULT), EN (ENOTBLK), EN (EBUSY), EN (EEXIST), EN (EXDEV), EN (ENODEV),
    EN (ENOTDIR), EN (EISDIR), EN (EINVAL), EN (ENFILE), EN (EMFILE), EN (ENOTTY), EN (ETXTBSY), EN (EFBIG), EN (ENOSPC),
    EN (ESPIPE), EN (EROFS), EN (EMLINK), EN (EPIPE), EN (EDOM), EN (ERANGE), EN (EDEADLK), EN (ENAMETOOLONG), EN (ENOLCK),
    EN (ENOSYS), EN (ENOTEMPTY), EN (ELOOP), EN (EWOULDBLOCK), EN (ENOMSG), EN (EIDRM), EN (ECHRNG), EN (EL2NSYNC),
    EN (EL3HLT), EN (EL3RST), EN (ELNRNG), EN (EUNATCH), EN (ENOCSI), EN (EL2HLT), EN (EBADE), EN (EBADR), EN (EXFULL),
    EN (ENOANO), EN (EBADRQC), EN (EBADSLT), EN (EDEADLOCK), EN (EBFONT), EN (ENOSTR), EN (ENODATA), EN (ETIME), EN (ENOSR),
    EN (ENONET), EN (ENOPKG), EN (EREMOTE), EN (ENOLINK), EN (EADV), EN (ESRMNT), EN (ECOMM), EN (EPROTO), EN (EMULTIHOP),
    EN (EDOTDOT), EN (EBADMSG), EN (EOVERFLOW), EN (ENOTUNIQ), EN (EBADFD), EN (EREMCHG), EN (ELIBACC), EN (ELIBBAD),
    EN (ELIBSCN), EN (ELIBMAX), EN (ELIBEXEC), EN (EILSEQ), EN (ERESTART), EN (ESTRPIPE), EN (EUSERS), EN (ENOTSOCK),
    EN (EDESTADDRREQ), EN (EMSGSIZE), EN (EPROTOTYPE), EN (ENOPROTOOPT), EN (EPROTONOSUPPORT), EN (ESOCKTNOSUPPORT),
    EN (EOPNOTSUPP), EN (EPFNOSUPPORT), EN (EAFNOSUPPORT), EN (EADDRINUSE), EN (EADDRNOTAVAIL), EN (ENETDOWN), EN (ENETUNREACH),
    EN (ENETRESET), EN (ECONNABORTED), EN (ECONNRESET), EN (ENOBUFS), EN (EISCONN), EN (ENOTCONN), EN (ESHUTDOWN),
    EN (ETOOMANYREFS), EN (ETIMEDOUT), EN (ECONNREFUSED), EN (EHOSTDOWN), EN (EHOSTUNREACH), EN (EALREADY), EN (EINPROGRESS),
    EN (ESTALE), EN (EUCLEAN), EN (ENOTNAM), EN (ENAVAIL), EN (EISNAM), EN (EREMOTEIO), EN (EDQUOT), EN (ENOMEDIUM),
    EN (EMEDIUMTYPE), EN (ECANCELED), EN (ENOKEY), EN (EKEYEXPIRED), EN (EKEYREVOKED), EN (EKEYREJECTED), EN (EOWNERDEAD),
    EN (ENOTRECOVERABLE), EN (ERFKILL), EN (EHWPOISON), EN (ENOTSUP)
};
enum { EN_COUNT = sizeof en_table / sizeof *en_table };
#undef EN

typedef struct {
    unsigned first, last, step;
    int replace, sig, delayed;
    long result, before, after;
} Injection;

typedef struct {
    int nr;
    long count, errors;
    int64_t total, min, max;
} Stat;

typedef struct Task {
    struct Task *next;
    pid_t pid;
    FILE *out;
    Word a[6], ip, sp;
    int nr, active, show, split, injected, attached, newborn;
    char unknown[48], *head, *exit_stack;
    Call call;
    int64_t start, cpu;
    unsigned socklen, hits[512];
} Task;

static struct {
    Set trace, raw, abbrev, verbose, signals;
    Injection inject[512];
    Stat stats[512];
    int follow, separate, append, quiet, summary, wall, sort, columns[10];
    int align, limit, hex, style, fd, number, ip, absolute, relative, duration;
    int status, interrupt, forcepid, kill_exit, stack, frames, seccomp, daemon;
    int absolute_digits, relative_digits, duration_digits, custom_columns;
    int fd_explicit, quiet_explicit;
    int detach, comm, debug, count, npaths, npids, nenv;
    long maxcalls, overhead;
    char *output, *user, *argv0, **paths, **env, *fds, *reads, *writes;
    pid_t *pids, root;
    FILE *out;
    Task *tasks, *pending;
    int64_t previous;
} opt = { .align=40, .limit=32, .status=31, .frames=256, .maxcalls=LONG_MAX,
          .columns={1,2,5,6,7,8} };

static void __attribute__((noreturn,format(printf,2,3)))
fail(int hint, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("strace: ", stderr);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    if (hint) fputs("Try 'strace -h' for more information.\n", stderr);
    _exit(1);
}

static long
number(const char *s)
{
    char *end;
    if (!s || !isdigit((unsigned char)*s)) return -1;
    errno = 0;
    long v = strtol(s, &end, 10);
    return errno || *end ? -1 : v;
}

static const char *
signame_of(int n)
{
    static char names[65][20];
    if (n < 0 || n > 64) return "?";
    if (!names[n][0]) {
        if (n == 0) return "0";
        if (n == SIGIO) return "SIGIO";
        if (n == 32) return "SIGRTMIN";
        if (n > 32) snprintf(names[n], 20, "SIGRT_%d", n-32);
        else for (int i=0; i<SK_SIGNALS; i++)
            if (sk_signals[i].number == n) snprintf(names[n], 20, "SIG%s", sk_signals[i].name);
    }
    return names[n];
}

static int
in_list(const char *list, const char *s)
{
    size_t n = strlen(s);
    while (*list) {
        size_t len = strcspn(list, ",");
        if (len == n && !memcmp(list, s, n)) return 1;
        list += len;
        if (*list) list++;
    }
    return 0;
}

#define EQ(a,b) (!strcmp((a),(b)))
#define IS(s) EQ(name,s)
#define ONE(s) in_list(s,name)
static int
class_match(const char *group, Call c)
{
    const char *name = c.name;
    if (*group == '%') group++;
    else if (!in_list("file,desc,process,memory,ipc,network,signal",group)) return 0;
    if (EQ(group,"file")) return strchr(c.fmt,'p') != NULL || IS("getcwd");
    if (EQ(group,"desc") && class_match("network",c)) return 0;
    if (EQ(group,"desc")) return strpbrk(c.fmt,"fDL") || ONE("open,creat,select,pselect6,eventfd,eventfd2,epoll_create,epoll_create1,inotify_init,inotify_init1,memfd_create,timerfd_create");
    if (EQ(group,"process")) return ONE("clone,clone3,fork,vfork,execve,execveat,exit,exit_group,wait4,waitid,kill,tkill,tgkill,pidfd_open,pidfd_send_signal");
    if (EQ(group,"net") || EQ(group,"network")) return ONE("socket,socketpair,bind,connect,listen,accept,accept4,getsockname,getpeername,getsockopt,setsockopt,sendto,recvfrom,sendmsg,recvmsg,sendmmsg,recvmmsg,shutdown");
    if (EQ(group,"signal")) return !strncmp(name,"rt_sig",6) || ONE("kill,tgkill,tkill,pause,sigaltstack,signalfd,signalfd4,rt_tgsigqueueinfo,pidfd_send_signal");
    if (EQ(group,"memory")) return ONE("brk,mmap,munmap,mremap,mprotect,msync,mincore,madvise,mlock,munlock,mlockall,munlockall,mlock2,shmat,shmdt,mbind,get_mempolicy,set_mempolicy,pkey_mprotect,remap_file_pages,mseal");
    if (EQ(group,"ipc")) return !strncmp(name,"sem",3) || !strncmp(name,"shm",3) || !strncmp(name,"msg",3) || !strncmp(name,"mq_",3);
    if (EQ(group,"creds")) return strstr(name,"uid") || strstr(name,"gid") || ONE("getgroups,setgroups,capget,capset,prctl");
    if (EQ(group,"clock")) return ONE("time,gettimeofday,settimeofday,adjtimex,clock_gettime,clock_settime,clock_adjtime,clock_getres");
    if (EQ(group,"pure")) return ONE("getpid,getppid,gettid,getuid,getgid,geteuid,getegid,getpgrp");
    if (EQ(group,"%stat")) return ONE("stat,lstat,fstat,newfstatat,statx");
    if (EQ(group,"fstat")) return ONE("fstat,newfstatat,statx");
    if (EQ(group,"%statfs")) return ONE("statfs,fstatfs");
    return 0;
}

static int
trace_signal_number(const char *s)
{
    long n=number(s);
    if (n>=0) return n<=255?(int)n:-1;
    if (!strncasecmp(s,"SIG",3)) s+=3;
    for (int i=1; i<=64; i++)
        if (!strcasecmp(s,signame_of(i)+3)) return i;
    return -1;
}

/* Empty fields are separators. A list entirely made of them is invalid. */
static int
set_start(const char **arg, const char *what)
{
    const char *s=*arg;
    int invert=0;
    while (*s=='!') { invert^=1; s++; }
    if (!s[strspn(s,",")]) fail(0,"invalid %s '%s'",what,*arg);
    *arg=s;
    return invert;
}

static void
parse_set(Set set, const char *arg, int signals)
{
    int invert=set_start(&arg,signals?"signal":"system call");
    memset(set,invert,sizeof(Set));
    if (EQ(arg,"none")) return;
    if (EQ(arg,"all")) { memset(set,!invert,sizeof(Set)); return; }
    char *copy=strdup(arg), *rest=copy, *s;
    if (!copy) fail(0,"out of memory");
    while ((s=strsep(&rest,","))) {
        if (!*s) continue;
        if (signals) {
            int sig=trace_signal_number(s);
            if (sig<0) fail(0,"invalid signal '%s'",s);
            set[sig]=!invert;
            continue;
        }
        int optional=*s=='?', native=1;
        s+=strspn(s,"?");
        char *abi=strrchr(s,'@');
        if (abi) {
            if (!in_list("64,32,x32",abi+1))
                fail(1,"incorrect personality designator '%s' in qualification '%s'",abi+1,s);
            native=EQ(abi+1,sizeof(Word)==8?"64":"32");
            *abi=0;
        }
        regex_t re;
        int regex=*s=='/', found=0;
        if (regex) {
            int rc=regcomp(&re,s+1,REG_EXTENDED|REG_NOSUB);
            if (rc) {
                char error[512];
                regerror(rc,&re,error,sizeof(error));
                fail(0,"regcomp: %s: %s",s+1,error);
            }
        }
        long nr=number(s);
        if (nr>=0) {
            /* x32 has a second block of calls above the native table. */
            found=nr<=466 || (nr>=512 && nr<=547 && (!abi || EQ(abi+1,"x32")));
            if (native && nr<=466) set[nr]=!invert;
        } else if (EQ(s,"all")) {
            if (native) memset(set,!invert,sizeof(Set));
            found=1;
        } else {
            for (int i=0; i<512; i++) {
                Call c=calls[i];
                if (!c.name) continue;
                if (regex ? regexec(&re,c.name,0,NULL,0)==0 :
                    EQ(s,c.name) || class_match(s,c) ||
                    (*s=='%' && EQ(s+1,c.name) && in_list("stat,lstat,statfs,fstatfs",c.name))) {
                    if (native) set[i]=!invert;
                    found=1;
                }
            }
        }
        if (regex) regfree(&re);
        if (abi) *abi='@';
        if (!found && !optional && !in_list("%stat,%lstat,%statfs,%fstatfs",s))
            fail(0,"invalid system call '%s'",s);
    }
    free(copy);
}

static long
microseconds(char *s)
{
    char *end;
    if (!strncasecmp(s,"0x",2)) return -1;
    double val = strtod(s,&end);
    if (end == s) return -1;
    if (EQ(end,"s")) val *= 1000000;
    else if (EQ(end,"ms")) val *= 1000;
    else if (EQ(end,"ns")) val /= 1000;
    else if (*end && !EQ(end,"us")) return -1;
    return val >= 0 && val <= INT_MAX ? (long)val : -1;
}

static void
injection(const char *arg, int fault)
{
    char *copy = strdup(arg), *rest = copy, *which = strsep(&rest,":"), *s;
    Injection rule = {.first=1,.last=UINT_MAX,.step=1,.result=-ENOSYS};
    Set mask;
    if (!*which) fail(0,"invalid system call ''");
    while ((s=strsep(&rest,":"))) {
        if (!*s) continue;
        char *key = strsep(&s,"=");
        if (!s) goto bad;
        long n = number(s);
        if (EQ(key,"error") && !rule.replace) {
            for (int i=0; i<EN_COUNT; i++)
                if (!strcasecmp(s,en_table[i].name)) n = en_table[i].number;
            if (n < 1 || n > 4095) goto bad;
            rule.result = -n;
            rule.replace = 1;
        } else if (!fault && EQ(key,"retval") && !rule.replace) {
            char *end;
            errno=0;
            Word value=strtoul(s,&end,0);
            if (errno || end==s || *end) goto bad;
            if (value>=(Word)-4095)
                fprintf(stderr,"strace: Inadvertent injection of error %lu is possible for retval=%lu\n",-value,value);
            rule.result=(long)value;
            rule.replace = 1;
        } else if (!fault && EQ(key,"signal") && !rule.sig && trace_signal_number(s)>0 && trace_signal_number(s)<=64) {
            rule.sig = trace_signal_number(s);
        } else if (!fault && EQ(key,"delay_enter") && !(rule.delayed&1)) {
            rule.delayed|=1;
            if ((rule.before=microseconds(s)) < 0) goto bad;
        } else if (!fault && EQ(key,"delay_exit") && !(rule.delayed&2)) {
            rule.delayed|=2;
            if ((rule.after=microseconds(s)) < 0) goto bad;
        } else if (EQ(key,"when")) {
            char *range = strsep(&s,"+"), *first = strsep(&range,".");
            long start = number(first), end = s ? UINT_MAX : start, step = 1;
            if (range) {
                if (*range != '.') goto bad;
                end = number(range+1);
            }
            if (s && *s) step = number(s);
            if (start<1 || start>65535 || end<start || (range && end>65535) || step<1 || step>65535) goto bad;
            rule.first=start; rule.last=end; rule.step=step;
        } else goto bad;
    }
    parse_set(mask,which,0);
    if (fault) rule.replace=1;
    if (!rule.replace && !rule.sig && !rule.delayed) goto bad;
    for (int i=0; i<512; i++) if (mask[i]) opt.inject[i]=rule;
    free(copy);
    return;
bad:
    fail(0,"invalid %s argument '%s'",fault?"fault":"inject",arg);
}

enum { FD_PATH=1, FD_SOCKET=2, FD_DEV=4, FD_EVENT=8, FD_PID=16, FD_SIGNAL=32, FD_ALL=63 };

static int
named_set(const char *s, const char *what, const char *const *names, int all)
{
    int invert=set_start(&s,what);
    int bits=0;
    if (EQ(s,"all")) bits=all;
    else if (!EQ(s,"none")) {
        char *copy=strdup(s), *rest=copy, *p;
        if (!copy) fail(0,"out of memory");
        while ((p=strsep(&rest,","))) {
            if (!*p) continue;
            int i=0;
            while (names[i] && !in_list(names[i],p)) i++;
            if (!names[i]) fail(0,"invalid %s '%s'",what,p);
            bits|=1<<i;
        }
        free(copy);
    }
    return invert?bits^all:bits;
}

static void
qualify(char *key, char *s)
{
    static const char *const fd_names[]={"path","socket","dev","eventfd","pidfd","signalfd",NULL};
    static const char *const quiet[]={"attach","exit","path-resolution","thread-execve,superseded","personality",NULL};
    static const char *const status[]={"successful","failed","unfinished","unavailable","detached",NULL};
    static const char *const pids[]={"comm","pidns",NULL};
    if (in_list("trace-fd,trace-fds,fd,fds,read,reads,r,write,writes,w",key)) {
        const char *list=s;
        set_start(&list,"descriptor");
        if (!in_list("all,none",list)) {
            char *copy=strdup(list), *rest=copy, *p;
            if (!copy) fail(0,"out of memory");
            while ((p=strsep(&rest,",")))
                if (*p && (number(p)<0 || number(p)>INT_MAX)) fail(0,"invalid descriptor '%s'",p);
            free(copy);
        }
        if (in_list("read,reads,r",key)) opt.reads=s;
        else if (in_list("write,writes,w",key)) opt.writes=s;
        else opt.fds=s;
    }
    else if (in_list("trace,t",key)) parse_set(opt.trace,s,0);
    else if (in_list("signal,signals,s",key)) parse_set(opt.signals,s,1);
    else if (in_list("raw,x",key)) parse_set(opt.raw,s,0);
    else if (in_list("abbrev,a",key)) parse_set(opt.abbrev,s,0);
    else if (in_list("verbose,v",key)) parse_set(opt.verbose,s,0);
    else if (in_list("inject,fault",key)) injection(s,EQ(key,"fault"));
    else if (EQ(key,"decode-fds")) {
        opt.fd_explicit=1;
        opt.fd=named_set(s,key,fd_names,FD_ALL);
    }
    else if (EQ(key,"decode-pids")) opt.comm=named_set(s,key,pids,3)&1;
    else if (in_list("quiet,silent,silence,q",key)) {
        opt.quiet_explicit=1;
        opt.quiet=named_set(s,"quiet",quiet,31);
    }
    else if (EQ(key,"status")) opt.status=named_set(s,key,status,31);
    else {
        s[-1]='=';
        parse_set(opt.trace,key,0);
    }
}

static int
column(const char *s)
{
    static const char *groups[] = {
        "none,nothing", "time,time-percent", "total-time,time-total",
        "min-time,time-min,shortest", "max-time,time-max,longest",
        "avg-time,time-avg", "calls,count", "errors,error", "name,syscall,syscall-name"
    };
    for (int i=0; i<=8; i++) if (in_list(groups[i],s)) return i;
    return -1;
}

static void
usage(void)
{
    puts("Usage: strace [OPTIONS] PROG [ARGS] or strace [OPTIONS] -p PID\n"
         "Observe Linux system calls and signals. Trace output goes to standard error.\n"
         "  -f, --follow-forks          include new processes and threads\n"
         "  -ff, --output-separately   split -o output by process ID\n"
         "  -o, --output=FILE          write the trace to FILE (-A appends)\n"
         "  -p, --attach=PID           observe an existing process\n"
         "  -E, --env=VAR[=VALUE]      change the program environment\n"
         "  -u, --user=USER            run the program with these credentials\n"
         "  -D, --daemonize            run the tracer in the background\n"
         "  -I, --interruptible=N      select signal handling (1..4)\n"
         "  -e, --trace=LIST           select names, numbers, /regex or %classes\n"
         "  -e signal=LIST             show only selected signals\n"
         "  -e inject=LIST:ACTION      override calls with error=ERR or retval=N\n"
         "  -P, --trace-path=PATH      match paths and open descriptors\n"
         "  -z, -Z                     show successes or failures\n"
         "  -c, --summary-only         show only statistics\n"
         "  -C, --summary              include statistics with the trace\n"
         "  -w, -S KEY, -U LIST        use elapsed time, sort or select columns\n"
         "  -t, -tt, -ttt, -r, -T     show clock, relative or duration fields\n"
         "  -i, -n, -k                 show instruction address, call number or stack\n"
         "  -s N, -a N                set string length and result column\n"
         "  -x, -xx, -X STYLE          control hexadecimal and symbolic output\n"
         "  -y, -yy, -Y                annotate descriptors and process IDs\n"
         "  -q, -qq, -v                reduce messages or expand structures\n"
         "  -h, --help                 display this guide\n"
         "  -V, --version              show compatibility version");
}

static int
precision(const char *s, const char *option)
{
    if (!s) return 6;
    const char *arg=s;
    if (EQ(option,"absolute-timestamps") && !strncmp(s,"precision:",10)) s+=10;
    if (EQ(s,"s")) return 0;
    if (EQ(s,"ms")) return 3;
    if (EQ(s,"us")) return 6;
    if (EQ(s,"ns")) return 9;
    fail(1,"invalid --%s argument: '%s'",option,arg);
}

static int
options(int argc)
{
    enum { QUAL=256, LIMIT, KILL_EXIT, SECCOMP, ARGV0, FORCEPID, FRAMES, SPLIT };
#define ARG(s,c) {s,BOS_REQ_ARG,c}
#define FLAG(s,c) {s,BOS_NO_ARG,c}
#define MAY(s,c) {s,BOS_OPT_ARG,c}
    static const struct bos_longopt longs[] = {
        FLAG("help",'h'), FLAG("version",'V'), FLAG("follow-forks",'f'),
        FLAG("output-separately",SPLIT), FLAG("output-append-mode",'A'),
        ARG("output",'o'), ARG("env",'E'), ARG("user",'u'), ARG("attach",'p'),
        ARG("argv0",ARGV0), ARG("detach-on",'b'), MAY("daemonize",'D'),
        ARG("interruptible",'I'), ARG("syscall-limit",LIMIT), FLAG("kill-on-exit",KILL_EXIT),
        FLAG("seccomp-bpf",SECCOMP), ARG("trace-path",'P'), FLAG("successful-only",'z'),
        FLAG("failed-only",'Z'), ARG("columns",'a'), FLAG("instruction-pointer",'i'),
        FLAG("syscall-number",'n'), MAY("stack-trace",'k'), ARG("stack-trace-frame-limit",FRAMES),
        MAY("quiet",'q'), MAY("silent",'q'), MAY("silence",'q'), MAY("relative-timestamps",'r'),
        MAY("timestamps",'t'), MAY("absolute-timestamps",'t'), MAY("syscall-times",'T'),
        ARG("string-limit",'s'), FLAG("no-abbrev",'v'), MAY("strings-in-hex",'x'),
        ARG("const-print-style",'X'), MAY("decode-fds",'y'), ARG("decode-pids",QUAL),
        FLAG("always-show-pid",FORCEPID), FLAG("summary-only",'c'), FLAG("summary",'C'),
        FLAG("summary-wall-clock",'w'), ARG("summary-sort-by",'S'), ARG("summary-columns",'U'),
        ARG("summary-syscall-overhead",'O'), FLAG("debug",'d'), ARG("trace",QUAL),
        ARG("trace-fds",QUAL), ARG("signal",QUAL), ARG("status",QUAL), ARG("raw",QUAL),
        ARG("abbrev",QUAL), ARG("verbose",QUAL), ARG("inject",QUAL), ARG("fault",QUAL),
        ARG("read",QUAL), ARG("write",QUAL), {0}
    };
#undef ARG
#undef FLAG
#undef MAY
    memset(opt.trace,1,sizeof(Set));
    memset(opt.signals,1,sizeof(Set));
    memset(opt.abbrev,1,sizeof(Set));
    memset(opt.verbose,1,sizeof(Set));
    opt.paths=calloc(2*(size_t)argc,sizeof(char *));
    opt.env=calloc(argc,sizeof(char *));
    opt.pids=calloc(1+argc,sizeof(pid_t));
    int ch, status_count=0, deprecated=0, split=0, qcount=0, ycount=0;
    int short_hex=0, long_hex=0, short_time=0, long_time=0;
    bos_getopt g;
    bos_getopt_init(&g,"strace","ACDE:FI:O:P:S:TU:VX:Ya:b:cdfe:hikno:p:qrs:tu:vwxyzZ",longs,arguments);
    g.posix=g.no_hint=1;
    while ((ch=bos_getopt_next(&g))!=-1) {
        char *s=(char *)g.optarg;
        long n=number(s);
        switch (ch) {
        case 'h': usage(); return -1;
        case 'V': puts("strace -- version 6.13\nMIT licensed bash-os builtin (native ABI)"); return -1;
        case 'f': opt.follow++; break;
        case 'F': deprecated=1; break;
        case SPLIT: split=1; break;
        case 'A': opt.append=1; break;
        case 'o': opt.output=s; break;
        case 'u': opt.user=s; break;
        case ARGV0: opt.argv0=s; break;
        case 'b':
            if (!EQ(s,"execve")) fail(0,"Syscall '%s' for -b isn't supported",s);
            opt.detach=1; break;
        case 'p':
            while (s) {
                char *p=strsep(&s," ,\t\n");
                if (!*p) continue;
                n=number(p);
                if (n<=0 || n>INT_MAX) fail(0,"Invalid process id: '%s'",p);
                opt.pids=realloc(opt.pids,(opt.npids+1)*sizeof(pid_t));
                opt.pids[opt.npids++]=n;
            }
            break;
        case 'E': opt.env[opt.nenv++]=s; break;
        case 'P': opt.paths[opt.npaths++]=s; break;
        case 'D':
            if (!s) opt.daemon++;
            else if (EQ(s,"grandchild")) opt.daemon=1;
            else if (in_list("pgroup,pgrp",s)) opt.daemon=2;
            else if (EQ(s,"session")) opt.daemon=3;
            else goto invalid;
            break;
        case 'I':
            if (EQ(s,"anywhere")) n=1;
            if (EQ(s,"waiting")) n=2;
            if (EQ(s,"never")) n=3;
            if (EQ(s,"never_tstp")) n=4;
            if (n<1 || n>4) goto invalid;
            opt.interrupt=n; break;
        case LIMIT:
            if (n<=0) fail(1,"invalid --syscall-limit argument: '%s'",s);
            opt.maxcalls=n; break;
        case FRAMES:
            if (n<=0 || n>INT_MAX) fail(1,"invalid --stack-trace-frame-limit argument: '%s'",s);
            opt.frames=n; break;
        case KILL_EXIT: opt.kill_exit=1; break;
        case SECCOMP: opt.seccomp=1; break;
        case FORCEPID: opt.forcepid=1; break;
        case QUAL: qualify((char *)g.longname,s); break;
        case 'e': {
            char *key=strsep(&s,"=");
            if (s) qualify(key,s);
            else parse_set(opt.trace,key,0);
            break;
        }
        case 'q':
            if (g.longname) qualify("quiet",s?s:"attach,personality");
            else qcount++;
            break;
        case 'c': case 'C':
            if (opt.summary && opt.summary!=ch) fail(1,"-c/--summary-only and -C/--summary are mutually exclusive");
            opt.summary=ch; break;
        case 'S':
            if ((opt.sort=column(s))<0) fail(1,"invalid sortby: '%s'",s);
            opt.sort++; break;
        case 'w': opt.wall=1; break;
        case 'U': {
            opt.custom_columns=1;
            int i=0, seen=0;
            while (s) {
                char *p=strsep(&s,",");
                int col=column(p);
                if (col<=0) fail(1,"unknown column name: '%s'",p);
                if (seen&(1<<col))
                    fail(1,"call summary column has been provided more than once: '%s' (-U option residual: '%s%s%s')",
                         p,p,s?",":"",s?s:"");
                seen|=1<<col;
                opt.columns[i++]=col;
            }
            opt.columns[i]=0;
            break;
        }
        case 'O': if ((opt.overhead=microseconds(s))<0) goto invalid; break;
        case 'a': case 's':
            if (n<0 || n>(ch=='s'?INT_MAX/2:INT_MAX)) goto invalid;
            if (ch=='a') opt.align=n; else opt.limit=n;
            break;
        case 'X':
            if (!in_list("raw,abbrev,verbose",s)) goto invalid;
            opt.style=EQ(s,"raw")?1:EQ(s,"verbose")?2:0; break;
        case 'x':
            if (g.longname) long_hex=1; else short_hex++;
            if (!s) opt.hex=g.longname || short_hex>1?2:1;
            else if (EQ(s,"all")) opt.hex=2;
            else if (EQ(s,"non-ascii")) opt.hex=1;
            else if (EQ(s,"non-ascii-chars")) opt.hex=-1;
            else if (EQ(s,"none")) opt.hex=0;
            else fail(1,"invalid --strings-in-hex argument: '%s'",s);
            break;
        case 'y':
            if (g.longname) qualify("decode-fds",s?s:"path");
            else ycount++;
            break;
        case 'Y': opt.comm=1; break;
        case 'i': opt.ip=1; break;
        case 'n': opt.number=1; break;
        case 'k':
            if (s && !EQ(s,"symbol")) fail(1,"invalid --stack-trace argument: '%s'",s);
            opt.stack=1; break;
        case 'd': opt.debug=1; break;
        case 'v': memset(opt.abbrev,0,sizeof(Set)); break;
        case 'r': opt.relative=1; opt.relative_digits=precision(s,"relative-timestamps"); break;
        case 't':
            if (g.longname) long_time=1; else short_time=1;
            if (!s) {
                opt.absolute++;
                opt.absolute_digits=opt.absolute>1?6:0;
            } else {
                opt.absolute=1;
                char *p;
                while ((p=strsep(&s,","))) {
                    if (!*p) continue;
                    if (!strncmp(p,"format:",7)) {
                        if (!in_list("none,unix,time",p+7)) fail(1,"invalid --absolute-timestamps argument: '%s'",p);
                        p+=7;
                    }
                    if (EQ(p,"unix")) opt.absolute=3;
                    else if (EQ(p,"time")) opt.absolute=1;
                    else if (EQ(p,"none")) opt.absolute=0;
                    else opt.absolute_digits=precision(p,"absolute-timestamps");
                }
            }
            break;
        case 'T': opt.duration=1; opt.duration_digits=precision(s,"syscall-times"); break;
        case 'z': case 'Z':
            status_count++; opt.status=ch=='z'?1:2; break;
        default:
            fputs("Try 'strace -h' for more information.\n",stderr);
            _exit(1);
        }
        continue;
invalid:
        fail(1,"invalid -%c argument: '%s'",ch,s);
    }
    int first=argc-g.noperands;
    bos_getopt_free(&g);
    if (!opt.npids && first==argc) fail(1,"must have PROG [ARGS] or -p PID");
    if (opt.follow>1 && split) fail(0,"-ff and --output-separately cannot be provided simultaneously");
    if (short_time && long_time) fail(0,"-t and --absolute-timestamps cannot be provided simultaneously");
    if (short_hex && long_hex) fail(0,"-x and --strings-in-hex cannot be provided simultaneously");
    if (qcount && opt.quiet_explicit) fail(0,"-q and -e quiet/--quiet cannot be provided simultaneously");
    if (ycount && opt.fd_explicit) fail(0,"-y and --decode-fds cannot be provided simultaneously");
    if (qcount) opt.quiet=qcount==1?1:qcount==2?3:31;
    if (ycount) opt.fd=ycount==1?FD_PATH:FD_ALL;
    if (status_count>1)
        fputs("strace: Only the last of -z/--successful-only/-Z/--failed-only options will take effect. See status qualifier for more complex filters.\n",stderr);
    opt.separate=opt.follow>1 || (!opt.follow && split);
    if (opt.daemon && first==argc) fail(1,"PROG [ARGS] must be specified with -D/--daemonize");
    if (opt.npids && opt.kill_exit) fail(0,"--kill-on-exit and -p/--attach are mutually exclusive options");
    if (deprecated) {
        fputs(opt.follow?"strace: deprecated option -F ignored\n":
              "strace: option -F is deprecated, please use -f/--follow-forks instead\n",stderr);
        if (!opt.follow) opt.follow=1;
    }
    if (opt.custom_columns && !opt.summary)
        fail(1,"-U/--summary-columns must be given with (-c/--summary-only or -C/--summary)");
    if (opt.summary=='c') {
        const struct { int set; const char *option; } warnings[]={
            {opt.ip,"-i/--instruction-pointer"},{opt.stack,"-k/--stack-trace"},
            {opt.number,"-n/--syscall-number"},{opt.relative,"-r/--relative-timestamps"},
            {opt.absolute,"-t/--absolute-timestamps"},{opt.duration,"-T/--syscall-times"},
            {opt.fd,"-y/--decode-fds"},{0,NULL}
        };
        for (int i=0; warnings[i].option; i++) if (warnings[i].set)
            fprintf(stderr,"strace: %s has no effect with -c/--summary-only\n",warnings[i].option);
    }
    if (opt.wall && !opt.summary) fail(1,"-w/--summary-wall-clock must be given with (-c/--summary-only or -C/--summary)");
    if (opt.summary && opt.separate) fail(1,"(-c/--summary-only or -C/--summary) and -ff/--output-separately are mutually exclusive");
    if (opt.sort && !opt.summary) fputs("strace: -S/--summary-sort-by has no effect without (-c/--summary-only or -C/--summary)\n",stderr);
    if (opt.seccomp && !opt.follow) fputs("strace: --seccomp-bpf cannot be used without -f/--follow-forks, disabling\n",stderr);
    if (opt.append && !opt.output)
        fputs("strace: -A/--output-append-mode has no effect without -o/--output\n",stderr);
    int n=opt.npaths;
    for (int i=0; i<n; i++) {
        char *path=realpath(opt.paths[i],NULL);
        if (path && !EQ(path,opt.paths[i])) {
            if (!(opt.quiet&4)) fprintf(stderr,"strace: Requested path \"%s\" resolved into \"%s\"\n",opt.paths[i],path);
            opt.paths[opt.npaths++]=path;
        } else free(path);
    }
    if (opt.separate && !opt.output) {
        if (split) fputs("strace: --output-separately has no effect without -o/--output\n",stderr);
        opt.separate=0;
    }
    return first;
}

/* A short read at the end of a mapping is legitimate for strings. */
static size_t
fetch(pid_t pid, Word addr, void *dest, size_t size)
{
    if (!addr || !size || addr+size<addr) return 0;
    struct iovec local={dest,size}, remote={(void *)addr,size};
    ssize_t got=process_vm_readv(pid,&local,1,&remote,1,0);
    if (got>=0) return got;
    size_t done=0;
    while (done<size) {
        Word p=addr+done, off=p%sizeof(Word);
        errno=0;
        Word w=ptrace(PTRACE_PEEKDATA,pid,(void *)(p-off),NULL);
        if (errno) break;
        size_t n=sizeof(w)-off;
        if (n>size-done) n=size-done;
        memcpy((char *)dest+done,(char *)&w+off,n);
        done+=n;
    }
    return done;
}

#define GET(p,a,v) (fetch(p,a,&(v),sizeof(v))==sizeof(v))
#define out(...) fprintf(fp,__VA_ARGS__)
static void
address(FILE *fp, Word x)
{
    if (x) out("%#lx",x);
    else out("NULL");
}

static void
quoted(FILE *fp, const unsigned char *s, size_t n, int hex)
{
    if (hex==1) {
        for (size_t i=0; i<n; i++)
            if ((s[i]<32 && !isspace(s[i])) || s[i]>=127) { hex=2; break; }
    }
    fputc('"',fp);
    for (size_t i=0; i<n; i++) {
        int c=s[i];
        if (hex>=2) out("\\x%02x",c);
        else if (c=='"' || c=='\\') out("\\%c",c);
        else if (c>=32 && c<127) fputc(c,fp);
        else if (c>=9 && c<=13) out("\\%c","abtnvfr"[c-7]);
        else if (hex<0) out("\\x%02x",c);
        else out(i+1<n && s[i+1]>='0' && s[i+1]<='7'?"\\%03o":"\\%o",c);
    }
    fputc('"',fp);
}

static void
string_arg(FILE *fp, pid_t pid, Word addr, Word size, int string, int path, int hex)
{
    if (!addr) { address(fp,addr); return; }
    size_t cap=path?PATH_MAX:(size_t)opt.limit;
    if (cap>1048576) cap=1048576;
    if (string && size && cap>=size) cap=size-1;
    size_t want=string?cap+1:size>cap?cap:size;
    if (!want && size) want=1; /* -s0 still distinguishes an unreadable pointer. */
    unsigned char *buf=malloc(want+1);
    if (!buf) { address(fp,addr); return; }
    size_t got=fetch(pid,addr,buf,want);
    if ((!got && want) || (!string && got<want)) address(fp,addr);
    else {
        size_t n=string?strnlen((char *)buf,got):size;
        quoted(fp,buf,n>cap?cap:n,hex);
        if (n>cap) out("...");
    }
    free(buf);
}

static void
vector(FILE *fp, Task *t, Word addr, int env)
{
    Word ptr;
    if (!GET(t->pid,addr,ptr)) { address(fp,addr); return; }
    int count=env && opt.abbrev[t->nr];
    if (!count) out("[");
    int i=0;
    for (; i<131072 && ptr; i++) {
        if (!count) {
            if (i) out(", ");
            if ((opt.abbrev[t->nr] && i>=opt.limit) || i>=4096 || ftell(fp)>1048576) { out("..."); break; }
            string_arg(fp,t->pid,ptr,0,1,0,opt.hex);
        }
        if (!GET(t->pid,addr+(i+1)*sizeof(ptr),ptr)) break;
    }
    if (count) out("%#lx /* %d var%s */",addr,i,i==1?"":"s");
    else out("]");
}

static int
descriptor_path(pid_t pid, int fd, char *buf, struct stat *st)
{
    char file[80];
    if (fd==AT_FDCWD) snprintf(file,sizeof(file),"/proc/%d/cwd",pid);
    else snprintf(file,sizeof(file),"/proc/%d/fd/%d",pid,fd);
    ssize_t n=readlink(file,buf,PATH_MAX-1);
    if (n<0) return 0;
    buf[n]=0;
    if (st && stat(file,st)<0) st->st_mode=0;
    return 1;
}

/* Descriptor numbers are reusable. Key the bounded cache by socket inode. */
static struct { Word inode; const char *protocol; } sockets[256];
static unsigned socket_slot;

static void
remember_socket(pid_t pid, int fd, int family, int type, int protocol)
{
    const char *label=NULL;
    type&=15;
    if (family==AF_UNIX) {
        label=type==SOCK_STREAM?"UNIX-STREAM":"UNIX";
    } else if (family==AF_INET || family==AF_INET6) {
        if (type==SOCK_STREAM && (!protocol || protocol==IPPROTO_TCP))
            label=family==AF_INET?"TCP":"TCPv6";
        if (type==SOCK_DGRAM && (!protocol || protocol==IPPROTO_UDP))
            label=family==AF_INET?"UDP":"UDPv6";
    }
    Word inode;
    char path[PATH_MAX];
    if (!label || !descriptor_path(pid,fd,path,NULL) || sscanf(path,"socket:[%lu]",&inode)!=1) return;
    unsigned slot=socket_slot++%256;
    sockets[slot].inode=inode;
    sockets[slot].protocol=label;
}

static void sigset_arg(FILE *, uint64_t);

static int
fd_details(FILE *fp, pid_t pid, int fd, const char *path)
{
    Word inode;
    if ((opt.fd&FD_SOCKET) && sscanf(path,"socket:[%lu]",&inode)==1) {
        for (int i=0; i<256; i++) if (sockets[i].inode==inode) {
            out("<%s:[%lu]>",sockets[i].protocol,inode);
            return 1;
        }
    }
    if (!(((opt.fd&FD_SIGNAL) && EQ(path,"anon_inode:[signalfd]")) ||
          ((opt.fd&FD_EVENT) && EQ(path,"anon_inode:[eventfd]")) ||
          ((opt.fd&FD_PID) && EQ(path,"anon_inode:[pidfd]")))) return 0;
    char file[80], line[128];
    snprintf(file,sizeof(file),"/proc/%d/fdinfo/%d",pid,fd);
    FILE *info=fopen(file,"r");
    if (!info) return 0;
    uint64_t value, count=0;
    int id=-1, sem=-1, target, done=0;
    while (fgets(line,sizeof(line),info)) {
        if (sscanf(line,"sigmask: %" SCNx64,&value)==1) {
            out("<signalfd:"); sigset_arg(fp,value); out(">");
            done=1;
        } else if (sscanf(line,"Pid: %d",&target)==1) {
            out("<pid:%d>",target);
            done=1;
        } else if (sscanf(line,"eventfd-count: %" SCNx64,&value)==1) count=value;
        else if (sscanf(line,"eventfd-id: %d",&id)!=1)
            sscanf(line,"eventfd-semaphore: %d",&sem);
    }
    fclose(info);
    if (id>=0) {
        out("<{eventfd-count=%#" PRIx64 ", eventfd-id=%d",count,id);
        if (sem>=0) out(", eventfd-semaphore=%d",sem);
        out("}>");
        done=1;
    }
    return done;
}

static void
descriptor(FILE *fp, pid_t pid, int fd)
{
    if (fd!=AT_FDCWD || opt.style) out("%d",fd);
    if (fd==AT_FDCWD && opt.style!=1) out("%s",opt.style?" /* AT_FDCWD */":"AT_FDCWD");
    char buf[PATH_MAX];
    struct stat st;
    if (!opt.fd || !descriptor_path(pid,fd,buf,&st)) return;
    if (fd_details(fp,pid,fd,buf)) return;
    int device=(opt.fd&FD_DEV) && (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode));
    if (!(opt.fd&FD_PATH) && !device) return;
    size_t len=strlen(buf);
    int deleted=len>=10 && EQ(buf+len-10," (deleted)") && st.st_mode && !st.st_nlink;
    if (deleted) buf[len-10]=0;
    out("<");
    for (unsigned char *p=(unsigned char *)buf; *p; p++) {
        if (*p=='<' || *p=='>' || *p<' ' || *p>=127) out("\\%03o",*p);
        else fputc(*p,fp);
    }
    if (device)
        out("<%s %u:%u>",S_ISCHR(st.st_mode)?"char":"block",major(st.st_rdev),minor(st.st_rdev));
    out(deleted?">(deleted)":">");
}

typedef struct { Word val; const char *text; } Flag;
#define BIT(x) {x,#x}
static const Flag
    locks[]={BIT(LOCK_SH),BIT(LOCK_EX),BIT(LOCK_NB),BIT(LOCK_UN),{0}},
    renames[]={{1,"RENAME_NOREPLACE"},{2,"RENAME_EXCHANGE"},{4,"RENAME_WHITEOUT"},{0}},
    resolve[]={{1,"RESOLVE_NO_XDEV"},{2,"RESOLVE_NO_MAGICLINKS"},{4,"RESOLVE_NO_SYMLINKS"},
               {8,"RESOLVE_BENEATH"},{16,"RESOLVE_IN_ROOT"},{32,"RESOLVE_CACHED"},{0}},
    event_bits[]={BIT(EFD_SEMAPHORE),BIT(EFD_CLOEXEC),BIT(EFD_NONBLOCK),{0}},
    timer_bits[]={BIT(TFD_CLOEXEC),BIT(TFD_NONBLOCK),{0}},
    signal_bits[]={BIT(SFD_CLOEXEC),BIT(SFD_NONBLOCK),{0}},
    inotify_bits[]={BIT(IN_NONBLOCK),BIT(IN_CLOEXEC),{0}},
    memfd_bits[]={{1,"MFD_CLOEXEC"},{2,"MFD_ALLOW_SEALING"},{4,"MFD_HUGETLB"},
                  {8,"MFD_NOEXEC_SEAL"},{16,"MFD_EXEC"},{0}},
    close_bits[]={{2,"CLOSE_RANGE_UNSHARE"},{4,"CLOSE_RANGE_CLOEXEC"},{0}},
    shutdown_how[]={BIT(SHUT_RD),BIT(SHUT_WR),BIT(SHUT_RDWR),{0}},
    protocols[]={BIT(IPPROTO_IP),BIT(IPPROTO_ICMP),BIT(IPPROTO_TCP),BIT(IPPROTO_UDP),
                 BIT(IPPROTO_IPV6),BIT(IPPROTO_ICMPV6),BIT(IPPROTO_RAW),BIT(IPPROTO_SCTP),{0}},
    opens[]={BIT(O_TMPFILE),BIT(O_CREAT),BIT(O_EXCL),BIT(O_NOCTTY),BIT(O_TRUNC),
             BIT(O_APPEND),BIT(O_NONBLOCK),BIT(O_SYNC),BIT(O_DSYNC),BIT(O_ASYNC),
             BIT(O_DIRECT),{0x8000,"O_LARGEFILE"},BIT(O_CLOEXEC),BIT(O_DIRECTORY),
             BIT(O_NOFOLLOW),BIT(O_NOATIME),BIT(O_PATH),{0}},
    maps[]={BIT(MAP_SHARED),BIT(MAP_PRIVATE),{8,"MAP_DROPPABLE"},BIT(MAP_FIXED),BIT(MAP_ANONYMOUS),
            BIT(MAP_GROWSDOWN),BIT(MAP_DENYWRITE),BIT(MAP_EXECUTABLE),BIT(MAP_LOCKED),
            BIT(MAP_NORESERVE),BIT(MAP_POPULATE),BIT(MAP_NONBLOCK),BIT(MAP_STACK),
            BIT(MAP_HUGETLB),{0x100000,"MAP_FIXED_NOREPLACE"},{0}},
    prots[]={BIT(PROT_READ),BIT(PROT_WRITE),BIT(PROT_EXEC),BIT(PROT_GROWSDOWN),BIT(PROT_GROWSUP),{0}},
    access_bits[]={BIT(R_OK),BIT(W_OK),BIT(X_OK),{0}},
    at_bits[]={BIT(AT_SYMLINK_NOFOLLOW),BIT(AT_SYMLINK_FOLLOW),BIT(AT_NO_AUTOMOUNT),BIT(AT_EMPTY_PATH),{0}},
    random_bits[]={{1,"GRND_NONBLOCK"},{2,"GRND_RANDOM"},{4,"GRND_INSECURE"},{0}},
    poll_bits[]={BIT(POLLIN),BIT(POLLPRI),BIT(POLLOUT),BIT(POLLERR),BIT(POLLHUP),BIT(POLLNVAL),BIT(POLLRDHUP),{0}},
    action_bits[]={BIT(SA_NOCLDSTOP),BIT(SA_NOCLDWAIT),{0x4000000,"SA_RESTORER"},
                   BIT(SA_ONSTACK),BIT(SA_RESTART),BIT(SA_NODEFER),{0x80000000,"SA_RESETHAND"},BIT(SA_SIGINFO),{0}},
    waits[]={BIT(WNOHANG),BIT(WUNTRACED),BIT(WCONTINUED),{0}},
    families[]={BIT(AF_UNSPEC),BIT(AF_UNIX),BIT(AF_INET),BIT(AF_INET6),BIT(AF_NETLINK),BIT(AF_PACKET),{0}},
    kinds[]={BIT(SOCK_STREAM),BIT(SOCK_DGRAM),BIT(SOCK_RAW),BIT(SOCK_SEQPACKET),{0}},
    sock_bits[]={BIT(SOCK_CLOEXEC),BIT(SOCK_NONBLOCK),{0}},
    msg_bits[]={BIT(MSG_OOB),BIT(MSG_PEEK),BIT(MSG_DONTROUTE),BIT(MSG_CTRUNC),BIT(MSG_TRUNC),
                BIT(MSG_DONTWAIT),BIT(MSG_EOR),BIT(MSG_WAITALL),BIT(MSG_NOSIGNAL),BIT(MSG_MORE),{0}},
    cmds[]={BIT(F_DUPFD),BIT(F_GETFD),BIT(F_SETFD),BIT(F_GETFL),BIT(F_SETFL),BIT(F_GETLK),
            BIT(F_SETLK),BIT(F_SETLKW),BIT(F_DUPFD_CLOEXEC),BIT(F_GETPIPE_SZ),BIT(F_SETPIPE_SZ),{0}},
    ioctls[]={BIT(TCGETS),BIT(TCSETS),BIT(TIOCGWINSZ),BIT(TIOCSWINSZ),BIT(FIONREAD),
              BIT(FIONBIO),BIT(TIOCGPGRP),BIT(TIOCSPGRP),BIT(FIOCLEX),BIT(FIONCLEX),
              BIT(TCSETSW),BIT(TCSETSF),BIT(TCGETA),BIT(TCSETA),BIT(TCSETAW),BIT(TCSETAF),
              BIT(TIOCSCTTY),BIT(TIOCNOTTY),BIT(TIOCGSID),BIT(TIOCSETD),BIT(TIOCGETD),
              BIT(TIOCEXCL),BIT(TIOCNXCL),BIT(TIOCOUTQ),BIT(FIOASYNC),BIT(TIOCMGET),
              BIT(TIOCMSET),BIT(TIOCMBIS),BIT(TIOCMBIC),BIT(TIOCSBRK),BIT(TIOCCBRK),{0}},
    seek[]={BIT(SEEK_SET),BIT(SEEK_CUR),BIT(SEEK_END),BIT(SEEK_DATA),BIT(SEEK_HOLE),{0}},
    blocks[]={BIT(SIG_BLOCK),BIT(SIG_UNBLOCK),BIT(SIG_SETMASK),{0}},
    limits[]={BIT(RLIMIT_CPU),BIT(RLIMIT_FSIZE),BIT(RLIMIT_DATA),BIT(RLIMIT_STACK),BIT(RLIMIT_CORE),
              BIT(RLIMIT_RSS),BIT(RLIMIT_NPROC),BIT(RLIMIT_NOFILE),BIT(RLIMIT_MEMLOCK),BIT(RLIMIT_AS),
              BIT(RLIMIT_SIGPENDING),BIT(RLIMIT_MSGQUEUE),BIT(RLIMIT_NICE),BIT(RLIMIT_RTPRIO),{0}},
    clocks[]={BIT(CLOCK_REALTIME),BIT(CLOCK_MONOTONIC),BIT(CLOCK_PROCESS_CPUTIME_ID),BIT(CLOCK_THREAD_CPUTIME_ID),
              BIT(CLOCK_MONOTONIC_RAW),BIT(CLOCK_REALTIME_COARSE),BIT(CLOCK_MONOTONIC_COARSE),BIT(CLOCK_BOOTTIME),{0}},
    arch[]={{0x1001,"ARCH_SET_GS"},{0x1002,"ARCH_SET_FS"},{0x1003,"ARCH_GET_FS"},{0x1004,"ARCH_GET_GS"},{0}},
    advice[]={BIT(MADV_NORMAL),BIT(MADV_RANDOM),BIT(MADV_SEQUENTIAL),BIT(MADV_WILLNEED),BIT(MADV_DONTNEED),
              BIT(MADV_FREE),BIT(MADV_HUGEPAGE),BIT(MADV_NOHUGEPAGE),BIT(MADV_DONTDUMP),{0}},
    stat_bits[]={{0xfff,"STATX_ALL"},{0x7ff,"STATX_BASIC_STATS"},{1,"STATX_TYPE"},{2,"STATX_MODE"},{4,"STATX_NLINK"},
                 {8,"STATX_UID"},{16,"STATX_GID"},{32,"STATX_ATIME"},{64,"STATX_MTIME"},
                 {128,"STATX_CTIME"},{256,"STATX_INO"},{512,"STATX_SIZE"},{1024,"STATX_BLOCKS"},
                 {2048,"STATX_BTIME"},{4096,"STATX_MNT_ID"},{8192,"STATX_DIOALIGN"},{0}};

static const char *
lookup(const Flag *f, Word x)
{
    for (; f->text; f++) if (f->val==x) return f->text;
    return NULL;
}

static void
symbol(FILE *fp, Word x, const char *s, int decimal)
{
    if (!s || opt.style) out(decimal?"%ld":"%#lx",x);
    if (s && opt.style!=1) out(opt.style?" /* %s */":"%s",s);
}

static void
flags(FILE *fp, Word x, const Flag *f, const char *base, Word mask)
{
    if (opt.style) {
        out("%#lx",x);
        if (opt.style==1 || (!x && !base)) return;
        out(" /* ");
    }
    x &= ~mask;
    if (base) out("%s",base);
    for (; f->text; f++)
        if (f->val && (x&f->val)==f->val) {
            out("%s%s",base?"|":"",f->text);
            base=f->text;
            x &= ~f->val;
        }
    if (x || !base) out("%s%#lx",base?"|":"",x);
    if (opt.style) out(" */");
}

static void
mode_arg(FILE *fp, mode_t m)
{
    const char *type=S_ISREG(m)?"REG":S_ISDIR(m)?"DIR":S_ISLNK(m)?"LNK":
        S_ISCHR(m)?"CHR":S_ISBLK(m)?"BLK":S_ISFIFO(m)?"IFO":S_ISSOCK(m)?"SOCK":NULL;
    if (type && opt.style) {
        out("%#o",m);
        if (opt.style==1) return;
        out(" /* ");
    }
    if (type) {
        out("S_IF%s|",type);
        if (m&S_ISUID) out("S_ISUID|");
        if (m&S_ISGID) out("S_ISGID|");
        if (m&S_ISVTX) out("S_ISVTX|");
    }
    out("%#o",m&(type?0777:07777));
    if (type && opt.style==2) out(" */");
}

static void
time_comment(FILE *fp, int64_t seconds, unsigned nanos)
{
    struct tm tm;
    time_t sec=seconds;
    char date[48], zone[16];
    if (sec!=seconds || (!seconds && !nanos) || !localtime_r(&sec,&tm)) return;
    if (strftime(date,sizeof(date),"%Y-%m-%dT%H:%M:%S",&tm) &&
        strftime(zone,sizeof(zone),"%z",&tm))
        out(" /* %s.%09u%s */",date,nanos,zone);
}

static void
stat_time(FILE *fp, const char *label, struct timespec ts)
{
    out(", st_%s=%jd",label,(intmax_t)ts.tv_sec);
    time_comment(fp,ts.tv_sec,ts.tv_nsec);
    out(", st_%s_nsec=%ld",label,(long)ts.tv_nsec);
}

static void
statx_arg(FILE *fp, Task *t, Word ptr)
{
    /* Fixed-width Linux statx layout through the direct I/O fields. */
    struct stamp { int64_t sec; uint32_t nsec, pad; };
    struct {
        uint32_t mask, blksize;
        uint64_t attr;
        uint32_t links, uid, gid;
        uint16_t mode, pad;
        uint64_t ino, size, blocks, attrmask;
        struct stamp times[4];
        uint32_t rmajor, rminor, major, minor;
        uint64_t mnt;
        uint32_t mem_align, offset_align;
    } st;
    static const Flag attributes[]={
        {4,"STATX_ATTR_COMPRESSED"},{16,"STATX_ATTR_IMMUTABLE"},{32,"STATX_ATTR_APPEND"},
        {64,"STATX_ATTR_NODUMP"},{2048,"STATX_ATTR_ENCRYPTED"},{4096,"STATX_ATTR_AUTOMOUNT"},
        {8192,"STATX_ATTR_MOUNT_ROOT"},{0x100000,"STATX_ATTR_VERITY"},{0x200000,"STATX_ATTR_DAX"},{0}
    };
    if (!GET(t->pid,ptr,st)) { address(fp,ptr); return; }
    int full=!opt.abbrev[t->nr];
    out("{stx_mask="); flags(fp,st.mask,stat_bits,NULL,0);
    if (full) out(", stx_blksize=%u",st.blksize);
    out(", stx_attributes="); flags(fp,st.attr,attributes,NULL,0);
    if (full) out(", stx_nlink=%u, stx_uid=%u, stx_gid=%u",st.links,st.uid,st.gid);
    out(", stx_mode="); mode_arg(fp,st.mode);
    if (full) out(", stx_ino=%" PRIu64,st.ino);
    out(", stx_size=%" PRIu64,st.size);
    if (!full) { out(", ...}"); return; }
    out(", stx_blocks=%" PRIu64 ", stx_attributes_mask=",st.blocks);
    flags(fp,st.attrmask,attributes,NULL,0);
    static const char *const labels[]={"atime","btime","ctime","mtime"};
    static const unsigned bits[]={32,2048,128,64};
    for (int i=0; i<4; i++) if (st.mask&bits[i]) {
        struct stamp ts=st.times[i];
        out(", stx_%s={tv_sec=%" PRId64 ", tv_nsec=%u}",labels[i],ts.sec,ts.nsec);
        time_comment(fp,ts.sec,ts.nsec);
    }
    out(", stx_rdev_major=%u, stx_rdev_minor=%u, stx_dev_major=%u, stx_dev_minor=%u",
        st.rmajor,st.rminor,st.major,st.minor);
    if (st.mask&4096) out(", stx_mnt_id=%#" PRIx64,st.mnt);
    if (st.mask&8192) out(", stx_dio_mem_align=%u, stx_dio_offset_align=%u",st.mem_align,st.offset_align);
    out("}");
}

static void
stat_arg(FILE *fp, const struct stat *st, int full)
{
    out("{");
    if (full) out("st_dev=makedev(%#x, %#x), st_ino=%ju, ",major(st->st_dev),minor(st->st_dev),(uintmax_t)st->st_ino);
    out("st_mode=");
    mode_arg(fp,st->st_mode);
    if (full) out(", st_nlink=%ju, st_uid=%u, st_gid=%u, st_blksize=%jd, st_blocks=%jd",
                  (uintmax_t)st->st_nlink,st->st_uid,st->st_gid,(intmax_t)st->st_blksize,(intmax_t)st->st_blocks);
    if (S_ISCHR(st->st_mode) || S_ISBLK(st->st_mode))
        out(", st_rdev=makedev(%#x, %#x)",major(st->st_rdev),minor(st->st_rdev));
    else out(", st_size=%jd",(intmax_t)st->st_size);
    if (!full) out(", ...");
    else {
        stat_time(fp,"atime",st->st_atim);
        stat_time(fp,"mtime",st->st_mtim);
        stat_time(fp,"ctime",st->st_ctim);
    }
    out("}");
}

static void
sigset_arg(FILE *fp, uint64_t mask)
{
    if (__builtin_popcountll(mask)>32) { out("~"); mask=~mask; }
    out("[");
    int sep=0;
    for (int i=1; i<=64; i++) if (mask&(UINT64_C(1)<<(i-1))) {
        if (sep) out(" ");
        symbol(fp,i,signame_of(i)+3,1);
        sep=1;
    }
    out("]");
}

static void
sockaddr_arg(FILE *fp, Task *t, Word addr, Word len)
{
    union { struct sockaddr sa; struct sockaddr_un un; struct sockaddr_in v4; struct sockaddr_in6 v6; } u={0};
    if (len>sizeof(u)) len=sizeof(u);
    if (len<2 || fetch(t->pid,addr,&u,len)!=len) { address(fp,addr); return; }
    int af=u.sa.sa_family;
    out("{sa_family=");
    symbol(fp,af,lookup(families,af),0);
    char buf[INET6_ADDRSTRLEN];
    if (af==AF_UNIX && len>2) {
        int offset=!u.un.sun_path[0];
        out(", sun_path=%s",offset?"@":"");
        quoted(fp,(unsigned char *)u.un.sun_path+offset,strnlen(u.un.sun_path+offset,len-2-offset),opt.hex);
    } else if (af==AF_INET)
        out(", sin_port=htons(%u), sin_addr=inet_addr(\"%s\")",ntohs(u.v4.sin_port),inet_ntop(af,&u.v4.sin_addr,buf,sizeof(buf)));
    else if (af==AF_INET6)
        out(", sin6_port=htons(%u), sin6_flowinfo=htonl(%u), inet_pton(AF_INET6, \"%s\", &sin6_addr), sin6_scope_id=%u",
            ntohs(u.v6.sin6_port),ntohl(u.v6.sin6_flowinfo),inet_ntop(af,&u.v6.sin6_addr,buf,sizeof(buf)),u.v6.sin6_scope_id);
    out("}");
}

static void
limit_value(FILE *fp, Word n, int bytes)
{
    if (opt.style) {
        out("%lu",n);
        if (opt.style==1 || (n!=ULONG_MAX && (!bytes || !n || n%1024))) return;
        out(" /* ");
    }
    if (n==ULONG_MAX) out("RLIM64_INFINITY");
    else if (bytes && n && !(n%1024)) out("%lu*1024",n/1024);
    else out("%lu",n);
    if (opt.style==2) out(" */");
}

static void
array_arg(FILE *fp, Task *t, Word ptr, Word len, int poll_array, long ret)
{
    Word remaining=ret<0?0:(Word)ret;
    size_t stride=poll_array?sizeof(struct pollfd):sizeof(struct iovec);
    if (!ptr || len>(ULONG_MAX-ptr)/stride) { address(fp,ptr); return; }
    union { struct iovec v; struct pollfd p; } item;
    if (len && fetch(t->pid,ptr,&item,stride)!=stride) { address(fp,ptr); return; }
    out("[");
    for (Word i=0; i<len; i++) {
        if (i) out(", ");
        if (i>=1024 || ftell(fp)>1048576 || (opt.abbrev[t->nr] && i>=(Word)opt.limit)) { out("..."); break; }
        if (i && fetch(t->pid,ptr+i*stride,&item,stride)!=stride) {
            out("... /* %#lx */",ptr+i*stride);
            break;
        }
        if (poll_array) {
            struct pollfd p=item.p;
            out("{fd="); descriptor(fp,t->pid,p.fd);
            if (p.fd>=0) { out(", events="); flags(fp,(unsigned short)p.events,poll_bits,NULL,0); }
            out("}");
        } else {
            struct iovec v=item.v;
            out("{iov_base=");
            Word size=v.iov_len;
            if (strstr(t->call.name,"read") || EQ(t->call.name,"recvmsg")) {
                if (size>remaining) size=remaining;
                remaining-=size;
            }
            string_arg(fp,t->pid,(Word)v.iov_base,size,0,0,opt.hex);
            out(", iov_len=%zu}",v.iov_len);
        }
    }
    out("]");
}

static void
named_value(FILE *fp, unsigned u, const Flag *table, const char *unknown)
{
    const char *label=lookup(table,u);
    symbol(fp,u,label,0);
    if (!label && opt.style!=1) out(" /* %s */",unknown);
}

static void
ioctl_code(FILE *fp, unsigned code)
{
    const char *name=lookup(ioctls,code);
    if (name || opt.style==1) { symbol(fp,code,name,0); return; }
    static const Flag dirs[]={BIT(_IOC_READ),BIT(_IOC_WRITE),{0}};
    char label[96];
    unsigned dir=_IOC_DIR(code);
    const char *d=dir?lookup(dirs,dir):"_IOC_NONE";
    snprintf(label,sizeof(label),"_IOC(%s, %#x, %#x, %#x)",d?d:"_IOC_READ|_IOC_WRITE",
             _IOC_TYPE(code),_IOC_NR(code),_IOC_SIZE(code));
    symbol(fp,code,label,0);
}

static void
open_flags(FILE *fp, unsigned u)
{
    static const char *const access[]={"O_RDONLY","O_WRONLY","O_RDWR","O_ACCMODE"};
    flags(fp,u,opens,access[u&3],3);
}

static void
message_arg(FILE *fp, Task *t, Word ptr, long ret)
{
    struct msghdr m;
    if (!GET(t->pid,ptr,m)) { address(fp,ptr); return; }
    int receive=EQ(t->call.name,"recvmsg");
    unsigned len=m.msg_namelen;
    if (receive && len>t->socklen) len=t->socklen;
    out("{msg_name=");
    sockaddr_arg(fp,t,(Word)m.msg_name,len);
    out(", msg_namelen=");
    if (receive && t->socklen!=m.msg_namelen) out("%u => ",t->socklen);
    out("%u, msg_iov=",m.msg_namelen);
    array_arg(fp,t,(Word)m.msg_iov,m.msg_iovlen,0,ret);
    out(", msg_iovlen=%zu",m.msg_iovlen);
    if (m.msg_controllen) {
        out(", msg_control=");
        address(fp,(Word)m.msg_control);
    }
    out(", msg_controllen=%zu, msg_flags=",m.msg_controllen);
    flags(fp,(unsigned)m.msg_flags,msg_bits,NULL,0);
    out("}");
}

static int
output_arg(Task *t, int i)
{
    const char *name=t->call.name;
    char c=t->call.fmt[i];
    if (strchr("RScDGYU",c)) return 1;
    if (c=='A' || c=='B') return i==2 || IS("rt_sigpending");
    if (c=='q') return i==3 || IS("getrlimit");
    if (c=='T') return ONE("clock_gettime,clock_getres,sched_rr_get_interval") ||
        (IS("clock_nanosleep") && i==3) || (IS("nanosleep") && i==1);
    if (ONE("sigaltstack,getgroups")) return i==1;
    if (IS("getsockopt")) return i==3 || i==4;
    if (IS("recvmsg")) return i==1;
    if (IS("prctl") && t->a[0]==PR_GET_NAME) return i==1;
    if (IS("ioctl") && i==2) {
        unsigned r=t->a[1];
        return r==FIONREAD || r==TIOCGWINSZ || r==TIOCGPGRP || r==TIOCOUTQ ||
            r==TIOCGSID || r==TIOCGETD || r==TCGETS || r==TCGETA || r==TIOCMGET;
    }
    if (ONE("epoll_wait,epoll_pwait,epoll_pwait2")) return i==1;
    if (c=='t') return IS("gettimeofday");
    if (c=='V') return strstr(name,"read")!=NULL;
    if (c=='b') return !ONE("connect,bind,sendto");
    return IS("statx") && i==4;
}

static int
fd_set_arg(FILE *fp, Task *t, Word addr, const char *label)
{
    unsigned long words[1024];
    Word n=(int)t->a[0]>0?(unsigned)t->a[0]:0;
    const unsigned bits=sizeof(Word)*CHAR_BIT;
    if (n>sizeof(words)*CHAR_BIT) n=sizeof(words)*CHAR_BIT;
    size_t bytes=(n+bits-1)/bits*sizeof(Word);
    if (!addr || fetch(t->pid,addr,words,bytes)!=bytes) {
        if (!label) address(fp,addr);
        return 0;
    }
    int count=0;
    for (Word i=0; i<n; i++) if (words[i/bits]&(1UL<<(i%bits))) {
        if (!count) out("%s[",label?label:"");
        else out(" ");
        if (label) out("%lu",i); else descriptor(fp,t->pid,i);
        count++;
    }
    if (count) out("]");
    else if (!label) out("[]");
    return count;
}

static void pid_arg(FILE *, int);

static void
argument(FILE *fp, Task *t, int i, long ret)
{
    const char *name=t->call.name;
    char c=t->call.fmt[i];
    Word *a=t->a, x=a[i], next=i<5?a[i+1]:0;
    unsigned u=x;
    pid_t pid=t->pid;
    if (opt.raw[t->nr]) { out("%#lx",x); return; }
    int structure=strchr("ABDLVSTtqYGUbave",c)!=NULL || (IS("ioctl") && i==2 && lookup(ioctls,a[1]));
    if ((!opt.verbose[t->nr] && structure) || (output_arg(t,i) && (ret<0 || !x))) {
        address(fp,x);
        return;
    }
    if (IS("shutdown") && i==1) { named_value(fp,u,shutdown_how,"SHUT_???"); return; }
    if (IS("prctl") && (a[0]==PR_SET_NAME || a[0]==PR_GET_NAME)) {
        if (!i) symbol(fp,u,u==PR_SET_NAME?"PR_SET_NAME":"PR_GET_NAME",0);
        else string_arg(fp,pid,x,16,1,0,opt.hex);
        return;
    }
    if (IS("ioctl") && i==2) {
        unsigned request=a[1];
        if (!lookup(ioctls,request)) { out("%#lx",x); return; }
        if (request==TIOCGWINSZ || request==TIOCSWINSZ) {
            struct winsize ws;
            if (GET(pid,x,ws)) {
                out("{ws_row=%u, ws_col=%u, ws_xpixel=%u, ws_ypixel=%u}",
                    ws.ws_row,ws.ws_col,ws.ws_xpixel,ws.ws_ypixel);
                return;
            }
        } else if (request==FIONREAD || request==FIONBIO || request==FIOASYNC ||
                   request==TIOCGPGRP || request==TIOCSPGRP || request==TIOCOUTQ ||
                   request==TIOCGSID || request==TIOCGETD || request==TIOCSETD) {
            int v;
            if (GET(pid,x,v)) { out("[%d]",v); return; }
        }
        address(fp,x);
        return;
    }
    if (c=='x') {
        const Flag *bits=IS("flock")?locks:IS("renameat2")?renames:IS("eventfd2")?event_bits:
            IS("timerfd_create")?timer_bits:IS("inotify_init1")?inotify_bits:IS("signalfd4")?signal_bits:
            IS("memfd_create")?memfd_bits:IS("close_range")?close_bits:IS("accept4")?sock_bits:NULL;
        if (bits) { flags(fp,u,bits,NULL,0); return; }
    }
    if (IS("epoll_create1")) {
        symbol(fp,u,u==EPOLL_CLOEXEC?"EPOLL_CLOEXEC":NULL,0); return;
    }
    if (IS("epoll_ctl") && i==1) {
        static const Flag ops[]={BIT(EPOLL_CTL_ADD),BIT(EPOLL_CTL_MOD),BIT(EPOLL_CTL_DEL),{0}};
        symbol(fp,u,lookup(ops,u),1); return;
    }
    if ((ONE("epoll_wait,epoll_pwait,epoll_pwait2") && i==1) ||
        (IS("epoll_ctl") && i==3 && a[1]!=EPOLL_CTL_DEL)) {
        static const Flag events[]={BIT(EPOLLIN),BIT(EPOLLPRI),BIT(EPOLLOUT),BIT(EPOLLERR),BIT(EPOLLHUP),
            BIT(EPOLLRDHUP),BIT(EPOLLONESHOT),BIT(EPOLLET),{0}};
        int array=i==1;
        if (array) out("[");
        for (long j=0; j<(array?ret:1); j++) {
            struct epoll_event ev;
            if (j) out(", ");
            if (j>=1024 || !GET(pid,x+j*sizeof(ev),ev)) { address(fp,x); break; }
            out("{events="); flags(fp,ev.events,events,NULL,0);
            out(", data=%#" PRIx64 "}",(uint64_t)ev.data.u64);
        }
        if (array) out("]");
        return;
    }
    if (ONE("select,pselect6") && i>=1 && i<=3) {
        fd_set_arg(fp,t,x,NULL); return;
    }
    if (ONE("getsockopt,setsockopt") && i>0 && a[1]==SOL_SOCKET) {
        static const Flag sockopts[]={BIT(SO_REUSEADDR),BIT(SO_REUSEPORT),BIT(SO_TYPE),BIT(SO_ERROR),
            BIT(SO_KEEPALIVE),BIT(SO_LINGER),BIT(SO_BROADCAST),BIT(SO_SNDBUF),BIT(SO_RCVBUF),
            BIT(SO_RCVTIMEO),BIT(SO_SNDTIMEO),BIT(SO_ACCEPTCONN),BIT(SO_PASSCRED),{0}};
        if (i==1) { symbol(fp,u,"SOL_SOCKET",0); return; }
        if (i==2) { symbol(fp,u,lookup(sockopts,u),0); return; }
        unsigned size=a[4];
        if (IS("getsockopt") && !GET(pid,a[4],size)) { address(fp,x); return; }
        if (i==4 && IS("getsockopt")) { out("[%u]",size); return; }
        int value;
        if (i==3 && size==sizeof(value) && GET(pid,x,value)) { out("[%d]",value); return; }
    }
    if (IS("getgroups") && i==1 && ret>=0 && x) {
        out("[");
        for (long j=0; j<ret; j++) {
            gid_t gid;
            if (j) out(", ");
            if (j>=1024 || !GET(pid,x+j*sizeof(gid),gid)) { out("..."); break; }
            out("%u",gid);
        }
        out("]"); return;
    }
    switch (c) {
    case 'd':
        if ((!i && ONE("kill,tkill,tgkill,wait4,getpgid,getsid,setpgid,prlimit64,pidfd_open")) ||
            (i==1 && IS("tgkill"))) pid_arg(fp,(int)x);
        else out("%d",(int)x);
        return;
    case 'u':
        if (IS("fadvise64") && i==3) {
            static const Flag adv[]={BIT(POSIX_FADV_NORMAL),BIT(POSIX_FADV_RANDOM),BIT(POSIX_FADV_SEQUENTIAL),
                BIT(POSIX_FADV_WILLNEED),BIT(POSIX_FADV_DONTNEED),BIT(POSIX_FADV_NOREUSE),{0}};
            symbol(fp,u,lookup(adv,u),1);
        } else out("%lu",IS("close_range")?(Word)u:x);
        return;
    case 'l': out("%ld",x); return;
    case 'o': out("%#lo",x); return;
    case 'm': mode_arg(fp,x); return;
    case 'f': descriptor(fp,pid,x); return;
    case 'p': case 's': string_arg(fp,pid,x,0,1,c=='p',opt.hex); return;
    case 'w': string_arg(fp,pid,x,next,0,0,opt.hex); return;
    case 'c': case 'R':
        string_arg(fp,pid,x,ret-(IS("getcwd") && ret>0),0,0,IS("getrandom")?2:opt.hex);
        return;
    case 'v': case 'e': vector(fp,t,x,c=='e'); return;
    case 'O': {
        if (ONE("dup3,pipe2")) flags(fp,u,opens,NULL,0);
        else open_flags(fp,u);
        return;
    }
    case 'P': flags(fp,u,prots,u?NULL:"PROT_NONE",0); return;
    case 'M': flags(fp,u,maps,NULL,0); return;
    case 'F': flags(fp,u,access_bits,u?NULL:"F_OK",0); return;
    case 'E':
        if (u==0x200 && !IS("statx")) symbol(fp,u,IS("unlinkat")?"AT_REMOVEDIR":"AT_EACCESS",0);
        else flags(fp,u,at_bits,IS("statx")?"AT_STATX_SYNC_AS_STAT":NULL,0);
        return;
    case 'z': flags(fp,u,random_bits,NULL,0); return;
    case 'Z': flags(fp,u,waits,NULL,0); return;
    case 'j': flags(fp,u,msg_bits,NULL,0); return;
    case 'g': symbol(fp,u,u && u<=64?signame_of(u):NULL,1); return;
    case 'W': symbol(fp,u,lookup(seek,u),1); return;
    case 'C': symbol(fp,u,lookup(cmds,u),0); return;
    case 'I': ioctl_code(fp,u); return;
    case 'J': symbol(fp,u,lookup(advice,u),0); return;
    case 'H': symbol(fp,u,lookup(blocks,u),0); return;
    case 'k': symbol(fp,u,lookup(clocks,u),0); return;
    case 'h': symbol(fp,u,lookup(limits,u),0); return;
    case 'r': symbol(fp,u,lookup(arch,u),0); return;
    case 'N': named_value(fp,u,families,"AF_???"); return;
    case 'K':
        named_value(fp,u&15,kinds,"SOCK_???");
        if (u&~15U) { out("|"); flags(fp,u&~15U,sock_bits,NULL,0); }
        return;
    case 'Q':
        if (a[0]==AF_INET || a[0]==AF_INET6) named_value(fp,u,protocols,"IPPROTO_???");
        else out("%u",u);
        return;
    case 'b': {
        unsigned len=next;
        if (output_arg(t,i) && !GET(pid,next,len)) break;
        sockaddr_arg(fp,t,x,len); return;
    }
    case 'D': {
        int fds[2];
        if (!GET(pid,x,fds)) break;
        out("[");
        for (int j=0; j<2; j++) {
            if (j) out(", ");
            if (opt.abbrev[t->nr] && j>=opt.limit) { out("..."); break; }
            descriptor(fp,pid,fds[j]);
        }
        out("]");
        return;
    }
    case 'L': case 'V':
        if (!x) break;
        array_arg(fp,t,x,next,c=='L',ret); return;
    case 'G': {
        Word off=0;
        int n=0;
        while (off+18<=(Word)ret && n<65536) {
            unsigned short len;
            if (!GET(pid,x+off+16,len) || len<18 || len>(Word)ret-off) break;
            off+=len; n++;
        }
        out("%#lx /* %d entries */",x,n); return;
    }
    case 'S': {
        struct stat st;
        if (!GET(pid,x,st)) break;
        stat_arg(fp,&st,!opt.abbrev[t->nr]); return;
    }
    case 'U': {
        struct utsname uts;
        if (!GET(pid,x,uts)) break;
        out("{sysname="); quoted(fp,(unsigned char *)uts.sysname,strnlen(uts.sysname,sizeof(uts.sysname)),opt.hex);
        out(", nodename="); quoted(fp,(unsigned char *)uts.nodename,strnlen(uts.nodename,sizeof(uts.nodename)),opt.hex);
        out(", ...}"); return;
    }
    case 'Y': {
        int st;
        if (!ret || !GET(pid,x,st)) break;
        if (WIFEXITED(st)) out("[{WIFEXITED(s) && WEXITSTATUS(s) == %d}]",WEXITSTATUS(st));
        else if (WIFSIGNALED(st)) out("[{WIFSIGNALED(s) && WTERMSIG(s) == %s}]",signame_of(WTERMSIG(st)));
        else out("[%#x]",st);
        return;
    }
    case 'T': case 't': {
        long tv[2];
        if ((output_arg(t,i) && ONE("nanosleep,clock_nanosleep")) || !GET(pid,x,tv)) break;
        out("{tv_sec=%ld, tv_%s=%ld}",tv[0],c=='T'?"nsec":"usec",tv[1]); return;
    }
    case 'q': {
        Word lim[2];
        if (!GET(pid,x,lim)) break;
        int bytes=a[i==3?1:i-1]!=RLIMIT_NOFILE;
        out("{rlim_cur="); limit_value(fp,lim[0],bytes);
        out(", rlim_max="); limit_value(fp,lim[1],bytes); out("}"); return;
    }
    case 'B': {
        uint64_t mask;
        if (!GET(pid,x,mask)) break;
        sigset_arg(fp,mask); return;
    }
    case 'A': {
        Word sa[4];
        if (!GET(pid,x,sa)) break;
        out("{sa_handler=");
        if (sa[0]<2) symbol(fp,sa[0],sa[0]?"SIG_IGN":"SIG_DFL",0);
        else address(fp,sa[0]);
        out(", sa_mask="); sigset_arg(fp,sa[3]);
        out(", sa_flags="); flags(fp,(unsigned)sa[1],action_bits,NULL,0);
        if (sa[1]&0x4000000) out(", sa_restorer=%#lx",sa[2]);
        out("}"); return;
    }
    case 'x':
        if (IS("clock_nanosleep") && x==1) symbol(fp,x,"TIMER_ABSTIME",0);
        else if (IS("prctl") && a[0]==PR_CAPBSET_READ) {
            if (!i) symbol(fp,x,"PR_CAPBSET_READ",0);
            else if (x<BC_PD_CAP_COUNT) symbol(fp,x,bc_pd_cap_names[x],0);
            else out("%#lx /* CAP_??? */",x);
        } else if (IS("statx")) flags(fp,u,stat_bits,NULL,0);
        else if (IS("fcntl") && a[1]==F_SETFD) symbol(fp,u,u==1?"FD_CLOEXEC":NULL,0);
        else if (IS("fcntl") && (a[1]==F_DUPFD || a[1]==F_DUPFD_CLOEXEC)) out("%d",(int)x);
        else if (IS("fcntl") && a[1]==F_SETFL) open_flags(fp,u);
        else out("%#lx",x);
        return;
    case 'a':
        if (ONE("sendmsg,recvmsg") && i==1) { message_arg(fp,t,x,ret); return; }
        if (IS("sigaltstack")) {
            stack_t stack;
            if (!GET(pid,x,stack)) break;
            out("{ss_sp="); address(fp,(Word)stack.ss_sp);
            out(", ss_flags=");
            symbol(fp,stack.ss_flags,stack.ss_flags==SS_DISABLE?"SS_DISABLE":stack.ss_flags==SS_ONSTACK?"SS_ONSTACK":NULL,0);
            out(", ss_size=%zu}",stack.ss_size); return;
        }
        if (IS("statx") && i==4) { statx_arg(fp,t,x); return; }
        if (IS("openat2") && next>=24) {
            uint64_t how[3];
            if (!GET(pid,x,how)) break;
            out("{flags="); open_flags(fp,how[0]);
            if (how[1]) out(", mode=%#" PRIo64,how[1]);
            out(", resolve="); flags(fp,how[2],resolve,NULL,0); out("}"); return;
        }
        if (i && t->call.fmt[i-1]=='b' && ret>=0) {
            unsigned len;
            if (!GET(pid,x,len)) break;
            if (len!=t->socklen) out("[%u => %u]",t->socklen,len);
            else out("[%u]",len);
            return;
        }
        break;
    }
    address(fp,x);
}

/* Stop at the first output parameter. The remaining arguments are
   formatted only at the return stop, after the kernel has filled them. */
static void
arguments_part(FILE *fp, Task *t, int entry, long ret)
{
    const char *name=t->call.name;
    int n=strlen(t->call.fmt), split=n;
    if (!opt.raw[t->nr]) {
        if (IS("prctl") && (t->a[0]==PR_CAPBSET_READ || t->a[0]==PR_SET_NAME || t->a[0]==PR_GET_NAME)) n=2;
        if (IS("ioctl")) {
            unsigned r=t->a[1];
            if (r==FIOCLEX || r==FIONCLEX || r==TIOCNOTTY || r==TIOCEXCL ||
                r==TIOCNXCL || r==TIOCSBRK || r==TIOCCBRK) n=2;
        }
        if (ONE("open,openat") && !(t->a[n-2]&O_CREAT) && (t->a[n-2]&O_TMPFILE)!=O_TMPFILE) n--;
        if (IS("fcntl") && (t->a[1]==F_GETFD || t->a[1]==F_GETFL || t->a[1]==F_GETPIPE_SZ)) n--;
        split=n;
        for (int i=0; i<n; i++) if (output_arg(t,i)) { split=i; break; }
    }
    if (!opt.raw[t->nr] && IS("futex")) {
        if (!entry) return;
        static const char *const ops[]={"WAIT","WAKE","FD","REQUEUE","CMP_REQUEUE","WAKE_OP",
            "LOCK_PI","UNLOCK_PI","TRYLOCK_PI","WAIT_BITSET","WAKE_BITSET","WAIT_REQUEUE_PI",
            "CMP_REQUEUE_PI","LOCK_PI2"};
        unsigned op=t->a[1]&127;
        out("futex("); address(fp,t->a[0]); out(", ");
        if (op<sizeof(ops)/sizeof(*ops)) {
            char label[96];
            snprintf(label,sizeof(label),"FUTEX_%s%s%s",ops[op],t->a[1]&128?"_PRIVATE":"",
                     t->a[1]&256?"|FUTEX_CLOCK_REALTIME":"");
            symbol(fp,t->a[1],label,0);
        } else out("%#lx",t->a[1]);
        if (op!=6 && op!=7 && op!=8 && op!=13) out(", %u",(unsigned)t->a[2]);
        if (op==0 || op==6 || op==9 || op==11 || op==13) {
            long tv[2];
            out(", ");
            if (GET(t->pid,t->a[3],tv)) out("{tv_sec=%ld, tv_nsec=%ld}",tv[0],tv[1]);
            else address(fp,t->a[3]);
        }
        if (op==3 || op==4 || op==5 || op==12) out(", %u",(unsigned)t->a[3]);
        if (op==3 || op==4 || op==5 || op==11 || op==12) { out(", "); address(fp,t->a[4]); }
        if (op==9 || op==10) {
            out(", "); symbol(fp,(unsigned)t->a[5],(unsigned)t->a[5]==UINT_MAX?"FUTEX_BITSET_MATCH_ANY":NULL,0);
        } else if (op==4 || op==5 || op==12) out(", %u",(unsigned)t->a[5]);
        return;
    }
    if (!opt.raw[t->nr] && IS("rt_sigreturn")) {
        if (entry) out("rt_sigreturn(");
        else {
            uint64_t mask;
            if (ptrace(0x420a,t->pid,(void *)sizeof(mask),&mask)==0) {
                out("{mask="); sigset_arg(fp,mask); out("}");
            }
        }
        return;
    }
    if (!opt.raw[t->nr] && IS("clone")) {
        if (!entry) return;
        static const Flag bits[]={BIT(CLONE_VM),BIT(CLONE_FS),BIT(CLONE_FILES),BIT(CLONE_SIGHAND),
            BIT(CLONE_PIDFD),BIT(CLONE_PTRACE),BIT(CLONE_VFORK),BIT(CLONE_PARENT),BIT(CLONE_THREAD),
            BIT(CLONE_NEWNS),BIT(CLONE_SYSVSEM),BIT(CLONE_SETTLS),BIT(CLONE_PARENT_SETTID),
            BIT(CLONE_CHILD_CLEARTID),BIT(CLONE_CHILD_SETTID),BIT(CLONE_NEWUSER),BIT(CLONE_NEWPID),
            BIT(CLONE_NEWNET),{0}};
        Word f=t->a[0];
        out("clone(child_stack="); address(fp,t->a[1]);
        out(", flags=");
        if (f&~255UL || !(f&255)) flags(fp,f&~255UL,bits,NULL,0);
        if (f&255) out("%s%s",f&~255UL?"|":"",signame_of(f&255));
        if (f&CLONE_PARENT_SETTID) { out(", parent_tidptr="); address(fp,t->a[2]); }
#ifdef __aarch64__
        int tls=3, tid=4;
#else
        int tls=4, tid=3;
#endif
        if (f&CLONE_SETTLS) { out(", tls="); address(fp,t->a[tls]); }
        if (f&(CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID)) { out(", child_tidptr="); address(fp,t->a[tid]); }
        return;
    }
    if (entry) out("%s(",name);
    for (int i=entry?0:split; i<(entry?split:n); i++) {
        argument(fp,t,i,ret);
        if (i+1<n) out(", ");
    }
}

static int64_t
now(clockid_t clock)
{
    struct timespec ts;
    clock_gettime(clock,&ts);
    return (int64_t)ts.tv_sec*1000000000+ts.tv_nsec;
}

static int
fd_matches(const char *list, int fd)
{
    if (fd<0) return 0;
    int neg=0;
    while (*list=='!') { neg^=1; list++; }
    if (EQ(list,"all")) return !neg;
    if (EQ(list,"none")) return neg;
    while (*list) {
        if (*list==',') { list++; continue; }
        char *end;
        long n=strtol(list,&end,10);
        if (n==fd) return !neg;
        list=end;
    }
    return neg;
}

static int
path_selected(const char *path)
{
    for (int j=0; j<opt.npaths; j++) if (EQ(path,opt.paths[j])) return 1;
    return 0;
}

static int
fd_selected(Task *t, int fd)
{
    if (fd<0) return 0;
    if (opt.fds && fd_matches(opt.fds,fd)) return 1;
    char path[PATH_MAX];
    return opt.npaths && descriptor_path(t->pid,fd,path,NULL) && path_selected(path);
}

/* Scan indirect descriptors in small batches. Reject wraparound and
   bound the work even if the tracee supplies an impossible nfds. */
static int
selected(Task *t)
{
    if (!opt.trace[t->nr]) return 0;
    if (!opt.npaths && !opt.fds) return 1;
    const char *name=t->call.name;
    if (ONE("poll,ppoll")) {
        struct pollfd fds[64];
        unsigned count=t->a[1];
        if (count>1048576) count=1048576;
        if (t->a[0]>ULONG_MAX-count*sizeof(*fds)) return 0;
        for (unsigned i=0; i<count; i+=64) {
            unsigned n=count-i<64?count-i:64;
            size_t got=fetch(t->pid,t->a[0]+i*sizeof(*fds),fds,n*sizeof(*fds));
            for (size_t j=0; j<got/sizeof(*fds); j++)
                if (fd_selected(t,fds[j].fd)) return 1;
            if (got<n*sizeof(*fds)) break;
        }
        return 0;
    }
    if (ONE("select,pselect6")) {
        int n=(int)t->a[0];
        if (n>1048576) n=1048576;
        const int bits=sizeof(Word)*CHAR_BIT;
        for (int i=1; i<=3; i++) {
            if (!t->a[i] || n<=0) continue;
            int words=(n+bits-1)/bits;
            if (t->a[i]>ULONG_MAX-words*sizeof(Word)) continue;
            for (int j=0; j<words; j+=64) {
                Word buf[64];
                int count=words-j<64?words-j:64;
                size_t len=count*sizeof(Word);
                if (fetch(t->pid,t->a[i]+j*sizeof(Word),buf,len)!=len) break;
                for (int k=0; k<count; k++)
                    for (Word w=buf[k]; w; w&=w-1) {
                        int fd=(j+k)*bits+__builtin_ctzl(w);
                        if (fd<n && fd_selected(t,fd)) return 1;
                    }
            }
        }
        return 0;
    }
    for (int i=0; t->call.fmt[i]; i++) {
        Word x=t->a[i];
        if (t->call.fmt[i]=='f') {
            if (fd_selected(t,x)) return 1;
        } else if (t->call.fmt[i]=='p' && opt.npaths) {
            if (!i && ONE("symlink,symlinkat")) continue;
            char buf[PATH_MAX];
            size_t n=fetch(t->pid,x,buf,sizeof(buf));
            if (n && memchr(buf,0,n) && path_selected(buf)) return 1;
        }
    }
    return 0;
}

static void
pid_arg(FILE *fp, int pid)
{
    out("%d",pid);
    if (!opt.comm || pid<=0) return;
    char file[64], comm[64];
    snprintf(file,sizeof(file),"/proc/%d/comm",pid);
    FILE *f=fopen(file,"r");
    if (f) {
        if (fgets(comm,sizeof(comm),f)) {
            comm[strcspn(comm,"\n")]=0;
            out("<%s>",comm);
        }
        fclose(f);
    }
}

static void
prefix(FILE *fp, Task *t, int exited)
{
    if (!opt.separate) {
        if (opt.forcepid || (opt.output && (opt.follow || opt.npids>1))) out("%-5d ",t->pid);
        else if (opt.count>1) out("[pid %5d] ",t->pid);
    }
    if (opt.absolute) {
        int64_t ns=now(CLOCK_REALTIME);
        time_t sec=ns/1000000000;
        if (opt.absolute>=3) out("%jd",(intmax_t)sec);
        else {
            char buf[32];
            strftime(buf,sizeof(buf),"%T",localtime(&sec));
            out("%s",buf);
        }
        if (opt.absolute_digits) {
            long scale=opt.absolute_digits==9?1:opt.absolute_digits==6?1000:1000000;
            out(".%0*ld",opt.absolute_digits,(long)(ns%1000000000)/scale);
        }
        out(" ");
    }
    if (opt.relative) {
        int64_t ns=now(CLOCK_MONOTONIC);
        double dt=opt.previous?(ns-opt.previous)*1e-9:0;
        out(opt.absolute?"(+%*.*f) ":"%*.*f ",opt.relative_digits?opt.relative_digits+7:6,opt.relative_digits,dt);
        opt.previous=ns;
    }
    if (opt.number) out("[%4d] ",t->nr);
    if (opt.ip) {
        if (exited) out("[????????????????] ");
        else out("[%016lx] ",t->ip);
    }
}

static void
interrupt_line(Task *t)
{
    Task *prev=opt.pending;
    if (!prev || prev==t || opt.separate) return;
    fputs(" <unfinished ...>\n",prev->out);
    prev->split=1;
    opt.pending=NULL;
}

static void
begin_line(Task *t)
{
    size_t len;
    FILE *fp=open_memstream(&t->head,&len);
    if (!fp) fail(0,"open_memstream: %s",strerror(errno));
    prefix(fp,t,0);
    arguments_part(fp,t,1,0);
    fclose(fp);
    if (opt.status==31) {
        interrupt_line(t);
        fputs(t->head,t->out);
        fflush(t->out);
        opt.pending=t;
    }
}

static void
error_result(FILE *fp, int err)
{
    for (int i=0; i<EN_COUNT; i++) if (en_table[i].number==err) {
        out("-1 %s (%s)",en_table[i].name,strerror(err)); return;
    }
    switch (err) {
    case 512: out("? ERESTARTSYS (To be restarted if SA_RESTART is set)"); break;
    case 513: out("? ERESTARTNOINTR (To be restarted)"); break;
    case 514: out("? ERESTARTNOHAND (To be restarted if no handler)"); break;
    case 516: out("? ERESTART_RESTARTBLOCK (Interrupted by signal)"); break;
    default: out("-1 ERRNO_%d (%s)",err,strerror(err));
    }
}

static void
dump_buffer(FILE *fp, pid_t pid, Word addr, long len)
{
    for (long off=0; off<len && off<1048576; off+=16) {
        unsigned char buf[16];
        int n=len-off<16?len-off:16;
        if (fetch(pid,addr+off,buf,n)!=(size_t)n) break;
        out(" | %05lx  ",off);
        for (int i=0; i<16; i++) {
            if (i==8) out(" ");
            if (i<n) out("%02x ",buf[i]); else out("   ");
        }
        out(" ");
        for (int i=0; i<16; i++)
            fputc(i>=n?' ':buf[i]>=32 && buf[i]<127?buf[i]:'.',fp);
        out(" |\n");
    }
}

static void
dump_io(FILE *fp, Task *t, long ret)
{
    const char *name=t->call.name;
    int reading=ONE("read,pread64,readv,preadv,preadv2,recvfrom,recvmsg");
    const char *list=reading?opt.reads:
        ONE("write,pwrite64,writev,pwritev,pwritev2,sendto,sendmsg")?opt.writes:NULL;
    if (!list || !fd_matches(list,t->a[0]) || (reading && ret<=0)) return;
    Word addr=t->a[1], count=t->a[2], remaining=reading?(Word)ret:ULONG_MAX;
    if (ONE("sendmsg,recvmsg")) {
        struct msghdr m;
        if (!GET(t->pid,addr,m)) return;
        addr=(Word)m.msg_iov;
        count=m.msg_iovlen;
    } else if (t->call.fmt[1]!='V') {
        dump_buffer(fp,t->pid,addr,reading?ret:(long)count);
        return;
    }
    Word budget=1048576;
    for (Word i=0; i<count && i<1024 && remaining && budget; i++) {
        struct iovec v;
        if (!GET(t->pid,addr+i*sizeof(v),v)) break;
        Word len=v.iov_len<remaining?v.iov_len:remaining;
        out(" * %lu bytes in buffer %lu\n",len,i);
        if (len>budget) len=budget;
        dump_buffer(fp,t->pid,(Word)v.iov_base,len);
        budget-=len;
        remaining-=len;
    }
}

/* Resolve a file offset in an executable mapping. Check the device and
   inode before inspecting a file named in another process's maps. */
static void
stack_symbol(FILE *fp, const char *path, unsigned maj, unsigned min, Word ino, Word offset)
{
    if (!ino || path[0]!='/') return;
    struct stat st;
    if (stat(path,&st)<0 || !S_ISREG(st.st_mode) || st.st_ino!=ino ||
        st.st_dev!=makedev(maj,min) || st.st_size<64 || st.st_size>128*1024*1024) return;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
    if (fd<0) return;
    if (fstat(fd,&st)<0 || !S_ISREG(st.st_mode) || st.st_ino!=ino ||
        st.st_dev!=makedev(maj,min) || st.st_size<64 || st.st_size>128*1024*1024) {
        close(fd);
        return;
    }
    void *data=mmap(NULL,st.st_size,PROT_READ,MAP_PRIVATE,fd,0);
    close(fd);
    if (data==MAP_FAILED) return;
    struct er_file elf;
    if (er_open(&elf,data,st.st_size)) {
        for (size_t i=0; i<elf.count && elf.wide; i++) {
            struct er_section *sec=&elf.sections[i];
            if ((sec->type!=SHT_SYMTAB && sec->type!=SHT_DYNSYM) ||
                sec->entry!=sizeof(Elf64_Sym) || sec->offset>elf.size ||
                sec->size>elf.size-sec->offset) continue;
            for (size_t j=0; j+sec->entry<=sec->size; j+=sec->entry) {
                size_t pos=sec->offset+j;
                if (ELF64_ST_TYPE(er_number(&elf,pos+4,1))!=STT_FUNC) continue;
                size_t idx=er_number(&elf,pos+6,2);
                if (!idx || idx>=elf.count) continue;
                struct er_section *code=&elf.sections[idx];
                Word start=er_number(&elf,pos+8,8)-code->addr+code->offset;
                if (offset<start || offset-start>=er_number(&elf,pos+16,8)) continue;
                const char *sym=er_string(&elf,sec->link,er_number(&elf,pos,4));
                if (!*sym || strcspn(sym,"\n\r")!=strlen(sym)) continue;
                out("%.512s+%#lx",sym,offset-start);
                goto done;
            }
        }
done:
        er_close(&elf);
    }
    munmap(data,st.st_size);
}

/* Resolve native frame-pointer chains against the tracee's mapped images. */
static void
stack_trace(FILE *fp, Task *t)
{
    char path[64], line[PATH_MAX+128];
    snprintf(path,sizeof(path),"/proc/%d/maps",t->pid);
    FILE *mapsfile=fopen(path,"r");
    if (!mapsfile) return;
    Word ip=t->ip, ptr=t->sp;
    for (int i=0; ip && i<opt.frames && i<1024; i++) {
        rewind(mapsfile);
        Word lo,hi,off,ino;
        unsigned maj,min;
        int pos=0;
        while (fgets(line,sizeof(line),mapsfile)) {
            if (sscanf(line,"%lx-%lx %*s %lx %x:%x %lu %n",&lo,&hi,&off,&maj,&min,&ino,&pos)!=6 ||
                ip<lo || ip>=hi) continue;
            line[strcspn(line,"\n")]=0;
            if (pos>0 && (size_t)pos<strlen(line)) {
                out(" > %s(",line+pos);
                long start=fp!=t->out?ftell(fp):-1;
                stack_symbol(fp,line+pos,maj,min,ino,ip-lo+off);
                if (start>=0 && ftell(fp)==start) out("+0x0");
                out(") [%#lx]\n",ip-lo+off);
            }
            break;
        }
        Word frame[2];
        if (!GET(t->pid,ptr,frame) || frame[0]<=ptr || frame[0]-ptr>8388608) break;
        ptr=frame[0]; ip=frame[1];
    }
    fclose(mapsfile);
}

static void
finish_line(Task *t, long ret, int no_return, int64_t elapsed)
{
    const char *name=t->call.name;
    char *tail=NULL;
    size_t len=0;
    FILE *fp=open_memstream(&tail,&len);
    if (!fp) fail(0,"open_memstream: %s",strerror(errno));
    if (t->split) {
        prefix(fp,t,0);
        out("<... %s resumed>",name);
    }
    arguments_part(fp,t,0,ret);
    out(")");
    fflush(fp);
    long pad=opt.align-(long)len-(t->split?0:(long)strlen(t->head));
    if (pad>1048576) pad=1048576;
    out("%*s= ",pad>0?(int)pad:1,"");
    if (no_return) out("?");
    else if (ret<0 && ret>=-4095) error_result(fp,-ret);
    else if (opt.raw[t->nr] || ONE("brk,mmap,mremap,shmat")) out("%#lx",ret);
    else if (ONE("open,openat,openat2,creat,dup,dup2,dup3,socket,accept,accept4,memfd_create,epoll_create,epoll_create1,eventfd,eventfd2,inotify_init,inotify_init1,timerfd_create,signalfd,signalfd4,pidfd_open")) descriptor(fp,t->pid,ret);
    else if (IS("umask")) out("%#lo",ret);
    else if (IS("fcntl") && t->a[1]==F_GETFD && ret==FD_CLOEXEC) {
        out("0x1 (flags "); symbol(fp,ret,"FD_CLOEXEC",0); out(")");
    }
    else if (IS("fcntl") && t->a[1]==F_GETFL) {
        out("%#lx (flags ",ret);
        int style=opt.style;
        opt.style=0;
        open_flags(fp,ret);
        opt.style=style;
        out(")");
    } else if (ONE("getpid,getppid,gettid,fork,vfork,clone,clone3,wait4") && ret>0) pid_arg(fp,ret);
    else out("%ld",ret);
    if (t->injected && opt.inject[t->nr].replace) out(" (INJECTED)");
    if (!opt.raw[t->nr] && ONE("select,pselect6") && ret>=0) {
        if (!ret) out(" (Timeout)");
        else {
            out(" (");
            int count=fd_set_arg(fp,t,t->a[1],"in ");
            count+=fd_set_arg(fp,t,t->a[2],count?", out ":"out ");
            count+=fd_set_arg(fp,t,t->a[3],count?", except ":"except ");
            if (t->a[4]) {
                out("%sleft ",count?", ":"");
                argument(fp,t,4,ret);
            }
            out(")");
        }
    }
    if (!opt.raw[t->nr] && ONE("poll,ppoll") && ret>=0 && (!ret || opt.verbose[t->nr])) {
        if (!ret) out(" (Timeout)");
        else {
            out(" ([");
            int sep=0;
            for (Word i=0; i<t->a[1] && i<1024; i++) {
                struct pollfd p;
                if (!GET(t->pid,t->a[0]+i*sizeof(p),p)) break;
                if (!p.revents) continue;
                if (opt.abbrev[t->nr] && sep>=opt.limit) { out("%s...",sep?", ":""); break; }
                out("%s{fd=%d",sep?", ":"",p.fd);
                out(", revents="); flags(fp,p.revents,poll_bits,NULL,0);
                out("}"); sep++;
            }
            out("])");
        }
    }
    if (t->injected && opt.inject[t->nr].delayed) out(" (DELAYED)");
    if (opt.duration && !no_return) out(" <%.*f>",opt.duration_digits,elapsed*1e-9);
    out("\n");
    fclose(fp);
    interrupt_line(t);
    if (opt.status!=31 && !t->split) fputs(t->head,t->out);
    fputs(tail,t->out);
    free(tail);
    dump_io(t->out,t,ret);
    if (opt.stack && !no_return) stack_trace(t->out,t);
    fflush(t->out);
    opt.pending=NULL;
}

static void
record(Task *t, long ret, int no_return, int64_t cpu)
{
    int64_t elapsed=now(CLOCK_MONOTONIC)-t->start;
    int error=ret<0 && ret>=-4095;
    if (!no_return && t->exit_stack) {
        free(t->exit_stack);
        t->exit_stack=NULL;
    }
    if (t->show && (opt.status & (no_return?4:error?2:1))) {
        if (opt.summary && !no_return) {
            Stat *s=&opt.stats[t->nr];
            int64_t dt=(opt.wall?elapsed:cpu-t->cpu)-opt.overhead*1000;
            if (dt<0) dt=0;
            s->nr=t->nr;
            if (!s->count || dt<s->min) s->min=dt;
            if (dt>s->max) s->max=dt;
            s->count++; s->errors+=error; s->total+=dt;
        }
        if (t->head) finish_line(t,ret,no_return,elapsed);
        opt.maxcalls--;
    }
    free(t->head); t->head=NULL;
    t->active=t->show=t->injected=t->split=0;
}

static int64_t
sort_value(const Stat *s)
{
    switch (opt.sort-1) {
    case 0: return -s->nr;
    case 3: return s->min;
    case 4: return s->max;
    case 5: return s->total/s->count;
    case 6: return s->count;
    case 7: return s->errors;
    default: return s->total;
    }
}

static int
compare_stats(const void *a, const void *b)
{
    const Stat *x=a,*y=b;
    if (opt.sort==9 && calls[x->nr].name && calls[y->nr].name)
        return strcmp(calls[x->nr].name,calls[y->nr].name);
    int64_t u=sort_value(x),v=sort_value(y);
    return u==v?x->nr-y->nr:u>v?-1:1;
}

static void
summary_row(FILE *fp, const Stat *s, const Stat *total, int rule)
{
    static const char *labels[]={"","% time","seconds","shortest","longest","usecs/call","calls","errors","syscall"};
    static const int widths[]={0,6,11,8,8,11,9,9,16};
    for (int i=0; opt.columns[i]; i++) {
        int c=opt.columns[i], w=widths[c];
        if (i) out(" ");
        if (rule) out("%.*s",w,"----------------");
        else if (!s) out("%*s",c==8?(opt.columns[i+1]?-w:0):w,labels[c]);
        else switch (c) {
        case 1: out("%6.2f",s==total?100.0:total->total?100.0*s->total/total->total:0.0); break;
        case 2: out("%11.6f",s->total*1e-9); break;
        case 3: case 4: out("%8.6f",(c==3?s->min:s->max)*1e-9); break;
        case 5: out("%11ld",(long)(s->total/s->count/1000)); break;
        case 6: out("%9ld",s->count); break;
        case 7: if (s->errors) out("%9ld",s->errors); else out("         "); break;
        case 8: out("%-*s",opt.columns[i+1]?w:0,s==total?"total":calls[s->nr].name?calls[s->nr].name:"unknown"); break;
        }
    }
    out("\n");
}

static void
summary(void)
{
    Stat rows[512], total={0};
    int n=0, has_name=0;
    for (int i=0; i<512; i++) {
        Stat s=opt.stats[i];
        if (!s.count) continue;
        if (!n || s.min<total.min) total.min=s.min;
        if (s.max>total.max) total.max=s.max;
        total.count+=s.count; total.errors+=s.errors; total.total+=s.total;
        rows[n++]=s;
    }
    if (!n) return;
    int i=0;
    for (; opt.columns[i]; i++) if (opt.columns[i]==8) has_name=1;
    if (!has_name) { opt.columns[i]=8; opt.columns[i+1]=0; }
    qsort(rows,n,sizeof(Stat),compare_stats);
    summary_row(opt.out,NULL,&total,0);
    summary_row(opt.out,NULL,&total,1);
    for (i=0; i<n; i++) summary_row(opt.out,&rows[i],&total,0);
    summary_row(opt.out,NULL,&total,1);
    summary_row(opt.out,&total,&total,0);
}

/* Linux PTRACE_GET_SYSCALL_INFO payload, common to both native ABIs.
   Unlike an entry/exit toggle this also works after attach and exec. */
struct stop_info {
    uint8_t op, pad[3];
    uint32_t arch;
    uint64_t ip, sp;
    union {
        struct { uint64_t nr, args[6]; } entry;
        struct { int64_t result; uint8_t error; } exit;
    } u;
};

static int
change_register(Task *t, int entry, long result)
{
#if defined(__x86_64__)
    size_t off=entry?offsetof(struct user_regs_struct,orig_rax):offsetof(struct user_regs_struct,rax);
    return ptrace(PTRACE_POKEUSER,t->pid,(void *)off,(void *)(entry?-1L:result));
#elif defined(__aarch64__)
    int nr=-1;
    struct iovec io={&nr,sizeof(nr)};
    if (entry) return ptrace(PTRACE_SETREGSET,t->pid,(void *)0x404,&io);
    Word regs[34];
    io=(struct iovec){regs,sizeof(regs)};
    if (ptrace(PTRACE_GETREGSET,t->pid,(void *)NT_PRSTATUS,&io)<0) return -1;
    regs[0]=result;
    return ptrace(PTRACE_SETREGSET,t->pid,(void *)NT_PRSTATUS,&io);
#else
    errno=ENOTSUP;
    return -1;
#endif
}

static Word
frame_pointer(pid_t pid)
{
#ifdef __x86_64__
    return ptrace(PTRACE_PEEKUSER,pid,(void *)offsetof(struct user_regs_struct,rbp),NULL);
#elif defined(__aarch64__)
    Word regs[34];
    struct iovec io={regs,sizeof(regs)};
    if (ptrace(PTRACE_GETREGSET,pid,(void *)NT_PRSTATUS,&io)==0) return regs[29];
#endif
    return 0;
}

static int
syscall_stop(Task *t, int64_t cpu)
{
    struct stop_info info={0};
    if (ptrace(0x420e,t->pid,(void *)sizeof(info),&info)<0) {
        if (errno!=ESRCH) fail(0,"PTRACE_GET_SYSCALL_INFO: %s",strerror(errno));
        return 0;
    }
    if (info.op==1 || info.op==3) {
        if (t->active) return 0;
        t->active=1;
        t->ip=info.ip;
        if (opt.stack && opt.summary!='c') t->sp=frame_pointer(t->pid);
        t->nr=info.u.entry.nr<511?(int)info.u.entry.nr:511;
        t->call=calls[t->nr];
        if (!t->call.name) {
            snprintf(t->unknown,sizeof(t->unknown),"syscall_%#" PRIx64,info.u.entry.nr);
            t->call=(Call){t->unknown,"xxxxxx"};
        }
        /* Until the first successful exec, other calls belong to our
           launcher, including diagnostics if the executable is invalid. */
        if (t->newborn && t->pid==opt.root && !EQ(t->call.name,"execve")) {
            t->active=0;
            return 0;
        }
        for (int i=0; i<6; i++) t->a[i]=info.u.entry.args[i];
        t->show=selected(t);
        if (t->show && opt.summary!='c') {
            const char *b=strchr(t->call.fmt,'b');
            if (b && b[1]=='a') {
                t->socklen=0;
                fetch(t->pid,t->a[b-t->call.fmt+1],&t->socklen,sizeof(t->socklen));
            }
            if (EQ(t->call.name,"recvmsg")) {
                struct msghdr m;
                t->socklen=GET(t->pid,t->a[1],m)?m.msg_namelen:0;
            }
            begin_line(t);
            /* There is no address space left at the final wait stop. */
            if (opt.stack && (opt.status&4) && (EQ(t->call.name,"exit") || EQ(t->call.name,"exit_group"))) {
                size_t len;
                FILE *fp=open_memstream(&t->exit_stack,&len);
                if (fp) { stack_trace(fp,t); fclose(fp); }
            }
        }
        t->start=now(CLOCK_MONOTONIC);
        t->cpu=cpu;
        Injection rule=opt.inject[t->nr];
        if (!rule.first || (t->newborn && EQ(t->call.name,"execve"))) return 0;
        unsigned n=++t->hits[t->nr];
        if (n<rule.first || n>rule.last || (n-rule.first)%rule.step) return 0;
        if (rule.before) usleep(rule.before);
        if (rule.replace && change_register(t,1,0)<0) fail(0,"cannot inject: %s",strerror(errno));
        t->injected=1;
        return rule.sig;
    }
    if (info.op==2 && t->active) {
        if (EQ(t->call.name,"execve")) t->ip=info.ip;
        long ret=info.u.exit.result;
        if (t->injected) {
            Injection rule=opt.inject[t->nr];
            if (rule.after) usleep(rule.after);
            if (rule.replace) {
                ret=rule.result;
                if (change_register(t,0,ret)<0) fail(0,"cannot inject: %s",strerror(errno));
            }
        }
        if ((opt.fd&FD_SOCKET) && ret>=0) {
            if (EQ(t->call.name,"socket")) remember_socket(t->pid,ret,t->a[0],t->a[1],t->a[2]);
            if (EQ(t->call.name,"socketpair")) {
                int fds[2];
                if (GET(t->pid,t->a[3],fds))
                    for (int j=0; j<2; j++) remember_socket(t->pid,fds[j],t->a[0],t->a[1],t->a[2]);
            }
        }
        record(t,ret,0,cpu);
    }
    return 0;
}

static FILE *
trace_file(const char *path)
{
    int fd=open(path,O_WRONLY|O_CLOEXEC|O_CREAT|(opt.append?O_APPEND:O_TRUNC),0666);
    FILE *fp=fd<0?NULL:fdopen(fd,opt.append?"a":"w");
    if (!fp) fail(0,"Can't fopen '%s': %s",path,strerror(errno));
    return fp;
}

static Task *
find_task(pid_t pid)
{
    for (Task *t=opt.tasks; t; t=t->next) if (t->pid==pid) return t;
    return NULL;
}

static Task *
add_task(pid_t pid, int attached)
{
    Task *t=calloc(1,sizeof(*t));
    if (!t) fail(0,"out of memory");
    t->pid=pid;
    t->attached=attached;
    t->out=opt.out;
    if (opt.separate) {
        char path[PATH_MAX];
        if (snprintf(path,sizeof(path),"%s.%d",opt.output,pid)>=(int)sizeof(path))
            fail(0,"output path too long");
        t->out=trace_file(path);
    }
    t->next=opt.tasks;
    opt.tasks=t;
    opt.count++;
    return t;
}

static void
remove_task(Task *t)
{
    Task **link=&opt.tasks;
    while (*link!=t) link=&(*link)->next;
    *link=t->next;
    if (opt.pending==t) opt.pending=NULL;
    if (opt.separate && (ferror(t->out) || fclose(t->out)))
        fail(0,"write: %s",strerror(errno?errno:EIO));
    free(t->head);
    free(t->exit_stack);
    free(t);
    opt.count--;
}

static void
signal_line(Task *t, int sig)
{
    if (opt.summary=='c' || sig<1 || sig>64 || !opt.signals[sig]) return;
    siginfo_t si={0};
    if (ptrace(PTRACE_GETSIGINFO,t->pid,NULL,&si)<0) return;
    interrupt_line(NULL);
    FILE *fp=t->out;
    prefix(fp,t,0);
    const char *s=signame_of(sig);
    out("--- %s {si_signo=",s); symbol(fp,sig,s,1); out(", si_code=");
    static const Flag codes[]={BIT(SI_USER),BIT(SI_KERNEL),BIT(SI_QUEUE),BIT(SI_TKILL),BIT(SI_TIMER),{0}},
        child[]={BIT(CLD_EXITED),BIT(CLD_KILLED),BIT(CLD_DUMPED),BIT(CLD_STOPPED),BIT(CLD_CONTINUED),BIT(CLD_TRAPPED),{0}},
        segv[]={BIT(SEGV_MAPERR),BIT(SEGV_ACCERR),{0}};
    int chld=sig==SIGCHLD && si.si_code>0;
    const char *code=lookup(chld?child:sig==SIGSEGV && si.si_code>0 && si.si_code!=SI_KERNEL?segv:codes,si.si_code);
    symbol(fp,(long)si.si_code,code,1);
    if (chld || si.si_code<=0) {
        out(", si_pid="); pid_arg(fp,si.si_pid);
        out(", si_uid=%u",si.si_uid);
    }
    if (chld) {
        out(", si_status=");
        if (si.si_code==CLD_EXITED) out("%d",si.si_status);
        else out("%s",signame_of(si.si_status));
        out(", si_utime=%ld, si_stime=%ld",(long)si.si_utime,(long)si.si_stime);
    } else if ((sig==SIGSEGV || sig==SIGBUS || sig==SIGILL || sig==SIGFPE) && si.si_code>0) {
        out(", si_addr="); address(fp,(Word)si.si_addr);
    }
    out("} ---\n");
    fflush(fp);
}

static void
exit_line(Task *t, int status)
{
    if (t->active) record(t,0,1,0);
    if (opt.summary=='c' || (WIFEXITED(status)?(opt.quiet&2):!opt.signals[WTERMSIG(status)])) return;
    interrupt_line(NULL);
    FILE *fp=t->out;
    prefix(fp,t,1);
    if (WIFEXITED(status)) out("+++ exited with %d +++\n",WEXITSTATUS(status));
    else out("+++ killed by %s%s +++\n",signame_of(WTERMSIG(status)),WCOREDUMP(status)?" (core dumped)":"");
    fflush(fp);
}

static long
trace_options(void)
{
    long flags=PTRACE_O_TRACESYSGOOD|PTRACE_O_TRACEEXEC;
    if (opt.follow) flags|=PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE;
    if (opt.kill_exit) flags|=PTRACE_O_EXITKILL;
    if (opt.seccomp) flags|=PTRACE_O_TRACESECCOMP;
    return flags;
}

static volatile sig_atomic_t interrupted;
static void
stop_tracer(int sig)
{
    interrupted=sig;
}

static void
detach_task(Task *t)
{
    /* A running task is released by the kernel when this tracer exits. */
    int detached=ptrace(PTRACE_DETACH,t->pid,NULL,NULL)==0;
    if ((detached || interrupted || !opt.maxcalls) && !(opt.quiet&1))
        fprintf(stderr,"strace: Process %d detached\n",t->pid);
    if (t->head && !t->split) {
        if (opt.status!=31 && (opt.status&16)) fputs(t->head,t->out);
        if (opt.status&16) fputs(" <detached ...>\n",t->out);
    }
    remove_task(t);
}

/* A successful exec by another thread takes over the leader's PID.
   Keep its pending syscall and counters, but continue in the leader's log. */
static Task *
exec_thread(Task *leader, pid_t pid)
{
    Word old=0;
    if (ptrace(PTRACE_GETEVENTMSG,pid,NULL,&old)<0 || !old || old==(Word)pid) return leader;
    Task *thread=find_task(old);
    if (!thread) return leader;
    if (leader->active) record(leader,0,1,0);
    if (thread->head && !thread->split && (opt.status&16)) {
        if (opt.status!=31) fputs(thread->head,thread->out);
        fprintf(thread->out," <pid changed to %d ...>\n",pid);
        opt.pending=NULL;
        thread->split=1;
    }
    FILE *previous=thread->out;
    thread->out=leader->out;
    leader->out=previous;
    remove_task(leader);
    thread->pid=pid;
    if (opt.summary!='c' && !(opt.quiet&8)) {
        interrupt_line(NULL);
        prefix(thread->out,thread,0);
        fprintf(thread->out,"+++ superseded by execve in pid %lu +++\n",old);
    }
    return thread;
}

static int
trace_loop(void)
{
    int rc=0;
    while (opt.tasks && !interrupted) {
        int status;
        struct rusage ru;
        pid_t pid=wait4(-1,&status,__WALL,&ru);
        if (pid<0) {
            if (errno==EINTR) continue;
            if (errno==ECHILD) break;
            fail(0,"wait4: %s",strerror(errno));
        }
        if (opt.debug) fprintf(stderr,"strace: wait4 returned pid %d status %#x\n",pid,status);
        Task *t=find_task(pid);
        if (!t) {
            /* A new thread can stop before its parent's fork event. */
            if (WIFSTOPPED(status)) { t=add_task(pid,0); t->newborn=1; }
            else continue;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid==opt.root) rc=WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);
            exit_line(t,status);
            if (t->exit_stack) fputs(t->exit_stack,t->out);
            remove_task(t);
            continue;
        }
        int sig=WSTOPSIG(status), event=(unsigned)status>>16, deliver=0;
        if (sig==(SIGTRAP|0x80) || event==PTRACE_EVENT_SECCOMP) {
            deliver=syscall_stop(t,((int64_t)ru.ru_stime.tv_sec*1000000+ru.ru_stime.tv_usec)*1000);
        } else if (event==PTRACE_EVENT_FORK || event==PTRACE_EVENT_VFORK || event==PTRACE_EVENT_CLONE) {
            Word child=0;
            if (ptrace(PTRACE_GETEVENTMSG,pid,NULL,&child)==0 && child) {
                if (!find_task(child)) add_task(child,t->attached)->newborn=1;
                if (!(opt.quiet&1)) fprintf(stderr,"strace: Process %lu attached\n",child);
            }
        } else if (event==PTRACE_EVENT_EXEC) {
            t=exec_thread(t,pid);
            if (opt.detach && !t->newborn) { detach_task(t); continue; }
        } else if (sig==SIGTRAP && !event && opt.seccomp && t->newborn && pid==opt.root) {
            opt.seccomp=0;
        } else if (!event && !(sig==SIGSTOP && t->newborn)) {
            signal_line(t,sig);
            deliver=sig;
        }
        if (event==PTRACE_EVENT_EXEC || sig==SIGSTOP) t->newborn=0;
        if (!opt.maxcalls) {
            if (!(opt.quiet&1)) fputs("strace: System call limit has been reached, detaching tracees\n",stderr);
            detach_task(t);
            break;
        }
        int request=opt.seccomp && !t->active?PTRACE_CONT:PTRACE_SYSCALL;
        if (ptrace(request,pid,NULL,(void *)(long)deliver)<0 && errno!=ESRCH)
            fail(0,"ptrace: %s",strerror(errno));
    }
    /* Normal tracer exit releases any remaining ptrace relationships,
       including tasks that were running when interrupted. */
    while (opt.tasks) detach_task(opt.tasks);
    if (opt.summary) summary();
    if (opt.out) fflush(opt.out);
    return interrupted?128+interrupted:rc;
}

static char *
executable(char *prog)
{
    struct stat st;
    if (strchr(prog,'/')) {
        if (stat(prog,&st)<0) fail(0,"Cannot stat '%s': %s",prog,strerror(errno));
        return prog;
    }
    char *path=getenv("PATH");
    char *dirs=strdup(path?path:"/bin:/usr/bin"), *rest=dirs, *dir;
    while ((dir=strsep(&rest,":"))) {
        char buf[PATH_MAX];
        if (snprintf(buf,sizeof(buf),"%s/%s",*dir?dir:".",prog)>=(int)sizeof(buf)) continue;
        if (!stat(buf,&st) && S_ISREG(st.st_mode) && !access(buf,X_OK)) return strdup(buf);
    }
    fail(0,"Cannot find executable '%s'",prog);
}

static void
credentials(void)
{
    if (!opt.user) return;
    char *s=opt.user, *user=strsep(&s,":");
    uid_t uid;
    gid_t gid;
    if (s) {
        long u=number(user),g=number(s);
        if (u<0 || u>=UINT_MAX || g<0 || g>=UINT_MAX) fail(0,"invalid user '%s'",user);
        uid=u; gid=g;
        if (setgroups(0,NULL)<0) fail(0,"setgroups: %s",strerror(errno));
    } else {
        struct passwd *pw=getpwnam(user);
        if (!pw) fail(0,"Cannot find user '%s'",user);
        uid=pw->pw_uid; gid=pw->pw_gid;
        if (initgroups(user,gid)<0) fail(0,"initgroups: %s",strerror(errno));
    }
    if (setgid(gid)<0 || setuid(uid)<0) fail(0,"cannot change credentials: %s",strerror(errno));
}

/* A classic BPF program returning TRACE for selected native syscall
   numbers. If the kernel refuses the filter, use normal syscall stops. */
static int
install_filter(void)
{
    struct insn { uint16_t code; uint8_t yes,no; uint32_t k; } code[1028];
    int n=0;
    code[n++]=(struct insn){0x20,0,0,0}; /* load seccomp_data.nr */
    for (int i=0; i<512; i++) if (opt.trace[i] || opt.inject[i].first) {
        code[n++]=(struct insn){0x15,0,1,i};
        code[n++]=(struct insn){6,0,0,0x7ff00000}; /* SECCOMP_RET_TRACE */
    }
    code[n++]=(struct insn){6,0,0,0x7fff0000}; /* SECCOMP_RET_ALLOW */
    struct { unsigned short len; struct insn *filter; } prog={n,code};
    return prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0 && prctl(PR_SET_SECCOMP,2,&prog)==0;
}

static void
run_program(char *file, char **argv)
{
    bos_pipe_as_given();
    /* Bash supplies its own environment functions. Keep -E entirely
       local to this exec, including removals and repeated replacements. */
    extern char **environ;
    size_t count=0;
    while (environ[count]) count++;
    char **env=calloc(count+opt.nenv+1,sizeof(*env));
    if (!env) fail(0,"out of memory");
    memcpy(env,environ,count*sizeof(*env));
    for (int i=0; i<opt.nenv; i++) {
        char *s=opt.env[i];
        size_t len=strcspn(s,"="), j=0;
        while (j<count && (strncmp(env[j],s,len) || env[j][len]!='=')) j++;
        if (s[len]) {
            env[j]=s;
            if (j==count) count++;
        } else if (j<count) {
            memmove(env+j,env+j+1,(count-j)*sizeof(*env));
            count--;
        }
    }
    if (opt.argv0) argv[0]=opt.argv0;
    credentials();
    if (opt.daemon) {
        int syncfd[2];
        if (pipe2(syncfd,O_CLOEXEC)<0) fail(0,"pipe: %s",strerror(errno));
        pid_t target=getpid(), tracer=fork();
        if (tracer<0) fail(0,"fork: %s",strerror(errno));
        if (!tracer) {
            close(syncfd[0]);
            if (opt.daemon==2) setpgid(0,0);
            if (opt.daemon>=3) setsid();
            if (ptrace(PTRACE_SEIZE,target,NULL,(void *)trace_options())<0 ||
                ptrace(PTRACE_INTERRUPT,target,NULL,NULL)<0)
                fail(0,"ptrace: %s",strerror(errno));
            if (!(opt.quiet&1)) fprintf(stderr,"strace: Process %d attached\n",target);
            opt.root=target;
            add_task(target,0)->newborn=1;
            if (write(syncfd[1],"x",1)!=1) _exit(1);
            close(syncfd[1]);
            return;
        }
        close(syncfd[1]);
        char c;
        if (read(syncfd[0],&c,1)!=1) _exit(1);
    } else {
        if (ptrace(PTRACE_TRACEME,0,NULL,NULL)<0) fail(0,"ptrace: %s",strerror(errno));
        raise(SIGSTOP);
        /* Install only after the tracer has enabled TRACESECCOMP. In
           particular, raise itself may use getpid, gettid and tgkill. */
        if (opt.seccomp && !install_filter()) raise(SIGTRAP);
    }
    execve(file,argv,env);
    fail(0,"exec: %s",strerror(errno));
}

static void
start_trace(char *file, char **argv)
{
    if (opt.daemon) { run_program(file,argv); return; }
    pid_t pid=fork();
    if (pid<0) fail(0,"fork: %s",strerror(errno));
    if (!pid) { run_program(file,argv); _exit(1); }
    int status;
    if (waitpid(pid,&status,0)<0) fail(0,"waitpid: %s",strerror(errno));
    if (!WIFSTOPPED(status)) _exit(1);
    if (opt.seccomp) opt.kill_exit=1;
    opt.root=pid;
    add_task(pid,0)->newborn=1;
    if (ptrace(PTRACE_SETOPTIONS,pid,NULL,(void *)trace_options())<0 ||
        ptrace(opt.seccomp?PTRACE_CONT:PTRACE_SYSCALL,pid,NULL,NULL)<0)
        fail(0,"ptrace: %s",strerror(errno));
}

static void
attach_one(pid_t pid)
{
    if (find_task(pid)) return;
    if (ptrace(PTRACE_SEIZE,pid,NULL,(void *)trace_options())<0 ||
        ptrace(PTRACE_INTERRUPT,pid,NULL,NULL)<0) {
        fprintf(stderr,"strace: attach: ptrace(PTRACE_SEIZE, %d): %s\n",pid,strerror(errno));
        return;
    }
    add_task(pid,1);
    if (!(opt.quiet&1)) fprintf(stderr,"strace: Process %d attached\n",pid);
}

static void
strace_main(int argc, char **argv)
{
    init_calls();
    int first=options(argc);
    if (first<0) return;
    opt.out=opt.output && !opt.separate?trace_file(opt.output):stderr;
    char *file=first<argc?executable(argv[first]):NULL;
    if (!opt.follow || opt.npids || opt.daemon || opt.detach || opt.maxcalls!=LONG_MAX)
        opt.seccomp=0;
    if (opt.output && file) opt.quiet|=1;
    if (file) start_trace(file,argv+first);
    for (int i=0; i<opt.npids; i++) {
        pid_t pid=opt.pids[i];
        attach_one(pid);
        if (opt.follow) {
            char path[64];
            snprintf(path,sizeof(path),"/proc/%d/task",pid);
            DIR *dir=opendir(path);
            if (!dir) continue;
            struct dirent *entry;
            while ((entry=readdir(dir))) {
                long n=number(entry->d_name);
                if (n>0 && n<=INT_MAX) attach_one(n);
            }
            closedir(dir);
        }
    }
    if (!opt.tasks) _exit(1);
    bos_pipe_as_given();
    if (!opt.interrupt) opt.interrupt=opt.daemon?4:opt.output && file?3:2;
    struct sigaction sa={0};
    sigemptyset(&sa.sa_mask);
    sa.sa_handler=opt.interrupt>=3?SIG_IGN:stop_tracer;
    sigaction(SIGINT,&sa,NULL);
    sigaction(SIGTERM,&sa,NULL);
    sigaction(SIGHUP,&sa,NULL);
    sigaction(SIGQUIT,&sa,NULL);
    if (opt.interrupt==4) signal(SIGTSTP,SIG_IGN);
    int status=trace_loop();
    if (ferror(opt.out) || (opt.out!=stderr && fclose(opt.out)))
        fail(0,"write: %s",strerror(errno?errno:EIO));
    _exit(status);
}

int
strace_builtin(WORD_LIST *list)
{
    arguments=list;
    int rc=bos_run_apart(list,strace_main);
    arguments=NULL;
    return rc;
}

char *strace_doc[] = {
    "Trace Linux system calls and signals of native x86-64 and arm64 programs.",
    "    strace [-f] [-T] [--summary|-c] [-o FILE] [-e trace=LIST] -- COMMAND [ARG...]",
    "    strace [-f] [-e trace=LIST] -p PID",
    "Use -c for statistics alone, -C to include calls, and --help for more options.",
    "Attaching to an unrelated process requires either CAP_SYS_PTRACE or permission",
    "under the current kernel tracing policy.",
    NULL
};

struct builtin strace_struct = {
    "strace",strace_builtin,BUILTIN_ENABLED,strace_doc,
    "strace [OPTIONS] [-p PID | -- COMMAND [ARG...]]",0
};
