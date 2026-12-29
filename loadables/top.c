/* SPDX-License-Identifier: MIT */
/* top.c — interactive top(1) over /proc + termraw-style termios.
 *
 *   -b       procps-ng's batch output.
 *   --once   one snapshot in a bash-os layout of its own.
 *   else     the same summary and columns on the terminal, with keys; the
 *            h key lists them.
 *
 * Data sources:
 *   /proc/[pid]/stat       — pid, comm, state, ppid, utime+stime, rss, vsize
 *   /proc/[pid]/status     — Uid (for username via getpwuid)
 *   /proc/[pid]/cmdline    — full args (NUL-separated)
 *   /proc/stat             — total CPU jiffies for %CPU delta
 *   /proc/meminfo          — MemTotal/MemAvailable/SwapTotal/SwapFree
 *   /proc/loadavg          — load averages (1/5/15)
 *
 * Source counterparts consulted (none ported verbatim):
 *   research/refs/procps-ng/src/top/top.c   (canonical, big)
 *   research/refs/busybox/procps/top.c      (minimal)
 *   research/refs/toybox/toys/posix/top.c   (middle)
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as ps.c. When statically linked
 * into bash, the combined binary is governed by bash's GPL-3+.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <ctype.h>
#include <dirent.h>
#include <pwd.h>
#include <grp.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <termios.h>
#include <poll.h>
#include <time.h>

/* Shared CSI/SS3 key decoder (vendored under scripts/loadables/_bl_key/,
 * flattened to builtins/_bl_key_bl_key.{c,h} by patch-bash-loadables.sh).
 * Bashtop uses it for arrow/PgUp/PgDn/Home/End scroll of the process
 * list — see btop_run_interactive's input dispatch. */
#include "bos-utmp.h"
#include "_bl_key_bl_key.h"
#include "_bl_screen_screen.h"   /* ncurses-subset cell/diff TUI engine */

#include "loadables.h"
#include "clock.h"
#include "proc-stat.h"
#include "trap.h"   /* decode_signal */

#define BTOP_BUF       4096
#define BTOP_MAX_PROCS 8192
#define BTOP_COMM_LEN  64
#define BTOP_ARGS_LEN  256

/* --- per-process snapshot ----------------------------------------------- */
typedef struct {
    int   pid;
    int   tgid;         /* thread group (the PID -p selects) */
    int   ppid;
    uid_t uid;          /* effective */
    uid_t ruid, suid, fsuid;
    char  state;
    char  comm[BTOP_COMM_LEN];
    char  args[BTOP_ARGS_LEN];
    long  utime;        /* jiffies */
    long  stime;        /* jiffies */
    long long ctime;    /* of finished children */
    long  rss_pages;    /* RSS in pages */
    long  vsize_bytes;
    long  nice;
    long  prio;         /* proc(5) field 18 */
    unsigned long long starttime; /* identity across PID reuse */
    /* derived */
    long long cpu_total; /* utime + stime, current snapshot */
    long long cpu_delta; /* (utime+stime) - prev (utime+stime) */
    double pcpu;        /* % of total cpu time in interval */
    /* The -o key of a field beyond the built-in sorts (r85-a3-015). */
    long long skey;
    char  sstr[128];
    int   level;        /* depth in the V tree */
    char  mark;         /* there: '+', children not shown, or '|', shown with F */
    int   seq;          /* place among tasks that sort alike */
} btop_proc;

/* --- system-wide snapshot ------------------------------------------------ */
typedef struct {
    long long cpu_jiffies_total;  /* first eight fields of /proc/stat cpu line */
    long  mem_total_kb;
    long  mem_avail_kb;
    long  swap_total_kb;
    long  swap_free_kb;
    char  loadavg[64];
    int   nproc;              /* count populated in procs[] */
} btop_sys;

/* --- sort column enum --------------------------------------------------- */
typedef enum {
    BTOP_SORT_CPU = 0,
    BTOP_SORT_MEM,
    BTOP_SORT_PID,
    BTOP_SORT_TIME,
    BTOP_SORT__COUNT,
    /* Batch-only fields, not in the interactive cycle. */
    BTOP_SORT_CMD = BTOP_SORT__COUNT,
    BTOP_SORT_USER,
    BTOP_SORT_FIELD     /* any other procps field: sort_field */
} btop_sort;

/* procps top's fields, in its -O order (r85-a3-015). PID, USER, %CPU,
   TIME, TIME+, %MEM, RES and COMMAND keep the built-in sorts; any other
   field sorts on a key read from /proc for that field only: numbers
   high to low, text in reverse order, ties by descending PID. vMj and vMn
   use the fault totals, not the faults since the last frame. */
enum {
    F_PID, F_PPID, F_UID, F_USER, F_RUID, F_RUSER, F_SUID, F_SUSER, F_GID, F_GROUP,
    F_PGRP, F_TTY, F_TPGID, F_SID, F_PR, F_NI, F_NTH, F_P, F_PCPU, F_TIME, F_TIMEP,
    F_PMEM, F_VIRT, F_SWAP, F_RES, F_CODE, F_DATA, F_SHR, F_NMAJ, F_NMIN, F_NDRT,
    F_S, F_COMMAND, F_WCHAN, F_FLAGS, F_CGROUPS, F_SUPGIDS, F_SUPGRPS, F_TGID,
    F_OOMA, F_OOMS, F_ENVIRON, F_VMJ, F_VMN, F_USED, F_NSIPC, F_NSMNT, F_NSNET,
    F_NSPID, F_NSUSER, F_NSUTS, F_LXC, F_RSAN, F_RSFD, F_RSLK, F_RSSH, F_CGNAME,
    F_NU, F_LOGID, F_EXE, F_RSS, F_PSS, F_PSAN, F_PSFD, F_PSSH, F_USS, F_IOR,
    F_IOROP, F_IOW, F_IOWOP, F_AGID, F_AGNI, F_STARTED, F_ELAPSED, F_CUU, F_CUC,
    F_NSCGROUP, F_NSTIME
};

enum { BTOP_NFIELDS = F_NSTIME + 1, BTOP_MAX_FILTERS = 16, BTOP_WINDOWS = 4 };

/* One line of the o and O keys: [!]FIELD, one of = < >, VALUE. */
typedef struct { int field, negate, op, nocase; char text[64]; } btop_filter;

/* The settings of one window, with the keys that change them. */
typedef struct {
    char name[4];                /* G */
    int visible;                 /* - _ */
    int order[BTOP_NFIELDS];     /* every field, in display order */
    char shown[BTOP_NFIELDS];    /* by field */
    btop_sort sort;
    int sort_field;              /* the field of a BTOP_SORT_FIELD sort */
    int reverse;                 /* R, and a leading '-' on -o: low to high */
    int hide_idle;               /* i: hide tasks that used no CPU since the last update */
    int cmdline;                 /* c: command lines */
    int cumulative;              /* S: TIME counts finished children too */
    int percpu;                  /* 1: a summary line per CPU */
    int abreast;                 /* 4: two CPUs on a line */
    int combine;                 /* !: CPUs on one line, doubled as a power of 2 */
    int load, tasks, mem;        /* l, t, m: these summary lines are shown */
    int cpu_graph, mem_graph;    /* 0 figures, 1 bars, 2 blocks */
    int forest;                  /* V */
    int bold;                    /* B */
    int mark_column, mark_running, mark_reverse;   /* x, y, b */
    int color;                   /* z */
    int fg[4];                   /* Z: summary, messages, headings, tasks */
    int text_right, number_left; /* j, J */
    int coordinates;             /* C */
    int max_tasks;               /* n */
    int user_on, user_not, user_any;               /* u, U */
    uid_t user;
    btop_filter filter[BTOP_MAX_FILTERS];
    int nfilters;
    int focus;                   /* F: the task shown with its children */
    int folded[32], nfolded;     /* v: tasks whose children are not shown */
    int top, skip;               /* first row and first column shown */
} btop_window;

/* The window the summary and the keys belong to, and all of them. What is
   in btop_set of the current window is newer than its copy in btop_win. */
static btop_window btop_set, btop_win[BTOP_WINDOWS];
static int btop_cur;

/* Settings of the whole program. */
static int btop_alt;                /* A: every window is on the screen */
static int btop_threads;            /* H: one row per thread */
static int btop_mem_unit = 1;       /* E: summary memory in KiB * 1024^(unit) */
static int btop_task_unit = -1;     /* e: task memory unit, -1 automatic */
static int btop_delay_ms;           /* d */
static int btop_irix;               /* I: %CPU of one processor, not of all */
static int btop_blank_zeros;        /* 0 */
static int btop_widen;              /* X: wider columns for names, -1 as needed */
static int btop_time_scale;         /* Ctrl-E: the unit of TIME */
static int btop_secure;             /* -s */
static char *btop_inspect;          /* the entries for Y at the end of the toprc */

/* Make window K the one in btop_set. */
static void
btop_use_window (int k)
{
    btop_win[btop_cur] = btop_set;
    btop_set = btop_win[btop_cur = k];
}

static const char *btop_sort_name[BTOP_SORT__COUNT + 3] = {
    "CPU", "MEM", "PID", "TIME", "COMMAND", "USER", "FIELD"
};

static const char *btop_sort_label (int sort);

/* --- prev-snapshot table (pid → prev cpu_total) ------------------------- */
typedef struct {
    int  pid;
    long long cpu_total;
    unsigned long long starttime;
} btop_prev;

static btop_prev *btop_prev_tbl = NULL;
static int        btop_prev_n   = 0;
static long long  btop_prev_total = 0;

/* Terminal lifecycle, raw mode, winsize, alt-screen and the diff-optimized
   frame emit are owned by the shared _bl_screen module (interactive mode). */

/* --- helpers ------------------------------------------------------------ */

static long
btop_page_size (void)
{
    long p = sysconf (_SC_PAGESIZE);
    return p > 0 ? p : 4096;
}

static const char *
btop_user (uid_t uid)
{
    static char buf[32];
    struct passwd *pw = getpwuid (uid);
    if (pw) return pw->pw_name;
    snprintf (buf, sizeof buf, "%u", (unsigned) uid);
    return buf;
}

/* A + B, or the limit of the type where a damaged file goes beyond it. */
static long long
btop_add (long long a, long long b)
{
    long long sum;
    if (__builtin_add_overflow (a, b, &sum)) return b < 0 ? LLONG_MIN : LLONG_MAX;
    return sum;
}

static long long
btop_kib (long long pages, long page_kb)
{
    long long kib;
    if (__builtin_mul_overflow (pages, page_kb, &kib))
        return pages < 0 ? LLONG_MIN : LLONG_MAX;
    return kib;
}

static long long
btop_task_ticks (const btop_proc *p)
{
    return btop_set.cumulative ? btop_add (p->cpu_total, p->ctime) : p->cpu_total;
}

/* Read /proc/[pid]/stat into p. */
static int
btop_read_stat (int pid, btop_proc *p)
{
    char path[96];
    char dir[64];
    if (p->tgid > 0 && p->tgid != pid)
        snprintf (dir, sizeof dir, "/proc/%d/task/%d", p->tgid, pid);
    else
        snprintf (dir, sizeof dir, "/proc/%d", pid);
    snprintf (path, sizeof path, "%s/stat", dir);
    char buf[BTOP_BUF], *name, *rest = proc_stat_read (path, buf, sizeof buf, &name);
    if (!rest || !*rest) return -1;
    p->comm[0] = '\0';
    strncat (p->comm, name, sizeof p->comm - 1);

    /* Per proc(5): after `pid (comm) `:
       (3) state (4) ppid (5) pgrp (6) sid (7) tty_nr (8) tpgid (9) flags
       (10) minflt (11) cminflt (12) majflt (13) cmajflt
       (14) utime (15) stime (16) cutime (17) cstime
       (18) priority (19) nice ...
       (23) vsize (24) rss */
    long cutime, cstime;
    int got = sscanf (rest + 1,
        "%c %d %*d %*d %*d %*d %*u "             /* state ppid pgrp sid tty tpgid flags */
        "%*u %*u %*u %*u "                       /* minflt cminflt majflt cmajflt */
        "%ld %ld %ld %ld "                       /* utime stime cutime cstime */
        "%ld %ld "                               /* priority nice */
        "%*d %*d %llu "                           /* num_threads itrealvalue starttime */
        "%ld %ld",                               /* vsize rss */
        &p->state, &p->ppid,
        &p->utime, &p->stime, &cutime, &cstime,
        &p->prio, &p->nice, &p->starttime,
        &p->vsize_bytes, &p->rss_pages);
    if (got != 11) return -1;
    p->ctime = btop_add (cutime, cstime);

    p->pid = pid;
    p->cpu_total = btop_add (p->utime, p->stime);

    /* The exact resident size; that of stat can lag behind. */
    snprintf (path, sizeof path, "%s/statm", dir);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char mbuf[128];
        ssize_t mn = read (fd, mbuf, sizeof mbuf - 1);
        long pages;
        close (fd);
        mbuf[mn > 0 ? mn : 0] = '\0';
        if (sscanf (mbuf, "%*d %ld", &pages) == 1) p->rss_pages = pages;
    }

    /* uid via /proc/PID/status */
    snprintf (path, sizeof path, "%s/status", dir);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    p->uid = p->ruid = p->suid = p->fsuid = 0;
    if (fd >= 0) {
        char sbuf[1024];
        ssize_t sn = read (fd, sbuf, sizeof sbuf - 1);
        close (fd);
        if (sn > 0) {
            sbuf[sn] = '\0';
            char *u = strstr (sbuf, "\nUid:");
            if (u) {
                long id[4] = { 0 };
                sscanf (u, "\nUid:\t%ld %ld %ld %ld", &id[0], &id[1], &id[2], &id[3]);
                p->ruid = (uid_t) id[0];
                p->uid = (uid_t) id[1];
                p->suid = (uid_t) id[2];
                p->fsuid = (uid_t) id[3];
            }
        }
    }

    /* args via /proc/PID/cmdline */
    snprintf (path, sizeof path, "%s/cmdline", dir);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    p->args[0] = '\0';
    if (fd >= 0) {
        ssize_t an = read (fd, p->args, sizeof p->args - 1);
        close (fd);
        if (an > 0) {
            /* Drop all trailing NULs, as procps does, so padding left by a
               process that shortened its command line adds no spaces. */
            ssize_t len = an;
            while (len > 0 && p->args[len - 1] == '\0') len--;
            for (ssize_t i = 0; i < len; i++)
                if (p->args[i] == '\0') p->args[i] = ' ';
            p->args[len] = '\0';
        }
    }
    if (!p->args[0])
        snprintf (p->args, sizeof p->args, "[%s]", p->comm);

    return 0;
}

/* Read /proc/stat first 'cpu' line; sum the first eight fields (guest is already in user/nice). */
static int
btop_read_cpu_total (long long *result)
{
    int fd = open ("/proc/stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[BTOP_BUF];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    int saved_errno = n < 0 ? errno : EIO;
    close (fd);
    if (n <= 0) { errno = saved_errno; return -1; }
    buf[n] = '\0';
    /* First line: "cpu  user nice system idle iowait irq softirq steal guest guest_nice" */
    if (strncmp (buf, "cpu ", 4) != 0 && strncmp (buf, "cpu\t", 4) != 0) { *result = 0; return 0; }
    char *p = buf + 3;
    long long total = 0;
    char *end;
    for (int field = 0; field < 8 && *p && *p != '\n'; field++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\n' || *p == '\0') break;
        long long v = strtoll (p, &end, 10);
        if (end == p) break;
        total = btop_add (total, v);
        p = end;
    }
    *result = total;
    return 0;
}

/* Read /proc/meminfo into sys. Robust: parse line-by-line. */
static int
btop_read_meminfo (btop_sys *sys)
{
    sys->mem_total_kb = sys->mem_avail_kb = 0;
    sys->swap_total_kb = sys->swap_free_kb = 0;
    int fd = open ("/proc/meminfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[BTOP_BUF];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    int saved_errno = n < 0 ? errno : EIO;
    close (fd);
    if (n <= 0) { errno = saved_errno; return -1; }
    buf[n] = '\0';
    char *line = buf;
    while (*line) {
        char *nl = strchr (line, '\n');
        if (nl) *nl = '\0';
        long v;
        if      (sscanf (line, "MemTotal: %ld kB",     &v) == 1) sys->mem_total_kb  = v;
        else if (sscanf (line, "MemAvailable: %ld kB", &v) == 1) sys->mem_avail_kb  = v;
        else if (sscanf (line, "SwapTotal: %ld kB",    &v) == 1) sys->swap_total_kb = v;
        else if (sscanf (line, "SwapFree: %ld kB",     &v) == 1) sys->swap_free_kb  = v;
        if (!nl) break;
        line = nl + 1;
    }
    return 0;
}

static void
btop_read_loadavg (btop_sys *sys)
{
    sys->loadavg[0] = '\0';
    int fd = open ("/proc/loadavg", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read (fd, sys->loadavg, sizeof sys->loadavg - 1);
    close (fd);
    if (n <= 0) { sys->loadavg[0] = '\0'; return; }
    sys->loadavg[n] = '\0';
    /* keep just the three load numbers (chop after the 3rd whitespace-sep field). */
    int spaces = 0;
    for (char *q = sys->loadavg; *q; q++) {
        if (*q == ' ') { spaces++; if (spaces == 3) { *q = '\0'; break; } }
        if (*q == '\n') { *q = '\0'; break; }
    }
}

/* --- sample everything ------------------------------------------------- */
static int
btop_sample (btop_proc *procs, int cap, btop_sys *sys)
{
    if (btop_read_cpu_total (&sys->cpu_jiffies_total) < 0) {
        builtin_error ("/proc/stat: %s", strerror (errno));
        return -1;
    }
    if (btop_read_meminfo (sys) < 0) {
        builtin_error ("/proc/meminfo: %s", strerror (errno));
        return -1;
    }
    btop_read_loadavg (sys);

    DIR *d = opendir ("/proc");
    if (!d) { builtin_error ("opendir /proc: %s", strerror (errno)); return -1; }
    int n = 0;
    struct dirent *de;
    while ((de = readdir (d)) && n < cap) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int pid = atoi (de->d_name);
        if (pid <= 0) continue;
        btop_proc p; memset (&p, 0, sizeof p);
        p.tgid = pid;
        if (btop_threads) {
            char tdir[64];
            snprintf (tdir, sizeof tdir, "/proc/%d/task", pid);
            DIR *td = opendir (tdir);
            if (td) {
                struct dirent *te;
                while ((te = readdir (td)) && n < cap) {
                    int tid = atoi (te->d_name);
                    if (tid <= 0) continue;
                    memset (&p, 0, sizeof p);
                    p.tgid = pid;
                    if (btop_read_stat (tid, &p) == 0) procs[n++] = p;
                }
                closedir (td);
                continue;
            }
        }
        if (btop_read_stat (pid, &p) == 0) {
            procs[n++] = p;
        }
    }
    closedir (d);
    sys->nproc = n;
    for (int i = 0; i < n; i++) procs[i].seq = i;
    return n;
}

/* --- prev-snapshot lookup ---------------------------------------------- */
static long long
btop_prev_lookup (int pid, unsigned long long starttime)
{
    for (int i = 0; i < btop_prev_n; i++)
        if (btop_prev_tbl[i].pid == pid && btop_prev_tbl[i].starttime == starttime)
            return btop_prev_tbl[i].cpu_total;
    return -1;
}

static void
btop_prev_store (btop_proc *procs, int n, long long cpu_total)
{
    free (btop_prev_tbl);
    btop_prev_tbl = (btop_prev *) calloc ((size_t) n, sizeof (btop_prev));
    if (!btop_prev_tbl) { btop_prev_n = 0; btop_prev_total = 0; return; }
    btop_prev_n = n;
    btop_prev_total = cpu_total;
    for (int i = 0; i < n; i++) {
        btop_prev_tbl[i].pid = procs[i].pid;
        btop_prev_tbl[i].cpu_total = procs[i].cpu_total;
        btop_prev_tbl[i].starttime = procs[i].starttime;
    }
}

/* --- compute pcpu, then sort ------------------------------------------- */
static void
btop_compute_pcpu (btop_proc *procs, int n, long long cpu_total)
{
    double delta_total = (double) cpu_total - (double) btop_prev_total;
    for (int i = 0; i < n; i++) {
        long long prev = btop_prev_lookup (procs[i].pid, procs[i].starttime);
        if (prev < 0 || delta_total <= 0) {
            /* A task first seen now counts its whole run time as used
               (procps does the same), so -i does not hide new busy tasks. */
            procs[i].cpu_delta = prev < 0 ? procs[i].cpu_total : 0;
            procs[i].pcpu = 0.0;
            continue;
        }
        long long d = procs[i].cpu_total > prev ? procs[i].cpu_total - prev : 0;
        procs[i].cpu_delta = d;
        procs[i].pcpu = (double) d * 100.0 / delta_total;
    }
}

/* --- comparators -------------------------------------------------------- */

/* Each puts the order top starts with first; equal tasks compare as 0. */
static int
btop_high_first (double p, double q)
{
    return p < q ? 1 : p > q ? -1 : 0;
}
static int
btop_cmp_cpu (const btop_proc *p, const btop_proc *q)
{
    return btop_high_first (p->pcpu, q->pcpu);
}
static int
btop_cmp_mem (const btop_proc *p, const btop_proc *q)
{
    return btop_high_first (p->rss_pages, q->rss_pages);
}
static int
btop_cmp_pid (const btop_proc *p, const btop_proc *q)
{
    return btop_high_first (p->pid, q->pid);
}
static int
btop_cmp_time (const btop_proc *p, const btop_proc *q)
{
    return btop_high_first (btop_task_ticks (p), btop_task_ticks (q));
}
static int
btop_cmp_cmd (const btop_proc *p, const btop_proc *q)
{
    return strcasecmp (btop_set.cmdline ? q->args : q->comm, btop_set.cmdline ? p->args : p->comm);
}
static int
btop_cmp_user (const btop_proc *p, const btop_proc *q)
{
    char pu[64];
    snprintf (pu, sizeof pu, "%s", btop_user (p->uid));
    return strcasecmp (btop_user (q->uid), pu);
}

static void btop_field_key (btop_proc *p, int id);
static int btop_cmp_field (const btop_proc *p, const btop_proc *q);

static int (*btop_cmp) (const btop_proc *, const btop_proc *);

/* '-' turns the order around but, as in procps, not the ties: those stay
   as the tasks were read, or as -p lists them. */
static int
btop_cmp_rows (const void *a, const void *b)
{
    const btop_proc *p = a, *q = b;
    int c = btop_cmp (p, q);
    if (c) return btop_set.reverse ? -c : c;
    return (p->seq > q->seq) - (p->seq < q->seq);
}

static void
btop_sort_procs (btop_proc *procs, int n, btop_sort sort)
{
    if (sort == BTOP_SORT_FIELD)
        for (int i = 0; i < n; i++) btop_field_key (&procs[i], btop_set.sort_field);
    switch (sort) {
        case BTOP_SORT_FIELD: btop_cmp = btop_cmp_field; break;
        case BTOP_SORT_MEM:  btop_cmp = btop_cmp_mem;  break;
        case BTOP_SORT_PID:  btop_cmp = btop_cmp_pid;  break;
        case BTOP_SORT_TIME: btop_cmp = btop_cmp_time; break;
        case BTOP_SORT_CMD:  btop_cmp = btop_cmp_cmd;  break;
        case BTOP_SORT_USER: btop_cmp = btop_cmp_user; break;
        case BTOP_SORT_CPU:
        default:             btop_cmp = btop_cmp_cpu;  break;
    }
    qsort (procs, (size_t) n, sizeof procs[0], btop_cmp_rows);
}

/* --- formatting --------------------------------------------------------- */

static void
btop_print_header (FILE *fp, const btop_sys *sys, int delay_sec, btop_sort sort,
                   const char *extra)
{
    long mem_used = sys->mem_total_kb - sys->mem_avail_kb;
    long swap_used = sys->swap_total_kb - sys->swap_free_kb;
    fprintf (fp, "top - load %s  procs %d  sort %s  every %ds\n",
             sys->loadavg[0] ? sys->loadavg : "?", sys->nproc,
             btop_sort_label (sort), delay_sec);
    fprintf (fp, "Mem: %ld kB total, %ld kB used, %ld kB avail\n",
             sys->mem_total_kb, mem_used, sys->mem_avail_kb);
    fprintf (fp, "Swap: %ld kB total, %ld kB used, %ld kB free\n",
             sys->swap_total_kb, swap_used, sys->swap_free_kb);
    if (extra && extra[0])
        fprintf (fp, "%s\n", extra);
    fprintf (fp, "  PID USER     %%CPU    RSS S COMMAND\n");
}

static void
btop_print_row (FILE *fp, const btop_proc *p)
{
    long long rss_kb = btop_kib (p->rss_pages, btop_page_size () / 1024);
    const char *cmd = p->args[0] ? p->args : p->comm;
    fprintf (fp, "%5d %-8.8s %5.1f %6lld %c %s\n",
             p->pid, btop_user (p->uid), p->pcpu, rss_kb, p->state, cmd);
}

/* --- procps-style batch mode (-b / --batch) ------------------------------
   `top -b` writes procps-ng's batch layout, which scripts parse (guest
   compatibility pass 1: `top -bn1 | grep 'Cpu(s)'`). -n is the number of
   frames and must be at least 1 (0 is rejected, not "until killed").
   -d is the delay between them. The terminal screen starts from the same
   summary and columns. --once keeps the bash-os layout. */

typedef struct { unsigned long long f[8], pc[256][8]; int npc; } btop_cpu;

static int
btop_read_cpu_fields (btop_cpu *c, int *ncpu)
{
    memset (c, 0, sizeof *c);
    *ncpu = 0;
    FILE *fp = fopen ("/proc/stat", "re");
    if (!fp) return -1;
    char line[512];
    while (fgets (line, sizeof line, fp)) {
        if (!strncmp (line, "cpu ", 4))
            sscanf (line + 4, "%llu %llu %llu %llu %llu %llu %llu %llu",
                    &c->f[0], &c->f[1], &c->f[2], &c->f[3],
                    &c->f[4], &c->f[5], &c->f[6], &c->f[7]);
        else if (!strncmp (line, "cpu", 3) && isdigit ((unsigned char) line[3])) {
            int k = atoi (line + 3);
            char *sp = strchr (line, ' ');
            if (k >= 0 && k < 256 && sp) {
                unsigned long long *f = c->pc[k];
                sscanf (sp, "%llu %llu %llu %llu %llu %llu %llu %llu",
                        &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7]);
                if (k >= c->npc) c->npc = k + 1;
            }
            (*ncpu)++;
        }
    }
    fclose (fp);
    if (*ncpu < 1) *ncpu = 1;
    return 0;
}

static void
btop_meminfo_extra (long *free_kb, long *cache_kb)
{
    *free_kb = *cache_kb = 0;
    FILE *fp = fopen ("/proc/meminfo", "re");
    if (!fp) return;
    char line[256];
    long v;
    while (fgets (line, sizeof line, fp)) {
        if (sscanf (line, "MemFree: %ld kB", &v) == 1) *free_kb = v;
        else if (sscanf (line, "Buffers: %ld kB", &v) == 1) *cache_kb += v;
        else if (sscanf (line, "Cached: %ld kB", &v) == 1) *cache_kb += v;
        else if (sscanf (line, "SReclaimable: %ld kB", &v) == 1) *cache_kb += v;
    }
    fclose (fp);
}

static int
btop_user_sessions (void)
{
    int fd = open ("/run/utmp", O_RDONLY | O_CLOEXEC);
    if (fd < 0) fd = open ("/var/run/utmp", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct utmp rec;
    int users = 0;
    while (read (fd, &rec, sizeof rec) == (ssize_t) sizeof rec)
        if (rec.ut_type == USER_PROCESS && rec.ut_user[0]) users++;
    close (fd);
    return users;
}

/* KiB amount in WIDTH columns, scaling to m/g/t like procps. */
static void
btop_scale_kib (char *out, size_t n, unsigned long long kib, int width)
{
    if (btop_task_unit > 0) {
        double s = (double) kib;
        for (int i = 0; i < btop_task_unit; i++) s /= 1024.0;
        snprintf (out, n, "%.1f%c", s, "kmgtpe"[btop_task_unit]);
        if ((int) strlen (out) <= width) return;
    }
    snprintf (out, n, "%llu", kib);
    if ((int) strlen (out) <= width) return;
    double v = (double) kib;
    const char *units = "mgtpe";
    for (int i = 0; units[i]; i++) {
        v /= 1024.0;
        snprintf (out, n, "%.1f%c", v, units[i]);
        if ((int) strlen (out) <= width) return;
        snprintf (out, n, "%.0f%c", v, units[i]);
        if ((int) strlen (out) <= width) return;
    }
}

/* --- once mode --------------------------------------------------------- */
static int
btop_run_once (btop_sort sort, int row_cap)
{
    btop_proc *procs = (btop_proc *) calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
    if (!procs) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    btop_sys sys; memset (&sys, 0, sizeof sys);

    /* Two snapshots ~200ms apart so %CPU has real numbers in --once. */
    int n = btop_sample (procs, BTOP_MAX_PROCS, &sys);
    if (n < 0) {
        free (procs);
        return EXECUTION_FAILURE;
    }
    long long cpu_total_1 = sys.cpu_jiffies_total;
    btop_prev_store (procs, n, cpu_total_1);

    struct timespec ts = { 0, 200000000L };  /* 200 ms */
    nanosleep (&ts, NULL);

    n = btop_sample (procs, BTOP_MAX_PROCS, &sys);
    if (n < 0) {
        free (procs);
        return EXECUTION_FAILURE;
    }
    btop_compute_pcpu (procs, n, sys.cpu_jiffies_total);
    btop_sort_procs (procs, n, sort);

    btop_print_header (stdout, &sys, 0, sort, "(--once snapshot)");
    int limit = row_cap > 0 && row_cap < n ? row_cap : n;
    for (int i = 0; i < limit; i++)
        btop_print_row (stdout, &procs[i]);

    free (procs);
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

/* Strict decimal input: reject prefixes, whitespace, suffixes and overflow. */
static int
btop_parse_int (const char *s, int min, int max, int *value)
{
    if (!s || !*s) return -1;
    const char *p = s;
    if (*p == '-' && min < 0) p++;
    if (!*p) return -1;
    for (; *p; p++) if (*p < '0' || *p > '9') return -1;
    errno = 0;
    char *end;
    long v = strtol (s, &end, 10);
    if (errno == ERANGE || *end || v < min || v > max) return -1;
    *value = (int) v;
    return 0;
}

/* --- arg parsing -------------------------------------------------------- */

#define BTOP_F_TEXT 1   /* the key is text (sstr), else a number (skey) */
static const struct { const char *field; btop_sort sort; int flags; } btop_fields[] = {
    { "PID", BTOP_SORT_PID, 0 },       { "PPID", BTOP_SORT_FIELD, 0 },
    { "UID", BTOP_SORT_FIELD, 0 },     { "USER", BTOP_SORT_USER, 0 },
    { "RUID", BTOP_SORT_FIELD, 0 },    { "RUSER", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "SUID", BTOP_SORT_FIELD, 0 },    { "SUSER", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "GID", BTOP_SORT_FIELD, 0 },     { "GROUP", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "PGRP", BTOP_SORT_FIELD, 0 },    { "TTY", BTOP_SORT_FIELD, 0 },
    { "TPGID", BTOP_SORT_FIELD, 0 },   { "SID", BTOP_SORT_FIELD, 0 },
    { "PR", BTOP_SORT_FIELD, 0 },      { "NI", BTOP_SORT_FIELD, 0 },
    { "nTH", BTOP_SORT_FIELD, 0 },     { "P", BTOP_SORT_FIELD, 0 },
    { "%CPU", BTOP_SORT_CPU, 0 },      { "TIME", BTOP_SORT_TIME, 0 },
    { "TIME+", BTOP_SORT_TIME, 0 },    { "%MEM", BTOP_SORT_MEM, 0 },
    { "VIRT", BTOP_SORT_FIELD, 0 },    { "SWAP", BTOP_SORT_FIELD, 0 },
    { "RES", BTOP_SORT_MEM, 0 },       { "CODE", BTOP_SORT_FIELD, 0 },
    { "DATA", BTOP_SORT_FIELD, 0 },    { "SHR", BTOP_SORT_FIELD, 0 },
    { "nMaj", BTOP_SORT_FIELD, 0 },    { "nMin", BTOP_SORT_FIELD, 0 },
    { "nDRT", BTOP_SORT_FIELD, 0 },    { "S", BTOP_SORT_FIELD, 0 },
    { "COMMAND", BTOP_SORT_CMD, 0 },   { "WCHAN", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "Flags", BTOP_SORT_FIELD, 0 },   { "CGROUPS", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "SUPGIDS", BTOP_SORT_FIELD, BTOP_F_TEXT }, { "SUPGRPS", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "TGID", BTOP_SORT_FIELD, 0 },    { "OOMa", BTOP_SORT_FIELD, 0 },
    { "OOMs", BTOP_SORT_FIELD, 0 },    { "ENVIRON", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "vMj", BTOP_SORT_FIELD, 0 },     { "vMn", BTOP_SORT_FIELD, 0 },
    { "USED", BTOP_SORT_FIELD, 0 },    { "nsIPC", BTOP_SORT_FIELD, 0 },
    { "nsMNT", BTOP_SORT_FIELD, 0 },   { "nsNET", BTOP_SORT_FIELD, 0 },
    { "nsPID", BTOP_SORT_FIELD, 0 },   { "nsUSER", BTOP_SORT_FIELD, 0 },
    { "nsUTS", BTOP_SORT_FIELD, 0 },   { "LXC", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "RSan", BTOP_SORT_FIELD, 0 },    { "RSfd", BTOP_SORT_FIELD, 0 },
    { "RSlk", BTOP_SORT_FIELD, 0 },    { "RSsh", BTOP_SORT_FIELD, 0 },
    { "CGNAME", BTOP_SORT_FIELD, BTOP_F_TEXT }, { "NU", BTOP_SORT_FIELD, 0 },
    { "LOGID", BTOP_SORT_FIELD, 0 },   { "EXE", BTOP_SORT_FIELD, BTOP_F_TEXT },
    { "RSS", BTOP_SORT_FIELD, 0 },     { "PSS", BTOP_SORT_FIELD, 0 },
    { "PSan", BTOP_SORT_FIELD, 0 },    { "PSfd", BTOP_SORT_FIELD, 0 },
    { "PSsh", BTOP_SORT_FIELD, 0 },    { "USS", BTOP_SORT_FIELD, 0 },
    { "ioR", BTOP_SORT_FIELD, 0 },     { "ioRop", BTOP_SORT_FIELD, 0 },
    { "ioW", BTOP_SORT_FIELD, 0 },     { "ioWop", BTOP_SORT_FIELD, 0 },
    { "AGID", BTOP_SORT_FIELD, 0 },    { "AGNI", BTOP_SORT_FIELD, 0 },
    { "STARTED", BTOP_SORT_FIELD, 0 }, { "ELAPSED", BTOP_SORT_FIELD, 0 },
    { "%CUU", BTOP_SORT_FIELD, 0 },    { "%CUC", BTOP_SORT_FIELD, 0 },
    { "nsCGROUP", BTOP_SORT_FIELD, 0 }, { "nsTIME", BTOP_SORT_FIELD, 0 },
    { NULL, 0, 0 }
};
static const char *
btop_sort_label (int sort)
{
    return sort == BTOP_SORT_FIELD ? btop_fields[btop_set.sort_field].field : btop_sort_name[sort];
}

/* /proc/PID/NAME (a thread's under -H) into BUF; its length, or -1. */
static ssize_t
btop_proc_read (const btop_proc *p, const char *name, char *buf, size_t size)
{
    char path[128];
    if (p->tgid > 0 && p->tgid != p->pid)
        snprintf (path, sizeof path, "/proc/%d/task/%d/%s", p->tgid, p->pid, name);
    else
        snprintf (path, sizeof path, "/proc/%d/%s", p->pid, name);
    buf[0] = '\0';
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read (fd, buf, size - 1);
    close (fd);
    if (n < 0) n = 0;
    buf[n] = '\0';
    return n;
}

/* The NTH number (from 0) after "KEY:" on its line of BUF; 0 if absent. */
static long long
btop_kv (const char *buf, const char *key, int nth)
{
    size_t kl = strlen (key);
    for (const char *l = buf; *l; ) {
        if (!strncmp (l, key, kl) && l[kl] == ':') {
            const char *q = l + kl + 1;
            long long v = 0;
            for (int i = 0; i <= nth; i++) {
                char *e;
                v = strtoll (q, &e, 10);
                if (e == q) return 0;
                q = e;
            }
            return v;
        }
        const char *nl = strchr (l, '\n');
        if (!nl) break;
        l = nl + 1;
    }
    return 0;
}

/* The text after "KEY:" on its line, blanks trimmed, into OUT. */
static void
btop_kv_text (const char *buf, const char *key, char *out, size_t n)
{
    size_t kl = strlen (key);
    out[0] = '\0';
    for (const char *l = buf; *l; ) {
        if (!strncmp (l, key, kl) && l[kl] == ':') {
            const char *q = l + kl + 1;
            while (*q == ' ' || *q == '\t') q++;
            size_t len = strcspn (q, "\n");
            while (len && (q[len - 1] == ' ' || q[len - 1] == '\t')) len--;
            snprintf (out, n, "%.*s", (int) len, q);
            return;
        }
        const char *nl = strchr (l, '\n');
        if (!nl) break;
        l = nl + 1;
    }
}

static long long
btop_ns_inode (const btop_proc *p, const char *ns)
{
    char path[128];
    struct stat st;
    if (p->tgid > 0 && p->tgid != p->pid)
        snprintf (path, sizeof path, "/proc/%d/task/%d/ns/%s", p->tgid, p->pid, ns);
    else
        snprintf (path, sizeof path, "/proc/%d/ns/%s", p->pid, ns);
    return stat (path, &st) == 0 ? (long long) st.st_ino : 0;
}

/* The NUMA node of CPU, or -1. */
static long long
btop_cpu_node (long cpu)
{
    char path[96];
    snprintf (path, sizeof path, "/sys/devices/system/cpu/cpu%ld", cpu);
    DIR *d = opendir (path);
    if (!d) return -1;
    long long node = -1;
    struct dirent *de;
    while ((de = readdir (d)))
        if (!strncmp (de->d_name, "node", 4) && isdigit ((unsigned char) de->d_name[4])) {
            node = atoll (de->d_name + 4);
            break;
        }
    closedir (d);
    return node;
}

/* Lifetime CPU share in thousandths of a percent (%CUU, %CUC). */
static long long
btop_life_cpu (const long long *f)
{
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    double up = 0;
    FILE *fp = fopen ("/proc/uptime", "re");
    if (fp) { if (fscanf (fp, "%lf", &up) != 1) up = 0; fclose (fp); }
    double elapsed = up - (double) f[22] / hz;
    if (!(elapsed > 0)) return 0;
    double m = ((double) f[14] + (double) f[15] + (double) f[16] + (double) f[17]) * 100000.0 / hz / elapsed;
    return m > 99999.0 ? 99999 : m < -99999.0 ? -99999 : (long long) m;
}

static void
btop_field_key (btop_proc *p, int id)
{
    char buf[BTOP_BUF];
    long page_kb = btop_page_size () / 1024;
    p->skey = 0;
    p->sstr[0] = '\0';

    switch (id) {
    case F_PPID:  p->skey = p->ppid; return;
    case F_PR:    p->skey = p->prio; return;
    case F_NI:    p->skey = p->nice; return;
    case F_STARTED: p->skey = (long long) p->starttime; return;
    case F_ELAPSED: p->skey = (long long) -p->starttime; return;
    case F_VIRT:  p->skey = p->vsize_bytes / 1024; return;
    case F_S:     p->skey = (unsigned char) p->state; return;
    case F_TGID:  p->skey = p->tgid > 0 ? p->tgid : p->pid; return;
    case F_LXC:   snprintf (p->sstr, sizeof p->sstr, "-"); return;
    case F_PGRP: case F_SID: case F_TTY: case F_TPGID: case F_FLAGS: case F_NMIN: case F_VMN:
    case F_NMAJ: case F_VMJ: case F_NTH: case F_P: case F_NU: case F_CUU: case F_CUC: {
        static const unsigned char field[] = {
            [F_PGRP] = 5, [F_SID] = 6, [F_TTY] = 7, [F_TPGID] = 8, [F_FLAGS] = 9, [F_NMIN] = 10,
            [F_VMN] = 10, [F_NMAJ] = 12, [F_VMJ] = 12, [F_NTH] = 20, [F_P] = 39, [F_NU] = 39,
            [F_CUU] = 0, [F_CUC] = 0
        };
        long long f[53] = { 0 };
        char *name, *rest;
        if (btop_proc_read (p, "stat", buf, sizeof buf) > 0
            && (rest = proc_stat_split (buf, &name)) && *rest == ' ' && rest[1]) {
            rest += 2;
            rest[strcspn (rest, "\n")] = '\0';
            proc_stat_numbers (&rest, (unsigned long long *) f, 53, 1);
        }
        p->skey = f[field[id]];
        if (id == F_NU) p->skey = btop_cpu_node ((long) p->skey);
        if (id == F_CUU) f[16] = f[17] = 0;
        if (id == F_CUU || id == F_CUC) p->skey = btop_life_cpu (f);
        return;
    }
    case F_NSIPC:  p->skey = btop_ns_inode (p, "ipc"); return;
    case F_NSMNT:  p->skey = btop_ns_inode (p, "mnt"); return;
    case F_NSNET:  p->skey = btop_ns_inode (p, "net"); return;
    case F_NSPID:  p->skey = btop_ns_inode (p, "pid"); return;
    case F_NSUSER: p->skey = btop_ns_inode (p, "user"); return;
    case F_NSUTS:  p->skey = btop_ns_inode (p, "uts"); return;
    case F_NSCGROUP: p->skey = btop_ns_inode (p, "cgroup"); return;
    case F_NSTIME: p->skey = btop_ns_inode (p, "time"); return;
    case F_CODE: case F_DATA: case F_SHR: case F_NDRT: {
        long long m[7] = { 0 };
        if (btop_proc_read (p, "statm", buf, sizeof buf) > 0)
            sscanf (buf, "%lld %lld %lld %lld %lld %lld %lld",
                    &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &m[6]);
        p->skey = id == F_NDRT ? m[6]
                : btop_kib (m[id == F_SHR ? 2 : id == F_CODE ? 3 : 5], page_kb);
        return;
    }
    case F_OOMA: case F_OOMS: case F_AGID: case F_AGNI: case F_LOGID: {
        btop_proc_read (p, id == F_OOMA ? "oom_score_adj" : id == F_OOMS ? "oom_score"
                        : id == F_LOGID ? "loginuid" : "autogroup", buf, sizeof buf);
        if (id == F_AGID || id == F_AGNI) {
            int ag = -1, ni = 0;
            if (sscanf (buf, "/autogroup-%d nice %d", &ag, &ni) < 1) ag = -1;
            p->skey = id == F_AGID ? ag : ni;
        } else if (id == F_LOGID)
            p->skey = buf[0] ? (long long) (int) strtoul (buf, NULL, 10) : -1;
        else
            p->skey = strtoll (buf, NULL, 10);
        return;
    }
    case F_UID: case F_RUID: case F_SUID: case F_GID: case F_SWAP: case F_USED:
    case F_RSAN: case F_RSFD: case F_RSLK: case F_RSSH: case F_RSS:
    case F_RUSER: case F_SUSER: case F_GROUP: case F_SUPGIDS: case F_SUPGRPS:
        btop_proc_read (p, "status", buf, sizeof buf);
        switch (id) {
        case F_UID:  p->skey = btop_kv (buf, "Uid", 1); return;
        case F_RUID: p->skey = btop_kv (buf, "Uid", 0); return;
        case F_SUID: p->skey = btop_kv (buf, "Uid", 2); return;
        case F_GID:  p->skey = btop_kv (buf, "Gid", 1); return;
        case F_SWAP: p->skey = btop_kv (buf, "VmSwap", 0); return;
        case F_USED: p->skey = btop_kv (buf, "VmRSS", 0) + btop_kv (buf, "VmSwap", 0); return;
        case F_RSAN: p->skey = btop_kv (buf, "RssAnon", 0); return;
        case F_RSFD: p->skey = btop_kv (buf, "RssFile", 0); return;
        case F_RSLK: p->skey = btop_kv (buf, "VmLck", 0); return;
        case F_RSSH: p->skey = btop_kv (buf, "RssShmem", 0); return;
        case F_RSS:  p->skey = btop_kv (buf, "VmRSS", 0); return;
        case F_RUSER: case F_SUSER:
            snprintf (p->sstr, sizeof p->sstr, "%s",
                      btop_user ((uid_t) btop_kv (buf, "Uid", id == F_RUSER ? 0 : 2)));
            return;
        case F_GROUP: {
            gid_t g = (gid_t) btop_kv (buf, "Gid", 1);
            struct group *gr = getgrgid (g);
            if (gr) snprintf (p->sstr, sizeof p->sstr, "%s", gr->gr_name);
            else snprintf (p->sstr, sizeof p->sstr, "%u", (unsigned) g);
            return;
        }
        case F_SUPGIDS: case F_SUPGRPS: {
            char ids[512];
            btop_kv_text (buf, "Groups", ids, sizeof ids);
            if (id == F_SUPGIDS) { snprintf (p->sstr, sizeof p->sstr, "%s", ids); return; }
            size_t at = 0;
            for (char *sv = NULL, *t = strtok_r (ids, " ", &sv); t && at + 1 < sizeof p->sstr;
                 t = strtok_r (NULL, " ", &sv)) {
                struct group *gr = getgrgid ((gid_t) strtoul (t, NULL, 10));
                int w = snprintf (p->sstr + at, sizeof p->sstr - at, "%s%s", at ? "," : "",
                                  gr ? gr->gr_name : t);
                if (w < 0) break;
                at += (size_t) w < sizeof p->sstr - at ? (size_t) w : sizeof p->sstr - at - 1;
            }
            return;
        }
        }
        return;
    case F_PSS: case F_PSAN: case F_PSFD: case F_PSSH: case F_USS:
        btop_proc_read (p, "smaps_rollup", buf, sizeof buf);
        p->skey = id == F_PSS ? btop_kv (buf, "Pss", 0) : id == F_PSAN ? btop_kv (buf, "Pss_Anon", 0)
                : id == F_PSFD ? btop_kv (buf, "Pss_File", 0) : id == F_PSSH ? btop_kv (buf, "Pss_Shmem", 0)
                : btop_kv (buf, "Private_Clean", 0) + btop_kv (buf, "Private_Dirty", 0);
        return;
    case F_IOR: case F_IOROP: case F_IOW: case F_IOWOP:
        btop_proc_read (p, "io", buf, sizeof buf);
        p->skey = btop_kv (buf, id == F_IOR ? "read_bytes" : id == F_IOW ? "write_bytes"
                           : id == F_IOROP ? "syscr" : "syscw", 0);
        return;
    case F_WCHAN:
        btop_proc_read (p, "wchan", buf, sizeof buf);
        snprintf (p->sstr, sizeof p->sstr, "%s", strcmp (buf, "0") ? buf : "");
        return;
    case F_CGROUPS: case F_CGNAME: {
        ssize_t n = btop_proc_read (p, "cgroup", buf, sizeof buf);
        if (n <= 0) return;
        if (id == F_CGNAME) {
            buf[strcspn (buf, "\n")] = '\0';
            char *slash = strrchr (buf, '/');
            snprintf (p->sstr, sizeof p->sstr, "%s", slash ? slash + 1 : "");
            return;
        }
        while (n > 0 && buf[n - 1] == '\n') buf[--n] = '\0';
        for (ssize_t i = 0; i < n; i++) if (buf[i] == '\n') buf[i] = ',';
        snprintf (p->sstr, sizeof p->sstr, "%s", buf);
        return;
    }
    case F_ENVIRON: {
        ssize_t n = btop_proc_read (p, "environ", buf, sizeof p->sstr);
        for (ssize_t i = 0; i < n; i++) if (!buf[i]) buf[i] = ' ';
        snprintf (p->sstr, sizeof p->sstr, "%s", n > 0 ? buf : "");
        return;
    }
    case F_EXE: {
        char path[96];
        if (p->tgid > 0 && p->tgid != p->pid)
            snprintf (path, sizeof path, "/proc/%d/task/%d/exe", p->tgid, p->pid);
        else
            snprintf (path, sizeof path, "/proc/%d/exe", p->pid);
        ssize_t n = readlink (path, p->sstr, sizeof p->sstr - 1);
        p->sstr[n > 0 ? n : 0] = '\0';
        return;
    }
    }
}

static int
btop_cmp_field (const btop_proc *p, const btop_proc *q)
{
    if (btop_fields[btop_set.sort_field].flags & BTOP_F_TEXT)
        return strcmp (q->sstr, p->sstr);
    return (p->skey < q->skey) - (p->skey > q->skey);
}

static int
btop_parse_sort (const char *s, btop_sort *out)
{
    if (!s || !*s) return -1;
    /* A leading '+' forces high-to-low (the default), '-' low-to-high. */
    btop_set.reverse = 0;
    if (*s == '+' || *s == '-') { btop_set.reverse = *s == '-'; s++; }
    for (int i = 0; btop_fields[i].field; i++)
        if (!strcmp (s, btop_fields[i].field)) {
            *out = btop_fields[i].sort;
            btop_set.sort_field = i;
            return 0;
        }
    if (!strcasecmp (s, "cpu"))  { *out = BTOP_SORT_CPU;  return 0; }
    if (!strcasecmp (s, "mem"))  { *out = BTOP_SORT_MEM;  return 0; }
    if (!strcasecmp (s, "pid"))  { *out = BTOP_SORT_PID;  return 0; }
    if (!strcasecmp (s, "time")) { *out = BTOP_SORT_TIME; return 0; }
    return -1;
}

/* --- the display, shared by -b and the terminal screen ------------------ */

/* Column widths by field. 0: text that shares what the line has left. */
static const unsigned char btop_width[BTOP_NFIELDS] = {
    7, 7, 5, 8, 5, 8, 5, 8, 5, 8,               /* PID .. GROUP */
    7, 8, 7, 7, 3, 3, 3, 2, 5, 6, 9,            /* PGRP .. TIME+ */
    5, 7, 6, 6, 6, 7, 6, 4, 4, 4,               /* %MEM .. nDRT */
    1, 0, 10, 8, 0, 0, 0, 7,                    /* S .. TGID */
    5, 4, 0, 3, 3, 6, 10, 10, 10,               /* OOMa .. nsNET */
    10, 10, 10, 8, 6, 6, 6, 6, 0,               /* nsPID .. CGNAME */
    2, 5, 0, 6, 6, 6, 6, 6, 6, 6,               /* NU .. ioR */
    5, 6, 5, 5, 4, 7, 7, 6, 7,                  /* ioRop .. %CUC */
    10, 10
};

/* With X at -1: the columns a field has been given beyond its width. */
static unsigned char btop_grown[BTOP_NFIELDS];

/* How the four windows start: their fields in order (~ID: not shown), the
   one to sort by and the colors of Z. The other fields follow by number. */
static const struct { char name[4]; int sort, fg[4], fields[20]; } btop_start[BTOP_WINDOWS] = {
    { "Def", F_PCPU, { 1, 1, 3, 1 },
      { F_PID, F_USER, F_PR, F_NI, F_VIRT, F_RES, F_SHR, F_S, F_PCPU, F_PMEM, F_TIMEP, F_COMMAND, INT_MAX } },
    { "Job", F_PID, { 6, 6, 7, 6 },
      { F_PID, F_PPID, F_TIMEP, F_PCPU, F_PMEM, ~F_USER, F_PR, F_NI, F_S, F_VIRT, F_RES, ~F_SHR,
        ~F_SWAP, F_UID, F_COMMAND, INT_MAX } },
    { "Mem", F_PMEM, { 5, 5, 4, 5 },
      { F_PID, F_PMEM, F_VIRT, ~F_SWAP, F_RES, F_CODE, F_DATA, F_SHR, F_NMAJ, ~F_OOMS, ~F_NMIN,
        ~F_ENVIRON, F_NDRT, ~F_S, ~F_PR, ~F_NI, F_PCPU, F_COMMAND, INT_MAX } },
    { "Usr", F_USER, { 3, 3, 2, 3 },
      { F_PID, F_PPID, F_UID, F_USER, F_RUSER, F_TTY, F_TIMEP, F_PCPU, F_PMEM, F_S, F_COMMAND, INT_MAX } }
};

static void
btop_sort_by (int id)
{
    btop_set.sort_field = id;
    btop_set.sort = btop_fields[id].sort;
}

static void
btop_defaults (void)
{
    for (int win = BTOP_WINDOWS - 1; win >= 0; win--) {
        char placed[BTOP_NFIELDS] = { 0 };
        int k = 0;
        memset (&btop_set, 0, sizeof btop_set);
        for (const int *f = btop_start[win].fields; *f != INT_MAX; f++) {
            int id = *f < 0 ? ~*f : *f;
            btop_set.order[k++] = id;
            btop_set.shown[id] = *f >= 0;
            placed[id] = 1;
        }
        for (int id = 0; id < BTOP_NFIELDS; id++)
            if (!placed[id]) btop_set.order[k++] = id;
        memcpy (btop_set.name, btop_start[win].name, sizeof btop_set.name);
        memcpy (btop_set.fg, btop_start[win].fg, sizeof btop_set.fg);
        btop_sort_by (btop_start[win].sort);
        btop_set.visible = btop_set.load = btop_set.tasks = btop_set.mem = 1;
        btop_set.bold = btop_set.mark_running = 1;
        btop_win[win] = btop_set;
    }
    btop_cur = btop_alt = btop_threads = btop_blank_zeros = btop_widen = btop_time_scale = btop_secure = 0;
    btop_delay_ms = 3000;
    btop_irix = 1;
    btop_mem_unit = 1;   /* MiB, as procps top starts */
    btop_task_unit = -1;
    free (btop_inspect);
    btop_inspect = NULL;
}

/* How many columns field ID gets. */
static int
btop_field_width (int id)
{
    switch (id) {
    case F_UID: case F_USER: case F_RUID: case F_RUSER: case F_SUID: case F_SUSER: case F_GID:
    case F_GROUP: case F_TTY: case F_WCHAN: case F_LXC: case F_NSIPC: case F_NSMNT: case F_NSNET:
    case F_NSPID: case F_NSUSER: case F_NSUTS: case F_NSCGROUP: case F_NSTIME:
        return btop_width[id] + (btop_widen > 0 ? btop_widen : btop_grown[id]);
    }
    return btop_width[id];
}

/* Text of WIDTH columns from SRC: controls become '?', a longer text ends
   in '+', a shorter one is filled on the side RIGHT asks for. */
static void
btop_fit (char *dst, size_t size, const char *src, int width, int right)
{
    size_t k = 0, cut = 0;
    int used = 0;
    for (const unsigned char *s = (const unsigned char *) src; *s && k + 5 < size; s++) {
        if ((*s & 0xC0) != 0x80) {
            if (used == width) { k = cut; dst[k++] = '+'; used = width; break; }
            if (used == width - 1) cut = k;
            used++;
        }
        dst[k++] = *s < 32 || *s == 127 ? '?' : (char) *s;
    }
    if (used < width && k + (size_t) (width - used) < size) {
        size_t pad = (size_t) (width - used);
        if (right) { memmove (dst + pad, dst, k); memset (dst, ' ', pad); }
        else memset (dst + k, ' ', pad);
        k += pad;
    }
    dst[k] = '\0';
}

/* The value of field ID for P as top prints it, not yet fitted. */
static void
btop_value (btop_proc *p, int id, long mem_total_kb, int ncpu, char *out, size_t n)
{
    long page_kb = btop_page_size () / 1024;
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    int zero = 0;
    switch (id) {
    case F_PID: snprintf (out, n, "%d", p->pid); return;
    case F_USER: snprintf (out, n, "%s", btop_user (p->uid)); return;
    case F_S: snprintf (out, n, "%c", p->state); return;
    case F_PR:
        if (p->prio < -99) snprintf (out, n, "rt");
        else snprintf (out, n, "%ld", p->prio);
        return;
    case F_PCPU: {
        double v = p->pcpu * (btop_irix ? ncpu : 1);
        zero = v <= 0;
        snprintf (out, n, v < 1000 ? "%.1f" : "%.0f", v);
        break;
    }
    case F_PMEM:
        zero = p->rss_pages <= 0;
        snprintf (out, n, "%.1f", mem_total_kb > 0 ? (double) p->rss_pages * page_kb * 100.0 / mem_total_kb : 0);
        break;
    case F_TIME: case F_TIMEP: {
        /* Only scale the subsecond remainder. A saturated total can still
           represent more than a hundred billion hours. */
        long long ticks = btop_task_ticks (p);
        unsigned long long sec = ticks > 0 ? ticks / hz : 0;
        unsigned long long cs = ticks > 0 ? (unsigned long long) (ticks % hz) * 100 / hz : 0;
        zero = !sec && !cs;
        unsigned long long min = sec / 60, hour = min / 60, day = hour / 24;
        switch (btop_time_scale) {
        case 2: snprintf (out, n, "%llu,%02llu", hour, min % 60); goto blank;
        case 3: snprintf (out, n, "%llud+%lluh", day, hour % 24); goto blank;
        case 4: snprintf (out, n, "%llud", day); goto blank;
        case 5: snprintf (out, n, "%lluw+%llud", day / 7, day % 7); goto blank;
        case 6: snprintf (out, n, "%lluw", day / 7); goto blank;
        }
        int w = id == F_TIMEP && !btop_time_scale
                ? snprintf (out, n, "%llu:%02llu.%02llu", min, sec % 60, cs) : 99;
        if (w > btop_width[id]) w = snprintf (out, n, "%llu:%02llu", min, sec % 60);
        if (w > btop_width[id]) w = snprintf (out, n, "%llu,%02llu", hour, min % 60);
        if (w > btop_width[id]) snprintf (out, n, "%lluh", hour);
        break;
    }
    case F_COMMAND: {
        int in = btop_set.forest && p->level > 0 ? p->level * 4 : 0;
        if (in > 60) in = 60;
        snprintf (out, n, "%*s%s", in, in ? "`- " : "", btop_set.cmdline ? p->args : p->comm);
        if (in && p->mark) out[0] = p->mark;
        return;
    }
    case F_RES:
        p->skey = btop_kib (p->rss_pages, page_kb);
        zero = !p->skey;
        btop_scale_kib (out, n, (unsigned long long) p->skey, btop_width[id]);
        break;
    default:
        btop_field_key (p, id);
        if (btop_fields[id].flags & BTOP_F_TEXT) {
            snprintf (out, n, "%s", p->sstr[0] ? p->sstr : "-");
            return;
        }
        zero = !p->skey;
        switch (id) {
        case F_VIRT: case F_SWAP: case F_CODE: case F_DATA: case F_SHR: case F_USED:
        case F_RSAN: case F_RSFD: case F_RSLK: case F_RSSH: case F_RSS: case F_PSS:
        case F_PSAN: case F_PSFD: case F_PSSH: case F_USS:
            btop_scale_kib (out, n, (unsigned long long) p->skey, btop_width[id]);
            break;
        case F_STARTED: case F_ELAPSED: {
            double up = 0;
            FILE *fp = id == F_ELAPSED ? fopen ("/proc/uptime", "re") : NULL;
            if (fp) { if (fscanf (fp, "%lf", &up) != 1) up = 0; fclose (fp); }
            double sec = (double) p->skey / hz + up;
            long long min = sec > 0 ? (long long) sec / 60 : 0;
            snprintf (out, n, "%lld,%02lld", min / 60, min % 60);
            break;
        }
        case F_CUU: case F_CUC: snprintf (out, n, "%.3f", (double) p->skey / 1000); break;
        case F_TTY: {
            unsigned dev = (unsigned) p->skey, maj = dev >> 8 & 0xfff, min = (dev & 0xff) | (dev >> 12 & 0xfff00);
            if (maj >= 136 && maj < 144) snprintf (out, n, "pts/%u", (maj - 136) * 256 + min);
            else if (maj == 4) snprintf (out, n, min < 64 ? "tty%u" : "ttyS%u", min < 64 ? min : min - 64);
            else snprintf (out, n, dev ? "%u/%u" : "?", maj, min);
            return;
        }
        case F_FLAGS: {
            char hex[17];
            snprintf (hex, sizeof hex, "%08llx", (unsigned long long) p->skey);
            for (char *c = hex; *c; c++) if (*c == '0') *c = '.';
            snprintf (out, n, "%s", hex);
            return;
        }
        default: snprintf (out, n, "%lld", p->skey);
        }
    }
blank:
    if (zero && btop_blank_zeros) out[0] = '\0';
}

static int
btop_is_text (int id)
{
    return (btop_fields[id].flags & BTOP_F_TEXT) || id == F_USER || id == F_COMMAND
           || id == F_TTY || id == F_FLAGS || id == F_S;
}

/* The columns a line of WIDTH holds, skipping the first SKIP: a column is
   shown whole or not at all. */
static int
btop_layout (int width, int skip, int *id, int *w)
{
    int n = 0, at = 0, vars = 0;
    for (int i = 0; i < BTOP_NFIELDS; i++) {
        int f = btop_set.order[i], fixed = btop_field_width (f), need = fixed ? fixed + 1 : 8;
        if (!btop_set.shown[f] || skip-- > 0) continue;
        if (at + need > width) break;
        id[n] = f;
        w[n++] = fixed;
        at += need;
        vars += !fixed;
    }
    for (int i = 0; i < n; i++)
        if (!w[i]) w[i] = 7 + (width - at) / vars;
    return n;
}

static void
btop_heading (char *cell, size_t size, int id, int w)
{
    btop_fit (cell, size, btop_fields[id].field, w,
              btop_is_text (id) ? btop_set.text_right : !btop_set.number_left);
}

static void
btop_cell (btop_proc *p, int id, int w, long mem_total_kb, int ncpu, char *cell, size_t size)
{
    char v[1024];
    btop_value (p, id, mem_total_kb, ncpu, v, sizeof v);
    btop_fit (cell, size, v, w, btop_is_text (id) ? btop_set.text_right : !btop_set.number_left);
}

/* A row (or with P null the column headings) as one line. */
static void
btop_put_line (FILE *fp, btop_proc *p, long mem_total_kb, int ncpu, int width)
{
    int id[BTOP_NFIELDS], w[BTOP_NFIELDS], n = btop_layout (width, 0, id, w);
    char line[4096], cell[2048];
    size_t k = 0;
    for (int i = 0; i < n; i++) {
        if (p) btop_cell (p, id[i], w[i], mem_total_kb, ncpu, cell, sizeof cell);
        else btop_heading (cell, sizeof cell, id[i], w[i]);
        size_t len = strlen (cell);
        if (k + len + 2 > sizeof line) break;
        if (i) line[k++] = ' ';
        memcpy (line + k, cell, len);
        k += len;
    }
    while (k && line[k - 1] == ' ') k--;
    fprintf (fp, "%.*s\n", (int) k, line);
}

/* Does P pass the o and O filters? */
static int
btop_filtered_in (btop_proc *p, long mem_total_kb, int ncpu)
{
    for (int i = 0; i < btop_set.nfilters; i++) {
        const btop_filter *f = &btop_set.filter[i];
        char v[1024];
        int hit;
        btop_value (p, f->field, mem_total_kb, ncpu, v, sizeof v);
        if (f->op == '=')
            hit = (f->nocase ? strcasestr (v, f->text) : strstr (v, f->text)) != NULL;
        else {
            /* Numbers are compared as they are shown, flush right in the
               column: %CPU>2.0 needs its decimal, and 1g is not above 900m. */
            char want[80], have[80];
            int w = btop_is_text (f->field) ? 0 : btop_field_width (f->field);
            snprintf (want, sizeof want, "%*s", w, f->text);
            snprintf (have, sizeof have, "%*.79s", w, v);
            int c = f->nocase ? strcasecmp (have, want) : strcmp (have, want);
            hit = f->op == '<' ? c < 0 : c > 0;
        }
        if (hit == f->negate) return 0;
    }
    return 1;
}

static int
btop_cmp_pid_up (const void *a, const void *b)
{
    const btop_proc *p = a, *q = b;
    return (p->pid > q->pid) - (p->pid < q->pid);
}

/* Order PROCS as a tree, each task after its parent, and set the levels. */
static void
btop_make_forest (btop_proc *procs, int n)
{
    int *link = calloc ((size_t) n * 3 + 1, sizeof (int));
    btop_proc *out = malloc ((size_t) (n ? n : 1) * sizeof *out);
    if (!link || !out) { free (link); free (out); return; }
    int *child = link, *next = link + n, *up = link + 2 * n;   /* index + 1 */
    qsort (procs, (size_t) n, sizeof *procs, btop_cmp_pid_up);
    for (int i = n - 1; i >= 0; i--) {
        btop_proc key = { .pid = procs[i].tgid != procs[i].pid ? procs[i].tgid : procs[i].ppid };
        btop_proc *par = key.pid ? bsearch (&key, procs, (size_t) n, sizeof *procs, btop_cmp_pid_up) : NULL;
        procs[i].level = 0;
        if (!par || par == &procs[i]) continue;
        up[i] = (int) (par - procs) + 1;
        next[i] = child[up[i] - 1];
        child[up[i] - 1] = i + 1;
    }
    int k = 0;
    for (int r = 0; r < n; r++) {
        if (up[r]) continue;
        for (int at = r + 1, level = 0; at && k < n; ) {
            procs[at - 1].level = level;
            out[k++] = procs[at - 1];
            if (child[at - 1]) { at = child[at - 1]; level++; continue; }
            while (at && at != r + 1 && !next[at - 1]) { at = up[at - 1]; level--; }
            at = at == r + 1 ? 0 : at ? next[at - 1] : 0;
        }
    }
    if (k == n) memcpy (procs, out, (size_t) n * sizeof *out);
    free (link);
    free (out);
}

/* Order the N tasks at PROCS for the window, leaving out what F and v hide
   in a tree. Returns how many are left. */
static int
btop_arrange (btop_proc *procs, int n)
{
    if (!btop_set.forest) {
        btop_sort_procs (procs, n, btop_set.sort);
        return n;
    }
    btop_make_forest (procs, n);
    int k = 0, fold = INT_MAX, focus = -1;
    for (int i = 0; i < n; i++) {
        btop_proc *p = &procs[i];
        if (focus >= 0 && p->level <= focus) focus = -1;
        if (p->pid == btop_set.focus) focus = p->level;
        p->mark = focus >= 0 ? '|' : 0;
        if (p->level > fold) continue;
        fold = INT_MAX;
        for (int j = 0; j < btop_set.nfolded; j++)
            if (btop_set.folded[j] == p->pid && i + 1 < n && procs[i + 1].level > p->level) {
                fold = p->level;
                p->mark = '+';
            }
        procs[k++] = *p;
    }
    if (btop_set.focus) {
        int kept = 0, level = -1;
        for (int i = 0; i < k; i++) {
            if (procs[i].pid == btop_set.focus) level = procs[i].level;
            else if (level >= 0 && procs[i].level <= level) break;
            if (level >= 0) procs[kept++] = procs[i];
        }
        if (kept) return kept;
        btop_set.focus = 0;     /* it has ended */
    }
    return k;
}

/* "A/B  [bar]" for the t and m keys. A bar cell is | or, as a block, \1. */
static void
btop_bar (FILE *fp, double percent, int width, int graph)
{
    int cells = width - 27 < 100 ? width - 27 : 100;
    int full = (int) (percent * cells / 100 + 0.5);
    putc ('[', fp);
    for (int i = 0; i < cells; i++) putc (i >= full ? ' ' : graph == 2 ? '\1' : '|', fp);
    putc (']', fp);
}

/* The summary lines. WIDTH is the terminal's, or 0 in batch mode. */
static void
btop_summary (FILE *out, const btop_sys *sys, const btop_proc *procs, int n,
              const btop_cpu *c0, const btop_cpu *c1, int width)
{
    char clock[16] = "", up[64] = "";
    time_t now = time (NULL);
    struct tm tmv;
    if (localtime_r (&now, &tmv)) strftime (clock, sizeof clock, "%H:%M:%S", &tmv);
    double upsec = 0;
    FILE *fp = fopen ("/proc/uptime", "re");
    if (fp) { if (fscanf (fp, "%lf", &upsec) != 1) upsec = 0; fclose (fp); }
    long u = (long) upsec, days = u / 86400, hrs = (u % 86400) / 3600, mins = (u % 3600) / 60;
    int k = 0;
    if (days) k = snprintf (up, sizeof up, "%ld day%s, ", days, days == 1 ? "" : "s");
    if (hrs) snprintf (up + k, sizeof up - (size_t) k, "%2ld:%02ld", hrs, mins);
    else snprintf (up + k, sizeof up - (size_t) k, "%ld min", mins);
    double la[3] = {0, 0, 0};
    sscanf (sys->loadavg, "%lf %lf %lf", &la[0], &la[1], &la[2]);
    int users = btop_user_sessions ();
    char title[16] = "top";
    if (btop_alt) snprintf (title, sizeof title, "%d:%s", btop_cur + 1, btop_set.name);
    if (btop_set.load)
    fprintf (out, "%s - %s up %s, %2d user%s,  load average: %.2f, %.2f, %.2f\n",
            title, clock, up, users, users == 1 ? "" : "s", la[0], la[1], la[2]);

    if (!btop_set.tasks) goto memory;
    int run = 0, sleep_ = 0, stop = 0, zomb = 0;
    for (int i = 0; i < n; i++)
        switch (procs[i].state) {
        case 'R': run++; break;
        case 'T': case 't': stop++; break;
        case 'Z': zomb++; break;
        default: sleep_++; break;
        }
    /* procps-ng names the counted entries: "Threads:" under -H (r99-a1-007). */
    fprintf (out, "%s: %3d total, %3d running, %3d sleeping, %3d stopped, %3d zombie\n",
            btop_threads ? "Threads" : "Tasks", n, run, sleep_, stop, zomb);

    /* us sy ni id wa hi si st, from proc(5) order user nice system idle
       iowait irq softirq steal. */
    static const int order[8] = { 0, 2, 1, 3, 4, 5, 6, 7 };
    static const char *const label[8] = { "us", "sy", "ni", "id", "wa", "hi", "si", "st" };
    double d[8], tot;
    int lines = btop_set.percpu ? (c1->npc + (1 << btop_set.combine) - 1) >> btop_set.combine : 1;
    for (int line = 0; line < lines; line++) {
        unsigned long long a[8] = { 0 }, b[8] = { 0 };
        int from = line << btop_set.combine, to = from + (1 << btop_set.combine) - 1;
        char name[32] = "%Cpu(s)";
        tot = 0;
        if (!btop_set.percpu) {
            memcpy (a, c0->f, sizeof a);
            memcpy (b, c1->f, sizeof b);
        } else {
            for (int cpu = from; cpu <= to && cpu < c1->npc; cpu++)
                for (int i = 0; i < 8; i++) {
                    a[i] += c0->pc[cpu][i];
                    b[i] += c1->pc[cpu][i];
                }
            if (btop_set.combine) snprintf (name, sizeof name, "%d-%d", from, to);
            else snprintf (name, sizeof name, "%%Cpu%d", from);
        }
        for (int i = 0; i < 8; i++) {
            d[i] = b[i] > a[i] ? (double) (b[i] - a[i]) : 0;
            tot += d[i];
        }
        fprintf (out, "%-7s:", name);
        const char *end = btop_set.percpu && btop_set.abreast && !(line & 1) && line + 1 < lines ? "  " : "\n";
        if (btop_set.cpu_graph && width) {
            double user = tot > 0 ? (d[0] + d[1]) * 100 / tot : 0, sy = tot > 0 ? (d[2] + d[5] + d[6]) * 100 / tot : 0;
            fprintf (out, "%6.1f/%-5.1f%4.0f", user, sy, user + sy);
            btop_bar (out, user + sy, btop_set.percpu && btop_set.abreast ? (width - 2) / 2 : width, btop_set.cpu_graph);
            fputs (end, out);
            continue;
        }
        for (int i = 0; i < 8; i++)
            fprintf (out, "%5.1f %s%s", tot > 0 ? d[order[i]] * 100.0 / tot : (order[i] == 3 ? 100.0 : 0.0),
                    label[i], i < 7 ? "," : " ");
        fputs (end, out);
    }

memory:
    if (!btop_set.mem) return;
    long free_kb, cache_kb;
    btop_meminfo_extra (&free_kb, &cache_kb);
    /* -E picks the unit: KiB prints whole numbers, larger units one decimal. */
    double div = 1;
    for (int i = 0; i < btop_mem_unit; i++) div *= 1024.0;
    const char *ul = &"KMGTPE"[btop_mem_unit];
    double v[8] = { sys->mem_total_kb / div, free_kb / div,
                    (sys->mem_total_kb - sys->mem_avail_kb) / div, cache_kb / div,
                    sys->swap_total_kb / div, sys->swap_free_kb / div,
                    (sys->swap_total_kb - sys->swap_free_kb) / div, sys->mem_avail_kb / div };
    int beside = btop_set.percpu && btop_set.abreast;
    if (btop_set.mem_graph && width) {
        for (int i = 0; i < 2; i++) {
            double total = v[i * 4], used = total > 0 ? v[i * 4 + 2] * 100 / total : 0;
            fprintf (out, "%ciB %s%5.1f/%-9.1f", *ul, i ? "Swap:" : "Mem :", used, total);
            btop_bar (out, used, beside ? (width - 2) / 2 : width, btop_set.mem_graph);
            fputs (beside && !i ? "  " : "\n", out);
        }
        return;
    }
    static const char *const sep[8] = { "total, ", "free, ", "used, ", "buff/cache     ",
                                        "total, ", "free, ", "used. ", "avail Mem " };
    for (int i = 0; i < 8; i++) {
        if (i % 4 == 0) fprintf (out, "%ciB %s: ", *ul, i ? "Swap" : "Mem ");
        char num[400];
        /* A + stands for the digits that have no room. */
        if (snprintf (num, sizeof num, "%8.*f ", btop_mem_unit ? 1 : 0, v[i]) > 9) strcpy (num + 8, "+");
        fprintf (out, "%s%s", num, sep[i]);
        if (i % 4 == 3) fputs (beside && i == 3 ? "  " : "\n", out);
    }
}

/* Keep only the tasks -p names; those that sort alike stay in its order. */
static int
btop_choose (btop_proc *procs, int n, const int *pids, int npids)
{
    int k = 0;
    if (!npids) return n;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < npids; j++)
            if (pids[j] == procs[i].pid || pids[j] == procs[i].tgid) {
                btop_proc t = procs[i];
                t.seq = j * BTOP_MAX_PROCS + i;
                procs[k++] = t;
                break;
            }
    return k;
}

/* Do -u, -U and -i let P through? */
static int
btop_selected (const btop_proc *p)
{
    if (btop_set.user_on) {
        uid_t u = btop_set.user;
        int mine = p->uid == u
                   || (btop_set.user_any && (p->ruid == u || p->suid == u || p->fsuid == u));
        if (mine == btop_set.user_not) return 0;
    }
    return !btop_set.hide_idle || p->cpu_delta > 0;
}

/* -u, -U and their keys: a name or a number, after ! everybody else. */
static int
btop_set_user (const char *name, int any)
{
    int negate = *name == '!';
    name += negate;
    if (!*name) { btop_set.user_on = 0; return negate ? -1 : 0; }
    struct passwd *pw = getpwnam (name);
    int id = pw ? (int) pw->pw_uid : -1;
    if (!pw && btop_parse_int (name, 0, INT_MAX, &id) < 0) return -1;
    btop_set.user_on = 1;
    btop_set.user_not = negate;
    btop_set.user_any = any;
    btop_set.user = (uid_t) id;
    return 0;
}

/* The headings and tasks of the window in btop_set. With every window shown,
   a first column has the number of the window. */
static void
btop_batch_tasks (btop_proc *procs, int n, long mem_total_kb, int ncpu, int width, int row_cap)
{
    if (!row_cap) row_cap = btop_set.max_tasks;
    if (btop_alt) putchar ('1' + btop_cur);
    btop_put_line (stdout, NULL, 0, ncpu, width - btop_alt);
    for (int i = 0, shown = 0; i < n && (!row_cap || shown < row_cap); i++) {
        if (!btop_selected (&procs[i]) || !btop_filtered_in (&procs[i], mem_total_kb, ncpu)) continue;
        if (btop_alt) putchar (' ');
        btop_put_line (stdout, &procs[i], mem_total_kb, ncpu, width - btop_alt);
        shown++;
    }
}

static int
btop_run_batch (int frames, int row_cap, int width,
                const int *pids, int npids)
{
    int current = btop_cur;
    btop_proc *procs = (btop_proc *) calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
    if (!procs) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    btop_sys sys; memset (&sys, 0, sizeof sys);
    btop_cpu c0, c1;
    int ncpu = 1, rc = EXECUTION_SUCCESS;

    int n = btop_sample (procs, BTOP_MAX_PROCS, &sys);
    if (n < 0) { free (procs); return EXECUTION_FAILURE; }
    btop_read_cpu_fields (&c0, &ncpu);
    btop_prev_store (procs, n, sys.cpu_jiffies_total);
    /* frames == 0 only when -n was omitted: run until killed. */
    for (int frame = 0; frames == 0 || frame < frames; frame++) {
        int ms = frame == 0 ? 200 : btop_delay_ms;
        struct timespec ts = { ms / 1000, (long) (ms % 1000) * 1000000L };
        nanosleep (&ts, NULL);
        n = btop_sample (procs, BTOP_MAX_PROCS, &sys);
        if (n < 0) { rc = EXECUTION_FAILURE; break; }
        btop_read_cpu_fields (&c1, &ncpu);
        n = btop_choose (procs, n, pids, npids);
        btop_compute_pcpu (procs, n, sys.cpu_jiffies_total);
        btop_arrange (procs, n);
        if (frame) putchar ('\n');
        /* Every line ends at WIDTH, the summary's too. */
        char *text = NULL;
        size_t size = 0;
        FILE *fp = open_memstream (&text, &size);
        if (!fp) { builtin_error ("out of memory"); rc = EXECUTION_FAILURE; break; }
        btop_summary (fp, &sys, procs, n, &c0, &c1, 0);
        fclose (fp);
        for (char *l = text, *e; l && (e = strchr (l, '\n')); l = e + 1)
            printf ("%.*s\n", (int) (e - l < width ? e - l : width), l);
        free (text);
        putchar ('\n');
        for (int win = btop_alt ? 0 : current; win < (btop_alt ? BTOP_WINDOWS : current + 1); win++) {
            btop_use_window (win);
            if (btop_alt && !btop_set.visible) continue;
            if (win != current) btop_arrange (procs, n);
            btop_batch_tasks (procs, n, sys.mem_total_kb, ncpu, width, row_cap);
        }
        btop_use_window (current);
        if (fflush (stdout) == EOF || ferror (stdout)) {
            builtin_error ("write error: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
            break;
        }
        c0 = c1;
        btop_prev_store (procs, n, sys.cpu_jiffies_total);
    }
    free (procs);
    return rc;
}

/* Add the condition S, [!]FIELD?VALUE. -1: it is none, MSG says why. */
static int
btop_new_filter (char *s, int nocase, char *msg, size_t n)
{
    btop_filter f = { .field = -1, .nocase = nocase };
    if (btop_set.nfilters == BTOP_MAX_FILTERS) return -1;
    if (*s == '!') { f.negate = 1; s++; }
    const char *kind = f.negate ? "exclude" : "include";
    char *op = strpbrk (s, "=<>");
    if (!op) { snprintf (msg, n, " '%s' filter delimiter is missing", kind); return -1; }
    f.op = *op;
    *op = '\0';
    for (int id = 0; id < BTOP_NFIELDS; id++)
        if (!strcmp (s, btop_fields[id].field)) f.field = id;
    if (f.field < 0) { snprintf (msg, n, " unrecognized field name '%s'", s); return -1; }
    if (!op[1]) { snprintf (msg, n, " '%s' filter value is missing", kind); return -1; }
    snprintf (f.text, sizeof f.text, "%.63s", op + 1);
    btop_set.filter[btop_set.nfilters++] = f;
    return 0;
}

/* --- the saved configuration (W) --------------------------------------- */

#define BTOP_RC_FILTERS_BEGIN "begin: saved other filter data -------------------\n"
#define BTOP_RC_FILTERS_END   "end  : saved other filter data -------------------\n"

/* The file is procps-ng top's toprc, so either program reads the other's.
   Fields are numbered as here, plus 37, doubled, with one more when the
   field is shown. */
enum {
    BTOP_RC_FOREST = 2, BTOP_RC_HIGH_FIRST = 4, BTOP_RC_NO_BOLD = 8, BTOP_RC_VISIBLE = 16,
    BTOP_RC_IDLE = 32, BTOP_RC_CUMULATIVE = 64, BTOP_RC_CMDLINE = 128, BTOP_RC_MARK_RUNNING = 256,
    BTOP_RC_MARK_COLUMN = 512, BTOP_RC_MARK_BOLD = 1024, BTOP_RC_COLOR = 2048, BTOP_RC_MEM = 4096,
    BTOP_RC_TASKS = 8192, BTOP_RC_LOAD = 16384, BTOP_RC_ONE_CPU_LINE = 32768,
    BTOP_RC_NUMBER_RIGHT = 131072, BTOP_RC_TEXT_RIGHT = 262144, BTOP_RC_COORDS = 524288,
    BTOP_RC_SLOTS = 100
};

static const struct { int flag; int *value; int off; } btop_rc_flags[] = {
    { BTOP_RC_FOREST, &btop_set.forest, 0 }, { BTOP_RC_HIGH_FIRST, &btop_set.reverse, 1 },
    { BTOP_RC_NO_BOLD, &btop_set.bold, 1 }, { BTOP_RC_IDLE, &btop_set.hide_idle, 1 },
    { BTOP_RC_VISIBLE, &btop_set.visible, 0 }, { BTOP_RC_CUMULATIVE, &btop_set.cumulative, 0 },
    { BTOP_RC_CMDLINE, &btop_set.cmdline, 0 }, { BTOP_RC_MARK_RUNNING, &btop_set.mark_running, 0 },
    { BTOP_RC_MARK_COLUMN, &btop_set.mark_column, 0 }, { BTOP_RC_MARK_BOLD, &btop_set.mark_reverse, 1 },
    { BTOP_RC_COLOR, &btop_set.color, 0 }, { BTOP_RC_MEM, &btop_set.mem, 0 },
    { BTOP_RC_TASKS, &btop_set.tasks, 0 }, { BTOP_RC_LOAD, &btop_set.load, 0 },
    { BTOP_RC_ONE_CPU_LINE, &btop_set.percpu, 1 }, { BTOP_RC_NUMBER_RIGHT, &btop_set.number_left, 1 },
    { BTOP_RC_TEXT_RIGHT, &btop_set.text_right, 0 }, { BTOP_RC_COORDS, &btop_set.coordinates, 0 },
    { 0, NULL, 0 }
};

/* ~/.toprc when there is one, else toprc in the user's configuration. */
static int
btop_rc_path (char *path, size_t n, int make)
{
    const char *home = getenv ("HOME"), *conf = getenv ("XDG_CONFIG_HOME");
    if (home && *home) {
        snprintf (path, n, "%s/.toprc", home);
        if (access (path, F_OK) == 0) return 0;
    }
    if (conf && *conf) snprintf (path, n, "%s/procps", conf);
    else if (home && *home) {
        snprintf (path, n, "%s/.config", home);
        if (make) mkdir (path, 0700);
        snprintf (path, n, "%s/.config/procps", home);
    } else return -1;
    if (make) mkdir (path, 0700);
    size_t k = strlen (path);
    snprintf (path + k, n - k, "/toprc");
    return 0;
}

static int
btop_sort_id (btop_sort sort)
{
    if (sort == BTOP_SORT_FIELD) return btop_set.sort_field;
    for (int id = 0; id < BTOP_NFIELDS; id++)
        if (btop_fields[id].sort == sort && id != F_TIME && id != F_RES) return id;
    return F_PCPU;
}

static void
btop_rc_save (char *msg, size_t n)
{
    char path[PATH_MAX];
    int current = btop_cur;
    FILE *fp = btop_rc_path (path, sizeof path, 1) == 0 ? fopen (path, "we") : NULL;
    if (!fp) { snprintf (msg, n, " Failed '%s' open: %s", path, strerror (errno)); return; }
    fprintf (fp, "top's Config File (Linux processes with windows)\n"
             "Id:k, Mode_altscr=%d, Mode_irixps=%d, Delay_time=%d.%d, Curwin=%d\n",
             btop_alt, btop_irix, btop_delay_ms / 1000, btop_delay_ms % 1000 / 100, current);
    for (int win = 0; win < BTOP_WINDOWS; win++) {
        int flags = 0;
        btop_use_window (win);
        for (int i = 0; btop_rc_flags[i].flag; i++)
            if (!*btop_rc_flags[i].value == btop_rc_flags[i].off) flags |= btop_rc_flags[i].flag;
        fprintf (fp, "%s\tfieldscur=", btop_set.name);
        for (int i = 0; i < BTOP_RC_SLOTS; i++) {
            int id = i < BTOP_NFIELDS ? btop_set.order[i] : i;
            if (i && i % 20 == 0) fputs ("\n\t\t  ", fp);
            fprintf (fp, "%4d ", (id + 37) * 2 + (id < BTOP_NFIELDS && btop_set.shown[id]));
        }
        fprintf (fp, "\n\twinflags=%d, sortindx=%d, maxtasks=%d, graph_cpus=%d, graph_mems=%d, "
                 "double_up=%d, combine_cpus=%d, core_types=0\n"
                 "\tsummclr=%d, msgsclr=%d, headclr=%d, taskclr=%d\n",
                 flags, btop_sort_id (btop_set.sort), btop_set.max_tasks, btop_set.cpu_graph,
                 btop_set.mem_graph, btop_set.abreast, btop_set.combine,
                 btop_set.fg[0], btop_set.fg[1], btop_set.fg[2], btop_set.fg[3]);
    }
    btop_use_window (current);
    fprintf (fp, "Fixed_widest=%d, Summ_mscale=%d, Task_mscale=%d, Zero_suppress=%d, Tics_scaled=%d\n",
             btop_widen, btop_mem_unit, btop_task_unit > 0 ? btop_task_unit : 0, btop_blank_zeros,
             btop_time_scale);
    if (btop_inspect) fputs (btop_inspect, fp);
    int filters = 0;
    for (int win = 0; win < BTOP_WINDOWS; win++) {
        btop_use_window (win);
        if (!btop_set.nfilters) continue;
        fprintf (fp, "%swindow #%d, osel_tot=%d\n", filters++ ? "" : "\n" BTOP_RC_FILTERS_BEGIN, win, btop_set.nfilters);
        for (int i = btop_set.nfilters - 1; i >= 0; i--) {       /* the latest first */
            const btop_filter *f = &btop_set.filter[i];
            fprintf (fp, "\ttype=%d,\tfilter=%s%s%c%s\n", f->nocase ? 'o' : 'O', f->negate ? "!" : "",
                     btop_fields[f->field].field, f->op, f->text);
        }
    }
    btop_use_window (current);
    if (filters) fputs (BTOP_RC_FILTERS_END, fp);
    int bad = ferror (fp);
    if (fclose (fp) || bad) snprintf (msg, n, " Failed '%s' write: %s", path, strerror (errno));
    else snprintf (msg, n, " Wrote configuration to '%s'", path);
}

/* The number after KEY in TEXT when it lies in LO..HI. */
static int
btop_rc_number (const char *text, const char *key, int lo, int hi, int *value)
{
    const char *at = strstr (text, key);
    int v;
    if (!at || sscanf (at + strlen (key), "%d", &v) != 1 || v < lo || v > hi) return -1;
    *value = v;
    return 0;
}

/* One window, from TEXT up to END (its first byte, or the null there): the
   name, its fields, and the lines after them. */
static int
btop_rc_window (char *text, char *end)
{
    char seen[BTOP_RC_SLOTS] = { 0 }, *at = strchr (text, '\t');
    int order[BTOP_NFIELDS], n = 0, flags, id;

    if (!at || at == text || at - text >= (long) sizeof btop_set.name || strncmp (at, "\tfieldscur=", 11))
        return -1;
    *end = '\0';
    snprintf (btop_set.name, sizeof btop_set.name, "%.*s", (int) (at - text), text);
    at += 11;
    for (;;) {
        char *stop;
        long v = strtol (at, &stop, 10);
        if (stop == at) break;
        long f = v / 2 - 37;
        if (f < 0 || f >= BTOP_RC_SLOTS || seen[f]++ || (f >= BTOP_NFIELDS && v & 1)) return -1;
        if (f < BTOP_NFIELDS) { order[n++] = (int) f; btop_set.shown[f] = v & 1; }
        at = stop;
    }
    if (n != BTOP_NFIELDS
        || btop_rc_number (at, "winflags=", 0, INT_MAX, &flags) < 0
        || btop_rc_number (at, "sortindx=", 0, BTOP_NFIELDS - 1, &id) < 0
        || btop_rc_number (at, "maxtasks=", 0, INT_MAX, &btop_set.max_tasks) < 0
        || btop_rc_number (at, "graph_cpus=", 0, 2, &btop_set.cpu_graph) < 0
        || btop_rc_number (at, "graph_mems=", 0, 2, &btop_set.mem_graph) < 0
        || btop_rc_number (at, "double_up=", 0, 1, &btop_set.abreast) < 0
        || btop_rc_number (at, "combine_cpus=", 0, 8, &btop_set.combine) < 0
        || btop_rc_number (at, "summclr=", 0, 255, &btop_set.fg[0]) < 0
        || btop_rc_number (at, "msgsclr=", 0, 255, &btop_set.fg[1]) < 0
        || btop_rc_number (at, "headclr=", 0, 255, &btop_set.fg[2]) < 0
        || btop_rc_number (at, "taskclr=", 0, 255, &btop_set.fg[3]) < 0)
        return -1;
    memcpy (btop_set.order, order, sizeof order);
    if (flags & 65536)          /* an older version of this top always wrote these */
        flags = (flags & ~BTOP_RC_CUMULATIVE) | BTOP_RC_VISIBLE;
    for (int i = 0; btop_rc_flags[i].flag; i++)
        *btop_rc_flags[i].value = !(flags & btop_rc_flags[i].flag) == btop_rc_flags[i].off;
    btop_sort_by (id);
    return 0;
}

/* The saved filters, which are cut out of TEXT. */
static void
btop_rc_filters (char *text)
{
    char *begin = strstr (text, "\n" BTOP_RC_FILTERS_BEGIN), *end, *saved[BTOP_MAX_FILTERS], why[160];
    if (!begin || !(end = strstr (begin, "\n" BTOP_RC_FILTERS_END))) return;
    *end = '\0';
    int win = -1, n = 0;
    for (char *l = begin + 1, *next; l; l = next) {
        if ((next = strchr (l, '\n'))) *next++ = '\0';
        int window, type;
        char *filter = strstr (l, "\tfilter=");
        int heading = sscanf (l, "window #%d", &window) == 1;
        if (filter && n < BTOP_MAX_FILTERS && sscanf (l, "\ttype=%d", &type) == 1) {
            filter += 7;
            *filter = (char) type;
            saved[n++] = filter;
        }
        if (heading || !next) {
            if (win >= 0 && win < BTOP_WINDOWS) {
                btop_use_window (win);
                while (n) { n--; btop_new_filter (saved[n] + 1, *saved[n] == 'o', why, sizeof why); }
            }
            n = 0;
            win = heading ? window : -1;
        }
    }
    end += strlen ("\n" BTOP_RC_FILTERS_END);
    memmove (begin, end, strlen (end) + 1);
}

static int
btop_rc_parse (char *text)
{
    char *part[BTOP_WINDOWS + 1], *at = text;
    double delay;
    int current;

    for (int win = 0; win < BTOP_WINDOWS; win++) {
        if (!(at = strstr (at, "\tfieldscur="))) return -1;
        for (part[win] = at; part[win] > text && part[win][-1] != '\n'; part[win]--) ;
        at++;
    }
    if (!(part[BTOP_WINDOWS] = strstr (at, "\nFixed_widest=")) || !strstr (text, "\nId:")
        || !(at = strstr (text, "Delay_time=")) || sscanf (at + 11, "%lf", &delay) != 1
        || !(delay >= 0) || delay > INT_MAX / 1000
        || btop_rc_number (text, "Mode_altscr=", 0, 1, &btop_alt) < 0
        || btop_rc_number (text, "Mode_irixps=", 0, 1, &btop_irix) < 0
        || btop_rc_number (text, "Curwin=", 0, BTOP_WINDOWS - 1, &current) < 0)
        return -1;
    at = part[BTOP_WINDOWS] + 1;
    if (btop_rc_number (at, "Fixed_widest=", -1, 200, &btop_widen) < 0
        || btop_rc_number (at, "Summ_mscale=", 0, 5, &btop_mem_unit) < 0
        || btop_rc_number (at, "Task_mscale=", 0, 4, &btop_task_unit) < 0
        || btop_rc_number (at, "Zero_suppress=", 0, 1, &btop_blank_zeros) < 0
        || btop_rc_number (at, "Tics_scaled=", 0, 6, &btop_time_scale) < 0)
        return -1;
    /* What follows is for Y; W writes it back. */
    at += strcspn (at, "\n");
    if (*at) at++;
    char *rest = strdup (at);
    for (int win = 0; win < BTOP_WINDOWS; win++) {
        char *end = part[win + 1], keep = *end;
        btop_use_window (win);
        if (btop_rc_window (part[win], end) < 0) return -1;
        *end = keep;
    }
    /* The line break ahead of the filters is theirs too. */
    if (rest) {
        char *with = malloc (strlen (rest) + 2);
        if (with) {
            sprintf (with, "\n%s", rest);
            btop_rc_filters (with);
            strcpy (rest, *with ? with + 1 : "");
            free (with);
        }
        if (*rest) btop_inspect = rest;
        else free (rest);
    }
    btop_use_window (current);
    btop_delay_ms = (int) (delay * 1000 + 0.5);
    return 0;
}

/* Read the saved configuration, if any. -1: it is there but unusable. */
static int
btop_rc_load (void)
{
    char path[PATH_MAX], *text = malloc (65536);
    FILE *fp = text && btop_rc_path (path, sizeof path, 0) == 0 ? fopen (path, "re") : NULL;
    int rc = 0;
    if (fp) {
        size_t n = fread (text, 1, 65535, fp);
        text[n] = '\0';
        fclose (fp);
        if (btop_rc_parse (text) < 0) {
            builtin_error ("incompatible rcfile, you should delete '%s'", path);
            rc = -1;
        }
    }
    free (text);
    return rc;
}

/* --- interactive mode -------------------------------------------------- */

/* A plain decimal number of seconds: 2, .5, 0.2, 1,5. */
static int
btop_parse_delay (const char *s, int *ms)
{
    char buf[64], *end;
    if (strlen (s) >= sizeof buf) return -1;
    strcpy (buf, s);
    for (char *c = buf; *c; c++) if (*c == ',') *c = '.';
    double v = strtod (buf, &end);
    if (end == buf || *end || !(v == v)) return -1;
    if (v < 0) return -2;
    *ms = v > INT_MAX / 1000 ? INT_MAX : (int) (v * 1000 + 0.5);
    return 0;
}

struct btop_ui {
    btop_proc *procs;            /* the sample */
    btop_proc *view;             /* the rows of the current window, in order */
    btop_proc *other;            /* the same for a window being drawn */
    int n, nview;
    btop_sys sys;
    btop_cpu c0, c1;
    int ncpu;
    const int *pids;
    int npids, width;
    int current;                 /* the window the keys belong to */
    int msg_row, rows;           /* the message line; rows that fit */
    char msg[256];
    char log[10][256];           /* Ctrl-L: the last messages */
    int nlog;
    int below, below_pid;        /* the key and the task of the text at the bottom */
    char find[64];
};

static int
btop_ui_width (const struct btop_ui *ui)
{
    int w = bls_cols ();
    return ui->width && ui->width < w ? ui->width : w;
}

/* Take a new sample; the previous one becomes the base of %CPU. */
static int
btop_ui_sample (struct btop_ui *ui)
{
    btop_prev_store (ui->procs, ui->n, ui->sys.cpu_jiffies_total);
    ui->c0 = ui->c1;
    int n = btop_sample (ui->procs, BTOP_MAX_PROCS, &ui->sys);
    if (n < 0) return -1;
    ui->n = n = btop_choose (ui->procs, n, ui->pids, ui->npids);
    btop_read_cpu_fields (&ui->c1, &ui->ncpu);
    btop_compute_pcpu (ui->procs, n, ui->sys.cpu_jiffies_total);
    return 0;
}

static int
btop_fg (int part)
{
    return btop_set.color ? BLS_PALETTE (btop_set.fg[part]) : BLS_DEFAULT;
}

/* Draw LINE of the summary: numbers are bold, \1 is a filled bar cell, and
   the first MARKED bytes are the name of the window. */
static void
btop_draw_summary_line (bls_win *w, int row, const char *line, int width, int plain, int marked)
{
    const char *colon = plain ? NULL : strchr (line, ':');
    bls_move (w, row, 0);
    for (int i = 0; line[i] && i < width; i++) {
        unsigned attr = BLS_A_NORMAL;
        int fg = plain ? BLS_DEFAULT : btop_fg (0);
        if (i < marked) {
            attr = BLS_A_REVERSE;
            fg = btop_fg (2);
        } else if (line[i] == '\1') attr = BLS_A_REVERSE;
        else if (colon && line + i > colon && strchr ("0123456789./", line[i])) {
            attr = btop_set.bold ? BLS_A_BOLD : BLS_A_NORMAL;
            fg = BLS_DEFAULT;
        }
        bls_setfg (w, fg);
        bls_attrset (w, attr);
        bls_addch (w, line[i] == '\1' ? ' ' : (unsigned char) line[i]);
    }
    bls_attrset (w, BLS_A_NORMAL);
    bls_clrtoeol (w);
}

/* The text Ctrl-G, K, L, N, P and U keep at the bottom: a title line and
   what there is to say. The caller frees it. */
static char *
btop_below_text (const struct btop_ui *ui)
{
    static const struct { int key; const char *title, *file; } what[] = {
        { 0x07, "control groups", "cgroup" }, { 0x0b, "command line", "cmdline" },
        { 0x0e, "environment", "environ" }, { 0x10, "namespaces", NULL },
        { 0x15, "supplementary groups", "status" }, { 0, NULL, NULL }
    };
    char *text = NULL, buf[8192];
    size_t size = 0;
    FILE *fp = open_memstream (&text, &size);
    if (!fp) return NULL;
    if (ui->below == 0x0c) {
        fputs ("message log, last 10 messages:\n", fp);
        for (int i = 0; i < ui->nlog; i++)
            fprintf (fp, "%s%s", i ? "; " : "", ui->log[i] + (ui->log[i][0] == ' '));
        if (!ui->nlog) fputs ("n/a", fp);
        fclose (fp);
        return text;
    }
    const btop_proc *p = NULL;
    for (int i = 0; i < ui->n && !p; i++)
        if (ui->procs[i].pid == ui->below_pid) p = &ui->procs[i];
    for (int i = 0; p && what[i].key; i++) {
        if (what[i].key != ui->below) continue;
        fprintf (fp, "%s for pid %d, %s\n", what[i].title, p->pid, p->comm);
        long start = ftell (fp);
        if (!what[i].file) {
            static const char *const ns[] = { "cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts" };
            for (int k = 0; k < 8; k++)
                fprintf (fp, "%s%s: %lld", k ? ", " : "", ns[k], btop_ns_inode (p, ns[k]));
        } else {
            ssize_t n = btop_proc_read (p, what[i].file, buf, sizeof buf);
            if (ui->below == 0x15) {
                char ids[2048];
                int first = 1;
                btop_kv_text (buf, "Groups", ids, sizeof ids);
                for (char *sv = NULL, *t = strtok_r (ids, " ", &sv); t; t = strtok_r (NULL, " ", &sv)) {
                    struct group *gr = getgrgid ((gid_t) strtoul (t, NULL, 10));
                    fprintf (fp, "%s%s", first ? "" : ", ", gr ? gr->gr_name : t);
                    first = 0;
                }
            } else {
                while (n > 0 && (!buf[n - 1] || buf[n - 1] == '\n')) n--;
                if (ui->below == 0x07 && n > 0 && !strcmp (buf, "0::/\n")) n = 0;
                for (ssize_t k = 0; k < n; k++)
                    if (!buf[k]) putc (' ', fp);
                    else if (buf[k] == '\n') fputs (", ", fp);
                    else putc ((unsigned char) buf[k] < 32 || buf[k] == 127 ? '?' : buf[k], fp);
            }
        }
        if (ftell (fp) == start) fputs ("n/a", fp);
    }
    fclose (fp);
    if (!size) { free (text); return NULL; }
    return text;
}

/* Draw it in the last lines of the screen; how many it takes. */
static int
btop_draw_below (struct btop_ui *ui, bls_win *win, int width, int lines)
{
    char *text = ui->below ? btop_below_text (ui) : NULL, *body;
    if (!text) { ui->below = 0; return 0; }
    if (!(body = strchr (text, '\n'))) { free (text); return 0; }
    *body++ = '\0';
    int len = (int) strlen (body), rows = (len + width - 1) / width;
    if (rows > lines / 2) rows = lines / 2;
    int row = lines - rows - 1;
    if (row < 1) { free (text); return 0; }
    char *line = malloc ((size_t) width * 4 + 8);
    if (line) {
        btop_fit (line, (size_t) width * 4 + 8, text, width, 0);
        bls_attrset (win, BLS_A_REVERSE);
        bls_mvaddstr (win, row, 0, line);
        bls_attrset (win, BLS_A_NORMAL);
        for (int i = 0; i < rows; i++) {
            snprintf (line, (size_t) width + 1, "%s", body + (size_t) i * (size_t) width);
            bls_mvaddstr (win, row + 1 + i, 0, line);
        }
    }
    free (line);
    free (text);
    return rows + 1;
}

/* Draw the headings and the tasks of the window in btop_set from ROW on, in
   at most ROOM lines; how many it took. */
static int
btop_draw_tasks (struct btop_ui *ui, bls_win *win, int win_no, int row, int room, int width)
{
    btop_proc *view = win_no == ui->current ? ui->view : ui->other;
    memcpy (view, ui->procs, (size_t) ui->n * sizeof *view);
    int total = btop_arrange (view, ui->n), nview = 0;
    for (int i = 0; i < total; i++)
        if (btop_selected (&view[i]) && btop_filtered_in (&view[i], ui->sys.mem_total_kb, ui->ncpu))
            view[nview++] = view[i];
    if (btop_set.top >= nview) btop_set.top = nview - 1;
    if (btop_set.top < 0) btop_set.top = 0;

    /* With every window on the screen each line starts with one column more:
       the number of the window in front of its headings. */
    int id[BTOP_NFIELDS], w[BTOP_NFIELDS], n, at = btop_alt != 0;
    char cell[2048];
    if (btop_widen < 0)
        for (int f = 0; f < BTOP_NFIELDS; f++) {
            if (!btop_set.shown[f] || f == F_WCHAN || btop_field_width (f) == btop_width[f] + 24) continue;
            btop_widen = 1;     /* is it one of those X changes? */
            int wide = btop_field_width (f) != btop_width[f];
            btop_widen = -1;
            for (int i = 0; wide && i < nview; i++) {
                btop_value (&view[i], f, ui->sys.mem_total_kb, ui->ncpu, cell, sizeof cell);
                int more = (int) strlen (cell) - btop_width[f];
                if (more > btop_grown[f]) btop_grown[f] = more < 24 ? (unsigned char) more : 24;
            }
        }
    n = btop_layout (width - at, btop_set.skip, id, w);
    if (room > 0) {
        bls_setfg (win, btop_fg (2));
        bls_attrset (win, BLS_A_REVERSE);
        bls_move (win, row, 0);
        if (at) bls_addch (win, '1' + win_no);
        for (int i = 0; i < n; i++) {
            btop_heading (cell, sizeof cell, id[i], w[i]);
            if (i) bls_addch (win, ' ');
            bls_addstr (win, cell);
            at += w[i] + (i > 0);
        }
        for (; at < width; at++) bls_addch (win, ' ');
        bls_attrset (win, BLS_A_NORMAL);
        row++;
    }
    int rows = room > 1 ? room - 1 : 0;
    if (btop_set.max_tasks && btop_set.max_tasks < rows) rows = btop_set.max_tasks;
    unsigned mark = btop_set.mark_reverse ? BLS_A_REVERSE : btop_set.bold ? BLS_A_BOLD : BLS_A_NORMAL;
    int sort_id = btop_sort_id (btop_set.sort), r;
    for (r = 0; r < rows && btop_set.top + r < nview; r++) {
        btop_proc *p = &view[btop_set.top + r];
        unsigned base = btop_set.mark_running && p->state == 'R' ? mark : BLS_A_NORMAL;
        bls_setfg (win, btop_fg (3));
        bls_move (win, row + r, 0);
        bls_attrset (win, base);
        if (btop_alt) bls_addch (win, ' ');
        for (int i = 0; i < n; i++) {
            btop_cell (p, id[i], w[i], ui->sys.mem_total_kb, ui->ncpu, cell, sizeof cell);
            bls_attrset (win, base);
            if (i) bls_addch (win, ' ');
            if (btop_set.mark_column && id[i] == sort_id) bls_attrset (win, mark);
            bls_addstr (win, cell);
        }
        bls_attrset (win, BLS_A_NORMAL);
        bls_clrtoeol (win);
    }
    if (win_no == ui->current) {
        ui->nview = nview;
        ui->rows = rows;
    }
    return room > 0 ? r + 1 : 0;
}

static void
btop_draw (struct btop_ui *ui, bls_win *win)
{
    bls_refresh (win);   /* a pending resize changes the size first */
    bls_erase (win);
    int width = btop_ui_width (ui), lines = bls_lines (), row = 0;

    ui->current = btop_cur;
    char *text = NULL;
    size_t size = 0;
    FILE *fp = open_memstream (&text, &size);
    if (fp) {
        btop_summary (fp, &ui->sys, ui->procs, ui->n, &ui->c0, &ui->c1, width);
        fclose (fp);
    }
    int first = btop_set.load;
    for (char *s = text, *e; s && *s && row < lines - 1; s = e + 1, row++) {
        if (!(e = strchr (s, '\n'))) break;
        *e = '\0';
        btop_draw_summary_line (win, row, s, width, first, first && btop_alt ? (int) strcspn (s, " ") : 0);
        first = 0;
    }
    free (text);

    ui->msg_row = row;
    ui->nview = ui->rows = 0;
    if (row < lines) row++;
    int below = btop_draw_below (ui, win, width, lines), bottom = lines - below;
    if (bottom < row) bottom = row;
    if (!btop_alt) btop_draw_tasks (ui, win, btop_cur, row, bottom - row, width);
    else {
        /* The windows share the lines evenly; what one does not need goes
           to those after it. */
        int left = 0;
        for (int k = 0; k < BTOP_WINDOWS; k++)
            left += k == btop_cur ? btop_set.visible : btop_win[k].visible;
        for (int k = 0; k < BTOP_WINDOWS; k++) {
            btop_use_window (k);
            if (!btop_set.visible) continue;
            int room = (bottom - row + left - 1) / left;    /* the first ones get a line */
            if (bottom - row >= left) room = (bottom - row) / left;
            left--;
            row += btop_draw_tasks (ui, win, k, row, room, width);
        }
        btop_use_window (ui->current);
    }

    if (ui->msg_row < lines) {
        char cell[2048];
        int shown = 0;
        for (int i = 0; i < BTOP_NFIELDS; i++) shown += btop_set.shown[i];
        if (!ui->msg[0] && btop_set.coordinates)
            snprintf (ui->msg, sizeof ui->msg, "  scroll coordinates: y = %d/%d (tasks), x = %d/%d (fields)",
                      ui->nview ? btop_set.top + 1 : 0, ui->nview, btop_set.skip + 1, shown);
        else if (ui->msg[0]) {
            if (ui->nlog == 10) memmove (ui->log, ui->log + 1, sizeof ui->log - sizeof ui->log[0]);
            else ui->nlog++;
            memcpy (ui->log[ui->nlog - 1], ui->msg, sizeof ui->msg);
        }
        btop_fit (cell, sizeof cell, ui->msg, width, 0);
        bls_setfg (win, btop_fg (1));
        if (ui->msg[0] && btop_set.bold) bls_attrset (win, BLS_A_BOLD);
        bls_move (win, ui->msg_row, 0);
        bls_clrtoeol (win);
        if (ui->msg[0]) bls_mvaddstr (win, ui->msg_row, 0, cell);
        bls_attrset (win, BLS_A_NORMAL);
    }
    bls_setfg (win, BLS_DEFAULT);
    bls_move (win, ui->msg_row < lines ? ui->msg_row : lines - 1, 0);
    bls_refresh (win);
    ui->msg[0] = '\0';
}

static int
btop_ask (struct btop_ui *ui, const char *prompt, char *buf, int n)
{
    int lines = bls_lines ();
    return bls_getnstr (bls_stdscr (), ui->msg_row < lines ? ui->msg_row : lines - 1, 0, prompt, buf, n);
}

static const char *const btop_help[] = {
    "  space,Enter   refresh now                 q       quit",
    "  l  t  m       load line; task and CPU; memory (figures, bars, blocks, off)",
    "  1  4  !       a line for each CPU; two on a line; 2, 4, 8 .. together",
    "  E  e          memory unit of the summary; of the tasks",
    "  c             command name or line        I       %CPU of one CPU or of all",
    "  i             hide idle tasks             H       threads",
    "  S  Ctrl-E     add finished children's time; the unit of the time",
    "  M N P T       sort by memory, PID, CPU, time",
    "  <  >  R       sort by the column to the left; to the right; turn around",
    "  f  X          choose, order and sort fields; make columns of names wider",
    "  V  v  F       tree; hide or show the first task's children; only those",
    "  u  U          one user's tasks: effective; any of the user IDs (! for not)",
    "  o  O          show tasks where FIELD=TEXT, <, >; O minds upper and lower case",
    "  =  Ctrl-O     show every task again; list the o and O conditions",
    "  L  &          find text; find it again    n  #    limit the number of tasks",
    "  d  s          change the delay            0       blank zero values",
    "  k  r  Ctrl-R  signal a task; renice it; renice its autogroup",
    "  Ctrl-G K N U  the first task's control groups; command line; environment; groups",
    "  Ctrl-P Ctrl-L its namespaces; the last messages    Y       look into a task",
    "  x  y  b       mark the sort column; running tasks; with bold or reverse",
    "  z  Z  B       colors; choose them; bold   j  J    align text; numbers",
    "  arrows, PgUp, PgDn, Home, End  scroll     C       show the position",
    "  W             save these settings",
    NULL
};

static const char *const btop_help_windows[] = {
    "  There are four windows. Each has its own fields, sorting, colors and limits,",
    "  and one of them is the current one: the summary and the keys belong to it.",
    "",
    "  A             show all four windows, or only the current one",
    "  g             choose the current window by its number, 1 to 4",
    "",
    "  With all of them on the screen:",
    "  a  w          the next window; the one before",
    "  G             give the current window another name",
    "  -  _          hide or show the current window; do so with each of them",
    "  =  +          show every task again in the current window; in all of them",
    "",
    "  The lines of the screen are divided evenly; n and i leave more for others.",
    NULL
};

/* h: the keys, until q, Esc or Enter; h again for the windows. */
static void
btop_show_help (void)
{
    bls_win *w = bls_stdscr ();
    int windows = 0;
    bls_timeout (-1);
    for (;;) {
        int row = 0, lines = bls_lines ();
        char head[160];
        bls_refresh (w);
        bls_erase (w);
        bls_attrset (w, BLS_A_BOLD);
        bls_mvaddstr (w, row++, 0, windows ? "Help for Windows" : "Help for Interactive Commands");
        bls_attrset (w, BLS_A_NORMAL);
        if (windows) snprintf (head, sizeof head, "Current window %d:%s", btop_cur + 1, btop_set.name);
        else
            snprintf (head, sizeof head, "Window %d:%s: cumulative time %s. Delay %.1f secs; secure mode %s.",
                      btop_cur + 1, btop_set.name, btop_set.cumulative ? "On" : "Off",
                      btop_delay_ms / 1000.0, btop_secure ? "On" : "Off");
        bls_mvaddstr (w, row++, 0, head);
        const char *const *text = windows ? btop_help_windows : btop_help;
        row += windows;
        for (int i = 0; text[i] && row < lines - 1; i++) bls_mvaddstr (w, row++, 0, text[i]);
        bls_mvaddstr (w, lines - 1, 0, windows ? "Type 'q' or <Esc> to continue"
                      : "Press 'h' or '?' for help with windows, 'q' or <Esc> to continue");
        bls_refresh (w);
        int k = bls_getch ();
        if (k == 'h' || k == '?') windows = 1;
        if (k == 'q' || k == BL_KEY_ESC || k == BLS_KEY_NONE || k == 0x03 || k == '\r' || k == '\n'
            || k == BL_KEY_RET)
            return;
    }
}

/* Z: the colors of the current window's parts. */
static void
btop_show_colors (void)
{
    static const char keys[] = "SMHT";
    static const char *const part[] = { "Summary", "Messages and questions", "Headings", "Tasks" };
    static const char *const name[] = { "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white" };
    bls_win *w = bls_stdscr ();
    int at = 3, color = btop_set.color, bold = btop_set.bold, reverse = btop_set.mark_reverse, fg[4];
    memcpy (fg, btop_set.fg, sizeof fg);
    btop_set.color = 1;
    bls_timeout (-1);
    for (;;) {
        char line[160];
        bls_refresh (w);
        bls_erase (w);
        snprintf (line, sizeof line, "Colors of window %d:%s", btop_cur + 1, btop_set.name);
        bls_attrset (w, BLS_A_BOLD);
        bls_mvaddstr (w, 0, 0, line);
        for (int i = 0; i < 4; i++) {
            bls_setfg (w, BLS_DEFAULT);
            bls_attrset (w, i == at ? BLS_A_BOLD : BLS_A_NORMAL);
            snprintf (line, sizeof line, "%s %c  %-24s", i == at ? "->" : "  ", keys[i], part[i]);
            bls_mvaddstr (w, 2 + i, 2, line);
            bls_setfg (w, btop_fg (i));
            bls_attrset (w, i == 2 ? BLS_A_REVERSE : i == 1 && btop_set.bold ? BLS_A_BOLD : BLS_A_NORMAL);
            snprintf (line, sizeof line, " color %d %s", btop_set.fg[i], btop_set.fg[i] < 8 ? name[btop_set.fg[i]] : "");
            bls_addstr (w, line);
        }
        bls_setfg (w, BLS_DEFAULT);
        bls_attrset (w, BLS_A_NORMAL);
        bls_mvaddstr (w, 7, 2, "S, M, H or T chooses a part. A number gives it a color:");
        bls_mvaddstr (w, 8, 2, "0 black, 1 red, 2 green, 3 yellow, 4 blue, 5 magenta, 6 cyan, 7 white,");
        bls_mvaddstr (w, 9, 2, "and Up and Down go through all 256.");
        snprintf (line, sizeof line, "z: colors %s    B: bold %s    b: marks in %s", btop_set.color ? "On" : "Off",
                  btop_set.bold ? "On" : "Off", btop_set.mark_reverse ? "reverse" : "bold");
        bls_mvaddstr (w, 11, 2, line);
        bls_mvaddstr (w, 13, 2, "Enter keeps the colors, a and w keep them and go to another window,");
        bls_mvaddstr (w, 14, 2, "q or Esc leaves the window as it was.");
        bls_refresh (w);
        int k = bls_getch ();
        const char *hit = k > 0 && k < 128 ? strchr (keys, k) : NULL;
        if (hit) at = (int) (hit - keys);
        else if (k >= '0' && k <= '7') btop_set.fg[at] = k - '0';
        else if (k == BL_KEY_UP) btop_set.fg[at] = (btop_set.fg[at] + 1) & 255;
        else if (k == BL_KEY_DOWN) btop_set.fg[at] = (btop_set.fg[at] - 1) & 255;
        else if (k == 'z') btop_set.color = !btop_set.color;
        else if (k == 'B') btop_set.bold = !btop_set.bold;
        else if (k == 'b') btop_set.mark_reverse = !btop_set.mark_reverse;
        else if (k == 'a' || k == 'w') {
            btop_use_window ((btop_cur + (k == 'a' ? 1 : BTOP_WINDOWS - 1)) % BTOP_WINDOWS);
            color = btop_set.color;
            bold = btop_set.bold;
            reverse = btop_set.mark_reverse;
            memcpy (fg, btop_set.fg, sizeof fg);
            btop_set.color = 1;
        } else if (k == '\r' || k == '\n' || k == BL_KEY_RET) return;
        else if (k == 'q' || k == BL_KEY_ESC || k == BLS_KEY_NONE || k == 0x03) {
            btop_set.color = color;
            btop_set.bold = bold;
            btop_set.mark_reverse = reverse;
            memcpy (btop_set.fg, fg, sizeof fg);
            return;
        }
    }
}

/* f: which fields are shown, in what order, and the one to sort by. */
static void
btop_show_fields (void)
{
    bls_win *w = bls_stdscr ();
    int at = 0, held = 0;
    bls_timeout (-1);
    for (int i = 0; i < BTOP_NFIELDS; i++)
        if (btop_set.order[i] == btop_sort_id (btop_set.sort)) at = i;
    for (;;) {
        int lines = bls_lines (), per = lines - 4 > 1 ? lines - 4 : 1;
        char cell[32], head[160];
        bls_refresh (w);
        bls_erase (w);
        snprintf (head, sizeof head, "Fields Management for window %d:%s, sorted by %s",
                  btop_cur + 1, btop_set.name, btop_fields[btop_sort_id (btop_set.sort)].field);
        bls_mvaddstr (w, 0, 0, head);
        bls_mvaddstr (w, 1, 0, "  d or Space shows or hides a field, s sorts by it. Right picks it up, Up and");
        bls_mvaddstr (w, 2, 0, "  Down then move it, Left or Enter drops it. a, w: other windows. q or Esc ends.");
        int page = at / (per * 6) * per * 6;
        for (int i = page; i < BTOP_NFIELDS && i < page + per * 6; i++) {
            int id = btop_set.order[i];
            snprintf (cell, sizeof cell, "%c %-8s", btop_set.shown[id] ? '*' : ' ', btop_fields[id].field);
            bls_attrset (w, i == at ? BLS_A_REVERSE | (held ? BLS_A_BOLD : 0)
                            : btop_set.shown[id] ? BLS_A_BOLD : BLS_A_NORMAL);
            bls_mvaddstr (w, 4 + (i - page) % per, (i - page) / per * 13, cell);
        }
        bls_attrset (w, BLS_A_NORMAL);
        bls_refresh (w);
        int k = bls_getch (), to = at;
        switch (k) {
        case 'q': case BL_KEY_ESC: case BLS_KEY_NONE: case 0x03: return;
        case 'a': case 'w':
            btop_use_window ((btop_cur + (k == 'a' ? 1 : BTOP_WINDOWS - 1)) % BTOP_WINDOWS);
            held = 0;
            break;
        case BL_KEY_UP: case 'k': to = at - 1; break;
        case BL_KEY_DOWN: case 'j': to = at + 1; break;
        case BL_KEY_PGUP: to = at - per; break;
        case BL_KEY_PGDN: to = at + per; break;
        case BL_KEY_HOME: to = 0; break;
        case BL_KEY_END: to = BTOP_NFIELDS - 1; break;
        case BL_KEY_RIGHT: case 'l': held = 1; break;
        case BL_KEY_LEFT: case 'h': case '\r': case '\n': case BL_KEY_RET: held = 0; break;
        case 'd': case ' ': btop_set.shown[btop_set.order[at]] ^= 1; break;
        case 's':
            btop_set.sort_field = btop_set.order[at];
            btop_set.sort = btop_fields[btop_set.sort_field].sort;
            break;
        }
        if (to < 0) to = 0;
        if (to > BTOP_NFIELDS - 1) to = BTOP_NFIELDS - 1;
        for (; held && at != to; at += to > at ? 1 : -1) {
            int other = at + (to > at ? 1 : -1), t = btop_set.order[at];
            btop_set.order[at] = btop_set.order[other];
            btop_set.order[other] = t;
        }
        at = to;
    }
}

/* o and O: read and add one condition. */
static void
btop_add_filter (struct btop_ui *ui, int nocase)
{
    char buf[128], prompt[96];
    if (btop_set.nfilters == BTOP_MAX_FILTERS) { snprintf (ui->msg, sizeof ui->msg, " Too many filters"); return; }
    snprintf (prompt, sizeof prompt, "add filter #%d (%s case) as: [!]FLD?VAL ", btop_set.nfilters + 1,
              nocase ? "ignoring" : "respecting");
    if (btop_ask (ui, prompt, buf, sizeof buf) > 0)
        btop_new_filter (buf, nocase, ui->msg, sizeof ui->msg);
}

static void
btop_list_filters (struct btop_ui *ui)
{
    char text[200], buf[8];
    size_t k = (size_t) snprintf (text, sizeof text, "<Enter> to resume, filters:%s", btop_set.nfilters ? "" : " none");
    for (int i = 0; i < btop_set.nfilters && k < sizeof text; i++) {
        const btop_filter *f = &btop_set.filter[i];
        k += (size_t) snprintf (text + k, sizeof text - k, " '%s%s%c%s'", f->negate ? "!" : "",
                                btop_fields[f->field].field, f->op, f->text);
    }
    btop_ask (ui, text, buf, sizeof buf);
}

/* L and &: bring the next row holding the text to the top. */
static void
btop_locate (struct btop_ui *ui, int again)
{
    if (!again && btop_ask (ui, "Locate string ", ui->find, sizeof ui->find) < 0) return;
    if (!ui->find[0]) {
        if (again) snprintf (ui->msg, sizeof ui->msg, " Locate next inactive, use \"L\"");
        return;
    }
    for (int i = again ? btop_set.top + 1 : btop_set.top; i < ui->nview; i++) {
        char *line = NULL;
        size_t size = 0;
        FILE *fp = open_memstream (&line, &size);
        if (!fp) return;
        btop_put_line (fp, &ui->view[i], ui->sys.mem_total_kb, ui->ncpu, btop_ui_width (ui));
        fclose (fp);
        int hit = strstr (line, ui->find) != NULL;
        free (line);
        if (hit) { btop_set.top = i; return; }
    }
    snprintf (ui->msg, sizeof ui->msg, " %s\"%s\" not found", again ? "another " : "", ui->find);
}

/* The task at the top of the window, or 0. */
static int
btop_first_pid (const struct btop_ui *ui)
{
    return ui->nview ? ui->view[btop_set.top].pid : 0;
}

/* Ask for a process to ACT on; 0 when there is none. */
static int
btop_ask_pid (struct btop_ui *ui, const char *act)
{
    char prompt[96], buf[32];
    int pid = btop_first_pid (ui);
    snprintf (prompt, sizeof prompt, "%s [default pid = %d] ", act, pid);
    int got = btop_ask (ui, prompt, buf, sizeof buf);
    if (got < 0) return 0;
    if (got > 0 && btop_parse_int (buf, 1, INT_MAX, &pid) < 0) {
        snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        return 0;
    }
    return pid;
}

/* Ctrl-R: the nice value of the group of sessions a task belongs to. */
static void
btop_renice_autogroup (struct btop_ui *ui)
{
    char prompt[96], buf[64];
    int v, pid;
    if (btop_secure) { snprintf (ui->msg, sizeof ui->msg, " Unavailable in secure mode"); return; }
    if (!(pid = btop_ask_pid (ui, "PID to renice"))) return;
    snprintf (prompt, sizeof prompt, "set pid %d AGNI value to ", pid);
    if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) return;
    if (btop_parse_int (buf, INT_MIN + 1, INT_MAX, &v) < 0) {
        snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        return;
    }
    if (v < -20 || v > 19) {
        snprintf (ui->msg, sizeof ui->msg, " valid AGNI range is -20 to +19");
        return;
    }
    snprintf (buf, sizeof buf, "/proc/%d/autogroup", pid);
    int fd = open (buf, O_WRONLY | O_CLOEXEC), n = snprintf (prompt, sizeof prompt, "%d", v);
    if (fd < 0 || write (fd, prompt, (size_t) n) < 0)
        snprintf (ui->msg, sizeof ui->msg, " failed autogroup %s, %s", fd < 0 ? "open" : "write", strerror (errno));
    if (fd >= 0) close (fd);
}

/* One entry of the toprc for Y: "file" or "pipe", a name and a path or a
   command in which %d is the PID. Returns the next one. */
static const char *
btop_inspect_entry (const char *at, int *pipe, char *name, size_t nsize, char *fmt, size_t fsize)
{
    while (*at) {
        size_t len = strcspn (at, "\n"), k = strcspn (at, "\t");
        const char *next = at + len + (at[len] == '\n');
        if (k < len && (!strncmp (at, "file\t", 5) || !strncmp (at, "pipe\t", 5))) {
            const char *n = at + 5, *f = memchr (n, '\t', len - 5);
            if (f) {
                *pipe = *at == 'p';
                snprintf (name, nsize, "%.*s", (int) (f - n), n);
                snprintf (fmt, fsize, "%.*s", (int) (at + len - f - 1), f + 1);
                return next;
            }
        }
        at = next;
    }
    return NULL;
}

/* What an entry has to say about PID, at most a megabyte. */
static char *
btop_inspect_read (int from_pipe, const char *fmt, int pid, size_t *size)
{
    char cmd[2048], buf[4096], *text = NULL;
    const char *d = strstr (fmt, "%d");
    if (d) snprintf (cmd, sizeof cmd, "%.*s%d%s", (int) (d - fmt), fmt, pid, d + 2);
    else snprintf (cmd, sizeof cmd, "%s", fmt);
    FILE *out = open_memstream (&text, size);
    if (!out) return NULL;
    FILE *in = from_pipe ? popen (cmd, "r") : fopen (cmd, "re");
    if (!in) fprintf (out, "%s: %s\n", cmd, strerror (errno));
    else {
        size_t n, total = 0;
        while (total < 1 << 20 && (n = fread (buf, 1, sizeof buf, in)) > 0) {
            fwrite (buf, 1, n, out);
            total += n;
        }
        if (from_pipe) pclose (in); else fclose (in);
    }
    fclose (out);
    return text;
}

static void
btop_inspect_show (const char *title, const char *text, size_t size)
{
    bls_win *w = bls_stdscr ();
    int top = 0, total = 0;
    for (size_t i = 0; i < size; i++) total += text[i] == '\n';
    total += size && text[size - 1] != '\n';
    for (;;) {
        bls_refresh (w);
        bls_erase (w);
        int lines = bls_lines (), width = bls_cols (), page = lines - 2 > 0 ? lines - 2 : 1, n = 0;
        if (top > total - page) top = total - page;
        if (top < 0) top = 0;
        bls_attrset (w, BLS_A_REVERSE);
        bls_mvaddstr (w, 0, 0, title);
        bls_attrset (w, BLS_A_NORMAL);
        for (size_t i = 0; i < size && n < top + page; n++) {
            size_t len = 0;
            while (i + len < size && text[i + len] != '\n') len++;
            if (n >= top) {
                bls_move (w, 1 + n - top, 0);
                for (size_t k = 0; k < len && k < (size_t) width; k++) {
                    unsigned char c = (unsigned char) text[i + k];
                    bls_addch (w, c == 0 || c == '\t' ? ' ' : c < 32 || c > 126 ? '?' : c);
                }
            }
            i += len + 1;
        }
        char foot[96];
        snprintf (foot, sizeof foot, "lines %d-%d of %d, q or Esc returns", total ? top + 1 : 0, n, total);
        bls_mvaddstr (w, lines - 1, 0, foot);
        bls_refresh (w);
        switch (bls_getch ()) {
        case 'q': case BL_KEY_ESC: case BLS_KEY_NONE: case 0x03: case '\r': case '\n': case BL_KEY_RET: return;
        case BL_KEY_UP: case 'k': top--; break;
        case BL_KEY_DOWN: case 'j': top++; break;
        case BL_KEY_PGUP: top -= page; break;
        case BL_KEY_PGDN: case ' ': top += page; break;
        case BL_KEY_HOME: case 'g': top = 0; break;
        case BL_KEY_END: case 'G': top = total; break;
        }
    }
}

/* Y: look into a task with the entries of the toprc. */
static void
btop_inspect_task (struct btop_ui *ui)
{
    char name[64], fmt[1024], title[160], buf[8];
    int pid, at = 0, pipe;
    if (!btop_inspect || !btop_inspect_entry (btop_inspect, &pipe, name, sizeof name, fmt, sizeof fmt)) {
        if (btop_ask (ui, "to enable 'Y' press <Enter> then type 'W' and restart top", buf, sizeof buf) == 0) {
            free (btop_inspect);
            btop_inspect = strdup ("pipe\tOpen Files\tls -l /proc/%d/fd 2>&1\nfile\tStatus\t/proc/%d/status\n");
        }
        return;
    }
    if (!(pid = btop_ask_pid (ui, "inspect at PID"))) return;
    bls_win *w = bls_stdscr ();
    bls_timeout (-1);
    for (;;) {
        bls_refresh (w);
        bls_erase (w);
        snprintf (title, sizeof title, "Look into process %d", pid);
        bls_attrset (w, BLS_A_BOLD);
        bls_mvaddstr (w, 0, 0, title);
        int n = 0, row = 2, hit_pipe = 0, lines = bls_lines ();
        char hit[1024] = "", hit_name[64] = "";
        for (const char *e = btop_inspect; (e = btop_inspect_entry (e, &pipe, name, sizeof name, fmt, sizeof fmt)); n++) {
            bls_attrset (w, n == at ? BLS_A_REVERSE : BLS_A_NORMAL);
            if (row < lines - 1) bls_mvaddstr (w, row++, 2, name);
            if (n == at) {
                hit_pipe = pipe;
                memcpy (hit, fmt, sizeof hit);
                memcpy (hit_name, name, sizeof hit_name);
            }
        }
        bls_attrset (w, BLS_A_NORMAL);
        bls_mvaddstr (w, lines - 1, 0, "Up and Down choose, Enter shows it, q or Esc ends");
        bls_refresh (w);
        switch (bls_getch ()) {
        case 'q': case BL_KEY_ESC: case BLS_KEY_NONE: case 0x03: return;
        case BL_KEY_UP: case BL_KEY_LEFT: at = (at + n - 1) % n; break;
        case BL_KEY_DOWN: case BL_KEY_RIGHT: at = (at + 1) % n; break;
        case '\r': case '\n': case BL_KEY_RET: {
            size_t size = 0;
            if (hit_pipe && btop_secure) return;
            char *text = btop_inspect_read (hit_pipe, hit, pid, &size);
            snprintf (title, sizeof title, "%s, process %d", hit_name, pid);
            if (text) btop_inspect_show (title, text, size);
            free (text);
            break;
        }
        }
    }
}

static void
btop_signal_or_renice (struct btop_ui *ui, int renice)
{
    char prompt[96], buf[32];
    int pid, v, got;
    if (btop_secure) { snprintf (ui->msg, sizeof ui->msg, " Unavailable in secure mode"); return; }
    if (!(pid = btop_ask_pid (ui, renice ? "PID to renice" : "PID to signal/kill"))) return;
    if (renice) {
        snprintf (prompt, sizeof prompt, "Renice PID %d to value ", pid);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) return;
        if (btop_parse_int (buf, INT_MIN + 1, INT_MAX, &v) < 0) snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        else if (setpriority (PRIO_PROCESS, (id_t) pid, v) < 0)
            snprintf (ui->msg, sizeof ui->msg, " Failed renice of PID %d to %d: %s", pid, v, strerror (errno));
        return;
    }
    snprintf (prompt, sizeof prompt, "Send pid %d signal [%d/sigterm] ", pid, SIGTERM);
    if ((got = btop_ask (ui, prompt, buf, sizeof buf)) < 0) return;
    v = got ? decode_signal (buf, DSIG_SIGPREFIX | DSIG_NOCASE) : SIGTERM;
    if (v < 0 || v >= NSIG) snprintf (ui->msg, sizeof ui->msg, " Invalid signal");
    else if (kill (pid, v) < 0)
        snprintf (ui->msg, sizeof ui->msg, " Failed signal pid '%d' with '%d': %s", pid, v, strerror (errno));
}

/* < and >: the shown column beside the one sorted by. */
static void
btop_move_sort (struct btop_ui *ui, int step)
{
    int at = 0;
    while (at < BTOP_NFIELDS && btop_set.order[at] != btop_sort_id (btop_set.sort)) at++;
    for (at += step; at >= 0 && at < BTOP_NFIELDS; at += step)
        if (btop_set.shown[btop_set.order[at]]) {
            btop_set.sort_field = btop_set.order[at];
            btop_set.sort = btop_fields[btop_set.sort_field].sort;
            return;
        }
}

/* t and m: figures, bars, blocks, off. */
static void
btop_next_view (int *shown, int *graph)
{
    if (!*shown) { *shown = 1; *graph = 0; }
    else if (*graph == 2) { *shown = 0; *graph = 0; }
    else ++*graph;
}

/* = and +: no limit hides a task of the window, nor the window itself. */
static void
btop_show_all_tasks (struct btop_ui *ui)
{
    btop_set.nfilters = btop_set.user_on = btop_set.max_tasks = btop_set.hide_idle = btop_set.top = 0;
    btop_set.focus = btop_set.nfolded = 0;
    btop_set.visible = 1;
    ui->npids = 0;
}

/* One key. 0: quit; 1: draw again; 2: take a new sample first. */
static int
btop_key (struct btop_ui *ui, int k)
{
    int page = ui->rows > 1 ? ui->rows - 1 : 1, v, ms;
    char buf[96], prompt[96];
    const char *unknown = " Unknown command - try 'h' for help";
    if (!btop_alt && k > 0 && k < 128 && strchr ("awG-_+", k)) {
        snprintf (ui->msg, sizeof ui->msg, " Command disabled, 'A' mode required");
        return 1;
    }
    switch (k) {
    case 'q': case 0x03: return 0;
    case ' ': case '\r': case '\n': case BL_KEY_RET: return 2;
    case 'h': case '?': btop_show_help (); return 2;
    case 'f': btop_show_fields (); return 2;
    case 'l': btop_set.load = !btop_set.load; break;
    case 't': btop_next_view (&btop_set.tasks, &btop_set.cpu_graph); break;
    case 'm': btop_next_view (&btop_set.mem, &btop_set.mem_graph); break;
    case '1':
        btop_set.percpu = !btop_set.percpu;
        btop_set.abreast = btop_set.combine = 0;
        break;
    case '2': case '3': snprintf (ui->msg, sizeof ui->msg, " sorry, NUMA extensions unavailable"); break;
    case '4':
        btop_set.abreast = !btop_set.percpu || !btop_set.abreast;
        btop_set.percpu = 1;
        break;
    case '5': case '!':
        if (!btop_set.percpu) snprintf (ui->msg, sizeof ui->msg, " wrong mode, command inactive");
        if (!btop_set.percpu || k == '5') break;
        if (1 << ++btop_set.combine >= ui->c1.npc) btop_set.combine = 0;
        break;
    case 'A': btop_alt = !btop_alt; break;
    case 'a': btop_use_window ((btop_cur + 1) % BTOP_WINDOWS); break;
    case 'w': btop_use_window ((btop_cur + BTOP_WINDOWS - 1) % BTOP_WINDOWS); break;
    case 'g':
        if (btop_ask (ui, "Choose field group (1 - 4) ", buf, sizeof buf) <= 0) break;
        if (*buf >= '1' && *buf < '1' + BTOP_WINDOWS) btop_use_window (*buf - '1');
        break;
    case 'G':
        snprintf (prompt, sizeof prompt, "Rename window '%s' to (1-3 chars) ", btop_set.name);
        if (btop_ask (ui, prompt, buf, sizeof buf) > 0) {
            for (char *c = buf; *c; c++) if (*c == ' ' || *c == '\t') *c = '_';
            buf[3] = '\0';
            memcpy (btop_set.name, buf, sizeof btop_set.name);
        }
        break;
    case '-': btop_set.visible = !btop_set.visible; break;
    case '_': case '+': {
        int current = btop_cur;
        for (v = 0; v < BTOP_WINDOWS; v++) {
            btop_use_window (v);
            if (k == '_') btop_set.visible = !btop_set.visible;
            else btop_show_all_tasks (ui);
        }
        btop_use_window (current);
        return 2;
    }
    case 'X':
        snprintf (prompt, sizeof prompt, "width incr is %d, change to (0 default, -1 auto) ", btop_widen);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) break;
        if (btop_parse_int (buf, INT_MIN + 1, INT_MAX, &v) < 0) snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        else btop_widen = v < -1 ? -1 : v > 200 ? 200 : v;
        memset (btop_grown, 0, sizeof btop_grown);
        break;
    case 'Z': btop_show_colors (); return 2;
    case 'Y': btop_inspect_task (ui); break;
    case 'F': btop_set.focus = btop_set.forest && !btop_set.focus ? btop_first_pid (ui) : 0; break;
    case 'v': {
        int pid = btop_first_pid (ui);
        if (!btop_set.forest || !pid) break;
        for (v = 0; v < btop_set.nfolded && btop_set.folded[v] != pid; v++) ;
        if (v < btop_set.nfolded) btop_set.folded[v] = btop_set.folded[--btop_set.nfolded];
        else if (v < (int) (sizeof btop_set.folded / sizeof *btop_set.folded)) btop_set.folded[btop_set.nfolded++] = pid;
        break;
    }
    case 0x05: btop_time_scale = (btop_time_scale + 1) % 7; break;
    case 0x07: case 0x0b: case 0x0c: case 0x0e: case 0x10: case 0x15:
        ui->below = ui->below == k ? 0 : k;
        ui->below_pid = btop_first_pid (ui);
        break;
    case 0x12: btop_renice_autogroup (ui); return 2;
    case 'c': btop_set.cmdline = !btop_set.cmdline; break;
    case 'i': btop_set.hide_idle = !btop_set.hide_idle; break;
    case 'V': btop_set.forest = !btop_set.forest; break;
    case 'R': btop_set.reverse = !btop_set.reverse; break;
    case 'x': btop_set.mark_column = !btop_set.mark_column; break;
    case 'y': btop_set.mark_running = !btop_set.mark_running; break;
    case 'b': btop_set.mark_reverse = !btop_set.mark_reverse; break;
    case 'z': btop_set.color = !btop_set.color; break;
    case 'B': btop_set.bold = !btop_set.bold; break;
    case 'j': btop_set.text_right = !btop_set.text_right; break;
    case 'J': btop_set.number_left = !btop_set.number_left; break;
    case 'C': btop_set.coordinates = !btop_set.coordinates; break;
    case '0': btop_blank_zeros = !btop_blank_zeros; break;
    case 'E': btop_mem_unit = (btop_mem_unit + 1) % 6; break;
    case 'e': btop_task_unit = ((btop_task_unit > 0 ? btop_task_unit : 0) + 1) % 5; break;
    case 'H':
        btop_threads = !btop_threads;
        if (!btop_set.tasks) snprintf (ui->msg, sizeof ui->msg, " Show threads %s", btop_threads ? "On" : "Off");
        return 2;
    case 'I':
        btop_irix = !btop_irix;
        snprintf (ui->msg, sizeof ui->msg, " Irix mode %s", btop_irix ? "On" : "Off");
        break;
    case 'S':
        btop_set.cumulative = !btop_set.cumulative;
        snprintf (ui->msg, sizeof ui->msg, " Cumulative time %s", btop_set.cumulative ? "On" : "Off");
        break;
    case 'M': btop_set.sort = BTOP_SORT_MEM; break;
    case 'N': btop_set.sort = BTOP_SORT_PID; break;
    case 'P': btop_set.sort = BTOP_SORT_CPU; break;
    case 'T': btop_set.sort = BTOP_SORT_TIME; break;
    case '<': btop_move_sort (ui, -1); break;
    case '>': btop_move_sort (ui, 1); break;
    case 'W': btop_rc_save (ui->msg, sizeof ui->msg); break;
    case 'o': btop_add_filter (ui, 1); break;
    case 'O': btop_add_filter (ui, 0); break;
    case 0x0f: btop_list_filters (ui); break;
    case '=': btop_show_all_tasks (ui); return 2;
    case 'L': btop_locate (ui, 0); break;
    case '&': btop_locate (ui, 1); break;
    case 'k': btop_signal_or_renice (ui, 0); return 2;
    case 'r': btop_signal_or_renice (ui, 1); return 2;
    case 'u': case 'U':
        if (btop_ask (ui, "Which user (blank for all) ", buf, sizeof buf) < 0) break;
        if (btop_set_user (buf, k == 'U') < 0) snprintf (ui->msg, sizeof ui->msg, " Invalid user");
        else ui->npids = 0;   /* as with -p, only one of the two */
        return 2;
    case 'n': case '#':
        snprintf (prompt, sizeof prompt, "Maximum tasks = %d, change to (0 is unlimited) ", btop_set.max_tasks);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) break;
        if (btop_parse_int (buf, INT_MIN + 1, INT_MAX, &v) < 0) snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        else if (v < 0) snprintf (ui->msg, sizeof ui->msg, " Invalid maximum");
        else btop_set.max_tasks = v;
        break;
    case 'd': case 's':
        if (btop_secure) { snprintf (ui->msg, sizeof ui->msg, " Unavailable in secure mode"); break; }
        snprintf (prompt, sizeof prompt, "Change delay from %.1f to ", btop_delay_ms / 1000.0);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) break;
        v = btop_parse_delay (buf, &ms);
        if (v == 0) btop_delay_ms = ms;
        else snprintf (ui->msg, sizeof ui->msg, " Unacceptable floating point");
        break;
    case BL_KEY_UP: btop_set.top--; break;
    case BL_KEY_DOWN: btop_set.top++; break;
    case BL_KEY_PGUP: btop_set.top -= page; break;
    case BL_KEY_PGDN: btop_set.top += page; break;
    case BL_KEY_HOME: btop_set.top = btop_set.skip = 0; break;
    case BL_KEY_END: btop_set.top = ui->nview - ui->rows; btop_set.skip = 0; break;
    case BL_KEY_LEFT: if (btop_set.skip) btop_set.skip--; break;
    case BL_KEY_RIGHT: {
        int shown = 0;
        for (int i = 0; i < BTOP_NFIELDS; i++) shown += btop_set.shown[i];
        if (btop_set.skip + 1 < shown) btop_set.skip++;
        break;
    }
    case BL_KEY_ESC: break;
    default: snprintf (ui->msg, sizeof ui->msg, "%s", unknown); break;
    }
    return 1;
}

static int
btop_run_interactive (int max_iters, int row_cap, int width,
                      const int *pids, int npids)
{
    struct btop_ui *ui = calloc (1, sizeof *ui);
    int rc = EXECUTION_FAILURE;
    if (ui) {
        ui->procs = calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
        ui->view = calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
        ui->other = calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
    }
    if (!ui || !ui->procs || !ui->view || !ui->other) { builtin_error ("out of memory"); goto out; }
    ui->pids = pids;
    ui->npids = npids;
    ui->width = width;
    if (row_cap) btop_set.max_tasks = row_cap;

    struct sigaction old_winch, old_term, old_hup;
    sigaction (SIGWINCH, NULL, &old_winch);
    sigaction (SIGTERM, NULL, &old_term);
    sigaction (SIGHUP, NULL, &old_hup);
    /* Like procps top, leave the last screen in view when top ends. */
    bls_use_alt_screen (0);
    bls_stop_key (1);
    int failed = bls_init ();
    bls_use_alt_screen (1);
    if (failed) { builtin_error ("failed tty get"); goto out; }

    /* A short first interval, so the first screen has CPU figures. */
    if (btop_ui_sample (ui) < 0) goto end;
    struct timespec first = { 0, 200 * 1000000L };
    nanosleep (&first, NULL);
    if (btop_ui_sample (ui) < 0) goto end;
    long long due = bos_now_ms () + btop_delay_ms;
    rc = EXECUTION_SUCCESS;
    for (int iter = 1;; iter++) {
        btop_draw (ui, bls_stdscr ());
        if (max_iters > 0 && iter >= max_iters) break;
        long long left = due - bos_now_ms ();
        bls_timeout (left < 0 ? 0 : left > INT_MAX ? INT_MAX : (int) left);
        int k = bls_getch (), what = 1;
        if (k == BLS_KEY_NONE) break;       /* end of input */
        if (k == BLS_ERR) {
            /* The delay ran out, or the terminal was resized. */
            if (bos_now_ms () >= due) what = 2;
        } else {
            int delay = btop_delay_ms;
            what = btop_key (ui, k);
            if (btop_delay_ms != delay) due = bos_now_ms () + btop_delay_ms;
        }
        if (!what) break;
        if (what == 2) {
            if (btop_ui_sample (ui) < 0) { rc = EXECUTION_FAILURE; break; }
            due = bos_now_ms () + btop_delay_ms;
        }
    }
end:
    bls_end ();
    sigaction (SIGWINCH, &old_winch, NULL);
    sigaction (SIGTERM, &old_term, NULL);
    sigaction (SIGHUP, &old_hup, NULL);
out:
    if (ui) { free (ui->procs); free (ui->view); free (ui->other); }
    free (ui);
    return rc;
}

int
top_builtin (WORD_LIST *list)
{
    int       once = 0, batch = 0;
    int       iters = 0;
    int       row_cap = 0, width = 0;
    int       pids[64], npids = 0, picked_user = 0;

    btop_defaults ();
    /* The saved configuration comes first, the options change it; --once
       has its own layout and does not read it. */
    for (WORD_LIST *l = list; l; l = l->next)
        if (!strcmp (l->word->word, "--once")) once = 1;
    if (!once && btop_rc_load () < 0) return EXECUTION_FAILURE;
    /* Every argument error is status 1, as procps top's error_exit and
       getopt usage are (r97-a1-004). */
    while (list) {
        const char *w = list->word->word;
        if (!w || !*w || w[0] != '-') break;
        if (!w[1]) { builtin_error ("unknown option '%s'", w); return EXECUTION_FAILURE; }

        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--once")) { once = 1; list = list->next; continue; }
        if (!strcmp (w, "--batch")) { batch = 1; list = list->next; continue; }
        char synth[256];
        if (w[1] == '-') {
            /* procps long spellings map onto the short options below. */
            static const char *const lmap[] = {
                "batch-mode", "b", "cmdline-toggle", "c", "delay", "d",
                "threads-show", "H", "idle-toggle", "i", "iterations", "n",
                "sort-override", "o", "pid", "p", "accum-time-toggle", "S",
                "filter-only-euser", "u", "filter-any-user", "U", "width", "w",
                "scale-summary-mem", "E", "scale-task-mem", "e", "single-cpu-toggle", "1", "secure-mode", "s", "list-fields", "O", "version", "V", "help", "h", NULL };
            const char *eq = strchr (w + 2, '=');
            size_t nl = eq ? (size_t) (eq - w - 2) : strlen (w + 2);
            const char *sc = NULL, *name = w + 2;
            for (int k = 0; lmap[k]; k += 2) {
                if (strncmp (w + 2, lmap[k], nl)) continue;
                if (sc && lmap[k][nl]) {
                    builtin_error ("option '%s' is ambiguous", w);
                    return EXECUTION_FAILURE;
                }
                sc = lmap[k + 1];
                name = lmap[k];
                if (!name[nl]) break;
            }
            if (!sc || (eq && strchr ("bcHiShOV1s", *sc))) {
                builtin_error ("unrecognized option '%s'", w);
                return EXECUTION_FAILURE;
            }
            snprintf (synth, sizeof synth, "-%s%s", sc, eq ? eq + 1 : "");
            if (eq && !eq[1] && *sc != 'w') {
                builtin_error ("option '--%s' requires an argument", name);
                return EXECUTION_FAILURE;
            }
            if (!eq && strchr ("ndopuUEe", *sc) && !list->next) {
                builtin_error ("option '--%s' requires an argument", name);
                return EXECUTION_FAILURE;
            }
            w = synth;
        }
        /* Short options cluster (-bn1, -b -n 1, -d0.5) as procps allows. */
        for (int i = 1; w[i]; i++) {
            char c = w[i];
            if (c == 'b') { batch = 1; continue; }
            if (c == 'c') { btop_set.cmdline = !btop_set.cmdline; continue; }
            if (c == 'H') { btop_threads = !btop_threads; continue; }
            if (c == 'i') { btop_set.hide_idle = !btop_set.hide_idle; continue; }
            if (c == 'S') { btop_set.cumulative = !btop_set.cumulative; continue; }
            if (c == 's') { btop_secure = 1; continue; }
            if (c == '1') { btop_set.percpu = btop_set.abreast = !btop_set.percpu; continue; }
            if (c == 'O') {
                for (int k = 0; btop_fields[k].field; k++) puts (btop_fields[k].field);
                return sh_chkwrite (EXECUTION_SUCCESS);
            }
            if (c == 'V') {
                puts ("top from procps-ng 4.0.4");
                return sh_chkwrite (EXECUTION_SUCCESS);
            }
            if (c == 'h') {
                extern char *top_doc[];
                for (char **dp = top_doc; *dp; dp++) puts (*dp);
                return sh_chkwrite (EXECUTION_SUCCESS);
            }
            if (!strchr ("ndorwpuUEe", c)) { builtin_error ("invalid option -- '%c'", c); return EXECUTION_FAILURE; }
            const char *v = NULL;
            if (w[i + 1]) v = w + i + 1;
            else if (c == 'w') {
                /* -w takes an optional number */
                if (list->next && list->next->word->word[0] != '-') {
                    list = list->next; v = list->word->word;
                }
            } else if (list->next) { list = list->next; v = list->word->word; }
            else {
                builtin_error ("option requires an argument -- '%c'", c);
                return EXECUTION_FAILURE;
            }
            switch (c) {
            case 'n':
                /* A supplied count is at least 1. 0 used to mean "until
                   killed", so `top -b -n 0` never returned. Omitting -n
                   still leaves iters at 0, which means until killed. */
                if (btop_parse_int (*v == '+' ? v + 1 : v, 1, INT_MAX, &iters) < 0) { builtin_error ("bad iterations argument '%s'", v); return EXECUTION_FAILURE; }
                break;
            case 'd': {
                if (btop_secure) {
                    builtin_error ("-d disallowed in \"secure\" mode");
                    return EXECUTION_FAILURE;
                }
                int bad = btop_parse_delay (v, &btop_delay_ms);
                if (bad == -2) builtin_error ("-d requires positive argument");
                else if (bad) builtin_error ("bad delay interval '%s'", v);
                if (bad) return EXECUTION_FAILURE;
                break;
            }
            case 'o':
                if (btop_parse_sort (v, &btop_set.sort) < 0) {
                    builtin_error ("unrecognized field name '%s'", v + (*v == '+' || *v == '-'));
                    return EXECUTION_FAILURE;
                }
                break;
            case 'E': {
                const char *u = v[0] && !v[1] ? strchr ("kmgtpe", v[0]) : NULL;
                if (!u) { builtin_error ("bad memory scaling arg '%s'", v); return EXECUTION_FAILURE; }
                btop_mem_unit = (int) (u - "kmgtpe");
                break;
            }
            case 'e': {
                const char *u = v[0] && !v[1] ? strchr ("kmgtp", v[0]) : NULL;
                if (!u) { builtin_error ("bad memory scaling arg '%s'", v); return EXECUTION_FAILURE; }
                btop_task_unit = (int) (u - "kmgtp");
                break;
            }
            case 'r':
                if (btop_parse_int (v, 0, INT_MAX, &row_cap) < 0) { builtin_error ("invalid row cap: %s", v); return EXECUTION_FAILURE; }
                break;
            case 'w':
                if (!v) width = 512;
                else if (btop_parse_int (v, 3, 512, &width) < 0) { builtin_error ("bad width arg '%s'", v); return EXECUTION_FAILURE; }
                break;
            case 'p': {
                const char *q = v;
                while (*q) {
                    char *end; long pid = strtol (q, &end, 10);
                    if (end == q || pid < 0 || pid > INT_MAX || (*end && *end != ',')) {
                        builtin_error ("bad pid '%.*s'", (int) strcspn (q, ","), q);
                        return EXECUTION_FAILURE;
                    }
                    if (npids == 64) {
                        builtin_error ("pid limit (%d) exceeded", npids);
                        return EXECUTION_FAILURE;
                    }
                    pids[npids++] = pid ? (int) pid : (int) getpid ();     /* 0 is top */
                    q = *end ? end + 1 : end;
                }
                break;
            }
            case 'u': case 'U':
                if (!*v || btop_set_user (v, c == 'U') < 0) { builtin_error ("Invalid user"); return EXECUTION_FAILURE; }
                picked_user++;
                break;
            }
            break;   /* the value used the rest of this word */
        }
        list = list->next;
    }

    if (npids ? picked_user : picked_user > 1) {
        builtin_error ("conflicting process selections (U/p/u)");
        return EXECUTION_FAILURE;
    }
    if (list) { builtin_error ("unknown option '%s'", list->word->word); return EXECUTION_FAILURE; }
    /* Previous samples belong only to this invocation, including failure paths. */
    btop_prev_n = 0; btop_prev_total = 0;
    int rc;
    if (once) {
        /* --once: the bash-os snapshot layout; -n caps rows there. */
        if (iters > 0 && (row_cap == 0 || iters < row_cap))
            row_cap = iters;
        rc = btop_run_once (btop_set.sort, row_cap);
    } else if (batch) {
        if (!width) {
            const char *cols = getenv ("COLUMNS");
            if (!cols || btop_parse_int (cols, 3, 512, &width) < 0) width = 80;
        }
        rc = btop_run_batch (iters, row_cap, width, pids, npids);
    } else {
        rc = btop_run_interactive (iters, row_cap, width, pids, npids);
    }
    free (btop_prev_tbl); btop_prev_tbl = NULL;
    btop_prev_n = 0; btop_prev_total = 0;
    return rc;
}

char *top_doc[] = {
    "Interactive process viewer over /proc (top(1) shape).",
    "",
    "    top [--once|-b] [-n COUNT] [-d SEC] [-o COL] [-r N] [-w [N]] [-p PID,...] [-u USER]",
    "",
    "    -b, --batch   procps-ng batch output: the top/Tasks/%Cpu(s)/MiB Mem/",
    "                  MiB Swap summary and PID USER PR NI VIRT RES SHR S",
    "                  %CPU %MEM TIME+ COMMAND rows, every -d seconds (default",
    "                  3), -n frames (default: until killed). Options cluster:",
    "                  top -bn1.",
    "    --once        one bash-os snapshot (the layout below), then exit.",
    "    -n COUNT      interactive redraws, batch frames, --once row cap (at least 1).",
    "    -d SEC        refresh interval in seconds, with a fraction if wanted",
    "                  (2, 0.5, .5). Default 3.",
    "    -O, --list-fields  print the field names -o accepts",
    "    -V, --version      print the procps version",
    "    -o [+-]COL    initial sort: cpu | mem | pid | time, or a field name",
    "                  from -O (%CPU, %MEM, VIRT, SHR, PR, NI, S, PPID ...).",
    "                  Default cpu. A '-' prefix sorts low to high, '+' high",
    "                  to low.",
    "    -r N          cap process rows shown (0: available terminal rows).",
    "    -w [N]        line width, 3 to 512 (batch: default COLUMNS, else 80;",
    "                  -w alone 512). Columns that do not fit are left out.",
    "    -p PID,...    only these processes.   -u/-U USER  only one user's",
    "                  (-u the effective user, -U any of the user IDs; !USER",
    "                  for everybody else).",
    "    -c            show each command line instead of the program name.",
    "    -H            one row per thread; -p selects whole thread groups.",
    "    -E UNIT       summary memory unit: k, m (default), g, t, p or e.",
    "    -e UNIT       task memory unit (VIRT RES SHR): k, m, g, t or p.",
    "    -1            a CPU line for each processor in place of %Cpu(s).",
    "    -i            hide tasks that used no CPU since the last update.",
    "    -S            add the time of finished children to TIME.",
    "    -s            secure mode: the k, r and d keys are refused.",
    "Long spellings: --batch-mode, --iterations, --delay, --pid, --width,",
    "--sort-override, --cmdline-toggle, --threads-show, --scale-summary-mem,",
    "--filter-only-euser, --filter-any-user, --idle-toggle, --accum-time-toggle.",
    "",
    "On a terminal top shows the same summary and columns and takes keys; h",
    "lists them: q quits, c t m l 1 change what is shown, f chooses and orders",
    "the fields, M N P T and < > the sorting, u o n limit the tasks, k and r",
    "signal and renice, d changes the delay. W saves the settings in",
    "~/.config/procps/toprc, which top reads when it starts.",
    "",
    "--once header lines: load averages, process count, sort column;",
    "Mem total/used/avail (kB); Swap total/used/free (kB). Row columns:",
    "PID USER %CPU RSS S COMMAND. %CPU is computed across two snapshots",
    "200ms apart and is a share of total machine time. Tasks that sort alike",
    "stay in ascending PID order, or in the order -p gives.",
    "New/reused PIDs have zero CPU delta until their next observation.",
    (char *) NULL
};

struct builtin top_struct = {
    "top",
    top_builtin,
    BUILTIN_ENABLED,
    top_doc,
    "top [--once|-b] [-n COUNT] [-d SEC] [-o FIELD] [-p PID,...] [-u USER] [-w [N]]",
    0
};
