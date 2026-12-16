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
    long  ctime;        /* of finished children */
    long  rss_pages;    /* RSS in pages */
    long  vsize_bytes;
    long  nice;
    long  prio;         /* proc(5) field 18 */
    unsigned long long starttime; /* identity across PID reuse */
    /* derived */
    long  cpu_total;    /* utime + stime, current snapshot */
    long  cpu_delta;    /* (utime+stime) - prev (utime+stime) */
    double pcpu;        /* % of total cpu time in interval */
    /* The -o key of a field beyond the built-in sorts (r85-a3-015). */
    long long skey;
    char  sstr[128];
    int   level;        /* depth in the V tree */
    int   seq;          /* place among tasks that sort alike */
} btop_proc;

/* --- system-wide snapshot ------------------------------------------------ */
typedef struct {
    long  cpu_jiffies_total;  /* first eight fields of /proc/stat cpu line */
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
    BTOP_SORT_FIELD     /* any other procps field: btop_sort_field */
} btop_sort;

static const char *btop_sort_name[BTOP_SORT__COUNT + 3] = {
    "CPU", "MEM", "PID", "TIME", "COMMAND", "USER", "FIELD"
};

static const char *btop_sort_label (int sort);

/* --- prev-snapshot table (pid → prev cpu_total) ------------------------- */
typedef struct {
    int  pid;
    long cpu_total;
    unsigned long long starttime;
} btop_prev;

static btop_prev *btop_prev_tbl = NULL;
static int        btop_prev_n   = 0;
static long       btop_prev_total = 0;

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

/* Read /proc/[pid]/stat into p. Anchor on the LAST ')' to skip past comm
   (which may contain spaces or parentheses). */
/* -H shows each thread; -c shows command lines (procps top). */
static int btop_threads = 0;
static int btop_cmdline = 0;
static int btop_sort_reverse = 0;   /* set by a leading '-' on -o */
static int btop_mem_unit = 1;       /* -E: summary memory in KiB * 1024^(unit) */
static int btop_task_unit = -1;     /* -e: task memory unit, -1 automatic */
static int btop_percpu;             /* -1: a summary line per CPU */
static int btop_hide_idle;          /* -i: hide tasks that used no CPU since the last update */
static int btop_cumulative;         /* -S: TIME counts finished children too */

static long
btop_task_ticks (const btop_proc *p)
{
    return p->cpu_total + (btop_cumulative ? p->ctime : 0);
}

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
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[BTOP_BUF];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *first = strchr (buf, '(');
    char *last  = strrchr (buf, ')');
    if (!first || !last || first >= last) return -1;
    size_t clen = (size_t)(last - first - 1);
    if (clen >= sizeof p->comm) clen = sizeof p->comm - 1;
    memcpy (p->comm, first + 1, clen);
    p->comm[clen] = '\0';

    /* Per proc(5): after `pid (comm) `:
       (3) state (4) ppid (5) pgrp (6) sid (7) tty_nr (8) tpgid (9) flags
       (10) minflt (11) cminflt (12) majflt (13) cmajflt
       (14) utime (15) stime (16) cutime (17) cstime
       (18) priority (19) nice ...
       (23) vsize (24) rss */
    char *rest = last + 2;
    long cutime, cstime;
    int got = sscanf (rest,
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
    p->ctime = cutime + cstime;

    p->pid = pid;
    p->cpu_total = p->utime + p->stime;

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
btop_read_cpu_total (long *result)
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
    long total = 0;
    char *end;
    for (int field = 0; field < 8 && *p && *p != '\n'; field++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\n' || *p == '\0') break;
        long v = strtol (p, &end, 10);
        if (end == p) break;
        total += v;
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
static long
btop_prev_lookup (int pid, unsigned long long starttime)
{
    for (int i = 0; i < btop_prev_n; i++)
        if (btop_prev_tbl[i].pid == pid && btop_prev_tbl[i].starttime == starttime)
            return btop_prev_tbl[i].cpu_total;
    return -1;
}

static void
btop_prev_store (btop_proc *procs, int n, long cpu_total)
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
btop_compute_pcpu (btop_proc *procs, int n, long cpu_total)
{
    long delta_total = cpu_total - btop_prev_total;
    for (int i = 0; i < n; i++) {
        long prev = btop_prev_lookup (procs[i].pid, procs[i].starttime);
        if (prev < 0 || delta_total <= 0) {
            /* A task first seen now counts its whole run time as used
               (procps does the same), so -i does not hide new busy tasks. */
            procs[i].cpu_delta = prev < 0 ? procs[i].cpu_total : 0;
            procs[i].pcpu = 0.0;
            continue;
        }
        long d = procs[i].cpu_total - prev;
        if (d < 0) d = 0;
        procs[i].cpu_delta = d;
        procs[i].pcpu = (double) d * 100.0 / (double) delta_total;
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
    return strcasecmp (btop_cmdline ? q->args : q->comm, btop_cmdline ? p->args : p->comm);
}
static int
btop_cmp_user (const btop_proc *p, const btop_proc *q)
{
    char pu[64];
    snprintf (pu, sizeof pu, "%s", btop_user (p->uid));
    return strcasecmp (btop_user (q->uid), pu);
}

static int btop_sort_field;   /* btop_fields index of a BTOP_SORT_FIELD sort */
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
    if (c) return btop_sort_reverse ? -c : c;
    return (p->seq > q->seq) - (p->seq < q->seq);
}

static void
btop_sort_procs (btop_proc *procs, int n, btop_sort sort)
{
    if (sort == BTOP_SORT_FIELD)
        for (int i = 0; i < n; i++) btop_field_key (&procs[i], btop_sort_field);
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
    long rss_kb = p->rss_pages * btop_page_size () / 1024;
    const char *cmd = p->args[0] ? p->args : p->comm;
    fprintf (fp, "%5d %-8.8s %5.1f %6ld %c %s\n",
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
    long cpu_total_1 = sys.cpu_jiffies_total;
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
    return sort == BTOP_SORT_FIELD ? btop_fields[btop_sort_field].field : btop_sort_name[sort];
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
    if (elapsed <= 0) return 0;
    double m = (double) (f[14] + f[15] + f[16] + f[17]) * 100000.0 / hz / elapsed;
    return m > 99999.0 ? 99999 : (long long) m;
}

static void
btop_field_key (btop_proc *p, int id)
{
    char buf[BTOP_BUF];
    long long f[53];
    long page_kb = btop_page_size () / 1024;
    p->skey = 0;
    p->sstr[0] = '\0';

    /* The whole stat line, numbered as proc(5) from (4) ppid on. */
    memset (f, 0, sizeof f);
    if (btop_proc_read (p, "stat", buf, sizeof buf) > 0) {
        char *q = strrchr (buf, ')');
        if (q && q[1] == ' ' && q[2]) {
            q += 3;
            for (int i = 4; i < 53; i++) {
                while (*q == ' ') q++;
                if (!*q || *q == '\n') break;
                char *e;
                f[i] = strtoll (q, &e, 10);
                if (e == q) break;
                q = e;
            }
        }
    }
    switch (id) {
    case F_PPID:  p->skey = p->ppid; return;
    case F_PGRP:  p->skey = f[5]; return;
    case F_SID:   p->skey = f[6]; return;
    case F_TTY:   p->skey = f[7]; return;
    case F_TPGID: p->skey = f[8]; return;
    case F_FLAGS: p->skey = f[9]; return;
    case F_NMIN: case F_VMN: p->skey = f[10]; return;
    case F_NMAJ: case F_VMJ: p->skey = f[12]; return;
    case F_PR:    p->skey = p->prio; return;
    case F_NI:    p->skey = p->nice; return;
    case F_NTH:   p->skey = f[20]; return;
    case F_P:     p->skey = f[39]; return;
    case F_NU:    p->skey = btop_cpu_node ((long) f[39]); return;
    case F_STARTED: p->skey = (long long) p->starttime; return;
    case F_ELAPSED: p->skey = -(long long) p->starttime; return;
    case F_CUC:   p->skey = btop_life_cpu (f); return;
    case F_CUU:   f[16] = f[17] = 0; p->skey = btop_life_cpu (f); return;
    case F_VIRT:  p->skey = p->vsize_bytes / 1024; return;
    case F_S:     p->skey = (unsigned char) p->state; return;
    case F_TGID:  p->skey = p->tgid > 0 ? p->tgid : p->pid; return;
    case F_LXC:   snprintf (p->sstr, sizeof p->sstr, "-"); return;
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
        p->skey = id == F_SHR ? m[2] * page_kb : id == F_CODE ? m[3] * page_kb
                : id == F_DATA ? m[5] * page_kb : m[6];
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
    if (btop_fields[btop_sort_field].flags & BTOP_F_TEXT)
        return strcmp (q->sstr, p->sstr);
    return (p->skey < q->skey) - (p->skey > q->skey);
}

static int
btop_parse_sort (const char *s, btop_sort *out)
{
    if (!s || !*s) return -1;
    /* A leading '+' forces high-to-low (the default), '-' low-to-high. */
    btop_sort_reverse = 0;
    if (*s == '+' || *s == '-') { btop_sort_reverse = *s == '-'; s++; }
    for (int i = 0; btop_fields[i].field; i++)
        if (!strcmp (s, btop_fields[i].field)) {
            *out = btop_fields[i].sort;
            btop_sort_field = i;
            return 0;
        }
    if (!strcasecmp (s, "cpu"))  { *out = BTOP_SORT_CPU;  return 0; }
    if (!strcasecmp (s, "mem"))  { *out = BTOP_SORT_MEM;  return 0; }
    if (!strcasecmp (s, "pid"))  { *out = BTOP_SORT_PID;  return 0; }
    if (!strcasecmp (s, "time")) { *out = BTOP_SORT_TIME; return 0; }
    return -1;
}

/* --- the display, shared by -b and the terminal screen ------------------ */

enum { BTOP_NFIELDS = F_NSTIME + 1, BTOP_MAX_FILTERS = 16 };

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

static const int btop_default_columns[] = {
    F_PID, F_USER, F_PR, F_NI, F_VIRT, F_RES, F_SHR, F_S, F_PCPU, F_PMEM, F_TIMEP, F_COMMAND
};

/* One line of the o and O keys: [!]FIELD, one of = < >, VALUE. */
typedef struct { int field, negate, op, nocase; char text[64]; } btop_filter;

/* What the options, the keys and the saved configuration change, beyond
   the older settings above. */
static struct {
    int order[BTOP_NFIELDS];     /* every field, in display order */
    char shown[BTOP_NFIELDS];    /* by field */
    int delay_ms;
    int irix;                    /* I: %CPU of one processor, not of all */
    int blank_zeros;             /* 0 */
    int load, tasks, mem;        /* l, t, m: these summary lines are shown */
    int cpu_graph, mem_graph;    /* 0 figures, 1 bars, 2 blocks */
    int forest;                  /* V */
    int bold;                    /* B */
    int mark_column, mark_running, mark_reverse;   /* x, y, b */
    int color;                   /* z */
    int text_right, number_left; /* j, J */
    int coordinates;             /* C */
    int max_tasks;               /* n */
    int secure;                  /* -s */
    int user_on, user_not, user_any;               /* u, U */
    uid_t user;
    btop_filter filter[BTOP_MAX_FILTERS];
    int nfilters;
} btop_set;

static void
btop_defaults (void)
{
    memset (&btop_set, 0, sizeof btop_set);
    int k = 0;
    for (size_t i = 0; i < sizeof btop_default_columns / sizeof *btop_default_columns; i++) {
        btop_set.order[k++] = btop_default_columns[i];
        btop_set.shown[btop_default_columns[i]] = 1;
    }
    for (int id = 0; id < BTOP_NFIELDS; id++)
        if (!btop_set.shown[id]) btop_set.order[k++] = id;
    btop_set.delay_ms = 3000;
    btop_set.irix = btop_set.load = btop_set.tasks = btop_set.mem = 1;
    btop_set.bold = btop_set.mark_running = 1;
    btop_threads = btop_cmdline = btop_sort_reverse = 0;
    btop_mem_unit = 1;   /* MiB, as procps top starts */
    btop_task_unit = -1;
    btop_percpu = btop_hide_idle = btop_cumulative = 0;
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
        double v = p->pcpu * (btop_set.irix ? ncpu : 1);
        zero = v <= 0;
        snprintf (out, n, v < 1000 ? "%.1f" : "%.0f", v);
        break;
    }
    case F_PMEM:
        zero = p->rss_pages <= 0;
        snprintf (out, n, "%.1f", mem_total_kb > 0 ? (double) p->rss_pages * page_kb * 100.0 / mem_total_kb : 0);
        break;
    case F_TIME: case F_TIMEP: {
        unsigned long long cs = (unsigned long long) btop_task_ticks (p) * 100 / (unsigned long long) hz;
        zero = !cs;
        int w = id == F_TIMEP ? snprintf (out, n, "%llu:%02llu.%02llu", cs / 6000, cs / 100 % 60, cs % 100) : 99;
        if (w > btop_width[id]) w = snprintf (out, n, "%llu:%02llu", cs / 6000, cs / 100 % 60);
        if (w > btop_width[id]) w = snprintf (out, n, "%llu,%02llu", cs / 360000, cs / 6000 % 60);
        if (w > btop_width[id]) snprintf (out, n, "%lluh", cs / 360000);
        break;
    }
    case F_COMMAND: {
        int in = btop_set.forest && p->level > 0 ? p->level * 4 : 0;
        if (in > 60) in = 60;
        snprintf (out, n, "%*s%s", in, in ? "`- " : "", btop_cmdline ? p->args : p->comm);
        return;
    }
    case F_RES:
        p->skey = (long long) p->rss_pages * page_kb;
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
            long min = sec > 0 ? (long) sec / 60 : 0;
            snprintf (out, n, "%ld,%02ld", min / 60, min % 60);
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
    if (zero && btop_set.blank_zeros) out[0] = '\0';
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
        int f = btop_set.order[i], need = btop_width[f] ? btop_width[f] + 1 : 8;
        if (!btop_set.shown[f] || skip-- > 0) continue;
        if (at + need > width) break;
        id[n] = f;
        w[n++] = btop_width[f];
        at += need;
        vars += !btop_width[f];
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
            int c;
            char *end, *vend;
            double want = strtod (f->text, &end), have = strtod (v, &vend);
            const char *units = "kmgtpe", *u;
            if (end != f->text && !btop_is_text (f->field)) {
                /* Compare sizes by value: 1.5g is more than 900m. */
                if (*end && (u = strchr (units, tolower ((unsigned char) *end))))
                    for (; u > units; u--) want *= 1024;
                if (*vend && (u = strchr (units, *vend)))
                    for (; u > units; u--) have *= 1024;
                c = have < want ? -1 : have > want;
            } else
                c = f->nocase ? strcasecmp (v, f->text) : strcmp (v, f->text);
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

static void
btop_arrange (btop_proc *procs, int n, btop_sort sort)
{
    if (btop_set.forest) btop_make_forest (procs, n);
    else btop_sort_procs (procs, n, sort);
}

/* "A/B  [bar]" for the t and m keys. A bar cell is | or, as a block, \1. */
static void
btop_bar (FILE *fp, double percent, int width, int graph)
{
    int cells = width - 27 < 100 ? width - 27 : 100;
    int full = (int) (percent * cells / 100 + 0.5);
    putc ('[', fp);
    for (int i = 0; i < cells; i++) putc (i >= full ? ' ' : graph == 2 ? '\1' : '|', fp);
    fputs ("]\n", fp);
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
    if (btop_set.load)
    fprintf (out, "top - %s up %s, %2d user%s,  load average: %.2f, %.2f, %.2f\n",
            clock, up, users, users == 1 ? "" : "s", la[0], la[1], la[2]);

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
    /* -1: procps-ng 4.0.4 in batch mode lists every second CPU. */
    int step = btop_percpu && !width ? 2 : 1;
    for (int cpu = btop_percpu ? 0 : -1; cpu < (btop_percpu ? c1->npc : 0); cpu += step) {
        tot = 0;
        for (int i = 0; i < 8; i++) {
            unsigned long long a = cpu < 0 ? c0->f[i] : c0->pc[cpu][i];
            unsigned long long b = cpu < 0 ? c1->f[i] : c1->pc[cpu][i];
            d[i] = b > a ? (double) (b - a) : 0;
            tot += d[i];
        }
        if (cpu < 0) fprintf (out, "%%Cpu(s):");
        else fprintf (out, "%%Cpu%-3d:", cpu);
        if (btop_set.cpu_graph && width) {
            double user = tot > 0 ? (d[0] + d[1]) * 100 / tot : 0, sy = tot > 0 ? (d[2] + d[5] + d[6]) * 100 / tot : 0;
            fprintf (out, "%6.1f/%-5.1f%4.0f", user, sy, user + sy);
            btop_bar (out, user + sy, width, btop_set.cpu_graph);
            continue;
        }
        for (int i = 0; i < 8; i++)
            fprintf (out, "%5.1f %s%s", tot > 0 ? d[order[i]] * 100.0 / tot : (order[i] == 3 ? 100.0 : 0.0),
                    label[i], i < 7 ? "," : " ");
        putc ('\n', out);
    }

memory:
    if (!btop_set.mem) return;
    long free_kb, cache_kb;
    btop_meminfo_extra (&free_kb, &cache_kb);
    /* -E picks the unit: KiB prints whole numbers, larger units one decimal. */
    double div = 1;
    for (int i = 0; i < btop_mem_unit; i++) div *= 1024.0;
    const char *ul = &"KMGTPE"[btop_mem_unit];
    const char *fmt = btop_mem_unit ? "%8.1f" : "%8.0f";
    double v[8] = { sys->mem_total_kb / div, free_kb / div,
                    (sys->mem_total_kb - sys->mem_avail_kb) / div, cache_kb / div,
                    sys->swap_total_kb / div, sys->swap_free_kb / div,
                    (sys->swap_total_kb - sys->swap_free_kb) / div, sys->mem_avail_kb / div };
    if (btop_set.mem_graph && width) {
        for (int i = 0; i < 2; i++) {
            double total = v[i * 4], used = total > 0 ? v[i * 4 + 2] * 100 / total : 0;
            fprintf (out, "%ciB %s%5.1f/%-9.1f", *ul, i ? "Swap:" : "Mem :", used, total);
            btop_bar (out, used, width, btop_set.mem_graph);
        }
        return;
    }
    static const char *const sep[8] = { " total, ", " free, ", " used, ", " buff/cache     \n",
                                        " total, ", " free, ", " used. ", " avail Mem \n" };
    for (int i = 0; i < 8; i++) {
        if (i == 0) fprintf (out, "%ciB Mem : ", *ul);
        /* and leaves out the swap line with -1. */
        if (i == 4 && btop_percpu && !width) break;
        if (i == 4) fprintf (out, "%ciB Swap: ", *ul);
        fprintf (out, fmt, v[i]);
        fputs (sep[i], out);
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
    return !btop_hide_idle || p->cpu_delta > 0;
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

static int
btop_run_batch (btop_sort sort, int frames, int row_cap, int width,
                const int *pids, int npids)
{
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
        int ms = frame == 0 ? 200 : btop_set.delay_ms;
        struct timespec ts = { ms / 1000, (long) (ms % 1000) * 1000000L };
        nanosleep (&ts, NULL);
        n = btop_sample (procs, BTOP_MAX_PROCS, &sys);
        if (n < 0) { rc = EXECUTION_FAILURE; break; }
        btop_read_cpu_fields (&c1, &ncpu);
        n = btop_choose (procs, n, pids, npids);
        btop_compute_pcpu (procs, n, sys.cpu_jiffies_total);
        btop_arrange (procs, n, sort);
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
        btop_put_line (stdout, NULL, 0, ncpu, width);
        int shown = 0;
        for (int i = 0; i < n && (row_cap == 0 || shown < row_cap); i++) {
            btop_proc *p = &procs[i];
            if (!btop_selected (p)) continue;
            btop_put_line (stdout, p, sys.mem_total_kb, ncpu, width);
            shown++;
        }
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

/* --- the saved configuration (W) --------------------------------------- */

/* The file is procps-ng top's toprc, so either program reads the other's.
   Fields are numbered as here, plus 37, doubled, with one more when the
   field is shown. */
enum {
    BTOP_RC_FOREST = 2, BTOP_RC_HIGH_FIRST = 4, BTOP_RC_NO_BOLD = 8, BTOP_RC_IDLE = 32,
    BTOP_RC_CMDLINE = 128, BTOP_RC_MARK_RUNNING = 256, BTOP_RC_MARK_COLUMN = 512,
    BTOP_RC_MARK_BOLD = 1024, BTOP_RC_COLOR = 2048, BTOP_RC_MEM = 4096, BTOP_RC_TASKS = 8192,
    BTOP_RC_LOAD = 16384, BTOP_RC_ONE_CPU_LINE = 32768, BTOP_RC_NUMBER_RIGHT = 131072,
    BTOP_RC_TEXT_RIGHT = 262144, BTOP_RC_COORDS = 524288,
    BTOP_RC_OTHER = 64 + 65536,   /* on in every file; no key here changes them */
    BTOP_RC_SLOTS = 100
};

static const struct { int flag; int *value; int off; } btop_rc_flags[] = {
    { BTOP_RC_FOREST, &btop_set.forest, 0 }, { BTOP_RC_HIGH_FIRST, &btop_sort_reverse, 1 },
    { BTOP_RC_NO_BOLD, &btop_set.bold, 1 }, { BTOP_RC_IDLE, &btop_hide_idle, 1 },
    { BTOP_RC_CMDLINE, &btop_cmdline, 0 }, { BTOP_RC_MARK_RUNNING, &btop_set.mark_running, 0 },
    { BTOP_RC_MARK_COLUMN, &btop_set.mark_column, 0 }, { BTOP_RC_MARK_BOLD, &btop_set.mark_reverse, 1 },
    { BTOP_RC_COLOR, &btop_set.color, 0 }, { BTOP_RC_MEM, &btop_set.mem, 0 },
    { BTOP_RC_TASKS, &btop_set.tasks, 0 }, { BTOP_RC_LOAD, &btop_set.load, 0 },
    { BTOP_RC_ONE_CPU_LINE, &btop_percpu, 1 }, { BTOP_RC_NUMBER_RIGHT, &btop_set.number_left, 1 },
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
    if (sort == BTOP_SORT_FIELD) return btop_sort_field;
    for (int id = 0; id < BTOP_NFIELDS; id++)
        if (btop_fields[id].sort == sort && id != F_TIME && id != F_RES) return id;
    return F_PCPU;
}

static void
btop_rc_save (btop_sort sort, char *msg, size_t n)
{
    char path[PATH_MAX];
    FILE *fp = btop_rc_path (path, sizeof path, 1) == 0 ? fopen (path, "we") : NULL;
    if (!fp) { snprintf (msg, n, " Failed '%s' open: %s", path, strerror (errno)); return; }
    int flags = BTOP_RC_OTHER;
    for (int i = 0; btop_rc_flags[i].flag; i++)
        if (!*btop_rc_flags[i].value == btop_rc_flags[i].off) flags |= btop_rc_flags[i].flag;
    fprintf (fp, "top's Config File (Linux processes with windows)\n"
             "Id:k, Mode_altscr=0, Mode_irixps=%d, Delay_time=%d.%d, Curwin=0\n",
             btop_set.irix, btop_set.delay_ms / 1000, btop_set.delay_ms % 1000 / 100);
    /* This top has one window; the other three are written as copies. */
    static const char *const window[] = { "Def", "Job", "Mem", "Usr" };
    for (int w = 0; w < 4; w++) {
        fprintf (fp, "%s\tfieldscur=", window[w]);
        for (int i = 0; i < BTOP_RC_SLOTS; i++) {
            int id = i < BTOP_NFIELDS ? btop_set.order[i] : i;
            if (i && i % 20 == 0) fputs ("\n\t\t   ", fp);
            fprintf (fp, " %4d", (id + 37) * 2 + (id < BTOP_NFIELDS && btop_set.shown[id]));
        }
        fprintf (fp, "\n\twinflags=%d, sortindx=%d, maxtasks=%d, graph_cpus=%d, graph_mems=%d, "
                 "double_up=0, combine_cpus=0, core_types=0\n"
                 "\tsummclr=1, msgsclr=1, headclr=3, taskclr=1\n",
                 flags, btop_sort_id (sort), btop_set.max_tasks, btop_set.cpu_graph, btop_set.mem_graph);
    }
    fprintf (fp, "Fixed_widest=0, Summ_mscale=%d, Task_mscale=%d, Zero_suppress=%d, Tics_scaled=0\n",
             btop_mem_unit, btop_task_unit > 0 ? btop_task_unit : 0, btop_set.blank_zeros);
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

static int
btop_rc_parse (char *text, btop_sort *sort)
{
    char *def = strstr (text, "\nDef\tfieldscur="), *at;
    char *rest = strstr (text, "\nJob\t"), *last = strstr (text, "\nFixed_widest=");
    if (!strstr (text, "\nId:") || !def || !rest || !last || rest < def) return -1;
    double delay;
    if (!(at = strstr (text, "Delay_time=")) || sscanf (at + 11, "%lf", &delay) != 1
        || !(delay >= 0) || delay > INT_MAX / 1000
        || btop_rc_number (text, "Mode_irixps=", 0, 1, &btop_set.irix) < 0)
        return -1;
    *rest = '\0';
    char seen[BTOP_RC_SLOTS] = { 0 };
    int order[BTOP_NFIELDS], n = 0;
    at = def + strlen ("\nDef\tfieldscur=");
    for (;;) {
        char *end;
        long v = strtol (at, &end, 10);
        if (end == at) break;
        long id = v / 2 - 37;
        if (id < 0 || id >= BTOP_RC_SLOTS || seen[id]++ || (id >= BTOP_NFIELDS && v & 1)) return -1;
        if (id < BTOP_NFIELDS) { order[n++] = (int) id; btop_set.shown[id] = v & 1; }
        at = end;
    }
    int flags, id;
    if (n != BTOP_NFIELDS
        || btop_rc_number (at, "winflags=", 0, INT_MAX, &flags) < 0
        || btop_rc_number (at, "sortindx=", 0, BTOP_NFIELDS - 1, &id) < 0
        || btop_rc_number (at, "maxtasks=", 0, INT_MAX, &btop_set.max_tasks) < 0
        || btop_rc_number (at, "graph_cpus=", 0, 2, &btop_set.cpu_graph) < 0
        || btop_rc_number (at, "graph_mems=", 0, 2, &btop_set.mem_graph) < 0
        || btop_rc_number (last + 1, "Summ_mscale=", 0, 5, &btop_mem_unit) < 0
        || btop_rc_number (last + 1, "Task_mscale=", 0, 4, &btop_task_unit) < 0
        || btop_rc_number (last + 1, "Zero_suppress=", 0, 1, &btop_set.blank_zeros) < 0)
        return -1;
    memcpy (btop_set.order, order, sizeof order);
    for (int i = 0; btop_rc_flags[i].flag; i++)
        *btop_rc_flags[i].value = !(flags & btop_rc_flags[i].flag) == btop_rc_flags[i].off;
    btop_set.delay_ms = (int) (delay * 1000 + 0.5);
    btop_sort_field = id;
    *sort = btop_fields[id].sort;
    return 0;
}

/* Read the saved configuration, if any. -1: it is there but unusable. */
static int
btop_rc_load (btop_sort *sort)
{
    char path[PATH_MAX], *text = malloc (65536);
    FILE *fp = text && btop_rc_path (path, sizeof path, 0) == 0 ? fopen (path, "re") : NULL;
    int rc = 0;
    if (fp) {
        size_t n = fread (text, 1, 65535, fp);
        text[n] = '\0';
        fclose (fp);
        if (btop_rc_parse (text, sort) < 0) {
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
    btop_proc *procs, *view;     /* the sample, and the rows let through in order */
    int n, nview;
    btop_sys sys;
    btop_cpu c0, c1;
    int ncpu;
    btop_sort sort;
    const int *pids;
    int npids, width;
    int top, skip;               /* first row and first column shown */
    int msg_row, rows;           /* the message line; rows that fit */
    char msg[256];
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

/* Draw LINE of the summary: numbers are bold, \1 is a filled bar cell. */
static void
btop_draw_summary_line (bls_win *w, int row, const char *line, int width, int plain)
{
    const char *colon = plain ? NULL : strchr (line, ':');
    bls_move (w, row, 0);
    for (int i = 0; line[i] && i < width; i++) {
        unsigned attr = BLS_A_NORMAL;
        if (line[i] == '\1') attr = BLS_A_REVERSE;
        else if (colon && line + i > colon && btop_set.bold && strchr ("0123456789./", line[i]))
            attr = BLS_A_BOLD;
        bls_attrset (w, attr);
        bls_addch (w, line[i] == '\1' ? ' ' : (unsigned char) line[i]);
    }
    bls_attrset (w, BLS_A_NORMAL);
    bls_clrtoeol (w);
}

static void
btop_draw (struct btop_ui *ui, bls_win *win)
{
    bls_refresh (win);   /* a pending resize changes the size first */
    bls_erase (win);
    int width = btop_ui_width (ui), lines = bls_lines (), row = 0;

    btop_arrange (ui->procs, ui->n, ui->sort);
    char *text = NULL;
    size_t size = 0;
    FILE *fp = open_memstream (&text, &size);
    if (fp) {
        btop_summary (fp, &ui->sys, ui->procs, ui->n, &ui->c0, &ui->c1, width);
        fclose (fp);
    }
    bls_setfg (win, btop_set.color ? BLS_PALETTE (1) : BLS_DEFAULT);
    int first = 1;
    for (char *s = text, *e; s && *s && row < lines - 1; s = e + 1, row++) {
        if (!(e = strchr (s, '\n'))) break;
        *e = '\0';
        btop_draw_summary_line (win, row, s, width, first && btop_set.load);
        first = 0;
    }
    free (text);

    ui->nview = 0;
    for (int i = 0; i < ui->n; i++)
        if (btop_selected (&ui->procs[i]) && btop_filtered_in (&ui->procs[i], ui->sys.mem_total_kb, ui->ncpu))
            ui->view[ui->nview++] = ui->procs[i];
    if (ui->top >= ui->nview) ui->top = ui->nview - 1;
    if (ui->top < 0) ui->top = 0;

    int id[BTOP_NFIELDS], w[BTOP_NFIELDS], n = btop_layout (width, ui->skip, id, w);
    char cell[2048];
    ui->msg_row = row;
    if (row < lines) {
        int shown = 0;
        for (int i = 0; i < BTOP_NFIELDS; i++) shown += btop_set.shown[i];
        if (!ui->msg[0] && btop_set.coordinates)
            snprintf (ui->msg, sizeof ui->msg, "  scroll coordinates: y = %d/%d (tasks), x = %d/%d (fields)",
                      ui->nview ? ui->top + 1 : 0, ui->nview, ui->skip + 1, shown);
        btop_fit (cell, sizeof cell, ui->msg, width, 0);
        if (ui->msg[0] && btop_set.bold) bls_attrset (win, BLS_A_BOLD);
        bls_mvaddstr (win, row++, 0, ui->msg[0] ? cell : "");
        bls_attrset (win, BLS_A_NORMAL);
        bls_clrtoeol (win);
    }
    if (row < lines) {
        bls_setfg (win, btop_set.color ? BLS_PALETTE (3) : BLS_DEFAULT);
        bls_attrset (win, BLS_A_REVERSE);
        bls_move (win, row++, 0);
        int at = 0;
        for (int i = 0; i < n; i++) {
            btop_heading (cell, sizeof cell, id[i], w[i]);
            if (i) bls_addch (win, ' ');
            bls_addstr (win, cell);
            at += w[i] + (i > 0);
        }
        for (; at < width; at++) bls_addch (win, ' ');
        bls_attrset (win, BLS_A_NORMAL);
    }
    ui->rows = lines - row > 0 ? lines - row : 0;
    if (btop_set.max_tasks && btop_set.max_tasks < ui->rows) ui->rows = btop_set.max_tasks;
    unsigned mark = btop_set.mark_reverse ? BLS_A_REVERSE : btop_set.bold ? BLS_A_BOLD : BLS_A_NORMAL;
    int sort_id = btop_sort_id (ui->sort);
    for (int r = 0; r < ui->rows && ui->top + r < ui->nview; r++) {
        btop_proc *p = &ui->view[ui->top + r];
        unsigned base = btop_set.mark_running && p->state == 'R' ? mark : BLS_A_NORMAL;
        bls_setfg (win, btop_set.color ? BLS_PALETTE (1) : BLS_DEFAULT);
        bls_move (win, row + r, 0);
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
    "  1             one line for each CPU       I       %CPU of one CPU or of all",
    "  E  e          memory unit of the summary; of the tasks",
    "  c             command name or line        V       tree of parents and children",
    "  i             hide idle tasks             H       threads",
    "  S             add finished children's time        0       blank zero values",
    "  M N P T       sort by memory, PID, CPU, time",
    "  <  >          sort by the column to the left; to the right",
    "  R             turn the order around       f       choose, order and sort fields",
    "  u  U          one user's tasks: effective; any of the user IDs (! for not)",
    "  o  O          show tasks where FIELD=TEXT, <, >; O minds upper and lower case",
    "  =  Ctrl-O     show every task again; list the o and O conditions",
    "  L  &          find text; find it again    n  #    limit the number of tasks",
    "  d  s          change the delay            k  r    signal; renice a task",
    "  x  y  b       mark the sort column; running tasks; with bold or reverse",
    "  z  B          colors; bold                j  J    align text; numbers",
    "  arrows, PgUp, PgDn, Home, End  scroll     C       show the position",
    "  W             save these settings",
    NULL
};

/* h: the keys, until q, Esc or Enter. */
static void
btop_show_help (void)
{
    bls_win *w = bls_stdscr ();
    bls_timeout (-1);
    for (;;) {
        int row = 0, lines = bls_lines ();
        char head[160];
        bls_refresh (w);
        bls_erase (w);
        bls_attrset (w, BLS_A_BOLD);
        bls_mvaddstr (w, row++, 0, "Help for Interactive Commands");
        bls_attrset (w, BLS_A_NORMAL);
        snprintf (head, sizeof head, "Delay %.1f secs; cumulative time %s; secure mode %s.",
                  btop_set.delay_ms / 1000.0, btop_cumulative ? "On" : "Off", btop_set.secure ? "On" : "Off");
        bls_mvaddstr (w, row, 0, head);
        row += 2;
        for (int i = 0; btop_help[i] && row < lines - 1; i++) bls_mvaddstr (w, row++, 0, btop_help[i]);
        bls_mvaddstr (w, lines - 1, 0, "Type 'q' or <Esc> to continue");
        bls_refresh (w);
        int k = bls_getch ();
        if (k == 'q' || k == BL_KEY_ESC || k == BLS_KEY_NONE || k == 0x03 || k == '\r' || k == '\n'
            || k == BL_KEY_RET)
            return;
    }
}

/* f: which fields are shown, in what order, and the one to sort by. */
static void
btop_show_fields (struct btop_ui *ui)
{
    bls_win *w = bls_stdscr ();
    int at = 0, held = 0;
    bls_timeout (-1);
    for (int i = 0; i < BTOP_NFIELDS; i++)
        if (btop_set.order[i] == btop_sort_id (ui->sort)) at = i;
    for (;;) {
        int lines = bls_lines (), per = lines - 4 > 1 ? lines - 4 : 1;
        char cell[32], head[160];
        bls_refresh (w);
        bls_erase (w);
        snprintf (head, sizeof head, "Fields Management, sorted by %s",
                  btop_fields[btop_sort_id (ui->sort)].field);
        bls_mvaddstr (w, 0, 0, head);
        bls_mvaddstr (w, 1, 0, "  d or Space shows or hides a field, s sorts by it. Right picks it up, Up and");
        bls_mvaddstr (w, 2, 0, "  Down then move it, Left or Enter drops it. q or Esc ends.");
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
        case 'q': case 'a': case BL_KEY_ESC: case BLS_KEY_NONE: case 0x03: return;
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
            btop_sort_field = btop_set.order[at];
            ui->sort = btop_fields[btop_sort_field].sort;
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
    if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) return;
    btop_filter f = { .field = -1, .nocase = nocase };
    char *s = buf;
    if (*s == '!') { f.negate = 1; s++; }
    char *op = strpbrk (s, "=<>");
    if (!op) { snprintf (ui->msg, sizeof ui->msg, " The filter needs one of = < >"); return; }
    f.op = *op;
    *op = '\0';
    for (int id = 0; id < BTOP_NFIELDS; id++)
        if (!strcasecmp (s, btop_fields[id].field) && (f.field < 0 || !strcmp (s, btop_fields[id].field)))
            f.field = id;
    if (f.field < 0) { snprintf (ui->msg, sizeof ui->msg, " Unrecognized field name '%s'", s); return; }
    if (!op[1]) { snprintf (ui->msg, sizeof ui->msg, " The filter has no value"); return; }
    snprintf (f.text, sizeof f.text, "%.63s", op + 1);
    btop_set.filter[btop_set.nfilters++] = f;
}

static void
btop_list_filters (struct btop_ui *ui)
{
    size_t k = (size_t) snprintf (ui->msg, sizeof ui->msg, btop_set.nfilters ? " filters:" : " no filters");
    for (int i = 0; i < btop_set.nfilters && k < sizeof ui->msg; i++) {
        const btop_filter *f = &btop_set.filter[i];
        k += (size_t) snprintf (ui->msg + k, sizeof ui->msg - k, " '%s%s%c%s'", f->negate ? "!" : "",
                                btop_fields[f->field].field, f->op, f->text);
    }
}

/* L and &: bring the next row holding the text to the top. */
static void
btop_locate (struct btop_ui *ui, int again)
{
    if (!again && btop_ask (ui, "Locate string ", ui->find, sizeof ui->find) < 0) return;
    if (!ui->find[0]) return;
    for (int i = again ? ui->top + 1 : ui->top; i < ui->nview; i++) {
        char *line = NULL;
        size_t size = 0;
        FILE *fp = open_memstream (&line, &size);
        if (!fp) return;
        btop_put_line (fp, &ui->view[i], ui->sys.mem_total_kb, ui->ncpu, btop_ui_width (ui));
        fclose (fp);
        int hit = strstr (line, ui->find) != NULL;
        free (line);
        if (hit) { ui->top = i; return; }
    }
    snprintf (ui->msg, sizeof ui->msg, " %s\"%s\" not found", again ? "next " : "", ui->find);
}

static void
btop_signal_or_renice (struct btop_ui *ui, int renice)
{
    char prompt[96], buf[32];
    int pid, v;
    if (btop_set.secure) { snprintf (ui->msg, sizeof ui->msg, " Unavailable in secure mode"); return; }
    pid = ui->nview ? ui->view[ui->top].pid : 0;
    snprintf (prompt, sizeof prompt, "PID to %s [default pid = %d] ", renice ? "renice" : "signal/kill", pid);
    int got = btop_ask (ui, prompt, buf, sizeof buf);
    if (got < 0) return;
    if (got > 0 && btop_parse_int (buf, 1, INT_MAX, &pid) < 0) {
        snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        return;
    }
    if (pid <= 0) return;
    if (renice) {
        snprintf (prompt, sizeof prompt, "Renice PID %d to value ", pid);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) return;
        if (btop_parse_int (buf, -40, 40, &v) < 0) snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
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
    while (at < BTOP_NFIELDS && btop_set.order[at] != btop_sort_id (ui->sort)) at++;
    for (at += step; at >= 0 && at < BTOP_NFIELDS; at += step)
        if (btop_set.shown[btop_set.order[at]]) {
            btop_sort_field = btop_set.order[at];
            ui->sort = btop_fields[btop_sort_field].sort;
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

/* One key. 0: quit; 1: draw again; 2: take a new sample first. */
static int
btop_key (struct btop_ui *ui, int k)
{
    int page = ui->rows > 1 ? ui->rows - 1 : 1, v, ms;
    char buf[96], prompt[96];
    const char *unknown = " Unknown command - try 'h' for help";
    switch (k) {
    case 'q': case 0x03: return 0;
    case ' ': case '\r': case '\n': case BL_KEY_RET: return 2;
    case 'h': case '?': btop_show_help (); return 2;
    case 'f': btop_show_fields (ui); return 2;
    case 'l': btop_set.load = !btop_set.load; break;
    case 't': btop_next_view (&btop_set.tasks, &btop_set.cpu_graph); break;
    case 'm': btop_next_view (&btop_set.mem, &btop_set.mem_graph); break;
    case '1': btop_percpu = !btop_percpu; break;
    case 'c': btop_cmdline = !btop_cmdline; break;
    case 'i': btop_hide_idle = !btop_hide_idle; break;
    case 'V': btop_set.forest = !btop_set.forest; break;
    case 'R': btop_sort_reverse = !btop_sort_reverse; break;
    case 'x': btop_set.mark_column = !btop_set.mark_column; break;
    case 'y': btop_set.mark_running = !btop_set.mark_running; break;
    case 'b': btop_set.mark_reverse = !btop_set.mark_reverse; break;
    case 'z': btop_set.color = !btop_set.color; break;
    case 'B': btop_set.bold = !btop_set.bold; break;
    case 'j': btop_set.text_right = !btop_set.text_right; break;
    case 'J': btop_set.number_left = !btop_set.number_left; break;
    case 'C': btop_set.coordinates = !btop_set.coordinates; break;
    case '0': btop_set.blank_zeros = !btop_set.blank_zeros; break;
    case 'E': btop_mem_unit = (btop_mem_unit + 1) % 6; break;
    case 'e': btop_task_unit = ((btop_task_unit > 0 ? btop_task_unit : 0) + 1) % 5; break;
    case 'H':
        btop_threads = !btop_threads;
        snprintf (ui->msg, sizeof ui->msg, " Show threads %s", btop_threads ? "On" : "Off");
        return 2;
    case 'I':
        btop_set.irix = !btop_set.irix;
        snprintf (ui->msg, sizeof ui->msg, " Irix mode %s", btop_set.irix ? "On" : "Off");
        break;
    case 'S':
        btop_cumulative = !btop_cumulative;
        snprintf (ui->msg, sizeof ui->msg, " Cumulative time %s", btop_cumulative ? "On" : "Off");
        break;
    case 'M': ui->sort = BTOP_SORT_MEM; break;
    case 'N': ui->sort = BTOP_SORT_PID; break;
    case 'P': ui->sort = BTOP_SORT_CPU; break;
    case 'T': ui->sort = BTOP_SORT_TIME; break;
    case '<': btop_move_sort (ui, -1); break;
    case '>': btop_move_sort (ui, 1); break;
    case 'W': btop_rc_save (ui->sort, ui->msg, sizeof ui->msg); break;
    case 'o': btop_add_filter (ui, 1); break;
    case 'O': btop_add_filter (ui, 0); break;
    case 0x0f: btop_list_filters (ui); break;
    case '=':
        btop_set.nfilters = btop_set.user_on = btop_set.max_tasks = btop_hide_idle = ui->top = ui->npids = 0;
        break;
    case 'L': btop_locate (ui, 0); break;
    case '&': btop_locate (ui, 1); break;
    case 'k': btop_signal_or_renice (ui, 0); return 2;
    case 'r': btop_signal_or_renice (ui, 1); return 2;
    case 'u': case 'U':
        if (btop_ask (ui, "Which user (blank for all) ", buf, sizeof buf) >= 0
            && btop_set_user (buf, k == 'U') < 0)
            snprintf (ui->msg, sizeof ui->msg, " Invalid user");
        break;
    case 'n': case '#':
        snprintf (prompt, sizeof prompt, "Maximum tasks = %d, change to (0 is unlimited) ", btop_set.max_tasks);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) break;
        if (btop_parse_int (buf, INT_MIN + 1, INT_MAX, &v) < 0) snprintf (ui->msg, sizeof ui->msg, " Unacceptable integer");
        else if (v < 0) snprintf (ui->msg, sizeof ui->msg, " Invalid maximum");
        else btop_set.max_tasks = v;
        break;
    case 'd': case 's':
        if (btop_set.secure) { snprintf (ui->msg, sizeof ui->msg, " Unavailable in secure mode"); break; }
        snprintf (prompt, sizeof prompt, "Change delay from %.1f to ", btop_set.delay_ms / 1000.0);
        if (btop_ask (ui, prompt, buf, sizeof buf) <= 0) break;
        v = btop_parse_delay (buf, &ms);
        if (v == 0) btop_set.delay_ms = ms;
        else snprintf (ui->msg, sizeof ui->msg, v == -2 ? " Invalid delay" : " Unacceptable floating point");
        break;
    case BL_KEY_UP: ui->top--; break;
    case BL_KEY_DOWN: ui->top++; break;
    case BL_KEY_PGUP: ui->top -= page; break;
    case BL_KEY_PGDN: ui->top += page; break;
    case BL_KEY_HOME: ui->top = ui->skip = 0; break;
    case BL_KEY_END: ui->top = ui->nview - ui->rows; ui->skip = 0; break;
    case BL_KEY_LEFT: if (ui->skip) ui->skip--; break;
    case BL_KEY_RIGHT: {
        int shown = 0;
        for (int i = 0; i < BTOP_NFIELDS; i++) shown += btop_set.shown[i];
        if (ui->skip + 1 < shown) ui->skip++;
        break;
    }
    case BL_KEY_ESC: break;
    default: snprintf (ui->msg, sizeof ui->msg, "%s", unknown); break;
    }
    return 1;
}

static long long
btop_now_ms (void)
{
    struct timespec ts;
    clock_gettime (CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int
btop_run_interactive (btop_sort sort, int max_iters, int row_cap, int width,
                      const int *pids, int npids)
{
    struct btop_ui *ui = calloc (1, sizeof *ui);
    int rc = EXECUTION_FAILURE;
    if (ui) {
        ui->procs = calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
        ui->view = calloc (BTOP_MAX_PROCS, sizeof (btop_proc));
    }
    if (!ui || !ui->procs || !ui->view) { builtin_error ("out of memory"); goto out; }
    ui->sort = sort;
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
    int failed = bls_init ();
    bls_use_alt_screen (1);
    if (failed) { builtin_error ("failed tty get"); goto out; }

    /* A short first interval, so the first screen has CPU figures. */
    if (btop_ui_sample (ui) < 0) goto end;
    struct timespec first = { 0, 200 * 1000000L };
    nanosleep (&first, NULL);
    if (btop_ui_sample (ui) < 0) goto end;
    long long due = btop_now_ms () + btop_set.delay_ms;
    rc = EXECUTION_SUCCESS;
    for (int iter = 1;; iter++) {
        btop_draw (ui, bls_stdscr ());
        if (max_iters > 0 && iter >= max_iters) break;
        long long left = due - btop_now_ms ();
        bls_timeout (left < 0 ? 0 : left > INT_MAX ? INT_MAX : (int) left);
        int k = bls_getch (), what = 1;
        if (k == BLS_KEY_NONE) break;       /* end of input */
        if (k == BLS_ERR) {
            /* The delay ran out, or the terminal was resized. */
            if (btop_now_ms () >= due) what = 2;
        } else {
            int delay = btop_set.delay_ms;
            what = btop_key (ui, k);
            if (btop_set.delay_ms != delay) due = btop_now_ms () + btop_set.delay_ms;
        }
        if (!what) break;
        if (what == 2) {
            if (btop_ui_sample (ui) < 0) { rc = EXECUTION_FAILURE; break; }
            due = btop_now_ms () + btop_set.delay_ms;
        }
    }
end:
    bls_end ();
    sigaction (SIGWINCH, &old_winch, NULL);
    sigaction (SIGTERM, &old_term, NULL);
    sigaction (SIGHUP, &old_hup, NULL);
out:
    if (ui) { free (ui->procs); free (ui->view); }
    free (ui);
    return rc;
}

int
top_builtin (WORD_LIST *list)
{
    int       once = 0, batch = 0;
    int       iters = 0;
    btop_sort sort = BTOP_SORT_CPU;
    int       row_cap = 0, width = 0;
    int       pids[64], npids = 0;

    btop_defaults ();
    /* The saved configuration comes first, the options change it; --once
       has its own layout and does not read it. */
    for (WORD_LIST *l = list; l; l = l->next)
        if (!strcmp (l->word->word, "--once")) once = 1;
    if (!once && btop_rc_load (&sort) < 0) return EXECUTION_FAILURE;
    /* Every argument error is status 1, as procps top's error_exit and
       getopt usage are (r97-a1-004); --help keeps the builtin status 2. */
    while (list) {
        const char *w = list->word->word;
        if (!w || !*w || w[0] != '-') break;
        if (!w[1]) { builtin_error ("unknown option: %s", w); return EXECUTION_FAILURE; }

        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--once")) { once = 1; list = list->next; continue; }
        if (!strcmp (w, "--batch")) { batch = 1; list = list->next; continue; }
        if (!strcmp (w, "--help")) {
            extern char *top_doc[];
            for (char **dp = top_doc; *dp; dp++) puts (*dp);
            return EX_USAGE;
        }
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
            const char *sc = NULL;
            for (int k = 0; lmap[k]; k += 2)
                if (strlen (lmap[k]) == nl && !strncmp (w + 2, lmap[k], nl)) sc = lmap[k + 1];
            if (!sc || (eq && strchr ("bcHiShOV1s", *sc))) {
                builtin_error ("unrecognized option '%s'", w);
                return EXECUTION_FAILURE;
            }
            snprintf (synth, sizeof synth, "-%s%s", sc, eq ? eq + 1 : "");
            if (eq && !eq[1] && *sc != 'w') {
                builtin_error ("option '--%.*s' requires an argument", (int) nl, w + 2);
                return EXECUTION_FAILURE;
            }
            w = synth;
        }
        /* Short options cluster (-bn1, -b -n 1, -d0.5) as procps allows. */
        for (int i = 1; w[i]; i++) {
            char c = w[i];
            if (c == 'b') { batch = 1; continue; }
            if (c == 'c') { btop_cmdline = !btop_cmdline; continue; }
            if (c == 'H') { btop_threads = !btop_threads; continue; }
            if (c == 'i') { btop_hide_idle = !btop_hide_idle; continue; }
            if (c == 'S') { btop_cumulative = !btop_cumulative; continue; }
            if (c == 's') { btop_set.secure = 1; continue; }
            if (c == '1') { btop_percpu = !btop_percpu; continue; }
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
                return EX_USAGE;
            }
            if (!strchr ("ndorwpuUEe", c)) { builtin_error ("unknown option: -%c", c); return EXECUTION_FAILURE; }
            const char *v = NULL;
            if (w[i + 1]) v = w + i + 1;
            else if (c == 'w') {
                /* -w takes an optional number */
                if (list->next && list->next->word->word[0] != '-') {
                    list = list->next; v = list->word->word;
                }
            } else if (list->next) { list = list->next; v = list->word->word; }
            else {
                static const char *const need[] = { "n", "COUNT", "d", "SEC", "o", "COLUMN",
                    "r", "N", "p", "PID", "u", "USER", "U", "USER", "E", "UNIT", "e", "UNIT", NULL };
                const char *what = "VALUE";
                for (int k = 0; need[k]; k += 2) if (need[k][0] == c) what = need[k + 1];
                builtin_error ("-%c requires %s", c, what);
                return EXECUTION_FAILURE;
            }
            switch (c) {
            case 'n':
                /* A supplied count is at least 1. 0 used to mean "until
                   killed", so `top -b -n 0` never returned. Omitting -n
                   still leaves iters at 0, which means until killed. */
                if (btop_parse_int (v, 1, INT_MAX, &iters) < 0) { builtin_error ("invalid count: %s", v); return EXECUTION_FAILURE; }
                break;
            case 'd': {
                int bad = btop_parse_delay (v, &btop_set.delay_ms);
                if (bad == -2) builtin_error ("-d requires positive argument");
                else if (bad) builtin_error ("bad delay interval '%s'", v);
                if (bad) return EXECUTION_FAILURE;
                break;
            }
            case 'o':
                if (btop_parse_sort (v, &sort) < 0) {
                    builtin_error ("unrecognized field name '%s'", v);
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
                    if (end == q || pid <= 0 || pid > INT_MAX || (*end && *end != ',') || npids == 64) {
                        builtin_error ("invalid PID list: %s", v); return EXECUTION_FAILURE;
                    }
                    pids[npids++] = (int) pid;
                    q = *end ? end + 1 : end;
                }
                break;
            }
            case 'u': case 'U':
                if (!*v || btop_set_user (v, c == 'U') < 0) { builtin_error ("invalid user: %s", v); return EXECUTION_FAILURE; }
                break;
            }
            break;   /* the value used the rest of this word */
        }
        list = list->next;
    }

    if (list) { builtin_error ("unexpected operand: %s", list->word->word); return EXECUTION_FAILURE; }
    /* Previous samples belong only to this invocation, including failure paths. */
    btop_prev_n = 0; btop_prev_total = 0;
    int rc;
    if (once) {
        /* --once: the bash-os snapshot layout; -n caps rows there. */
        if (iters > 0 && (row_cap == 0 || iters < row_cap))
            row_cap = iters;
        rc = btop_run_once (sort, row_cap);
    } else if (batch) {
        if (!width) {
            const char *cols = getenv ("COLUMNS");
            if (!cols || btop_parse_int (cols, 3, 512, &width) < 0) width = 80;
        }
        rc = btop_run_batch (sort, iters, row_cap ? row_cap : btop_set.max_tasks, width, pids, npids);
    } else {
        rc = btop_run_interactive (sort, iters, row_cap, width, pids, npids);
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
