/* bashps.c — procps-shaped ps(1) via /proc walking.
 *
 *   bashps [-efFjlLy] [-o KEY,...] [-p PIDLIST] [PID...]
 *   bashps [aux] [j|l|u] [PID...]
 *
 * Output keys, the -f/-F/-l/-j formats and the BSD u/j/l formats follow
 * procps ps(1) (STANDARD FORMAT SPECIFIERS) and the observed procps-ng
 * column layout. BASHOS_PROC_ROOT names another /proc for tests.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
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
#include <ctype.h>
#include <dirent.h>
#include <langinfo.h>
#include <pwd.h>
#include <grp.h>
#include <strings.h>
#include <sys/stat.h>
#if defined (__linux__)
#  include <sys/sysmacros.h>
#endif
#include <time.h>

#include "loadables.h"
#include "env.h"
#include "pid-width.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

/* procps parses the options twice: a command line that fails as SysV
   syntax is read again with every dash-prefixed word taken as BSD
   options (`ps -aux` as `ps aux`), and only when that fails too is the
   first error reported. The first two passes are quiet. */
static int bps_quiet, bps_force_bsd, bps_parsing;
#define builtin_error(...) (bps_quiet ? (void) 0 : builtin_error (__VA_ARGS__))
#define builtin_usage() (bps_quiet ? (void) 0 : builtin_usage ())

#define BPS_BUF 4096
#define BPS_MAX_COLS 64
#define BPS_PATH_MAX 1024
#define BPS_TEXT     4608   /* one formatted cell */

typedef struct {
    int pid, ppid, pgrp, sid;
    int   lwp;               /* thread id (-L), else the pid */
    int   tty_nr;            /* /proc/[pid]/stat field 7 */
    int   tpgid;             /* /proc/[pid]/stat field 8  (for STAT '+') */
    uid_t uid;               /* effective */
    uid_t ruid, suid, fsuid;
    gid_t egid, rgid, sgid, fsgid;
    unsigned long flags;     /* field 9 */
    long  priority;          /* field 18 */
    long  processor;         /* field 39 */
    long  rt_priority;       /* field 40 */
    long  policy;            /* field 41 */
    char  state;
    char  comm[64];
    char  args[4096];          /* procps shows long command lines whole */
    long  starttime_ticks;   /* /proc/[pid]/stat field 22 */
    long  utime, stime;
    long  cutime, cstime;    /* fields 16 and 17: waited-for children */
    long  nice;              /* field 19 (for STAT '<' / 'N') */
    long  num_threads;       /* field 20 (for STAT 'l') */
    long  vmlck_kb;          /* /proc/[pid]/status VmLck  (for STAT 'L') */
    long  vmrss_kb;          /* /proc/[pid]/status VmRSS, or -1 if absent */
    long  rss_pages;
    long  vsize_bytes;
    long  maj_flt;           /* field 12 */
    long  min_flt;           /* field 10 */
    unsigned long long start_code, end_code, start_stack;   /* fields 26-28 */
    unsigned long long sig_pnd, sig_blk, sig_ign, sig_cgt;  /* status masks */
} bps_proc;

static const char *
bps_proc_root (void)
{
    return bos_env ("BASHOS_PROC_ROOT", "/proc");
}

static int
bps_proc_path (char *buf, size_t bufsz, const char *name)
{
    int n = snprintf (buf, bufsz, "%s/%s", bps_proc_root (), name);
    return (n < 0 || (size_t)n >= bufsz) ? -1 : 0;
}

static int
bps_proc_pid_path (char *buf, size_t bufsz, int pid, const char *name)
{
    char rel[64];
    int n = snprintf (rel, sizeof rel, "%d/%s", pid, name);
    if (n < 0 || (size_t)n >= sizeof rel)
        return -1;
    return bps_proc_path (buf, bufsz, rel);
}

/* Make S printable the way procps ps does, in place.  Single-byte locales
   turn control bytes into '.' and bytes above 0x7e into '?'.  UTF-8 locales
   keep valid sequences and turn control bytes, C1 controls and invalid
   bytes into one '?' each, and U+FFFE/U+FFFF into a single '?'. */
static void
bps_escape (char *s)
{
    const char *set = nl_langinfo (CODESET);
    int utf8 = set && (!strcasecmp (set, "UTF-8") || !strcasecmp (set, "utf8"));
    unsigned char *r = (unsigned char *) s, *w = (unsigned char *) s;

    while (*r) {
        unsigned char c = *r;
        if (!utf8) {
            *w++ = c < 0x20 || c == 0x7f ? '.' : c > 0x7e ? '?' : c;
            r++;
            continue;
        }
        if (c < 0x80) {
            *w++ = c < 0x20 || c == 0x7f ? '?' : c;
            r++;
            continue;
        }
        int len = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3
                : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
        unsigned char lo = 0x80, hi = 0xbf;
        if (c == 0xe0) lo = 0xa0;
        else if (c == 0xed) hi = 0x9f;
        else if (c == 0xf0) lo = 0x90;
        else if (c == 0xf4) hi = 0x8f;
        int ok = len > 0 && r[1] >= lo && r[1] <= hi;
        for (int i = 2; ok && i < len; i++)
            ok = r[i] >= 0x80 && r[i] <= 0xbf;
        if (!ok) {
            *w++ = '?';
            r++;
        } else if (c == 0xc2 && r[1] <= 0x9f) {
            *w++ = '?'; *w++ = '?';
            r += 2;
        } else if (c == 0xef && r[1] == 0xbf && (r[2] == 0xbe || r[2] == 0xbf)) {
            *w++ = '?';
            r += 3;
        } else {
            for (int i = 0; i < len; i++) *w++ = *r++;
        }
    }
    *w = '\0';
}

/* /proc/PID/NAME, or /proc/PID/task/TID/NAME for one thread (TID > 0). */
static int
bps_proc_task_path (char *buf, size_t bufsz, int pid, int tid, const char *name)
{
    char rel[96];
    if (tid <= 0)
        return bps_proc_pid_path (buf, bufsz, pid, name);
    int n = snprintf (rel, sizeof rel, "%d/task/%d/%s", pid, tid, name);
    if (n < 0 || (size_t)n >= sizeof rel)
        return -1;
    return bps_proc_path (buf, bufsz, rel);
}

/* Read all of /proc/PID/stat (or one thread's, TID > 0) into buf and slot
   fields. Returns 0 on success. The `comm` field is in `()` parens and may
   contain spaces; we anchor on the LAST `)` to find the rest of the line. */
static int
bps_read_task (int pid, int tid, bps_proc *p)
{
    char path[BPS_PATH_MAX];
    if (bps_proc_task_path (path, sizeof path, pid, tid, "stat") < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[BPS_BUF];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    /* Find last `)` to skip past comm. */
    char *last = strrchr (buf, ')');
    if (!last) return -1;
    /* Extract comm: between first '(' and last ')'. */
    char *first = strchr (buf, '(');
    if (!first || first > last) return -1;
    size_t clen = (size_t) (last - first - 1);
    if (clen >= sizeof p->comm) clen = sizeof p->comm - 1;
    memcpy (p->comm, first + 1, clen);
    p->comm[clen] = '\0';
    bps_escape (p->comm);

    p->pid = pid;
    p->lwp = tid > 0 ? tid : pid;
    /* Skip past `) ` and parse the rest. Field 3 = state. */
    char *rest = last + 2;
    /* Layout per proc(5):
       (3) state, (4) ppid, (5) pgrp, (6) session, (7) tty_nr, (8) tpgid,
       (9) flags ... (14) utime, (15) stime, (18) priority, (19) nice,
       (20) num_threads, ... (22) starttime, (23) vsize, (24) rss.
       We capture tpgid/nice/num_threads for the procps STAT flag chars. */
    /* Numeric fields from (4) on; records may stop after (24). */
    long long f[53];
    memset (f, 0, sizeof f);
    if (!*rest) return -1;
    p->state = *rest;
    char *q = rest + 1;
    int nf;
    for (nf = 4; nf < 53; nf++) {
        while (*q == ' ') q++;
        if (!*q || *q == '\n') break;
        char *e;
        f[nf] = strtoll (q, &e, 10);
        if (e == q) return -1;
        q = e;
    }
    if (nf < 25) return -1;
    p->ppid = (int) f[4]; p->pgrp = (int) f[5]; p->sid = (int) f[6];
    p->tty_nr = (int) f[7]; p->tpgid = (int) f[8];
    p->flags = (unsigned long) f[9];
    p->utime = (long) f[14]; p->stime = (long) f[15];
    p->cutime = (long) f[16]; p->cstime = (long) f[17];
    p->priority = (long) f[18]; p->nice = (long) f[19]; p->num_threads = (long) f[20];
    p->starttime_ticks = (long) f[22]; p->vsize_bytes = (long) f[23]; p->rss_pages = (long) f[24];
    p->processor = (long) f[39]; p->rt_priority = (long) f[40]; p->policy = (long) f[41];
    p->maj_flt = (long) f[12];
    p->min_flt = (long) f[10];
    p->start_code = (unsigned long long) f[26]; p->end_code = (unsigned long long) f[27];
    p->start_stack = (unsigned long long) f[28];
    p->vmrss_kb = -1;

    /* uid: read /proc/PID/status. */
    if (bps_proc_task_path (path, sizeof path, pid, tid, "status") < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char sbuf[BPS_BUF];
        ssize_t sn = read (fd, sbuf, sizeof sbuf - 1);
        close (fd);
        if (sn > 0) {
            sbuf[sn] = '\0';
            char *u = strstr (sbuf, "\nUid:");
            if (u) {
                u++;
            } else if (strncmp (sbuf, "Uid:", 4) == 0) {
                u = sbuf;
            }
            if (u) {
                long uid_val = 0, ruid_val = 0, suid_val = 0, fsuid_val = 0;
                u += 4;
                while (*u == ' ' || *u == '\t') u++;
                int nu = sscanf (u, "%ld %ld %ld %ld", &ruid_val, &uid_val, &suid_val, &fsuid_val);
                if (nu < 3) suid_val = uid_val;
                if (nu < 4) fsuid_val = uid_val;
                p->uid = (uid_t) uid_val;
                p->ruid = (uid_t) ruid_val;
                p->suid = (uid_t) suid_val;
                p->fsuid = (uid_t) fsuid_val;
            }
            char *gl = strstr (sbuf, "\nGid:");
            if (gl) {
                long g[4] = { 0, 0, 0, 0 };
                int ng = sscanf (gl + 5, "%ld %ld %ld %ld", &g[0], &g[1], &g[2], &g[3]);
                for (int i = ng < 0 ? 0 : ng; i < 4; i++) g[i] = i ? g[1] : 0;
                p->rgid = (gid_t) g[0]; p->egid = (gid_t) g[1];
                p->sgid = (gid_t) g[2]; p->fsgid = (gid_t) g[3];
            }
            /* VmLck: locked pages -> STAT 'L' (rarely nonzero). Never the
               first status line (Name: is), so anchoring on '\n' is safe. */
            char *vl = strstr (sbuf, "\nVmLck:");
            if (vl) sscanf (vl + 7, "%ld", &p->vmlck_kb);
            /* procps reports RSS from VmRSS; stat's rss field can lag
               behind it by the kernel's per-CPU counter batches. */
            /* Signal masks for BSD s and the -o signal keys; pending is
               what the thread and the process have pending. */
            static const char *const masks[] = { "\nSigPnd:", "\nShdPnd:", "\nSigBlk:",
                                                  "\nSigIgn:", "\nSigCgt:" };
            unsigned long long mv[5] = { 0, 0, 0, 0, 0 };
            for (int mi = 0; mi < 5; mi++) {
                char *m = strstr (sbuf, masks[mi]);
                if (m) mv[mi] = strtoull (m + 8, NULL, 16);
            }
            p->sig_pnd = mv[0] | mv[1]; p->sig_blk = mv[2];
            p->sig_ign = mv[3]; p->sig_cgt = mv[4];
            char *vr = strstr (sbuf, "\nVmRSS:");
            if (vr && sscanf (vr + 7, "%ld", &p->vmrss_kb) != 1) p->vmrss_kb = -1;
        }
    }

    /* args: /proc/PID/cmdline (NUL-separated argv). */
    if (bps_proc_pid_path (path, sizeof path, pid, "cmdline") < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t an = read (fd, p->args, sizeof p->args - 1);
        close (fd);
        if (an > 0) {
            /* Like procps, trailing NULs (padding left by a process that
               shortened its own command line) are dropped, and the
               separators and newlines before them read as spaces. */
            ssize_t len = an;
            while (len > 0 && p->args[len - 1] == '\0') len--;
            for (ssize_t i = 0; i < len; i++)
                if (p->args[i] == '\0' || p->args[i] == '\n') p->args[i] = ' ';
            p->args[len] = '\0';
            bps_escape (p->args);
        } else {
            /* Kernel threads have empty cmdline — fall back to [comm]. */
            snprintf (p->args, sizeof p->args, "[%s]", p->comm);
        }
    } else {
        snprintf (p->args, sizeof p->args, "[%s]", p->comm);
    }
    return 0;
}

static int
bps_read_stat (int pid, bps_proc *p)
{
    return bps_read_task (pid, 0, p);
}

static long
bps_rss_kb (const bps_proc *p)
{
    long page_size = sysconf (_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    return p->vmrss_kb >= 0 ? p->vmrss_kb : p->rss_pages * page_size / 1024;
}

/* Static glibc cannot safely load NSS modules from a different host libc. */
static struct passwd *
bps_lookup_user (const char *name, uid_t uid)
{
#if defined (BASHOS_STATIC) && defined (__GLIBC__)
    FILE *accounts = fopen ("/etc/passwd", "r");
    struct passwd *entry = NULL;
    if (accounts) {
        while ((entry = fgetpwent (accounts)) != NULL)
            if (name ? strcmp (entry->pw_name, name) == 0 : entry->pw_uid == uid)
                break;
        fclose (accounts);
    }
    return entry;
#else
    return name ? getpwnam (name) : getpwuid (uid);
#endif
}

static int bps_bsd_n, bps_bsd_c, bps_bsd_e, bps_m_row;
static size_t bps_sample_row;
/* --cumulative (BSD S): bsdtime, %cpu, c and cp add the CPU time of
   waited-for children. --signames: signal masks as names. -D: the lstart
   strftime format (r85-a3-013). */
static int bps_cumulative, bps_signames, bps_short_masks;
static char bps_lstart_fmt[256];

static const char *
bps_user (uid_t uid)
{
    static char buf[32];
    struct passwd *pw = bps_bsd_n ? NULL : bps_lookup_user (NULL, uid);
    if (pw) return pw->pw_name;
    snprintf (buf, sizeof buf, "%u", (unsigned) uid);
    return buf;
}

static void bps_usage_error (const char *msg);
static int
bps_parse_pid_operand (const char *s, int *pidp)
{
    char *end = NULL;
    long n;

    if (s == NULL || *s == '\0') {
        bps_usage_error ("process ID list syntax error");
        return -1;
    }

    errno = 0;
    n = strtol (s, &end, 10);
    if (end == s || *end != '\0' || (!errno && n < 0)) {
        bps_usage_error ("process ID list syntax error");
        return -1;
    }
    /* procps: a PID outside 1..2^31-1 is out of range (r96-a3-002). */
    if (errno || n < 1 || n > INT_MAX) {
        bps_usage_error ("process ID out of range");
        return -1;
    }

    *pidp = (int) n;
    return 0;
}

static int
bps_add_pid_operand (const char *s, int *explicit_pids, int *n_pids, int max_pids)
{
    if (*n_pids >= max_pids) {
        builtin_error ("too many PIDs");
        builtin_usage ();
        return -1;
    }
    if (bps_parse_pid_operand (s, &explicit_pids[*n_pids]) < 0)
        return -1;
    (*n_pids)++;
    return 0;
}

static int
bps_add_pid_list (const char *s, int *explicit_pids, int *n_pids, int max_pids)
{
    const char *p = s;

    if (!s || !*s) {
        bps_usage_error ("process ID list syntax error");
        return -1;
    }
    while (*p) {
        size_t len = strcspn (p, ", \t");
        char buf[64], *end;
        long v;

        if (len == 0 && *p == ',') {
            bps_usage_error ("improper list");
            return -1;
        }
        if (len == 0) { p++; continue; }
        if (len >= sizeof buf) len = sizeof buf - 1;
        memcpy (buf, p, len);
        buf[len] = '\0';
        errno = 0;
        v = strtol (buf, &end, 10);
        if (*end || end == buf) {
            bps_usage_error ("process ID list syntax error");
            return -1;
        }
        /* procps parse_pid: 0, a negative number and anything above
           2^31-1 are out of range, for -p/-q/--pid, -s/--sid and --ppid
           alike (r96-a3-002). */
        if (errno || v < 1 || v > INT_MAX) {
            bps_usage_error ("process ID out of range");
            return -1;
        }
        if (*n_pids >= max_pids) {
            builtin_error ("too many PIDs");
            return -1;
        }
        explicit_pids[(*n_pids)++] = (int) v;
        p += len;
        if (*p == ',' && (p[1] == '\0' || p[1] == ',')) {
            bps_usage_error ("improper list");
            return -1;
        }
        if (*p) p++;
    }
    return 0;
}

/* Convert /proc/PID/stat start ticks using btime from the current proc root. */
static int
bps_start_localtime (long ticks_since_boot, struct tm *tm_start)
{
    time_t btime = 0;
    {
        char path[BPS_PATH_MAX];
        if (bps_proc_path (path, sizeof path, "stat") == 0) {
            FILE *f = fopen (path, "r");
            if (f) {
                char line[256];
                long v;
                while (fgets (line, sizeof line, f))
                    if (sscanf (line, "btime %ld", &v) == 1) { btime = (time_t) v; break; }
                fclose (f);
            }
        }
    }
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    if (btime == 0) return 0;
    time_t start = btime + ticks_since_boot / hz;
    return localtime_r (&start, tm_start) != NULL;
}

/* STIME displays HH:MM for today's processes and MMMDD for older ones. */
static void
bps_fmt_stime (long ticks_since_boot, char *buf, size_t bufsz)
{
    time_t now = time (NULL);
    struct tm tm_start, tm_now;
    if (!bps_start_localtime (ticks_since_boot, &tm_start) ||
        !localtime_r (&now, &tm_now))
        { snprintf (buf, bufsz, "?"); return; }
    if (tm_start.tm_year == tm_now.tm_year && tm_start.tm_yday == tm_now.tm_yday)
        strftime (buf, bufsz, "%H:%M", &tm_start);
    else
        strftime (buf, bufsz, "%b%d", &tm_start);
}

static void
bps_fmt_lstart (long ticks_since_boot, char *buf, size_t bufsz)
{
    struct tm tm_start;
    tzset ();
    if (!bps_start_localtime (ticks_since_boot, &tm_start) ||
        strftime (buf, bufsz, bps_lstart_fmt[0] ? bps_lstart_fmt : "%a %b %e %H:%M:%S %Y",
                  &tm_start) == 0)
        snprintf (buf, bufsz, "?");
}

/* Build the procps STAT string: the run-state char followed by mode flags
   in procps' fixed order ( <|N , L , s , l , + ). Matches ps(1)'s pr_stat():
     <  nice < 0      N  nice > 0       L  VmLck > 0
     s  session leader (session == pid)  l  multithreaded (nlwp > 1)
     +  pgrp == tpgid (foreground process group). */
static void
bps_build_stat (const bps_proc *p, char *buf, size_t bufsz)
{
    size_t i = 0;
    if (i + 1 < bufsz) buf[i++] = p->state;
    if (p->nice < 0)      { if (i + 1 < bufsz) buf[i++] = '<'; }
    else if (p->nice > 0) { if (i + 1 < bufsz) buf[i++] = 'N'; }
    if (p->vmlck_kb > 0)        { if (i + 1 < bufsz) buf[i++] = 'L'; }
    if (p->sid == p->pid)       { if (i + 1 < bufsz) buf[i++] = 's'; }
    if (p->num_threads > 1)     { if (i + 1 < bufsz) buf[i++] = 'l'; }
    if (p->pgrp == p->tpgid)    { if (i + 1 < bufsz) buf[i++] = '+'; }
    buf[i] = '\0';
}

/* Resolve a controlling tty by kernel device number, preferring a matching
   /proc/PID/fd link and then the ordinary device directories. */
static void
bps_tty_name (const bps_proc *p, char *out, size_t size)
{
    snprintf (out, size, "?");
#if defined (__linux__)
    if (!p->tty_nr) return;
    unsigned int n = (unsigned int) p->tty_nr;
    unsigned int want_major = (n >> 8) & 0xfff;
    unsigned int want_minor = (n & 0xff) | ((n >> 12) & 0xfff00);
    char path[BPS_PATH_MAX], name[BPS_PATH_MAX];
    struct stat st;
    for (int fd = 0; fd < 3; fd++) {
        char rel[16];
        snprintf (rel, sizeof rel, "fd/%d", fd);
        if (bps_proc_pid_path (path, sizeof path, p->pid, rel) < 0 ||
            stat (path, &st) < 0 || !S_ISCHR (st.st_mode) ||
            major (st.st_rdev) != want_major || minor (st.st_rdev) != want_minor)
            continue;
        ssize_t len = readlink (path, name, sizeof name - 1);
        if (len <= 0 || (size_t) len >= sizeof name - 1) continue;
        name[len] = '\0';
        if (strncmp (name, "/dev/", 5) == 0) {
            snprintf (out, size, "%s", name + 5);
            return;
        }
    }
    const char *dirs[] = { "/dev/pts", "/dev" };
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        DIR *dir = opendir (dirs[i]);
        if (!dir) continue;
        struct dirent *de;
        while ((de = readdir (dir)) != NULL) {
            if (de->d_name[0] == '.') continue;
            int len = snprintf (path, sizeof path, "%s/%s", dirs[i], de->d_name);
            if (len < 0 || (size_t) len >= sizeof path || stat (path, &st) < 0 ||
                !S_ISCHR (st.st_mode) || major (st.st_rdev) != want_major ||
                minor (st.st_rdev) != want_minor) continue;
            snprintf (out, size, "%s%s", i == 0 ? "pts/" : "", de->d_name);
            closedir (dir);
            return;
        }
        closedir (dir);
    }
#endif
}

static double bps_cpu_percent (const bps_proc *p);
static long bps_elapsed (const bps_proc *p);
static double bps_mem_percent (const bps_proc *p);

/* procps etime: [[DD-]hh:]mm:ss. */
static void
bps_fmt_etime (long secs, char *buf, size_t bufsz)
{
    long d = secs / 86400, h = secs / 3600 % 24, m = secs / 60 % 60, sec = secs % 60;
    if (d) snprintf (buf, bufsz, "%ld-%02ld:%02ld:%02ld", d, h, m, sec);
    else if (h) snprintf (buf, bufsz, "%02ld:%02ld:%02ld", h, m, sec);
    else snprintf (buf, bufsz, "%02ld:%02ld", m, sec);
}

static long
bps_mem_total_kb (void)
{
    long mem_total = 0;

    char path[BPS_PATH_MAX];
    if (bps_proc_path (path, sizeof path, "meminfo") == 0) {
        FILE *f = fopen (path, "r");
        if (f) {
            char line[256];
            long v;
            while (fgets (line, sizeof line, f)) {
                if (sscanf (line, "MemTotal: %ld kB", &v) == 1) {
                    mem_total = v;
                    break;
                }
            }
            fclose (f);
        }
    }

    return mem_total;
}

static void
bps_fmt_aux_time (long ticks, char *buf, size_t bufsz)
{
    long ticks_per_sec = sysconf (_SC_CLK_TCK);
    if (ticks_per_sec <= 0) ticks_per_sec = 100;
    long total_secs = ticks / ticks_per_sec;
    snprintf (buf, bufsz, "%3ld:%02ld", total_secs / 60, total_secs % 60);
}

/* Procps reports lifetime CPU usage, truncated to one decimal place. */
static double
bps_cpu_percent (const bps_proc *p)
{
    char path[BPS_PATH_MAX];
    double uptime = 0.0;
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    if (bps_proc_path (path, sizeof path, "uptime") == 0) {
        FILE *f = fopen (path, "r");
        if (f) { if (fscanf (f, "%lf", &uptime) != 1) uptime = 0.0; fclose (f); }
    }
    double elapsed = uptime - (double) p->starttime_ticks / hz;
    if (elapsed <= 0.0) return 0.0;
    double ticks = (double) p->utime + p->stime;
    if (bps_cumulative) ticks += (double) p->cutime + p->cstime;
    double tenths = ticks * 1000.0 / hz / elapsed;
    if (tenths > 999999.0) tenths = 999999.0;
    return (long) tenths / 10.0;
}

static double
bps_uptime (void)
{
    char path[BPS_PATH_MAX];
    double uptime = 0.0;
    if (bps_proc_path (path, sizeof path, "uptime") == 0) {
        FILE *f = fopen (path, "r");
        if (f) { if (fscanf (f, "%lf", &uptime) != 1) uptime = 0.0; fclose (f); }
    }
    return uptime;
}

/* Whole seconds since the process started (procps etimes). */
static long
bps_elapsed (const bps_proc *p)
{
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    double elapsed = bps_uptime () - (double) p->starttime_ticks / hz;
    return elapsed > 0.0 ? (long) elapsed : 0;
}

/* Resident share of MemTotal, truncated to one decimal place like procps. */
static double
bps_mem_percent (const bps_proc *p)
{
    long rss_kb = bps_rss_kb (p), mem_total = bps_mem_total_kb ();
    if (mem_total <= 0 || rss_kb <= 0) return 0.0;
    return (long) ((double) rss_kb * 1000.0 / (double) mem_total) / 10.0;
}

/* procps shows a defunct marker in argument columns even when the kernel
   cmdline is empty; the command-name column stays the bare name. */
static void
bps_command (const bps_proc *p, int arguments, char *buf, size_t size)
{
    if (arguments && bps_bsd_c)
        arguments = 0;
    if (arguments && p->state == 'Z')
        snprintf (buf, size, "[%s] <defunct>", p->comm);
    else
        snprintf (buf, size, "%s", arguments ? (p->args[0] ? p->args : p->comm) : p->comm);
    /* BSD e: the environment follows the command. */
    if (bps_bsd_e && (arguments || bps_bsd_c)) {
        char path[64];
        snprintf (path, sizeof path, "/proc/%d/environ", p->pid);
        FILE *f = fopen (path, "re");
        if (f) {
            size_t at = strlen (buf);
            int c, sep = 1;
            while (at + 1 < size && (c = getc (f)) != EOF) {
                if (sep) { buf[at++] = ' '; sep = 0; if (at + 1 >= size) break; }
                if (c == '\0') sep = 1;
                else buf[at++] = (char) c;
            }
            buf[at] = '\0';
            fclose (f);
        }
    }
}

/* -u/-U USERLIST: comma or blank separated names or numeric IDs. */
static int
bps_add_user_list (const char *s, uid_t *uids, int *n, int max)
{
    char *copy = strdup (s);
    if (!copy) { builtin_error ("out of memory"); return -1; }
    int rc = 0, any = 0;
    for (char *save = NULL, *tok = strtok_r (copy, ", \t", &save); tok;
         tok = strtok_r (NULL, ", \t", &save)) {
        struct passwd *pw = bps_lookup_user (tok, 0);
        uid_t uid;
        if (pw) uid = pw->pw_uid;
        else {
            char *end;
            errno = 0;
            unsigned long v = strtoul (tok, &end, 10);
            if (errno || *end || end == tok || tok[0] == '-' || (uid_t) v != v) {
                bps_usage_error ("user name does not exist");
                rc = -1;
                break;
            }
            uid = (uid_t) v;
        }
        if (*n >= max) { builtin_error ("too many users"); rc = -1; break; }
        uids[(*n)++] = uid;
        any = 1;
    }
    if (rc == 0 && !any) { builtin_error ("list of users must follow -u"); rc = -1; }
    free (copy);
    return rc;
}


/* -G/--group/--Group LIST: comma or blank separated group names or numeric IDs. */
static int
bps_add_group_list (const char *s, gid_t *gids, int *n, int max)
{
    char *copy = strdup (s);
    if (!copy) { builtin_error ("out of memory"); return -1; }
    int rc = 0, any = 0;
    for (char *save = NULL, *tok = strtok_r (copy, ", \t", &save); tok;
         tok = strtok_r (NULL, ", \t", &save)) {
        struct group *gr = getgrnam (tok);
        gid_t gid;
        if (gr) gid = gr->gr_gid;
        else {
            char *end;
            errno = 0;
            unsigned long v = strtoul (tok, &end, 10);
            if (errno || *end || end == tok || tok[0] == '-' || (gid_t) v != v) {
                bps_usage_error ("group name does not exist");
                rc = -1;
                break;
            }
            gid = (gid_t) v;
        }
        if (*n >= max) { builtin_error ("too many groups"); rc = -1; break; }
        gids[(*n)++] = gid;
        any = 1;
    }
    if (rc == 0 && !any) { bps_usage_error ("list of real groups must follow -G"); rc = -1; }
    free (copy);
    return rc;
}

static int
bps_uid_in (uid_t uid, const uid_t *uids, int n)
{
    for (int i = 0; i < n; i++)
        if (uids[i] == uid) return 1;
    return 0;
}

/* A growable list of selected processes (threads with -L). */
typedef struct { bps_proc *v; size_t n, cap; } bps_list;

static int
bps_list_add (bps_list *l, const bps_proc *p)
{
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 256;
        bps_proc *v = realloc (l->v, cap * sizeof *v);
        if (!v) { builtin_error ("out of memory"); return -1; }
        l->v = v; l->cap = cap;
    }
    l->v[l->n++] = *p;
    return 0;
}

static int
bps_compare_lwp (const void *x, const void *y)
{
    const bps_proc *a = x, *b = y;
    return a->lwp < b->lwp ? -1 : a->lwp > b->lwp;
}

/* Add P, or with -L each of its threads (in thread-id order) from /proc/PID/task. */
static int
bps_list_add_tasks (bps_list *l, const bps_proc *p, int threads)
{
    if (!threads) return bps_list_add (l, p);
    char path[BPS_PATH_MAX];
    DIR *d = bps_proc_task_path (path, sizeof path, p->pid, 0, "task") == 0 ? opendir (path) : NULL;
    if (!d) return bps_list_add (l, p);
    size_t first = l->n;
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir (d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        bps_proc t = { 0 };
        if (bps_read_task (p->pid, atoi (de->d_name), &t) == 0)
            rc = bps_list_add (l, &t);
    }
    closedir (d);
    if (rc == 0 && l->n == first) rc = bps_list_add (l, p);
    else if (rc == 0) qsort (l->v + first, l->n - first, sizeof *l->v, bps_compare_lwp);
    return rc;
}

/* -C CMDLIST: comma or blank separated command names (comm). */
static int
bps_add_name_list (const char *s, char names[][64], int *n, int max)
{
    char *copy = strdup (s);
    if (!copy) { builtin_error ("out of memory"); return -1; }
    int any = 0;
    for (char *save = NULL, *tok = strtok_r (copy, ", \t", &save); tok;
         tok = strtok_r (NULL, ", \t", &save)) {
        if (*n >= max) { builtin_error ("too many command names"); free (copy); return -1; }
        snprintf (names[(*n)++], 64, "%s", tok);
        any = 1;
    }
    free (copy);
    if (!any) { builtin_error ("list of command names must follow -C"); return -1; }
    return 0;
}

/* procps parse_tty (r96-a3-003): a -t/--tty/t list member names a
   terminal that exists. It is looked up as /dev/pts/NAME, /dev/NAME,
   /dev/ttyNAME, /dev/ptyNAME and /dev/NAMEnsole (an absolute path as
   given); the first one found must be a character device. "-" and "?"
   mean no terminal. The member is rewritten to the found path below
   /dev, the name the matcher compares (procps compares device numbers),
   so "-t 0" selects pts/0 and "-t 1" tty1 as procps does. */
static int
bps_check_tty (char *name, size_t size)
{
    static const char *const fix[][2] = {
        { "/dev/pts/", "" }, { "/dev/", "" }, { "/dev/tty", "" },
        { "/dev/pty", "" }, { "/dev/", "nsole" },
    };
    char path[BPS_PATH_MAX];
    struct stat st;
    int found = 0;

    if (name[0] == '/') {
        found = stat (name, &st) == 0;
        if (found) snprintf (path, sizeof path, "%s", name);
    } else {
        for (size_t i = 0; !found && i < sizeof fix / sizeof fix[0]; i++) {
            int len = snprintf (path, sizeof path, "%s%s%s", fix[i][0], name, fix[i][1]);
            found = len > 0 && (size_t) len < sizeof path && stat (path, &st) == 0;
        }
        if (!found) {
            if (!strcmp (name, "-") || !strcmp (name, "?"))
                return 0;
            /* procps's one-character kludge: a name that exists as given. */
            if (name[1] == '\0' && stat (name, &st) == 0)
                return 0;
        }
    }
    if (!found) {
        bps_usage_error ("TTY could not be found");
        return -1;
    }
    if (!S_ISCHR (st.st_mode)) {
        bps_usage_error ("list member was not a TTY");
        return -1;
    }
    if (!strncmp (path, "/dev/", 5) && strlen (path + 5) < size)
        memmove (name, path + 5, strlen (path + 5) + 1);
    return 0;
}

static int
bps_add_tty_list (const char *s, char names[][64], int *n, int max)
{
    int first = *n;
    if (bps_add_name_list (s, names, n, max) < 0)
        return -1;
    for (int i = first; i < *n; i++)
        if (bps_check_tty (names[i], sizeof names[i]) < 0)
            return -1;
    return 0;
}

/* procps ps's usage error: "error: WHY" with no command prefix, then its
   usage block, all on stderr; the caller returns 1. */
static char bps_last_why[320];

static void
bps_usage_error (const char *why)
{
    snprintf (bps_last_why, sizeof bps_last_why, "%s", why);
    if (bps_quiet) return;
    const char *name = bos_shim_prog_name ("ps");
    fflush (stdout);
    fprintf (stderr, "error: %s\n\nUsage:\n %s [options]\n\n"
             " Try '%s --help <simple|list|output|threads|misc|all>'\n"
             "  or '%s --help <s|l|o|t|m|a>'\n"
             " for additional help text.\n\n"
             "For more details see ps(1).\n", why, name, name, name);
}

/* Output keys, from procps ps(1)'s STANDARD FORMAT SPECIFIERS and the
   observed procps-ng layout: each key has a header, a minimum width and an
   alignment. Columns are separated by one blank. A left-aligned text value
   wider than its column is cut to the width unless it is the last column;
   truncated user and group names end in '+'. A right-aligned
   value wider than its column takes blanks from the left, keeping one
   blank after the previous value, and later columns move over by what it
   could not take. */
typedef enum {
    K_PID, K_PPID, K_PGRP, K_SID, K_TPGID, K_LWP, K_NLWP,
    K_EUID, K_RUID, K_SUID, K_FSUID, K_EGID, K_RGID, K_SGID, K_FSGID,
    K_EUSER, K_RUSER, K_SUSER, K_FSUSER, K_EGROUP, K_RGROUP, K_SGROUP, K_FSGROUP,
    K_SUPGID, K_SUPGRP, K_OOM, K_OOMADJ,
    K_STATE, K_STAT, K_COMM, K_FNAME, K_ARGS,
    K_TIME, K_BSDTIME, K_STIME, K_START, K_BSDSTART, K_LSTART, K_ETIME, K_ETIMES,
    K_PCPU, K_PMEM, K_C, K_RSS, K_VSZ, K_SZ,
    K_NI, K_PRI, K_OPRI, K_PRIORITY, K_PSR, K_CLS, K_POLICY, K_SCHED, K_RTPRIO, K_F,
    K_TTY, K_WCHAN, K_ADDR, K_EXE, K_STACK,
    K_MAJFLT, K_TRS, K_DRS, K_PENDING, K_BLOCKED, K_IGNORED, K_CAUGHT,
    K_CPUTIMES, K_NS_PID, K_NS_MNT, K_NS_NET, K_NS_IPC, K_NS_UTS, K_NS_USER,
    K_NS_CGROUP, K_NS_TIME, K_LABEL, K_REG, K_DASH,
    K_MINFLT, K_SIZE, K_CP, K_CGROUP, K_PSS, K_USS, K_RBYTES, K_WBYTES,
    K_RCHARS, K_WCHARS, K_ROPS, K_WOPS, K_NUMA, K_LUID,
    K_SGI_P, K_WCBYTES, K_LXC, K_AGID, K_AGNICE, K_CUC, K_CUU,
    K_PRI_API, K_PRI_BAR, K_PRI_BAZ, K_PRI_FOO, K_BYTES, K_LIM, K_SLICE,
    K_LEFT, K_LEFT2, K_RIGHT, K_RIGHT2, K_UNLIMITED, K_UNLIMITED2
} bps_col;

#define BPS_NUM   0x1     /* sorts numerically */
#define BPS_NAME  0x2     /* a user or group name: cut with '+' */
#define BPS_CUT   0x4     /* text cut to the width unless last */

typedef struct {
    const char *name;     /* -o name or private format key */
    const char *header;
    int width;
    char align;           /* 'L' or 'R' */
    int flags;
    bps_col col;
} bps_key;

static const bps_key bps_keys[] = {
    { "pid",        "PID",      7, 'R', BPS_NUM, K_PID },
    { "ppid",       "PPID",     7, 'R', BPS_NUM, K_PPID },
    { "pgrp",       "PGRP",     7, 'R', BPS_NUM, K_PGRP },
    { "pgid",       "PGID",     7, 'R', BPS_NUM, K_PGRP },
    { "sid",        "SID",      7, 'R', BPS_NUM, K_SID },
    { "sess",       "SESS",     7, 'R', BPS_NUM, K_SID },
    { "session",    "SESS",     7, 'R', BPS_NUM, K_SID },
    { "tpgid",      "TPGID",    7, 'R', BPS_NUM, K_TPGID },
    { "lwp",        "LWP",      7, 'R', BPS_NUM, K_LWP },
    { "tid",        "TID",      7, 'R', BPS_NUM, K_LWP },
    { "spid",       "SPID",     7, 'R', BPS_NUM, K_LWP },
    { "nlwp",       "NLWP",     4, 'R', BPS_NUM, K_NLWP },
    { "thcount",    "THCNT",    5, 'R', BPS_NUM, K_NLWP },
    { "uid",        "UID",      5, 'R', BPS_NUM, K_EUID },
    { "euid",       "EUID",     5, 'R', BPS_NUM, K_EUID },
    { "ruid",       "RUID",     5, 'R', BPS_NUM, K_RUID },
    { "suid",       "SUID",     5, 'R', BPS_NUM, K_SUID },
    { "svuid",      "SVUID",    5, 'R', BPS_NUM, K_SUID },
    { "fsuid",      "FSUID",    5, 'R', BPS_NUM, K_FSUID },
    { "supgid",     "SUPGID",  20, 'L', BPS_CUT, K_SUPGID },
    { "supgrp",     "SUPGRP",  40, 'L', BPS_CUT, K_SUPGRP },
    { "oom",        "OOM",      4, 'R', BPS_NUM, K_OOM },
    { "oomadj",     "OOMADJ",   5, 'R', BPS_NUM, K_OOMADJ },
    { "gid",        "GID",      5, 'R', BPS_NUM, K_EGID },
    { "egid",       "EGID",     5, 'R', BPS_NUM, K_EGID },
    { "rgid",       "RGID",     5, 'R', BPS_NUM, K_RGID },
    { "sgid",       "SGID",     5, 'R', BPS_NUM, K_SGID },
    { "svgid",      "SVGID",    5, 'R', BPS_NUM, K_SGID },
    { "fsgid",      "FSGID",    5, 'R', BPS_NUM, K_FSGID },
    { "fgid",       "FGID",     5, 'R', BPS_NUM, K_FSGID },
    { "user",       "USER",     8, 'L', BPS_NAME, K_EUSER },
    { "euser",      "EUSER",    8, 'L', BPS_NAME, K_EUSER },
    { "uname",      "USER",     8, 'L', BPS_NAME, K_EUSER },
    { "_uidname",   "UID",      8, 'L', BPS_NAME, K_EUSER },
    { "ruser",      "RUSER",    8, 'L', BPS_NAME, K_RUSER },
    { "suser",      "SUSER",    8, 'L', BPS_NAME, K_SUSER },
    { "svuser",     "SVUSER",   8, 'L', BPS_NAME, K_SUSER },
    { "fsuser",     "FSUSER",   8, 'L', BPS_NAME, K_FSUSER },
    { "fuser",      "FUSER",    8, 'L', BPS_NAME, K_FSUSER },
    { "group",      "GROUP",    8, 'L', BPS_NAME, K_EGROUP },
    { "egroup",     "EGROUP",   8, 'L', BPS_NAME, K_EGROUP },
    { "rgroup",     "RGROUP",   8, 'L', BPS_NAME, K_RGROUP },
    { "sgroup",     "SGROUP",   8, 'L', BPS_NAME, K_SGROUP },
    { "svgroup",    "SVGROUP",  8, 'L', BPS_NAME, K_SGROUP },
    { "fsgroup",    "FSGROUP",  8, 'L', BPS_NAME, K_FSGROUP },
    { "fgroup",     "FGROUP",   8, 'L', BPS_NAME, K_FSGROUP },
    { "state",      "S",        1, 'L', 0, K_STATE },
    { "s",          "S",        1, 'L', 0, K_STATE },
    { "stat",       "STAT",     4, 'L', 0, K_STAT },
    { "comm",       "COMMAND", 15, 'L', BPS_CUT, K_COMM },
    { "ucmd",       "CMD",     15, 'L', BPS_CUT, K_COMM },
    { "ucomm",      "COMMAND", 15, 'L', BPS_CUT, K_COMM },
    { "fname",      "COMMAND",  8, 'L', BPS_CUT, K_FNAME },
    { "args",       "COMMAND", 27, 'L', BPS_CUT, K_ARGS },
    { "command",    "COMMAND", 27, 'L', BPS_CUT, K_ARGS },
    { "cmd",        "CMD",     27, 'L', BPS_CUT, K_ARGS },
    { "time",       "TIME",     8, 'R', BPS_NUM, K_TIME },
    { "cputime",    "TIME",     8, 'R', BPS_NUM, K_TIME },
    { "bsdtime",    "TIME",     6, 'R', BPS_NUM, K_BSDTIME },
    { "cputimes",   "TIME",     8, 'R', BPS_NUM, K_CPUTIMES },
    { "times",      "TIME",     8, 'R', BPS_NUM, K_CPUTIMES },
    { "pidns",      "PIDNS",   10, 'R', BPS_NUM, K_NS_PID },
    { "mntns",      "MNTNS",   10, 'R', BPS_NUM, K_NS_MNT },
    { "netns",      "NETNS",   10, 'R', BPS_NUM, K_NS_NET },
    { "ipcns",      "IPCNS",   10, 'R', BPS_NUM, K_NS_IPC },
    { "utsns",      "UTSNS",   10, 'R', BPS_NUM, K_NS_UTS },
    { "userns",     "USERNS",  10, 'R', BPS_NUM, K_NS_USER },
    { "cgroupns",   "CGROUPNS",10, 'R', BPS_NUM, K_NS_CGROUP },
    { "timens",     "TIMENS",  10, 'R', BPS_NUM, K_NS_TIME },
    { "stime",      "STIME",    5, 'R', BPS_NUM, K_STIME },
    { "start_time", "START",    5, 'R', BPS_NUM, K_STIME },
    { "start",      "STARTED",  8, 'R', BPS_NUM, K_START },
    { "bsdstart",   "START",    6, 'R', BPS_NUM, K_BSDSTART },
    { "lstart",     "STARTED", 24, 'R', BPS_NUM, K_LSTART },
    { "etime",      "ELAPSED", 11, 'R', BPS_NUM, K_ETIME },
    { "etimes",     "ELAPSED",  7, 'R', BPS_NUM, K_ETIMES },
    { "%cpu",       "%CPU",     4, 'R', BPS_NUM, K_PCPU },
    { "pcpu",       "%CPU",     4, 'R', BPS_NUM, K_PCPU },
    { "%mem",       "%MEM",     4, 'R', BPS_NUM, K_PMEM },
    { "pmem",       "%MEM",     4, 'R', BPS_NUM, K_PMEM },
    { "c",          "C",        2, 'R', BPS_NUM, K_C },
    { "rss",        "RSS",      5, 'R', BPS_NUM, K_RSS },
    { "rssize",     "RSS",      5, 'R', BPS_NUM, K_RSS },
    { "rsz",        "RSZ",      5, 'R', BPS_NUM, K_RSS },
    { "vsz",        "VSZ",      6, 'R', BPS_NUM, K_VSZ },
    { "vsize",      "VSZ",      6, 'R', BPS_NUM, K_VSZ },
    { "sz",         "SZ",       5, 'R', BPS_NUM, K_SZ },
    { "_szl",       "SZ",       2, 'R', BPS_NUM, K_SZ },
    { "ni",         "NI",       3, 'R', BPS_NUM, K_NI },
    { "nice",       "NI",       3, 'R', BPS_NUM, K_NI },
    { "pri",        "PRI",      3, 'R', BPS_NUM, K_PRI },
    { "_opri",      "PRI",      3, 'R', BPS_NUM, K_OPRI },
    { "priority",   "PRI",      3, 'R', BPS_NUM, K_PRIORITY },
    { "psr",        "PSR",      3, 'R', BPS_NUM, K_PSR },
    { "cls",        "CLS",      3, 'R', 0, K_CLS },
    { "class",      "CLS",      3, 'L', 0, K_CLS },
    { "policy",     "POL",      3, 'L', 0, K_POLICY },
    { "sched",      "SCH",      3, 'R', BPS_NUM, K_SCHED },
    { "rtprio",     "RTPRIO",   6, 'R', BPS_NUM, K_RTPRIO },
    { "f",          "F",        1, 'R', BPS_NUM, K_F },
    { "flags",      "F",        1, 'R', BPS_NUM, K_F },
    { "tty",        "TT",       8, 'L', BPS_CUT, K_TTY },
    { "tt",         "TT",       8, 'L', BPS_CUT, K_TTY },
    { "tname",      "TTY",      8, 'L', BPS_CUT, K_TTY },
    { "wchan",      "WCHAN",    6, 'L', BPS_CUT, K_WCHAN },
    /* procps accepts wname as another name for the wchan symbol. */
    { "wname",      "WCHAN",    6, 'L', BPS_CUT, K_WCHAN },
    { "addr",       "ADDR",     4, 'R', 0, K_ADDR },
    { "_addrl",     "ADDR",     4, 'L', 0, K_ADDR },
    { "exe",        "EXE",     27, 'L', BPS_CUT, K_EXE },
    { "maj_flt",    "MAJFL",    6, 'R', BPS_NUM, K_MAJFLT },
    { "majflt",     "MAJFLT",   6, 'R', BPS_NUM, K_MAJFLT },
    { "trs",        "TRS",      4, 'R', BPS_NUM, K_TRS },
    { "_trs5",      "TRS",      5, 'R', BPS_NUM, K_TRS },
    { "drs",        "DRS",      5, 'R', BPS_NUM, K_DRS },
    { "pending",    "PENDING",  9, 'R', 0, K_PENDING },
    { "sig",        "PENDING",  9, 'R', 0, K_PENDING },
    { "blocked",    "BLOCKED",  9, 'R', 0, K_BLOCKED },
    { "sigmask",    "BLOCKED",  9, 'R', 0, K_BLOCKED },
    { "ignored",    "IGNORED",  9, 'R', 0, K_IGNORED },
    { "sigignore",  "IGNORED",  9, 'R', 0, K_IGNORED },
    { "caught",     "CAUGHT",   9, 'R', 0, K_CAUGHT },
    { "sigcatch",   "CAUGHT",   9, 'R', 0, K_CAUGHT },
    { "label",      "LABEL",   31, 'L', 0, K_LABEL },
    { "stackp",     "STACKP",  16, 'R', BPS_NUM, K_STACK },
    { "esp",        "ESP",     16, 'R', 0, K_REG },
    { "eip",        "EIP",     16, 'R', 0, K_REG },
    { "tmout",      "TMOUT",    5, 'R', 0, K_DASH },
    { "alarm",      "ALARM",    5, 'R', 0, K_DASH },
    /* a6-057: more of procps's documented keys. */
    { "tgid",       "TGID",     7, 'R', BPS_NUM, K_PID },
    { "min_flt",    "MINFL",    6, 'R', BPS_NUM, K_MINFLT },
    { "minflt",     "MINFLT",   6, 'R', BPS_NUM, K_MINFLT },
    { "size",       "SIZE",     5, 'R', BPS_NUM, K_SIZE },
    { "cp",         "CP",       3, 'R', BPS_NUM, K_CP },
    { "cgroup",     "CGROUP",  27, 'L', BPS_CUT, K_CGROUP },
    { "cgname",     "CGNAME",  27, 'L', BPS_CUT, K_CGROUP },
    { "pss",        "PSS",      5, 'R', BPS_NUM, K_PSS },
    { "uss",        "USS",      5, 'R', BPS_NUM, K_USS },
    { "rbytes",     "RBYTES",   5, 'R', BPS_NUM, K_RBYTES },
    { "wbytes",     "WBYTES",   5, 'R', BPS_NUM, K_WBYTES },
    { "rchars",     "RCHARS",   5, 'R', BPS_NUM, K_RCHARS },
    { "wchars",     "WCHARS",   5, 'R', BPS_NUM, K_WCHARS },
    { "rops",       "ROPS",     5, 'R', BPS_NUM, K_ROPS },
    { "wops",       "WOPS",     5, 'R', BPS_NUM, K_WOPS },
    { "fuid",       "FUID",     5, 'R', BPS_NUM, K_FSUID },
    { "numa",       "NUMA",     4, 'R', BPS_NUM, K_NUMA },
    { "luid",       "LUID",     5, 'R', BPS_NUM, K_LUID },
    /* Login and unit data. The slice can be read from the cgroup path. */
    { "unit",       "UNIT",    31, 'L', 0, K_DASH },
    { "slice",      "SLICE",   31, 'L', 0, K_SLICE },
    { "uunit",      "UUNIT",   31, 'L', 0, K_DASH },
    { "seat",       "SEAT",    11, 'L', 0, K_DASH },
    { "machine",    "MACHINE", 31, 'L', 0, K_DASH },
    { "ouid",       "OWNER",    5, 'L', 0, K_DASH },
    { "lsession",   "SESSION", 11, 'L', 0, K_DASH },
    /* r83-a3-008: the rest of procps's documented keys. Current kernels
       keep the wait-channel address hidden, so nwchan is always "-". */
    { "flag",       "F",        1, 'R', BPS_NUM, K_F },
    { "nwchan",     "WCHAN",    6, 'R', 0, K_DASH },
    { "sgi_p",      "P",        1, 'R', 0, K_SGI_P },
    { "wcbytes",    "WCBYTES",  5, 'R', BPS_NUM, K_WCBYTES },
    { "lxc",        "LXC",      8, 'L', BPS_CUT, K_LXC },
    /* r85-a3-014: autogroup and extended-precision CPU keys. */
    { "ag_id",      "AGID",     5, 'R', BPS_NUM, K_AGID },
    { "ag_nice",    "AGNI",     4, 'R', BPS_NUM, K_AGNICE },
    { "cuc",        "%CUC",     7, 'R', BPS_NUM, K_CUC },
    { "cuu",        "%CUU",     6, 'R', BPS_NUM, K_CUU },
    { "_left",      "LLLLLLLL",  8, 'L', 0, K_LEFT },
    { "_left2",     "L2L2L2L2",  8, 'L', 0, K_LEFT2 },
    { "_right",     "RRRRRRRRRRR",11, 'R', 0, K_RIGHT },
    { "_right2",    "R2R2R2R2R2R",11, 'R', 0, K_RIGHT2 },
    { "_unlimited", "U",        16, 'L', BPS_CUT, K_UNLIMITED },
    { "_unlimited2","U2",       16, 'L', BPS_CUT, K_UNLIMITED2 },
    { "atime",      "TIME",      8, 'R', BPS_NUM, K_TIME },
    { "context",    "CONTEXT",  31, 'L', 0, K_LABEL },
    { "cpuid",      "CPUID",     5, 'R', BPS_NUM, K_PSR },
    { "dsiz",       "DSIZ",      4, 'R', BPS_NUM, K_DRS },
    { "intpri",     "PRI",       3, 'R', BPS_NUM, K_OPRI },
    { "lastcpu",    "C",         3, 'R', BPS_NUM, K_PSR },
    { "lim",        "LIM",       5, 'R', 0, K_LIM },
    { "longtname",  "TTY",       8, 'L', BPS_CUT, K_TTY },
    { "m_drs",      "DRS",       5, 'R', BPS_NUM, K_DRS },
    { "m_size",     "SIZE",      5, 'R', BPS_NUM, K_BYTES },
    { "m_trs",      "TRS",       5, 'R', BPS_NUM, K_TRS },
    { "opri",       "PRI",       3, 'R', BPS_NUM, K_OPRI },
    { "pagein",     "PAGEIN",    6, 'R', BPS_NUM, K_MAJFLT },
    { "pri_api",    "API",       3, 'R', BPS_NUM, K_PRI_API },
    { "pri_bar",    "BAR",       3, 'R', BPS_NUM, K_PRI_BAR },
    { "pri_baz",    "BAZ",       3, 'R', BPS_NUM, K_PRI_BAZ },
    { "pri_foo",    "FOO",       3, 'R', BPS_NUM, K_PRI_FOO },
    { "sgi_rss",    "RSS",       4, 'L', BPS_NUM, K_RSS },
    { "sig_block",  "BLOCKED",   9, 'R', 0, K_BLOCKED },
    { "sig_catch",  "CATCHED",   9, 'R', 0, K_CAUGHT },
    { "sig_ignore", "IGNORED",   9, 'R', 0, K_IGNORED },
    { "sig_pend",   "SIGNAL",    9, 'R', 0, K_PENDING },
    { "start_stack","STACKP",   16, 'R', BPS_NUM, K_STACK },
    { "trss",       "TRSS",      4, 'R', BPS_NUM, K_TRS },
    { "tsig",       "PENDING",   9, 'R', 0, K_PENDING },
    { "tsiz",       "TSIZ",      4, 'R', BPS_NUM, K_TRS },
    { "tty4",       "TTY",       4, 'L', BPS_CUT, K_TTY },
    { "tty8",       "TTY",       8, 'L', BPS_CUT, K_TTY },
    { "uid_hack",   "UID",       8, 'L', BPS_NAME, K_EUSER },
    { "util",       "C",         2, 'R', BPS_NUM, K_C },
    { "zone",       "ZONE",     31, 'L', 0, K_LABEL },
};

typedef struct {
    const bps_key *key;
    char header[512];     /* the key's, or the -o NAME=HEADER text */
    int width;
} bps_colspec;

static const bps_key *
bps_key_find (const char *name, int internal)
{
    for (size_t i = 0; i < sizeof bps_keys / sizeof bps_keys[0]; i++)
        if (strcmp (name, bps_keys[i].name) == 0
            && (internal || name[0] != '_' || bps_keys[i].col >= K_LEFT))
            return &bps_keys[i];
    return NULL;
}

/* procps sizes process, session and thread IDs by the number of digits
   in pid_max, even when no process matches. Read it once per invocation.
   A new invocation can see a different limit. */
static int bps_pid_width;

static int
bps_col_set (bps_colspec *c, const bps_key *k, const char *header)
{
    c->key = k;
    snprintf (c->header, sizeof c->header, "%s", header ? header : k->header);
    int hl = (int) strlen (c->header);
    /* Default headings can overflow the nominal field. */
    int width = k->width;
    switch (k->col) {
    case K_PID: case K_PPID: case K_PGRP: case K_SID: case K_TPGID: case K_LWP:
        if (!bps_pid_width) bps_pid_width = bos_pid_width ();
        /* For a four-digit limit, e.g., TPGID still takes five cells. */
        width = bps_pid_width < hl ? hl : bps_pid_width;
        break;
    default: break;
    }
    c->width = header && hl > width ? hl : width;
    return 0;
}

/* Append the built-in format NAMES (blank separated, internal names allowed). */
static void
bps_add_format (const char *names, bps_colspec *cols, int *n_cols)
{
    char buf[512];
    snprintf (buf, sizeof buf, "%s", names);
    for (char *save = NULL, *tok = strtok_r (buf, " ", &save); tok; tok = strtok_r (NULL, " ", &save)) {
        const bps_key *k = bps_key_find (tok, 1);
        if (k && *n_cols < BPS_MAX_COLS) bps_col_set (&cols[(*n_cols)++], k, NULL);
    }
}

/* -o LIST: comma or blank separated names, each optionally NAME=HEADER. */
static int
bps_add_o_list (const char *list, bps_colspec *cols, int *n_cols)
{
    char buf[512];
    size_t n = strlen (list);
    if (n == 0 || n >= sizeof buf) {
        bps_usage_error (n ? "improper list" : "format specification must follow -o");
        return -1;
    }
    memcpy (buf, list, n + 1);
    /* procps reads a list as AIX descriptors only when it is not a list
       of ordinary keys such as %cpu. */
    for (size_t i = 0; i < n; i++)
        if (strchr (", \t", buf[i]) && (!i || strchr (", \t", buf[i - 1]))) {
            bps_usage_error ("improper format list");
            return -1;
        }
    int aix_form = 0;
    if (strchr (buf, '%')) {
        char tmp[512], *sv = NULL;
        memcpy (tmp, buf, n + 1);
        for (char *t = strtok_r (tmp, ", \t", &sv); t; t = strtok_r (NULL, ", \t", &sv)) {
            t[strcspn (t, "=:")] = '\0';
            if (!*t || !bps_key_find (t, 0)) { aix_form = 1; break; }
        }
    }
    if (aix_form) {
        static const char *const aix[][3] = {
            { "p", "pid", "PID" }, { "P", "ppid", "PPID" }, { "c", "comm", "COMMAND" },
            { "a", "args", "COMMAND" }, { "u", "ruser", "RUSER" }, { "U", "user", "USER" },
            { "t", "etime", "ELAPSED" }, { "x", "time", "TIME" }, { "y", "tty", "TTY" },
            { "z", "vsz", "VSZ" }, { "C", "pcpu", "%CPU" }, { "n", "nice", "NI" },
            { "r", "pgid", "PGID" }, { "g", "rgroup", "RGROUP" }, { "G", "group", "GROUP" },
        };
        for (const char *a = buf; *a; a++) {
            size_t i = 0;
            if (*a == ' ' || *a == '\t') continue;
            if (*a == '%' && a[1])
                for (; i < sizeof aix / sizeof aix[0] && aix[i][0][0] != a[1]; i++)
                    ;
            if (*a != '%' || !a[1] || i == sizeof aix / sizeof aix[0]) {
                bps_usage_error ("improper AIX field descriptor");
                return -1;
            }
            if (*n_cols >= BPS_MAX_COLS) {
                bps_usage_error ("too many output columns");
                return -1;
            }
            bps_col_set (&cols[(*n_cols)++], bps_key_find (aix[i][1], 0), aix[i][2]);
            a++;
        }
        return 0;
    }
    char *save = NULL;
    for (char *tok = strtok_r (buf, ", \t", &save); tok; tok = strtok_r (NULL, ", \t", &save)) {
        const char *ovr = NULL;
        char *eq = strchr (tok, '=');
        if (eq) { ovr = eq + 1; *eq = '\0'; }
        /* NAME:WIDTH sets the column width; the header does not widen it. */
        int fixed = -1;
        char *colon = strchr (tok, ':');
        if (colon) {
            char *end;
            long wv = strtol (colon + 1, &end, 10);
            if (colon[1] < '1' || colon[1] > '9' || *end || wv > INT_MAX) {
                bps_usage_error ("column widths must be unsigned decimal numbers");
                return -1;
            }
            *colon = '\0';
            fixed = (int) wv;
        }
        const bps_key *k = *tok ? bps_key_find (tok, 0) : NULL;
        if (!k) {
            char why[320];
            snprintf (why, sizeof why, "unknown user-defined format specifier \"%s\"", tok);
            bps_usage_error (why);
            return -1;
        }
        if (*n_cols >= BPS_MAX_COLS) {
            bps_usage_error ("too many output columns");
            return -1;
        }
        bps_col_set (&cols[*n_cols], k, ovr);
        if (fixed >= 0) cols[*n_cols].width = fixed;
        (*n_cols)++;
    }
    return 0;
}

static const char *
bps_group (gid_t gid)
{
    static char buf[32];
    struct group *gr = bps_bsd_n ? NULL : getgrgid (gid);
    if (gr) return gr->gr_name;
    snprintf (buf, sizeof buf, "%u", (unsigned) gid);
    return buf;
}

static const char *
bps_policy_name (long policy)
{
    switch (policy) {
        case 0: return "TS";
        case 1: return "FF";
        case 2: return "RR";
        case 3: return "B";
        case 5: return "IDL";
        case 6: return "DLN";
    }
    return "?";
}

/* procps cumulative CPU time: [DD-]hh:mm:ss. */
static void
bps_fmt_cputime (long ticks, char *buf, size_t bufsz)
{
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    long t = ticks / hz;
    long d = t / 86400, h = t / 3600 % 24, m = t / 60 % 60, s = t % 60;
    if (d) snprintf (buf, bufsz, "%ld-%02ld:%02ld:%02ld", d, h, m, s);
    else snprintf (buf, bufsz, "%02ld:%02ld:%02ld", h, m, s);
}

/* START (start) shows hh:mm:ss within a day, else "Mmm dd"; bsdstart
   shows hh:mm within a day, else "Mmm dd". */
static void
bps_fmt_start (long ticks_since_boot, int bsd, char *buf, size_t bufsz)
{
    struct tm tm_start;
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    if (!bps_start_localtime (ticks_since_boot, &tm_start)) { snprintf (buf, bufsz, "?"); return; }
    long age = bps_uptime () - (double) ticks_since_boot / hz;
    if (age < 86400)
        strftime (buf, bufsz, bsd ? " %H:%M" : "%H:%M:%S", &tm_start);
    else
        strftime (buf, bufsz, "%b %d", &tm_start);
}

static void
bps_read_small (const bps_proc *p, const char *name, int link, char *buf, size_t bufsz)
{
    char path[BPS_PATH_MAX];
    buf[0] = '\0';
    if (bps_proc_pid_path (path, sizeof path, p->pid, name) < 0) return;
    if (link) {
        ssize_t n = readlink (path, buf, bufsz - 1);
        buf[n > 0 ? n : 0] = '\0';
        return;
    }
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read (fd, buf, bufsz - 1);
    close (fd);
    buf[n > 0 ? n : 0] = '\0';
    buf[strcspn (buf, "\n")] = '\0';
}

/* procps's lxc column: the container name from the first cgroup path
   holding an lxc delimiter, "-" outside a container. */
static void
bps_lxc_name (const bps_proc *p, char *buf, size_t n)
{
    static const char *const delims[] = { "/lxc.payload.", "/lxc.payload/", "/lxc/" };
    char path[BPS_PATH_MAX], *line = NULL;
    size_t cap = 0;
    snprintf (buf, n, "-");
    if (bps_proc_pid_path (path, sizeof path, p->pid, "cgroup") < 0) return;
    FILE *fp = fopen (path, "r");
    if (!fp) return;
    int found = 0;
    while (!found && getline (&line, &cap, fp) > 0)
        for (size_t i = 0; i < sizeof delims / sizeof delims[0] && !found; i++) {
            char *at = strstr (line, delims[i]);
            if (!at) continue;
            at += strlen (delims[i]);
            size_t len = strcspn (at, "/\n");
            if (!len) continue;
            snprintf (buf, n, "%.*s", (int) len, at);
            found = 1;
        }
    free (line);
    fclose (fp);
}

/* Status can contain thousands of supplementary groups. Only read the
   full line when a group-list column is actually requested. */
static void
bps_supp_groups (const bps_proc *p, int names, char *buf, size_t n)
{
    char path[BPS_PATH_MAX], *line = NULL;
    size_t cap = 0, used = 0;
    int tid = p->lwp == p->pid ? 0 : p->lwp;
    snprintf (buf, n, "-");
    if (bps_proc_task_path (path, sizeof path, p->pid, tid, "status") < 0) return;
    FILE *fp = fopen (path, "r");
    if (!fp) return;
    while (getline (&line, &cap, fp) >= 0) {
        if (strncmp (line, "Groups:", 7)) continue;
        char *save, *id = strtok_r (line + 7, " \t\n", &save);
        while (id && used < n - 1) {
            const char *value = names ? bps_group ((gid_t) strtoul (id, NULL, 10)) : id;
            int len = snprintf (buf + used, n - used, "%s%s", used ? "," : "", value);
            if (len < 0 || (size_t) len >= n - used) break;
            used += len;
            id = strtok_r (NULL, " \t\n", &save);
        }
        break;
    }
    free (line);
    fclose (fp);
}

static int
bps_is_rt (const bps_proc *p)
{
    return p->policy == 1 || p->policy == 2;
}

/* Inode of /proc/PID/ns/NAME (procps' namespace columns), 0 if unreadable. */
static unsigned long long
bps_ns_inode (int pid, bps_col col)
{
    static const char *const names[] = { "pid", "mnt", "net", "ipc", "uts", "user", "cgroup", "time" };
    char rel[32], path[BPS_PATH_MAX];
    struct stat st;
    snprintf (rel, sizeof rel, "ns/%s", names[col - K_NS_PID]);
    if (bps_proc_pid_path (path, sizeof path, pid, rel) < 0 || stat (path, &st) < 0)
        return 0;
    return (unsigned long long) st.st_ino;
}

/* Numeric sort value of a key; text keys compare as formatted. */
/* The number after the line starting KEY in /proc/PID/FILE, or -1 when
   the file cannot be read or has no such line. */
static long long
bps_proc_field (const bps_proc *p, const char *file, const char *key)
{
    char path[BPS_PATH_MAX], *line = NULL;
    size_t cap = 0, klen = strlen (key);
    long long v = -1;
    if (bps_proc_pid_path (path, sizeof path, p->pid, file) < 0) return -1;
    FILE *fp = fopen (path, "r");
    if (!fp) return -1;
    while (getline (&line, &cap, fp) >= 0)
        if (!strncmp (line, key, klen)) {
            v = strtoll (line + klen, NULL, 10);
            break;
        }
    free (line);
    fclose (fp);
    return v;
}

/* procps's I/O, memory and node figures; -1 when unknown. */
static long long
bps_extra_value (const bps_proc *p, bps_col col)
{
    switch (col) {
        case K_RBYTES: return bps_proc_field (p, "io", "read_bytes:");
        case K_WBYTES: return bps_proc_field (p, "io", "write_bytes:");
        case K_RCHARS: return bps_proc_field (p, "io", "rchar:");
        case K_WCHARS: return bps_proc_field (p, "io", "wchar:");
        case K_ROPS:   return bps_proc_field (p, "io", "syscr:");
        case K_WOPS:   return bps_proc_field (p, "io", "syscw:");
        case K_WCBYTES: return bps_proc_field (p, "io", "cancelled_write_bytes:");
        case K_PSS:    return bps_proc_field (p, "smaps_rollup", "Pss:");
        case K_USS: {
            long long c = bps_proc_field (p, "smaps_rollup", "Private_Clean:");
            long long d = bps_proc_field (p, "smaps_rollup", "Private_Dirty:");
            long long h = bps_proc_field (p, "smaps_rollup", "Private_Hugetlb:");
            return c < 0 || d < 0 ? -1 : c + d + (h > 0 ? h : 0);
        }
        case K_SIZE: {
            long long d = bps_proc_field (p, "status", "VmData:");
            long long s = bps_proc_field (p, "status", "VmStk:");
            return d < 0 || s < 0 ? 0 : d + s;
        }
        case K_LUID: {
            char value[32];
            bps_read_small (p, "loginuid", 0, value, sizeof value);
            if (!value[0]) return -1;
            long long v = strtoll (value, NULL, 10);
            return v == 4294967295LL ? -1 : v;
        }
        case K_NUMA: {
            /* The NUMA node of the CPU the process last ran on. */
            char dir[96];
            snprintf (dir, sizeof dir, "/sys/devices/system/cpu/cpu%ld", p->processor);
            DIR *d = opendir (dir);
            long long node = -1;
            if (!d) return -1;
            for (struct dirent *e; (e = readdir (d)) != NULL; )
                if (!strncmp (e->d_name, "node", 4) && isdigit ((unsigned char) e->d_name[4])) {
                    node = strtoll (e->d_name + 4, NULL, 10);
                    break;
                }
            closedir (d);
            return node;
        }
        default: return -1;
    }
}

/* /proc/PID/autogroup: "/autogroup-ID nice NICE"; procps shows -1 and 0
   when there is none (kernel threads, kernels without autogroup). */
static void
bps_autogroup (const bps_proc *p, int *id, int *nice)
{
    char buf[128];
    *id = -1;
    *nice = 0;
    bps_read_small (p, "autogroup", 0, buf, sizeof buf);
    if (sscanf (buf, "/autogroup-%d nice %d", id, nice) < 1) *id = -1;
}

/* cuc/cuu: lifetime CPU use in thousandths of a percent, with (cuc) or
   without (cuu) waited-for children, at most 99.999 as procps shows it. */
static long long
bps_cpu_milli (const bps_proc *p, int children)
{
    long hz = sysconf (_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    double elapsed = bps_uptime () - (double) p->starttime_ticks / hz;
    if (elapsed <= 0.0) return 0;
    double ticks = (double) p->utime + p->stime;
    if (children) ticks += (double) p->cutime + p->cstime;
    double m = ticks * 100000.0 / hz / elapsed;
    return m > 99999.0 ? 99999 : (long long) (m + 0.5);
}

static long long
bps_num_value (const bps_proc *p, bps_col col)
{
    switch (col) {
        case K_PID: return p->pid;
        case K_PPID: return p->ppid;
        case K_CPUTIMES: {
            long hz = sysconf (_SC_CLK_TCK);
            return (p->utime + p->stime) / (hz > 0 ? hz : 100);
        }
        case K_NS_PID: case K_NS_MNT: case K_NS_NET: case K_NS_IPC:
        case K_NS_UTS: case K_NS_USER: case K_NS_CGROUP: case K_NS_TIME:
            return (long long) bps_ns_inode (p->pid, col);
        case K_PGRP: return p->pgrp;
        case K_SID: return p->sid;
        case K_TPGID: return p->tpgid;
        case K_LWP: return p->lwp;
        case K_NLWP: return p->num_threads;
        case K_OOM: case K_OOMADJ: {
            char value[32];
            bps_read_small (p, col == K_OOM ? "oom_score" : "oom_score_adj", 0, value, sizeof value);
            return strtol (value, NULL, 10);
        }
        case K_EUID: return p->uid;
        case K_RUID: return p->ruid;
        case K_SUID: return p->suid;
        case K_FSUID: return p->fsuid;
        case K_EGID: return p->egid;
        case K_RGID: return p->rgid;
        case K_SGID: return p->sgid;
        case K_FSGID: return p->fsgid;
        case K_TIME: return p->utime + p->stime;
        case K_BSDTIME: return p->utime + p->stime + (bps_cumulative ? p->cutime + p->cstime : 0);
        case K_STIME: case K_START: case K_BSDSTART: case K_LSTART: return p->starttime_ticks;
        case K_ETIME: case K_ETIMES: return -p->starttime_ticks;
        case K_PCPU: case K_C: return (long long) (bps_cpu_percent (p) * 10);
        case K_PMEM: case K_RSS: return bps_rss_kb (p);
        case K_BYTES: case K_VSZ: case K_SZ: return p->vsize_bytes;
        case K_NI: return p->nice;
        case K_STACK: return (long long) p->start_stack;
        case K_PRI_API: case K_PRI_BAR: case K_PRI_BAZ: case K_PRI_FOO:
        case K_PRI: case K_OPRI: case K_PRIORITY: return -p->priority;
        case K_PSR: return p->processor;
        case K_SCHED: return p->policy;
        case K_RTPRIO: return p->rt_priority;
        case K_F: return (long long) p->flags;
        case K_MAJFLT: return p->maj_flt;
        case K_MINFLT: return p->min_flt;
        case K_CP: return (long long) (bps_cpu_percent (p) * 10);
        case K_AGID: case K_AGNICE: {
            int id, nice;
            bps_autogroup (p, &id, &nice);
            return col == K_AGID ? id : nice;
        }
        case K_CUC: case K_CUU: return bps_cpu_milli (p, col == K_CUC);
        case K_RBYTES: case K_WBYTES: case K_RCHARS: case K_WCHARS: case K_ROPS: case K_WOPS:
        case K_WCBYTES:
        case K_PSS: case K_USS: case K_SIZE: case K_LUID: case K_NUMA:
            return bps_extra_value (p, col);
        case K_TRS: return (long long) ((p->end_code - p->start_code) >> 10);
        case K_DRS: return (long long) ((p->vsize_bytes - (long long) (p->end_code - p->start_code)) >> 10);
        default: return 0;
    }
}

/* --signames: the signals of mask M by name, without SIG, in signal
   number order and comma separated; "-" for none. Numbers are the
   kernel's; 32 and 33 are the C library's and 34 on are RTMIN+N, as procps
   names them on glibc systems. */
static void
bps_signal_names (unsigned long long m, char *buf, size_t n)
{
    static const char *const names[32] = {
        NULL, "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL",
        "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT",
        "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF",
        "WINCH", "POLL", "PWR", "SYS"
    };
    size_t at = 0;
    if (n) buf[0] = '\0';
    for (int sig = 1; sig <= 64 && at + 1 < n; sig++) {
        if (!(m >> (sig - 1) & 1)) continue;
        char one[16];
        if (sig < 32) snprintf (one, sizeof one, "%s", names[sig]);
        else if (sig < 34) snprintf (one, sizeof one, "LIBC+%02d", sig - 32);
        else if (sig == 34) snprintf (one, sizeof one, "RTMIN");
        else if (sig == 64) snprintf (one, sizeof one, "RTMAX");
        else snprintf (one, sizeof one, "RTMIN+%02d", sig - 34);
        int w = snprintf (buf + at, n - at, "%s%s", at ? "," : "", one);
        if (w < 0) break;
        at += (size_t) w < n - at ? (size_t) w : n - at - 1;
    }
    if (!at) snprintf (buf, n, "-");
}

static void
bps_value (const bps_proc *p, bps_col col, char *buf, size_t n)
{
    long page = sysconf (_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    switch (col) {
        case K_PID:   snprintf (buf, n, "%d", p->pid); break;
        case K_PPID:  snprintf (buf, n, "%d", p->ppid); break;
        case K_PGRP:  snprintf (buf, n, "%d", p->pgrp); break;
        case K_SID:   snprintf (buf, n, "%d", p->sid); break;
        case K_TPGID: snprintf (buf, n, "%d", p->tpgid); break;
        case K_LWP:   snprintf (buf, n, "%d", p->lwp); break;
        case K_NLWP:  snprintf (buf, n, "%ld", p->num_threads); break;
        case K_EUID:  snprintf (buf, n, "%u", (unsigned) p->uid); break;
        case K_RUID:  snprintf (buf, n, "%u", (unsigned) p->ruid); break;
        case K_SUID:  snprintf (buf, n, "%u", (unsigned) p->suid); break;
        case K_FSUID: snprintf (buf, n, "%u", (unsigned) p->fsuid); break;
        case K_EGID:  snprintf (buf, n, "%u", (unsigned) p->egid); break;
        case K_RGID:  snprintf (buf, n, "%u", (unsigned) p->rgid); break;
        case K_SGID:  snprintf (buf, n, "%u", (unsigned) p->sgid); break;
        case K_FSGID: snprintf (buf, n, "%u", (unsigned) p->fsgid); break;
        case K_EUSER:  snprintf (buf, n, "%s", bps_user (p->uid)); break;
        case K_RUSER:  snprintf (buf, n, "%s", bps_user (p->ruid)); break;
        case K_SUSER:  snprintf (buf, n, "%s", bps_user (p->suid)); break;
        case K_FSUSER: snprintf (buf, n, "%s", bps_user (p->fsuid)); break;
        case K_EGROUP:  snprintf (buf, n, "%s", bps_group (p->egid)); break;
        case K_RGROUP:  snprintf (buf, n, "%s", bps_group (p->rgid)); break;
        case K_SGROUP:  snprintf (buf, n, "%s", bps_group (p->sgid)); break;
        case K_FSGROUP: snprintf (buf, n, "%s", bps_group (p->fsgid)); break;
        case K_STATE: snprintf (buf, n, "%c", p->state); break;
        case K_STAT:  bps_build_stat (p, buf, n); break;
        case K_COMM:  bps_command (p, 0, buf, n); break;
        case K_FNAME: snprintf (buf, n, "%.8s", p->comm); break;
        case K_ARGS:  bps_command (p, 1, buf, n); break;
        case K_TIME:  bps_fmt_cputime (p->utime + p->stime, buf, n); break;
        case K_BSDTIME: bps_fmt_aux_time (bps_num_value (p, col), buf, n); break;
        case K_SUPGID: case K_SUPGRP: bps_supp_groups (p, col == K_SUPGRP, buf, n); break;
        case K_OOM: case K_OOMADJ:
        case K_CPUTIMES: snprintf (buf, n, "%lld", bps_num_value (p, col)); break;
        case K_NS_PID: case K_NS_MNT: case K_NS_NET: case K_NS_IPC:
        case K_NS_UTS: case K_NS_USER: case K_NS_CGROUP: case K_NS_TIME: {
            unsigned long long ino = bps_ns_inode (p->pid, col);
            if (ino) snprintf (buf, n, "%llu", ino);
            else snprintf (buf, n, "-");
            break;
        }
        case K_STIME: bps_fmt_stime (p->starttime_ticks, buf, n); break;
        case K_START: bps_fmt_start (p->starttime_ticks, 0, buf, n); break;
        case K_BSDSTART: bps_fmt_start (p->starttime_ticks, 1, buf, n); break;
        case K_LSTART: bps_fmt_lstart (p->starttime_ticks, buf, n); break;
        case K_ETIME: bps_fmt_etime (bps_elapsed (p), buf, n); break;
        case K_ETIMES: snprintf (buf, n, "%ld", bps_elapsed (p)); break;
        case K_PCPU:  snprintf (buf, n, "%.1f", bps_cpu_percent (p)); break;
        case K_PMEM:  snprintf (buf, n, "%4.1f", bps_mem_percent (p)); break;
        case K_C:     snprintf (buf, n, "%2d", (int) bps_cpu_percent (p)); break;
        case K_RSS:   snprintf (buf, n, "%ld", bps_rss_kb (p)); break;
        case K_VSZ:   snprintf (buf, n, "%ld", p->vsize_bytes / 1024); break;
        case K_SZ:    snprintf (buf, n, "%ld", p->vsize_bytes / page); break;
        case K_NI:
            if (bps_is_rt (p)) snprintf (buf, n, "-");
            else snprintf (buf, n, "%ld", p->nice);
            break;
        case K_PRI:   snprintf (buf, n, "%ld", 39 - p->priority); break;
        case K_OPRI:  snprintf (buf, n, "%ld", 60 + p->priority); break;
        case K_PRIORITY: snprintf (buf, n, "%ld", p->priority); break;
        case K_PSR:   snprintf (buf, n, "%ld", p->processor); break;
        /* procps: the processor of a running task, "*" otherwise. */
        case K_SGI_P:
            if (p->state == 'R') snprintf (buf, n, "%ld", p->processor);
            else snprintf (buf, n, "*");
            break;
        case K_LXC: bps_lxc_name (p, buf, n); break;
        case K_CLS:
        case K_POLICY: snprintf (buf, n, "%s", bps_policy_name (p->policy)); break;
        case K_SCHED: snprintf (buf, n, "%ld", p->policy); break;
        case K_RTPRIO:
            if (bps_is_rt (p)) snprintf (buf, n, "%ld", p->rt_priority);
            else snprintf (buf, n, "-");
            break;
        /* PF_FORKNOEXEC (1) and PF_SUPERPRIV (4), as ps -l shows them. */
        case K_F:     snprintf (buf, n, "%lu", (p->flags >> 6) & 5); break;
        case K_TTY:   bps_tty_name (p, buf, n); break;
        case K_WCHAN:
            bps_read_small (p, "wchan", 0, buf, n);
            if (!buf[0] || !strcmp (buf, "0")) snprintf (buf, n, "-");
            break;
        case K_ADDR:  snprintf (buf, n, "-"); break;
        case K_EXE:
            bps_read_small (p, "exe", 1, buf, n);
            if (!buf[0]) snprintf (buf, n, "-");
            break;
        case K_STACK: snprintf (buf, n, "%016llx", p->start_stack); break;
        case K_BYTES: snprintf (buf, n, "%ld", p->vsize_bytes); break;
        case K_PRI_API: snprintf (buf, n, "%ld", -1 - p->priority); break;
        case K_PRI_BAR: snprintf (buf, n, "%ld", 1 + p->priority); break;
        case K_PRI_BAZ: snprintf (buf, n, "%ld", 100 + p->priority); break;
        case K_PRI_FOO: snprintf (buf, n, "%ld", p->priority - 20); break;
        case K_LIM: snprintf (buf, n, "xx"); break;
        /* procps cycles the demonstration fields as the table advances. */
        case K_LEFT: case K_LEFT2: case K_RIGHT: case K_RIGHT2:
        case K_UNLIMITED: case K_UNLIMITED2: {
            static const char *const left[] = { "tty7", "3270/tty4", "ttySMX0", "iseries/vtty42", "pts/9999" };
            static const char *const right[] = { "59:59", "9-23:59:59", "99-23:59:59", "999-23:59:59" };
            static const char *const text[] = { "[123456789-12345] <defunct>", "123456789-123456", "ps", "unlimited" };
            static const unsigned left2[] = { 1, 2, 4, 0 };
            static const unsigned right2[] = { 3, 1, 2 };
            static const unsigned text2[] = { 1, 2, 0, 3 };
            size_t r = bps_sample_row;
            const char *v;
            if (col == K_LEFT || col == K_LEFT2)
                v = left[col == K_LEFT ? r % 5 : left2[r % 4]];
            else if (col == K_RIGHT || col == K_RIGHT2)
                v = right[col == K_RIGHT ? r % 4 : right2[r % 3]];
            else
                v = text[col == K_UNLIMITED ? r % 3 : text2[r % 4]];
            snprintf (buf, n, "%s", v);
            break;
        }
        case K_MAJFLT: snprintf (buf, n, "%ld", p->maj_flt); break;
        case K_TRS: case K_DRS: snprintf (buf, n, "%lld", bps_num_value (p, col)); break;
        case K_PENDING: case K_BLOCKED: case K_IGNORED: case K_CAUGHT: {
            unsigned long long m = col == K_PENDING ? p->sig_pnd : col == K_BLOCKED ? p->sig_blk
                                 : col == K_IGNORED ? p->sig_ign : p->sig_cgt;
            if (bps_signames) {
                /* procps 4.0.4 reads the decimal prefix of the hex mask. */
                char hex[17];
                snprintf (hex, sizeof hex, "%016llx", m);
                bps_signal_names (strtoull (hex, NULL, 10), buf, n);
            }
            else if (bps_short_masks) snprintf (buf, n, "%s%08x", m >> 32 ? "<" : "", (unsigned) m);
            else snprintf (buf, n, "%016llx", m);
            break;
        }
        case K_LABEL:
            bps_read_small (p, "attr/current", 0, buf, n);
            if (!buf[0]) snprintf (buf, n, "-");
            break;
        /* procps prints zero registers on current kernels. */
        case K_REG:  snprintf (buf, n, "%016x", 0); break;
        case K_SLICE: {
            char cg[BPS_PATH_MAX];
            bps_read_small (p, "cgroup", 0, cg, sizeof cg);
            snprintf (buf, n, "%s", !strcmp (cg, "0::/") ? "-.slice" : "-");
            for (char *part = strchr (cg, '/'); part; ) {
                char *next = strchr (++part, '/');
                if (next) *next = 0;
                size_t len = strlen (part);
                if (len > 6 && !strcmp (part + len - 6, ".slice"))
                    snprintf (buf, n, "%s", part);
                part = next;
            }
            break;
        }
        case K_DASH: snprintf (buf, n, "-"); break;
        case K_MINFLT: snprintf (buf, n, "%ld", p->min_flt); break;
        case K_CP: snprintf (buf, n, "%3d", (int) (bps_cpu_percent (p) * 10)); break;
        case K_AGID: case K_AGNICE: snprintf (buf, n, "%lld", bps_num_value (p, col)); break;
        case K_CUC: case K_CUU: {
            long long m = bps_num_value (p, col);
            snprintf (buf, n, "%lld.%03lld", m / 1000, m % 1000);
            break;
        }
        case K_RBYTES: case K_WBYTES: case K_RCHARS: case K_WCHARS: case K_ROPS: case K_WOPS:
        case K_WCBYTES:
        case K_PSS: case K_USS: case K_SIZE: case K_LUID: case K_NUMA: {
            long long v = bps_extra_value (p, col);
            if (v < 0) snprintf (buf, n, "-");
            else snprintf (buf, n, "%lld", v);
            break;
        }
        case K_CGROUP: {
            /* Every hierarchy line of /proc/PID/cgroup, comma separated. */
            char path[BPS_PATH_MAX], *line = NULL;
            size_t cap = 0, at = 0;
            snprintf (buf, n, "-");
            if (bps_proc_pid_path (path, sizeof path, p->pid, "cgroup") < 0) break;
            FILE *fp = fopen (path, "r");
            if (!fp) break;
            ssize_t got;
            while ((got = getline (&line, &cap, fp)) > 0 && at + 1 < n) {
                if (line[got - 1] == '\n') line[--got] = '\0';
                /* procps leaves out a hierarchy at its root ("0::/"). */
                char *path = strchr (line, ':');
                path = path ? strchr (path + 1, ':') : NULL;
                if (path && !strcmp (path + 1, "/")) continue;
                at += snprintf (buf + at, n - at, "%s%s", at ? "," : "", line);
                if (at >= n) at = n - 1;
            }
            free (line);
            fclose (fp);
            if (!at) snprintf (buf, n, "-");
            break;
        }
    }
}

/* The output width from --cols/--width/--columns or an exported COLUMNS;
   0 is unlimited (no width given, or w twice). Only a left-aligned last value
   is cut to it, keeping at least three characters; headers are not cut. */
static int bps_out_cols;

/* Lay out one line of TEXTS (values or headers) in COLS. */
static void
bps_print_line (const bps_colspec *cols, int n_cols, char texts[][BPS_TEXT], int header)
{
    char line[BPS_MAX_COLS * (144 + 512) + 2 * BPS_TEXT];
    size_t len = 0;           /* bytes in line, including padding */
    size_t content = 0;       /* end of the last nonblank value */
    size_t pos = 0;           /* nominal end of the previous column */
    for (int i = 0; i < n_cols; i++) {
        const bps_key *k = cols[i].key;
        int last = i == n_cols - 1;
        char *t = texts[i];
        size_t w = (size_t) cols[i].width, l = strlen (t);
        size_t start = i ? pos + 1 : 0;
        /* A short KEY:WIDTH header can overflow the nominal field. */
        if (!header && k->col == K_FNAME && w > 8) w = 8;
        if (!header && bps_signames && k->col >= K_PENDING && k->col <= K_CAUGHT) {
            size_t limit = last ? (bps_out_cols > (int) start ? bps_out_cols - start : l) : w;
            if (limit && l > limit) {
                size_t cut = limit - 1;
                while (cut && t[cut] != ',') cut--;
                if (!cut) cut = limit - 1;
                t[cut] = '+';
                t[cut + 1] = 0;
                l = cut + 1;
            }
        }
        if (!header && (k->flags & BPS_NAME) && !bps_bsd_n && !last && l > w && w > 0) {
            t[w - 1] = '+';
            t[w] = '\0';
            l = w;
        } else if (!header && (k->flags & BPS_CUT) && !last && l > w) {
            t[w] = '\0';
            l = w;
        }
        /* At least one blank after the previous value. */
        size_t min = i ? content + 1 : 0;
        size_t at;
        if (k->col >= K_PENDING && k->col <= K_CAUGHT && !bps_signames) {
            /* The mask itself has a fixed width even with a custom :N. */
            size_t mask = bps_short_masks ? 9 : 16;
            at = start + (l < mask ? mask - l : 0);
            if (at < min) at = min;
            pos = start + w + (bps_short_masks ? 0 : 7);
        } else if (k->align == 'R' || (bps_bsd_n && (k->flags & BPS_NAME))) {
            size_t end = start + w;
            /* Explicitly narrow fields overflow to the right. In the
               built-in -l format SZ shares the padding of ADDR. */
            at = w >= l || (k->col == K_SZ && k->name[0] == '_' && end >= l)
                 ? end - l : start;
            if (at < min) at = min;
            pos = end;
        } else {
            at = start > min ? start : min;
            /* An overflowing text does not move the column end; the next
               value keeps one blank after it through MIN. */
            pos = start + w;
        }
        /* When a final variable field starts exactly at the screen edge,
           procps still emits the first character of its heading. */
        if (header && last && (k->flags & BPS_CUT) && bps_out_cols > 0
            && at == (size_t) bps_out_cols && l > 1)
            l = 1;
        if (!header && last && k->align != 'R' && !(bps_bsd_n && (k->flags & BPS_NAME)) && bps_out_cols > 0) {
            size_t room = (size_t) bps_out_cols > at ? (size_t) bps_out_cols - at : 0;
            if (room < 3 && (k->flags & BPS_CUT)) room = 3;
            if (!room) room = 1;
            if (l > room) {
                /* Do not split a UTF-8 sequence. */
                while (room > 0 && ((unsigned char) t[room] & 0xC0) == 0x80) room--;
                if ((k->flags & BPS_NAME) && room) t[room - 1] = '+';
                t[room] = '\0';
                l = room;
            }
        }
        /* procps emits at most 144 padding spaces between fields. */
        if (at > len + 144) at = len + 144;
        while (len < at && len < sizeof line - 1) line[len++] = ' ';
        if (len > at) len = at;
        if (len + l >= sizeof line) l = sizeof line - 1 - len;
        memcpy (line + len, t, l);
        len += l;
        if (l || (k->col >= K_PENDING && k->col <= K_CAUGHT)) content = len;
    }
    /* Right-aligned values already end at their column; left-aligned last
       values stop at their text. */
    line[len] = '\0';
    puts (line);
}

static void
bps_print_header (const bps_colspec *cols, int n_cols)
{
    static char texts[BPS_MAX_COLS][BPS_TEXT];
    int any = 0;
    for (int i = 0; i < n_cols; i++) {
        snprintf (texts[i], sizeof texts[i], "%s", cols[i].header);
        if (cols[i].header[0]) any = 1;
    }
    if (any) bps_print_line (cols, n_cols, texts, 1);
    else bps_sample_row = 1;
}

static int bps_forest_depth;   /* --forest level of the row being printed */
static int bps_forest_unix;    /* -H: two spaces per level, no \\_ */

/* --headers: rows until the header repeats (0: never). */
static int bps_hdr_every, bps_hdr_left, bps_hdr_n;
static const bps_colspec *bps_hdr_cols;

/* The header even when every heading is blank, as --headers prints it. */
static void
bps_print_header_always (const bps_colspec *cols, int n_cols)
{
    static char texts[BPS_MAX_COLS][BPS_TEXT];
    for (int i = 0; i < n_cols; i++)
        snprintf (texts[i], sizeof texts[i], "%s", cols[i].header);
    bps_print_line (cols, n_cols, texts, 1);
}

static void
bps_print_row (const bps_proc *p, const bps_colspec *cols, int n_cols)
{
    static char texts[BPS_MAX_COLS][BPS_TEXT];
    if (bps_hdr_every > 0 && bps_hdr_left-- == 0) {
        bps_print_header_always (bps_hdr_cols, bps_hdr_n);
        bps_hdr_left = bps_hdr_every - 1;
    }
    for (int i = 0; i < n_cols; i++) {
        bps_col c = cols[i].key->col;
        if ((bps_m_row == 1 && (c == K_LWP || c == K_STAT || c == K_STATE || c == K_PSR
            || c == K_NI || c == K_PRI || c == K_OPRI || c == K_PRIORITY || c == K_WCHAN))
            || (bps_m_row == 2 && (c == K_PID || c == K_PPID || c == K_NLWP || c == K_TTY
            || c == K_RSS || c == K_VSZ || c == K_SZ || c == K_PSS || c == K_USS || c == K_PMEM
            || c == K_ARGS || c == K_COMM || c == K_FNAME))) {
            snprintf (texts[i], sizeof texts[i], "-");
            continue;
        }
        if (bps_forest_depth > 0 && bps_forest_unix && (c == K_ARGS || c == K_COMM || c == K_FNAME)) {
            int pre = bps_forest_depth * 2;
            snprintf (texts[i], sizeof texts[i], "%*s", pre < BPS_TEXT / 2 ? pre : BPS_TEXT / 2, "");
            size_t at = strlen (texts[i]);
            bps_value (p, c, texts[i] + at, sizeof texts[i] - at);
        } else if (bps_forest_depth > 0 && (c == K_ARGS || c == K_COMM || c == K_FNAME)) {
            int pre = (bps_forest_depth - 1) * 4;
            snprintf (texts[i], sizeof texts[i], "%*s \\_ ", pre, "");
            size_t at = strlen (texts[i]);
            bps_value (p, c, texts[i] + at, sizeof texts[i] - at);
        } else
            bps_value (p, c, texts[i], sizeof texts[i]);
    }
    bps_print_line (cols, n_cols, texts, 0);
    bps_sample_row++;
}

#define BPS_MAX_SORT 16
typedef struct { const bps_key *key; int desc; } bps_sortkey;
static bps_sortkey bps_sort_keys[BPS_MAX_SORT];
static int bps_n_sort;

/* --sort=[+|-]KEY[,[+|-]KEY]...; KEY is any -o key name. */
static int
bps_add_sort (const char *spec)
{
    char buf[256];
    if (bps_n_sort) {
        bps_usage_error ("multiple sort options");
        return -1;
    }
    size_t len = strlen (spec);
    if (len == 0) {
        bps_usage_error ("long sort specification must follow --sort");
        return -1;
    }
    if (len >= sizeof buf) goto bad;
    for (size_t i = 0; i < len; i++)
        if (strchr (", \t", spec[i]) && (!i || strchr (", \t", spec[i - 1]))) {
            bps_usage_error ("improper sort list");
            return -1;
        }
    memcpy (buf, spec, len + 1);
    for (char *save = NULL, *tok = strtok_r (buf, ", \t", &save); tok;
         tok = strtok_r (NULL, ", \t", &save)) {
        int desc = 0;
        if (*tok == '+' || *tok == '-') desc = *tok++ == '-';
        const bps_key *k = bps_key_find (tok, 0);
        if (bps_n_sort >= BPS_MAX_SORT || !k) goto bad;
        bps_sort_keys[bps_n_sort].key = k;
        bps_sort_keys[bps_n_sort++].desc = desc;
    }
    return 0;
bad:
    bps_usage_error ("unknown sort specifier");
    return -1;
}

/* BSD O as a sort order: one-letter keys from procps' OBSOLETE SORT KEYS,
   each once, with an optional + or - and no commas. Keys bash-os has no
   exact column for sort by the nearest one (j J k: cpu time; n N: the
   process's own faults; R S: rss). */
static int
bps_add_short_sort (const char *s)
{
    static const struct { char code; const char *key; } map[] = {
        { 'c', "comm" }, { 'C', "pcpu" }, { 'f', "flags" }, { 'g', "pgrp" },
        { 'G', "tpgid" }, { 'j', "time" }, { 'J', "time" }, { 'k', "time" },
        { 'm', "min_flt" }, { 'M', "maj_flt" }, { 'n', "min_flt" }, { 'N', "maj_flt" },
        { 'o', "sid" }, { 'p', "pid" }, { 'P', "ppid" }, { 'r', "rss" },
        { 'R', "rss" }, { 's', "size" }, { 'S', "rss" }, { 't', "tty" },
        { 'T', "start_time" }, { 'U', "uid" }, { 'u', "user" }, { 'v', "vsz" },
        { 'y', "priority" },
    };
    bps_sortkey keys[BPS_MAX_SORT];
    char seen[256] = { 0 };
    int n = 0;
    while (*s) {
        int desc = 0;
        if (*s == '+' || *s == '-') desc = *s++ == '-';
        const char *key = NULL;
        for (size_t i = 0; i < sizeof map / sizeof map[0] && !key; i++)
            if (map[i].code == *s) key = map[i].key;
        if (!key || seen[(unsigned char) *s] || n >= BPS_MAX_SORT) return -1;
        seen[(unsigned char) *s++] = 1;
        keys[n].key = bps_key_find (key, 0);
        keys[n++].desc = desc;
    }
    if (n == 0 || bps_n_sort + n > BPS_MAX_SORT) return -1;
    memcpy (bps_sort_keys + bps_n_sort, keys, n * sizeof keys[0]);
    bps_n_sort += n;
    return 0;
}

static int
bps_compare_key (const bps_proc *a, const bps_proc *b, const bps_key *k)
{
    /* Some sort keys use a different proc field than their display. */
    if (k->col == K_LABEL) return (a->pid > b->pid) - (a->pid < b->pid);
    if (k->col == K_TRS || k->col == K_DRS || k->col == K_SIZE)
        return (a->vsize_bytes > b->vsize_bytes) - (a->vsize_bytes < b->vsize_bytes);
    if (!strcmp (k->name, "vsize")) return 0;
    if (k->col == K_STAT) return a->state - b->state;
    if (k->flags & BPS_NUM) {
        bps_col col = k->col == K_CPUTIMES ? K_TIME : k->col;
        long long x = bps_num_value (a, col), y = bps_num_value (b, col);
        return x < y ? -1 : x > y;
    }
    char x[512], y[512];
    bps_value (a, k->col, x, sizeof x);
    bps_value (b, k->col, y, sizeof y);
    return strcmp (x, y);
}

static int
bps_cmp_long (long a, long b)
{
    return a < b ? -1 : a > b;
}

static int
bps_compare (const void *x, const void *y)
{
    const bps_proc *a = x, *b = y;
    for (int i = 0; i < bps_n_sort; i++) {
        int c = bps_compare_key (a, b, bps_sort_keys[i].key);
        if (c) return bps_sort_keys[i].desc ? -c : c;
    }
    /* Keep /proc order (pid, then thread id) between equal keys. */
    int c = bps_cmp_long (a->pid, b->pid);
    return c ? c : bps_cmp_long (a->lwp, b->lwp);
}

/* A BSD-syntax option word (no dash): procps' a, u, x, j, l, v, s, f
   (forest), w and o FORMAT. */
static int
bps_key_cmp (const void *a, const void *b)
{
    return strcmp (((const bps_key *) a)->name, ((const bps_key *) b)->name);
}

/* BSD L: every format key and its default header, sorted (a6-057). */
static int
bps_list_keys (void)
{
    enum { N = sizeof bps_keys / sizeof bps_keys[0] };
    static bps_key sorted[N];
    memcpy (sorted, bps_keys, sizeof sorted);
    qsort (sorted, N, sizeof sorted[0], bps_key_cmp);
    for (size_t i = 0; i < N; i++)
        if (bps_key_find (sorted[i].name, 0) && sorted[i].col != K_ADDR
            && strcmp (sorted[i].name, "nwchan") && strcmp (sorted[i].name, "alarm")
            && strcmp (sorted[i].name, "tmout"))
            printf ("%-12s %-8.8s\n", sorted[i].name, sorted[i].header);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

static int
bps_bsd_word (const char *s)
{
    if (!s[0] || !isalpha ((unsigned char) s[0])) return 0;
    for (const char *p = s; *p; p++) {
        /* o FORMAT, p PIDS, q PIDS, t TTYS, U USERS, k SORT, O FORMAT-OR-SORT:
           the rest is the argument */
        if (strchr ("opqtUkO", *p)) return 1;
        if (!strchr ("auxjlwvsfhncSeHXZLTmrgV", *p)) return -1;
    }
    return 1;
}

/* Replace the blank-delimited word FROM in S with TO. */
static void
bps_format_replace (char *s, size_t size, const char *from, const char *to)
{
    char pat[64], out[512];
    snprintf (pat, sizeof pat, " %s ", from);
    char padded[512];
    snprintf (padded, sizeof padded, " %s ", s);
    char *hit = strstr (padded, pat);
    if (!hit) return;
    *hit = '\0';
    snprintf (out, sizeof out, "%s %s %s", padded, to, hit + strlen (pat));
    /* trim the padding again */
    char *b = out;
    while (*b == ' ') b++;
    size_t n = strlen (b);
    while (n && b[n - 1] == ' ') b[--n] = '\0';
    snprintf (s, size, "%s", b);
}

/* --forest (BSD f): procps' process tree. Roots are the listed processes
   whose parent is not listed, last pid first; children follow their parent
   in pid order, one level deeper, except that pid 1's children stay at the
   top level. The command column is prefixed with " \\_ " per level.
   SysV -H (UNIX) is the same tree with every child one level deeper,
   pid 1's too, and two spaces of indent per level. */

static void
bps_forest_emit (const bps_list *l, size_t i, int depth, size_t *order, int *depths,
                 size_t *n, unsigned char *done, int unixy)
{
    if (done[i]) return;
    done[i] = 1;
    order[*n] = i;
    depths[(*n)++] = depth;
    int child_depth = l->v[i].pid == 1 && !unixy ? 0 : depth + 1;
    for (size_t j = 0; j < l->n; j++)
        if (!done[j] && j != i && l->v[j].ppid == l->v[i].pid && l->v[j].lwp == l->v[j].pid)
            bps_forest_emit (l, j, child_depth, order, depths, n, done, unixy);
}

static int
bps_forest_order (const bps_list *l, size_t *order, int *depths, int unixy)
{
    unsigned char *done = calloc (l->n ? l->n : 1, 1);
    size_t n = 0;
    if (!done) return -1;
    for (size_t k = l->n; k-- > 0; ) {
        int listed = 0;
        for (size_t j = 0; j < l->n && !listed; j++)
            listed = j != k && l->v[j].pid == l->v[k].ppid;
        if (!listed && l->v[k].lwp == l->v[k].pid)
            bps_forest_emit (l, k, 0, order, depths, &n, done, unixy);
    }
    /* Anything left (threads, a cycle) keeps its place at the top level. */
    for (size_t k = 0; k < l->n; k++)
        if (!done[k]) { done[k] = 1; order[n] = k; depths[n++] = 0; }
    free (done);
    return 0;
}

static int
bps_run (WORD_LIST *list)
{
    WORD_LIST *words = list;
    int all = 0, full = 0, Full = 0, longf = 0, jobs = 0, yflag = 0, quick = 0;
    int bsd = 0, bsd_a = 0, bsd_x = 0, bsd_u = 0, bsd_j = 0, bsd_l = 0, bsd_operand = 0;
    bps_colspec cols[BPS_MAX_COLS];
    int n_cols = 0;
    int explicit_pids[256];
    int n_pids = 0, quick_pids[256], n_quick = 0;
    uid_t euids[64], ruids[64];
    int n_euids = 0, n_ruids = 0;
    char cmds[64][64];
    int n_cmds = 0;
    int ppids[256];
    int n_ppids = 0;
    int no_headers = 0, threads = 0, end_options = 0, forest = 0, bsd_v = 0, bsd_s = 0;
    int bsd_X = 0, label = 0, context = 0, m_threads = 0, negate = 0;
    int sysv_a = 0, sysv_d = 0, bsd_T = 0, running_only = 0;
    int out_cols = 0, wide = 0;
    int fmt_psr = 0, fmt_class = 0, multi_headers = 0, screen_rows = 0;
    bps_bsd_n = bps_bsd_c = bps_bsd_e = bps_m_row = 0;
    bps_cumulative = bps_signames = bps_short_masks = 0;
    bps_lstart_fmt[0] = '\0';
    int sids[256], n_sids = 0;
    gid_t gids[64], rgids[64];
    int n_rgids = 0;
    int n_gids = 0;
    char ttys[64][64];
    int n_ttys = 0;
    char O_list[512] = "";
    bps_list procs = { 0 };
    int rc = EXECUTION_SUCCESS;

    bps_n_sort = 0;
    bps_sample_row = 0;
    bps_out_cols = 0;
    bps_parsing = 1;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        int bsd_word = end_options || w[0] != '-' || !w[1];
        if (bps_force_bsd) {
            /* The BSD retry: a word that was BSD syntax already fails it,
               as procps does; a single-dash word is read without its dash. */
            if (bsd_word) {
                bps_usage_error ("unsupported option (BSD syntax)");
                return EXECUTION_FAILURE;
            }
            if (w[1] != '-') { w++; bsd_word = 1; }
            if (bsd_word && isdigit ((unsigned char) *w)) {
                bps_usage_error ("garbage option");
                return EXECUTION_FAILURE;
            }
        }
        /* -7 is the process 7, as the operand 7 is. */
        if (!bsd_word && isdigit ((unsigned char) w[1])) {
            bsd = 1;
            if (bps_add_pid_list (w + 1, explicit_pids, &n_pids,
                                  (int) (sizeof explicit_pids / sizeof explicit_pids[0])) < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        if (bsd_word) {
            int b = bps_bsd_word (w);
            if (b < 0) {
                bps_usage_error ("unsupported option (BSD syntax)");
                return EXECUTION_FAILURE;
            }
            if (b > 0) {
                bsd = 1;
                for (const char *c = w; *c; c++)
                    switch (*c) {
                        case 'g': break;
                        case 'V':
                            if (list != words || list->next || strcmp (w, "V")) {
                                bps_usage_error ("the option is exclusive: V");
                                return EXECUTION_FAILURE;
                            }
                            puts ("ps (bash-os) 1.0");
                            return EXECUTION_SUCCESS;
                        case 'L':
                            /* procps lists the keys only for a lone L; the
                               BSD retry of `ps -LT` must still fail. */
                            if (list != words || list->next || strcmp (w, "L")) {
                                bps_usage_error ("the option is exclusive: L");
                                return EXECUTION_FAILURE;
                            }
                            return bps_list_keys ();
                        case 'a': bsd_a = 1; break;
                        case 'x': bsd_x = 1; break;
                        case 'u': bsd_u = 1; break;
                        case 'j': bsd_j = 1; break;
                        case 'l': bsd_l = 1; break;
                        case 'v': bsd_v = 1; break;
                        case 's': bsd_s = 1; break;
                        case 'f': forest = 'g'; break;
                        case 'h': no_headers = 1; break;
                        case 'n': bps_bsd_n = 1; break;
                        case 'c': bps_bsd_c = 1; break;
                        case 'e': bps_bsd_e = 1; break;
                        /* S: add the CPU time of dead children, as --cumulative. */
                        case 'S': bps_cumulative = 1; break;
                        case 'w': wide++; break;
                        case 'H': threads = 'H'; break;
                        case 'X': bsd_X = 1; break;
                        case 'Z': label = 1; break;
                        case 'T': bsd_T = 1; break;
                        case 'm': m_threads = 1; break;
                        /* r restricts any selection to running processes. */
                        case 'r': running_only = 1; break;
                        case 'o': case 'p': case 'q': case 't': case 'U': case 'k': case 'O': {
                            const char *arg = c + 1;
                            /* A t that ends the command line selects the
                               terminal of ps itself (r85-a3-012). */
                            if (*c == 't' && !*arg && !list->next) {
                                bsd_T = 1;
                                goto bsd_done;
                            }
                            if (!*arg) {
                                list = list->next;
                                if (!list) {
                                    bps_usage_error (*c == 'o' ? "format specification must follow o"
                                                     : *c == 'p' ? "list of process IDs must follow p"
                                                     : *c == 'q' ? "list of process IDs must follow q"
                                                     : *c == 'k' ? "long sort specification must follow 'k'"
                                                     : *c == 'O' ? "format or sort specification must follow O"
                                                     : "list of users must follow U");
                                    return EXECUTION_FAILURE;
                                }
                                arg = list->word->word;
                            }
                            if (*c == 'k') {
                                if (bps_add_sort (arg) < 0)
                                    return EXECUTION_FAILURE;
                            } else if (*c == 'O') {
                                /* procps' heuristic: one-letter sort keys first,
                                   else -O's preloaded format with the command
                                   name, which must be the first format. */
                                if (bps_add_short_sort (arg) == 0)
                                    goto bsd_done;
                                if (n_cols > 0) {
                                    bps_usage_error ("option O is neither first format nor sort order");
                                    return EXECUTION_FAILURE;
                                }
                                int was_quiet = bps_quiet;
                                bps_quiet = 1;
                                bps_add_format ("pid", cols, &n_cols);
                                int bad = bps_add_o_list (arg, cols, &n_cols) < 0;
                                bps_quiet = was_quiet;
                                if (bad) {
                                    bps_usage_error ("bad sorting code");
                                    return EXECUTION_FAILURE;
                                }
                                bps_add_format ("state tname time comm", cols, &n_cols);
                            } else if (*c == 't') {
                                if (bps_add_tty_list (arg, ttys, &n_ttys, 64) < 0)
                                    return EXECUTION_FAILURE;
                            } else if (*c == 'p' || *c == 'q') {
                                /* q is p in quick mode: the given order. */
                                if (*c == 'q') quick++;
                                if (bps_add_pid_list (arg, *c == 'q' ? quick_pids : explicit_pids,
                                                      *c == 'q' ? &n_quick : &n_pids,
                                                      (int) (sizeof explicit_pids / sizeof explicit_pids[0])) < 0)
                                    return EXECUTION_FAILURE;
                            } else if (*c == 'U') {
                                if (bps_add_user_list (arg, euids, &n_euids, 64) < 0)
                                    return EXECUTION_FAILURE;
                            } else if (bps_add_o_list (arg, cols, &n_cols) < 0)
                                return EXECUTION_FAILURE;
                            goto bsd_done;
                        }
                    }
            bsd_done:
                continue;
            }
            /* A bare PID selects it, as -p does, with BSD-style output. */
            if (bps_add_pid_operand (w, explicit_pids, &n_pids,
                                     (int) (sizeof explicit_pids / sizeof explicit_pids[0])) < 0)
                return EXECUTION_FAILURE;
            bsd_operand = 1;
            continue;
        }
        if (!strcmp (w, "--")) { end_options = 1; continue; }
        if (!strcmp (w, "--help")) {
            bps_quiet = 0;
            builtin_usage ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version")) {
            if (list != words || list->next) {
                bps_usage_error ("the option is exclusive: --version");
                return EXECUTION_FAILURE;
            }
            puts ("ps (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--context")) { context = 1; continue; }
        if (!strcmp (w, "--date-format") || !strncmp (w, "--date-format=", 14)) {
            const char *arg = w[13] == '=' ? w + 14 : NULL;
            if (!arg && list->next) { list = list->next; arg = list->word->word; }
            if (!arg || !*arg) {
                bps_usage_error ("date format must follow --date-format");
                return EXECUTION_FAILURE;
            }
            snprintf (bps_lstart_fmt, sizeof bps_lstart_fmt, "%s", arg);
            continue;
        }
        if (!strcmp (w, "--forest")) { forest = 'g'; continue; }
        /* -N, --deselect: every process the selection does not pick. */
        if (!strcmp (w, "--deselect")) { negate = 1; continue; }
        /* The output width: the last value is cut to it (see bps_print_line). */
        if (!strcmp (w, "--cols") || !strcmp (w, "--columns") || !strcmp (w, "--width")
            || !strncmp (w, "--cols=", 7) || !strncmp (w, "--columns=", 10) || !strncmp (w, "--width=", 8)) {
            const char *arg = strchr (w, '=');
            char *end;
            long n = 0;
            if (arg) arg++;
            else if (list->next) { list = list->next; arg = list->word->word; }
            if (!arg || (n = strtol (arg, &end, 10)) <= 0 || *end) {
                bps_usage_error ("number of columns must follow --cols, --width, or --columns");
                return EXECUTION_FAILURE;
            }
            out_cols = n > 1000000 ? 1000000 : (int) n;
            continue;
        }
        /* --headers repeats the header once per screen of --rows lines. */
        /* procps accepts every header/heading spelling, singular and plural,
         * with and without the dash after "no" (r97-a1-003). */
        if (!strcmp (w, "--headers") || !strcmp (w, "--header") ||
            !strcmp (w, "--heading") || !strcmp (w, "--headings")) {
            no_headers = 0; multi_headers = 1; continue;
        }
        if (!strcmp (w, "--no-headers") || !strcmp (w, "--no-heading") ||
            !strcmp (w, "--no-header") || !strcmp (w, "--no-headings") ||
            !strcmp (w, "--noheaders") || !strcmp (w, "--noheading") ||
            !strcmp (w, "--noheader") || !strcmp (w, "--noheadings")) {
            no_headers = 1;
            multi_headers = 0;
            continue;
        }
        /* --lines/--rows N: the screen height (r85-a3-013). */
        if (!strcmp (w, "--lines") || !strcmp (w, "--rows")
            || !strncmp (w, "--lines=", 8) || !strncmp (w, "--rows=", 7)) {
            const char *arg = strchr (w, '=');
            char *end;
            long n = 0;
            if (arg) arg++;
            else if (list->next) { list = list->next; arg = list->word->word; }
            if (!arg || !*arg || (n = strtol (arg, &end, 10)) <= 0 || *end) {
                bps_usage_error ("number of rows must follow --rows or --lines");
                return EXECUTION_FAILURE;
            }
            screen_rows = n > 1000000 ? 1000000 : (int) n;
            continue;
        }
        /* --signames: signal masks by name; --cumulative: as BSD S. */
        if (!strcmp (w, "--signames") || !strncmp (w, "--signames=", 11)) { bps_signames = 1; continue; }
        if (!strcmp (w, "--cumulative")) { bps_cumulative = 1; continue; }
        if (!strcmp (w, "--sid") || !strncmp (w, "--sid=", 6)
            || !strcmp (w, "--quick-pid") || !strncmp (w, "--quick-pid=", 12)) {
            const char *arg = strchr (w, '=');
            if (w[2] == 'q') quick++;
            if (arg) arg++;
            else {
                list = list->next;
                if (!list) {
                    bps_usage_error (w[2] == 'q' ? "List of process IDs must follow --quick-pid."
                                                  : "list of session IDs must follow --sid");
                    return EXECUTION_FAILURE;
                }
                arg = list->word->word;
            }
            int bad = w[2] == 's'
                ? bps_add_pid_list (arg, sids, &n_sids, (int) (sizeof sids / sizeof sids[0]))
                : bps_add_pid_list (arg, quick_pids, &n_quick,
                                    (int) (sizeof explicit_pids / sizeof explicit_pids[0]));
            if (bad < 0) return EXECUTION_FAILURE;
            continue;
        }
        if (!strcmp (w, "--tty") || !strncmp (w, "--tty=", 6)) {
            const char *arg = w[5] == '=' ? w + 6 : NULL;
            if (!arg) {
                list = list->next;
                if (!list) {
                    bps_usage_error ("list of ttys must follow --tty");
                    return EXECUTION_FAILURE;
                }
                arg = list->word->word;
            }
            if (bps_add_tty_list (arg, ttys, &n_ttys, 64) < 0) return EXECUTION_FAILURE;
            continue;
        }
        if (!strcmp (w, "--pid") || !strcmp (w, "--ppid") || !strcmp (w, "--sort")
            || !strcmp (w, "--format")) {
            const char *opt = w;
            list = list->next;
            if (!list) {
                bps_usage_error (opt[2] == 's' ? "long sort specification must follow --sort"
                                 : opt[2] == 'f' ? "format specification must follow --format"
                                 : opt[3] == 'i' ? "list of process IDs must follow --pid"
                                 : "list of process IDs must follow --ppid");
                return EXECUTION_FAILURE;
            }
            int bad = opt[2] == 's' ? bps_add_sort (list->word->word)
                    : opt[2] == 'f' ? bps_add_o_list (list->word->word, cols, &n_cols)
                    : opt[3] == 'i' ? bps_add_pid_list (list->word->word, explicit_pids, &n_pids,
                                                        (int) (sizeof explicit_pids / sizeof explicit_pids[0]))
                    : bps_add_pid_list (list->word->word, ppids, &n_ppids,
                                        (int) (sizeof ppids / sizeof ppids[0]));
            if (bad < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        if (!strncmp (w, "--pid=", 6)) {
            if (bps_add_pid_list (w + 6, explicit_pids, &n_pids,
                                  (int) (sizeof explicit_pids / sizeof explicit_pids[0])) < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        if (!strncmp (w, "--ppid=", 7)) {
            if (bps_add_pid_list (w + 7, ppids, &n_ppids, (int) (sizeof ppids / sizeof ppids[0])) < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        if (!strncmp (w, "--sort=", 7)) {
            if (bps_add_sort (w + 7) < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        if (!strncmp (w, "--format=", 9)) {
            if (bps_add_o_list (w + 9, cols, &n_cols) < 0)
                return EXECUTION_FAILURE;
            continue;
        }
        /* procps: --user/--User take effective/real user lists, --group/--Group
           effective/real group lists, as NAME=LIST or NAME LIST. */
        if (!strncmp (w, "--user", 6) || !strncmp (w, "--User", 6)
            || !strncmp (w, "--group", 7) || !strncmp (w, "--Group", 7)) {
            size_t kl = (w[2] == 'u' || w[2] == 'U') ? 6 : 7;
            if (w[kl] == '\0' || w[kl] == '=') {
                const char *arg = w[kl] == '=' ? w + kl + 1 : NULL;
                if (!arg) {
                    list = list->next;
                    if (!list) {
                        bps_usage_error (kl == 6 ? "list of users must follow --User"
                                                 : "list of real groups must follow --Group");
                        return EXECUTION_FAILURE;
                    }
                    arg = list->word->word;
                }
                int bad;
                if (kl == 6)
                    bad = bps_add_user_list (arg, w[2] == 'u' ? euids : ruids,
                                             w[2] == 'u' ? &n_euids : &n_ruids, 64);
                else
                    bad = bps_add_group_list (arg, w[2] == 'g' ? gids : rgids,
                                              w[2] == 'g' ? &n_gids : &n_rgids, 64);
                if (bad < 0) return EXECUTION_FAILURE;
                continue;
            }
        }
        if (w[1] == '-') {
            bps_usage_error ("unknown gnu long option");
            return EXECUTION_FAILURE;
        }
        for (const char *c = w + 1; *c; c++) {
            switch (*c) {
                case 'e': case 'A': all = 1; break;
                /* POSIX -a: processes with a terminal, other than session
                   leaders; -d: every process but session leaders. */
                case 'a':           sysv_a = 1; break;
                case 'd':           sysv_d = 1; break;
                case 'f':           full = 1; break;
                case 'F':           Full = 1; break;
                case 'l':           longf = 1; break;
                case 'j':           jobs = 1; break;
                case 'y':           yflag = 1; break;
                case 'w':           wide++; break;
                case 'M': case 'Z': label = 1; break;
                case 'm':           m_threads = 1; break;
                case 'H':           forest = 'u'; break;
                case 'N':           negate = 1; break;
                /* -P: a PSR column in the standard formats (r85-a3-013). */
                case 'P':           fmt_psr = 1; break;
                /* -c: scheduling class and priority instead of C, PRI and NI. */
                case 'c':           fmt_class = 1; break;
                /* -D FORMAT: the strftime format of lstart, as the next word. */
                case 'D':
                    if (c[1] || !list->next || !list->next->word->word[0]) {
                        bps_usage_error (c[1] ? "unsupported SysV option"
                                              : "date format must follow -D");
                        return EXECUTION_FAILURE;
                    }
                    list = list->next;
                    snprintf (bps_lstart_fmt, sizeof bps_lstart_fmt, "%s", list->word->word);
                    goto next_word;
                case 'L': case 'T':
                    if (threads && threads != *c) {
                        bps_usage_error ("thread flags conflict; can't use both -L and -T");
                        return EXECUTION_FAILURE;
                    }
                    threads = *c;
                    break;
                case 'o': case 'p': case 'u': case 'U': case 'C':
                case 'q': case 's': case 'g': case 't': case 'O': case 'G': {
                    /* Argument-taking options inside a combined token, e.g.
                       procps `ps -eo comm` or `ps -ep PID`. The remainder of
                       the token after this letter is the argument; if empty
                       the next word is consumed. */
                    char opt = *c;
                    const char *arg = c + 1;
                    if (opt == 'q') quick++;
                    if (*arg == '\0') {
                        list = list->next;
                        if (!list) {
char why[96];
                            snprintf (why, sizeof why,
                                opt == 'o' ? "format specification must follow -%c"
                                : opt == 'O' ? "format or sort specification must follow -%c"
                                : opt == 'p' || opt == 'q' ? "list of process IDs must follow -%c"
                                : opt == 'C' ? "list of command names must follow -%c"
                                : opt == 's' ? "list of session IDs must follow -%c"
                                : opt == 'g' ? "list of session leaders OR effective group names must follow -%c"
                                : opt == 't' ? "list of terminals (pty, tty...) must follow -%c"
                                : opt == 'G' ? "list of real groups must follow -%c"
                                : "list of users must follow -%c", opt);
                            bps_usage_error (why);
                            return EXECUTION_FAILURE;
                        }
                        arg = list->word->word;
                    }
                    if (opt == 'u' || opt == 'U') {
                        if (bps_add_user_list (arg, opt == 'u' ? euids : ruids,
                                               opt == 'u' ? &n_euids : &n_ruids, 64) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 'C') {
                        if (bps_add_name_list (arg, cmds, &n_cmds, 64) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 'o') {
                        if (bps_add_o_list (arg, cols, &n_cols) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 'O') {
                        /* -O LIST: -o preloaded with pid,LIST,state,tname,time,args. */
                        size_t ol = strlen (O_list);
                        snprintf (O_list + ol, sizeof O_list - ol, "%s%s", ol ? "," : "", arg);
                    } else if (opt == 's') {
                        if (bps_add_pid_list (arg, sids, &n_sids, (int) (sizeof sids / sizeof sids[0])) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 't') {
                        if (bps_add_tty_list (arg, ttys, &n_ttys, 64) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 'G') {
                        if (bps_add_group_list (arg, rgids, &n_rgids, 64) < 0)
                            return EXECUTION_FAILURE;
                    } else if (opt == 'g') {
                        /* procps: a number is a session, a name an effective group. */
                        char gb[512];
                        snprintf (gb, sizeof gb, "%s", arg);
                        for (char *sv = NULL, *t = strtok_r (gb, ", ", &sv); t; t = strtok_r (NULL, ", ", &sv)) {
                            char *e;
                            long v = strtol (t, &e, 10);
                            if (!*e && e != t && v > 0) {
                                if (n_sids < (int) (sizeof sids / sizeof sids[0])) sids[n_sids++] = (int) v;
                            } else {
                                struct group *gr = getgrnam (t);
                                if (!gr) {
                                    bps_usage_error ("group name does not exist");
                                    return EXECUTION_FAILURE;
                                }
                                if (n_gids < 64) gids[n_gids++] = gr->gr_gid;
                            }
                        }
                    } else {
                        if (bps_add_pid_list (arg, opt == 'q' ? quick_pids : explicit_pids,
                                              opt == 'q' ? &n_quick : &n_pids, (int) (sizeof explicit_pids / sizeof explicit_pids[0])) < 0)
                            return EXECUTION_FAILURE;
                    }
                    goto next_word;
                }
                case 'V':
                    if (c[1] != '\0' || c != w + 1) {
                        bps_usage_error ("the option is exclusive: -V");
                        return EXECUTION_FAILURE;
                    }
                    puts ("ps 1.0 (bash-loadable, procps-compatible)");
                    return EXECUTION_SUCCESS;
                default:
                    /* -x is BSD x only through the BSD retry. */
                    bps_usage_error (*c == 'x' ? "must set personality to get -x option"
                                               : "unsupported SysV option");
                    return EXECUTION_FAILURE;
            }
        }
    next_word:
        ;
    }
    /* procps' selection table: SysV -a/-d and BSD a/x do not mix. */
    if ((sysv_a || sysv_d) && (bsd_a || bsd_x)) {
        bps_usage_error ("process selection options conflict");
        return EXECUTION_FAILURE;
    }
    bps_parsing = bps_quiet = 0;

    if (O_list[0]) {
        if (n_cols > 0) {
            bps_usage_error ("conflicting format options");
            return EXECUTION_FAILURE;
        }
        bps_add_format ("pid", cols, &n_cols);
        if (bps_add_o_list (O_list, cols, &n_cols) < 0) return EXECUTION_FAILURE;
        bps_add_format ("state tname time args", cols, &n_cols);
    }
    if (context && (n_cols || longf || bsd_u || bsd_j || bsd_l || bsd_v || bsd_s)) {
        bps_usage_error ("conflicting format options");
        return EXECUTION_FAILURE;
    }
    if (n_cols > 0 && !O_list[0] && (longf || Full || jobs || bsd_u || bsd_j || bsd_l || bsd_v || bsd_s)) {
        bps_usage_error ("conflicting format options");
        return EXECUTION_FAILURE;
    }
    if ((fmt_psr || yflag) && n_cols > 0) {
        bps_usage_error ("can not use output modifiers with user-defined output");
        return EXECUTION_FAILURE;
    }
    if (yflag && !longf) {
        bps_usage_error ("modifier -y without format -l makes no sense");
        return EXECUTION_FAILURE;
    }
    /* Without any format option, an exported PS_FORMAT is the -o list;
       one procps cannot parse is ignored with a warning (r84-a3-006). */
    if (n_cols == 0 && !context && !O_list[0] && !(full || Full || longf || jobs || yflag || label || fmt_psr || fmt_class
                                       || bsd_u || bsd_j || bsd_l || bsd_v || bsd_s || bsd_X)) {
        SHELL_VAR *fv = find_variable ("PS_FORMAT");
        const char *fs = fv && exported_p (fv) && !invisible_p (fv) && !array_p (fv)
                         && !assoc_p (fv) ? value_cell (fv) : NULL;
        if (fs && *fs) {
            bps_last_why[0] = '\0';
            bps_quiet = 1;
            int bad = bps_add_o_list (fs, cols, &n_cols) < 0;
            bps_quiet = 0;
            if (bad) {
                n_cols = 0;
                fflush (stdout);
                fprintf (stderr, "warning: $PS_FORMAT ignored. (%s)\n", bps_last_why);
            }
        }
    }
    if (n_cols == 0) {
        char fmt[512];
        int sysv_full = full || Full;
        if (context)
            snprintf (fmt, sizeof fmt, "pid%s context args", jobs ? " pgid sid" : "");
        else if (bsd_v)
            snprintf (fmt, sizeof fmt, "pid tname stat bsdtime maj_flt _trs5 drs rss pmem args");
        else if (bsd_s)
            snprintf (fmt, sizeof fmt, "uid pid pending blocked ignored caught stat tname bsdtime args");
        else if (bsd_u)
            snprintf (fmt, sizeof fmt, "user pid pcpu pmem vsz rss tname stat start_time bsdtime args");
        else if (bsd_j)
            snprintf (fmt, sizeof fmt, "ppid pid pgid sid tname tpgid stat uid bsdtime args");
        else if (bsd_l)
            snprintf (fmt, sizeof fmt, "f uid pid ppid priority ni vsz rss wchan stat tname bsdtime args");
        else if (longf)
            snprintf (fmt, sizeof fmt, "%s state %s pid ppid%s%s c%s _opri ni %s wchan%s%s tname time %s",
                      yflag ? "" : "f", sysv_full ? "_uidname" : "uid",
                      jobs ? " pgid sid" : "", threads == 'L' ? " lwp" : "", threads == 'L' && sysv_full ? " nlwp" : "",
                      yflag ? "rss sz" : "_addrl _szl",
                      Full ? " rss psr" : "", sysv_full ? " stime" : "",
                      sysv_full ? "cmd" : "ucmd");
        else if (Full)
            snprintf (fmt, sizeof fmt, "_uidname pid ppid%s%s c%s sz rss psr stime tname time cmd",
                      jobs ? " pgid sid" : "", threads == 'L' ? " lwp" : "", threads == 'L' ? " nlwp" : "");
        else if (full)
            snprintf (fmt, sizeof fmt, "_uidname pid ppid%s%s c%s stime tname time cmd",
                      jobs ? " pgid sid" : "", threads == 'L' ? " lwp" : "", threads == 'L' ? " nlwp" : "");
        else if (jobs)
            snprintf (fmt, sizeof fmt, "pid%s pgid sid tname time ucmd", threads == 'L' ? " lwp" : "");
        else if (bsd || bsd_operand)
            snprintf (fmt, sizeof fmt, "pid%s tname stat bsdtime args", threads == 'L' ? " lwp" : "");
        else
            snprintf (fmt, sizeof fmt, "pid%s tname time ucmd", threads == 'L' ? " lwp" : "");
        if (threads == 'T' && !(bsd_v || bsd_s || bsd_u || bsd_j || bsd_l))
            bps_format_replace (fmt, sizeof fmt, "pid", "pid spid");
        /* procps switches a SysV format to BSD times and the full command
           for bare PID operands; formats other than -l also show STAT. */
        if (bsd_operand && !bsd && (sysv_full || longf || jobs)) {
            bps_format_replace (fmt, sizeof fmt, "time", longf ? "bsdtime" : "stat bsdtime");
            bps_format_replace (fmt, sizeof fmt, "ucmd", longf ? "cmd" : "args");
        }
        /* -P moves or adds psr before c, else before the terminal; the
           BSD u, j, l, v, s and X formats keep their columns. */
        if (fmt_psr && !(bsd_v || bsd_s || bsd_u || bsd_j || bsd_l)) {
            bps_format_replace (fmt, sizeof fmt, "psr", "");
            if (strstr (fmt, " c ")) bps_format_replace (fmt, sizeof fmt, "c", "psr c");
            else bps_format_replace (fmt, sizeof fmt, "tname", "psr tname");
        }
        if (fmt_class && !(bsd_v || bsd_s || bsd_u || bsd_j || bsd_l)) {
            bps_format_replace (fmt, sizeof fmt, "_opri ni", "");
            bps_format_replace (fmt, sizeof fmt, "c nlwp", "nlwp c");
            if (strstr (fmt, " c ")) bps_format_replace (fmt, sizeof fmt, "c", "class pri");
            else bps_format_replace (fmt, sizeof fmt, "tname", "class pri tname");
        }
        if (bsd_X)
            snprintf (fmt, sizeof fmt, "pid stackp esp eip tmout alarm stat tname bsdtime args");
        bps_add_format (fmt, cols, &n_cols);
    }
    /* Z and -M put the security label first. */
    if (label && n_cols < BPS_MAX_COLS) {
        memmove (cols + 1, cols, n_cols * sizeof cols[0]);
        bps_col_set (&cols[0], bps_key_find ("label", 0), NULL);
        n_cols++;
    }
    /* --signames: the signal mask columns hold names, left aligned in
       27 columns, as procps sets them whatever KEY:WIDTH said. */
    if (bps_signames) {
        static const bps_key named[] = {
            { "pending", "PENDING", 27, 'L', 0, K_PENDING },
            { "blocked", "BLOCKED", 27, 'L', 0, K_BLOCKED },
            { "ignored", "IGNORED", 27, 'L', 0, K_IGNORED },
            { "caught",  "CAUGHT",  27, 'L', 0, K_CAUGHT },
        };
        for (int i = 0; i < n_cols; i++)
            for (size_t j = 0; j < sizeof named / sizeof named[0]; j++)
                if (cols[i].key->col == named[j].col) {
                    char header[512];
                    snprintf (header, sizeof header, "%s", cols[i].header);
                    int width = cols[i].width;
                    bps_col_set (&cols[i], &named[j], header);
                    if (cols[i].width < width) cols[i].width = width;
                    break;
                }
    }

    /* procps selections add up: a process is listed when it matches any of
       -p, -u, -U, -C, --ppid, or BSD a (has a terminal) / x (own process);
       every process with -e or ax. Without selectors, match the caller's
       effective user and terminal (BSD options allow any terminal). */
    int by_select = n_pids > 0 || n_euids > 0 || n_ruids > 0 || n_cmds > 0 || n_ppids > 0
                    || n_sids > 0 || n_gids > 0 || n_rgids > 0 || n_ttys > 0 || bsd_a || bsd_x
                    || sysv_a || sysv_d || bsd_T;
    /* procps' table: bit i of the mask accepts a process whose index is
       (our euid) | (session leader) << 1 | (no terminal) << 2 | (our terminal) << 3. */
    unsigned sel_bits = sysv_a && sysv_d ? 0x3f3f : sysv_a ? 0x0303 : sysv_d ? 0x3333
                      : bsd_a ? 0x0f0f : bsd_x ? 0xaaaa : 0;
    if (bsd_a && bsd_x) all = 1;
    if (!by_select && !all)
        sel_bits = bsd ? 0x0a0a : 0xaa00;
    uid_t self = geteuid ();
    int self_tty = 0;
    if (bsd_T || sel_bits) {
        bps_proc me = { 0 };
        if (bps_read_stat (getpid (), &me) == 0) self_tty = me.tty_nr;
    }

    /* Quick mode reads only the requested records, preserving order and duplicates. */
    if (quick) {
        const char *why = quick > 1 ? "q/-q/--quick-pid can only be used once."
            : n_pids || n_euids || n_ruids || n_cmds || n_ppids || n_sids || n_gids || n_rgids || n_ttys
                ? "q/-q/--quick-pid cannot be combined with other selection options."
            : forest ? "q/-q/--quick-pid cannot be used together with forest type listings."
            : bps_n_sort ? "q/-q,--quick-pid cannot be used together with sort options."
            : negate ? "q/-q/--quick-pid cannot be used together with negation switches." : NULL;
        if (why) {
            fprintf (stderr, "%s\n", why);
            return EXECUTION_FAILURE;
        }
        for (int i = 0; i < n_quick; i++) {
            bps_proc p = { 0 };
            if (bps_read_stat (quick_pids[i], &p) != 0) continue;
            if (running_only && p.state != 'R' && p.state != 'D') continue;
            if (bps_list_add_tasks (&procs, &p, threads) < 0) {
                free (procs.v);
                return EXECUTION_FAILURE;
            }
        }
    }
    DIR *d = quick ? NULL : opendir (bps_proc_root ());
    if (!quick && !d) { builtin_error ("opendir %s: %s", bps_proc_root (), strerror (errno)); return EXECUTION_FAILURE; }
    struct dirent *de;
    while (d && (de = readdir (d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int pid = atoi (de->d_name);
        if (pid <= 0) continue;
        bps_proc p = { 0 };
        if (bps_read_stat (pid, &p) != 0) continue;
        /* procps' r: a process not running (R) or in uninterruptible
           sleep (D) is not selected; -N then negates that (r84-a3-005). */
        int running = p.state == 'R' || p.state == 'D';
        if (all) {
            if (!(running || !running_only) == !negate) continue;
        } else {
            int keep = bps_uid_in (p.uid, euids, n_euids) ||
                       bps_uid_in (p.ruid, ruids, n_ruids) ||
                       (bsd_T && p.tty_nr == self_tty);
            if (!keep && sel_bits) {
                unsigned idx = (p.uid == self) | (p.sid == p.pid) << 1
                               | (p.tty_nr == 0) << 2 | (p.tty_nr == self_tty) << 3;
                keep = sel_bits >> idx & 1;
            }
            for (int i = 0; !keep && i < n_pids; i++)
                keep = explicit_pids[i] == pid;
            for (int i = 0; !keep && i < n_ppids; i++)
                keep = ppids[i] == p.ppid;
            for (int i = 0; !keep && i < n_sids; i++)
                keep = sids[i] == p.sid;
            for (int i = 0; !keep && i < n_gids; i++)
                keep = gids[i] == p.egid;
            for (int i = 0; !keep && i < n_rgids; i++)
                keep = rgids[i] == p.rgid;
            if (!keep && n_ttys > 0) {
                char tn[64];
                bps_tty_name (&p, tn, sizeof tn);
                for (int i = 0; !keep && i < n_ttys; i++) {
                    const char *want = ttys[i];
                    if (!strncmp (want, "/dev/", 5)) want += 5;
                    keep = !strcmp (want, tn) || (!strcmp (want, "-") && !strcmp (tn, "?"));
                }
            }
            for (int i = 0; !keep && i < n_cmds; i++)
                keep = strncmp (cmds[i], p.comm, 15) == 0 && strlen (p.comm) == (strlen (cmds[i]) < 15 ? strlen (cmds[i]) : 15);
            if (running_only && !running) keep = 0;
            if (!keep == !negate) continue;
        }
        if (bps_list_add_tasks (&procs, &p, threads) < 0) { closedir (d); free (procs.v); return EXECUTION_FAILURE; }
    }
    if (d) closedir (d);
    /* procps exits 1 when no process is listed; the header still prints. */
    if (procs.n == 0) rc = EXECUTION_FAILURE;
    /* A /proc walk is listed in pid order, as procps does. procs.v is NULL
       when nothing matched; qsort must not see it. */
    if (!quick && procs.n > 1)
        qsort (procs.v, procs.n, sizeof *procs.v, bps_compare);
    /* Without --cols, an exported COLUMNS that is a positive number sets
       the width; one w widens it to at least 132 and two lift it. A
       terminal's own width is not applied. */
    if (!out_cols) {
        SHELL_VAR *cv = find_variable ("COLUMNS");
        const char *cs = cv && exported_p (cv) && !invisible_p (cv) && !array_p (cv)
                         && !assoc_p (cv) ? value_cell (cv) : NULL;
        char *end;
        long n = cs && *cs ? strtol (cs, &end, 10) : 0;
        if (n > 0 && !*end) out_cols = n > 1000000 ? 1000000 : (int) n;
    }
    bps_out_cols = wide > 1 ? 0 : wide && out_cols && out_cols < 132 ? 132 : out_cols;
    /* A narrow screen is extended by whole screen widths until all
       columns fit. A variable-length final field needs only three cells. */
    bps_short_masks = 0;
    if (bps_out_cols && n_cols) {
        unsigned long long needed = n_cols - 1;
        int masks = 0;
        for (int i = 0; i < n_cols; i++) {
            const bps_key *k = cols[i].key;
            needed += (i == n_cols - 1 && (k->flags & BPS_CUT)) ? 3 : cols[i].width;
            if (k->col >= K_PENDING && k->col <= K_CAUGHT) masks++;
        }
        unsigned long long screens = (needed + bps_out_cols - 1) / bps_out_cols;
        unsigned long long available = screens * bps_out_cols;
        /* Preserve the three-cell minimum for a trailing command when
           the entire screen is narrower than that minimum. */
        if (bps_out_cols < 3 && n_cols > 1 && (cols[n_cols - 1].key->flags & BPS_CUT))
            available = needed;
        bps_short_masks = !bps_signames && needed + masks * 7 > available;
        bps_out_cols = available > INT_MAX ? INT_MAX : (int) available;
    }
    /* --headers: the header again after every screen of rows: --rows,
       else an exported LINES, else 24 lines (r85-a3-013). */
    bps_hdr_every = bps_hdr_left = 0;
    if (multi_headers && !no_headers) {
        if (!screen_rows) {
            SHELL_VAR *lv = find_variable ("LINES");
            const char *ls = lv && exported_p (lv) && !invisible_p (lv) && !array_p (lv)
                             && !assoc_p (lv) ? value_cell (lv) : NULL;
            char *end;
            long n = ls && *ls ? strtol (ls, &end, 10) : 0;
            screen_rows = n > 0 && !*end ? (n > 1000000 ? 1000000 : (int) n) : 24;
        }
        bps_hdr_every = bps_hdr_left = screen_rows - 1;
        bps_hdr_cols = cols;
        bps_hdr_n = n_cols;
        bps_print_header_always (cols, n_cols);
    } else if (!no_headers)
        bps_print_header (cols, n_cols);
    else bps_sample_row = 1;
    if (forest && procs.n > 0) {
        size_t *order = malloc (procs.n * sizeof *order);
        int *depths = malloc (procs.n * sizeof *depths);
        if (!order || !depths || bps_forest_order (&procs, order, depths, forest == 'u') < 0) {
            free (order); free (depths); free (procs.v);
            builtin_error ("out of memory");
            return EXECUTION_FAILURE;
        }
        bps_forest_unix = forest == 'u';
        for (size_t i = 0; i < procs.n; i++) {
            bps_forest_depth = depths[i];
            bps_print_row (&procs.v[order[i]], cols, n_cols);
        }
        bps_forest_depth = bps_forest_unix = 0;
        free (order); free (depths);
    } else if (m_threads) {
        /* -m: each process, then a line per thread. */
        for (size_t i = 0; i < procs.n; i++) {
            bps_list t = { 0 };
            bps_m_row = 1;
            bps_print_row (&procs.v[i], cols, n_cols);
            bps_m_row = 2;
            if (bps_list_add_tasks (&t, &procs.v[i], 'L') == 0)
                for (size_t j = 0; j < t.n; j++)
                    bps_print_row (&t.v[j], cols, n_cols);
            free (t.v);
        }
        bps_m_row = 0;
    } else
        for (size_t i = 0; i < procs.n; i++)
            bps_print_row (&procs.v[i], cols, n_cols);
    free (procs.v);
    bps_out_cols = 0;
    bps_hdr_every = 0;
    return rc;
}

int
ps_builtin (WORD_LIST *list)
{
    /* --help first: the shell's GNU help (bos-gnu-help.h), also when run by
       timeout or env. */
    if (list && list->word && strcmp (list->word->word, "--help") == 0
        && bos_gnu_help ("ps"))
        return EXECUTION_SUCCESS;
    bps_pid_width = 0;
    /* SysV (mixed with BSD) first, then the BSD retry, both quiet; when
       both fail, the first pass runs again to report its error. */
    for (int pass = 0; pass < 3; pass++) {
        bps_quiet = pass < 2;
        bps_force_bsd = pass == 1;
        int rc = bps_run (list);
        int failed = bps_parsing && rc != EXECUTION_SUCCESS;
        bps_parsing = bps_quiet = bps_force_bsd = 0;
        if (!failed || pass == 2) return rc;
    }
    return EXECUTION_FAILURE;
}

char *ps_doc[] = {
    "List processes via /proc (POSIX-shape ps).",
    "",
    "    bashps [-efFHjlLNy] [-o KEY[=HEADER],...] [-p PIDLIST] [-u|-U USERLIST] [-C CMDLIST]",
    "           [--ppid PIDLIST] [--sort=[+|-]KEY,...] [--no-headers] [PID...]",
    "    bashps [aux] [j|l|u] [PID...]",
    "",
    "    -e        all processes (default if nothing selects)",
    "    -f        full format: UID PID PPID C STIME TTY TIME CMD",
    "    -F        extra full format: adds SZ RSS PSR",
    "    -l        long format: F S UID PID PPID C PRI NI ADDR SZ WCHAN TTY TIME CMD",
    "              (-y with -l: RSS and SZ in place of F and ADDR)",
    "    -j        jobs format: PID PGID SID TTY TIME CMD",
    "    -a        processes with a terminal, other than session leaders",
    "    -d        every process but session leaders",
    "    a x       BSD selection: processes with a terminal, your own processes",
    "    T         BSD selection: processes on this terminal",
    "    r         only running processes (state R or D) of the selection",
    "    -aux -ax -x  read as BSD aux, ax, x when they fail as SysV options",
    "    u j l     BSD user, job and long formats (aux: everything, user format)",
    "    -p LIST   select comma-separated process IDs (also --pid=LIST)",
    "    -u LIST   select by effective user name or ID (also --user=LIST)",
    "    -U LIST   select by real user name or ID (also --User=LIST)",
    "    -C LIST   select by command name (comm)",
    "    --ppid LIST  select by parent process ID (selections add up)",
    "    -q LIST   select by process ID (also --quick-pid)",
    "    -s LIST   select by session ID (also --sid); -g LIST by session or group name",
    "    -G LIST   select by real group (also --Group); --group LIST by effective group",
    "    -t LIST   select by terminal (also --tty; - is no terminal)",
    "    q LIST, t LIST  BSD forms of -q and -t; a t that ends the line: this terminal",
    "    -O LIST   like -o pid,LIST,state,tname,time,args",
    "    --forest  show the process tree (BSD f); BSD v and s: memory and signal formats",
    "    -H        show the process tree with children indented (ps -ejH, ps -eH)",
    "    -N        negate the selection (also --deselect): list every other process",
    "    KEY:WIDTH in a format list sets that column's width",
    "    -L / -T   one line per thread (LWP / SPID in the default format)",
    "    -m / m    each process, then a line for each of its threads",
    "    --sort=[+|-]KEY,...  order by -o key names (- descending); also BSD k",
    "    O LIST    BSD: like -O with the command name; one-letter keys (O-p) sort",
    "    --no-headers  omit the header row (also --no-heading)",
    "    --headers repeat the header each screen: --rows N or --lines N, else",
    "              an exported LINES, else 24 lines",
    "    -P        add a PSR column (processor) to the standard formats",
    "    -c        show CLS and PRI (scheduling class and priority) in them instead",
    "              of C, PRI and NI",
    "    -D FORMAT strftime FORMAT for lstart",
    "    --signames  signal masks as names (pending blocked ignored caught)",
    "    --cumulative  bsdtime, %cpu, c and cp include dead children (also BSD S)",
    "    --cols N  cut the last column so lines fit N characters (also --columns,",
    "              --width; else an exported COLUMNS); -w: at least 132, -ww: no limit",
    "    -o LIST   custom columns (also --format=LIST); procps keys:",
    "              pid ppid pgrp pgid sid sess tpgid lwp tid spid nlwp thcount",
    "              uid euid ruid suid fsuid gid egid rgid sgid fsgid",
    "              user euser ruser suser fsuser group egroup rgroup sgroup fsgroup",
    "              state s stat comm ucmd fname args command cmd exe",
    "              time cputime bsdtime stime start_time start bsdstart lstart",
    "              etime etimes %cpu pcpu %mem pmem c rss rsz vsz sz",
    "              ni pri priority psr cls class policy sched rtprio f flags",
    "              tty tt tname tty4 tty8 longtname wchan wname addr",
    "              ag_id ag_nice (autogroup) cuc cuu (%cpu to 0.001, cuc with children)",
    "              repeat -o to append columns; use key= to leave a heading blank",
    "              if all headings are blank, omit the header row",
    "    PS_FORMAT an exported -o LIST used when no format option is given",
    "    --help    print usage information and exit",
    "    -V, --version",
    "              print version information and exit",
    "",
    "Columns are laid out as procps does. Without a format, output is",
    "`PID TTY TIME CMD` (`PID TTY STAT TIME COMMAND` for BSD forms and bare",
    "PID operands). CMD comes from /proc/PID/cmdline (or [comm] for kernel",
    "threads). ps exits 1 when no process is listed.",
    (char *)NULL
};

struct builtin bashps_struct = {
    "bashps",
    ps_builtin,
    BUILTIN_ENABLED,
    ps_doc,
    "bashps [-efFHjlLNy] [-o KEYS] [-p PIDLIST] [-u|-U USERLIST] [-C CMDLIST] [--ppid PIDLIST] [--sort=KEYS] [--no-headers] [PID...] | bashps [aux] [j|l|u] [PID...]",
    0
};
