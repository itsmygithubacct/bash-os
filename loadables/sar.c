/* SPDX-License-Identifier: MIT */
/* sar(1), Debian sysstat 12.7.5. File formats established by comparing
   binary counter streams with sadf -H, sar reports and Linux procfs. */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "system-stats.h"
#include <stdint.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <mntent.h>
#include <fcntl.h>
#include <sys/file.h>

char *sar_doc[] = {
    "Report system activity since boot, between samples, or from a daily archive.",
    "",
    "With no interval, read today's data. With interval zero, show the counters",
    "since boot. A positive interval samples every N seconds until COUNT reports",
    "or an interrupt. When reading a file, the interval selects records.",
    "",
    "Reports",
    "  -u [ALL]      CPU time (default), optionally split out IRQs and guests",
    "  -P LIST       processors, e.g. 0,2-4,all or ALL for every processor",
    "  -r [ALL]      memory, optionally including slab and kernel allocations",
    "  -S -W -B -H   swap use, swap transfers, paging and huge pages",
    "  -q [LIST]     LOAD, CPU, IO, MEM, PSI or ALL for load and pressure",
    "  -w -v -y      task switches, kernel tables and serial lines",
    "  -b -d         combined I/O and per-device statistics",
    "  -F [MOUNT]    filesystem space and inodes by device or mount point",
    "  -I [SUM|ALL]  interrupts by source or total",
    "  -n LIST       network activity, e.g. DEV,EDEV,SOCK,TCP,UDP or ALL",
    "  -m LIST       power and hardware, e.g. CPU,TEMP,USB or ALL",
    "  -A            request every available report",
    "",
    "Files and time",
    "  -f [FILE]     read a sysstat archive or the daily file in a directory",
    "  -o [FILE]     collect into an archive while printing selected reports",
    "  -D            include year and month in a new daily filename",
    "  -1, -2, ...   read the daily file this many days ago",
    "  -i SECONDS    select archived samples at this spacing",
    "  -s [TIME]     start at TIME (default 08:00)",
    "  -e [TIME]     stop at TIME (default 18:00)",
    "  -t -C         show the original clock times and saved comments",
    "",
    "Display",
    "  --dev=LIST --iface=LIST --fs=LIST --int=LIST  filter named rows",
    "  -j TYPE       use persistent device names of the specified type",
    "  -p, --pretty  put device names at the right",
    "  --human       scale sizes and mark percentages",
    "  -h            combine --pretty and --human",
    "  --dec=N       use 0, 1 or 2 decimal places",
    "  -x -z         include minima and maxima, omit inactive devices",
    "  -V --sadc     show the sysstat version or collector path",
    NULL
};

/* Activity numbers and field widths from Debian 13 sadc streams. The first
   two groups of fields occupy eight bytes each, the third four bytes. */
enum { CPU = 1, TASK, IRQ, SWAP, PAGE, IO, MEM, TABLE, LOAD, TTY, DISK, NET,
       ERRNET, NFS, NFSD, SOCK, IP, EIP, ICMP, EICMP, TCP, ETCP, UDP, SOCK6,
       IP6, EIP6, ICMP6, EICMP6, UDP6, MHZ, FAN, TEMP, VOLT, HUGE, FREQ,
       USB, FS, FC, SOFT, PCPU, PIO, PMEM, BAT, SWSPACE, MOUNTS, LIMIT };
#define NCPU 8192
typedef unsigned char byte;
typedef struct {
    uint32_t id, magic, rows, cols, variable, size, wide, longs, ints;
} Layout;
#define L(i,m,v,b,q,l,j) [i]={i,m,1,1,v,b,q,l,j}
static Layout types[LIMIT] = {
    L(CPU, 139, 1, 80, 10, 0, 0), L(TASK, 139, 0, 16, 1, 1, 0), L(IRQ, 140, 1, 12, 0, 0, 1),
    L(SWAP, 138, 0, 16, 0, 2, 0), L(PAGE, 138, 0, 80, 0, 10, 0), L(IO, 139, 0, 56, 7, 0, 0),
    L(MEM, 139, 0, 136, 17, 0, 0), L(HUGE, 139, 0, 32, 4, 0, 0), L(TABLE, 139, 0, 32, 4, 0, 0),
    L(LOAD, 140, 0, 40, 3, 0, 3), L(TTY, 139, 1, 28, 0, 0, 7), L(DISK, 140, 1, 80, 3, 3, 8),
    L(NET, 141, 1, 80, 7, 0, 1), L(ERRNET, 140, 1, 88, 9, 0, 0),
    L(NFS, 138, 0, 24, 0, 0, 6), L(NFSD, 138, 0, 44, 0, 0, 11), L(SOCK, 138, 0, 24, 0, 0, 6),
    L(IP, 140, 0, 64, 8, 0, 0), L(EIP, 140, 0, 64, 8, 0, 0), L(ICMP, 138, 0, 112, 0, 14, 0),
    L(EICMP, 138, 0, 96, 0, 12, 0), L(TCP, 138, 0, 32, 0, 4, 0), L(ETCP, 138, 0, 40, 0, 5, 0),
    L(UDP, 138, 0, 32, 0, 4, 0), L(SOCK6, 138, 0, 16, 0, 0, 4), L(IP6, 140, 0, 80, 10, 0, 0),
    L(EIP6, 140, 0, 88, 11, 0, 0), L(ICMP6, 138, 0, 136, 0, 17, 0), L(EICMP6, 138, 0, 88, 0, 11, 0),
    L(UDP6, 138, 0, 32, 0, 4, 0), L(MHZ, 138, 1, 8, 0, 1, 0), L(TEMP, 138, 1, 48, 3, 0, 0),
    L(USB, 138, 1, 88, 0, 0, 4), L(FS, 139, 1, 296, 5, 0, 0), L(SOFT, 138, 1, 24, 0, 0, 6),
    L(PCPU, 138, 0, 32, 1, 3, 0), L(PIO, 138, 0, 64, 2, 6, 0), L(PMEM, 138, 0, 64, 2, 6, 0)
};
#undef L
static const int order[] = {
    CPU, TASK, IRQ, SWAP, PAGE, IO, MEM, SWSPACE, HUGE, TABLE, LOAD, TTY, DISK, NET, ERRNET,
    NFS, NFSD, SOCK, IP, EIP, ICMP, EICMP, TCP, ETCP, UDP, SOCK6, IP6, EIP6, ICMP6, EICMP6,
    UDP6, FC, SOFT, MHZ, FAN, TEMP, VOLT, FREQ, USB, FS, MOUNTS, PCPU, PIO, PMEM, BAT, 0
};
static struct {
    byte want[LIMIT], cpu[NCPU + 1];
    int all, fullcpu, fullmem, cpuset, sum, pretty, original, comments;
    int extended, quiet, days, dated, iso, read, write, daily;
    long start, end;
    const char *dev, *iface, *fs, *irq, *path;
    int sid;
    char dailyname[PATH_MAX], persistent[128];
} opt;

static int
usage (void)
{
    fputs ("Usage: sar [ options ] [ <interval> [ <count> ] ]\n"
           "  -A -B -b -C -D -d -F [MOUNT] -H -h -I [SUM|ALL] -P LIST\n"
           "  -m POWER -n NETWORK -q [LOAD|PSI|ALL] -r [ALL] -S -u [ALL] -v -W -w -x -y -z\n"
           "  -f [FILE] -o [FILE] -i SECONDS -s [TIME] -e [TIME] -j TYPE -t -p -V\n"
           "  --dec=N --dev=LIST --fs=LIST --iface=LIST --int=LIST --human --pretty --sadc --help\n", stderr);
    return 1;
}

static int
digits (const char *s)
{
    return s && *s && !s[strspn (s, "0123456789")];
}

static int
processors (char *s)
{
    if (!strcmp (s, "ALL")) {
        memset (opt.cpu, 1, sizeof opt.cpu);
        return 1;
    }
    char *part;
    while ((part = strsep (&s, ","))) {
        if (!*part) continue;
        if (!strcmp (part, "all")) {
            opt.cpu[0] = 1;
            continue;
        }
        char *first = strsep (&part, "-");
        if (!digits (first) || (part && *part && !digits (part)))
            return 0;
        long lo = strtol (first, NULL, 10);
        long hi = !part ? lo : *part ? strtol (part, NULL, 10) : NCPU - 1;
        if (lo > hi || hi >= NCPU)
            return 0;
        memset (opt.cpu + lo + 1, 1, hi - lo + 1);
    }
    return 1;
}

static int
keywords (int group, char *s)
{
    static const char *names[] = {
        [NET] = "DEV", "EDEV", "NFS", "NFSD", "SOCK", "IP", "EIP", "ICMP", "EICMP", "TCP",
        "ETCP", "UDP", "SOCK6", "IP6", "EIP6", "ICMP6", "EICMP6", "UDP6",
        [MHZ] = "CPU", "FAN", "TEMP", "IN", [FREQ] = "FREQ", "USB", [FC] = "FC", "SOFT",
        [PCPU] = "CPU", "IO", "MEM", "BAT", [LOAD] = "LOAD"
    };
    char *part;
    while ((part = strsep (&s, ","))) {
        if (!*part) continue;
        int found = 0;
        for (int i = 1; i <= BAT; i++) {
            if (!names[i]) continue;
            int kind = i == LOAD || (i >= PCPU && i <= PMEM) ? 'q'
                     : i <= UDP6 || i == FC || i == SOFT ? 'n' : 'm';
            if (group == kind && (!strcmp (part, names[i]) || !strcmp (part, "ALL") ||
                (group == 'q' && i != LOAD && !strcmp (part, "PSI"))))
                opt.want[i] = found = 1;
        }
        if (!found) return 0;
    }
    return 1;
}

static long
time_arg (char *s)
{
    if (digits (s) && strlen (s) == 10) {
        long stamp = strtol (s, NULL, 10);
        return stamp > 0 && stamp < LONG_MAX ? stamp : -1;
    }
    int h, m, sec = 0;
    if ((strlen (s) != 5 && strlen (s) != 8) || s[2] != ':' ||
        (s[5] && s[5] != ':') || strspn (s, "0123456789:") != strlen (s) ||
        sscanf (s, "%2d:%2d:%2d", &h, &m, &sec) != (s[5] ? 3 : 2) ||
        h > 23 || m > 59 || sec > 59)
        return -1;
    return h*3600 + m*60 + sec;
}

static int
options (int argc, char **argv)
{
    opt.start = opt.end = -1;
    opt.days = -1;
    for (int i = 1; i < argc; i++) {
        char *w = argv[i], *n = argv[i + 1];
        if (*w != '-') {
            if (opt.read && ss.interval < 0 && digits (w) && strtoul (w, NULL, 10) > INT_MAX) {
                ss.interval = INT_MAX;
                continue;
            }
            if (ss_interval (w) != 1 || ss.interval > INT_MAX || ss.count > INT_MAX)
                return usage ();
        } else if (digits (w + 1)) {
            if (strlen (w) > 3 || opt.days >= 0 || opt.read || opt.write) return usage ();
            opt.days = atoi (w + 1);
        } else if (!strcmp (w, "--help")) {
            puts ("Usage: sar [ options ] [ <interval> [ <count> ] ]");
            for (int j = 0; sar_doc[j]; j++) puts (sar_doc[j]);
            return 0;
        } else if (!strcmp (w, "--sadc")) {
            puts ("Data collector found: /usr/libexec/sysstat/sadc");
            return 0;
        } else if (!strcmp (w, "--pretty")) opt.pretty = 1;
        else if (!strcmp (w, "--human")) ss.human = 1;
        else if (!strncmp (w, "--iface=", 8)) opt.iface = w + 8;
        else if (!strncmp (w, "--dev=", 6)) opt.dev = w + 6;
        else if (!strncmp (w, "--int=", 6)) opt.irq = w + 6;
        else if (!strncmp (w, "--fs=", 5)) opt.fs = w + 5;
        else if (ss_decimals (w)) continue;
        else if (w[1] && !w[2] && strchr ("foseijPnm", w[1])) {
            switch (w[1]) {
            case 'f': case 'o':
                if ((opt.read && w[1] == 'o') || (opt.write && w[1] == 'f')) {
                    fputs ("-f and -o options are mutually exclusive\n", stderr);
                    return 1;
                }
                if (opt.read || opt.write || opt.days >= 0) return usage ();
                opt.read = w[1] == 'f';
                opt.write = !opt.read;
                if (n && *n != '-' && !digits (n)) opt.path = argv[++i];
                break;
            case 's': case 'e': {
                long t = w[1] == 's' ? 28800 : 64800;
                if (n && (strchr (n, ':') || (digits (n) && strlen (n) == 10)))
                    t = time_arg (argv[++i]);
                if (t < 0) return usage ();
                if (w[1] == 's') opt.start = t;
                else opt.end = t;
                break;
            }
            case 'i':
                if (!digits (n)) return usage ();
                ss.interval = strtol (argv[++i], NULL, 10);
                if (ss.interval <= 0 || ss.interval > INT_MAX) return usage ();
                opt.dated = 1;
                break;
            case 'j':
                if (!n) return usage ();
                if (!strcmp (n, "SID")) {
                    opt.pretty = opt.sid = 1;
                    strcpy (opt.persistent, "/dev/disk/by-id");
                    i++;
                    break;
                }
                snprintf (opt.persistent, sizeof opt.persistent, "/dev/disk/by-%s", argv[++i]);
                for (char *p = opt.persistent; *p; p++) *p = tolower ((unsigned char)*p);
                if (strchr (n, '/') || access (opt.persistent, R_OK)) {
                    fputs ("Invalid type of persistent device name\n", stderr);
                    return 1;
                }
                opt.pretty = 1;
                break;
            case 'P':
                if (!n || !processors (argv[++i])) return usage ();
                opt.cpuset = 1;
                break;
            default:
                if (!n || !keywords (w[1], argv[++i])) return usage ();
            }
        } else for (char *p = w + 1; *p; p++) {
            n = argv[i + 1];
            int all = n && !strcmp (n, "ALL");
            switch (*p) {
            case 'V': if (w[2]) return usage (); puts ("sysstat version 12.7.5"); return 0;
            case 'A': opt.all = opt.fullmem = opt.fullcpu = 1;
                {
                    int mount = opt.want[MOUNTS];
                    memset (opt.want, 1, sizeof opt.want);
                    opt.want[MOUNTS] = mount;
                }
                break;
            case 'C': opt.comments = 1; break;
            case 'D': opt.iso = 1; break;
            case 'h': ss.human = opt.pretty = 1; break;
            case 'p': opt.pretty = 1; break;
            case 't': opt.original = 1; break;
            case 'x': opt.extended = 1; break;
            case 'z': opt.quiet = 1; break;
            case 'u': opt.want[CPU] = 1; opt.fullcpu = all; if (all) i++; break;
            case 'r': opt.want[MEM] = 1; if (all) opt.fullmem = 1, i++; break;
            case 'F':
                if (n && !strcmp (n, "MOUNT")) opt.want[MOUNTS] = 1, i++;
                else opt.want[FS] = 1;
                break;
            case 'I': opt.want[IRQ] = 1;
                if (all || (n && !strcmp (n, "SUM"))) opt.sum |= !all, i++;
                break;
            case 'q':
                if (n && *n != '-' && !digits (n)) {
                    if (!keywords ('q', argv[++i])) return usage ();
                } else opt.want[LOAD] = 1;
                break;
            case 'b': opt.want[IO] = 1; break;
            case 'B': opt.want[PAGE] = 1; break;
            case 'd': opt.want[DISK] = 1; break;
            case 'H': opt.want[HUGE] = 1; break;
            case 'S': opt.want[SWSPACE] = 1; break;
            case 'v': opt.want[TABLE] = 1; break;
            case 'W': opt.want[SWAP] = 1; break;
            case 'w': opt.want[TASK] = 1; break;
            case 'y': opt.want[TTY] = 1; break;
            default: return usage ();
            }
        }
    }
    if (!memchr (opt.want, 1, sizeof opt.want)) opt.want[CPU] = 1;
    if (!memchr (opt.cpu, 1, sizeof opt.cpu)) opt.cpuset = 0;
    if (!opt.cpuset) memset (opt.cpu, 1, opt.all ? sizeof opt.cpu : 1);
    if (opt.write && opt.dated) {
        fputs ("Not reading from a system activity file (use -f option)\n", stderr);
        return 1;
    }
    if (opt.write && ss.interval < 0) {
        usage ();
        return 3;
    }
    if (opt.dated || (ss.interval < 0 && !opt.write)) opt.read = 1;
    if ((opt.read && !ss.interval) || (opt.write && ss.interval <= 0)) return usage ();
    if (!opt.read && opt.start >= 0) {
        fputs ("Not reading from a system activity file (use -f option)\n", stderr);
        return 1;
    }
    return -1;
}

/* The same packed counter blocks serve for live and recorded samples. */
typedef struct {
    ss_count up, epoch;
    uint32_t extra;
    byte kind, hour, min, sec;
} Stamp;
_Static_assert (sizeof (Layout) == 36 && sizeof (Stamp) == 24, "unexpected sysstat record layout");
typedef struct {
    Stamp stamp;
    byte *data[LIMIT];
    unsigned rows[LIMIT];
} Sample;
static int cpus;
static byte present[LIMIT];
static const byte zeros[304];

static void
clear_sample (Sample *s)
{
    for (int i = 1; i < LIMIT; i++) free (s->data[i]);
    memset (s, 0, sizeof *s);
}

static void *
block (Sample *s, int id, unsigned n)
{
    size_t stride = types[id].size * types[id].cols;
    if (!stride || n > 16777216 / stride) _exit (3);
    free (s->data[id]);
    s->rows[id] = n;
    s->data[id] = calloc (n, stride);
    if (n && !s->data[id]) _exit (4);
    return s->data[id];
}

static const byte *
row (const Sample *s, int id, unsigned n)
{
    return n < s->rows[id] ? s->data[id] + (size_t)n*types[id].size*types[id].cols : zeros;
}

static ss_count
wide (const byte *p, int i)
{
    ss_count v;
    memcpy (&v, p + 8*i, 8);
    return v;
}

static uint32_t
small (const byte *p, int i)
{
    uint32_t v;
    memcpy (&v, p + 4*i, 4);
    return v;
}

static ss_count
read_value (const char *path, int field)
{
    FILE *f = fopen (path, "r");
    ss_count v = 0;
    if (f) {
        for (int i = 0; i <= field; i++)
            if (fscanf (f, "%llu", &v) != 1) break;
        fclose (f);
    }
    return v;
}

static void
memory_stats (Sample *s)
{
    static const char *keys[] = {
        "MemFree", "Buffers", "Cached", "MemTotal", "SwapFree", "SwapTotal", "SwapCached",
        "Committed_AS", "Active", "Inactive", "Dirty", "AnonPages", "Slab", "KernelStack",
        "PageTables", "VmallocUsed", "MemAvailable", "HugePages_Free", "HugePages_Total",
        "HugePages_Rsvd", "HugePages_Surp", "Hugepagesize"
    };
    ss_count v[22] = {0}, value;
    char line[256], key[64];
    FILE *f = fopen ("/proc/meminfo", "r");
    if (!f) return;
    while (fgets (line, sizeof line, f))
        if (sscanf (line, "%63[^:]: %llu", key, &value) == 2)
            for (int i = 0; i < 22; i++)
                if (!strcmp (keys[i], key)) v[i] = value;
    fclose (f);
    memcpy (block (s, MEM, 1), v, 136);
    for (int i = 17; i < 21; i++) v[i] *= v[21];
    memcpy (block (s, HUGE, 1), v + 17, 32);
}

static void
kernel_stats (Sample *s)
{
    char key[100], line[512];
    ss_count v, *tasks = block (s, TASK, 1), *load = block (s, LOAD, 1);
    FILE *f = fopen ("/proc/stat", "r");
    if (f) {
        while (fgets (line, sizeof line, f)) {
            if (sscanf (line, "%99s %llu", key, &v) != 2) continue;
            if (!strcmp (key, "ctxt")) tasks[0] = v;
            if (!strcmp (key, "processes")) tasks[1] = v;
            if (!strcmp (key, "procs_blocked")) load[1] = v;
        }
        fclose (f);
    }
    f = fopen ("/proc/loadavg", "r");
    if (f) {
        double a, b, c;
        unsigned running, total;
        if (fscanf (f, "%lf %lf %lf %u/%u", &a, &b, &c, &running, &total) == 5) {
            load[0] = running ? running - 1 : 0;
            load[2] = total;
            uint32_t avg[] = {a*100 + .5, b*100 + .5, c*100 + .5};
            memcpy (load + 3, avg, 12);
        }
        fclose (f);
    }
    ss_count *t = block (s, TABLE, 1);
    t[0] = read_value ("/proc/sys/fs/file-nr", 0);
    t[1] = ss_minus (read_value ("/proc/sys/fs/inode-nr", 0), read_value ("/proc/sys/fs/inode-nr", 1));
    t[2] = read_value ("/proc/sys/fs/dentry-state", 1);
    t[3] = read_value ("/proc/sys/kernel/pty/nr", 0);
    ss_count *pg = block (s, PAGE, 1), *sw = block (s, SWAP, 1);
    f = fopen ("/proc/vmstat", "r");
    if (f) {
        static const char *fields[] = {"pgpgin", "pgpgout", "pgfault", "pgmajfault", "pgfree",
            "pgscan_kswapd", "pgscan_direct", "pgsteal_", "pgpromote_success", "pgdemote_"};
        while (fscanf (f, "%99s %llu", key, &v) == 2) {
            if (!strcmp (key, "pswpin")) sw[0] = v;
            if (!strcmp (key, "pswpout")) sw[1] = v;
            for (int i = 0; i < 10; i++)
                if (!strncmp (key, fields[i], strlen (fields[i]))) pg[i] += v;
        }
        fclose (f);
    }
    for (int id = PCPU; id <= PMEM; id++) {
        f = fopen (id == PCPU ? "/proc/pressure/cpu" : id == PIO ? "/proc/pressure/io" : "/proc/pressure/memory", "r");
        if (!f) continue;
        int count = id == PCPU ? 1 : 2;
        ss_count *psi = block (s, id, 1);
        for (int i = 0; i < count && fgets (line, sizeof line, f); i++) {
            double a, b, c;
            if (sscanf (line, "%*s avg10=%lf avg60=%lf avg300=%lf total=%llu", &a, &b, &c, &psi[i]) == 4) {
                psi[count + i*3] = a*100 + .5;
                psi[count + i*3 + 1] = b*100 + .5;
                psi[count + i*3 + 2] = c*100 + .5;
            }
        }
        fclose (f);
    }
}

static int
matches (const char *list, const char *name)
{
    if (!list || !*list) return 1;
    while (*list) {
        size_t len = strcspn (list, ",");
        if (strlen (name) == len && !memcmp (name, list, len)) return 1;
        list += len;
        if (*list) list++;
    }
    return 0;
}

static void
disks (Sample *s)
{
    FILE *f = fopen ("/proc/diskstats", "r");
    if (!f) return;
    ss_count *io = block (s, IO, 1);
    char line[1024], name[128], path[256];
    unsigned n = 0, capacity = 0;
    while (fgets (line, sizeof line, f)) {
        unsigned maj, min;
        int offset;
        if (sscanf (line, "%u %u %127s%n", &maj, &min, name, &offset) != 3) continue;
        ss_count v[15] = {0};
        char *p = line + offset;
        for (int i = 0; i < 15; i++) v[i] = strtoull (p, &p, 10);
        ss_count total = v[0] + v[4] + v[11];
        if (!total) continue;
        snprintf (path, sizeof path, "/sys/dev/block/%u:%u/partition", maj, min);
        if (!access (path, F_OK)) continue;
        snprintf (path, sizeof path, "/sys/block/%s/device", name);
        if (!access (path, F_OK)) {
            io[0] += total; io[1] += v[0]; io[2] += v[4]; io[3] += v[2]; io[4] += v[6];
            io[5] += v[11]; io[6] += v[13];
        }
        if (n == capacity) {
            if (n >= 65536) break;
            capacity = n ? 2*n : 32;
            s->data[DISK] = xrealloc (s->data[DISK], capacity*80);
        }
        ss_count counters[] = {total, 0, 0, v[2], v[6], v[13]};
        uint32_t times[] = {v[3], v[7], v[9], v[10], maj, min, v[14], 0};
        byte *dst = s->data[DISK] + 80*n++;
        memcpy (dst, counters, 48);
        memcpy (dst + 48, times, 32);
    }
    s->rows[DISK] = n;
    fclose (f);
}

static void
filesystems (Sample *s)
{
    FILE *f = setmntent ("/proc/self/mounts", "r");
    if (!f) return;
    struct mntent *m;
    while ((m = getmntent (f))) {
        if (*m->mnt_fsname != '/' || s->rows[FS] >= 4096) continue;
        unsigned n = s->rows[FS], i;
        for (i = 0; i < n; i++)
            if (!strcmp ((const char *)row (s, FS, i) + 40, m->mnt_fsname)) break;
        struct statvfs st;
        if (i < n || statvfs (m->mnt_dir, &st) || !st.f_blocks) continue;
        s->data[FS] = xrealloc (s->data[FS], (n + 1)*296);
        byte *dst = s->data[FS] + 296*n;
        ss_count b = st.f_frsize, values[] = {b*st.f_blocks, b*st.f_bfree, b*st.f_bavail, st.f_files, st.f_ffree};
        memcpy (dst, values, 40);
        memset (dst + 40, 0, 256);
        snprintf ((char *)dst + 40, 128, "%.127s", m->mnt_fsname);
        snprintf ((char *)dst + 168, 128, "%.127s", m->mnt_dir);
        s->rows[FS]++;
    }
    endmntent (f);
}

static void
interfaces (Sample *s)
{
    FILE *f = fopen ("/proc/net/dev", "r");
    char line[1024];
    if (!f) return;
    while (fgets (line, sizeof line, f)) {
        char *p = strchr (line, ':'), *name = line + strspn (line, " \t");
        if (!p || s->rows[NET] >= 65536) continue;
        *p++ = 0;
        ss_count v[16];
        for (int i = 0; i < 16; i++) v[i] = strtoull (p, &p, 10);
        ss_count net[] = {v[1], v[9], v[0], v[8], v[6], v[15], v[7]};
        ss_count errors[] = {v[2], v[10], v[13], v[3], v[11], v[14], v[5], v[4], v[12]};
        for (int id = NET; id <= ERRNET; id++) {
            unsigned n = s->rows[id]++, size = types[id].size;
            s->data[id] = xrealloc (s->data[id], (n + 1)*size);
            byte *dst = s->data[id] + n*size;
            memset (dst, 0, size);
            memcpy (dst, id == NET ? net : errors, id == NET ? 56 : 72);
            snprintf ((char *)dst + (id == NET ? 60 : 72), 16, "%.15s", name);
            if (id == NET) {
                char path[128];
                snprintf (path, sizeof path, "/sys/class/net/%.15s/speed", name);
                uint32_t speed = read_value (path, 0);
                if (speed < INT_MAX) memcpy (dst + 56, &speed, 4);
                snprintf (path, sizeof path, "/sys/class/net/%.15s/duplex", name);
                FILE *duplex = fopen (path, "r");
                if (duplex) {
                    dst[76] = fgetc (duplex) == 'f' ? 2 : 1;
                    fclose (duplex);
                }
            }
        }
    }
    fclose (f);
}

/* Protocol counters are named in /proc/net/snmp and snmp6. */
static const char *const fields[LIMIT] = {
    [IP] = "InReceives ForwDatagrams InDelivers OutRequests ReasmReqds ReasmOKs FragOKs FragCreates",
    [EIP] = "InHdrErrors InAddrErrors InUnknownProtos InDiscards OutDiscards OutNoRoutes ReasmFails FragFails",
    [ICMP] = "InMsgs OutMsgs InEchos InEchoReps OutEchos OutEchoReps InTimestamps InTimestampReps "
             "OutTimestamps OutTimestampReps InAddrMasks InAddrMaskReps OutAddrMasks OutAddrMaskReps",
    [EICMP] = "InErrors OutErrors InDestUnreachs OutDestUnreachs InTimeExcds OutTimeExcds InParmProbs "
             "OutParmProbs InSrcQuenchs OutSrcQuenchs InRedirects OutRedirects",
    [TCP] = "ActiveOpens PassiveOpens InSegs OutSegs",
    [ETCP] = "AttemptFails EstabResets RetransSegs InErrs OutRsts",
    [UDP] = "InDatagrams OutDatagrams NoPorts InErrors",
    [IP6] = "InReceives OutForwDatagrams InDelivers OutRequests ReasmReqds ReasmOKs InMcastPkts OutMcastPkts "
             "FragOKs FragCreates",
    [EIP6] = "InHdrErrors InAddrErrors InUnknownProtos InTooBigErrors InDiscards OutDiscards InNoRoutes "
             "OutNoRoutes ReasmFails FragFails InTruncatedPkts",
    [ICMP6] = "InMsgs OutMsgs InEchos InEchoReplies OutEchoReplies InGroupMembQueries InGroupMembResponses "
             "OutGroupMembResponses InGroupMembReductions OutGroupMembReductions InRouterSolicits "
             "OutRouterSolicits InRouterAdvertisements InNeighborSolicits OutNeighborSolicits "
             "InNeighborAdvertisements OutNeighborAdvertisements",
    [EICMP6] = "InErrors InDestUnreachs OutDestUnreachs InTimeExcds OutTimeExcds InParmProblems "
             "OutParmProblems InRedirects OutRedirects InPktTooBigs OutPktTooBigs",
    [UDP6] = "InDatagrams OutDatagrams NoPorts InErrors"
};

static void
protocol (Sample *s, int id, const char *key, ss_count value)
{
    for (; id <= UDP6 && fields[id]; id++) {
        const char *p = fields[id];
        for (int i = 0; *p; i++) {
            size_t n = strcspn (p, " ");
            if (strlen (key) == n && !memcmp (key, p, n)) {
                memcpy (s->data[id] + 8*i, &value, 8);
                return;
            }
            p += n;
            if (*p) p++;
        }
        if (id != IP && id != ICMP && id != TCP && id != IP6 && id != ICMP6) break;
    }
}

/* proc2 and proc3 have distinct RPC procedure numbers. NFSv4 counts
   operations within a compound call separately. */
static void
rpc_stats (Sample *s, int server)
{
    FILE *f = fopen (server ? "/proc/net/rpc/nfsd" : "/proc/net/rpc/nfs", "r");
    if (!f) return;
    uint32_t *v = (void *)s->data[server ? NFSD : NFS];
    char line[4096];
    while (fgets (line, sizeof line, f)) {
        char *p = strchr (line, ' ');
        if (!p) continue;
        *p++ = 0;
        uint32_t a[48] = {0};
        for (int i = 0; i < 48; i++) a[i] = strtoul (p, &p, 10);
        if (!strcmp (line, "rpc")) {
            v[0] = a[0]; v[1] = a[1];
        } else if (server && !strcmp (line, "net")) {
            v[2] = a[0]; v[3] = a[1]; v[4] = a[2];
        } else if (server && !strcmp (line, "rc")) {
            v[5] = a[0]; v[6] = a[1];
        } else {
            uint32_t *ops = v + (server ? 7 : 2);
            if (!strcmp (line, "proc2")) {
                ops[0] += a[7]; ops[1] += a[9]; ops[3] += a[2];
            } else if (!strcmp (line, "proc3")) {
                ops[0] += a[7]; ops[1] += a[8]; ops[2] += a[5]; ops[3] += a[2];
            } else if (server && !strcmp (line, "proc4ops")) {
                ops[0] += a[26]; ops[1] += a[39]; ops[2] += a[4]; ops[3] += a[10];
            } else if (!server && !strcmp (line, "proc4")) {
                ops[0] += a[2]; ops[1] += a[3]; ops[2] += a[18]; ops[3] += a[19];
            }
        }
    }
    fclose (f);
}

static void
network (Sample *s)
{
    for (int id = NFS; id <= UDP6; id++) block (s, id, 1);
    rpc_stats (s, 0);
    rpc_stats (s, 1);
    char line[4096], values[4096], key[128];
    FILE *f = fopen ("/proc/net/snmp", "r");
    if (f) {
        while (fgets (line, sizeof line, f) && fgets (values, sizeof values, f)) {
            int id = !strncmp (line, "Ip:", 3) ? IP : !strncmp (line, "Icmp:", 5) ? ICMP :
                !strncmp (line, "Tcp:", 4) ? TCP : !strncmp (line, "Udp:", 4) ? UDP : 0;
            if (!id) continue;
            char *p = strchr (line, ':'), *v = strchr (values, ':');
            if (!p || !v) continue;
            v++;
            char *state;
            for (char *k = strtok_r (p + 1, " \n", &state); k; k = strtok_r (NULL, " \n", &state))
                protocol (s, id, k, strtoull (v, &v, 10));
        }
        fclose (f);
    }
    f = fopen ("/proc/net/snmp6", "r");
    if (f) {
        ss_count v;
        while (fscanf (f, "%127s %llu", key, &v) == 2) {
            if (!strncmp (key, "Ip6", 3)) protocol (s, IP6, key + 3, v);
            if (!strncmp (key, "Icmp6", 5)) protocol (s, ICMP6, key + 5, v);
            if (!strncmp (key, "Udp6", 4)) protocol (s, UDP6, key + 4, v);
        }
        fclose (f);
    }
    for (int i = 0; i < 2; i++) {
        f = fopen (i ? "/proc/net/sockstat6" : "/proc/net/sockstat", "r");
        if (!f) continue;
        uint32_t *v = (void *)s->data[i ? SOCK6 : SOCK];
        while (fgets (line, sizeof line, f)) {
            unsigned n;
            if (sscanf (line, "%127s %*s %u", key, &n) != 2) continue;
            if (!strcmp (key, "sockets:")) v[0] = n;
            if (!strncmp (key, "TCP", 3)) v[1 - i] = n;
            if (!strncmp (key, "UDP", 3) && key[3] != 'L') v[2 - i] = n;
            if (!strncmp (key, "RAW", 3)) v[3 - i] = n;
            if (!strncmp (key, "FRAG", 4)) v[4 - i] = n;
            char *p = strstr (line, " tw ");
            if (!i && p) v[5] = strtoul (p + 4, NULL, 10);
        }
        fclose (f);
        if (!i) {
            uint32_t tw = v[5];
            memmove (v + 3, v + 2, 12);
            v[2] = tw;
        }
    }
    f = fopen ("/proc/net/softnet_stat", "r");
    if (f) {
        uint32_t *all = block (s, SOFT, cpus + 1);
        for (int i = 1; i <= cpus && fgets (line, sizeof line, f); i++) {
            unsigned a[13] = {0};
            char *p = line;
            for (int j = 0; j < 13; j++) a[j] = strtoul (p, &p, 16);
            unsigned v[] = {a[0], a[1], a[2], a[9], a[10], a[11]};
            memcpy (all + i*6, v, 24);
        }
        fclose (f);
    }
}

static void
interrupts (Sample *s)
{
    FILE *f = fopen ("/proc/interrupts", "r");
    char *line = NULL;
    size_t len = 0;
    if (!f) return;
    if (getline (&line, &len, f) <= 0) goto done;
    if (!present[IRQ] && types[IRQ].cols == 1) {
        unsigned cols = 1;
        while (getline (&line, &len, f) > 0 && cols < 65536)
            if (strchr (line, ':')) cols++;
        if (cols > 1048576u/(cpus + 1)) goto done;
        types[IRQ].cols = cols;
        rewind (f);
        if (getline (&line, &len, f) <= 0) goto done;
    }
    unsigned cols = types[IRQ].cols;
    byte *data = block (s, IRQ, cpus + 1);
    for (int j = 0; j <= cpus; j++) memcpy (data + j*cols*12 + 4, "sum", 4);
    for (unsigned i = 1; i < cols && getline (&line, &len, f) > 0; i++) {
        char *name = line + strspn (line, " \t"), *p = strchr (name, ':');
        if (!p) continue;
        *p++ = 0;
        byte *item = data + i*12;
        snprintf ((char *)item + 4, 8, "%.7s", name);
        for (int j = 1; j <= cpus; j++) {
            uint32_t value = strtoul (p, &p, 10);
            byte *cpu = data + j*cols*12;
            memcpy (cpu + i*12, &value, 4);
            uint32_t total = small (cpu, 0) + value;
            memcpy (cpu, &total, 4);
            total = small (item, 0) + value;
            memcpy (item, &total, 4);
            total = small (data, 0) + value;
            memcpy (data, &total, 4);
        }
    }
done:
    free (line);
    fclose (f);
}

static void
serial_stats (Sample *s)
{
    FILE *f = fopen ("/proc/tty/driver/serial", "r");
    if (!f) return;
    char line[512];
    while (fgets (line, sizeof line, f)) {
        unsigned index;
        if (sscanf (line, "%u:", &index) != 1 || !strstr (line, "tx:")) continue;
        const char *keys[] = {"rx:", "tx:", "fe:", "pe:", "brk:", "oe:"};
        uint32_t v[7] = {0};
        for (int i = 0; i < 6; i++) {
            const char *p = strstr (line, keys[i]);
            if (p) v[i] = strtoul (p + strlen (keys[i]), NULL, 10);
        }
        v[6] = index;
        unsigned n = s->rows[TTY]++;
        s->data[TTY] = xrealloc (s->data[TTY], 28*(n + 1));
        memcpy (s->data[TTY] + 28*n, v, 28);
        if (n >= 4095) break;
    }
    fclose (f);
}

static void
usb_stats (Sample *s)
{
    DIR *d = opendir ("/sys/bus/usb/devices");
    if (!d) return;
    for (struct dirent *e; (e = readdir (d)); ) {
        if (!isdigit ((unsigned char)e->d_name[0]) || strchr (e->d_name, ':')) continue;
        static const char *keys[] = {"busnum", "idVendor", "idProduct", "bMaxPower", "manufacturer", "product"};
        byte record[88] = {0};
        for (int i = 0; i < 6; i++) {
            char path[384], text[128];
            snprintf (path, sizeof path, "/sys/bus/usb/devices/%s/%s", e->d_name, keys[i]);
            FILE *f = fopen (path, "r");
            if (!f) continue;
            if (fgets (text, sizeof text, f)) {
                text[strcspn (text, "\n")] = 0;
                if (i < 4) {
                    uint32_t v = strtoul (text, NULL, i == 1 || i == 2 ? 16 : 10);
                    memcpy (record + i*4, &v, 4);
                } else if (i == 4) snprintf ((char *)record + 16, 24, "%.23s", text);
                else snprintf ((char *)record + 40, 48, "%.47s", text);
            }
            fclose (f);
        }
        if (!small (record, 0)) continue;
        unsigned n = s->rows[USB]++;
        s->data[USB] = xrealloc (s->data[USB], 88*(n + 1));
        memcpy (s->data[USB] + 88*n, record, 88);
        if (n >= 4095) break;
    }
    closedir (d);
}

/* Export temperatures as degrees Celsius. hwmon exposes millidegrees. */
static double
temperature (const char *dir, int sensor, const char *field)
{
    char path[384];
    snprintf (path, sizeof path, "/sys/class/hwmon/%s/temp%d_%s", dir, sensor, field);
    FILE *f = fopen (path, "r");
    double value = 0;
    if (f) {
        if (fscanf (f, "%lf", &value) != 1) value = 0;
        fclose (f);
    }
    return value/1000;
}

static void
thermal_stats (Sample *s)
{
    DIR *d = opendir ("/sys/class/hwmon");
    if (!d) return;
    for (struct dirent *e; (e = readdir (d)); ) {
        if (strncmp (e->d_name, "hwmon", 5)) continue;
        char path[384], name[24] = "";
        snprintf (path, sizeof path, "/sys/class/hwmon/%s/name", e->d_name);
        FILE *f = fopen (path, "r");
        if (!f) continue;
        if (fgets (name, sizeof name, f)) name[strcspn (name, "\n")] = 0;
        fclose (f);
        snprintf (path, sizeof path, "/sys/class/hwmon/%s", e->d_name);
        DIR *sensors = opendir (path);
        if (!sensors) continue;
        for (struct dirent *entry; s->rows[TEMP] < 4096 && (entry = readdir (sensors)); ) {
            int sensor, len = 0;
            if (sscanf (entry->d_name, "temp%d_input%n", &sensor, &len) != 1 ||
                !len || entry->d_name[len]) continue;
            double v[] = {temperature (e->d_name, sensor, "input"),
                        temperature (e->d_name, sensor, "min"),
                        temperature (e->d_name, sensor, "max")};
            unsigned n = s->rows[TEMP]++;
            s->data[TEMP] = xrealloc (s->data[TEMP], 48*(n + 1));
            memcpy (s->data[TEMP] + 48*n, v, 24);
            memcpy (s->data[TEMP] + 48*n + 24, name, 24);
        }
        closedir (sensors);
    }
    closedir (d);
}

static void
record_time (time_t now, struct tm *tm)
{
    const char *clock = getenv ("S_TIME_DEF_TIME");
    if (clock && !strcmp (clock, "UTC")) gmtime_r (&now, tm);
    else localtime_r (&now, tm);
}

static void
sample (Sample *s)
{
    clear_sample (s);
    time_t now = time (NULL);
    struct tm tm;
    record_time (now, &tm);
    s->stamp = (Stamp){ss_uptime (), now, 0, 1, tm.tm_hour, tm.tm_min, tm.tm_sec};
    struct ss_cpu all, *cpu = xmalloc (sizeof *cpu*cpus);
    if (ss_read_cpus (&all, cpu, cpus, NULL) < 0) _exit (2);
    ss_count *v = block (s, CPU, cpus + 1);
    for (int i = 0; i <= cpus; i++) {
        const ss_count *src = i ? cpu[i - 1].v : all.v;
        memcpy (v + i*10, src, 80);
        v[i*10 + 5] = src[SS_STEAL];
        v[i*10 + 6] = src[SS_IRQ];
        v[i*10 + 7] = src[SS_SOFTIRQ];
    }
    free (cpu);
    if (opt.write || opt.want[IRQ]) interrupts (s);
    if (opt.write || opt.want[MEM] || opt.want[SWSPACE] || opt.want[HUGE]) memory_stats (s);
    if (opt.write || opt.want[DISK] || opt.want[IO]) disks (s);
    if (opt.write || opt.want[FS] || opt.want[MOUNTS]) filesystems (s);
    if (opt.write || opt.want[NET] || opt.want[ERRNET]) interfaces (s);
    if (opt.write || opt.want[MHZ]) {
        FILE *f = fopen ("/proc/cpuinfo", "r");
        if (f) {
            char line[512];
            ss_count *hz = block (s, MHZ, cpus + 1);
            int n = 0;
            double mhz;
            while (n < cpus && fgets (line, sizeof line, f))
                if (sscanf (line, "cpu MHz : %lf", &mhz) == 1) {
                    hz[++n] = mhz*100;
                    hz[0] += hz[n];
                }
            if (n) hz[0] /= n;
            else s->rows[MHZ] = 0;
            fclose (f);
        }
    }
    if (opt.write || opt.want[TTY]) serial_stats (s);
    if (opt.write || opt.want[TEMP]) thermal_stats (s);
    if (opt.write || opt.want[USB]) usb_stats (s);
    if (opt.write || opt.want[TASK] || opt.want[LOAD] || opt.want[TABLE] ||
        opt.want[SWAP] || opt.want[PAGE] || opt.want[PCPU] || opt.want[PIO] || opt.want[PMEM])
        kernel_stats (s);
    if (opt.write || opt.want[SOFT] || memchr (opt.want + NFS, 1, UDP6 - NFS + 1))
        network (s);
}

/* The 76 byte prefix precedes the unaligned file header. Never use an
   on - disk length for a pointer offset without checking the whole block. */
static byte header[412];
static Layout file_types[256];
static unsigned activities;
static FILE *stream;
static long first_record, file_length;

static void
invalid (void)
{
    fprintf (stderr, "Invalid system activity file: %s\n", opt.path);
    _exit (3);
}

static void
get_bytes (void *p, size_t n)
{
    if (n && fread (p, 1, n, stream) != n) {
        fputs ("End of system activity file unexpected\n", stderr);
        fflush (stdout);
        _exit (2);
    }
}

static void
put_bytes (const void *p, size_t n)
{
    if ((n && fwrite (p, 1, n, stream) != n) || (!n && fflush (stream))) {
        fprintf (stderr, "Cannot write data to %s: %s\n", opt.path, strerror (errno));
        _exit (2);
    }
}

static void
read_header (void)
{
    if (fread (header, 1, 76, stream) != 76 || small (header, 0) != 0x2175d596 ||
        small (header, 2) != 336) invalid ();
    get_bytes (header + 76, sizeof header - 76);
    activities = small (header, 24);
    unsigned count = small (header, 23);
    if (small (header, 32) != 36 || small (header, 33) != 24 || small (header, 34) ||
        !activities || activities > 256 || !count || count > NCPU + 1) invalid ();
    cpus = count > 1 ? count - 1 : 1;
    get_bytes (file_types, activities*36);
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        if (!a.size || a.size > 65536 || !a.cols || a.cols > 65536 ||
            a.rows > 1048576 || a.variable > 1 || (uint64_t)a.size*a.cols > 16777216)
            invalid ();
        if (a.id >= LIMIT || !types[a.id].size || types[a.id].magic != a.magic ||
            types[a.id].size != a.size || (a.id != IRQ && a.cols != 1)) {
            if (opt.write) invalid ();
            continue;
        }
        if (present[a.id] || a.variable != types[a.id].variable ||
            a.wide != types[a.id].wide || a.longs != types[a.id].longs ||
            a.ints != types[a.id].ints || (!a.variable && a.rows != 1)) invalid ();
        present[a.id] = 1;
        types[a.id].cols = a.cols;
    }
    first_record = ftell (stream);
}

static void
write_header (Sample *s)
{
    time_t now = s->stamp.epoch;
    struct tm tm;
    record_time (now, &tm);
    for (int i = 0; order[i]; i++) {
        int id = order[i];
        if (!s->rows[id]) continue;
        Layout a = types[id];
        a.rows = s->rows[id];
        file_types[activities++] = a;
    }
    uint32_t prefix[] = {0x2175d596, 0x0005070c, 336, 0, 1, 1, 12};
    ss_count times[] = {s->stamp.epoch, sysconf (_SC_CLK_TCK)};
    uint32_t info[] = {cpus + 1, activities, tm.tm_year, 0, 0, 9, 2, 0, 1, 36, 24, 0};
    memcpy (header, prefix, sizeof prefix);
    memcpy (header + 76, times, sizeof times);
    memcpy (header + 92, info, sizeof info);
    header[140] = tm.tm_mday;
    header[141] = tm.tm_mon;
    header[142] = sizeof (long);
    struct utsname u;
    uname (&u);
    const char *text[] = {u.sysname, u.nodename, u.release, u.machine};
    for (int i = 0; i < 4; i++) snprintf ((char *)header + 143 + 65*i, 65, "%.64s", text[i]);
    strftime ((char *)header + 403, 9, "%Z", &tm);
    put_bytes (header, sizeof header);
    put_bytes (file_types, 36*activities);
}

static void
file_head (void)
{
    time_t now = wide (header + 76, 0);
    struct tm tm = {0};
    if (!localtime_r (&now, &tm)) invalid ();
    if (opt.original) {
        if (small (header, 25) > 8099 || header[141] > 11 || header[140] > 31)
            invalid ();
        tm.tm_year = small (header, 25);
        tm.tm_mon = header[141];
        tm.tm_mday = header[140];
    }
    printf ("%.64s %.64s (%.64s) \t%s \t_%.64s_\t(%d CPU)\n",
            header + 143, header + 273, header + 208, ss_date (&tm), header + 338, cpus);
}

static int read_sample (Sample *, int);

static int
open_data (void)
{
    struct stat st;
    if (!opt.path || (!stat (opt.path, &st) && S_ISDIR (st.st_mode))) {
        const char *dir = opt.path ? opt.path : "/var/log/sysstat";
        time_t now = time (NULL);
        if (opt.days > 0) now -= opt.days*86400;
        struct tm tm;
        record_time (now, &tm);
        char alt[PATH_MAX];
        snprintf (opt.dailyname, sizeof opt.dailyname, "%s/sa%02d", dir, tm.tm_mday);
        snprintf (alt, sizeof alt, "%s/sa%04d%02d%02d", dir, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
        struct stat other;
        if ((opt.write && opt.iso) || (opt.read && !stat (alt, &other) &&
            (stat (opt.dailyname, &st) || st.st_mtime < other.st_mtime)))
            strcpy (opt.dailyname, alt);
        opt.path = opt.dailyname;
        opt.daily = 1;
    }
    if (opt.read) stream = fopen (opt.path, "rb");
    else {
        int fd = open (opt.path, O_RDWR|O_CREAT|O_APPEND|O_NONBLOCK, 0644);
        if (fd >= 0) {
            if (fstat (fd, &st) || !S_ISREG (st.st_mode)) errno = EINVAL;
            else if (!flock (fd, LOCK_EX|LOCK_NB)) stream = fdopen (fd, "r+b");
        }
    }
    if (!stream) {
        fprintf (stderr, "Cannot open %s: %s\n", opt.path, strerror (errno));
        if (opt.daily && opt.read) fputs ("Please check if data collecting is enabled\n", stderr);
        return opt.write ? 3 : 2;
    }
    if (opt.read || st.st_size) {
        read_header ();
        if (!fstat (fileno (stream), &st) && S_ISREG (st.st_mode) && st.st_size <= LONG_MAX)
            file_length = st.st_size;
        if (first_record < 0 && opt.read) {
            perror ("lseek");
            file_head ();
            return 2;
        }
        if (opt.write) {
            /* Do not append behind an incomplete record. */
            if (cpus != ss_processors ()) invalid ();
            Sample check = {0};
            while (read_sample (&check, CPU))
                ;
            clear_sample (&check);
            if (fseek (stream, 0, SEEK_END)) invalid ();
        }
    }
    return 0;
}

static void
save (Sample *s)
{
    if (!activities) write_header (s);
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        if (!a.variable && s->rows[a.id] != a.rows) invalid ();
    }
    put_bytes (&s->stamp, 24);
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        uint32_t n = s->rows[a.id];
        if (a.variable) put_bytes (&n, 4);
        put_bytes (s->data[a.id], (size_t)n*a.cols*a.size);
    }
    put_bytes (NULL, 0);
}

static char comment[65];
static uint32_t restarted;
static int
read_sample (Sample *s, int wanted)
{
    clear_sample (s);
    size_t n = fread (&s->stamp, 1, 24, stream);
    if (!n && feof (stream)) return 0;
    if (n != 24) {
        fputs ("End of system activity file unexpected\n", stderr);
        fflush (stdout);
        _exit (2);
    }
    if (s->stamp.extra || s->stamp.hour > 23 || s->stamp.min > 59 ||
        s->stamp.sec > 60 || s->stamp.epoch > 253402300799ULL) invalid ();
    if (s->stamp.kind == 2) {
        get_bytes (&restarted, 4);
        return 2;
    }
    if (s->stamp.kind == 4) {
        get_bytes (comment, 64);
        return 4;
    }
    if (s->stamp.kind != 1 && s->stamp.kind != 3) invalid ();
    byte discard[8192];
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        uint32_t count = a.rows;
        if (a.variable) get_bytes (&count, 4);
        uint64_t size = (uint64_t)count*a.cols*a.size;
        if (size > 16777216 || count > 1048576) invalid ();
        if (a.id == (unsigned)wanted && a.size == types[wanted].size && a.magic == types[wanted].magic &&
            a.cols == types[wanted].cols) {
            if ((wanted == CPU || wanted == IRQ || wanted == SOFT || wanted == MHZ) && count > NCPU + 1)
                invalid ();
            if (count > 65536 || (!a.variable && count != 1)) invalid ();
            get_bytes (block (s, wanted, count), size);
        } else if (size >= 4096 && file_length) {
            long offset = ftell (stream);
            if (offset < 0 || file_length - offset < (long)size) {
                fputs ("End of system activity file unexpected\n", stderr);
                fflush (stdout);
                _exit (2);
            }
            if (fseek (stream, (long)size, SEEK_CUR)) invalid ();
        } else while (size) {
            size_t part = size > sizeof discard ? sizeof discard : size;
            get_bytes (discard, part);
            size -= part;
        }
    }
    return 1;
}

static const char *const labels[LIMIT] = {
    [CPU] = "%usr %nice %sys %iowait %steal %irq %soft %guest %gnice %idle",
    [TASK] = "proc/s cswch/s",
    [SWAP] = "pswpin/s pswpout/s",
    [PAGE] = "pgpgin/s pgpgout/s fault/s majflt/s pgfree/s pgscank/s pgscand/s pgsteal/s pgprom/s pgdem/s",
    [IO] = "tps rtps wtps dtps bread/s bwrtn/s bdscd/s",
    [MEM] = "kbmemfree kbavail kbmemused %memused kbbuffers kbcached kbcommit %commit kbactive kbinact "
             "kbdirty kbanonpg kbslab kbkstack kbpgtbl kbvmused",
    [SWSPACE] = "kbswpfree kbswpused %swpused kbswpcad %swpcad",
    [HUGE] = "kbhugfree kbhugused %hugused kbhugrsvd kbhugsurp",
    [TABLE] = "dentunusd file-nr inode-nr pty-nr",
    [LOAD] = "runq-sz plist-sz ldavg-1 ldavg-5 ldavg-15 blocked",
    [TTY] = "rcvin/s xmtin/s framerr/s prtyerr/s brk/s ovrun/s",
    [DISK] = "tps rkB/s wkB/s dkB/s areq-sz aqu-sz await %util",
    [NET] = "rxpck/s txpck/s rxkB/s txkB/s rxcmp/s txcmp/s rxmcst/s %ifutil",
    [ERRNET] = "rxerr/s txerr/s coll/s rxdrop/s txdrop/s txcarr/s rxfram/s rxfifo/s txfifo/s",
    [NFS] = "call/s retrans/s read/s write/s access/s getatt/s",
    [NFSD] = "scall/s badcall/s packet/s udp/s tcp/s hit/s miss/s sread/s swrite/s saccess/s sgetatt/s",
    [SOCK] = "totsck tcpsck udpsck rawsck ip-frag tcp-tw",
    [IP] = "irec/s fwddgm/s idel/s orq/s asmrq/s asmok/s fragok/s fragcrt/s",
    [EIP] = "ihdrerr/s iadrerr/s iukwnpr/s idisc/s odisc/s onort/s asmf/s fragf/s",
    [ICMP] = "imsg/s omsg/s iech/s iechr/s oech/s oechr/s itm/s itmr/s otm/s otmr/s iadrmk/s iadrmkr/s oadrmk/s oadrmkr/s",
    [EICMP] = "ierr/s oerr/s idstunr/s odstunr/s itmex/s otmex/s iparmpb/s oparmpb/s isrcq/s osrcq/s iredir/s oredir/s",
    [TCP] = "active/s passive/s iseg/s oseg/s",
    [ETCP] = "atmptf/s estres/s retrans/s isegerr/s orsts/s",
    [UDP] = "idgm/s odgm/s noport/s idgmerr/s",
    [SOCK6] = "tcp6sck udp6sck raw6sck ip6-frag",
    [IP6] = "irec6/s fwddgm6/s idel6/s orq6/s asmrq6/s asmok6/s imcpck6/s omcpck6/s fragok6/s fragcr6/s",
    [EIP6] = "ihdrer6/s iadrer6/s iukwnp6/s i2big6/s idisc6/s odisc6/s inort6/s onort6/s asmf6/s fragf6/s itrpck6/s",
    [ICMP6] = "imsg6/s omsg6/s iech6/s iechr6/s oechr6/s igmbq6/s igmbr6/s ogmbr6/s igmbrd6/s ogmbrd6/s "
             "irtsol6/s ortsol6/s irtad6/s inbsol6/s onbsol6/s inbad6/s onbad6/s",
    [EICMP6] = "ierr6/s idtunr6/s odtunr6/s itmex6/s otmex6/s iprmpb6/s oprmpb6/s iredir6/s oredir6/s ipck2b6/s opck2b6/s",
    [UDP6] = "idgm6/s odgm6/s noport6/s idgmer6/s",
    [SOFT] = "total/s dropd/s squeezd/s rx_rps/s flw_lim/s blg_len",
    [MHZ] = "MHz",
    [TEMP] = "degC %temp",
    [FS] = "MBfsfree MBfsused %fsused %ufsused Ifree Iused %Iused",
    [PCPU] = "%scpu-10 %scpu-60 %scpu-300 %scpu",
    [PIO] = "%sio-10 %sio-60 %sio-300 %sio %fio-10 %fio-60 %fio-300 %fio",
    [PMEM] = "%smem-10 %smem-60 %smem-300 %smem %fmem-10 %fmem-60 %fmem-300 %fmem",
};

static const char *
clock_text (Stamp stamp)
{
    static char text[16];
    if (!opt.original || !opt.read) return ss_clock (stamp.epoch);
    snprintf (text, sizeof text, "%02u:%02u:%02u", stamp.hour, stamp.min, stamp.sec);
    return text;
}

static void
event_line (Stamp stamp)
{
    int reboot = stamp.kind == 2;
    char text[128], colour[80];
    strcpy (colour, reboot ? "31;22" : "33;22");
    const char *set = getenv ("S_COLORS_SGR");
    while (set && *set) {
        size_t len = strcspn (set, ":");
        if (len > 2 && len < sizeof colour && *set == (reboot ? 'R' : 'C') && set[1] == '=' &&
            strspn (set + 2, "0123456789;") == len - 2) {
            memcpy (colour, set + 2, len - 2);
            colour[len - 2] = 0;
        }
        set += len;
        if (*set) set++;
    }
    if (reboot) {
        putchar ('\n');
        snprintf (text, sizeof text, "  LINUX RESTART\t(%u CPU)\n", restarted > 1 ? restarted - 1 : 1);
    } else snprintf (text, sizeof text, "  COM %.64s\n", comment);
    printf ("%-11s", clock_text (stamp));
    ss_paint (colour, text, "");
}

static int
chosen (Stamp stamp)
{
    long t = stamp.hour*3600 + stamp.min*60 + stamp.sec;
    if (!opt.original || !opt.read) {
        time_t when = stamp.epoch;
        struct tm tm;
        if (!localtime_r (&when, &tm)) return 0;
        t = tm.tm_hour*3600 + tm.tm_min*60 + tm.tm_sec;
    }
    if (opt.start >= 0 && opt.end >= 0 && opt.end/3600 < opt.start/3600 && opt.start < 86400)
        return t >= opt.start;
    return (opt.start < 0 || (opt.start >= 86400 ? (long)stamp.epoch : t) >= opt.start) &&
           (opt.end < 0 || (opt.end >= 86400 ? (long)stamp.epoch : t) <= opt.end);
}

static int
processor_table (int id)
{
    return id == CPU || id == MHZ || id == SOFT;
}

static void
heading (int id, const char *stamp)
{
    int mount = id == MOUNTS;
    if (mount) id = FS;
    printf ("\n%-11s", stamp);
    if (id == IRQ) {
        if (!opt.pretty) printf ("%10s", "INTR");
        for (int i = 0; i <= cpus; i++)
            if (opt.cpu[i]) {
                char name[32] = "all";
                if (i) snprintf (name, sizeof name, "CPU%d", i - 1);
                printf ("%10s", name);
            }
        if (opt.pretty) printf (" INTR");
    } else if (id == USB) {
        printf ("     BUS  idvendor    idprod  maxpower manufact                product");
    } else {
        const char *item = id == DISK ? "DEV" : id == NET || id == ERRNET ? "IFACE" : NULL;
        if (processor_table (id)) printf ("%8s", "CPU");
        if (id == TEMP || id == TTY) printf ("%10s", id == TTY ? "TTY" : "TEMP");
        if (item && !opt.pretty) printf ("%10s", item);
        const char *p = id == CPU && !opt.fullcpu ? "%user %nice %system %iowait %steal %idle" : labels[id];
        for (int i = 0; p && *p; i++) {
            if (id == MEM && !opt.fullmem && i == 11) break;
            int len = strcspn (p, " ");
            printf (" %9.*s", len, p);
            p += len;
            if (*p) p++;
        }
        if (item && opt.pretty) printf (" %s", item);
        if (id == FS) printf (" %s", mount ? "MOUNTPOINT" : "FILESYSTEM");
        if (id == TEMP) printf (" DEVICE");
    }
    putchar ('\n');
}

static double
ratio (double a, double b)
{
    return b > 0 ? a/b : 0;
}

static void
device_name (char *name, size_t size, const byte *p)
{
    unsigned maj = small (p, 16), min = small (p, 17);
    char path[160], target[PATH_MAX];
    snprintf (path, sizeof path, "/sys/dev/block/%u:%u", maj, min);
    ssize_t n = readlink (path, target, sizeof target - 1);
    if (n < 0) {
        snprintf (name, size, "dev%u-%u", maj, min);
        return;
    }
    target[n] = 0;
    char *base = strrchr (target, '/');
    snprintf (name, size, "%.255s", base ? base + 1 : target);
    if (!*opt.persistent) return;
    DIR *d = opendir (opt.persistent);
    if (!d) return;
    for (struct dirent *e; (e = readdir (d)); ) {
        if (opt.sid && strncmp (e->d_name, "wwn-", 4)) continue;
        n = readlinkat (dirfd (d), e->d_name, target, sizeof target - 1);
        if (n <= 0) continue;
        target[n] = 0;
        base = strrchr (target, '/');
        if (base && !strcmp (name, base + 1)) {
            snprintf (name, size, "%s", e->d_name);
            break;
        }
    }
    closedir (d);
}

/* K : KiB gauge, i : integer, p : percent, k and b : rates with optional
   scaling. Counter averages use the endpoints, gauges use the samples. */
typedef struct {
    double value[18];
    char fmt[19];
    unsigned gauge;
    int n;
} Values;

static void
values (Values *r, int id, const byte *a, const byte *b, double seconds)
{
    double *v = r->value;
    const char *format = NULL;
    double rate = ratio (1, seconds);
    ss_count x[18] = {0}, delta[18] = {0};
    Layout t = types[id == SWSPACE ? MEM : id];
    int n = t.wide + t.longs;
    for (int i = 0; i < n; i++) {
        x[i] = wide (b, i);
        delta[i] = ss_minus (x[i], wide (a, i));
    }
    for (unsigned i = 0; i < t.ints; i++) {
        x[n + i] = small (b, 2*n + i);
        delta[n + i] = (uint32_t)(x[n + i] - small (a, 2*n + i));
    }
    r->n = n + t.ints;
    memset (r->fmt, 'n', 18);
    for (int i = 0; i < r->n; i++) v[i] = delta[i]*rate;
    switch (id) {
    case CPU: {
        double total = 0;
        for (int i = 0; i < 8; i++) total += delta[i];
        if (opt.fullcpu) {
            delta[0] = ss_minus (delta[0], delta[8]);
            delta[1] = ss_minus (delta[1], delta[9]);
        } else delta[2] += delta[6] + delta[7];
        int map[] = {0, 1, 2, 4, 5, 6, 7, 8, 9, 3};
        format = opt.fullcpu ? "pppppppppp" : "pppppp";
        if (!opt.fullcpu) map[5] = 3;
        for (int i = 0; format[i]; i++) v[i] = ratio (100.*delta[map[i]], total);
        break;
    }
    case TASK: v[0] = delta[1]*rate; v[1] = delta[0]*rate; break;
    case IO:
        v[3] = delta[5]*rate; v[4] = delta[3]*rate; v[5] = delta[4]*rate; break;
    case MEM:
        format = opt.fullmem ? "KKKpKKKpKKKKKKKK" : "KKKpKKKpKKK";
        v[0] = x[0]; v[1] = x[16];
        v[2] = ss_minus (x[3], x[0] + x[1] + x[2] + x[12]);
        v[3] = ratio (100*v[2], x[3]);
        v[4] = x[1]; v[5] = x[2]; v[6] = x[7]; v[7] = ratio (100.*x[7], x[3] + x[5]);
        for (int i = 8; i < 16; i++) v[i] = x[i];
        r->gauge = ~0u;
        break;
    case HUGE:
    case SWSPACE:
        if (id == SWSPACE) x[0] = x[4], x[1] = x[5], x[2] = x[6];
        format = "KKpKp";
        v[0] = x[0]; v[1] = ss_minus (x[1], x[0]); v[2] = ratio (100*v[1], x[1]);
        v[3] = x[2]; v[4] = ratio (100.*x[2], v[1]);
        if (id == HUGE) format = "KKpKK", v[4] = x[3];
        r->gauge = ~0u;
        break;
    case TABLE:
        format = "iiii";
        v[0] = x[2]; v[1] = x[0]; v[2] = x[1]; v[3] = x[3];
        r->gauge = ~0u;
        break;
    case LOAD:
        format = "iinnni";
        v[0] = x[0]; v[1] = x[2]; v[5] = x[1];
        for (int i = 2; i < 5; i++) v[i] = x[i + 1];
        r->gauge = ~0u;
        break;
    case TTY: r->n = 6; break;
    case DISK:
        format = "nkkkknnp";
        for (int i = 1; i <= 3; i++) v[i] = delta[i + 2]*rate/2;
        v[4] = ratio (delta[3] + delta[4] + delta[5], 2.*delta[0]);
        v[5] = delta[9]*rate/1000;
        v[6] = ratio (delta[6] + delta[7] + delta[12], delta[0]);
        v[7] = delta[8]*rate/10;
        break;
    case NET:
        format = "nnbbnnnp";
        v[7] = ratio ((b[76] == 2 ? (v[2] > v[3] ? v[2] : v[3]) : v[2] + v[3])*8, x[7]*10000.);
        if (!ss.human) v[2] /= 1024, v[3] /= 1024;
        break;
    case SOCK: case SOCK6:
        format = id == SOCK ? "iiiiii" : "iiii";
        for (int i = 0; i < r->n; i++) v[i] = x[i];
        if (id == SOCK) v[2] = x[3], v[3] = x[4], v[4] = x[5], v[5] = x[2];
        r->gauge = ~0u;
        break;
    case SOFT:
        format = "nnnnni";
        v[5] = x[5]; r->gauge = 32;
        break;
    case MHZ: v[0] = x[0]; r->gauge = 1; break;
    case TEMP: {
        double vals[3];
        memcpy (vals, b, 24);
        format = "np";
        v[0] = vals[0]; v[1] = 100*ratio (vals[0] - vals[1], vals[2] - vals[1]);
        r->gauge = 3;
        break;
    }
    case FS:
        format = "mmppiip";
        v[0] = x[1]/1048576.; v[1] = ss_minus (x[0], x[1])/1048576.;
        v[2] = ratio (100.*ss_minus (x[0], x[1]), x[0]);
        v[3] = ratio (100.*ss_minus (x[0], x[2]), x[0]);
        v[4] = x[4]; v[5] = ss_minus (x[3], x[4]); v[6] = ratio (100*v[5], x[3]);
        break;
    case PCPU: case PIO: case PMEM: {
        int groups = id == PCPU ? 1 : 2;
        format = groups == 1 ? "pppp" : "pppppppp";
        for (int j = 0; j < groups; j++) {
            for (int i = 0; i < 3; i++) v[4*j + i] = x[groups + 3*j + i];
            v[4*j + 3] = delta[j]*rate/10000.;
        }
        r->gauge = 0x77;
        break;
    }
    }
    if (format) {
        r->n = strlen (format);
        memcpy (r->fmt, format, r->n);
    }
}

typedef struct { double sum, low, high; unsigned count; } Stat;
static Stat *stats[LIMIT];
static size_t allocated[LIMIT];

static double
summarize (int id, size_t pos, int phase, int gauge, double v)
{
    if (pos >= allocated[id]) {
        if (pos >= 1048576) _exit (3);
        size_t n = pos*2 + 32;
        stats[id] = xrealloc (stats[id], sizeof (Stat)*n);
        memset (stats[id] + allocated[id], 0, (n - allocated[id])*sizeof (Stat));
        allocated[id] = n;
    }
    Stat *st = stats[id] + pos;
    if (!phase) {
        if (!st->count || v < st->low) st->low = v;
        if (!st->count || v > st->high) st->high = v;
        st->sum += v;
        st->count++;
    } else if (phase == 1) return st->low;
    else if (phase == 2) return st->high;
    else if (gauge && st->count) return st->sum/st->count;
    return v;
}

static void
number (int id, int col, char fmt, double v)
{
    if (fmt == 'p') {
        enum ss_kind kind = id == CPU && col == (opt.fullcpu ? 9 : 5) ? SS_LOW : SS_HIGH;
        if (kind == SS_LOW && !v && ss.colour) {
            const char *zero = ss.zero;
            ss.zero = ss.extreme;
            ss_percent (10, v, kind);
            ss.zero = zero;
        } else ss_percent (10, v, kind);
    } else if (ss.human && strchr ("Kkbm", fmt))
        ss_amount (10, v, fmt == 'b' ? "BkMGTPE" : fmt == 'm' ? "MGTPE" : "kMGTPE");
    else if (strchr ("iKm", fmt)) {
        char text[64];
        snprintf (text, sizeof text, " %9.0f", v);
        ss_paint (ss_colour (SS_PLAIN, v, 0), text, "");
    } else ss_number (10, v);
}

static int
source (int id)
{
    return id == SWSPACE ? MEM : id == MOUNTS ? FS : id;
}

static void
aggregate (Sample *s, int id)
{
    if (s->rows[id] < 2) return;
    if (id == CPU) {
        ss_count sum[10] = {0};
        for (unsigned i = 1; i < s->rows[id]; i++)
            for (int j = 0; j < 10; j++) sum[j] += wide (row (s, id, i), j);
        memcpy (s->data[id], sum, 80);
    } else if (id == SOFT) {
        uint32_t sum[6] = {0};
        for (unsigned i = 1; i < s->rows[id]; i++)
            for (int j = 0; j < 6; j++) sum[j] += small (row (s, id, i), j);
        memcpy (s->data[id], sum, 24);
    }
}

static int single_row = -1;

static void
irq_report (Sample *a, Sample *b, double seconds, const char *stamp, int phase)
{
    unsigned cols = types[IRQ].cols;
    if (!b->rows[IRQ]) return;
    for (unsigned i = single_row < 0 ? 0 : single_row; i < (opt.sum ? 1 : cols); i++) {
        if (single_row >= 0 && i != (unsigned)single_row) break;
        char name[9] = {0};
        memcpy (name, b->data[IRQ] + 12*i + 4, 8);
        if (!matches (opt.irq, name)) continue;
        if (opt.quiet && a->rows[IRQ] && small (a->data[IRQ] + 12*i, 0) == small (b->data[IRQ] + 12*i, 0))
            continue;
        if (phase == 1 && single_row >= 0) heading (IRQ, "Summary:");
        printf ("%-11s", stamp);
        if (!opt.pretty) ss_item (" %9s", name);
        for (int j = 0; j <= cpus; j++) {
            if (!opt.cpu[j]) continue;
            uint32_t before = j < (int)a->rows[IRQ] ? small (row (a, IRQ, j) + i*12, 0) : 0;
            uint32_t after = j < (int)b->rows[IRQ] ? small (row (b, IRQ, j) + i*12, 0) : 0;
            double v = ratio ((uint32_t)(after - before), seconds);
            if (opt.extended) v = summarize (IRQ, j*cols + i, phase, 0, v);
            ss_number (10, v);
        }
        if (opt.pretty) ss_item (" %s", name);
        putchar ('\n');
    }
}

/* For devices which came or went, find the matching previous counters. */
static const byte *
previous (Sample *a, int id, unsigned i, const byte *b)
{
    const byte *p = row (a, id, i);
    int offset = id == NET ? 60 : id == ERRNET ? 72 : id == DISK ? 64 : - 1;
    if (offset < 0) return p;
    int len = id == DISK ? 8 : 16;
    if (!memcmp (b + offset, p + offset, len)) return p;
    for (unsigned k = 0; k < a->rows[id]; k++)
        if (!memcmp (row (a, id, k) + offset, b + offset, len)) return row (a, id, k);
    return zeros;
}

static void
report (Sample *a, Sample *b, int id, int phase, int title)
{
    int mount = id == MOUNTS;
    const char *summary = (id == FS || mount) && opt.extended ? "Last:" : id == USB || id == FS || mount ? "Summary:" : "Average:";
    if (title && single_row < 0) heading (id, phase ? (opt.extended ? "Summary:" : summary) : clock_text (a->stamp));
    if (mount) id = FS;
    const char *stamp = phase == 1 ? "Minimum:" : phase == 2 ? "Maximum:" : phase ? summary : clock_text (b->stamp);
    double seconds = ss_minus (b->stamp.up, a->stamp.up)/100.;
    int src = source (id);
    if (id == IRQ) {
        irq_report (a, b, seconds, stamp, phase);
        return;
    }
    if (single_row <= 0) {
        aggregate (b, id);
        aggregate (a, id);
    }
    for (unsigned i = single_row < 0 ? 0 : single_row; i < b->rows[src]; i++) {
        if (single_row >= 0 && i != (unsigned)single_row) break;
        const byte *now = row (b, src, i), *old = previous (a, src, i, now);
        char name[256] = "";
        if (processor_table (id)) {
            if (i > NCPU || !opt.cpu[i]) continue;
            if (i) snprintf (name, sizeof name, "%u", i - 1);
            else strcpy (name, "all");
        } else if (id == DISK) {
            device_name (name, sizeof name, now);
            if (!matches (opt.dev, name)) continue;
        } else if (id == NET || id == ERRNET) {
            snprintf (name, sizeof name, "%.16s", now + (id == NET ? 60 : 72));
            if (!matches (opt.iface, name)) continue;
        } else if (id == FS) {
            snprintf (name, sizeof name, "%.128s", now + (mount ? 168 : 40));
            if (!matches (opt.fs, name)) continue;
        } else if (id == TEMP) snprintf (name, sizeof name, "%.24s", now + 24);
        else if (id == USB) {
            printf ("%-11s%8u%10x%10x%10u %-23.23s %.48s\n", stamp, small (now, 0), small (now, 1),
                    small (now, 2), 2*small (now, 3), now + 16, now + 40);
            continue;
        }
        Values r = {0};
        values (&r, id, old, now, seconds);
        if (opt.quiet && a->stamp.up && (id == DISK || id == NET || id == ERRNET || id == FS) &&
            !memcmp (old, now, id == DISK ? 8 : id == NET ? 56 : id == ERRNET ? 72 : 40)) continue;
        if (phase == 1 && single_row >= 0) heading (mount ? MOUNTS : id, "Summary:");
        printf ("%-11s", stamp);
        if (processor_table (id)) ss_item ("%8s", name);
        else if (id == TTY) ss_item ("%10u", small (now, 6));
        else if (id == TEMP) ss_item ("%10u", i + 1);
        else if (*name && !opt.pretty && id != FS) ss_item (" %9s", name);
        for (int k = 0; k < r.n; k++) {
            int gauge = (r.gauge >> k)&1;
            double v = r.value[k];
            if (opt.extended || gauge) v = summarize (id, i*18 + k, phase, gauge, v);
            /* Sum hundredths as stored before converting to report units.
               Rounding each input first changes ties at the last digit. */
            if ((id == LOAD && k >= 2 && k <= 4) || id == MHZ ||
                (id >= PCPU && id <= PMEM && gauge))
                v /= 100.;
            number (id, k, r.fmt[k], v);
        }
        if (id == FS || id == TEMP) ss_item (" %s\n", name);
        else {
            if (opt.pretty && *name && !processor_table (id)) ss_item (" %s", name);
            putchar ('\n');
        }
    }
}

static int
multiple (int id)
{
    if (id == IRQ) return 1;
    if (opt.quiet && (id == DISK || id == NET || id == ERRNET || id == FS)) return 1;
    if (processor_table (id) && !opt.read) {
        int selected = 0;
        for (int i = 0; i <= cpus; i++) selected += opt.cpu[i];
        return selected > 1;
    }
    return 0;
}

static void
finish (Sample *first, Sample *last, int id, int multi)
{
    if (opt.extended && id != USB) {
        unsigned rows = id == IRQ ? (opt.sum ? 1 : types[IRQ].cols) : last->rows[source (id)];
        for (unsigned i = 0; i < rows; i++) {
            single_row = i;
            report (first, last, id, 1, 0);
            report (first, last, id, 2, 0);
            report (first, last, id, 3, 0);
        }
        single_row = -1;
    } else report (first, last, id, 3, multi || multiple (id));
    if (id == MOUNTS) id = FS;
    free (stats[id]);
    stats[id] = NULL;
    allocated[id] = 0;
}

static int
available (void)
{
    int n = 0;
    for (int i = 1; i < LIMIT; i++) {
        if (!present[source (i)]) opt.want[i] = 0;
        n += opt.want[i];
    }
    return n;
}

static int
live (void)
{
    Sample start = {0}, pair[2] = {0}, *last = &start;
    ss_start_clock ();
    sample (&start);
    if (opt.write) save (&start);
    for (int i = 1; i < LIMIT; i++) present[i] = start.rows[i] != 0;
    int n = available ();
    if (!n) {
        fputs ("Requested activities not available\n", stderr);
        return 3;
    }
    ss_head (cpus);
    long count = 0, page = ss_page ();
    do {
        Sample *cur = pair + (count%2);
        if (!ss.interval) {
            cur = &start;
            last = pair;
            last->stamp.epoch = start.stamp.epoch;
            last->stamp.hour = start.stamp.hour;
            last->stamp.min = start.stamp.min;
            last->stamp.sec = start.stamp.sec;
        } else {
            if (!ss_wait ()) break;
            sample (cur);
            if (opt.write) save (cur);
            if (!chosen (cur->stamp)) break;
        }
        for (int i = 0; order[i]; i++) {
            int id = order[i];
            if (opt.want[id]) report (last, cur, id, 0, n > 1 || multiple (id) || !(count%page));
        }
        if (!ss.interval) return 0;
        last = cur;
        count++;
    } while (!ss_stopped && (ss.count < 0 || count < ss.count));
    if (ss_stopped) fputs ("\n\n", stdout);
    if (count)
        for (int i = 0; order[i]; i++)
            if (opt.want[order[i]]) finish (&start, last, order[i], n > 1);
    return 0;
}

/* Replay one table at a time. Keep only the baseline and the two
   most recent selected records, even for a full day of samples. */
static long
play (int id, Stamp *restart)
{
    Sample start = {0}, pair[2] = {0}, *last = NULL;
    long count = 0, page = ss_page ();
    ss_count target = 0, prev = 0;
    long next = 0;
    if (fseek (stream, first_record, SEEK_SET)) invalid ();
    while (!ss_stopped) {
        Sample *cur = pair + count%2;
        int kind = read_sample (cur, source (id));
        if (!kind) break;
        if (kind == 2) {
            *restart = cur->stamp;
            next = ftell (stream);
            break;
        }
        if (!chosen (cur->stamp)) continue;
        if (kind == 4) {
            if (opt.comments) event_line (cur->stamp);
            continue;
        }
        ss_count up = cur->stamp.up;
        if (!last) {
            clear_sample (&start);
            start = *cur;
            memset (cur, 0, sizeof *cur);
            last = &start;
            prev = up;
            target = up + (ss.interval > 0 ? ss.interval*100 : 0);
            continue;
        }
        ss_count half = ss_minus (up, prev)/2;
        prev = up;
        if (ss.interval > 0) {
            if (target > up && target - up > half) continue;
            ss_count step = ss.interval*100;
            target += ((ss_minus (up, target) + half)/step + 1)*step;
        }
        report (last, cur, id, 0, multiple (id) || !(count%page));
        last = cur;
        if (++count == ss.count) {
            finish (&start, last, id, count == 1);
            count = 0;
            while (!ss_stopped && (kind = read_sample (cur, source (id)))) {
                if (kind == 2) {
                    *restart = cur->stamp;
                    next = ftell (stream);
                    break;
                }
                if (kind == 4 && opt.comments && chosen (cur->stamp))
                    event_line (cur->stamp);
            }
            break;
        }
    }
    if (count) finish (&start, last, id, 0);
    clear_sample (&start);
    clear_sample (pair);
    clear_sample (pair + 1);
    return next;
}

static int
sar_main (int argc, char **argv)
{
    int status = options (argc, argv);
    if (status >= 0) return status;
    cpus = ss_processors ();
    if (cpus > NCPU) return 1;
    if (opt.read || opt.write) {
        status = open_data ();
        if (status) return status;
    }
    if (!opt.read) return live ();
    if (!available ()) {
        fprintf (stderr, "Requested activities not available in file %s\n", opt.path);
        return 1;
    }
    ss_start_clock ();
    file_head ();
    do {
        Stamp restart = {0};
        long next = 0;
        for (int i = 0; order[i] && !ss_stopped; i++)
            if (opt.want[order[i]]) next = play (order[i], &restart);
        if (next <= first_record) break;
        if (chosen (restart))
            event_line (restart);
        if (restarted > 0 && restarted <= NCPU + 1) cpus = restarted > 1 ? restarted - 1 : 1;
        first_record = next;
    } while (!ss_stopped);
    return 0;
}

static void
sar_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    int rc = sar_main (argc, argv);
    fflush (stdout);
    _exit (rc);
}

int
sar_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sar_program);
}

struct builtin sar_struct = {
    "sar", sar_builtin, BUILTIN_ENABLED, sar_doc,
    "sar [OPTIONS] [-f [FILE] | -o [FILE]] [INTERVAL [COUNT]]", 0
};
