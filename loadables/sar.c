/* SPDX-License-Identifier: MIT */
#include "sa-file.h"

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
            switch (*p) {
            case 'V': if (w[2]) return usage (); puts ("sysstat version 12.7.5"); return 0;
            case 'C': opt.comments = 1; break;
            case 'D': opt.iso = 1; break;
            case 'h': ss.human = opt.pretty = 1; break;
            case 'p': opt.pretty = 1; break;
            case 't': opt.original = 1; break;
            case 'x': opt.extended = 1; break;
            case 'z': opt.quiet = 1; break;
            default:
                if (!activity (*p, n, &i)) return usage ();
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

static byte *
append_record (Sample *s, int id)
{
    unsigned i = s->rows[id]++;
    size_t size = types[id].size;
    s->data[id] = xrealloc (s->data[id], (i + 1)*size);
    return memset (s->data[id] + i*size, 0, size);
}

static void
class_stats (Sample *s, int id)
{
    const char *dir = id == FC ? "/sys/class/fc_host" : "/sys/class/power_supply";
    DIR *d = opendir (dir);
    if (!d) return;
    for (struct dirent *e; s->rows[id] < 4096 && (e = readdir (d)); ) {
        char path[384];
        if (id == FC) {
            if (strncmp (e->d_name, "host", 4)) continue;
            static const char *keys[] = {"rx_frames", "tx_frames", "rx_words", "tx_words"};
            byte *p = append_record (s, FC);
            snprintf ((char *)p + 32, 16, "%.15s", e->d_name);
            for (int i = 0; i < 4; i++) {
                snprintf (path, sizeof path, "%s/%s/statistics/%s", dir, e->d_name, keys[i]);
                FILE *f = fopen (path, "r");
                if (!f) continue;
                ss_count val;
                if (fscanf (f, "%llx", &val) == 1) memcpy (p + 8*i, &val, 8);
                fclose (f);
            }
        } else {
            if (strncmp (e->d_name, "BAT", 3) || !digits (e->d_name + 3)) continue;
            snprintf (path, sizeof path, "%s/%s/status", dir, e->d_name);
            FILE *f = fopen (path, "r");
            if (!f) continue;
            char status[32] = "";
            if (fgets (status, sizeof status, f)) status[strcspn (status, "\n")] = 0;
            fclose (f);
            byte *p = append_record (s, BAT);
            p[0] = atoi (e->d_name + 3);
            snprintf (path, sizeof path, "%s/%s/capacity", dir, e->d_name);
            p[1] = read_value (path, 0);
            for (int i = 1; i < 5; i++)
                if (!strcmp (status, i == 3 ? "Not charging" : battery_status[i])) p[2] = i;
        }
    }
    closedir (d);
}

/* Keep the state count fixed between samples, including when appending
   to a daily archive. Each state consists of elapsed ticks and kHz. */
static void
frequencies (Sample *s)
{
    static unsigned states;
    if (present[FREQ]) states = types[FREQ].cols;
    if (!states) {
        FILE *f = fopen ("/sys/devices/system/cpu/cpu0/cpufreq/stats/time_in_state", "r");
        if (!f) return;
        char line[128];
        while (states < 4096 && fgets (line, sizeof line, f)) states++;
        fclose (f);
        if (!states) return;
        types[FREQ].cols = states;
    }
    ss_count *all = block (s, FREQ, cpus + 1);
    for (int i = 0; i < cpus; i++) {
        char path[128];
        snprintf (path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/stats/time_in_state", i);
        FILE *f = fopen (path, "r");
        if (!f) continue;
        ss_count *p = all + (i + 1)*states*2;
        for (unsigned j = 0; j < states*2; j += 2) {
            if (fscanf (f, "%llu %llu", &p[j+1], &p[j]) != 2) break;
            all[j] += p[j];
            all[j+1] = p[j+1];
        }
        fclose (f);
    }
}
static double
sensor_value (const char *dir, const char *type, int sensor, const char *field)
{
    char path[384];
    snprintf (path, sizeof path, "/sys/class/hwmon/%s/%s%d_%s", dir, type, sensor, field);
    FILE *f = fopen (path, "r");
    double value = 0;
    if (f) {
        if (fscanf (f, "%lf", &value) != 1) value = 0;
        fclose (f);
    }
    return !strcmp (type, "fan") ? value : value/1000;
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
        char device[24] = "";
        snprintf (device, sizeof device, "%.13s-virtual-0", name);
        for (struct dirent *entry; (entry = readdir (sensors)); ) {
            int sensor, len = 0;
            char type[8];
            if (sscanf (entry->d_name, "%7[a-z]%d_input%n", type, &sensor, &len) != 2 ||
                !len || entry->d_name[len]) continue;
            int id = !strcmp (type, "fan") ? FAN : !strcmp (type, "temp") ? TEMP :
                     !strcmp (type, "in") ? VOLT : 0;
            if (!id || s->rows[id] >= 4096) continue;
            double v[] = {sensor_value (e->d_name, type, sensor, "input"),
                          sensor_value (e->d_name, type, sensor, "min"),
                          sensor_value (e->d_name, type, sensor, "max")};
            byte *p = append_record (s, id);
            int offset = id == FAN ? 16 : 24;
            memcpy (p, v, offset);
            memcpy (p + offset, device, 24);
        }
        closedir (sensors);
    }
    closedir (d);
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
    if (opt.write || opt.want[TEMP] || opt.want[FAN] || opt.want[VOLT]) thermal_stats (s);
    if (opt.write || opt.want[FC]) class_stats (s, FC);
    if (opt.write || opt.want[BAT]) class_stats (s, BAT);
    if (opt.write || opt.want[FREQ]) frequencies (s);
    if (opt.write || opt.want[USB]) usb_stats (s);
    if (opt.write || opt.want[TASK] || opt.want[LOAD] || opt.want[TABLE] ||
        opt.want[SWAP] || opt.want[PAGE] || opt.want[PCPU] || opt.want[PIO] || opt.want[PMEM])
        kernel_stats (s);
    if (opt.write || opt.want[SOFT] || memchr (opt.want + NFS, 1, UDP6 - NFS + 1))
        network (s);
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
    char text[128];
    if (reboot) {
        putchar ('\n');
        snprintf (text, sizeof text, "  LINUX RESTART\t(%u CPU)\n", restarted > 1 ? restarted - 1 : 1);
    } else snprintf (text, sizeof text, "  COM %.64s\n", comment);
    printf ("%-11s", clock_text (stamp));
    ss_paint (event_colour (reboot), text, "");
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
        if (id == TTY || id == TEMP || id == FAN || id == VOLT || id == BAT)
            printf ("%10s", id == TTY ? "TTY" : id == FAN ? "FAN" : id == VOLT ? "IN" : id == BAT ? "BAT" : "TEMP");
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
        if (id == TEMP || id == FAN || id == VOLT) printf (" DEVICE");
        if (id == FC) printf (" FCHOST");
        if (id == BAT) printf ("%10s", "status");
    }
    putchar ('\n');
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
        if (!irq_selected (name)) continue;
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
        } else if (id == TEMP || id == VOLT || id == FAN)
            snprintf (name, sizeof name, "%.24s", now + (id == FAN ? 16 : 24));
        else if (id == FC) snprintf (name, sizeof name, "%.16s", now + 32);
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
        else if (id == TEMP || id == FAN || id == VOLT) ss_item ("%10u", i + (id != VOLT));
        else if (id == BAT) ss_item ("%10u", now[0]);
        else if (*name && !opt.pretty && id != FS && id != FC) ss_item (" %9s", name);
        for (int k = 0; k < r.n; k++) {
            int gauge = (r.gauge >> k)&1;
            double v = r.value[k];
            if (opt.extended || gauge) v = summarize (id, i*18 + k, phase, gauge, v);
            /* Sum hundredths as stored before converting to report units.
               Rounding each input first changes ties at the last digit. */
            if ((id == LOAD && k >= 2 && k <= 4) || id == MHZ ||
                (id >= PCPU && id <= PMEM && gauge))
                v /= 100.;
            if (id == BAT && k == 1) printf (" %+9.*f", ss.decimals, v);
            else number (id, k, id == BAT && phase == 3 ? 'n' : r.fmt[k], v);
        }
        if (id == BAT && !phase) {
            static const char *const symbols[] = {"?", "↗", "↘", "→", "↑"};
            printf ("         %s", symbols[now[2] < 5 ? now[2] : 0]);
        }
        if (id == FS || id == TEMP || id == FAN || id == VOLT || id == FC) ss_item (" %s\n", name);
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
        if (first_record < 0 && opt.read) {
            perror ("lseek");
            file_head ();
            return 2;
        }
    }
    if (!opt.read) return ss_finish (live ());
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
    return ss_finish (0);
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
