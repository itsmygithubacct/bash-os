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
    L(FAN, 138, 1, 40, 2, 0, 0), L(VOLT, 138, 1, 48, 3, 0, 0), L(FREQ, 139, 1, 16, 1, 1, 0),
    L(BAT, 138, 1, 3, 0, 0, 0), L(FC, 138, 1, 48, 0, 4, 0),
    L(USB, 138, 1, 88, 0, 0, 4), L(FS, 139, 1, 296, 5, 0, 0), L(SOFT, 138, 1, 24, 0, 0, 6),
    L(PCPU, 138, 0, 32, 1, 3, 0), L(PIO, 138, 0, 64, 2, 6, 0), L(PMEM, 138, 0, 64, 2, 6, 0)
};
#undef L
static const int order[] = {
    CPU, TASK, IRQ, SWAP, PAGE, IO, MEM, SWSPACE, HUGE, TABLE, LOAD, TTY, DISK, NET, ERRNET,
    NFS, NFSD, SOCK, IP, EIP, ICMP, EICMP, TCP, ETCP, UDP, SOCK6, IP6, EIP6, ICMP6, EICMP6,
    UDP6, FC, SOFT, MHZ, FAN, TEMP, VOLT, FREQ, BAT, USB, FS, MOUNTS, PCPU, PIO, PMEM, 0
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

static int
irq_selected (const char *name)
{
    if (matches (opt.irq, name)) return 1;
    if (!digits (name)) return 0;
    long value = strtol (name, NULL, 10);
    for (const char *s = opt.irq; *s; ) {
        const char *end = s + strcspn (s, ",");
        char *dash, *tail;
        long lo = strtol (s, &dash, 10);
        if (dash > s && dash < end && *dash == '-' && lo <= value) {
            if (dash + 1 == end) return 1;
            long hi = strtol (dash + 1, &tail, 10);
            if (tail == end && hi >= value) return 1;
        }
        s = end + !!*end;
    }
    return 0;
}

static void
record_time (time_t now, struct tm *tm)
{
    const char *clock = getenv ("S_TIME_DEF_TIME");
    if (clock && !strcmp (clock, "UTC")) gmtime_r (&now, tm);
    else localtime_r (&now, tm);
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
            types[a.id].size != a.size || (a.id != IRQ && a.id != FREQ && a.cols != 1)) {
            if (opt.write) invalid ();
            continue;
        }
        if (present[a.id] || a.variable != types[a.id].variable ||
            a.wide != types[a.id].wide || a.longs != types[a.id].longs ||
            a.ints != types[a.id].ints || (!a.variable && a.rows != 1)) invalid ();
        present[a.id] = 1;
        types[a.id].cols = a.cols;
        types[a.id].rows = a.rows;
    }
    first_record = ftell (stream);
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

static char comment[65];
static uint32_t restarted;
/* A structured export can close the current document after a short
   trailing record, once the initial sample has been read successfully. */
static int finish_partial, json_open;
static int
read_sample (Sample *s, int wanted)
{
    clear_sample (s);
    size_t n = fread (&s->stamp, 1, 24, stream);
    if (!n && feof (stream)) return 0;
    if (n != 24) goto truncated;
    if (s->stamp.extra || s->stamp.hour > 23 || s->stamp.min > 59 ||
        s->stamp.sec > 60 || s->stamp.epoch > 253402300799ULL) invalid ();
    if (s->stamp.kind == 2) {
        if (fread (&restarted, 1, 4, stream) != 4) goto truncated;
        return 2;
    }
    if (s->stamp.kind == 4) {
        if (fread (comment, 1, 64, stream) != 64) goto truncated;
        return 4;
    }
    if (s->stamp.kind != 1 && s->stamp.kind != 3) invalid ();
    byte discard[8192];
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        uint32_t count = a.rows;
        if (a.variable && fread (&count, 1, 4, stream) != 4) goto truncated;
        uint64_t size = (uint64_t)count*a.cols*a.size;
        if (size > 16777216 || count > 1048576) invalid ();
        int selected = wanted ? wanted : (int)a.id;
        if (a.id < LIMIT && a.id == (unsigned)selected && present[selected] &&
            a.size == types[selected].size && a.magic == types[selected].magic &&
            a.cols == types[selected].cols) {
            if ((selected == CPU || selected == IRQ || selected == SOFT || selected == MHZ) && count > NCPU + 1)
                invalid ();
            if (count > 65536 || (!a.variable && count != 1)) invalid ();
            if (fread (block (s, selected, count), 1, size, stream) != size) goto truncated;
        } else if (size >= 4096 && file_length) {
            long offset = ftell (stream);
            if (offset < 0 || file_length - offset < (long)size) goto truncated;
            if (fseek (stream, (long)size, SEEK_CUR)) invalid ();
        } else while (size) {
            size_t part = size > sizeof discard ? sizeof discard : size;
            if (fread (discard, 1, part, stream) != part) goto truncated;
            size -= part;
        }
    }
    return 1;
truncated:
    fputs ("End of system activity file unexpected\n", stderr);
    if (finish_partial) return 0;
    if (json_open) putchar ('\n');
    fflush (stdout);
    _exit (2);
}

static const char *const battery_status[] = {"Unknown", "Charging", "Discharging", "NotCharging", "Full"};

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
    [FAN] = "rpm drpm", [VOLT] = "inV %in", [FREQ] = "wghMHz",
    [BAT] = "%cap cap/min", [FC] = "fch_rxf/s fch_txf/s fch_rxw/s fch_txw/s",
    [TEMP] = "degC %temp",
    [FS] = "MBfsfree MBfsused %fsused %ufsused Ifree Iused %Iused",
    [PCPU] = "%scpu-10 %scpu-60 %scpu-300 %scpu",
    [PIO] = "%sio-10 %sio-60 %sio-300 %sio %fio-10 %fio-60 %fio-300 %fio",
    [PMEM] = "%smem-10 %smem-60 %smem-300 %smem %fmem-10 %fmem-60 %fmem-300 %fmem",
};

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
    return id == CPU || id == MHZ || id == FREQ || id == SOFT;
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
    case FREQ: {
        double weighted = 0, ticks = 0;
        for (unsigned i = 0; i < t.cols; i++) {
            ss_count freq = wide (b, 2*i+1);
            if (!freq) break;
            double d = ss_minus (wide (b, 2*i), a == zeros ? 0 : wide (a, 2*i));
            ticks += d;
            weighted += d*freq;
        }
        format = "n";
        v[0] = ratio (weighted, ticks*1000);
        break;
    }
    case BAT:
        format = "in";
        v[0] = b[1]; v[1] = (b[1]-a[1])*60*rate;
        r->gauge = 1;
        break;
    case FAN: {
        double vals[2];
        memcpy (vals, b, 16);
        v[0] = vals[0]; v[1] = vals[0]-vals[1];
        r->gauge = 3;
        break;
    }
    case VOLT: case TEMP: {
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

/* For devices which came or went, find the matching previous counters. */
static const byte *
previous (Sample *a, int id, unsigned i, const byte *b)
{
    const byte *p = row (a, id, i);
    int offset = id == FC ? 32 : id == NET ? 60 : id == ERRNET ? 72 : id == DISK ? 64 : - 1;
    if (offset < 0) return p;
    int len = id == DISK ? 8 : 16;
    if (!memcmp (b + offset, p + offset, len)) return p;
    for (unsigned k = 0; k < a->rows[id]; k++)
        if (!memcmp (row (a, id, k) + offset, b + offset, len)) return row (a, id, k);
    return zeros;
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
activity (int flag, char *n, int *index)
{
    int all = n && !strcmp (n, "ALL");
    switch (flag) {
    case 'A': opt.all = opt.fullmem = opt.fullcpu = 1;
        {
            int mount = opt.want[MOUNTS];
            memset (opt.want, 1, sizeof opt.want);
            opt.want[MOUNTS] = mount;
        }
        break;
    case 'u': opt.want[CPU] = 1; opt.fullcpu = all; if (all) (*index)++; break;
    case 'r': opt.want[MEM] = 1; if (all) opt.fullmem = 1, (*index)++; break;
    case 'F':
        if (n && !strcmp (n, "MOUNT")) opt.want[MOUNTS] = 1, (*index)++;
        else opt.want[FS] = 1;
        break;
    case 'I': opt.want[IRQ] = 1;
        if (all || (n && !strcmp (n, "SUM"))) opt.sum |= !all, (*index)++;
        break;
    case 'q':
        if (n && *n != '-' && !digits (n)) {
            (*index)++; if (!keywords ('q', n)) return 0;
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
    default: return 0;
    }
    return 1;
}

static const char *
event_colour (int reboot)
{
    static char colour[80];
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
    return colour;
}
