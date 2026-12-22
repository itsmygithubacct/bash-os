/* SPDX-License-Identifier: MIT */
/* lscpu: show the processors of this machine, or of the machine whose /proc and
   /sys are under another folder. Written for bash-os from the manual page and
   the observed behaviour of the lscpu of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/personality.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <ctype.h>
#include <dirent.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#if defined (__x86_64__) || defined (__i386__)
# include <cpuid.h>
#endif
#include "loadables.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "human-size.h"
#include "run-apart.h"
#include "shim-prog-name.h"

/* Makers and parts of ARM processors: implementer, part, name. */
static const struct { short maker; const char *name; } lc_makers[] = {
    { 0x41, "ARM" }, { 0x42, "Broadcom" }, { 0x43, "Cavium" }, { 0x44, "DEC" },
    { 0x46, "FUJITSU" }, { 0x48, "HiSilicon" }, { 0x49, "Infineon" },
    { 0x4d, "Motorola/Freescale" }, { 0x4e, "NVIDIA" }, { 0x50, "APM" }, { 0x51, "Qualcomm" },
    { 0x53, "Samsung" }, { 0x56, "Marvell" }, { 0x61, "Apple" }, { 0x66, "Faraday" },
    { 0x69, "Intel" }, { 0x6d, "Microsoft" }, { 0x70, "Phytium" }, { 0xc0, "Ampere" },
};

static const struct { short maker, part; const char *name; } lc_parts[] = {
    { 0x41, 0x810, "ARM810" }, { 0x41, 0x920, "ARM920" }, { 0x41, 0x922, "ARM922" },
    { 0x41, 0x926, "ARM926" }, { 0x41, 0x940, "ARM940" }, { 0x41, 0x946, "ARM946" },
    { 0x41, 0x966, "ARM966" }, { 0x41, 0xa20, "ARM1020" }, { 0x41, 0xa22, "ARM1022" },
    { 0x41, 0xa26, "ARM1026" }, { 0x41, 0xb02, "ARM11 MPCore" }, { 0x41, 0xb36, "ARM1136j-s" },
    { 0x41, 0xb56, "ARM1156t2-s" }, { 0x41, 0xb76, "ARM1176jz-s" },
    { 0x41, 0xc05, "Cortex-A5" }, { 0x41, 0xc07, "Cortex-A7" }, { 0x41, 0xc08, "Cortex-A8" },
    { 0x41, 0xc09, "Cortex-A9" }, { 0x41, 0xc0d, "Cortex-A17" }, { 0x41, 0xc0e, "Cortex-A17" },
    { 0x41, 0xc0f, "Cortex-A15" }, { 0x41, 0xc14, "Cortex-R4" }, { 0x41, 0xc15, "Cortex-R5" },
    { 0x41, 0xc17, "Cortex-R7" }, { 0x41, 0xc18, "Cortex-R8" }, { 0x41, 0xc20, "Cortex-M0" },
    { 0x41, 0xc21, "Cortex-M1" }, { 0x41, 0xc23, "Cortex-M3" }, { 0x41, 0xc24, "Cortex-M4" },
    { 0x41, 0xc27, "Cortex-M7" }, { 0x41, 0xc60, "Cortex-M0+" }, { 0x41, 0xd01, "Cortex-A32" },
    { 0x41, 0xd02, "Cortex-A34" }, { 0x41, 0xd03, "Cortex-A53" }, { 0x41, 0xd04, "Cortex-A35" },
    { 0x41, 0xd05, "Cortex-A55" }, { 0x41, 0xd06, "Cortex-A65" }, { 0x41, 0xd07, "Cortex-A57" },
    { 0x41, 0xd08, "Cortex-A72" }, { 0x41, 0xd09, "Cortex-A73" }, { 0x41, 0xd0a, "Cortex-A75" },
    { 0x41, 0xd0b, "Cortex-A76" }, { 0x41, 0xd0c, "Neoverse-N1" },
    { 0x41, 0xd0d, "Cortex-A77" }, { 0x41, 0xd0e, "Cortex-A76AE" },
    { 0x41, 0xd13, "Cortex-R52" }, { 0x41, 0xd14, "Cortex-R82AE" },
    { 0x41, 0xd15, "Cortex-R82" }, { 0x41, 0xd16, "Cortex-R52+" },
    { 0x41, 0xd20, "Cortex-M23" }, { 0x41, 0xd21, "Cortex-M33" }, { 0x41, 0xd22, "Cortex-M55" },
    { 0x41, 0xd23, "Cortex-M85" }, { 0x41, 0xd24, "Cortex-M52" },
    { 0x41, 0xd40, "Neoverse-V1" }, { 0x41, 0xd41, "Cortex-A78" },
    { 0x41, 0xd42, "Cortex-A78AE" }, { 0x41, 0xd43, "Cortex-A65AE" },
    { 0x41, 0xd44, "Cortex-X1" }, { 0x41, 0xd46, "Cortex-A510" },
    { 0x41, 0xd47, "Cortex-A710" }, { 0x41, 0xd48, "Cortex-X2" },
    { 0x41, 0xd49, "Neoverse-N2" }, { 0x41, 0xd4a, "Neoverse-E1" },
    { 0x41, 0xd4b, "Cortex-A78C" }, { 0x41, 0xd4c, "Cortex-X1C" },
    { 0x41, 0xd4d, "Cortex-A715" }, { 0x41, 0xd4e, "Cortex-X3" },
    { 0x41, 0xd4f, "Neoverse-V2" }, { 0x41, 0xd80, "Cortex-A520" },
    { 0x41, 0xd81, "Cortex-A720" }, { 0x41, 0xd82, "Cortex-X4" },
    { 0x41, 0xd83, "Neoverse-V3AE" }, { 0x41, 0xd84, "Neoverse-V3" },
    { 0x41, 0xd85, "Cortex-X925" }, { 0x41, 0xd87, "Cortex-A725" },
    { 0x41, 0xd88, "Cortex-A520AE" }, { 0x41, 0xd89, "Cortex-A720AE" },
    { 0x41, 0xd8a, "C1-Nano" }, { 0x41, 0xd8b, "C1-Pro" }, { 0x41, 0xd8c, "C1-Ultra" },
    { 0x41, 0xd8e, "Neoverse-N3" }, { 0x41, 0xd8f, "Cortex-A320" },
    { 0x41, 0xd90, "C1-Premium" }, { 0x42, 0x00f, "Brahma-B15" }, { 0x42, 0x100, "Brahma-B53" },
    { 0x42, 0x516, "ThunderX2" }, { 0x43, 0x0a0, "ThunderX" }, { 0x43, 0x0a1, "ThunderX-88XX" },
    { 0x43, 0x0a2, "ThunderX-81XX" }, { 0x43, 0x0a3, "ThunderX-83XX" },
    { 0x43, 0x0af, "ThunderX2-99xx" }, { 0x43, 0x0b0, "OcteonTX2" },
    { 0x43, 0x0b1, "OcteonTX2-98XX" }, { 0x43, 0x0b2, "OcteonTX2-96XX" },
    { 0x43, 0x0b3, "OcteonTX2-95XX" }, { 0x43, 0x0b4, "OcteonTX2-95XXN" },
    { 0x43, 0x0b5, "OcteonTX2-95XXMM" }, { 0x43, 0x0b6, "OcteonTX2-95XXO" },
    { 0x43, 0x0b8, "ThunderX3-T110" }, { 0x44, 0xa10, "SA110" }, { 0x44, 0xa11, "SA1100" },
    { 0x46, 0x001, "A64FX" }, { 0x46, 0x003, "MONAKA" }, { 0x48, 0xd01, "TaiShan-v110" },
    { 0x48, 0xd02, "TaiShan-v120" }, { 0x48, 0xd40, "Cortex-A76" },
    { 0x48, 0xd41, "Cortex-A77" }, { 0x4e, 0x003, "Denver 2" }, { 0x4e, 0x004, "Carmel" },
    { 0x4e, 0x010, "Olympus" }, { 0x51, 0x001, "Oryon" }, { 0x51, 0x00f, "Scorpion" },
    { 0x51, 0x02d, "Scorpion" }, { 0x51, 0x04d, "Krait" }, { 0x51, 0x06f, "Krait" },
    { 0x51, 0x201, "Kryo" }, { 0x51, 0x205, "Kryo" }, { 0x51, 0x211, "Kryo" },
    { 0x51, 0x800, "Falkor-V1/Kryo" }, { 0x51, 0x801, "Kryo-V2" },
    { 0x51, 0x802, "Kryo-3XX-Gold" }, { 0x51, 0x803, "Kryo-3XX-Silver" },
    { 0x51, 0x804, "Kryo-4XX-Gold" }, { 0x51, 0x805, "Kryo-4XX-Silver" },
    { 0x51, 0xc00, "Falkor" }, { 0x51, 0xc01, "Saphira" }, { 0x53, 0x001, "exynos-m1" },
    { 0x53, 0x002, "exynos-m3" }, { 0x53, 0x003, "exynos-m4" }, { 0x53, 0x004, "exynos-m5" },
    { 0x56, 0x131, "Feroceon-88FR131" }, { 0x56, 0x581, "PJ4/PJ4b" },
    { 0x56, 0x584, "PJ4B-MP" }, { 0x61, 0x001, "Cyclone" }, { 0x61, 0x002, "Typhoon" },
    { 0x61, 0x003, "Typhoon/Capri" }, { 0x61, 0x004, "Twister" },
    { 0x61, 0x005, "Twister/Elba/Malta" }, { 0x61, 0x006, "Hurricane" },
    { 0x61, 0x007, "Hurricane/Myst" }, { 0x61, 0x008, "Monsoon" }, { 0x61, 0x009, "Mistral" },
    { 0x61, 0x00b, "Vortex" }, { 0x61, 0x00c, "Tempest" }, { 0x61, 0x00f, "Tempest-M9" },
    { 0x61, 0x010, "Vortex/Aruba" }, { 0x61, 0x011, "Tempest/Aruba" },
    { 0x61, 0x012, "Lightning" }, { 0x61, 0x013, "Thunder" }, { 0x61, 0x020, "Icestorm-A14" },
    { 0x61, 0x021, "Firestorm-A14" }, { 0x61, 0x022, "Icestorm-M1" },
    { 0x61, 0x023, "Firestorm-M1" }, { 0x61, 0x024, "Icestorm-M1-Pro" },
    { 0x61, 0x025, "Firestorm-M1-Pro" }, { 0x61, 0x026, "Thunder-M10" },
    { 0x61, 0x028, "Icestorm-M1-Max" }, { 0x61, 0x029, "Firestorm-M1-Max" },
    { 0x61, 0x030, "Blizzard-A15" }, { 0x61, 0x031, "Avalanche-A15" },
    { 0x61, 0x032, "Blizzard-M2" }, { 0x61, 0x033, "Avalanche-M2" },
    { 0x61, 0x034, "Blizzard-M2-Pro" }, { 0x61, 0x035, "Avalanche-M2-Pro" },
    { 0x61, 0x036, "Sawtooth-A16" }, { 0x61, 0x037, "Everest-A16" },
    { 0x61, 0x038, "Blizzard-M2-Max" }, { 0x61, 0x039, "Avalanche-M2-Max" },
    { 0x66, 0x526, "FA526" }, { 0x66, 0x626, "FA626" }, { 0x69, 0x200, "i80200" },
    { 0x69, 0x210, "PXA250A" }, { 0x69, 0x212, "PXA210A" }, { 0x69, 0x242, "i80321-400" },
    { 0x69, 0x243, "i80321-600" }, { 0x69, 0x290, "PXA250B/PXA26x" },
    { 0x69, 0x292, "PXA210B" }, { 0x69, 0x2c2, "i80321-400-B0" },
    { 0x69, 0x2c3, "i80321-600-B0" }, { 0x69, 0x2d0, "PXA250C/PXA255/PXA26x" },
    { 0x69, 0x2d2, "PXA210C" }, { 0x69, 0x411, "PXA27x" }, { 0x69, 0x41c, "IPX425-533" },
    { 0x69, 0x41d, "IPX425-400" }, { 0x69, 0x41f, "IPX425-266" }, { 0x69, 0x682, "PXA32x" },
    { 0x69, 0x683, "PXA930/PXA935" }, { 0x69, 0x688, "PXA30x" }, { 0x69, 0x689, "PXA31x" },
    { 0x69, 0xb11, "SA1110" }, { 0x69, 0xc12, "IPX1200" }, { 0x6d, 0xd49, "Azure-Cobalt-100" },
    { 0x70, 0x303, "FTC310" }, { 0x70, 0x660, "FTC660" }, { 0x70, 0x661, "FTC661" },
    { 0x70, 0x662, "FTC662" }, { 0x70, 0x663, "FTC663" }, { 0x70, 0x664, "FTC664" },
    { 0x70, 0x862, "FTC862" }, { 0xc0, 0xac3, "Ampere-1" }, { 0xc0, 0xac4, "Ampere-1a" },
};

#define LC_MOST_CPUS 65536              /* more than any kernel has */
#define LC_CPU "/sys/devices/system/cpu/"

typedef uint64_t *lc_set;               /* lc.words words */

/* A kind of processor, as /proc/cpuinfo describes it. */
typedef struct {
    char *vendor, *family, *model, *revision, *name, *stepping, *flags, *bogomips;
    char *address_sizes, *isa, *mhz_static, *mhz_dynamic, *most_thread;
    char *vendor_shown, *stepping_shown;
    /* the topology; the sets are in the order in which the CPUs come */
    lc_set *cores, *sockets, *books, *drawers;
    size_t ncores, nsockets, nbooks, ndrawers;
    int told;                           /* the counts are from /proc/sysinfo */
    size_t order, threads, per_socket, per_book, per_drawer, total_drawers;
} lc_type;

typedef struct {
    lc_type *type;
    float mhz, most_mhz, least_mhz;     /* 0: not known */
    char *bogomips;
    int core_id, socket_id, book_id, drawer_id;     /* -1: not known */
    int address, configured, polar;     /* -1 */
} lc_cpu;

typedef struct {
    char *name, *type, *allocation, *write;
    int id, level;
    long long size;
    unsigned ways, partitions, sets, line;
    int instances;                      /* 0: from /proc/cpuinfo */
    lc_set shared;
} lc_cache;

typedef struct {
    char *name, *data;
    int level;
} lc_row;

/* One column of a table. */
typedef struct {
    const char *name, *parse_name, *help;
    char kind;                          /* l: text to the left, r: text to the right,
                                           n: number, b: yes or no, B: that to the right,
                                           p: number, which can be - */
} lc_column;

enum { COL_BOGOMIPS, COL_CPUS, COL_CORE, COL_SOCKET, COL_CLUSTER, COL_NODE, COL_BOOK, COL_DRAWER,
       COL_CACHE, COL_POLAR, COL_ADDRESS, COL_CONFIGURED, COL_ONLINE, COL_MHZ, COL_SCALE,
       COL_MOST, COL_LEAST, COL_MODEL, LC_NCPU };
static const lc_column lc_cpu_columns[] = {
    { "BOGOMIPS", "BOGOMIPS", "a rough measure of speed", 'n' },
    { "CPU", "CPU", "number of the CPU", 'n' },
    { "CORE", "Core", "number of the core", 'n' },
    { "SOCKET", "Socket", "number of the socket", 'n' },
    { "CLUSTER", "Cluster", "number of the cluster", 'r' },
    { "NODE", "Node", "number of the NUMA node", 'n' },
    { "BOOK", "Book", "number of the book", 'n' },
    { "DRAWER", "DRAWER", "number of the drawer", 'r' },
    { "CACHE", "CACHE", "which caches the CPU uses", 'l' },
    { "POLARIZATION", "Polarization", "how virtual hardware dispatches the CPU", 'l' },
    { "ADDRESS", "Address", "physical address of the CPU", 'l' },
    { "CONFIGURED", "Configured", "whether the hypervisor gives the CPU to this system", 'b' },
    { "ONLINE", "Online", "whether Linux uses the CPU now", 'B' },
    { "MHZ", "Mhz", "speed now", 'n' },
    { "SCALMHZ%", "SCALMHZ%", "speed now, in percent of the highest", 'r' },
    { "MAXMHZ", "Maxmhz", "highest speed", 'n' },
    { "MINMHZ", "Minmhz", "lowest speed", 'n' },
    { "MODELNAME", "Modelname", "name of the processor", 'l' },
};

enum { COL_ALL_SIZE, COL_LEVEL, COL_CNAME, COL_ONE_SIZE, COL_TYPE, COL_WAYS, COL_ALLOC, COL_WRITE,
       COL_PHY, COL_SETS, COL_LINE, LC_NCACHE };
static const lc_column lc_cache_columns[] = {
    { "ALL-SIZE", 0, "size of all caches of this name together", 'r' },
    { "LEVEL", 0, "level of the cache", 'n' },
    { "NAME", 0, "name of the cache", 'l' },
    { "ONE-SIZE", 0, "size of one cache", 'r' },
    { "TYPE", 0, "what the cache holds", 'l' },
    { "WAYS", 0, "ways of associativity", 'n' },
    { "ALLOC-POLICY", 0, "when lines are allocated", 'l' },
    { "WRITE-POLICY", 0, "when lines are written", 'l' },
    { "PHY-LINE", 0, "physical lines for one tag", 'n' },
    { "SETS", 0, "number of sets", 'n' },
    { "COHERENCY-SIZE", 0, "bytes that move between memory and cache at once", 'n' },
};

enum { LC_SUMMARY, LC_EXTENDED, LC_PARSE, LC_CACHES };

static struct {
    const char *prog, *root;
    int mode, json, raw, bytes, hex, physical, all_columns, tree;   /* tree: -1 auto */
    int online_only, offline_only, both;
    const char *list;                   /* of columns */

    int ncpus;                          /* highest number + 1 */
    size_t words;
    lc_set possible, present, online;
    lc_cpu *cpus;
    lc_type **types;
    size_t ntypes;
    lc_cache *caches;
    size_t ncaches;
    lc_cache *told;                     /* shared caches in /proc/cpuinfo */
    size_t ntold;
    int *nodes;
    lc_set *node_cpus;
    size_t nnodes;
    char **weak;                        /* name, text, name, text ... */
    size_t nweak;
    struct utsname system;
    char *machine;                      /* of /proc/sysinfo */
    int modes;                          /* 1: 32 bits, 2: 64 bits */
    int dispatching, boost;             /* -1 */
    int any_mhz, any_configured, any_polar, any_address;
    const char *virtualization, *hypervisor_vendor, *hypervisor_kind;
    char *hypervisor;

    lc_row *rows;
    size_t nrows;
} lc;

static void __attribute__ ((noreturn))
lc_die (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fprintf (stderr, "%s: ", lc.prog);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    _exit (1);
}

static char *
lc_format (const char *format, ...)
{
    va_list args;
    char *text = NULL;
    va_start (args, format);
    int n = vasprintf (&text, format, args);
    va_end (args);
    if (n < 0)
        lc_die ("cannot allocate memory");
    return text;
}

static void *
lc_zeroed (size_t n, size_t size)
{
    void *p = calloc (n ? n : 1, size);
    if (!p)
        lc_die ("cannot allocate memory");
    return p;
}

/* A list with N items has room for one more. */
#define LC_MORE(list, n) \
    ((n) & ((n) - 1) || ((n) && (n) < 8) ? (list) : (list = xrealloc (list, ((n) < 8 ? 8 : 2 * (n)) * sizeof *(list))))

/* ---- files ---- */

/* The text of a file below the root, NULL without one. */
static char *
lc_read_all (const char *path)
{
    char *file = lc_format ("%s%s", lc.root ? lc.root : "", path), *text = NULL;
    int fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK), wrong = errno;
    free (file);
    errno = wrong;
    if (fd < 0)
        return NULL;
    size_t n = 0, room = 0;
    for (;;) {
        if (n + 1 >= room)
            text = xrealloc (text, room = room ? 2 * room : 4096);
        ssize_t got = read (fd, text + n, room - n - 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || n > (64 << 20)) {
            wrong = got < 0 ? errno : 0;
            break;
        }
        n += got;
    }
    close (fd);
    if (wrong && !n) {
        free (text);
        errno = wrong;
        return NULL;
    }
    text[n] = '\0';
    return text;
}

/* The first line of a file, NULL without one. */
static char * __attribute__ ((format (printf, 1, 2)))
lc_line (const char *format, ...)
{
    va_list args;
    char path[512];
    va_start (args, format);
    vsnprintf (path, sizeof path, format, args);
    va_end (args);
    char *text = lc_read_all (path);
    if (text)
        text[strcspn (text, "\n")] = '\0';
    return text;
}

static int
lc_number (const char *text, long long *value)
{
    char *end;
    if (!text)
        return 0;
    errno = 0;
    *value = strtoll (text, &end, 10);
    return end != text && !errno;
}

/* The number in cpu CPU's file NAME, or -1. */
static int
lc_cpu_number (int cpu, const char *name)
{
    long long value;
    char *text = lc_line (LC_CPU "cpu%d/%s", cpu, name);
    int ok = lc_number (text, &value) && value >= INT_MIN && value <= INT_MAX;
    free (text);
    return ok ? (int) value : -1;
}

static int
lc_exists (const char *path)
{
    char *file = lc_format ("%s%s", lc.root ? lc.root : "", path);
    int there = !access (file, F_OK);
    free (file);
    return there;
}

/* ---- sets of CPUs ---- */

static lc_set
lc_new_set (void)
{
    return lc_zeroed (lc.words, sizeof (uint64_t));
}

static int
lc_has (const lc_set set, int cpu)
{
    return set && cpu >= 0 && cpu < lc.ncpus && (set[cpu / 64] >> (cpu % 64) & 1);
}

static void
lc_add (lc_set set, int cpu)
{
    set[cpu / 64] |= (uint64_t) 1 << (cpu % 64);
}

static size_t
lc_count (const lc_set set)
{
    size_t n = 0;
    for (size_t i = 0; set && i < lc.words; i++)
        n += __builtin_popcountll (set[i]);
    return n;
}

/* "0-3,8,10-20:2" */
static lc_set
lc_list_set (const char *text)
{
    lc_set set = lc_new_set ();
    while (*text) {
        char *end;
        long a = strtol (text, &end, 10), b, step = 1;
        if (end == text)
            break;
        b = a;
        if (*end == '-') {
            text = end + 1;
            b = strtol (text, &end, 10);
            if (end == text)
                break;
            if (*end == ':') {
                text = end + 1;
                step = strtol (text, &end, 10);
                if (end == text || step < 1)
                    break;
            }
        }
        for (long i = a < 0 ? 0 : a; i <= b && i < lc.ncpus; i += step)
            lc_add (set, (int) i);
        if (*end != ',')
            break;
        text = end + 1;
    }
    return set;
}

/* "ff,00000000" */
static lc_set
lc_mask_set (const char *text)
{
    lc_set set = lc_new_set ();
    int bit = 0;
    for (size_t i = strlen (text); i-- > 0; ) {
        unsigned char c = text[i];
        if (c == ',' || isspace (c))
            continue;
        if (!isxdigit (c))
            break;
        int digit = c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
        for (int k = 0; k < 4; k++, bit++)
            if (digit >> k & 1 && bit < lc.ncpus)
                lc_add (set, bit);
    }
    return set;
}

static char *
lc_show_set (const lc_set set)
{
    char *text = xmalloc ((size_t) lc.ncpus * 7 + 16), *p = text;
    *p = '\0';
    if (lc.hex) {
        int begun = 0;
        for (int i = (lc.ncpus + 3) / 4; i-- > 0; ) {
            int digit = set[i / 16] >> (i % 16 * 4) & 15;
            if (digit || begun || !i) {
                p += sprintf (p, "%x", digit);
                begun = 1;
            }
        }
        return text;
    }
    for (int i = 0; i < lc.ncpus; i++) {
        if (!lc_has (set, i))
            continue;
        int j = i;
        while (lc_has (set, j + 1))
            j++;
        p += sprintf (p, "%s%d", p == text ? "" : ",", i);
        if (j > i)
            p += sprintf (p, "%c%d", j == i + 1 ? ',' : '-', j);
        i = j;
    }
    return text;
}

/* Adds the set to the list when it is not there. Returns its place. */
static size_t
lc_add_set (lc_set **list, size_t *n, lc_set set)
{
    for (size_t i = 0; i < *n; i++)
        if (!memcmp ((*list)[i], set, lc.words * sizeof *set)) {
            free (set);
            return i;
        }
    LC_MORE (*list, *n);
    (*list)[*n] = set;
    return (*n)++;
}

static int
lc_place (lc_set *list, size_t n, int cpu)
{
    for (size_t i = 0; i < n; i++)
        if (lc_has (list[i], cpu))
            return (int) i;
    return -1;
}

/* ---- /proc/cpuinfo ---- */

/* Where the keys go; of one processor the last key with a value counts. */
static const struct { const char *key; size_t place; } lc_keys[] = {
#define F(field) offsetof (lc_type, field)
    { "ASEs implemented", F (flags) }, { "Address Sizes", F (address_sizes) },
    { "BogoMIPS", F (bogomips) }, { "CPU Family", F (family) }, { "CPU Revision", F (revision) },
    { "CPU implementer", F (vendor) }, { "CPU part", F (model) }, { "CPU revision", F (revision) },
    { "CPU variant", F (stepping) }, { "Features", F (flags) }, { "ISA", F (isa) },
    { "Model Name", F (name) }, { "address sizes", F (address_sizes) },
    { "bogomips per cpu", F (bogomips) }, { "cpu", F (name) }, { "cpu family", F (family) }, { "cpu model", F (model) },
    { "family", F (family) }, { "features", F (flags) }, { "flags", F (flags) },
    { "marchid", F (family) }, { "max thread id", F (most_thread) }, { "mimpid", F (model) },
    { "model", F (model) }, { "model name", F (name) }, { "mvendorid", F (vendor) },
    { "revision", F (revision) }, { "stepping", F (stepping) }, { "type", F (flags) },
    { "uarch", F (name) }, { "vendor", F (vendor) }, { "vendor_id", F (vendor) },
#undef F
};

static char **
lc_field (lc_type *type, size_t place)
{
    return (char **) (void *) ((char *) type + place);
}

/* "cacheN : level=3 type=Unified scope=Shared size=65536K line_size=256 associativity=16" */
static void
lc_told_cache (const char *text)
{
    const char *p;
    lc_cache cache = { .id = -1 };
    long long number;
    if (!(p = strstr (text, "scope=")) || !strncmp (p + 6, "Private", 7))
        return;
    if (!(p = strstr (text, "level=")) || !lc_number (p + 6, &number))
        return;
    cache.level = (int) number;
    if (!(p = strstr (text, "type=")))
        return;
    cache.type = !strncmp (p + 5, "Data", 4) ? "Data" : !strncmp (p + 5, "Instruction", 11) ? "Instruction"
                 : !strncmp (p + 5, "Unified", 7) ? "Unified" : NULL;
    if (!cache.type || !(p = strstr (text, "size=")) || !lc_number (p + 5, &number)
        || number < 0 || number > LLONG_MAX / 1024)
        return;
    cache.size = number * 1024;
    if ((p = strstr (text, "line_size=")) && lc_number (p + 10, &number))
        cache.line = (unsigned) number;
    if ((p = strstr (text, "associativity=")) && lc_number (p + 14, &number))
        cache.ways = (unsigned) number;
    if (cache.line && cache.ways)
        cache.sets = (unsigned) (cache.size / cache.line / cache.ways);
    cache.name = *cache.type == 'U' ? lc_format ("L%d", cache.level)
                 : lc_format ("L%d%c", cache.level, *cache.type == 'D' ? 'd' : 'i');
    LC_MORE (lc.told, lc.ntold);
    lc.told[lc.ntold++] = cache;
}

static int
lc_text_order (const char *a, const char *b)
{
    return a && b ? strcmp (a, b) : (a != NULL) - (b != NULL);
}

static int
lc_kind_order (const lc_type *a, const lc_type *b)
{
    int c = a->vendor && b->vendor ? strcmp (a->vendor, b->vendor) : (b->vendor != NULL) - (a->vendor != NULL);
    if (!c)
        c = lc_text_order (a->model, b->model);
    if (!c)
        c = lc_text_order (a->name, b->name);
    return c ? c : lc_text_order (a->stepping, b->stepping);
}

static int
lc_by_kind (const void *a, const void *b)
{
    const lc_type *x = *(lc_type *const *) a, *y = *(lc_type *const *) b;
    int c = lc_kind_order (x, y);
    return c ? c : (x->order > y->order) - (x->order < y->order);
}

static int
lc_agree (const char *a, const char *b)
{
    return !a || !b || !strcmp (a, b);
}

static void
lc_drop_type (size_t drop, size_t instead)
{
    for (int i = 0; i < lc.ncpus; i++)
        if (lc.cpus[i].type == lc.types[drop])
            lc.cpus[i].type = lc.types[instead];
}

static void
lc_read_cpuinfo (void)
{
    char *text = lc_read_all ("/proc/cpuinfo"), *next;
    if (!text)
        lc_die ("cannot open %s: %s", "/proc/cpuinfo", strerror (errno));
    lc_cpu *cpu = NULL;
    lc_type *type = NULL, none;
    memset (&none, 0, sizeof none);
    for (char *line = text; line; line = next) {
        if ((next = strchr (line, '\n')))
            *next++ = '\0';
        char *value = strchr (line, ':');
        if (!value)
            continue;
        char *end = value;
        *value++ = '\0';
        while (end > line && isspace ((unsigned char) end[-1]))
            *--end = '\0';
        while (isspace ((unsigned char) *line))
            line++;
        while (isspace ((unsigned char) *value))
            value++;
        end = value + strlen (value);
        while (end > value && isspace ((unsigned char) end[-1]))
            *--end = '\0';
        if (!*line || !*value)
            continue;
        if (!strcmp (line, "processor") || !strcmp (line, "cpu number")) {
            long long number;
            if (!lc_number (value, &number) || !(number >= 0 && number < lc.ncpus)
                || !lc_has (lc.possible, (int) number))
                continue;
            /* What came before the first processor is of that one too. */
            if (cpu)
                type = NULL;
            cpu = &lc.cpus[number];
            cpu->type = type;
            continue;
        }
        if (!strcmp (line, "cpu MHz") || !strcmp (line, "CPU MHz")) {
            if (cpu)
                cpu->mhz = strtof (value, NULL);
            continue;
        }
        /* These alone make no kind of processor. */
        char **of_type = !strcmp (line, "bogomips") ? &none.bogomips
                         : !strcmp (line, "cpu MHz dynamic") ? &none.mhz_dynamic
                         : !strcmp (line, "cpu MHz static") ? &none.mhz_static : NULL;
        if (of_type) {
            if (cpu && of_type == &none.bogomips)
                cpu->bogomips = value;
            if (type || of_type != &none.bogomips) {
                char **to = lc_field (type ? type : &none, (size_t) ((char *) of_type - (char *) &none));
                if (!*to)
                    *to = value;
            }
            continue;
        }
        if (!strncmp (line, "cache", 5) && isdigit ((unsigned char) line[5])) {
            lc_told_cache (value);
            continue;
        }
        for (size_t i = 0; i < sizeof lc_keys / sizeof *lc_keys; i++)
            if (!strcmp (line, lc_keys[i].key)) {
                if (!type) {
                    type = lc_zeroed (1, sizeof *type);
                    LC_MORE (lc.types, lc.ntypes);
                    lc.types[lc.ntypes++] = type;
                    if (cpu)
                        cpu->type = type;
                }
                *lc_field (type, lc_keys[i].place) = value;
                break;
            }
    }

    /* The same kind is there once for each processor. */
    size_t n = 0;
    for (size_t i = 0; i < lc.ntypes; i++)
        lc.types[i]->order = i;
    if (lc.ntypes)
        qsort (lc.types, lc.ntypes, sizeof *lc.types, lc_by_kind);
    for (size_t i = 0; i < lc.ntypes; i++) {
        lc_type *t = lc.types[i];
        if (n && !lc_kind_order (lc.types[n - 1], t))
            lc_drop_type (i, n - 1);
        else
            lc.types[n++] = t;
    }
    /* Of two kinds that do not contradict each other the first is the common
       part, which some systems write only once. */
    if (n == 2) {
        lc_type *a = lc.types[0], *b = lc.types[1];
        if (lc_agree (a->vendor, b->vendor) && lc_agree (a->model, b->model) && lc_agree (a->name, b->name)) {
            if (!b->bogomips)
                b->bogomips = a->bogomips;
            if (!b->mhz_dynamic)
                b->mhz_dynamic = a->mhz_dynamic;
            if (!b->mhz_static)
                b->mhz_static = a->mhz_static;
            for (size_t i = 0; i < sizeof lc_keys / sizeof *lc_keys; i++) {
                char **to = lc_field (b, lc_keys[i].place);
                if (!*to)
                    *to = *lc_field (a, lc_keys[i].place);
            }
            lc_drop_type (0, 1);
            lc.types[0] = b;
            n = 1;
        }
    }
    lc.ntypes = n;
    for (int i = 0; n && i < lc.ncpus; i++)
        if (!lc.cpus[i].type)
            lc.cpus[i].type = lc.types[0];
    if (n && !lc.types[0]->mhz_dynamic)
        lc.types[0]->mhz_dynamic = none.mhz_dynamic;
    if (n && !lc.types[0]->mhz_static)
        lc.types[0]->mhz_static = none.mhz_static;
}

/* Names for the numbers of ARM. */
static void
lc_arm_names (lc_type *type)
{
    long maker, part;
    char *end;
    type->vendor_shown = type->vendor;
    type->stepping_shown = type->stepping;
    if (!type->vendor || strncmp (type->vendor, "0x", 2))
        return;
    maker = strtol (type->vendor, &end, 16);
    if (*end)
        return;
    size_t i = 0, n = sizeof lc_makers / sizeof *lc_makers;
    while (i < n && lc_makers[i].maker != maker)
        i++;
    if (i == n)
        return;
    type->vendor_shown = (char *) lc_makers[i].name;
    if (type->model && !strncmp (type->model, "0x", 2)) {
        part = strtol (type->model, &end, 16);
        for (i = 0; !*end && i < sizeof lc_parts / sizeof *lc_parts; i++)
            if (lc_parts[i].maker == maker && lc_parts[i].part == part)
                type->name = (char *) lc_parts[i].name;
    }
    if (type->stepping && type->revision) {
        long variant = strtol (type->stepping, &end, 0);
        if (!*end)
            type->stepping_shown = lc_format ("r%ldp%s", variant, type->revision);
    }
}

/* ---- the rest of the machine ---- */

static int
lc_word (const char *text, const char *word)
{
    size_t n = strlen (word);
    for (const char *p = text; p && (p = strstr (p, word)); p += n)
        if ((p == text || p[-1] == ' ') && (!p[n] || p[n] == ' '))
            return 1;
    return 0;
}

static void
lc_read_modes (void)
{
    if (uname (&lc.system) < 0)
        lc_die ("cannot get the name of the system: %s", strerror (errno));
    lc_type *type = lc.ntypes ? lc.types[0] : NULL;
    if (type && type->flags && (lc_word (type->flags, "lm") || lc_word (type->flags, "zarch")
                                || lc_word (type->flags, "sun4v") || lc_word (type->flags, "sun4u")))
        lc.modes = 3;
    if (type && type->isa) {
        if (lc_word (type->isa, "loongarch32") || lc_word (type->isa, "loongarch32s")
            || lc_word (type->isa, "loongarch32r"))
            lc.modes |= 1;
        if (lc_word (type->isa, "loongarch64"))
            lc.modes |= 2;
    }
    if (!strncmp (lc.system.machine, "ppc64", 5))
        lc.modes = 3;
    else if (!strncmp (lc.system.machine, "ppc", 3))
        lc.modes = 1;
    else if (!lc.root && !strncmp (lc.system.machine, "aarch64", 7)) {
        /* Not every one of these can still run 32-bit programs. */
        int now = personality (0xffffffff);
        lc.modes = 2;
        if (now >= 0 && personality (PER_LINUX32) >= 0) {
            lc.modes = 3;
            personality ((unsigned long) now);
        }
    }
}

static int
lc_by_number (const void *a, const void *b)
{
    int x = *(const int *) a, y = *(const int *) b;
    return (x > y) - (x < y);
}

static void
lc_read_nodes (void)
{
    char *path = lc_format ("%s/sys/devices/system/node", lc.root ? lc.root : "");
    DIR *dir = opendir (path);
    free (path);
    for (struct dirent *d; dir && (d = readdir (dir)); ) {
        char *end;
        if (strncmp (d->d_name, "node", 4) || !isdigit ((unsigned char) d->d_name[4]))
            continue;
        long number = strtol (d->d_name + 4, &end, 10);
        if (*end || number > INT_MAX)
            continue;
        LC_MORE (lc.nodes, lc.nnodes);
        lc.nodes[lc.nnodes++] = (int) number;
    }
    if (dir)
        closedir (dir);
    if (lc.nnodes)
        qsort (lc.nodes, lc.nnodes, sizeof *lc.nodes, lc_by_number);
    lc.node_cpus = lc_zeroed (lc.nnodes + 1, sizeof *lc.node_cpus);
    for (size_t i = 0; i < lc.nnodes; i++) {
        char *text = lc_line ("/sys/devices/system/node/node%d/cpumap", lc.nodes[i]);
        lc.node_cpus[i] = lc_mask_set (text ? text : "");
        free (text);
    }
}

static int
lc_by_name (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static void
lc_read_weak (void)
{
    char *path = lc_format ("%s" LC_CPU "vulnerabilities", lc.root ? lc.root : "");
    DIR *dir = opendir (path);
    free (path);
    for (struct dirent *d; dir && (d = readdir (dir)); ) {
        char *text;
        if (d->d_name[0] == '.' || !(text = lc_line (LC_CPU "vulnerabilities/%s", d->d_name))
            || !*text)
            continue;
        if (!strncmp (text, "Mitigation", 10)) {
            /* "Mitigation: A; B: C" is shown as "Mitigation; A; B C". */
            char *to = text + 10;
            if (*to)
                *to++ = ';';
            for (char *from = to; (*to = *from); from++)
                if (*from != ':')
                    to++;
        }
        for (char *p = d->d_name; *p; p++)
            if (*p == '_')
                *p = ' ';
        d->d_name[0] = (char) toupper ((unsigned char) d->d_name[0]);
        size_t half = lc.nweak / 2;
        if (!(half & (half - 1)) || !half)
            lc.weak = xrealloc (lc.weak, (half ? 4 * half : 2) * sizeof *lc.weak);
        lc.weak[lc.nweak++] = savestring (d->d_name);
        lc.weak[lc.nweak++] = text;
    }
    if (dir)
        closedir (dir);
    if (lc.nweak)
        qsort (lc.weak, lc.nweak / 2, 2 * sizeof *lc.weak, lc_by_name);
}

static void
lc_read_freqs (int i)
{
    lc_cpu *cpu = &lc.cpus[i];
    int khz = lc_cpu_number (i, "cpufreq/cpuinfo_max_freq");
    if (khz > 0) {
        cpu->most_mhz = (float) khz / 1000;
        lc.any_mhz = 1;
    }
    if ((khz = lc_cpu_number (i, "cpufreq/cpuinfo_min_freq")) > 0) {
        cpu->least_mhz = (float) khz / 1000;
        lc.any_mhz = 1;
    }
    if ((khz = lc_cpu_number (i, "cpufreq/scaling_cur_freq")) > 0)
        cpu->mhz = (float) khz / 1000;
}

/* ---- topology ---- */

static size_t
lc_divide (size_t a, size_t b)
{
    return b ? a / b : 0;
}

static void
lc_read_topology (int i)
{
    static const char *const files[] = { "thread_siblings", "core_siblings", "book_siblings", "drawer_siblings" };
    lc_cpu *cpu = &lc.cpus[i];
    lc_type *type = cpu->type;
    cpu->core_id = lc_cpu_number (i, "topology/core_id");
    cpu->socket_id = lc_cpu_number (i, "topology/physical_package_id");
    cpu->book_id = lc_cpu_number (i, "topology/book_id");
    cpu->drawer_id = lc_cpu_number (i, "topology/drawer_id");
    if (!type)
        return;
    char *text = lc_line (LC_CPU "cpu%d/topology/%s", i, files[0]);
    if (!text)
        return;
    lc_set set = lc_mask_set (text);
    free (text);
    size_t threads = lc_count (set);
    if (threads > type->threads)
        type->threads = threads;
    lc_add_set (&type->cores, &type->ncores, set);
    if ((text = lc_line (LC_CPU "cpu%d/topology/%s", i, files[1]))) {
        lc_add_set (&type->sockets, &type->nsockets, lc_mask_set (text));
        free (text);
    }
    if ((text = lc_line (LC_CPU "cpu%d/topology/%s", i, files[2]))) {
        lc_add_set (&type->books, &type->nbooks, lc_mask_set (text));
        free (text);
    }
    if ((text = lc_line (LC_CPU "cpu%d/topology/%s", i, files[3]))) {
        lc_add_set (&type->drawers, &type->ndrawers, lc_mask_set (text));
        free (text);
    }
}

static void
lc_count_topology (lc_type *type)
{
    long long number;
    if (lc_number (type->most_thread, &number) && number >= 0 && number < LC_MOST_CPUS)
        type->threads = (size_t) number + 1;
    type->per_socket = lc_divide (type->ncores, type->nsockets);
    type->per_book = lc_divide (type->nsockets, type->nbooks);
    type->per_drawer = lc_divide (type->nbooks, type->ndrawers);
    type->total_drawers = type->ndrawers;
    char *text = lc_read_all ("/proc/sysinfo"), *p;
    if (text && (p = strstr (text, "CPU Topology SW:"))) {
        int a, b, drawers;
        size_t books, sockets, cores;
        if (sscanf (p + 16, "%d%d%d%zu%zu%zu", &a, &b, &drawers, &books, &sockets, &cores) == 6) {
            type->total_drawers = drawers > 0 ? (size_t) drawers : 1;
            type->per_drawer = books;
            type->per_book = sockets;
            type->per_socket = cores;
            type->told = 1;
        }
    }
    free (text);
}

/* ---- caches ---- */

static lc_cache *
lc_cache_for (int cpu, const char *name, int id, lc_set shared)
{
    int count = 0;
    for (size_t i = 0; i < lc.ncaches; i++) {
        lc_cache *c = &lc.caches[i];
        if (strcmp (c->name, name))
            continue;
        count++;
        if (id >= 0 ? c->id == id : lc_has (c->shared, cpu))
            return NULL;
    }
    LC_MORE (lc.caches, lc.ncaches);
    lc_cache *c = &lc.caches[lc.ncaches++];
    memset (c, 0, sizeof *c);
    c->name = savestring (name);
    c->id = id >= 0 ? id : count;
    c->instances = 1;
    c->shared = shared;
    return c;
}

static void
lc_read_caches (int cpu)
{
    char path[64], *text;
    for (int k = 0; k < 64; k++) {
#define LC_FILE(leaf) (snprintf (path, sizeof path, "cache/index%d/%s", k, leaf), path)
        char *type = lc_line (LC_CPU "cpu%d/%s", cpu, LC_FILE ("type"));
        int level = lc_cpu_number (cpu, LC_FILE ("level"));
        if (!type || level < 1) {
            free (type);
            snprintf (path, sizeof path, LC_CPU "cpu%d/cache/index%d", cpu, k);
            if (!lc_exists (path))
                break;
            continue;
        }
        char name[32];
        snprintf (name, sizeof name, !strcmp (type, "Data") ? "L%dd" : !strcmp (type, "Instruction")
                  ? "L%di" : "L%d", level);
        int id = lc_cpu_number (cpu, LC_FILE ("id"));
        text = lc_line (LC_CPU "cpu%d/%s", cpu, LC_FILE ("shared_cpu_map"));
        lc_cache *c = lc_cache_for (cpu, name, id, lc_mask_set (text ? text : ""));
        free (text);
        if (!c)
            continue;
        c->type = type;
        c->level = level;
        int n;
        c->ways = (n = lc_cpu_number (cpu, LC_FILE ("ways_of_associativity"))) > 0 ? (unsigned) n : 0;
        c->partitions = (n = lc_cpu_number (cpu, LC_FILE ("physical_line_partition"))) > 0 ? (unsigned) n : 0;
        c->sets = (n = lc_cpu_number (cpu, LC_FILE ("number_of_sets"))) > 0 ? (unsigned) n : 0;
        c->line = (n = lc_cpu_number (cpu, LC_FILE ("coherency_line_size"))) > 0 ? (unsigned) n : 0;
        c->allocation = lc_line (LC_CPU "cpu%d/%s", cpu, LC_FILE ("allocation_policy"));
        c->write = lc_line (LC_CPU "cpu%d/%s", cpu, LC_FILE ("write_policy"));
        if ((text = lc_line (LC_CPU "cpu%d/%s", cpu, LC_FILE ("size")))) {
            intmax_t size;
            c->size = lc_number (text, &c->size) && c->size >= 0 ? c->size : 0;
            size = c->size;
            char unit = text[strspn (text, "0123456789")];
            int shift = unit == 'K' ? 10 : unit == 'M' ? 20 : unit == 'G' ? 30 : 0;
            c->size = size > (LLONG_MAX >> shift) ? 0 : size << shift;
            free (text);
        }
#undef LC_FILE
    }
    /* sparc has files of its own */
    static const struct { const char *name, *file, *type; int level; } sparc[] = {
        { "L1i", "l1_icache", "Instruction", 1 }, { "L1d", "l1_dcache", "Data", 1 },
        { "L2", "l2_cache", "Unified", 2 },
    };
    snprintf (path, sizeof path, LC_CPU "cpu%d/cache/index0", cpu);
    if (lc_exists (path))
        return;
    for (size_t i = 0; i < 3; i++) {
        snprintf (path, sizeof path, "%s_size", sparc[i].file);
        int size = lc_cpu_number (cpu, path);
        if (size <= 0)
            continue;
        lc_set own = lc_new_set ();
        lc_add (own, cpu);
        lc_cache *c = lc_cache_for (cpu, sparc[i].name, cpu, own);
        if (!c)
            continue;
        c->type = (char *) sparc[i].type;
        c->level = sparc[i].level;
        c->size = size;
        snprintf (path, sizeof path, "%s_line_size", sparc[i].file);
        int line = lc_cpu_number (cpu, path);
        c->line = line > 0 ? (unsigned) line : 0;
    }
}

static int
lc_cache_order (const void *a, const void *b)
{
    const lc_cache *x = a, *y = b;
    int c = strcmp (x->name, y->name);
    return c ? c : (x->id > y->id) - (x->id < y->id);
}

/* ---- virtual machines ---- */

static void
lc_guest (const char *vendor, const char *kind)
{
    lc.hypervisor_vendor = vendor;
    lc.hypervisor_kind = kind;
}

/* What the processor says of the machine that it is in. */
static int
lc_ask_processor (void)
{
#if defined (__x86_64__) || defined (__i386__)
    static const struct { const char *sign, *vendor; } known[] = {
        { "XenVMMXenVMM", "Xen" }, { "KVMKVMKVM", "KVM" }, { "Microsoft Hv", "Microsoft" },
        { "VMwareVMware", "VMware" }, { "UnisysSpar64", "Unisys s-Par" },
    };
    unsigned a, b, c, d;
    if (!__get_cpuid (1, &a, &b, &c, &d) || !(c >> 31))
        return 0;
    __cpuid (0x40000000, a, b, c, d);
    char sign[13];
    memcpy (sign, &b, 4);
    memcpy (sign + 4, &c, 4);
    memcpy (sign + 8, &d, 4);
    sign[12] = '\0';
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (!strcmp (sign, known[i].sign)) {
            lc_guest (known[i].vendor, "full");
            return 1;
        }
#endif
    return 0;
}

/* What the firmware says; only root can read it. */
static int
lc_ask_firmware (void)
{
    int fd = open ("/sys/firmware/dmi/tables/DMI", O_RDONLY | O_CLOEXEC), found = 0;
    if (fd < 0)
        return 0;
    size_t n = 0, room = 1 << 20;
    unsigned char *table = xmalloc (room);
    for (ssize_t got; n < room && (got = read (fd, table + n, room - n)) > 0; )
        n += got;
    close (fd);
    for (size_t at = 0; at + 4 <= n && table[at + 1] >= 4 && at + table[at + 1] <= n; ) {
        size_t text = at + table[at + 1], p = text;
        while (p + 1 < n && (table[p] || table[p + 1]))
            p++;
        if (p + 1 >= n)
            break;
        if (table[at] == 1 && table[at + 1] >= 6) {
            const char *names[2] = { "", "" };      /* maker and product */
            for (int k = 0; k < 2; k++) {
                int which = table[at + 4 + k];
                const char *s = (const char *) table + text;
                while (which > 1 && *s) {
                    s += strlen (s) + 1;
                    which--;
                }
                if (which == 1)
                    names[k] = s;
            }
            if (!strcmp (names[0], "innotek GmbH"))
                found = 1, lc_guest ("Innotek GmbH", "full");
            else if (!strcmp (names[0], "HITACHI") && strstr (names[1], "LPAR"))
                found = 1, lc_guest ("Hitachi", "full");
        }
        at = p + 2;
    }
    free (table);
    return found;
}

static int
lc_ask_pci (void)
{
    static const struct { unsigned maker, device; const char *vendor; } known[] = {
        { 0x5853, 0x0001, "Xen" }, { 0x80ee, 0xbeef, "Oracle" },
    };
    char *text = lc_read_all ("/proc/bus/pci/devices");
    int found = 0;
    for (char *p = text; p && *p && !found; p = strchr (p, '\n'), p = p ? p + 1 : p) {
        unsigned bus, maker, device;
        if (sscanf (p, "%4x\t%4x%4x", &bus, &maker, &device) != 3)
            continue;
        for (size_t i = 0; i < sizeof known / sizeof *known; i++)
            if (known[i].maker == maker && known[i].device == device) {
                lc_guest (known[i].vendor, "full");
                found = 1;
            }
    }
    free (text);
    return found;
}

/* The value after KEY at the start of a line of TEXT, or NULL. */
static char *
lc_value (const char *text, const char *key)
{
    size_t n = strlen (key);
    for (const char *p = text; p; p = strchr (p, '\n'), p = p ? p + 1 : p)
        if (!strncmp (p, key, n)) {
            p += n;
            while (*p == ' ' || *p == '\t')
                p++;
            size_t length = strcspn (p, "\n");
            while (length && isspace ((unsigned char) p[length - 1]))
                length--;
            char *value = xmalloc (length + 1);
            memcpy (value, p, length);
            value[length] = '\0';
            return value;
        }
    return NULL;
}

static void
lc_read_virtual (void)
{
    lc_type *type = lc.ntypes ? lc.types[0] : NULL;
    char *text, *sysinfo = lc_read_all ("/proc/sysinfo");
    if (sysinfo)
        lc.machine = lc_value (sysinfo, "Type:");
    if (type && type->flags)
        lc.virtualization = lc_word (type->flags, "svm") ? "AMD-V" : lc_word (type->flags, "vmx") ? "VT-x" : NULL;

    if ((text = lc_read_all ("/proc/sys/kernel/osrelease"))) {
        int wsl = strstr (text, "Microsoft") != NULL;
        free (text);
        if (wsl) {
            lc_guest ("Windows Subsystem for Linux", "container");
            return;
        }
    }
    if (!lc.root && (lc_ask_processor () || lc_ask_firmware ()))
        return;
    /* Power */
    if (lc_exists ("/proc/iSeries")) {
        lc_guest ("OS/400", "para");
        return;
    }
    if (lc_exists ("/proc/device-tree/ibm,partition-name") && lc_exists ("/proc/device-tree/hmc-managed?")
        && !lc_exists ("/proc/device-tree/chosen/qemu,graphic-width")) {
        lc_guest ("pHyp", "para");
        return;
    }
    if ((text = lc_read_all ("/proc/device-tree/compatible"))) {
        int qemu = !strcmp (text, "qemu,pseries");
        free (text);
        if (qemu) {
            lc_guest ("KVM", "para");
            return;
        }
    }
    if ((text = lc_read_all ("/proc/xen/capabilities"))) {
        lc_guest ("Xen", strstr (text, "control_d") ? "none" : "para");
        free (text);
        return;
    }
    if (lc_ask_pci ())
        return;
    if (sysinfo) {
        /* the mainframes of IBM */
        char *guest = NULL, *p = strstr (sysinfo, "Control Program:");
        if (p)
            guest = lc_value (p, "Control Program:");
        if (guest && *guest) {
            /* one blank for many */
            char *to = guest;
            for (char *from = guest; *from; from++)
                if (*from != ' ' || from[1] != ' ')
                    *to++ = *from;
            *to = '\0';
            lc.hypervisor = guest;
            lc_guest (strstr (guest, "KVM") ? "KVM" : "IBM", "full");
            return;
        }
        if (strstr (sysinfo, "LPAR")) {
            lc.hypervisor = "PR/SM";
            lc_guest ("IBM", "full");
            return;
        }
    }
    if (lc_exists ("/proc/vz") && !lc_exists ("/proc/bc")) {
        lc_guest ("Parallels", "container");
        return;
    }
    if (type && type->name && !strcmp (type->name, "UML")) {
        lc_guest ("User-mode Linux", "para");
        return;
    }
    if ((text = lc_read_all ("/proc/self/status"))) {
        char *id = lc_value (text, "VxID:");
        if (id)
            lc_guest ("Linux-VServer", "container");
        free (id);
        free (text);
    }
}

/* ---- reading it all ---- */

static void
lc_read_machine (void)
{
    char *text = lc_line (LC_CPU "possible");
    if (!text)
        lc_die ("failed to determine number of CPUs: %s: %s", LC_CPU "possible", strerror (errno));
    char *most = lc_line (LC_CPU "kernel_max");
    long long number;
    lc.ncpus = lc_number (most, &number) && number >= 0 && number < LC_MOST_CPUS ? (int) number + 1 : 2048;
    free (most);
    lc.words = ((size_t) lc.ncpus + 63) / 64;
    lc.possible = lc_list_set (text);
    free (text);
    if ((text = lc_line (LC_CPU "present")))
        lc.present = lc_list_set (text);
    free (text);
    if ((text = lc_line (LC_CPU "online")))
        lc.online = lc_list_set (text);
    free (text);
    lc.cpus = lc_zeroed ((size_t) lc.ncpus, sizeof *lc.cpus);
    for (int i = 0; i < lc.ncpus; i++) {
        lc_cpu *c = &lc.cpus[i];
        c->core_id = c->socket_id = c->book_id = c->drawer_id = -1;
        c->address = c->configured = c->polar = -1;
    }
    lc_read_cpuinfo ();
    lc_read_modes ();
    lc.dispatching = lc.boost = -1;
    if ((text = lc_line (LC_CPU "dispatching")) && lc_number (text, &number))
        lc.dispatching = (int) number;
    free (text);
    if ((text = lc_line (LC_CPU "cpufreq/boost")) && lc_number (text, &number))
        lc.boost = (int) number;
    free (text);
    lc_read_weak ();
    lc_read_nodes ();
    lc_read_virtual ();
    for (int i = 0; i < lc.ncpus; i++) {
        if (!lc_has (lc.possible, i) || (lc.online && !lc_has (lc.online, i)))
            continue;
        lc_cpu *c = &lc.cpus[i];
        lc_read_topology (i);
        lc_read_freqs (i);
        lc_read_caches (i);
        if ((c->address = lc_cpu_number (i, "address")) >= 0)
            lc.any_address = 1;
        if ((c->configured = lc_cpu_number (i, "configure")) >= 0)
            lc.any_configured = 1;
        if ((text = lc_line (LC_CPU "cpu%d/polarization", i))) {
            static const char *const names[] = { "horizontal", "vertical:low", "vertical:medium", "vertical:high" };
            for (int k = 0; k < 4; k++)
                if (!strcmp (text, names[k]))
                    c->polar = k;
            lc.any_polar = 1;
            free (text);
        }
    }
    for (size_t i = 0; i < lc.ntypes; i++) {
        lc_count_topology (lc.types[i]);
        lc_arm_names (lc.types[i]);
    }
    if (lc.ncaches)
        qsort (lc.caches, lc.ncaches, sizeof *lc.caches, lc_cache_order);
}

/* ---- text for a table ---- */

/* TEXT with everything that cannot be shown as \xHH; blanks too when RAW.
   WIDTH gets the number of terminal columns. */
static char *
lc_safe (const char *text, int raw, size_t *width)
{
    size_t n = strlen (text), w = 0;
    char *safe = xmalloc (4 * n + 1), *to = safe;
    mbstate_t state;
    memset (&state, 0, sizeof state);
    for (size_t i = 0; i < n; ) {
        wchar_t c;
        size_t length = mbrtowc (&c, text + i, n - i, &state);
        int show = length != (size_t) -1 && length != (size_t) -2 && length;
        if (!show) {
            memset (&state, 0, sizeof state);
            length = 1;
        } else if (!iswprint (c) || (c == L'\\' && text[i + 1] == 'x') || (raw && iswspace (c)))
            show = 0;
        if (show) {
            memcpy (to, text + i, length);
            to += length;
            int columns = wcwidth (c);
            w += columns > 0 ? columns : 0;
        } else
            for (size_t k = 0; k < length; k++) {
                to += sprintf (to, "\\x%02x", (unsigned char) text[i + k]);
                w += 4;
            }
        i += length;
    }
    *to = '\0';
    if (width)
        *width = w;
    return safe;
}

static void
lc_pad (size_t n)
{
    while (n-- > 0)
        putchar (' ');
}

static void
lc_json_text (const char *text, int lower)
{
    putchar ('"');
    for (const unsigned char *p = (const unsigned char *) text; *p; p++)
        switch (*p) {
        case '"': fputs ("\\\"", stdout); break;
        case '\\': fputs ("\\\\", stdout); break;
        case '\b': fputs ("\\b", stdout); break;
        case '\f': fputs ("\\f", stdout); break;
        case '\n': fputs ("\\n", stdout); break;
        case '\r': fputs ("\\r", stdout); break;
        case '\t': fputs ("\\t", stdout); break;
        default:
            if (*p < 32)
                printf ("\\u%04x", *p);
            else
                putchar (lower ? tolower (*p) : *p);
        }
    putchar ('"');
}

/* A table: NAMES and KINDS of N columns, CELLS row by row (NULL: empty). */
static void
lc_table (const char *title, char *const *names, const char *kinds, size_t n, char **cells, size_t rows)
{
    if (lc.json && !lc.raw) {
        /* Numbers and yes or no only where every row has one. */
        char *plain = lc_zeroed (n + 1, 1);
        for (size_t c = 0; c < n; c++) {
            plain[c] = strchr ("bBnp", kinds[c]) ? kinds[c] : 'l';
            for (size_t r = 0; r < rows; r++)
                if (kinds[c] != 'p' && cells[r * n + c] && !strcmp (cells[r * n + c], "-"))
                    plain[c] = 'l';
        }
        printf (rows ? "{\n   \"%s\": [" : "{\n   \"%s\": [\n", title);
        for (size_t r = 0; r < rows; r++) {
            fputs (r ? ",{\n" : "\n      {\n", stdout);
            for (size_t c = 0; c < n; c++) {
                const char *cell = cells[r * n + c];
                fputs ("         ", stdout);
                lc_json_text (names[c], 1);
                fputs (": ", stdout);
                if (!cell || !*cell)
                    fputs (strchr ("bB", plain[c]) ? "false" : "null", stdout);
                else if (strchr ("bB", plain[c]))
                    fputs (*cell == 'Y' || *cell == 'y' || *cell == '1' ? "true" : "false", stdout);
                else if (plain[c] == 'n' || (plain[c] == 'p' && strcmp (cell, "-")))
                    fputs (cell, stdout);
                else
                    lc_json_text (cell, 0);
                fputs (c + 1 < n ? ",\n" : "\n      }", stdout);
            }
        }
        fputs ("\n   ]\n}\n", stdout);
        return;
    }
    if (!rows)
        return;
    size_t *widths = lc_zeroed (n + 1, sizeof *widths);
    char **shown = lc_zeroed ((rows + 1) * n + 1, sizeof *shown);
    size_t *wide = lc_zeroed ((rows + 1) * n + 1, sizeof *wide);
    for (size_t r = 0; r <= rows; r++)
        for (size_t c = 0; c < n; c++) {
            const char *cell = r ? cells[(r - 1) * n + c] : names[c];
            size_t at = r * n + c;
            shown[at] = lc_safe (cell ? cell : "", lc.raw, &wide[at]);
            if (wide[at] > widths[c])
                widths[c] = wide[at];
        }
    for (size_t r = 0; r <= rows; r++) {
        for (size_t c = 0; c < n; c++) {
            size_t at = r * n + c, room = widths[c] - wide[at];
            int left = strchr ("lb", kinds[c]) != NULL;
            if (c)
                putchar (' ');
            if (!lc.raw && !left)
                lc_pad (room);
            fputs (shown[at], stdout);
            if (!lc.raw && left && c + 1 < n)
                lc_pad (room);
        }
        putchar ('\n');
    }
}

/* ---- the summary ---- */

static void __attribute__ ((format (printf, 3, 4)))
lc_row_add (int level, const char *name, const char *format, ...)
{
    LC_MORE (lc.rows, lc.nrows);
    lc_row *row = &lc.rows[lc.nrows++];
    row->level = level;
    row->name = savestring (name);
    row->data = NULL;
    if (format) {
        va_list args;
        va_start (args, format);
        if (vasprintf (&row->data, format, args) < 0)
            lc_die ("cannot allocate memory");
        va_end (args);
    }
}

/* The title of a part. It is a row only where parts are shown. */
static void
lc_part (const char *name)
{
    if (lc.tree)
        lc_row_add (0, name, NULL);
}

static void
lc_type_rows (lc_type *t, int level)
{
    float most = 0, least = -1, sum_now = 0, sum_most = 0;
    for (int i = 0; i < lc.ncpus; i++) {
        lc_cpu *c = &lc.cpus[i];
        if (c->type != t || !lc_has (lc.present, i))
            continue;
        if (c->most_mhz > most)
            most = c->most_mhz;
        if (c->least_mhz > 0 && (least < 0 || c->least_mhz < least))
            least = c->least_mhz;
        if (c->mhz > 0 && c->most_mhz > 0) {
            sum_now += c->mhz;
            sum_most += c->most_mhz;
        }
    }
    if (lc.machine && t == lc.types[0])
        lc_row_add (level, "Machine type:", "%s", lc.machine);
    if (t->family)
        lc_row_add (level, "CPU family:", "%s", t->family);
    if (t->revision || t->model)
        lc_row_add (level, "Model:", "%s", t->revision ? t->revision : t->model);
    lc_row_add (level, "Thread(s) per core:", "%zu", t->threads);
    lc_row_add (level, "Core(s) per socket:", "%zu", t->per_socket);
    if (t->nbooks) {
        lc_row_add (level, "Socket(s) per book:", "%zu", t->per_book);
        if (t->ndrawers) {
            lc_row_add (level, "Book(s) per drawer:", "%zu", t->per_drawer);
            lc_row_add (level, "Drawer(s):", "%zu", t->total_drawers);
        } else
            lc_row_add (level, "Book(s):", "%zu", t->told && t->per_drawer ? t->per_drawer : t->nbooks);
    } else
        lc_row_add (level, "Socket(s):", "%zu", t->told && t->per_book ? t->per_book : t->nsockets);
    if (t->stepping_shown)
        lc_row_add (level, "Stepping:", "%s", t->stepping_shown);
    if (lc.boost >= 0 && t == lc.types[0])
        lc_row_add (level, "Frequency boost:", "%s", lc.boost ? "enabled" : "disabled");
    if (t->mhz_dynamic)
        lc_row_add (level, "CPU dynamic MHz:", "%s", t->mhz_dynamic);
    if (t->mhz_static)
        lc_row_add (level, "CPU static MHz:", "%s", t->mhz_static);
    if (lc.any_mhz) {
        if (sum_most > 0)
            lc_row_add (level, "CPU(s) scaling MHz:", "%.0f%%", sum_now / sum_most * 100);
        lc_row_add (level, "CPU max MHz:", "%.4f", most);
        lc_row_add (level, "CPU min MHz:", "%.4f", least);
    }
    if (t->bogomips)
        lc_row_add (level, "BogoMIPS:", "%.2f", strtod (t->bogomips, NULL));
    if (lc.dispatching >= 0)
        lc_row_add (level, "Dispatching mode:", "%s", lc.dispatching ? "vertical" : "horizontal");
    if (t->flags)
        lc_row_add (level, "Flags:", "%s", t->flags);
}

static char *
lc_size_text (long long size, int how, char *text, size_t room)
{
    if (lc.bytes)
        snprintf (text, room, "%lld", size);
    else
        bos_human_size ((uint64_t) size, how, text, room);
    return text;
}

static void
lc_cache_rows (int level)
{
    char name[64], text[64];
    for (size_t i = 0; i < lc.ncaches; ) {
        long long size = 0;
        size_t j = i;
        for (; j < lc.ncaches && !strcmp (lc.caches[i].name, lc.caches[j].name); j++)
            size += lc.caches[j].size;
        snprintf (name, sizeof name, lc.tree ? "%s:" : "%s cache:", lc.caches[i].name);
        if (size)
            lc_row_add (level, name, "%s (%zu %s)", lc_size_text (size, BOS_SIZE_LONG | BOS_SIZE_SPACE, text, sizeof text),
                        j - i, j - i == 1 ? "instance" : "instances");
        i = j;
    }
    for (size_t i = 0; i < lc.ntold; i++) {
        snprintf (name, sizeof name, lc.tree ? "%s:" : "%s cache:", lc.told[i].name);
        if (lc.told[i].size)
            lc_row_add (level, name, "%s", lc_size_text (lc.told[i].size, BOS_SIZE_LONG | BOS_SIZE_SPACE, text, sizeof text));
    }
}

/* Row I and those below it, as JSON. Returns the next row of the same level. */
static size_t
lc_json_row (size_t i, int depth)
{
    int level = lc.rows[i].level;
    printf ("{\n%*s\"field\": ", depth + 3, "");
    lc_json_text (lc.rows[i].name, 0);
    printf (",\n%*s\"data\": ", depth + 3, "");
    if (lc.rows[i].data && *lc.rows[i].data)
        lc_json_text (lc.rows[i].data, 0);
    else
        fputs ("null", stdout);
    size_t next = i + 1;
    if (next < lc.nrows && lc.rows[next].level > level) {
        printf (",\n%*s\"children\": [\n%*s", depth + 3, "", depth + 6, "");
        while (next < lc.nrows && lc.rows[next].level > level) {
            next = lc_json_row (next, depth + 6);
            if (next < lc.nrows && lc.rows[next].level > level)
                putchar (',');
        }
        printf ("\n%*s]", depth + 3, "");
    }
    printf ("\n%*s}", depth, "");
    return next;
}

static void
lc_show_summary (void)
{
    lc_row_add (0, "Architecture:", "%s", lc.system.machine);
    int sub = lc.tree ? 1 : 0;
    if (lc.modes)
        lc_row_add (sub, "CPU op-mode(s):", "%s", lc.modes == 3 ? "32-bit, 64-bit" : lc.modes == 1 ? "32-bit" : "64-bit");
    if (lc.ntypes && lc.types[0]->address_sizes)
        lc_row_add (sub, "Address sizes:", "%s", lc.types[0]->address_sizes);
    char *text = lc_line ("/sys/kernel/cpu_byteorder");
    int big = text ? !strcmp (text, "big") : BYTE_ORDER == BIG_ENDIAN;
    lc_row_add (sub, "Byte Order:", "%s", big ? "Big Endian" : "Little Endian");
    lc_row_add (0, "CPU(s):", "%zu", lc_count (lc.present));
    if (lc.online) {
        lc_row_add (sub, lc.hex ? "On-line CPU(s) mask:" : "On-line CPU(s) list:", "%s", lc_show_set (lc.online));
        if (lc_count (lc.online) != lc_count (lc.present)) {
            lc_set off = lc_new_set ();
            for (int i = 0; i < lc.ncpus; i++)
                if (lc_has (lc.present, i) && !lc_has (lc.online, i))
                    lc_add (off, i);
            lc_row_add (sub, lc.hex ? "Off-line CPU(s) mask:" : "Off-line CPU(s) list:", "%s", lc_show_set (off));
        }
    }
    int level = 0;
    if (lc.ntypes && lc.types[0]->vendor_shown) {
        lc_row_add (0, "Vendor ID:", "%s", lc.types[0]->vendor_shown);
        level = sub;
    }
    for (size_t i = 0; i < lc.ntypes; i++) {
        lc_row_add (level, "Model name:", "%s", lc.types[i]->name ? lc.types[i]->name : "-");
        lc_type_rows (lc.types[i], level + sub);
    }
    if (lc.virtualization || lc.hypervisor || lc.hypervisor_vendor) {
        lc_part ("Virtualization features:");
        if (lc.virtualization)
            lc_row_add (sub, "Virtualization:", "%s", lc.virtualization);
        if (lc.hypervisor)
            lc_row_add (sub, "Hypervisor:", "%s", lc.hypervisor);
        if (lc.hypervisor_vendor) {
            lc_row_add (sub, "Hypervisor vendor:", "%s", lc.hypervisor_vendor);
            lc_row_add (sub, "Virtualization type:", "%s", lc.hypervisor_kind);
        }
    }
    if (lc.ncaches || lc.ntold) {
        lc_part (lc.ncaches ? "Caches (sum of all):" : "Caches:");
        lc_cache_rows (sub);
    }
    if (lc.nnodes) {
        lc_part ("NUMA:");
        lc_row_add (sub, "NUMA node(s):", "%zu", lc.nnodes);
        for (size_t i = 0; i < lc.nnodes; i++) {
            char name[48];
            snprintf (name, sizeof name, "NUMA node%d CPU(s):", lc.nodes[i]);
            lc_row_add (sub, name, "%s", lc_show_set (lc.node_cpus[i]));
        }
    }
    if (lc.nweak) {
        lc_part ("Vulnerabilities:");
        for (size_t i = 0; i < lc.nweak; i += 2) {
            char *name = lc_format (lc.tree ? "%s:" : "Vulnerability %s:", lc.weak[i]);
            lc_row_add (sub, name, "%s", lc.weak[i + 1]);
            free (name);
        }
    }

    if (lc.json) {
        fputs ("{\n   \"lscpu\": [\n      ", stdout);
        for (size_t i = 0; i < lc.nrows; ) {
            i = lc_json_row (i, 6);
            if (i < lc.nrows)
                putchar (',');
        }
        fputs ("\n   ]\n}\n", stdout);
        return;
    }
    size_t wide = 0, w, room = 0;
    struct winsize window;
    if (isatty (STDOUT_FILENO) && !ioctl (STDOUT_FILENO, TIOCGWINSZ, &window))
        room = window.ws_col ? window.ws_col : 80;
    for (size_t i = 0; i < lc.nrows; i++) {
        free (lc_safe (lc.rows[i].name, 0, &w));
        if (w + 2 * lc.rows[i].level > wide)
            wide = w + 2 * lc.rows[i].level;
    }
    for (size_t i = 0; i < lc.nrows; i++) {
        lc_row *row = &lc.rows[i];
        char *name = lc_safe (row->name, 0, &w), *data = lc_safe (row->data ? row->data : "", 0, NULL);
        lc_pad (2 * row->level);
        fputs (name, stdout);
        lc_pad (wide - w - 2 * row->level + 1);
        size_t line = !room ? 0 : room > wide + 1 ? room - wide - 1 : 1, at = 0;
        mbstate_t state;
        memset (&state, 0, sizeof state);
        for (const char *p = data; *p; ) {
            wchar_t c;
            size_t length = mbrtowc (&c, p, MB_LEN_MAX, &state);
            int columns = 1;
            if (length == (size_t) -1 || length == (size_t) -2 || !length)
                length = 1;
            else if ((columns = wcwidth (c)) < 0)
                columns = 0;
            if (line && at + columns > line && at) {
                putchar ('\n');
                lc_pad (wide + 1);
                at = 0;
            }
            fwrite (p, 1, length, stdout);
            at += columns;
            p += length;
        }
        putchar ('\n');
        free (name);
        free (data);
    }
}

/* ---- the tables ---- */

/* The names of the caches with SEPARATOR between them. */
static char *
lc_cache_names (char separator)
{
    char *text = xmalloc (24 * lc.ncaches + 1), *p = text;
    *p = '\0';
    for (size_t i = 0; i < lc.ncaches; i++)
        if (!i || strcmp (lc.caches[i].name, lc.caches[i - 1].name)) {
            if (p > text)
                *p++ = separator;
            p = stpcpy (p, lc.caches[i].name);
        }
    return text;
}

static char *
lc_cache_cell (int cpu, char separator)
{
    char *text = xmalloc (13 * lc.ncaches + 1), *p = text;
    *p = '\0';
    for (size_t i = 0; i < lc.ncaches; ) {
        size_t j = i;
        int id = -1;
        for (; j < lc.ncaches && !strcmp (lc.caches[i].name, lc.caches[j].name); j++)
            if (id < 0 && lc_has (lc.caches[j].shared, cpu))
                id = lc.caches[j].id;
        if (id >= 0) {
            if (p > text)
                *p++ = separator;
            p += sprintf (p, "%d", id);
        }
        i = j;
    }
    return text;
}

/* What COLUMN says of the CPU, NULL for nothing. */
static char *
lc_cpu_cell (int cpu, int column)
{
    lc_cpu *c = &lc.cpus[cpu];
    lc_type *t = c->type;
    int place = -1, parse = lc.mode == LC_PARSE;
    if (!t)
        return NULL;
    switch (column) {
    case COL_CPUS:
        return lc_format ("%d", cpu);
    case COL_BOGOMIPS: {
        const char *text = c->bogomips ? c->bogomips : t->bogomips;
        return text ? lc_format ("%.2f", strtod (text, NULL)) : NULL;
    }
    case COL_CORE:
        place = lc.physical ? c->core_id : lc_place (t->cores, t->ncores, cpu);
        break;
    case COL_SOCKET:
        place = lc.physical ? c->socket_id : lc_place (t->sockets, t->nsockets, cpu);
        break;
    case COL_BOOK:
        place = lc.physical ? c->book_id : lc_place (t->books, t->nbooks, cpu);
        break;
    case COL_DRAWER:
        place = lc.physical ? c->drawer_id : lc_place (t->drawers, t->ndrawers, cpu);
        break;
    case COL_NODE:
        place = lc_place (lc.node_cpus, lc.nnodes, cpu);
        place = place >= 0 ? lc.nodes[place] : -1;
        break;
    case COL_CACHE: {
        char *text = lc_cache_cell (cpu, parse && !lc.list ? ',' : ':');
        return *text ? text : NULL;
    }
    case COL_POLAR: {
        static const char *const words[] = { "horizontal", "vert-low", "vert-medium", "vert-high" };
        static const char *const letters[] = { "H", "VL", "VM", "VH" };
        if (c->polar < 0)
            return parse ? savestring ("U") : NULL;
        return savestring (parse ? letters[c->polar] : words[c->polar]);
    }
    case COL_ADDRESS:
        place = c->address;
        break;
    case COL_CONFIGURED:
        if (c->configured < 0)
            return NULL;
        return savestring (parse || lc.json ? (c->configured ? "Y" : "N") : c->configured ? "yes" : "no");
    case COL_ONLINE: {
        if (!lc.online)
            return NULL;
        int on = lc_has (lc.online, cpu);
        return savestring (parse || lc.json ? (on ? "Y" : "N") : on ? "yes" : "no");
    }
    case COL_MHZ:
        return c->mhz > 0 ? lc_format ("%.4f", c->mhz) : NULL;
    case COL_SCALE:
        return c->mhz > 0 && c->most_mhz > 0 ? lc_format ("%.0f%%", c->mhz / c->most_mhz * 100) : NULL;
    case COL_MOST:
        return c->most_mhz > 0 ? lc_format ("%.4f", c->most_mhz) : NULL;
    case COL_LEAST:
        return c->least_mhz > 0 ? lc_format ("%.4f", c->least_mhz) : NULL;
    case COL_MODEL:
        return t->name ? savestring (t->name) : NULL;
    }
    if (place < 0 && parse && lc.physical && column != COL_NODE && column != COL_CLUSTER && column != COL_ADDRESS)
        return savestring ("-");
    return place >= 0 ? lc_format ("%d", place) : NULL;
}

/* The columns of the option: those of the list, or the usual ones, which a list
   that begins with + adds to. */
static size_t
lc_columns (const lc_column *all, size_t nall, const int *usual, size_t nusual, int **columns)
{
    size_t n = 0;
    const char *list = lc.list;
    *columns = NULL;
    if (!list || *list == '+') {
        if (lc.all_columns)
            nusual = nall;
        for (size_t i = 0; i < nusual; i++) {
            LC_MORE (*columns, n);
            (*columns)[n++] = lc.all_columns ? (int) i : usual[i];
        }
        if (!list)
            return n;
        list++;
    }
    /* A comma at the end belongs to the last name. An empty name, no name, or
       more columns than there are kinds of them: only the status tells. */
    if (!*list)
        _exit (1);
    while (*list) {
        size_t length = strcspn (list, ","), i;
        if (list[length] && !list[length + 1])
            length++;
        for (i = 0; i < nall; i++)
            if (!strncasecmp (all[i].name, list, length) && !all[i].name[length])
                break;
        if (!length || n == LC_NCPU)
            _exit (1);
        if (i == nall)
            lc_die ("unknown column: %s", list);
        LC_MORE (*columns, n);
        (*columns)[n++] = (int) i;
        list += length + (list[length] == ',');
    }
    return n;
}

static void
lc_show_cpus (void)
{
    static const int parse_usual[] = { COL_CPUS, COL_CORE, COL_SOCKET, COL_NODE, COL_CACHE };
    int usual[LC_NCPU], *columns, parse = lc.mode == LC_PARSE;
    size_t nusual = 0, n, rows = 0;
    if (parse) {
        nusual = lc.ncaches || lc.list ? 5 : 4;
        memcpy (usual, parse_usual, sizeof parse_usual);
    } else {
        int sockets = 0, cores = 0, books = 0, drawers = 0;
        for (size_t i = 0; i < lc.ntypes; i++) {
            cores |= lc.types[i]->ncores > 0;
            sockets |= lc.types[i]->nsockets > 0;
            books |= lc.types[i]->nbooks > 0;
            drawers |= lc.types[i]->ndrawers > 0;
        }
        usual[nusual++] = COL_CPUS;
        if (lc.nnodes)
            usual[nusual++] = COL_NODE;
        if (drawers)
            usual[nusual++] = COL_DRAWER;
        if (books)
            usual[nusual++] = COL_BOOK;
        if (sockets)
            usual[nusual++] = COL_SOCKET;
        if (cores)
            usual[nusual++] = COL_CORE;
        if (lc.ncaches)
            usual[nusual++] = COL_CACHE;
        if (lc.online)
            usual[nusual++] = COL_ONLINE;
        if (lc.any_configured)
            usual[nusual++] = COL_CONFIGURED;
        if (lc.any_polar)
            usual[nusual++] = COL_POLAR;
        if (lc.any_address)
            usual[nusual++] = COL_ADDRESS;
        if (lc.any_mhz) {
            usual[nusual++] = COL_MOST;
            usual[nusual++] = COL_LEAST;
            usual[nusual++] = COL_MHZ;
        }
    }
    n = lc_columns (lc_cpu_columns, LC_NCPU, usual, nusual, &columns);
    if (parse && !lc.list && lc.all_columns && !lc.ncaches) {
        size_t to = 0;
        for (size_t i = 0; i < n; i++)
            if (columns[i] != COL_CACHE)
                columns[to++] = columns[i];
        n = to;
    }

    char **names = lc_zeroed (n, sizeof *names), **cells = NULL, *kinds = xmalloc (n + 1);
    for (size_t i = 0; i < n; i++) {
        const lc_column *c = &lc_cpu_columns[columns[i]];
        kinds[i] = c->kind;
        /* Of these numbers some may be missing. */
        if (lc.physical && (columns[i] == COL_CORE || columns[i] == COL_SOCKET || columns[i] == COL_BOOK))
            kinds[i] = 'p';
        names[i] = (char *) (parse ? c->parse_name : c->name);
        if (columns[i] == COL_CACHE && lc.ncaches)
            names[i] = parse && !lc.list ? lc_format (",%s", lc_cache_names (',')) : lc_cache_names (':');
    }
    cells = lc_zeroed ((size_t) lc.ncpus * n + 1, sizeof *cells);
    for (int i = 0; i < lc.ncpus; i++) {
        if (!lc_has (lc.possible, i) || (lc.present && !lc_has (lc.present, i)))
            continue;
        if (lc.online && ((lc.offline_only && lc_has (lc.online, i))
                          || (((parse && !lc.both && !lc.offline_only) || lc.online_only) && !lc_has (lc.online, i))))
            continue;
        for (size_t c = 0; c < n; c++) {
            char *cell = lc_cpu_cell (i, columns[c]);
            if (parse && !lc.list && columns[c] == COL_CACHE && lc.ncaches && lc.cpus[i].type)
                cell = lc_format (",%s", cell ? cell : "");
            cells[rows * n + c] = cell ? cell : parse ? "" : "-";
        }
        rows++;
    }
    if (!parse) {
        lc_table ("cpus", names, kinds, n, cells, rows);
        return;
    }
    fputs ("# The following is the parsable format, which can be fed to other\n"
           "# programs. Each different item in every column has an unique ID\n"
           "# starting usually from zero.\n# ", stdout);
    for (size_t c = 0; c < n; c++)
        printf ("%s%s", c ? "," : "", names[c]);
    for (size_t r = 0; r < rows; r++)
        for (size_t c = 0; c < n; c++)
            printf ("%s%s", c ? "," : "\n", cells[r * n + c]);
    putchar ('\n');
}

static char *
lc_unsigned (unsigned value)
{
    return value ? lc_format ("%u", value) : NULL;
}

static void
lc_show_caches (void)
{
    static const int usual[] = { COL_CNAME, COL_ONE_SIZE, COL_ALL_SIZE, COL_WAYS, COL_TYPE, COL_LEVEL,
                                 COL_SETS, COL_PHY, COL_LINE };
    int *columns;
    size_t n = lc_columns (lc_cache_columns, LC_NCACHE, usual, sizeof usual / sizeof *usual, &columns), rows = 0;
    char **names = lc_zeroed (n, sizeof *names), *kinds = xmalloc (n + 1), text[64];
    char **cells = lc_zeroed ((lc.ncaches + lc.ntold) * n + 1, sizeof *cells);
    for (size_t i = 0; i < n; i++) {
        names[i] = (char *) lc_cache_columns[columns[i]].name;
        kinds[i] = lc_cache_columns[columns[i]].kind;
    }
    for (size_t i = 0; i < lc.ncaches + lc.ntold; rows++) {
        const lc_cache *c = i < lc.ncaches ? &lc.caches[i] : &lc.told[i - lc.ncaches];
        size_t known = 0;
        while (!c->instances && known < lc.ncaches && strcmp (c->name, lc.caches[known].name))
            known++;
        if (!c->instances && known < lc.ncaches) {
            i++;
            rows--;
            continue;
        }
        long long size = 0;
        size_t j = i;
        if (!c->instances)
            j++;
        else
            for (; j < lc.ncaches && !strcmp (c->name, lc.caches[j].name); j++)
                size += lc.caches[j].size;
        for (size_t k = 0; k < n; k++) {
            char *cell = NULL;
            switch (columns[k]) {
            case COL_CNAME: cell = c->name; break;
            case COL_LEVEL: cell = c->level > 0 ? lc_format ("%d", c->level) : NULL; break;
            case COL_ONE_SIZE: cell = c->size ? savestring (lc_size_text (c->size, 0, text, sizeof text)) : NULL; break;
            case COL_ALL_SIZE: cell = size ? savestring (lc_size_text (size, 0, text, sizeof text)) : NULL; break;
            case COL_TYPE: cell = c->type; break;
            case COL_WAYS: cell = lc_unsigned (c->ways); break;
            case COL_ALLOC: cell = c->allocation; break;
            case COL_WRITE: cell = c->write; break;
            case COL_PHY: cell = lc_unsigned (c->partitions); break;
            case COL_SETS: cell = lc_unsigned (c->sets); break;
            case COL_LINE: cell = lc_unsigned (c->line); break;
            }
            cells[rows * n + k] = cell;
        }
        i = j;
    }
    lc_table ("caches", names, kinds, n, cells, rows);
}

/* ---- the command line ---- */

static void __attribute__ ((noreturn))
lc_try_help (void)
{
    fprintf (stderr, "Try '%s --help' for more information.\n", lc.prog);
    _exit (1);
}

static void
lc_help (void)
{
    if (!bos_gnu_help ("lscpu"))
        builtin_help ();
    fputs ("\nColumns for -e and -p:\n", stdout);
    for (size_t i = 0; i < LC_NCPU; i++)
        printf ("  %-14s  %s\n", lc_cpu_columns[i].name, lc_cpu_columns[i].help);
    fputs ("\nColumns for -C:\n", stdout);
    for (size_t i = 0; i < LC_NCACHE; i++)
        printf ("  %-14s  %s\n", lc_cache_columns[i].name, lc_cache_columns[i].help);
}

static void
lc_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "all", BOS_NO_ARG, 'a' }, { "online", BOS_NO_ARG, 'b' }, { "bytes", BOS_NO_ARG, 'B' },
        { "caches", BOS_OPT_ARG, 'C' }, { "offline", BOS_NO_ARG, 'c' }, { "help", BOS_NO_ARG, 'h' },
        { "extended", BOS_OPT_ARG, 'e' }, { "json", BOS_NO_ARG, 'J' }, { "parse", BOS_OPT_ARG, 'p' },
        { "raw", BOS_NO_ARG, 'r' }, { "sysroot", BOS_REQ_ARG, 's' }, { "physical", BOS_NO_ARG, 'y' },
        { "hex", BOS_NO_ARG, 'x' }, { "version", BOS_NO_ARG, 'V' },
        { "output-all", BOS_NO_ARG, BOS_OPT_FIRST }, { "hierarchic", BOS_OPT_ARG, BOS_OPT_FIRST + 1 },
        { NULL, 0, 0 }
    };
    WORD_LIST *list = NULL;
    for (int i = argc; --i > 0; )
        list = make_word_list (make_word (argv[i]), list);
    bos_getopt g;
    int c, which = 0, mode = 0;
    lc.tree = -1;
    bos_getopt_init (&g, lc.prog, "aBbC::ce::hJp::rs:xyV", longs, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == BOS_OPT_ERROR)
            _exit (1);
        if (strchr ("abc", c)) {
            if (which && which != c)
                lc_die ("mutually exclusive arguments: --all --online --offline");
            which = c;
        } else if (c < 128 && strchr ("Cep", c)) {
            if (mode && mode != c)
                lc_die ("mutually exclusive arguments: --caches --extended --parse");
            mode = c;
            lc.mode = c == 'C' ? LC_CACHES : c == 'e' ? LC_EXTENDED : LC_PARSE;
            if (g.optarg)
                lc.list = g.optarg + (*g.optarg == '=');
        }
        switch (c) {
        case 'a': lc.both = 1; break;
        case 'b': lc.online_only = 1; break;
        case 'c': lc.offline_only = 1; break;
        case 'B': lc.bytes = 1; break;
        case 'J': lc.json = 1; break;
        case 'r': lc.raw = 1; break;
        case 's': lc.root = g.optarg; break;
        case 'x': lc.hex = 1; break;
        case 'y': lc.physical = 1; break;
        case BOS_OPT_FIRST: lc.all_columns = 1; break;
        case BOS_OPT_FIRST + 1:
            if (!g.optarg || !strcmp (g.optarg, "always"))
                lc.tree = 1;
            else if (!strcmp (g.optarg, "never"))
                lc.tree = 0;
            else if (!strcmp (g.optarg, "auto"))
                lc.tree = -1;
            else
                lc_die ("unsupported --flat argument");
            break;
        case 'h': lc_help (); return;
        case 'V': puts ("lscpu from util-linux 2.41.5"); return;
        }
    }
    if (g.noperands) {
        fprintf (stderr, "%s: bad usage\n", lc.prog);
        lc_try_help ();
    }
    if (which && lc.mode == LC_SUMMARY)
        lc_die ("options --all, --online and --offline may only be used with options --extended or --parse.");
    if (lc.tree < 0)
        lc.tree = isatty (STDOUT_FILENO) != 0;
    lc_read_machine ();
    if (lc.mode == LC_SUMMARY)
        lc_show_summary ();
    else if (lc.mode == LC_CACHES)
        lc_show_caches ();
    else
        lc_show_cpus ();
}

/* In a process of its own: what it allocates goes when that ends. */
static void
lc_apart (int argc, char **argv)
{
    lc_main (argc, argv);
    if (fflush (stdout) || ferror (stdout))
        lc_die ("write error: %s", strerror (errno));
}

int
lscpu_builtin (WORD_LIST *list)
{
    memset (&lc, 0, sizeof lc);
    lc.prog = bos_shim_prog_name ("lscpu");
    return bos_run_apart (list, lc_apart);
}

char *lscpu_doc[] = {
    "Show what processors this machine has.",
    "",
    "Without an option it shows a summary. The other forms are tables with a row",
    "for each CPU (-e, -p) or for each kind of cache (-C); LIST names their",
    "columns, with commas, and +LIST adds columns to the usual ones.",
    "",
    "Options:",
    "  -e, --extended[=LIST]    a table of the CPUs",
    "  -p, --parse[=LIST]       the same for programs, with commas",
    "  -C, --caches[=LIST]      a table of the caches",
    "  -a, --all                -e, -p: online and offline CPUs; usual for -e",
    "  -b, --online             -e, -p: only online CPUs; usual for -p",
    "  -c, --offline            -e, -p: only offline CPUs",
    "      --output-all         -e, -p, -C: all columns",
    "  -r, --raw                -e, -C: do not align the columns",
    "  -J, --json               the summary or a table as JSON",
    "  -B, --bytes              sizes in bytes",
    "  -x, --hex                sets of CPUs as hexadecimal masks",
    "  -y, --physical           the numbers of the hardware, not those counted from 0",
    "  -s, --sysroot DIR        read DIR/proc and DIR/sys, of another machine",
    "      --hierarchic[=WHEN]  the summary in parts: always, never or auto",
    "  -V, --version            show the version",
    "  -h, --help               show this help",
    "",
    "Exit Status:",
    "0, or 1 for a wrong option or when the files cannot be read.",
    (char *) NULL
};

struct builtin lscpu_struct = {
    "lscpu", lscpu_builtin, BUILTIN_ENABLED, lscpu_doc, "lscpu [OPTION]...", 0
};
