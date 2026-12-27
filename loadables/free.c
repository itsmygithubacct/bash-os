/* bashfree.c — free(1) via /proc/meminfo.
 *
 *   bashfree [-h] [-V] [--si] [-b] [-k] [-m] [-g] [-t] [-w] [-L] [-s SECONDS] [-c COUNT]
 *
 *   -h   human-readable (auto-scale to k/M/G)
 *   -V   print version and exit
 *   --si use powers of 1000 instead of 1024
 *   -b   bytes
 *   -k   kibibytes (default)
 *   -m   mebibytes
 *   -g   gibibytes
 *   -t   show total memory + swap line
 *   -w   wide output with separate buffers/cache columns
 *   -L   line output: SwapUse/CachUse/MemUse/MemFree (procps free)
 *   -s   repeat printing every SECONDS seconds
 *   -c   repeat printing COUNT times
 *
 * Output mirrors free(1):
 *               total       used       free     shared  buff/cache  available
 *   Mem:        ...
 *   Swap:       ...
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
#include <limits.h>
#include <time.h>
#include <math.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "utility-signal.h"

typedef enum { BF_K, BF_B, BF_M, BF_G, BF_T, BF_P } bf_unit;

/* -l/--lohi and -v/--committed (guest pass 63, G271). */
static int bf_lohi, bf_comm;

typedef struct {
    long long total, free, available, buffers, cached, shared, sreclaimable;
    long long swap_total, swap_free;
    long long high_total, high_free, commit_limit, committed;
} bf_meminfo;

static const char *
bf_proc_path (const char *name, char *buf, size_t bufsz)
{
    const char *root = getenv ("BASHOS_PROC_ROOT");

    if (root && *root) {
        snprintf (buf, bufsz, "%s/%s", root, name);
        return buf;
    }
    snprintf (buf, bufsz, "/proc/%s", name);
    return buf;
}

static int
bf_read_meminfo (bf_meminfo *m)
{
    char path[512];
    int fd = open (bf_proc_path ("meminfo", path, sizeof path), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[8192];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    /* Each line: "Name:     1234 kB". Values are KiB. */
    struct { const char *key; long long *target; } map[] = {
        { "MemTotal:",     &m->total     },
        { "MemFree:",      &m->free      },
        { "MemAvailable:", &m->available },
        { "Buffers:",      &m->buffers   },
        { "Cached:",       &m->cached    },
        { "Shmem:",        &m->shared    },
        { "SReclaimable:",  &m->sreclaimable },
        { "SwapTotal:",    &m->swap_total },
        { "SwapFree:",     &m->swap_free  },
        { "HighTotal:",    &m->high_total },
        { "HighFree:",     &m->high_free  },
        { "CommitLimit:",  &m->commit_limit },
        { "Committed_AS:", &m->committed  },
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
        char *p = buf;
        size_t keylen = strlen (map[i].key);
        while (p && strncmp (p, map[i].key, keylen) != 0) {
            p = strchr (p, '\n');
            if (p) p++;
        }
        if (p) {
            p += strlen (map[i].key);
            *map[i].target = strtol (p, NULL, 10);
        }
    }
    return 0;
}

static void
bf_print_val (long long kib, bf_unit u, int human, int si)
{
    double bytes;

    if (human) {
        char hb[64];
        double v = (double) kib * 1024.0;
        int i;
        snprintf (hb, sizeof hb, "%.0fB", v);
        if (strlen (hb) > 4) {
            for (i = 1; i <= 5; i++) {
                const char unit = "B K M G T P"[2 * i];
                v /= si ? 1000.0 : 1024.0;
                snprintf (hb, sizeof hb, "%.1f%c%s", (double)(float)v,
                          unit, si ? "" : "i");
                if (strlen (hb) <= (size_t)(si ? 4 : 5)) break;
                snprintf (hb, sizeof hb, "%.0f%c%s", (double)(long long)v,
                          unit, si ? "" : "i");
                if (strlen (hb) <= (size_t)(si ? 4 : 5)) break;
            }
        }
        printf ("%11s", hb);
        return;
    }

    bytes = (double) kib * 1024.0;
    switch (u) {
        case BF_B: printf ("%11lld", kib * 1024LL); break;
        case BF_M:
            printf ("%11lld", si ? (long long)(bytes / 1000000.0) : kib / 1024LL);
            break;
        case BF_G:
            printf ("%11lld", si ? (long long)(bytes / 1000000000.0) : kib / 1024LL / 1024LL);
            break;
        case BF_T:
            printf ("%11lld", si ? (long long)(bytes / 1e12) : kib / 1024LL / 1024LL / 1024LL);
            break;
        case BF_P:
            printf ("%11lld", si ? (long long)(bytes / 1e15) : kib / 1024LL / 1024LL / 1024LL / 1024LL);
            break;
        case BF_K:
        default:
            printf ("%11lld", si ? (long long)(bytes / 1000.0) : kib);
            break;
    }
}

static int
bf_parse_count (const char *s, unsigned int *out)
{
    char *end = NULL;
    unsigned long v;

    if (s == NULL || *s == '\0')
        return -1;

    errno = 0;
    v = strtoul (s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > UINT_MAX)
        return -1;

    *out = (unsigned int)v;
    return 0;
}

static int
bf_parse_seconds (const char *s, struct timespec *out)
{
    char *end;
    double seconds;
    if (!s || !*s) return -1;
    errno = 0;
    seconds = strtod (s, &end);
    if (errno || *end || end == s || !isfinite (seconds) ||
        seconds < 0.000001 || seconds > 9e15)
        return -1;
    out->tv_sec = (time_t) seconds;
    out->tv_nsec = (long)((seconds - out->tv_sec) * 1000000) * 1000;
    return 0;
}

static int
bf_print_snapshot (bf_unit u, int human, int si, int total, int wide, int line)
{
    bf_meminfo m = { 0 };
    long long used, cache, buff_cache, swap_used;

    if (bf_read_meminfo (&m) < 0) {
        builtin_error ("read /proc/meminfo: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }

    /* procps free(1) leaves Shmem inside buff/cache and the wide cache
       column: Buffers + Cached + SReclaimable. used stays MemTotal -
       MemAvailable when available is present. */
    cache = m.cached + m.sreclaimable;
    if (cache < 0)
        cache = 0;
    buff_cache = m.buffers + cache;
    if (buff_cache < 0)
        buff_cache = 0;
    if (m.available == 0 || m.available > m.total)
        m.available = m.free;
    used = m.total - m.available;
    swap_used = m.swap_total > m.swap_free ? m.swap_total - m.swap_free : 0;

    if (line) {
        /* Debian procps free(1) -L/--line prints four fixed labels and
           11-wide values on one row. Keep the leading space in " MemUse". */
        printf ("SwapUse "); bf_print_val (swap_used, u, human, si);
        printf (" CachUse "); bf_print_val (buff_cache, u, human, si);
        printf ("  MemUse "); bf_print_val (used, u, human, si);
        printf (" MemFree "); bf_print_val (m.free, u, human, si);
        putchar (' ');
        putchar ('\n');
        return EXECUTION_SUCCESS;
    }

    /* 15-space indent + 9-wide labels align the columns with the %11 values,
       matching procps free (label width HC_WIDTH=9, first %11, then " %11"). */
    if (wide)
        printf ("               total        used        free      shared     buffers       cache   available\n");
    else
        printf ("               total        used        free      shared  buff/cache   available\n");
    printf ("Mem:     "); bf_print_val (m.total, u, human, si);
    printf (" "); bf_print_val (used, u, human, si);
    printf (" "); bf_print_val (m.free, u, human, si);
    printf (" "); bf_print_val (m.shared, u, human, si);
    if (wide) {
        printf (" "); bf_print_val (m.buffers, u, human, si);
        printf (" "); bf_print_val (cache, u, human, si);
    } else {
        printf (" "); bf_print_val (buff_cache, u, human, si);
    }
    printf (" "); bf_print_val (m.available, u, human, si);
    putchar ('\n');

    if (bf_lohi) {
        long long low_total = m.total - m.high_total, low_free = m.free - m.high_free;
        printf ("Low:     "); bf_print_val (low_total, u, human, si);
        printf (" "); bf_print_val (low_total - low_free, u, human, si);
        printf (" "); bf_print_val (low_free, u, human, si);
        putchar ('\n');
        printf ("High:    "); bf_print_val (m.high_total, u, human, si);
        printf (" "); bf_print_val (m.high_total - m.high_free, u, human, si);
        printf (" "); bf_print_val (m.high_free, u, human, si);
        putchar ('\n');
    }

    printf ("Swap:    "); bf_print_val (m.swap_total, u, human, si);
    printf (" "); bf_print_val (swap_used, u, human, si);
    printf (" "); bf_print_val (m.swap_free, u, human, si);
    putchar ('\n');

    if (total) {
        printf ("Total:   "); bf_print_val (m.total + m.swap_total, u, human, si);
        printf (" "); bf_print_val (used + swap_used, u, human, si);
        printf (" "); bf_print_val (m.free + m.swap_free, u, human, si);
        putchar ('\n');
    }
    if (bf_comm) {
        printf ("Comm:    "); bf_print_val (m.commit_limit, u, human, si);
        printf (" "); bf_print_val (m.committed, u, human, si);
        printf (" "); bf_print_val (m.commit_limit - m.committed, u, human, si);
        putchar ('\n');
    }

    return EXECUTION_SUCCESS;
}

/* One unit may be given once. */
static int
bf_set_unit (bf_unit *u, int *units, bf_unit to)
{
    if (++*units > 1) {
        builtin_error ("Multiple unit options don't make sense.");
        return -1;
    }
    *u = to;
    return 0;
}

static int
bf_seconds_arg (const char *s, struct timespec *seconds)
{
    if (bf_parse_seconds (s, seconds) == 0)
        return 0;
    char *end;
    double v = strtod (s, &end);
    if (end != s && !*end && v <= 0)
        builtin_error ("seconds argument `%s' is not positive number", s);
    else
        builtin_error ("seconds argument failed: '%s': %s", s, strerror (EINVAL));
    return -1;
}

static int
bf_count_arg (const char *s, unsigned int *count)
{
    if (bf_parse_count (s, count) == 0)
        return 0;
    char *end;
    strtol (s, &end, 10);
    if (end != s && !*end)
        builtin_error ("failed to parse count argument: '%s': %s", s, strerror (ERANGE));
    else
        builtin_error ("failed to parse count argument: '%s'", s);
    return -1;
}

/* What procps programs say after an error in their options. */
static int
bf_usage (bos_getopt *g)
{
    bos_getopt_free (g);
    bos_shim_procps_usage (NULL, 0, "[options]", "1", "free");
    return EXECUTION_FAILURE;
}

int
free_builtin (WORD_LIST *list)
{
    /* The long options that name a unit; the letters are those of bf_unit
       from here on, and the first five count in thousands. */
    enum { KILO = BOS_OPT_FIRST, MEGA, GIGA, TERA, PETA, TEBI, PEBI, SI };
    static const struct bos_longopt longopts[] = {
        { "bytes", BOS_NO_ARG, 'b' },
        { "kilo", BOS_NO_ARG, KILO },
        { "mega", BOS_NO_ARG, MEGA },
        { "giga", BOS_NO_ARG, GIGA },
        { "tera", BOS_NO_ARG, TERA },
        { "peta", BOS_NO_ARG, PETA },
        { "kibi", BOS_NO_ARG, 'k' },
        { "mebi", BOS_NO_ARG, 'm' },
        { "gibi", BOS_NO_ARG, 'g' },
        { "tebi", BOS_NO_ARG, TEBI },
        { "pebi", BOS_NO_ARG, PEBI },
        { "human", BOS_NO_ARG, 'h' },
        { "si", BOS_NO_ARG, SI },
        { "lohi", BOS_NO_ARG, 'l' },
        { "line", BOS_NO_ARG, 'L' },
        { "total", BOS_NO_ARG, 't' },
        { "committed", BOS_NO_ARG, 'v' },
        { "seconds", BOS_REQ_ARG, 's' },
        { "count", BOS_REQ_ARG, 'c' },
        { "wide", BOS_NO_ARG, 'w' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, 'V' },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    bf_unit u = BF_K;
    int c, units = 0, human = 0, si = 0, total = 0, wide = 0, line = 0;
    int repeat = 0, count_set = 0, wrong = 0;
    unsigned int count = 1;
    struct timespec seconds = { 1, 0 };

    bf_lohi = bf_comm = 0;
    bos_getopt_init (&g, "free", "bkmghlLtvs:c:wV", longopts, list);
    g.no_hint = 1;
    while (!wrong && (c = bos_getopt_next (&g)) != -1) {
        if (c >= KILO && c <= PETA) si = 1;
        switch (c) {
        case 'b': wrong = bf_set_unit (&u, &units, BF_B); break;
        case KILO:
        case 'k': wrong = bf_set_unit (&u, &units, BF_K); break;
        case MEGA:
        case 'm': wrong = bf_set_unit (&u, &units, BF_M); break;
        case GIGA:
        case 'g': wrong = bf_set_unit (&u, &units, BF_G); break;
        case TERA:
        case TEBI: wrong = bf_set_unit (&u, &units, BF_T); break;
        case PETA:
        case PEBI: wrong = bf_set_unit (&u, &units, BF_P); break;
        case 'h': human = 1; break;
        case SI: si = 1; break;
        case 'l': bf_lohi = 1; break;
        case 'L': line = 1; break;
        case 't': total = 1; break;
        case 'v': bf_comm = 1; break;
        case 'w': wide = 1; break;
        case 's':
            wrong = bf_seconds_arg (g.optarg, &seconds);
            repeat = 1;
            break;
        case 'c':
            wrong = bf_count_arg (g.optarg, &count);
            repeat = count_set = 1;
            break;
        case BOS_OPT_HELP:
            bos_getopt_free (&g);
            if (!bos_gnu_help ("free")) builtin_help ();
            return EXECUTION_SUCCESS;
        case 'V':
            bos_getopt_free (&g);
            puts ("free (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        default:
            return bf_usage (&g);
        }
    }
    if (!wrong && g.noperands)
        return bf_usage (&g);
    bos_getopt_free (&g);
    if (wrong)
        return EXECUTION_FAILURE;

    for (unsigned int i = 0; ; i++) {
        int rc = bf_print_snapshot (u, human, si, total, wide, line);
        if (rc != EXECUTION_SUCCESS)
            return rc;
        if (count_set && i + 1 >= count)
            break;
        if (!repeat)
            break;
        putchar ('\n');
        fflush (stdout);
        {
            struct timespec remaining = seconds;
            while (nanosleep (&remaining, &remaining) < 0 && errno == EINTR
                   && !bos_program_is_dead ())
                ;
            if (bos_program_is_dead ())
                break;
        }
    }

    return EXECUTION_SUCCESS;
}

char *free_doc[] = {
    "Show memory usage from /proc/meminfo.",
    "",
    "    bashfree [-hbkmgVLtw] [--si] [--help|--version] [-s SECONDS|--seconds SECONDS] [-c COUNT|--count COUNT]",
    "",
    "    -h   human-readable (auto-scale K/M/G)",
    "    -V   print version and exit",
    "    --si use powers of 1000 instead of 1024",
    "    -b   bytes",
    "    -k   kibibytes (default)",
    "    -m   mebibytes",
    "    -g   gibibytes",
    "    -t   show total memory + swap line",
    "    -w   wide output with separate buffers/cache columns",
    "    -L   line output: SwapUse/CachUse/MemUse/MemFree",
    "    -s   repeat printing every SECONDS seconds",
    "    -c   repeat printing COUNT times",
    "",
    "Output: Mem (total / used / free / shared / buff_cache / available),",
    "Swap (total / used / free), and optional Total with -t.",
    (char *)NULL
};

struct builtin bashfree_struct = {
    "bashfree",
    free_builtin,
    BUILTIN_ENABLED,
    free_doc,
    "bashfree [-hbkmgVLtw] [--si] [--help|--version] [-s SECONDS|--seconds SECONDS] [-c COUNT|--count COUNT]",
    0
};
