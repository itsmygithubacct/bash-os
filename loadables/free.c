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

/* The error for an option without its argument: WORD, or letter C of a
   group. */
static void
bf_missing_arg (const char *word, int c)
{
    if (word && word[1] == '-')
        builtin_error ("option '%s' requires an argument", word);
    else
        builtin_error ("option requires an argument -- '%c'", word ? word[1] : c);
    bos_shim_procps_usage (NULL, 0, "[options]", "1", "free");
}

int
free_builtin (WORD_LIST *list)
{
    /* --help first: the shell's GNU help (bos-gnu-help.h), also when run by
       timeout or env. */
    if (list && list->word && strcmp (list->word->word, "--help") == 0
        && bos_gnu_help ("free"))
        return EXECUTION_SUCCESS;
    bf_unit u = BF_K;
    int units = 0;
    bf_lohi = bf_comm = 0;
    int human = 0;
    int si = 0;
    int total = 0;
    int wide = 0;
    int line = 0;
    int repeat = 0;
    int count_set = 0;
    unsigned int count = 1;
    struct timespec seconds = { 1, 0 };
    while (list && list->word->word[0] == '-') {
        const char *w = list->word->word;
        if (!strcmp (w, "--help")) { builtin_help (); return EXECUTION_SUCCESS; }
        else if (!strcmp (w, "--version")) {
            puts ("free (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        }
        else if (!strcmp (w, "--si")) { si = 1; }
        else if (!strcmp (w, "--human")) { human = 1; }
        else if (!strcmp (w, "--bytes")) { if (bf_set_unit (&u, &units, BF_B) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--kibi")) { if (bf_set_unit (&u, &units, BF_K) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--mebi")) { if (bf_set_unit (&u, &units, BF_M) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--gibi")) { if (bf_set_unit (&u, &units, BF_G) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--total")) { total = 1; }
        else if (!strcmp (w, "--wide")) { wide = 1; }
        else if (!strcmp (w, "--line")) { line = 1; }
        else if (!strcmp (w, "--kilo")) { if (bf_set_unit (&u, &units, BF_K) < 0) return EXECUTION_FAILURE; si = 1; }
        else if (!strcmp (w, "--mega")) { if (bf_set_unit (&u, &units, BF_M) < 0) return EXECUTION_FAILURE; si = 1; }
        else if (!strcmp (w, "--giga")) { if (bf_set_unit (&u, &units, BF_G) < 0) return EXECUTION_FAILURE; si = 1; }
        else if (!strcmp (w, "--tera")) { if (bf_set_unit (&u, &units, BF_T) < 0) return EXECUTION_FAILURE; si = 1; }
        else if (!strcmp (w, "--peta")) { if (bf_set_unit (&u, &units, BF_P) < 0) return EXECUTION_FAILURE; si = 1; }
        else if (!strcmp (w, "--tebi")) { if (bf_set_unit (&u, &units, BF_T) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--pebi")) { if (bf_set_unit (&u, &units, BF_P) < 0) return EXECUTION_FAILURE; }
        else if (!strcmp (w, "--lohi")) { bf_lohi = 1; }
        else if (!strcmp (w, "--committed")) { bf_comm = 1; }
        else if (!strcmp (w, "-s") || !strcmp (w, "--seconds")) {
            if (list->next == NULL) {
                bf_missing_arg (w, 0);
                return EXECUTION_FAILURE;
            }
            list = list->next;
            if (bf_seconds_arg (list->word->word, &seconds) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
        }
        else if (!strcmp (w, "-c") || !strcmp (w, "--count")) {
            if (list->next == NULL) {
                bf_missing_arg (w, 0);
                return EXECUTION_FAILURE;
            }
            list = list->next;
            if (bf_count_arg (list->word->word, &count) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
            count_set = 1;
        }
        else if (!strncmp (w, "-s", 2) && w[2] != '\0') {
            if (bf_seconds_arg (w + 2, &seconds) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
        }
        else if (!strncmp (w, "--seconds=", 10)) {
            if (bf_seconds_arg (w + 10, &seconds) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
        }
        else if (!strncmp (w, "-c", 2) && w[2] != '\0') {
            if (bf_count_arg (w + 2, &count) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
            count_set = 1;
        }
        else if (!strncmp (w, "--count=", 8)) {
            if (bf_count_arg (w + 8, &count) < 0)
                return EXECUTION_FAILURE;
            repeat = 1;
            count_set = 1;
        }
        else if (w[0] == '-' && w[1] != '-' && w[1] != '\0') {
            for (size_t i = 1; w[i] != '\0'; i++) {
                switch (w[i]) {
                    case 'h': human = 1; break;
                    case 'V':
                        puts ("free (bash-os) 1.0");
                        return EXECUTION_SUCCESS;
                    case 'b': if (bf_set_unit (&u, &units, BF_B) < 0) return EXECUTION_FAILURE; break;
                    case 'k': if (bf_set_unit (&u, &units, BF_K) < 0) return EXECUTION_FAILURE; break;
                    case 'm': if (bf_set_unit (&u, &units, BF_M) < 0) return EXECUTION_FAILURE; break;
                    case 'g': if (bf_set_unit (&u, &units, BF_G) < 0) return EXECUTION_FAILURE; break;
                    case 't': total = 1; break;
                    case 'w': wide = 1; break;
                    case 'L': line = 1; break;
                    case 'l': bf_lohi = 1; break;
                    case 'v': bf_comm = 1; break;
                    case 's':
                        if (w[i + 1] != '\0') {
                            if (bf_seconds_arg (w + i + 1, &seconds) < 0)
                return EXECUTION_FAILURE;
                        } else {
                            if (list->next == NULL) {
                                bf_missing_arg (NULL, 's');
                                return EXECUTION_FAILURE;
                            }
                            list = list->next;
                            if (bf_seconds_arg (list->word->word, &seconds) < 0)
                return EXECUTION_FAILURE;
                        }
                        repeat = 1;
                        i = strlen (w) - 1;
                        break;
                    case 'c':
                        if (w[i + 1] != '\0') {
                            if (bf_count_arg (w + i + 1, &count) < 0)
                return EXECUTION_FAILURE;
                        } else {
                            if (list->next == NULL) {
                                bf_missing_arg (NULL, 'c');
                                return EXECUTION_FAILURE;
                            }
                            list = list->next;
                            if (bf_count_arg (list->word->word, &count) < 0)
                return EXECUTION_FAILURE;
                        }
                        repeat = 1;
                        count_set = 1;
                        i = strlen (w) - 1;
                        break;
                    default:
                        bos_shim_procps_usage (w, w[i], "[options]", "1", "free");
                        return EXECUTION_FAILURE;
                }
            }
        }
        else {
            bos_shim_procps_usage (w, w[1], "[options]", "1", "free");
            return EXECUTION_FAILURE;
        }
        list = list->next;
    }

    if (list != NULL) {
        bos_shim_procps_usage (NULL, 0, "[options]", "1", "free");
        return EXECUTION_FAILURE;
    }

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
