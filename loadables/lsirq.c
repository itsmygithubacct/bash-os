/* SPDX-License-Identifier: MIT */
/* lsirq: the counters of interrupts. Written for bash-os from lsirq(1),
   proc_interrupts(5) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"
#include "util-size.h"

enum { LI_IRQ, LI_TOTAL, LI_NAME, LI_COUNT };

static const struct lo_col li_cols[LI_COUNT] = {
    { "IRQ", 0, TT_RIGHT, NULL }, { "TOTAL", 0, TT_RIGHT | TT_NUMBER, NULL }, { "NAME", 0, TT_TRUNC, NULL }
};

typedef struct { char *irq, *name; uint64_t total; int place; } li_row;

static WORD_LIST *li_words;
static const char *li_prog;
static int li_sort;

static int
li_order (const void *p, const void *q)
{
    const li_row *a = p, *b = q;
    if (li_sort == LI_TOTAL && a->total != b->total)
        return a->total > b->total ? -1 : 1;
    if (li_sort == LI_IRQ)
        return strverscmp (a->irq, b->irq);
    int c = strcmp (a->name, b->name);
    return c ? c : a->place < b->place ? -1 : a->place > b->place;
}

/* A list such as 0-3,5,8-15:2 into SET; the number of its last CPU, or -1. */
static int
li_cpus (const char *s, unsigned char **set)
{
    int size = 0;
    *set = NULL;
    for (;;) {
        char *end;
        long a, b, step = 1;
        if (!isdigit ((unsigned char) *s))
            return -1;
        errno = 0;
        a = b = strtol (s, &end, 10);
        if (*end == '-') {
            if (!isdigit ((unsigned char) end[1]))
                return -1;
            b = strtol (end + 1, &end, 10);
            if (*end == ':') {
                if (!isdigit ((unsigned char) end[1]))
                    return -1;
                step = strtol (end + 1, &end, 10);
            }
        }
        if (errno || a > b || step < 1 || (*end && *end != ','))
            return -1;
        /* More CPUs than a kernel can have. */
        if (b >= 1 << 16)
            b = (1 << 16) - 1;
        if (step > b)
            step = b + 1;
        if (b >= size) {
            *set = xrealloc (*set, (size_t) b + 1);
            memset (*set + size, 0, (size_t) (b + 1 - size));
            size = (int) b + 1;
        }
        for (long i = a; i <= b; i += step)
            (*set)[i] = 1;
        if (!*end)
            return size ? size - 1 : 0;
        s = end + 1;
    }
}

static const char *
li_soft_name (const char *irq)
{
    static const char *const names[][2] = {
        { "HI", "high priority tasklet softirq" }, { "TIMER", "timer softirq" },
        { "NET_TX", "network transmit softirq" }, { "NET_RX", "network receive softirq" },
        { "BLOCK", "block device softirq" }, { "IRQ_POLL", "IO poll softirq" },
        { "TASKLET", "normal priority tasklet softirq" }, { "SCHED", "schedule softirq" },
        { "HRTIMER", "high resolution timer softirq" }, { "RCU", "RCU softirq" }
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strcmp (irq, names[i][0]))
            return names[i][1];
    return irq;
}

/* One space for each run of blanks, none at the ends. */
static void
li_squeeze (char *s)
{
    char *to = s;
    for (char *p = s; *p; p++)
        if (!isspace ((unsigned char) *p))
            *to++ = *p;
        else if (to > s && to[-1] != ' ')
            *to++ = ' ';
    if (to > s && to[-1] == ' ')
        to--;
    *to = '\0';
}

static int
li_read (const char *path, int soft, const unsigned char *set, int last, li_row **rows, int *n)
{
    FILE *f = fopen (path, "re");
    char *line = NULL;
    size_t room = 0;
    int cpus = 0;
    if (!f) {
        builtin_error ("cannot open %s: %s", path, strerror (errno));
        return -1;
    }
    if (getline (&line, &room, f) < 0) {
        builtin_error ("cannot read %s", path);
        fclose (f);
        free (line);
        return -1;
    }
    for (char *p = line; (p = strstr (p, "CPU")); p += 3)
        cpus++;
    while (getline (&line, &room, f) >= 0) {
        char *p = strchr (line, ':');
        if (!p)
            continue;
        *p++ = '\0';
        *rows = xrealloc (*rows, (size_t) (*n + 1) * sizeof **rows);
        li_row *r = *rows + *n;
        char *irq = line + strspn (line, " \t");
        r->irq = savestring (irq);
        r->total = 0;
        r->place = *n;
        for (int i = 0; i < cpus; i++) {
            char *end;
            p += strspn (p, " \t");
            unsigned long long v = strtoull (p, &end, 10);
            if (end == p)
                break;
            if (!set || (i <= last && set[i]))
                r->total += v;
            p = end;
        }
        li_squeeze (p);
        r->name = savestring (soft ? li_soft_name (irq) : p);
        ++*n;
    }
    free (line);
    fclose (f);
    return 0;
}

static void
li_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "json", BOS_NO_ARG, 'J' }, { "pairs", BOS_NO_ARG, 'P' }, { "noheadings", BOS_NO_ARG, 'n' },
        { "output", BOS_REQ_ARG, 'o' }, { "threshold", BOS_REQ_ARG, 't' }, { "cpu-list", BOS_REQ_ARG, 'C' },
        { "sort", BOS_REQ_ARG, 's' }, { "softirq", BOS_NO_ARG, 'S' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    struct bos_columns cols;
    struct tt t = { .title = "interrupts" };
    const char *list = NULL, *cpus = NULL;
    unsigned char *set = NULL;
    uint64_t most = 0;
    li_row *rows = NULL;
    int option, form = 0, soft = 0, last = 0, n = 0;
    bos_getopt g;
    (void) argc;
    (void) argv;
    li_sort = LI_TOTAL;
    lo_all (&cols, LI_COUNT);
    bos_getopt_init (&g, li_prog, "JPno:t:C:s:SVh", longs, li_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && lo_exclusive (&form, option, "JP", longs))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'J': t.mode = TT_JSON; break;
        case 'P': t.mode = TT_PAIRS; break;
        case 'n': t.no_heads = 1; break;
        case 'o': list = g.optarg; break;
        case 't': {
            int error = bashos_parse_size (g.optarg, &most);
            if (error) {
                builtin_error ("error: --threshold: '%s': %s", g.optarg, strerror (-error));
                _exit (EXECUTION_FAILURE);
            }
            break;
        }
        case 'C': cpus = g.optarg; break;
        case 's':
            for (li_sort = 0; li_sort < LI_COUNT && strcasecmp (g.optarg, li_cols[li_sort].name);)
                li_sort++;
            if (li_sort == LI_COUNT) {
                builtin_error ("unsupported column name to sort output");
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'S': soft = 1; break;
        case 'V':
            puts ("lsirq from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lsirq"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (list && lo_select (&cols, list, li_cols, LI_COUNT))
        _exit (EXECUTION_FAILURE);
    if (cpus && (last = li_cpus (cpus, &set)) < 0) {
        builtin_error ("failed to parse CPU list: %s", cpus);
        _exit (EXECUTION_FAILURE);
    }
    if (li_read (soft ? "/proc/softirqs" : "/proc/interrupts", soft, set, last, &rows, &n))
        _exit (EXECUTION_FAILURE);
    if (n)
        qsort (rows, (size_t) n, sizeof *rows, li_order);
    lo_table (&t, &cols, li_cols);
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    for (int i = 0; i < n; i++) {
        int row = rows[i].total < most ? -1 : tt_add (&t, -1);
        for (int c = 0; row >= 0 && c < cols.count; c++) {
            char number[24];
            snprintf (number, sizeof number, "%ju", (uintmax_t) rows[i].total);
            t.row[row].cell[c] = strdup (cols.index[c] == LI_IRQ ? rows[i].irq : cols.index[c] == LI_NAME ? rows[i].name
                                         : number);
        }
    }
    tt_print (&t);
}

int
lsirq_builtin (WORD_LIST *list)
{
    li_prog = bos_shim_prog_name ("lsirq");
    li_words = list;
    return bos_run_apart_output (list, li_main);
}

char *lsirq_doc[] = {
    "Show how often each interrupt came, the most frequent first.",
    "",
    "Options:",
    "  -S, --softirq        the software interrupts",
    "  -C, --cpu-list LIST  only count for these CPUs, as in 0-3,8",
    "  -t, --threshold N    only those that came N times, with K, M, G...",
    "  -s, --sort COLUMN    sort by IRQ, TOTAL or NAME",
    "  -o, --output LIST    these columns; with + in front, besides the usual",
    "                       ones",
    "  -J, --json           print JSON",
    "  -P, --pairs          print NAME=\"value\" pairs",
    "  -n, --noheadings     print no line with the names of the columns",
    "  -h, --help           show this help",
    "  -V, --version        show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin lsirq_struct = {
    "lsirq", lsirq_builtin, BUILTIN_ENABLED, lsirq_doc,
    "lsirq [-JPnS] [-C LIST] [-t N] [-s COLUMN] [-o LIST]", 0
};
