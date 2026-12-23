/* SPDX-License-Identifier: MIT */
/* nstat: what the counters of the network protocols gained since the last
   time, as the nstat of iproute2 shows it. Written from the manual page, the
   files in /proc/net and observed behaviour.

   With -d one process stays and takes samples; nstat then asks it over an
   abstract socket with the name nstat and the number of the user, and gets
   the text of the history file with rates.

   Unlike Debian's: JSON has numbers above 32 bits in full, a counter that
   goes back gives no rate of 2^64, and a line with fewer numbers than names
   gives them to the first names.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <fnmatch.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "sampler.h"

struct ns_counter {
    char *name;
    unsigned long long value;
    double rate;
    int overflow;                       /* less than before */
};

struct ns_table {
    char source[256];                   /* the text after # */
    int mixed;                          /* more than one source */
    struct ns_counter *rows;
    size_t n, room;
};

static int ns_json, ns_pretty, ns_zeros;

/* ---- reading ---- */

/* A line that cannot be read. The number is the one Debian's nstat shows. */
static void ns_damaged (int) __attribute__ ((noreturn));
static void
ns_damaged (int place)
{
    fprintf (stderr, "nstat.c:%d: error parsing history file\n", place);
    sa_end (254);
}

static void
ns_add (struct ns_table *t, const char *prefix, const char *name, unsigned long long value, double rate)
{
    if (t->n == t->room) {
        t->room = t->room ? 2 * t->room : 512;
        t->rows = xrealloc (t->rows, t->room * sizeof *t->rows);
    }
    struct ns_counter *c = &t->rows[t->n++];
    c->name = xmalloc (strlen (prefix) + strlen (name) + 1);
    strcpy (stpcpy (c->name, prefix), name);
    c->value = value;
    c->rate = rate;
    c->overflow = 0;
}

/* Lines "NAME NUMBER [RATE]", and the source after a #. */
static void
ns_read_rows (struct ns_table *t, FILE *f)
{
    char *line = NULL, *end;
    size_t room = 0;
    while (getline (&line, &room, f) > 0) {
        line[strcspn (line, "\n")] = '\0';
        if (*line == '#') {
            if (!*t->source)
                snprintf (t->source, sizeof t->source, "%s", line + 1);
            else if (strcmp (t->source, line + 1))
                t->mixed = 1;
            continue;
        }
        char *name = line + strspn (line, " \t"), *after = name + strcspn (name, " \t");
        if (!*after)
            ns_damaged (129);
        *after++ = '\0';
        unsigned long long value = strtoull (after, &end, 10);
        if (end == after)
            ns_damaged (129);
        ns_add (t, "", name, value, strtod (end, NULL));
    }
    free (line);
}

/* Settings and states between the counters. */
static int
ns_no_counter (const char *prefix, const char *name)
{
    static const char *const ip[] = { "Forwarding", "DefaultTTL", NULL };
    static const char *const tcp[] = { "RtoAlgorithm", "RtoMin", "RtoMax", "MaxConn", "CurrEstab", NULL };
    const char *const *names = !strcmp (prefix, "Ip") ? ip : !strcmp (prefix, "Tcp") ? tcp : NULL;
    while (names && *names)
        if (!strcmp (*names++, name))
            return 1;
    return 0;
}

/* Pairs of lines: "PREFIX: NAME..." and "PREFIX: NUMBER...". */
static void
ns_read_pairs (struct ns_table *t, FILE *f)
{
    static const char blank[] = " \t\n";
    char *names = NULL, *numbers = NULL, *end;
    size_t names_room = 0, numbers_room = 0;
    while (getline (&names, &names_room, f) > 0) {
        char *colon = strchr (names, ':'), *rest = NULL;
        if (!colon)
            ns_damaged (182);
        if (getline (&numbers, &numbers_room, f) <= 0)
            ns_damaged (228);
        *colon = '\0';
        char *p = strchr (numbers, ':');
        if (!p || !p[1 + strspn (p + 1, blank)])
            ns_damaged (238);
        p++;
        for (char *name = strtok_r (colon + 1, blank, &rest); name; name = strtok_r (NULL, blank, &rest)) {
            unsigned long long value = 0;
            if (*(p += strspn (p, blank))) {
                value = strtoull (p, &end, 10);
                if (end == p)
                    ns_damaged (244);
                p = end + strcspn (end, blank);
            }
            if (!ns_no_counter (names, name))
                ns_add (t, names, name, value, 0);
        }
    }
    free (names);
    free (numbers);
}

static void
ns_read_kernel (struct ns_table *t)
{
    static const struct { const char *variable, *path; int pairs; } files[] = {
        { "PROC_NET_SCTP_SNMP", "sctp/snmp", 0 }, { "PROC_NET_SNMP", "snmp", 1 },
        { "PROC_NET_SNMP6", "snmp6", 0 }, { "PROC_NET_NETSTAT", "netstat", 1 },
    };
    const char *root = sa_setting ("PROC_ROOT");
    if (!root || !*root)
        root = "/proc";
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        const char *own = sa_setting (files[i].variable);
        char *path = xmalloc (strlen (root) + 32);
        sprintf (path, "%s/net/%s", root, files[i].path);
        FILE *f = fopen (own && *own ? own : path, "re");
        free (path);
        if (!f)
            continue;
        (files[i].pairs ? ns_read_pairs : ns_read_rows) (t, f);
        fclose (f);
    }
    if (!*t->source)
        strcpy (t->source, "kernel");
}

/* ---- writing ---- */

static void
ns_json_text (const char *text)
{
    putchar ('"');
    for (; *text; text++) {
        unsigned char c = (unsigned char) *text;
        if (c < 0x20)
            printf ("\\u%04x", c);
        else {
            if (c == '"' || c == '\\')
                putchar ('\\');
            putchar (c);
        }
    }
    putchar ('"');
}

static int
ns_wanted (const char *name, char **patterns, int n)
{
    for (int i = 0; i < n; i++)
        if (!fnmatch (patterns[i], name, FNM_CASEFOLD))
            return 1;
    return !n;
}

static void
ns_write (FILE *f, const struct ns_table *t, char **patterns, int n)
{
    int json = ns_json && f == stdout, some = 0;
    if (json) {
        printf (ns_pretty ? "{\n    " : "{");
        ns_json_text (t->source);
        printf (ns_pretty ? ": {" : ":{");
    } else
        fprintf (f, "#%s\n", t->source);
    for (size_t i = 0; i < t->n; i++) {
        const struct ns_counter *c = &t->rows[i];
        if ((!ns_zeros && !c->value && c->rate == 0) || !ns_wanted (c->name, patterns, n))
            continue;
        if (json) {
            if (some++)
                putchar (',');
            if (ns_pretty)
                fputs ("\n        ", stdout);
            ns_json_text (c->name);
            printf (ns_pretty ? ": %llu" : ":%llu", c->value);
        } else
            fprintf (f, "%-32s%-16llu%6.1f%s\n", c->name, c->value, c->rate, c->overflow ? " (overflow)" : "");
    }
    if (json)
        puts (!ns_pretty ? "}}" : some ? "\n    }\n}" : "}\n}");
}

/* ---- the process that takes samples ---- */

/* A new sample after MS milliseconds; WEIGHT is that of the new rate. */
static void
ns_sample (void *table, long long ms, double weight)
{
    struct ns_table *t = table, now = { .n = 0 };
    size_t next = 0;
    ns_read_kernel (&now);
    for (size_t i = 0; i < t->n; i++) {
        struct ns_counter *c = &t->rows[i];
        size_t j = next;
        while (j < now.n && strcmp (now.rows[j].name, c->name))
            j++;
        if (j == now.n)
            continue;
        next = j + 1;
        double gained = now.rows[j].value >= c->value ? (double) (now.rows[j].value - c->value) : 0;
        c->rate += weight * (gained * 1000 / (double) ms - c->rate);
        c->value = now.rows[j].value;
    }
    for (size_t i = 0; i < now.n; i++)
        free (now.rows[i].name);
    free (now.rows);
}

static void
ns_send (void *table, FILE *f)
{
    ns_write (f, table, NULL, 0);
}

/* ---- the history ---- */

static void
ns_subtract (struct ns_table *t, const struct ns_table *old)
{
    size_t next = 0;
    for (size_t i = 0; i < t->n; i++) {
        struct ns_counter *c = &t->rows[i];
        size_t j = next;
        while (j < old->n && strcmp (old->rows[j].name, c->name))
            j++;
        if (j == old->n)
            continue;
        next = j + 1;
        c->overflow = old->rows[j].value > c->value;
        c->value = c->overflow ? 0 : c->value - old->rows[j].value;
    }
}

/* ---- the command ---- */

static void ns_usage (void) __attribute__ ((noreturn));
static void
ns_usage (void)
{
    fflush (stdout);
    if (dup2 (2, 1) < 0 || !bos_gnu_help ("nstat"))
        fputs ("Usage: nstat [OPTION] [ PATTERN [ PATTERN ] ]\n", stderr);
    sa_end (255);
}

static void
ns_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "ignore", BOS_NO_ARG, 'a' }, { "scan", BOS_REQ_ARG, 'd' },
        { "nooutput", BOS_NO_ARG, 'n' }, { "json", BOS_NO_ARG, 'j' }, { "reset", BOS_NO_ARG, 'r' },
        { "noupdate", BOS_NO_ARG, 's' }, { "pretty", BOS_NO_ARG, 'p' }, { "interval", BOS_REQ_ARG, 't' },
        { "version", BOS_NO_ARG, 'V' }, { "zeros", BOS_NO_ARG, 'z' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    int absolute = 0, quiet = 0, reset = 0, keep = 0, interval = 0, constant = 60, c;
    ns_json = ns_pretty = ns_zeros = 0;
    sa_called = "nstat";
    bos_getopt g;
    bos_getopt_init (&g, "nstat", "h?vVzrnasd:t:jp", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': absolute = 1; break;
        case 'd': interval = atoi (g.optarg); break;
        case 'j': ns_json = 1; break;
        case 'n': quiet = 1; break;
        case 'p': ns_pretty = 1; break;
        case 'r': reset = 1; break;
        case 's': keep = 1; break;
        case 'z': ns_zeros = 1; break;
        case 't':
            constant = atoi (g.optarg);
            if (constant <= 0) {
                fputs ("nstat: invalid time constant divisor\n", stderr);
                sa_end (255);
            }
            break;
        case 'v': case 'V':
            puts ("nstat utility, iproute2-6.15.0");
            sa_end (0);
        default:
            ns_usage ();
        }

    if (interval > 0) {
        struct ns_table t = { .n = 0 };
        int s = sa_listen ();
        ns_read_kernel (&t);
        sa_detach (s);
        sa_describe (t.source, sizeof t.source, interval, constant);
        ns_zeros = 0;
        sa_serve (s, &t, interval, constant, ns_sample, ns_send);
    }

    FILE *history = sa_history ("NSTAT_HISTORY", &reset, absolute), *sampler;
    struct ns_table old = { .n = 0 }, now = { .n = 0 };
    ns_read_rows (&old, history);
    if ((sampler = sa_ask ())) {
        ns_read_rows (&now, sampler);
        fclose (sampler);
    } else
        ns_read_kernel (&now);
    int stale = old.mixed || (*old.source && strcmp (old.source, now.source));
    if (stale)
        fputs ("nstat: history is stale, ignoring it.\n", stderr);

    /* The history gets the absolute numbers, whatever is shown. */
    if (!keep) {
        rewind (history);
        if (ftruncate (fileno (history), 0) < 0)
            sa_fail ("ftruncate");
        ns_write (history, &now, NULL, 0);
        fflush (history);
    }
    if (!quiet) {
        if (!absolute && !stale)
            ns_subtract (&now, &old);
        ns_write (stdout, &now, g.operands, g.noperands);
    }
    fclose (history);
    sa_end (0);
}

int
nstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ns_main);
}

char *nstat_doc[] = {
    "Show what the counters of the network protocols gained.",
    "",
    "Counts from the last call on, whose numbers are kept in a history file",
    "(NSTAT_HISTORY, or /tmp/.nstat.uUID). With a PATTERN only counters whose",
    "name fits it, large and small letters alike.",
    "",
    "  -a, --ignore           show the full numbers, not what was gained",
    "  -s, --noupdate         leave the history file as it is",
    "  -n, --nooutput         only update the history file",
    "  -r, --reset            forget the history first",
    "  -z, --zeros            show counters at zero too",
    "  -j, --json             write JSON",
    "  -p, --pretty           with -j: with line breaks",
    "  -d, --scan SECONDS     stay in the background and take a sample every",
    "                         SECONDS; nstat then shows rates too",
    "  -t, --interval SECONDS with -d: average the rates over this time (60)",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0 when all went well, 255 after an error, 254 when a file cannot be read.",
    (char *) NULL
};

struct builtin nstat_struct = {
    "nstat", nstat_builtin, BUILTIN_ENABLED, nstat_doc,
    "nstat [-anrszjp] [-d SECONDS] [-t SECONDS] [PATTERN]...", 0
};
