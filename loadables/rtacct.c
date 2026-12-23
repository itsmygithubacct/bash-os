/* SPDX-License-Identifier: MIT */
/* rtacct: what each routing realm sent and received since the last time, as
   the rtacct of iproute2 shows it. Written from the manual page, the layout
   of /proc/net/rt_acct in the kernel and observed behaviour.

   With -d one process stays and takes samples; rtacct then asks it over an
   abstract socket and gets the numbers with rates. Debian's sampler goes on
   showing the numbers it began with; this one shows the new ones.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <sys/file.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "sampler.h"

enum { RA_REALMS = 256, RA_KINDS = 4 };

/* The history file, as Debian's rtacct writes it. */
struct ra_table {
    uint32_t kernel[RA_REALMS][RA_KINDS];
    uint64_t value[RA_REALMS][RA_KINDS];
    double rate[RA_REALMS][RA_KINDS];
    char source[128];
};

/* ---- names ---- */

static char *ra_names[RA_REALMS];

/* Lines "NUMBER NAME"; a later line for a number wins. */
static int
ra_read_names (const char *path)
{
    FILE *f = fopen (path, "re");
    if (!f)
        return 0;
    char *line = NULL, *end, *rest;
    size_t room = 0;
    while (getline (&line, &room, f) > 0) {
        char *number = strtok_r (line, " \t\n", &rest), *name = strtok_r (NULL, " \t\n", &rest);
        if (!number || *number == '#' || !name)
            continue;
        unsigned long n = strtoul (number, &end, 0);
        if (*end || n >= RA_REALMS)
            continue;
        free (ra_names[n]);
        ra_names[n] = savestring (name);
    }
    free (line);
    fclose (f);
    return 1;
}

static int
ra_realm (const char *word)
{
    char *end;
    for (int i = 0; i < RA_REALMS; i++)
        if (ra_names[i] && !strcmp (ra_names[i], word))
            return i;
    unsigned long n = strtoul (word, &end, 0);
    return end == word || *end || n >= RA_REALMS ? -1 : (int) n;
}

/* ---- numbers ---- */

static void
ra_read_kernel (struct ra_table *t)
{
    uint32_t now[RA_REALMS][RA_KINDS];
    memset (t, 0, sizeof *t);
    strcpy (t->source, "kernel");
    int fd = open ("/proc/net/rt_acct", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;                         /* a kernel without realms */
    size_t got = 0;
    ssize_t n;
    while (got < sizeof now && (n = read (fd, (char *) now + got, sizeof now - got)) != 0) {
        if (n > 0)
            got += (size_t) n;
        else if (errno != EINTR)
            break;
    }
    close (fd);
    if (got != sizeof now)
        sa_end (255);
    memcpy (t->kernel, now, sizeof now);
    for (int i = 0; i < RA_REALMS; i++)
        for (int k = 0; k < RA_KINDS; k++)
            t->value[i][k] = now[i][k];
}

/* A new sample after MS milliseconds. The kernel counts in 32 bits. */
static void
ra_sample (void *table, long long ms, double weight)
{
    struct ra_table *t = table, now;
    ra_read_kernel (&now);
    for (int i = 0; i < RA_REALMS; i++)
        for (int k = 0; k < RA_KINDS; k++) {
            uint32_t gained = now.kernel[i][k] - t->kernel[i][k];
            t->kernel[i][k] = now.kernel[i][k];
            t->value[i][k] += gained;
            t->rate[i][k] += weight * ((double) gained * 1000 / (double) ms - t->rate[i][k]);
        }
}

static void
ra_send (void *table, FILE *f)
{
    fwrite (table, sizeof (struct ra_table), 1, f);
}

/* ---- writing ---- */

/* V in units of 1024 or 1048576 when it is large; *UNIT is K, M or empty. */
static unsigned long long
ra_scale (unsigned long long v, const char **unit)
{
    int large = v > 1024 * 1024, larger = v > 1024 * 1024 * 1024;
    *unit = larger ? "M" : large ? "K" : "";
    return larger ? v >> 20 : large ? v >> 10 : v;
}

static void
ra_row (int realm, const struct ra_table *t, int chosen)
{
    char name[16] = "unknown", rate[32];
    const char *unit;
    if (realm)
        sprintf (name, "%d", realm);
    printf ("%-10s", ra_names[realm] && (realm || chosen) ? ra_names[realm] : name);
    for (int k = 0; k < RA_KINDS; k++) {
        unsigned long long v = ra_scale (t->value[realm][k], &unit);
        printf (" %10llu%s", v, unit);
    }
    printf ("\n%-10s", "");
    for (int k = 0; k < RA_KINDS; k++) {
        unsigned long long v = ra_scale ((unsigned long long) t->rate[realm][k], &unit);
        sprintf (rate, "%llu%s", v, unit);
        printf (" %-10s", rate);
    }
    putchar ('\n');
}

static void
ra_write (const struct ra_table *t, const char chosen[RA_REALMS], int some, int zeros)
{
    printf ("#%.*s\n", (int) sizeof t->source, t->source);
    printf ("%-10s %-10s %-10s %-10s %-10s \n", "Realm", "BytesTo", "PktsTo", "BytesFrom", "PktsFrom");
    printf ("%-10s %-10s %-10s %-10s %-10s \n", "", "BPSTo", "PPSTo", "BPSFrom", "PPSFrom");
    for (int i = 0; i < RA_REALMS; i++) {
        int any = zeros && some;
        for (int k = 0; k < RA_KINDS; k++)
            any |= t->value[i][k] || t->rate[i][k] != 0;
        if (any && (!some || chosen[i]))
            ra_row (i, t, some);
    }
}

/* ---- the command ---- */

static void ra_usage (void) __attribute__ ((noreturn));
static void
ra_usage (void)
{
    fflush (stdout);
    if (dup2 (2, 1) < 0 || !bos_gnu_help ("rtacct"))
        fputs ("Usage: rtacct [OPTION] [ REALM... ]\n", stderr);
    sa_end (255);
}

static void
ra_main (int argc, char **argv)
{
    static struct ra_table old, now;
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    int interval = 0, constant = 60, absolute = 0, quiet = 0, reset = 0, keep = 0, zeros = 0, c;
    sa_called = "rtacct";
    signal (SIGPIPE, SIG_DFL);
    bos_getopt g;
    bos_getopt_init (&g, "rtacct", "h?vVzrnasd:t:", NULL, words);
    g.no_hint = g.short_only = 1;
    if (argc == 2 && !strcmp (argv[1], "--help"))
        ra_usage ();
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': absolute = 1; break;
        case 'd': interval = atoi (g.optarg); break;
        case 'n': quiet = 1; break;
        case 'r': reset = 1; break;
        case 's': keep = 1; break;
        case 'z': zeros = 1; break;
        case 't':
            constant = atoi (g.optarg);
            if (constant <= 0) {
                fputs ("rtacct: invalid time constant divisor\n", stderr);
                sa_end (255);
            }
            break;
        case 'v': case 'V':
            puts ("rtacct utility, iproute2-6.15.0");
            sa_end (0);
        default:
            ra_usage ();
        }

    if (interval > 0) {
        int s = sa_listen ();
        ra_read_kernel (&now);
        sa_detach (s);
        sa_describe (now.source, sizeof now.source, interval, constant);
        sa_serve (s, &now, interval, constant, ra_sample, ra_send);
    }

    if (!ra_read_names ("/etc/iproute2/rt_realms") && !ra_read_names ("/usr/share/iproute2/rt_realms"))
        ra_names[0] = "cosmos";
    char chosen[RA_REALMS] = { 0 };
    for (int i = 0; i < g.noperands; i++) {
        int realm = ra_realm (g.operands[i]);
        if (realm < 0) {
            fprintf (stderr, "Warning: realm \"%s\" does not exist.\n", g.operands[i]);
            sa_end (255);
        }
        chosen[realm] = 1;
    }

    FILE *history = sa_history ("RTACCT_HISTORY", &reset, absolute);
    if (fread (&old, sizeof old, 1, history) != 1)
        memset (&old, 0, sizeof old);
    FILE *sampler = sa_ask ();
    if (!sampler || fread (&now, sizeof now, 1, sampler) != 1)
        ra_read_kernel (&now);
    if (sampler)
        fclose (sampler);
    if (!keep) {
        /* The history gets the full numbers, but only of the realms that this
           call was about: with -a these are the ones that it shows. */
        struct ra_table saved = { 0 };
        memcpy (saved.value, old.value, sizeof saved.value);
        for (int i = 0; i < RA_REALMS; i++) {
            int counted = !absolute || (zeros && g.noperands);
            for (int k = 0; k < RA_KINDS; k++)
                counted |= now.value[i][k] || now.rate[i][k] != 0;
            if (counted && (!g.noperands || chosen[i]))
                memcpy (saved.value[i], now.value[i], sizeof saved.value[i]);
        }
        rewind (history);
        if (fwrite (&saved, sizeof saved, 1, history) != 1 || fflush (history))
            sa_fail ("write history file");
    }
    for (int i = 0; !absolute && i < RA_REALMS; i++) {
        /* A smaller number means that the counters began again. */
        int again = 0;
        for (int k = 0; k < RA_KINDS; k++)
            again |= now.value[i][k] < old.value[i][k];
        for (int k = 0; !again && k < RA_KINDS; k++)
            now.value[i][k] -= old.value[i][k];
    }
    if (!quiet)
        ra_write (&now, chosen, g.noperands > 0, zeros);
    fclose (history);
    sa_end (0);
}

int
rtacct_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ra_main);
}

char *rtacct_doc[] = {
    "Show what each routing realm sent and received.",
    "",
    "Counts from the last call on, whose numbers are kept in a history file",
    "(RTACCT_HISTORY, or /tmp/.rtacct.uUID). A REALM is a number or a name of",
    "/etc/iproute2/rt_realms; without one all realms that have counted are",
    "shown. Realms are given to routes and rules with ip.",
    "",
    "  -a             show the full numbers, not what was gained",
    "  -s             leave the history file as it is",
    "  -n             show nothing, only write the history file",
    "  -r             forget the history",
    "  -z             show also those of the given realms that are zero",
    "  -d SECONDS     stay in the background and take a sample so often",
    "  -t SECONDS     with -d: the time over which rates are averaged (60)",
    "  -h             show this help",
    "  -V             show the version",
    "",
    "Exit Status:",
    "0 when all went well, 255 after an error.",
    (char *) NULL
};

struct builtin rtacct_struct = {
    "rtacct", rtacct_builtin, BUILTIN_ENABLED, rtacct_doc,
    "rtacct [-anrsz] [-d SECONDS] [-t SECONDS] [REALM]...", 0
};
