/* SPDX-License-Identifier: MIT */
/* system-stats.h: what iostat, mpstat and pidstat have in common: the report's
   first line, the counters of the processors, colours, intervals and JSON.
   Written for bash-os from the manual pages of sysstat and the observed
   behaviour of version 12.7.5. */
#ifndef BASHOS_SYSTEM_STATS_H
#define BASHOS_SYSTEM_STATS_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long long ss_count;

/* The columns of /proc/stat, in the order of that file. */
enum { SS_USER, SS_NICE, SS_SYSTEM, SS_IDLE, SS_IOWAIT, SS_IRQ, SS_SOFTIRQ, SS_STEAL, SS_GUEST,
       SS_GUEST_NICE, SS_CPU_FIELDS };

struct ss_cpu {
    int present;
    ss_count v[SS_CPU_FIELDS];
};

/* What a value means decides its colour. */
enum ss_kind { SS_PLAIN, SS_HIGH, SS_LOW, SS_ITEM };

static struct {
    int json, human, decimals, colour;
    const char *item, *number, *warn, *extreme, *zero;
    int reports;                        /* JSON: how many were begun */
    int sections;                       /* JSON: within this report */
    long interval, count;               /* -1: not given; count 0: for ever */
} ss;

static volatile sig_atomic_t ss_stopped;

static void
ss_stop (int sig)
{
    (void) sig;
    ss_stopped = 1;
}

/* S_COLORS and S_COLORS_SGR. */
static void
ss_colours (void)
{
    const char *when = getenv ("S_COLORS"), *set = getenv ("S_COLORS_SGR");
    ss.item = "32;22", ss.number = "34;1", ss.warn = "35;1", ss.extreme = "31;1", ss.zero = "34;22";
    ss.colour = when && !strcmp (when, "always") ? 1
              : when && !strcmp (when, "never") ? 0 : isatty (STDOUT_FILENO);
    if (!set)
        return;
    char *all = strdup (set), *next = all;
    if (!all)
        return;
    for (char *one; (one = strsep (&next, ":"));) {
        if (!one[0] || one[1] != '=' || strspn (one + 2, "0123456789;") != strlen (one + 2))
            continue;
        switch (one[0]) {
        case 'I': ss.item = one + 2; break;
        case 'N': ss.number = one + 2; break;
        case 'W': case 'M': ss.warn = one + 2; break;
        case 'X': case 'H': ss.extreme = one + 2; break;
        case 'Z': ss.zero = one + 2; break;
        }
    }
}

static void
ss_begin (void)
{
    memset (&ss, 0, sizeof ss);
    ss.decimals = 2;
    ss.interval = ss.count = -1;
    ss_stopped = 0;
    ss_colours ();
}

static const char *
ss_colour (enum ss_kind kind, double value, int decimals)
{
    char text[64];
    if (kind == SS_ITEM)
        return ss.item;
    snprintf (text, sizeof text, "%.*f", decimals, value);
    if (!text[strspn (text, "0.-")])
        return ss.zero;
    if (kind == SS_HIGH && value >= 75)
        return value >= 90 ? ss.extreme : ss.warn;
    if (kind == SS_LOW && value <= 25)
        return value <= 10 ? ss.extreme : ss.warn;
    return ss.number;
}

/* TEXT in the colour COLOUR, with UNIT after it in no colour. */
static void
ss_paint (const char *colour, const char *text, const char *unit)
{
    if (ss.colour)
        printf ("\033[%sm%s\033[0m%s", colour, text, unit);
    else
        printf ("%s%s", text, unit);
}

static void
ss_number (int width, double value)
{
    char text[400];
    snprintf (text, sizeof text, " %*.*f", width - 1, ss.decimals, value);
    ss_paint (ss_colour (SS_PLAIN, value, ss.decimals), text, "");
}

static void
ss_whole (int width, long long value)
{
    char text[64];
    snprintf (text, sizeof text, " %*lld", width - 1, value);
    ss_paint (ss_colour (SS_PLAIN, (double) value, 0), text, "");
}

static void
ss_percent (int width, double value, enum ss_kind kind)
{
    char text[400];
    int places = ss.human && ss.decimals > 1 ? 1 : ss.decimals;
    snprintf (text, sizeof text, " %*.*f", width - 1 - !!ss.human, places, value);
    ss_paint (ss_colour (kind, value, places), text, ss.human ? "%" : "");
}

/* VALUE, in units of UNITS[0], as a number with a unit. */
static void
ss_amount (int width, double value, const char *units)
{
    char text[400], unit[2] = "";
    int places = ss.decimals > 1 ? 1 : ss.decimals;
    while (value >= 1024 && units[1])
        value /= 1024, units++;
    unit[0] = *units;
    snprintf (text, sizeof text, " %*.*f", width - 2, places, value);
    ss_paint (ss_colour (SS_PLAIN, value, places), text, unit);
}

static void
ss_item (const char *format, ...)
{
    char text[600];
    va_list ap;
    va_start (ap, format);
    vsnprintf (text, sizeof text, format, ap);
    va_end (ap);
    ss_paint (ss.item, text, "");
}

/* Hundredths of a second since the start of the system. */
static ss_count
ss_uptime (void)
{
    FILE *f = fopen ("/proc/uptime", "re");
    unsigned long long whole = 0;
    unsigned part = 0;
    if (f) {
        if (fscanf (f, "%llu.%2u", &whole, &part) < 1)
            whole = 0;
        fclose (f);
    }
    return whole * 100 + part;
}

/* How many processors the system can have, whether on or off. */
static int
ss_processors (void)
{
    int n = 0;
    DIR *d = opendir ("/sys/devices/system/cpu");
    if (d) {
        for (struct dirent *e; (e = readdir (d));)
            if (!strncmp (e->d_name, "cpu", 3) && isdigit ((unsigned char) e->d_name[3]))
                n++;
        closedir (d);
    }
    if (!n)
        n = (int) sysconf (_SC_NPROCESSORS_CONF);
    return n > 0 ? n : 1;
}

/* Read the processors into CPU[0..N-1]. The sum of all goes to ALL. The number
   of interrupts, if INTERRUPTS is not NULL, comes from the same file. */
static int
ss_read_cpus (struct ss_cpu *all, struct ss_cpu *cpu, int n, ss_count *interrupts)
{
    FILE *f = fopen ("/proc/stat", "re");
    char *line = NULL;
    size_t space = 0;
    if (!f) {
        fprintf (stderr, "Cannot open /proc/stat: %s\n", strerror (errno));
        return -1;
    }
    memset (all, 0, sizeof *all);
    if (cpu)
        memset (cpu, 0, n * sizeof *cpu);
    while (getline (&line, &space, f) > 0) {
        if (interrupts && !strncmp (line, "intr ", 5))
            *interrupts = strtoull (line + 5, NULL, 10);
        if (strncmp (line, "cpu", 3))
            continue;
        char *at = line + 3;
        struct ss_cpu *to = all;
        if (isdigit ((unsigned char) *at)) {
            unsigned long number = strtoul (at, &at, 10);
            if (!cpu || number >= (unsigned long) n)
                continue;
            to = cpu + number;
        }
        to->present = 1;
        for (int i = 0; i < SS_CPU_FIELDS; i++)
            to->v[i] = strtoull (at, &at, 10);
    }
    free (line);
    fclose (f);
    return 0;
}

static ss_count
ss_minus (ss_count now, ss_count before)
{
    return now > before ? now - before : 0;
}

/* The time that went by between two samples of a processor. Guests are a part
   of the time in user mode. */
static ss_count
ss_cpu_time (const struct ss_cpu *now, const struct ss_cpu *before)
{
    ss_count sum = 0;
    for (int i = SS_USER; i <= SS_STEAL; i++)
        sum += ss_minus (now->v[i], before->v[i]);
    return sum;
}

static const char *
ss_date (const struct tm *tm)
{
    static char text[64];
    const char *form = getenv ("S_TIME_FORMAT");
    strftime (text, sizeof text, form && !strcmp (form, "ISO") ? "%Y-%m-%d" : "%x", tm);
    return text;
}

static const char *
ss_clock (time_t when)
{
    static char text[64];
    struct tm tm;
    const char *form = getenv ("S_TIME_FORMAT");
    localtime_r (&when, &tm);
    strftime (text, sizeof text, form && !strcmp (form, "ISO") ? "%H:%M:%S" : "%X", &tm);
    return text;
}

/* The first line, or the beginning of the JSON text. */
static void
ss_head (int processors)
{
    struct utsname u;
    time_t now = time (NULL);
    struct tm tm;
    uname (&u);
    localtime_r (&now, &tm);
    if (!ss.json) {
        printf ("%s %s (%s) \t%s \t_%s_\t(%d CPU)\n", u.sysname, u.release, u.nodename, ss_date (&tm),
                u.machine, processors);
        return;
    }
    printf ("{\"sysstat\": {\n\t\"hosts\": [\n\t\t{\n");
    printf ("\t\t\t\"nodename\": \"%s\",\n\t\t\t\"sysname\": \"%s\",\n\t\t\t\"release\": \"%s\",\n", u.nodename,
            u.sysname, u.release);
    printf ("\t\t\t\"machine\": \"%s\",\n\t\t\t\"number-of-cpus\": %d,\n\t\t\t\"date\": \"%s\",\n", u.machine,
            processors, ss_date (&tm));
    printf ("\t\t\t\"statistics\": [\n");
}

/* JSON: begin a report, a section of it, and end them. */
static void
ss_json_report (void)
{
    printf ("%s\t\t\t\t{", ss.reports++ ? ",\n" : "");
    ss.sections = 0;
}

static void
ss_json_section (const char *name)
{
    printf ("%s\n\t\t\t\t\t\"%s\": ", ss.sections++ ? "," : "", name);
}

static void
ss_json_report_end (void)
{
    printf ("\n\t\t\t\t}");
}

static void
ss_tail (void)
{
    if (ss.json)
        printf ("\n\t\t\t]\n\t\t}\n\t]\n}}\n");
}

/* A name from the system, as a JSON string. */
static void
ss_json_string (const char *text)
{
    putchar ('"');
    for (; *text; text++)
        if (*text == '"' || *text == '\\')
            printf ("\\%c", *text);
        else if ((unsigned char) *text < ' ')
            printf ("\\u%04x", *text);
        else
            putchar (*text);
    putchar ('"');
}

/* Take WORD as the interval or the count; an empty word is a zero. 0: it is none; -1: it is wrong. */
static int
ss_interval (const char *word)
{
    if (strspn (word, "0123456789") != strlen (word))
        return 0;
    errno = 0;
    long value = strtol (word, NULL, 10);
    if (errno)
        return -1;
    if (ss.interval < 0)
        ss.interval = value;
    else if (ss.count >= 0 || !value || !ss.interval)
        return -1;
    else
        ss.count = value;
    return 1;
}

/* --dec=N */
static int
ss_decimals (const char *word)
{
    if (strncmp (word, "--dec=", 6) || word[6] < '0' || word[6] > '2' || word[7])
        return 0;
    ss.decimals = word[6] - '0';
    return 1;
}

static struct timespec ss_next;

/* Let SIGINT end the reports in good order. */
static void
ss_start_clock (void)
{
    struct sigaction act;
    memset (&act, 0, sizeof act);
    act.sa_handler = ss_stop;
    sigaction (SIGINT, &act, NULL);
    clock_gettime (CLOCK_MONOTONIC, &ss_next);
}

/* Wait for the next report. 0: it is time to stop. */
static int
ss_wait (void)
{
    fflush (stdout);
    if (ferror (stdout))
        return 0;
    ss_next.tv_sec += ss.interval;
    while (!ss_stopped && clock_nanosleep (CLOCK_MONOTONIC, TIMER_ABSTIME, &ss_next, NULL) == EINTR)
        ;
    return !ss_stopped;
}

/* How many lines go between two headings of one table. */
static long
ss_page (void)
{
    const char *given = getenv ("S_REPEAT_HEADER");
    struct winsize size;
    if (given && *given && strspn (given, "0123456789") == strlen (given) && atol (given) > 0)
        return atol (given);
    if (isatty (STDOUT_FILENO) && ioctl (STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_row > 2)
        return size.ws_row - 2;
    return 3600 * 24;
}
#endif
