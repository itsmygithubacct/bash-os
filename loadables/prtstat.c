/* SPDX-License-Identifier: MIT */
/* prtstat: show the statistics of a process. Written for bash-os from the
   manual page, proc_pid_stat(5) and the observed output of the prtstat of
   psmisc 23.7. */
#include <config.h>
#include <sys/types.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"

/* The fields of the file after the name, by their number in the manual. */
enum {
    PS_PPID = 4, PS_PGRP, PS_SESSION, PS_TTY, PS_TPGID, PS_FLAGS, PS_MINFLT, PS_CMINFLT,
    PS_MAJFLT, PS_CMAJFLT, PS_UTIME, PS_STIME, PS_CUTIME, PS_CSTIME, PS_PRIORITY, PS_NICE,
    PS_THREADS, PS_ITREAL, PS_START, PS_VSIZE, PS_RSS, PS_RSSLIM, PS_STARTCODE, PS_ENDCODE,
    PS_STARTSTACK, PS_ESP, PS_EIP, PS_WCHAN = 35, PS_NSWAP, PS_CNSWAP, PS_EXITSIG,
    PS_PROCESSOR, PS_RTPRIO, PS_POLICY, PS_BLKIO, PS_GUEST, PS_CGUEST, PS_END
};

struct ps_stat {
    char *text, *comm, state;
    int pid;
    unsigned long long v[PS_END];
};

static int
ps_usage (const char *problem)
{
    fflush (stdout);
    fprintf (stderr, "%s\nUsage: prtstat [options] PID ...\n       prtstat -V\n"
             "Show the statistics of a process\n"
             "    -r,--raw       Show the values as the kernel gives them\n"
             "    -V,--version   Show the version\n", problem);
    return EXECUTION_FAILURE;
}

static char *
ps_size (unsigned long long n, char *text, size_t room)
{
    if (n > 10000000)
        snprintf (text, room, "%llu MB", n / 1000000);
    else if (n > 10000)
        snprintf (text, room, "%llu kB", n / 1000);
    else
        snprintf (text, room, "%llu B", n);
    return text;
}

static const char *
ps_state (char c)
{
    switch (c) {
    case 'R': return "running";
    case 'S': return "sleeping";
    case 'D': return "disk sleep";
    case 'Z': return "zombie";
    case 'T': return "traced";
    case 'W': return "paging";
    default: return "unknown";
    }
}

static const char *
ps_policy (int n)
{
    static const char *const names[] = { "normal", "fifo", "rr", "batch", "iso", "idle" };
    return n >= 0 && n < 6 ? names[n] : "unknown";
}

static void
ps_formatted (const struct ps_stat *p)
{
    const unsigned long long *v = p->v;
    double tick = (double) sysconf (_SC_CLK_TCK);
    unsigned long long page = (unsigned long long) sysconf (_SC_PAGESIZE);
    unsigned tty = (unsigned) v[PS_TTY];
    long priority = (long) v[PS_PRIORITY];
    char a[32], b[32];

    snprintf (a, sizeof a, "%u:%u", tty >> 8 & 0xff, (tty & 0xff) | (tty >> 12 & 0xf00));
    printf ("Process: %-14s\t\tState: %c (%s)\n", p->comm, p->state, ps_state (p->state));
    printf ("  CPU#:  %-3d\t\tTTY: %s\tThreads: %ld\n", (int) v[PS_PROCESSOR], a, (long) v[PS_THREADS]);
    printf ("Process, Group and Session IDs\n"
            "  Process ID: %d\t\t  Parent ID: %d\n    Group ID: %d\t\t Session ID: %d\n"
            "  T Group ID: %d\n\n", p->pid, (int) v[PS_PPID], (int) v[PS_PGRP],
            (int) v[PS_SESSION], (int) v[PS_TPGID]);
    printf ("Page Faults\n  This Process    (minor major): %8llu  %8llu\n"
            "  Child Processes (minor major): %8llu  %8llu\n",
            v[PS_MINFLT], v[PS_MAJFLT], v[PS_CMINFLT], v[PS_CMAJFLT]);
    printf ("CPU Times\n"
            "  This Process    (user system guest blkio): %6.2f %6.2f %6.2f %6.2f\n"
            "  Child processes (user system guest):       %6.2f %6.2f %6.2f\n",
            (double) v[PS_UTIME] / tick, (double) v[PS_STIME] / tick, (double) v[PS_GUEST] / tick,
            (double) v[PS_BLKIO] / tick, (double) v[PS_CUTIME] / tick, (double) v[PS_CSTIME] / tick,
            (double) v[PS_CGUEST] / tick);
    printf ("Memory\n  Vsize:       %-10s\n", ps_size (v[PS_VSIZE], a, sizeof a));
    printf ("  RSS:         %-10s \t\t RSS Limit: %s\n", ps_size (v[PS_RSS] * page, a, sizeof a),
            ps_size (v[PS_RSSLIM], b, sizeof b));
    printf ("  Code Start:  %#-10llx\t\t Code Stop:  %#-10llx\n  Stack Start: %#-10llx\n"
            "  Stack Pointer (ESP): %#10llx\t Inst Pointer (EIP): %#10llx\n",
            v[PS_STARTCODE], v[PS_ENDCODE], v[PS_STARTSTACK], v[PS_ESP], v[PS_EIP]);
    printf ("Scheduling\n  Policy: %s\n  Nice:   %ld \t\t RT Priority: %ld %s\n",
            ps_policy ((int) v[PS_POLICY]), (long) v[PS_NICE],
            priority > 0 ? priority - 20 : 1 - priority, priority > 0 ? "(non RT)" : "");
}

static void
ps_pair (const char *name, const char *form, unsigned long long value)
{
    char text[32];
    if (*form == 'x')
        snprintf (text, sizeof text, "%llX", value);
    else if (*form == 'i')
        snprintf (text, sizeof text, "%d", (int) value);
    else if (*form == 'd')
        snprintf (text, sizeof text, "%lld", (long long) value);
    else
        snprintf (text, sizeof text, "%llu", value);
    if (form[1])
        printf ("\t%22.21s: %s\n", name, text);
    else
        printf ("%12.11s: %-15s", name, text);
}

static void
ps_raw (const struct ps_stat *p)
{
    const unsigned long long *v = p->v;
    static const struct { const char *name, *form; int field; } rest[] = {
        { "tty_nr", "i", PS_TTY }, { "tpgid", "i>", PS_TPGID },
        { "flags", "x", PS_FLAGS }, { "minflt", "u>", PS_MINFLT },
        { "cminflt", "u", PS_CMINFLT }, { "majflt", "u>", PS_MAJFLT },
        { "cmajflt", "u", PS_CMAJFLT }, { "utime", "u>", PS_UTIME },
        { "stime", "u", PS_STIME }, { "cutime", "d>", PS_CUTIME },
        { "cstime", "d", PS_CSTIME }, { "priority", "d>", PS_PRIORITY },
        { "nice", "d", PS_NICE }, { "num_threads", "d>", PS_THREADS },
        { "itrealvalue", "d", PS_ITREAL }, { "starttime", "u>", PS_START },
        { "vsize", "u", PS_VSIZE }, { "rss", "d>", PS_RSS },
        { "rsslim", "u", PS_RSSLIM }, { "startcode", "u>", PS_STARTCODE },
        { "endcode", "u", PS_ENDCODE }, { "startstack", "u>", PS_STARTSTACK },
        { "kstkesp", "x", PS_ESP }, { "kstkeip", "x>", PS_EIP },
        { "wchan", "u", PS_WCHAN }, { "nswap", "u>", PS_NSWAP },
        { "cnswap", "u", PS_WCHAN }, { "exit_signal", "i>", PS_EXITSIG },
        { "processor", "i", PS_PROCESSOR }, { "rt_priority", "u>", PS_RTPRIO },
        { "policy", "u", PS_POLICY }, { "delayaccr_blkio_ticks", "u>", PS_BLKIO },
        { "guest_time", "u", PS_GUEST }, { "cguest_time", "d>", PS_CGUEST }
    };
    ps_pair ("pid", "i", (unsigned long long) p->pid);
    printf ("\t%22.21s: %s\n", "comm", p->comm);
    printf ("%12.11s: %-15c", "state", p->state);
    ps_pair ("ppid", "i>", v[PS_PPID]);
    ps_pair ("pgrp", "i", v[PS_PGRP]);
    ps_pair ("session", "i>", v[PS_SESSION]);
    for (size_t i = 0; i < sizeof rest / sizeof *rest; i++)
        ps_pair (rest[i].name, rest[i].form, v[rest[i].field]);
}

static void
ps_process (int pid, int raw)
{
    char path[64], text[4096], *open_at, *close_at, *s;
    struct ps_stat p = { .pid = pid };
    FILE *f;
    size_t n;

    snprintf (path, sizeof path, "/proc/%d/stat", pid);
    f = fopen (path, "re");
    if (!f) {
        fflush (stdout);
        if (errno == ENOENT)
            fprintf (stderr, "Process with pid %d does not exist.\n", pid);
        else
            fprintf (stderr, "Unable to open stat file for pid %d (%s)\n", pid, strerror (errno));
        return;
    }
    n = fread (text, 1, sizeof text - 1, f);
    fclose (f);
    text[n] = '\0';
    open_at = strchr (text, '(');
    close_at = strrchr (text, ')');
    int field = PS_PPID;
    if (open_at && close_at && close_at > open_at + 1 && close_at[1] == ' ' && close_at[2]) {
        *close_at = '\0';
        p.comm = open_at + 1;
        p.state = close_at[2];
        for (s = close_at + 3; field < PS_END; field++) {
            char *end;
            while (*s == ' ')
                s++;
            p.v[field] = *s == '-' ? (unsigned long long) strtoll (s, &end, 10) : strtoull (s, &end, 10);
            if (end == s)
                break;
            s = end;
        }
        p.pid = atoi (text);
    }
    if (field < PS_END) {
        fflush (stdout);
        fputs ("Unable to scan stat file", stderr);
        return;
    }
    if (raw)
        ps_raw (&p);
    else
        ps_formatted (&p);
}

int
prtstat_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "raw", BOS_NO_ARG, 'r' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, raw = 0;

    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("prtstat"))
        return EXECUTION_SUCCESS;
    bos_getopt_init (&g, "prtstat", "rV", longs, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        if (c == 'r')
            raw = 1;
        else {
            bos_getopt_free (&g);
            if (c != 'V')
                return ps_usage ("Invalid option");
            fputs ("prtstat (bash-os), compatible with psmisc 23.7\n", stderr);
            return EXECUTION_SUCCESS;
        }
    if (!g.noperands) {
        bos_getopt_free (&g);
        return ps_usage ("You must provide at least one PID.");
    }
    for (int i = 0; i < g.noperands; i++)
        ps_process (atoi (g.operands[i]), raw);
    bos_getopt_free (&g);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *prtstat_doc[] = {
    "Show the statistics of the processes PID.",
    "",
    "  -r, --raw      show the values as the kernel gives them",
    "  -V, --version  show the version",
    (char *) NULL
};

struct builtin prtstat_struct = {
    "prtstat", prtstat_builtin, BUILTIN_ENABLED, prtstat_doc, "prtstat [-r] PID...", 0
};
