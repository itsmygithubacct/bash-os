/* SPDX-License-Identifier: MIT */
/* time: run a command and tell what it used. The shell has a word of its own
   with this name; this is the program, for `command time`, `env time`, xargs
   and scripts that name /usr/bin/time. Written for bash-os from time(1),
   getrusage(2) and the observed behaviour of GNU time 1.9. */
#define BOS_OWN_COPY    /* it sets what the shared code keeps: runtime.h */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <time.h>
#include <sys/resource.h>

enum { TI_FAILED = 125, TI_DENIED = 126, TI_MISSING = 127 };

static const char ti_short[] =
    "%Uuser %Ssystem %Eelapsed %PCPU (%Xavgtext+%Davgdata %Mmaxresident)k\n"
    "%Iinputs+%Ooutputs (%Fmajor+%Rminor)pagefaults %Wswaps";
static const char ti_posix[] = "real %e\nuser %U\nsys %S";
static const char ti_long[] =
    "\tCommand being timed: \"%C\"\n"
    "\tUser time (seconds): %U\n"
    "\tSystem time (seconds): %S\n"
    "\tPercent of CPU this job got: %P\n"
    "\tElapsed (wall clock) time (h:mm:ss or m:ss): %E\n"
    "\tAverage shared text size (kbytes): %X\n"
    "\tAverage unshared data size (kbytes): %D\n"
    "\tAverage stack size (kbytes): %p\n"
    "\tAverage total size (kbytes): %K\n"
    "\tMaximum resident set size (kbytes): %M\n"
    "\tAverage resident set size (kbytes): %t\n"
    "\tMajor (requiring I/O) page faults: %F\n"
    "\tMinor (reclaiming a frame) page faults: %R\n"
    "\tVoluntary context switches: %w\n"
    "\tInvoluntary context switches: %c\n"
    "\tSwaps: %W\n"
    "\tFile system inputs: %I\n"
    "\tFile system outputs: %O\n"
    "\tSocket messages sent: %s\n"
    "\tSocket messages received: %r\n"
    "\tSignals delivered: %k\n"
    "\tPage size (bytes): %Z\n"
    "\tExit status: %x";

static struct {
    struct rusage used;
    struct timeval passed;
    int status;
} ti;

/* time_doc is what the shell says about its own word. */
static char *ti_doc[] = {
    "Run COMMAND and tell on stderr how long it took and what it used. In the",
    "shell, `time' alone is a word of the shell: write `command time' for this one.",
    "",
    "Options:",
    "  -f, --format=FORMAT  what to tell; $TIME does the same",
    "  -p, --portability    the real, user and system time only, as POSIX has it",
    "  -v, --verbose        everything, one thing in each line",
    "  -o, --output=FILE    write it to FILE",
    "  -a, --append         add it to the end of the FILE of -o",
    "  -q, --quiet          do not tell the status of a command that failed",
    "  -V, --version        show the version",
    "",
    "In FORMAT, \\t, \\n and \\\\ are a tab, a new line and \\, and:",
    "  %C  the command             %x  its status",
    "  %E  time as [H:]M:S         %e  time in seconds",
    "  %U  seconds as user         %S  seconds in the kernel",
    "  %P  part of one CPU         %M  the most memory at a time, in KiB",
    "  %F  page faults with I/O    %R  page faults without",
    "  %w  waits                   %c  times it lost the CPU",
    "  %I  blocks read             %O  blocks written",
    "  %Z  size of a page          %%  %",
    "Linux does not count %D, %K, %X, %p, %t, %W, %k, %r and %s: they are 0.",
    "",
    "Exit Status:",
    "That of COMMAND; 125 for wrong options, 126 if COMMAND cannot be run, 127 if",
    "it is not found.",
    (char *) NULL
};

/* The number that %LETTER stands for, or -1. Linux keeps no averages. */
static long
ti_number (char letter)
{
    switch (letter) {
    case 'D': case 'K': case 'X': case 'p': case 't': return 0;
    case 'F': return ti.used.ru_majflt;
    case 'I': return ti.used.ru_inblock;
    case 'M': return ti.used.ru_maxrss;
    case 'O': return ti.used.ru_oublock;
    case 'R': return ti.used.ru_minflt;
    case 'W': return ti.used.ru_nswap;
    case 'Z': return sysconf (_SC_PAGESIZE);
    case 'c': return ti.used.ru_nivcsw;
    case 'k': return ti.used.ru_nsignals;
    case 'r': return ti.used.ru_msgrcv;
    case 's': return ti.used.ru_msgsnd;
    case 'w': return ti.used.ru_nvcsw;
    case 'x': return WEXITSTATUS (ti.status);
    }
    return -1;
}

static void
ti_seconds (FILE *out, struct timeval t)
{
    fprintf (out, "%ld.%02ld", (long) t.tv_sec, (long) t.tv_usec / 10000);
}

static void
ti_show (FILE *out, const char *form, char **command)
{
    for (const char *p = form; *p; p++) {
        if (*p == '\\') {
            p++;
            if (*p == 't' || *p == 'n' || *p == '\\')
                putc (*p == 't' ? '\t' : *p == 'n' ? '\n' : '\\', out);
            else {
                fputs ("?\\", out);
                if (!*p)
                    break;
                putc (*p, out);
            }
            continue;
        }
        if (*p != '%') {
            putc (*p, out);
            continue;
        }
        long whole = ti.passed.tv_sec, number;
        switch (*++p) {
        case '\0':
            putc ('?', out);
            return;
        case '%':
            putc ('%', out);
            break;
        case 'C':
            for (char **word = command; *word; word++)
                fprintf (out, "%s%s", word == command ? "" : " ", *word);
            break;
        case 'E':
            if (whole >= 3600)
                fprintf (out, "%ld:%02ld:%02ld", whole / 3600, whole / 60 % 60, whole % 60);
            else
                fprintf (out, "%ld:%02ld.%02ld", whole / 60, whole % 60, (long) ti.passed.tv_usec / 10000);
            break;
        case 'P': {
            struct timeval both;
            timeradd (&ti.used.ru_utime, &ti.used.ru_stime, &both);
            long long passed = whole * 1000000LL + ti.passed.tv_usec;
            long long busy = both.tv_sec * 1000000LL + both.tv_usec;
            if (passed >= 1000) {       /* whole milliseconds, when there are any */
                passed /= 1000;
                busy /= 1000;
            }
            if (passed > 0)
                fprintf (out, "%lld%%", busy * 100 / passed);
            else
                fputs ("?%", out);
            break;
        }
        case 'S': ti_seconds (out, ti.used.ru_stime); break;
        case 'U': ti_seconds (out, ti.used.ru_utime); break;
        case 'e': ti_seconds (out, ti.passed); break;
        default:
            number = ti_number (*p);
            if (number < 0)
                fprintf (out, "?%c", *p);
            else
                fprintf (out, "%ld", number);
        }
    }
    putc ('\n', out);
}

/* Run COMMAND and note what it used. */
static void
ti_run (char **command)
{
    struct timespec from, to;
    clock_gettime (CLOCK_MONOTONIC, &from);
    pid_t pid = mu_fork ();
    if (!pid) {
        bos_pipe_as_given ();
        mu_exec (command);
        int why = errno;
        fprintf (stderr, "%s: cannot run %s: %s\n", this_command_name, command[0], strerror (why));
        _exit (why == ENOENT ? TI_MISSING : TI_DENIED);
    }
    /* ^C is for the command; what it used is still told */
    signal (SIGINT, SIG_IGN);
    signal (SIGQUIT, SIG_IGN);
    while (wait4 (pid, &ti.status, 0, &ti.used) < 0)
        if (errno != EINTR)
            mu_die (TI_FAILED, "%s: error waiting for child process: %s", this_command_name, strerror (errno));
    clock_gettime (CLOCK_MONOTONIC, &to);
    long long passed = (to.tv_sec - from.tv_sec) * 1000000000LL + to.tv_nsec - from.tv_nsec;
    ti.passed.tv_sec = passed / 1000000000;
    ti.passed.tv_usec = passed % 1000000000 / 1000;
}

static void
ti_main (int argc, char **argv)
{
    static const struct bos_longopt names[] = {
        { "append", BOS_NO_ARG, 'a' },
        { "format", BOS_REQ_ARG, 'f' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "output", BOS_REQ_ARG, 'o' },
        { "portability", BOS_NO_ARG, 'p' },
        { "quiet", BOS_NO_ARG, 'q' },
        { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' },
        { NULL, 0, 0 }
    };
    const char *form = getenv ("TIME"), *output = NULL;
    int append = 0, quiet = 0, verbose = 0;
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);

    bos_getopt g;
    bos_getopt_init (&g, this_command_name, "af:o:pqvV", names, words);
    g.posix = 1;
    if (!form)
        form = ti_short;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'a': append = 1; break;
        case 'f': form = g.optarg; break;
        case 'o': output = g.optarg; break;
        case 'p': form = ti_posix; quiet = 1; break;
        case 'q': quiet = 1; break;
        case 'v': verbose = 1; break;
        case 'V':
            puts ("time (bash-os)");
            exit (EXECUTION_SUCCESS);
        case BOS_OPT_HELP:
            puts ("Usage: time [OPTIONS] COMMAND [ARG]...");
            for (char **line = ti_doc; *line; line++)
                puts (*line);
            exit (EXECUTION_SUCCESS);
        default:
            exit (TI_FAILED);
        }
    if (!g.noperands) {
        fprintf (stderr, "%s: missing program to run\n", this_command_name);
        bos_try_help (this_command_name);
        exit (TI_FAILED);
    }
    if (verbose)
        form = ti_long;

    FILE *out = stderr;
    if (output && !(out = fopen (output, append ? "ae" : "we")))
        mu_die (TI_FAILED, "%s: %s: %s", this_command_name, output, strerror (errno));
    ti_run (g.operands);
    if (!quiet && WIFSIGNALED (ti.status))
        fprintf (out, "Command terminated by signal %d\n", WTERMSIG (ti.status));
    else if (!quiet && WEXITSTATUS (ti.status))
        fprintf (out, "Command exited with non-zero status %d\n", WEXITSTATUS (ti.status));
    ti_show (out, form, g.operands);
    if ((fflush (out) || ferror (out)) && out == stderr)
        _exit (EXECUTION_FAILURE);
    exit (WIFSIGNALED (ti.status) ? 128 + WTERMSIG (ti.status) : WEXITSTATUS (ti.status));
}

int
time_builtin (WORD_LIST *list)
{
    bos_no_child = TI_FAILED;
    return bos_run_apart (list, ti_main);
}

struct builtin time_struct = {
    "time", time_builtin, BUILTIN_ENABLED, ti_doc,
    "time [-apqvV] [-f FORMAT] [-o FILE] COMMAND [ARGUMENT]...", 0
};
