/* SPDX-License-Identifier: MIT */
/* tload: draw the load average as a moving graph on a terminal. Written for
   bash-os from the manual page and the observed output of the program of
   procps 4.0.4. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

static volatile sig_atomic_t tl_resized;

static struct {
    char *cells;
    size_t size;
    int rows, cols, at;
} tl;

static void __attribute__ ((noreturn))
tl_exit (int status)
{
    if (fflush (stdout) == EOF && !status)
        status = 1;
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
tl_usage (int status)
{
    FILE *to = status ? stderr : stdout;
    fflush (stdout);
    fputs ("\nUsage:\n tload [options] [tty]\n\nOptions:\n"
           " -d, --delay <secs>  seconds from one reading to the next (5)\n"
           " -s, --scale <num>   lines for a load of 1, where that fits\n\n"
           " -h, --help     show this help and exit\n"
           " -V, --version  show the version and exit\n\n"
           "For more details see tload(1).\n", to);
    tl_exit (status);
}

static void
tl_signal (int sig)
{
    if (sig == SIGWINCH)
        tl_resized = 1;
}

/* An empty screen of the size of the terminal. */
static void
tl_screen (void)
{
    struct winsize w;
    int rows = 25, cols = 80;

    if (ioctl (1, TIOCGWINSZ, &w) == 0) {
        if (w.ws_row)
            rows = w.ws_row;
        if (w.ws_col)
            cols = w.ws_col;
    }
    if (rows < 2 || cols < 2) {
        builtin_error ("screen too small or too large");
        tl_exit (1);
    }
    tl.rows = rows;
    tl.cols = cols;
    tl.at = 0;
    tl.size = (size_t) rows * (size_t) cols;
    tl.cells = xrealloc (tl.cells, tl.size);
    memset (tl.cells, ' ', tl.size);
    tl.cells[tl.size - 2] = '\0';
}

/* The scale stays from one reading to the next, and grows back in steps. */
static void
tl_column (double load, double most)
{
    static double scale;
    if (!scale)
        scale = most;
    if (scale < most)
        scale *= 2;
    if (tl.at == tl.cols - 1) {      /* the last column stays empty */
        memmove (tl.cells, tl.cells + 1, tl.size - 1);
        tl.at--;
        for (int i = 0; i < tl.rows; i++)
            tl.cells[(size_t) i * tl.cols + tl.cols - 1] = ' ';
    }
    /* Half as high until the column fits. */
    while (load * scale >= tl.rows && scale > 1e-12)
        scale /= 2;
    int height = load > 0 ? (int) (load * scale) : 0;
    if (height > tl.rows - 1)
        height = tl.rows - 1;
    for (int i = 0; i < tl.rows; i++)
        tl.cells[(size_t) i * tl.cols + tl.at] = i >= tl.rows - height ? '*' : ' ';
    /* A mark at each whole load: two on one cell look like a used one. */
    double step = scale > 1e-3 ? scale : 1e-3;
    for (double n = 1, row; (row = tl.rows - n * step) >= 0; n++) {
        char *cell = tl.cells + (size_t) row * tl.cols + tl.at;
        *cell = *cell == ' ' ? '-' : '=';
    }
    tl.at++;
}

static double
tl_number (const char *text)
{
    char *end;
    errno = 0;
    double v = strtod (text, &end);
    if (end == text || *end || errno || isnan (v)) {
        builtin_error ("failed to parse argument: '%s'", text);
        tl_exit (1);
    }
    return v;
}

static void
tl_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "scale", BOS_REQ_ARG, 's' }, { "delay", BOS_REQ_ARG, 'd' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    struct sigaction act;
    bos_getopt g;
    double scale = 0;
    long delay = 5;
    int c;

    (void) argc;
    prctl (PR_SET_NAME, "tload");
    memset (&tl, 0, sizeof tl);
    bos_getopt_init (&g, "tload", "s:d:Vh", longs, strvec_to_word_list (argv + 1, 1, 0));
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 's':
            scale = tl_number (g.optarg);
            if (scale < 0) {
                builtin_error ("scale cannot be negative");
                tl_exit (1);
            }
            break;
        case 'd': {
            char *end;
            errno = 0;
            delay = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end || errno) {
                builtin_error ("failed to parse argument: '%s'", g.optarg);
                tl_exit (1);
            }
            if (delay < 1) {
                builtin_error ("delay must be positive integer");
                tl_exit (1);
            }
            if ((unsigned long) delay > UINT_MAX) {
                builtin_error ("too large delay value");
                tl_exit (1);
            }
            break;
        }
        case 'V':
            puts ("tload from procps-ng 4.0.4");
            tl_exit (0);
            break;
        case 'h': tl_usage (0);
        default: tl_usage (1);
        }
    if (g.noperands) {
        int fd = open (g.operands[0], O_WRONLY);
        if (fd < 0) {
            builtin_error ("can not open tty: %s", strerror (errno));
            tl_exit (1);
        }
        if (fd != 1) {
            dup2 (fd, 1);
            close (fd);
        }
    }
    memset (&act, 0, sizeof act);
    act.sa_handler = tl_signal;
    sigaction (SIGALRM, &act, NULL);
    sigaction (SIGWINCH, &act, NULL);
    bos_pipe_as_given ();
    tl_screen ();
    if (!(scale > 0))
        scale = tl.rows;
    for (;;) {
        double load[3];
        char text[128];
        FILE *f = fopen ("/proc/loadavg", "re");
        int n = f ? fscanf (f, "%lf %lf %lf", load, load + 1, load + 2) : 0;
        if (f)
            fclose (f);
        if (n != 3 || !isfinite (load[0])) {
            builtin_error ("Unable to get load average");
            tl_exit (1);
        }
        if (tl_resized) {
            tl_resized = 0;
            tl_screen ();
        }
        tl_column (load[0], scale);
        n = snprintf (text, sizeof text, " %.2f, %.2f, %.2f", load[0], load[1], load[2]);
        if (n > (int) sizeof text - 1)
            n = (int) sizeof text - 1;
        text[n++] = ' ';
        memcpy (tl.cells, text, (size_t) n < tl.size - 1 ? (size_t) n : tl.size - 1);
        if (write (1, "\033[H", 3) < 0 || write (1, tl.cells, tl.size - 1) < 0) {
            builtin_error ("writing to tty failed: %s", strerror (errno));
            tl_exit (1);
        }
        struct timespec pause = { .tv_sec = delay };
        if (!tl_resized)
            nanosleep (&pause, NULL);
    }
}

int
tload_builtin (WORD_LIST *list)
{
    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("tload"))
        return EXECUTION_SUCCESS;
    return bos_run_apart (list, tl_main);
}

char *tload_doc[] = {
    "Draw the load average as a graph on the terminal.",
    "",
    "Each reading adds a column, with a mark at each whole load. With TTY,",
    "draw on that terminal.",
    "",
    "  -d, --delay SECS  seconds from one reading to the next (5)",
    "  -s, --scale NUM   lines for a load of 1, where that fits",
    (char *) NULL
};

struct builtin tload_struct = {
    "tload", tload_builtin, BUILTIN_ENABLED, tload_doc,
    "tload [-d SECS] [-s NUM] [TTY]", 0
};
