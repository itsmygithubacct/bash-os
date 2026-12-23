/* SPDX-License-Identifier: MIT */
/* scriptlive [OPTION]... TIMINGFILE TYPESCRIPT: run a session again, by
   typing the input that script kept into a new shell at the pace it had.

   Written for bash-os from scriptlive(1), script(1) and the behaviour of
   util-linux 2.41. */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "command-run.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "script-log.h"
#include "shim-prog-name.h"

static WORD_LIST *sl_words;
static const char *sl_prog;
static struct {
    struct sr_times times;
    struct sr_log log;
    int both;                           /* the log has output, too */
    double divisor, longest;
    int no_echo;
    const char *command, *shell;

    int terminal;                       /* standard input is one */
    struct termios mine;
    int master, slave;
    pid_t child;

    double delay;                       /* until the next input */
    struct timespec due;
    unsigned long long left;            /* bytes of this entry to type */
    int finished, wrong;                /* the timing file ended; is broken */
    char typed[8192];                   /* on the way to the shell */
    size_t from, to;
    char last;                          /* the last character typed */
} sl;

static volatile sig_atomic_t sl_child_ended, sl_resized, sl_end;

static void
sl_on_signal (int sig)
{
    if (sig == SIGCHLD)
        sl_child_ended = 1;
    else if (sig == SIGWINCH)
        sl_resized = 1;
    else
        sl_end = sig;
}

static void
sl_say (const char *before, const char *text, const char *more, const char *after)
{
    const char *end = sl.terminal ? "\r\n" : "\n";
    printf ("%s>>> scriptlive: %s%s%s%s", *before ? end : "", text, more, after, end);
    fflush (stdout);
}

/* ---- the shell ---- */

static void
sl_child (const char *slave_name)
{
    static const int reset[] = { SIGCHLD, SIGWINCH, SIGINT, SIGTERM, SIGHUP, SIGPIPE, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU };
    const char *base = strrchr (sl.shell, '/');
    sigset_t none;
    setsid ();
    int slave = open (slave_name, O_RDWR);
    if (slave < 0)
        _exit (EXECUTION_FAILURE);
    ioctl (slave, TIOCSCTTY, 0);
    dup2 (slave, STDIN_FILENO);
    dup2 (slave, STDOUT_FILENO);
    dup2 (slave, STDERR_FILENO);
    if (slave > STDERR_FILENO)
        close (slave);
    for (size_t i = 0; i < sizeof reset / sizeof *reset; i++)
        signal (reset[i], SIG_DFL);
    sigemptyset (&none);
    sigprocmask (SIG_SETMASK, &none, NULL);
    bos_prepare_child ();
    base = base ? base + 1 : sl.shell;
    if (sl.command)
        execl (sl.shell, base, "-c", sl.command, (char *) NULL);
    else
        execl (sl.shell, base, "-i", (char *) NULL);
    builtin_error ("failed to execute %s: %s", sl.shell, strerror (errno));
    fflush (stderr);
    _exit (EXECUTION_FAILURE);
}

static void
sl_start (void)
{
    struct termios t;
    struct winsize size;
    const char *name;
    sl.master = posix_openpt (O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (sl.master < 0 || grantpt (sl.master) || unlockpt (sl.master) || !(name = ptsname (sl.master))) {
        builtin_error ("failed to create pseudo-terminal: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    /* Settings of the slave last only while it is open; it also tells
       whether the shell has read what was typed. */
    int slave = sl.slave = open (name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (slave < 0) {
        builtin_error ("failed to create pseudo-terminal: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (sl.terminal) {
        t = sl.mine;
        if (!ioctl (STDIN_FILENO, TIOCGWINSZ, &size))
            ioctl (slave, TIOCSWINSZ, &size);
    } else
        tcgetattr (slave, &t);
    if (sl.no_echo)
        t.c_lflag &= ~(tcflag_t) ECHO;
    else
        t.c_lflag |= ECHO;
    tcsetattr (slave, TCSANOW, &t);
    fflush (stdout);
    sl.child = fork ();
    if (sl.child < 0) {
        builtin_error ("cannot create child process: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (!sl.child)
        sl_child (name);
    fcntl (sl.master, F_SETFL, fcntl (sl.master, F_GETFL) | O_NONBLOCK);
}

/* ---- the input ---- */

static int
sl_pass_output (unsigned long long size)
{
    char buffer[8192];
    while (size) {
        size_t n = fread (buffer, 1, size < sizeof buffer ? (size_t) size : sizeof buffer, sl.log.fp);
        if (!n)
            break;
        size -= n;
    }
    return 0;
}

/* Find the next input and when it is due. The delays of what is not typed
   count for what comes next. */
static void
sl_next (void)
{
    struct sr_entry e;
    int more;
    double delay = 0;
    while ((more = sr_next_entry (&sl.times, &e)) > 0) {
        delay += e.delay;
        /* The classic form does not tell input from output. */
        if (e.kind == SR_IN || (e.kind == SR_OUT && !sl.times.advanced))
            break;
        if (e.kind == SR_OUT && sl.both)
            sl_pass_output (e.size);
    }
    if (more <= 0) {
        sl.finished = 1;
        sl.wrong = more < 0;
        return;
    }
    sl.left = e.size;
    if (sl.divisor != 0)
        delay /= sl.divisor;
    if (sl.longest != 0 && delay > sl.longest)
        delay = sl.longest;
    if (!(delay > 0))
        delay = 0;
    if (delay > 1e9)
        delay = 1e9;
    clock_gettime (CLOCK_MONOTONIC, &sl.due);
    sl.due.tv_sec += (time_t) delay;
    sl.due.tv_nsec += (long) ((delay - (double) (time_t) delay) * 1e9);
    if (sl.due.tv_nsec >= 1000000000) {
        sl.due.tv_nsec -= 1000000000;
        sl.due.tv_sec++;
    }
}

/* The time until the next input is due; 0 when it is. */
static int
sl_time_left (struct timespec *left)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    left->tv_sec = sl.due.tv_sec - now.tv_sec;
    left->tv_nsec = sl.due.tv_nsec - now.tv_nsec;
    if (left->tv_nsec < 0) {
        left->tv_nsec += 1000000000;
        left->tv_sec--;
    }
    if (left->tv_sec >= 0 && (left->tv_sec || left->tv_nsec))
        return 1;
    left->tv_sec = left->tv_nsec = 0;
    return 0;
}

/* Type the end of the input. In the middle of a line the first one only
   hands over the line. */
static void
sl_type_end (void)
{
    struct termios t;
    char end = 4;
    if (!tcgetattr (sl.master, &t) && t.c_cc[VEOF] != _POSIX_VDISABLE)
        end = (char) t.c_cc[VEOF];
    sl.from = sl.to = 0;
    if (sl.last && sl.last != '\n' && sl.last != '\r')
        sl.typed[sl.to++] = end;
    sl.typed[sl.to++] = end;
    sl.last = 0;
}

/* Put what is to be typed now into the empty buffer. */
static void
sl_fill (void)
{
    struct timespec left;
    while (!sl.finished && sl.from == sl.to && !sl_time_left (&left)) {
        sl.from = sl.to = 0;
        if (sl.left) {
            sl.to = fread (sl.typed, 1, sl.left < sizeof sl.typed ? (size_t) sl.left : sizeof sl.typed, sl.log.fp);
            sl.left = sl.to ? sl.left - sl.to : 0;
            if (sl.to)
                sl.last = sl.typed[sl.to - 1];
        }
        if (!sl.left)
            sl_next ();
    }
}

/* ---- the session ---- */

static int
sl_show (const char *text, size_t size)
{
    while (size) {
        ssize_t n = write (STDOUT_FILENO, text, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        text += n;
        size -= (size_t) n;
    }
    return 0;
}

/* Copy what the shell printed: 1, 0 when there is nothing now, or -1 when
   it cannot be shown. */
static int
sl_copy_output (void)
{
    char buffer[8192];
    ssize_t n = read (sl.master, buffer, sizeof buffer);
    return n <= 0 ? 0 : sl_show (buffer, (size_t) n) ? -1 : 1;
}

/* Whether the shell has not read yet what was typed. */
static int
sl_unread (void)
{
    struct pollfd p = { .fd = sl.slave, .events = POLLIN };
    return poll (&p, 1, 0) > 0;
}

/* Whether the terminal of the shell collects lines, as it does while a
   command runs; a shell that edits lines turns that off at its prompt. */
static int
sl_collects_lines (void)
{
    struct termios t;
    return !tcgetattr (sl.slave, &t) && t.c_lflag & ICANON;
}

/* Type and copy until the shell ends; -1 when its output cannot be shown. */
static int
sl_run (const sigset_t *mask)
{
    int listening = 1, typed_end = 0, again = 0, patience = 200, quiet = 0, shown;
    sl_next ();
    while (!sl_end && !sl_child_ended) {
        struct pollfd p[2] = { { .fd = sl.master, .events = POLLIN }, { .fd = -1, .events = POLLIN } };
        struct timespec left, *wait = NULL;
        if (sl_resized) {
            struct winsize size;
            sl_resized = 0;
            if (!ioctl (STDIN_FILENO, TIOCGWINSZ, &size))
                ioctl (sl.master, TIOCSWINSZ, &size);
        }
        sl_fill ();
        if (sl.from == sl.to && sl.finished && !typed_end) {
            /* A shell that edits lines would lose an end typed ahead, so
               wait until it has read all and is silent for a moment. */
            if (sl_unread ())
                quiet = 0;
            if (patience && quiet < 10) {
                patience--;
                quiet++;
                left = (struct timespec) { 0, 10000000 };
                wait = &left;
            } else {
                again = sl_collects_lines ();
                sl_type_end ();
                typed_end = 1;
            }
        }
        if (sl.from < sl.to)
            p[0].events |= POLLOUT;
        else {
            if (listening)
                p[1].fd = STDIN_FILENO;
            if (!sl.finished) {
                sl_time_left (&left);
                wait = &left;
            }
        }
        if (ppoll (p, 2, wait, mask) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            if (sl_copy_output () < 0)
                return -1;
            quiet = 0;
            /* It came while a command ran, and the shell did not see it. */
            if (again && sl.from == sl.to && !sl_collects_lines ()) {
                again = 0;
                sl_type_end ();
            }
        }
        if (p[0].revents & POLLOUT) {
            ssize_t n = write (sl.master, sl.typed + sl.from, sl.to - sl.from);
            if (n > 0)
                sl.from += (size_t) n;
            else if (n < 0 && errno != EAGAIN && errno != EINTR)
                sl.from = sl.to;
        }
        if (p[1].revents) {
            ssize_t n = read (STDIN_FILENO, sl.typed, sizeof sl.typed);
            if (n > 0) {
                again = 0;
                sl.from = 0;
                sl.to = (size_t) n;
                sl.last = sl.typed[n - 1];
            } else if (!n || (errno != EINTR && errno != EAGAIN)) {
                /* Nobody is there: this ends the session. */
                listening = 0;
                sl.finished = 1;
            }
        }
    }
    while (!sl_end && (shown = sl_copy_output ()))
        if (shown < 0)
            return -1;
    return 0;
}

static void
sl_session (void)
{
    static const int signals[] = { SIGCHLD, SIGWINCH, SIGINT, SIGTERM, SIGHUP };
    struct sigaction action = { .sa_handler = sl_on_signal, .sa_flags = SA_NOCLDSTOP };
    struct termios raw;
    sigset_t block, mask;
    sl_child_ended = sl_resized = sl_end = 0;
    sigemptyset (&action.sa_mask);
    sigemptyset (&block);
    for (int i = 0; i < 5; i++)
        sigaddset (&block, signals[i]);
    sigprocmask (SIG_BLOCK, &block, &mask);
    for (int i = 0; i < 5; i++) {
        sigaction (signals[i], &action, NULL);
        sigdelset (&mask, signals[i]);
    }
    sl.terminal = isatty (STDIN_FILENO) && !tcgetattr (STDIN_FILENO, &sl.mine);
    if (sl.terminal) {
        raw = sl.mine;
        cfmakeraw (&raw);
        tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    }
    sl_say ("", "Starting your typescript execution by ", sl.command ? sl.command : sl.shell, ".");
    sl_start ();
    int failed = sl_run (&mask) < 0 ? errno : 0;
    close (sl.slave);
    close (sl.master);
    if (failed)
        kill (sl.child, SIGHUP);
    if (!sl_end && !failed) {
        while (waitpid (sl.child, NULL, 0) < 0 && errno == EINTR)
            ;
        sl_say ("\n", "done", "", ".");
    }
    if (sl.terminal)
        tcsetattr (STDIN_FILENO, TCSADRAIN, &sl.mine);
    if (sl_end) {
        signal (sl_end, SIG_DFL);
        sigemptyset (&block);
        sigaddset (&block, sl_end);
        raise (sl_end);
        sigprocmask (SIG_UNBLOCK, &block, NULL);
        _exit (128 + sl_end);
    }
    if (failed) {
        builtin_error ("write error: %s", strerror (failed));
        _exit (EXECUTION_FAILURE);
    }
    if (sl.wrong) {
        builtin_error ("%s: line %d: timing file error: %s", sl.times.path, sl.times.line, strerror (EINVAL));
        _exit (EXECUTION_FAILURE);
    }
}

static void
sl_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "command", BOS_REQ_ARG, 'c' }, { "divisor", BOS_REQ_ARG, 'd' }, { "echo", BOS_REQ_ARG, 'E' },
        { "help", BOS_NO_ARG, 'h' }, { "log-in", BOS_REQ_ARG, 'I' }, { "log-io", BOS_REQ_ARG, 'B' },
        { "log-timing", BOS_REQ_ARG, 'T' }, { "maxdelay", BOS_REQ_ARG, 'm' }, { "timing", BOS_REQ_ARG, 't' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    int option, used = 0, divided = 0, one = 0;
    bos_getopt g;
    char *end;
    (void) argc;
    (void) argv;
    memset (&sl, 0, sizeof sl);
    sl.divisor = 1;
    bos_getopt_init (&g, sl_prog, "c:B:I:T:t:d:m:E:Vh", longs, sl_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 't': case 'T': sl.times.path = g.optarg; break;
        case 'I': case 'B':
            if (one && one != option) {
                builtin_error ("mutually exclusive arguments: --log-io --log-in");
                _exit (EXECUTION_FAILURE);
            }
            one = option;
            sl.log.path = g.optarg;
            sl.both = option == 'B';
            break;
        case 'c': sl.command = g.optarg; break;
        case 'd':
            if (sr_divisor (g.optarg, &sl.divisor))
                _exit (EXECUTION_FAILURE);
            divided = 1;
            break;
        case 'm':
            sl.longest = strtod (g.optarg, &end);
            if (end == g.optarg || *end) {
                builtin_error ("failed to parse maximal delay argument: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'E':
            if (strcmp (g.optarg, "auto") && strcmp (g.optarg, "always") && strcmp (g.optarg, "never")) {
                builtin_error ("unsupported echo mode: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            sl.no_echo = !strcmp (g.optarg, "never");
            break;
        case 'V':
            puts ("scriptlive from util-linux 2.41 (bash-os)");
            return;
        case 'h': case BOS_OPT_HELP:
            if (!bos_gnu_help ("scriptlive"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (!sl.times.path && used < g.noperands)
        sl.times.path = g.operands[used++];
    if (!sl.times.path) {
        builtin_error ("timing file not specified");
        _exit (EXECUTION_FAILURE);
    }
    if (!sl.log.path && used < g.noperands)
        sl.log.path = g.operands[used++];
    if (!sl.log.path) {
        builtin_error ("stdin typescript file not specified");
        _exit (EXECUTION_FAILURE);
    }
    if (!divided && used < g.noperands && sr_divisor (g.operands[used], &sl.divisor))
        _exit (EXECUTION_FAILURE);
    if (!(sl.shell = bos_exported ("SHELL")))
        sl.shell = "/bin/bash";
    if (sr_read_times (&sl.times) || sr_open_log (&sl.log))
        _exit (EXECUTION_FAILURE);
    sl_session ();
}

int
scriptlive_builtin (WORD_LIST *list)
{
    sl_prog = bos_shim_prog_name ("scriptlive");
    sl_words = list;
    return bos_run_apart_output (list, sl_main);
}

char *scriptlive_doc[] = {
    "Run a session again that `script' kept.",
    "",
    "The input of the session is typed into a new shell, on a terminal of its",
    "own and at the pace it had. All commands in it are run again: look at",
    "them first with `scriptreplay --stream in'. What is typed meanwhile goes",
    "to the shell, too.",
    "",
    "Options:",
    "  -t, --timing FILE      the times that script kept",
    "  -T, --log-timing FILE  the same",
    "  -I, --log-in FILE      the input of the session",
    "  -B, --log-io FILE      input and output in one file",
    "  -c, --command COMMAND  run this instead of an interactive shell",
    "  -d, --divisor N        go N times as fast",
    "  -m, --maxdelay N       never wait longer than N seconds",
    "  -E, --echo WHEN        whether the terminal echoes the input: auto,",
    "                         always or never",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0 after the session, whatever its commands returned; 1 for wrong use.",
    (char *) NULL
};

struct builtin scriptlive_struct = {
    "scriptlive", scriptlive_builtin, BUILTIN_ENABLED, scriptlive_doc,
    "scriptlive [OPTION]... TIMINGFILE TYPESCRIPT", 0
};
