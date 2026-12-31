/* SPDX-License-Identifier: MIT */
/* script [OPTION]... [FILE], with the options, logs and messages of the
   script of util-linux 2.41. Written from its manual and from what the
   program of Debian does; no code of it was used.

   The command gets a pseudo-terminal of its own. This process hands the
   input on, shows the output and writes the logs. It runs in the shell's
   process, so that a signal to `bash -c "script ..."' ends the session as a
   signal to script does. Signals stay blocked but in ppoll, and handlers
   only set flags.

   Names here start with ss_. */
#ifndef BASHOS_SCRIPT_SESSION_H
#define BASHOS_SCRIPT_SESSION_H

#include <poll.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>

#include "command-run.h"
#include "gnu-longopt.h"
#include "util-size.h"

enum { SS_FORCE = BOS_OPT_FIRST };
enum { SS_FORMAT_AUTO, SS_FORMAT_CLASSIC, SS_FORMAT_ADVANCED };

struct ss_log
{
    const char *path;
    FILE *fp;
    int in, out;                /* which streams it keeps */
    int failed;                 /* errno of the first failed write */
};

struct ss_state
{
    struct ss_log *logs;
    int n_logs;
    const char *in_path, *out_path, *timing_path;       /* the last of each */
    int timing_failed;          /* the errno of the first write to it that failed */
    FILE *timing;
    int format, append, flush, quiet, force, echo, give_status;
    const char *command;
    char *shell, *term, *tty, *columns, *lines;
    uint64_t limit, written;
    int over_limit;
    int opened;                 /* standard descriptors opened here */
    struct timespec started, last;
    int master, slave;
    pid_t child;
    int status;                 /* as waitpid gives it */
};

static volatile sig_atomic_t ss_got_winch, ss_got_child, ss_got_flush, ss_got_end;

static void
ss_on_signal (int sig)
{
    if (sig == SIGWINCH)
        ss_got_winch = 1;
    else if (sig == SIGCHLD)
        ss_got_child = 1;
    else if (sig == SIGUSR1)
        ss_got_flush = 1;
    else
        ss_got_end = sig;
}

static const int ss_signals[] = { SIGCHLD, SIGWINCH, SIGUSR1, SIGHUP, SIGINT, SIGQUIT, SIGTERM };
#define SS_N_SIGNALS ((int) (sizeof ss_signals / sizeof *ss_signals))

/* A copy of an exported variable. Bash's getenv gives one buffer to all. */
static char *
ss_env (const char *name)
{
    SHELL_VAR *v = find_variable (name);
    return v && exported_p (v) && !array_p (v) && !assoc_p (v) && value_cell (v)
           ? savestring (value_cell (v)) : NULL;
}

/* "YYYY-MM-DD hh:mm:ss+HH:MM" */
static void
ss_stamp (char *text, size_t size)
{
    time_t now = time (NULL);
    struct tm tm;
    size_t n;

    *text = 0;
    tzset ();
    if (!localtime_r (&now, &tm))
        return;
    n = strftime (text, size, "%Y-%m-%d %H:%M:%S%z", &tm);
    if (n >= 5 && n + 1 < size) {
        memmove (text + n - 1, text + n - 2, 3);
        text[n - 2] = ':';
    }
}

/* Seconds between A and B. */
static double
ss_between (const struct timespec *a, const struct timespec *b)
{
    return (double) (b->tv_sec - a->tv_sec) + (double) (b->tv_nsec - a->tv_nsec) / 1e9;
}

static double
ss_since_last (struct ss_state *s)
{
    struct timespec now;
    double d;
    clock_gettime (CLOCK_MONOTONIC, &now);
    d = ss_between (&s->last, &now);
    s->last = now;
    return d < 0 ? 0 : d;
}

/* One line of text, with spaces for its newlines. */
static void
ss_put_line (FILE *fp, const char *text)
{
    for (; *text; text++)
        putc (*text == '\n' ? ' ' : *text, fp);
}

/* ---- the logs ---- */

/* After something was written to a log: flush it with -f, and keep in FAILED
   why it could not be written. The stream itself has only a mark for that. */
static void
ss_wrote (struct ss_state *s, FILE *fp, int *failed)
{
    if (s->flush)
        fflush (fp);
    if (ferror (fp) && !*failed)
        *failed = errno ? errno : EIO;
}

static void
ss_info (struct ss_state *s, const char *name, const char *value)
{
    if (!s->timing || s->format != SS_FORMAT_ADVANCED)
        return;
    fprintf (s->timing, "H %f %s", 0.0, name);
    if (value && *value) {
        putc (' ', s->timing);
        ss_put_line (s->timing, value);
    }
    putc ('\n', s->timing);
}

static void
ss_signal_line (struct ss_state *s, const char *name, const struct winsize *size)
{
    if (!s->timing || s->format != SS_FORMAT_ADVANCED)
        return;
    fprintf (s->timing, "S %f %s", ss_since_last (s), name);
    if (size)
        fprintf (s->timing, " ROWS=%u COLS=%u", size->ws_row, size->ws_col);
    putc ('\n', s->timing);
    ss_wrote (s, s->timing, &s->timing_failed);
}

static int
ss_open_log (struct ss_state *s, struct ss_log *log)
{
    char stamp[64];
    const char *gap = "";

    log->fp = fopen (log->path, s->append ? "ae" : "we");
    if (!log->fp) {
        builtin_error ("cannot open %s: %s", log->path, strerror (errno));
        return -1;
    }
    ss_stamp (stamp, sizeof stamp);
    fprintf (log->fp, "Script started on %s [", stamp);
    if (s->command) {
        fputs ("COMMAND=\"", log->fp);
        ss_put_line (log->fp, s->command);
        putc ('"', log->fp);
        gap = " ";
    }
    if (s->columns) {
        if (s->term) {
            fprintf (log->fp, "%sTERM=\"%s\"", gap, s->term);
            gap = " ";
        }
        if (s->tty) {
            fprintf (log->fp, "%sTTY=\"%s\"", gap, s->tty);
            gap = " ";
        }
        fprintf (log->fp, "%sCOLUMNS=\"%s\" LINES=\"%s\"", gap, s->columns, s->lines);
    } else
        fprintf (log->fp, "%s<not executed on terminal>", gap);
    fputs ("]\n", log->fp);
    ss_wrote (s, log->fp, &log->failed);
    return 0;
}

static int
ss_open_timing (struct ss_state *s)
{
    char stamp[64];

    if (!strcmp (s->timing_path, "/dev/stderr")) {
        int fd = fcntl (STDERR_FILENO, F_DUPFD_CLOEXEC, 10);
        if (fd >= 0 && !(s->timing = fdopen (fd, "w")))
            close (fd);
    } else
        s->timing = fopen (s->timing_path, "we");
    if (!s->timing) {
        builtin_error ("cannot open %s: %s", s->timing_path, strerror (errno));
        return -1;
    }
    ss_stamp (stamp, sizeof stamp);
    ss_info (s, "START_TIME", stamp);
    if (s->columns) {
        ss_info (s, "TERM", s->term ? s->term : "(null)");
        ss_info (s, "TTY", s->tty);
        ss_info (s, "COLUMNS", s->columns);
        ss_info (s, "LINES", s->lines);
    }
    ss_info (s, "SHELL", s->shell);
    if (s->command)
        ss_info (s, "COMMAND", s->command);
    ss_info (s, "TIMING_LOG", s->timing_path);
    if (s->out_path)
        ss_info (s, "OUTPUT_LOG", s->out_path);
    if (s->in_path)
        ss_info (s, "INPUT_LOG", s->in_path);
    ss_wrote (s, s->timing, &s->timing_failed);
    return 0;
}

static int
ss_exit_code (int status)
{
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* End all logs that are open. */
static void
ss_close_logs (struct ss_state *s)
{
    char stamp[64], text[64];

    ss_stamp (stamp, sizeof stamp);
    for (int i = 0; i < s->n_logs; i++) {
        struct ss_log *log = &s->logs[i];
        if (!log->fp)
            continue;
        if (s->over_limit)
            fprintf (log->fp, "\nScript done on %s [<max output size exceeded>]\n", stamp);
        else
            fprintf (log->fp, "\nScript done on %s [COMMAND_EXIT_CODE=\"%d\"]\n", stamp, ss_exit_code (s->status));
        ss_wrote (s, log->fp, &log->failed);
        if (fclose (log->fp) != 0 && !log->failed)
            log->failed = errno ? errno : EIO;
        log->fp = NULL;
        if (log->failed)
            builtin_error ("write failed: %s: %s", log->path, strerror (log->failed));
    }
    if (s->timing) {
        struct timespec now;
        clock_gettime (CLOCK_MONOTONIC, &now);
        snprintf (text, sizeof text, "%f", ss_between (&s->started, &now));
        ss_info (s, "DURATION", text);
        snprintf (text, sizeof text, "%d", ss_exit_code (s->status));
        ss_info (s, "EXIT_CODE", text);
        ss_wrote (s, s->timing, &s->timing_failed);
        if (fclose (s->timing) != 0 && !s->timing_failed)
            s->timing_failed = errno ? errno : EIO;
        if (s->timing_failed)
            builtin_error ("write failed: %s: %s", s->timing_path, strerror (s->timing_failed));
        s->timing = NULL;
    }
}

/* Keep N bytes of the input ('I') or the output ('O'). */
static void
ss_record (struct ss_state *s, char stream, const char *data, size_t n)
{
    int kept = 0;

    for (int i = 0; i < s->n_logs; i++) {
        struct ss_log *log = &s->logs[i];
        if (!(stream == 'I' ? log->in : log->out))
            continue;
        fwrite (data, 1, n, log->fp);
        ss_wrote (s, log->fp, &log->failed);
        s->written += n;
        kept = 1;
    }
    if (kept && s->timing) {
        int k = s->format == SS_FORMAT_ADVANCED
                ? fprintf (s->timing, "%c %f %zu\n", stream, ss_since_last (s), n)
                : fprintf (s->timing, "%f %zu\n", ss_since_last (s), n);
        if (k > 0)
            s->written += (uint64_t) k;
        ss_wrote (s, s->timing, &s->timing_failed);
    }
    if (kept && s->limit && s->written >= s->limit)
        s->over_limit = 1;
}

/* ---- the session ---- */

/* All of DATA to standard output, also when that does not block. */
static void
ss_show (const char *data, size_t n)
{
    while (n) {
        ssize_t w = write (STDOUT_FILENO, data, n);
        if (w > 0) {
            data += w;
            n -= (size_t) w;
        } else if (w < 0 && errno == EAGAIN) {
            struct pollfd p = { .fd = STDOUT_FILENO, .events = POLLOUT };
            poll (&p, 1, 1000);
        } else if (w == 0 || errno != EINTR)
            return;
    }
}

/* Read what the command wrote and pass it on: 1, or 0 when there is no more. */
static int
ss_take_output (struct ss_state *s)
{
    char buf[BUFSIZ > 8192 ? BUFSIZ : 8192];
    ssize_t n;

    do
        n = read (s->master, buf, sizeof buf);
    while (n < 0 && errno == EINTR);
    if (n <= 0)
        return 0;
    ss_show (buf, (size_t) n);
    ss_record (s, 'O', buf, (size_t) n);
    return 1;
}

static int
ss_open_terminal (struct ss_state *s, const struct termios *mine)
{
    char name[64];
    struct termios t;
    struct winsize size;
    int fd = posix_openpt (O_RDWR | O_NOCTTY | O_CLOEXEC);

    /* Away from 0, 1 and 2, any of which the shell may have closed. */
    if (fd >= 0) {
        s->master = fcntl (fd, F_DUPFD_CLOEXEC, 10);
        close (fd);
    }
    if (fd < 0 || s->master < 0 || grantpt (s->master) < 0 || unlockpt (s->master) < 0
        || ptsname_r (s->master, name, sizeof name) != 0)
        return -1;
    /* Held open here too: the master then never reports a hangup, and the
       end of the session is the end of the command. */
    fd = open (name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    s->slave = fcntl (fd, F_DUPFD_CLOEXEC, 10);
    close (fd);
    if (s->slave < 0 || tcgetattr (s->slave, &t) < 0)
        return -1;
    if (mine) {
        t = *mine;
        if (ioctl (STDIN_FILENO, TIOCGWINSZ, &size) == 0)
            ioctl (s->slave, TIOCSWINSZ, &size);
    }
    if (s->echo)
        t.c_lflag |= ECHO;
    else
        t.c_lflag &= (tcflag_t) ~ECHO;
    if (tcsetattr (s->slave, TCSANOW, &t) < 0)
        return -1;
    return fcntl (s->master, F_SETFL, fcntl (s->master, F_GETFL) | O_NONBLOCK);
}

/* A shell of the same name may still be in PATH. */
static void
ss_exec_in_path (char **argv)
{
    char *path = ss_env ("PATH"), *dir = path ? path : "/bin:/usr/bin", *file, *end;
    int error = ENOENT;

    for (; *argv[0]; dir = end + 1) {
        end = strchrnul (dir, ':');
        if (asprintf (&file, "%.*s%s%s", (int) (end - dir), dir, end == dir ? "" : "/", argv[0]) < 0)
            return;
        execve (file, argv, export_env);
        if (errno != ENOENT && errno != ENOTDIR)
            error = errno;
        free (file);
        if (!*end)
            break;
    }
    errno = error;
}

static void ss_child (struct ss_state *, const sigset_t *) __attribute__ ((noreturn));

static void
ss_child (struct ss_state *s, const sigset_t *mask)
{
    const char *base = strrchr (s->shell, '/');
    char *argv[4];

    setsid ();
    ioctl (s->slave, TIOCSCTTY, 0);
    if (dup2 (s->slave, 0) < 0 || dup2 (s->slave, 1) < 0 || dup2 (s->slave, 2) < 0)
        _exit (126);
    bos_prepare_child ();
    sigprocmask (SIG_SETMASK, mask, NULL);
    maybe_make_export_env ();
    argv[0] = (char *) (base ? base + 1 : s->shell);
    argv[1] = s->command ? "-c" : "-i";
    argv[2] = (char *) s->command;
    argv[3] = NULL;
    if (access (s->shell, X_OK) == 0)
        execve (s->shell, argv, export_env);
    else
        ss_exec_in_path (argv);
    /* Without SHELL, on a system that has no /bin/sh: this shell itself. */
    if (errno == ENOENT && !strcmp (s->shell, "/bin/sh"))
        execve ("/proc/self/exe", argv, export_env);
    fprintf (stderr, "script: failed to execute %s: %s\n", s->shell, strerror (errno));
    fflush (stderr);
    _exit (1);
}

/* End the command: ask, wait up to two seconds, then insist. */
static void
ss_end_child (struct ss_state *s)
{
    static const struct timespec step = { .tv_nsec = 20000000 };
    int status;

    kill (s->child, SIGTERM);
    kill (s->child, SIGCONT);
    for (int i = 0; i < 100; i++) {
        if (waitpid (s->child, &status, WNOHANG) != 0) {
            s->child = 0;
            return;
        }
        nanosleep (&step, NULL);
    }
    kill (s->child, SIGKILL);
    while (waitpid (s->child, &status, 0) < 0 && errno == EINTR)
        ;
    s->child = 0;
}

/* Whether the command still has input to read. */
static int
ss_input_waits (const struct ss_state *s)
{
    struct pollfd p = { .fd = s->slave, .events = POLLIN };
    return poll (&p, 1, 0) > 0;
}

/* Hand input and output on until the command is over. */
static void
ss_relay (struct ss_state *s, const sigset_t *open_mask, int on_terminal)
{
    char buf[4096];
    size_t have = 0, sent = 0;          /* input the command has yet to get */
    int input = 1, end_tries = 0;       /* > 0: the end of the input is due */

    for (;;) {
        struct pollfd p[2];
        struct timespec tick = { .tv_nsec = 10000000 };

        if (ss_got_end) {
            int sig = ss_got_end;
            if (sig != SIGHUP)
                ss_signal_line (s, sig == SIGTERM ? "SIGTERM" : sig == SIGINT ? "SIGINT" : "SIGQUIT", NULL);
            fputs ("\nSession terminated, killing shell...", stderr);
            fflush (stderr);
            ss_end_child (s);
            fputs (" ...killed.\n", stderr);
            fflush (stderr);
            return;
        }
        if (ss_got_flush) {
            ss_got_flush = 0;
            for (int i = 0; i < s->n_logs; i++)
                fflush (s->logs[i].fp);
            if (s->timing)
                fflush (s->timing);
        }
        if (ss_got_winch) {
            struct winsize size;
            ss_got_winch = 0;
            if (on_terminal && ioctl (STDIN_FILENO, TIOCGWINSZ, &size) == 0) {
                ioctl (s->slave, TIOCSWINSZ, &size);
                ss_signal_line (s, "SIGWINCH", &size);
            }
        }
        if (ss_got_child) {
            int status;
            pid_t pid;
            ss_got_child = 0;
            pid = waitpid (s->child, &status, WNOHANG | WUNTRACED);
            if (pid == s->child && WIFSTOPPED (status)) {
                /* Stop along with the command; both go on together. The
                   user's own shell does not stop: nobody could wake it. */
                if (!interactive_shell)
                    kill (getpid (), SIGSTOP);
                kill (s->child, SIGCONT);
            } else if (pid) {
                /* What is left, but not for as long as others hold the
                   terminal and write. */
                struct timespec from, now;
                s->child = 0;
                s->status = pid > 0 ? status : 0;
                clock_gettime (CLOCK_MONOTONIC, &from);
                do {
                    p[0] = (struct pollfd) { .fd = s->master, .events = POLLIN };
                    if (poll (p, 1, 0) <= 0 || !ss_take_output (s))
                        break;
                    clock_gettime (CLOCK_MONOTONIC, &now);
                } while (!s->over_limit && ss_between (&from, &now) < 1);
                return;
            }
        }
        if (end_tries && sent == have) {
            /* A terminal has no end: the command reads the end character
               as one, once it has read all that came before. */
            struct termios t;
            if (--end_tries == 0 || !ss_input_waits (s)) {
                end_tries = 0;
                if (tcgetattr (s->slave, &t) == 0 && t.c_cc[VEOF] != _POSIX_VDISABLE) {
                    buf[0] = (char) t.c_cc[VEOF];
                    sent = 0;
                    have = 1;
                }
            }
        }

        p[0] = (struct pollfd) { .fd = s->master, .events = (short) (POLLIN | (sent < have ? POLLOUT : 0)) };
        p[1] = (struct pollfd) { .fd = input && sent == have ? STDIN_FILENO : -1, .events = POLLIN };
        if (ppoll (p, 2, end_tries ? &tick : NULL, open_mask) < 0) {
            if (errno == EINTR)
                continue;
            ss_end_child (s);
            return;
        }
        if (p[0].revents & POLLOUT) {
            ssize_t w = write (s->master, buf + sent, have - sent);
            if (w > 0)
                sent += (size_t) w;
            else if (w < 0 && errno != EAGAIN && errno != EINTR)
                sent = have;
        }
        if (p[0].revents & ~POLLOUT)
            ss_take_output (s);
        if (p[1].revents && !s->over_limit) {
            ssize_t n = read (STDIN_FILENO, buf, sizeof buf);
            if (n > 0) {
                sent = 0;
                have = (size_t) n;
                ss_record (s, 'I', buf, have);
            } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
                input = 0;
                end_tries = 100;
            }
        }
        if (s->over_limit) {
            if (!s->quiet) {
                printf ("Script terminated, max output files size %ju exceeded.\n", (uintmax_t) s->limit);
                fflush (stdout);
            }
            ss_end_child (s);
            return;
        }
    }
}

static int
ss_session (struct ss_state *s)
{
    struct sigaction action = { .sa_handler = ss_on_signal }, before[SS_N_SIGNALS];
    struct termios mine, raw;
    sigset_t block, mask, open_mask;
    int on_terminal = s->columns && tcgetattr (STDIN_FILENO, &mine) == 0, rc = 0;

    s->master = s->slave = -1;
    if (ss_open_terminal (s, on_terminal ? &mine : NULL) < 0) {
        builtin_error ("failed to create pseudo-terminal: %s", strerror (errno));
        rc = -1;
        goto out;
    }
    sigemptyset (&action.sa_mask);
    sigemptyset (&block);
    for (int i = 0; i < SS_N_SIGNALS; i++)
        sigaddset (&block, ss_signals[i]);
    sigprocmask (SIG_BLOCK, &block, &mask);
    open_mask = mask;
    for (int i = 0; i < SS_N_SIGNALS; i++)
        sigdelset (&open_mask, ss_signals[i]);
    ss_got_winch = ss_got_child = ss_got_flush = ss_got_end = 0;
    s->child = fork ();
    if (s->child < 0) {
        builtin_error ("fork failed: %s", strerror (errno));
        sigprocmask (SIG_SETMASK, &mask, NULL);
        s->child = 0;
        rc = -1;
        goto out;
    }
    if (s->child == 0)
        ss_child (s, &mask);
    for (int i = 0; i < SS_N_SIGNALS; i++)
        sigaction (ss_signals[i], &action, &before[i]);
    if (on_terminal) {
        raw = mine;
        cfmakeraw (&raw);
        tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    }

    ss_relay (s, &open_mask, on_terminal);

    if (on_terminal)
        tcsetattr (STDIN_FILENO, TCSADRAIN, &mine);
    for (int i = 0; i < SS_N_SIGNALS; i++)
        sigaction (ss_signals[i], &before[i], NULL);
    /* The shell's own children may have ended meanwhile. */
    raise (SIGCHLD);
    /* A script file or a user's shell that got the signal gets it as well;
       a process that runs only this command is script itself. */
    if (ss_got_end == SIGHUP ? interactive_shell || !command_execution_string
        : ss_got_end == SIGTERM && !interactive_shell && !command_execution_string && !bos_shim_standalone ()
          && !bos_owns_process ())
        raise (ss_got_end);
    ss_close_logs (s);
    sigprocmask (SIG_SETMASK, &mask, NULL);
out:
    if (s->master >= 0)
        close (s->master);
    if (s->slave >= 0)
        close (s->slave);
    return rc;
}

/* ---- the command ---- */

static void
ss_help (void)
{
    fputs ("Usage:\n"
           " script [options] [file]\n\n"
           "Run a shell or a command on a terminal of its own and keep all it shows.\n\n"
           "Options:\n"
           " -I, --log-in <file>           keep the input in file\n"
           " -O, --log-out <file>          keep the output in file (default: typescript)\n"
           " -B, --log-io <file>           keep input and output in one file\n"
           " -T, --log-timing <file>       keep the times, for scriptreplay\n"
           " -t[<file>], --timing[=<file>] older form of -T; without file: standard error\n"
           " -m, --logging-format <name>   form of the times: classic or advanced\n\n"
           " -a, --append                  add to the files\n"
           " -c, --command <command>       run command with the shell and end\n"
           " -e, --return                  end with the exit status of the command\n"
           " -f, --flush                   write the files after each piece\n"
           "     --force                   use the default file also when it is a link\n"
           " -E, --echo <when>             show the input: auto, always or never\n"
           " -o, --output-limit <size>     end when the files are larger than size\n"
           " -q, --quiet                   no messages about start and end\n\n"
           " -h, --help                    show this help\n"
           " -V, --version                 show the version\n\n"
           "A size may end in K, M, G, T, P, E, Z or Y (powers of 1024), or in KB, MB\n"
           "and so on (powers of 1000).\n\n"
           "`script record' and `script replay' keep and show logs without the lines about\n"
           "start and end; see `help script'.\n", stdout);
}

static int
ss_add_log (struct ss_state *s, const char *path, int in, int out)
{
    struct ss_log *more;

    if (in)
        s->in_path = path;
    if (out)
        s->out_path = path;
    for (int i = 0; i < s->n_logs; i++)
        if (!strcmp (s->logs[i].path, path)) {
            s->logs[i].in |= in;
            s->logs[i].out |= out;
            return 0;
        }
    more = realloc (s->logs, (size_t) (s->n_logs + 1) * sizeof *more);
    if (!more) {
        builtin_error ("%s", strerror (ENOMEM));
        return -1;
    }
    s->logs = more;
    more[s->n_logs++] = (struct ss_log) { .path = path, .in = in, .out = out };
    return 0;
}

/* Standard output is closed at the end of the program elsewhere. */
static int
ss_finish (int rc)
{
    if (fflush (stdout) == 0 && !ferror (stdout))
        return rc;
    clearerr (stdout);
    if (errno == EBADF)
        return rc;
    builtin_error ("write error");
    return EXECUTION_FAILURE;
}

static char *
ss_size_text (unsigned size, const char *variable)
{
    char text[32], *v;
    int n = (int) size;

    if (!n) {
        v = ss_env (variable);
        n = v ? atoi (v) : 0;
        xfree (v);
    }
    snprintf (text, sizeof text, "%d", n > 0 ? n : -1);
    return savestring (text);
}

static int
ss_run (struct ss_state *s)
{
    int rc = 0;

    /* A log must not become the standard output that the shell closed. */
    for (int fd = 0; fd < 3; fd++)
        if (fcntl (fd, F_GETFD) < 0 && open ("/dev/null", O_RDWR | O_CLOEXEC) == fd)
            s->opened |= 1 << fd;

    s->shell = ss_env ("SHELL");
    if (!s->shell)
        s->shell = savestring ("/bin/sh");
    if (isatty (STDIN_FILENO)) {
        struct winsize size = { 0 };
        const char *tty = ttyname (STDIN_FILENO);
        ioctl (STDOUT_FILENO, TIOCGWINSZ, &size);
        s->term = ss_env ("TERM");
        s->tty = tty ? savestring (tty) : NULL;
        s->columns = ss_size_text (size.ws_col, "COLUMNS");
        s->lines = ss_size_text (size.ws_row, "LINES");
    }
    if (!s->quiet) {
        printf ("Script started");
        if (s->out_path)
            printf (", output log file is '%s'", s->out_path);
        if (s->in_path)
            printf (", input log file is '%s'", s->in_path);
        if (s->timing_path)
            printf (", timing file is '%s'", s->timing_path);
        puts (".");
    }
    fflush (stdout);
    clock_gettime (CLOCK_MONOTONIC, &s->started);
    s->last = s->started;
    for (int i = 0; i < s->n_logs && !rc; i++)
        rc = ss_open_log (s, &s->logs[i]);
    if (!rc && s->timing_path)
        rc = ss_open_timing (s);
    if (!rc)
        rc = ss_session (s);
    ss_close_logs (s);
    if (!s->quiet)
        puts ("Script done.");
    rc = ss_finish (rc < 0 || s->over_limit ? EXECUTION_FAILURE
                    : s->give_status ? ss_exit_code (s->status) : EXECUTION_SUCCESS);
    for (int fd = 0; fd < 3; fd++)
        if (s->opened & 1 << fd)
            close (fd);
    return rc;
}

static int
ss_command (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "append", BOS_NO_ARG, 'a' }, { "command", BOS_REQ_ARG, 'c' }, { "echo", BOS_REQ_ARG, 'E' },
        { "return", BOS_NO_ARG, 'e' }, { "flush", BOS_NO_ARG, 'f' }, { "force", BOS_NO_ARG, SS_FORCE },
        { "log-in", BOS_REQ_ARG, 'I' }, { "log-out", BOS_REQ_ARG, 'O' }, { "log-io", BOS_REQ_ARG, 'B' },
        { "log-timing", BOS_REQ_ARG, 'T' }, { "logging-format", BOS_REQ_ARG, 'm' },
        { "output-limit", BOS_REQ_ARG, 'o' }, { "quiet", BOS_NO_ARG, 'q' },
        { "timing", BOS_OPT_ARG, 't' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    struct ss_state s = { .echo = 1 };
    bos_getopt g;
    int c, k, rc = EXECUTION_FAILURE;

    bos_getopt_init (&g, "script", "aB:c:eE:fI:O:o:qm:T:t::Vh", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': s.append = 1; break;
        case 'c': s.command = g.optarg; break;
        case 'e': s.give_status = 1; break;
        case 'f': s.flush = 1; break;
        case 'q': s.quiet = 1; break;
        case SS_FORCE: s.force = 1; break;
        case 'E':
            if (!strcmp (g.optarg, "auto") || !strcmp (g.optarg, "always"))
                s.echo = 1;
            else if (!strcmp (g.optarg, "never"))
                s.echo = 0;
            else {
                builtin_error ("unsupported echo mode: '%s'", g.optarg);
                goto out;
            }
            break;
        case 'B': case 'I': case 'O':
            if (ss_add_log (&s, g.optarg, c != 'O', c != 'I') < 0)
                goto out;
            break;
        case 'T': s.timing_path = g.optarg; break;
        case 't': s.timing_path = g.optarg ? g.optarg : "/dev/stderr"; break;
        case 'm':
            if (!strcmp (g.optarg, "classic"))
                s.format = SS_FORMAT_CLASSIC;
            else if (!strcmp (g.optarg, "advanced"))
                s.format = SS_FORMAT_ADVANCED;
            else {
                builtin_error ("unsupported logging format: '%s'", g.optarg);
                goto out;
            }
            break;
        case 'o':
            if ((k = bashos_parse_size (g.optarg, &s.limit)) < 0) {
                builtin_error ("failed to parse output limit size: '%s': %s", g.optarg, strerror (-k));
                goto out;
            }
            break;
        case 'V':
            puts ("script from util-linux 2.41.5");
            rc = ss_finish (EXECUTION_SUCCESS);
            goto out;
        case 'h': case BOS_OPT_HELP:
            ss_help ();
            rc = ss_finish (EXECUTION_SUCCESS);
            goto out;
        default:
            goto out;
        }
    if (g.noperands > (s.n_logs ? 0 : 1)) {
        builtin_error ("unexpected number of arguments");
        bos_try_help ("script");
        goto out;
    }
    if (!s.n_logs) {
        if (!g.noperands && !s.force) {
            struct stat st;
            if (lstat ("typescript", &st) == 0 && (S_ISLNK (st.st_mode) || st.st_nlink > 1)) {
                builtin_error ("output file `typescript' is a link\n"
                               "Use --force if you really want to use it.\nProgram not started.");
                goto out;
            }
        }
        if (ss_add_log (&s, g.noperands ? g.operands[0] : "typescript", 0, 1) < 0)
            goto out;
    }
    if (s.in_path && s.out_path && s.timing_path) {
        if (s.format == SS_FORMAT_CLASSIC) {
            builtin_error ("log multiple streams is mutually exclusive with 'classic' format");
            goto out;
        }
        s.format = SS_FORMAT_ADVANCED;
    } else if (s.format == SS_FORMAT_AUTO)
        s.format = s.in_path ? SS_FORMAT_ADVANCED : SS_FORMAT_CLASSIC;
    rc = ss_run (&s);
out:
    bos_getopt_free (&g);
    free (s.logs);
    xfree (s.shell);
    xfree (s.term);
    xfree (s.tty);
    xfree (s.columns);
    xfree (s.lines);
    return rc;
}

/* Whether LIST is `record' or `replay' as this command had them before it
   took the options of util-linux, and not a FILE of that name. */
static int
ss_older_word (WORD_LIST *list)
{
    int replay = !strcmp (list->word->word, "replay"), words = 0;

    if (!replay && strcmp (list->word->word, "record"))
        return 0;
    for (WORD_LIST *w = list->next; w; w = w->next) {
        const char *t = w->word->word;
        if (!replay && t[0] == '-' && t[1] && strchr ("OITA", t[1]) && !t[2])
            return 1;
        if (t[0] != '-' || !t[1])
            words++;
        else if (strchr (replay ? "dIcxF" : "cmlE", t[1]) && !t[2] && w->next)
            w = w->next;
    }
    return replay && words >= 2;
}

#endif
