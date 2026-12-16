/* SPDX-License-Identifier: MIT */
/* script.c — script(1)-style session recorder + asciinema v2 cast.
 *
 * Plan B-1 (multiplexer-adjacent). Spawns a child shell on a pty;
 * proxies stdin↔master, master→stdout + log file. Optional timing
 * file (util-linux script -t format) and asciinema cast file.
 *
 * Verbs:
 *   script record [-c CMD] [-O OUT] [-T TIMING] [-A CAST]
 *       Spawn shell (or CMD), record session.
 *
 *       -c CMD       command to spawn (default: $SHELL or /bin/bash)
 *       -O OUT       typescript file (raw output bytes)
 *       -I IN        input log (raw input bytes); -O and -I may repeat,
 *                    and a name given to both logs both directions
 *       -T TIMING    util-linux timing file ("<delay> <bytes>" lines)
 *       -A CAST      asciinema v2 cast file (JSON-lines)
 *
 *   script replay TIMING OUT [-d DIVISOR]
 *       Re-emit OUT to stdout pacing per TIMING.
 *
 * Uses pty's posix_openpt + grantpt for the master pty allocation.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <termios.h>
#include <signal.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>

#include "loadables.h"
#include "command-run.h"

/* JSON-encode a chunk of bytes (printable + escape backslash, quote,
   control chars). Returns malloc'd; caller frees. */
static char *
bsc_json_encode (const unsigned char *data, size_t n)
{
    /* Worst case: 6 chars per byte (\u00XX). */
    char *out = malloc (n * 6 + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = data[i];
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char) c; }
        else if (c == '\n')  { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r')  { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c == '\t')  { out[o++] = '\\'; out[o++] = 't'; }
        else if (c < 0x20)   { o += (size_t) sprintf (out + o, "\\u%04x", c); }
        else                 { out[o++] = (char) c; }
    }
    out[o] = '\0';
    return out;
}

static double
bsc_now_secs (void)
{
    struct timespec ts;
    clock_gettime (CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

static long long
bsc_parse_limit (const char *s)
{
    char *end = NULL;
    long double v;
    if (!s || !*s) return -1;
    errno = 0;
    v = strtold (s, &end);
    if (errno || end == s || !isfinite (v) || v < 0) return -1;
    /* util-linux sizes: K, M, G, T, P or E alone or with "iB" are powers
       of 1024; with "B" they are powers of 1000. */
    if (*end) {
        static const char units[] = "KMGTPE";
        const char *u = strchr (units, toupper ((unsigned char) *end));
        if (!u) return -1;
        long double base = 1024.0L;
        if (!end[1]) ;
        else if (!strcmp (end + 1, "iB")) ;
        else if (!strcmp (end + 1, "B")) base = 1000.0L;
        else return -1;
        for (const char *k = units; k <= u; k++)
            v *= base;
    }
    /* LLONG_MAX rounds up in double precision.  Compare against the
       exclusive upper bound before converting, including after scaling. */
    if (!isfinite (v) || v >= (long double) LLONG_MAX + 1.0L) return -1;
    return (long long) v;
}

static int
bsc_echo_mode (const char *s, int *out)
{
    if (!s || !out) return -1;
    if (strcmp (s, "auto") == 0) { *out = -1; return 0; }
    if (strcmp (s, "never") == 0) { *out = 0; return 0; }
    if (strcmp (s, "always") == 0) { *out = 1; return 0; }
    return -1;
}

static int
bsc_apply_echo (int fd, int mode)
{
    struct termios tio;
    if (mode < 0) return 0;
    if (tcgetattr (fd, &tio) < 0) return -1;
    if (mode)
        tio.c_lflag |= ECHO;
    else
        tio.c_lflag &= (tcflag_t) ~ECHO;
    return tcsetattr (fd, TCSANOW, &tio);
}

static void
bsc_timing_event (FILE *ftim, int advanced, char tag, double delta, long bytes)
{
    if (!ftim) return;
    if (advanced)
        fprintf (ftim, "%c %.6f %ld\n", tag, delta, bytes);
    else if (tag == 'O')
        fprintf (ftim, "%.6f %ld\n", delta, bytes);
}

static void
bsc_timing_resize (FILE *ftim, int advanced, double delta,
                   unsigned int rows, unsigned int cols)
{
    if (!ftim) return;
    if (advanced)
        fprintf (ftim, "S %.6f SIGWINCH ROWS=%u COLS=%u\n", delta, rows, cols);
    else
        fprintf (ftim, "%.6f RESIZE %u %u\n", delta, rows, cols);
}

static void
bsc_timing_header (FILE *ftim, int advanced, const char *key, const char *value)
{
    if (!ftim || !advanced || !key || !value) return;
    fprintf (ftim, "H 0.000000 %s %s\n", key, value);
}

/* Save current termios; switch to raw. */
static struct termios bsc_saved_tio;
static int bsc_tio_saved = 0;

static int
bsc_set_raw (void)
{
    if (!isatty (STDIN_FILENO)) return 0;  /* nothing to save */
    if (tcgetattr (STDIN_FILENO, &bsc_saved_tio) < 0) return -1;
    bsc_tio_saved = 1;
    struct termios raw = bsc_saved_tio;
    raw.c_iflag &= (tcflag_t) ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    raw.c_oflag &= (tcflag_t) ~OPOST;
    raw.c_lflag &= (tcflag_t) ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag &= (tcflag_t) ~(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    return 0;
}

static void
bsc_restore_tio (void)
{
    if (bsc_tio_saved) tcsetattr (STDIN_FILENO, TCSANOW, &bsc_saved_tio);
    bsc_tio_saved = 0;
}

/* Stage 46.A — SIGWINCH capture: a signal handler sets the flag,
 * the main record loop tests it on each tick, propagates the new
 * window size to the slave pty, and emits a RESIZE marker into
 * the typescript / asciinema-cast streams so scriptreplay can
 * reproduce the resize. The handler does the bare minimum that's
 * async-signal-safe; everything else lives in the loop. */
static volatile sig_atomic_t bsc_winch_pending = 0;
static void bsc_winch_handler (int sig) { (void) sig; bsc_winch_pending = 1; }

struct bsc_child_guard {
    struct sigaction old_chld;
    sigset_t oldmask;
};

static int
bsc_child_guard_begin (struct bsc_child_guard *g)
{
    struct sigaction dfl;
    sigset_t block;
    memset (&dfl, 0, sizeof dfl);
    dfl.sa_handler = SIG_DFL;
    sigemptyset (&dfl.sa_mask);
    if (sigaction (SIGCHLD, &dfl, &g->old_chld) < 0)
        return -1;
    sigemptyset (&block);
    sigaddset (&block, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &block, &g->oldmask) < 0) {
        sigaction (SIGCHLD, &g->old_chld, NULL);
        return -1;
    }
    return 0;
}

static void
bsc_child_guard_parent_end (struct bsc_child_guard *g)
{
    sigprocmask (SIG_SETMASK, &g->oldmask, NULL);
    sigaction (SIGCHLD, &g->old_chld, NULL);
}

static void
bsc_child_guard_child_end (struct bsc_child_guard *g)
{
    sigprocmask (SIG_SETMASK, &g->oldmask, NULL);
}

/* The local time as util-linux writes it in typescript markers and the
   advanced log's START_TIME: "YYYY-MM-DD hh:mm:ss+HH:MM". */
static void
bsc_time_stamp (char *stamp, size_t size)
{
    time_t now = time (NULL);
    struct tm tm;
    stamp[0] = '\0';
    if (localtime_r (&now, &tm))
    {
        size_t len = strftime (stamp, size, "%Y-%m-%d %H:%M:%S%z", &tm);
        if (len >= 5 && len + 1 < size) {
            memmove (stamp + len - 1, stamp + len - 2, 3);
            stamp[len - 2] = ':';
        }
    }
}

/* The size recorded in the logs: standard output's terminal, else COLUMNS
   and LINES, else -1, as util-linux has it. */
static void
bsc_log_size (int *cols, int *rows)
{
    struct winsize ws = { 0 };
    ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws);
    const char *c = getenv ("COLUMNS"), *r = getenv ("LINES");
    *cols = ws.ws_col ? ws.ws_col : c && atoi (c) > 0 ? atoi (c) : -1;
    *rows = ws.ws_row ? ws.ws_row : r && atoi (r) > 0 ? atoi (r) : -1;
}

static void
bsc_session_marker (FILE *fp, int start, int status, const char *cmd)
{
    char stamp[64];
    bsc_time_stamp (stamp, sizeof stamp);
    if (start) {
        /* util-linux follows the date with the command, newlines made
           spaces, and the terminal, or a note that there was none. */
        int x = 0;
        fprintf (fp, "Script started on %s [", stamp);
        if (cmd) {
            fputs ("COMMAND=\"", fp);
            for (const char *c = cmd; *c; c++) putc (*c == '\n' ? ' ' : *c, fp);
            putc ('"', fp);
            x = 1;
        }
        if (isatty (STDIN_FILENO)) {
            const char *term = getenv ("TERM");
            const char *tty = ttyname (STDIN_FILENO);
            int cols, rows;
            if (term) { fprintf (fp, "%sTERM=\"%s\"", x ? " " : "", term); x = 1; }
            if (tty) { fprintf (fp, "%sTTY=\"%s\"", x ? " " : "", tty); x = 1; }
            bsc_log_size (&cols, &rows);
            fprintf (fp, "%sCOLUMNS=\"%d\" LINES=\"%d\"", x ? " " : "", cols, rows);
        } else
            fprintf (fp, "%s<not executed on terminal>", x ? " " : "");
        fputs ("]\n", fp);
    }
    else if (status < 0)
        fprintf (fp, "\nScript done on %s [<max output size exceeded>]\n", stamp);
    else
        fprintf (fp, "\nScript done on %s [COMMAND_EXIT_CODE=\"%d\"]\n", stamp, status);
}

/* util-linux script keeps every -I, -O and -B log: one file per name,
   given the input, the output or both. */
#define BSC_MAX_LOGS 16
struct bsc_log { const char *path; FILE *fp; int in, out; };

static int
bsc_add_log (struct bsc_log *logs, int *n, const char *path, int in, int out)
{
    for (int i = 0; i < *n; i++)
        if (strcmp (logs[i].path, path) == 0) {
            logs[i].in |= in;
            logs[i].out |= out;
            return 0;
        }
    if (*n >= BSC_MAX_LOGS) return -1;
    logs[*n].path = path;
    logs[*n].fp = NULL;
    logs[*n].in = in;
    logs[*n].out = out;
    (*n)++;
    return 0;
}

static int
bsc_close_logs (struct bsc_log *logs, int n)
{
    int err = 0;
    for (int i = 0; i < n; i++) {
        if (logs[i].fp && fclose (logs[i].fp) != 0) err = 1;
        logs[i].fp = NULL;
    }
    return err;
}

static void
bsc_log_write (struct bsc_log *logs, int n, int input, const char *buf,
               size_t len, int flush_mode)
{
    for (int i = 0; i < n; i++) {
        if (!logs[i].fp || !(input ? logs[i].in : logs[i].out)) continue;
        fwrite (buf, 1, len, logs[i].fp);
        if (flush_mode) { fflush (logs[i].fp); fdatasync (fileno (logs[i].fp)); }
    }
}

static int
bsc_record_cmd (WORD_LIST *args)
{
    struct bsc_log logs[BSC_MAX_LOGS];
    int nlogs = 0;
    const char *user_cmd = NULL;
    const char *out_path = NULL, *in_path = NULL, *tim_path = NULL, *cast_path = NULL;
    int timing_advanced = 0, session_log = 0, return_child = 1;
    int echo_mode = -1, quiet = 0;
    long long output_limit = -1, output_seen = 0;
    int flush_mode = 0;          /* Stage 46.B: -f / fdatasync after every write. */
    int append_mode = 0;         /* W5.D: util-linux script(1) -a parity — append vs truncate. */
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (strcmp (w, "-c") == 0 && p->next) { user_cmd = p->next->word->word; p = p->next; }
        else if ((strcmp (w, "-I") == 0 || strcmp (w, "-O") == 0) && p->next) {
            /* The timing header names the last log of each kind. */
            int in = w[1] == 'I';
            if (in) in_path = p->next->word->word; else out_path = p->next->word->word;
            if (bsc_add_log (logs, &nlogs, p->next->word->word, in, !in) < 0) {
                builtin_error ("record: too many log files");
                return EX_USAGE;
            }
            p = p->next;
        }
        else if (strcmp (w, "-T") == 0 && p->next) { tim_path = p->next->word->word; p = p->next; }
        else if (strcmp (w, "-A") == 0 && p->next) { cast_path = p->next->word->word; p = p->next; }
        else if (strcmp (w, "-m") == 0 && p->next) {
            const char *fmt = p->next->word->word; p = p->next;
            if (strcmp (fmt, "advanced") == 0) timing_advanced = 1;
            else if (strcmp (fmt, "classic") == 0) timing_advanced = 0;
            else { builtin_error ("record: -m must be classic|advanced"); return EX_USAGE; }
        }
        else if (strcmp (w, "-l") == 0 && p->next) {
            output_limit = bsc_parse_limit (p->next->word->word); p = p->next;
            if (output_limit < 0) {
                builtin_error ("failed to parse output limit size: '%s': %s", p->word->word, strerror (EINVAL));
                return EXECUTION_FAILURE;
            }
        }
        else if (strcmp (w, "-E") == 0 && p->next) {
            if (bsc_echo_mode (p->next->word->word, &echo_mode) < 0) {
                builtin_error ("record: -E must be auto|never|always");
                return EX_USAGE;
            }
            p = p->next;
        }
        else if (strcmp (w, "-Q") == 0) quiet = 1;
        else if (strcmp (w, "-H") == 0) session_log = 1;
        else if (strcmp (w, "-q") == 0) return_child = 0;
        else if (strcmp (w, "-f") == 0) { flush_mode = 1; }
        else if (strcmp (w, "-a") == 0 || strcmp (w, "--append") == 0) { append_mode = 1; }
        else if (w[0] == '-' && w[1] != '\0') {
            builtin_error ("record: unknown flag %s", w);
            builtin_usage ();
            return EX_USAGE;
        }
        else { builtin_error ("record: unexpected '%s'", w); builtin_usage (); return EX_USAGE; }
    }
    if (!out_path && !in_path && !tim_path && !cast_path) {
        builtin_error ("record: at least one of -O / -I / -T / -A required");
        return EX_USAGE;
    }
    const char *given_cmd = user_cmd;   /* for the session header */
    /* The shell script(1) forks: $SHELL, else the Bourne shell for -c. */
    const char *rec_shell = getenv ("SHELL");
    if (!rec_shell || !*rec_shell) rec_shell = given_cmd ? "/bin/sh" : "/bin/bash";
    if (!user_cmd) user_cmd = rec_shell;

    /* Allocate pty. */
    int master = posix_openpt (O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0) { builtin_error ("posix_openpt: %s", strerror (errno)); return EXECUTION_FAILURE; }
    if (grantpt (master) < 0 || unlockpt (master) < 0) {
        builtin_error ("grantpt/unlockpt: %s", strerror (errno));
        close (master); return EXECUTION_FAILURE;
    }
    char slave_path[256];
    if (ptsname_r (master, slave_path, sizeof slave_path) != 0) {
        builtin_error ("ptsname: %s", strerror (errno));
        close (master); return EXECUTION_FAILURE;
    }
    /* Configure the private PTY before either process can relay input.
       Doing this only in the child races the parent's first write and can
       echo input even when -E never was requested. On Linux the master
       exposes the paired terminal's termios settings. */
    if (bsc_apply_echo (master, echo_mode) < 0) {
        builtin_error ("pty echo: %s", strerror (errno));
        close (master); return EXECUTION_FAILURE;
    }

    struct winsize ws = {0};
    ioctl (STDIN_FILENO, TIOCGWINSZ, &ws);

    /* Open log files. W5.D: -a / --append uses "ab"/"a" so prior bytes
     * survive. For -A (asciinema v2 cast), the header line is only
     * emitted when the file is newly created or empty — appending to an
     * existing cast continues the event stream so scriptreplay / asciicast
     * players see one coherent recording instead of two stacked headers. */
    FILE *ftim = NULL, *fcast = NULL;
    int have_out = out_path != NULL, have_in = in_path != NULL;
    for (int i = 0; i < nlogs; i++) {
        logs[i].fp = fopen (logs[i].path, append_mode ? "ab" : "wb");
        if (!logs[i].fp) {
            builtin_error ("cannot open %s: %s", logs[i].path, strerror (errno));
            bsc_close_logs (logs, nlogs); close (master); return EXECUTION_FAILURE;
        }
    }
    if (tim_path) {
        /* script -t with no file writes the timing to stderr. */
        if (!strcmp (tim_path, "/dev/stderr")) {
            int fd = dup (STDERR_FILENO);
            ftim = fd < 0 ? NULL : fdopen (fd, "w");
            if (!ftim && fd >= 0) close (fd);
        } else
            ftim = fopen (tim_path, append_mode && !session_log ? "a" : "w");
        if (!ftim) { builtin_error ("cannot open %s: %s", tim_path, strerror (errno)); bsc_close_logs (logs, nlogs); close (master); return EXECUTION_FAILURE; }
    }
    if (cast_path) {
        /* Header suppression check is done BEFORE fopen so a fresh
         * stat() reflects on-disk state (some libcs leave the position
         * indicator at 0 immediately after fopen("a"), making ftell()
         * unreliable for "is the file already populated?" detection). */
        int emit_header = 1;
        if (append_mode) {
            struct stat st;
            if (stat (cast_path, &st) == 0 && st.st_size > 0)
                emit_header = 0;
        }
        fcast = fopen (cast_path, append_mode ? "a" : "w");
        if (!fcast) { builtin_error ("cannot open %s: %s", cast_path, strerror (errno)); bsc_close_logs (logs, nlogs); if (ftim) fclose (ftim); close (master); return EXECUTION_FAILURE; }
        if (emit_header) {
            /* Asciinema v2 header line. */
            unsigned short cols = ws.ws_col ? ws.ws_col : 80;
            unsigned short rows = ws.ws_row ? ws.ws_row : 24;
            fprintf (fcast,
                     "{\"version\":2,\"width\":%u,\"height\":%u,\"timestamp\":%lld}\n",
                     cols, rows, (long long) time (NULL));
        }
    }
    if (ftim && timing_advanced) {
        char tmp[256];
        bsc_time_stamp (tmp, sizeof tmp);
        bsc_timing_header (ftim, 1, "START_TIME", tmp);
        /* The terminal is described only when there is one (r134-a5-056). */
        if (isatty (STDIN_FILENO)) {
            const char *term = getenv ("TERM"), *tty = ttyname (STDIN_FILENO);
            int cols, rows;
            bsc_log_size (&cols, &rows);
            if (term) bsc_timing_header (ftim, 1, "TERM", term);
            if (tty) bsc_timing_header (ftim, 1, "TTY", tty);
            snprintf (tmp, sizeof tmp, "%d", cols);
            bsc_timing_header (ftim, 1, "COLUMNS", tmp);
            snprintf (tmp, sizeof tmp, "%d", rows);
            bsc_timing_header (ftim, 1, "LINES", tmp);
        }
        bsc_timing_header (ftim, 1, "SHELL", rec_shell);
        if (given_cmd) bsc_timing_header (ftim, 1, "COMMAND", given_cmd);
        if (tim_path) bsc_timing_header (ftim, 1, "TIMING_LOG", tim_path);
        if (out_path) bsc_timing_header (ftim, 1, "OUTPUT_LOG", out_path);
        if (in_path)  bsc_timing_header (ftim, 1, "INPUT_LOG", in_path);
    }

    /* Inherit window size to slave. */
    if (ws.ws_col || ws.ws_row) {
        ioctl (master, TIOCSWINSZ, &ws);
    }

    /* Fork child. */
    struct bsc_child_guard guard;
    if (bsc_child_guard_begin (&guard) < 0) {
        builtin_error ("SIGCHLD guard: %s", strerror (errno));
        bsc_close_logs (logs, nlogs);
        if (ftim) fclose (ftim);
        if (fcast) fclose (fcast);
        close (master);
        return EXECUTION_FAILURE;
    }
    pid_t pid = fork ();
    if (pid < 0) {
        bsc_child_guard_parent_end (&guard);
        builtin_error ("fork: %s", strerror (errno));
        bsc_close_logs (logs, nlogs);
        if (ftim) fclose (ftim);
        if (fcast) fclose (fcast);
        close (master);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        bsc_child_guard_child_end (&guard);
        /* Child: open slave, become session leader, dup to 0/1/2, exec. */
        close (master);
        setsid ();
        int slave = open (slave_path, O_RDWR);
        if (slave < 0) _exit (126);
        ioctl (slave, TIOCSCTTY, 0);
        dup2 (slave, 0); dup2 (slave, 1); dup2 (slave, 2);
        if (slave > 2) close (slave);
        bos_prepare_child ();
        if (given_cmd) {
            /* -c runs in its own "$SHELL -c" process, as in util-linux:
               its $$ and $0 are that shell's, not this one's. */
            const char *base = strrchr (rec_shell, '/');
            if (!getenv ("SHELL") || !*getenv ("SHELL"))
                /* No SHELL: this shell's own program, whose builtins work
                   where /bin/sh is not installed. */
                execl ("/proc/self/exe", "bash", "-c", given_cmd, (char *) NULL);
            execl (rec_shell, base ? base + 1 : rec_shell, "-c", given_cmd, (char *) NULL);
            _exit (127);
        }
        char *eval_argv[] = {"eval", (char *) user_cmd, NULL};
        bos_run_builtin ("eval", eval_argv, NULL);
        execl ("/bin/sh", "sh", "-c", user_cmd, (char *) NULL);
        _exit (127);
    }

    /* Parent: relay stdin↔master, master→files. */
    if (session_log)
        for (int i = 0; i < nlogs; i++)
            bsc_session_marker (logs[i].fp, 1, 0, given_cmd);
    bsc_set_raw ();

    /* Stage 46.A: install SIGWINCH handler so terminal resizes are
     * recorded as RESIZE events. SA_RESTART left OFF so select() returns
     * EINTR after the signal — the loop tick re-runs and observes the
     * winch_pending flag. */
    bsc_winch_pending = 0;
    struct sigaction sa_winch = {0};
    sa_winch.sa_handler = bsc_winch_handler;
    sigemptyset (&sa_winch.sa_mask);
    sa_winch.sa_flags = 0;
    struct sigaction sa_winch_prev;
    sigaction (SIGWINCH, &sa_winch, &sa_winch_prev);

    double last_tick = bsc_now_secs ();
    double start_tick = last_tick;
    char buf[4096];
    int limit_hit = 0;

    int stdin_open = 1;
    for (;;) {
        /* Stage 46.A: drain a pending SIGWINCH before every select tick.
         * The handler is async-signal-safe (just a flag); the actual
         * ioctl + write happens here in normal context. */
        if (bsc_winch_pending) {
            bsc_winch_pending = 0;
            struct winsize ws2 = {0};
            if (ioctl (STDIN_FILENO, TIOCGWINSZ, &ws2) == 0 && ws2.ws_col && ws2.ws_row) {
                /* Propagate to slave so the child app re-renders. */
                ioctl (master, TIOCSWINSZ, &ws2);
                double now = bsc_now_secs ();
                if (ftim) {
                    bsc_timing_resize (ftim, timing_advanced, now - last_tick,
                                       ws2.ws_row, ws2.ws_col);
                    if (flush_mode) { fflush (ftim); fdatasync (fileno (ftim)); }
                }
                if (fcast) {
                    /* Asciinema v2 first-class resize event:
                     *   [TIME, "r", "COLSxROWS"] */
                    fprintf (fcast, "[%.6f, \"r\", \"%ux%u\"]\n",
                             now - start_tick, ws2.ws_col, ws2.ws_row);
                    if (flush_mode) { fflush (fcast); fdatasync (fileno (fcast)); }
                }
                last_tick = now;
            }
        }

        fd_set rfds;
        FD_ZERO (&rfds);
        if (stdin_open)
            FD_SET (STDIN_FILENO, &rfds);
        FD_SET (master, &rfds);
        int nfds = master > STDIN_FILENO ? master : STDIN_FILENO;
        int sel = select (nfds + 1, &rfds, NULL, NULL, NULL);
        if (sel < 0) { if (errno == EINTR) continue; break; }
        if (stdin_open && FD_ISSET (STDIN_FILENO, &rfds)) {
            ssize_t n = read (STDIN_FILENO, buf, sizeof buf);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                if (n == 0) {
                    struct termios tio;
                    if (tcgetattr (master, &tio) == 0 &&
                        (tio.c_lflag & ICANON) && tio.c_cc[VEOF] != _POSIX_VDISABLE) {
                        /* A pty has no write-side shutdown. Let the slave's
                           line discipline interpret its configured EOF byte. */
                        ssize_t w;
                        do {
                            w = write (master, &tio.c_cc[VEOF], 1);
                        } while (w < 0 && errno == EINTR);
                    }
                }
                stdin_open = 0;
                continue;
            }
            double now = bsc_now_secs ();
            bsc_log_write (logs, nlogs, 1, buf, (size_t) n, flush_mode);
            if (ftim && timing_advanced) {
                bsc_timing_event (ftim, timing_advanced, 'I', now - last_tick, n);
                if (flush_mode) { fflush (ftim); fdatasync (fileno (ftim)); }
            }
            if (fcast) {
                char *enc = bsc_json_encode ((unsigned char *) buf, (size_t) n);
                if (enc) {
                    fprintf (fcast, "[%.6f, \"i\", \"%s\"]\n", now - start_tick, enc);
                    free (enc);
                }
                if (flush_mode) { fflush (fcast); fdatasync (fileno (fcast)); }
            }
            if (ftim && timing_advanced)
                last_tick = now;
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write (master, buf + off, (size_t) (n - off));
                if (w < 0) { if (errno == EINTR) continue; break; }
                off += w;
            }
        }
        if (FD_ISSET (master, &rfds)) {
            ssize_t n = read (master, buf, sizeof buf);
            if (n <= 0) break;
            /* Mirror to stdout (so user sees output). */
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write (STDOUT_FILENO, buf + off, (size_t) (n - off));
                if (w < 0) { if (errno == EINTR) continue; break; }
                off += w;
            }
            /* Log to files. */
            bsc_log_write (logs, nlogs, 0, buf, (size_t) n, flush_mode);
            double now = bsc_now_secs ();
            /* With only the input logged, the timing file describes only
               the input, as util-linux's does (a4-094). */
            if (ftim && (!have_in || have_out)) {
                bsc_timing_event (ftim, timing_advanced, 'O', now - last_tick, n);
                if (flush_mode) { fflush (ftim); fdatasync (fileno (ftim)); }
            }
            if (fcast) {
                char *enc = bsc_json_encode ((unsigned char *) buf, (size_t) n);
                if (enc) {
                    fprintf (fcast, "[%.6f, \"o\", \"%s\"]\n", now - start_tick, enc);
                    free (enc);
                }
                if (flush_mode) { fflush (fcast); fdatasync (fileno (fcast)); }
            }
            if (!ftim || !have_in || have_out)
                last_tick = now;
            output_seen += n;
            if (output_limit >= 0 && output_seen > output_limit) {
                if (!quiet) printf ("Script terminated, max output files size %lld exceeded.\n", output_limit);
                limit_hit = 1;
                kill (pid, SIGTERM);
                break;
            }
        }
    }

    /* Stage 46.A: restore the previous SIGWINCH handler — script
     * runs as a builtin in the user's shell, so leaving our handler in
     * place would persist across record invocations. */
    sigaction (SIGWINCH, &sa_winch_prev, NULL);

    bsc_restore_tio ();
    if (ftim && timing_advanced) {
        double dur = bsc_now_secs () - start_tick;
        char tmp[128];
        snprintf (tmp, sizeof tmp, "%.6f", dur);
        bsc_timing_header (ftim, 1, "DURATION", tmp);
    }
    close (master);
    int status = 0;
    pid_t w;
    while ((w = waitpid (pid, &status, 0)) < 0) {
        if (errno == EINTR) continue;
        break;
    }
    bsc_child_guard_parent_end (&guard);
    int code = w == pid && WIFEXITED (status) ? WEXITSTATUS (status) :
               w == pid && WIFSIGNALED (status) ? 128 + WTERMSIG (status) : 1;
    if (session_log)
        for (int i = 0; i < nlogs; i++)
            bsc_session_marker (logs[i].fp, 0, limit_hit ? -1 : code, NULL);
    if (ftim && timing_advanced) {
        char tmp[64];
        snprintf (tmp, sizeof tmp, "%d", code);
        bsc_timing_header (ftim, 1, "EXIT_CODE", tmp);
    }
    int log_error = 0;
    if (bsc_close_logs (logs, nlogs)) log_error = 1;
    if (ftim && fclose (ftim) != 0) log_error = 1;
    if (fcast && fclose (fcast) != 0) log_error = 1;
    if (limit_hit || log_error || w != pid)
        return EXECUTION_FAILURE;
    return return_child ? code : EXECUTION_SUCCESS;
}

static const char *
bsc_timing_skip_space (const char *text)
{
    while (isspace ((unsigned char) *text)) text++;
    return text;
}

/* Every field must consume a complete whitespace-delimited token. Check
   errno and the destination range before using any converted value. */
static int
bsc_timing_delay (const char **text, double *value)
{
    const char *start = bsc_timing_skip_space (*text);
    char *end;
    errno = 0;
    double parsed = strtod (start, &end);
    if (errno || end == start || (*end && !isspace ((unsigned char) *end))
        || !isfinite (parsed) || parsed < 0)
        return -1;
    *value = parsed;
    *text = bsc_timing_skip_space (end);
    return 0;
}

static int
bsc_timing_bytes (const char **text, long *value)
{
    const char *start = bsc_timing_skip_space (*text);
    char *end;
    errno = 0;
    long parsed = strtol (start, &end, 10);
    if (errno || end == start || (*end && !isspace ((unsigned char) *end))
        || parsed < 0)
        return -1;
    *value = parsed;
    *text = bsc_timing_skip_space (end);
    return 0;
}

static int
bsc_timing_dimension (const char **text, unsigned *value)
{
    const char *start = bsc_timing_skip_space (*text);
    char *end;
    if (*start == '-') return -1;
    errno = 0;
    unsigned long parsed = strtoul (start, &end, 10);
    if (errno || end == start || (*end && !isspace ((unsigned char) *end))
        || parsed > UINT_MAX)
        return -1;
    *value = (unsigned) parsed;
    *text = bsc_timing_skip_space (end);
    return 0;
}

static void
bsc_skip_header (FILE *fp)
{
    if (ftello (fp) == 0) {
        char prefix[sizeof "Script started on YYYY-MM-DD "];
        int year, month, day, used = 0;
        if (fgets (prefix, sizeof prefix, fp) &&
            sscanf (prefix, "Script started on %4d-%2d-%2d %n", &year, &month, &day, &used) == 3 &&
            used == (int)sizeof prefix - 1) {
            int c;
            while ((c = getc (fp)) != '\n' && c != EOF) {}
        } else rewind (fp);
    }
}

static int
bsc_replay_cmd (WORD_LIST *args)
{
    const char *tim = NULL, *out = NULL, *in = NULL, *streams = "O";
    double divisor = 1.0;
    int out_fd = STDOUT_FILENO;
    int npos = 0, session_log = 0, combined = 0;
    const char *cr_mode = "never";
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (strcmp (w, "-d") == 0 && p->next) {
            char *end;
            const char *value = p->next->word->word;
            errno = 0;
            divisor = strtod (value, &end);
            if (errno || end == value || *end || !isfinite (divisor) || divisor <= 0) {
                builtin_error ("replay: invalid divisor: %s", value);
                return EX_USAGE;
            }
            p = p->next;
        }
        else if (strcmp (w, "-I") == 0 && p->next) { in = p->next->word->word; p = p->next; }
        else if (strcmp (w, "-c") == 0 && p->next) {
            cr_mode = p->next->word->word;
            if (strcmp (cr_mode, "never") && strcmp (cr_mode, "always") && strcmp (cr_mode, "auto")) {
                builtin_error ("replay: invalid CR mode: %s", cr_mode); return EX_USAGE;
            }
            p = p->next;
        }
        else if (strcmp (w, "-B") == 0) combined = 1;
        else if (strcmp (w, "-H") == 0) session_log = 1;
        else if (strcmp (w, "-x") == 0 && p->next) { streams = p->next->word->word; p = p->next; }
        else if (strcmp (w, "-F") == 0 && p->next) {
            char *end;
            const char *value = p->next->word->word;
            errno = 0;
            long fd = strtol (value, &end, 10);
            if (errno || end == value || *end || fd < 0 || fd > INT_MAX) {
                builtin_error ("replay: invalid output descriptor: %s", value);
                return EX_USAGE;
            }
            out_fd = (int) fd;
            p = p->next;
        }
        else if (w[0] == '-' && w[1] != '\0') {
            builtin_error ("replay: unknown flag %s", w);
            builtin_usage ();
            return EX_USAGE;
        } else {
            if (npos == 0) tim = w;
            else if (npos == 1) out = w;
            else { builtin_error ("replay: too many args"); return EX_USAGE; }
            npos++;
        }
    }
    if (!tim || !out) { builtin_error ("replay: TIMING OUT required"); return EX_USAGE; }

    FILE *ft = fopen (tim, "r");
    if (!ft) { builtin_error ("cannot open %s: %s", tim, strerror (errno)); return EXECUTION_FAILURE; }
    FILE *fo = fopen (out, "rb");
    if (!fo) { builtin_error ("cannot open %s: %s", out, strerror (errno)); fclose (ft); return EXECUTION_FAILURE; }
    if (session_log) bsc_skip_header (fo);
    FILE *fi = NULL;
    if (combined) fi = fo;
    else if (in) {
        fi = fopen (in, "rb");
        if (!fi) { builtin_error ("cannot open %s: %s", in, strerror (errno)); fclose (fo); fclose (ft); return EXECUTION_FAILURE; }
        if (session_log) bsc_skip_header (fi);
    }

    int rc = EXECUTION_SUCCESS;
    unsigned long line_number = 0;
    char line[512];
    while (fgets (line, sizeof line, ft)) {
        line_number++;
        double delay = 0.0;
        long bytes = 0;
        const char *fields = line;
        int advanced_event = 0;
        char tag = 'O';
        FILE *src = fo;
        int emit = 1;

        if (line[0] == 'H' || line[0] == 'S')
            continue;
        if ((line[0] == 'O' || line[0] == 'I') && line[1] == ' ') {
            tag = line[0];
            advanced_event = 1;
            fields = line + 2;
            if (!strchr (streams, tag))
                emit = 0;
            if (tag == 'I') {
                src = fi;
            }
        } else {
            if (!strchr (streams, 'O'))
                emit = 0;
        }
        if (bsc_timing_delay (&fields, &delay) < 0) goto timing_error;
        /* Classic recordings can carry the recorder's resize marker.
           Advanced H/S metadata keeps its existing skip semantics above. */
        if (!advanced_event && !strncmp (fields, "RESIZE", 6)
            && (!fields[6] || isspace ((unsigned char) fields[6]))) {
            unsigned rows, cols;
            fields += 6;
            if (bsc_timing_dimension (&fields, &rows) < 0
                || bsc_timing_dimension (&fields, &cols) < 0 || *fields)
                goto timing_error;
            continue;
        }
        if (bsc_timing_bytes (&fields, &bytes) < 0 || *fields
            || !isfinite (delay / divisor) || delay / divisor > INT_MAX)
            goto timing_error;
        if (session_log && !emit && !combined) continue;
        if (!src) {
            if (!emit) continue;
            builtin_error ("replay: input stream requires -I IN");
            rc = EXECUTION_FAILURE;
            goto replay_done;
        }
        if (delay > 0) {
            struct timespec slp;
            slp.tv_sec  = (time_t) (delay / divisor);
            slp.tv_nsec = (long) (((delay / divisor) - (double) slp.tv_sec) * 1e9);
            if (nanosleep (&slp, NULL) < 0 && errno != EINTR) {
                builtin_error ("replay: delay: %s", strerror (errno));
                rc = EXECUTION_FAILURE;
                goto replay_done;
            }
        }
        char buf[8192];
        long left = bytes;
        while (left > 0) {
            size_t want = left > (long) sizeof buf ? sizeof buf : (size_t) left;
            size_t got = fread (buf, 1, want, src);
            if (got == 0) {
                builtin_error ("replay: %s: %s", tag == 'I' ? in : out,
                               ferror (src) ? "read error" : "short log");
                rc = EXECUTION_FAILURE;
                goto replay_done;
            }
            if (emit) {
                if (!strcmp (cr_mode, "always") || (tag == 'I' && !strcmp (cr_mode, "auto")))
                    for (size_t i = 0; i < got; i++)
                        if (buf[i] == '\r') buf[i] = '\n';
                size_t offset = 0;
                while (offset < got) {
                    ssize_t written = write (out_fd, buf + offset, got - offset);
                    if (written < 0 && errno == EINTR) continue;
                    if (written <= 0) {
                        builtin_error ("replay: write: %s", strerror (written < 0 ? errno : EIO));
                        rc = EXECUTION_FAILURE;
                        goto replay_done;
                    }
                    offset += (size_t) written;
                }
            }
            left -= (long) got;
        }
    }
    if (ferror (ft)) {
        builtin_error ("replay: %s: read error", tim);
        rc = EXECUTION_FAILURE;
    }
    goto replay_done;
timing_error:
    builtin_error ("replay: %s: invalid timing record at line %lu", tim, line_number);
    rc = EXECUTION_FAILURE;
replay_done:
    if (fi && fi != fo) fclose (fi);
    fclose (ft);
    fclose (fo);
    return rc;
}

static void
bsc_print_help (void)
{
    puts ("Session recorder (script(1)-style) + asciinema v2 cast emitter.");
    puts ("");
    puts ("    script [--help|-h|--version|-V]");
    puts ("    script record [-c CMD] [-O OUT] [-I IN] [-T TIMING] [-A CAST]");
    puts ("                      [-m classic|advanced] [-l LIMIT] [-E auto|never|always]");
    puts ("                      [-f] [-a|--append]");
    puts ("        Spawn CMD on a pty; record streams. At least one of -O/-I/-T/-A.");
    puts ("        OUT/IN contain raw payload bytes, without util-linux metadata wrappers.");
    puts ("        -a / --append: append to OUT/IN/TIMING/CAST instead of truncating.");
    puts ("        Asciinema v2 header is suppressed when -a is appending to a non-empty CAST.");
    puts ("    script replay TIMING OUT [-I IN|-B] [-c auto|never|always] [-x OI] [-F FD] [-d DIVISOR]");
    puts ("        Re-emit OUT pacing per TIMING. -d 2 = 2x speed, 0.5 = 0.5x.");
    puts ("        Invalid replay data records, short logs and output errors return failure.");
    puts ("        Advanced H/S metadata is skipped without validation.");
}

int
script_builtin (WORD_LIST *list)
{
    /* --version as Debian's script has it (guest pass 38, G230). */
    if (list && !list->next && (!strcmp (list->word->word, "--version") || !strcmp (list->word->word, "-V")))
      {
        puts ("script (bash-os) 0.1.5");
        errno = 0;
        if (fflush (stdout) == EOF || ferror (stdout))
          {
            fprintf (stderr, "script: write error: %s\n", strerror (errno ? errno : EIO));
            clearerr (stdout);
            return EXECUTION_FAILURE;
          }
        return EXECUTION_SUCCESS;
      }
    if (!list) { builtin_usage (); return EX_USAGE; }
    const char *cmd = list->word->word;
    WORD_LIST *args = list->next;
    if (!strcmp (cmd, "--help") || !strcmp (cmd, "-h")) {
        bsc_print_help ();
        return EXECUTION_SUCCESS;
    }
    if (!strcmp (cmd, "--version") || !strcmp (cmd, "-V")) {
        puts ("script 1.0 (bash-loadable)");
        return EXECUTION_SUCCESS;
    }
    if (!strcmp (cmd, "record")) return bsc_record_cmd (args);
    if (!strcmp (cmd, "replay")) return bsc_replay_cmd (args);
    builtin_error ("unknown verb: %s", cmd);
    builtin_usage ();
    return EX_USAGE;
}

char *script_doc[] = {
    "Session recorder (script(1)-style) + asciinema v2 cast emitter.",
    "",
    "    script [--help|-h|--version|-V]",
    "    script record [-c CMD] [-O OUT] [-I IN] [-T TIMING] [-A CAST]",
    "                      [-m classic|advanced] [-l LIMIT] [-E auto|never|always]",
    "                      [-f] [-a|--append]",
    "        Spawn CMD on a pty; record streams. At least one of -O/-I/-T/-A.",
    "        OUT/IN contain raw payload bytes, without util-linux metadata wrappers.",
    "        -a / --append mirrors util-linux `script -a`: prior bytes preserved;",
    "        asciinema v2 header suppressed when CAST already non-empty.",
    "    script replay TIMING OUT [-I IN|-B] [-c auto|never|always] [-x OI] [-F FD] [-d DIVISOR]",
    "        Re-emit OUT pacing per TIMING. -d 2 = 2× speed, 0.5 = 0.5×.",
    "        Invalid replay data records, short logs and output errors return failure.",
    "        Advanced H/S metadata is skipped without validation.",
    (char *)NULL
};

struct builtin script_struct = {
    "script",
    script_builtin,
    BUILTIN_ENABLED,
    script_doc,
    "script [--help|-h|--version|-V] record|replay ARGS",
    0
};
