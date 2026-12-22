/* SPDX-License-Identifier: MIT */
/* scriptreplay [OPTION]... TIMINGFILE [TYPESCRIPT [DIVISOR]] — show a
   session that script kept, at the pace it had, as the scriptreplay of
   util-linux 2.41 does. Written from its manual and from what the program
   of Debian does; no code of it was used.

   The classic timing file has lines "SECONDS.MICROSECONDS BYTES". In the
   advanced one a letter comes first: O and I for output and input, S for a
   signal and H for facts about the session. */

#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"

enum { SR_SUMMARY = BOS_OPT_FIRST };
enum { SR_OUT = 1, SR_IN = 2, SR_SIGNAL = 4, SR_INFO = 8 };
enum { SR_CR_AUTO, SR_CR_NEVER, SR_CR_ALWAYS };

struct sr_log
{
    const char *path;
    FILE *fp;
};

struct sr_entry
{
    int kind;                   /* one of SR_*, 0 for one to pass over */
    double delay;
    unsigned long long size;    /* of output and input */
    const char *name, *text;    /* of signals and facts, with their lengths */
    int name_length, text_length;
};

struct sr_state
{
    char *times, *next, *end;   /* the timing file */
    const char *times_path;
    int advanced, line;
    struct sr_log logs[3];      /* output, input, both */
    struct sr_log *out, *in;
    int streams, cr;
    double divisor, longest;
    int on_terminal, paused, key_state;
};

static volatile sig_atomic_t sr_got_end;

static void
sr_on_signal (int sig)
{
    sr_got_end = sig;
}

/* ---- the timing file ---- */

static char *
sr_skip_space (const struct sr_state *s, char *p)
{
    while (p < s->end && isspace ((unsigned char) *p))
        p++;
    return p;
}

/* "SECONDS.MICROSECONDS": the number of digits after the point does not
   count, so "0.1" is one microsecond. NULL when it is not there. */
static char *
sr_delay (const struct sr_state *s, char *p, double *delay)
{
    double whole = 0, part = 0;
    int n;

    for (n = 0; p < s->end && isdigit ((unsigned char) *p); p++, n++)
        whole = whole * 10 + (*p - '0');
    if (!n || p == s->end || *p++ != '.')
        return NULL;
    for (n = 0; n < 6 && p < s->end && isdigit ((unsigned char) *p); p++, n++)
        part = part * 10 + (*p - '0');
    if (!n)
        return NULL;
    *delay = whole + part / 1e6;
    return p;
}

/* The next entry: 1, 0 at the end, or -1 when it cannot be read. A last
   line without its newline is still being written, and is the end. */
static int
sr_next_entry (struct sr_state *s, struct sr_entry *e)
{
    char *p = sr_skip_space (s, s->next), *line_end, *after;
    char kind = 'O';

    if (p == s->end || !(line_end = memchr (p, '\n', (size_t) (s->end - p))))
        return 0;
    s->line++;
    *e = (struct sr_entry) { 0 };
    if (s->advanced)
        kind = *p++;
    if (kind == 'O' || kind == 'I') {
        e->kind = kind == 'O' ? SR_OUT : SR_IN;
        p = sr_delay (s, sr_skip_space (s, p), &e->delay);
        if (!p || !isspace ((unsigned char) *p))
            return -1;
        p = sr_skip_space (s, p);
        if (p == s->end || (!isdigit ((unsigned char) *p) && *p != '-' && *p != '+'))
            return -1;
        /* The file ends in a zero byte. */
        e->size = strtoull (p, &after, 10);
        if (after == p || *after != '\n')
            return -1;
        s->next = after + 1;
    } else if (kind == 'S' || kind == 'H') {
        p = sr_delay (s, sr_skip_space (s, p), &e->delay);
        if (!p)
            return 0;
        p = sr_skip_space (s, p);
        e->kind = kind == 'S' ? SR_SIGNAL : SR_INFO;
        e->name = p;
        while (p < s->end && !isspace ((unsigned char) *p))
            p++;
        e->name_length = (int) (p - e->name);
        line_end = memchr (p, '\n', (size_t) (s->end - p));
        if (!e->name_length || !line_end)
            return 0;
        e->text = p;
        e->text_length = (int) (line_end - p);
        s->next = line_end + 1;
    } else
        s->next = line_end + 1;
    return 1;
}

static int
sr_read_times (struct sr_state *s)
{
    FILE *fp = fopen (s->times_path, "re");
    size_t have = 0, room = 0, n;
    int failed = fp == NULL;

    while (!failed) {
        if (room - have < 4096) {
            char *more = realloc (s->times, room = room ? room * 2 : 16384);
            if (!more) {
                errno = ENOMEM;
                failed = 1;
                break;
            }
            s->times = more;
        }
        n = fread (s->times + have, 1, room - have - 1, fp);
        have += n;
        if (!n) {
            failed = ferror (fp);
            break;
        }
    }
    if (failed)
        builtin_error ("cannot open %s: %s", s->times_path, strerror (errno));
    if (fp)
        fclose (fp);
    if (failed)
        return -1;
    s->times[have] = 0;
    s->next = s->times;
    s->end = s->times + have;
    s->advanced = have && !isdigit ((unsigned char) *s->times);
    return 0;
}

/* ---- the logs ---- */

/* Open a log and pass its first line, "Script started on ...". */
static int
sr_open_log (struct sr_log *log)
{
    int c;

    log->fp = fopen (log->path, "re");
    if (log->fp) {
        while ((c = getc (log->fp)) != EOF && c != '\n')
            ;
        if (!ferror (log->fp))
            return 0;
    }
    builtin_error ("cannot open %s: %s", log->path, strerror (errno));
    return -1;
}

/* Take SIZE bytes, or what there is, and show them with SHOW. */
static int
sr_take (struct sr_state *s, struct sr_log *log, const struct sr_entry *e, int show)
{
    int lines = s->cr == SR_CR_ALWAYS || (s->cr == SR_CR_AUTO && e->kind == SR_IN);
    unsigned long long left = e->size;
    char buf[8192];

    while (left) {
        size_t n = fread (buf, 1, left < sizeof buf ? (size_t) left : sizeof buf, log->fp);
        if (!n)
            break;
        left -= n;
        if (!show)
            continue;
        if (lines)
            for (size_t i = 0; i < n; i++)
                if (buf[i] == '\r')
                    buf[i] = '\n';
        errno = 0;
        if (fwrite (buf, 1, n, stdout) != n || fflush (stdout) != 0) {
            clearerr (stdout);
            builtin_error ("%s: log file error: %s", log->path, strerror (errno ? errno : EIO));
            return -1;
        }
    }
    if (ferror (log->fp)) {
        builtin_error ("%s: log file error: %s", log->path, strerror (errno));
        return -1;
    }
    return 0;
}

/* ---- the pace ---- */

/* Space stops and goes on; the arrows up and down change the speed. */
static void
sr_keys (struct sr_state *s)
{
    char keys[64];
    ssize_t n = read (STDIN_FILENO, keys, sizeof keys);

    if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
        s->on_terminal = s->paused = 0;
        return;
    }
    for (ssize_t i = 0; i < n; i++) {
        int before = s->key_state;
        s->key_state = 0;
        if (keys[i] == '\033')
            s->key_state = 1;
        else if (before == 1 && keys[i] == '[')
            s->key_state = 2;
        else if (before == 2 && keys[i] == 'A')
            s->divisor += s->divisor * 0.1;
        else if (before == 2 && keys[i] == 'B')
            /* Never slower than a tenth of the pace. */
            s->divisor = s->divisor * 0.9 > 0.1 ? s->divisor * 0.9 : 0.1;
        else if (keys[i] == ' ')
            s->paused = !s->paused;
    }
}

/* Wait DELAY seconds of the session. */
static void
sr_wait (struct sr_state *s, double delay, const sigset_t *mask)
{
    struct pollfd p = { .events = POLLIN };
    struct timespec now, until, left;

    if (s->divisor != 0)
        delay /= s->divisor;
    if (s->longest != 0 && delay > s->longest)
        delay = s->longest;
    if (!(delay > 0) && !s->paused)
        return;
    if (!(delay > 0))
        delay = 0;
    if (delay > 1e9)
        delay = 1e9;
    clock_gettime (CLOCK_MONOTONIC, &until);
    until.tv_sec += (time_t) delay;
    until.tv_nsec += (long) ((delay - (double) (time_t) delay) * 1e9);
    if (until.tv_nsec >= 1000000000) {
        until.tv_nsec -= 1000000000;
        until.tv_sec++;
    }
    while (!sr_got_end) {
        clock_gettime (CLOCK_MONOTONIC, &now);
        left.tv_sec = until.tv_sec - now.tv_sec;
        left.tv_nsec = until.tv_nsec - now.tv_nsec;
        if (left.tv_nsec < 0) {
            left.tv_nsec += 1000000000;
            left.tv_sec--;
        }
        if (left.tv_sec < 0) {
            if (!s->paused)
                return;
            left.tv_sec = left.tv_nsec = 0;
        }
        p.fd = s->on_terminal ? STDIN_FILENO : -1;
        if (ppoll (&p, 1, s->paused ? NULL : &left, mask) > 0)
            sr_keys (s);
    }
}

static int
sr_play (struct sr_state *s, const sigset_t *mask)
{
    struct sr_entry e;
    double delay = 0;
    int more;

    while (!sr_got_end && (more = sr_next_entry (s, &e)) != 0) {
        struct sr_log *log = e.kind == SR_OUT ? s->out : e.kind == SR_IN ? s->in : NULL;
        if (more < 0) {
            builtin_error ("%s: line %d: timing file error: %s", s->times_path, s->line, strerror (EINVAL));
            return -1;
        }
        /* The time of what is not shown counts for what comes next. */
        delay += e.delay;
        if (!(e.kind & s->streams)) {
            if (log && sr_take (s, log, &e, 0) < 0)
                return -1;
            continue;
        }
        if ((e.kind & (SR_OUT | SR_IN)) && !log)
            continue;
        sr_wait (s, delay, mask);
        delay = 0;
        if (sr_got_end)
            break;
        if (log) {
            if (sr_take (s, log, &e, 1) < 0)
                return -1;
        } else {
            printf (e.kind == SR_INFO ? "%10.*s: %.*s\n" : "%.*s %.*s\n",
                    e.name_length, e.name, e.text_length, e.text);
            fflush (stdout);
        }
    }
    return 0;
}

static int
sr_finish (int rc)
{
    if (fflush (stdout) == 0 && !ferror (stdout))
        return rc;
    clearerr (stdout);
    builtin_error ("write error: %s", strerror (errno));
    return EXECUTION_FAILURE;
}

static int
sr_session (struct sr_state *s)
{
    static const int signals[] = { SIGINT, SIGTERM, SIGHUP };
    struct sigaction action = { .sa_handler = sr_on_signal }, before[3];
    struct termios mine, raw;
    sigset_t block, mask, open_mask;
    int rc;

    sr_got_end = 0;
    sigemptyset (&action.sa_mask);
    sigemptyset (&block);
    for (int i = 0; i < 3; i++)
        sigaddset (&block, signals[i]);
    sigprocmask (SIG_BLOCK, &block, &mask);
    open_mask = mask;
    for (int i = 0; i < 3; i++) {
        sigaction (signals[i], NULL, &before[i]);
        if (before[i].sa_handler != SIG_IGN)
            sigaction (signals[i], &action, NULL);
        sigdelset (&open_mask, signals[i]);
    }
    s->on_terminal = isatty (STDIN_FILENO) && tcgetattr (STDIN_FILENO, &mine) == 0;
    if (s->on_terminal) {
        raw = mine;
        cfmakeraw (&raw);
        raw.c_lflag |= ISIG;
        raw.c_iflag |= IXON;
        tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    }
    int changed = s->on_terminal;
    rc = sr_play (s, &open_mask);
    if (changed)
        tcsetattr (STDIN_FILENO, TCSADRAIN, &mine);
    for (int i = 0; i < 3; i++)
        sigaction (signals[i], &before[i], NULL);
    /* The shell gets the signal that ended this, as it gets it from ^C. */
    if (sr_got_end)
        raise (sr_got_end);
    sigprocmask (SIG_SETMASK, &mask, NULL);
    if (sr_got_end)
        return 128 + sr_got_end;
    if (rc < 0)
        return EXECUTION_FAILURE;
    putchar ('\n');
    return sr_finish (EXECUTION_SUCCESS);
}

/* The facts about the session, without its delays. */
static int
sr_summary (struct sr_state *s)
{
    struct sr_entry e;
    int more;

    while ((more = sr_next_entry (s, &e)) > 0)
        if (e.kind == SR_INFO)
            printf ("%10.*s: %.*s\n", e.name_length, e.name, e.text_length, e.text);
    if (more < 0) {
        builtin_error ("%s: line %d: timing file error: %s", s->times_path, s->line, strerror (EINVAL));
        return EXECUTION_FAILURE;
    }
    putchar ('\n');
    return sr_finish (EXECUTION_SUCCESS);
}

/* ---- the command ---- */

static void
sr_help (void)
{
    fputs ("Usage:\n"
           " scriptreplay [options] <timingfile> [<typescript> [<divisor>]]\n\n"
           "Show a session that script kept, at the pace it had.\n\n"
           "Options:\n"
           " -t, --timing <file>     the times that script kept\n"
           " -T, --log-timing <file> the same as -t\n"
           " -I, --log-in <file>     the input of the session\n"
           " -O, --log-out <file>    the output of the session (default: typescript)\n"
           " -B, --log-io <file>     input and output in one file\n"
           " -s, --typescript <file> older name of -O\n\n"
           "     --summary           show the facts about the session and end\n"
           " -d, --divisor <num>     go num times as fast\n"
           " -m, --maxdelay <num>    never wait longer than num seconds\n"
           " -x, --stream <name>     show only this: out, in, signal or info\n"
           " -c, --cr-mode <type>    new lines for carriage returns: auto, never or always\n\n"
           " -h, --help              show this help\n"
           " -V, --version           show the version\n\n"
           "Keys:\n"
           " space                   stop, and go on\n"
           " up, down                ten percent faster, slower\n", stdout);
}

static int
sr_divisor (const char *text, double *value)
{
    char *end;

    errno = 0;
    *value = strtod (text, &end);
    if (errno == ERANGE && end != text && !*end)
        builtin_error ("failed to parse number: '%s': %s", text, strerror (ERANGE));
    else if (end == text || *end)
        builtin_error ("failed to parse number: '%s'", text);
    else if (isnan (*value))
        builtin_error ("failed to parse number: %s: %s", text, strerror (EINVAL));
    else
        return 0;
    return -1;
}

int
scriptreplay_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "cr-mode", BOS_REQ_ARG, 'c' }, { "timing", BOS_REQ_ARG, 't' }, { "log-timing", BOS_REQ_ARG, 'T' },
        { "log-in", BOS_REQ_ARG, 'I' }, { "log-out", BOS_REQ_ARG, 'O' }, { "log-io", BOS_REQ_ARG, 'B' },
        { "typescript", BOS_REQ_ARG, 's' }, { "divisor", BOS_REQ_ARG, 'd' }, { "maxdelay", BOS_REQ_ARG, 'm' },
        { "summary", BOS_NO_ARG, SR_SUMMARY }, { "stream", BOS_REQ_ARG, 'x' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    static const char *const streams[] = { "out", "in", "signal", "info" };
    static const char *const modes[] = { "auto", "never", "always" };
    struct sr_state s = { .divisor = 1 };
    int c, k, used = 0, summary = 0, have_divisor = 0, rc = EXECUTION_FAILURE;
    bos_getopt g;
    char *end;

    bos_getopt_init (&g, "scriptreplay", "B:c:I:O:T:t:s:d:m:x:Vh", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 't': case 'T': s.times_path = g.optarg; break;
        case 'O': case 's': s.logs[0].path = g.optarg; break;
        case 'I': s.logs[1].path = g.optarg; break;
        case 'B': s.logs[2].path = g.optarg; break;
        case 'c':
            for (k = 0; k < 3 && strcmp (g.optarg, modes[k]); k++)
                ;
            if (k == 3) {
                builtin_error ("unsupported mode name: '%s'", g.optarg);
                goto out;
            }
            s.cr = k;
            break;
        case 'x':
            for (k = 0; k < 4 && strcmp (g.optarg, streams[k]); k++)
                ;
            if (k == 4) {
                builtin_error ("unsupported stream name: '%s'", g.optarg);
                goto out;
            }
            s.streams |= 1 << k;
            break;
        case 'd':
            if (sr_divisor (g.optarg, &s.divisor) < 0)
                goto out;
            have_divisor = 1;
            break;
        case 'm':
            s.longest = strtod (g.optarg, &end);
            if (end == g.optarg || *end) {
                builtin_error ("failed to parse maximal delay argument: '%s'", g.optarg);
                goto out;
            }
            break;
        case SR_SUMMARY: summary = 1; break;
        case 'V':
            puts ("scriptreplay from util-linux 2.41.5");
            rc = sr_finish (EXECUTION_SUCCESS);
            goto out;
        case 'h': case BOS_OPT_HELP:
            sr_help ();
            rc = sr_finish (EXECUTION_SUCCESS);
            goto out;
        default:
            goto out;
        }
    if (!s.times_path && used < g.noperands)
        s.times_path = g.operands[used++];
    if (!s.times_path) {
        builtin_error ("timing file not specified");
        goto out;
    }
    if (!s.logs[0].path && !s.logs[1].path && !s.logs[2].path && !summary)
        s.logs[0].path = used < g.noperands ? g.operands[used++] : "typescript";
    if (!have_divisor && used < g.noperands && sr_divisor (g.operands[used], &s.divisor) < 0)
        goto out;

    if (sr_read_times (&s) < 0)
        goto out;
    for (k = 0; k < 3; k++) {
        /* One file for both streams is read once, from start to end. */
        if (!s.logs[k].path)
            continue;
        if (k && s.logs[0].path && !strcmp (s.logs[0].path, s.logs[k].path)) {
            if (k == 1)
                s.in = &s.logs[0];
            else if (!s.in)
                s.in = &s.logs[0];
            continue;
        }
        if (sr_open_log (&s.logs[k]) < 0)
            goto out;
        if (k != 1 && !s.out)
            s.out = &s.logs[k];
        if (k != 0 && !s.in)
            s.in = &s.logs[k];
    }
    if (!s.streams)
        s.streams = s.out || !s.in ? SR_OUT : SR_IN;
    rc = summary ? sr_summary (&s) : sr_session (&s);
out:
    for (k = 0; k < 3; k++)
        if (s.logs[k].fp)
            fclose (s.logs[k].fp);
    free (s.times);
    bos_getopt_free (&g);
    return rc;
}

char *scriptreplay_doc[] = {
    "Show a session that `script -T TIMINGFILE' kept, at the pace it had.",
    "",
    "Space stops and goes on, and the arrows up and down change the speed.",
    "`scriptreplay --help' lists the options, which are those of util-linux.",
    (char *)NULL
};

struct builtin scriptreplay_struct = {
    "scriptreplay",
    scriptreplay_builtin,
    BUILTIN_ENABLED,
    scriptreplay_doc,
    "scriptreplay [OPTION]... TIMINGFILE [TYPESCRIPT [DIVISOR]]",
    0
};
