/* SPDX-License-Identifier: MIT */
/* scriptreplay [OPTION]... TIMINGFILE [TYPESCRIPT [DIVISOR]] — show a
   session that script kept, at the pace it had, as the scriptreplay of
   util-linux 2.41 does. Written from its manual and from what the program
   of Debian does; no code of it was used. */

#include <config.h>
#include <ctype.h>
#include <errno.h>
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
#include "script-log.h"

enum { SR_SUMMARY = BOS_OPT_FIRST };
enum { SR_CR_AUTO, SR_CR_NEVER, SR_CR_ALWAYS };

struct sr_state
{
    struct sr_times times;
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

/* ---- the logs ---- */

/* Show up to SIZE bytes, translating carriage returns if requested. */
static int
sr_take (struct sr_state *s, struct sr_log *log, const struct sr_entry *e)
{
    int lines = s->cr == SR_CR_ALWAYS || (s->cr == SR_CR_AUTO && e->kind == SR_IN);
    unsigned long long left = e->size;
    char buf[8192];

    while (left && !sr_got_end) {
        size_t n = fread (buf, 1, left < sizeof buf ? (size_t) left : sizeof buf, log->fp);
        if (!n)
            break;
        left -= n;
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
sr_play (struct sr_state *s, const sigset_t *mask, const sigset_t *block)
{
    struct sr_entry e;
    double delay = 0;
    int more;

    if (!s->times.advanced && !(s->streams & (SR_IN | SR_OUT)))
        return 0;
    while (!sr_got_end && (more = sr_next_entry (&s->times, &e)) != 0) {
        if (more < 0) {
            builtin_error ("%s: line %d: timing file error: %s", s->times.path, s->times.line, strerror (EINVAL));
            return -1;
        }
        /* Classic timings describe just the requested data stream. */
        if (!s->times.advanced && !(s->streams & SR_OUT))
            e.kind = SR_IN;
        struct sr_log *log = e.kind == SR_OUT ? s->out : e.kind == SR_IN ? s->in : NULL;
        /* The time of what is not shown counts for what comes next. */
        delay += e.delay;
        if (!(e.kind & s->streams)) {
            if (log && s->in == s->out && sr_skip_log (log, e.size) < 0) {
                builtin_error ("%s: log file error: %s", log->path, strerror (errno));
                return -1;
            }
            continue;
        }
        if ((e.kind & (SR_OUT | SR_IN)) && !log)
            continue;
        if (delay > 0 || s->paused) {
            /* Block only across the flag check and entry into ppoll.
               A pipe feeding either log must also be interruptible. */
            sigprocmask (SIG_BLOCK, block, NULL);
            sr_wait (s, delay, mask);
            sigprocmask (SIG_SETMASK, mask, NULL);
        }
        delay = 0;
        if (sr_got_end)
            break;
        if (log) {
            if (sr_take (s, log, &e) < 0)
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
    sigprocmask (SIG_SETMASK, &open_mask, NULL);
    rc = sr_play (s, &open_mask, &block);
    sigprocmask (SIG_BLOCK, &block, NULL);
    if (changed)
        tcsetattr (STDIN_FILENO, TCSADRAIN, &mine);
    for (int i = 0; i < 3; i++)
        sigaction (signals[i], &before[i], NULL);
    int sig = sr_got_end;
    sr_got_end = 0;
    sigprocmask (SIG_SETMASK, &mask, NULL);
    if (sig)
        return 128 + sig;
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
    int more = 0;

    while (s->times.advanced && (more = sr_next_entry (&s->times, &e)) > 0)
        if (e.kind == SR_INFO)
            printf ("%10.*s: %.*s\n", e.name_length, e.name, e.text_length, e.text);
    if (more < 0) {
        builtin_error ("%s: line %d: timing file error: %s", s->times.path, s->times.line, strerror (EINVAL));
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

int
scriptreplay_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "cr-mode", BOS_REQ_ARG, 'c' }, { "timing", BOS_REQ_ARG, 't' }, { "log-timing", BOS_REQ_ARG, 'T' },
        { "log-in", BOS_REQ_ARG, 'I' }, { "log-out", BOS_REQ_ARG, 'O' }, { "log-io", BOS_REQ_ARG, 'B' },
        { "typescript", BOS_REQ_ARG, 's' }, { "divisor", BOS_REQ_ARG, 'd' }, { "maxdelay", BOS_REQ_ARG, 'm' },
        { "stream", BOS_REQ_ARG, 'x' }, { "summary", BOS_NO_ARG, SR_SUMMARY },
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
        case 't': case 'T': s.times.path = g.optarg; break;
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
    if (!s.times.path && used < g.noperands)
        s.times.path = g.operands[used++];
    if (!s.times.path) {
        builtin_error ("timing file not specified");
        goto out;
    }
    if (!s.logs[0].path && !s.logs[1].path && !s.logs[2].path && !summary)
        s.logs[0].path = used < g.noperands ? g.operands[used++] : "typescript";
    if (!have_divisor && used < g.noperands && sr_divisor (g.operands[used], &s.divisor) < 0)
        goto out;

    if (sr_open_times (&s.times) < 0)
        goto out;
    for (k = 0; k < 3; k++) {
        /* One file for both streams is read once, from start to end. */
        if (!s.logs[k].path)
            continue;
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
    if (s.times.fp)
        fclose (s.times.fp);
    free (s.times.text);
    bos_getopt_free (&g);
    /* Give the signal back to the shell after closing the files. */
    if (rc > 128)
        raise (rc - 128);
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
