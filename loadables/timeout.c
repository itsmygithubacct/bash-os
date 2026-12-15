/* SPDX-License-Identifier: MIT */
/* timeout.c — POSIX timeout(1) as a bash builtin.
 *
 * Phase S of bash-os POSIX gap-fillers.
 *
 *   timeout [--help|--version] [-s SIG] [-k DUR] DURATION CMD [ARG...]
 *
 *   -s SIG    initial signal to send (name or number; default TERM).
 *   -k DUR    if CMD doesn't exit within DUR after the initial signal,
 *             escalate to SIGKILL.
 *
 *   DURATION  a number with optional suffix s/m/h/d (default seconds).
 *             Floating-point allowed.
 *
 * Exit codes:
 *   0..N     CMD's exit status if it exited normally before timeout.
 *   124      CMD timed out (we sent the signal).
 *   125      timeout itself (us) failed.
 *   126      CMD was found but not executable.
 *   127      CMD not found.
 *   128+N    CMD killed by signal N (after timeout, this becomes 124,
 *            except 137 when the timed-out CMD died from SIGKILL).
 * As the standalone /bin/timeout, the process dies by that signal instead
 * of exiting 128+N where GNU timeout does; a calling shell never does.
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
#include <signal.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <poll.h>
#include <sys/select.h>
#include <time.h>
#include <fcntl.h>
#include <math.h>
#include <langinfo.h>

#include "loadables.h"
#include "command-run.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"

/* Parse "30", "30s", "1.5m", "2h" → seconds (double). */
static int
bto_parse_duration (const char *s, double *out)
{
    char *end;
    double v = strtod (s, &end);
    if (end == s || v < 0 || isnan (v)) return -1;
    if (*end == '\0') { *out = v; return 0; }
    if (end[1] != '\0') return -1;
    switch (*end) {
    case 's': *out = v; return 0;
    case 'm': *out = v * 60.0; return 0;
    case 'h': *out = v * 3600.0; return 0;
    case 'd': *out = v * 86400.0; return 0;
    default: return -1;
    }
}

/* Symbolic signal name → number. Caller passes "TERM", "INT", "9", etc. */
static int
bto_parse_signal (const char *s)
{
    if (!s || !*s) return -1;
    /* Numeric form: "9" or "SIG9". */
    const char *p = s;
    if (strncasecmp (p, "SIG", 3) == 0) p += 3;
    if (*p >= '0' && *p <= '9') {
        char *end;
        errno = 0;
        long n = strtol (p, &end, 10);
        if (errno || *end != '\0' || n < 0 || n >= NSIG) return -1;
        return (int) n;
    }
    if (strncasecmp (p, "RTMIN", 5) == 0) {
        long off = 0;
        const char *tail = p + 5;
        if (*tail == '+') {
            char *end;
            errno = 0;
            off = strtol (tail + 1, &end, 10);
            if (errno || end == tail + 1 || *end != '\0' || off < 0)
                return -1;
        } else if (*tail != '\0') {
            return -1;
        }
        if (off > SIGRTMAX - SIGRTMIN) return -1;
        long v = (long) SIGRTMIN + off;
        return (v >= SIGRTMIN && v <= SIGRTMAX) ? (int) v : -1;
    }
    if (strncasecmp (p, "RTMAX", 5) == 0) {
        long off = 0;
        const char *tail = p + 5;
        if (*tail == '-') {
            char *end;
            errno = 0;
            off = strtol (tail + 1, &end, 10);
            if (errno || end == tail + 1 || *end != '\0' || off < 0)
                return -1;
        } else if (*tail != '\0') {
            return -1;
        }
        if (off > SIGRTMAX - SIGRTMIN) return -1;
        long v = (long) SIGRTMAX - off;
        return (v >= SIGRTMIN && v <= SIGRTMAX) ? (int) v : -1;
    }
    /* Common names. */
    static const struct { const char *name; int sig; } map[] = {
        {"HUP",SIGHUP}, {"INT",SIGINT}, {"QUIT",SIGQUIT}, {"ILL",SIGILL},
        {"ABRT",SIGABRT}, {"FPE",SIGFPE}, {"KILL",SIGKILL}, {"USR1",SIGUSR1},
        {"SEGV",SIGSEGV}, {"USR2",SIGUSR2}, {"PIPE",SIGPIPE}, {"ALRM",SIGALRM},
        {"TERM",SIGTERM}, {"STOP",SIGSTOP}, {"TSTP",SIGTSTP}, {"CONT",SIGCONT},
        {"CHLD",SIGCHLD}, {"WINCH",SIGWINCH}, {"PWR", SIGPWR}, {NULL,0}
    };
    for (int i = 0; map[i].name; i++) {
        if (strcasecmp (p, map[i].name) == 0) return map[i].sig;
    }
    return -1;
}

extern char *timeout_doc[];

/* Reverse signal-number → short name lookup (no SIG prefix). NULL
   if outside the common set; caller falls back to numeric. */
static const char *
bto_signal_name (int s)
{
    static char rtbuf[16];

    switch (s) {
    case SIGHUP:  return "HUP";
    case SIGINT:  return "INT";
    case SIGQUIT: return "QUIT";
    case SIGILL:  return "ILL";
    case SIGABRT: return "ABRT";
    case SIGFPE:  return "FPE";
    case SIGKILL: return "KILL";
    case SIGUSR1: return "USR1";
    case SIGSEGV: return "SEGV";
    case SIGUSR2: return "USR2";
    case SIGPIPE: return "PIPE";
    case SIGALRM: return "ALRM";
    case SIGTERM: return "TERM";
    case SIGSTOP: return "STOP";
    case SIGTSTP: return "TSTP";
    case SIGCONT: return "CONT";
    case SIGCHLD: return "CHLD";
    case SIGWINCH:return "WINCH";
#ifdef SIGPWR
    case SIGPWR:  return "PWR";
#endif
    default:
        if (s >= SIGRTMIN && s <= SIGRTMAX) {
            if (s == SIGRTMIN)
                return "RTMIN";
            if (s == SIGRTMAX)
                return "RTMAX";
            snprintf (rtbuf, sizeof rtbuf, "RTMIN+%d", s - SIGRTMIN);
            return rtbuf;
        }
        return NULL;
    }
}

/* GNU timeout(1)-compatible verbose diagnostic, written to stderr.
   Format mirrors coreutils: "timeout: sending signal NAME to
   command 'CMD'". Falls back to a numeric signal when the name
   is unknown (RT signals etc). */
static void
bto_verbose_signal (int sig, const char *cmd)
{
    const char *nm = bto_signal_name (sig);
    int utf8 = bos_quote_utf8 ();
    const char *open_quote = utf8 ? "\342\200\230" : "'";
    const char *close_quote = utf8 ? "\342\200\231" : "'";
    if (nm)
        fprintf (stderr, "timeout: sending signal %s to command %s%s%s\n",
                 nm, open_quote, cmd ? cmd : "<unknown>", close_quote);
    else
        fprintf (stderr, "timeout: sending signal %d to command %s%s%s\n",
                 sig, open_quote, cmd ? cmd : "<unknown>", close_quote);
    fflush (stderr);
}

/* Signal only the child in foreground mode; otherwise target its process
   group, falling back to the child if the group does not exist. */
/* Set when the shell forked timeout as a job of its own (an interactive
   prompt): CMD then stays in that group, which may own the terminal, and
   timeout signals the group, as GNU timeout leading its own group does. */
static int bto_share_group;

static void
bto_signal_child (pid_t child, int sig, int foreground)
{
    if (foreground)
        kill (child, sig);
    else if (bto_share_group) {
        if (sig == SIGKILL || sig == SIGSTOP) {
            kill (child, sig);
            return;
        }
        /* kill (0, sig) reaches this process too. Ignore that copy: when
           SIG is a relayed signal it is blocked here, so it stays pending
           even under SIG_IGN and would come back to the relay handler once
           the old action is restored, to be sent again without end.
           Setting SIG_IGN once more after kill() discards it (POSIX: a
           pending signal is discarded when its action is set to SIG_IGN,
           blocked or not). A SIG from elsewhere that arrives while SIG_IGN
           is in place is discarded with it, as before the relay existed;
           its effect, SIG to the whole group, is what was just sent. */
        struct sigaction ign = {0}, old;
        ign.sa_handler = SIG_IGN;
        sigemptyset (&ign.sa_mask);
        sigaction (sig, &ign, &old);
        kill (0, sig);
        sigaction (sig, &ign, NULL);
        sigaction (sig, &old, NULL);
    }
    else if (kill (-child, sig) < 0 && errno == ESRCH)
        kill (child, sig);
}

/* A termination signal received while timeout waits is forwarded to CMD
   (and its group) as GNU timeout does, after which timeout keeps waiting
   (a -k DUR escalation starts then too) and reports CMD's status. When
   timeout is the whole job of its process (`timeout D CMD &`) that is all.
   In the calling shell's own process (`bash -c 'timeout D CMD'`, a
   subshell, a script) a signal the shell does not ignore is relayed the
   same way, so CMD in its own group is not left running; once CMD has
   ended, the shell's own disposition is restored and the signal delivered
   to it again, so the shell dies, runs its trap or interrupts as it would
   have. SIGINT is delivered again only when CMD died from it or the shell
   traps it, as Bash treats an interrupt received while it waits for a
   foreground program. bto_pending has one flag per signal, so signals
   that arrive together are each relayed and given back. */
static volatile sig_atomic_t bto_pending[NSIG];
/* Set for a signal the shell ignores only because it runs asynchronously
   or found it ignored on entry (not `trap ''`): GNU timeout, a program of
   its own, catches it anyway when another process sends it, but a terminal
   key aimed at the foreground must not reach a background command. */
static volatile sig_atomic_t bto_user_only[NSIG];

static void
bto_forward_handler (int sig, siginfo_t *si, void *uc)
{
    (void) uc;
    if (bto_user_only[sig] && si && si->si_code > 0)
        return;
    bto_pending[sig] = 1;
}

static const int bto_forwarded[] = { SIGTERM, SIGINT, SIGHUP, SIGQUIT };
#define BTO_NFORWARD (sizeof bto_forwarded / sizeof *bto_forwarded)

/* Put back the shell's dispositions replaced for the in-shell relay. The
   relayed signals are still blocked here, so one that arrives after CMD
   ended stays pending and reaches the shell's own handler on restore. */
static void
bto_unrelay (const struct sigaction *saved, const int *relayed)
{
    for (size_t k = 0; k < BTO_NFORWARD; k++)
        if (relayed[k])
            sigaction (bto_forwarded[k], &saved[k], NULL);
}

/* Close the child's pidfd (if any) and restore the caller's mask.
   SIGCHLD stays pending: we never dequeue it, so Bash still reaps
   any background job that exited while we ran. */
static void
bto_restore (const sigset_t *prev, int pidfd)
{
    int saved = errno;
    if (pidfd >= 0)
        close (pidfd);
    sigprocmask (SIG_SETMASK, prev, NULL);
    errno = saved;
}

/* End this process by SIG without a core dump of its own, as GNU timeout
   does. Only for the standalone /bin/timeout, whose process is timeout
   itself. Returns only if the signal could not be raised; the caller then
   reports 128+SIG. */
static void
bto_die_by_signal (int sig)
{
    sigset_t set;

    fflush (stdout);
    fflush (stderr);
    if (prctl (PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        return;
    signal (sig, SIG_DFL);
    sigemptyset (&set);
    sigaddset (&set, sig);
    sigprocmask (SIG_UNBLOCK, &set, NULL);
    kill (getpid (), sig);
}

/* Sleep until the child exits, remain elapses (NULL: no limit) or a
   relayed signal arrives. The relayed signals are blocked outside this
   wait and unblocked only inside it (WAIT_MASK), atomically, so one cannot
   slip in between the loop's check and the sleep. pidfd+ppoll wakes on our
   child without consuming SIGCHLD. Without a pidfd, cap each sleep so
   waitpid can notice an early exit while SIGCHLD remains blocked. */
static void
bto_wait_remain (int pidfd, const struct timespec *remain,
                 const sigset_t *wait_mask)
{
    if (pidfd >= 0) {
        struct pollfd pfd;
        pfd.fd = pidfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (ppoll (&pfd, 1, remain, wait_mask) < 0 && errno != EINTR)
            return;
        return;
    }
    {
        struct timespec interval = { 0, 50000000L };
        if (remain && remain->tv_sec == 0 && remain->tv_nsec < interval.tv_nsec)
            interval = *remain;
        int rc = pselect (0, NULL, NULL, NULL, &interval, wait_mask);
        (void) rc;
    }
}

int
timeout_builtin (WORD_LIST *list)
{
    int sig = SIGTERM;
    double kill_after = -1;
    double duration = -1;
    WORD_LIST *cmd_list = NULL;

    int preserve_status = 0;
    int foreground = 0;
    int verbose = 0;

    /* glibc getopt_long in "+" mode, as GNU timeout: options up to the
       first operand (DURATION), clusters such as -vs9, abbreviations,
       "--". Option arguments are checked as they are read; then a missing
       operand gets only the Try line, as GNU's. */
    static const struct bos_longopt timeout_longopts[] = {
        { "kill-after", BOS_REQ_ARG, 'k' },
        { "signal", BOS_REQ_ARG, 's' },
        { "verbose", BOS_NO_ARG, 'v' },
        { "foreground", BOS_NO_ARG, 'f' },
        { "preserve-status", BOS_NO_ARG, 'p' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("timeout");
    bos_getopt g;
    int c, nwords = 0;
    char *quoted;

    bos_getopt_init (&g, prog, "fk:ps:v", timeout_longopts, list);
    g.posix = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'k':
            if (bto_parse_duration (g.optarg, &kill_after) < 0) {
                quoted = bos_quote (g.optarg);
                builtin_error ("invalid time interval %s", quoted ? quoted : g.optarg);
                free (quoted);
                bos_shim_try_help ("timeout");
                bos_getopt_free (&g);
                return 125;
            }
            break;
        case 's':
            sig = bto_parse_signal (g.optarg);
            if (sig < 0) {
                quoted = bos_quote (g.optarg);
                builtin_error ("%s: invalid signal", quoted ? quoted : g.optarg);
                free (quoted);
                bos_shim_try_help ("timeout");
                bos_getopt_free (&g);
                return 125;
            }
            break;
        case 'v': verbose = 1; break;
        case 'f': foreground = 1; break;
        case 'p': preserve_status = 1; break;
        case BOS_OPT_HELP: {
            char **d;
            bos_getopt_free (&g);
            if (!bos_gnu_help ("timeout"))
              for (d = timeout_doc; *d; d++) puts (*d);
            return EXECUTION_SUCCESS;
        }
        case BOS_OPT_VERSION:
            bos_getopt_free (&g);
            puts ("timeout 1.0 (bash-loadable, coreutils-compatible)");
            return EXECUTION_SUCCESS;
        default:
            bos_getopt_free (&g);
            return 125;
        }
    }
    if (g.noperands < 2) {
        bos_getopt_free (&g);
        bos_shim_try_help ("timeout");
        return 125;
    }
    if (bto_parse_duration (g.operands[0], &duration) < 0) {
        quoted = bos_quote (g.operands[0]);
        builtin_error ("invalid time interval %s", quoted ? quoted : g.operands[0]);
        free (quoted);
        bos_shim_try_help ("timeout");
        bos_getopt_free (&g);
        return 125;
    }
    /* In "+" mode the operands are the list's tail: DURATION, CMD, ARGs. */
    for (WORD_LIST *w = list; w; w = w->next) nwords++;
    cmd_list = list;
    for (int skip = nwords - g.noperands + 1; skip > 0; skip--) cmd_list = cmd_list->next;
    bos_getopt_free (&g);

    /* Build argv. */
    int argc = 0;
    for (WORD_LIST *q = cmd_list; q; q = q->next) argc++;
    char **argv = (char **) malloc ((argc + 1) * sizeof (char *));
    if (!argv) { builtin_error ("malloc: %s", strerror (errno)); return 125; }
    int i = 0;
    for (WORD_LIST *q = cmd_list; q; q = q->next) argv[i++] = q->word->word;
    argv[argc] = NULL;

    /* Preserve the command name for any verbose diagnostics — argv
       is freed before the wait loop, but cmd_list points into the
       bash-managed WORD_LIST so the underlying string outlives us. */
    const char *cmd_name = cmd_list->word->word;

    /* Block SIGCHLD so bash's SIGCHLD handler doesn't reap our forked
       child out from under us. Bash's main loop calls waitpid(-1, ...)
       on SIGCHLD; without blocking, our subsequent waitpid(child, ...)
       returns ECHILD because bash already collected the status. */
    sigset_t chld_set, prev_set;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld_set, &prev_set);

    /* Decide before forking: the command child must not inherit the handler
       or the sole-child mark. */
    int forward = bos_owns_process ();
    {
        extern int bashos_util_child;
        bto_share_group = !foreground && bashos_util_child
                          && !(subshell_environment & SUBSHELL_PIPE)
                          && getpgrp () == getpid ();
    }

    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    /* Block the relayed signals and install the relay before fork(), so
       one that reaches the shell while CMD is being started is relayed
       too rather than acting with the shell's disposition (CMD, in its own
       group, would be left running). The child resets these signals and
       its mask before exec.
       relayed[k]: the shell's disposition for bto_forwarded[k] was replaced
       (in-shell case only) and is restored in bto_unrelay. installed[k]:
       the handler is in place (either case); undone if fork() fails. */
    struct sigaction saved_act[BTO_NFORWARD];
    int relayed[BTO_NFORWARD] = {0};
    int installed[BTO_NFORWARD] = {0};
    int relay = forward;
    int received[BTO_NFORWARD] = {0};
    int user_only[BTO_NFORWARD] = {0};
    sigset_t relay_set;
    sigemptyset (&relay_set);
    for (size_t k = 0; k < BTO_NFORWARD; k++) {
        int sk = bto_forwarded[k];
        if (sigaction (sk, NULL, &saved_act[k]) < 0)
            continue;
        int ignored = !(saved_act[k].sa_flags & SA_SIGINFO)
                      && saved_act[k].sa_handler == SIG_IGN;
        if (forward) {
            /* As in the shell's own process: a signal this job ignores
               for running in the background, or found ignored, is
               relayed only when a process sends it, not from the
               terminal (GNU timeout leads its own group). */
            if (ignored && (signal_is_async_ignored (sk)
                            || signal_is_hard_ignored (sk)))
                user_only[k] = 1;
            sigaddset (&relay_set, sk);
            continue;
        }
        /* A signal the shell holds blocked, or that `trap ''` has the
           shell ignore, stays the shell's. */
        if (sigismember (&prev_set, sk))
            continue;
        if (ignored) {
            if ((signal_is_trapped (sk) && signal_is_ignored (sk))
                || !(signal_is_async_ignored (sk) || signal_is_hard_ignored (sk)))
                continue;
            user_only[k] = 1;
        }
        sigaddset (&relay_set, sk);
    }
    /* Relayed signals are taken only inside bto_wait_remain. They are
       blocked before the handler goes in, so one that arrives meanwhile
       stays pending: it is relayed, or, if fork() fails, it reaches the
       shell's own disposition once that is back. */
    sigset_t wait_mask;
    sigprocmask (SIG_BLOCK, &relay_set, &wait_mask);
    for (size_t k = 0; k < BTO_NFORWARD; k++)
        if (sigismember (&relay_set, bto_forwarded[k]))
            sigdelset (&wait_mask, bto_forwarded[k]);
    {
        struct sigaction fa = {0};
        fa.sa_sigaction = bto_forward_handler;
        fa.sa_flags = SA_SIGINFO;
        sigemptyset (&fa.sa_mask);
        for (size_t k = 0; k < BTO_NFORWARD; k++) {
            int sk = bto_forwarded[k];
            bto_user_only[sk] = user_only[k];
            bto_pending[sk] = 0;
            if (!sigismember (&relay_set, sk))
                continue;
            if (sigaction (sk, &fa, NULL) == 0) {
                installed[k] = 1;
                if (!forward)
                    relayed[k] = relay = 1;
            }
        }
    }

    pid_t child = fork ();
    if (child < 0) {
        free (argv);
        bto_unrelay (saved_act, installed);
        sigprocmask (SIG_SETMASK, &prev_set, NULL);
        builtin_error ("fork: %s", strerror (errno));
        return 125;
    }
    if (child == 0) {
        bos_prepare_child ();
        /* GNU timeout catches these, so its command starts with them at
           their defaults even where the shell ignores them (`cmd &`,
           `trap ''`); the signal timeout sends or relays then acts. */
        signal (SIGALRM, SIG_DFL);
        for (size_t k = 0; k < BTO_NFORWARD; k++)
            signal (bto_forwarded[k], SIG_DFL);
        if (sig != SIGKILL && sig != SIGSTOP)
            signal (sig, SIG_DFL);
        /* Restore signal mask in child so it sees signals normally. */
        sigprocmask (SIG_SETMASK, &prev_set, NULL);
        if (!foreground && !bto_share_group)
            setpgid (0, 0);  /* own process group — subprocess coverage on kill */
        /* Optional pgid probe for tests: write the post-setpgid pgid to
           the path named by BASHTIMEOUT_PGID_PROBE. Lets the test observe
           --foreground (caller pgid retained) vs default (new pgrp). */
        const char *pgid_probe = getenv ("BASHTIMEOUT_PGID_PROBE");
        if (pgid_probe && *pgid_probe) {
            int pfd = open (pgid_probe, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (pfd >= 0) {
                char pline[64];
                int pn = snprintf (pline, sizeof pline, "%ld\n",
                                   (long) getpgid (0));
                if (pn > 0) {
                    ssize_t wn = write (pfd, pline, (size_t) pn);
                    (void) wn;  /* best-effort */
                }
                close (pfd);
            }
        }
        bos_exec_program (argv[0], argv, NULL, 1);
        /* Preserve execvp's error across diagnostic formatting and flushing. */
        int exec_error = errno;
        char *q = bos_quote (argv[0]);
        fprintf (stderr, "timeout: failed to run command %s: %s\n",
                 q ? q : argv[0], strerror (exec_error));
        fflush (stderr);
        _exit (exec_error == ENOENT ? 127 : 126);
    }
    if (!foreground && !bto_share_group)
        setpgid (child, child);  /* close parent/child process-group setup race */
    free (argv);
    /* Parent: SIGCHLD stays blocked so Bash cannot steal this child, but
       we must not dequeue it (sigtimedwait would). pidfd+ppoll wakes when
       this child exits; leftover SIGCHLD still reaches Bash after restore.
       SIGALRM is Bash's (TMOUT / read -t). */
    int pidfd = -1;
#ifdef SYS_pidfd_open
    pidfd = (int) syscall (SYS_pidfd_open, child, 0);
#endif
    struct timespec start, now;
    clock_gettime (CLOCK_MONOTONIC, &start);

    int status;
    int timed_out = 0;
    int killed_hard = 0;
    int kill_armed = 0;
    double elapsed_at_signal = 0;
    for (;;) {
        /* Every relayed signal is blocked here, so testing and clearing
           its flag cannot race the handler. */
        for (size_t k = 0; k < BTO_NFORWARD && relay; k++) {
            int fs = bto_forwarded[k];
            if (!bto_pending[fs])
                continue;
            bto_pending[fs] = 0;
            received[k] = 1;
            bto_signal_child (child, fs, foreground);
            if (fs != SIGKILL && fs != SIGCONT)
                bto_signal_child (child, SIGCONT, foreground);
            /* GNU arms the -k timer for a relayed signal as for its own. */
            if (kill_after > 0 && !kill_armed && !killed_hard) {
                clock_gettime (CLOCK_MONOTONIC, &now);
                elapsed_at_signal = (double)(now.tv_sec - start.tv_sec)
                                  + (double)(now.tv_nsec - start.tv_nsec) / 1e9;
                kill_armed = 1;
            }
        }
        pid_t r = waitpid (child, &status, WNOHANG);
        if (r == child) break;
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) {
            builtin_error ("waitpid: %s", strerror (errno));
            bto_unrelay (saved_act, relayed);
            bto_restore (&prev_set, pidfd);
            return 125;
        }
        clock_gettime (CLOCK_MONOTONIC, &now);
        double elapsed = (double)(now.tv_sec - start.tv_sec)
                       + (double)(now.tv_nsec - start.tv_nsec) / 1e9;
        /* DURATION of 0 disables the timeout (run CMD to completion), matching
           timeout(1): "A duration of 0 disables the associated timeout." */
        double deadline = -1, kill_deadline = -1;
        if (!timed_out && duration > 0)
            deadline = duration;
        if (kill_armed && !killed_hard)
            kill_deadline = elapsed_at_signal + kill_after;
        if (kill_deadline >= 0 && (deadline < 0 || kill_deadline < deadline))
            deadline = kill_deadline;
        if (deadline >= 0 && elapsed >= deadline) {
            if (!(kill_deadline >= 0 && elapsed >= kill_deadline)) {
                if (verbose) bto_verbose_signal (sig, cmd_name);
                bto_signal_child (child, sig, foreground);
                /* A stopped command cannot act on a pending termination
                   signal until continued (e.g. after a tty SIGTTIN). */
                if (sig != SIGKILL && sig != SIGCONT)
                    bto_signal_child (child, SIGCONT, foreground);
                timed_out = 1;
                if (kill_after > 0 && !kill_armed) {
                    elapsed_at_signal = elapsed;
                    kill_armed = 1;
                }
            } else {
                if (verbose) bto_verbose_signal (SIGKILL, cmd_name);
                bto_signal_child (child, SIGKILL, foreground);
                killed_hard = 1;
            }
            continue;
        }
        if ((killed_hard || deadline < 0) && relay) {
            bto_wait_remain (pidfd, NULL, &wait_mask);
            continue;
        }
        if (killed_hard || deadline < 0) {
            r = waitpid (child, &status, 0);
            if (r == child) break;
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                builtin_error ("waitpid: %s", strerror (errno));
                bto_unrelay (saved_act, relayed);
                bto_restore (&prev_set, pidfd);
                return 125;
            }
            continue;
        }
        double remain = deadline - elapsed;
        /* GNU accepts infinite and very large durations. Wait in bounded
           chunks rather than converting an unrepresentable double to time_t.
           pidfd still wakes immediately when the command exits. */
        if (remain > 86400.0) remain = 86400.0;
        struct timespec wait_ts;
        wait_ts.tv_sec = (time_t) remain;
        wait_ts.tv_nsec = (long) ((remain - (double) wait_ts.tv_sec) * 1e9);
        if (wait_ts.tv_nsec < 0) wait_ts.tv_nsec = 0;
        if (wait_ts.tv_nsec >= 1000000000L) {
            wait_ts.tv_sec += 1;
            wait_ts.tv_nsec -= 1000000000L;
        }
        bto_wait_remain (pidfd, &wait_ts, &wait_mask);
    }

    bto_unrelay (saved_act, relayed);
    bto_restore (&prev_set, pidfd);

    /* /bin/timeout: waitpid() callers must see the signal GNU timeout dies
       by. Outside --foreground its SIGKILL reaches its own group, itself
       included; before the time limit it repeats CMD's fatal signal. */
    if (bos_shim_standalone ()) {
        if (!foreground && (killed_hard || (timed_out && sig == SIGKILL)))
            bto_die_by_signal (SIGKILL);
        else if (!timed_out && !killed_hard && WIFSIGNALED (status))
            bto_die_by_signal (WTERMSIG (status));
    } else if (!foreground && (killed_hard || (timed_out && sig == SIGKILL))) {
        /* The builtin has no separate monitor for the parent to report. */
        fprintf (stderr, "timeout: %s\n", strsignal (SIGKILL));
    }

    /* In the shell's own process, give the shell the signals it received. */
    for (size_t k = 0; k < BTO_NFORWARD && !forward; k++)
        if (received[k] && relayed[k] && !user_only[k]
            && (bto_forwarded[k] != SIGINT
                || (WIFSIGNALED (status) && WTERMSIG (status) == SIGINT)
                || (signal_is_trapped (SIGINT) && !signal_is_ignored (SIGINT))))
            kill (getpid (), bto_forwarded[k]);

    if (timed_out) {
        /* GNU's non-foreground monitor belongs to the group it kills and
           therefore dies from SIGKILL during escalation (done above for
           /bin/timeout).  Here the monitor is the calling shell, so report
           the equivalent status without killing that shell.  A timed-out command that died from SIGKILL
           (escalation, -s KILL, or its own doing) is also 128+9 in every
           mode, so callers can tell it was forcibly killed. */
        if (killed_hard && !foreground)
            return 128 + SIGKILL;
        if (WIFSIGNALED (status) && WTERMSIG (status) == SIGKILL)
            return 128 + SIGKILL;
        if (preserve_status) {
            if (WIFEXITED (status)) return WEXITSTATUS (status);
            if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
        }
        return 124;
    }
    if (WIFEXITED (status)) return WEXITSTATUS (status);
    if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
    return 125;
}

char *timeout_doc[] = {
    "Run a command with a time limit.",
    "",
    "    timeout [--help|--version] [--preserve-status] [--foreground] [-v|--verbose]",
    "                [-s SIG] [-k DUR] DURATION CMD [ARG...]",
    "",
    "    --help              show this help",
    "    --version           show version",
    "    -s SIG              initial signal (name, RTMIN[+N], RTMAX[-N], or number; default TERM)",
    "    -k DUR              send SIGKILL if still alive DUR after the initial signal",
    "    -p, --preserve-status  return CMD's actual exit status even on timeout",
    "    -f, --foreground    leave CMD in the caller's process group",
    "    -v, --verbose       diagnose to stderr any signal sent upon timeout",
    "                        (format: \"timeout: sending signal NAME to command 'CMD'\")",
    "    DURATION            <number>[s|m|h|d]  (default seconds; 0 disables the timeout)",
    "",
    "Exit 124 on timeout, 125 on internal error, 126 if CMD found but",
    "not executable, 127 if not found, 128+N if killed by signal N,",
    "otherwise CMD's own exit status.  With --preserve-status, returns",
    "CMD's exit status (128+N) instead of 124 when timeout occurs.",
    "A TERM, INT, HUP or QUIT received while CMD runs is sent on to CMD.",
    (char *)NULL
};

struct builtin timeout_struct = {
    "timeout",
    timeout_builtin,
    BUILTIN_ENABLED,
    timeout_doc,
    "timeout [--help|--version] [--preserve-status] [--foreground] [-v|--verbose] [-s SIG] [-k DUR] DURATION CMD [ARG...]",
    0
};
