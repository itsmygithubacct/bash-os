/* bashenv.c — POSIX env(1) as a bash builtin.
 *
 *   bashenv [--help|--version] [-i] [-v] [-C DIR] [-a ARG] [-u NAME]...
 *           [NAME=VALUE]... [CMD [ARGS...]]
 *
 * If no CMD: print the (possibly modified) environment, one per line.
 * If CMD: execvp it with the modified environment.
 *
 * Flags:
 *   -, -i        run COMMAND with no inherited variables (POSIX -i / clean-env)
 *   -u NAME      remove NAME from the environment
 *   -C DIR       change directory before executing command
 *   -a ARG       pass ARG as command argv[0]
 *   -v, --debug  print verbose processing diagnostics
 *   NAME=VALUE   set/replace NAME (any number; processed in order)
 *
 * Closes a POSIX gap (POSIX-CONFORMANCE-RESEARCH §4.1: bash's
 * VAR=val cmd syntax covers most cases but lacks env -i and the bare
 * `env` print form).
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

#include "loadables.h"
#include "free-list.h"
#include "command-run.h"
#include "child-wait.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "signal-names.h"
#include "trap.h"   /* signal_is_trapped / signal_is_hard_ignored */
#include "bos-gnu-help.h"

/* GNU env (coreutils) exits 125 (EXIT_CANCELED) for EVERY usage/option error
   — invalid signal name, missing option argument, bad -S escape, unterminated
   -S quote, unknown option, etc. (verified against coreutils 9.7). bash's
   builtin EX_USAGE is 258, which a builtin call truncates to exit code 2, so
   using it here diverges from GNU env. Use 125 for all bashenv usage errors to
   match GNU env's exit taxonomy. (Genuine runtime failures — exec/fork/calloc
   — keep EXECUTION_FAILURE; only the argument-validation paths use this.) */
#ifndef BASHENV_USAGE_ERR
#  define BASHENV_USAGE_ERR 125
#endif

extern char **environ;
extern char *env_doc[];

/* What --default-signal, --ignore-signal and --block-signal ask of a signal.
   The last word counts, for the handler and for the mask by themselves:
   --default-signal sets both, the other two only one of them. */
enum { ENV_DEFAULT = BOS_OPT_FIRST, ENV_IGNORE, ENV_BLOCK, ENV_LIST, ENV_UNBLOCK };
struct env_signal {
    int handler;                /* ENV_DEFAULT, ENV_IGNORE or 0 */
    int mask;                   /* ENV_BLOCK, ENV_UNBLOCK or 0 */
    int all;                    /* set by a form without =SIG: errors are ignored */
};

static int
env_signal_set (struct env_signal *signals, int action, int signo, int all)
{
    struct env_signal *sig = &signals[signo];
    sigset_t set;
    if (action != ENV_BLOCK) {
        sig->handler = action;
        sig->all = all;
    }
    if (action == ENV_IGNORE)
        return EXECUTION_SUCCESS;
    /* The C library keeps a few signals for itself. */
    sigemptyset (&set);
    if (sigaddset (&set, signo) == 0)
        sig->mask = action == ENV_BLOCK ? ENV_BLOCK : ENV_UNBLOCK;
    else if (action == ENV_BLOCK && !all) {
        builtin_error ("failed to block signal %d: %s", signo, strerror (EINVAL));
        return BASHENV_USAGE_ERR;
    }
    return EXECUTION_SUCCESS;
}

/* Take the signals of NAMES, separated by commas, or all of them. An empty
   name is none; the first wrong one ends it. */
static int
env_signal_option (struct env_signal *signals, int action, const char *names)
{
    if (!names) {
        for (int sig = 1; sig < NSIG; sig++)
            env_signal_set (signals, action, sig, 1);
        return EXECUTION_SUCCESS;
    }
    int rc = EXECUTION_SUCCESS;
    char *copy = savestring (names), *rest = copy, *name;
    while (rc == EXECUTION_SUCCESS && (name = strsep (&rest, ",")) != NULL) {
        if (!*name)
            continue;
        int signo = bos_signal_coreutils (name);
        if (signo > 0)
            rc = env_signal_set (signals, action, signo, 0);
        else {
            builtin_error ("%s: invalid signal", bos_q (name));
            bos_try_help ("env");
            rc = BASHENV_USAGE_ERR;
        }
    }
    free (copy);
    return rc;
}

/* Reset the shell's job-control signal dispositions to SIG_DFL in the child,
   mirroring what bash does when it forks an *external* command (see
   execute_cmd.c: it only keeps SIG_IGN for SIGINT when the signal is trapped
   or hard-ignored). bashenv is a builtin, so its fork()ed child inherits the
   shell's own SIGINT/SIGQUIT-ignore (bash ignores SIGQUIT, and SIGINT in some
   contexts, for its own operation) — which a forked /usr/bin/env child does
   NOT carry. Without this, `bashenv cmd` would exec `cmd` with SIGQUIT/SIGINT
   ignored where GNU env execs it with the default disposition.
   We reset a signal to SIG_DFL only when it is neither user-trapped nor
   hard-ignored, so an explicit `trap '' INT/QUIT` in the caller still
   propagates to the child exactly as it does through GNU env. Runs BEFORE the
   user's --*-signal actions so those still win (last-wins). */
static void
bashenv_reset_inherited_job_signals (void)
{
    static const int job_sigs[] = { SIGINT, SIGQUIT };
    for (size_t i = 0; i < sizeof job_sigs / sizeof job_sigs[0]; i++) {
        int s = job_sigs[i];
        if (signal_is_trapped (s) || signal_is_hard_ignored (s) || signal_is_async_ignored (s))
            continue;
        struct sigaction sa;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = SIG_DFL;
        sigemptyset (&sa.sa_mask);
        sigaction (s, &sa, NULL);
    }
}

static const char *
env_signal_name (int sig, char *room, size_t size)
{
    const char *name = bos_signal_label (sig, room, size);
    if (isdigit ((unsigned char) *name)) {      /* the C library's own */
        snprintf (room, size, "SIG%d", sig);
        name = room;
    }
    return name;
}

/* In the child: first the handlers, then the mask, in the order of the
   numbers. An error ends it unless all signals were meant. */
static void
env_apply_signals (const struct env_signal *signals, int debug)
{
    char room[24];
    sigset_t mask;
    for (int sig = 1; sig < NSIG; sig++) {
        int handler = signals[sig].handler;
        struct sigaction sa;
        if (!handler)
            continue;
        const char *step = sigaction (sig, NULL, &sa) ? "get" : NULL;
        if (!step) {
            sa.sa_handler = handler == ENV_IGNORE ? SIG_IGN : SIG_DFL;
            sa.sa_flags = 0;
            sigemptyset (&sa.sa_mask);
            if (sigaction (sig, &sa, NULL))
                step = "set";
        }
        if (step && !signals[sig].all) {
            fprintf (stderr, "env: failed to %s signal action for signal %d: %s\n",
                     step, sig, strerror (errno));
            _exit (125);
        }
        if (debug)
            fprintf (stderr, "Reset signal %s (%d) to %s%s\n", env_signal_name (sig, room, sizeof room),
                     sig, handler == ENV_IGNORE ? "IGNORE" : "DEFAULT", step ? " (failure ignored)" : "");
    }
    sigprocmask (SIG_BLOCK, NULL, &mask);
    for (int sig = 1; sig < NSIG; sig++) {
        int block = signals[sig].mask == ENV_BLOCK;
        if (!signals[sig].mask)
            continue;
        if (block)
            sigaddset (&mask, sig);
        else
            sigdelset (&mask, sig);
        if (debug)
            fprintf (stderr, "signal %s (%d) mask set to %s\n", env_signal_name (sig, room, sizeof room),
                     sig, block ? "BLOCK" : "UNBLOCK");
    }
    sigprocmask (SIG_SETMASK, &mask, NULL);
}

static void
bashenv_free_split (char **argv, int argc)
{
    if (!argv)
        return;
    bos_free_list (argv, argc);
}

static int
bashenv_push_split_arg (char ***argv, int *argc, int *cap, const char *buf, size_t len)
{
    if (*argc >= *cap) {
        int ncap = *cap ? *cap * 2 : 4;
        char **nargv = realloc (*argv, (size_t) ncap * sizeof **argv);
        if (!nargv)
            return -1;
        *argv = nargv;
        *cap = ncap;
    }
    char *arg = malloc (len + 1);
    if (!arg)
        return -1;
    memcpy (arg, buf, len);
    arg[len] = '\0';
    (*argv)[(*argc)++] = arg;
    return 0;
}

/* -v traces how -S split its string, as coreutils env does (a6-056). */
static void
bashenv_trace_split (const char *s, char **argv, int argc)
{
    char *q = bos_quote (s);
    fprintf (stderr, "split -S:  %s\n", q ? q : s);
    free (q);
    for (int k = 0; k < argc; k++) {
        q = bos_quote (argv[k]);
        fprintf (stderr, k ? "     &    %s\n" : " into:    %s\n", q ? q : argv[k]);
        free (q);
    }
}

static int
bashenv_split_string (const char *s, char ***argv_out, int *argc_out)
{
    char **argv = NULL;
    int argc = 0;
    int cap = 0;
    size_t blen = 0;
    size_t bcap = 64;
    char *buf = malloc (bcap);
    int in_arg = 0;
    int sq = 0;
    int dq = 0;

    if (!buf)
        return -1;

    for (const char *p = s; ; p++) {
        unsigned char c = (unsigned char) *p;
        int eos = (c == '\0');
        int space = (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v');

        if ((eos || (space && !sq && !dq))) {
            if (in_arg) {
                if (bashenv_push_split_arg (&argv, &argc, &cap, buf, blen) < 0)
                    goto nomem;
                blen = 0;
                in_arg = 0;
            }
            if (eos)
                break;
            continue;
        }

        if (c == '\'' && !dq) {
            sq = !sq;
            in_arg = 1;
            continue;
        }
        if (c == '"' && !sq) {
            dq = !dq;
            in_arg = 1;
            continue;
        }
        if (c == '#' && !sq && !dq && !in_arg)
            break;

        if (c == '$' && !sq) {
            const char *name = p + 1;
            if (*name != '{') {
                builtin_error ("only ${VARNAME} expansion is supported, error at: %s", p);
                free (buf);
                bashenv_free_split (argv, argc);
                return -2;
            }
            name++;
            if (!((*name >= 'A' && *name <= 'Z') ||
                  (*name >= 'a' && *name <= 'z') ||
                  *name == '_')) {
                builtin_error ("only ${VARNAME} expansion is supported, error at: %s", p);
                free (buf);
                bashenv_free_split (argv, argc);
                return -2;
            }
            const char *end = name + 1;
            while ((*end >= 'A' && *end <= 'Z') ||
                   (*end >= 'a' && *end <= 'z') ||
                   (*end >= '0' && *end <= '9') ||
                   *end == '_')
                end++;
            if (*end != '}') {
                builtin_error ("only ${VARNAME} expansion is supported, error at: %s", p);
                free (buf);
                bashenv_free_split (argv, argc);
                return -2;
            }
            size_t nlen = (size_t) (end - name);
            char *vname = malloc (nlen + 1);
            if (!vname)
                goto nomem;
            memcpy (vname, name, nlen);
            vname[nlen] = '\0';
            const char *val = getenv (vname);
            free (vname);
            if (val) {
                size_t vlen = strlen (val);
                if (blen + vlen >= bcap) {
                    while (blen + vlen >= bcap)
                        bcap *= 2;
                    char *nbuf = realloc (buf, bcap);
                    if (!nbuf)
                        goto nomem;
                    buf = nbuf;
                }
                memcpy (buf + blen, val, vlen);
                blen += vlen;
                in_arg = 1;
            }
            p = end;
            continue;
        }

        if (c == '\\' && !sq) {
            c = (unsigned char) *++p;
            if (c == '\0') {
                builtin_error ("invalid backslash at end of -S string");
                free (buf);
                bashenv_free_split (argv, argc);
                return -2;
            }
            switch (c) {
            case '"':
            case '#':
            case '$':
            case '\'':
            case '\\':
                break;
            case 'c':
                if (dq) {
                    builtin_error ("\\c must not appear in double-quoted -S string");
                    free (buf);
                    bashenv_free_split (argv, argc);
                    return -2;
                }
                p += strlen (p) - 1;
                continue;
            case '_':
                if (!dq) {
                    if (in_arg) {
                        if (bashenv_push_split_arg (&argv, &argc, &cap, buf, blen) < 0)
                            goto nomem;
                        blen = 0;
                        in_arg = 0;
                    }
                    continue;
                }
                c = ' ';
                break;
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'f': c = '\f'; break;
            case 'v': c = '\v'; break;
            default:
                builtin_error ("invalid sequence '\\%c' in -S", c);
                free (buf);
                bashenv_free_split (argv, argc);
                return -2;
            }
        }

        if (blen + 1 >= bcap) {
            bcap *= 2;
            char *nbuf = realloc (buf, bcap);
            if (!nbuf)
                goto nomem;
            buf = nbuf;
        }
        buf[blen++] = (char) c;
        in_arg = 1;
    }

    if (sq || dq) {
        builtin_error ("no terminating quote in -S string");
        free (buf);
        bashenv_free_split (argv, argc);
        return -2;
    }

    free (buf);
    *argv_out = argv;
    *argc_out = argc;
    return 0;

nomem:
    free (buf);
    bashenv_free_split (argv, argc);
    return -1;
}

static void
bashenv_list_signals (void)
{
    sigset_t mask;
    sigprocmask (SIG_BLOCK, NULL, &mask);
    for (int sig = 1; sig < NSIG; sig++) {
        struct sigaction action;
        if (sigaction (sig, NULL, &action) < 0) continue;
        int blocked = sigismember (&mask, sig) == 1;
        int ignored = action.sa_handler == SIG_IGN;
        if (!blocked && !ignored) continue;
        char room[24];
        fprintf (stderr, "%-10s (%2d): %s%s%s\n", bos_signal_label (sig, room, sizeof room), sig,
                 blocked ? "BLOCK" : "", blocked && ignored ? "," : "",
                 ignored ? "IGNORE" : "");
    }
}

/* The words of a run that go on after the options have been read. */
typedef struct {
    const char **unsetv, **setv;    /* -u NAME and NAME=VALUE */
    int n_unset, n_set;
    WORD_LIST **split;              /* the word lists that -S made */
    int n_split;
} env_words;

/* Add WORD to the N entries of V. */
#define ENV_ADD(v, n, word) \
    ((v) = xrealloc ((v), ((size_t) (n) + 1) * sizeof *(v)), (void) ((v)[(n)++] = (word)))

/* -S STRING: its words stand in front of those that follow, and are read as
   options too. The end status, or -1 to go on. */
static int
env_split (bos_getopt *g, env_words *e, int debug)
{
    char **argv = NULL;
    int argc = 0, r = bashenv_split_string (g->optarg, &argv, &argc);
    if (r < 0) {
        if (r == -1)
            builtin_error ("malloc: %s", strerror (errno));
        return r == -2 ? BASHENV_USAGE_ERR : EXECUTION_FAILURE;
    }
    if (debug)
        bashenv_trace_split (g->optarg, argv, argc);
    WORD_LIST *all = copy_word_list (g->next);
    for (int i = argc; i > 0; i--)
        all = make_word_list (make_word (argv[i - 1]), all);
    bashenv_free_split (argv, argc);
    if (all)
        ENV_ADD (e->split, e->n_split, all);
    g->next = all;
    return -1;
}

static int
env_main (bos_getopt *g, env_words *e)
{
    int c, clean = 0, null_delim = 0, debug = 0, list_signals = 0;
    const char *newdir = NULL;
    const char *argv0_override = NULL;
    struct env_signal signals[NSIG] = {{0}};

    g->posix = 1;               /* the first operand ends the options */
    while ((c = bos_getopt_next (g)) != -1) {
        int r = -1;
        switch (c) {
        case 'i': clean = 1; break;
        case '0': null_delim = 1; break;
        case 'v': debug = 1; break;
        case 'a': argv0_override = g->optarg; break;
        case 'C': newdir = g->optarg; break;
        case 'u': ENV_ADD (e->unsetv, e->n_unset, g->optarg); break;
        case 'S': r = env_split (g, e, debug); break;
        case ENV_LIST: list_signals = 1; break;
        case ENV_DEFAULT:
        case ENV_IGNORE:
        case ENV_BLOCK:
            r = env_signal_option (signals, c, g->optarg);
            if (r == EXECUTION_SUCCESS) r = -1;
            break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("env"))
              for (char **lp = env_doc; *lp; lp++)
                puts (*lp);
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("env (bash-os) 1.0"); return EXECUTION_SUCCESS;
        case BOS_OPT_ERROR: return BASHENV_USAGE_ERR;
        default:                /* a whole shebang line as one word */
            builtin_error ("invalid option -- '%c'", c);
            builtin_error ("use -[v]S to pass options in shebang lines");
            bos_try_help ("env");
            return BASHENV_USAGE_ERR;
        }
        if (r >= 0)
            return r;
    }
    /* The operands: "-" is -i, then NAME=VALUE words, then the command. */
    char **command = g->operands;
    if (command && !strcmp (*command, "-")) {
        clean = 1;
        command++;
    }
    while (command && *command && strchr (*command, '='))
        ENV_ADD (e->setv, e->n_set, *command++);
    if (command && !*command)
        command = NULL;
    const char **unsetv = e->unsetv, **setv = e->setv;
    int n_unset = e->n_unset, n_set = e->n_set;

    /* With -i GNU env skips removals because the environment is empty. */
    for (int j = 0; !clean && j < n_unset; j++) {
        if (debug)
            fprintf (stderr, "unset:    %s\n", unsetv[j]);
        if (!*unsetv[j] || strchr (unsetv[j], '=')) {
            fprintf (stderr, "env: cannot unset %s: %s\n", bos_q (unsetv[j]), strerror (EINVAL));
            return BASHENV_USAGE_ERR;
        }
    }

    /* Sync bash's export table into the C `environ` array before reading it.
       bash keeps exported shell variables in its own internal table and only
       materializes them into `environ` lazily (at execve time, via
       maybe_make_export_env). Without this call a variable exported in the
       current shell (`export FOO=bar; bashenv`) is invisible to our environ
       walk, even though a forked /usr/bin/env would see it — the same fix
       printenv.c uses. Harmless when there is nothing new to export. */
    maybe_make_export_env ();
    /* Standalone env was given this process's environment in order. The
       shell's export table is hashed, so put the inherited entries back
       before -u and NAME=VALUE are applied. -i does not use them. */
    char **ordered = !clean && bashos_shim_runs ("env")
                   ? bashos_restore_initial_env_order (environ) : NULL;
    char **entries = ordered ? ordered : environ;

    /* Build the new envp. */
    int oldn = 0;
    if (!clean && entries) {
        while (entries[oldn]) oldn++;
    }
    char **envp = calloc ((size_t) (oldn + n_set + 1), sizeof *envp);
    if (!envp) { free (ordered); builtin_error ("calloc: %s", strerror (errno)); return EXECUTION_FAILURE; }
    int en = 0;
    if (clean && debug)
        fprintf (stderr, "cleaning environ\n");
    if (!clean) {
        for (int i = 0; i < oldn; i++) {
            const char *e = entries[i];
            const char *eq = strchr (e, '=');
            if (!eq) continue;
            size_t nlen = (size_t) (eq - e);
            int skip = 0;
            for (int j = 0; j < n_unset; j++) {
                if (strlen (unsetv[j]) == nlen && !memcmp (unsetv[j], e, nlen)) {
                    skip = 1; break;
                }
            }
            if (skip) continue;
            envp[en++] = (char *) e;
        }
    }
    free (ordered);
    for (int j = 0; j < n_set; j++) {
        if (debug)
            fprintf (stderr, "setenv:   %s\n", setv[j]);
        /* Replace in place: GNU keeps the first assignment's position but
           uses the last value, both when printing and in the child's envp. */
        size_t nlen = (size_t) (strchr (setv[j], '=') - setv[j]);
        int slot;
        for (slot = 0; slot < en; slot++) {
            const char *eq = strchr (envp[slot], '=');
            if (eq && (size_t) (eq - envp[slot]) == nlen &&
                !memcmp (envp[slot], setv[j], nlen))
                break;
        }
        envp[slot] = (char *) setv[j];
        if (slot == en) en++;
    }
    envp[en] = NULL;

    const char *wrong = command ? (null_delim ? "cannot specify --null (-0) with command" : NULL)
                      : newdir ? "must specify command with --chdir (-C)"
                      : argv0_override ? "must specify command with --argv0 (-a)" : NULL;
    if (wrong) {
        free (envp);
        builtin_error ("%s", wrong);
        bos_try_help ("env");
        return BASHENV_USAGE_ERR;
    }
    if (!command) {
        /* No CMD: print env, one per line (or NUL-delimited with -0). */
        for (int i = 0; i < en; i++) {
            if (null_delim) {
                size_t len = strlen (envp[i]);
                fwrite (envp[i], 1, len, stdout);
                fputc (0, stdout);
            } else {
                puts (envp[i]);
            }
        }
        free (envp);
        return EXECUTION_SUCCESS;
    }

    int argc = 0;
    while (command[argc]) argc++;
    char **argv = command;

    const char *program = argv[0];
    if (argv0_override)
        argv[0] = (char *) argv0_override;

    bos_child_wait child_wait;
    pid_t pid = bos_program_start (&child_wait, 1);
    if (pid < 0) {
        free (envp);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        bashenv_reset_inherited_job_signals ();
        env_apply_signals (signals, debug);
        if (list_signals) bashenv_list_signals ();
        if (newdir) {
            if (debug)
                fprintf (stderr, "chdir:    %s\n", bos_qaf (newdir));
            if (chdir (newdir) < 0) {
                int e = errno;
                char *q = bos_quoteaf (newdir);
                fprintf (stderr, "env: cannot change directory to %s: %s\n", q ? q : newdir, strerror (e));
                free (q);
                _exit (125);
            }
        }
        if (debug) {
            if (argv0_override)
                fprintf (stderr, "argv0:     %s\n", bos_qaf (argv0_override));
            fprintf (stderr, "executing: %s\n", program);
            /* GNU env --debug wraps each arg in U+2018/U+2019 quotation marks
               (e.g. `   arg[0]= ‘prog’`); the surrounding lines (cleaning
               environ / setenv: / executing:) are unquoted. Match the quoting
               byte-for-byte (\xe2\x80\x98 ... \xe2\x80\x99). */
            for (int k = 0; k < argc; k++)
                fprintf (stderr, bos_quote_utf8 () ? "   arg[%d]= \xe2\x80\x98%s\xe2\x80\x99\n"
                                                   : "   arg[%d]= '%s'\n", k, argv[k]);
        }
        /* A caller that explicitly changes PATH requests a filesystem
           search even on a system with builtin-only commands (x6-101). */
        int path_changed = 0;
        for (int j = 0; j < n_set; j++)
            if (!strncmp (setv[j], "PATH=", 5)) path_changed = 1;
        for (int j = 0; j < n_unset; j++)
            if (!strcmp (unsetv[j], "PATH")) path_changed = 1;
        const char *name = bos_q (program);
        bos_exec_program (program, argv, envp, !path_changed);
        /* When a missing name holds white space (a whole shebang line passed
           as one word), GNU points at -S. */
        if (errno == ENOENT && strpbrk (program, " \t\n\v\f\r")) {
            fprintf (stderr, "env: %s: %s\n", name, strerror (ENOENT));
            fputs ("env: use -[v]S to pass options in shebang lines\n", stderr);
            _exit (127);
        }
        bos_program_missed ("env: ", name, 125);
    }
    free (envp);
    return bos_program_end (&child_wait, pid, EXECUTION_FAILURE);
}

int
env_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "argv0", BOS_REQ_ARG, 'a' },
        { "ignore-environment", BOS_NO_ARG, 'i' },
        { "null", BOS_NO_ARG, '0' },
        { "unset", BOS_REQ_ARG, 'u' },
        { "chdir", BOS_REQ_ARG, 'C' },
        { "default-signal", BOS_OPT_ARG, ENV_DEFAULT },
        { "ignore-signal", BOS_OPT_ARG, ENV_IGNORE },
        { "block-signal", BOS_OPT_ARG, ENV_BLOCK },
        { "list-signal-handling", BOS_NO_ARG, ENV_LIST },
        { "debug", BOS_NO_ARG, 'v' },
        { "split-string", BOS_REQ_ARG, 'S' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    env_words words = {0};

    bos_getopt_init (&g, "env", "a:iC:u:0vS: \t\n\v\f\r", longopts, list);
    int rc = env_main (&g, &words);
    bos_getopt_free (&g);
    for (int i = 0; i < words.n_split; i++)
        dispose_words (words.split[i]);
    free (words.split);
    free (words.unsetv);
    free (words.setv);
    return rc;
}

char *env_doc[] = {
    "Print or modify the environment, optionally exec a command.",
    "",
    "    bashenv [--help|--version] [-i] [-C DIR] [-a ARG] [-S STRING] [-u NAME]... [NAME=VALUE]... [CMD [ARGS...]]",
    "",
    "    --help    show this help",
    "    --version show version",
    "    -, -i, --ignore-environment  start with an empty environment",
    "    -C, --chdir DIR  change directory before executing command",
    "    -a, --argv0 ARG  pass ARG as command argv[0]",
    "    -u, --unset NAME  remove NAME from the environment (repeatable)",
    "    -v, --debug  print verbose processing diagnostics",
    "    -0, --null  end each output line with NUL (script-friendly)",
    "    -S, --split-string STRING  split STRING into options/command argv",
    "    --default-signal[=SIG]  reset SIG (default: every signal) to its default disposition for CMD",
    "    --ignore-signal[=SIG]  ignore SIG (default: every signal) for CMD",
    "    --block-signal[=SIG]  block SIG (default: every signal) for CMD",
    "    NAME=VAL  set/replace NAME (any number, processed in order)",
    "",
    "Without CMD, prints the resulting environment one entry per line.",
    "With CMD, run an enabled builtin or external command in a child process.",
    "",
    "Bash's `VAR=val cmd` syntax handles the common case; bashenv adds",
    "-i (clean exec) and the print-env form.",
    (char *)NULL
};

struct builtin bashenv_struct = {
    "bashenv",
    env_builtin,
    BUILTIN_ENABLED,
    env_doc,
    "bashenv [--help|--version] [-i] [-v] [-0] [-C DIR] [-a ARG] [-S STRING] [--default-signal[=SIG]] [--ignore-signal[=SIG]] [--block-signal[=SIG]] [-u NAME]... [NAME=VALUE]... [CMD [ARGS...]]",
    0
};
