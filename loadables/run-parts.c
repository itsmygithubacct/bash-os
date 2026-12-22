/* SPDX-License-Identifier: MIT */
/* run-parts: run the programs of a folder one after the other. Written for
   bash-os from the manual page and the observed behaviour of the run-parts
   of Debian's debianutils 5.23. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

enum { RP_CLASSIC, RP_LSB, RP_REGEX };
enum { RP_LIST = BOS_OPT_FIRST, RP_TEST, RP_REPORT, RP_REVERSE, RP_EXIT, RP_STDIN,
       RP_LSB_NAMES, RP_SESSION, RP_PATTERN };

static struct {
    const char *prog;
    int list, test, report, reverse, stop, copy_stdin, session, verbose, debug;
    int names;                          /* which names are good */
    const char *pattern;
    regex_t regex;
    mode_t mask;
    char **args;                        /* [0] is for the name of the program */
    int nargs;
    int pipe_ignored;                   /* the shell ignores SIGPIPE */
    int input;                          /* what was on standard input, or -1 */
    int status;
    int apart;                          /* in the process of rp_main */
} rp;

static void
rp_say (const char *format, ...)
{
    va_list args;
    if (!rp.apart)                      /* the names of --test come at the end */
        fflush (stdout);
    fprintf (stderr, "%s: ", rp.prog);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
}

/* ---- names ---- */

/* Whether all characters of NAME are letters, digits, _ or -; without
   capital letters when LOWER is set. */
static int
rp_plain (const char *name, int lower)
{
    static const char set[] = "abcdefghijklmnopqrstuvwxyz0123456789_-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    char small[39];
    memcpy (small, set, 38);
    small[38] = '\0';
    return *name && !name[strspn (name, lower ? small : set)];
}

/* A name of the hierarchic kind: parts that end in "-" and a last one of
   small letters and digits. */
static int
rp_hierarchic (const char *name)
{
    static const char last[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    static const char inner[] = "abcdefghijklmnopqrstuvwxyz0123456789_.";
    const char *dash = strrchr (name, '-');
    if (!dash || dash == name || !dash[1] || dash[1 + strspn (dash + 1, last)])
        return 0;
    for (const char *p = name; p <= dash; p++) {
        size_t n = strspn (p, inner);
        if (!n || p[n] != '-')
            return 0;
        p += n;
    }
    return 1;
}

static int
rp_left_by_dpkg (const char *name)
{
    static const char *const ends[] = { ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-tmp" };
    size_t n = strlen (name);
    for (size_t i = 0; i < sizeof ends / sizeof ends[0]; i++) {
        size_t m = strlen (ends[i]);
        if (n >= m && !strcmp (name + n - m, ends[i]))
            return 1;
    }
    return 0;
}

static int
rp_good_name (const char *name)
{
    static const char *const word[] = { "fail", "pass" };
    int good;
    if (rp.names == RP_REGEX) {
        good = !regexec (&rp.regex, name, 0, NULL, 0);
        if (rp.debug)
            fprintf (stderr, "\"%s\": customre %s\n", name, word[good]);
    } else if (rp.names == RP_CLASSIC) {
        good = rp_plain (name, 0);
        if (rp.debug)
            fprintf (stderr, "\"%s\": classicalre %s\n", name, word[good]);
    } else if (rp_hierarchic (name)) {
        good = !rp_left_by_dpkg (name);
        if (rp.debug)
            fprintf (stderr, "\"%s\": hierre pass, excsre %s\n", name, word[good]);
    } else {
        good = *name != '_' && *name != '-' && rp_plain (name, 1);
        if (rp.debug)
            fprintf (stderr, "\"%s\": tradre %s\n", name, word[good]);
    }
    return good;
}

static int
rp_compare (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* The good names in all of DIRS, sorted, each once. */
static char **
rp_names (char **dirs, size_t *count)
{
    char **names = NULL;
    size_t n = 0, room = 0;
    for (; *dirs; dirs++) {
        DIR *dir = opendir (*dirs);
        struct dirent *entry;
        if (!dir)
            continue;                   /* Debian's says nothing either */
        while ((entry = readdir (dir))) {
            if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")
                || !rp_good_name (entry->d_name))
                continue;
            if (n == room)
                names = xrealloc (names, (room = room ? room * 2 : 32) * sizeof *names);
            names[n++] = savestring (entry->d_name);
        }
        closedir (dir);
    }
    if (n)
        qsort (names, n, sizeof *names, rp_compare);
    size_t kept = 0;
    for (size_t i = 0; i < n; i++)
        if (!kept || strcmp (names[kept - 1], names[i]))
            names[kept++] = names[i];
        else
            free (names[i]);
    *count = kept;
    return names;
}

/* ---- programs ---- */

static void
rp_nothing (int sig)
{
    (void) sig;
}

/* Keep what is on standard input in a file, which every program reads from
   its beginning. */
static void
rp_keep_stdin (void)
{
    char buf[65536], name[] = "/tmp/run-parts-XXXXXX";
    ssize_t n;
    if (fcntl (STDIN_FILENO, F_GETFD) < 0) {
        rp_say ("run-parts: failed to read from stdin\n");
        rp_say ("run-parts: failed to copy content of stdin\n");
        _exit (1);
    }
    int fd = open ("/tmp", O_RDWR | O_EXCL | O_TMPFILE | O_CLOEXEC, 0600);
    if (fd < 0 && (fd = mkostemp (name, O_CLOEXEC)) >= 0)
        unlink (name);
    if (fd < 0) {
        rp_say ("failed to create temporary file: %s", strerror (errno));
        _exit (1);
    }
    while ((n = read (STDIN_FILENO, buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR))
        for (ssize_t done = 0, m; n > 0 && done < n; done += m)
            if ((m = write (fd, buf + done, (size_t) (n - done))) < 0) {
                if (errno != EINTR) {
                    rp_say ("failed to write to temporary file: %s", strerror (errno));
                    _exit (1);
                }
                m = 0;
            }
    if (n < 0) {
        rp_say ("run-parts: failed to read from stdin\n");
        rp_say ("run-parts: failed to copy content of stdin\n");
        _exit (1);
    }
    rp.input = fd;
}

static void
rp_child (char *path, int out, int err)
{
    sigset_t none;
    signal (SIGCHLD, SIG_DFL);
    signal (SIGPIPE, rp.pipe_ignored ? SIG_IGN : SIG_DFL);
    sigemptyset (&none);
    sigprocmask (SIG_SETMASK, &none, NULL);
    if (rp.session)
        setsid ();
    if (rp.input >= 0) {
        lseek (rp.input, 0, SEEK_SET);
        dup2 (rp.input, STDIN_FILENO);
    }
    if (out >= 0) {
        dup2 (out, STDOUT_FILENO);
        dup2 (err, STDERR_FILENO);
    }
    rp.args[0] = path;
    execv (path, rp.args);
    dprintf (STDERR_FILENO, "%s: failed to exec %s: %s\n", rp.prog, path, strerror (errno));
    _exit (1);
}

/* Write N bytes to FD, as far as that goes. */
static void
rp_write (int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t m = write (fd, p, n);
        if (m < 0 && errno != EINTR)
            return;
        if (m > 0) {
            p += m;
            n -= (size_t) m;
        }
    }
}

/* Pass on what program PID writes, with its name before the first of it.
   A program that it left behind may hold the pipes open longer: the end of
   PID counts. */
static int
rp_pass_on (pid_t pid, const char *path, int *from)
{
    static const int to[2] = { STDOUT_FILENO, STDERR_FILENO };
    int status = 0, ended = 0, named = 0;
    sigset_t open_mask;
    sigemptyset (&open_mask);
    for (;;) {
        struct pollfd p[2];
        struct timespec now = { 0, 0 };
        int any = 0;
        for (int i = 0; i < 2; i++)
            p[i] = (struct pollfd) { .fd = from[i], .events = POLLIN };
        if (!ended && waitpid (pid, &status, WNOHANG) == pid)
            ended = 1;
        if (from[0] < 0 && from[1] < 0) {
            if (ended)
                break;
            while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
                ;
            break;
        }
        int ready = ppoll (p, 2, ended ? &now : NULL, &open_mask);
        if (ready < 0 && errno != EINTR)
            break;
        for (int i = 0; ready > 0 && i < 2; i++) {
            char buf[16384];
            if (from[i] < 0 || !p[i].revents)
                continue;
            ssize_t n = read (from[i], buf, sizeof buf);
            if (n > 0) {
                if (!named) {
                    rp_write (to[i], path, strlen (path));
                    rp_write (to[i], ":\n", 2);
                    named = 1;
                }
                rp_write (to[i], buf, (size_t) n);
                any = 1;
            } else if (!n || errno != EINTR) {
                close (from[i]);
                from[i] = -1;
            }
        }
        if (ended && !any && ready <= 0)
            break;
    }
    for (int i = 0; i < 2; i++)
        if (from[i] >= 0)
            close (from[i]);
    return status;
}

/* Run PATH and give the end of it. */
static int
rp_run (char *path)
{
    int out[2] = { -1, -1 }, err[2] = { -1, -1 }, status = 0;
    if (rp.report && (pipe2 (out, O_CLOEXEC) < 0 || pipe2 (err, O_CLOEXEC) < 0)) {
        rp_say ("pipe: %s", strerror (errno));
        _exit (1);
    }
    fflush (stdout);
    pid_t pid = fork ();
    if (pid < 0) {
        rp_say ("failed to fork: %s", strerror (errno));
        _exit (1);
    }
    if (!pid)
        rp_child (path, out[1], err[1]);
    if (rp.report) {
        close (out[1]);
        close (err[1]);
        return rp_pass_on (pid, path, (int[2]) { out[0], err[0] });
    }
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    return status;
}

/* Do NAME of the first folder that has it. */
static void
rp_part (char **dirs, const char *name)
{
    for (; *dirs; dirs++) {
        struct stat st;
        size_t size = strlen (*dirs) + strlen (name) + 2;
        char *path = xmalloc (size);
        snprintf (path, size, "%s/%s", *dirs, name);
        int found = !stat (path, &st);
        if (rp.debug)
            fprintf (stderr, "checking %s... %s\n", path, found ? "found" : "not found");
        if (found) {
            rp.args[0] = path;          /* kept for the second round */
            return;
        }
        free (path);
    }
    rp.args[0] = NULL;
}

static void
rp_do (char *path)
{
    struct stat st;
    if (rp.debug)
        fprintf (stderr, "processing: %s\n", path);
    if (stat (path, &st) < 0) {
        rp_say ("failed to stat component %s: %s", path, strerror (errno));
        _exit (1);
    }
    if (rp.list) {
        if (S_ISREG (st.st_mode))
            puts (path);
        return;
    }
    if (S_ISDIR (st.st_mode))
        return;
    if (!S_ISREG (st.st_mode)) {
        rp_say ("run-parts: component %s is not an executable plain file\n", path);
        rp.status = 1;
        return;
    }
    if (access (path, X_OK) < 0)
        return;
    if (rp.test) {
        puts (path);
        return;
    }
    if (rp.verbose) {
        fprintf (stderr, "%s: executing %s", rp.prog, path);
        for (int i = 1; i < rp.nargs; i++)
            fprintf (stderr, " %s", rp.args[i]);
        fputc ('\n', stderr);
    }
    int status = rp_run (path);
    if (WIFEXITED (status) && WEXITSTATUS (status)) {
        rp_say ("%s exited with return code %d", path, WEXITSTATUS (status));
        rp.status = WEXITSTATUS (status);
    } else if (WIFSIGNALED (status)) {
        rp_say ("%s exited because of uncaught signal %d", path, WTERMSIG (status));
        rp.status = 1;
    } else
        return;
    if (rp.stop)
        _exit (rp.status);
}

/* ---- the command ---- */

static const char *
rp_regex_error (int code)
{
    switch (code) {
    case REG_ECOLLATE: return "Invalid collation character";
    case REG_ECTYPE: return "Invalid character class name";
    case REG_EESCAPE: return "Trailing backslash";
    case REG_ESUBREG: return "Invalid back reference";
    case REG_EBRACK: return "Unmatched [, [^, [:, [., or [=";
    case REG_EPAREN: return "Unmatched ( or \\(";
    case REG_EBRACE: return "Unmatched \\{";
    case REG_BADBR: return "Invalid content of \\{\\}";
    case REG_ERANGE: return "Invalid range end";
    case REG_ESPACE: return "Memory exhausted";
    case REG_BADRPT: return "Invalid preceding regular expression";
    }
    return "Invalid regular expression";
}

/* In a process of its own, see bos_run_apart. */
static void
rp_main (int argc, char **argv)
{
    (void) argc;
    char **dirs = argv + 1;
    size_t n;

    rp.apart = 1;
    bos_stdout_block ("run-parts");
    setvbuf (stderr, NULL, _IOLBF, BUFSIZ);
    /* The names are bytes for Debian's, in every locale. */
    locale_t plain = newlocale (LC_ALL_MASK, "C", (locale_t) 0);
    if (plain)
        uselocale (plain);
    if (rp.names == RP_REGEX) {
        int code = regcomp (&rp.regex, rp.pattern, REG_EXTENDED | REG_NOSUB);
        if (code) {
            fprintf (stderr, "Unable to build regexp: %s\n", rp_regex_error (code));
            _exit (1);
        }
    }
    umask (rp.mask);
    struct sigaction act = { .sa_handler = rp_nothing, .sa_flags = SA_NOCLDSTOP };
    sigset_t child;
    sigaction (SIGCHLD, &act, NULL);
    sigemptyset (&child);
    sigaddset (&child, SIGCHLD);
    sigprocmask (SIG_BLOCK, &child, NULL);

    char **names = rp_names (dirs, &n), **paths = xmalloc ((n + 1) * sizeof *paths);
    if (rp.debug && n) {
        fputs ("list of unique basenames:\n", stderr);
        for (size_t i = 0; i < n; i++)
            fprintf (stderr, " - %s\n", names[i]);
    }
    for (size_t i = 0; i < n; i++) {
        rp_part (dirs, names[i]);
        paths[i] = rp.args[0];
    }
    rp.input = -1;
    if (rp.copy_stdin && n)
        rp_keep_stdin ();
    for (size_t i = 0; i < n; i++) {
        char *path = paths[rp.reverse ? n - 1 - i : i];
        if (path)
            rp_do (path);
    }
    fflush (stdout);
    _exit (rp.status);
}

/* An octal number as scanf reads it; -1 when there is none or it is larger
   than a mode. */
static int
rp_mask (const char *text)
{
    unsigned long n = 0;
    text += strspn (text, " \t\n\v\f\r");
    int minus = *text == '-';
    if (*text == '-' || *text == '+')
        text++;
    if (*text < '0' || *text > '7')
        return -1;
    for (; *text >= '0' && *text <= '7'; text++)
        if ((n = n * 8 + (unsigned long) (*text - '0')) > 07777)
            return -1;
    return minus && n ? -1 : (int) n;
}

static int
rp_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Try `%s --help' for more information.\n", rp.prog);
    return EXECUTION_FAILURE;
}

int
run_parts_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "test", BOS_NO_ARG, RP_TEST }, { "list", BOS_NO_ARG, RP_LIST },
        { "verbose", BOS_NO_ARG, 'v' }, { "debug", BOS_NO_ARG, 'd' },
        { "report", BOS_NO_ARG, RP_REPORT }, { "reverse", BOS_NO_ARG, RP_REVERSE },
        { "umask", BOS_REQ_ARG, 'u' }, { "arg", BOS_REQ_ARG, 'a' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' },
        { "lsbsysinit", BOS_NO_ARG, RP_LSB_NAMES }, { "regex", BOS_REQ_ARG, RP_PATTERN },
        { "exit-on-error", BOS_NO_ARG, RP_EXIT }, { "stdin", BOS_NO_ARG, RP_STDIN },
        { "new-session", BOS_NO_ARG, RP_SESSION }, { NULL, 0, 0 }
    };
    int c, rc = EXECUTION_FAILURE, mask;
    bos_getopt g;
    memset (&rp, 0, sizeof rp);
    rp.prog = bos_shim_prog_name ("run-parts");
    rp.mask = 022;
    rp.args = xmalloc (2 * sizeof *rp.args);
    rp.nargs = 1;
    bos_getopt_init (&g, rp.prog, "u:ha:vV", longs, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case RP_TEST: rp.test = 1; break;
        case RP_LIST: rp.list = 1; break;
        case RP_REPORT: rp.report = 1; break;
        case RP_REVERSE: rp.reverse = 1; break;
        case RP_EXIT: rp.stop = 1; break;
        case RP_STDIN: rp.copy_stdin = 1; break;
        case RP_SESSION: rp.session = 1; break;
        case RP_LSB_NAMES: rp.names = RP_LSB; break;
        case RP_PATTERN: rp.names = RP_REGEX; rp.pattern = g.optarg; break;
        case 'v': rp.verbose = 1; break;
        case 'd': rp.debug = 1; break;
        case 'a':
            rp.args = xrealloc (rp.args, (rp.nargs + 2) * sizeof *rp.args);
            rp.args[rp.nargs++] = (char *) g.optarg;
            break;
        case 'u':
            mask = rp_mask (g.optarg);
            if (mask < 0) {
                rp_say ("bad umask value");
                goto done;
            }
            rp.mask = (mode_t) mask;
            break;
        case 'h':
            if (!bos_gnu_help ("run-parts"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V':
            puts ("Debian run-parts program, version 5.23.1");
            rc = EXECUTION_SUCCESS;
            goto done;
        default:
            rc = rp_usage ();
            goto done;
        }
    rp.args[rp.nargs] = NULL;
    if (!g.noperands) {
        rp_say ("missing operand");
        rc = rp_usage ();
    } else if (rp.list && rp.test) {
        rp_say ("--list and --test can not be used together");
        rc = rp_usage ();
    } else {
        struct sigaction old;
        rp.pipe_ignored = !sigaction (SIGPIPE, NULL, &old) && old.sa_handler == SIG_IGN;
        WORD_LIST *dirs = NULL;
        for (int i = g.noperands; i-- > 0; )
            dirs = make_word_list (make_word (g.operands[i]), dirs);
        rc = bos_run_apart (dirs, rp_main);
        dispose_words (dirs);
    }
done:
    free (rp.args);
    bos_getopt_free (&g);
    return rc;
}

char *run_parts_doc[] = {
    "Run the programs in a folder, one after the other.",
    "",
    "Only names of letters, digits, _ and - count. They run in the order of",
    "their bytes. With several folders the first that has a name is used.",
    "",
    "Options:",
    "      --test            show what would run, and run nothing",
    "      --list            show all files with good names, not only programs",
    "  -v, --verbose         say on standard error what runs",
    "      --report          show the name of a program before its output",
    "      --debug           say for each name why it runs or not",
    "      --reverse         begin with the last name",
    "      --exit-on-error   stop after the first program that fails",
    "      --stdin           give each program all of standard input",
    "      --new-session     run each program in a session of its own",
    "      --lsbsysinit      take the names that the LSB allows for its folders",
    "      --regex PATTERN   take the names that match this extended expression",
    "  -u, --umask MASK      the umask of the programs, in octal; 022 is usual",
    "  -a, --arg ARG         an argument for each program; can be repeated",
    "  -V, --version         show the version",
    "  -h, --help            show this help",
    "",
    "Exit Status:",
    "0, or the status of the last program that failed; 1 when a signal ended it.",
    (char *) NULL
};

struct builtin run_parts_struct = {
    "run-parts", run_parts_builtin, BUILTIN_ENABLED, run_parts_doc,
    "run-parts [OPTION]... FOLDER...", 0
};
