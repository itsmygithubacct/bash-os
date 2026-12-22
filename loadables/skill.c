/* SPDX-License-Identifier: MIT */
/* skill and snice: signal processes, or change their priority, chosen by
   terminal, user, number or name. Written for bash-os from the manual page
   and the observed behaviour of the programs of procps 4.0.4. */
#include <config.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

enum { SK_NS = 6, SK_OPT_NS = BOS_OPT_FIRST, SK_OPT_NSLIST };
static const char *const sk_ns_names[SK_NS] = { "ipc", "mnt", "net", "pid", "user", "uts" };

static const struct { const char *name; int number; } sk_signals[] = {
    { "HUP", SIGHUP }, { "INT", SIGINT }, { "QUIT", SIGQUIT }, { "ILL", SIGILL },
    { "TRAP", SIGTRAP }, { "ABRT", SIGABRT }, { "BUS", SIGBUS }, { "FPE", SIGFPE },
    { "KILL", SIGKILL }, { "USR1", SIGUSR1 }, { "SEGV", SIGSEGV }, { "USR2", SIGUSR2 },
    { "PIPE", SIGPIPE }, { "ALRM", SIGALRM }, { "TERM", SIGTERM },
#ifdef SIGSTKFLT
    { "STKFLT", SIGSTKFLT },
#endif
    { "CHLD", SIGCHLD }, { "CONT", SIGCONT }, { "STOP", SIGSTOP }, { "TSTP", SIGTSTP },
    { "TTIN", SIGTTIN }, { "TTOU", SIGTTOU }, { "URG", SIGURG }, { "XCPU", SIGXCPU },
    { "XFSZ", SIGXFSZ }, { "VTALRM", SIGVTALRM }, { "PROF", SIGPROF }, { "WINCH", SIGWINCH },
    { "POLL", SIGIO }, { "PWR", SIGPWR }, { "SYS", SIGSYS }
};
enum { SK_SIGNALS = sizeof sk_signals / sizeof *sk_signals };

struct sk_list { long *v; size_t n; };

static struct {
    int nice, ask, dry, verbose, fast, value, ns_given, ns_mask;
    struct sk_list pids, uids, ttys;
    char **commands;
    size_t ncommands;
    ino_t ns[SK_NS];
} sk;

static const char *
sk_name (void)
{
    return sk.nice ? "snice" : "skill";
}

static void __attribute__ ((noreturn))
sk_exit (int status)
{
    if (fflush (stdout) == EOF && !status)
        status = 1;
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
sk_usage (int status)
{
    FILE *to = status ? stderr : stdout;
    fflush (stdout);
    fprintf (to, "\nUsage:\n %s [%s] [options] <expression>\n\nOptions:\n"
             " -f, --fast         accepted, does nothing\n"
             " -i, --interactive  ask before each process\n"
             " -l, --list         list the names of signals\n"
             " -L, --table        list signals with their numbers\n"
             " -n, --no-action    only print the numbers of the processes\n"
             " -v, --verbose      show each process and what happened\n"
             " -w, --warnings     accepted, does nothing\n\n"
             "An expression is a process number or a command name. With these options\n"
             "it is what they say:\n"
             " -c, --command <command>  name of a command\n"
             " -p, --pid <pid>          process number\n"
             " -t, --tty <tty>          terminal\n"
             " -u, --user <username>    user\n\n"
             " --ns <pid>               processes in the namespaces of this process\n"
             " --nslist <ns,...>        the namespaces that --ns compares:\n"
             "                          ipc, mnt, net, pid, user, uts\n\n"
             " -h, --help     show this help and exit\n"
             " -V, --version  show the version and exit\n\n",
             sk_name (), sk.nice ? "new priority" : "signal");
    fputs (sk.nice ? "The priority is +4 unless one is given, as in snice +7. It goes from +20,\n"
                     "the slowest, to -20, the fastest; only the administrator can lower it.\n"
           : "The signal is TERM unless one is given, by name or number: -KILL,\n"
             "-SIGKILL or -9.\n", to);
    fprintf (to, "\nFor more details see %s(1).\n", sk_name ());
    sk_exit (status);
}

static void
sk_add (struct sk_list *l, long v)
{
    l->v = xrealloc (l->v, (l->n + 1) * sizeof *l->v);
    l->v[l->n++] = v;
}

static int
sk_has (const struct sk_list *l, long v)
{
    if (!l->n)
        return 1;
    for (size_t i = 0; i < l->n; i++)
        if (l->v[i] == v)
            return 1;
    return 0;
}

static int
sk_number (const char *text, long *out)
{
    char *end;
    errno = 0;
    *out = strtol (text, &end, 10);
    return end != text && !*end && !errno;
}

static long
sk_number_or_end (const char *text)
{
    long v;
    if (!sk_number (text, &v)) {
        fflush (stdout);
        builtin_error ("failed to parse argument: '%s'", text);
        sk_exit (1);
    }
    return v;
}

static int
sk_signal (const char *text)
{
    long v;
    if (isdigit ((unsigned char) *text))
        return sk_number (text, &v) && v >= 0 && v < SIGRTMIN ? (int) v : -1;
    if (!strncasecmp (text, "SIG", 3))
        text += 3;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (!strcasecmp (sk_signals[i].name, text))
            return sk_signals[i].number;
    return -1;
}

static void
sk_terminal (const char *text)
{
    char path[PATH_MAX];
    struct stat st;
    snprintf (path, sizeof path, "%s%s", *text == '/' ? "" : "/dev/", text);
    if (stat (path, &st) == 0 && S_ISCHR (st.st_mode))
        sk_add (&sk.ttys, (long) st.st_rdev);
}

static void
sk_user (const char *text)
{
    struct passwd *pw = getpwnam (text);
    long v;
    if (pw)
        sk_add (&sk.uids, (long) pw->pw_uid);
    else if (sk_number (text, &v) && v >= 0)
        sk_add (&sk.uids, v);
}

static void
sk_command (char *text)
{
    sk.commands = xrealloc (sk.commands, (sk.ncommands + 1) * sizeof *sk.commands);
    sk.commands[sk.ncommands++] = text;
}

static ino_t
sk_namespace (pid_t pid, int kind)
{
    char path[64];
    struct stat st;
    snprintf (path, sizeof path, "/proc/%d/ns/%s", (int) pid, sk_ns_names[kind]);
    return stat (path, &st) == 0 ? st.st_ino : 0;
}

static void
sk_ns_list (char *text)
{
    int mask = 0;
    for (char *save, *word = strtok_r (text, ",", &save); word; word = strtok_r (NULL, ",", &save))
        for (int k = 0; k < SK_NS; k++)
            if (!strcmp (word, sk_ns_names[k]))
                mask |= 1 << k;
    if (mask)
        sk.ns_mask = mask;
}

static void
sk_tty_name (long tty, char *text, size_t room)
{
    unsigned major_no = major ((dev_t) tty), minor_no = minor ((dev_t) tty);
    struct stat st;
    char path[64];

    snprintf (text, room, "?");
    if (!tty)
        return;
    if (major_no >= 136 && major_no <= 143)
        snprintf (text, room, "pts/%u", (major_no - 136) * 256 + minor_no);
    else if (major_no == 4)
        snprintf (text, room, minor_no < 64 ? "tty%u" : "ttyS%u", minor_no < 64 ? minor_no : minor_no - 64);
    else
        return;
    snprintf (path, sizeof path, "/dev/%.40s", text);
    if (stat (path, &st) < 0 && major_no == 4)
        snprintf (text, room, "?");
}

static void
sk_process (pid_t pid)
{
    char path[64], text[1024], tty_name[32], user[64], *from, *to;
    long tty;
    size_t n;
    struct stat st;
    struct passwd *pw;
    FILE *f;

    if (!sk_has (&sk.pids, pid))
        return;
    snprintf (path, sizeof path, "/proc/%d/stat", (int) pid);
    if (!(f = fopen (path, "re")))
        return;
    n = fread (text, 1, sizeof text - 1, f);
    if (fstat (fileno (f), &st) < 0)
        n = 0;
    fclose (f);
    text[n] = '\0';
    from = strchr (text, '(');
    to = strrchr (text, ')');
    if (!from || !to || to < from || sscanf (to + 1, " %*c %*d %*d %*d %ld", &tty) != 1)
        return;
    *to = '\0';
    from++;
    if (!sk_has (&sk.uids, (long) st.st_uid) || !sk_has (&sk.ttys, tty))
        return;
    if (sk.ncommands) {
        size_t i = 0;
        while (i < sk.ncommands && strcmp (sk.commands[i], from))
            i++;
        if (i == sk.ncommands)
            return;
    }
    if (sk.ns_given)
        for (int k = 0; k < SK_NS; k++)
            if (sk.ns_mask & 1 << k && sk_namespace (pid, k) != sk.ns[k])
                return;

    sk_tty_name (tty, tty_name, sizeof tty_name);
    pw = getpwuid (st.st_uid);
    if (pw)
        snprintf (user, sizeof user, "%s", pw->pw_name);
    else
        snprintf (user, sizeof user, "%u", (unsigned) st.st_uid);
    if (sk.ask) {
        char answer[16];
        fprintf (stderr, "%-8s %-8s %5d %-16.16s   ? ", tty_name, user, (int) pid, from);
        fflush (stderr);
        if (!fgets (answer, sizeof answer, stdin) || (*answer != 'y' && *answer != 'Y'))
            return;
        while (!strchr (answer, '\n') && fgets (answer, sizeof answer, stdin))
            ;
    }
    int failed = 0, problem;
    errno = 0;
    if (!sk.dry)
        failed = sk.nice ? setpriority (PRIO_PROCESS, (id_t) pid, sk.value) < 0 : kill (pid, sk.value) < 0;
    problem = failed ? errno : 0;
    if (sk.verbose)
        fprintf (stderr, "%-8s %-8s %5d %-16.16s   %s\n", tty_name, user, (int) pid, from, strerror (problem));
    else if (sk.dry)
        printf ("%d\n", (int) pid);
}

static int
sk_order (const void *a, const void *b)
{
    pid_t x = *(const pid_t *) a, y = *(const pid_t *) b;
    return x < y ? -1 : x > y;
}

static void
sk_processes (void)
{
    DIR *d = opendir ("/proc");
    struct dirent *e;
    pid_t *list = NULL, self = getpid ();
    size_t n = 0;

    while (d && (e = readdir (d))) {
        long v;
        if (!isdigit ((unsigned char) *e->d_name) || !sk_number (e->d_name, &v) || v == self)
            continue;
        list = xrealloc (list, (n + 1) * sizeof *list);
        list[n++] = (pid_t) v;
    }
    if (d)
        closedir (d);
    if (n)
        qsort (list, n, sizeof *list, sk_order);
    for (size_t i = 0; i < n; i++)
        sk_process (list[i]);
}

static void
sk_list_signals (int table)
{
    int at = 0;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (table) {
            if (i % 7 == 6)
                printf ("%2d %s\n", sk_signals[i].number, sk_signals[i].name);
            else
                printf ("%2d %-8s", sk_signals[i].number, sk_signals[i].name);
        } else {
            int len = (int) strlen (sk_signals[i].name) + 1;
            if (at + len > 80) {
                putchar ('\n');
                at = 0;
            }
            printf ("%s%s", at ? " " : "", sk_signals[i].name);
            at += len;
        }
    putchar ('\n');
    sk_exit (0);
}

static void
sk_run (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "command", BOS_REQ_ARG, 'c' }, { "debug", BOS_NO_ARG, 'd' }, { "fast", BOS_NO_ARG, 'f' },
        { "help", BOS_NO_ARG, 'h' }, { "interactive", BOS_NO_ARG, 'i' },
        { "list", BOS_NO_ARG, 'l' }, { "no-action", BOS_NO_ARG, 'n' }, { "pid", BOS_REQ_ARG, 'p' },
        { "table", BOS_NO_ARG, 'L' }, { "tty", BOS_REQ_ARG, 't' }, { "user", BOS_REQ_ARG, 'u' },
        { "ns", BOS_REQ_ARG, SK_OPT_NS }, { "nslist", BOS_REQ_ARG, SK_OPT_NSLIST },
        { "verbose", BOS_NO_ARG, 'v' }, { "warnings", BOS_NO_ARG, 'w' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, keep = 1;
    long ns_pid = 0;

    prctl (PR_SET_NAME, sk_name ());
    sk.ns_mask = (1 << SK_NS) - 1;
    sk.value = sk.nice ? 4 : SIGTERM;
    if (argc < 2)
        sk_usage (1);
    /* The first word that is a signal or a priority is taken out. */
    int found = 0;
    for (int i = 1; i < argc; i++) {
        long v;
        if (!found && (*argv[i] == '-' || (sk.nice && *argv[i] == '+')) && argv[i][1]) {
            int number = -1;
            if (!sk.nice)
                number = sk_signal (argv[i] + 1);
            else if (isdigit ((unsigned char) argv[i][1]) && sk_number (argv[i], &v)) {
                number = 0;
                sk.value = (int) (v < INT_MIN ? INT_MIN : v > INT_MAX ? INT_MAX : v);
            }
            if (number >= 0) {
                if (!sk.nice)
                    sk.value = number;
                found = 1;
                continue;
            }
        }
        argv[keep++] = argv[i];
    }
    argv[keep] = NULL;
    bos_getopt_init (&g, sk_name (), "c:dfhilnp:Lt:u:vwV", longs, strvec_to_word_list (argv + 1, 1, 0));
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': sk_command ((char *) g.optarg); break;
        case 'd': case 'w': break;
        case 'f': sk.fast = 1; break;
        case 'i': sk.ask = 1; break;
        case 'l': case 'L': sk_list_signals (c == 'L'); break;
        case 'n': sk.dry = 1; break;
        case 'p': sk_add (&sk.pids, sk_number_or_end (g.optarg)); break;
        case 't': sk_terminal (g.optarg); break;
        case 'u': sk_user (g.optarg); break;
        case 'v': sk.verbose = 1; break;
        case SK_OPT_NS:
            ns_pid = sk_number_or_end (g.optarg);
            for (int k = 0; k < SK_NS; k++)
                sk.ns[k] = sk_namespace ((pid_t) ns_pid, k);
            sk.ns_given = 1;
            break;
        case SK_OPT_NSLIST: sk_ns_list ((char *) g.optarg); break;
        case 'V':
            printf ("%s from procps-ng 4.0.4\n", sk_name ());
            sk_exit (0);
            break;
        case 'h': sk_usage (0);
        default: sk_usage (1);
        }
    for (int i = 0; i < g.noperands; i++) {
        long v;
        if (sk_number (g.operands[i], &v))
            sk_add (&sk.pids, v);
        else
            sk_command (g.operands[i]);
    }
    if (sk.ask && (sk.verbose || sk.dry || sk.fast)) {
        builtin_error ("-i makes no sense with -v, -f, and -n");
        sk_exit (1);
    }
    if (!sk.pids.n && !sk.uids.n && !sk.ttys.n && !sk.ncommands && !sk.ns_given) {
        builtin_error ("no process selection criteria");
        sk_exit (1);
    }
    sk_processes ();
    sk_exit (0);
}

static void
sk_main (int argc, char **argv)
{
    memset (&sk, 0, sizeof sk);
    sk_run (argc, argv);
}

static void
sk_nice_main (int argc, char **argv)
{
    memset (&sk, 0, sizeof sk);
    sk.nice = 1;
    sk_run (argc, argv);
}

int
bashos_skill (WORD_LIST *list, int nice_mode)
{
    if (list && !list->next && !strcmp (list->word->word, "--help")
        && bos_gnu_help (nice_mode ? "snice" : "skill"))
        return EXECUTION_SUCCESS;
    return bos_run_apart (list, nice_mode ? sk_nice_main : sk_main);
}

int
skill_builtin (WORD_LIST *list)
{
    return bashos_skill (list, 0);
}

char *skill_doc[] = {
    "Signal processes chosen by number, name, terminal or user.",
    "",
    "An EXPRESSION is a process number or a command name. The signal is TERM",
    "unless one is given by name or number, as in -KILL or -9.",
    "",
    "  -c, --command NAME  processes with this name",
    "  -p, --pid PID       this process",
    "  -t, --tty TTY       processes on this terminal",
    "  -u, --user USER     processes of this user",
    "      --ns PID        processes in the namespaces of this process",
    "      --nslist LIST   the namespaces that --ns compares",
    "  -i, --interactive   ask before each process",
    "  -n, --no-action     only print the numbers of the processes",
    "  -v, --verbose       show each process and what happened",
    "  -l, --list          list the names of signals",
    "  -L, --table         list signals with their numbers",
    (char *) NULL
};

struct builtin skill_struct = {
    "skill", skill_builtin, BUILTIN_ENABLED, skill_doc,
    "skill [-SIGNAL] [OPTION]... EXPRESSION", 0
};
