/* SPDX-License-Identifier: MIT */
/* start-stop-daemon: start a program unless it runs already, see whether it
   runs, or end it. Written for bash-os from the manual page
   start-stop-daemon(8) and the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <time.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "closed-stdout.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "exported-env.h"

#define SS_NAME "start-stop-daemon"

enum { SS_NONE, SS_START, SS_STOP, SS_STATUS };
enum { SS_RUNNING, SS_DEAD, SS_ABSENT, SS_UNKNOWN };    /* what was found */
enum { SS_NAME_MAX = 15 };              /* the kernel keeps no more of a name */
enum { SS_FAILED = 2, SS_USAGE = 3, SS_NO_STATUS = 4 };
enum { SS_IO_REAL_TIME = 1, SS_IO_BEST_EFFORT = 2, SS_IO_IDLE = 3, SS_IO_SHIFT = 13 };

/* One step of --retry. */
struct ss_step {
    enum { SS_SIGNAL, SS_WAIT, SS_FOREVER } kind;
    int value;
};

/* A list of process numbers. */
struct ss_pids {
    pid_t *list;
    size_t count;
};

static struct {
    int action, chatter;                /* chatter: -1 is quiet, 1 says more */
    int test, nothing_is_fine, background, no_close, make_pidfile, remove_pidfile;
    int await, await_seconds;
    pid_t pid, ppid;
    const char *pidfile, *name, *program, *startas, *user, *output, *root, *folder;
    int uid_given;
    uid_t uid;
    struct stat program_stat;
    int signal;
    struct ss_step *steps;
    int step_count, repeat;             /* repeat: where "forever" was, or -1 */
    const char *run_user, *run_group, *home;
    int set_uid, set_gid;
    uid_t run_uid;
    gid_t run_gid;
    int nice, umask;
    int policy, priority;               /* policy: -1 leaves it */
    int io_class, io_level;
} ss;

static WORD_LIST *ss_words;
static int ss_pipe_ignored, ss_waiting;

/* ---- messages ---- */

static char *ss_steps_taken;            /* what --verbose has not shown */

/* With --verbose, say what is done now. A terminal shows it at once; else it
   is only seen when this process ends by itself, not when it becomes the
   program or leaves that in the background. */
static void __attribute__ ((format (printf, 1, 2)))
ss_tell (const char *format, ...)
{
    va_list args;
    char *line, *all;

    if (ss.chatter < 1)
        return;
    va_start (args, format);
    if (vasprintf (&line, format, args) < 0)
        line = NULL;
    va_end (args);
    if (line && isatty (STDOUT_FILENO)) {
        fputs (line, stdout);
        fflush (stdout);
    } else if (line && asprintf (&all, "%s%s", ss_steps_taken ? ss_steps_taken : "", line) >= 0)
        ss_steps_taken = all;
}

/* End this process after all that is to be said. */
static void __attribute__ ((noreturn))
ss_end (int status)
{
    if (ss_steps_taken)
        fputs (ss_steps_taken, stdout);
    fflush (stdout);
    _exit (status);
}

static void __attribute__ ((format (printf, 1, 2)))
ss_warning (const char *format, ...)
{
    va_list args;

    fprintf (stderr, "%s: warning: ", SS_NAME);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

/* Something went wrong; with REASON, an error number, it is explained. */
static void __attribute__ ((noreturn, format (printf, 2, 3)))
ss_fail (int reason, const char *format, ...)
{
    va_list args;

    fprintf (stderr, "%s: ", SS_NAME);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    if (reason)
        fprintf (stderr, " (%s)", strerror (reason));
    putc ('\n', stderr);
    ss_end (ss.action == SS_STATUS ? SS_NO_STATUS : SS_FAILED);
}

static void __attribute__ ((noreturn))
ss_hint (void)
{
    fprintf (stderr, "Try '%s --help' for more information.\n", SS_NAME);
    ss_end (ss.action == SS_STATUS ? SS_NO_STATUS : SS_USAGE);
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
ss_usage (const char *format, ...)
{
    va_list args;

    fprintf (stderr, "%s: ", SS_NAME);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    ss_hint ();
}

static char * __attribute__ ((format (printf, 1, 2)))
ss_text (const char *format, ...)
{
    char *s;
    va_list args;

    va_start (args, format);
    if (vasprintf (&s, format, args) < 0)
        ss_fail (ENOMEM, "cannot allocate memory");
    va_end (args);
    return s;
}

/* ---- the options ---- */

/* The number S in BASE, which may not be negative; -1 if it is none. */
static int
ss_number (const char *s, int base)
{
    char *end;

    errno = 0;
    long n = strtol (s, &end, base);
    return end == s || *end || errno || n < 0 || n > INT_MAX ? -1 : (int) n;
}

/* The number of the signal S, a number or a name; -1 if there is none. */
static int
ss_signal (const char *s)
{
    static const struct { const char *name; int number; } known[] = {
        { "ABRT", SIGABRT }, { "ALRM", SIGALRM }, { "FPE", SIGFPE }, { "HUP", SIGHUP }, { "ILL", SIGILL },
        { "INT", SIGINT }, { "KILL", SIGKILL }, { "PIPE", SIGPIPE }, { "QUIT", SIGQUIT }, { "SEGV", SIGSEGV },
        { "TERM", SIGTERM }, { "USR1", SIGUSR1 }, { "USR2", SIGUSR2 }, { "CHLD", SIGCHLD }, { "CONT", SIGCONT },
        { "STOP", SIGSTOP }, { "TSTP", SIGTSTP }, { "TTIN", SIGTTIN }, { "TTOU", SIGTTOU }
    };

    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (!strcmp (s, known[i].name))
            return known[i].number;
    return ss_number (s, 10);
}

static struct ss_step
ss_parse_step (const char *s)
{
    struct ss_step step = { SS_FOREVER, 0 };

    if (!strcmp (s, "forever"))
        return step;
    if (*s >= '0' && *s <= '9') {
        step.kind = SS_WAIT;
        if ((step.value = ss_number (s, 10)) < 0)
            ss_usage ("invalid timeout value in schedule");
        return step;
    }
    step.kind = SS_SIGNAL;
    if ((step.value = ss_signal (*s == '-' ? s + 1 : s)) < 0)
        ss_usage ("invalid schedule item (must be [-]<signal-name>, -<signal-number>, <timeout> or 'forever'");
    return step;
}

/* The steps of --retry WORD. */
static void
ss_parse_retry (const char *word)
{
    char *copy = savestring (word), *next = copy, *item;
    int count = 1;

    for (const char *p = word; *p; p++)
        count += *p == '/';
    free (ss.steps);
    ss.steps = xmalloc ((count + 4) * sizeof *ss.steps);
    ss.step_count = 0;
    ss.repeat = -1;
    if (count == 1) {
        struct ss_step step = ss_parse_step (word);
        if (step.kind != SS_WAIT)
            ss_usage ("--retry takes timeout, or schedule list of at least two items");
        ss.steps[0] = (struct ss_step) { SS_SIGNAL, -1 };       /* that of --signal */
        ss.steps[1] = ss.steps[3] = step;
        ss.steps[2] = (struct ss_step) { SS_SIGNAL, SIGKILL };
        ss.step_count = 4;
        return;
    }
    while ((item = strsep (&next, "/"))) {
        struct ss_step step = ss_parse_step (item);
        if (step.kind != SS_FOREVER) {
            ss.steps[ss.step_count++] = step;
            continue;
        }
        if (ss.repeat >= 0)
            ss_usage ("invalid schedule: 'forever' appears more than once");
        ss.repeat = ss.step_count;
    }
    if (ss.repeat == ss.step_count)
        ss_usage ("invalid schedule: 'forever' appears last, nothing to repeat");
    free (copy);
}

/* Cut ":NUMBER" off WORD. FALLBACK is for a word without it. */
static int
ss_level (char *word, const char *what, int fallback)
{
    char *colon = strchr (word, ':');

    if (!colon)
        return fallback;
    *colon = '\0';
    int n = ss_number (colon + 1, 10);
    if (n < 0)
        ss_fail (0, "invalid %s scheduler priority", what);
    return n;
}

static void
ss_parse_policy (const char *text)
{
    char *word = savestring (text);
    int level = ss_level (word, "process", 0);

    if (!strcmp (word, "other"))
        ss.policy = SCHED_OTHER, level = 0;
    else if (!strcmp (word, "fifo"))
        ss.policy = SCHED_FIFO;
    else if (!strcmp (word, "rr"))
        ss.policy = SCHED_RR;
    else
        ss_usage ("invalid process scheduler policy");
    if (level < sched_get_priority_min (ss.policy))
        ss_usage ("process scheduler priority less than min");
    if (level > sched_get_priority_max (ss.policy))
        ss_usage ("process scheduler priority greater than max");
    ss.priority = level;
    free (word);
}

static void
ss_parse_io (const char *text)
{
    char *word = savestring (text);
    int level = ss_level (word, "IO", 4);

    if (!strcmp (word, "idle"))
        ss.io_class = SS_IO_IDLE, level = 7;
    else if (!strcmp (word, "best-effort"))
        ss.io_class = SS_IO_BEST_EFFORT;
    else if (!strcmp (word, "real-time"))
        ss.io_class = SS_IO_REAL_TIME;
    else
        ss_usage ("invalid IO scheduler policy");
    if (level > 7)
        ss_usage ("IO scheduler priority greater than max");
    ss.io_level = level;
    free (word);
}

static void
ss_parse_options (void)
{
    enum { O_PID = BOS_OPT_FIRST, O_PPID, O_AWAIT, O_AWAIT_TIME, O_REMOVE };
    static const struct bos_longopt names[] = {
        { "help", BOS_NO_ARG, 'H' }, { "stop", BOS_NO_ARG, 'K' }, { "start", BOS_NO_ARG, 'S' },
        { "status", BOS_NO_ARG, 'T' }, { "version", BOS_NO_ARG, 'V' }, { "startas", BOS_REQ_ARG, 'a' },
        { "name", BOS_REQ_ARG, 'n' }, { "oknodo", BOS_NO_ARG, 'o' }, { "pid", BOS_REQ_ARG, O_PID },
        { "ppid", BOS_REQ_ARG, O_PPID }, { "pidfile", BOS_REQ_ARG, 'p' }, { "quiet", BOS_NO_ARG, 'q' },
        { "signal", BOS_REQ_ARG, 's' }, { "test", BOS_NO_ARG, 't' }, { "user", BOS_REQ_ARG, 'u' },
        { "group", BOS_REQ_ARG, 'g' }, { "chroot", BOS_REQ_ARG, 'r' }, { "verbose", BOS_NO_ARG, 'v' },
        { "exec", BOS_REQ_ARG, 'x' }, { "chuid", BOS_REQ_ARG, 'c' }, { "nicelevel", BOS_REQ_ARG, 'N' },
        { "procsched", BOS_REQ_ARG, 'P' }, { "iosched", BOS_REQ_ARG, 'I' }, { "umask", BOS_REQ_ARG, 'k' },
        { "background", BOS_NO_ARG, 'b' }, { "notify-await", BOS_NO_ARG, O_AWAIT },
        { "notify-timeout", BOS_REQ_ARG, O_AWAIT_TIME }, { "no-close", BOS_NO_ARG, 'C' },
        { "output", BOS_REQ_ARG, 'O' }, { "make-pidfile", BOS_NO_ARG, 'm' },
        { "remove-pidfile", BOS_NO_ARG, O_REMOVE }, { "retry", BOS_REQ_ARG, 'R' },
        { "chdir", BOS_REQ_ARG, 'd' }, { NULL, 0, 0 }
    };
    static bos_getopt g;
    const char *signal_word = NULL, *retry = NULL, *umask_word = NULL, *policy = NULL, *io = NULL;
    const char *pid = NULL, *ppid = NULL, *seconds = NULL;
    int c, action;

    bos_getopt_init (&g, SS_NAME, "HKSVTa:n:op:qr:s:tu:vx:c:N:P:I:k:bCO:mR:g:d:", names, ss_words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'H':
            fflush (stdout);
            bos_gnu_help (SS_NAME);
            ss_end (0);
        case 'V':
            puts (SS_NAME " 1.22.22 (bash-os)");
            ss_end (0);
        case 'K':
        case 'S':
        case 'T':
            action = c == 'K' ? SS_STOP : c == 'S' ? SS_START : SS_STATUS;
            if (ss.action && ss.action != action)
                ss_usage ("only one command can be specified");
            ss.action = action;
            break;
        case 'a': ss.startas = g.optarg; break;
        case 'n': ss.name = g.optarg; break;
        case 'o': ss.nothing_is_fine = 1; break;
        case 'p': ss.pidfile = g.optarg; break;
        case 'q': ss.chatter = -1; break;
        case 'v': ss.chatter = 1; break;
        case 's': signal_word = g.optarg; break;
        case 't': ss.test = 1; break;
        case 'u': ss.user = g.optarg; break;
        case 'c': {
            char *colon = strchr (ss.run_user = savestring (g.optarg), ':');
            if (colon) {
                *colon = '\0';
                ss.run_group = colon + 1;
                if (!*ss.run_group)
                    ss_fail (0, "missing group name");
            }
            break;
        }
        case 'g': ss.run_group = g.optarg; break;
        case 'r': ss.root = g.optarg; break;
        case 'd': ss.folder = g.optarg; break;
        case 'x': ss.program = g.optarg; break;
        case 'N': ss.nice = atoi (g.optarg); break;
        case 'P': policy = g.optarg; break;
        case 'I': io = g.optarg; break;
        case 'k': umask_word = g.optarg; break;
        case 'b': ss.background = 1; break;
        case 'C': ss.no_close = 1; break;
        case 'O': ss.output = g.optarg; break;
        case 'm': ss.make_pidfile = 1; break;
        case 'R': retry = g.optarg; break;
        case O_PID: pid = g.optarg; break;
        case O_PPID: ppid = g.optarg; break;
        case O_AWAIT: ss.await = 1; break;
        case O_AWAIT_TIME: seconds = g.optarg; break;
        case O_REMOVE: ss.remove_pidfile = 1; break;
        default: ss_hint ();
        }

    if (pid && (ss.pid = ss_number (pid, 10)) <= 0)
        ss_usage ("pid value must be a number greater than 0");
    if (ppid && (ss.ppid = ss_number (ppid, 10)) <= 0)
        ss_usage ("ppid value must be a number greater than 0");
    if (signal_word && (ss.signal = ss_signal (signal_word)) < 0)
        ss_usage ("signal value must be numeric or name of signal (KILL, INT, ...)");
    if (retry)
        ss_parse_retry (retry);
    if (policy)
        ss_parse_policy (policy);
    if (io)
        ss_parse_io (io);
    if (umask_word && (ss.umask = ss_number (umask_word, 0)) < 0)
        ss_usage ("umask value must be a positive number");
    if (ss.output && *ss.output != '/')
        ss_usage ("--output file needs to be an absolute filename");
    if (seconds && (ss.await_seconds = ss_number (seconds, 10)) < 0)
        ss_usage ("invalid notify timeout value");
    if (!ss.action)
        ss_usage ("need one of --start or --stop or --status");
    if (!ss.program && !pid && !ppid && !ss.pidfile && !ss.user && !ss.name)
        ss_usage ("need at least one of --exec, --pid, --ppid, --pidfile, --user or --name");
    if (ss.name && strlen (ss.name) > SS_NAME_MAX)
        ss_warning ("this system is not able to track process names\n"
                    "longer than %d characters, please use --exec instead of --name.", SS_NAME_MAX);
    if (!ss.startas)
        ss.startas = ss.program;
    if (ss.action == SS_START && !ss.startas)
        ss_usage ("--start needs --exec or --startas");
    if (pid && ss.pidfile)
        ss_usage ("need either --pid or --pidfile, not both");
    if (ss.make_pidfile && !ss.pidfile)
        ss_usage ("--make-pidfile requires --pidfile");
    if (ss.remove_pidfile && !ss.pidfile)
        ss_usage ("--remove-pidfile requires --pidfile");
    if (ss.background && ss.action != SS_START)
        ss_usage ("--background is only relevant with --start");
    if (ss.no_close && !ss.background)
        ss_usage ("--no-close is only relevant with --background");
    if (ss.output && !ss.background)
        ss_usage ("--output is only relevant with --background");
    /* The words after the options are for the program. */
    ss_words = NULL;
    for (int i = g.noperands; i-- > 0;)
        ss_words = make_word_list (make_word (g.operands[i]), ss_words);
}

/* Look up the files and accounts that the options name. */
static void
ss_look_up (void)
{
    if (ss.program) {
        if (*ss.program != '/')
            ss.program = ss_text ("%s/%s", ss.folder, ss.program);
        const char *path = ss.root ? ss_text ("%s/%s", ss.root, ss.program) : ss.program;
        if (stat (path, &ss.program_stat))
            ss_fail (errno, "unable to stat %s", path);
    }
    if (ss.user) {
        int n = *ss.user >= '0' && *ss.user <= '9' ? ss_number (ss.user, 10) : -1;
        struct passwd *pw = n < 0 ? getpwnam (ss.user) : NULL;
        if (n < 0 && !pw)
            ss_fail (0, "user '%s' not found", ss.user);
        ss.uid = pw ? pw->pw_uid : (uid_t) n;
        ss.uid_given = 1;
    }
    if (ss.run_group) {
        int n = *ss.run_group >= '0' && *ss.run_group <= '9' ? ss_number (ss.run_group, 10) : -1;
        struct group *gr = n < 0 ? getgrnam (ss.run_group) : NULL;
        if (n < 0 && !gr)
            ss_fail (0, "group '%s' not found", ss.run_group);
        ss.run_gid = gr ? gr->gr_gid : (gid_t) n;
        ss.set_gid = 1;
    }
    if (ss.run_user) {
        int n = *ss.run_user >= '0' && *ss.run_user <= '9' ? ss_number (ss.run_user, 10) : -1;
        struct passwd *pw = n < 0 ? getpwnam (ss.run_user) : getpwuid (n);
        if (!pw)
            ss_fail (0, "user '%s' not found", ss.run_user);
        ss.run_uid = pw->pw_uid;
        ss.run_user = savestring (pw->pw_name);
        struct stat st;
        if (!stat (pw->pw_dir, &st))
            ss.home = savestring (pw->pw_dir);
        if (!ss.set_gid)
            ss.run_gid = pw->pw_gid;
        ss.set_uid = ss.set_gid = 1;
    }
}

/* ---- finding processes ---- */

/* The parent of PID, its name in NAME and its state in STATE; 0 if there is
   no such process. */
static pid_t
ss_parent (pid_t pid, char *name, size_t size, char *state)
{
    char path[64], text[512], *open_mark, *close_mark;
    int parent = 0;

    snprintf (path, sizeof path, "/proc/%d/stat", (int) pid);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);
    if (fd >= 0)
        close (fd);
    if (n <= 0)
        return 0;
    text[n] = '\0';
    open_mark = strchr (text, '(');
    close_mark = strrchr (text, ')');
    if (!open_mark || !close_mark || close_mark < open_mark || sscanf (close_mark + 1, " %c %d", state, &parent) != 2)
        return 0;
    snprintf (name, size, "%.*s", (int) (close_mark - open_mark - 1), open_mark + 1);
    return parent;
}

/* Is PID an instance of the program of --exec? */
static int
ss_runs_program (pid_t pid)
{
    static const char gone[] = " (deleted)";
    char link[64], path[PATH_MAX];
    struct stat st;

    snprintf (link, sizeof link, "/proc/%d/exe", (int) pid);
    ssize_t n = readlink (link, path, sizeof path - 1);
    if (n < 0)
        return 0;
    path[n] = '\0';
    size_t tail = sizeof gone - 1;
    if ((size_t) n > tail && !strcmp (path + n - tail, gone))
        path[n - tail] = '\0';
    return !stat (path, &st) && st.st_dev == ss.program_stat.st_dev && st.st_ino == ss.program_stat.st_ino;
}

/* Does PID have all that was asked for? */
static int
ss_matches (pid_t pid)
{
    char name[64], path[64], state;
    struct stat st;

    if (ss.program && !ss_runs_program (pid))
        return 0;
    if (ss.ppid && ss_parent (pid, name, sizeof name, &state) != ss.ppid)
        return 0;
    if (ss.uid_given) {
        snprintf (path, sizeof path, "/proc/%d", (int) pid);
        if (stat (path, &st) || st.st_uid != ss.uid)
            return 0;
    }
    if (ss.name) {
        *name = '\0';
        ss_parent (pid, name, sizeof name, &state);
        if (!*name || strcmp (name, ss.name))
            return 0;
    }
    return 1;
}

/* Has PID, a child of the shell that runs this command, ended? The shell
   takes note of that only after the command. */
static int
ss_ended (pid_t pid)
{
    char name[64], state;

    return ss_parent (pid, name, sizeof name, &state) == getppid () && state == 'Z';
}

static int
ss_exists (pid_t pid)
{
    return !kill (pid, 0) || errno == EPERM;
}

static void
ss_add (struct ss_pids *pids, pid_t pid)
{
    pids->list = xrealloc (pids->list, (pids->count + 1) * sizeof *pids->list);
    pids->list[pids->count++] = pid;
}

/* The single process PID, whose state is wanted, if it matches. For a stop
   it does not have to exist: the signal shows that. */
static int
ss_check (struct ss_pids *found, pid_t pid)
{
    if ((ss.program || ss.ppid || ss.uid_given || ss.name) && !ss_matches (pid))
        return SS_DEAD;
    ss_add (found, pid);
    return ss_exists (pid) ? SS_RUNNING : SS_DEAD;
}

/* The process whose number is in the pid file. */
static int
ss_check_file (struct ss_pids *found)
{
    struct stat st;
    long pid;
    FILE *in = fopen (ss.pidfile, "re");

    if (!in) {
        if (errno == ENOENT)
            return SS_ABSENT;
        ss_fail (errno, "unable to open pidfile %s", ss.pidfile);
    }
    /* Who can write the file chooses the process, so it has to be root or
       the caller. */
    if (strcmp (ss.pidfile, "/dev/null")) {
        if (fstat (fileno (in), &st))
            ss_fail (errno, "unable to stat pidfile %s", ss.pidfile);
        if (!ss.program && !ss.name && !ss.uid_given && !ss.ppid && st.st_uid != getuid () && st.st_uid)
            ss_fail (0, "matching only on non-root pidfile %s is insecure", ss.pidfile);
        if (st.st_mode & 0002)
            ss_fail (0, "matching on world-writable pidfile %s is insecure", ss.pidfile);
    }
    errno = 0;
    int fields = fscanf (in, "%ld", &pid);
    fclose (in);
    /* Zero and less would be many processes for kill(2). */
    if (fields != 1 || errno == ERANGE || pid <= 0 || pid > INT_MAX)
        return SS_UNKNOWN;
    return ss_check (found, (pid_t) pid);
}

/* All processes that match, the newest first. This one is not among them:
   its program is the shell. */
static int
ss_check_all (struct ss_pids *found)
{
    DIR *proc = opendir ("/proc");
    struct ss_pids up = { NULL, 0 };

    if (!proc)
        ss_fail (errno, "unable to opendir /proc");
    for (struct dirent *e; (e = readdir (proc));) {
        int pid = *e->d_name >= '0' && *e->d_name <= '9' ? ss_number (e->d_name, 10) : -1;
        if (pid > 0 && pid != getpid () && ss_matches (pid))
            ss_add (&up, pid);
    }
    closedir (proc);
    for (size_t i = up.count; i-- > 0;)
        ss_add (found, up.list[i]);
    free (up.list);
    return found->count ? SS_RUNNING : SS_ABSENT;
}

/* Find the processes; the result says how it stands with them. */
static int
ss_find (struct ss_pids *found)
{
    found->list = NULL;
    found->count = 0;
    if (ss.pid)
        return ss_check (found, ss.pid) == SS_RUNNING ? SS_RUNNING : SS_ABSENT;
    if (ss.pidfile)
        return ss_check_file (found);
    return ss_check_all (found);
}

/* ---- stopping ---- */

/* What is stopped, for messages. */
static const char *
ss_what (void)
{
    if (ss.name)
        return ss.name;
    if (ss.program)
        return ss.program;
    if (ss.pidfile)
        return ss_text ("process in pidfile '%s'", ss.pidfile);
    if (ss.pid)
        return ss_text ("process with pid %d", (int) ss.pid);
    if (ss.ppid)
        return ss_text ("process(es) with parent pid %d", (int) ss.ppid);
    return ss_text ("process(es) owned by '%s'", ss.user);
}

/* Send SIGNAL to the processes. DONE gets those that took it, FAILED the
   number of the others. */
static void
ss_send (int signal, struct ss_pids *done, int *failed)
{
    struct ss_pids found;

    ss_find (&found);
    done->list = NULL;
    done->count = 0;
    *failed = 0;
    for (size_t i = 0; i < found.count; i++) {
        pid_t pid = found.list[i];
        if (!signal && ss_waiting && ss_ended (pid))
            continue;
        if (ss.test) {
            if (ss.chatter >= 0)
                printf ("Would send signal %d to %d.\n", signal, (int) pid);
            ss_add (done, pid);
        } else if (!kill (pid, signal))
            ss_add (done, pid);
        else {
            if (signal)
                ss_warning ("failed to kill %d: %s", (int) pid, strerror (errno));
            ++*failed;
        }
    }
    free (found.list);
}

/* Say which processes got the signal, for the TRY-th time. */
static void
ss_tell_stopped (const struct ss_pids *done, int try)
{
    if (ss.chatter < 1 || ss.test || !done->count)
        return;
    printf ("Stopped %s (pid", ss_what ());
    for (size_t i = done->count; i-- > 0;)
        printf (" %d", (int) done->list[i]);
    putchar (')');
    if (try)
        printf (", retry #%d", try);
    puts (".");
}

/* Wait SECONDS at most for the processes to end; the number that is left. */
static size_t
ss_wait (int seconds)
{
    struct timespec now, end;

    ss_waiting = 1;
    clock_gettime (CLOCK_MONOTONIC, &end);
    end.tv_sec += seconds;
    for (long pause = 10000000;; pause = pause < 80000000 ? pause * 2 : pause) {
        struct ss_pids left;
        int failed;
        ss_send (0, &left, &failed);
        free (left.list);
        if (!left.count)
            return 0;
        clock_gettime (CLOCK_MONOTONIC, &now);
        long long rest = (end.tv_sec - now.tv_sec) * 1000000000LL + end.tv_nsec - now.tv_nsec;
        if (rest <= 0)
            return left.count;
        struct timespec sleep = { 0, rest < pause ? (long) rest : pause };
        nanosleep (&sleep, NULL);
    }
}

/* Stop the processes; the exit status. */
static int
ss_stop (void)
{
    struct ss_pids done;
    int failed, any = 0;

    if (ss.steps && ss.test && ss.chatter >= 0)
        puts ("Ignoring --retry in test mode");
    if (!ss.steps || ss.test) {
        ss_send (ss.signal, &done, &failed);
        ss_tell_stopped (&done, 0);
        if (failed && ss.chatter >= 0)
            printf ("%d pids were not killed\n", failed);
        any = done.count > 0;
    } else {
        size_t left = 1;
        int try = 0;
        for (int i = 0; left; i++) {
            if (i == ss.step_count) {
                if (ss.repeat < 0) {
                    ss_send (0, &done, &failed);
                    if (ss.chatter >= 0)
                        printf ("Program %s, %zu process(es), refused to die.\n", ss_what (), done.count);
                    return 2;
                }
                i = ss.repeat;
            }
            const struct ss_step *step = &ss.steps[i];
            if (step->kind == SS_WAIT)
                left = ss_wait (step->value);
            else {
                ss_send (step->value < 0 ? ss.signal : step->value, &done, &failed);
                ss_tell_stopped (&done, try);
                try += done.count > 0;
                any |= done.count > 0;
                left = done.count;
                free (done.list);
            }
        }
    }
    if (ss.remove_pidfile && !ss.test && unlink (ss.pidfile) && errno != ENOENT)
        ss_warning ("cannot remove pidfile %s (%s)", ss.pidfile, strerror (errno));
    if (any)
        return 0;
    if (ss.chatter >= 0)
        printf ("No %s found running; none killed.\n", ss_what ());
    return !ss.nothing_is_fine;
}

/* ---- starting ---- */

static void
ss_write_pidfile (pid_t pid)
{
    mode_t before = umask (022);
    int fd = open (ss.pidfile, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0666);

    umask (before);
    if (fd < 0)
        ss_fail (errno, "unable to open pidfile '%s' for writing", ss.pidfile);
    if (dprintf (fd, "%d\n", (int) pid) < 0 || close (fd))
        ss_fail (errno, "unable to write pidfile '%s'", ss.pidfile);
}

/* Give the program the variable NAME; setenv(3) would be the shell's. */
static void
ss_export (const char *name, const char *value)
{
    extern char **environ;
    size_t length = strlen (name), count = 0, at;

    while (environ[count])
        count++;
    char **all = xmalloc ((count + 2) * sizeof *all);
    memcpy (all, environ, (count + 1) * sizeof *all);
    for (at = 0; at < count && (strncmp (all[at], name, length) || all[at][length] != '='); at++)
        ;
    if (at == count)
        all[count + 1] = NULL;
    all[at] = ss_text ("%s=%s", name, value);
    environ = all;
}

/* Become the program. */
static void __attribute__ ((noreturn))
ss_become (char **argv, const char *notify)
{
    int output = -1, null = -1;

    if (ss.background && !ss.no_close && (null = open ("/dev/null", O_RDWR)) < 0)
        ss_fail (errno, "unable to open '%s'", "/dev/null");
    if (ss.background && ss.umask >= 0)
        umask (ss.umask);
    if (ss.output && (output = open (ss.output, O_WRONLY | O_CREAT | O_APPEND, 0664)) < 0)
        ss_fail (errno, "unable to open '%s'", ss.output);
    if (ss.nice) {
        errno = 0;
        if (nice (ss.nice) < 0 && errno)
            ss_fail (errno, "unable to alter nice level by %i", ss.nice);
    }
    if (ss.policy >= 0) {
        struct sched_param param = { .sched_priority = ss.priority };
        if (sched_setscheduler (getpid (), ss.policy, &param) < 0)
            ss_fail (errno, "unable to set process scheduler");
    }
    if (ss.io_class) {
        int mask = ss.io_class << SS_IO_SHIFT | ss.io_level;
        if (syscall (SYS_ioprio_set, 1, getpid (), mask) < 0)
            ss_warning ("unable to alter IO priority to mask %d (%s)", mask, strerror (errno));
    }
    if (ss.umask >= 0)
        umask (ss.umask);
    if (ss.root) {
        if (chdir (ss.root))
            ss_fail (errno, "unable to chdir() to %s", ss.root);
        if (chroot (ss.root))
            ss_fail (errno, "unable to chroot() to %s", ss.root);
    }
    if (chdir (ss.folder))
        ss_fail (errno, "unable to chdir() to %s", ss.folder);
    if (ss.set_gid && ss.run_gid != getgid () && setgid (ss.run_gid))
        ss_fail (errno, "unable to set gid to %d", (int) ss.run_gid);
    if (ss.set_uid) {
        if (ss.run_uid != getuid ()) {
            if (initgroups (ss.run_user, ss.run_gid))
                ss_fail (errno, "unable to set initgroups() with gid %d", (int) ss.run_gid);
            if (setuid (ss.run_uid))
                ss_fail (errno, "unable to set uid to %s", ss.run_user);
        }
        if (ss.home)
            ss_export ("HOME", ss.home);
    }
    if (notify)
        ss_export ("NOTIFY_SOCKET", notify);
    if (output >= 0) {
        dup2 (output, STDOUT_FILENO);
        dup2 (output, STDERR_FILENO);
    }
    if (null >= 0) {
        dup2 (null, STDIN_FILENO);
        if (output < 0) {
            dup2 (null, STDOUT_FILENO);
            dup2 (null, STDERR_FILENO);
        }
        for (long fd = 3, end = sysconf (_SC_OPEN_MAX); fd < end; fd++) {
            /* where there is no close_range the limit may be huge */
            if (fd == 3 && !syscall (SYS_close_range, 3U, ~0U, 0U))
                break;
            close (fd);
        }
    }
    /* It lives on when the shell ends. */
    prctl (PR_SET_PDEATHSIG, 0);
    execv (argv[0], argv);
    ss_fail (errno, "unable to start %s", argv[0]);
}

/* A socket for the message that the program is ready. */
static int
ss_open_notify (char **folder, struct sockaddr_un *address)
{
    const char *base = geteuid () ? bos_exported ("TMPDIR") : "/run";

    if (!base)
        base = "/tmp";
    *folder = ss_text ("%s/.s-s-d-notify.XXXXXX", base);
    if (!mkdtemp (*folder))
        ss_fail (errno, "cannot create socket directory %s", *folder);
    *address = (struct sockaddr_un) { .sun_family = AF_UNIX };
    int fd = socket (AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), error = 0;
    size_t size = strlen (*folder) + sizeof "/notify";
    if (fd < 0)
        error = errno;
    else if (size > sizeof address->sun_path)
        error = ENAMETOOLONG;
    else {
        snprintf (address->sun_path, sizeof address->sun_path, "%s/notify", *folder);
        mode_t before = umask (0117);
        if (bind (fd, (struct sockaddr *) address, sizeof *address))
            error = errno;
        umask (before);
        if (!error && (ss.set_uid || ss.set_gid)) {
            uid_t uid = ss.set_uid ? ss.run_uid : (uid_t) -1;
            if (chown (*folder, uid, ss.run_gid) || chown (address->sun_path, uid, ss.run_gid))
                error = errno;
        }
    }
    if (error) {
        unlink (address->sun_path);
        rmdir (*folder);
        ss_fail (error, "cannot open notification socket");
    }
    return fd;
}

/* What is wrong when the program says so, or NULL; READY is set when it is
   ready, and END moves when it needs more time. */
static const char *
ss_read_notice (char *text, int *ready, struct timespec *end)
{
    for (char *line; !*ready && (line = strsep (&text, "\n"));) {
        long long n;
        char *rest;
        if (!strcmp (line, "READY=1"))
            *ready = 1;
        else if (!strncmp (line, "ERRNO=", 6)) {
            int error = ss_number (line + 6, 10);
            if (error < 0)
                return ss_text ("cannot parse errno notification %s", line);
            return error ? ss_text ("program failed to initialize (%s)", strerror (error))
                         : "program failed to initialize";
        } else if (!strncmp (line, "EXTEND_TIMEOUT_USEC=", 20)) {
            errno = 0;
            n = strtoll (line + 20, &rest, 10);
            if (rest == line + 20 || *rest || errno || n < 0)
                return ss_text ("cannot parse extended timeout notification %s", line);
            clock_gettime (CLOCK_MONOTONIC, end);
            end->tv_sec += n / 1000000;
            end->tv_nsec += n % 1000000 * 1000;
        }
    }
    return NULL;
}

/* Wait until the program says on FD that it is ready. */
static const char *
ss_await (int fd)
{
    struct timespec now, end;
    int ready = 0;
    char text[4097];

    ss_tell ("Waiting for notifications... (timeout %dsec %dnsec)\n", ss.await_seconds, 0);
    clock_gettime (CLOCK_MONOTONIC, &end);
    end.tv_sec += ss.await_seconds;
    while (!ready) {
        clock_gettime (CLOCK_MONOTONIC, &now);
        long long rest = (end.tv_sec - now.tv_sec) * 1000LL + (end.tv_nsec - now.tv_nsec) / 1000000;
        struct pollfd in = { .fd = fd, .events = POLLIN };
        int n = rest <= 0 ? 0 : poll (&in, 1, rest > INT_MAX ? INT_MAX : (int) rest);
        if (n < 0 && errno != EINTR)
            return ss_text ("cannot wait for a notification (%s)", strerror (errno));
        if (!n && rest <= INT_MAX)
            return "timed out waiting for a notification";
        ssize_t size = n > 0 ? recv (fd, text, sizeof text - 1, 0) : -1;
        if (size < 0)
            continue;
        text[size] = '\0';
        const char *wrong = ss_read_notice (text, &ready, &end);
        if (wrong)
            return wrong;
    }
    return NULL;
}

/* Start the program in the background, where it has no terminal, and end. */
static void __attribute__ ((noreturn))
ss_detach (char **argv)
{
    struct sockaddr_un address;
    char *folder = NULL;
    int notify = ss.await ? ss_open_notify (&folder, &address) : -1, status = 0;

    ss_tell ("Detaching to start %s...\n", ss.startas);
    pid_t child = fork ();
    if (!child) {
        setsid ();
        pid_t program = fork ();
        if (!program) {
            ss_tell ("Detaching complete...\n");
            if (notify >= 0)
                close (notify);
            ss_become (argv, notify >= 0 ? address.sun_path : NULL);
        }
        if (program < 0)
            ss_fail (errno, "unable to do second fork");
        if (ss.make_pidfile)
            ss_write_pidfile (program);
        _exit (0);
    }
    int error = child < 0 ? errno : 0;
    while (child > 0 && waitpid (child, &status, 0) < 0 && errno == EINTR)
        ;
    const char *wrong = NULL;
    if (!error && !status && notify >= 0)
        wrong = ss_await (notify);
    if (notify >= 0) {
        unlink (address.sun_path);
        rmdir (folder);
    }
    if (error)
        ss_fail (error, "unable to do first fork");
    if (WIFEXITED (status) && WEXITSTATUS (status))
        ss_fail (0, "child returned error exit status %d", WEXITSTATUS (status));
    if (WIFSIGNALED (status))
        ss_fail (0, "child was killed by signal %d", WTERMSIG (status));
    if (wrong)
        ss_fail (0, "%s", wrong);
    _exit (0);
}

static int
ss_start (void)
{
    struct ss_pids found;
    int count = 1;

    if (ss_find (&found) == SS_RUNNING) {
        if (ss.chatter >= 0)
            printf ("%s already running.\n", ss.program ? ss.program : "process");
        return !ss.nothing_is_fine;
    }
    for (WORD_LIST *w = ss_words; w; w = w->next)
        count++;
    char **argv = xmalloc ((count + 1) * sizeof *argv);
    count = 0;
    argv[count++] = savestring (ss.startas);
    for (WORD_LIST *w = ss_words; w; w = w->next)
        argv[count++] = w->word->word;
    argv[count] = NULL;

    if (ss.test) {
        if (ss.chatter < 0)
            return 0;
        printf ("Would start ");
        for (char **a = argv; *a; a++)
            printf ("%s ", *a);
        if (ss.run_user) {
            printf (" (as user %s[%d]", ss.run_user, (int) ss.run_uid);
            printf (", and group %s[%d])", ss.run_group ? ss.run_group : "", (int) ss.run_gid);
        }
        if (ss.root)
            printf (" in directory %s", ss.root);
        if (ss.nice)
            printf (", and add %i to the priority", ss.nice);
        if (ss.policy >= 0)
            printf (", with scheduling policy %s with priority %i",
                    ss.policy == SCHED_FIFO ? "fifo" : ss.policy == SCHED_RR ? "rr" : "other", ss.priority);
        if (ss.io_class)
            printf (", with IO scheduling class %s with priority %i",
                    ss.io_class == SS_IO_IDLE ? "idle" : ss.io_class == SS_IO_REAL_TIME ? "real-time" : "best-effort",
                    ss.io_level);
        puts (".");
        return 0;
    }
    ss_tell ("Starting %s...\n", ss.startas);
    if (ss.background)
        ss_detach (argv);
    if (ss.make_pidfile)
        ss_write_pidfile (getpid ());
    ss_become (argv, NULL);
}

static void
ss_main (int argc, char **argv)
{
    extern void bashos_stdout_begin (const char *) __attribute__ ((weak));
    struct ss_pids found;

    if (!ss_pipe_ignored)
        signal (SIGPIPE, SIG_DFL);
    bos_hold_stdout ();
    if (bashos_stdout_begin)
        bashos_stdout_begin (SS_NAME);
    memset (&ss, 0, sizeof ss);
    ss_waiting = 0;
    ss_steps_taken = NULL;
    ss.signal = SIGTERM;
    ss.umask = ss.policy = ss.repeat = -1;
    ss.await_seconds = 60;
    ss.folder = "/";
    ss_parse_options ();
    ss_look_up ();
    switch (ss.action) {
    case SS_STOP:
        ss_end (ss_stop ());
    case SS_START:
        ss_end (ss_start ());
    default:
        switch (ss_find (&found)) {
        case SS_RUNNING: ss_end (0);
        case SS_DEAD: ss_end (1);
        case SS_ABSENT: ss_end (3);
        default: ss_end (4);
        }
    }
}

int
start_stop_daemon_builtin (WORD_LIST *list)
{
    struct sigaction now;

    ss_words = list;
    ss_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, ss_main);
}

char *start_stop_daemon_doc[] = {
    "Start a program unless it runs already, see whether it runs, or end it.",
    "",
    "What to do, one of them:",
    "  -S, --start [--] ARG...  start the program with these arguments, unless a",
    "                           process is found",
    "  -K, --stop               send a signal to the processes that are found",
    "  -T, --status             tell with the exit status what is found",
    "  -H, --help               show this help",
    "  -V, --version            show the version",
    "",
    "Which processes; all that is given has to fit:",
    "      --pid PID            this one",
    "      --ppid PID           those with this parent",
    "  -p, --pidfile FILE       the one whose number is in FILE",
    "  -x, --exec FILE          those that run this program; also what is started",
    "  -n, --name NAME          those with this name, of up to 15 characters",
    "  -u, --user USER          those of this user",
    "",
    "Options for --start:",
    "  -a, --startas FILE       start this program, not the one of --exec",
    "  -b, --background         start it in the background, without a terminal",
    "  -C, --no-close           leave its files open in the background",
    "  -O, --output FILE        in the background, add its output to FILE",
    "      --notify-await       in the background, wait until it says it is ready",
    "      --notify-timeout N   wait up to N seconds for that; 60 is usual",
    "  -m, --make-pidfile       write its number to the file of --pidfile",
    "  -c, --chuid USER[:GROUP] run it as this user",
    "  -g, --group GROUP        run it with this group",
    "  -r, --chroot FOLDER      make FOLDER its root",
    "  -d, --chdir FOLDER       start it in FOLDER; / is usual",
    "  -k, --umask MASK         set its umask",
    "  -N, --nicelevel N        add N to its nice value",
    "  -P, --procsched other|fifo|rr[:N]",
    "                           set its scheduling policy and priority",
    "  -I, --iosched real-time|best-effort|idle[:N]",
    "                           set its class and priority for the disks",
    "",
    "Options for --stop:",
    "  -s, --signal SIGNAL      send this signal; TERM is usual",
    "  -R, --retry SECONDS      wait so long, then send KILL and wait again",
    "  -R, --retry STEP/STEP... do these steps until the processes are gone: SIGNAL",
    "                           or -NUMBER sends one, SECONDS waits, and \"forever\"",
    "                           repeats the steps after it",
    "      --remove-pidfile     remove the file of --pidfile afterwards",
    "",
    "Other options:",
    "  -t, --test               only say what would be done",
    "  -o, --oknodo             exit with 0, not 1, when nothing had to be done",
    "  -q, --quiet              show errors only",
    "  -v, --verbose            show more of what is done",
    "",
    "Exit Status:",
    "0 when it is done; 1 when nothing had to be done; 2 when processes did not",
    "end; 2 or 3 for errors. With --status: 0 when it runs, 1 when it does not but",
    "the file of --pidfile is there, 3 when it does not, 4 when that is not known.",
    (char *) NULL
};

struct builtin start_stop_daemon_struct = {
    "start-stop-daemon", start_stop_daemon_builtin, BUILTIN_ENABLED, start_stop_daemon_doc,
    "start-stop-daemon [OPTION]... COMMAND", 0
};
