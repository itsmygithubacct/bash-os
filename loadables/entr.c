/* SPDX-License-Identifier: MIT */
/* entr: run a command again when files change. Written for bash-os from the
   manual page and the observed behaviour of entr 5.7. */
#include <config.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <termios.h>
#include <time.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#define EN_EVENTS (IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVE | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)
#define EN_NEW_NAME (IN_MOVE | IN_CREATE | IN_DELETE)

struct en_file {
    char *name;
    int wd, folder;
    mode_t mode;
    size_t entries;                     /* of a folder, at the start */
    uint32_t seen;                      /* what happened to it */
    unsigned long order;                /* and when it happened first */
};

static struct en_file *en_files;
static size_t en_nfiles;
static int en_all, en_clear, en_folders, en_alone, en_later, en_restart, en_shell, en_status, en_once;
static int en_queue, en_tty = -1, en_raw;
static struct termios en_modes;
static char **en_command, *en_file_name, **en_slot;
static pid_t en_child, en_reporter;
static int en_report = -1, en_code;
static volatile sig_atomic_t en_signal;
static sigset_t en_open;                /* the signals while it waits */

static void
en_note (int number)
{
    if (number != SIGCHLD)
        en_signal = number;
}

static void
en_cooked (void)
{
    if (en_raw)
        tcsetattr (en_tty, TCSADRAIN, &en_modes);
    en_raw = 0;
}

static void __attribute__ ((noreturn))
en_end (int status)
{
    en_cooked ();
    fflush (stdout);
    if (en_report >= 0) {
        close (en_report);
        while (waitpid (en_reporter, NULL, 0) < 0 && errno == EINTR)
            ;
    }
    _exit (status);
}

static void __attribute__ ((noreturn, format (printf, 1, 2)))
en_fail (const char *format, ...)
{
    va_list args;

    en_cooked ();
    fputs ("entr: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    en_end (1);
}

static void __attribute__ ((noreturn))
en_usage (void)
{
    fputs ("release: 5.7\nusage: entr [-acdnprsxz] utility [argument [/_] ...] < filenames\n", stderr);
    en_end (1);
}

/* ---- the command ---- */

/* End the command that still runs, with all that it has started. */
static void
en_stop_child (void)
{
    if (!en_child)
        return;
    kill (-en_child, SIGTERM);
    while (waitpid (en_child, NULL, 0) < 0 && errno == EINTR)
        ;
    en_child = 0;
}

/* A signal has come. */
static void
en_obey (void)
{
    int number = en_signal;

    if (!number)
        return;
    en_stop_child ();
    if (number != SIGTERM)
        en_end (0);
    en_cooked ();
    fflush (stdout);
    signal (SIGTERM, SIG_DFL);
    sigprocmask (SIG_SETMASK, &en_open, NULL);
    raise (SIGTERM);
    _exit (128 + SIGTERM);
}

static const char *
en_shell_name (void)
{
    const char *shell = getenv ("SHELL");

    return shell && *shell ? shell : "/bin/sh";
}

/* The command has ended with STATUS. */
static void
en_ended (int status)
{
    en_child = 0;
    en_code = WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
    if (en_report >= 0) {
        const char *name = en_shell ? en_shell_name () : en_command[0], *slash = strrchr (name, '/');
        dprintf (en_report, "%s|%d|%s\n", WIFSIGNALED (status) ? "signal" : "exit",
                 WIFSIGNALED (status) ? WTERMSIG (status) : WEXITSTATUS (status), slash ? slash + 1 : name);
    }
}

/* Has the command ended? */
static int
en_reap (void)
{
    int status;

    if (en_reporter && waitpid (en_reporter, &status, WNOHANG) == en_reporter) {
        close (en_report);
        en_report = -1;
        en_cooked ();
        fputs ("entr: status process terminated\n", stderr);
        en_end (0);
    }
    if (!en_child || waitpid (en_child, &status, WNOHANG) != en_child)
        return 0;
    en_ended (status);
    return 1;
}

/* Start PROGRAM with ARGV in a new process, which reads INPUT. */
static pid_t
en_start (const char *program, char **argv, int input, int group)
{
    extern char **environ;

    fflush (NULL);
    pid_t pid = fork ();
    if (pid < 0)
        en_fail ("can't fork: %s", strerror (errno));
    if (pid) {
        if (group)
            setpgid (pid, pid);
        return pid;
    }
    if (group)
        setpgid (0, 0);
    if (input >= 0)
        dup2 (input, 0);
    static const int all[] = { SIGINT, SIGTERM, SIGHUP, SIGCHLD };
    for (int i = 0; i < 4; i++)
        signal (all[i], SIG_DFL);
    bos_pipe_as_given ();
    sigprocmask (SIG_SETMASK, &en_open, NULL);
    bos_run_program (program, argv, NULL);
    bos_exec_program (program, argv, environ, 1);
    fprintf (stderr, "entr: exec %s: %s\n", program, strerror (errno));
    _exit (1);
}

static void
en_run (void)
{
    static int nothing = -1;

    if (en_restart) {
        en_stop_child ();
        if (nothing < 0)
            nothing = open ("/dev/null", O_RDONLY | O_CLOEXEC);
    }
    en_cooked ();
    if (en_clear) {
        fputs (en_clear > 1 ? "\033[2J\033[3J\033[H" : "\033[2J\033[H", stdout);
        fflush (stdout);
    }
    if (en_slot)
        *en_slot = en_file_name;
    int input = en_restart ? nothing : en_tty;
    if (en_shell) {
        char *argv[] = { (char *) en_shell_name (), "-c", en_command[0], en_file_name, NULL };
        const char *slash = strrchr (argv[0], '/');
        const char *program = argv[0];
        argv[0] = (char *) (slash ? slash + 1 : program);
        en_child = en_start (program, argv, input, en_restart);
    } else
        en_child = en_start (en_command[0], en_command, input, en_restart);
    if (en_restart || en_once)
        return;
    while (!en_reap ()) {
        en_obey ();
        sigsuspend (&en_open);
    }
}

/* ---- the files ---- */

static size_t
en_count (const char *name)
{
    DIR *dir = opendir (name);
    size_t n = 0;

    if (!dir)
        en_fail ("unable to open directory: '%s'", name);
    for (struct dirent *e; (e = readdir (dir));)
        n += en_folders > 1 || *e->d_name != '.';
    closedir (dir);
    return n;
}

static void
en_pause (void)
{
    struct timespec tenth = { .tv_nsec = 100000000 };

    ppoll (NULL, 0, &tenth, &en_open);
    en_obey ();
}

/* Watch F, which may have to come back first. */
static void
en_watch (struct en_file *f)
{
    int fd;

    for (int i = 0; (fd = open (f->name, O_RDONLY | O_NONBLOCK | O_CLOEXEC)) < 0; i++) {
        if (i == 10)
            en_fail ("cannot open '%s': %s", f->name, strerror (errno));
        en_pause ();
    }
    close (fd);
    f->wd = inotify_add_watch (en_queue, f->name, EN_EVENTS);
    if (f->wd < 0)
        en_fail ("cannot watch '%s': %s", f->name, strerror (errno));
}

static void
en_add (const char *name, const struct stat *st)
{
    for (size_t i = 0; i < en_nfiles; i++)
        if (S_ISDIR (st->st_mode) && !strcmp (en_files[i].name, name))
            return;
    if (en_nfiles % 64 == 0)
        en_files = xrealloc (en_files, (en_nfiles + 64) * sizeof *en_files);
    struct en_file *f = en_files + en_nfiles++;
    memset (f, 0, sizeof *f);
    f->name = savestring (name);
    f->mode = st->st_mode;
    f->folder = S_ISDIR (st->st_mode);
    if (f->folder)
        f->entries = en_count (name);
}

static void
en_read_names (void)
{
    char *line = NULL;
    size_t size = 0;
    struct stat st;

    for (ssize_t n; (n = getline (&line, &size, stdin)) > 0;) {
        if (line[n - 1] == '\n')
            line[--n] = '\0';
        if (!n)
            continue;
        if (stat (line, &st)) {
            fprintf (stderr, "entr: unable to stat '%s'\n", line);
            continue;
        }
        if (S_ISREG (st.st_mode) || (S_ISDIR (st.st_mode) && en_folders))
            en_add (line, &st);
        if (S_ISREG (st.st_mode) && en_folders) {
            char *slash = strrchr (line, '/');
            if (slash)
                slash[slash == line] = '\0';
            const char *folder = slash ? line : ".";
            if (!stat (folder, &st))
                en_add (folder, &st);
        }
    }
    free (line);
    if (!en_nfiles)
        en_fail ("No regular files to watch");
}

static char *
en_full_name (const char *name)
{
    char *full = realpath (name, NULL);

    return full ? full : savestring (name);
}

/* ---- events ---- */

/* Note the events that are there after WAIT milliseconds (-1: when one comes).
   1: there were some, 2: a key was pressed, which is in *KEY. */
static int
en_listen (int wait, char *key)
{
    static unsigned long order;
    char block[16384] __attribute__ ((aligned (8)));
    int keys = key && en_tty >= 0 && !(en_once && en_child);

    if (keys && !en_raw && !tcgetattr (en_tty, &en_modes)) {
        struct termios raw = en_modes;
        raw.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        en_raw = !tcsetattr (en_tty, TCSADRAIN, &raw);
    }
    struct pollfd p[2] = { { .fd = en_queue, .events = POLLIN }, { .fd = en_tty, .events = POLLIN } };
    struct timespec t = { .tv_sec = 0, .tv_nsec = wait * 1000000L };
    int n = ppoll (p, keys ? 2 : 1, wait < 0 ? NULL : &t, &en_open);
    en_obey ();
    if (n <= 0)
        return 0;
    if (keys && p[1].revents) {
        if (read (en_tty, key, 1) == 1)
            return 2;
        en_cooked ();
        close (en_tty);                 /* the terminal is gone */
        en_tty = -1;
    }
    ssize_t size = p[0].revents ? read (en_queue, block, sizeof block) : 0;
    for (ssize_t at = 0; at < size;) {
        const struct inotify_event *e = (const struct inotify_event *) (block + at);
        at += sizeof *e + e->len;
        for (size_t i = 0; i < en_nfiles; i++)
            if (en_files[i].wd == e->wd) {
                if (!en_files[i].seen)
                    en_files[i].order = ++order;
                en_files[i].seen |= e->mask;
            }
    }
    return size > 0;
}

/* Look at what happened. Is it a reason to run the command? *ALTERED: a folder
   has other files than before. */
static int
en_judge (int *altered)
{
    struct en_file *first = NULL;
    struct stat st;
    int run = 0;

    *altered = 0;
    for (size_t i = 0; i < en_nfiles; i++) {
        struct en_file *f = en_files + i;
        if (!f->folder || !(f->seen & (EN_NEW_NAME | IN_DELETE_SELF | IN_MOVE_SELF)))
            continue;
        /* An editor may put a file there for a moment. */
        size_t n = en_count (f->name);
        for (int k = 0; k < 5 && n != f->entries; k++) {
            en_pause ();
            n = en_count (f->name);
        }
        if (n != f->entries)
            run = *altered = 1;
    }
    for (size_t i = 0; i < en_nfiles; i++) {
        struct en_file *f = en_files + i;
        uint32_t seen = f->seen;
        int changed = 0;
        f->seen = 0;
        if (f->folder || !seen)
            continue;
        if (seen & (IN_DELETE_SELF | IN_MOVE_SELF)) {
            inotify_rm_watch (en_queue, f->wd);
            en_watch (f);
            changed = 1;
        }
        if (seen & IN_CLOSE_WRITE)
            changed = 1;
        if (!stat (f->name, &st)) {
            /* A file that was replaced says so only by its links. */
            changed |= st.st_mode != f->mode;
            f->mode = st.st_mode;
        } else if (!changed) {
            inotify_rm_watch (en_queue, f->wd);
            en_watch (f);
            changed = 1;
        }
        if (changed) {
            run = 1;
            if (!first || f->order < first->order)
                first = f;
        }
    }
    if (first) {
        free (en_file_name);
        en_file_name = en_full_name (first->name);
    }
    return run;
}

/* ---- the status script ---- */

static void
en_start_reporter (int free_hand)
{
    static const char text[] =
        "# Lines on stdin: \"exit|STATUS|NAME\" or \"signal|NUMBER|NAME\"\n"
        "$1 == \"exit\" { print $3, \"returned exit code\", $2; fflush() }\n"
        "$1 == \"signal\" { print $3, \"terminated by signal\", $2; fflush() }\n";
    char *script = getenv ("ENTR_STATUS_SCRIPT");
    int ends[2];

    if (script && *script)
        script = savestring (script);
    else {
        const char *home = getenv ("HOME");
        struct passwd *user = home && *home ? NULL : getpwuid (getuid ());
        if (!home || !*home)
            home = user ? user->pw_dir : "";
        script = xmalloc (strlen (home) + sizeof "/.entr/status.awk");
        strcat (strcpy (script, home), "/.entr/status.awk");
    }
    if (access (script, F_OK)) {
        char *slash = strrchr (script, '/');
        if (slash && slash > script) {
            *slash = '\0';
            if (mkdir (script, 0755) && errno != EEXIST)
                en_fail ("mkdir '%s': %s", script, strerror (errno));
            *slash = '/';
        }
        int fd = open (script, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd < 0 || write (fd, text, sizeof text - 1) != sizeof text - 1)
            en_fail ("cannot write '%s': %s", script, strerror (errno));
        close (fd);
        printf ("entr: created '%s'\n", script);
        fflush (stdout);
    }
    if (pipe2 (ends, O_CLOEXEC))
        en_fail ("pipe: %s", strerror (errno));
    char *argv[] = { "awk", "-F", "|", "-f", script, free_hand ? NULL : "-S", NULL };
    en_reporter = en_start ("awk", argv, ends[0], 0);
    close (ends[0]);
    en_report = ends[1];
}

/* ---- the program ---- */

static void
en_main (int argc, char **argv)
{
    extern char **environ;
    int i = 1;

    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        if (!strcmp (argv[i], "--")) {
            i++;
            break;
        }
        for (const char *p = argv[i] + 1; *p; p++)
            switch (*p) {
            case 'a': en_all = 1; break;
            case 'c': en_clear++; break;
            case 'd': en_folders++; break;
            case 'n': en_alone = 1; break;
            case 'p': en_later = 1; break;
            case 'r': en_restart = 1; break;
            case 's': en_shell = 1; break;
            case 'x': en_status++; break;
            case 'z': en_once = 1; break;
            default:
                fprintf (stderr, "entr: invalid option -- '%c'\n", *p);
                en_usage ();
            }
    }
    en_command = argv + i;
    if (!*en_command)
        en_usage ();
    if (en_shell && en_command[1])
        en_fail ("-s requires commands to be formatted as a single argument");
    if (en_restart && en_status)
        en_fail ("-r and -x may not be combined");
    for (char **a = en_command + 1; !en_shell && *a && !en_slot; a++)
        if (!strcmp (*a, "/_"))
            en_slot = a;

    struct sigaction act = { .sa_handler = en_note };
    static const int all[] = { SIGINT, SIGTERM, SIGHUP, SIGCHLD };
    sigset_t blocked;
    sigemptyset (&blocked);
    for (i = 0; i < 4; i++) {
        sigaddset (&blocked, all[i]);
        sigaction (all[i], &act, NULL);
    }
    sigprocmask (SIG_BLOCK, &blocked, &en_open);
    for (i = 0; i < 4; i++)
        sigdelset (&en_open, all[i]);

    en_queue = inotify_init1 (IN_CLOEXEC);
    if (en_queue < 0)
        en_fail ("cannot initialize inotify: %s", strerror (errno));
    en_read_names ();
    for (size_t k = 0; k < en_nfiles; k++)
        en_watch (en_files + k);
    if (!en_alone) {
        en_tty = open ("/dev/tty", O_RDONLY | O_CLOEXEC);
        if (en_tty < 0 || tcgetattr (en_tty, &en_modes))
            en_fail ("unable to get terminal attributes, use '-n' to run non-interactively");
    }
    setenv ("PAGER", "/bin/cat", 0);
    array_needs_making = 1;             /* setenv is the one of the shell */
    maybe_make_export_env ();
    environ = export_env;
    if (en_status)
        en_start_reporter (en_status > 1);
    en_file_name = en_full_name (en_files[0].name);
    int fresh = !en_later, altered;
    if (fresh)
        en_run ();
    for (char key;;) {
        /* What the command itself has changed is no reason to run it again. */
        if (fresh && !en_all && en_listen (1, NULL))
            en_judge (&altered);
        fresh = 0;
        int ended = en_reap (), got = ended && en_once ? 0 : en_listen (-1, &key);
        if ((ended || en_reap ()) && en_once)
            en_end (en_code);
        if (got == 2 && key == 'q') {
            en_stop_child ();
            en_end (0);
        }
        if (got == 2 && key == ' ') {
            en_run ();
            fresh = 1;
        }
        if (got != 1)
            continue;
        while (en_listen (50, NULL) == 1)       /* what belongs together */
            ;
        if (!en_judge (&altered))
            continue;
        if (!altered || !en_restart)
            en_run ();
        fresh = 1;
        if (altered) {
            en_stop_child ();
            en_cooked ();
            fputs ("entr: directory altered\n", stderr);
            en_end (2);
        }
    }
}

int
entr_builtin (WORD_LIST *list)
{
    if (list && !strcmp (list->word->word, "--help")) {
        builtin_help ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, en_main);
}

char *entr_doc[] = {
    "Run COMMAND, and again each time one of the files changes whose names are on",
    "stdin. The first argument \"/_\" stands for the full name of the file that",
    "changed.",
    "",
    "Options:",
    "  -a    also note what happens to the files while COMMAND runs",
    "  -c    clear the screen before COMMAND; -cc: with the lines above it",
    "  -d    also watch the folders of the files, and end when one has other files;",
    "        -dd: also hidden ones",
    "  -n    do not use the terminal; without it, space runs COMMAND and q ends",
    "  -p    wait for a change before COMMAND runs for the first time",
    "  -r    COMMAND goes on in the background: end it and start it again",
    "  -s    COMMAND is one argument for the shell $SHELL, with the file as $0",
    "  -x    tell how COMMAND ended, by the awk script $ENTR_STATUS_SCRIPT or",
    "        ~/.entr/status.awk; -xx: it may run commands",
    "  -z    end after COMMAND, with its status",
    "",
    "Exit Status:",
    "0 after ^C or q, 1 for errors, 2 if a folder has other files than before.",
    (char *) NULL
};

struct builtin entr_struct = {
    "entr", entr_builtin, BUILTIN_ENABLED, entr_doc,
    "entr [-acdnprsxz] COMMAND [ARGUMENT]... < NAMES", 0
};
