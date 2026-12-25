/* SPDX-License-Identifier: MIT */
/* lckdo: run a program with a lock held. Written for bash-os from lckdo(1) and
   the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include <sys/time.h>

/* As in <sysexits.h>. */
enum { LD_USAGE = 64, LD_SOFTWARE = 70, LD_OS = 71, LD_CREATE = 73, LD_LOCKED = 75 };

static void
ld_alarm (int sig __attribute__ ((unused)))
{
}

static void
ld_usage (void)
{
    puts ("Usage: lckdo [options] lockfile program [arguments]\n"
          "Run a program while the file is locked.\n"
          "  -w       wait for the lock instead of giving up\n"
          "  -W SEC   the same, for at most SEC seconds\n"
          "  -e       become the program; do not wait for it\n"
          "  -E NUM   the same, with the lock on the file descriptor NUM\n"
          "  -n       do not make the file\n"
          "  -q       say nothing when the lock is held\n"
          "  -s       a shared lock, for reading\n"
          "  -x       a lock for one only, for writing (as usual)\n"
          "  -t       only tell whether there is a lock, and whose (with -q the number)");
}

static void
ld_become (char **argv)
{
    mu_exec (argv);
    mu_die (LD_OS, "lckdo: unable to execute %s: %s", argv[0], strerror (errno));
}

static void
ld_main (int argc, char **argv __attribute__ ((unused)))
{
    int wait = 0, become = 0, number = -1, make = O_CREAT, quiet = 0, shared = 0, test = 0;
    if (argc < 2) {
        ld_usage ();
        return;
    }
    bos_getopt g;
    bos_getopt_init (&g, "lckdo", "wW:eE:nqsxt", NULL, mu_list);
    g.posix = g.short_only = g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'w': wait = -1; break;
        case 'W':
            wait = atoi (g.optarg);
            if (wait < 1) mu_die (LD_USAGE, "lckdo: invalid wait time `%s'", g.optarg);
            break;
        case 'E': number = atoi (g.optarg);  /* FALLTHROUGH */
        case 'e': become = 1; break;
        case 'n': make = 0; break;
        case 'q': quiet = 1; break;
        case 's': shared = 1; break;
        case 'x': shared = 0; break;
        case 't': test = 1; break;
        default: exit (LD_USAGE);
        }
    if (g.noperands < 2 - test) mu_die (LD_USAGE, "lckdo: too few arguments given");
    const char *name = g.operands[0];
    char **program = g.operands + 1;
    int fd = open (name, (shared || test ? O_RDONLY : O_RDWR) | (test ? 0 : make) | O_CLOEXEC, 0666);
    struct flock lock = { .l_type = shared ? F_RDLCK : F_WRLCK, .l_whence = SEEK_SET };
    if (test) {
        if (fd < 0 && errno != ENOENT && errno != ENOTDIR) mu_die (LD_CREATE, "lckdo: unable to open `%s': %s", name, strerror (errno));
        lock.l_type = F_WRLCK;
        if (fd < 0 || (fcntl (fd, F_GETLK, &lock) == 0 && lock.l_type == F_UNLCK)) {
            if (!quiet) printf ("lockfile `%s' is not locked\n", name);
            return;
        }
        if (quiet) printf ("%ld\n", (long) lock.l_pid);
        else printf ("lockfile `%s' is locked by process %ld\n", name, (long) lock.l_pid);
        exit (bos_finish_output (LD_LOCKED));
    }
    if (fd < 0) mu_die (LD_CREATE, "lckdo: unable to open `%s': %s", name, strerror (errno));

    if (wait > 0) {
        /* Again and again, in case it comes before we wait. */
        struct sigaction act = { .sa_handler = ld_alarm };
        struct itimerval time = { .it_value = { wait, 0 }, .it_interval = { 0, 100000 } }, none = { 0 };
        sigaction (SIGALRM, &act, NULL);
        setitimer (ITIMER_REAL, &time, NULL);
        int rc = fcntl (fd, F_SETLKW, &lock), error = errno;
        setitimer (ITIMER_REAL, &none, NULL);
        signal (SIGALRM, SIG_DFL);
        if (rc < 0 && error == EINTR) {
            if (quiet) exit (LD_LOCKED);
            mu_die (LD_LOCKED, "lckdo: lock file `%s' is already locked (timeout waiting)", name);
        }
        if (rc < 0) mu_die (LD_OS, "lckdo: unable to lock `%s': %s", name, strerror (error));
    } else {
        int rc;
        while ((rc = fcntl (fd, wait ? F_SETLKW : F_SETLK, &lock)) < 0 && errno == EINTR)
            ;
        if (rc < 0 && (errno == EAGAIN || errno == EACCES)) {
            if (quiet) exit (LD_LOCKED);
            mu_die (LD_LOCKED, "lckdo: lockfile `%s' is already locked", name);
        }
        if (rc < 0) mu_die (LD_OS, "lckdo: unable to lock `%s': %s", name, strerror (errno));
    }
    if (become) {
        if (number >= 0 && number != fd) {
            /* The lock goes when any descriptor of the file is closed: keep both. */
            if (dup2 (fd, number) < 0) mu_die (LD_OS, "lckdo: file descriptor %d: %s", number, strerror (errno));
        } else fcntl (fd, F_SETFD, 0);
        ld_become (program);
    }
    pid_t pid = mu_fork ();
    if (!pid) ld_become (program);
    int status = mu_wait (pid);
    if (WIFSIGNALED (status)) mu_die (LD_SOFTWARE, "lckdo: %s: %s", program[0], strsignal (WTERMSIG (status)));
    exit (WEXITSTATUS (status));
}

int
lckdo_builtin (WORD_LIST *list)
{
    return mu_start (list, ld_main);
}

char *lckdo_doc[] = {
    "Run a program while a file is locked.",
    "",
    "The file is made if it is not there. When another process has the lock, the",
    "program does not run and the status is 75. The lock is one of fcntl(2); flock",
    "uses another kind.",
    "",
    "  -w       wait for the lock",
    "  -W SEC   wait for at most SEC seconds",
    "  -e       become the program instead of waiting for it to end",
    "  -E NUM   the same, with the lock on the file descriptor NUM",
    "  -n       do not make the file",
    "  -q       say nothing when the lock is held",
    "  -s, -x   a shared lock; one for a single process (as usual)",
    "  -t       only tell whether the file is locked, and by which process",
    "",
    "Exit status: that of the program; 64 wrong use, 70 a signal ended the",
    "program, 71 it cannot be started, 73 the file cannot be opened, 75 locked.",
    (char *) NULL
};

struct builtin lckdo_struct = {
    "lckdo", lckdo_builtin, BUILTIN_ENABLED, lckdo_doc, "lckdo [OPTION]... LOCKFILE PROGRAM [ARGUMENT]...", 0
};
