/* SPDX-License-Identifier: MIT */
/* What nstat and rtacct share: a history file, and a process that stays, takes
   samples and answers over an abstract socket with the name of the command
   and the number of the user. */
#ifndef BASHOS_SAMPLER_H
#define BASHOS_SAMPLER_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static const char *sa_called;           /* the command */

static void sa_end (int) __attribute__ ((noreturn));
static void
sa_end (int status)
{
    if (fflush (stdout) && !status)
        status = 1;
    _exit (status);
}

static void sa_fail (const char *) __attribute__ ((noreturn));
static void
sa_fail (const char *what)
{
    fprintf (stderr, "%s: %s: %s\n", sa_called, what, strerror (errno));
    sa_end (255);
}

static const char *
sa_setting (const char *name)
{
    SHELL_VAR *v = find_variable (name);
    return v && exported_p (v) && !array_p (v) && !assoc_p (v) ? value_cell (v) : NULL;
}

/* ---- the process that takes samples ---- */

static socklen_t
sa_address (struct sockaddr_un *a)
{
    memset (a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = sprintf (a->sun_path + 1, "%s%d", sa_called, (int) getuid ());
    return (socklen_t) (offsetof (struct sockaddr_un, sun_path) + 1 + (size_t) n);
}

static int
sa_listen (void)
{
    struct sockaddr_un a;
    socklen_t size = sa_address (&a);
    int s = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        sa_fail ("socket");
    if (bind (s, (struct sockaddr *) &a, size) < 0)
        sa_fail ("bind");
    if (listen (s, 5) < 0)
        sa_fail ("listen");
    return s;
}

/* Go on in a new process that holds only the socket S; the caller ends. */
static void
sa_detach (int s)
{
    pid_t pid = fork ();
    if (pid < 0)
        sa_fail ("daemon");
    if (pid)
        sa_end (0);
    setsid ();
    prctl (PR_SET_NAME, sa_called);
    int null = open ("/dev/null", O_RDWR | O_CLOEXEC);
    if (chdir ("/") < 0 || null < 0)
        _exit (1);
    for (int fd = 0; fd < 3; fd++)
        dup2 (null, fd);
    long most = sysconf (_SC_OPEN_MAX);
    for (int fd = 3; fd < (most > 0 && most < 4096 ? most : 4096); fd++)
        if (fd != s)
            close (fd);
    for (int sig = 1; sig < 32; sig++)
        signal (sig, sig == SIGPIPE ? SIG_IGN : SIG_DFL);
}

/* The first line that this process gives with its numbers. */
static void
sa_describe (char *source, size_t size, int interval, int constant)
{
    snprintf (source, size, "%d.%lu sampling_interval=%d time_const=%d", (int) getpid (),
              (unsigned long) random (), interval, constant);
}

static long long
sa_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

/* Take a sample of TABLE every INTERVAL seconds and SEND it to each client. A
   rate loses nine tenths of its old value in CONSTANT seconds: SAMPLE gets the
   milliseconds and the weight of the new rate. */
static void sa_serve (int, void *, int, int, void (*) (void *, long long, double), void (*) (void *, FILE *))
    __attribute__ ((noreturn));
static void
sa_serve (int s, void *table, int interval, int constant, void (*sample) (void *, long long, double),
          void (*send_table) (void *, FILE *))
{
    long long last = sa_now ();
    for (;;) {
        long long passed = sa_now () - last, whole = interval * 1000LL;
        if (passed >= whole) {
            sample (table, passed, 1 - exp (-M_LN10 * (double) passed / 1000 / constant));
            last += passed;
            passed = 0;
        }
        struct pollfd p = { .fd = s, .events = POLLIN };
        long long left = whole - passed;
        if (poll (&p, 1, left > INT_MAX ? INT_MAX : (int) left) <= 0)
            continue;
        int client = accept (s, NULL, NULL);
        if (client < 0)
            continue;
        /* One that does not read must not stop the samples. */
        struct timeval patience = { .tv_sec = 1 };
        setsockopt (client, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);
        FILE *f = fdopen (client, "w");
        if (!f) {
            close (client);
            continue;
        }
        send_table (table, f);
        fclose (f);
    }
}

/* The answer of the process that takes samples; NULL when there is none of
   this user or of root. */
static FILE *
sa_ask (void)
{
    struct sockaddr_un a;
    socklen_t size = sa_address (&a);
    struct ucred who;
    socklen_t who_size = sizeof who;
    int s = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return NULL;
    if (connect (s, (struct sockaddr *) &a, size) < 0
        || getsockopt (s, SOL_SOCKET, SO_PEERCRED, &who, &who_size) < 0
        || (who.uid != getuid () && who.uid != 0)) {
        close (s);
        return NULL;
    }
    FILE *f = fdopen (s, "r");
    if (!f)
        close (s);
    return f;
}

/* ---- the history ---- */

/* Was the file last written before this machine started? */
static int
sa_aged (const struct stat *st)
{
    double up = -1;
    FILE *f = fopen ("/proc/uptime", "re");
    if (f) {
        if (fscanf (f, "%lf", &up) != 1)
            up = -1;
        fclose (f);
    }
    return up >= 0 && (double) time (NULL) >= (double) st->st_mtime + up;
}

/* The history file, locked: the one that VARIABLE names, or one in /tmp. It is
   emptied with *RESET, which an old file sets too. */
static FILE *
sa_history (const char *variable, int *reset, int absolute)
{
    char standard[64];
    const char *path = sa_setting (variable);
    if (!path) {
        snprintf (standard, sizeof standard, "/tmp/.%s.u%d", sa_called, (int) getuid ());
        path = standard;
    }
    int fd = open (path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        sa_fail ("open history file");
    FILE *history = fdopen (fd, "r+");
    if (!history)
        sa_fail ("fdopen history file");
    if (flock (fd, LOCK_EX) < 0)
        sa_fail ("flock history file");
    struct stat st;
    if (fstat (fd, &st) < 0)
        sa_fail ("fstat history file");
    if (st.st_nlink != 1 || st.st_uid != getuid ()) {
        fprintf (stderr, "%s: something is so wrong with history file, that I prefer not to proceed.\n", sa_called);
        sa_end (255);
    }
    if (!*reset && !absolute && sa_aged (&st)) {
        fprintf (stderr, "%s: history is aged out, resetting\n", sa_called);
        *reset = 1;
    }
    if (*reset && ftruncate (fd, 0) < 0)
        sa_fail ("ftruncate");
    return history;
}

#endif
