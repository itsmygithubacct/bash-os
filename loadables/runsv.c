/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <poll.h>
#include <limits.h>
#include "runit.h"

struct service {
    int dir, state, control;
    int log, phase, paused, termed, want, once, exiting;
    int result;
    pid_t pid;
    unsigned char status[20];
    int64_t started, retry;
};
static const char *service_path;
static volatile sig_atomic_t stopping;
static int channel[2] = {-1, -1};

static int64_t
service_clock (void)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void
supervisor_signal (int sig)
{
    if (sig == SIGTERM) stopping = 1;
}

static void
supervisor_error (const char *action, int fatal)
{
    fprintf (stderr, "runsv %s: %s: unable to %s: %s\n", service_path,
             fatal ? "fatal" : "warning", action, svr_why (errno));
    if (fatal) _exit (111);
}

static void
publish (struct service *s, const char *name, const void *data, size_t len)
{
    char tmp[32];
    snprintf (tmp, sizeof tmp, "%s.new", name);
    int fd = openat (s->state, tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK, 0644);
    if (fd < 0 || write (fd, data, len) != (ssize_t)len ||
        renameat (s->state, tmp, s->state, name))
        supervisor_error ("write status", 0);
    if (fd >= 0) close (fd);
}

static void
update_service (struct service *s, int changed)
{
    unsigned char *b = s->status;
    char text[96];
    if (changed) {
        ru_tai (b);
        int n = s->pid ? snprintf (text, sizeof text, "%ld\n", (long)s->pid) : 0;
        if (!s->log || n || !faccessat (s->state, "pid", F_OK, 0))
            publish (s, "pid", text, n);
    }
    for (int i = 0; i < 4; i++) b[12+i] = (unsigned)s->pid >> (8*i);
    b[16] = s->paused;
    b[17] = s->want ? 'u' : 'd';
    b[18] = s->termed;
    b[19] = s->phase;
    int n = snprintf (text, sizeof text, "%s%s%s%s\n",
                      s->phase == 2 ? "finish" : s->phase ? "run" : "down",
                      s->paused ? ", paused" : "", s->termed ? ", got TERM" : "",
                      s->phase && !s->want ? ", want down" : "");
    publish (s, "stat", text, n);
    publish (s, "status", b, 20);
}

static int
service_fifo (struct service *s, const char *name)
{
    if (mkfifoat (s->state, name, 0600) && errno != EEXIST)
        supervisor_error ("make fifo", 1);
    int fd = openat (s->state, name, O_RDWR | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    struct stat st;
    if (fd < 0 || fstat (fd, &st)) supervisor_error ("open fifo", 1);
    if (!S_ISFIFO (st.st_mode)) { errno = EINVAL; supervisor_error ("open fifo", 1); }
    return fd;
}

static void
service_open (struct service *s, int log)
{
    s->log = log;
    s->dir = open (log ? "log" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (s->dir < 0) supervisor_error ("open directory", 1);
    s->want = faccessat (s->dir, "down", F_OK, 0) < 0;
    if (mkdirat (s->dir, "supervise", 0700) && errno != EEXIST)
        supervisor_error ("create supervise", 1);
    char dest[PATH_MAX+1];
    ssize_t len = readlinkat (s->dir, "supervise", dest, PATH_MAX);
    if (len > 0) {
        dest[len] = 0;
        if (mkdirat (s->dir, dest, 0700) && errno != EEXIST)
            supervisor_error ("create supervise", 1);
    }
    s->state = openat (s->dir, "supervise", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (s->state < 0) supervisor_error ("open supervise/lock", 1);
    int fd = openat (s->state, "lock", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) supervisor_error ("open supervise/lock", 1);
    if (flock (fd, LOCK_EX | LOCK_NB)) supervisor_error ("lock supervise/lock", 1);
    s->control = service_fifo (s, "control");
    update_service (s, 1);
    service_fifo (s, "ok");
}

static int
custom_control (struct service *s, char cmd)
{
    char path[] = "control/u";
    path[8] = cmd;
    if (s->log || access (path, X_OK)) return 0;
    pid_t p = fork ();
    if (!p) {
        bos_pipe_as_given ();
        if (channel[1] >= 0) dup2 (channel[1], 1);
        execl (path, path, (char *)NULL);
        _exit (111);
    }
    int result;
    if (p < 0) return 0;
    while (waitpid (p, &result, 0) < 0) if (errno != EINTR) return 0;
    return result == 0;
}

static void
service_start (struct service *s, int finish)
{
    if (!finish) custom_control (s, 'u');
    pid_t pid = fork ();
    if (pid < 0) {
        supervisor_error ("fork", 0);
        s->retry = service_clock () + 5000;
        return;
    }
    if (!pid) {
        bos_pipe_as_given ();
        ru_signal (SIGTERM, SIG_DFL);
        if (fchdir (s->dir)) supervisor_error ("change to directory", 1);
        if (channel[0] >= 0 && dup2 (channel[!s->log], !s->log) < 0)
            supervisor_error ("redirect log", 1);
        if (finish) {
            char code[16], signal_number[16];
            snprintf (code, sizeof code, "%d", WIFEXITED (s->result) ? WEXITSTATUS (s->result) : -1);
            snprintf (signal_number, sizeof signal_number, "%d", s->result & 255);
            execl ("./finish", "./finish", code, signal_number, (char *)NULL);
            supervisor_error ("start ./finish", 1);
        }
        execl ("./run", "./run", (char *)NULL);
        supervisor_error ("start ./run", 1);
    }
    s->pid = pid;
    s->phase = finish ? 2 : 1;
    s->started = service_clock ();
    s->once = s->paused = s->termed = 0;
    update_service (s, 1);
}

static void
service_command (struct service *s, char cmd)
{
    static const char commands[] = "pchaiq12tk";
    static const int signals[] = { SIGSTOP, SIGCONT, SIGHUP, SIGALRM, SIGINT,
                                   SIGQUIT, SIGUSR1, SIGUSR2, SIGTERM, SIGKILL };
    if (cmd == 'u' || cmd == 'o') {
        s->want = cmd == 'u';
        s->once = !s->pid && cmd == 'o';
        s->exiting = 0;
    } else if (cmd == 'd' || cmd == 'x') {
        if (cmd == 'x' && s->log) return;
        s->want = s->once = 0;
        s->exiting = cmd == 'x';
        if (s->phase == 1) {
            if (!custom_control (s, 't')) {
                kill (s->pid, SIGTERM);
                s->termed = 1;
            }
            kill (s->pid, SIGCONT);
            custom_control (s, cmd);
        }
    } else {
        const char *p = cmd ? strchr (commands, cmd) : NULL;
        if (!p || !s->pid || !signals[p-commands]) return;
        if (!custom_control (s, cmd)) {
            kill (s->pid, signals[p-commands]);
            if (cmd == 't') s->termed = 1;
        }
        if (cmd == 'p' || cmd == 'c') s->paused = cmd == 'p';
    }
    update_service (s, 0);
}

static void
runsv_main (int argc, char **argv)
{
    if (argc != 2) ru_usage ("runsv dir", 1);
    service_path = argv[1];
    if (chdir (service_path)) supervisor_error ("change to directory", 1);
    ru_signal (SIGTERM, supervisor_signal);
    ru_signal (SIGCHLD, supervisor_signal);
    struct service s[2] = {0};
    struct pollfd input[2];
    struct stat st;
    int count = !stat ("log", &st) && S_ISDIR (st.st_mode) ? 2 : 1;
    if (count == 2 && pipe2 (channel, O_CLOEXEC)) supervisor_error ("create pipe", 1);
    for (int i = 0; i < count; i++) {
        service_open (&s[i], i);
        input[i] = (struct pollfd){s[i].control, POLLIN, 0};
    }
    for (;;) {
        if (stopping) { stopping = 0; service_command (s, 'x'); }
        for (int i = count-1; i >= 0; i--) {
            struct service *v = s+i;
            if (v->pid && waitpid (v->pid, &v->result, WNOHANG) == v->pid) {
                v->pid = v->termed = 0;
                if (!i && v->phase == 1 && !access ("finish", F_OK)) {
                    service_start (v, 1);
                    continue;
                }
                v->phase = 0;
                update_service (v, 1);
                int64_t now = service_clock ();
                if (now - v->started < 1000) v->retry = now + 1000;
            }
            if (!v->pid && (v->want || v->once) && service_clock () >= v->retry)
                service_start (v, 0);
        }
        if (s->exiting && !s->pid) {
            if (!s[1].pid) return;
            s[1].want = 0;
            if (channel[1] >= 0) { close (channel[1]); channel[1] = -1; }
        }
        if (poll (input, count, 200) > 0)
            for (int i = 0; i < count; i++) {
                char c;
                if ((input[i].revents & POLLIN) && read (input[i].fd, &c, 1) == 1)
                    service_command (s+i, c);
            }
    }
}
RU_COMMAND (runsv, "DIR", "Supervise DIR/run, its finish script and optional log service. Read commands on supervise/control.");
