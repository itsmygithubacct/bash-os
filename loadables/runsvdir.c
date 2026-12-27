/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <dirent.h>
#include <poll.h>
#include "runit.h"

struct watched {
    dev_t device;
    ino_t inode;
    pid_t pid;
    int seen;
};
static struct watched services[1000];
static int used, separate;
static volatile sig_atomic_t quit_dir, reap_dir;
static char *folder;

/* The shell copies its arguments before invoking a builtin. Publish the
   changing log through its process-title writer when present. */
extern int bashproctitle_builtin (WORD_LIST *) __attribute__ ((weak));
extern int bashos_proctitle_command (WORD_LIST *) __attribute__ ((weak));
extern char *program_invocation_name;

static void
directory_title (char **argv, int last)
{
    static char *previous;
    WORD_DESC words[4] = {0};
    WORD_LIST list[4] = {0};
    if (!bashproctitle_builtin || !bashos_proctitle_command) return;
    for (int i = 0; i <= last; i++) {
        words[i].word = i ? argv[i] : "runsvdir";
        list[i].word = &words[i];
        if (i) list[i-1].next = &list[i];
    }
    /* Each successful title change installs a private copy of argv[0].
       Only release a copy installed by an earlier update here. */
    /* Background builtins can have a new argument mapping. Use its live
       bounds first. Only the fallback can extend into the old environment. */
    if (bashproctitle_builtin (list) == EXECUTION_SUCCESS ||
        bashos_proctitle_command (list) == EXECUTION_SUCCESS) {
        if (previous != program_invocation_name) free (previous);
        previous = program_invocation_name;
    }
}

static void
directory_signal (int sig)
{
    if (sig == SIGCHLD) reap_dir = 1;
    else quit_dir = sig;
}

static void
directory_warning (const char *action, const char *path)
{
    fprintf (stderr, "runsvdir %s: warning: unable to %s %s: %s\n",
             folder, action, path, svr_why (errno));
}

static void
scan_directory (void)
{
    DIR *d = opendir (folder);
    if (!d) {
        directory_warning (errno == ENOENT ? "stat" : "change directory to", folder);
        return;
    }
    for (int i = 0; i < used; i++) services[i].seen = 0;
    struct dirent *e;
    for (;;) {
        errno = 0;
        e = readdir (d);
        if (!e) break;
        if (*e->d_name == '.') continue;
        struct stat st;
        if (fstatat (dirfd (d), e->d_name, &st, 0)) {
            directory_warning ("stat", e->d_name);
            continue;
        }
        if (!S_ISDIR (st.st_mode)) continue;
        int i = 0;
        while (i < used && (st.st_dev != services[i].device || st.st_ino != services[i].inode)) i++;
        if (i == used) {
            if (used == 1000) continue;
            services[used++] = (struct watched){st.st_dev, st.st_ino, 0, 0};
        }
        services[i].seen = 1;
        if (services[i].pid) continue;
        pid_t pid = fork ();
        if (pid < 0) { directory_warning ("fork for", e->d_name); continue; }
        if (!pid) {
            ru_signal (SIGTERM, SIG_DFL);
            ru_signal (SIGHUP, SIG_DFL);
            ru_signal (SIGCHLD, SIG_DFL);
            bos_pipe_as_given ();
            if (fchdir (dirfd (d)) || (separate && setsid () < 0)) _exit (111);
            char *args[] = {"runsv", e->d_name, NULL};
            bos_exec_program ("runsv", args, environ, 1);
            directory_warning ("start runsv", e->d_name);
            _exit (111);
        }
        services[i].pid = pid;
    }
    int error = errno;
    closedir (d);
    if (error) return;
    for (int i = used-1; i >= 0; i--) if (!services[i].seen) {
        if (services[i].pid) kill (services[i].pid, SIGTERM);
        services[i] = services[--used];
    }
}

static void
runsvdir_main (int argc, char **argv)
{
    int arg = 1;
    if (argc > 1 && (!strncmp (argv[1], "-P", 2) || !strncmp (argv[1], "--", 2))) {
        separate = argv[1][1] == 'P';
        arg++;
    }
    if (arg >= argc) ru_usage ("runsvdir [-P] dir", 1);
    folder = argv[arg];
    char *log = argv[arg+1];
    size_t len = log ? strlen (log) : 0;
    int pipefd[2] = {-1,-1};
    if (log && len < 7)
        fprintf (stderr, "runsvdir %s: warning: log must have at least seven characters.\n"
                         "runsvdir %s: warning: log service disabled.\n", folder, folder);
    else if (log && !pipe2 (pipefd, O_CLOEXEC | O_NONBLOCK))
        dup2 (pipefd[1], 2);
    ru_signal (SIGTERM, directory_signal);
    ru_signal (SIGHUP, directory_signal);
    ru_signal (SIGCHLD, directory_signal);
    time_t next = 0, dot = time (NULL) + 900;
    while (!quit_dir) {
        if (reap_dir) {
            reap_dir = 0;
            pid_t p;
            while ((p = waitpid (-1, NULL, WNOHANG)) > 0)
                for (int i = 0; i < used; i++) if (services[i].pid == p) services[i].pid = 0;
        }
        if (time (NULL) >= next) { scan_directory (); next = time (NULL) + 1; }
        struct pollfd input = {pipefd[0], POLLIN, 0};
        if (poll (&input, 1, 500) > 0 && (input.revents & POLLIN)) {
            char buf[1024];
            ssize_t n = read (input.fd, buf, sizeof buf);
            if (n > 0) {
                size_t take = (size_t)n < len-6 ? (size_t)n : len-6;
                memmove (log+5, log+5+take, len-6-take);
                for (size_t i = 0; i < take; i++) {
                    char c = buf[n-take+i];
                    log[len-1-take+i] = c ? c : '\n';
                }
                log[len-1] = '.';
                directory_title (argv, arg+1);
            }
        }
        if (pipefd[0] >= 0 && time (NULL) >= dot && write (2, ".", 1) == 1) dot += 900;
    }
    if (quit_dir == SIGHUP) {
        for (int i = 0; i < used; i++) if (services[i].pid) kill (services[i].pid, SIGTERM);
        _exit (111);
    }
}
RU_COMMAND (runsvdir, "[-P] DIR [LOG]", "Watch DIR for services and start runsv for each. Use -P for separate sessions.");
