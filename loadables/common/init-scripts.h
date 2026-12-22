/* SPDX-License-Identifier: MIT */
/* init-scripts.h: what service, invoke-rc.d and update-rc.d share: running
   init scripts and the programs around them. For code inside bos_run_apart. */
#ifndef BASHOS_INIT_SCRIPTS_H
#define BASHOS_INIT_SCRIPTS_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

enum { IN_NO_OUT = 1, IN_NO_ERR = 2, IN_ERR_TOO = 4, IN_MAY_LACK = 8 };

/* Is PATH a folder? */
static inline int
in_is_dir (const char *path)
{
    struct stat st;
    return stat (path, &st) == 0 && S_ISDIR (st.st_mode);
}

/* Run ARGV with the environment ENV, or this one's. TEXT, when not NULL, gets
   what was written to standard output, and with IN_ERR_TOO also what was
   written to standard error; the caller frees it. IN_MAY_LACK: say nothing
   when there is no such program. The status is as in a shell. */
static int
in_run (const char *self, char *const *argv, char **env, int how, char **text)
{
    int ends[2] = { -1, -1 }, status = 127 << 8;
    char *out = NULL;
    size_t used = 0, room = 0;
    pid_t pid;

    fflush (stdout);
    fflush (stderr);
    if (text)
        *text = NULL;
    if (text && pipe2 (ends, O_CLOEXEC) < 0) {
        fprintf (stderr, "%s: pipe: %s\n", self, strerror (errno));
        return 127;
    }
    pid = fork ();
    if (!pid) {
        int null = how & (IN_NO_OUT | IN_NO_ERR) ? open ("/dev/null", O_WRONLY | O_CLOEXEC) : -1;
        signal (SIGPIPE, SIG_DFL);
        if (text)
            dup2 (ends[1], 1);
        if (null >= 0 && how & IN_NO_OUT)
            dup2 (null, 1);
        if (how & IN_ERR_TOO)
            dup2 (1, 2);
        else if (null >= 0 && how & IN_NO_ERR)
            dup2 (null, 2);
        execvpe (argv[0], argv, env ? env : environ);
        int e = errno;
        if (e == ENOENT && how & IN_MAY_LACK)
            _exit (127);
        if (e == ENOENT)
            fprintf (stderr, "%s: %s: not found\n", self, argv[0]);
        else
            fprintf (stderr, "%s: %s: %s\n", self, argv[0], strerror (e));
        fflush (stderr);
        _exit (e == ENOENT ? 127 : 126);
    }
    if (pid < 0)
        fprintf (stderr, "%s: fork: %s\n", self, strerror (errno));
    if (text) {
        ssize_t n = 0;
        close (ends[1]);
        while (pid > 0) {
            if (used + 1 >= room && !(out = xrealloc (out, room = 2 * room + 512)))
                break;
            n = read (ends[0], out + used, room - used - 1);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            used += n;
        }
        close (ends[0]);
        if (!out)
            out = xmalloc (1);
        out[used] = 0;
        *text = out;
    }
    if (pid > 0)
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* The same for a few words. */
#define IN_CALL(self, how, text, ...) \
    in_run (self, (char *const []) { __VA_ARGS__, NULL }, NULL, how, text)

/* Does TEXT hold the line LINE? */
static inline int
in_has_line (const char *text, const char *line)
{
    size_t n = strlen (line);
    for (const char *p = text; p && *p; p += strcspn (p, "\n"), p += *p == '\n')
        if (!strncmp (p, line, n) && (!p[n] || p[n] == '\n'))
            return 1;
    return 0;
}

/* Is WORD one of LIST, which ends with NULL? */
static inline int
in_among (const char *word, const char *const *list)
{
    for (; *list; list++)
        if (!strcmp (word, *list))
            return 1;
    return 0;
}

/* Ask systemd to reload UNIT, or with OR_RESTART to restart it when it cannot
   reload. -1: it cannot reload. */
static inline int
in_systemd_reload (const char *self, char *unit, int or_restart, int *busy)
{
    char *text = NULL;
    int able;

    IN_CALL (self, IN_NO_ERR, &text, "systemctl", "-p", "CanReload", "show", unit);
    able = !in_has_line (text, "CanReload=no");
    free (text);
    if (or_restart)
        return IN_CALL (self, 0, NULL, "systemctl", able ? "reload" : "restart", unit);
    /* A job that waits for the end of booting would never be done here. */
    *busy = IN_CALL (self, 0, NULL, "systemctl", "--quiet", "is-system-running");
    if (!able)
        return -1;
    return *busy ? IN_CALL (self, 0, NULL, "systemctl", "--no-block", "reload", unit)
        : IN_CALL (self, 0, NULL, "systemctl", "reload", unit);
}
/* The unit of systemd for the script NAME: it knows x.sh as x. */
static inline char *
in_unit (const char *name)
{
    size_t bare = strlen (name);
    char *unit;

    if (bare >= 3 && !strcmp (name + bare - 3, ".sh"))
        bare -= 3;
    if (asprintf (&unit, "%.*s.service", (int) bare, name) < 0)
        _exit (1);
    return unit;
}

#endif
