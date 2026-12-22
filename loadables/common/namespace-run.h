/* SPDX-License-Identifier: MIT */
/* namespace-run.h: what unshare and nsenter share: the namespaces by name,
   changing the user and running a program at the end. For the process that
   bos_run_apart made. Written for bash-os from namespaces(7), capabilities(7)
   and the observed behaviour of util-linux 2.41. */
#ifndef BASHOS_NAMESPACE_RUN_H
#define BASHOS_NAMESPACE_RUN_H

#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "run-apart.h"

/* User first: it gives the rights for the others. Mounts last, since /proc
   may be another one after it. */
static const struct { char letter; const char *file; int flag; } nr_spaces[] = {
    { 'U', "ns/user", 0x10000000 }, { 'C', "ns/cgroup", 0x02000000 }, { 'i', "ns/ipc", 0x08000000 },
    { 'u', "ns/uts", 0x04000000 }, { 'n', "ns/net", 0x40000000 }, { 'p', "ns/pid", 0x20000000 },
    { 'T', "ns/time", 0x00000080 }, { 'm', "ns/mnt", 0x00020000 }
};
enum { NR_USER, NR_CGROUP, NR_IPC, NR_UTS, NR_NET, NR_PID, NR_TIME, NR_MOUNT, NR_COUNT };

static void __attribute__ ((noreturn))
nr_fail (const char *what)
{
    int error = errno;
    fflush (stdout);
    builtin_error ("%s: %s", what, strerror (error));
    _exit (EXECUTION_FAILURE);
}

/* A whole number from 0 to 4294967295 in TEXT, or an end with a message. */
static unsigned long
nr_number (const char *text, const char *what)
{
    char *end;
    errno = 0;
    unsigned long n = strtoul (text, &end, 10);
    int range = !*end && *text && (*text == '-' || errno == ERANGE || n > 0xffffffffUL);
    if (*text < '0' || *text > '9' || *end || errno || n > 0xffffffffUL) {
        errno = range ? ERANGE : errno;
        if (errno)
            builtin_error ("failed to parse %s: '%s': %s", what, text, strerror (errno));
        else
            builtin_error ("failed to parse %s: '%s'", what, text);
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

/* Become USER and GROUP (each -1 for no change). With MUST the other groups
   have to go; otherwise they may stay where that is not allowed. */
static void
nr_become (long user, long group, int must)
{
    if (group >= 0) {
        if (setgroups (0, NULL) && (must || errno != EPERM))
            nr_fail ("setgroups failed");
        if (setgid ((gid_t) group))
            nr_fail ("setgid() failed");
    }
    if (user >= 0 && setuid ((uid_t) user))
        nr_fail ("setuid() failed");
}

/* Let the program keep the capabilities that this process has. */
static void
nr_keep_caps (void)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    if (syscall (SYS_capget, &head, data))
        nr_fail ("capget failed");
    data[0].inheritable = data[0].permitted;
    data[1].inheritable = data[1].permitted;
    if (syscall (SYS_capset, &head, data))
        nr_fail ("capset failed");
    for (int cap = 0; cap < 64 && prctl (PR_CAPBSET_READ, cap, 0, 0, 0) >= 0; cap++)
        if (data[cap / 32].permitted >> cap % 32 & 1
            && prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) < 0)
            nr_fail ("prctl(PR_CAP_AMBIENT) failed");
}

/* End as the child PID does. */
static void __attribute__ ((noreturn))
nr_follow (pid_t pid)
{
    int status;
    pid_t got;
    while ((got = waitpid (pid, &status, WUNTRACED)) == pid || errno == EINTR) {
        if (got != pid)
            continue;
        if (WIFSTOPPED (status)) {
            /* Stop and go on together with it. */
            raise (SIGSTOP);
            kill (pid, SIGCONT);
            continue;
        }
        if (WIFSIGNALED (status)) {
            signal (WTERMSIG (status), SIG_DFL);
            kill (getpid (), WTERMSIG (status));
            _exit (128 + WTERMSIG (status));
        }
        _exit (WEXITSTATUS (status));
    }
    nr_fail ("waitpid failed");
}

/* Run the program in ARGV, or a login shell when there is none. It gets
   DEATH as the signal for the end of its parent: not that of bos_run_apart. */
static void __attribute__ ((noreturn))
nr_exec_signal (char **argv, int death)
{
    extern char **environ;
    char *shell[2] = { NULL, NULL };
    prctl (PR_SET_PDEATHSIG, death, 0, 0, 0);
    if (!argv || !*argv) {
        const char *name = NULL;
        for (char **e = environ; e && *e; e++)
            if (!strncmp (*e, "SHELL=", 6) && (*e)[6])
                name = *e + 6;
        const char *base = name = name ? name : "/bin/sh";
        if (strrchr (base, '/'))
            base = strrchr (base, '/') + 1;
        shell[0] = xmalloc (strlen (base) + 2);
        sprintf (shell[0], "-%s", base);
        execve (name, shell, environ);
        int error = errno;
        builtin_error ("failed to execute %s: %s", name, strerror (error));
        _exit (error == ENOENT ? 127 : 126);
    }
    bos_exec_program (argv[0], argv, environ, 1);
    int error = errno;
    builtin_error ("failed to execute %s: %s", argv[0], strerror (error));
    _exit (error == ENOENT ? 127 : 126);
}

static void __attribute__ ((noreturn, unused))
nr_exec (char **argv)
{
    nr_exec_signal (argv, 0);
}
#endif
