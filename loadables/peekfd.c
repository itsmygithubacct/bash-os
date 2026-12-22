/* SPDX-License-Identifier: MIT */
/* peekfd: show what a running process reads and writes. Written for bash-os
   from the manual page, ptrace(2) and the observed output of the peekfd of
   psmisc 23.7. */
#include <config.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

/* The kernel's struct ptrace_syscall_info, which not every C library has. */
struct pk_info {
    uint8_t op, pad[3];
    uint32_t arch;
    uint64_t ip, sp;
    union {
        struct { uint64_t number, args[6]; } entry;
        struct { int64_t value; uint8_t is_error; } leave;
    } u;
};
#define PK_GET_INFO ((__typeof__ (PTRACE_ATTACH)) 0x420e)
enum { PK_ENTRY = 1, PK_LEAVE = 2 };

struct pk_task { pid_t pid; int call, fd; uint64_t buffer; };
static struct pk_task *pk_tasks;
static size_t pk_ntasks;
static int pk_raw, pk_plain, pk_follow, pk_threads, pk_once;
static int pk_last_fd, pk_last_write;
static pid_t pk_last_pid;
static char *pk_last;
static size_t pk_last_size;
static int *pk_fds, pk_nfds;

static void __attribute__ ((noreturn))
pk_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static struct pk_task *
pk_task (pid_t pid)
{
    for (size_t i = 0; i < pk_ntasks; i++)
        if (pk_tasks[i].pid == pid)
            return &pk_tasks[i];
    pk_tasks = xrealloc (pk_tasks, (pk_ntasks + 1) * sizeof *pk_tasks);
    pk_tasks[pk_ntasks] = (struct pk_task) { .pid = pid, .call = -1 };
    return &pk_tasks[pk_ntasks++];
}

static void
pk_forget (pid_t pid)
{
    for (size_t i = 0; i < pk_ntasks; i++)
        if (pk_tasks[i].pid == pid) {
            pk_tasks[i] = pk_tasks[--pk_ntasks];
            return;
        }
}

static void
pk_print (const char *s, size_t n)
{
    for (; n--; s++) {
        unsigned char c = (unsigned char) *s;
        if (pk_raw || (c >= ' ' && c < 0x7f))
            putchar (c);
        else if (c == '\n' || c == '\r')
            putchar ('\n');
        else if (c == 0x7f)
            putchar ('\b');
        else if (c)
            printf (" [%02x] ", c);
    }
}

/* PID moved N bytes at ADDRESS through FD. */
static void
pk_data (pid_t pid, int writes, int fd, uint64_t address, size_t n)
{
    if (pk_nfds) {
        int i = 0;
        while (i < pk_nfds && pk_fds[i] != fd)
            i++;
        if (i == pk_nfds)
            return;
    }
    char *text = malloc (n ? n : 1);
    size_t got = 0;
    if (!text)
        return;
    while (got < n) {
        struct iovec to = { text + got, n - got };
        struct iovec from = { (void *) (uintptr_t) (address + got), n - got };
        ssize_t part = process_vm_readv (pid, &to, 1, &from, 1, 0);
        if (part <= 0)
            break;
        got += (size_t) part;
    }
    if (!pk_plain && (fd != pk_last_fd || writes != pk_last_write || (pk_threads && pid != pk_last_pid))) {
        printf ("\n%sing fd %i", writes ? "writ" : "read", fd);
        if (pk_threads)
            printf (" (thread %d)", (int) pid);
        fputs (":\n", stdout);
    }
    pk_last_fd = fd;
    pk_last_write = writes;
    pk_last_pid = pid;
    if (pk_once && pk_last && got == pk_last_size && !memcmp (text, pk_last, got)) {
        free (text);
    } else {
        pk_print (text, got);
        free (pk_last);
        pk_last = text;
        pk_last_size = got;
    }
    if (fflush (stdout) == EOF)
        pk_exit (1);
}

static int
pk_attach (pid_t pid)
{
    int status;
    long flags = PTRACE_O_TRACESYSGOOD;

    if (pid <= 0 || ptrace (PTRACE_ATTACH, pid, NULL, NULL) < 0)
        return 0;
    if (waitpid (pid, &status, __WALL) < 0)
        return 0;
    if (pk_follow)
        flags |= PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    ptrace (PTRACE_SETOPTIONS, pid, NULL, (void *) flags);
    pk_task (pid);
    ptrace (PTRACE_SYSCALL, pid, NULL, NULL);
    return 1;
}

static void
pk_watch (void)
{
    while (pk_ntasks) {
        int status, signo;
        pid_t pid = waitpid (-1, &status, __WALL);
        if (pid < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        if (WIFEXITED (status) || WIFSIGNALED (status)) {
            pk_forget (pid);
            continue;
        }
        if (!WIFSTOPPED (status))
            continue;
        signo = WSTOPSIG (status);
        if (signo == (SIGTRAP | 0x80)) {
            struct pk_info info;
            struct pk_task *t = pk_task (pid);
            memset (&info, 0, sizeof info);
            signo = 0;
            if (ptrace (PK_GET_INFO, pid, (void *) sizeof info, &info) > 0) {
                if (info.op == PK_ENTRY) {
                    int call = (int) info.u.entry.number;
                    t->call = call == SYS_read || call == SYS_write ? call : -1;
                    t->fd = (int) info.u.entry.args[0];
                    t->buffer = info.u.entry.args[1];
                } else if (info.op == PK_LEAVE) {
                    if (t->call >= 0 && !info.u.leave.is_error && info.u.leave.value > 0)
                        pk_data (pid, t->call == SYS_write, t->fd, t->buffer,
                                 (size_t) info.u.leave.value);
                    t->call = -1;
                }
            }
        } else if (status >> 16) {
            siginfo_t si;
            /* A new child, or a stop of the job that must last. */
            if (status >> 16 == PTRACE_EVENT_STOP
                && ptrace (PTRACE_GETSIGINFO, pid, NULL, &si) < 0 && errno == EINVAL) {
                ptrace (PTRACE_LISTEN, pid, NULL, NULL);
                continue;
            }
            signo = 0;
        } else if (signo == SIGSTOP) {
            size_t before = pk_ntasks;
            pk_task (pid);
            if (pk_ntasks > before)     /* the first stop of a new child */
                signo = 0;
        }
        ptrace (PTRACE_SYSCALL, pid, NULL, (void *) (long) signo);
    }
}

static void __attribute__ ((noreturn))
pk_usage (void)
{
    fflush (stdout);
    fputs ("Usage: peekfd [-8] [-n] [-c] [-d] [-V] [-h] <pid> [<fd> ..]\n"
           "    -8, --eight-bit-clean        print all bytes as they are.\n"
           "    -n, --no-headers             leave out the lines that name a descriptor.\n"
           "    -c, --follow                 watch new children, too.\n"
           "    -t, --tgid                   watch all threads of <pid>.\n"
           "    -d, --duplicates-removed     leave out data equal to that before it.\n"
           "    -V, --version                show the version.\n"
           "    -h, --help                   show this help.\n\n"
           "  CTRL-C ends the program.\n", stderr);
    pk_exit (1);
}

static void
pk_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "eight-bit-clean", BOS_NO_ARG, '8' }, { "no-headers", BOS_NO_ARG, 'n' },
        { "follow", BOS_NO_ARG, 'c' }, { "tgid", BOS_NO_ARG, 't' },
        { "duplicates-removed", BOS_NO_ARG, 'd' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int c;
    pid_t pid;

    prctl (PR_SET_NAME, "peekfd");
    signal (SIGPIPE, SIG_DFL);
    pk_tasks = NULL;
    pk_ntasks = 0;
    pk_raw = pk_plain = pk_follow = pk_threads = pk_once = pk_last_write = 0;
    pk_last_fd = -1;
    (void) argc;
    bos_getopt_init (&g, "peekfd", "8ncdtVh", longs, strvec_to_word_list (argv + 1, 1, 0));
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case '8': pk_raw = 1; break;
        case 'n': pk_plain = 1; break;
        case 'c': pk_follow = 1; break;
        case 't': pk_follow = pk_threads = 1; break;
        case 'd': pk_once = 1; break;
        case 'V':
            fputs ("peekfd (bash-os), compatible with psmisc 23.7\n", stderr);
            pk_exit (1);
            break;
        default: pk_usage ();
        }
    if (!g.noperands)
        pk_usage ();
    pid = (pid_t) atoi (g.operands[0]);
    pk_nfds = g.noperands - 1;
    pk_fds = xmalloc (((size_t) pk_nfds + 1) * sizeof *pk_fds);
    for (int i = 0; i < pk_nfds; i++)
        pk_fds[i] = atoi (g.operands[i + 1]);
    if (pk_threads) {
        char path[64];
        struct dirent *e;
        snprintf (path, sizeof path, "/proc/%d/task", (int) pid);
        DIR *d = opendir (path);
        while (d && (e = readdir (d)))
            if (atoi (e->d_name) > 0 && atoi (e->d_name) != pid)
                pk_attach ((pid_t) atoi (e->d_name));
        if (d)
            closedir (d);
    }
    if (!pk_attach (pid)) {
        fprintf (stderr, "Error attaching to pid %i\n", (int) pid);
        pk_exit (1);
    }
    pk_watch ();
    pk_exit (0);
}

int
peekfd_builtin (WORD_LIST *list)
{
    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("peekfd"))
        return EXECUTION_SUCCESS;
    return bos_run_apart (list, pk_main);
}

char *peekfd_doc[] = {
    "Show what the running process PID reads and writes.",
    "",
    "With FDs only these file descriptors are watched. Bytes that cannot be",
    "printed are shown as numbers. CTRL-C, or the end of the process, ends",
    "the program.",
    "",
    "  -8, --eight-bit-clean     print all bytes as they are",
    "  -n, --no-headers          leave out the lines that name a descriptor",
    "  -c, --follow              watch new children, too",
    "  -t, --tgid                watch all threads of PID",
    "  -d, --duplicates-removed  leave out data equal to that before it",
    "  -V, --version             show the version",
    (char *) NULL
};

struct builtin peekfd_struct = {
    "peekfd", peekfd_builtin, BUILTIN_ENABLED, peekfd_doc,
    "peekfd [-8ncdtVh] PID [FD]...", 0
};
