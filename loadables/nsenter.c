/* SPDX-License-Identifier: MIT */
/* nsenter: run a program in namespaces of another process. Written for
   bash-os from nsenter(1), setns(2) and the observed behaviour of
   util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "say.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"

static WORD_LIST *ne_words;
static const char *ne_prog;
static long ne_target;

/* Open GIVEN, or NAME of the target process. */
static int
ne_open (const char *given, const char *name, const char *what)
{
    char path[64];
    if (!given) {
        if (!ne_target && what)
            bos_say_end (EXECUTION_FAILURE, "neither filename nor target pid supplied for %s", what);
        if (!ne_target)
            bos_say_end (EXECUTION_FAILURE, "no target PID specified");
        snprintf (path, sizeof path, "/proc/%ld/%s", ne_target, name);
        given = path;
    }
    int fd = open (given, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        bos_say_end (EXECUTION_FAILURE, "cannot open %s: %s", given, strerror (errno));
    return fd;
}

static char *
ne_read (int fd, size_t *length)
{
    size_t room = 4096, n = 0;
    char *s = xmalloc (room + 1);
    ssize_t got;
    while ((got = read (fd, s + n, room - n)) > 0)
        if ((n += (size_t) got) == room)
            s = xrealloc (s, (room *= 2) + 1);
    s[n] = '\0';
    *length = n;
    return s;
}

/* Join the control group of the target. */
static void
ne_join_cgroup (void)
{
    size_t n;
    int fd = ne_open (NULL, "cgroup", NULL);
    char *text = ne_read (fd, &n), *own = strstr (text, "0::"), path[PATH_MAX], number[32];
    close (fd);
    if (!own)
        bos_say_end (EXECUTION_FAILURE, "failed to get cgroup path");
    own += 3;
    own[strcspn (own, "\n")] = '\0';
    snprintf (path, sizeof path, "/sys/fs/cgroup%s/cgroup.procs", own);
    fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        bos_say_end (EXECUTION_FAILURE, "failed to open cgroup.procs: %s", strerror (errno));
    int k = snprintf (number, sizeof number, "%ld", (long) getpid ());
    if (write (fd, number, (size_t) k) != k)
        bos_say_end (EXECUTION_FAILURE, "failed to join cgroup %s: %s", path, strerror (errno));
    close (fd);
    free (text);
}

enum { NL_KEEP_USER = BOS_OPT_FIRST, NL_PARENT, NL_KEEP_CAPS };

static const struct bos_longopt ne_long[] = {
    { "all", BOS_NO_ARG, 'a' }, { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' },
    { "target", BOS_REQ_ARG, 't' }, { "mount", BOS_OPT_ARG, 'm' }, { "uts", BOS_OPT_ARG, 'u' },
    { "ipc", BOS_OPT_ARG, 'i' }, { "net", BOS_OPT_ARG, 'n' }, { "net-socket", BOS_REQ_ARG, 'N' },
    { "pid", BOS_OPT_ARG, 'p' }, { "user", BOS_OPT_ARG, 'U' }, { "cgroup", BOS_OPT_ARG, 'C' },
    { "time", BOS_OPT_ARG, 'T' }, { "setuid", BOS_OPT_ARG, 'S' }, { "setgid", BOS_OPT_ARG, 'G' },
    { "root", BOS_OPT_ARG, 'r' }, { "wd", BOS_OPT_ARG, 'w' }, { "wdns", BOS_REQ_ARG, 'W' },
    { "env", BOS_NO_ARG, 'e' }, { "no-fork", BOS_NO_ARG, 'F' }, { "join-cgroup", BOS_NO_ARG, 'c' },
    { "preserve-credentials", BOS_NO_ARG, NL_KEEP_USER }, { "keep-caps", BOS_NO_ARG, NL_KEEP_CAPS },
    { "user-parent", BOS_NO_ARG, NL_PARENT }, { "follow-context", BOS_NO_ARG, 'Z' }, { NULL, 0, 0 }
};

static void
ne_main (int argc, char **unused)
{
    (void) argc;
    (void) unused;
    extern char **environ;
    const char *given[NR_COUNT] = { NULL }, *root = NULL, *dir = NULL, *inside = NULL;
    int wanted[NR_COUNT] = { 0 }, fd[NR_COUNT], all = 0, any = 0, no_fork = 0, keep_user = 0, keep_caps = 0;
    int want_root = 0, want_dir = 0, env = 0, cgroup = 0, parent = 0, option, root_fd = -1, dir_fd = -1, env_fd = -1;
    int own_uid = 0, own_gid = 0;
    long uid = -1, gid = -1, socket_fd = -1;
    bos_getopt g;

    ne_target = 0;
    bos_getopt_init (&g, ne_prog, "ahVt:m::u::i::n::N:p::C::U::T::S:G:r::w::W::eFcZ", ne_long, ne_words);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        int space = -1;
        for (int i = 0; i < NR_COUNT; i++)
            if (nr_spaces[i].letter == option)
                space = i;
        if (space >= 0) {
            wanted[space] = 1;
            if (g.optarg)
                given[space] = g.optarg;
            continue;
        }
        switch (option) {
        case BOS_OPT_ERROR: _exit (EXECUTION_FAILURE);
        case 'a': all = 1; break;
        case 't': ne_target = (long) nr_number (g.optarg, "pid"); break;
        case 'N': socket_fd = (long) nr_number (g.optarg, "file descriptor"); break;
        case 'S': own_uid = !g.optarg || !strcmp (g.optarg, "follow"); uid = !own_uid ? (long) nr_number (g.optarg, "uid") : -1; break;
        case 'G': own_gid = !g.optarg || !strcmp (g.optarg, "follow"); gid = !own_gid ? (long) nr_number (g.optarg, "gid") : -1; break;
        case 'r': want_root = 1; root = g.optarg; break;
        case 'w': want_dir = 1; dir = g.optarg; break;
        case 'W': inside = g.optarg; break;
        case 'e': env = 1; break;
        case 'F': no_fork = 1; break;
        case 'c': cgroup = 1; break;
        case 'Z': bos_say_end (EXECUTION_FAILURE, "--follow-context requires SELinux, which is not supported");
        case NL_KEEP_USER: keep_user = 1; break;
        case NL_KEEP_CAPS: keep_caps = 1; break;
        case NL_PARENT: parent = 1; break;
        case 'V':
            puts ("nsenter from util-linux 2.41 (bash-os)");
            _exit (bos_finish_output (0));
        case 'h':
            if (!bos_gnu_help ("nsenter"))
                builtin_help ();
            _exit (bos_finish_output (0));
        }
    }
    /* What belongs to the target is entered through one descriptor for the
       process; that needs no right to read its /proc entries. */
    int pid_fd = ne_target ? (int) syscall (434 /* pidfd_open */, (pid_t) ne_target, 0) : -1;
    if (all)
        for (int i = 0; i < NR_COUNT; i++) {
            char theirs[64], ours[64];
            struct stat a, b;
            if (wanted[i])
                continue;
            snprintf (theirs, sizeof theirs, "/proc/%ld/%s", ne_target, nr_spaces[i].file);
            snprintf (ours, sizeof ours, "/proc/self/%s", nr_spaces[i].file);
            if (stat (i == NR_USER ? theirs : ours, &a)) {
                if (i != NR_USER)
                    continue;           /* the kernel has no such namespaces */
                bos_say_end (EXECUTION_FAILURE, "stat of %s failed: %s", theirs, strerror (errno));
            }
            /* The user namespace cannot be entered a second time. */
            wanted[i] = i != NR_USER || stat (ours, &b) || a.st_ino != b.st_ino || a.st_dev != b.st_dev;
            any = 1;
        }
    for (int i = 0; i < NR_COUNT; i++) {
        fd[i] = wanted[i] && (given[i] || pid_fd < 0) ? ne_open (given[i], nr_spaces[i].file, NULL) : -1;
        any |= wanted[i];
    }
    if (parent) {
        int from = fd[NR_USER] >= 0 ? fd[NR_USER] : ne_open (NULL, "ns/user", NULL);
        fd[NR_USER] = ioctl (from, 0xb702 /* NS_GET_PARENT */);
        if (fd[NR_USER] < 0)
            nr_fail ("failed to open parent namespace");
        fcntl (fd[NR_USER], F_SETFD, FD_CLOEXEC);
        given[NR_USER] = "";
        wanted[NR_USER] = any = 1;
    }
    if (want_root)
        root_fd = ne_open (root, "root", "root");
    if (want_dir)
        dir_fd = ne_open (dir, "cwd", "cwd");
    if (env)
        env_fd = ne_open (NULL, "environ", "environ");
    if (socket_fd >= 0) {
        if (!ne_target)
            bos_say_end (EXECUTION_FAILURE, "no target PID specified");
        int copy = pid_fd < 0 ? -1 : (int) syscall (438 /* pidfd_getfd */, pid_fd, (int) socket_fd, 0);
        if (copy < 0 && pid_fd >= 0)
            bos_say_end (EXECUTION_FAILURE, "pidfd_getfd(%d, %u): %s", pid_fd, (unsigned int) socket_fd, strerror (errno));
        if (copy < 0)
            nr_fail ("cannot duplicate file descriptor of the target");
        fd[NR_NET] = ioctl (copy, 0x894c /* SIOCGSKNS */);
        if (fd[NR_NET] < 0)
            bos_say_end (EXECUTION_FAILURE, "ioctl(%d, SIOCGSKNS): %s", copy, strerror (errno));
        given[NR_NET] = "";
        wanted[NR_NET] = any = 1;
    }
    if (cgroup)
        ne_join_cgroup ();
    if (!any)
        bos_say_end (EXECUTION_FAILURE, "no namespace specified");
    if (own_uid || own_gid) {
        char path[64];
        struct stat st;
        snprintf (path, sizeof path, "/proc/%ld", ne_target);
        if (!ne_target)
            bos_say_end (EXECUTION_FAILURE, "no target PID specified");
        if (stat (path, &st))
            bos_say_end (EXECUTION_FAILURE, "can not get process stat: %s", strerror (errno));
        uid = own_uid ? (long) st.st_uid : uid;
        gid = own_gid ? (long) st.st_gid : gid;
    }

    /* All at once where they are those of one process; that needs rights only
       in its user namespace. */
    int flags = 0, forks = wanted[NR_PID] || wanted[NR_TIME];
    for (int i = 0; i < NR_COUNT; i++)
        if (wanted[i] && !given[i])
            flags |= nr_spaces[i].flag;
    if (flags && pid_fd >= 0) {
        if (setns (pid_fd, flags))
            nr_fail ("reassociate to namespaces failed");
        for (int i = 0; i < NR_COUNT; i++)
            if (flags & nr_spaces[i].flag)
                wanted[i] = -1;
    }
    if (pid_fd >= 0)
        close (pid_fd);
    /* One by one: the user namespace first when that is allowed, else last. */
    int late = 0;
    for (int i = 0; i <= NR_COUNT; i++) {
        int k = i < NR_COUNT ? i : NR_USER;
        if (wanted[k] <= 0 || (i == NR_COUNT && !late))
            continue;
        if (setns (fd[k], nr_spaces[k].flag)) {
            if (i == NR_USER && !late) {
                late = 1;
                continue;
            }
            bos_say_end (EXECUTION_FAILURE, "reassociate to namespace '%s' failed: %s", nr_spaces[k].file, strerror (errno));
        }
    }
    for (int i = 0; i < NR_COUNT; i++)
        if (fd[i] >= 0)
            close (fd[i]);

    if (root_fd >= 0) {
        /* Stay in this directory unless another one was asked for. */
        if (dir_fd < 0 && !inside && (dir_fd = open (".", O_RDONLY | O_CLOEXEC)) < 0)
            nr_fail ("cannot open current working directory");
        if (fchdir (root_fd))
            nr_fail ("change directory by root file descriptor failed");
        if (chroot ("."))
            nr_fail ("chroot failed");
        close (root_fd);
    }
    if (inside && (dir_fd = open (inside, O_RDONLY | O_CLOEXEC)) < 0)
        nr_fail ("cannot open current working directory");
    if (dir_fd >= 0) {
        if (fchdir (dir_fd))
            nr_fail ("change directory by working directory file descriptor failed");
        close (dir_fd);
    }
    if (env_fd >= 0) {
        size_t n, count = 0;
        char *text = ne_read (env_fd, &n), **list;
        for (size_t i = 0; i < n; i++)
            count += !text[i];
        list = xmalloc ((count + 2) * sizeof *list);
        count = 0;
        for (char *s = text; s < text + n; s += strlen (s) + 1)
            list[count++] = s;
        list[count] = NULL;
        environ = list;
        close (env_fd);
    }
    if (forks && !no_fork) {
        fflush (stdout);
        pid_t pid = fork ();
        if (pid < 0)
            nr_fail ("fork failed");
        if (pid)
            nr_follow (pid);
    }
    if (wanted[NR_USER] && !keep_user) {
        uid = uid < 0 ? 0 : uid;
        gid = gid < 0 ? 0 : gid;
    }
    if (keep_caps && uid >= 0)
        prctl (PR_SET_KEEPCAPS, 1, 0, 0, 0);
    nr_become (uid, gid, wanted[NR_USER]);
    if (keep_caps)
        nr_keep_caps ();
    nr_exec (g.operands);
}

int
nsenter_builtin (WORD_LIST *list)
{
    ne_prog = bos_shim_prog_name ("nsenter");
    ne_words = list;
    bos_becomes_program = 1;
    return bos_run_apart_output (list, ne_main);
}

char *nsenter_doc[] = {
    "Run a program, or a shell, in namespaces of another process.",
    "",
    "Namespaces; with =FILE that of FILE, otherwise that of the target:",
    "  -a, --all              all that differ from the present ones",
    "  -m, --mount[=FILE]     mounts",
    "  -u, --uts[=FILE]       host and domain name",
    "  -i, --ipc[=FILE]       System V IPC and message queues",
    "  -n, --net[=FILE]       network",
    "  -N, --net-socket FD    the network of this socket of the target",
    "  -p, --pid[=FILE]       process numbers",
    "  -U, --user[=FILE]      users and groups",
    "      --user-parent      the user namespace above that one",
    "  -C, --cgroup[=FILE]    control groups",
    "  -T, --time[=FILE]      clocks since boot",
    "",
    "Others:",
    "  -t, --target PID       the process to take them from",
    "  -S, --setuid[=UID]     be this user; without UID that of the target",
    "  -G, --setgid[=GID]     be this group; without GID that of the target",
    "      --preserve-credentials  keep user and groups as they are",
    "      --keep-caps        let the program keep the capabilities",
    "  -r, --root[=DIR]       use DIR, or the target's, as the root directory",
    "  -w, --wd[=DIR]         start in DIR, or where the target is",
    "  -W, --wdns DIR         start in DIR as it is in the namespace",
    "  -e, --env              use the environment of the target",
    "  -F, --no-fork          do not run the program as a child",
    "  -c, --join-cgroup      join the control group of the target",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "That of the program, 126 or 127 when it cannot be run, 1 for other errors.",
    (char *) NULL
};

struct builtin nsenter_struct = {
    "nsenter", nsenter_builtin, BUILTIN_ENABLED, nsenter_doc,
    "nsenter [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
