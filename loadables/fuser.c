/* SPDX-License-Identifier: MIT */
/* fuser: show which processes use files, file systems or sockets. Written
   for bash-os from the manual page, the documented files of /proc and the
   observed output of the fuser of psmisc 23.7. */
#include <config.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

enum { FU_CWD = 1, FU_EXE = 2, FU_FILE = 4, FU_WRITE = 8, FU_ROOT = 16, FU_MAP = 32 };
enum { FU_FILES, FU_TCP, FU_UDP };

struct fu_user {
    pid_t pid;                          /* 0 for the kernel */
    uid_t uid;
    int access;
    const char *kernel;                 /* what the kernel does with it */
    char *command;
};
struct fu_name {
    const char *given;
    char *shown;
    int space, missing;
    dev_t device;
    ino_t inode;
    ino_t *sockets;                     /* sockets that belong to the name */
    size_t nsockets;
    struct fu_user *users;
    size_t nusers;
};

static struct {
    int all, ask, by_inode, kill, mounts, only_mounts, silent, user, verbose, writers;
    int v4, v6, signal;
} fu;
static struct fu_name *fu_names;
static size_t fu_count;

static const struct { const char *name; int number; } fu_signals[] = {
    { "HUP", SIGHUP }, { "INT", SIGINT }, { "QUIT", SIGQUIT }, { "ILL", SIGILL },
    { "TRAP", SIGTRAP }, { "ABRT", SIGABRT }, { "BUS", SIGBUS }, { "FPE", SIGFPE },
    { "KILL", SIGKILL }, { "USR1", SIGUSR1 }, { "SEGV", SIGSEGV }, { "USR2", SIGUSR2 },
    { "PIPE", SIGPIPE }, { "ALRM", SIGALRM }, { "TERM", SIGTERM },
#ifdef SIGSTKFLT
    { "STKFLT", SIGSTKFLT },
#endif
    { "CHLD", SIGCHLD }, { "CONT", SIGCONT }, { "STOP", SIGSTOP }, { "TSTP", SIGTSTP },
    { "TTIN", SIGTTIN }, { "TTOU", SIGTTOU }, { "URG", SIGURG }, { "XCPU", SIGXCPU },
    { "XFSZ", SIGXFSZ }, { "VTALRM", SIGVTALRM }, { "PROF", SIGPROF }, { "WINCH", SIGWINCH },
    { "POLL", SIGIO }, { "PWR", SIGPWR }, { "SYS", SIGSYS }
};

static void __attribute__ ((noreturn))
fu_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
fu_usage (const char *problem)
{
    fflush (stdout);
    if (problem)
        fprintf (stderr, "%s\n", problem);
    fputs ("Usage: fuser [-fIMuvw] [-a|-s] [-4|-6] [-c|-m|-n SPACE]\n"
           "             [-k [-i] [-SIGNAL]] NAME...\n"
           "       fuser -l\n"
           "       fuser -V\n"
           "Tell which processes use files, file systems or sockets.\n\n"
           "  -a,--all              list names that nothing uses, too\n"
           "  -i,--interactive      with -k, ask about each process\n"
           "  -I,--inode            compare files by inode only\n"
           "  -k,--kill             end the processes that use a name\n"
           "  -l,--list-signals     list the names of signals\n"
           "  -m,--mount            any use of the file system or block device\n"
           "                        of NAME\n"
           "  -M,--ismountpoint     only if NAME is a mount point\n"
           "  -n,--namespace SPACE  what names are: file, tcp or udp\n"
           "  -s,--silent           print nothing\n"
           "  -SIGNAL               with -k, send this signal, not SIGKILL\n"
           "  -u,--user             add the names of users\n"
           "  -v,--verbose          show a table\n"
           "  -w,--writeonly        with -k, only processes that can write\n"
           "  -V,--version          show the version\n"
           "  -4,--ipv4             only IPv4 sockets\n"
           "  -6,--ipv6             only IPv6 sockets\n"
           "  names of sockets: [local_port][,[remote_host][,[remote_port]]]\n\n", stderr);
    fu_exit (1);
}

/* ---- names ---- */

static void
fu_add_socket (struct fu_name *f, ino_t inode)
{
    if (!inode)
        return;
    f->sockets = xrealloc (f->sockets, (f->nsockets + 1) * sizeof *f->sockets);
    f->sockets[f->nsockets++] = inode;
}

/* Sockets bound to the path of a file. */
static void
fu_unix_sockets (struct fu_name *f)
{
    FILE *list = fopen ("/proc/net/unix", "re");
    char *line = NULL;
    size_t room = 0;

    if (!list) {
        fprintf (stderr, "Cannot open /proc/net/unix: %s\n", strerror (errno));
        return;
    }
    while (getline (&line, &room, list) > 0) {
        unsigned long long inode;
        int at = 0;
        struct stat st;
        if (sscanf (line, "%*x: %*x %*x %*x %*x %*x %llu %n", &inode, &at) != 1 || !at)
            continue;
        line[at + strcspn (line + at, "\n")] = '\0';
        if (stat (line + at, &st) == 0 && st.st_dev == f->device && st.st_ino == f->inode)
            fu_add_socket (f, (ino_t) inode);
    }
    free (line);
    fclose (list);
}

/* Whether PATH is where a file system is mounted. */
static int
fu_is_mountpoint (const char *path)
{
    FILE *list = fopen ("/proc/self/mountinfo", "re");
    char *line = NULL;
    size_t room = 0;
    int found = 0;

    while (list && !found && getline (&line, &room, list) > 0) {
        char *at = line, *to;
        for (int i = 0; i < 4 && at; i++)
            if ((at = strchr (at, ' ')))
                at++;
        if (!at)
            continue;
        at[strcspn (at, " ")] = '\0';
        to = at;
        for (char *s = at; *s; s++)
            if (*s == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7'
                && s[3] >= '0' && s[3] <= '7') {
                *to++ = (char) ((s[1] - '0') * 64 + (s[2] - '0') * 8 + s[3] - '0');
                s += 3;
            } else
                *to++ = *s;
        *to = '\0';
        found = !strcmp (at, path);
    }
    free (line);
    if (list)
        fclose (list);
    return found;
}

static void
fu_file (struct fu_name *f)
{
    struct stat st;
    char *full;

    if (stat (f->given, &st) < 0) {
        if (errno == ENOENT)
            fprintf (stderr, "Specified filename %s does not exist.\n", f->given);
        else
            fprintf (stderr, "Cannot stat %s: %s\n", f->given, strerror (errno));
        f->shown = savestring (f->given);
        f->missing = 1;
        return;
    }
    full = realpath (f->given, NULL);
    f->shown = full ? full : savestring (f->given);
    if (fu.only_mounts && !fu_is_mountpoint (f->shown)) {
        fprintf (stderr, "Specified filename %s is not a mountpoint.\n", f->shown);
        fu_exit (1);
    }
    f->device = fu.mounts && S_ISBLK (st.st_mode) ? st.st_rdev : st.st_dev;
    f->inode = st.st_ino;
    if (S_ISSOCK (st.st_mode))
        fu_unix_sockets (f);
}

struct fu_wanted { int local, remote; int family; unsigned char address[16]; struct fu_wanted *next; };

static int
fu_port (const char *text, int space, const char *what)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_flags = AI_PASSIVE,
                              .ai_socktype = space == FU_TCP ? SOCK_STREAM : SOCK_DGRAM }, *found;
    int problem = getaddrinfo (NULL, text, &hints, &found);
    if (problem) {
        char *end;
        long v = strtol (text, &end, 10);
        if (!*end && v >= 0)
            return (int) (v & 0xffff);
        fprintf (stderr, "Cannot resolve %s port %s: %s\n", what, text, gai_strerror (problem));
        fu_exit (1);
    }
    int port = found->ai_family == AF_INET6
        ? ntohs (((struct sockaddr_in6 *) (void *) found->ai_addr)->sin6_port)
        : ntohs (((struct sockaddr_in *) (void *) found->ai_addr)->sin_port);
    freeaddrinfo (found);
    return port;
}

/* The sockets of a table such as /proc/net/tcp that match. */
static void
fu_socket_table (struct fu_name *f, const char *table, int family, int local, int remote,
                 const struct addrinfo *hosts)
{
    char path[64], address[40], *line = NULL;
    size_t room = 0;
    FILE *list;

    snprintf (path, sizeof path, "/proc/net/%s%s", table, family == AF_INET6 ? "6" : "");
    list = fopen (path, "re");
    if (!list) {
        if (family == AF_INET)
            fprintf (stderr, "Cannot open protocol file \"%s\": %s\n", path, strerror (errno));
        return;
    }
    while (getline (&line, &room, list) > 0) {
        unsigned lport, rport;
        unsigned long long inode;
        uint32_t words[4] = { 0 };
        if (sscanf (line, " %*u: %*[0-9A-Fa-f]:%x %39[0-9A-Fa-f]:%x %*x %*x:%*x %*x:%*x %*x %*d %*d %llu",
                    &lport, address, &rport, &inode) != 4)
            continue;
        if ((local >= 0 && (int) lport != local) || (remote >= 0 && (int) rport != remote))
            continue;
        size_t n = family == AF_INET6 ? 4 : 1;
        if (strlen (address) != n * 8)
            continue;
        for (size_t i = 0; i < n; i++) {
            char word[9];
            memcpy (word, address + i * 8, 8);
            word[8] = '\0';
            words[i] = (uint32_t) strtoul (word, NULL, 16);
        }
        int match = !hosts;
        for (const struct addrinfo *h = hosts; h && !match; h = h->ai_next)
            if (h->ai_family == family)
                match = family == AF_INET6
                    ? !memcmp (&((struct sockaddr_in6 *) (void *) h->ai_addr)->sin6_addr, words, 16)
                    : !memcmp (&((struct sockaddr_in *) (void *) h->ai_addr)->sin_addr, words, 4);
        if (match)
            fu_add_socket (f, (ino_t) inode);
    }
    free (line);
    fclose (list);
}

/* PORT[,HOST[,PORT]] */
static void
fu_net (struct fu_name *f)
{
    const char *table = f->space == FU_TCP ? "tcp" : "udp";
    char *copy = savestring (f->given), *host = strchr (copy, ','), *rport = NULL;
    struct addrinfo *hosts = NULL;
    int local = -1, remote = -1;

    f->shown = xmalloc (strlen (f->given) + 5);
    sprintf (f->shown, "%s/%s", f->given, table);
    if (host) {
        *host++ = '\0';
        rport = strchr (host, ',');
        if (rport)
            *rport++ = '\0';
    }
    if (*copy)
        local = fu_port (copy, f->space, "local");
    if (rport && *rport)
        remote = fu_port (rport, f->space, "remote");
    if (host && *host) {
        struct addrinfo hints = { .ai_family = fu.v4 ? AF_INET : fu.v6 ? AF_INET6 : AF_UNSPEC,
                                  .ai_socktype = f->space == FU_TCP ? SOCK_STREAM : SOCK_DGRAM };
        int problem = getaddrinfo (host, NULL, &hints, &hosts);
        if (problem)
            fu_exit (1);
    }
    if (!fu.v6)
        fu_socket_table (f, table, AF_INET, local, remote, hosts);
    if (!fu.v4)
        fu_socket_table (f, table, AF_INET6, local, remote, hosts);
    if (hosts)
        freeaddrinfo (hosts);
    free (copy);
}

/* ---- processes ---- */

static struct fu_user *
fu_use (struct fu_name *f, pid_t pid, uid_t uid, int access)
{
    struct fu_user *u = f->nusers ? &f->users[f->nusers - 1] : NULL;
    if (!u || u->pid != pid || u->kernel) {
        f->users = xrealloc (f->users, (f->nusers + 1) * sizeof *f->users);
        u = &f->users[f->nusers++];
        memset (u, 0, sizeof *u);
        u->pid = pid;
        u->uid = uid;
    }
    u->access |= access;
    return u;
}

/* PID uses the file DEVICE, INODE in the way ACCESS. */
static void
fu_seen (pid_t pid, uid_t uid, dev_t device, ino_t inode, int socket, const char *path,
         int access)
{
    for (size_t i = 0; i < fu_count; i++) {
        struct fu_name *f = &fu_names[i];
        if (f->missing)
            continue;
        if (socket)
            for (size_t k = 0; k < f->nsockets; k++)
                if (f->sockets[k] == inode) {
                    fu_use (f, pid, uid, access);
                    break;
                }
        if (f->space == FU_FILES && f->device == device && (fu.mounts ? !path || !strncmp (path, f->shown, strlen (f->shown))
                                         : f->inode == inode))
            fu_use (f, pid, uid, access);
    }
}

static void
fu_process (pid_t pid)
{
    static const struct { const char *name; int access; } links[] = {
        { "cwd", FU_CWD }, { "exe", FU_EXE }, { "root", FU_ROOT }
    };
    char path[96], target[PATH_MAX], *line = NULL;
    struct stat st, link;
    uid_t uid;
    size_t room = 0;
    DIR *fds;
    FILE *maps;

    snprintf (path, sizeof path, "/proc/%d", (int) pid);
    if (stat (path, &st) < 0)
        return;
    uid = st.st_uid;
    for (int i = 0; i < 3; i++) {
        snprintf (path, sizeof path, "/proc/%d/%s", (int) pid, links[i].name);
        if (stat (path, &st) == 0)
            fu_seen (pid, uid, st.st_dev, st.st_ino, 0, NULL, links[i].access);
    }
    int files = 0;
    for (size_t i = 0; i < fu_count; i++)
        files |= fu_names[i].space == FU_FILES && !fu_names[i].missing;
    snprintf (path, sizeof path, "/proc/%d/maps", (int) pid);
    if (files && (maps = fopen (path, "re"))) {
        dev_t last_device = 0;
        ino_t last_inode = 0;
        while (getline (&line, &room, maps) > 0) {
            unsigned major, minor;
            unsigned long long inode;
            if (sscanf (line, "%*s %*s %*s %x:%x %llu", &major, &minor, &inode) != 3 || !inode)
                continue;
            dev_t device = makedev (major, minor);
            if (device == last_device && (ino_t) inode == last_inode)
                continue;
            last_device = device;
            last_inode = (ino_t) inode;
            fu_seen (pid, uid, device, (ino_t) inode, 0, NULL, FU_MAP);
        }
        free (line);
        fclose (maps);
    }
    snprintf (path, sizeof path, "/proc/%d/fd", (int) pid);
    if ((fds = opendir (path))) {
        struct dirent *e;
        while ((e = readdir (fds))) {
            if (!isdigit ((unsigned char) e->d_name[0]))
                continue;
            snprintf (path, sizeof path, "/proc/%d/fd/%.20s", (int) pid, e->d_name);
            if (stat (path, &st) < 0)
                continue;
            ssize_t n = readlink (path, target, sizeof target - 1);
            target[n > 0 ? n : 0] = '\0';
            int access = lstat (path, &link) == 0 && (link.st_mode & S_IWUSR) ? FU_WRITE : 0;
            fu_seen (pid, uid, st.st_dev, st.st_ino, S_ISSOCK (st.st_mode), target, FU_FILE | access);
        }
        closedir (fds);
    }
}

static int
fu_pid_order (const void *a, const void *b)
{
    pid_t x = *(const pid_t *) a, y = *(const pid_t *) b;
    return x < y ? -1 : x > y;
}

static void
fu_processes (void)
{
    DIR *d = opendir ("/proc");
    struct dirent *e;
    pid_t *list = NULL, self = getpid ();
    size_t n = 0, room = 0;

    if (!d) {
        fprintf (stderr, "Cannot open /proc directory: %s\n", strerror (errno));
        fu_exit (1);
    }
    while ((e = readdir (d))) {
        char *end;
        long v = strtol (e->d_name, &end, 10);
        if (*end || v <= 0 || v > INT_MAX || (pid_t) v == self)
            continue;
        if (n == room) {
            room = room ? room * 2 : 256;
            list = xrealloc (list, room * sizeof *list);
        }
        list[n++] = (pid_t) v;
    }
    closedir (d);
    if (n)
        qsort (list, n, sizeof *list, fu_pid_order);
    for (size_t i = 0; i < n; i++)
        fu_process (list[i]);
    free (list);
}

/* What the kernel itself does with names: mounts and swap files. */
static void
fu_kernel (void)
{
    static const struct { const char *file, *what; int field; } tables[] = {
        { "/proc/fs/nfsd/exports", "knfsd", 1 }, { "/proc/swaps", "swap ", 1 },
        { "/proc/mounts", "mount", 2 }
    };
    for (int t = 0; t < 3; t++) {
        FILE *list = fopen (tables[t].file, "re");
        char *line = NULL;
        size_t room = 0;
        while (list && getline (&line, &room, list) > 0) {
            char *save, *word = strtok_r (line, " \t\n", &save);
            struct stat st;
            if (word && tables[t].field == 2)
                word = strtok_r (NULL, " \t\n", &save);
            if (!word || *word != '/' || stat (word, &st) < 0)
                continue;
            for (size_t i = 0; i < fu_count; i++) {
                struct fu_name *f = &fu_names[i];
                if (f->missing || f->space != FU_FILES || f->device != st.st_dev
                    || (!fu.mounts && f->inode != st.st_ino))
                    continue;
                /* Of several mounts of one file system the first is shown. */
                if (f->nusers && f->users[f->nusers - 1].kernel == tables[t].what)
                    continue;
                f->users = xrealloc (f->users, (f->nusers + 1) * sizeof *f->users);
                f->users[f->nusers++] = (struct fu_user) { .kernel = tables[t].what,
                                                           .command = savestring (word) };
            }
        }
        free (line);
        if (list)
            fclose (list);
    }
}

/* ---- the report ---- */

static void
fu_print_command (const char *s)
{
    for (; *s; s++)
        if (*s == '\\')
            fputs ("\\\\", stderr);
        else if ((unsigned char) *s > ' ' && (unsigned char) *s < 0x7f)
            putc (*s, stderr);
        else
            fprintf (stderr, "\\%03o", (unsigned char) *s);
}

static char *
fu_command (pid_t pid)
{
    char path[64], text[512], *from, *to;
    size_t n;
    FILE *f;

    snprintf (path, sizeof path, "/proc/%d/stat", (int) pid);
    if (!(f = fopen (path, "re")))
        return savestring ("???");
    n = fread (text, 1, sizeof text - 1, f);
    fclose (f);
    text[n] = '\0';
    from = strchr (text, '(');
    to = strrchr (text, ')');
    if (!from || !to || to < from)
        return savestring ("???");
    *to = '\0';
    return savestring (from + 1);
}

static void
fu_user_name (const struct fu_user *u, char *text, size_t room)
{
    struct passwd *pw = getpwuid (u->uid);
    if (pw)
        snprintf (text, room, "%s", pw->pw_name);
    else
        snprintf (text, room, "%u", (unsigned) u->uid);
}

static void
fu_report (struct fu_name *f)
{
    char user[64];
    size_t len = strlen (f->shown) + 1;

    if (!f->nusers && !fu.all)
        return;
    fprintf (stderr, "%s:", f->shown);
    if (f->missing)
        ;
    else if (fu.verbose) {
        if (!f->nusers)
            putc ('\n', stderr);
        else if (len > 20)
            fprintf (stderr, "\n%20s", "");
        else
            fprintf (stderr, "%*s", (int) (20 - len), "");
    } else if (len < 20)
        fprintf (stderr, "%*s", (int) (20 - len), "");
    for (size_t i = 0; i < f->nusers; i++) {
        struct fu_user *u = &f->users[i];
        int a = u->access;
        if (fu.verbose) {
            if (i)
                fprintf (stderr, "%20s", "");
            fu_user_name (u, user, sizeof user);
            fprintf (stderr, " %-8s ", user);
        }
        fflush (stderr);
        if (u->kernel)
            fputs ("kernel", stdout);
        else
            printf (" %5d", (int) u->pid);
        fflush (stdout);
        if (!fu.verbose) {
            if (a & FU_ROOT)
                putc ('r', stderr);
            if (a & FU_CWD)
                putc ('c', stderr);
            if (a & FU_EXE)
                putc ('e', stderr);
            if (a & FU_MAP && !(a & FU_EXE))
                putc ('m', stderr);
            if (fu.user) {
                fu_user_name (u, user, sizeof user);
                fprintf (stderr, "(%s)", user);
            }
            continue;
        }
        if (u->kernel)
            fprintf (stderr, " %s ", u->kernel);
        else
            fprintf (stderr, " %c%c%c%c%c ", a & FU_WRITE ? 'F' : a & FU_FILE ? 'f' : '.',
                     a & FU_ROOT ? 'r' : '.', a & FU_CWD ? 'c' : '.', a & FU_EXE ? 'e' : '.',
                     a & FU_MAP && !(a & FU_EXE) ? 'm' : '.');
        if (fu.user) {
            fu_user_name (u, user, sizeof user);
            fprintf (stderr, "(%s)", user);
        }
        if (!u->command)
            u->command = fu_command (u->pid);
        fu_print_command (u->command);
        putc ('\n', stderr);
    }
    if (!fu.verbose || f->missing)
        putc ('\n', stderr);
}

/* The number of processes that got the signal. */
static int
fu_kill (struct fu_name *f)
{
    int done = 0;
    for (size_t i = 0; i < f->nusers; i++) {
        struct fu_user *u = &f->users[i];
        if (u->kernel || (fu.writers && !(u->access & FU_WRITE)) || u->pid == getpid ())
            continue;
        if (fu.ask) {
            char *line = NULL;
            size_t room = 0;
            fprintf (stderr, "Kill process %d ? (y/N) ", (int) u->pid);
            fflush (stderr);
            int yes = getline (&line, &room, stdin) > 0 && (*line == 'y' || *line == 'Y');
            free (line);
            if (!yes)
                continue;
        }
        if (kill (u->pid, fu.signal) < 0)
            fprintf (stderr, "Could not kill process %d: %s\n", (int) u->pid, strerror (errno));
        else
            done++;
    }
    return done;
}

/* ---- options ---- */

static int
fu_signal (const char *name)
{
    if (isdigit ((unsigned char) *name))
        return atoi (name);
    if (!strncmp (name, "SIG", 3))
        name += 3;
    for (size_t i = 0; i < sizeof fu_signals / sizeof *fu_signals; i++)
        if (!strcmp (fu_signals[i].name, name))
            return fu_signals[i].number;
    fprintf (stderr, "%s: unknown signal; fuser -l lists signals.\n", name);
    fu_exit (1);
}

static void
fu_list_signals (void)
{
    int column = 0;
    for (size_t i = 0; i < sizeof fu_signals / sizeof *fu_signals; i++) {
        int n = (int) strlen (fu_signals[i].name);
        if (column + n + 1 > 80) {
            putchar ('\n');
            column = 0;
        }
        printf ("%s%s", column ? " " : "", fu_signals[i].name);
        column += n + 1;
    }
    putchar ('\n');
    fu_exit (0);
}

static void
fu_option (int c)
{
    switch (c) {
    case 'a': fu.all = 1; break;
    case 'c': case 'm': fu.mounts = 1; break;
    case 'f': break;
    case 'i': fu.ask = 1; break;
    case 'I': fu.by_inode = 1; break;
    case 'k': fu.kill = 1; break;
    case 'l': fu_list_signals (); break;
    case 'M': fu.only_mounts = 1; break;
    case 's': fu.silent = 1; break;
    case 'u': fu.user = 1; break;
    case 'v': fu.verbose = 1; break;
    case 'w': fu.writers = 1; break;
    case '4': fu.v4 = 1; break;
    case '6': fu.v6 = 1; break;
    case 'V':
        fputs ("fuser (bash-os), compatible with psmisc 23.7\n", stderr);
        fu_exit (0);
    }
}

static void
fu_main (int argc, char **argv)
{
    static const struct { const char *name; int c; } longs[] = {
        { "all", 'a' }, { "interactive", 'i' }, { "inode", 'I' }, { "kill", 'k' },
        { "list-signals", 'l' }, { "mount", 'm' }, { "ismountpoint", 'M' },
        { "namespace", 'n' }, { "silent", 's' }, { "user", 'u' }, { "verbose", 'v' },
        { "writeonly", 'w' }, { "version", 'V' }, { "ipv4", '4' }, { "ipv6", '6' }
    };
    int space = FU_FILES;
    char problem[256];

    prctl (PR_SET_NAME, "fuser");
    memset (&fu, 0, sizeof fu);
    fu.signal = SIGKILL;
    fu_names = xmalloc (((size_t) argc + 1) * sizeof *fu_names);
    memset (fu_names, 0, ((size_t) argc + 1) * sizeof *fu_names);
    fu_count = 0;
    for (int i = 1; i < argc; i++) {
        char *word = argv[i];
        const char *value = NULL;
        int wants = 0;
        if (*word != '-') {
            struct fu_name *f = &fu_names[fu_count++];
            size_t n = strlen (word);
            f->given = word;
            f->space = space;
            if (space == FU_FILES && n > 4 && (!strcmp (word + n - 4, "/tcp") || !strcmp (word + n - 4, "/udp"))
                && access (word, F_OK) < 0) {
                f->space = word[n - 3] == 't' ? FU_TCP : FU_UDP;
                word[n - 4] = '\0';
            }
            continue;
        }
        if (!strcmp (word, "--")) {
            break;
        }
        if (word[1] == '-') {
            size_t k = 0;
            while (k < sizeof longs / sizeof *longs && strcmp (longs[k].name, word + 2))
                k++;
            if (k == sizeof longs / sizeof *longs) {
                snprintf (problem, sizeof problem, "%s: Invalid option %s", argv[0], word);
                fu_usage (problem);
            }
            if (longs[k].c == 'n')
                wants = 1;
            else
                fu_option (longs[k].c);
        } else if (isdigit ((unsigned char) word[1]) && word[1] != '4' && word[1] != '6')
            fu.signal = fu_signal (word + 1);
        else
            for (char *s = word + 1; *s; s++) {
                if (*s == 'n') {
                    wants = 1;
                    break;
                }
                if (strchr ("acfiIklmMsuvwV46", *s)) {
                    if (isupper ((unsigned char) *s) && s == word + 1 && isupper ((unsigned char) s[1])) {
                        fu.signal = fu_signal (s);
                        break;
                    }
                    fu_option (*s);
                } else if (isupper ((unsigned char) *s)) {
                    fu.signal = fu_signal (word + 1);
                    break;
                } else {
                    snprintf (problem, sizeof problem, "%s: Invalid option %c", argv[0], *s);
                    fu_usage (problem);
                }
            }
        if (wants) {
            value = i + 1 < argc ? argv[++i] : NULL;
            if (!value)
                fu_usage ("Namespace option requires an argument.");
            if (!strcmp (value, "file"))
                space = FU_FILES;
            else if (!strcmp (value, "tcp"))
                space = FU_TCP;
            else if (!strcmp (value, "udp"))
                space = FU_UDP;
            else
                fu_usage ("Invalid namespace name");
        }
    }
    if (!fu_count)
        fu_usage ("No process specification given");
    if (fu.silent && fu.all)
        fu_usage ("all option cannot be used with silent option.");
    if (fu.v4 && fu.v6)
        fu_usage ("You cannot search for only IPv4 and only IPv6 sockets at the same time");
    if (fu.silent)
        fu.verbose = fu.user = 0;
    for (size_t i = 0; i < fu_count; i++)
        if (fu_names[i].space != FU_FILES && (fu.mounts || fu.only_mounts))
            fu_usage ("You can only use files with mountpoint options");
    for (size_t i = 0; i < fu_count; i++)
        if (fu_names[i].space == FU_FILES)
            fu_file (&fu_names[i]);
        else
            fu_net (&fu_names[i]);
    if (fu.verbose)
        fu_kernel ();
    fu_processes ();
    int any = 0;
    for (size_t i = 0; i < fu_count; i++)
        any |= fu_names[i].nusers > 0;
    if (!fu.silent) {
        if (fu.verbose && (any || fu.all))
            fprintf (stderr, "%20s USER        PID ACCESS COMMAND\n", "");
        for (size_t i = 0; i < fu_count; i++)
            fu_report (&fu_names[i]);
    }
    if (fu.kill) {
        any = 0;
        for (size_t i = 0; i < fu_count; i++)
            any |= fu_kill (&fu_names[i]) > 0;
    }
    fu_exit (any ? 0 : 1);
}

int
fuser_builtin (WORD_LIST *list)
{
    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("fuser"))
        return EXECUTION_SUCCESS;
    return bos_run_apart (list, fu_main);
}

char *fuser_doc[] = {
    "Tell which processes use files, file systems or sockets.",
    "",
    "Process numbers go to standard output and everything else to standard",
    "error. After a number, c is the current directory, e the program, r the",
    "root directory and m a mapped file.",
    "",
    "  -a, --all             list names that nothing uses, too",
    "  -i, --interactive     with -k, ask about each process",
    "  -I, --inode           compare files by inode only",
    "  -k, --kill            end the processes that use a name",
    "  -l, --list-signals    list the names of signals",
    "  -m, -c, --mount       any use of the file system or device of NAME",
    "  -M, --ismountpoint    only if NAME is a mount point",
    "  -n, --namespace SPACE what names are: file, tcp or udp",
    "  -s, --silent          print nothing",
    "  -SIGNAL               with -k, send this signal, not SIGKILL",
    "  -u, --user            add the names of users",
    "  -v, --verbose         show a table",
    "  -w, --writeonly       with -k, only processes that can write",
    "  -4, --ipv4            only IPv4 sockets",
    "  -6, --ipv6            only IPv6 sockets",
    "",
    "A socket is [LOCAL-PORT][,[REMOTE-HOST][,[REMOTE-PORT]]], with -n or as",
    "in 80/tcp. The status is 0 when something uses one of the names.",
    (char *) NULL
};

struct builtin fuser_struct = {
    "fuser", fuser_builtin, BUILTIN_ENABLED, fuser_doc,
    "fuser [OPTION]... [-SIGNAL] NAME...", 0
};
