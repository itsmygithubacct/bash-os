/* SPDX-License-Identifier: MIT */
/* lsfd: the files that processes have open. Written for bash-os from lsfd(1),
   proc(5), sock_diag(7), unix(7), vsock(7), the header files of Linux and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/unix_diag.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"
#include "table-filter.h"

#define S "<string>|"
#define N "<integer>|"
#define B "<boolean>|"
#define F "<float>|"
#define LF_COLUMNS(X) \
    X (AINODECLASS, "AINODECLASS", TT_RIGHT, S "class of an anonymous inode") \
    X (ASSOC, "ASSOC", TT_RIGHT, S "how the process uses the file") \
    X (BLKDRV, "BLKDRV", TT_RIGHT, S "driver of a block device") \
    X (MAP_ID, "BPF-MAP.ID", TT_RIGHT | TT_NUMBER, N "number of a bpf map") \
    X (MAP_TYPE, "BPF-MAP.TYPE", TT_RIGHT, S "type of a bpf map") \
    X (MAP_RAW, "BPF-MAP.TYPE.RAW", TT_RIGHT | TT_NUMBER, N "type of a bpf map, as a number") \
    X (BPF_NAME, "BPF.NAME", TT_RIGHT, S "name of a bpf object") \
    X (PROG_ID, "BPF-PROG.ID", TT_RIGHT | TT_NUMBER, N "number of a bpf program") \
    X (PROG_TAG, "BPF-PROG.TAG", TT_RIGHT, S "tag of a bpf program") \
    X (PROG_TYPE, "BPF-PROG.TYPE", TT_RIGHT, S "type of a bpf program") \
    X (PROG_RAW, "BPF-PROG.TYPE.RAW", TT_RIGHT | TT_NUMBER, N "type of a bpf program, as a number") \
    X (CHRDRV, "CHRDRV", TT_RIGHT, S "driver of a character device") \
    X (COMMAND, "COMMAND", TT_TRUNC, S "name of the process") \
    X (DELETED, "DELETED", TT_RIGHT | TT_NUMBER, B "the file has no name any more") \
    X (DEV, "DEV", TT_RIGHT, S "device that has the file") \
    X (DEVTYPE, "DEVTYPE", TT_RIGHT, S "blk, char or nodev") \
    X (ENDPOINTS, "ENDPOINTS", TT_LINES | TT_LIST, S "who is at the other end") \
    X (EVENTFD_ID, "EVENTFD.ID", TT_RIGHT | TT_NUMBER, N "number of an eventfd") \
    X (TFDS, "EVENTPOLL.TFDS", TT_LINES | TT_LIST | TT_NUMBER, S "descriptors that an eventpoll watches") \
    X (FD, "FD", TT_RIGHT | TT_NUMBER, N "file descriptor") \
    X (FLAGS, "FLAGS", TT_RIGHT, S "flags of the open file") \
    X (FUID, "FUID", TT_RIGHT | TT_NUMBER, N "user number of the file's owner") \
    X (LADDR4, "INET.LADDR", TT_RIGHT, S "local IPv4 address") \
    X (RADDR4, "INET.RADDR", TT_RIGHT, S "remote IPv4 address") \
    X (LADDR6, "INET6.LADDR", TT_RIGHT, S "local IPv6 address") \
    X (RADDR6, "INET6.RADDR", TT_RIGHT, S "remote IPv6 address") \
    X (INODE, "INODE", TT_RIGHT | TT_NUMBER, N "inode number") \
    X (INOTIFY, "INOTIFY.INODES", TT_LINES | TT_LIST, S "inodes that inotify watches, with their file systems") \
    X (INOTIFY_RAW, "INOTIFY.INODES.RAW", TT_LINES | TT_LIST, S "inodes that inotify watches, with device numbers") \
    X (KNAME, "KNAME", TT_TRUNC, S "name of the file as the kernel gives it") \
    X (KTHREAD, "KTHREAD", TT_RIGHT | TT_NUMBER, B "a thread of the kernel") \
    X (MAJMIN, "MAJ:MIN", TT_RIGHT, S "number of the device, or of the one with the file") \
    X (MAPLEN, "MAPLEN", TT_RIGHT | TT_NUMBER, N "length of a mapping in pages") \
    X (MISCDEV, "MISCDEV", TT_RIGHT, S "name of a misc device") \
    X (MNTID, "MNTID", TT_RIGHT | TT_NUMBER, N "mount number") \
    X (MODE, "MODE", TT_RIGHT, S "access: rwx") \
    X (NAME, "NAME", TT_TRUNC, S "name of the file, or what is known of it") \
    X (NL_GROUPS, "NETLINK.GROUPS", TT_RIGHT | TT_NUMBER, N "groups of a netlink socket") \
    X (NL_LPORT, "NETLINK.LPORT", TT_RIGHT | TT_NUMBER, N "port of a netlink socket") \
    X (NL_PROTOCOL, "NETLINK.PROTOCOL", TT_RIGHT, S "protocol of a netlink socket") \
    X (NLINK, "NLINK", TT_RIGHT | TT_NUMBER, N "number of names of the file") \
    X (NS_NAME, "NS.NAME", TT_RIGHT, S "a namespace: TYPE:[INODE]") \
    X (NS_TYPE, "NS.TYPE", TT_RIGHT, S "type of a namespace") \
    X (OWNER, "OWNER", TT_RIGHT, S "owner of the file") \
    X (PK_IFACE, "PACKET.IFACE", TT_RIGHT, S "interface of a packet socket") \
    X (PK_PROTOCOL, "PACKET.PROTOCOL", TT_RIGHT, S "protocol of a packet socket") \
    X (PARTITION, "PARTITION", TT_RIGHT, S "block device that has the file") \
    X (PID, "PID", TT_RIGHT | TT_NUMBER, N "process number") \
    X (PIDFD_COMM, "PIDFD.COMM", 0, S "name of the process of a pidfd") \
    X (PIDFD_NSPID, "PIDFD.NSPID", 0, S "numbers of that process in its namespaces") \
    X (PIDFD_PID, "PIDFD.PID", TT_RIGHT | TT_NUMBER, N "number of the process of a pidfd") \
    X (PING_ID, "PING.ID", TT_RIGHT | TT_NUMBER, N "id of a ping socket") \
    X (POS, "POS", TT_RIGHT | TT_NUMBER, N "position in the file") \
    X (PTMX, "PTMX.TTY-INDEX", TT_RIGHT | TT_NUMBER, N "number of the terminal of a ptmx") \
    X (RAW_PROTOCOL, "RAW.PROTOCOL", TT_RIGHT | TT_NUMBER, N "protocol of a raw socket") \
    X (RDEV, "RDEV", TT_RIGHT, S "number of a device file") \
    X (SIGMASK, "SIGNALFD.MASK", TT_RIGHT, S "signals of a signalfd") \
    X (SIZE, "SIZE", TT_RIGHT | TT_NUMBER, N "size of the file") \
    X (LISTENING, "SOCK.LISTENING", TT_RIGHT | TT_NUMBER, B "a socket that listens") \
    X (NETNS, "SOCK.NETNS", TT_RIGHT | TT_NUMBER, N "network namespace of a socket") \
    X (PROTONAME, "SOCK.PROTONAME", TT_RIGHT, S "protocol of a socket") \
    X (SHUTDOWN, "SOCK.SHUTDOWN", TT_RIGHT, S "directions of a socket that are open: [-r?][-w?]") \
    X (STATE, "SOCK.STATE", TT_RIGHT, S "state of a socket") \
    X (SOCKTYPE, "SOCK.TYPE", TT_RIGHT, S "type of a socket") \
    X (SOURCE, "SOURCE", TT_RIGHT, S "file system, block device or device") \
    X (STTYPE, "STTYPE", TT_RIGHT, S "type of the file") \
    X (TCP_L, "TCP.LADDR", TT_RIGHT, S "local TCP address and port") \
    X (TCP_R, "TCP.RADDR", TT_RIGHT, S "remote TCP address and port") \
    X (TCP_LP, "TCP.LPORT", TT_RIGHT | TT_NUMBER, N "local TCP port") \
    X (TCP_RP, "TCP.RPORT", TT_RIGHT | TT_NUMBER, N "remote TCP port") \
    X (TID, "TID", TT_RIGHT | TT_NUMBER, N "thread number") \
    X (CLOCKID, "TIMERFD.CLOCKID", TT_RIGHT, S "clock of a timerfd") \
    X (INTERVAL, "TIMERFD.INTERVAL", TT_RIGHT | TT_NUMBER, F "interval of a timerfd") \
    X (REMAINING, "TIMERFD.REMAINING", TT_RIGHT | TT_NUMBER, F "time until a timerfd expires") \
    X (TUN, "TUN.IFACE", TT_RIGHT, S "interface of a tun device") \
    X (TYPE, "TYPE", TT_RIGHT, S "type of the file, socket or anonymous inode") \
    X (UDP_L, "UDP.LADDR", TT_RIGHT, S "local UDP address and port") \
    X (UDP_R, "UDP.RADDR", TT_RIGHT, S "remote UDP address and port") \
    X (UDP_LP, "UDP.LPORT", TT_RIGHT | TT_NUMBER, N "local UDP port") \
    X (UDP_RP, "UDP.RPORT", TT_RIGHT | TT_NUMBER, N "remote UDP port") \
    X (LITE_L, "UDPLITE.LADDR", TT_RIGHT, S "local UDP-Lite address and port") \
    X (LITE_R, "UDPLITE.RADDR", TT_RIGHT, S "remote UDP-Lite address and port") \
    X (LITE_LP, "UDPLITE.LPORT", TT_RIGHT | TT_NUMBER, N "local UDP-Lite port") \
    X (LITE_RP, "UDPLITE.RPORT", TT_RIGHT | TT_NUMBER, N "remote UDP-Lite port") \
    X (UID, "UID", TT_RIGHT | TT_NUMBER, N "user number of the process") \
    X (UNIX_PATH, "UNIX.PATH", 0, S "path of a UNIX socket") \
    X (USER, "USER", TT_RIGHT, S "user of the process") \
    X (VS_L, "VSOCK.LADDR", TT_RIGHT, S "local address of a VSOCK socket") \
    X (VS_R, "VSOCK.RADDR", TT_RIGHT, S "remote address of a VSOCK socket") \
    X (VS_LCID, "VSOCK.LCID", TT_RIGHT | TT_NUMBER, N "local VSOCK context") \
    X (VS_RCID, "VSOCK.RCID", TT_RIGHT | TT_NUMBER, N "remote VSOCK context") \
    X (VS_LP, "VSOCK.LPORT", TT_RIGHT | TT_NUMBER, N "local VSOCK port") \
    X (VS_RP, "VSOCK.RPORT", TT_RIGHT | TT_NUMBER, N "remote VSOCK port") \
    X (XMODE, "XMODE", TT_RIGHT, S "MODE, deleted, locked and watched: rwxD[Ll]m")

#define X(id, name, flags, help) LF_##id,
enum { LF_COLUMNS (X) LF_COUNT };
#undef X
#define X(id, name, flags, help) { name, 0, flags, help },
static const struct lo_col lf_cols[LF_COUNT] = { LF_COLUMNS (X) };
#undef X
#undef S
#undef N
#undef B
#undef F

/* What is known of a file besides its attributes. */
typedef struct lf_fact { struct lf_fact *next; int column; char text[]; } lf_fact;

typedef struct lf_socket {
    struct lf_socket *next;
    ino_t inode, peer;
    int family, listening, shut;        /* shut: -1 unknown, bits of RCV_SHUTDOWN */
    int remote;                         /* has an address at the other end */
    lf_fact *facts;
} lf_socket;

typedef struct {
    int pid, tid, kthread;
    uid_t uid;
    char *command;
} lf_process;

enum { LF_R = 4, LF_W = 2, LF_X = 1 };
enum { LK_FILE, LK_FIFO, LK_EVENTFD, LK_MQUEUE, LK_PTMX, LK_PTS, LK_UNIX };

typedef struct lf_file {
    const lf_process *process;
    const char *assoc;                  /* NULL for a descriptor */
    int fd;
    char *name;                         /* the link, or NULL */
    const char *call;                   /* the system call that failed */
    int error;
    mode_t mode;
    nlink_t nlink;
    uid_t owner;
    dev_t dev, rdev;
    ino_t inode;
    off_t size;
    uint64_t position, length;
    unsigned flags;
    int access, mount;
    char lock, watched, mapped;
    char *protocol;                     /* of a socket */
    lf_socket *socket;
    lf_fact *facts;
    int kind;                           /* LK_*, with KEY for the other ends */
    uint64_t key;
    struct lf_file *same;               /* the next one with a hash */
} lf_file;

typedef struct { dev_t dev; char *name; } lf_device;
typedef struct { lf_device *d; size_t count; } lf_devices;
typedef struct { char *name; unsigned major, first, last; } lf_driver;
typedef struct { char *name; struct tf filter; char *text; uint64_t value; } lf_counter;
typedef struct { const lf_file *file; char *text[LF_COUNT]; char known[LF_COUNT]; } lf_line;

static struct {
    lf_file **file;
    size_t files, room;
    lf_devices systems, partitions, misc;
    lf_driver *driver;                  /* of terminals */
    size_t drivers;
    char *character[512], *block[512];  /* names by major number */
    dev_t anonymous, sockets;
    lf_socket *socket[4096];
    ino_t *netns, *mntns;
    size_t netnss, mntnss;
    int threads;
    lf_file **hash;
    size_t hashes;
    struct tf filter;
    int filtered, inet4, inet6;
} lf;

static WORD_LIST *lf_words;
static const char *lf_prog;

/* ---- small things ---- */

__attribute__ ((format (printf, 1, 2))) static char *
lf_format (const char *format, ...)
{
    char *s = NULL;
    va_list ap;
    va_start (ap, format);
    int n = vasprintf (&s, format, ap);
    va_end (ap);
    return n < 0 ? NULL : s;
}

__attribute__ ((format (printf, 3, 4))) static void
lf_fact_add (lf_fact **to, int column, const char *format, ...)
{
    va_list ap;
    va_start (ap, format);
    int n = vsnprintf (NULL, 0, format, ap);
    va_end (ap);
    if (n < 0)
        return;
    lf_fact *f = xmalloc (sizeof *f + (size_t) n + 1);
    va_start (ap, format);
    vsnprintf (f->text, (size_t) n + 1, format, ap);
    va_end (ap);
    f->column = column;
    f->next = *to;
    *to = f;
}

static const char *
lf_fact_get (const lf_fact *f, int column)
{
    for (; f; f = f->next)
        if (f->column == column)
            return f->text;
    return NULL;
}

static const char *
lf_known (const lf_file *f, int column)
{
    const char *s = lf_fact_get (f->facts, column);
    return s || !f->socket ? s : lf_fact_get (f->socket->facts, column);
}

static const char *
lf_errno_name (int error)
{
    static const struct { int error; const char *name; } all[] = {
        { EPERM, "EPERM" }, { ENOENT, "ENOENT" }, { ESRCH, "ESRCH" }, { EINTR, "EINTR" }, { EIO, "EIO" }, { ENXIO, "ENXIO" },
        { EBADF, "EBADF" }, { ENOMEM, "ENOMEM" }, { EACCES, "EACCES" }, { ENODEV, "ENODEV" }, { ENOTDIR, "ENOTDIR" },
        { EINVAL, "EINVAL" }, { ENAMETOOLONG, "ENAMETOOLONG" }, { ELOOP, "ELOOP" }, { EOVERFLOW, "EOVERFLOW" },
        { ENOTCONN, "ENOTCONN" }, { ETIMEDOUT, "ETIMEDOUT" }, { EHOSTDOWN, "EHOSTDOWN" }, { ESTALE, "ESTALE" },
        { EREMOTEIO, "EREMOTEIO" }
    };
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        if (all[i].error == error)
            return all[i].name;
    return "unknown";
}

/* ---- the names of devices and file systems ---- */

static const char *
lf_device_name (const lf_devices *all, dev_t dev)
{
    for (size_t i = 0; i < all->count; i++)
        if (all->d[i].dev == dev)
            return all->d[i].name;
    return NULL;
}

static void
lf_device_add (lf_devices *all, dev_t dev, const char *name)
{
    if (lf_device_name (all, dev))
        return;
    all->d = xrealloc (all->d, (all->count + 1) * sizeof *all->d);
    all->d[all->count++] = (lf_device) { dev, strdup (name) };
}

/* The types of the file systems in the mount namespace of the process DIR. */
static void
lf_mounts (const char *dir)
{
    char path[300], *line = NULL;
    size_t room = 0;
    snprintf (path, sizeof path, "%s/mountinfo", dir);
    FILE *f = fopen (path, "re");
    while (f && getline (&line, &room, f) >= 0) {
        unsigned major, minor;
        char *type = strstr (line, " - ");
        if (!type || sscanf (line, "%*s %*s %u:%u", &major, &minor) != 2 || major)
            continue;
        type += 3;
        type[strcspn (type, " \n")] = '\0';
        lf_device_add (&lf.systems, makedev (0, minor), type);
    }
    if (f)
        fclose (f);
    free (line);
}

static void
lf_descriptor_device (int fd, const char *name, dev_t *dev)
{
    struct stat st;
    if (fd < 0)
        return;
    if (!fstat (fd, &st)) {
        lf_device_add (&lf.systems, st.st_dev, name);
        if (dev)
            *dev = st.st_dev;
    }
    close (fd);
}

static void
lf_devices_read (void)
{
    char *line = NULL, name[256], first[256];
    size_t room = 0;
    int pipes[2], blocks = 0;
    unsigned major, minor, last;
    if (!pipe2 (pipes, O_CLOEXEC)) {
        lf_descriptor_device (pipes[0], "pipefs", NULL);
        close (pipes[1]);
    }
    lf_descriptor_device (socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), "sockfs", &lf.sockets);
    lf_descriptor_device (epoll_create1 (EPOLL_CLOEXEC), "anon_inodefs", &lf.anonymous);
    lf_descriptor_device (open ("/proc/self/ns/user", O_RDONLY | O_CLOEXEC), "nsfs", NULL);
    lf_mounts ("/proc/self");

    FILE *f = fopen ("/proc/devices", "re");
    while (f && getline (&line, &room, f) >= 0) {
        if (!strncmp (line, "Block", 5))
            blocks = 1;
        else if (sscanf (line, "%u %255s", &major, name) == 2 && major < 512) {
            char **to = blocks ? &lf.block[major] : &lf.character[major];
            if (!*to)
                *to = strdup (name);
        }
    }
    if (f)
        fclose (f);
    f = fopen ("/proc/misc", "re");
    while (f && getline (&line, &room, f) >= 0)
        if (sscanf (line, "%u %255s", &minor, name) == 2)
            lf_device_add (&lf.misc, makedev (10, minor), name);
    if (f)
        fclose (f);
    f = fopen ("/proc/partitions", "re");
    while (f && getline (&line, &room, f) >= 0)
        if (sscanf (line, "%u %u %*u %255s", &major, &minor, name) == 3)
            lf_device_add (&lf.partitions, makedev (major, minor), name);
    if (f)
        fclose (f);
    f = fopen ("/proc/tty/drivers", "re");
    while (f && getline (&line, &room, f) >= 0) {
        int n = sscanf (line, "%*s %255s %u %u-%u", first, &major, &minor, &last);
        if (n < 3)
            continue;
        lf.driver = xrealloc (lf.driver, (lf.drivers + 1) * sizeof *lf.driver);
        const char *s = strncmp (first, "/dev/", 5) ? first : first + 5;
        lf.driver[lf.drivers++] = (lf_driver) { strdup (s), major, minor, n == 4 ? last : minor };
    }
    if (f)
        fclose (f);
    free (line);
}

/* The block device or the numbers of DEV. */
static char *
lf_partition (dev_t dev)
{
    const char *s = lf_device_name (&lf.partitions, dev);
    return s ? strdup (s) : lf_format ("%u:%u", major (dev), minor (dev));
}

static char *
lf_source (const lf_file *f)
{
    unsigned a = major (f->rdev), i = minor (f->rdev);
    const char *s;
    if (f->error)
        return lf_format ("%s:%s", f->call, lf_errno_name (f->error));
    if (S_ISBLK (f->mode)) {
        if ((s = lf_device_name (&lf.partitions, f->rdev)))
            return strdup (s);
        return a < 512 && lf.block[a] ? lf_format ("%s:%u", lf.block[a], i) : lf_format ("%u:%u", a, i);
    }
    if (S_ISCHR (f->mode)) {
        if (a == 10 && (s = lf_device_name (&lf.misc, f->rdev)))
            return lf_format ("misc:%s", s);
        for (size_t d = 0; d < lf.drivers; d++) {
            const lf_driver *t = &lf.driver[d];
            if (t->major == a && t->first <= i && i <= t->last)
                return t->first == t->last ? strdup (t->name) : lf_format ("%s:%u", t->name, i);
        }
        return a < 512 && lf.character[a] ? lf_format ("%s:%u", lf.character[a], i) : lf_format ("%u:%u", a, i);
    }
    if (f->name && !strncmp (f->name, "anon_inode:", 11))
        return strdup ("anon_inodefs");
    if (!major (f->dev) && (s = lf_device_name (&lf.systems, f->dev)))
        return strdup (s);
    return lf_partition (f->dev);
}

/* ---- sockets ---- */

static lf_socket *
lf_socket_find (ino_t inode)
{
    lf_socket *s = inode ? lf.socket[inode % 4096] : NULL;
    while (s && s->inode != inode)
        s = s->next;
    return s;
}

static lf_socket *
lf_socket_add (ino_t inode, int family, ino_t netns)
{
    if (!inode || lf_socket_find (inode))
        return NULL;
    lf_socket *s = xmalloc (sizeof *s);
    memset (s, 0, sizeof *s);
    s->inode = inode;
    s->family = family;
    s->shut = -1;
    s->next = lf.socket[inode % 4096];
    lf.socket[inode % 4096] = s;
    lf_fact_add (&s->facts, LF_NETNS, "%ju", (uintmax_t) netns);
    return s;
}

/* "0100007F:1F90" as /proc/net has it: words in the order of the machine. */
static int
lf_address (const char *s, int six, char *text, size_t room, unsigned *port)
{
    uint32_t word[4] = { 0 };
    int n = six ? sscanf (s, "%8x%8x%8x%8x:%x", &word[0], &word[1], &word[2], &word[3], port) : sscanf (s, "%8x:%x", &word[0], port);
    return n == (six ? 5 : 2) && inet_ntop (six ? AF_INET6 : AF_INET, word, text, (socklen_t) room) ? 0 : -1;
}

enum { LP_TCP, LP_UDP, LP_LITE, LP_RAW, LP_PING };

static void
lf_inet (const char *dir, const char *file, int protocol, int six, ino_t netns)
{
    static const char *const states[] = { "unknown", "established", "syn-sent", "syn-recv", "fin-wait1", "fin-wait2", "time-wait",
                                          "close", "close-wait", "last-ack", "listen", "closing", "new-syn-recv" };
    static const int columns[][4] = { { LF_TCP_L, LF_TCP_R, LF_TCP_LP, LF_TCP_RP }, { LF_UDP_L, LF_UDP_R, LF_UDP_LP, LF_UDP_RP },
                                      { LF_LITE_L, LF_LITE_R, LF_LITE_LP, LF_LITE_RP } };
    char path[300], *line = NULL, from[80], to[80], a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
    size_t room = 0;
    snprintf (path, sizeof path, "%s/net/%s%s", dir, file, six ? "6" : "");
    FILE *f = fopen (path, "re");
    while (f && getline (&line, &room, f) >= 0) {
        unsigned state, lport, rport;
        uintmax_t inode;
        if (sscanf (line, " %*[0-9]: %79s %79s %x %*s %*s %*s %*s %*s %ju", from, to, &state, &inode) != 4
            || lf_address (from, six, a, sizeof a, &lport) || lf_address (to, six, b, sizeof b, &rport))
            continue;
        lf_socket *s = lf_socket_add ((ino_t) inode, six ? AF_INET6 : AF_INET, netns);
        if (!s)
            continue;
        if (state >= sizeof states / sizeof *states)
            state = 0;
        s->listening = protocol == LP_TCP && state == 10;
        lf_fact_add (&s->facts, LF_STATE, "%s", states[state]);
        lf_fact_add (&s->facts, LF_SOCKTYPE, "%s", protocol == LP_TCP ? "stream" : protocol == LP_RAW ? "raw" : "dgram");
        lf_fact_add (&s->facts, six ? LF_LADDR6 : LF_LADDR4, "%s", a);
        lf_fact_add (&s->facts, six ? LF_RADDR6 : LF_RADDR4, "%s", b);
        int none = !strcmp (b, six ? "::" : "0.0.0.0");
        if (protocol <= LP_LITE) {
            const char *l = six ? "[" : "", *r = six ? "]" : "";
            lf_fact_add (&s->facts, columns[protocol][0], "%s%s%s:%u", l, a, r, lport);
            lf_fact_add (&s->facts, columns[protocol][1], "%s%s%s:%u", l, b, r, rport);
            lf_fact_add (&s->facts, columns[protocol][2], "%u", lport);
            lf_fact_add (&s->facts, columns[protocol][3], "%u", rport);
            none = none && !rport;
        } else
            lf_fact_add (&s->facts, protocol == LP_RAW ? LF_RAW_PROTOCOL : LF_PING_ID, "%u", lport);
        s->remote = !none && !s->listening;
    }
    if (f)
        fclose (f);
    free (line);
}

static void
lf_unix (const char *dir, ino_t netns)
{
    static const char *const states[] = { "free", "unconnected", "connecting", "connected", "disconnecting" };
    char path[300], *line = NULL;
    size_t room = 0;
    snprintf (path, sizeof path, "%s/net/unix", dir);
    FILE *f = fopen (path, "re");
    while (f && getline (&line, &room, f) >= 0) {
        unsigned flags, type, state;
        uintmax_t inode;
        int end = 0;
        if (sscanf (line, "%*x: %*x %*x %x %x %x %ju%n", &flags, &type, &state, &inode, &end) != 4)
            continue;
        lf_socket *s = lf_socket_add ((ino_t) inode, AF_UNIX, netns);
        if (!s)
            continue;
        s->listening = (flags & 0x10000) != 0;
        lf_fact_add (&s->facts, LF_STATE, "%s", s->listening ? "listen" : state < 5 ? states[state] : "unknown");
        lf_fact_add (&s->facts, LF_SOCKTYPE, "%s", type == SOCK_STREAM ? "stream" : type == SOCK_DGRAM ? "dgram"
                     : type == SOCK_SEQPACKET ? "seqpacket" : "unknown");
        line[strcspn (line, "\n")] = '\0';
        if (line[end] == ' ' && line[end + 1])
            lf_fact_add (&s->facts, LF_UNIX_PATH, "%s", line + end + 1);
    }
    if (f)
        fclose (f);
    free (line);
}

static void
lf_netlink (const char *dir, ino_t netns)
{
    static const char *const names[] = { "route", "unused", "usersock", "firewall", "sock_diag", "nflog", "xfrm", "selinux", "iscsi",
                                         "audit", "fib_lookup", "connector", "netfilter", "ip6_fw", "dnrtmsg", "kobject_uevent",
                                         "generic", "", "scsitransport", "ecryptfs", "rdma", "crypto", "smc" };
    char path[300], *line = NULL;
    size_t room = 0;
    snprintf (path, sizeof path, "%s/net/netlink", dir);
    FILE *f = fopen (path, "re");
    while (f && getline (&line, &room, f) >= 0) {
        unsigned protocol, port, groups;
        uintmax_t inode;
        if (sscanf (line, "%*x %u %u %x %*s %*s %*s %*s %*s %ju", &protocol, &port, &groups, &inode) != 4)
            continue;
        lf_socket *s = lf_socket_add ((ino_t) inode, AF_NETLINK, netns);
        if (!s)
            continue;
        if (protocol < sizeof names / sizeof *names && *names[protocol])
            lf_fact_add (&s->facts, LF_NL_PROTOCOL, "%s", names[protocol]);
        else
            lf_fact_add (&s->facts, LF_NL_PROTOCOL, "unknown(%u)", protocol);
        lf_fact_add (&s->facts, LF_NL_LPORT, "%u", port);
        lf_fact_add (&s->facts, LF_NL_GROUPS, "%u", groups);
        lf_fact_add (&s->facts, LF_SOCKTYPE, "raw");
    }
    if (f)
        fclose (f);
    free (line);
}

static void
lf_packet (const char *dir, ino_t netns, int fd)
{
    static const struct { unsigned short number; const char *name; } names[] = {
    { 0x0001, "802_3" }, { 0x0002, "ax25" }, { 0x0003, "all" }, { 0x0004, "802_2" }, { 0x0005, "snap" },
    { 0x0006, "ddcmp" }, { 0x0007, "wan_ppp" }, { 0x0008, "ppp_mp" }, { 0x0009, "localtalk" }, { 0x000c, "can" },
    { 0x000d, "canfd" }, { 0x000e, "canxl" }, { 0x0010, "ppptalk" }, { 0x0011, "tr_802_2" }, { 0x0015, "mobitex" },
    { 0x0016, "control" }, { 0x0017, "irda" }, { 0x0018, "econet" }, { 0x0019, "hdlc" }, { 0x001a, "arcnet" },
    { 0x001b, "dsa" }, { 0x001c, "trailer" }, { 0x0060, "loop" }, { 0x00f5, "phonet" }, { 0x00f6, "ieee802154" },
    { 0x00f7, "caif" }, { 0x00f8, "xdsa" }, { 0x00f9, "map" }, { 0x00fa, "mctp" }, { 0x0200, "pup" },
    { 0x0201, "pupat" }, { 0x0600, "802_3_min" }, { 0x0800, "ip" }, { 0x0805, "x25" }, { 0x0806, "arp" },
    { 0x0a00, "ieeepup" }, { 0x0a01, "ieeepupat" }, { 0x22eb, "erspan2" }, { 0x22f0, "tsn" }, { 0x4305, "batman" },
    { 0x6000, "dec" }, { 0x6001, "dna_dl" }, { 0x6002, "dna_rc" }, { 0x6003, "dna_rt" }, { 0x6004, "lat" },
    { 0x6005, "diag" }, { 0x6006, "cust" }, { 0x6007, "sca" }, { 0x6558, "teb" }, { 0x8035, "rarp" },
    { 0x809b, "atalk" }, { 0x80f3, "aarp" }, { 0x8100, "8021q" }, { 0x8137, "ipx" }, { 0x86dd, "ipv6" },
    { 0x8808, "pause" }, { 0x8809, "slow" }, { 0x883e, "wccp" }, { 0x8847, "mpls_uc" }, { 0x8848, "mpls_mc" },
    { 0x884c, "atmmpoa" }, { 0x8863, "ppp_disc" }, { 0x8864, "ppp_ses" }, { 0x886c, "link_ctl" },
    { 0x8884, "atmfate" }, { 0x888e, "pae" }, { 0x8892, "profinet" }, { 0x8899, "realtek" }, { 0x88a2, "aoe" },
    { 0x88a4, "ethercat" }, { 0x88a8, "8021ad" }, { 0x88b5, "802_ex1" }, { 0x88be, "erspan" }, { 0x88c7, "preauth" },
    { 0x88ca, "tipc" }, { 0x88cc, "lldp" }, { 0x88e3, "mrp" }, { 0x88e5, "macsec" }, { 0x88e7, "8021ah" },
    { 0x88f5, "mvrp" }, { 0x88f7, "1588" }, { 0x88f8, "ncsi" }, { 0x88fb, "prp" }, { 0x8902, "cfm" },
    { 0x8906, "fcoe" }, { 0x890d, "tdls" }, { 0x8914, "fip" }, { 0x8915, "iboe" }, { 0x8917, "80221" },
    { 0x892f, "hsr" }, { 0x894f, "nsh" }, { 0x9000, "loopback" }, { 0x9100, "qinq1" }, { 0x9200, "qinq2" },
    { 0x9300, "qinq3" }, { 0xdada, "edsa" }, { 0xdadb, "dsa_8021q" }, { 0xe001, "dsa_a5psw" }, { 0xed3e, "ife" },
    { 0xfbfb, "af_iucv" }
    };
    char path[300], *line = NULL;
    size_t room = 0;
    snprintf (path, sizeof path, "%s/net/packet", dir);
    FILE *f = fopen (path, "re");
    while (f && getline (&line, &room, f) >= 0) {
        unsigned type, protocol;
        int device;
        uintmax_t inode;
        struct ifreq r = { 0 };
        if (sscanf (line, "%*x %*d %u %x %d %*s %*s %*s %ju", &type, &protocol, &device, &inode) != 4)
            continue;
        lf_socket *s = lf_socket_add ((ino_t) inode, AF_PACKET, netns);
        if (!s)
            continue;
        lf_fact_add (&s->facts, LF_SOCKTYPE, "%s", type == SOCK_RAW ? "raw" : type == SOCK_DGRAM ? "dgram"
                     : type == SOCK_PACKET ? "packet" : "unknown");
        r.ifr_ifindex = device;
        if (device && fd >= 0 && !ioctl (fd, SIOCGIFNAME, &r))
            lf_fact_add (&s->facts, LF_PK_IFACE, "%.*s", IFNAMSIZ, r.ifr_name);
        const char *name = NULL;
        for (size_t i = 0; protocol && i < sizeof names / sizeof *names && !name; i++)
            if (names[i].number == protocol)
                name = names[i].name;
        if (name)
            lf_fact_add (&s->facts, LF_PK_PROTOCOL, "%s", name);
        else if (protocol)
            lf_fact_add (&s->facts, LF_PK_PROTOCOL, "unknown");
    }
    if (f)
        fclose (f);
    free (line);
}

/* Ask the kernel through FD for all sockets of a family; ANSWER gets each one. */
static void
lf_ask (int fd, const void *request, size_t size, void (*answer) (const struct nlmsghdr *, ino_t), ino_t netns)
{
    static _Alignas (struct nlmsghdr) char buffer[32768];
    struct { struct nlmsghdr h; char body[64]; } ask;
    memset (&ask, 0, sizeof ask);
    ask.h.nlmsg_len = (uint32_t) (sizeof ask.h + size);
    ask.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    ask.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    memcpy (ask.body, request, size);
    if (send (fd, &ask, ask.h.nlmsg_len, 0) < 0)
        return;
    for (;;) {
        ssize_t n = recv (fd, buffer, sizeof buffer, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return;
        int left = (int) n;
        for (const struct nlmsghdr *h = (const struct nlmsghdr *) buffer; NLMSG_OK (h, left); h = NLMSG_NEXT (h, left)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
                return;
            if (h->nlmsg_type == SOCK_DIAG_BY_FAMILY)
                answer (h, netns);
        }
    }
}

static void
lf_unix_answer (const struct nlmsghdr *h, ino_t netns)
{
    const struct unix_diag_msg *m = NLMSG_DATA (h);
    (void) netns;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof *m))
        return;
    lf_socket *s = lf_socket_find (m->udiag_ino);
    if (!s)
        return;
    size_t left = h->nlmsg_len - NLMSG_LENGTH (sizeof *m);
    const char *p = (const char *) m + NLMSG_ALIGN (sizeof *m);
    while (left >= sizeof (struct nlattr)) {
        const struct nlattr *a = (const struct nlattr *) p;
        size_t step = NLA_ALIGN (a->nla_len);
        if (a->nla_len < sizeof *a || a->nla_len > left)
            break;
        if (a->nla_type == UNIX_DIAG_PEER && a->nla_len >= NLA_HDRLEN + 4)
            s->peer = *(const uint32_t *) (p + NLA_HDRLEN);
        if (a->nla_type == UNIX_DIAG_SHUTDOWN && a->nla_len >= NLA_HDRLEN + 1)
            s->shut = *(const unsigned char *) (p + NLA_HDRLEN);
        if (step >= left)
            break;
        p += step;
        left -= step;
    }
}

/* linux/vm_sockets_diag.h, which older header files do not have. */
struct lf_vsock_ask { uint8_t family, protocol; uint16_t pad; uint32_t states, inode, show, cookie[2]; };
struct lf_vsock { uint8_t family, type, state, shut; uint32_t from, from_port, to, to_port, inode, cookie[2]; };

static char *
lf_vsock_address (uint32_t cid, uint32_t port)
{
    char a[24], b[24];
    snprintf (a, sizeof a, "%u", cid);
    snprintf (b, sizeof b, "%u", port);
    return lf_format ("%s:%s", cid == UINT32_MAX ? "*" : cid == 0 ? "hypervisor" : cid == 1 ? "local" : cid == 2 ? "host" : a,
                      port == UINT32_MAX ? "*" : b);
}

static void
lf_vsock_answer (const struct nlmsghdr *h, ino_t netns)
{
    static const char *const states[] = { "unknown", "established", "syn-sent", "syn-recv", "fin-wait1", "fin-wait2", "time-wait",
                                          "close", "close-wait", "last-ack", "listen", "closing" };
    const struct lf_vsock *m = NLMSG_DATA (h);
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof *m))
        return;
    lf_socket *s = lf_socket_add (m->inode, AF_VSOCK, netns);
    if (!s)
        return;
    char *from = lf_vsock_address (m->from, m->from_port), *to = lf_vsock_address (m->to, m->to_port);
    s->listening = m->state == 10;
    s->remote = !s->listening;
    lf_fact_add (&s->facts, LF_STATE, "%s", states[m->state < 12 ? m->state : 0]);
    lf_fact_add (&s->facts, LF_SOCKTYPE, "%s", m->type == SOCK_STREAM ? "stream" : m->type == SOCK_DGRAM ? "dgram" : "seqpacket");
    lf_fact_add (&s->facts, LF_VS_L, "%s", from ? from : "");
    lf_fact_add (&s->facts, LF_VS_R, "%s", to ? to : "");
    lf_fact_add (&s->facts, LF_VS_LCID, "%u", m->from);
    lf_fact_add (&s->facts, LF_VS_RCID, "%u", m->to);
    lf_fact_add (&s->facts, LF_VS_LP, "%u", m->from_port);
    lf_fact_add (&s->facts, LF_VS_RP, "%u", m->to_port);
    free (from);
    free (to);
}

/* 1 when INODE is new in the list. */
static int
lf_new_namespace (ino_t **all, size_t *count, ino_t inode)
{
    for (size_t i = 0; i < *count; i++)
        if ((*all)[i] == inode)
            return 0;
    *all = xrealloc (*all, (*count + 1) * sizeof **all);
    (*all)[(*count)++] = inode;
    return 1;
}

/* All sockets of the network namespace of the process DIR. */
static void
lf_network (const char *dir)
{
    char path[300];
    struct stat st, own;
    snprintf (path, sizeof path, "%s/ns/net", dir);
    if (stat (path, &st) || !lf_new_namespace (&lf.netns, &lf.netnss, st.st_ino))
        return;
    int there = -1, here = -1, inside = !stat ("/proc/self/ns/net", &own) && own.st_ino == st.st_ino;
    if (!inside) {
        here = open ("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
        there = open (path, O_RDONLY | O_CLOEXEC);
        inside = here >= 0 && there >= 0 && !setns (there, CLONE_NEWNET);
    }
    int ask = inside ? socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG) : -1;
    int ask2 = inside ? socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG) : -1;
    if (there >= 0) {
        if (inside && setns (here, CLONE_NEWNET))
            _exit (EXECUTION_FAILURE);
        close (there);
    }
    if (here >= 0)
        close (here);
    static const struct { const char *file; int protocol; } files[] = {
        { "tcp", LP_TCP }, { "udp", LP_UDP }, { "udplite", LP_LITE }, { "raw", LP_RAW }, { "icmp", LP_PING }
    };
    for (size_t i = 0; i < 10; i++)
        lf_inet (dir, files[i / 2].file, files[i / 2].protocol, i % 2, st.st_ino);
    lf_unix (dir, st.st_ino);
    lf_netlink (dir, st.st_ino);
    lf_packet (dir, st.st_ino, ask);
    if (ask >= 0) {
        struct unix_diag_req u = { .sdiag_family = AF_UNIX, .udiag_states = UINT32_MAX, .udiag_show = UDIAG_SHOW_PEER };
        lf_ask (ask, &u, sizeof u, lf_unix_answer, st.st_ino);
        close (ask);
    }
    if (ask2 >= 0) {
        struct lf_vsock_ask v = { .family = AF_VSOCK, .states = UINT32_MAX };
        lf_ask (ask2, &v, sizeof v, lf_vsock_answer, st.st_ino);
        close (ask2);
    }
}

/* ---- the details of one descriptor ---- */

static int
lf_integer_order (const void *a, const void *b)
{
    int x = *(const int *) a, y = *(const int *) b;
    return x < y ? -1 : x > y;
}

/* The name of a bpf object with the number ID. */
static void
lf_bpf_name (lf_file *f, int program, unsigned id)
{
    union bpf_attr a;
    memset (&a, 0, sizeof a);
    a.prog_id = id;
    int fd = (int) syscall (SYS_bpf, program ? BPF_PROG_GET_FD_BY_ID : BPF_MAP_GET_FD_BY_ID, &a, sizeof a);
    if (fd < 0)
        return;
    struct bpf_prog_info p;
    struct bpf_map_info m;
    memset (&p, 0, sizeof p);
    memset (&m, 0, sizeof m);
    memset (&a, 0, sizeof a);
    a.info.bpf_fd = (unsigned) fd;
    a.info.info_len = program ? sizeof p : sizeof m;
    a.info.info = (uint64_t) (uintptr_t) (program ? (void *) &p : (void *) &m);
    if (!syscall (SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &a, sizeof a) && *(program ? p.name : m.name))
        lf_fact_add (&f->facts, LF_BPF_NAME, "%.*s", BPF_OBJ_NAME_LEN, program ? p.name : m.name);
    close (fd);
}

static void
lf_bpf_type (lf_file *f, int program, unsigned type)
{
    static const char *const maps[] = {
        "unspec", "hash", "array", "prog-array", "perf-event-array", "percpu-hash", "percpu-array", "stack-trace", "cgroup-array",
        "lru-hash", "lru-percpu-hash", "lpm-trie", "array-of-maps", "hash-of-maps", "devmap", "sockmap", "cpumap", "xskmap",
        "sockhash", "cgroup-storage", "reuseport-sockarray", "percpu-cgroup-storage", "queue", "stack", "sk-storage",
        "devmap-hash", "struct-ops", "ringbuf", "inode-storage", "task-storage", "bloom-filter", "user-ringbuf", "cgrp-storage",
        "arena"
    }, *const programs[] = {
        "unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp", "perf_event", "cgroup_skb",
        "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb", "cgroup_device", "sk_msg", "raw_tracepoint",
        "cgroup_sock_addr", "lwt_seg6local", "lirc_mode2", "sk_reuseport", "flow_dissector", "cgroup_sysctl",
        "raw_tracepoint_writable", "cgroup_sockopt", "tracing", "struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter"
    };
    size_t n = program ? sizeof programs / sizeof *programs : sizeof maps / sizeof *maps;
    lf_fact_add (&f->facts, program ? LF_PROG_RAW : LF_MAP_RAW, "%u", type);
    if (type < n)
        lf_fact_add (&f->facts, program ? LF_PROG_TYPE : LF_MAP_TYPE, "%s", program ? programs[type] : maps[type]);
    else
        lf_fact_add (&f->facts, program ? LF_PROG_TYPE : LF_MAP_TYPE, "unknown(%u)", type);
}

static void
lf_signals (lf_file *f, uint64_t mask)
{
    extern char *signal_names[];
    char text[1024] = "";
    size_t n = 0;
    for (int i = 0; i < 64 && n < sizeof text; i++) {
        const char *s = i < 31 ? signal_names[i + 1] : NULL;
        if (mask >> i & 1 && !s)
            n += (size_t) snprintf (text + n, sizeof text - n, "%s%d", n ? "," : "", i + 1);
        else if (mask >> i & 1)
            n += (size_t) snprintf (text + n, sizeof text - n, "%s%s", n ? "," : "", strncmp (s, "SIG", 3) ? s : s + 3);
    }
    lf_fact_add (&f->facts, LF_SIGMASK, "%s", text);
}

static const char *
lf_clock (int id)
{
    return id == 0 ? "realtime" : id == 1 ? "monotonic" : id == 7 ? "boottime" : id == 8 ? "realtime-alarm"
           : id == 9 ? "boottime-alarm" : "unknown";
}

/* A list of LINES joined by newlines, as the fact COLUMN of F. */
typedef struct { char *s; size_t size; FILE *f; int n; } lf_list;

static void
lf_list_add (lf_list *l, const char *text)
{
    if (!l->f)
        l->f = open_memstream (&l->s, &l->size);
    if (l->f)
        fprintf (l->f, "%s%s", l->n++ ? "\n" : "", text);
}

static void
lf_list_end (lf_list *l, lf_file *f, int column)
{
    if (l->f)
        fclose (l->f);
    if (l->s)
        lf_fact_add (&f->facts, column, "%s", l->s);
    free (l->s);
}

typedef struct { int *fd; int count; } lf_targets;      /* of eventpoll */

static void
lf_target (lf_targets *t, int fd)
{
    if (!(t->count % 64))
        t->fd = xrealloc (t->fd, (size_t) (t->count + 64) * sizeof *t->fd);
    t->fd[t->count++] = fd;
}

static void
lf_fdinfo (lf_file *f, const char *dir, lf_targets *targets)
{
    char path[320], *line = NULL, *value;
    size_t room = 0;
    lf_targets own = { 0 };
    lf_list cooked = { 0 }, raw = { 0 };
    snprintf (path, sizeof path, "%s/fdinfo/%d", dir, f->fd);
    FILE *in = fopen (path, "re");
    while (in && getline (&line, &room, in) >= 0) {
        line[strcspn (line, "\n")] = '\0';
        if (!strncmp (line, "inotify ", 8)) {
            unsigned long long inode;
            unsigned dev;
            char text[400], *source;
            if (sscanf (line, "inotify wd:%*x ino:%llx sdev:%x", &inode, &dev) != 2)
                continue;
            dev_t d = makedev (dev >> 20, dev & 0xfffff);
            const char *name = major (d) ? NULL : lf_device_name (&lf.systems, d);
            snprintf (text, sizeof text, "%llu@%u:%u", inode, major (d), minor (d));
            lf_list_add (&raw, text);
            source = name ? strdup (name) : lf_partition (d);
            snprintf (text, sizeof text, "%llu@%s", inode, source ? source : "");
            free (source);
            lf_list_add (&cooked, text);
            continue;
        }
        if (!(value = strchr (line, ':')))
            continue;
        *value++ = '\0';
        value += strspn (value, " \t");
        unsigned long number = strtoul (value, NULL, 10);
        long long s;
        unsigned long ns;
        if (!strcmp (line, "pos"))
            f->position = strtoull (value, NULL, 10);
        else if (!strcmp (line, "flags"))
            f->flags = (unsigned) strtoul (value, NULL, 8);
        else if (!strcmp (line, "mnt_id"))
            f->mount = (int) number;
        else if (!strcmp (line, "lock")) {
            if (strstr (value, " WRITE "))
                f->lock = 'L';
            else if (strstr (value, " READ ") && !f->lock)
                f->lock = 'l';
        } else if (!strcmp (line, "eventfd-id")) {
            lf_fact_add (&f->facts, LF_EVENTFD_ID, "%lu", number);
            f->kind = LK_EVENTFD;
            f->key = number;
        } else if (!strcmp (line, "tfd"))
            lf_target (&own, (int) number);
        else if (!strcmp (line, "sigmask"))
            lf_signals (f, strtoull (value, NULL, 16));
        else if (!strcmp (line, "clockid"))
            lf_fact_add (&f->facts, LF_CLOCKID, "%s", lf_clock ((int) number));
        else if (!strcmp (line, "it_value") && sscanf (value, "(%lld, %lu)", &s, &ns) == 2)
            lf_fact_add (&f->facts, LF_REMAINING, "%lld.%09lu", s, ns);
        else if (!strcmp (line, "it_interval") && sscanf (value, "(%lld, %lu)", &s, &ns) == 2)
            lf_fact_add (&f->facts, LF_INTERVAL, "%lld.%09lu", s, ns);
        else if (!strcmp (line, "Pid")) {
            char comm[64] = "";
            lf_fact_add (&f->facts, LF_PIDFD_PID, "%s", value);
            snprintf (path, sizeof path, "/proc/%ld/comm", strtol (value, NULL, 10));
            FILE *c = strtol (value, NULL, 10) > 0 ? fopen (path, "re") : NULL;
            if (c && fgets (comm, sizeof comm, c)) {
                comm[strcspn (comm, "\n")] = '\0';
                lf_fact_add (&f->facts, LF_PIDFD_COMM, "%s", comm);
            }
            if (c)
                fclose (c);
        } else if (!strcmp (line, "NSpid")) {
            for (char *p = value; *p; p++)
                if (*p == '\t' || *p == ' ')
                    *p = ',';
            lf_fact_add (&f->facts, LF_PIDFD_NSPID, "%s", value);
        } else if (!strcmp (line, "tty-index")) {
            lf_fact_add (&f->facts, LF_PTMX, "%lu", number);
            f->kind = LK_PTMX;
            f->key = number;
        } else if (!strcmp (line, "iff"))
            lf_fact_add (&f->facts, LF_TUN, "%s", value);
        else if (!strcmp (line, "map_type"))
            lf_bpf_type (f, 0, (unsigned) number);
        else if (!strcmp (line, "map_id")) {
            lf_fact_add (&f->facts, LF_MAP_ID, "%lu", number);
            lf_bpf_name (f, 0, (unsigned) number);
        } else if (!strcmp (line, "prog_type"))
            lf_bpf_type (f, 1, (unsigned) number);
        else if (!strcmp (line, "prog_id") && f->name && strstr (f->name, "bpf")) {
            lf_fact_add (&f->facts, LF_PROG_ID, "%lu", number);
            lf_bpf_name (f, 1, (unsigned) number);
        } else if (!strcmp (line, "prog_tag"))
            lf_fact_add (&f->facts, LF_PROG_TAG, "%s", value);
    }
    if (in)
        fclose (in);
    free (line);
    if (own.count) {
        lf_list l = { 0 };
        qsort (own.fd, (size_t) own.count, sizeof *own.fd, lf_integer_order);
        for (int i = 0; i < own.count; i++) {
            char text[16];
            snprintf (text, sizeof text, "%d", own.fd[i]);
            lf_list_add (&l, text);
            lf_target (targets, own.fd[i]);
        }
        lf_list_end (&l, f, LF_TFDS);
        free (own.fd);
    }
    lf_list_end (&cooked, f, LF_INOTIFY);
    lf_list_end (&raw, f, LF_INOTIFY_RAW);
}

/* ---- processes ---- */

static lf_file *
lf_add (const lf_process *p, const char *assoc, int fd)
{
    lf_file *f = xmalloc (sizeof *f);
    memset (f, 0, sizeof *f);
    f->process = p;
    f->assoc = assoc;
    f->fd = fd;
    if (lf.files == lf.room)
        lf.file = xrealloc (lf.file, (lf.room = lf.room ? lf.room * 2 : 1024) * sizeof *lf.file);
    return lf.file[lf.files++] = f;
}

static void
lf_attributes (lf_file *f, const struct stat *st)
{
    f->mode = st->st_mode;
    f->nlink = st->st_nlink;
    f->owner = st->st_uid;
    f->dev = st->st_dev;
    f->rdev = st->st_rdev;
    f->inode = st->st_ino;
    f->size = st->st_size;
    if (S_ISFIFO (f->mode)) {
        f->kind = LK_FIFO;
        f->key = (uint64_t) f->inode ^ (uint64_t) f->dev << 40;
    } else if (S_ISCHR (f->mode) && major (f->rdev) >= 136 && major (f->rdev) < 144) {
        f->kind = LK_PTS;
        f->key = (major (f->rdev) - 136) * 256 + minor (f->rdev);
    } else if (S_ISREG (f->mode) && !major (f->dev)) {
        const char *s = lf_device_name (&lf.systems, f->dev);
        if (s && !strcmp (s, "mqueue")) {
            f->kind = LK_MQUEUE;
            f->key = f->inode;
        }
    }
}

static char *
lf_link (const char *path)
{
    char text[8192];
    ssize_t n = readlink (path, text, sizeof text - 1);
    if (n < 0)
        return NULL;
    text[n] = '\0';
    return strdup (text);
}

static void
lf_fixed (const lf_process *p, const char *dir, const char *file, const char *assoc)
{
    char path[320];
    struct stat st;
    snprintf (path, sizeof path, "%s/%s", dir, file);
    char *name = lf_link (path);
    if (!name && (errno == ENOENT || errno == ESRCH || p->kthread))
        return;
    int error = name ? 0 : errno;
    lf_file *f = lf_add (p, assoc, -1);
    f->name = name;
    f->error = error;
    f->call = "readlink";
    if (error)
        return;
    if (stat (path, &st)) {
        f->error = errno;
        f->call = "stat";
    } else
        lf_attributes (f, &st);
    if (!strncmp (file, "ns/", 3)) {
        lf_fact_add (&f->facts, LF_NS_NAME, "%s", name);
        lf_fact_add (&f->facts, LF_NS_TYPE, "%.*s", (int) strcspn (name, ":"), name);
    }
}

static void
lf_maps (const lf_process *p, const char *dir)
{
    char path[320], *line = NULL;
    size_t room = 0;
    long page = sysconf (_SC_PAGESIZE);
    snprintf (path, sizeof path, "%s/maps", dir);
    FILE *in = fopen (path, "re");
    while (in && getline (&line, &room, in) >= 0) {
        unsigned long from, to;
        unsigned long long offset, inode;
        unsigned major, minor;
        char mode[8];
        int end = 0;
        struct stat st;
        if (sscanf (line, "%lx-%lx %7s %llx %x:%x %llu %n", &from, &to, mode, &offset, &major, &minor, &inode, &end) != 7
            || !inode || strlen (mode) != 4)
            continue;
        char *name = line + end, *q = name;
        name[strcspn (name, "\n")] = '\0';
        for (const char *r = name; *r;)
            if (!strncmp (r, "\\012", 4)) {
                *q++ = '\n';
                r += 4;
            } else
                *q++ = *r++;
        *q = '\0';
        lf_file *f = lf_add (p, mode[3] == 's' ? "shm" : "mem", -1);
        f->mapped = 1;
        f->name = strdup (name);
        f->access = (mode[0] == 'r' ? LF_R : 0) | (mode[1] == 'w' ? LF_W : 0) | (mode[2] == 'x' ? LF_X : 0);
        f->position = offset;
        f->length = (to - from) / (unsigned long) page;
        if (*name == '/' && !stat (name, &st) && st.st_ino == inode) {
            lf_attributes (f, &st);
            continue;
        }
        snprintf (path, sizeof path, "%s/map_files/%lx-%lx", dir, from, to);
        if (stat (path, &st)) {
            f->error = errno;
            f->call = "stat";
        } else
            lf_attributes (f, &st);
    }
    if (in)
        fclose (in);
    free (line);
}

/* The descriptors that TID waits for in select or poll. */
static void
lf_waiting (const char *dir, int tid, lf_targets *targets)
{
    char path[320], line[256] = "";
    long call;
    unsigned long a[6];
    snprintf (path, sizeof path, "%s/syscall", dir);
    FILE *f = fopen (path, "re");
    if (!f)
        return;
    int got = fgets (line, sizeof line, f) && sscanf (line, "%ld %lx %lx %lx %lx %lx %lx", &call, &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]) == 7;
    fclose (f);
    if (!got)
        return;
    int polls = 0, selects = 0;
#ifdef SYS_poll
    polls |= call == SYS_poll;
#endif
#ifdef SYS_ppoll
    polls |= call == SYS_ppoll;
#endif
#ifdef SYS_select
    selects |= call == SYS_select;
#endif
#ifdef SYS_pselect6
    selects |= call == SYS_pselect6;
#endif
    if (polls && a[1] && a[1] <= 65536) {
        size_t size = a[1] * sizeof (struct pollfd);
        struct pollfd *all = xmalloc (size);
        struct iovec here = { all, size }, there = { (void *) a[0], size };
        ssize_t n = process_vm_readv (tid, &here, 1, &there, 1, 0);
        for (size_t i = 0; n > 0 && i < (size_t) n / sizeof *all; i++)
            if (all[i].fd >= 0)
                lf_target (targets, all[i].fd);
        free (all);
    }
    if (selects && a[0] && a[0] <= 65536) {
        unsigned long word[1024];
        size_t bits = 8 * sizeof *word, size = (a[0] + bits - 1) / bits * sizeof *word;
        for (int set = 1; set <= 3; set++) {
            struct iovec here = { word, size }, there = { (void *) a[set], size };
            if (!a[set] || process_vm_readv (tid, &here, 1, &there, 1, 0) != (ssize_t) size)
                continue;
            for (unsigned long i = 0; i < a[0]; i++)
                if (word[i / bits] >> i % bits & 1)
                    lf_target (targets, (int) i);
        }
    }
}

static int *
lf_numbers (const char *dir, int *count)
{
    DIR *d = opendir (dir);
    int *all = NULL, n = 0;
    for (struct dirent *e; d && (e = readdir (d));) {
        if (!*e->d_name || e->d_name[strspn (e->d_name, "0123456789")])
            continue;
        if (!(n % 256))
            all = xrealloc (all, (size_t) (n + 256) * sizeof *all);
        all[n++] = atoi (e->d_name);
    }
    if (d)
        closedir (d);
    if (n)
        qsort (all, (size_t) n, sizeof *all, lf_integer_order);
    *count = n;
    return all;
}

static void
lf_descriptors (const lf_process *p, const char *dir)
{
    char path[320], protocol[64];
    struct stat st;
    int count;
    size_t first = lf.files;
    lf_targets targets = { 0 };
    snprintf (path, sizeof path, "%s/fd", dir);
    int *all = lf_numbers (path, &count);
    for (int i = 0; i < count; i++) {
        snprintf (path, sizeof path, "%s/fd/%d", dir, all[i]);
        char *name = lf_link (path);
        if (!name && (errno == ENOENT || errno == ESRCH))
            continue;
        int error = name ? 0 : errno;
        lf_file *f = lf_add (p, NULL, all[i]);
        f->name = name;
        f->error = error;
        f->call = "readlink";
        if (error)
            continue;
        if (!lstat (path, &st))
            f->access = (st.st_mode & S_IRUSR ? LF_R : 0) | (st.st_mode & S_IWUSR ? LF_W : 0);
        if (stat (path, &st)) {
            f->error = errno;
            f->call = "stat";
            continue;
        }
        /* The file system of message queues need not be mounted. */
        struct statfs fs;
        if (S_ISREG (st.st_mode) && !major (st.st_dev) && !lf_device_name (&lf.systems, st.st_dev) && !statfs (path, &fs)
            && fs.f_type == 0x19800202)
            lf_device_add (&lf.systems, st.st_dev, "mqueue");
        lf_attributes (f, &st);
        lf_fdinfo (f, dir, &targets);
        if (S_ISSOCK (f->mode)) {
            ssize_t n = getxattr (path, "system.sockprotoname", protocol, sizeof protocol - 1);
            if (n > 0) {
                protocol[n] = '\0';
                f->protocol = strdup (protocol);
            }
            f->socket = lf_socket_find (f->inode);
            if (f->socket && f->socket->family == AF_UNIX) {
                f->kind = LK_UNIX;
                f->key = f->inode;
            }
        } else if (S_ISREG (f->mode)) {
            const char *s = major (f->dev) ? NULL : lf_device_name (&lf.systems, f->dev);
            if (s && !strcmp (s, "nsfs")) {
                lf_fact_add (&f->facts, LF_NS_NAME, "%s", name);
                lf_fact_add (&f->facts, LF_NS_TYPE, "%.*s", (int) strcspn (name, ":"), name);
            }
        }
    }
    free (all);
    lf_waiting (dir, p->tid, &targets);
    if (targets.count)
        qsort (targets.fd, (size_t) targets.count, sizeof *targets.fd, lf_integer_order);
    for (size_t i = first; targets.count && i < lf.files; i++)
        if (bsearch (&lf.file[i]->fd, targets.fd, (size_t) targets.count, sizeof *targets.fd, lf_integer_order))
            lf.file[i]->watched = 1;
    free (targets.fd);
}

/* Whether two threads have the thing WHAT of kcmp(2) in common. */
static int
lf_shared (int pid, int tid, int what)
{
    return syscall (SYS_kcmp, pid, tid, what, 0, 0) <= 0;
}

static void
lf_scan_thread (int pid, int tid)
{
    static const char *const spaces[][2] = {
        { "ns/cgroup", "cgroup" }, { "ns/ipc", "ipc" }, { "ns/mnt", "mnt" }, { "ns/net", "net" }, { "ns/pid", "pid" },
        { "ns/pid_for_children", "pid4c" }, { "ns/time", "time" }, { "ns/time_for_children", "time4c" }, { "ns/user", "user" },
        { "ns/uts", "uts" }
    };
    enum { VM = 1, FILES = 2, FS = 3 };
    char dir[64], path[320], text[1024] = "";
    struct stat st;
    if (pid == tid)
        snprintf (dir, sizeof dir, "/proc/%d", pid);
    else
        snprintf (dir, sizeof dir, "/proc/%d/task/%d", pid, tid);
    if (stat (dir, &st))
        return;
    lf_process *p = xmalloc (sizeof *p);
    *p = (lf_process) { .pid = pid, .tid = tid, .uid = st.st_uid };
    snprintf (path, sizeof path, "%s/stat", dir);
    FILE *f = fopen (path, "re");
    if (f) {
        /* "PID (COMMAND) STATE ..."; the flags are the 7th word after that. */
        size_t n = fread (text, 1, sizeof text - 1, f);
        text[n] = '\0';
        fclose (f);
    }
    char *from = strchr (text, '('), *to = strrchr (text, ')');
    unsigned flags;
    if (from && to && from < to) {
        if (sscanf (to + 1, " %*c %*d %*d %*d %*d %*d %u", &flags) == 1)
            p->kthread = (flags & 0x200000) != 0;
        *to = '\0';
        p->command = strdup (from + 1);
    } else
        p->command = strdup ("");
    snprintf (path, sizeof path, "%s/ns/mnt", dir);
    if (!stat (path, &st) && lf_new_namespace (&lf.mntns, &lf.mntnss, st.st_ino))
        lf_mounts (dir);
    lf_network (dir);
    lf_fixed (p, dir, "exe", "exe");
    if (pid == tid || !lf_shared (pid, tid, FS)) {
        lf_fixed (p, dir, "cwd", "cwd");
        lf_fixed (p, dir, "root", "rtd");
    }
    for (size_t i = 0; i < sizeof spaces / sizeof *spaces; i++)
        lf_fixed (p, dir, spaces[i][0], spaces[i][1]);
    if (pid == tid || !lf_shared (pid, tid, VM))
        lf_maps (p, dir);
    if (pid == tid || !lf_shared (pid, tid, FILES))
        lf_descriptors (p, dir);
}

static void
lf_scan (int pid)
{
    char dir[64];
    int count;
    lf_scan_thread (pid, pid);
    if (!lf.threads)
        return;
    snprintf (dir, sizeof dir, "/proc/%d/task", pid);
    int *all = lf_numbers (dir, &count);
    for (int i = 0; i < count; i++)
        if (all[i] != pid)
            lf_scan_thread (pid, all[i]);
    free (all);
}

/* ---- the other ends ---- */

static size_t
lf_slot (int kind, uint64_t key)
{
    return (size_t) ((key * 0x9e3779b97f4a7c15u >> 20) + (unsigned) kind) % lf.hashes;
}

static void
lf_connect (void)
{
    lf.hashes = lf.files + 1;
    lf.hash = xmalloc (lf.hashes * sizeof *lf.hash);
    memset (lf.hash, 0, lf.hashes * sizeof *lf.hash);
    for (size_t i = lf.files; i-- > 0;) {
        lf_file *f = lf.file[i];
        if (f->kind == LK_FILE || f->fd < 0)
            continue;
        lf_file **to = &lf.hash[lf_slot (f->kind, f->key)];
        f->same = *to;
        *to = f;
    }
}

static char *
lf_shut (const lf_socket *s)
{
    return s && s->shut >= 0 ? lf_format ("%c%c", s->shut & 1 ? '-' : 'r', s->shut & 2 ? '-' : 'w') : strdup ("?\?");
}

static char *
lf_endpoints (const lf_file *f)
{
    int kind = f->kind == LK_PTMX ? LK_PTS : f->kind == LK_PTS ? LK_PTMX : f->kind;
    uint64_t key = kind == LK_UNIX ? f->socket->peer : f->key;
    char *s = NULL;
    size_t size = 0;
    int some = 0;
    if (kind == LK_FILE || f->fd < 0 || (kind == LK_UNIX && !key))
        return NULL;
    FILE *out = open_memstream (&s, &size);
    if (!out)
        return NULL;
    for (const lf_file *g = lf.hash[lf_slot (kind, key)]; g; g = g->same) {
        if (g == f || g->kind != kind || g->key != key)
            continue;
        /* A datagram socket may send to one that does not answer it. */
        if (kind == LK_UNIX && g->socket->peer != f->inode)
            continue;
        fprintf (out, "%s%d,%s,%d", some++ ? "\n" : "", g->process->pid, g->process->command, g->fd);
        if (kind == LK_UNIX) {
            char *shut = lf_shut (g->socket);
            fputs (shut ? shut : "", out);
            free (shut);
        } else if (kind != LK_EVENTFD)
            fprintf (out, "%c%c", g->access & LF_R ? 'r' : '-', g->access & LF_W ? 'w' : '-');
    }
    fclose (out);
    if (!some) {
        free (s);
        s = NULL;
    }
    return s;
}

/* ---- columns ---- */

static const char *
lf_sttype (const lf_file *f)
{
    switch (f->mode & S_IFMT) {
    case S_IFBLK: return "BLK";
    case S_IFCHR: return "CHR";
    case S_IFDIR: return "DIR";
    case S_IFIFO: return "FIFO";
    case S_IFLNK: return "LINK";
    case S_IFREG: return "REG";
    case S_IFSOCK: return "SOCK";
    }
    return "UNKN";
}

static char *
lf_class (const lf_file *f)
{
    const char *s = f->name;
    if (f->error || !s || strncmp (s, "anon_inode:", 11))
        return NULL;
    s += 11;
    size_t n = strlen (s);
    return *s == '[' && s[n - 1] == ']' ? strndup (s + 1, n - 2) : strdup (s);
}

static char *
lf_flags (unsigned flags)
{
    static const struct { unsigned bit; const char *name; } all[] = {
        { 01, "wronly" }, { 02, "rdwr" }, { 0100, "creat" }, { 0200, "excl" }, { 0400, "noctty" }, { 01000, "trunc" },
        { 02000, "append" }, { 04000, "nonblock" }, { 010000, "dsync" }, { 020000, "fasync" }, { O_DIRECT, "direct" },
        { 0100000, "largefile" }, { O_DIRECTORY, "directory" }, { O_NOFOLLOW, "nofollow" }, { 01000000, "noatime" },
        { 02000000, "cloexec" }, { 04000000, "_sync" }, { 010000000, "path" }, { 020000000, "_tmpfile" }
    };
    char text[256] = "";
    size_t n = 0;
    for (size_t i = 0; i < sizeof all / sizeof *all; i++)
        if (flags & all[i].bit)
            n += (size_t) snprintf (text + n, sizeof text - n, "%s%s", n ? "," : "", all[i].name);
    return strdup (text);
}

/* " KEY=VALUE" for each column of LIST that F has. */
static char *
lf_describe (const lf_file *f, const char *const *keys, const int *columns, int n)
{
    char *s = NULL;
    size_t size = 0;
    int some = 0;
    FILE *out = open_memstream (&s, &size);
    for (int i = 0; out && i < n; i++) {
        const char *v = lf_known (f, columns[i]);
        if (v)
            fprintf (out, "%s%s=%s", some++ ? " " : "", keys[i], v);
    }
    if (out)
        fclose (out);
    return s;
}

static char *
lf_joined (const char *key, const char *lines)
{
    char *s = lf_format ("%s=%s", key, lines ? lines : "");
    for (char *p = s; p && (p = strchr (p, '\n'));)
        *p = ',';
    return s;
}

static char *
lf_name (const lf_file *f)
{
    const lf_socket *k = f->socket;
    const char *v;
#define DESCRIBE(keys, ...) \
    lf_describe (f, (const char *const[]) keys, (const int[]) { __VA_ARGS__ }, sizeof (int[]) { __VA_ARGS__ } / sizeof (int))
#define K(...) { __VA_ARGS__ }
    if (!f->name)
        return NULL;
    if (f->error)
        return strdup (f->name);
    if (k) {
        int far = k->remote;
        switch (k->family) {
        case AF_INET: case AF_INET6: {
            int six = k->family == AF_INET6, l = six ? LF_LADDR6 : LF_LADDR4, r = six ? LF_RADDR6 : LF_RADDR4;
            if (lf_known (f, LF_TCP_L))
                l = LF_TCP_L, r = LF_TCP_R;
            else if (lf_known (f, LF_UDP_L))
                l = LF_UDP_L, r = LF_UDP_R;
            else if (lf_known (f, LF_LITE_L))
                l = LF_LITE_L, r = LF_LITE_R;
            return DESCRIBE (K ("state", "id", "protocol", "laddr", "raddr"), LF_STATE, LF_PING_ID, LF_RAW_PROTOCOL, l,
                             far ? r : LF_AINODECLASS);
        }
        case AF_UNIX:
            return DESCRIBE (K ("state", "path", "type"), LF_STATE, LF_UNIX_PATH,
                             f->protocol && !strcmp (f->protocol, "UNIX-STREAM") ? LF_AINODECLASS : LF_SOCKTYPE);
        case AF_NETLINK: {
            const char *group = lf_known (f, LF_NL_GROUPS), *port = lf_known (f, LF_NL_LPORT);
            int has = port && strcmp (port, "0");
            return DESCRIBE (K ("protocol", "lport", "groups"), LF_NL_PROTOCOL, has ? LF_NL_LPORT : LF_AINODECLASS,
                             has && group && strcmp (group, "0") ? LF_NL_GROUPS : LF_AINODECLASS);
        }
        case AF_PACKET:
            return DESCRIBE (K ("type", "protocol", "iface"), LF_SOCKTYPE, LF_PK_PROTOCOL, LF_PK_IFACE);
        case AF_VSOCK:
            return DESCRIBE (K ("state", "type", "laddr", "raddr"), LF_STATE, LF_SOCKTYPE, LF_VS_L, far ? LF_VS_R : LF_AINODECLASS);
        }
    }
    if (lf_fact_get (f->facts, LF_PTMX))
        return DESCRIBE (K ("tty-index"), LF_PTMX);
    if (lf_fact_get (f->facts, LF_TUN))
        return DESCRIBE (K ("iface"), LF_TUN);
    if (!strncmp (f->name, "anon_inode:", 11)) {
        const char *c = f->name + 11 + (f->name[11] == '[');
        if (!strncmp (c, "eventpoll", 9))
            return lf_joined ("tfds", lf_fact_get (f->facts, LF_TFDS));
        if (!strncmp (c, "inotify", 7))
            return lf_joined ("inodes", lf_fact_get (f->facts, LF_INOTIFY));
        if (lf_fact_get (f->facts, LF_EVENTFD_ID))
            return DESCRIBE (K ("id"), LF_EVENTFD_ID);
        if (lf_fact_get (f->facts, LF_SIGMASK))
            return DESCRIBE (K ("mask"), LF_SIGMASK);
        if (lf_fact_get (f->facts, LF_PIDFD_PID))
            return DESCRIBE (K ("pid", "comm", "nspid"), LF_PIDFD_PID, LF_PIDFD_COMM, LF_PIDFD_NSPID);
        if (lf_fact_get (f->facts, LF_CLOCKID)) {
            const char *left = lf_fact_get (f->facts, LF_REMAINING), *every = lf_fact_get (f->facts, LF_INTERVAL);
            int runs = left && strcmp (left, "0.000000000");
            return DESCRIBE (K ("clockid", "remaining", "interval"), LF_CLOCKID, runs ? LF_REMAINING : LF_AINODECLASS,
                             every && strcmp (every, "0.000000000") ? LF_INTERVAL : LF_AINODECLASS);
        }
        if (lf_fact_get (f->facts, LF_MAP_ID))
            return DESCRIBE (K ("id", "type", "name"), LF_MAP_ID, LF_MAP_TYPE, LF_BPF_NAME);
        if (lf_fact_get (f->facts, LF_PROG_ID))
            return DESCRIBE (K ("id", "type", "tag", "name"), LF_PROG_ID, LF_PROG_TYPE, LF_PROG_TAG, LF_BPF_NAME);
    }
    size_t n = strlen (f->name);
    v = " (deleted)";
    /* The mark goes, the space before it stays. */
    if (!f->nlink && n > 10 && !strcmp (f->name + n - 10, v))
        n -= 9;
    return strndup (f->name, n);
#undef DESCRIBE
#undef K
}

static char *
lf_user (uid_t uid)
{
    static struct { uid_t uid; char *name; } last;
    if (!last.name || last.uid != uid) {
        struct passwd *p = getpwuid (uid);
        free (last.name);
        last.name = p ? strdup (p->pw_name) : lf_format ("%u", (unsigned) uid);
        last.uid = uid;
    }
    return last.name ? strdup (last.name) : NULL;
}

static char *
lf_text (const lf_file *f, int column)
{
    const lf_process *p = f->process;
    int bad = f->error != 0;
    char text[16];
    const char *s;
    switch (column) {
    case LF_AINODECLASS: return lf_class (f);
    case LF_ASSOC: return f->assoc ? strdup (f->assoc) : lf_format ("%d", f->fd);
    case LF_BLKDRV:
        s = !bad && S_ISBLK (f->mode) && major (f->rdev) < 512 ? lf.block[major (f->rdev)] : NULL;
        return s ? strdup (s) : NULL;
    case LF_CHRDRV:
        s = !bad && S_ISCHR (f->mode) && major (f->rdev) < 512 ? lf.character[major (f->rdev)] : NULL;
        return s ? strdup (s) : NULL;
    case LF_MISCDEV:
        s = !bad && S_ISCHR (f->mode) && major (f->rdev) == 10 ? lf_device_name (&lf.misc, f->rdev) : NULL;
        return s ? strdup (s) : NULL;
    case LF_COMMAND: return strdup (p->command);
    case LF_DELETED: return bad ? NULL : strdup (f->nlink ? "0" : "1");
    case LF_DEV: return bad ? NULL : lf_format ("%u:%u", major (f->dev), minor (f->dev));
    case LF_RDEV: return bad ? NULL : lf_format ("%u:%u", major (f->rdev), minor (f->rdev));
    case LF_MAJMIN: {
        dev_t d = S_ISCHR (f->mode) || S_ISBLK (f->mode) ? f->rdev : f->dev;
        return bad ? NULL : lf_format ("%u:%u", major (d), minor (d));
    }
    case LF_DEVTYPE: return strdup (S_ISBLK (f->mode) ? "blk" : S_ISCHR (f->mode) ? "char" : "nodev");
    case LF_ENDPOINTS: return bad ? NULL : lf_endpoints (f);
    case LF_FD: return f->fd < 0 ? NULL : lf_format ("%d", f->fd);
    case LF_FLAGS: return bad || f->fd < 0 ? NULL : lf_flags (f->flags);
    case LF_FUID: return bad ? NULL : lf_format ("%u", (unsigned) f->owner);
    case LF_OWNER: return bad ? NULL : lf_user (f->owner);
    case LF_INODE: return bad ? NULL : lf_format ("%ju", (uintmax_t) f->inode);
    case LF_KNAME: return f->name ? strdup (f->name) : NULL;
    case LF_KTHREAD: return strdup (p->kthread ? "1" : "0");
    case LF_MAPLEN: return f->mapped ? lf_format ("%ju", (uintmax_t) f->length) : NULL;
    case LF_MNTID: return bad ? NULL : lf_format ("%d", f->mount);
    case LF_MODE: case LF_XMODE:
        text[0] = bad ? '?' : f->access & LF_R ? 'r' : '-';
        text[1] = bad ? '?' : f->access & LF_W ? 'w' : '-';
        text[2] = bad ? '?' : f->access & LF_X ? 'x' : '-';
        text[3] = '\0';
        if (column == LF_XMODE) {
            text[3] = bad ? '?' : f->nlink ? '-' : 'D';
            text[4] = f->lock ? f->lock : '-';
            text[5] = f->watched ? 'm' : '-';
            text[6] = '\0';
        }
        return strdup (text);
    case LF_NAME: return lf_name (f);
    case LF_NLINK: return bad ? NULL : lf_format ("%ju", (uintmax_t) f->nlink);
    case LF_PARTITION: return bad ? NULL : lf_partition (S_ISBLK (f->mode) ? f->rdev : f->dev);
    case LF_PID: return lf_format ("%d", p->pid);
    case LF_TID: return lf_format ("%d", p->tid);
    case LF_POS: return lf_format ("%ju", (uintmax_t) f->position);
    case LF_SIZE: return bad ? NULL : lf_format ("%jd", (intmax_t) f->size);
    case LF_LISTENING: return bad || !S_ISSOCK (f->mode) ? NULL : strdup (f->socket && f->socket->listening ? "1" : "0");
    case LF_PROTONAME: return !bad && f->protocol ? strdup (f->protocol) : NULL;
    case LF_SHUTDOWN: return !bad && S_ISSOCK (f->mode) ? lf_shut (f->socket) : NULL;
    case LF_SOURCE: return lf_source (f);
    case LF_STTYPE: return bad ? NULL : strdup (lf_sttype (f));
    case LF_TYPE:
        if (bad)
            return strdup ("ERROR");
        if (f->protocol)
            return strdup (f->protocol);
        if (f->kind == LK_MQUEUE)
            return strdup ("mqueue");
        if (!(f->mode & S_IFMT) && f->name && !strncmp (f->name, "anon_inode:", 11))
            return lf_class (f);
        return strdup (lf_sttype (f));
    case LF_UID: return lf_format ("%u", (unsigned) p->uid);
    case LF_USER: return lf_user (p->uid);
    default:
        s = bad ? NULL : lf_known (f, column);
        return s ? strdup (s) : NULL;
    }
}

/* ---- filters and output ---- */

static const char *
lf_look (lf_line *l, int column)
{
    if (!l->known[column]) {
        l->known[column] = 1;
        l->text[column] = lf_text (l->file, column);
    }
    return l->text[column];
}

static int
lf_filter_column (const char *name)
{
    for (int i = 0; i < LF_COUNT; i++)
        if (!strcasecmp (name, lf_cols[i].name))
            return i;
    builtin_error ("unknown column: %s", name);
    return -1;
}

static const char *
lf_filter_value (void *row, int column, int *is_number)
{
    *is_number = (lf_cols[column].flags & (TT_NUMBER | TT_LINES)) == TT_NUMBER;
    return lf_look (row, column);
}

static void
lf_filter (struct tf *filter, const char *text)
{
    filter->column = lf_filter_column;
    filter->value = lf_filter_value;
    if (!tf_parse (filter, text))
        return;
    if (filter->wrong[0])
        builtin_error ("failed to parse \"%s\": %s", text, filter->wrong);
    _exit (EXECUTION_FAILURE);
}

/* The process numbers of -p, separated by commas and blanks. */
static void
lf_pids (const char *s, int **all, int *count)
{
    char *end;
    while (*s) {
        errno = 0;
        long v = strtol (s, &end, 10);
        if (end == s) {
            builtin_error ("garbage at the end of pid specification: %s", s);
            _exit (EXECUTION_FAILURE);
        }
        if (errno) {
            builtin_error ("unexpected value for pid specification: %s: %s", s, strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        if (v < 0) {
            builtin_error ("out of range value for pid specification: %ld", v);
            _exit (EXECUTION_FAILURE);
        }
        *all = xrealloc (*all, (size_t) (*count + 1) * sizeof **all);
        (*all)[(*count)++] = (int) v;
        s = end + strspn (end, ", \t\n");
        if (s == end && *s) {
            builtin_error ("garbage at the end of pid specification: %s", s);
            _exit (EXECUTION_FAILURE);
        }
    }
}

static const struct { const char *name, *text; } lf_counters[] = {
    { "processes", "ASSOC == 'cwd'" },
    { "root owned processes", "(ASSOC == 'cwd') && (UID == 0)" },
    { "kernel threads", "(ASSOC == 'cwd') && KTHREAD" },
    { "open files", "FD >= 0" },
    { "RO open files", "(FD >= 0) and (MODE == 'r--')" },
    { "WO open files", "(FD >= 0) and (MODE == '-w-')" },
    { "shared mappings", "ASSOC == 'shm'" },
    { "RO shared mappings", "(ASSOC == 'shm') and (MODE == 'r--')" },
    { "WO shared mappings", "(ASSOC == 'shm') and (MODE == '-w-')" },
    { "regular files", "(FD >= 0) && (STTYPE == 'REG')" },
    { "directories", "(FD >= 0) && (STTYPE == 'DIR')" },
    { "sockets", "(FD >= 0) && (STTYPE == 'SOCK')" },
    { "fifos/pipes", "(FD >= 0) && (STTYPE == 'FIFO')" },
    { "character devices", "(FD >= 0) && (STTYPE == 'CHR')" },
    { "block devices", "(FD >= 0) && (STTYPE == 'BLK')" },
    { "unknown types", "(FD >= 0) && (STTYPE == 'UNKN')" }
};

static void
lf_counter_add (lf_counter **all, int *count, const char *s)
{
    const char *colon = strchr (s, ':');
    if (!colon || colon == s)
        builtin_error ("no name for counter: -C/--counter %s", s);
    else if (!colon[1])
        builtin_error ("empty counter expression given: -C/--counter %s", s);
    else if (memchr (s, '{', (size_t) (colon - s)))
        builtin_error ("don't use `{' in the name of a counter: %.*s", (int) (colon - s), s);
    else {
        *all = xrealloc (*all, (size_t) (*count + 1) * sizeof **all);
        lf_counter *c = &(*all)[(*count)++];
        memset (c, 0, sizeof *c);
        c->name = strndup (s, (size_t) (colon - s));
        c->text = strdup (colon + 1);
        return;
    }
    _exit (EXECUTION_FAILURE);
}

static int
lf_is_inet (const lf_file *f)
{
    static const char *const four[] = { "TCP", "UDP", "UDP-Lite", "RAW", "PING" },
                      *const six[] = { "TCPv6", "UDPv6", "UDPLITEv6", "RAWv6", "PINGv6" };
    for (int i = 0; f->protocol && i < 5; i++)
        if ((lf.inet4 && !strcmp (f->protocol, four[i])) || (lf.inet6 && !strcmp (f->protocol, six[i])))
            return 1;
    return 0;
}

static void
lf_main (int argc, char **argv)
{
    enum { SUMMARY = BOS_OPT_FIRST, DEBUG_FILTER, DUMP, DROP, HYPERLINK };
    enum { NEVER, ONLY, APPEND };
    static const struct bos_longopt longs[] = {
        { "noheadings", BOS_NO_ARG, 'n' }, { "output", BOS_REQ_ARG, 'o' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { "json", BOS_NO_ARG, 'J' }, { "raw", BOS_NO_ARG, 'r' }, { "threads", BOS_NO_ARG, 'l' },
        { "notruncate", BOS_NO_ARG, 'u' }, { "pid", BOS_REQ_ARG, 'p' }, { "inet", BOS_OPT_ARG, 'i' },
        { "filter", BOS_REQ_ARG, 'Q' }, { "debug-filter", BOS_NO_ARG, DEBUG_FILTER }, { "summary", BOS_OPT_ARG, SUMMARY },
        { "counter", BOS_REQ_ARG, 'C' }, { "dump-counters", BOS_NO_ARG, DUMP }, { "hyperlink", BOS_OPT_ARG, HYPERLINK },
        { "list-columns", BOS_NO_ARG, 'H' }, { NULL, 0, 0 }
    };
    struct tt t = { .title = "lsfd" };
    struct bos_columns cols = { 0 };
    const char *list = NULL;
    char *filter = NULL;
    lf_counter *counters = NULL;
    int option, whole = 0, summary = NEVER, dump = 0, names = 0, debug = 0, *pids = NULL, npids = 0, ncounters = 0;
    bos_getopt g;
    (void) argc;
    (void) argv;
    memset (&lf, 0, sizeof lf);
    bos_getopt_init (&g, lf_prog, "no:JrVhluQ:C:p:i::H", longs, lf_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'n': t.no_heads = 1; break;
        case 'o': list = g.optarg; break;
        case 'J': t.mode = TT_JSON; break;
        case 'r': t.mode = t.mode == TT_JSON ? TT_JSON : TT_RAW; break;
        case 'l': lf.threads = 1; break;
        case 'u': whole = 1; break;
        case 'p': lf_pids (g.optarg, &pids, &npids); break;
        case 'i':
            if (!g.optarg)
                lf.inet4 = lf.inet6 = 1;
            else if (!strcmp (g.optarg, "4"))
                lf.inet4 = 1;
            else if (!strcmp (g.optarg, "6"))
                lf.inet6 = 1;
            else {
                builtin_error ("unknown -i/--inet argument: %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'Q': {
            char *both = filter ? lf_format ("(%s)and(%s)", filter, g.optarg) : strdup (g.optarg);
            free (filter);
            filter = both;
            break;
        }
        case 'C': lf_counter_add (&counters, &ncounters, g.optarg); break;
        case DEBUG_FILTER: debug = 1; break;
        case DUMP: dump = 1; break;
        case 'H': names = 1; break;
        case SUMMARY:
            summary = !g.optarg || !strcmp (g.optarg, "only") ? ONLY : !strcmp (g.optarg, "append") ? APPEND
                      : !strcmp (g.optarg, "never") ? NEVER : -1;
            if (summary < 0) {
                builtin_error ("unsupported --summary argument");
                _exit (EXECUTION_FAILURE);
            }
            break;
        case HYPERLINK:                 /* names are printed as they are */
            if (g.optarg && strcmp (g.optarg, "always") && strcmp (g.optarg, "never") && strcmp (g.optarg, "auto")) {
                builtin_error ("invalid hyperlink argument: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'V':
            puts ("lsfd from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lsfd"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (g.noperands) {
        bos_try_help (lf_prog);
        _exit (EXECUTION_FAILURE);
    }
    if (names) {
        lo_list (&t, "lsfd", lf_cols, LF_COUNT);
        return;
    }
    static const int usual[] = { LF_COMMAND, LF_PID, LF_TID, LF_USER, LF_ASSOC, LF_XMODE, LF_TYPE, LF_SOURCE, LF_MNTID, LF_INODE,
                                 LF_NAME };
    for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
        if (usual[i] != LF_TID || lf.threads)
            cols.index[cols.count++] = usual[i];
    if (list && lo_select (&cols, list, lf_cols, LF_COUNT))
        _exit (EXECUTION_FAILURE);
    if (filter && *filter) {
        lf_filter (&lf.filter, filter);
        lf.filtered = 1;
    }
    if (debug) {
        builtin_error ("--debug-filter is not available");
        _exit (EXECUTION_FAILURE);
    }
    if (dump)
        puts (ncounters ? "custom counter specs:" : "default counter specs:");
    if ((dump || summary) && !ncounters)
        for (size_t i = 0; i < sizeof lf_counters / sizeof *lf_counters; i++) {
            char *s = lf_format ("%s:%s", lf_counters[i].name, lf_counters[i].text);
            if (s)
                lf_counter_add (&counters, &ncounters, s);
            free (s);
        }
    if (dump) {
        for (int i = 0; i < ncounters; i++)
            printf ("\t%s:%s\n", counters[i].name, counters[i].text);
        return;
    }
    for (int i = 0; summary && i < ncounters; i++)
        lf_filter (&counters[i].filter, counters[i].text);

    lf_devices_read ();
    lf_network ("/proc/self");
    if (!pids)
        pids = lf_numbers ("/proc", &npids);
    else
        qsort (pids, (size_t) npids, sizeof *pids, lf_integer_order);
    for (int i = 0; i < npids; i++)
        if (!i || pids[i] != pids[i - 1])
            lf_scan (pids[i]);
    lf_connect ();

    lo_table (&t, &cols, lf_cols);
    for (int c = 0; c < t.ncols; c++) {
        if (whole)
            t.col[c].flags &= ~(unsigned) TT_TRUNC;
        if (cols.index[c] == LF_PID || cols.index[c] == LF_TID || cols.index[c] == LF_POS)
            t.col[c].hint = 5;
    }
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    for (size_t i = 0; i < lf.files; i++) {
        static lf_line l;
        memset (&l, 0, sizeof l);
        l.file = lf.file[i];
        if ((lf.inet4 || lf.inet6) && !lf_is_inet (l.file))
            continue;
        if (!lf.filtered || tf_test (&lf.filter, &l) > 0) {
            for (int c = 0; summary && c < ncounters; c++)
                counters[c].value += tf_test (&counters[c].filter, &l) > 0;
            int row = summary == ONLY ? -1 : tt_add (&t, -1);
            for (int c = 0; row >= 0 && c < cols.count; c++) {
                int column = cols.index[c];
                const char *s = lf_look (&l, column);
                if (t.mode == TT_JSON && (column == LF_DELETED || column == LF_KTHREAD || column == LF_LISTENING))
                    s = s && *s == '1' ? "true" : "false";
                t.row[row].cell[c] = s ? strdup (s) : NULL;
            }
        }
        for (int c = 0; c < LF_COUNT; c++)
            free (l.text[c]);
    }
    if (summary != ONLY)
        tt_print (&t);
    if (summary) {
        struct tt n = { .title = "lsfd-summary", .ncols = 2, .mode = t.mode, .no_heads = t.no_heads, .ascii = t.ascii,
                        .screen = t.screen };
        n.col[0] = (struct tt_col) { .name = "VALUE", .flags = TT_RIGHT | TT_NUMBER };
        n.col[1] = (struct tt_col) { .name = "COUNTER" };
        for (int i = 0; i < ncounters; i++) {
            int row = tt_add (&n, -1);
            if (row < 0)
                continue;
            n.row[row].cell[0] = lf_format ("%ju", (uintmax_t) counters[i].value);
            n.row[row].cell[1] = strdup (counters[i].name);
        }
        tt_print (&n);
    }
}

int
lsfd_builtin (WORD_LIST *list)
{
    lf_prog = bos_shim_prog_name ("lsfd");
    lf_words = list;
    return bos_run_apart_output (list, lf_main);
}

char *lsfd_doc[] = {
    "Show the files that processes have open or mapped.",
    "",
    "ASSOC is the number of a descriptor, or exe, cwd, rtd (the root directory),",
    "mem and shm (mappings), or the name of a namespace.",
    "",
    "Options:",
    "  -p, --pid LIST          only these processes",
    "  -l, --threads           also what threads have for themselves",
    "  -i, --inet[=4|6]        only sockets of IPv4 or IPv6",
    "  -Q, --filter EXPR       only files for which EXPR is true, such as",
    "                          'TYPE == \"REG\" and SIZE > 4096'",
    "      --summary[=WHEN]    count the files instead (only), or as well",
    "                          (append)",
    "  -C, --counter NAME:EXPR count the files for which EXPR is true",
    "      --dump-counters     show the counters that --summary uses",
    "  -o, --output LIST       these columns; with + in front, besides the",
    "                          usual ones",
    "  -H, --list-columns      list the columns",
    "  -u, --notruncate        do not cut text at the width of the terminal",
    "  -J, --json              print JSON",
    "  -r, --raw               print words without a table",
    "  -n, --noheadings        print no line with the names of the columns",
    "      --hyperlink[=WHEN]  accepted, without effect",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin lsfd_struct = {
    "lsfd", lsfd_builtin, BUILTIN_ENABLED, lsfd_doc,
    "lsfd [-lnrJu] [-p LIST] [-i[4|6]] [-Q EXPR] [--summary[=WHEN]] [-C NAME:EXPR] [-o LIST]", 0
};
