/* SPDX-License-Identifier: MIT */
/* lsof.c — list open files via /proc, in lsof 4.99's columns.
 *
 *   lsof [-aEglnNOPQRtUVwx] [-p PIDS] [-u USERS] [-c CMD] [-d FDS] [-g [PGIDS]]
 *        [-o[N]] [-i [SPEC]] [-s TCP:STATES] [-S [SEC]] [-T [KEYS]] [-F [FIELDS]]
 *        [+|-E] [+|-L [N]] [+|-r [T[cN][mFMT]]] [+f[gG]] [+c W] [+d DIR] [+D DIR]
 *        [-x [fl]] [--] [FILE...]
 *
 * Output: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME, with the
 * widths computed over the listed rows as lsof does. Each process gives
 * its cwd, rtd and txt rows, its mapped files (mem, DEL) and then its
 * descriptors with the access mode (r, w, u). Sockets are named from
 * /proc/net/{tcp,tcp6,udp,udp6,unix,netlink}.
 *
 * Only the /proc entries the caller may read are used: a process whose
 * links cannot be read gives lsof's "unknown" and NOFD rows, which -w
 * (and -t) leave out. Nothing is opened through /proc/PID/fd.
 *
 * Selections (-p -u -c, FILE, +d/+D, -d, -i) add up; -a requires all of
 * them. ^ before a -p, -u, -c or -d item excludes it. A bare number that
 * is not an existing file selects that PID. The status is 1 when any
 * PID, user, command or file asked for was not found.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <ctype.h>
#include <fcntl.h>
#include <dirent.h>
#include <pwd.h>
#include <regex.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>

#include "loadables.h"
#include "free-list.h"
#include "order.h"
#include "proc-stat.h"
#include "utility-signal.h"
#include "execute_cmd.h"

/* The standalone module may also be loaded by an unpatched shell. */
extern sh_builtin_func_t *bashos_sole_builtin;
extern int bashos_sole_depth;
#pragma weak bashos_sole_builtin
#pragma weak bashos_sole_depth

#define BL_MAX_ITEMS 256

/* ---- options and selection items ---------------------------------- */

typedef struct { long lo, hi; char name[8]; int excl; } bl_fdspec;
typedef struct { char *text; char *shown; regex_t re; int is_re; int excl; int found; } bl_cmdspec;
typedef struct {
    int fam;                 /* 0, 4 or 6 */
    int proto;               /* 0, IPPROTO_TCP or IPPROTO_UDP */
    int has_host; int host_v6; unsigned char host[16];
    int nports; unsigned lo[16], hi[16];
    int found;
    char *arg;               /* -V, the address as given; NULL is bare -i */
} bl_ispec;
typedef struct { dev_t dev; ino_t ino; int fswide; char *name; char *sockpath; int found; } bl_item;

typedef struct {
    int and_sel, terse, warn, numeric_uid, numeric_host, numeric_port, ppid_col;
    int field_mode; char fields[64]; int nul_term;
    int cmd_width;
    int pids[BL_MAX_ITEMS], pid_excl[BL_MAX_ITEMS], pid_found[BL_MAX_ITEMS];
    int n_pids, n_pid_excl;
    uid_t uids[BL_MAX_ITEMS], uid_excl[BL_MAX_ITEMS]; int uid_found[BL_MAX_ITEMS];
    char *uid_name[BL_MAX_ITEMS];
    int n_uids, n_uid_excl;
    int pgid_col;
    int pgids[BL_MAX_ITEMS], pgid_excl[BL_MAX_ITEMS], pgid_found[BL_MAX_ITEMS];
    int n_pgids, n_pgid_excl;
    int link_col;            /* +L shows NLINK; -L clears it (last one wins) */
    int have_link_sel;       /* +L followed by a number: nlink less than link_limit */
    unsigned long link_limit;
    int sel_unix;            /* -U */
    int sel_nfs;             /* -N */
    int nfs_found;
    int repeat_mode;         /* 0 off, 1 endless -r, 2 +r until nothing is listed */
    int repeat_secs;         /* delay; 0 does not repeat */
    int repeat_count;        /* c<N>, 0 means no limit */
    char *repeat_fmt;        /* m<fmt> for the marker; NULL is ======= */
    int saw_tcp;             /* -T was given; otherwise state is shown */
    int tcp_info;            /* bits: 1 state, 2 queues, 4 flags, 8 windows */
    int endpoint;            /* 0, 1 -E, 2 +E */
    int portmap;             /* +M */
    int direct_stat;         /* -O: stat directly, which this loadable already does */
    int stat_secs;           /* -S, clamped to at least 2 when given */
    int quiet_search;        /* -Q: a missed search is not a failure */
    int verbose_search;      /* -V */
    int file_flags;          /* +fg / +fG column */
    int file_flag_hex;       /* last of g/G was G */
    int path_mode;           /* 0 default, 1 -f simple files, 2 +f file systems */
    int xover;               /* 1 cross mounts, 2 follow symlinks */
    int saw_x, saw_dirwalk;
    bl_cmdspec cmds[64]; int n_cmds, n_cmd_incl;
    bl_fdspec fds[BL_MAX_ITEMS]; int n_fds, n_fd_incl;
    bl_ispec inet[32]; int n_inet;
    char tcp_states[16][16]; int tcp_state_excl[16]; int n_tcp_states;
    bl_item *items; size_t n_items, cap_items;
    int n_name_args;         /* FILE operands and +d/+D, found or not */
} bl_opts;

enum { BL_TCP_STATE = 1, BL_TCP_QUEUE = 2, BL_TCP_FLAGS = 4, BL_TCP_WIN = 8 };

/* ---- socket tables -------------------------------------------------- */

enum { BS_TCP = 1, BS_UDP, BS_UNIX, BS_NETLINK, BS_RAW };

typedef struct {
    unsigned long long ino;
    int kind, v6;
    unsigned char laddr[16], raddr[16];
    unsigned lport, rport;
    int state;
    unsigned long txq, rxq;
    char unum[24];
    int utype; unsigned long uflags;
    int nlproto;
    char *path;
} bl_sock;

static bl_sock *bl_socks;
static size_t bl_n_socks, bl_cap_socks;
static int bl_socks_loaded;

static int
bl_sock_cmp (const void *a, const void *b)
{
    unsigned long long x = ((const bl_sock *) a)->ino, y = ((const bl_sock *) b)->ino;
    return x < y ? -1 : x > y;
}

static bl_sock *
bl_sock_add (void)
{
    if (bl_n_socks == bl_cap_socks) {
        size_t cap = bl_cap_socks ? bl_cap_socks * 2 : 256;
        bl_sock *v = realloc (bl_socks, cap * sizeof *v);
        if (!v) return NULL;
        bl_socks = v; bl_cap_socks = cap;
    }
    bl_sock *s = &bl_socks[bl_n_socks++];
    memset (s, 0, sizeof *s);
    return s;
}

static void
bl_hex_addr (const char *hex, int v6, unsigned char *out)
{
    int words = v6 ? 4 : 1;
    for (int w = 0; w < words; w++) {
        char part[9];
        memcpy (part, hex + w * 8, 8); part[8] = '\0';
        uint32_t v = (uint32_t) strtoul (part, NULL, 16);
        memcpy (out + w * 4, &v, 4);
    }
}

static void
bl_load_inet (const char *file, int kind, int v6)
{
    FILE *f = fopen (file, "r");
    if (!f) return;
    char line[512];
    if (!fgets (line, sizeof line, f)) { fclose (f); return; }
    while (fgets (line, sizeof line, f)) {
        char local[64], remote[64];
        unsigned st; unsigned long txq, rxq, uid; unsigned long long ino;
        if (sscanf (line, " %*u: %63[0-9A-Fa-f:] %63[0-9A-Fa-f:] %x %lx:%lx %*x:%*x %*x %lu %*u %llu",
                    local, remote, &st, &txq, &rxq, &uid, &ino) != 7)
            continue;
        char *lc = strchr (local, ':'), *rc = strchr (remote, ':');
        size_t want = v6 ? 32 : 8;
        if (!lc || !rc || (size_t) (lc - local) != want || (size_t) (rc - remote) != want) continue;
        bl_sock *s = bl_sock_add ();
        if (!s) break;
        s->ino = ino; s->kind = kind; s->v6 = v6; s->state = st;
        s->txq = txq; s->rxq = rxq;
        bl_hex_addr (local, v6, s->laddr);
        bl_hex_addr (remote, v6, s->raddr);
        s->lport = (unsigned) strtoul (lc + 1, NULL, 16);
        s->rport = (unsigned) strtoul (rc + 1, NULL, 16);
    }
    fclose (f);
}

static void
bl_load_unix (void)
{
    FILE *f = fopen ("/proc/net/unix", "r");
    if (!f) return;
    char line[4352];
    if (!fgets (line, sizeof line, f)) { fclose (f); return; }
    while (fgets (line, sizeof line, f)) {
        char num[24]; unsigned long flags; unsigned type, st; unsigned long long ino; int off = 0;
        if (sscanf (line, "%23[0-9A-Fa-f]: %*x %*x %lx %x %x %llu%n",
                    num, &flags, &type, &st, &ino, &off) != 5)
            continue;
        bl_sock *s = bl_sock_add ();
        if (!s) break;
        s->ino = ino; s->kind = BS_UNIX; s->utype = type; s->uflags = flags; s->state = st;
        snprintf (s->unum, sizeof s->unum, "%s", num);
        char *p = line + off;
        while (*p == ' ') p++;
        size_t n = strcspn (p, "\n");
        if (n) s->path = strndup (p, n);
    }
    fclose (f);
}

static void
bl_load_netlink (void)
{
    FILE *f = fopen ("/proc/net/netlink", "r");
    if (!f) return;
    char line[512];
    if (!fgets (line, sizeof line, f)) { fclose (f); return; }
    while (fgets (line, sizeof line, f)) {
        int proto; unsigned long long ino;
        if (sscanf (line, "%*x %d %*u %*x %*u %*u %*u %*u %*u %llu", &proto, &ino) != 2) continue;
        bl_sock *s = bl_sock_add ();
        if (!s) break;
        s->ino = ino; s->kind = BS_NETLINK; s->nlproto = proto;
    }
    fclose (f);
}

static void
bl_load_socks (void)
{
    if (bl_socks_loaded) return;
    bl_socks_loaded = 1;
    bl_load_inet ("/proc/net/tcp", BS_TCP, 0);
    bl_load_inet ("/proc/net/tcp6", BS_TCP, 1);
    bl_load_inet ("/proc/net/udp", BS_UDP, 0);
    bl_load_inet ("/proc/net/udp6", BS_UDP, 1);
    bl_load_unix ();
    bl_load_netlink ();
    if (bl_n_socks > 1) qsort (bl_socks, bl_n_socks, sizeof *bl_socks, bl_sock_cmp);
}

static const bl_sock *
bl_sock_find (unsigned long long ino)
{
    bl_load_socks ();
    bl_sock key; key.ino = ino;
    return bl_n_socks ? bsearch (&key, bl_socks, bl_n_socks, sizeof *bl_socks, bl_sock_cmp) : NULL;
}

static void
bl_free_socks (void)
{
    for (size_t i = 0; i < bl_n_socks; i++) free (bl_socks[i].path);
    free (bl_socks);
    bl_socks = NULL; bl_n_socks = bl_cap_socks = 0; bl_socks_loaded = 0;
}

static const char *
bl_tcp_state (int st)
{
    static const char *names[] = { "", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
        "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING",
        "NEW_SYN_RECV" };
    return st > 0 && st < (int) (sizeof names / sizeof names[0]) ? names[st] : "UNKNOWN";
}

static const char *
bl_netlink_name (int proto)
{
    static const char *names[] = { "ROUTE", "UNUSED", "USERSOCK", "FIREWALL", "SOCK_DIAG",
        "NFLOG", "XFRM", "SELINUX", "ISCSI", "AUDIT", "FIB_LOOKUP", "CONNECTOR", "NETFILTER",
        "IP6_FW", "DNRTMSG", "KOBJECT_UEVENT", "GENERIC", "17", "SCSITRANSPORT", "ECRYPTFS",
        "RDMA", "CRYPTO", "SMC" };
    static char buf[16];
    if (proto >= 0 && proto < (int) (sizeof names / sizeof names[0])) return names[proto];
    snprintf (buf, sizeof buf, "%d", proto);
    return buf;
}

/* ---- rows ----------------------------------------------------------- */

typedef struct {
    int pid;
    char fd[16]; char acc, lock;
    char type[16], dev[40], szoff[32], node[32];
    char *name;              /* NAME column */
    char *fname;             /* -F n, when it differs (no state) */
    char proto[8], state[24];
    unsigned long long devnum; int have_devnum;
    long long size; int have_size;
    long long off; int have_off;
    unsigned long long ino; int have_ino;
    unsigned long txq, rxq; int have_q;
    unsigned long flags; int have_flags;
    unsigned long nlink; int have_nlink;
    int devchar;             /* DEVICE is a socket address or number (-F d) */
    const char *utype;       /* UNIX socket type name */
    /* matching */
    dev_t mdev; ino_t mino; int have_m;
    const bl_sock *sock;
} bl_row;

typedef struct {
    int pid, ppid, pgid;
    uid_t uid; int uid_known;
    char comm[64];
} bl_proc;

typedef struct {
    bl_row *v; size_t n, cap;
    bl_proc *procs; size_t n_procs, cap_procs;
} bl_table;

static void
bl_free_row (bl_row *r)
{
    free (r->name); free (r->fname);
    r->name = r->fname = NULL;
}

/* lsof's printable form of a name: \\, \b, \f, \n, \r and \t, ^X for the other
   control characters, and \xHH for every byte the locale cannot print. */
static char *
bl_safe (const char *s)
{
    static const char special[] = "\\\b\f\n\r\t", letter[] = "\\bfnrt";
    size_t left = strlen (s);
    char *out = malloc (4 * left + 1), *q = out;
    if (!out) return NULL;
    while (left) {
        if ((unsigned char) *s >= ' ' && (unsigned char) *s <= '~' && *s != '\\') {
            *q++ = *s++;
            left--;
            continue;
        }
        const char *at = strchr (special, *s);
        mbstate_t state = { 0 };
        wchar_t wide;
        size_t n = mbrtowc (&wide, s, left, &state);
        if (n > left || !n) { n = 1; wide = 0; }        /* not a character */
        left -= n;
        if (at) { *q++ = '\\'; *q++ = letter[at - special]; s++; }
        else if ((unsigned char) *s < 0x20) { *q++ = '^'; *q++ = (char) (*s++ + '@'); }
        else if (iswprint ((wint_t) wide)) while (n--) *q++ = *s++;
        else while (n--) q += sprintf (q, "\\x%02x", (unsigned char) *s++);
    }
    *q = '\0';
    return out;
}

static void
bl_set_name (bl_row *r, const char *name)
{
    free (r->name);
    r->name = bl_safe (name);
}

static void
bl_devstr (char *buf, size_t n, dev_t d)
{
    snprintf (buf, n, "%u,%u", major (d), minor (d));
}

static const char *
bl_stat_type (mode_t m)
{
    if (S_ISREG (m))  return "REG";
    if (S_ISDIR (m))  return "DIR";
    if (S_ISCHR (m))  return "CHR";
    if (S_ISBLK (m))  return "BLK";
    if (S_ISFIFO (m)) return "FIFO";
    if (S_ISSOCK (m)) return "sock";
    if (S_ISLNK (m))  return "LINK";
    return "unknown";
}

/* -o shows offsets in place of sizes; -oN sets how many decimal digits
   the 0t form may have before 0x is used (0: always 0t). */
static int bl_show_offset, bl_off_digits = 8;

static void
bl_fmt_offset (char *buf, size_t n, long long off)
{
    long long lim = 1;
    int big = 0;
    for (int i = 0; i < bl_off_digits && !big; i++) {
        if (lim > LLONG_MAX / 10) big = 1;
        else lim *= 10;
    }
    if (bl_off_digits == 0 || big || off < lim) snprintf (buf, n, "0t%lld", off);
    else snprintf (buf, n, "0x%llx", (unsigned long long) off);
}

static void
bl_set_offset (bl_row *r, long long off)
{
    r->off = off; r->have_off = 1;
    bl_fmt_offset (r->szoff, sizeof r->szoff, off);
}

static void
bl_set_size (bl_row *r, long long size)
{
    r->size = size; r->have_size = 1;
    snprintf (r->szoff, sizeof r->szoff, "%lld", size);
}

static void
bl_set_inode (bl_row *r, unsigned long long ino)
{
    r->ino = ino; r->have_ino = 1;
    snprintf (r->node, sizeof r->node, "%llu", ino);
}

/* Describe a path that stat() answered: cwd, rtd, txt, mem or a descriptor. */
static void
bl_fill_stat (bl_row *r, const struct stat *st, int offset_known, long long off)
{
    snprintf (r->type, sizeof r->type, "%s", bl_stat_type (st->st_mode));
    dev_t shown = (S_ISCHR (st->st_mode) || S_ISBLK (st->st_mode)) ? st->st_rdev : st->st_dev;
    bl_devstr (r->dev, sizeof r->dev, shown);
    r->devnum = st->st_dev; r->have_devnum = 1;
    r->nlink = (unsigned long) st->st_nlink; r->have_nlink = 1;
    if (S_ISREG (st->st_mode) || S_ISDIR (st->st_mode) || !offset_known)
        bl_set_size (r, (long long) st->st_size);
    else
        bl_set_offset (r, off);
    if (offset_known && (S_ISREG (st->st_mode) || S_ISDIR (st->st_mode))) {
        r->off = off; r->have_off = 1;
    }
    bl_set_inode (r, (unsigned long long) st->st_ino);
    r->mdev = st->st_dev; r->mino = st->st_ino; r->have_m = 1;
}

static int
bl_table_add (bl_table *t, const bl_row *r)
{
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2 : 128;
        bl_row *v = realloc (t->v, cap * sizeof *v);
        if (!v) return -1;
        t->v = v; t->cap = cap;
    }
    t->v[t->n++] = *r;
    return 0;
}

/* ---- per-process collection --------------------------------------- */

static int
bl_read_proc (int pid, bl_proc *p)
{
    char path[64], buf[1024], *name, *rest, state;
    memset (p, 0, sizeof *p);
    p->pid = pid;
    snprintf (path, sizeof path, "/proc/%d/stat", pid);
    if (!(rest = proc_stat_read (path, buf, sizeof buf, &name))) return -1;
    strncat (p->comm, name, sizeof p->comm - 1);
    if (sscanf (rest, " %c %d %d", &state, &p->ppid, &p->pgid) != 3) return -1;
    /* lsof lists nothing for a zombie: it has no files left. */
    if (state == 'Z') return -1;
    snprintf (path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen (path, "r");
    if (f) {
        char line[256];
        while (fgets (line, sizeof line, f)) {
            uintmax_t u;
            if (!strncmp (line, "Uid:", 4) && sscanf (line + 4, "%ju", &u) == 1
                && (uintmax_t) (uid_t) u == u) {
                p->uid = (uid_t) u; p->uid_known = 1;
                break;
            }
        }
        fclose (f);
    }
    return 0;
}

/* cwd, rtd, txt: lsof's "unknown" row when the link cannot be read. */
static void
bl_link_row (bl_row *r, int pid, const char *link, const char *fdname)
{
    char path[64], target[4096];
    memset (r, 0, sizeof *r);
    r->pid = pid; r->acc = ' '; r->lock = ' ';
    snprintf (r->fd, sizeof r->fd, "%s", fdname);
    snprintf (path, sizeof path, "/proc/%d/%s", pid, link);
    ssize_t n = readlink (path, target, sizeof target - 1);
    if (n < 0) {
        int e = errno;
        char dir[32];
        struct stat dst;
        snprintf (dir, sizeof dir, "/proc/%d", pid);
        if (e == ENOENT && stat (dir, &dst) != 0) {
            r->fd[0] = '\0';     /* the process has gone: no row */
            return;
        }
        snprintf (r->type, sizeof r->type, "unknown");
        char msg[4200];
        if (e == ENOENT && !strcmp (link, "exe"))
            snprintf (msg, sizeof msg, "%s", path);
        else
            snprintf (msg, sizeof msg, "%s (readlink: %s)", path, strerror (e));
        bl_set_name (r, msg);
        return;
    }
    target[n] = '\0';
    struct stat st;
    if (stat (path, &st) == 0)
        bl_fill_stat (r, &st, 0, 0);
    else
        snprintf (r->type, sizeof r->type, "unknown");
    bl_set_name (r, target);
}

static int
bl_ll_cmp (const void *a, const void *b)
{
    long long x = *(const long long *) a, y = *(const long long *) b;
    return x < y ? -1 : x > y;
}

/* Access mode, offset and flags; eventfd, pidfd and eventpoll details as
   lsof appends them to the name. */
static void
bl_read_fdinfo (int pid, const char *fd, bl_row *r, long long *pos, int *have_pos,
                char *extra, size_t extra_n, const char *anon)
{
    char path[80], line[512];
    long long tfds[64];
    int n_tfd = 0;
    r->acc = ' '; *have_pos = 0;
    if (extra_n) extra[0] = '\0';
    snprintf (path, sizeof path, "/proc/%d/fdinfo/%s", pid, fd);
    FILE *f = fopen (path, "r");
    if (!f) return;
    while (fgets (line, sizeof line, f)) {
        long long v; unsigned long fl;
        if (sscanf (line, "pos: %lld", &v) == 1) { *pos = v; *have_pos = 1; }
        else if (sscanf (line, "flags: %lo", &fl) == 1) {
            /* Low two bits only. musl's O_ACCMODE also includes O_PATH. */
            int mode = (int) (fl & 3);
            r->acc = mode == O_RDONLY ? 'r' : mode == O_WRONLY ? 'w' : 'u';
            r->flags = fl; r->have_flags = 1;
        } else if (anon && !strcmp (anon, "eventfd") && sscanf (line, "eventfd-id: %lld", &v) == 1)
            snprintf (extra, extra_n, ":%lld", v);
        else if (anon && !strcmp (anon, "pidfd") && sscanf (line, "Pid: %lld", &v) == 1)
            snprintf (extra, extra_n, ":%lld", v);
        else if (anon && !strcmp (anon, "eventpoll") && sscanf (line, "tfd: %lld", &v) == 1
                 && n_tfd < (int) (sizeof tfds / sizeof tfds[0]))
            tfds[n_tfd++] = v;
    }
    fclose (f);
    if (n_tfd) {
        qsort (tfds, (size_t) n_tfd, sizeof tfds[0], bl_ll_cmp);
        size_t used = 0;
        for (int i = 0; i < n_tfd && used + 1 < extra_n; i++) {
            if (i && tfds[i] == tfds[i - 1]) continue;
            used += (size_t) snprintf (extra + used, extra_n - used, "%c%lld", used ? ',' : ':', tfds[i]);
        }
    }
}

/* Each address is looked up once per run, a failed lookup too. */
typedef struct { int v6; unsigned char a[16]; char *name; } bl_hostname;
static bl_hostname *bl_hosts;
static size_t bl_n_hosts, bl_cap_hosts;

static const char *
bl_host_cached (int v6, const unsigned char *a, int *known)
{
    for (size_t i = 0; i < bl_n_hosts; i++)
        if (bl_hosts[i].v6 == v6 && !memcmp (bl_hosts[i].a, a, v6 ? 16 : 4)) {
            *known = 1;
            return bl_hosts[i].name;
        }
    *known = 0;
    return NULL;
}

static void
bl_host_remember (int v6, const unsigned char *a, const char *name)
{
    if (bl_n_hosts == bl_cap_hosts) {
        size_t cap = bl_cap_hosts ? bl_cap_hosts * 2 : 16;
        bl_hostname *v = realloc (bl_hosts, cap * sizeof *v);
        if (!v) return;
        bl_hosts = v; bl_cap_hosts = cap;
    }
    bl_hostname *h = &bl_hosts[bl_n_hosts];
    memset (h, 0, sizeof *h);
    h->v6 = v6;
    memcpy (h->a, a, v6 ? 16 : 4);
    h->name = name ? strdup (name) : NULL;
    if (name && !h->name) return;
    bl_n_hosts++;
}

static void
bl_free_hosts (void)
{
    for (size_t i = 0; i < bl_n_hosts; i++) free (bl_hosts[i].name);
    free (bl_hosts);
    bl_hosts = NULL; bl_n_hosts = bl_cap_hosts = 0;
}

static void
bl_format_inet_addr (const bl_opts *o, char *out, size_t n, int v6, const unsigned char *a,
                     unsigned port, int proto)
{
    char host[NI_MAXHOST] = "", serv[NI_MAXSERV] = "";
    int zero = 1;
    for (int i = 0; i < (v6 ? 16 : 4); i++) if (a[i]) zero = 0;
    if (zero)
        snprintf (host, sizeof host, "*");
    else {
        int done = 0, known = 0;
        const char *cached = o->numeric_host ? NULL : bl_host_cached (v6, a, &known);
        if (cached) { snprintf (host, sizeof host, "%s", cached); done = 1; }
        if (!o->numeric_host && !known) {
            struct sockaddr_storage ss; socklen_t len;
            memset (&ss, 0, sizeof ss);
            if (v6) {
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) &ss;
                s6->sin6_family = AF_INET6; memcpy (&s6->sin6_addr, a, 16); len = sizeof *s6;
            } else {
                struct sockaddr_in *s4 = (struct sockaddr_in *) &ss;
                s4->sin_family = AF_INET; memcpy (&s4->sin_addr, a, 4); len = sizeof *s4;
            }
            done = getnameinfo ((struct sockaddr *) &ss, len, host, sizeof host, NULL, 0, NI_NAMEREQD) == 0;
            bl_host_remember (v6, a, done ? host : NULL);
        }
        if (!done) {
            char num[INET6_ADDRSTRLEN];
            inet_ntop (v6 ? AF_INET6 : AF_INET, a, num, sizeof num);
            if (v6) snprintf (host, sizeof host, "[%s]", num);
            else snprintf (host, sizeof host, "%s", num);
        }
    }
    if (port == 0)
        snprintf (serv, sizeof serv, "*");
    else {
        struct servent *se = o->numeric_port ? NULL
            : getservbyport (htons ((uint16_t) port), proto == BS_TCP ? "tcp" : "udp");
        if (se) snprintf (serv, sizeof serv, "%s", se->s_name);
        else snprintf (serv, sizeof serv, "%u", port);
    }
    snprintf (out, n, "%s:%s", host, serv);
}

/* Default (no -T) is lsof's -Ts: the TCP or UNIX state. -T alone clears
   that. -T with keys starts from nothing and adds the keys that were named. */
static int
bl_tcp_on (const bl_opts *o, int bit)
{
    if (!o->saw_tcp) return bit == BL_TCP_STATE;
    return (o->tcp_info & bit) != 0;
}

static void
bl_socket_row (const bl_opts *o, bl_row *r, const char *fdpath, unsigned long long ino,
               const struct stat *st, long long pos)
{
    const bl_sock *s = bl_sock_find (ino);
    bl_set_offset (r, pos);
    bl_set_inode (r, ino);
    r->sock = s;
    if (s && (s->kind == BS_TCP || s->kind == BS_UDP)) {
        char l[NI_MAXHOST + NI_MAXSERV + 4], rem[NI_MAXHOST + NI_MAXSERV + 4], name[2 * (NI_MAXHOST + NI_MAXSERV + 4) + 4];
        snprintf (r->type, sizeof r->type, "IPv%c", s->v6 ? '6' : '4');
        snprintf (r->dev, sizeof r->dev, "%llu", ino);
        r->devchar = 1;
        snprintf (r->proto, sizeof r->proto, "%s", s->kind == BS_TCP ? "TCP" : "UDP");
        snprintf (r->node, sizeof r->node, "%s", r->proto);
        r->have_ino = 0;
        r->txq = s->txq; r->rxq = s->rxq; r->have_q = 1;
        bl_format_inet_addr (o, l, sizeof l, s->v6, s->laddr, s->lport, s->kind);
        int zero = s->rport == 0;
        for (int i = 0; i < (s->v6 ? 16 : 4); i++) if (s->raddr[i]) zero = 0;
        if (!zero) {
            bl_format_inet_addr (o, rem, sizeof rem, s->v6, s->raddr, s->rport, s->kind);
            snprintf (name, sizeof name, "%s->%s", l, rem);
        } else
            snprintf (name, sizeof name, "%s", l);
        r->fname = bl_safe (name);
        if (s->kind == BS_TCP)
            snprintf (r->state, sizeof r->state, "%s", bl_tcp_state (s->state));
        char extra[96];
        size_t eu = 0;
        extra[0] = '\0';
        if (s->kind == BS_TCP && bl_tcp_on (o, BL_TCP_STATE) && r->state[0])
            eu += (size_t) snprintf (extra + eu, sizeof extra - eu, "%s", r->state);
        if (s->kind == BS_TCP && bl_tcp_on (o, BL_TCP_QUEUE) && r->have_q)
            eu += (size_t) snprintf (extra + eu, sizeof extra - eu, "%sQR=%lu QS=%lu",
                                    eu ? " " : "", r->rxq, r->txq);
        if (eu) {
            char full[sizeof name + 96];
            snprintf (full, sizeof full, "%s (%s)", name, extra);
            bl_set_name (r, full);
        } else if (s->kind == BS_TCP)
            bl_set_name (r, name);
        else {
            char full[sizeof name + 32];
            snprintf (full, sizeof full, "%s ", name);
            bl_set_name (r, full);
        }
        return;
    }
    if (s && s->kind == BS_UNIX) {
        static const char *types[] = { "?", "STREAM", "DGRAM", "RAW", "RDM", "SEQPACKET" };
        static const char *states[] = { "?", "UNCONNECTED", "CONNECTING", "CONNECTED", "DISCONNECTING" };
        snprintf (r->type, sizeof r->type, "unix");
        snprintf (r->dev, sizeof r->dev, "0x%s", s->unum);
        r->devchar = 1;
        const char *ty = s->utype < 6 ? types[s->utype] : "?";
        const char *stn = (s->uflags & 0x10000) ? "LISTEN" : s->state < 5 ? states[s->state] : "?";
        snprintf (r->state, sizeof r->state, "%s", stn);
        char base[4400], full[4500];
        if (s->path) snprintf (base, sizeof base, "%s type=%s", s->path, ty);
        else snprintf (base, sizeof base, "type=%s", ty);
        if (bl_tcp_on (o, BL_TCP_STATE))
            snprintf (full, sizeof full, "%s (%s)", base, stn);
        else
            snprintf (full, sizeof full, "%s", base);
        r->fname = bl_safe (base);
        bl_set_name (r, full);
        r->utype = ty;
        return;
    }
    if (s && s->kind == BS_NETLINK) {
        snprintf (r->type, sizeof r->type, "netlink");
        bl_set_name (r, bl_netlink_name (s->nlproto));
        return;
    }
    /* Not in this namespace's tables: name the protocol as lsof does. */
    char proto[64];
    snprintf (r->type, sizeof r->type, "sock");
    bl_devstr (r->dev, sizeof r->dev, st->st_dev);
    r->devnum = st->st_dev; r->have_devnum = 1;
    ssize_t n = getxattr (fdpath, "system.sockprotoname", proto, sizeof proto - 1);
    if (n > 0) {
        proto[n] = '\0';
        char msg[96];
        snprintf (msg, sizeof msg, "protocol: %s", proto);
        bl_set_name (r, msg);
    } else
        bl_set_name (r, "can't identify protocol");
}

/* /proc/locks: lsof's lock column (R/W whole file, r/w part of it). */
typedef struct { int pid; unsigned maj, min; unsigned long long ino; char c; } bl_lock;
static bl_lock *bl_locks;
static size_t bl_n_locks;
static int bl_locks_loaded;

static void
bl_load_locks (void)
{
    if (bl_locks_loaded) return;
    bl_locks_loaded = 1;
    FILE *f = fopen ("/proc/locks", "r");
    if (!f) return;
    char line[512];
    size_t cap = 0;
    while (fgets (line, sizeof line, f)) {
        char kind[16], rw[16], end[32];
        int pid; unsigned maj, min; unsigned long long ino, start;
        if (strstr (line, "->")) continue;    /* a waiter, not a holder */
        if (sscanf (line, "%*d: %15s %*s %15s %d %x:%x:%llu %llu %31s",
                    kind, rw, &pid, &maj, &min, &ino, &start, end) != 8 || pid <= 0)
            continue;
        if (bl_n_locks == cap) {
            size_t nc = cap ? cap * 2 : 32;
            bl_lock *v = realloc (bl_locks, nc * sizeof *v);
            if (!v) break;
            bl_locks = v; cap = nc;
        }
        int whole = start == 0 && !strcmp (end, "EOF");
        int wr = !strcmp (rw, "WRITE");
        bl_lock *l = &bl_locks[bl_n_locks++];
        l->pid = pid; l->maj = maj; l->min = min; l->ino = ino;
        l->c = wr ? (whole ? 'W' : 'w') : (whole ? 'R' : 'r');
    }
    fclose (f);
}

static char
bl_lock_char (int pid, dev_t dev, ino_t ino)
{
    bl_load_locks ();
    for (size_t i = 0; i < bl_n_locks; i++)
        if (bl_locks[i].pid == pid && bl_locks[i].ino == (unsigned long long) ino
            && bl_locks[i].maj == major (dev) && bl_locks[i].min == minor (dev))
            return bl_locks[i].c;
    return ' ';
}

static void
bl_free_locks (void)
{
    free (bl_locks);
    bl_locks = NULL; bl_n_locks = 0; bl_locks_loaded = 0;
}

static void
bl_fd_row (const bl_opts *o, bl_row *r, int pid, const char *fdname)
{
    char path[80], target[4096];
    memset (r, 0, sizeof *r);
    r->pid = pid; r->lock = ' ';
    snprintf (r->fd, sizeof r->fd, "%s", fdname);
    snprintf (path, sizeof path, "/proc/%d/fd/%s", pid, fdname);
    ssize_t n = readlink (path, target, sizeof target - 1);
    if (n < 0) { r->acc = ' '; snprintf (r->type, sizeof r->type, "unknown"); bl_set_name (r, path); return; }
    target[n] = '\0';
    const char *anon = NULL;
    char anon_kind[64] = "";
    int bracketed = 0;
    if (!strncmp (target, "anon_inode:", 11)) {
        const char *k = target + 11;
        size_t kl = strlen (k);
        if (*k == '[' && kl > 1 && k[kl - 1] == ']') { k++; kl -= 2; bracketed = 1; }
        if (kl >= sizeof anon_kind) kl = sizeof anon_kind - 1;
        memcpy (anon_kind, k, kl); anon_kind[kl] = '\0';
        anon = anon_kind;
    }
    long long pos = 0; int have_pos = 0;
    char extra[256];
    bl_read_fdinfo (pid, fdname, r, &pos, &have_pos, extra, sizeof extra, anon);
    struct stat st;
    if (stat (path, &st) != 0) {
        snprintf (r->type, sizeof r->type, "unknown");
        bl_set_name (r, target);
        return;
    }
    if (S_ISSOCK (st.st_mode) || !strncmp (target, "socket:", 7)) {
        r->mdev = st.st_dev; r->mino = st.st_ino; r->have_m = 1;
        bl_socket_row (o, r, path, (unsigned long long) st.st_ino, &st, pos);
        return;
    }
    bl_fill_stat (r, &st, have_pos, pos);
    if (S_ISREG (st.st_mode)) r->lock = bl_lock_char (pid, st.st_dev, st.st_ino);
    if (anon) {
        char name[400];
        snprintf (r->type, sizeof r->type, "a_inode");
        bl_set_size (r, (long long) st.st_size);
        if (bracketed) snprintf (name, sizeof name, "[%s%s]", anon_kind, extra);
        else snprintf (name, sizeof name, "%s%s", anon_kind, extra);
        bl_set_name (r, name);
        return;
    }
    if (!strncmp (target, "pipe:", 5)) {
        bl_set_name (r, "pipe");
        return;
    }
    bl_set_name (r, target);
}

static int
bl_fd_name_cmp (const void *a, const void *b)
{
    const char *x = *(char *const *) a, *y = *(char *const *) b;
    long lx = strtol (x, NULL, 10), ly = strtol (y, NULL, 10);
    return lx < ly ? -1 : lx > ly;
}

/* Debian lsof closes descriptors above 2 at startup. Omit them only for
   the process that stands for lsof. A shell continuing after the command
   still owns its files, even if its parent has identical descriptors. */
static int
bl_own_process (void)
{
    if (currently_executing_command && (currently_executing_command->flags & CMD_NO_FORK))
        return 1;
    return &bashos_sole_builtin && &bashos_sole_depth && bashos_sole_builtin &&
           bashos_sole_builtin == this_shell_builtin && bashos_sole_depth == executing_builtin;
}

/* ---- matching -------------------------------------------------------- */

static int
bl_fd_matches (const bl_fdspec *f, const char *fd)
{
    if (f->name[0]) return !strcmp (f->name, fd);
    char *end;
    if (!isdigit ((unsigned char) fd[0])) return 0;
    long v = strtol (fd, &end, 10);
    return v >= f->lo && v <= f->hi;
}

static int
bl_cmd_matches (const bl_cmdspec *c, const char *comm)
{
    if (c->is_re) return regexec (&c->re, comm, 0, NULL, 0) == 0;
    return !strncmp (comm, c->text, strlen (c->text));
}

/* NFS mounts, refreshed with the socket tables so -N follows a remount. */
static dev_t *bl_nfs_devs;
static size_t bl_n_nfs, bl_cap_nfs;
static int bl_nfs_loaded;

static void
bl_load_nfs (void)
{
    if (bl_nfs_loaded) return;
    bl_nfs_loaded = 1;
    FILE *f = fopen ("/proc/self/mountinfo", "r");
    if (!f) return;
    char line[1024];
    while (fgets (line, sizeof line, f)) {
        unsigned maj, min;
        if (sscanf (line, "%*d %*d %u:%u", &maj, &min) != 2) continue;
        char *sep = strstr (line, " - ");
        if (!sep) continue;
        char fstype[64];
        if (sscanf (sep + 3, "%63s", fstype) != 1) continue;
        if (strcmp (fstype, "nfs") && strcmp (fstype, "nfs4")) continue;
        if (bl_n_nfs == bl_cap_nfs) {
            size_t cap = bl_cap_nfs ? bl_cap_nfs * 2 : 8;
            dev_t *v = realloc (bl_nfs_devs, cap * sizeof *v);
            if (!v) break;
            bl_nfs_devs = v; bl_cap_nfs = cap;
        }
        bl_nfs_devs[bl_n_nfs++] = makedev (maj, min);
    }
    fclose (f);
}

static void
bl_free_nfs (void)
{
    free (bl_nfs_devs);
    bl_nfs_devs = NULL; bl_n_nfs = bl_cap_nfs = 0; bl_nfs_loaded = 0;
}

static int
bl_is_nfs (const bl_row *r)
{
    if (!r->have_devnum) return 0;
    bl_load_nfs ();
    for (size_t i = 0; i < bl_n_nfs; i++)
        if (r->devnum == (unsigned long long) bl_nfs_devs[i]) return 1;
    return 0;
}

static int
bl_is_unix (const bl_row *r)
{
    return r->sock && r->sock->kind == BS_UNIX;
}

static int
bl_inet_matches (const bl_opts *o, const bl_row *r)
{
    const bl_sock *s = r->sock;
    if (!s || (s->kind != BS_TCP && s->kind != BS_UDP)) return 0;
    if (o->n_tcp_states && s->kind == BS_TCP) {
        const char *name = bl_tcp_state (s->state);
        int incl = 0, any_incl = 0;
        for (int i = 0; i < o->n_tcp_states; i++) {
            int m = !strcasecmp (o->tcp_states[i], name);
            if (o->tcp_state_excl[i]) { if (m) return 0; }
            else { any_incl = 1; if (m) incl = 1; }
        }
        if (any_incl && !incl) return 0;
    }
    if (o->n_inet == 0) return 1;
    for (int i = 0; i < o->n_inet; i++) {
        const bl_ispec *q = &o->inet[i];
        if (q->fam && q->fam != (s->v6 ? 6 : 4)) continue;
        if (q->proto && q->proto != (s->kind == BS_TCP ? IPPROTO_TCP : IPPROTO_UDP)) continue;
        if (q->has_host) {
            int hit = 0;
            if (q->host_v6 == s->v6)
                hit = !memcmp (q->host, s->laddr, s->v6 ? 16 : 4) || !memcmp (q->host, s->raddr, s->v6 ? 16 : 4);
            if (!hit) continue;
        }
        if (q->nports) {
            int hit = 0;
            for (int k = 0; k < q->nports && !hit; k++)
                hit = (s->lport >= q->lo[k] && s->lport <= q->hi[k])
                      || (s->rport && s->rport >= q->lo[k] && s->rport <= q->hi[k]);
            if (!hit) continue;
        }
        return 1;
    }
    return 0;
}

static int
bl_item_matches (const bl_opts *o, const bl_row *r, int mark, const char **name)
{
    int hit = 0;
    if (!r->have_m) return 0;
    for (size_t i = 0; i < o->n_items; i++) {
        bl_item *it = &o->items[i];
        /* A socket file names the UNIX socket bound at that path. */
        int bound = it->sockpath && r->sock && r->sock->kind == BS_UNIX && r->sock->path
                    && (!strcmp (r->sock->path, it->sockpath) || !strcmp (r->sock->path, it->name));
        if (bound || (it->fswide ? r->mdev == it->dev : (r->mdev == it->dev && r->mino == it->ino))) {
            if (!hit && name && !it->fswide) *name = it->name;
            hit = 1;
            if (mark) it->found = 1;
            else return 1;
        }
    }
    return hit;
}

/* A row matched through a FILE operand is named by the operand. */
static void
bl_rename (bl_row *r, const char *operand)
{
    if (r->utype) {
        char base[4400], full[4500];
        snprintf (base, sizeof base, "%s type=%s", operand, r->utype);
        snprintf (full, sizeof full, "%s (%s)", base, r->state);
        free (r->fname);
        r->fname = bl_safe (base);
        bl_set_name (r, full);
    } else
        bl_set_name (r, operand);
}

/* ---- output ------------------------------------------------------------ */

static const char *
bl_login (const bl_opts *o, uid_t uid)
{
    if (o->numeric_uid) return NULL;
    struct passwd *pw = getpwuid (uid);
    if (!pw && o->warn)
        fprintf (stderr, "lsof: no pwd entry for UID %ju\n", (uintmax_t) uid);
    return pw ? pw->pw_name : NULL;
}

/* Cache successful lookups for this table only. Each miss warns on both
   passes, first while measuring columns and again while printing rows. */
struct bl_user_cache { int valid; uid_t uid; char login[64]; };

static const char *
bl_user (const bl_opts *o, const bl_proc *p, struct bl_user_cache *cache, char *number)
{
    if (!p->uid_known) return "?";
    if (cache->valid && cache->uid == p->uid) return cache->login;
    const char *login = bl_login (o, p->uid);
    if (!login) {
        snprintf (number, 32, "%ju", (uintmax_t) p->uid);
        return number;
    }
    cache->valid = 1;
    cache->uid = p->uid;
    snprintf (cache->login, sizeof cache->login, "%s", login);
    return cache->login;
}

/* COMMAND as lsof prints it: a space as \x20, control characters as ^X,
   then cut to the +c width (9 by default). */
static void
bl_cmd_text (const bl_opts *o, const char *comm, char *out, size_t n)
{
    char esc[256];
    size_t k = 0;
    for (const unsigned char *p = (const unsigned char *) comm; *p && k + 5 < sizeof esc; p++) {
        if (*p == ' ') k += (size_t) snprintf (esc + k, sizeof esc - k, "\\x20");
        else if (*p < 0x20) { esc[k++] = '^'; esc[k++] = (char) (*p + '@'); }
        else if (*p == 0x7f) { esc[k++] = '^'; esc[k++] = '?'; }
        else esc[k++] = (char) *p;
    }
    esc[k] = '\0';
    size_t w = o->cmd_width > 0 ? (size_t) o->cmd_width : sizeof esc;
    if (w >= n) w = n - 1;
    snprintf (out, n, "%.*s", (int) w, esc);
}

static int
bl_wants (const bl_opts *o, char c)
{
    return o->fields[0] == '\0' || strchr (o->fields, c) != NULL;
}

static void
bl_field (const bl_opts *o, char id, const char *fmt, ...)
{
    va_list ap;
    putchar (id);
    va_start (ap, fmt);
    vprintf (fmt, ap);
    va_end (ap);
    putchar (o->nul_term ? '\0' : '\n');
}

static void
bl_emit_field_proc (const bl_opts *o, const bl_proc *p)
{
    bl_field (o, 'p', "%d", p->pid);
    if (bl_wants (o, 'g')) bl_field (o, 'g', "%d", p->pgid);
    if (bl_wants (o, 'R')) bl_field (o, 'R', "%d", p->ppid);
    if (bl_wants (o, 'c')) {
        char *comm = bl_safe (p->comm);
        bl_field (o, 'c', "%s", comm ? comm : "");
        free (comm);
    }
    if (bl_wants (o, 'u') && p->uid_known) bl_field (o, 'u', "%ju", (uintmax_t) p->uid);
    if (bl_wants (o, 'L') && p->uid_known) {
        const char *login = bl_login (o, p->uid);
        if (login) bl_field (o, 'L', "%s", login);
    }
    if (o->nul_term) putchar ('\n');
}

static void
bl_emit_field_row (const bl_opts *o, const bl_row *r)
{
    int any = 0;
    if (bl_wants (o, 'f')) { bl_field (o, 'f', "%s", r->fd); any = 1; }
    if (bl_wants (o, 'a')) { bl_field (o, 'a', "%c", r->acc); any = 1; }
    if (bl_wants (o, 'l')) { bl_field (o, 'l', "%c", r->lock); any = 1; }
    if (bl_wants (o, 't') && r->type[0]) { bl_field (o, 't', "%s", r->type); any = 1; }
    if (bl_wants (o, 'G') && r->have_flags) { bl_field (o, 'G', "0x%lx;0x0", r->flags); any = 1; }
    if (bl_wants (o, 'd') && r->devchar) { bl_field (o, 'd', "%s", r->dev); any = 1; }
    if (bl_wants (o, 'D') && r->have_devnum) { bl_field (o, 'D', "0x%llx", r->devnum); any = 1; }
    if (bl_wants (o, 's') && r->have_size) { bl_field (o, 's', "%lld", r->size); any = 1; }
    if (bl_wants (o, 'o') && r->have_off) { bl_field (o, 'o', "0t%lld", r->off); any = 1; }
    if (bl_wants (o, 'i') && r->have_ino) { bl_field (o, 'i', "%llu", r->ino); any = 1; }
    if (bl_wants (o, 'k') && r->have_nlink) { bl_field (o, 'k', "%lu", r->nlink); any = 1; }
    if (bl_wants (o, 'P') && r->proto[0]) { bl_field (o, 'P', "%s", r->proto); any = 1; }
    if (bl_wants (o, 'n') && (r->fname || r->name)) { bl_field (o, 'n', "%s", r->fname ? r->fname : r->name); any = 1; }
    if (bl_wants (o, 'T') && r->state[0]) { bl_field (o, 'T', "ST=%s", r->state); any = 1; }
    if (bl_wants (o, 'T') && r->have_q) {
        bl_field (o, 'T', "QR=%lu", r->rxq); bl_field (o, 'T', "QS=%lu", r->txq); any = 1;
    }
    if (o->nul_term && any) putchar ('\n');
}

static const bl_proc *
bl_table_proc (const bl_table *t, int pid)
{
    size_t lo = 0, hi = t->n_procs;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (t->procs[mid].pid < pid) lo = mid + 1;
        else hi = mid;
    }
    return lo < t->n_procs && t->procs[lo].pid == pid ? &t->procs[lo] : NULL;
}

/* The SIZE/OFF cell, or with -o the offset (blank when it is not known). */
static const char *
bl_szoff_text (const bl_row *r, char *buf, size_t n)
{
    if (!bl_show_offset) return r->szoff;
    if (!r->have_off) return "";
    bl_fmt_offset (buf, n, r->off);
    return buf;
}

/* +fg abbreviations, in the order lsof 4.99 prints them. +fG is the hex form
   and the last of g and G decides which. The bits are the kernel's, which
   fdinfo prints: a 64-bit libc defines O_LARGEFILE as 0. */
static void
bl_flag_text (const bl_opts *o, const bl_row *r, char *buf, size_t n)
{
    enum {
        B_CREAT = 00000100, B_EXCL = 00000200, B_NOCTTY = 00000400, B_TRUNC = 00001000,
        B_APPEND = 00002000, B_NONBLOCK = 00004000, B_DSYNC = 00010000, B_ASYNC = 00020000,
        B_DIRECT = 00040000, B_LARGEFILE = 00100000, B_DIRECTORY = 00200000,
        B_NOFOLLOW = 00400000, B_NOATIME = 01000000, B_CLOEXEC = 02000000,
        B_SYNC = 04010000, B_TMPFILE = 020200000
    };
    buf[0] = '\0';
    if (!o->file_flags || !r->have_flags || n < 2) return;
    if (o->file_flag_hex) {
        snprintf (buf, n, "0x%lx;0x0", r->flags);
        return;
    }
    unsigned long fl = r->flags;
    struct { unsigned long bit; const char *name; int kind; } tab[] = {
        { 0, "W", 1 }, { 0, "RW", 2 },
        { B_CREAT, "CR", 0 }, { B_EXCL, "EXCL", 0 }, { B_NOCTTY, "NTTY", 0 },
        { B_TRUNC, "TR", 0 }, { B_APPEND, "AP", 0 }, { B_NONBLOCK, "ND", 0 },
        { B_SYNC, "SYN", 0 }, { B_ASYNC, "ASYN", 0 }, { B_DIRECT, "DIR", 0 },
        { B_DIRECTORY, "DTY", 0 }, { B_NOFOLLOW, "NFLK", 0 }, { B_NOATIME, "NATM", 0 },
        { B_DSYNC, "DSYN", 0 }, { B_LARGEFILE, "LG", 0 }, { B_CLOEXEC, "CX", 0 },
        { B_TMPFILE, "TMPF", 0 },
    };
    int acc = (int) (fl & 3);
    size_t u = 0;
    for (size_t i = 0; i < sizeof tab / sizeof tab[0] && u + 1 < n; i++) {
        int on = 0;
        if (tab[i].kind == 1) on = acc == O_WRONLY;
        else if (tab[i].kind == 2) on = acc == O_RDWR;
        else if (tab[i].bit == B_SYNC) on = (fl & B_SYNC) == B_SYNC;
        else if (tab[i].bit == B_DSYNC) on = (fl & B_DSYNC) != 0 && (fl & B_SYNC) != B_SYNC;
        else if (tab[i].bit == B_TMPFILE) on = (fl & B_TMPFILE) == B_TMPFILE;
        else on = (fl & tab[i].bit) != 0;
        if (!on) continue;
        u += (size_t) snprintf (buf + u, n - u, "%s%s", u ? "," : "", tab[i].name);
    }
}

static void
bl_print_table (const bl_opts *o, const bl_table *t)
{
    size_t cw = 7, pw = 3, rw = 4, gw = 4, uw = 4, fw = 0, tw = 4, flagw = 9, dw = 6, sw = 8, lkw = 5, nw = 4;
    char cmd[64], num[32], szoff[32], flags[128];
    const char *sztitle = bl_show_offset ? "OFFSET" : "SIZE/OFF";
    sw = strlen (sztitle);
    struct bl_user_cache cache = {0};
    for (size_t i = 0; i < t->n; i++) {
        const bl_row *r = &t->v[i];
        const bl_proc *p = bl_table_proc (t, r->pid);
        if (!p) continue;
        bl_cmd_text (o, p->comm, cmd, sizeof cmd);
        bl_flag_text (o, r, flags, sizeof flags);
        size_t l;
        if ((l = strlen (cmd)) > cw) cw = l;
        if ((l = (size_t) snprintf (num, sizeof num, "%d", p->pid)) > pw) pw = l;
        if ((l = (size_t) snprintf (num, sizeof num, "%d", p->ppid)) > rw) rw = l;
        if ((l = (size_t) snprintf (num, sizeof num, "%d", p->pgid)) > gw) gw = l;
        const char *user = bl_user (o, p, &cache, num);
        if (user == num && uw < 8) uw = 8;
        if ((l = strlen (user)) > uw) uw = l;
        if ((l = strlen (r->fd)) > fw) fw = l;
        if ((l = strlen (r->type)) > tw) tw = l;
        if ((l = strlen (flags)) > flagw) flagw = l;
        if ((l = strlen (r->dev)) > dw) dw = l;
        if ((l = strlen (bl_szoff_text (r, szoff, sizeof szoff))) > sw) sw = l;
        if (r->have_nlink && (l = (size_t) snprintf (num, sizeof num, "%lu", r->nlink)) > lkw) lkw = l;
        if ((l = strlen (r->node)) > nw) nw = l;
    }
    printf ("%-*s %*s", (int) cw, "COMMAND", (int) pw, "PID");
    if (o->ppid_col) printf (" %*s", (int) rw, "PPID");
    if (o->pgid_col) printf (" %*s", (int) gw, "PGID");
    /* The title is right-justified; names under it are left-justified. */
    printf (" %*s", (int) uw, "USER");
    printf (" %*s   %*s", (int) fw, "FD", (int) tw, "TYPE");
    if (o->file_flags) printf (" %*s", (int) flagw, "FILE-FLAG");
    printf (" %*s %*s", (int) dw, "DEVICE", (int) sw, sztitle);
    if (o->link_col) printf (" %*s", (int) lkw, "NLINK");
    printf (" %*s NAME\n", (int) nw, "NODE");
    for (size_t i = 0; i < t->n; i++) {
        const bl_row *r = &t->v[i];
        const bl_proc *p = bl_table_proc (t, r->pid);
        if (!p) continue;
        bl_cmd_text (o, p->comm, cmd, sizeof cmd);
        bl_flag_text (o, r, flags, sizeof flags);
        printf ("%-*s %*d", (int) cw, cmd, (int) pw, p->pid);
        if (o->ppid_col) printf (" %*d", (int) rw, p->ppid);
        if (o->pgid_col) printf (" %*d", (int) gw, p->pgid);
        const char *user = bl_user (o, p, &cache, num);
        printf (user == num ? " %*s" : " %-*s", (int) uw, user);
        printf (" %*s%c%c %*s", (int) fw, r->fd, r->acc, r->lock, (int) tw, r->type);
        if (o->file_flags) printf (" %*s", (int) flagw, flags);
        printf (" %*s %*s", (int) dw, r->dev, (int) sw, bl_szoff_text (r, szoff, sizeof szoff));
        if (o->link_col) {
            if (r->have_nlink) printf (" %*lu", (int) lkw, r->nlink);
            else printf (" %*s", (int) lkw, "");
        }
        printf (" %*s %s\n", (int) nw, r->node, r->name ? r->name : "");
    }
}

/* ---- option parsing -------------------------------------------------- */

static int
bl_usage_error (void)
{
    builtin_usage ();
    return EXECUTION_FAILURE;
}

static int
bl_resolve_user (const char *s, uid_t *uid)
{
    const unsigned char *p = (const unsigned char *) s;
    if (!*p) return 0;
    while (isdigit (*p)) p++;
    if (!*p) {
        char *end;
        errno = 0;
        uintmax_t n = strtoumax (s, &end, 10);
        if (errno || *end || (uintmax_t) (uid_t) n != n) return 0;
        *uid = (uid_t) n;
        return 1;
    }
    struct passwd *pw = getpwnam (s);
    if (!pw) return 0;
    *uid = pw->pw_uid;
    return 1;
}

static int
bl_parse_pids (bl_opts *o, const char *arg)
{
    char buf[1024];
    snprintf (buf, sizeof buf, "%s", arg);
    for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
        int excl = *t == '^';
        const char *d = t + excl;
        char *end;
        errno = 0;
        long v = strtol (d, &end, 10);
        if (!*d || *end || errno || v < 0 || v > INT32_MAX) {
            builtin_error ("illegal process ID: %s", t);
            return -1;
        }
        int *list = excl ? o->pid_excl : o->pids;
        int *n = excl ? &o->n_pid_excl : &o->n_pids;
        if (*n >= BL_MAX_ITEMS) { builtin_error ("too many -p PIDs"); return -1; }
        list[(*n)++] = (int) v;
    }
    return 0;
}

static int
bl_parse_users (bl_opts *o, const char *arg)
{
    char buf[1024];
    snprintf (buf, sizeof buf, "%s", arg);
    for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
        int excl = *t == '^';
        uid_t u;
        if (!bl_resolve_user (t + excl, &u)) {
            builtin_error ("can't get UID for %s", t + excl);
            return -1;
        }
        uid_t *list = excl ? o->uid_excl : o->uids;
        int *n = excl ? &o->n_uid_excl : &o->n_uids;
        if (*n >= BL_MAX_ITEMS) { builtin_error ("too many -u users"); return -1; }
        list[*n] = u;
        if (!excl) {
            int digits = 1;
            for (const char *p = t + excl; *p; p++)
                if (!isdigit ((unsigned char) *p)) digits = 0;
            if (!digits && !(o->uid_name[*n] = strdup (t + excl))) return -1;
        }
        (*n)++;
    }
    return 0;
}

static int
bl_parse_cmd (bl_opts *o, const char *arg)
{
    if (o->n_cmds >= (int) (sizeof o->cmds / sizeof o->cmds[0])) { builtin_error ("too many -c commands"); return -1; }
    bl_cmdspec *c = &o->cmds[o->n_cmds];
    memset (c, 0, sizeof *c);
    c->excl = *arg == '^';
    const char *s = arg + c->excl;
    if (!(c->shown = strdup (s))) return -1;
    o->n_cmds++;  /* bl_free_opts also owns a partially parsed entry. */
    if (*s == '/') {
        const char *end = strrchr (s, '/');
        if (end == s) { builtin_error ("regexp doesn't end with '/': %s", s); return -1; }
        int flags = REG_NOSUB;
        for (const char *f = end + 1; *f; f++) {
            if (!strchr ("ibx", *f)) { builtin_error ("invalid regexp modifier: %c", *f); return -1; }
            if (memchr (end + 1, *f, f - end - 1)) {
                builtin_error ("%c regexp modifier already used: %s", *f, s);
                return -1;
            }
            if (*f == 'i') flags |= REG_ICASE;
        }
        if (!strchr (end + 1, 'b')) flags |= REG_EXTENDED;
        else if (strchr (end + 1, 'x')) {
            builtin_error ("b and x regexp modifiers conflict: %s", s);
            return -1;
        }
        char *pat = strndup (s + 1, (size_t) (end - s - 1));
        if (!pat) return -1;
        int rc = regcomp (&c->re, pat, flags);
        free (pat);
        if (rc) {
            char reason[256];
            regerror (rc, &c->re, reason, sizeof reason);
            builtin_error ("regexp error: %s: %s", s, reason);
            return -1;
        }
        c->is_re = 1;
    }
    if (!c->is_re) {
        if (!*s) { builtin_error ("no command specified"); return -1; }
        c->text = strdup (s);
        if (!c->text) return -1;
    }
    if (!c->excl) o->n_cmd_incl++;
    return 0;
}

/* The FD names lsof 4.99 accepts in -d on Linux, spelt as it shows them. */
static const char *const bl_fd_names[] = {
    "cwd", "ctty", "DEL", "err", "ltx", "m86", "mem", "mmap", "NOFD", "pd",
    "rtd", "twd", "txt", "unk", "v86", NULL
};

/* An -d set: comma-separated FD numbers, LO-HI ranges and FD names, each
   optionally behind ^ to exclude it. Anything else is a usage error, as in
   lsof (r89-a3-003): an unknown name or a range without digits used to
   select nothing, and an empty set every descriptor, with status 0. Empty
   items between commas are skipped, as lsof does. */
static int
bl_parse_fds (bl_opts *o, const char *arg)
{
    if (!*arg) { builtin_error ("no file descriptor specified"); return -1; }
    char *buf = strdup (arg);
    if (!buf) { builtin_error ("out of memory"); return -1; }
    int rc = -1;
    for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
        int excl = *t == '^';
        const char *s = t + excl;
        if (!*s) continue;
        if (o->n_fds >= BL_MAX_ITEMS) { builtin_error ("too many -d descriptors"); goto out; }
        bl_fdspec *f = &o->fds[o->n_fds];
        memset (f, 0, sizeof *f);
        f->excl = excl;
        const char *dash = strchr (s, '-');
        if (dash) {
            if (dash == s) { builtin_error ("illegal FD range for -d: %s", s); goto out; }
            const char *d = s;
            while (isdigit ((unsigned char) *d)) d++;
            int bad = d != dash;
            for (d = dash + 1; *d; d++)
                if (!isdigit ((unsigned char) *d)) bad = 1;
            if (bad) { builtin_error ("non-digit in -d FD range: %s", s); goto out; }
            f->lo = strtol (s, NULL, 10);
            f->hi = dash[1] ? strtol (dash + 1, NULL, 10) : 0;
            if (f->lo >= f->hi) { builtin_error ("-d FD range's low >= its high: %s", s); goto out; }
        } else if (isdigit ((unsigned char) *s)) {
            char *end;
            f->lo = f->hi = strtol (s, &end, 10);
            if (*end) { builtin_error ("invalid fd type given in -d option"); goto out; }
        } else {
            int known = 0;
            for (int k = 0; bl_fd_names[k]; k++)
                if (!strcmp (s, bl_fd_names[k])) known = 1;
            if (!known) { builtin_error ("invalid fd type given in -d option"); goto out; }
            snprintf (f->name, sizeof f->name, "%s", s);
        }
        if (!f->excl) o->n_fd_incl++;
        o->n_fds++;
    }
    rc = 0;
out:
    free (buf);
    return rc;
}

static int
bl_parse_inet (bl_opts *o, const char *arg)
{
    if (o->n_inet >= (int) (sizeof o->inet / sizeof o->inet[0])) { builtin_error ("too many -i addresses"); return -1; }
    bl_ispec *q = &o->inet[o->n_inet];
    memset (q, 0, sizeof *q);
    const char *s = arg ? arg : "";
    if (*s == '4' || *s == '6') { q->fam = *s - '0'; s++; }
    if (!strncasecmp (s, "tcp", 3)) { q->proto = IPPROTO_TCP; s += 3; }
    else if (!strncasecmp (s, "udp", 3)) { q->proto = IPPROTO_UDP; s += 3; }
    if (*s == '@') {
        s++;
        char host[256];
        size_t hl;
        if (*s == '[') {
            const char *e = strchr (s, ']');
            if (!e) { builtin_error ("unterminated [ in -i %s", arg); return -1; }
            hl = (size_t) (e - s - 1);
            if (hl >= sizeof host) hl = sizeof host - 1;
            memcpy (host, s + 1, hl); host[hl] = '\0';
            s = e + 1;
        } else {
            hl = strcspn (s, ":");
            if (hl >= sizeof host) hl = sizeof host - 1;
            memcpy (host, s, hl); host[hl] = '\0';
            s += strcspn (s, ":");
        }
        struct addrinfo hints, *res = NULL;
        memset (&hints, 0, sizeof hints);
        hints.ai_family = q->fam == 6 ? AF_INET6 : q->fam == 4 ? AF_INET : AF_UNSPEC;
        if (getaddrinfo (host, NULL, &hints, &res) != 0 || !res) {
            builtin_error ("unknown host name (%s) in: -i %s", host, arg);
            return -1;
        }
        q->has_host = 1;
        if (res->ai_family == AF_INET6) {
            q->host_v6 = 1; memcpy (q->host, &((struct sockaddr_in6 *) res->ai_addr)->sin6_addr, 16);
        } else
            memcpy (q->host, &((struct sockaddr_in *) res->ai_addr)->sin_addr, 4);
        freeaddrinfo (res);
    }
    if (*s == ':') {
        char buf[256];
        snprintf (buf, sizeof buf, "%s", s + 1);
        for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
            if (q->nports >= 16) break;
            char *dash = strchr (t, '-');
            unsigned lo, hi;
            if (isdigit ((unsigned char) *t)) {
                lo = (unsigned) strtoul (t, NULL, 10);
                hi = dash ? (unsigned) strtoul (dash + 1, NULL, 10) : lo;
            } else {
                struct servent *se = getservbyname (t, q->proto == IPPROTO_UDP ? "udp" : "tcp");
                if (!se) { builtin_error ("unknown service %s in: -i %s", t, arg); return -1; }
                lo = hi = ntohs ((uint16_t) se->s_port);
            }
            q->lo[q->nports] = lo; q->hi[q->nports] = hi; q->nports++;
        }
        s += strlen (s);
    }
    if (*s) { builtin_error ("unknown protocol name (%s) in: -i %s", s, arg); return -1; }
    if (arg && *arg && !(q->arg = strdup (arg))) return -1;
    o->n_inet++;
    return 0;
}

static int
bl_parse_states (bl_opts *o, const char *arg)
{
    const char *colon = strchr (arg, ':');
    if (!colon || strncasecmp (arg, "TCP", (size_t) (colon - arg)) || colon - arg != 3) {
        builtin_error ("unsupported -s protocol: %s", arg);
        return -1;
    }
    char buf[512];
    snprintf (buf, sizeof buf, "%s", colon + 1);
    for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
        if (o->n_tcp_states >= 16) break;
        int excl = *t == '^';
        snprintf (o->tcp_states[o->n_tcp_states], sizeof o->tcp_states[0], "%s", t + excl);
        o->tcp_state_excl[o->n_tcp_states++] = excl;
    }
    return 0;
}

static int
bl_add_item (bl_opts *o, dev_t dev, ino_t ino, int fswide, const char *name)
{
    if (o->n_items == o->cap_items) {
        size_t cap = o->cap_items ? o->cap_items * 2 : 32;
        bl_item *v = realloc (o->items, cap * sizeof *v);
        if (!v) return -1;
        o->items = v; o->cap_items = cap;
    }
    bl_item *it = &o->items[o->n_items];
    it->dev = dev; it->ino = ino; it->fswide = fswide; it->found = 0; it->sockpath = NULL;
    it->name = strdup (name);
    if (!it->name) return -1;
    o->n_items++;
    return 0;
}

/* Portable replacement for glibc's nftw (dir, cb, n, FTW_PHYS|FTW_ACTIONRETVAL):
   the root has trailing slashes stripped and is lstat'd, nothing is followed,
   each entry is recorded before its directory is read (pre-order, readdir
   order), entries that fail lstat with ENOENT or EACCES are skipped
   (FTW_NS) and other lstat errors end the walk, unreadable directories
   are still recorded (FTW_DNR), and any other opendir failure ends the walk as
   nftw does.  DEPTH_ONE stops after the root's own entries (+d).
   Returns 0, 1 when the walk was cut short, or -1 on allocation failure. */
/* dev/ino pairs already descended, so -x l cannot loop on a symlink cycle. */
static struct { dev_t dev; ino_t ino; } *bl_seen;
static size_t bl_n_seen, bl_cap_seen;

static int
bl_seen_dir (dev_t dev, ino_t ino)
{
    for (size_t i = 0; i < bl_n_seen; i++)
        if (bl_seen[i].dev == dev && bl_seen[i].ino == ino) return 1;
    if (bl_n_seen == bl_cap_seen) {
        size_t cap = bl_cap_seen ? bl_cap_seen * 2 : 32;
        void *v = realloc (bl_seen, cap * sizeof *bl_seen);
        if (!v) return 1;
        bl_seen = v; bl_cap_seen = cap;
    }
    bl_seen[bl_n_seen].dev = dev; bl_seen[bl_n_seen].ino = ino; bl_n_seen++;
    return 0;
}

static void
bl_free_seen (void)
{
    free (bl_seen);
    bl_seen = NULL; bl_n_seen = bl_cap_seen = 0;
}

static int
bl_walk (bl_opts *o, const char *path, int level, int depth_one, dev_t rootdev, int have_root)
{
    struct stat st;
    int follow = (o->xover & 2) != 0;
    if ((follow ? stat : lstat) (path, &st) != 0)
        return level == 0 || (errno != ENOENT && errno != EACCES) ? 1 : 0;
    /* +d/+D stay on the starting file system unless -x or -xf. A mount point's
       stat is the other file system, so it is not recorded and not descended. */
    if (have_root && !(o->xover & 1) && st.st_dev != rootdev)
        return 0;
    if (!S_ISDIR (st.st_mode))
        return bl_add_item (o, st.st_dev, st.st_ino, 0, path) < 0 ? -1 : 0;
    DIR *d = opendir (path);
    if (!d && errno != EACCES)
        return 1;
    if (bl_add_item (o, st.st_dev, st.st_ino, 0, path) < 0) { if (d) closedir (d); return -1; }
    if (!d)
        return 0;
    if (bl_seen_dir (st.st_dev, st.st_ino) || (depth_one && level >= 1)) { closedir (d); return 0; }
    /* Read the whole directory first so deep trees do not use one fd per level. */
    char **names = NULL;
    size_t n = 0, cap = 0;
    int rc = 0;
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        if (!strcmp (de->d_name, ".") || !strcmp (de->d_name, "..")) continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 32;
            char **v = realloc (names, nc * sizeof *v);
            if (!v) { rc = -1; break; }
            names = v; cap = nc;
        }
        if (!(names[n] = strdup (de->d_name))) { rc = -1; break; }
        n++;
    }
    closedir (d);
    size_t plen = strlen (path);
    int slash = plen && path[plen - 1] == '/';
    for (size_t i = 0; i < n && rc == 0; i++) {
        size_t len = plen + !slash + strlen (names[i]) + 1;
        char *child = malloc (len);
        if (!child) { rc = -1; break; }
        snprintf (child, len, "%s%s%s", path, slash ? "" : "/", names[i]);
        rc = bl_walk (o, child, level + 1, depth_one, have_root ? rootdev : st.st_dev, 1);
        free (child);
    }
    bos_free_list (names, n);
    return rc;
}

static int
bl_add_dir (bl_opts *o, const char *dir, int recursive)
{
    struct stat st;
    o->saw_dirwalk = 1;
    if (stat (dir, &st) != 0) {
        o->n_name_args++;
        if (!o->quiet_search)
            builtin_error ("WARNING: can't stat(%s): %s", dir, strerror (errno));
        return o->quiet_search ? 0 : 1;
    }
    o->n_name_args++;
    char *root = strdup (dir);
    if (!root) return -1;
    size_t len = strlen (root);
    while (len > 1 && root[len - 1] == '/') root[--len] = '\0';
    bl_free_seen ();
    int rc = bl_walk (o, root, 0, !recursive, 0, 0);
    free (root);
    return rc < 0 ? -1 : 0;
}

/* True when NAME is a mount point or the block device of one. */
static int
bl_is_filesystem (const char *name, const struct stat *st)
{
    FILE *f = fopen ("/proc/self/mountinfo", "r");
    if (!f) return 0;
    char line[1024], mnt[1024];
    int hit = 0;
    while (!hit && fgets (line, sizeof line, f)) {
        unsigned maj, min;
        if (sscanf (line, "%*d %*d %u:%u %*s %1023s", &maj, &min, mnt) != 3) continue;
        if (!strcmp (mnt, name)) hit = 1;
        else if (S_ISBLK (st->st_mode) && makedev (maj, min) == st->st_rdev) hit = 1;
    }
    fclose (f);
    return hit;
}

static int
bl_add_name (bl_opts *o, const char *name, int *rc)
{
    struct stat st;
    if (stat (name, &st) != 0) {
        int e = errno;
        /* bash-os: a bare number that names no file selects that PID. */
        const char *p = name;
        while (isdigit ((unsigned char) *p)) p++;
        if (p != name && !*p) return bl_parse_pids (o, name);
        o->n_name_args++;
        if (!o->quiet_search) {
            builtin_error ("status error on %s: %s", name, strerror (e));
            *rc = EXECUTION_FAILURE;
        }
        return 0;
    }
    o->n_name_args++;
    int fswide = 0;
    if (o->path_mode == 2) {
        if (!bl_is_filesystem (name, &st)) {
            if (!o->quiet_search) {
                builtin_error ("not a file system: %s", name);
                *rc = EXECUTION_FAILURE;
            }
            return 0;
        }
        fswide = 1;
    } else if (o->path_mode != 1) {
        if (S_ISBLK (st.st_mode))
            return bl_add_item (o, st.st_rdev, 0, 1, name);
        if (S_ISDIR (st.st_mode)) {
            char parent[4200];
            struct stat pst;
            snprintf (parent, sizeof parent, "%s/..", name);
            if (stat (parent, &pst) == 0 && (pst.st_dev != st.st_dev || pst.st_ino == st.st_ino))
                fswide = 1;
        }
    }
    dev_t dev = fswide && S_ISBLK (st.st_mode) ? st.st_rdev : st.st_dev;
    ino_t ino = fswide && S_ISBLK (st.st_mode) ? 0 : st.st_ino;
    if (bl_add_item (o, dev, ino, fswide, name) < 0) return -1;
    if (S_ISSOCK (st.st_mode))
        o->items[o->n_items - 1].sockpath = realpath (name, NULL);
    return 0;
}

/* Options that take a value: the rest of the word, else the next word. */
static const char *
bl_opt_value (const char *rest, WORD_LIST **list)
{
    if (*rest) return rest;
    if (!(*list)->next) return NULL;
    *list = (*list)->next;
    return (*list)->word->word;
}

static int
bl_all_digits (const char *s)
{
    if (!*s) return 0;
    for (; *s; s++)
        if (!isdigit ((unsigned char) *s)) return 0;
    return 1;
}

static const char bl_fields[] = "acdfgiklmnoprstuzCDFGKLMNPRSTZ0";

static void
bl_field_help (void)
{
    fputs ("lsof:\tID    field description\n"
           "\t a    read or write access\n"
           "\t c    program\n"
           "\t d    device code\n"
           "\t D    device number in hex\n"
           "\t f    descriptor\n"
           "\t G    flags on the file\n"
           "\t i    inode\n"
           "\t k    hard links\n"
           "\t K    thread ID\n"
           "\t l    lock mode\n"
           "\t L    account name\n"
           "\t m    separator between samples\n"
           "\t M    thread command\n"
           "\t n    path, address or other name\n"
           "\t o    offset in decimal or hex\n"
           "\t p    PID\n"
           "\t g    process group\n"
           "\t P    network protocol\n"
           "\t r    raw device in hex\n"
           "\t R    parent process\n"
           "\t s    size in bytes\n"
           "\t S    stream names\n"
           "\t t    kind of file\n"
           "\t T    transport details\n"
           "\t u    numeric owner\n"
           "\t 0    end fields with a zero byte\n", stderr);
}

static int
bl_field_chars_ok (const char *s)
{
    if (!*s) return 0;
    for (; *s; s++)
        if (*s != '?' && !strchr (bl_fields, *s)) return 0;
    return 1;
}

/* lsof -i :PORT, -i TCP:22, -i 4: the address may be the next word. */
static int
bl_inet_like (const char *s)
{
    if (*s == '4' || *s == '6') return s[1] == '\0' || strchr ("@:tTuU", s[1]) != NULL;
    if (*s == ':' || *s == '@') return 1;
    if (!strncasecmp (s, "tcp", 3) || !strncasecmp (s, "udp", 3))
        return s[3] == '\0' || s[3] == ':' || s[3] == '@';
    return 0;
}

static void
bl_free_opts (bl_opts *o)
{
    for (int i = 0; i < o->n_cmds; i++) {
        if (o->cmds[i].is_re) regfree (&o->cmds[i].re);
        free (o->cmds[i].text);
        free (o->cmds[i].shown);
    }
    for (int i = 0; i < o->n_uids; i++) free (o->uid_name[i]);
    for (int i = 0; i < o->n_inet; i++) free (o->inet[i].arg);
    for (size_t i = 0; i < o->n_items; i++) { free (o->items[i].name); free (o->items[i].sockpath); }
    free (o->items);
    free (o->repeat_fmt);
    bl_free_seen ();
    bl_free_nfs ();
}

static int
bl_parse_pgids (bl_opts *o, const char *arg)
{
    char buf[1024];
    snprintf (buf, sizeof buf, "%s", arg);
    for (char *sv = NULL, *t = strtok_r (buf, ",", &sv); t; t = strtok_r (NULL, ",", &sv)) {
        int excl = *t == '^';
        const char *d = t + excl;
        char *end;
        errno = 0;
        long v = strtol (d, &end, 10);
        if (!*d || *end || errno || v < 0 || v > INT32_MAX) {
            builtin_error ("illegal process group ID: %s", t);
            return -1;
        }
        int *list = excl ? o->pgid_excl : o->pgids;
        int *n = excl ? &o->n_pgid_excl : &o->n_pgids;
        if (*n >= BL_MAX_ITEMS) { builtin_error ("too many -g process groups"); return -1; }
        list[(*n)++] = (int) v;
    }
    return 0;
}

/* t[c<N>][m<fmt>]. When the spec is attached and it is not closed by m<fmt>,
   *push is the tail lsof 4.99 reads again as options (so -r1c2 is also -c 2). */
static int
bl_parse_repeat (bl_opts *o, const char *spec, int plus, const char **push)
{
    if (push) *push = NULL;
    o->repeat_mode = plus ? 2 : 1;
    o->repeat_secs = 15;
    o->repeat_count = 0;
    free (o->repeat_fmt);
    o->repeat_fmt = NULL;
    if (!spec || !*spec) return 0;
    const char *p = spec;
    int ndig = 0;
    if (isdigit ((unsigned char) *p)) {
        int t = 0;
        while (isdigit ((unsigned char) *p)) {
            if (t <= 1000000) t = t * 10 + (*p - '0');
            p++; ndig++;
        }
        o->repeat_secs = t;
    }
    if (*p == 'c' && isdigit ((unsigned char) p[1])) {
        int n = 0;
        for (p++; isdigit ((unsigned char) *p); p++)
            if (n <= 1000000) n = n * 10 + (*p - '0');
        o->repeat_count = n;
    }
    if (*p == 'm') {
        const char *fmt = p + 1;
        char trial[256];
        time_t now = time (NULL);
        struct tm tm;
        if (!*fmt || !localtime_r (&now, &tm) || strftime (trial, sizeof trial, fmt, &tm) == 0) {
            builtin_error ("illegal <fmt>: \"%s\"", fmt);
            return -1;
        }
        if (!(o->repeat_fmt = strdup (fmt))) return -1;
        return 0;
    }
    if (push && spec[ndig]) *push = spec + ndig;
    return 0;
}

/* -x / +x. No value crosses both mount points and symlinks. */
static int
bl_apply_xover (bl_opts *o, const char *spec)
{
    o->saw_x = 1;
    if (!spec || !*spec) { o->xover = 3; return 0; }
    o->xover = 0;
    for (const char *p = spec; *p; p++) {
        if (*p == 'f') o->xover |= 1;
        else if (*p == 'l') o->xover |= 2;
        else {
            builtin_error ("unknown cross-over option: %c", *p);
            return -1;
        }
    }
    if (!o->xover) o->xover = 3;
    return 0;
}

static void
bl_repeat_sleep (int secs)
{
    struct timespec ts;
    ts.tv_sec = secs;
    ts.tv_nsec = 0;
    while (nanosleep (&ts, &ts) != 0) {
        if (errno != EINTR || bos_program_is_dead ()) break;
        QUIT;
    }
    QUIT;
}

static void
bl_repeat_marker (const bl_opts *o)
{
    char buf[256];
    const char *text = "=======";
    if (o->repeat_fmt) {
        time_t now = time (NULL);
        struct tm tm;
        if (localtime_r (&now, &tm) && strftime (buf, sizeof buf, o->repeat_fmt, &tm) > 0)
            text = buf;
    }
    if (o->field_mode) {
        putchar ('m');
        if (o->repeat_fmt) fputs (text, stdout);
        putchar (o->nul_term ? '\0' : '\n');
        if (o->nul_term) putchar ('\n');
    } else
        puts (text);
    fflush (stdout);
}

/* -V names what a search did not find. The lines go to stdout, as lsof's do.
   -Q turns the failure into success but does not hide the lines. */
static void
bl_report_misses (bl_opts *o, int *rc)
{
    int bad = 0;
    for (int i = 0; i < o->n_pids; i++) if (!o->pid_found[i]) {
        bad = 1;
        if (o->verbose_search) printf ("lsof: process ID not located: %d\n", o->pids[i]);
    }
    for (int i = 0; i < o->n_pgids; i++) if (!o->pgid_found[i]) {
        bad = 1;
        if (o->verbose_search) printf ("lsof: process group ID not located: %d\n", o->pgids[i]);
    }
    for (int i = 0; i < o->n_uids; i++) if (!o->uid_found[i]) {
        bad = 1;
        if (o->verbose_search) {
            if (o->uid_name[i])
                printf ("lsof: login name (UID %lu) not located: %s\n",
                        (unsigned long) o->uids[i], o->uid_name[i]);
            else
                printf ("lsof: user ID not located: %lu\n", (unsigned long) o->uids[i]);
        }
    }
    for (int i = 0; i < o->n_cmds; i++) {
        if (o->cmds[i].excl || o->cmds[i].found) continue;
        bad = 1;
        if (o->verbose_search) {
            if (o->cmds[i].is_re)
                printf ("lsof: no command found for regex: %s\n", o->cmds[i].shown ? o->cmds[i].shown : "");
            else
                printf ("lsof: command not located: %s\n", o->cmds[i].shown ? o->cmds[i].shown : "");
        }
    }
    /* An excluded command is reported as not found, without a -V line. */
    for (int i = 0; i < o->n_cmds; i++)
        if (o->cmds[i].excl) bad = 1;
    for (size_t i = 0; i < o->n_items; i++) if (!o->items[i].found) {
        bad = 1;
        if (o->verbose_search)
            printf ("lsof: no file%s use located: %s\n", o->items[i].fswide ? " system" : "",
                    o->items[i].name ? o->items[i].name : "");
    }
    for (int i = 0; i < o->n_inet; i++) if (!o->inet[i].found) {
        bad = 1;
        if (o->verbose_search) {
            if (o->inet[i].arg && o->inet[i].arg[0])
                printf ("lsof: Internet address not located: %s\n", o->inet[i].arg);
            else
                printf ("lsof: no Internet files located\n");
        }
    }
    if (o->sel_nfs && !o->nfs_found) {
        bad = 1;
        if (o->verbose_search) printf ("lsof: no NFS files located\n");
    }
    if (bad && !o->quiet_search) *rc = EXECUTION_FAILURE;
}

/* ---- the builtin ----------------------------------------------------- */

typedef struct {
    bl_opts *o;
    bl_table *t;
    int terse_last;
    int any_listed;
} bl_run;

static int
bl_emit (bl_run *run, const bl_proc *p, bl_row *r, int *proc_emitted)
{
    bl_opts *o = run->o;
    run->any_listed = 1;
    if (o->terse) {
        if (!*proc_emitted) printf ("%d\n", p->pid);
        *proc_emitted = 1;
        bl_free_row (r);
        return 0;
    }
    if (o->field_mode) {
        if (!*proc_emitted) bl_emit_field_proc (o, p);
        *proc_emitted = 1;
        bl_emit_field_row (o, r);
        bl_free_row (r);
        return 0;
    }
    if (!*proc_emitted) {
        bl_table *t = run->t;
        if (t->n_procs == t->cap_procs) {
            size_t cap = t->cap_procs ? t->cap_procs * 2 : 64;
            bl_proc *v = realloc (t->procs, cap * sizeof *v);
            if (!v) { bl_free_row (r); return -1; }
            t->procs = v; t->cap_procs = cap;
        }
        t->procs[t->n_procs++] = *p;
    }
    *proc_emitted = 1;
    if (bl_table_add (run->t, r) < 0) { bl_free_row (r); return -1; }
    return 0;
}

static int
bl_process (bl_run *run, int pid)
{
    bl_opts *o = run->o;
    bl_proc p;
    if (bl_read_proc (pid, &p) < 0) return 0;

    for (int i = 0; i < o->n_pid_excl; i++) if (o->pid_excl[i] == pid) return 0;
    for (int i = 0; i < o->n_uid_excl; i++) if (p.uid_known && o->uid_excl[i] == p.uid) return 0;
    for (int i = 0; i < o->n_pgid_excl; i++) if (o->pgid_excl[i] == p.pgid) return 0;
    for (int i = 0; i < o->n_cmds; i++)
        if (o->cmds[i].excl && bl_cmd_matches (&o->cmds[i], p.comm)) return 0;

    int by_pid = 0, by_uid = 0, by_cmd = 0, by_pgid = 0;
    for (int i = 0; i < o->n_pids; i++) if (o->pids[i] == pid) by_pid = 1;
    for (int i = 0; i < o->n_uids; i++) if (p.uid_known && o->uids[i] == p.uid) by_uid = 1;
    for (int i = 0; i < o->n_pgids; i++) if (o->pgids[i] == p.pgid) by_pgid = 1;
    for (int i = 0; i < o->n_cmds; i++)
        if (!o->cmds[i].excl && bl_cmd_matches (&o->cmds[i], p.comm)) by_cmd = 1;

    int file_crit = o->n_items > 0 || o->n_name_args > 0 || o->n_fd_incl > 0 || o->n_inet > 0
        || o->n_tcp_states > 0 || o->sel_unix || o->sel_nfs || o->have_link_sel;
    int proc_crit = o->n_pids > 0 || o->n_uids > 0 || o->n_cmd_incl > 0 || o->n_pgids > 0;
    int proc_ok;
    if (o->and_sel)
        proc_ok = (!o->n_pids || by_pid) && (!o->n_uids || by_uid) && (!o->n_cmd_incl || by_cmd)
            && (!o->n_pgids || by_pgid);
    else
        proc_ok = by_pid || by_uid || by_cmd || by_pgid || (!proc_crit && !file_crit);
    if (!proc_ok && (o->and_sel || !file_crit)) return 0;
    if (proc_ok) {
        for (int i = 0; i < o->n_pids; i++) if (o->pids[i] == pid) o->pid_found[i] = 1;
        for (int i = 0; i < o->n_uids; i++) if (p.uid_known && o->uids[i] == p.uid) o->uid_found[i] = 1;
        for (int i = 0; i < o->n_pgids; i++) if (o->pgids[i] == p.pgid) o->pgid_found[i] = 1;
        for (int i = 0; i < o->n_cmds; i++)
            if (!o->cmds[i].excl && bl_cmd_matches (&o->cmds[i], p.comm)) o->cmds[i].found = 1;
    }
    int emitted = 0, failed = 0;
    bl_row r;

    /* Each candidate row: decide, then list or drop. */
#define BL_CONSIDER()                                                           \
    do {                                                                        \
        int drop = !r.fd[0];                                                    \
        int unknown = !strcmp (r.type, "unknown") || !strcmp (r.fd, "NOFD");    \
        if (unknown && !o->warn) drop = 1;                                      \
        for (int i = 0; !drop && i < o->n_fds; i++)                             \
            if (o->fds[i].excl && bl_fd_matches (&o->fds[i], r.fd)) drop = 1;   \
        if (!drop) {                                                            \
            int fd_hit = 0;                                                     \
            for (int i = 0; i < o->n_fds; i++)                                  \
                if (!o->fds[i].excl && bl_fd_matches (&o->fds[i], r.fd)) fd_hit = 1; \
            const char *iname = NULL;                                           \
            int item_hit = o->n_items ? bl_item_matches (o, &r, 0, &iname) : 0; \
            int inet_hit = (o->n_inet || o->n_tcp_states) ? bl_inet_matches (o, &r) : 0; \
            int unix_hit = bl_is_unix (&r);                                     \
            int nfs_hit = bl_is_nfs (&r);                                       \
            int link_hit = r.have_nlink && r.nlink < o->link_limit;             \
            int keep;                                                           \
            if (o->and_sel)                                                     \
                keep = proc_ok && (!o->n_name_args || item_hit) && (!o->n_fd_incl || fd_hit) \
                       && ((!o->n_inet && !o->n_tcp_states) || inet_hit)        \
                       && (!o->sel_unix || unix_hit) && (!o->sel_nfs || nfs_hit) \
                       && (!o->have_link_sel || link_hit);                      \
            else                                                                \
                keep = proc_ok || item_hit || fd_hit || inet_hit                \
                       || (o->sel_unix && unix_hit) || (o->sel_nfs && nfs_hit)  \
                       || (o->have_link_sel && link_hit);                       \
            if (keep) {                                                         \
                if (item_hit) {                                                 \
                    bl_item_matches (o, &r, 1, NULL);                           \
                    if (iname) bl_rename (&r, iname);                           \
                }                                                               \
                if (inet_hit)                                                   \
                    for (int i = 0; i < o->n_inet; i++) o->inet[i].found = 1;   \
                if (nfs_hit) o->nfs_found = 1;                                  \
                if (bl_emit (run, &p, &r, &emitted) < 0) failed = 1;            \
            } else bl_free_row (&r);                                            \
        } else bl_free_row (&r);                                                \
    } while (0)

    static const char *links[][2] = { { "cwd", "cwd" }, { "root", "rtd" }, { "exe", "txt" } };
    dev_t exe_dev = 0; ino_t exe_ino = 0; int have_exe = 0;
    for (int k = 0; k < 3; k++) {
        bl_link_row (&r, pid, links[k][0], links[k][1]);
        if (k == 2 && r.have_m) { exe_dev = r.mdev; exe_ino = r.mino; have_exe = 1; }
        BL_CONSIDER ();
    }

    /* Mapped files, once each, in /proc/PID/maps order. */
    char path[64];
    snprintf (path, sizeof path, "/proc/%d/maps", pid);
    FILE *mf = fopen (path, "r");
    if (mf) {
        struct { unsigned maj, min; unsigned long long ino; } *seen = NULL;
        size_t n_seen = 0, cap_seen = 0;
        char line[4352];
        while (!failed && fgets (line, sizeof line, mf)) {
            unsigned maj, min; unsigned long long ino; int off = 0;
            if (sscanf (line, "%*s %*s %*s %x:%x %llu%n", &maj, &min, &ino, &off) != 3 || ino == 0)
                continue;
            char *name = line + off;
            while (*name == ' ') name++;
            name[strcspn (name, "\n")] = '\0';
            if (*name != '/') continue;
            int dup = 0;
            for (size_t i = 0; i < n_seen && !dup; i++)
                dup = seen[i].maj == maj && seen[i].min == min && seen[i].ino == ino;
            if (dup) continue;
            if (n_seen == cap_seen) {
                size_t cap = cap_seen ? cap_seen * 2 : 32;
                void *v = realloc (seen, cap * sizeof *seen);
                if (!v) break;
                seen = v; cap_seen = cap;
            }
            seen[n_seen].maj = maj; seen[n_seen].min = min; seen[n_seen].ino = ino; n_seen++;
            dev_t d = makedev (maj, min);
            if (have_exe && d == exe_dev && (ino_t) ino == exe_ino) continue;
            size_t nl = strlen (name);
            int deleted = nl > 10 && !strcmp (name + nl - 10, " (deleted)");
            if (deleted) name[nl - 10] = '\0';
            memset (&r, 0, sizeof r);
            r.pid = pid; r.acc = ' '; r.lock = ' ';
            struct stat st;
            if (!deleted && stat (name, &st) == 0 && st.st_ino == (ino_t) ino && st.st_dev == d) {
                snprintf (r.fd, sizeof r.fd, "mem");
                bl_fill_stat (&r, &st, 0, 0);
                bl_set_name (&r, name);
            } else {
                snprintf (r.fd, sizeof r.fd, "DEL");
                snprintf (r.type, sizeof r.type, "REG");
                bl_devstr (r.dev, sizeof r.dev, d);
                r.devnum = d; r.have_devnum = 1;
                r.nlink = 0; r.have_nlink = 1;
                bl_set_inode (&r, ino);
                r.mdev = d; r.mino = (ino_t) ino; r.have_m = 1;
                if (deleted) {
                    char shown[4352];
                    snprintf (shown, sizeof shown, "%s (deleted)", name);
                    bl_set_name (&r, shown);
                } else
                    bl_set_name (&r, name);
            }
            BL_CONSIDER ();
        }
        free (seen);
        fclose (mf);
    }

    snprintf (path, sizeof path, "/proc/%d/fd", pid);
    DIR *d = opendir (path);
    if (!d && errno == ENOENT) return failed ? -1 : 0;   /* gone */
    if (!d) {
        char msg[128];
        memset (&r, 0, sizeof r);
        r.pid = pid; r.acc = ' '; r.lock = ' ';
        snprintf (r.fd, sizeof r.fd, "NOFD");
        snprintf (r.type, sizeof r.type, "0000");
        snprintf (msg, sizeof msg, "%s (opendir: %s)", path, strerror (errno));
        bl_set_name (&r, msg);
        BL_CONSIDER ();
        return failed ? -1 : 0;
    }
    char **names = NULL;
    size_t n_names = 0, cap_names = 0;
    struct dirent *de;
    while ((de = readdir (d))) {
        if (!isdigit ((unsigned char) de->d_name[0])) continue;
        if (n_names == cap_names) {
            size_t cap = cap_names ? cap_names * 2 : 64;
            char **v = realloc (names, cap * sizeof *v);
            if (!v) break;
            names = v; cap_names = cap;
        }
        if (!(names[n_names] = strdup (de->d_name))) break;
        n_names++;
    }
    closedir (d);
    if (n_names > 1) qsort (names, n_names, sizeof *names, bl_fd_name_cmp);
    int self = pid == (int) getpid () && bl_own_process ();
    for (size_t i = 0; i < n_names; i++) {
        if (!failed) {
            /* Skip the work for descriptors no selection can list. */
            int skip = self && strtol (names[i], NULL, 10) > 2;
            if (!skip && !proc_ok && !o->n_items && !o->n_inet && !o->n_tcp_states
                && !o->sel_unix && !o->sel_nfs && !o->have_link_sel) {
                skip = 1;
                for (int k = 0; k < o->n_fds; k++)
                    if (!o->fds[k].excl && bl_fd_matches (&o->fds[k], names[i])) skip = 0;
            }
            if (!skip) {
                bl_fd_row (o, &r, pid, names[i]);
                do { BL_CONSIDER (); } while (0);
            }
        }
        free (names[i]);
    }
    free (names);
#undef BL_CONSIDER
    return failed ? -1 : 0;
}

int
lsof_builtin (WORD_LIST *list)
{
    bl_opts *o = calloc (1, sizeof *o);
    if (!o) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    o->warn = 1; o->cmd_width = 9;
    bl_show_offset = 0; bl_off_digits = 8;
    int rc = EXECUTION_SUCCESS, show_size = 0;
    const char **names = NULL;
    size_t n_names = 0;
    int end_opts = 0;
    {
        size_t words = 0;
        for (WORD_LIST *l = list; l; l = l->next) words++;
        names = malloc ((words ? words : 1) * sizeof *names);
        if (!names) { free (o); builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    }

#define BL_FAIL() do { bl_free_opts (o); free (o); free (names); return EXECUTION_FAILURE; } while (0)

    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (end_opts || (w[0] != '-' && w[0] != '+') || !w[1]) {
            names[n_names++] = w;
            continue;
        }
        if (!strcmp (w, "--")) { end_opts = 1; continue; }
        if (!strcmp (w, "--help")) { builtin_usage (); bl_free_opts (o); free (o); free (names); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--version")) { puts ("lsof 1.0 (bash-loadable)"); bl_free_opts (o); free (o); free (names); return EXECUTION_SUCCESS; }
        if (w[0] == '+') {
            for (const char *c = w + 1; *c; c++) {
                const char *v;
                switch (*c) {
                case 'D': case 'd':
                    if (!(v = bl_opt_value (c + 1, &list))) {
                        builtin_error ("+%c needs DIR", *c); bl_usage_error (); BL_FAIL ();
                    }
                    {
                        int r2 = bl_add_dir (o, v, *c == 'D');
                        if (r2 < 0) BL_FAIL ();
                        if (r2 > 0 && !o->quiet_search) rc = EXECUTION_FAILURE;
                    }
                    c += strlen (c) - 1;
                    break;
                case 'c':
                    if (!(v = bl_opt_value (c + 1, &list)) || !isdigit ((unsigned char) *v)) {
                        builtin_error ("+c not followed by width number"); bl_usage_error (); BL_FAIL ();
                    }
                    /* Never narrower than the COMMAND title, as lsof does. */
                    o->cmd_width = atoi (v);
                    if (o->cmd_width > 0 && o->cmd_width < 7) o->cmd_width = 7;
                    c += strlen (c) - 1;
                    break;
                case 'w':
                    if (c[1]) {
                        builtin_error ("illegal option character: w"); bl_usage_error (); BL_FAIL ();
                    }
                    o->warn = 1;
                    break;
                case 'a':
                    o->and_sel = 1;
                    break;
                case 'E':
                    o->endpoint = 2;
                    break;
                case 'M':
                    o->portmap = 1;
                    break;
                case 'L': {
                    /* +L shows NLINK. Digits (in the word, or the next word)
                       keep files whose link count is less than that number.
                       Anything else in the word is the next option (+Lx is +x). */
                    o->link_col = 1;
                    o->have_link_sel = 0;
                    const char *p = c + 1;
                    int ate = 0;
                    if (!*p && list->next && isdigit ((unsigned char) list->next->word->word[0])) {
                        list = list->next;
                        p = list->word->word;
                        ate = 1;
                    }
                    if (*p && isdigit ((unsigned char) *p)) {
                        unsigned long n = 0;
                        while (isdigit ((unsigned char) *p)) {
                            if (n > (ULONG_MAX - 9) / 10) {
                                builtin_error ("illegal link count: %s", p);
                                bl_usage_error ();
                                BL_FAIL ();
                            }
                            n = n * 10 + (unsigned long) (*p - '0');
                            p++;
                        }
                        o->have_link_sel = 1;
                        o->link_limit = n;
                    }
                    if (ate) {
                        if (*p) {
                            builtin_error ("illegal link count");
                            bl_usage_error ();
                            BL_FAIL ();
                        }
                    } else if (*p)
                        c = p - 1;
                    else
                        c += strlen (c) - 1;
                    break;
                }
                case 'r': {
                    int attached = c[1] != '\0';
                    const char *spec = NULL;
                    if (attached) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                    }
                    const char *push = NULL;
                    if (bl_parse_repeat (o, spec, 1, attached ? &push : NULL) < 0) {
                        bl_usage_error (); BL_FAIL ();
                    }
                    if (push) c = push - 1;
                    else c += strlen (c) - 1;
                    break;
                }
                case 'f': {
                    const char *spec = NULL;
                    int ate = 0;
                    if (c[1]) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                        ate = 1;
                    }
                    if (!spec) { o->path_mode = 2; break; }
                    int hex = 0;
                    for (const char *p = spec; *p; p++) {
                        if (*p != 'g' && *p != 'G') {
                            builtin_error ("unknown file struct option: %c", *p);
                            bl_usage_error ();
                            BL_FAIL ();
                        }
                        hex = *p == 'G';
                    }
                    o->file_flags = 1;
                    o->file_flag_hex = hex;
                    if (!ate) c += strlen (c) - 1;
                    break;
                }
                case 'x': {
                    const char *spec = NULL;
                    int ate = 0;
                    if (c[1]) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                        ate = 1;
                    }
                    if (bl_apply_xover (o, spec) < 0) { bl_usage_error (); BL_FAIL (); }
                    if (spec && !ate) c += strlen (c) - 1;
                    break;
                }
                default:
                    builtin_error ("illegal option character: %c", *c);
                    bl_usage_error ();
                    BL_FAIL ();
                }
            }
            continue;
        }
        for (const char *c = w + 1; *c; c++) {
            const char *v;
            switch (*c) {
                case 'Z':
                    builtin_error ("-Z limited to SELinux");
                    bl_usage_error ();
                    BL_FAIL ();
                case 'a': o->and_sel = 1; break;
                case 't': o->terse = 1; o->warn = 0; break;
                case 'w': o->warn = 0; break;
                case 'l': o->numeric_uid = 1; break;
                case 'n': o->numeric_host = 1; break;
                case 'P': o->numeric_port = 1; break;
                case 'R': o->ppid_col = 1; break;
                case 'b': case 'X': case 'H': break;
                case 'N': o->sel_nfs = 1; break;
                case 'U': o->sel_unix = 1; break;
                case 'E': o->endpoint = 1; break;
                case 'M': o->portmap = 0; break;
                case 'O': o->direct_stat = 1; break;
                case 'Q': o->quiet_search = 1; break;
                case 'V': o->verbose_search = 1; break;
                case 'L':
                    /* -L drops the NLINK column. A number is not allowed. */
                    o->link_col = 0;
                    o->have_link_sel = 0;
                    if (isdigit ((unsigned char) c[1])
                        || (!c[1] && list->next && bl_all_digits (list->next->word->word))) {
                        builtin_error ("no number may follow -L");
                        bl_usage_error ();
                        BL_FAIL ();
                    }
                    break;
                case 'g': {
                    o->pgid_col = 1;
                    const char *gv = NULL;
                    int ate = 0;
                    if (c[1]) gv = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        gv = list->word->word;
                        ate = 1;
                    }
                    if (gv) {
                        if (bl_parse_pgids (o, gv) < 0) { bl_usage_error (); BL_FAIL (); }
                        if (!ate) c += strlen (c) - 1;
                    }
                    break;
                }
                case 'r': {
                    int attached = c[1] != '\0';
                    const char *spec = NULL;
                    if (attached) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                    }
                    const char *push = NULL;
                    if (bl_parse_repeat (o, spec, 0, attached ? &push : NULL) < 0) {
                        bl_usage_error (); BL_FAIL ();
                    }
                    if (push) c = push - 1;
                    else c += strlen (c) - 1;
                    break;
                }
                case 'S': {
                    const char *sv = NULL;
                    int ate = 0;
                    if (c[1] && isdigit ((unsigned char) c[1])) sv = c + 1;
                    else if (!c[1] && list->next && isdigit ((unsigned char) list->next->word->word[0])) {
                        list = list->next;
                        sv = list->word->word;
                        ate = 1;
                    }
                    int t = 15;
                    if (sv) {
                        char *end = NULL;
                        long n = strtol (sv, &end, 10);
                        if (n < 0) n = 0;
                        if (n > 1000000) n = 1000000;
                        t = (int) n;
                        if (!ate && end && *end) c = end - 1;
                        else if (!ate) c += strlen (c) - 1;
                    }
                    if (t < 2) {
                        builtin_error ("WARNING: -S time (%d) changed to 2", t);
                        t = 2;
                    }
                    o->stat_secs = t;
                    break;
                }
                case 'T': {
                    const char *tv = NULL;
                    int ate = 0;
                    if (c[1]) tv = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        tv = list->word->word;
                        ate = 1;
                    }
                    o->saw_tcp = 1;
                    o->tcp_info = 0;
                    if (tv) {
                        for (const char *p = tv; *p; p++) {
                            if (*p == 'f') o->tcp_info |= BL_TCP_FLAGS;
                            else if (*p == 'q') o->tcp_info |= BL_TCP_QUEUE;
                            else if (*p == 's') o->tcp_info |= BL_TCP_STATE;
                            else if (*p == 'w') o->tcp_info |= BL_TCP_WIN;
                            else {
                                builtin_error ("unsupported TCP/TPI info selection: %c", *p);
                                bl_usage_error ();
                                BL_FAIL ();
                            }
                        }
                        if (!ate) c += strlen (c) - 1;
                    }
                    break;
                }
                case 'f': {
                    const char *spec = NULL;
                    int ate = 0;
                    if (c[1]) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                        ate = 1;
                    }
                    if (!spec) { o->path_mode = 1; break; }
                    for (const char *p = spec; *p; p++) {
                        if (*p != 'g' && *p != 'G') {
                            builtin_error ("unknown file struct option: %c", *p);
                            bl_usage_error ();
                            BL_FAIL ();
                        }
                    }
                    o->file_flags = 0;
                    o->file_flag_hex = 0;
                    if (!ate) c += strlen (c) - 1;
                    break;
                }
                case 'x': {
                    const char *spec = NULL;
                    int ate = 0;
                    if (c[1]) spec = c + 1;
                    else if (list->next && list->next->word->word[0] != '-'
                             && list->next->word->word[0] != '+') {
                        list = list->next;
                        spec = list->word->word;
                        ate = 1;
                    }
                    if (bl_apply_xover (o, spec) < 0) { bl_usage_error (); BL_FAIL (); }
                    if (spec && !ate) c += strlen (c) - 1;
                    break;
                }
                case 'v':
                    puts ("lsof 1.0 (bash-loadable)");
                    bl_free_opts (o); free (o); free (names);
                    return EXECUTION_SUCCESS;
                case 'h': case '?':
                    builtin_usage ();
                    bl_free_opts (o); free (o); free (names);
                    return EXECUTION_SUCCESS;
                case 's':
                    /* -s alone (show sizes) changes nothing here; -s TCP:STATES filters. */
                    if (c[1]) v = c + 1;
                    else if (list->next && strchr (list->next->word->word, ':')
                             && list->next->word->word[0] != '-') {
                        list = list->next;
                        v = list->word->word;
                    } else {
                        show_size = 1;
                        break;
                    }
                    if (bl_parse_states (o, v) < 0) { bl_usage_error (); BL_FAIL (); }
                    c += strlen (c) - 1;
                    break;
                case 'o': {
                    /* -oN (or -o N) sets the digits of the 0t form, as
                       lsof 4.99 reads them: the leading digits, any letters
                       after them in the same word being further options;
                       -o alone shows offsets. */
                    const char *d = NULL;
                    if (isdigit ((unsigned char) c[1]))
                        d = c + 1;
                    else if (!c[1] && list->next && bl_all_digits (list->next->word->word)) {
                        list = list->next;
                        d = list->word->word;
                        c = d + strlen (d) - 1;
                    } else {
                        bl_show_offset = 1;
                        break;
                    }
                    int n = 0;
                    for (; isdigit ((unsigned char) *d); d++)
                        if (n < 100) n = n * 10 + (*d - '0');
                    bl_off_digits = n;
                    if (d - 1 > c) c = d - 1;
                    break;
                }
                case 'p': case 'u': case 'c': case 'd':
                    if (!(v = bl_opt_value (c + 1, &list))) {
                        if (*c == 'p') builtin_error ("no process ID specified");
                        else if (*c == 'u') builtin_error ("no UIDs specified");
                        else if (*c == 'c') builtin_error ("missing -c option value");
                        else builtin_error ("no file descriptor specified");
                        bl_usage_error ();
                        BL_FAIL ();
                    }
                    if ((*c == 'p' && bl_parse_pids (o, v) < 0)
                        || (*c == 'u' && bl_parse_users (o, v) < 0)
                        || (*c == 'c' && bl_parse_cmd (o, v) < 0)
                        || (*c == 'd' && bl_parse_fds (o, v) < 0)) {
                        bl_usage_error ();
                        BL_FAIL ();
                    }
                    c += strlen (c) - 1;
                    break;
                case 'i':
                    v = c[1] ? c + 1 : NULL;
                    if (!v && list->next && bl_inet_like (list->next->word->word)) {
                        list = list->next;
                        v = list->word->word;
                    }
                    if (bl_parse_inet (o, v) < 0) { bl_usage_error (); BL_FAIL (); }
                    c += strlen (c) - 1;
                    break;
                case 'F': {
                    const char *f = c + 1;
                    if (!*f && list->next && !strchr ("-+", *list->next->word->word)) {
                        list = list->next;
                        f = list->word->word;
                    }
                    if (!strcmp (f, "?")) {
                        bl_field_help ();
                        bl_free_opts (o); free (o); free (names);
                        return EXECUTION_SUCCESS;
                    }
                    int invalid = 0;
                    for (const char *id = f; *id; id++)
                        if (!strchr (bl_fields, *id)) {
                            builtin_error ("unknown field: %c", *id);
                            invalid = 1;
                        }
                    if (invalid) { bl_usage_error (); BL_FAIL (); }
                    o->field_mode = 1;
                    snprintf (o->fields, sizeof o->fields, "%s", f);
                    o->nul_term = strchr (o->fields, '0') != NULL;
                    if (o->fields[0] && !strcmp (o->fields, "0")) o->fields[0] = '\0';
                    c += strlen (c) - 1;
                    break;
                }
                default:
                    /* lsof's own wording: the first option character it rejects. */
                    builtin_error ("illegal option character: %c", *c);
                    bl_usage_error ();
                    BL_FAIL ();
            }
        }
    }

    if (show_size && bl_show_offset) {
        builtin_error ("-o and -s are mutually exclusive");
        bl_usage_error ();
        BL_FAIL ();
    }
    if (o->saw_x && !o->saw_dirwalk) {
        builtin_error ("-x must accompany +d or +D");
        bl_usage_error ();
        BL_FAIL ();
    }
    if (o->and_sel && !n_names && !o->n_items && !o->saw_dirwalk && !o->n_fd_incl
        && !o->n_pids && !o->n_pgids && !o->n_uids && !o->n_cmd_incl && !o->n_inet
        && !o->n_tcp_states && !o->sel_unix && !o->sel_nfs && !o->have_link_sel) {
        builtin_error ("no select options to AND via -a");
        bl_usage_error ();
        BL_FAIL ();
    }
    if (o->field_mode && o->repeat_fmt) {
        for (const char *s = o->repeat_fmt; *s; s++) {
            if (s[0] == '%' && s[1] == 'n') {
                builtin_error ("%%n illegal in -r m<fmt> when -F has been specified: \"%s\"",
                               o->repeat_fmt);
                bl_usage_error ();
                BL_FAIL ();
            }
        }
    }

    for (size_t i = 0; i < n_names; i++)
        if (bl_add_name (o, names[i], &rc) < 0) { bl_usage_error (); BL_FAIL (); }
    free (names);
    names = NULL;

    /* With -a the named PIDs are the only ones that can match. Without it,
       any other inclusion (including -U, -N and +Ln) needs the full scan. */
    int only_pids = o->n_pids > 0 && (o->and_sel
        || (!o->n_uids && !o->n_cmd_incl && !o->n_name_args && !o->n_fd_incl
            && !o->n_inet && !o->n_tcp_states && !o->n_pgids
            && !o->sel_unix && !o->sel_nfs && !o->have_link_sel));
    int *pids = NULL;
    size_t n_pids = 0, cap = 0;
    if (only_pids) {
        pids = malloc ((size_t) o->n_pids * sizeof *pids);
        if (!pids) BL_FAIL ();
        memcpy (pids, o->pids, (size_t) o->n_pids * sizeof *pids);
        n_pids = (size_t) o->n_pids;
        if (n_pids > 1) qsort (pids, n_pids, sizeof *pids, bos_by_int);
    }

    int failed = 0, ever = 0, cycles = 0;
    do {
        bl_free_socks ();
        bl_free_locks ();
        bl_free_hosts ();
        bl_free_nfs ();
        if (!only_pids) {
            n_pids = 0;
            DIR *d = opendir ("/proc");
            if (!d) { builtin_error ("opendir /proc: %s", strerror (errno)); free (pids); BL_FAIL (); }
            struct dirent *de;
            while ((de = readdir (d))) {
                if (!isdigit ((unsigned char) de->d_name[0])) continue;
                if (n_pids == cap) {
                    size_t nc = cap ? cap * 2 : 512;
                    int *v = realloc (pids, nc * sizeof *v);
                    if (!v) { closedir (d); free (pids); BL_FAIL (); }
                    pids = v; cap = nc;
                }
                pids[n_pids++] = atoi (de->d_name);
            }
            closedir (d);
            if (n_pids > 1) qsort (pids, n_pids, sizeof *pids, bos_by_int);
        }
        bl_table t = { 0 };
        bl_run run = { o, &t, 0, 0 };
        for (size_t i = 0; i < n_pids && !failed; i++) {
            if (i && pids[i] == pids[i - 1]) continue;
            QUIT;
            if (bos_program_is_dead ()) break;
            if (bl_process (&run, pids[i]) < 0) failed = 1;
        }
        if (run.any_listed) ever = 1;
        if (!o->terse && !o->field_mode && t.n) bl_print_table (o, &t);
        for (size_t i = 0; i < t.n; i++) bl_free_row (&t.v[i]);
        free (t.v); free (t.procs);
        if (failed) break;
        /* -r repeats until a signal. +r stops on the first cycle that lists
           nothing, and that empty cycle has no marker. -r0 / +r0 is one pass. */
        if (!o->repeat_mode || o->repeat_secs == 0) break;
        if (o->repeat_mode == 2 && !run.any_listed) break;
        bl_repeat_marker (o);
        bl_repeat_sleep (o->repeat_secs);
        if (o->repeat_count && ++cycles >= o->repeat_count) break;
    } while (1);
    free (pids);
    bl_free_socks ();
    bl_free_locks ();
    bl_free_hosts ();
    bl_free_nfs ();
    fflush (stdout);

    if (failed) { builtin_error ("out of memory"); rc = EXECUTION_FAILURE; }
    bl_report_misses (o, &rc);
    /* +r is an error when every cycle was empty, unless a search already failed. */
    if (o->repeat_mode == 2 && rc == EXECUTION_SUCCESS && !ever)
        rc = EXECUTION_FAILURE;
    bl_free_opts (o);
    free (o);
#undef BL_FAIL
    return rc;
}

char *lsof_doc[] = {
    "List open files via /proc, in lsof's columns.",
    "",
    "    lsof [-alnPRtw] [-p PIDS] [-u USERS] [-c CMD] [-d FDS] [-o[N]] [-i [SPEC]]",
    "         [-s TCP:STATES] [-F [FIELDS]] [+c W] [+d DIR] [+D DIR] [--] [FILE...]",
    "",
    "    FILE...   list the processes that have FILE open (a mount point: any file",
    "              on that file system); a bare number naming no file is a PID",
    "    -p PIDS   select comma-separated process IDs (^PID excludes)",
    "    -u USERS  select by user name or UID (^USER excludes)",
    "    -c CMD    select commands whose name starts with CMD; /RE/ is a regular",
    "              expression (/RE/i ignores case); ^CMD excludes",
    "    -d FDS    select descriptors: numbers, ranges (0-2), cwd, rtd, txt, mem,",
    "              DEL, NOFD; ^FD excludes",
    "    +d DIR    select DIR and the files directly in it; +D DIR the whole tree",
    "    -i [SPEC] select Internet sockets: [4|6][TCP|UDP][@HOST][:PORT[,PORT|-PORT]]",
    "    -s TCP:STATES  with -i, only TCP sockets in (or with ^, not in) STATES",
    "    -a        list only files that match every selection (default: any)",
    "    -t        print only the PIDs, one per line (implies -w)",
    "    -F FIELDS print fields one per line: p g R c u L (process), f a l t D s o",
    "              i n P T (file); 0 ends fields with NUL",
    "    -w        leave out the rows of processes whose /proc links cannot be read",
    "    -l        show user IDs; -n numeric hosts; -P numeric ports; -R PPID column",
    "    -o        show file offsets (OFFSET column) in place of sizes",
    "    -oN       write offsets of up to N digits as 0t, longer ones as 0x (default 8;",
    "              0: always 0t)",
    "    +c W      show W characters of the command name (0: all)",
    "    +L [N]    NLINK column; +LN lists files with fewer than N links",
    "    -L        omit the NLINK column (no number; last of +L and -L wins)",
    "    -U        select UNIX-domain sockets; -N select NFS files",
    "    -g [PGIDS] PGID column, and select those process groups (^PGID excludes)",
    "    -r [T[cN][mFMT]]  repeat every T seconds (default 15); a line of = separates cycles",
    "    +r [T]    like -r, but stop when a cycle lists nothing",
    "    -T [sfqw] TCP and UNIX info (default: state; -T alone omits it)",
    "    -S [SEC]  stat timeout in seconds (at least 2)",
    "    -E, +E    endpoint display (accepted)",
    "    -M, +M    portmapper (accepted; names come from /proc)",
    "    -O        stat files directly",
    "    -Q        a missed search is not an error",
    "    -V        report searches that found nothing",
    "    +f[gG]    +fg file-flag names, +fG hex flags; +f treats names as file systems",
    "    -f[gG]    -f treats names as simple files",
    "    -x [fl]   with +d or +D: f crosses mounts, l follows symlinks",
    "    --help    print usage information and exit",
    "    -v, --version",
    "              print version information and exit",
    "",
    "Output columns: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME.",
    "Each process lists cwd, rtd, txt, mapped files (mem, DEL) and its",
    "descriptors with their access mode (r, w, u). Exit status 1 when a",
    "requested PID, user, command or file was not found.",
    (char *)NULL
};

struct builtin lsof_struct = {
    "lsof",
    lsof_builtin,
    BUILTIN_ENABLED,
    lsof_doc,
    "lsof [-alnPRtw] [-p PIDS] [-u USERS] [-c CMD] [-d FDS] [-o[N]] [-i [SPEC]] [-F [FIELDS]] [+d DIR] [+D DIR] [FILE...]",
    0
};
