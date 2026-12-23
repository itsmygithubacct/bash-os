/* SPDX-License-Identifier: MIT */
/* ss: a record as the cells of a row, with all that -p, -o, -e, -m, -i and
   the like add at its end. The names and the order are those of Debian's ss. */
#ifndef BASHOS_SS_SHOW_H
#define BASHOS_SS_SHOW_H

#include <stdarg.h>
#include "ss-filter.h"

struct ss_owner {
    unsigned ino;
    int pid, tid, fd;
    char *name;
};

struct ss_view {
    int numeric, resolve, options, extended, memory, processes, threads, info, tos, cgroup;
    int bpf, sockopt, oneline, no_header, no_queues;
    struct ss_owner *owner;
    size_t owners;
};

/* ---- the processes ---- */

/* The name of a process: what is in the parentheses of its stat file. */
static char *
ss_process_name (int pid, int tid)
{
    char path[80], line[512];
    if (tid)
        snprintf (path, sizeof path, "/proc/%d/task/%d/stat", pid, tid);
    else
        snprintf (path, sizeof path, "/proc/%d/stat", pid);
    FILE *fp = fopen (path, "r");
    char *name = NULL;
    if (fp) {
        size_t n = fread (line, 1, sizeof line - 1, fp);
        line[n] = 0;
        fclose (fp);
        char *open = strchr (line, '(');
        if (open) {
            open[1 + strcspn (open + 1, ")")] = 0;
            name = savestring (open + 1);
        }
    }
    if (!name && !tid) {
        snprintf (path, sizeof path, "/proc/%d/comm", pid);
        if ((fp = fopen (path, "r"))) {
            if (fgets (line, sizeof line, fp)) {
                line[strcspn (line, "\n")] = 0;
                name = savestring (line);
            }
            fclose (fp);
        }
    }
    return name;
}

static void
ss_task_sockets (struct ss_view *v, size_t *cap, int pid, int tid)
{
    char path[96], target[64];
    int at = tid ? snprintf (path, sizeof path, "/proc/%d/task/%d/fd", pid, tid)
        : snprintf (path, sizeof path, "/proc/%d/fd", pid);
    DIR *d = opendir (path);
    char *name = NULL;
    for (struct dirent *e; d && (e = readdir (d)); ) {
        if (!ISDIGIT (e->d_name[0]))
            continue;
        snprintf (path + at, sizeof path - at, "/%.20s", e->d_name);
        ssize_t n = readlink (path, target, sizeof target - 1);
        unsigned ino;
        if (n <= 0)
            continue;
        target[n] = 0;
        if (sscanf (target, "socket:[%u]", &ino) != 1 || !ino)
            continue;
        if (!name && !(name = ss_process_name (pid, tid)))
            name = "?";
        if (v->owners == *cap) {
            *cap = *cap ? *cap * 2 : 256;
            v->owner = xrealloc (v->owner, *cap * sizeof *v->owner);
        }
        v->owner[v->owners++] = (struct ss_owner) { ino, pid, tid, atoi (e->d_name), name };
    }
    if (d)
        closedir (d);
}

/* Find who holds each socket. Processes of others are passed over in silence. */
static void
ss_find_owners (struct ss_view *v)
{
    size_t cap = 0;
    DIR *d = opendir ("/proc");
    for (struct dirent *e; d && (e = readdir (d)); ) {
        int pid = atoi (e->d_name);
        if (!ISDIGIT (e->d_name[0]) || pid <= 0)
            continue;
        ss_task_sockets (v, &cap, pid, v->threads ? pid : 0);
        if (!v->threads)
            continue;
        char path[64];
        snprintf (path, sizeof path, "/proc/%d/task", pid);
        DIR *tasks = opendir (path);
        for (struct dirent *t; tasks && (t = readdir (tasks)); ) {
            int tid = atoi (t->d_name);
            if (tid > 0 && tid != pid)
                ss_task_sockets (v, &cap, pid, tid);
        }
        if (tasks)
            closedir (tasks);
    }
    if (d)
        closedir (d);
}

/* The last one found comes first. */
static void
ss_show_owners (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    int any = 0;
    for (size_t i = v->owners; s->ino && i-- > 0; ) {
        const struct ss_owner *o = &v->owner[i];
        if (o->ino != s->ino)
            continue;
        fprintf (f, "%s(\"%s\",pid=%d,", any++ ? "," : " users:(", o->name, o->pid);
        if (v->threads)
            fprintf (f, "tid=%d,", o->tid);
        fprintf (f, "fd=%d)", o->fd);
    }
    if (any)
        putc (')', f);
}

/* ---- addresses ---- */

static const char *
ss_interface (int index)
{
    static char name[IF_NAMESIZE + 16];
    if (!if_indextoname (index, name))
        snprintf (name, sizeof name, "if%d", index);
    return name;
}

static void
ss_port_text (char *out, size_t size, const struct ss_view *v, const struct ss_record *s, int port)
{
    if (port == 0) {
        snprintf (out, size, "*");
        return;
    }
    if (!v->numeric && s->table == SST_RAW) {
        for (struct ss_name *p = ss_protocols (); p; p = p->next)
            if (p->number == port && !p->alias) {
                snprintf (out, size, "%s", p->name);
                return;
            }
        snprintf (out, size, "ipproto-%d", port);
        return;
    }
    if (!v->numeric && !ss_port_is_local (port)) {
        const char *protocol = s->table == SST_UDP ? "udp" : s->table == SST_SCTP ? "sctp"
            : s->table == SST_DCCP ? "dccp" : "tcp";
        for (struct ss_name *p = ss_services (); p; p = p->next)
            if (p->number == port && !p->alias && strcmp (p->protocol, protocol) == 0) {
                snprintf (out, size, "%s", p->name);
                return;
            }
    }
    snprintf (out, size, "%d", port);
}

/* An inet address with the colon that ends it. */
static void
ss_address_text (char *out, size_t size, const struct ss_view *v, const struct ss_record *s,
                 const unsigned char *a, int with_interface)
{
    static const unsigned char zero[16];
    char text[NI_MAXHOST + 1], device[IF_NAMESIZE + 24] = "";
    int six = s->family == AF_INET6, any = memcmp (a, zero, six ? 16 : 4) == 0;
    int only = s->attr[INET_DIAG_SKV6ONLY].len > 0 && s->attr[INET_DIAG_SKV6ONLY].data[0];
    if (with_interface && s->ifindex)
        snprintf (device, sizeof device, "%%%s", ss_interface (s->ifindex));
    if (six && any && !only) {
        snprintf (out, size, "*%s:", device);
        return;
    }
    if (v->resolve && !any) {
        struct sockaddr_in in = { .sin_family = AF_INET };
        struct sockaddr_in6 in6 = { .sin6_family = AF_INET6 };
        memcpy (&in.sin_addr, a, 4);
        memcpy (&in6.sin6_addr, a, 16);
        if (getnameinfo (six ? (struct sockaddr *) &in6 : (struct sockaddr *) &in,
                         six ? sizeof in6 : sizeof in, text, sizeof text, NULL, 0,
                         NI_NAMEREQD) == 0) {
            snprintf (out, size, "%s%s:", text, device);
            return;
        }
    }
    if (!inet_ntop (s->family, a, text, sizeof text))
        text[0] = 0;
    snprintf (out, size, six ? "[%s]%s:" : "%s%s:", text, device);
}

/* ---- what the options add ---- */

static void
ss_show_timer (FILE *f, const struct ss_record *s)
{
    static const char *const names[] = { "", "on", "keepalive", "timewait", "persist" };
    if (!s->timer)
        return;
    fprintf (f, " timer:(%s,", s->table == SST_SCTP ? "T3_RTX"
             : s->timer < 5 ? names[s->timer] : "unknown");
    unsigned ms = s->expires % 1000, seconds = s->expires / 1000, minutes = seconds / 60;
    seconds %= 60;
    if (minutes) {
        fprintf (f, "%umin", minutes);
        ms = 0;
        if (minutes > 9)
            seconds = 0;
    }
    if (seconds > 9)
        ms = 0;
    if (seconds)
        fprintf (f, ms ? "%u." : "%usec", seconds);
    if (ms)
        fprintf (f, seconds ? "%03usec" : "%03ums", ms);
    fprintf (f, ",%d)", s->retrans);
}

static void
ss_show_memory (FILE *f, const struct ss_record *s, int attr)
{
    static const char *const names[] = { "r", ",rb", ",t", ",tb", ",f", ",w", ",o", ",bl", ",d" };
    if (!s->attr[attr].data)
        return;
    fputs (" skmem:(", f);
    for (int i = 0; i < 9 && s->attr[attr].len >= 4 * (i + 1); i++)
        fprintf (f, "%s%u", names[i], ss_word (s, attr, i));
    putc (')', f);
}

static void
ss_show_shutdown (FILE *f, int bits)
{
    fprintf (f, " %c-%c", bits & 1 ? '-' : '<', bits & 2 ? '-' : '>');
}

struct ss_cgroup { unsigned long long number; char *path; };

/* The path of a cgroup of the second hierarchy, by its number, which is the
   inode of its directory; NULL when there is none. */
static const char *
ss_cgroup_path (unsigned long long number)
{
    static struct ss_cgroup *list;
    static size_t n, cap, done;
    static int read;
    if (!read++) {
        struct stat st;
        cap = 256;
        list = xmalloc (cap * sizeof *list);
        if (stat ("/sys/fs/cgroup", &st) == 0)
            list[n++] = (struct ss_cgroup) { st.st_ino, savestring ("") };
    }
    for (size_t i = 0; i < done; i++)
        if (list[i].number == number)
            return *list[i].path ? list[i].path : "/";
    /* Read on, directory by directory, only as far as needed. */
    for (; done < n; done++) {
        char full[PATH_MAX];
        if (list[done].number == number)
            return *list[done].path ? list[done].path : "/";
        snprintf (full, sizeof full, "/sys/fs/cgroup%s", list[done].path);
        DIR *d = opendir (full);
        for (struct dirent *e; d && (e = readdir (d)); ) {
            if (e->d_type != DT_DIR || e->d_name[0] == '.')
                continue;
            if (n == cap)
                list = xrealloc (list, (cap *= 2) * sizeof *list);
            char *path = xmalloc (strlen (list[done].path) + strlen (e->d_name) + 2);
            sprintf (path, "%s/%s", list[done].path, e->d_name);
            list[n++] = (struct ss_cgroup) { e->d_ino, path };
        }
        if (d)
            closedir (d);
    }
    return NULL;
}

static void
ss_show_cgroup (FILE *f, const struct ss_record *s)
{
    if (s->attr[INET_DIAG_CGROUP_ID].len < 8)
        return;
    unsigned long long number = ss_u64 (s->attr[INET_DIAG_CGROUP_ID].data);
    const char *path = ss_cgroup_path (number);
    if (path)
        fprintf (f, " cgroup:%s", path);
    else
        fprintf (f, " cgroup:unreachable:%llx", number);
}

/* A rate in bits a second. */
static const char *
ss_rate (const struct ss_view *v, double rate)
{
    static char text[2][40];
    static int turn;
    static const char *const units[] = { "bps", "kbps", "Mbps", "Gbps", "Tbps" };
    char *out = text[turn ^= 1];
    int unit = 0;
    if (v->numeric) {
        snprintf (out, sizeof *text, "%.0fbps", rate);
        return out;
    }
    double scaled = rate;
    while (unit < 4 && scaled >= 1000) {
        scaled = rate / (unit == 0 ? 1e3 : unit == 1 ? 1e6 : unit == 2 ? 1e9 : 1e12);
        unit++;
    }
    snprintf (out, sizeof *text, unit ? "%.3g%s" : "%g%s", scaled, units[unit]);
    return out;
}

/* Fields of struct tcp_info at their offsets; what the kernel did not send
   reads as 0. */
static unsigned long long
ss_tcp (const struct ss_record *s, int at, int size)
{
    const unsigned char *p = s->attr[INET_DIAG_INFO].data;
    if (!p || s->attr[INET_DIAG_INFO].len < at + size)
        return 0;
    return size == 1 ? p[at] : size == 4 ? ss_u32 (p + at) : ss_u64 (p + at);
}

struct ss_field { const char *name; short at, size; };

static void
ss_show_fields (FILE *f, const struct ss_record *s, const struct ss_field *field, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned long long v = ss_tcp (s, field[i].at, field[i].size);
        if (v)
            fprintf (f, " %s:%llu", field[i].name, v);
    }
}
#define SS_FIELDS(f, s, list) ss_show_fields (f, s, list, sizeof (list) / sizeof *(list))

static void
ss_show_congestion (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    if (s->attr[INET_DIAG_DCTCPINFO].len >= 16) {
        const unsigned char *p = s->attr[INET_DIAG_DCTCPINFO].data;
        unsigned short on, ce;
        memcpy (&on, p, 2);
        memcpy (&ce, p + 2, 2);
        if (on)
            fprintf (f, " dctcp:(ce_state:%u,alpha:%u,ab_ecn:%u,ab_tot:%u)", ce, ss_u32 (p + 4),
                     ss_u32 (p + 8), ss_u32 (p + 12));
        else
            fputs (" dctcp:fallback_mode", f);
    }
    if (s->attr[INET_DIAG_BBRINFO].len >= 12) {
        unsigned long long rate = (unsigned long long) ss_word (s, INET_DIAG_BBRINFO, 1) << 32
            | ss_word (s, INET_DIAG_BBRINFO, 0);
        fprintf (f, " bbr:(bw:%s,mrtt:%g", ss_rate (v, rate * 8.0),
                 ss_word (s, INET_DIAG_BBRINFO, 2) / 1000.0);
        if (ss_word (s, INET_DIAG_BBRINFO, 3))
            fprintf (f, ",pacing_gain:%g", ss_word (s, INET_DIAG_BBRINFO, 3) / 256.0);
        if (ss_word (s, INET_DIAG_BBRINFO, 4))
            fprintf (f, ",cwnd_gain:%g", ss_word (s, INET_DIAG_BBRINFO, 4) / 256.0);
        putc (')', f);
    }
}

static void
ss_show_limited (FILE *f, const char *name, unsigned long long part, unsigned long long busy)
{
    if (part)
        fprintf (f, " %s:%llums(%.1f%%)", name, part / 1000, 100.0 * part / busy);
}

static void
ss_show_tcp (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    static const struct { int bit; const char *name; } flags[] = { { 1, "ts" }, { 64, "usec_ts" }, { 2, "sack" },
        { 8, "ecn" }, { 16, "ecnseen" }, { 32, "fastopen" } };
    static const struct ss_field sizes[] = { { "mss", 16, 4 }, { "pmtu", 60, 4 },
        { "rcvmss", 20, 4 }, { "advmss", 84, 4 }, { "cwnd", 80, 4 } };
    static const struct ss_field counts[] = { { "bytes_sent", 200, 8 }, { "bytes_retrans", 208, 8 },
        { "bytes_acked", 120, 8 }, { "bytes_received", 128, 8 }, { "segs_out", 136, 4 },
        { "segs_in", 140, 4 }, { "data_segs_out", 156, 4 }, { "data_segs_in", 152, 4 } };
    static const struct ss_field last[] = { { "lastsnd", 44, 4 }, { "lastrcv", 52, 4 },
        { "lastack", 56, 4 } };
    static const struct ss_field delivered[] = { { "delivered", 192, 4 },
        { "delivered_ce", 196, 4 } };
    static const struct ss_field space[] = { { "rcv_space", 96, 4 }, { "rcv_ssthresh", 64, 4 },
        { "notsent", 144, 4 } };
    static const struct ss_field rest[] = { { "rcv_ooopack", 224, 4 }, { "snd_wnd", 228, 4 },
        { "rcv_wnd", 232, 4 }, { "rehash", 236, 4 } };
    int options = ss_tcp (s, 5, 1);
    for (int i = 0; i < 6 && v->options; i++)
        if (options & flags[i].bit)
            fprintf (f, " %s", flags[i].name);
    if (s->attr[INET_DIAG_CONG].len > 0)
        fprintf (f, " %.*s", (int) strnlen ((const char *) s->attr[INET_DIAG_CONG].data,
                                            s->attr[INET_DIAG_CONG].len),
                 (const char *) s->attr[INET_DIAG_CONG].data);
    int scale = ss_tcp (s, 6, 1);
    if (options & 4)
        fprintf (f, " wscale:%d,%d", scale & 15, scale >> 4);
    unsigned v32 = ss_tcp (s, 8, 4);
    if (v32 && v32 != 3000000)
        fprintf (f, " rto:%g", v32 / 1000.0);
    if (ss_tcp (s, 4, 1))
        fprintf (f, " backoff:%llu", ss_tcp (s, 4, 1));
    double rtt = ss_tcp (s, 68, 4) / 1000.0;
    if (rtt > 0)
        fprintf (f, " rtt:%g/%g", rtt, ss_tcp (s, 72, 4) / 1000.0);
    if (ss_tcp (s, 12, 4))
        fprintf (f, " ato:%g", ss_tcp (s, 12, 4) / 1000.0);
    SS_FIELDS (f, s, sizes);
    v32 = ss_tcp (s, 76, 4);
    if (v32 && v32 < 0xffff)
        fprintf (f, " ssthresh:%u", v32);
    SS_FIELDS (f, s, counts);
    ss_show_congestion (f, v, s);
    double mss = ss_tcp (s, 16, 4), window = ss_tcp (s, 80, 4);
    if (rtt > 0 && mss > 0 && window > 0)
        fprintf (f, " send %s", ss_rate (v, window * mss * 8000.0 / rtt));
    SS_FIELDS (f, s, last);
    unsigned long long pace = ss_tcp (s, 104, 8), most = ss_tcp (s, 112, 8);
    if (pace && pace != ~0ull) {
        fprintf (f, " pacing_rate %s", ss_rate (v, pace * 8.0));
        if (most && most != ~0ull)
            fprintf (f, "/%s", ss_rate (v, most * 8.0));
    }
    if (ss_tcp (s, 160, 8))
        fprintf (f, " delivery_rate %s", ss_rate (v, ss_tcp (s, 160, 8) * 8.0));
    SS_FIELDS (f, s, delivered);
    if (ss_tcp (s, 7, 1) & 1)
        fputs (" app_limited", f);
    unsigned long long busy = ss_tcp (s, 168, 8);
    if (busy) {
        fprintf (f, " busy:%llums", busy / 1000);
        ss_show_limited (f, "rwnd_limited", ss_tcp (s, 176, 8), busy);
        ss_show_limited (f, "sndbuf_limited", ss_tcp (s, 184, 8), busy);
    }
    if (ss_tcp (s, 24, 4))
        fprintf (f, " unacked:%llu", ss_tcp (s, 24, 4));
    if (ss_tcp (s, 36, 4) || ss_tcp (s, 100, 4))
        fprintf (f, " retrans:%llu/%llu", ss_tcp (s, 36, 4), ss_tcp (s, 100, 4));
    if (ss_tcp (s, 32, 4))
        fprintf (f, " lost:%llu", ss_tcp (s, 32, 4));
    if (ss_tcp (s, 28, 4) && s->state != SSS_LISTEN)
        fprintf (f, " sacked:%llu", ss_tcp (s, 28, 4));
    if (ss_tcp (s, 216, 4))
        fprintf (f, " dsack_dups:%llu", ss_tcp (s, 216, 4));
    if (ss_tcp (s, 40, 4))
        fprintf (f, " fackets:%llu", ss_tcp (s, 40, 4));
    if (ss_tcp (s, 88, 4) != 3)
        fprintf (f, " reordering:%llu", ss_tcp (s, 88, 4));
    if (ss_tcp (s, 220, 4))
        fprintf (f, " reord_seen:%llu", ss_tcp (s, 220, 4));
    if (ss_tcp (s, 92, 4))
        fprintf (f, " rcv_rtt:%g", ss_tcp (s, 92, 4) / 1000.0);
    SS_FIELDS (f, s, space);
    v32 = ss_tcp (s, 148, 4);
    if (v32 && v32 != ~0u)
        fprintf (f, " minrtt:%g", v32 / 1000.0);
    SS_FIELDS (f, s, rest);
}

static const char *const ss_sctp_states[] = { "CLOSED", "COOKIE_WAIT", "COOKIE_ECHOED", "ESTAB",
    "SHUTDOWN_PENDING", "SHUTDOWN_SENT", "SHUTDOWN_RECEIVED", "ACK_SENT" };

static void
ss_show_sctp (FILE *f, const struct ss_record *s)
{
    /* The start of struct sctp_info, and its part on the socket itself. */
    static const struct { const char *name; short at, size; } fields[] = {
        { "tag", 0, 0 }, { "state", 4, 4 }, { "rwnd", 8, 4 }, { "unackdata", 12, 2 },
        { "penddata", 14, 2 }, { "instrms", 16, 2 }, { "outstrms", 18, 2 },
        { "inqueue", 24, 4 }, { "outqueue", 28, 4 }, { "overerr", 32, 4 },
        { "maxburst", 36, 4 }, { "maxseg", 40, 4 }, { "prwnd", 44, 4 }, { "ptag", 48, 0 },
        { "pcapable", 52, 1 }, { "psack", 53, 1 }, { "autoclose", 344, 4 }, { "adapind", 348, 4 },
        { "pdpoint", 352, 4 }, { "nodelay", 356, 1 }, { "nofrag", 357, 1 },
        { "v4mapped", 358, 1 }, { "fraginl", 359, 1 } };
    const unsigned char *p = s->attr[INET_DIAG_INFO].data;
    for (size_t i = 0; p && i < sizeof fields / sizeof *fields; i++) {
        int size = fields[i].size ? fields[i].size : 4;
        if (s->attr[INET_DIAG_INFO].len < fields[i].at + size)
            break;
        unsigned v = 0;
        memcpy (&v, p + fields[i].at, size);
        if (!v)
            continue;
        if (fields[i].at == 4)
            fprintf (f, " state:%s", v < 8 ? ss_sctp_states[v] : "(null)");
        else
            fprintf (f, fields[i].size ? " %s:%u" : " %s:%x", fields[i].name, v);
    }
}

static void
ss_show_mptcp (FILE *f, const struct ss_record *s)
{
    static const struct ss_field first[] = { { "subflows", 0, 1 }, { "add_addr_signal", 1, 1 },
        { "add_addr_accepted", 2, 1 }, { "subflows_max", 3, 1 }, { "add_addr_signal_max", 4, 1 },
        { "add_addr_accepted_max", 5, 1 } };
    static const struct ss_field second[] = { { "write_seq", 16, 8 }, { "snd_una", 24, 8 },
        { "rcv_nxt", 32, 8 }, { "local_addr_used", 40, 1 }, { "local_addr_max", 41, 1 },
        { "csum_enabled", 42, 1 }, { "retransmits", 44, 4 }, { "bytes_retrans", 48, 8 },
        { "bytes_sent", 56, 8 }, { "bytes_received", 64, 8 }, { "bytes_acked", 72, 8 },
        { "subflows_total", 80, 1 }, { "last_data_sent", 84, 4 }, { "last_data_recv", 88, 4 },
        { "last_ack_recv", 92, 4 } };
    SS_FIELDS (f, s, first);
    if (ss_tcp (s, 8, 4) & 1)
        fputs (" fallback", f);
    if (ss_tcp (s, 8, 4) & 2)
        fputs (" remote_key", f);
    if (ss_tcp (s, 12, 4))
        fprintf (f, " token:%llx", ss_tcp (s, 12, 4));
    SS_FIELDS (f, s, second);
}

/* The next attribute of a list inside another one; 0 at its end. */
static int
ss_inner (const unsigned char **p, int *left, int *type, const unsigned char **data, int *len)
{
    struct rtattr a;
    if (*left < (int) sizeof a)
        return 0;
    memcpy (&a, *p, sizeof a);
    if (a.rta_len < sizeof a || a.rta_len > *left)
        return 0;
    *type = a.rta_type & 0x3fff;
    *data = *p + sizeof a;
    *len = a.rta_len - sizeof a;
    int step = RTA_ALIGN (a.rta_len);
    *p += step < *left ? step : *left;
    *left -= step < *left ? step : *left;
    return 1;
}

struct ss_inner_list { const unsigned char *data[16]; int len[16]; };

static struct ss_inner_list
ss_inner_all (const unsigned char *p, int left)
{
    struct ss_inner_list l;
    const unsigned char *data;
    int type, len;
    memset (&l, 0, sizeof l);
    while (p && ss_inner (&p, &left, &type, &data, &len))
        if (type < 16) {
            l.data[type] = data;
            l.len[type] = len;
        }
    return l;
}

static unsigned
ss_inner_number (const struct ss_inner_list *l, int i)
{
    unsigned v = 0;
    if (l->data[i])
        memcpy (&v, l->data[i], l->len[i] < 4 ? l->len[i] : 4);
    return v;
}

static void
ss_show_tls_mode (FILE *f, const char *name, unsigned mode)
{
    static const char *const modes[] = { NULL, "none", "sw", "hw", "hw-record" };
    if (mode > 0 && mode < 5)
        fprintf (f, " %s: %s", name, modes[mode]);
    else
        fprintf (f, " %s: unknown(%u)", name, mode);
}

/* The protocol that sits on top of TCP. */
static void
ss_show_upper (FILE *f, const struct ss_record *s)
{
    struct ss_inner_list l = ss_inner_all (s->attr[INET_DIAG_ULP_INFO].data,
                                           s->attr[INET_DIAG_ULP_INFO].len);
    if (l.data[1])
        fprintf (f, " tcp-ulp-%.*s", (int) strnlen ((const char *) l.data[1], l.len[1]),
                 (const char *) l.data[1]);
    if (l.data[2]) {
        struct ss_inner_list t = ss_inner_all (l.data[2], l.len[2]);
        unsigned version = ss_inner_number (&t, 1), cipher = ss_inner_number (&t, 2);
        if (t.data[1] && (version == 0x303 || version == 0x304))
            fprintf (f, " version: 1.%d", version == 0x303 ? 2 : 3);
        else if (t.data[1])
            fprintf (f, " version: unknown(%u)", version);
        if (cipher == 51 || cipher == 52)
            fprintf (f, " cipher: aes-gcm-%d", cipher == 51 ? 128 : 256);
        if (t.data[4])
            ss_show_tls_mode (f, "rxconf", ss_inner_number (&t, 4));
        if (t.data[3])
            ss_show_tls_mode (f, "txconf", ss_inner_number (&t, 3));
        if (t.data[5])
            fputs (" zc_ro_tx", f);
        if (t.data[6])
            fputs (" no_pad_rx", f);
    }
    if (l.data[3]) {
        struct ss_inner_list t = ss_inner_all (l.data[3], l.len[3]);
        if (ss_inner_number (&t, 8)) {
            fputs (" flags:", f);
            for (int i = 0; i < 9; i++)
                if (ss_inner_number (&t, 8) >> i & 1)
                    putc ("MmJjBbecv"[i], f);
        }
        if (t.data[1] && t.data[2] && t.data[9] && t.data[10])
            fprintf (f, " token:%04x(id:%u)/%04x(id:%u)", ss_inner_number (&t, 1),
                     ss_inner_number (&t, 9), ss_inner_number (&t, 2), ss_inner_number (&t, 10));
        if (t.len[4] >= 8)
            fprintf (f, " seq:%llu", ss_u64 (t.data[4]));
        if (t.data[5])
            fprintf (f, " sfseq:%u", ss_inner_number (&t, 5));
        if (t.data[6])
            fprintf (f, " ssnoff:%u", ss_inner_number (&t, 6));
        if (t.data[7])
            fprintf (f, " maplen:%u", ss_inner_number (&t, 7));
    }
}

/* The keys of RFC 2385: family, prefix, length, address and key, 100 bytes each. */
static void
ss_show_keys (FILE *f, const struct ss_record *s)
{
    const unsigned char *p = s->attr[INET_DIAG_MD5SIG].data;
    for (int left = s->attr[INET_DIAG_MD5SIG].len, any = 0; p && left >= 100; left -= 100, p += 100) {
        char text[INET6_ADDRSTRLEN] = "";
        unsigned short len;
        memcpy (&len, p + 2, 2);
        inet_ntop (p[0], p + 4, text, sizeof text);
        fprintf (f, "%s%s/%d=", any++ ? "," : " md5keys:", text, p[1]);
        for (int i = 0; i < len && i < 80; i++)
            fprintf (f, p[20 + i] > 32 && p[20 + i] < 127 ? "%c" : "\\%03o", p[20 + i]);
    }
}

/* The addresses of an SCTP socket, sockaddr_storage each. */
static void
ss_show_ends (FILE *f, const struct ss_view *v, const struct ss_record *s, const char *name, int attr)
{
    for (int at = 0; at + 128 <= s->attr[attr].len; at += 128) {
        const unsigned char *p = s->attr[attr].data + at;
        unsigned short family;
        char text[INET6_ADDRSTRLEN] = "";
        memcpy (&family, p, 2);
        inet_ntop (family, p + (family == AF_INET ? 4 : 8), text, sizeof text);
        if (at)
            fprintf (f, ",%s", text);
        else
            fprintf (f, " %s:%s", name, text);
    }
    (void) v;
}

static void
ss_show_sockopt (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    static const char *const names[] = { "recverr", "is_icsk", "freebind", "hdrincl", "mc_loop",
        "transparent", "mc_all", "nodefrag", "bind_addr_no_port", "recverr_rfc4884",
        "defer_connect" };
    if (s->attr[INET_DIAG_SOCKOPT].len < 2)
        return;
    const unsigned char *p = s->attr[INET_DIAG_SOCKOPT].data;
    fputs (v->oneline ? " inet-sockopt: (" : "\n\tinet-sockopt: (", f);
    for (int i = 0; i < 11; i++)
        if (p[i / 8] >> (i % 8) & 1)
            fprintf (f, " %s", names[i]);
    putc (')', f);
}

static void
ss_extra_inet (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    if (v->options || v->extended)
        ss_show_timer (f, s);
    if (v->extended) {
        if (s->uid)
            fprintf (f, " uid:%u", s->uid);
        fprintf (f, " ino:%u sk:%llx", s->ino, s->cookie);
        ss_show_cgroup (f, s);
        if (s->family == AF_INET6 && s->attr[INET_DIAG_SKV6ONLY].len > 0)
            fprintf (f, " v6only:%d", s->attr[INET_DIAG_SKV6ONLY].data[0]);
        if (s->attr[INET_DIAG_SHUTDOWN].len > 0)
            ss_show_shutdown (f, s->attr[INET_DIAG_SHUTDOWN].data[0]);
    }
    if (v->extended && ss_word (s, INET_DIAG_MARK, 0))
        fprintf (f, " fwmark:0x%x", ss_word (s, INET_DIAG_MARK, 0));
    if (v->tos) {
        if (s->attr[INET_DIAG_TOS].len > 0)
            fprintf (f, " tos:%#x", s->attr[INET_DIAG_TOS].data[0]);
        if (s->attr[INET_DIAG_TCLASS].len > 0)
            fprintf (f, " tclass:%#x", s->attr[INET_DIAG_TCLASS].data[0]);
        if (s->attr[INET_DIAG_CLASS_ID].len >= 4)
            fprintf (f, " class_id:%#x", ss_word (s, INET_DIAG_CLASS_ID, 0));
    }
    if (v->cgroup)
        ss_show_cgroup (f, s);
    if (v->sockopt)
        ss_show_sockopt (f, v, s);
    if (!v->memory && (!v->info || s->table == SST_UDP))
        return;
    if (!v->oneline)
        fputs ("\n\t", f);
    if (s->attr[INET_DIAG_SKMEMINFO].data)
        ss_show_memory (f, s, INET_DIAG_SKMEMINFO);
    else if (s->attr[INET_DIAG_MEMINFO].len >= 16)
        fprintf (f, " mem:(r%u,w%u,f%u,t%u)", ss_word (s, INET_DIAG_MEMINFO, 0),
                 ss_word (s, INET_DIAG_MEMINFO, 1), ss_word (s, INET_DIAG_MEMINFO, 2),
                 ss_word (s, INET_DIAG_MEMINFO, 3));
    if (s->table == SST_SCTP) {
        ss_show_ends (f, v, s, "locals", INET_DIAG_LOCALS);
        ss_show_ends (f, v, s, "peers", INET_DIAG_PEERS);
        ss_show_sctp (f, s);
        return;
    }
    if (s->attr[INET_DIAG_INFO].data && s->table == SST_MPTCP)
        ss_show_mptcp (f, s);
    else if (s->attr[INET_DIAG_INFO].data)
        ss_show_tcp (f, v, s);
    ss_show_keys (f, s);
    ss_show_upper (f, s);
}

static void
ss_extra_unix (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    if (v->memory)
        ss_show_memory (f, s, UNIX_DIAG_MEMINFO);
    if (!v->extended)
        return;
    if (s->attr[UNIX_DIAG_SHUTDOWN].len > 0)
        ss_show_shutdown (f, s->attr[UNIX_DIAG_SHUTDOWN].data[0]);
    if (s->attr[UNIX_DIAG_VFS].len >= 8) {
        unsigned dev = ss_word (s, UNIX_DIAG_VFS, 1);
        fprintf (f, " ino:%u dev:%u/%u", ss_word (s, UNIX_DIAG_VFS, 0), dev >> 8 & 0xfff,
                 (dev & 0xff) | (dev >> 12 & 0xfff00));
    }
    if (s->attr[UNIX_DIAG_ICONS].data) {
        fputs (" peers:", f);
        for (int i = 0; 4 * (i + 1) <= s->attr[UNIX_DIAG_ICONS].len; i++)
            fprintf (f, " %u", ss_word (s, UNIX_DIAG_ICONS, i));
    }
}

static void
ss_show_ring (FILE *f, const char *start, const struct ss_record *s, int attr, const char *name)
{
    if (s->attr[attr].len < 28)
        return;
    fprintf (f, "%s%s(blk_size:%u,blk_nr:%u,frm_size:%u,frm_nr:%u,tmo:%u,features:0x%x)", start,
             name, ss_word (s, attr, 0), ss_word (s, attr, 1), ss_word (s, attr, 2),
             ss_word (s, attr, 3), ss_word (s, attr, 4), ss_word (s, attr, 6));
}

static void
ss_extra_packet (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    static const char *const flags[] = { "running", "auxdata", "origdev", "vnethdr", "loss" };
    static const char *const kinds[] = { "hash", "lb", "cpu", "roll", "random", "qm" };
    const char *start = v->oneline ? " " : "\n\t";
    if (v->extended) {
        if (s->uid)
            fprintf (f, " uid:%u", s->uid);
        fprintf (f, " ino:%u sk:%llx", s->ino, s->cookie);
        if (s->attr[PACKET_DIAG_INFO].len >= 24) {
            unsigned set = ss_word (s, PACKET_DIAG_INFO, 5);
            fprintf (f, "%sver:%u cpy_thresh:%u flags( ", start, ss_word (s, PACKET_DIAG_INFO, 1),
                     ss_word (s, PACKET_DIAG_INFO, 3));
            for (int i = 0; i < 5; i++)
                if (set >> i & 1)
                    fprintf (f, "%s ", flags[i]);
            fputs (set ? ")" : "0 )", f);
        }
        ss_show_ring (f, start, s, PACKET_DIAG_RX_RING, "ring_rx");
        ss_show_ring (f, start, s, PACKET_DIAG_TX_RING, "ring_tx");
        if (s->attr[PACKET_DIAG_FANOUT].data) {
            unsigned fanout = ss_word (s, PACKET_DIAG_FANOUT, 0), kind = fanout >> 16;
            fprintf (f, "%sfanout(id:%u,type:", start, fanout & 0xffff);
            if (kind < 6)
                fprintf (f, "%s)", kinds[kind]);
            else
                fprintf (f, "0x%x)", kind);
        }
    }
    if (v->bpf && s->attr[PACKET_DIAG_FILTER].len >= 8) {
        int n = s->attr[PACKET_DIAG_FILTER].len / 8;
        fprintf (f, "%sbpf filter (%d): ", start, n);
        for (int i = 0; i < n; i++) {
            const unsigned char *p = s->attr[PACKET_DIAG_FILTER].data + 8 * i;
            unsigned short code;
            memcpy (&code, p, 2);
            fprintf (f, " 0x%02x %u %u %u,", code, p[2], p[3], ss_u32 (p + 4));
        }
    }
    if (v->memory)
        ss_show_memory (f, s, PACKET_DIAG_MEMINFO);
}

static void
ss_extra_xdp (FILE *f, const struct ss_view *v, const struct ss_record *s)
{
    static const struct { int attr; const char *name; } rings[] = {
        { XDP_DIAG_RX_RING, "rx" }, { XDP_DIAG_TX_RING, "tx" }, { XDP_DIAG_UMEM, NULL },
        { XDP_DIAG_UMEM_FILL_RING, "fr" }, { XDP_DIAG_UMEM_COMPLETION_RING, "cr" } };
    static const char *const counts[] = { "rx dropped", "rx invalid", "rx queue full",
        "rx fill ring empty", "tx invalid", "tx ring empty" };
    const char *start = v->oneline ? " " : "\n\t";
    if (v->extended) {
        if (s->uid)
            fprintf (f, " uid:%u", s->uid);
        fprintf (f, " ino:%u sk:%llx", s->ino, s->cookie);
        for (int i = 0; i < 5; i++) {
            if (rings[i].name && s->attr[rings[i].attr].len >= 4)
                fprintf (f, "%s%s(entries:%u)", start, rings[i].name, ss_word (s, rings[i].attr, 0));
            if (!rings[i].name && s->attr[XDP_DIAG_UMEM].len >= 40)
                fprintf (f, "%sumem(id:%u,size:%llu,num_pages:%u,chunk_size:%u,headroom:%u,"
                         "ifindex:%u,qid:%u,zc:%u,refs:%u)", start, ss_word (s, XDP_DIAG_UMEM, 2),
                         ss_u64 (s->attr[XDP_DIAG_UMEM].data), ss_word (s, XDP_DIAG_UMEM, 3),
                         ss_word (s, XDP_DIAG_UMEM, 4), ss_word (s, XDP_DIAG_UMEM, 5),
                         ss_word (s, XDP_DIAG_UMEM, 6), ss_word (s, XDP_DIAG_UMEM, 7),
                         ss_word (s, XDP_DIAG_UMEM, 8) & 1, ss_word (s, XDP_DIAG_UMEM, 9));
        }
        if (s->attr[XDP_DIAG_STATS].len >= 48) {
            for (int i = 0; i < 6; i++)
                fprintf (f, "%s%s:%llu", i ? "," : "", i ? counts[i] : (fputs (start, f),
                         fputs ("stats(", f), counts[0]), ss_u64 (s->attr[XDP_DIAG_STATS].data + 8 * i));
            putc (')', f);
        }
    }
    if (v->memory)
        ss_show_memory (f, s, XDP_DIAG_MEMINFO);
}

/* ---- a whole row ---- */

static const char *const ss_netids[SST_COUNT + 1] = { "nl", "p_raw", "p_dgr", "u_str", "u_dgr",
    "u_seq", "???", "udp", "tcp", "dccp", "sctp", "v_str", "v_dgr", "tipc", "xdp", "mptcp", "???" };

/* The columns; an address ends with its colon, which touches the port. */
enum { SSC_NETID, SSC_STATE, SSC_RQ, SSC_WQ, SSC_LOCAL, SSC_LPORT, SSC_PEER, SSC_PPORT, SSC_PROCESS,
       SSC_EXTRA, SSC_COUNT };

static void
ss_cell (char **cell, int column, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    if (vasprintf (&cell[column], format, args) < 0)
        exit (1);
    va_end (args);
}

static void
ss_netlink_cells (char **cell, const struct ss_view *v, const struct ss_record *s)
{
    const char *name = v->numeric ? NULL : ss_netlink_names (s->number, NULL, NULL);
    if (name)
        ss_cell (cell, SSC_LOCAL, "%s:", name);
    else
        ss_cell (cell, SSC_LOCAL, "%d:", s->number);
    char *process = !v->numeric && s->lport > 0 ? ss_process_name (s->lport, 0) : NULL;
    if (s->lport == -1)
        ss_cell (cell, SSC_LPORT, "*");
    else if (v->numeric)
        ss_cell (cell, SSC_LPORT, "%lld", s->lport);
    else if (s->lport == 0)
        ss_cell (cell, SSC_LPORT, "kernel");
    else if (process)
        ss_cell (cell, SSC_LPORT, "%s/%lld", process, s->lport);
    else
        ss_cell (cell, SSC_LPORT, "%lld", s->lport);
    if (s->connected) {
        ss_cell (cell, SSC_PEER, "%u:", s->nl_group);
        ss_cell (cell, SSC_PPORT, "%u", s->src_cid);
    } else
        ss_cell (cell, SSC_PEER, "*");
}

static void
ss_cid_cells (char **cell, int column, unsigned cid, long long port)
{
    if (cid == ~0u)
        ss_cell (cell, column, "*:");
    else
        ss_cell (cell, column, "%u:", cid);
    if (port < 0)
        ss_cell (cell, column + 1, "*");
    else
        ss_cell (cell, column + 1, "%lld", port);
}

/* Fill CELL, SSC_COUNT texts of their own. INNER: an SCTP association below
   its socket. */
static void
ss_cells (char **cell, const struct ss_view *v, const struct ss_record *s, int inner)
{
    static const char *const states[] = { "UNKNOWN", "ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1",
        "FIN-WAIT-2", "TIME-WAIT", "UNCONN", "CLOSE-WAIT", "LAST-ACK", "LISTEN", "CLOSING" };
    memset (cell, 0, SSC_COUNT * sizeof *cell);
    const char *netid = ss_netids[s->table];
    if (s->table == SST_RAW && !s->message)
        netid = "raw";                  /* from /proc */
    else if (s->table == SST_RAW)
        netid = s->number == IPPROTO_ICMPV6 ? "icmp6" : s->number == IPPROTO_UDP ? "udp"
            : s->number == IPPROTO_TCP ? "tcp" : s->number == IPPROTO_SCTP ? "sctp"
            : s->number == 33 ? "dccp" : netid;
    ss_cell (cell, SSC_NETID, "%s", inner ? "" : netid);
    if (inner)
        ss_cell (cell, SSC_STATE, "`- %s", s->state < 8 ? ss_sctp_states[s->state] : "(null)");
    else
        ss_cell (cell, SSC_STATE, "%s", s->state < 12 ? states[s->state] : "UNDEF");
    ss_cell (cell, SSC_RQ, "%-6d", s->rq);
    ss_cell (cell, SSC_WQ, "%-6d", s->wq);
    char text[NI_MAXHOST + 64];
    if (s->family == AF_INET || s->family == AF_INET6) {
        ss_address_text (text, sizeof text, v, s, s->src, 1);
        ss_cell (cell, SSC_LOCAL, "%s", text);
        ss_port_text (text, sizeof text, v, s, s->lport);
        ss_cell (cell, SSC_LPORT, "%s", text);
        ss_address_text (text, sizeof text, v, s, s->dst, 0);
        ss_cell (cell, SSC_PEER, "%s", text);
        ss_port_text (text, sizeof text, v, s, s->rport);
        ss_cell (cell, SSC_PPORT, "%s", text);
    } else if (s->family == AF_UNIX) {
        ss_cell (cell, SSC_LOCAL, "%s ", s->name && *s->name ? s->name : "*");
        ss_cell (cell, SSC_LPORT, "%u", s->ino);
        ss_cell (cell, SSC_PEER, "* ");
        ss_cell (cell, SSC_PPORT, "%lld", s->rport);
    } else if (s->family == AF_NETLINK)
        ss_netlink_cells (cell, v, s);
    else if (s->family == AF_PACKET) {
        const char *name = s->number == 3 || !v->numeric ? ss_link_name (s->number) : NULL;
        if (name)
            ss_cell (cell, SSC_LOCAL, "%s:", name);
        else
            ss_cell (cell, SSC_LOCAL, "[%d]:", s->number);
        ss_cell (cell, SSC_LPORT, "%s", s->ifindex ? ss_interface (s->ifindex) : "*");
        ss_cell (cell, SSC_PEER, "*");
    } else if (s->family == AF_VSOCK) {
        ss_cid_cells (cell, SSC_LOCAL, s->src_cid, s->lport);
        ss_cid_cells (cell, SSC_PEER, s->dst_cid, s->rport);
    } else {
        if (s->ifindex) {
            ss_cell (cell, SSC_LOCAL, "%s:", ss_interface (s->ifindex));
            ss_cell (cell, SSC_LPORT, "q%lld", s->lport);
        } else
            ss_cell (cell, SSC_LOCAL, "*");
        ss_cell (cell, SSC_PEER, "*");
    }
    size_t size;
    FILE *f = open_memstream (&cell[SSC_PROCESS], &size);
    /* As in Debian, the holders of netlink sockets are not told. */
    if (f && v->processes && s->family != AF_NETLINK)
        ss_show_owners (f, v, s);
    if (!f || fclose (f) != 0 || !(f = open_memstream (&cell[SSC_EXTRA], &size)))
        exit (1);
    if (s->family == AF_INET || s->family == AF_INET6)
        ss_extra_inet (f, v, s);
    else if (s->family == AF_UNIX)
        ss_extra_unix (f, v, s);
    else if (s->family == AF_PACKET)
        ss_extra_packet (f, v, s);
    else if (s->family == AF_XDP)
        ss_extra_xdp (f, v, s);
    else if (s->family == AF_NETLINK) {
        /* As in Debian: only together with -p. */
        if (v->extended && v->processes)
            fprintf (f, " sk=%llx cb=%llx groups=0x%08x", s->message ? 0 : s->cookie, s->nl_cb,
                     s->nl_groups);
        if (v->memory && v->processes) {
            fputc ('\t', f);
            ss_show_memory (f, s, NETLINK_DIAG_MEMINFO);
        }
    }
    fclose (f);
    for (int i = 0; i < SSC_COUNT; i++)
        if (!cell[i])
            ss_cell (cell, i, "%s", "");
}

#endif
