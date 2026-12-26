/* SPDX-License-Identifier: MIT */
/* tracepath: the hosts on the way to a destination, and the largest packet
   that passes. It needs no privileges. Written for bash-os from tracepath(8)
   and the observed behaviour of the one in iputils 20240905. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "trace-net.h"

extern char *this_command_name;

enum { TP_MISUSE = 255, TP_FIRST_PORT = 44444, TP_KEPT = 64 };

static struct {
    int fd, family, numeric, both, header;
    union tn_address to;
    int port;                           /* the first one */
    int mtu;                            /* also the size of the next packet */
    int hops_to, hops_back;
    char *packet;
    struct { int ttl; double sent; } kept[TP_KEPT];     /* by the port */
    int next;
} tp;

static void __attribute__ ((format (printf, 2, 3), noreturn))
tp_die (int status, const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fprintf (stderr, "%s: ", this_command_name);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    exit (status);
}

static void
tp_show_host (const union tn_address *a)
{
    char digits[INET6_ADDRSTRLEN + 20], name[NI_MAXHOST], text[NI_MAXHOST + sizeof digits + 4];
    tn_text (a, digits, sizeof digits);
    if ((!tp.numeric || tp.both) && !tn_name (a, name, sizeof name))
        strcpy (name, "???");
    if (tp.both)
        snprintf (text, sizeof text, "%s (%s)", tp.numeric ? digits : name, tp.numeric ? name : digits);
    else
        snprintf (text, sizeof text, "%s", tp.numeric ? digits : name);
    printf ("%-52s", text);
}

static void
tp_show_time (double seconds)
{
    long micro = seconds > 0 ? seconds * 1e6 : 0;
    printf ("%3ld.%03ldms ", micro / 1000, micro % 1000);
}

/* Show the errors that have come. 0 when the path ends here, 1 when there was
   news, -1 when there was none. */
static int
tp_errors (int ttl)
{
    static struct tn_message m;
    int news = -1;
    while (tn_receive (tp.fd, 1, &m) >= 0) {
        int slot = (int) tn_port (&m.peer) - tp.port, hops = -1;
        double sent = 0;
        news = 1;
        if (slot >= 0 && slot < TP_KEPT && tp.kept[slot].ttl) {
            hops = tp.kept[slot].ttl;
            sent = tp.kept[slot].sent;
            tp.kept[slot].ttl = 0;
        }
        if (tn_is_icmp (&m) && hops >= 0)
            printf ("%2d:  ", hops);
        else
            printf ("%2d?: ", ttl);
        if (tn_is_icmp (&m)) {
            tp_show_host (&m.from);
            if (sent)
                tp_show_time (m.when - sent);
        } else {
            printf ("%-33s", "[LOCALHOST]");
            if (sent && tp.family == AF_INET6)
                tp_show_time (tn_now () - sent);
        }
        switch (m.error) {
        case ETIMEDOUT: putchar ('\n'); break;
        case EMSGSIZE:
            printf ("pmtu %u\n", m.info);
            tp.mtu = m.info;
            break;
        case ECONNREFUSED:
            puts ("reached");
            tp.hops_to = hops < 0 ? ttl : hops;
            tp.hops_back = m.ttl < 0 ? -1 : tn_hops_back (m.ttl);
            return 0;
        case EPROTO: puts ("!P"); return 0;
        case ENETUNREACH: puts ("!N"); return 0;
        case EACCES: puts ("!A"); return 0;
        case EHOSTUNREACH:
            if (!tn_is_icmp (&m) || m.type != (tp.family == AF_INET6 ? 3 : 11) || m.code) {
                puts ("!H");
                return 0;
            }
            if (m.ttl >= 0 && hops >= 0 && tn_hops_back (m.ttl) != hops)
                printf ("asymm %2d ", tn_hops_back (m.ttl));
            putchar ('\n');
            break;
        default:
            putchar ('\n');
            fflush (stdout);
            fprintf (stderr, "%s: NET ERROR: %s\n", this_command_name, strerror (m.error));
            return 0;
        }
        fflush (stdout);
    }
    return news;
}

/* Send a packet with TTL and wait for what becomes of it. */
static int
tp_try (int ttl)
{
    union tn_address to = tp.to;
    int sent = 0;
    for (int i = 0; i < 10 && !sent; i++) {
        int slot = tp.next, seen, size = tp.mtu;
        tp.next = (tp.next + 1) % TP_KEPT;
        tp.kept[slot].ttl = ttl;
        tp.kept[slot].sent = tn_now ();
        tn_set_port (&to, tp.port + slot);
        if (sendto (tp.fd, tp.packet, size - tp.header, 0, &to.sa, tn_size (&to)) >= 0)
            sent = 1;
        else {
            seen = tp_errors (ttl);
            if (!seen)
                return 0;
            tp.kept[slot].ttl = 0;      /* again, perhaps with a smaller packet */
        }
    }
    if (!sent) {
        printf ("%2d:  send failed\n", ttl);
        return 0;
    }
    struct pollfd wait = { tp.fd, POLLIN, 0 };
    double end = tn_now () + 1;
    for (;;) {
        int left = (end - tn_now ()) * 1000 + 1;
        if (left <= 0 || poll (&wait, 1, left) <= 0)
            return tp_errors (ttl);
        if (wait.revents & POLLIN) {    /* somebody listens on that port */
            static struct tn_message m;
            if (tn_receive (tp.fd, 0, &m) >= 0)
                puts ("?: reply received 8)");
        }
        int seen = tp_errors (ttl);
        if (seen >= 0)
            return seen;
    }
}

static void
tp_trace (int hops)
{
    for (int ttl = 1; ttl <= hops; ttl++) {
        int seen = -1, mtu;
        if (tn_set_ttl (tp.fd, tp.family, ttl) < 0)
            tp_die (EXECUTION_FAILURE, "%s: %s", "IP_TTL", strerror (errno));
        do {
            mtu = tp.mtu;
            seen = -1;
            for (int i = 0; i < 3 && seen < 0; i++)
                seen = tp_try (ttl);
        } while (seen && mtu != tp.mtu);
        if (!seen)
            return;
        if (seen < 0)
            printf ("%2d:  no reply\n", ttl);
        fflush (stdout);
    }
    printf ("     Too many hops: pmtu %d\n", tp.mtu);
}

static int
tp_number (const char *text, long least, long most)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 0);
    if (end == text || *end)
        tp_die (EXECUTION_FAILURE, "invalid argument: '%s'", text);
    if (errno || n < least || n > most)
        tp_die (EXECUTION_FAILURE, "invalid argument: '%s': out of range: %ld <= value <= %ld", text, least, most);
    return n;
}

static void __attribute__ ((noreturn))
tp_misuse (void)
{
    fflush (stdout);
    fflush (stderr);
    dup2 (STDERR_FILENO, STDOUT_FILENO);
    if (!bos_gnu_help ("tracepath"))
        builtin_help ();
    fflush (stdout);
    exit (TP_MISUSE);
}

static WORD_LIST *tp_words;

static void
tp_main (int argc, char **argv)
{
    int hops = 30, size = 0, error;
    bos_getopt g;
    (void) argc;
    (void) argv;
    bos_pipe_as_given ();
    tp.port = TP_FIRST_PORT;
    tp.hops_to = tp.hops_back = -1;
    bos_getopt_init (&g, this_command_name, "46nbh?l:m:p:V", NULL, tp_words);
    g.no_hint = 1;
    g.short_only = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case '4':
        case '6':
            if (tp.family)
                tp_die (2, "Only one -4 or -6 option may be specified");
            tp.family = c == '4' ? AF_INET : AF_INET6;
            break;
        case 'n': tp.numeric = 1; break;
        case 'b': tp.both = 1; break;
        case 'l':
            size = tp_number (g.optarg, INT_MIN, INT_MAX);
            if (size <= 28)
                tp_die (EXECUTION_FAILURE, "pktlen must be within: 28 < value <= %d", INT_MAX);
            break;
        case 'm': hops = tp_number (g.optarg, 0, 255); break;
        case 'p': tp.port = tp_number (g.optarg, 0, 65535); break;
        case 'V':
            puts ("tracepath (bash-os)");
            exit (EXECUTION_SUCCESS);
        default: tp_misuse ();
        }
    if (g.noperands != 1)
        tp_misuse ();
    char *host = g.operands[0], *slash = strchr (host, '/');
    if (slash) {
        *slash++ = 0;
        tp.port = strtol (slash, NULL, 10);
    }
    struct addrinfo want = { .ai_family = tp.family, .ai_socktype = SOCK_DGRAM, .ai_protocol = IPPROTO_UDP }, *all, *a;
    if ((error = getaddrinfo (host, NULL, &want, &all)))
        tp_die (EXECUTION_FAILURE, "%s: %s", host, bos_gai_text (error));
    for (a = all; a; a = a->ai_next)
        if ((a->ai_family == AF_INET || a->ai_family == AF_INET6)
            && (tp.fd = socket (a->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP)) >= 0)
            break;
    if (!a)
        tp_die (EXECUTION_FAILURE, "socket: %s", strerror (errno));
    tp.family = a->ai_family;
    memcpy (&tp.to, a->ai_addr, a->ai_addrlen);
    tp.header = tp.family == AF_INET6 ? 48 : 28;
    if (!size)
        size = tp.family == AF_INET6 ? 128000 : 65535;
    tp.mtu = size;
    int probe = tp.family == AF_INET6 ? IPV6_PMTUDISC_PROBE : IP_PMTUDISC_PROBE;
    if (tp.family == AF_INET6 ? setsockopt (tp.fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &probe, sizeof probe)
        : setsockopt (tp.fd, IPPROTO_IP, IP_MTU_DISCOVER, &probe, sizeof probe))
        tp_die (EXECUTION_FAILURE, "IP_MTU_DISCOVER: %s", strerror (errno));
    tn_want_details (tp.fd, tp.family);
    if (tp.mtu <= tp.header)
        tp_die (EXECUTION_FAILURE, "pktlen must be within: %d < value <= %d", tp.header, INT_MAX);
    if (!(tp.packet = calloc (1, tp.mtu)))
        tp_die (EXECUTION_FAILURE, "%s", strerror (errno));
    tp_trace (hops);
    printf ("     Resume: pmtu %d ", tp.mtu);
    if (tp.hops_to >= 0)
        printf ("hops %d ", tp.hops_to);
    if (tp.hops_back >= 0)
        printf ("back %d ", tp.hops_back);
    putchar ('\n');
    exit (EXECUTION_SUCCESS);
}

int
tracepath_builtin (WORD_LIST *list)
{
    tp_words = list;
    return bos_run_apart (list, tp_main);
}

char *tracepath_doc[] = {
    "Show the hosts on the way to HOST and the largest packet that gets there",
    "in one piece (pmtu). This works without privileges.",
    "",
    "Options:",
    "  -4         IPv4 only",
    "  -6         IPv6 only",
    "  -b         names and addresses",
    "  -l SIZE    begin with packets of SIZE bytes",
    "  -m HOPS    go no further than this many hosts (30)",
    "  -n         addresses only",
    "  -p PORT    the first port to send to (44444)",
    "  -V         show the version",
    "",
    "Each line has the number of the hop, the host and the time for the answer.",
    "\"asymm N\" says that the way back seems to have N hops; \"!H\", \"!N\", \"!P\"",
    "and \"!A\" that host, network or protocol cannot be reached or that it is",
    "forbidden.",
    "",
    "Exit Status:",
    "0, or 1 for wrong values or an unknown host, 255 for wrong usage.",
    (char *) NULL
};

struct builtin tracepath_struct = {
    "tracepath", tracepath_builtin, BUILTIN_ENABLED, tracepath_doc,
    "tracepath [-46bn] [-l SIZE] [-m HOPS] [-p PORT] HOST", 0
};
