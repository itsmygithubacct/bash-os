/* SPDX-License-Identifier: MIT */
/* IPv4 neighbour probes on Linux packet sockets. */
#include <config.h>
#include "loadables.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/ethernet.h>
#include <netpacket/packet.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <time.h>
#include <linux/rtnetlink.h>
#include <limits.h>

struct probe {
    int dad, unsolicited, answer, broadcast, first, quiet;
    int count, deadline;
    int64_t interval;
    const char *device, *source_text;
    struct in_addr source, target;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    struct sockaddr_ll local, peer;
    int64_t last;
    unsigned long sent, broadcasts, received, group, requests;
};

static void __attribute__ ((noreturn))
finish (int status)
{
    _exit (bos_finish_output (status));
}

static void
failure (const char *what)
{
    fprintf (stderr, "arping: %s: %s\n", what, strerror (errno));
    finish (2);
}

/* Ask the kernel for the egress link, including for routes without
   a preferred source. DAD must work before the link has an address. */
static unsigned
route_index (struct in_addr dst)
{
    struct {
        struct nlmsghdr header;
        struct rtmsg route;
        struct rtattr attr;
        struct in_addr address;
    } query = {
        .header = { .nlmsg_len = sizeof query, .nlmsg_type = RTM_GETROUTE,
                    .nlmsg_flags = NLM_F_REQUEST },
        .route = { .rtm_family = AF_INET, .rtm_dst_len = 32 },
        .attr = { .rta_type = RTA_DST, .rta_len = RTA_LENGTH (4) },
        .address = dst
    };
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    unsigned index = 0;
    if (fd < 0)
        return 0;
    if (send (fd, &query, sizeof query, 0) >= 0) {
        union { struct nlmsghdr header; char bytes[8192]; } reply;
        int n = recv (fd, reply.bytes, sizeof reply.bytes, 0);
        struct nlmsghdr *h = &reply.header;
        if (n >= 0 && NLMSG_OK (h, n) && h->nlmsg_type == RTM_NEWROUTE
            && h->nlmsg_len >= NLMSG_LENGTH (sizeof (struct rtmsg))) {
            struct rtmsg *r = NLMSG_DATA (h);
            int len = RTM_PAYLOAD (h);
            for (struct rtattr *a = RTM_RTA (r); RTA_OK (a, len); a = RTA_NEXT (a, len))
                if (a->rta_type == RTA_OIF && RTA_PAYLOAD (a) >= sizeof index)
                    memcpy (&index, RTA_DATA (a), sizeof index);
        }
    }
    close (fd);
    return index;
}

static int64_t
now_ns (void)
{
    struct timespec ts;
    clock_gettime (CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void
print_mac (const unsigned char *mac, int len)
{
    putchar ('[');
    for (int i = 0; i < len; ++i)
        printf ("%s%02X", i ? ":" : "", mac[i]);
    putchar (']');
}

/* SOCK_DGRAM supplies the link header. Within ARP, the protocol addresses
   follow variable-length hardware addresses and need not be aligned. */
static void
send_probe (struct probe *p, int fd)
{
    int len = p->local.sll_halen;
    struct arphdr header = {
        .ar_hrd = htons (p->local.sll_hatype), .ar_pro = htons (ETH_P_IP),
        .ar_hln = len, .ar_pln = 4,
        .ar_op = htons (p->answer ? ARPOP_REPLY : ARPOP_REQUEST)
    };
    unsigned char frame[sizeof header + 24];
    unsigned char *sender = frame + sizeof header, *target = sender + len + 4;
    memcpy (frame, &header, sizeof header);
    memcpy (sender, p->local.sll_addr, len);
    memcpy (sender + len, &p->source, 4);
    memcpy (target, p->answer ? sender : p->peer.sll_addr, len);
    memcpy (target + len, &p->target, 4);
    int64_t start = now_ns ();
    if (sendto (fd, frame, sizeof header + 2 * (len + 4), 0,
                (struct sockaddr *) &p->peer, sizeof p->peer) < 0) {
        perror ("arping: sendto");
        return;
    }
    p->last = start;
    p->sent++;
    if (p->broadcast || !p->received)
        p->broadcasts++;
}

static void
receive_probe (struct probe *p, int fd)
{
    unsigned char frame[256];
    struct sockaddr_ll from;
    socklen_t size = sizeof from;
    ssize_t n = recvfrom (fd, frame, sizeof frame, MSG_DONTWAIT,
                          (struct sockaddr *) &from, &size);
    int64_t elapsed = now_ns () - p->last;
    int len = p->local.sll_halen;
    struct arphdr h;
    if (n < (ssize_t) (sizeof h + 2 * (len + 4))
        || from.sll_pkttype > PACKET_MULTICAST)
        return;
    memcpy (&h, frame, sizeof h);
    int request = h.ar_op == htons (ARPOP_REQUEST);
    if ((!request && h.ar_op != htons (ARPOP_REPLY))
        || h.ar_hrd != htons (p->local.sll_hatype)
        || h.ar_pro != htons (ETH_P_IP) || h.ar_hln != len || h.ar_pln != 4)
        return;
    unsigned char *sender = frame + sizeof h, *target = sender + len + 4;
    if (memcmp (sender + len, &p->target, 4))
        return;
    if (p->dad) {
        if (!memcmp (sender, p->local.sll_addr, len)
            || (p->source.s_addr && memcmp (target + len, &p->source, 4)))
            return;
    } else if (memcmp (target + len, &p->source, 4)
               || memcmp (target, p->local.sll_addr, len))
        return;
    int group = from.sll_pkttype != PACKET_HOST;
    p->received++;
    p->group += group;
    p->requests += request;
    if (!p->broadcast)
        memcpy (p->peer.sll_addr, sender, len);
    if (!p->quiet) {
        printf ("%s %s from %s ", group ? "Broadcast" : "Unicast",
                request ? "request" : "reply", p->dst);
        print_mac (sender, len);
        if (memcmp (target + len, &p->source, 4)) {
            char ip[INET_ADDRSTRLEN];
            printf (" for %s", inet_ntop (AF_INET, target + len, ip, sizeof ip));
        }
        if (memcmp (target, p->local.sll_addr, len)) {
            putchar (' ');
            print_mac (target, len);
        }
        printf ("  %.3fms\n", elapsed / 1e6);
        fflush (stdout);
    }
}

static int
open_link (struct probe *p)
{
    unsigned index = p->device ? if_nametoindex (p->device) : route_index (p->target);
    if (!index && !p->device) {
        fputs ("arping: NETLINK_ROUTE unexpected iov element\n", stderr);
        finish (1);
    }
    struct ifaddrs *all;
    if (getifaddrs (&all) < 0)
        failure ("getifaddrs");
    struct ifaddrs *link = NULL;
    for (struct ifaddrs *a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_PACKET)
            continue;
        struct sockaddr_ll *sa = (struct sockaddr_ll *) a->ifa_addr;
        if (index && sa->sll_ifindex == (int) index) {
            link = a;
            break;
        }
    }
    if (!link) {
        fprintf (stderr, "arping: Device %s not available.\n", p->device ? p->device : "");
        finish (2);
    }
    p->device = link->ifa_name;
    if (!(link->ifa_flags & IFF_UP)) {
        if (!p->quiet)
            printf ("Interface \"%s\" is down\n", p->device);
        finish (2);
    }
    p->local = *(struct sockaddr_ll *) link->ifa_addr;
    if ((link->ifa_flags & (IFF_LOOPBACK | IFF_NOARP)) || !p->local.sll_halen
        || p->local.sll_halen > sizeof p->local.sll_addr) {
        if (!p->quiet)
            printf ("Interface \"%s\" is not ARPable\n", p->device);
        finish (p->dad ? 0 : 2);
    }
    p->local.sll_protocol = htons (ETH_P_ARP);
    p->peer = p->local;
    memset (p->peer.sll_addr, 0xff, sizeof p->peer.sll_addr);
    if (p->source_text && !inet_aton (p->source_text, &p->source)) {
        fprintf (stderr, "arping: invalid source %s\n", p->source_text);
        finish (2);
    }
    if (!p->source_text && p->unsolicited && !p->dad)
        p->source = p->target;
    if (!p->dad || p->source.s_addr) {
        int sock = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sock < 0)
            failure ("socket");
        if (setsockopt (sock, SOL_SOCKET, SO_BINDTODEVICE, p->device, strlen (p->device) + 1))
            failure ("SO_BINDTODEVICE");
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr = p->source };
        if (p->source_text || p->source.s_addr) {
            if (bind (sock, (struct sockaddr *) &addr, sizeof addr))
                failure ("bind");
        } else {
            addr.sin_addr = p->target;
            addr.sin_port = htons (1025);
            socklen_t size = sizeof addr;
            if (connect (sock, (struct sockaddr *) &addr, size))
                failure ("connect");
            if (getsockname (sock, (struct sockaddr *) &addr, &size))
                failure ("getsockname");
            p->source = addr.sin_addr;
        }
        close (sock);
    }
    int fd = socket (AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        failure ("socket");
    if (bind (fd, (struct sockaddr *) &p->local, sizeof p->local))
        failure ("bind");
    inet_ntop (AF_INET, &p->source, p->src, sizeof p->src);
    inet_ntop (AF_INET, &p->target, p->dst, sizeof p->dst);
    if (!p->quiet) {
        printf ("ARPING %s from %s %s\n", p->dst, p->src, p->device);
        fflush (stdout);
    }
    freeifaddrs (all);
    p->device = NULL;
    return fd;
}

static volatile sig_atomic_t interrupted;

static void
stop_probes (int sig)
{
    interrupted = 1;
}

static void
run_probes (struct probe *p, int fd)
{
    /* Block between polls so an interrupt just before a long wait cannot
       leave us asleep. The worker exits with this mask. */
    sigset_t blocked, waiting;
    sigemptyset (&blocked);
    sigaddset (&blocked, SIGINT);
    sigaddset (&blocked, SIGTERM);
    sigprocmask (SIG_BLOCK, &blocked, &waiting);
    sigdelset (&waiting, SIGINT);
    sigdelset (&waiting, SIGTERM);
    struct sigaction action = { .sa_handler = stop_probes };
    sigemptyset (&action.sa_mask);
    sigaction (SIGINT, &action, NULL);
    sigaction (SIGTERM, &action, NULL);
    /* A tick coincident with the deadline transmits before shutdown.
       An interval of zero arms only the initial transmission. */
    int64_t next = now_ns ();
    int64_t end = p->deadline ? next + p->deadline * 1000000000LL : INT64_MAX;
    struct pollfd pollfd = { .fd = fd, .events = POLLIN };
    while (!interrupted) {
        int64_t now = now_ns ();
        if (now >= next && next <= end) {
            if (p->count && p->sent >= p->count)
                break;
            send_probe (p, fd);
            if (p->unsolicited && p->count && p->sent >= p->count)
                break;
            next = p->interval ? next + p->interval : INT64_MAX;
        }
        if (now >= end)
            break;
        int64_t until = next < end ? next : end;
        int64_t wait = until - now_ns ();
        if (wait < 0)
            wait = 0;
        struct timespec timeout = { wait / 1000000000, wait % 1000000000 };
        int ready = ppoll (&pollfd, 1, until == INT64_MAX ? NULL : &timeout, &waiting);
        if (ready < 0 && errno != EINTR)
            failure ("poll");
        if (ready > 0) {
            if (pollfd.revents & (POLLHUP | POLLERR | POLLNVAL))
                break;
            receive_probe (p, fd);
            if ((p->first && p->received) || (p->deadline && p->count && p->received >= p->count))
                break;
        }
    }
    if (!p->quiet) {
        printf ("Sent %lu probes (%lu broadcast(s))\n", p->sent, p->broadcasts);
        printf ("Received %lu response(s)", p->received);
        if (p->group)
            printf (" (%lu broadcast(s))", p->group);
        if (p->requests)
            printf (" (%lu request(s))", p->requests);
        putchar ('\n');
    }
    if (p->dad)
        finish (p->received != 0);
    if (p->unsolicited)
        finish (0);
    finish (!p->received || (!p->first && p->deadline && p->count && p->received < p->count));
}

static void
usage (int status)
{
    fputs ("\nUsage:\n"
           "  arping [options] <destination>\n\n"
           "Options:\n"
           "  -A              announce with ARP replies\n"
           "  -b              keep broadcasting after a response\n"
           "  -c <count>      limit probes or, with -w, responses\n"
           "  -D              test whether the address is already in use\n"
           "  -f              stop at the first response\n"
           "  -h              display this summary\n"
           "  -i <interval>   seconds between probes\n"
           "  -I <interface>  select the outgoing interface\n"
           "  -q              suppress probe reports\n"
           "  -s <source>     use this IPv4 sender address\n"
           "  -U              announce with ARP requests\n"
           "  -V              display version information\n"
           "  -w <deadline>   stop after this many seconds\n\n",
           status ? stderr : stdout);
    finish (status);
}

static int
number (const char *s, int minimum)
{
    char *end;
    errno = 0;
    long value = strtol (s, &end, 10);
    if (errno || end == s || *end || value < minimum || value > INT_MAX) {
        int error = errno;
        fprintf (stderr, "arping: invalid argument: '%s'", s);
        if (error)
            fprintf (stderr, ": %s", strerror (error));
        else if (end != s && !*end)
            fprintf (stderr, ": out of range: %d <= value <= %d", minimum, INT_MAX);
        fputc ('\n', stderr);
        finish (1);
    }
    return value;
}

static void
arping_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; --i)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt g;
    bos_getopt_init (&g, "arping", "Abc:Dfhi:I:qs:UVw:?", NULL, words);
    g.no_hint = g.short_only = 1;
    struct probe p = { .interval = 1000000000 };
    int option;
    while ((option = bos_getopt_next (&g)) != -1) {
        switch (option) {
        case 'A': p.answer = p.unsolicited = 1; break;
        case 'U': p.unsolicited = 1; break;
        case 'b': p.broadcast = 1; break;
        case 'c': p.count = number (g.optarg, 1); break;
        case 'D': p.dad = p.first = 1; break;
        case 'f': p.first = 1; break;
        case 'h': case '?': usage (2); break;
        case 'i': p.interval = number (g.optarg, 0) * 1000000000LL; break;
        case 'I': p.device = g.optarg; break;
        case 'q': p.quiet = 1; break;
        case 's': p.source_text = g.optarg; break;
        case 'V':
            puts ("arping from iputils 20240905\n"
                  "libcap: yes, IDN: yes, NLS: no, error.h: yes, getrandom(): yes, __fpending(): yes");
            finish (0);
        case 'w': p.deadline = number (g.optarg, 0); break;
        default: usage (2);
        }
    }
    if (g.noperands != 1)
        usage (2);
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *info;
    int err = getaddrinfo (g.operands[0], NULL, &hints, &info);
    if (err) {
        fprintf (stderr, "arping: %s: %s\n", g.operands[0], gai_strerror (err));
        finish (2);
    }
    p.target = ((struct sockaddr_in *) info->ai_addr)->sin_addr;
    freeaddrinfo (info);
    run_probes (&p, open_link (&p));
}

int
arping_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, arping_main);
}

char *arping_doc[] = {
    "Probe an IPv4 neighbour with ARP or announce an address.",
    "Use -D to check for duplicate addresses and -h for all options.",
    NULL
};

struct builtin arping_struct = {
    "arping", arping_builtin, BUILTIN_ENABLED, arping_doc,
    "arping [-AbDfhqUV] [-c COUNT] [-w DEADLINE] [-i INTERVAL] [-s SOURCE] [-I INTERFACE] DESTINATION", 0
};
