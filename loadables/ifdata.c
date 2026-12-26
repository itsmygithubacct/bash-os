/* SPDX-License-Identifier: MIT */
/* ifdata: tell one thing of a network interface, for scripts. Written for
   bash-os from ifdata(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

static int id_socket;
static const char *id_name;

static int
id_ask (int request, struct ifreq *r)
{
    memset (r, 0, sizeof *r);
    if (strlen (id_name) >= sizeof r->ifr_name) return -1;
    strcpy (r->ifr_name, id_name);
    return ioctl (id_socket, request, r);
}

static struct ifreq
id_get (int request)
{
    struct ifreq r;
    if (id_ask (request, &r) < 0) mu_die (EXECUTION_FAILURE, "No such network interface: %s", id_name);
    return r;
}

/* The address of the kind REQUEST, or the network it is in when MASKED. */
static const char *
id_address (int request, int masked)
{
    struct ifreq r, mask;
    id_get (SIOCGIFFLAGS);
    if (id_ask (request, &r) < 0) return "NON-IP";
    struct in_addr a = ((struct sockaddr_in *) &r.ifr_addr)->sin_addr;
    if (masked && id_ask (SIOCGIFNETMASK, &mask) == 0) a.s_addr &= ((struct sockaddr_in *) &mask.ifr_addr)->sin_addr.s_addr;
    return savestring (inet_ntoa (a));
}

static void
id_flags (void)
{
    static const struct { const char *name; int flag; } flags[] = {
        { "Up", IFF_UP }, { "Broadcast", IFF_BROADCAST }, { "Debugging", IFF_DEBUG }, { "Loopback", IFF_LOOPBACK },
        { "Ppp", IFF_POINTOPOINT }, { "No-trailers", IFF_NOTRAILERS }, { "Running", IFF_RUNNING }, { "No-arp", IFF_NOARP },
        { "Promiscuous", IFF_PROMISC }, { "All-multicast", IFF_ALLMULTI }, { "Load-master", IFF_MASTER },
        { "Load-slave", IFF_SLAVE }, { "Multicast", IFF_MULTICAST }, { "Port-select", IFF_PORTSEL },
        { "Auto-detect", IFF_AUTOMEDIA }, { "Dynaddr", IFF_DYNAMIC }
    };
    int have = (unsigned short) id_get (SIOCGIFFLAGS).ifr_flags, known = 0;
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
        printf ("%-3s %s\n", have & flags[i].flag ? "On" : "Off", flags[i].name);
        known |= flags[i].flag;
    }
    printf ("%-3s %s\n", have & ~known ? "On" : "Off", "Unknown-flags");
}

/* The eight counters of what came in, then those of what went out. */
static void
id_counters (unsigned long long *n)
{
    FILE *table = fopen ("/proc/net/dev", "re");
    char *line = NULL, *colon;
    size_t room = 0;
    if (!table) mu_die (EXECUTION_FAILURE, "/proc/net/dev: %s", strerror (errno));
    while (getline (&line, &room, table) > 0) {
        if (!(colon = strchr (line, ':'))) continue;
        *colon = 0;
        if (strcmp (line + strspn (line, " "), id_name)) continue;
        char *at = colon + 1;
        for (int i = 0; i < 16; i++) n[i] = strtoull (at, &at, 10);
        free (line);
        fclose (table);
        return;
    }
    mu_die (EXECUTION_FAILURE, "No such network interface: %s", id_name);
}

/* The bytes of one second. */
static void
id_rate (int which)
{
    unsigned long long a[16], b[16];
    id_counters (a);
    fflush (stdout);
    sleep (1);
    id_counters (b);
    printf ("%llu\n", b[which] - a[which]);
}

static int
id_usage (void)
{
    fputs ("Usage: ifdata [options] iface\n"
           "   -e                 only the status tells whether there is an interface\n"
           "   -p                 address, netmask, broadcast address and MTU\n"
           "   -pe                yes or no: is there such an interface\n"
           "   -pa -pn -pN -pb    address, netmask, network address, broadcast address\n"
           "   -pm -ph -pf        MTU, hardware address, flags\n"
           "   -si                all counters of the input, or one of them:\n"
           "   -sip -sib          packets, bytes\n"
           "   -sie -sid -sif     errors, dropped, fifo overruns\n"
           "   -sic -sim          compressed packets, multicasts\n"
           "   -so                all counters of the output, or one of them:\n"
           "   -sop -sob          packets, bytes\n"
           "   -soe -sod -sof     errors, dropped, fifo overruns\n"
           "   -sox -soc -som     collisions, carrier losses, compressed packets\n"
           "   -bips -bops        bytes that come in and go out in one second\n", stderr);
    return EXECUTION_FAILURE;
}

static void
id_main (int argc, char **argv)
{
    static const struct { const char *name; int which; } counters[] = {
        { "-sib", 0 }, { "-sip", 1 }, { "-sie", 2 }, { "-sid", 3 }, { "-sif", 4 }, { "-sic", 6 }, { "-sim", 7 },
        { "-sob", 8 }, { "-sop", 9 }, { "-soe", 10 }, { "-sod", 11 }, { "-sof", 12 }, { "-sox", 13 }, { "-soc", 14 }, { "-som", 15 },
        { "-si", 100 }, { "-so", 108 }, { "-bips", 200 }, { "-bops", 208 },
        { "-e", 300 }, { "-p", 301 }, { "-pe", 302 }, { "-pa", 303 }, { "-pn", 304 }, { "-pN", 305 }, { "-pb", 306 },
        { "-pm", 307 }, { "-ph", 308 }, { "-pf", 309 }
    };
    enum { COUNT = sizeof counters / sizeof *counters };
    int *what = xmalloc (argc * sizeof *what);
    if (argc < 2 || argv[argc - 1][0] == '-') exit (id_usage ());
    for (int i = 1; i < argc - 1; i++) {
        int k = 0;
        while (k < COUNT && strcmp (counters[k].name, argv[i])) k++;
        if (k == COUNT) exit (id_usage ());
        what[i] = counters[k].which;
    }
    id_name = argv[argc - 1];
    if ((id_socket = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0) mu_die (EXECUTION_FAILURE, "ifdata: socket: %s", strerror (errno));
    for (int i = 1; i < argc - 1; i++) {
        unsigned long long n[16];
        struct ifreq r;
        int k = what[i];
        if (k < 200) {
            id_counters (n);
            if (k < 16) printf ("%llu\n", n[k]);
            else for (int j = k - 100; j < k - 92; j++) printf ("%llu%c", n[j], j == k - 93 ? '\n' : ' ');
            continue;
        }
        switch (k) {
        case 200: case 208: id_rate (k - 200); break;
        case 300: exit (id_ask (SIOCGIFFLAGS, &r) < 0);
        case 301:
            printf ("%s ", id_address (SIOCGIFADDR, 0));
            printf ("%s ", id_address (SIOCGIFNETMASK, 0));
            printf ("%s %d\n", id_address (SIOCGIFBRDADDR, 0), id_get (SIOCGIFMTU).ifr_mtu);
            break;
        case 302: puts (id_ask (SIOCGIFFLAGS, &r) < 0 ? "no" : "yes"); break;
        case 303: puts (id_address (SIOCGIFADDR, 0)); break;
        case 304: puts (id_address (SIOCGIFNETMASK, 0)); break;
        case 305: puts (id_address (SIOCGIFADDR, 1)); break;
        case 306: puts (id_address (SIOCGIFBRDADDR, 0)); break;
        case 307: printf ("%d\n", id_get (SIOCGIFMTU).ifr_mtu); break;
        case 308:
            r = id_get (SIOCGIFHWADDR);
            if (r.ifr_hwaddr.sa_family != ARPHRD_ETHER) mu_die (EXECUTION_FAILURE, "Error: %s: no hardware address", id_name);
            for (int j = 0; j < 6; j++) printf ("%02X%c", (unsigned char) r.ifr_hwaddr.sa_data[j], j == 5 ? '\n' : ':');
            break;
        case 309: id_flags (); break;
        }
    }
}

int
ifdata_builtin (WORD_LIST *list)
{
    return mu_start (list, id_main);
}

char *ifdata_doc[] = {
    "Tell one thing of a network interface, for scripts.",
    "",
    "  -e                 only the status tells whether there is an interface",
    "  -p                 address, netmask, broadcast address and MTU",
    "  -pe                yes or no: is there such an interface",
    "  -pa -pn -pN -pb    address, netmask, network address, broadcast address",
    "  -pm -ph -pf        MTU, hardware address, flags",
    "  -si -so            all counters of the input or the output",
    "  -sip -sib -sie -sid -sif -sic -sim",
    "                     input: packets, bytes, errors, dropped, fifo overruns,",
    "                     compressed packets, multicasts",
    "  -sop -sob -soe -sod -sof -sox -soc -som",
    "                     output: packets, bytes, errors, dropped, fifo overruns,",
    "                     collisions, carrier losses, compressed packets",
    "  -bips -bops        bytes that come in and go out in one second",
    "",
    "Exit status: 0, or 1 when there is no such interface.",
    (char *) NULL
};

struct builtin ifdata_struct = {
    "ifdata", ifdata_builtin, BUILTIN_ENABLED, ifdata_doc, "ifdata OPTION... INTERFACE", 0
};
