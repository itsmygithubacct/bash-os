/* SPDX-License-Identifier: MIT */
/* ifconfig: show and set network interfaces, as net-tools 2.10 does. Written
   from the manual page, netdevice(7) and observed behaviour. The tables and
   the look-up of names are in common/net-tools.h.

   Not here: addresses of the families unix, ax25, netrom, rose, ipx, ddp,
   ec, ash and x25, which today's kernels no longer have.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "net-interfaces.h"
#include "net-tools.h"
#include "run-apart.h"

#ifndef SIOCSKEEPALIVE
#  define SIOCSKEEPALIVE (SIOCDEVPRIVATE + 0)
#  define SIOCSOUTFILL (SIOCDEVPRIVATE + 2)
#endif

static int ic_verbose, ic_status;

static void
ic_usage (void)
{
    fputs ("Usage:\n"
           "  ifconfig [-a] [-v] [-s] <interface> [[<AF>] <address>]\n"
           "  [add <address>[/<prefixlen>]]\n"
           "  [del <address>[/<prefixlen>]]\n"
           "  [[-]broadcast [<address>]]  [[-]pointopoint [<address>]]\n"
           "  [netmask <address>]  [dstaddr <address>]  [tunnel <address>]\n"
           "  [outfill <NN>] [keepalive <NN>]\n"
           "  [hw <HW> <address>]  [mtu <NN>]\n"
           "  [[-]trailers]  [[-]arp]  [[-]allmulti]\n"
           "  [multicast]  [[-]promisc]\n"
           "  [mem_start <NN>]  [io_addr <NN>]  [irq <NN>]  [media <type>]\n"
           "  [txqueuelen <NN>]\n"
           "  [name <newname>]\n"
           "  [[-]dynamic]\n"
           "  [up|down] ...\n\n"
           "  <HW>: the kind of hardware, one of\n", stderr);
    nt_list_hardware (0);
    fputs ("  <AF>: the family of the address, inet when not given, one of\n", stderr);
    nt_list_families (0);
    nt_exit (NT_USAGE);
}

/* ---- showing ---- */

static void
ic_show_what (const char *name)
{
    if (ic_short)
        puts ("Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg");
    if (name) {
        char cut[IFNAMSIZ];
        nt_device (cut, name);
        if (ic_read_counters () < 0)
            nt_exit (1);
        nt_exit (ic_show_named (cut));
    }
    ic_read_addresses ();
    int limited = ic_read_counters () < 0;
    qsort (ic_list, (size_t) ic_count, sizeof *ic_list, ic_order);
    for (int i = 0; i < ic_count; i++) {
        struct ifreq r;
        if (!ic_all && !limited && ic_ask (SIOCGIFFLAGS, &r, ic_list[i].name) == 0
            && !(r.ifr_flags & IFF_UP))
            continue;
        if (ic_show_named (ic_list[i].name))
            nt_exit (1);
    }
    nt_exit (0);
}

/* ---- setting ---- */

static void
ic_failed (const char *what)
{
    fprintf (stderr, "%s: %s\n", what, strerror (errno));
    ic_status = ic_status < 0 ? -1 : 1;
}

/* Switch the flags ON and OFF. */
static void
ic_flags (const char *name, int on, int off)
{
    struct ifreq r;
    if (ic_ask (SIOCGIFFLAGS, &r, name) < 0) {
        fprintf (stderr, "%s: ERROR while getting interface flags: %s\n", name, strerror (errno));
        ic_status = -1;
        return;
    }
    r.ifr_flags = (short) ((r.ifr_flags | on) & ~off);
    if (ioctl (ic_socket, SIOCSIFFLAGS, &r) < 0) {
        ic_failed ("SIOCSIFFLAGS");
        ic_status = -1;
    }
}

/* Say it when a flag that was switched off is still there. */
static void
ic_still (const char *name, int flag, const char *mode)
{
    struct ifreq r;
    if (ic_ask (SIOCGIFFLAGS, &r, name) < 0 || !(r.ifr_flags & flag))
        return;
    if (flag == IFF_PROMISC)
        fprintf (stderr, "Warning: Interface %s still in promisc mode... "
                 "maybe other application is running?\n", name);
    else
        fprintf (stderr, "Warning: Interface %s still in %s mode.\n", name, mode);
}

static int
ic_set_in (const char *name, int request, const char *what, struct in_addr a)
{
    struct ifreq r;
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr = a };
    memset (&r, 0, sizeof r);
    nt_device (r.ifr_name, name);
    memcpy (&r.ifr_addr, &s, sizeof s);
    if (ioctl (ic_socket, request, &r) == 0)
        return 0;
    ic_failed (what);
    return -1;
}

static int
ic_lookup (const char *name, struct in_addr *a)
{
    if (nt_inet (name, a, 0) >= 0)
        return 0;
    nt_not_found (name);
    ic_status = ic_status < 0 ? -1 : 1;
    return -1;
}

/* The word after an option that needs one. */
static const char *
ic_word (char ***args)
{
    if (!**args)
        ic_usage ();
    return *(*args)++;
}

static void
ic_set_hardware (const char *name, char ***args)
{
    const struct nt_hardware *hw = nt_hardware_named (ic_word (args));
    if (!hw)
        ic_usage ();
    const char *text = ic_word (args);
    struct ifreq r;
    memset (&r, 0, sizeof r);
    nt_device (r.ifr_name, name);
    if (hw->reads == NT_NO_ADDRESS)
        fprintf (stderr, "hw address type `%s' has no handler to set address. failed.\n", hw->name);
    else if (nt_read_hardware (hw, text, &r.ifr_hwaddr) < 0)
        fprintf (stderr, "%s: invalid %s address.\n", text, hw->name);
    else if (ioctl (ic_socket, SIOCSIFHWADDR, &r) == 0)
        return;
    else
        fprintf (stderr, errno == EBUSY ? "SIOCSIFHWADDR: %s - you may need to down the interface\n"
                 : "SIOCSIFHWADDR: %s\n", strerror (errno));
    ic_status = ic_status < 0 ? -1 : 1;
}

/* irq, io_addr, mem_start and media. */
static void
ic_set_map (const char *name, const char *what, unsigned long value)
{
    struct ifreq r;
    if (ic_ask (SIOCGIFMAP, &r, name) < 0) {
        fprintf (stderr, "%s: SIOCGIFMAP: %s\n", what, strerror (errno));
        ic_status = ic_status < 0 ? -1 : 1;
        return;
    }
    if (*what == 'i' && what[1] == 'r')
        r.ifr_map.irq = (unsigned char) value;
    else if (*what == 'i')
        r.ifr_map.base_addr = (unsigned short) value;
    else if (*what == 'm')
        r.ifr_map.mem_start = value;
    else
        r.ifr_map.port = (unsigned char) value;
    if (ioctl (ic_socket, SIOCSIFMAP, &r) < 0) {
        fprintf (stderr, "%s: SIOCSIFMAP: %s\n", what, strerror (errno));
        ic_status = ic_status < 0 ? -1 : 1;
    }
}

static void
ic_set_media (const char *name, const char *media)
{
    static const struct { const char *name; int port; } ports[] = {
        { "unknown", 0 }, { "10base2", 1 }, { "bnc", 1 }, { "10baseT", 2 }, { "AUI", 3 },
        { "100baseT", 4 }, { "100baseTX", 5 }, { "100baseFX", 6 },
    };
    if (!strcasecmp (media, "auto")) {
        ic_flags (name, IC_AUTOMEDIA, 0);
        return;
    }
    for (size_t i = 0; i < sizeof ports / sizeof *ports; i++)
        if (!strcasecmp (ports[i].name, media)) {
            ic_set_map (name, "port", (unsigned long) ports[i].port);
            return;
        }
    fputs ("Unknown media type.\n", stderr);
    ic_status = ic_status < 0 ? -1 : 1;
}

/* The device and a socket for IPv6; -1 after a message. */
static int
ic_open6 (const char *name, int *index)
{
    int s = socket (AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        fputs ("No support for INET6 on this system.\n", stderr);
        ic_status = ic_status < 0 ? -1 : 1;
        return -1;
    }
    struct ifreq r;
    memset (&r, 0, sizeof r);
    nt_device (r.ifr_name, name);
    if (ioctl (s, SIOCGIFINDEX, &r) < 0) {
        ic_failed ("SIOGIFINDEX");
        close (s);
        return -1;
    }
    *index = r.ifr_ifindex;
    return s;
}

static void
ic_change6 (const char *name, const char *word, int adding)
{
    struct ic_in6 r = { .prefix = 128 };
    char *text = savestring (word), *slash = strchr (text, '/');
    if (slash) {
        *slash = '\0';
        long n = atol (slash + 1);
        if (n < 0 || n > 128)
            ic_usage ();
        r.prefix = (uint32_t) n;
    }
    if (inet_pton (AF_INET6, text, &r.address) != 1) {
        nt_resolver = 0;
        nt_not_found (text);
        ic_status = ic_status < 0 ? -1 : 1;
        return;
    }
    int s = ic_open6 (name, &r.index);
    if (s < 0)
        return;
    if (ioctl (s, adding ? SIOCSIFADDR : SIOCDIFADDR, &r) < 0)
        ic_failed (adding ? "SIOCSIFADDR" : "SIOCDIFADDR");
    close (s);
}

/* Give NAME one more IPv4 address, or take one away: each has an alias of
   its own, NAME:0, NAME:1 ..., with the netmask of the interface. */
static void
ic_change4 (const char *name, const char *word, int adding)
{
    struct in_addr a, mask = { 0 }, all = { 0 };
    struct ifreq r;
    char alias[IFNAMSIZ];
    int with_mask, with_all, number = -1;
    if (ic_lookup (word, &a) < 0)
        return;
    if (ic_ask (SIOCGIFFLAGS, &r, name) < 0) {
        fprintf (stderr, "%s: error fetching interface information: %s\n", name,
                 errno == ENODEV ? "Device not found" : strerror (errno));
        ic_status = ic_status < 0 ? -1 : 1;
        return;
    }
    if ((with_mask = ic_ask (SIOCGIFADDR, &r, name) == 0)) {
        if (ic_in (&r.ifr_addr).s_addr == a.s_addr) {
            if (adding)
                return;
            ic_set_in (name, SIOCSIFADDR, "SIOCSIFADDR", (struct in_addr) { 0 });
            return;
        }
        if ((with_mask = ic_ask (SIOCGIFNETMASK, &r, name) == 0))
            mask = ic_in (&r.ifr_netmask);
    }
    with_all = ic_ask (SIOCGIFBRDADDR, &r, name) == 0;
    all = ic_in (&r.ifr_broadaddr);

    ic_read_addresses ();
    int length = (int) strcspn (name, ":");
    for (int i = 0; i < ic_count; i++)
        if (!strncmp (ic_list[i].name, name, (size_t) length) && ic_list[i].name[length] == ':'
            && ic_ask (SIOCGIFADDR, &r, ic_list[i].name) == 0
            && ic_in (&r.ifr_addr).s_addr == a.s_addr) {
            if (!adding)
                ic_flags (ic_list[i].name, 0, IFF_UP);
            return;
        }
    if (!adding) {
        errno = EADDRNOTAVAIL;
        ic_failed ("SIOCDIFADDR");
        return;
    }
    do {
        number++;
        if (snprintf (alias, sizeof alias, "%.*s:%d", length, name, number) >= (int) sizeof alias) {
            errno = ENAMETOOLONG;
            ic_failed ("SIOCSIFADDR");
            return;
        }
    } while (ic_find (alias));
    if (ic_set_in (alias, SIOCSIFADDR, "SIOCSIFADDR", a) < 0)
        return;
    if (with_mask)
        ic_set_in (alias, SIOCSIFNETMASK, "SIOCSIFNETMASK", mask);
    if (with_mask && with_all)
        ic_set_in (alias, SIOCSIFBRDADDR, "SIOCSIFBRDADDR", all);
}

static void
ic_set_tunnel (const char *name, const char *word)
{
    struct ic_in6 r = { .prefix = 0 };
    if (inet_pton (AF_INET6, word, &r.address) != 1) {
        nt_resolver = 0;
        nt_not_found (word);
        ic_status = ic_status < 0 ? -1 : 1;
        return;
    }
    int s = ic_open6 (name, &r.index);
    if (s < 0)
        return;
    if (ioctl (s, SIOCSIFDSTADDR, &r) < 0)
        ic_failed ("SIOCSIFDSTADDR");
    close (s);
}

/* A number for the ioctl REQUEST, called WHAT. */
static void
ic_set_number (const char *name, int request, const char *what, unsigned long value)
{
    struct ifreq r;
    memset (&r, 0, sizeof r);
    nt_device (r.ifr_name, name);
    if (request == SIOCSIFMTU)
        r.ifr_mtu = (int) value;
    else if (request == SIOCSIFTXQLEN)
        r.ifr_qlen = (int) value;
    else
        r.ifr_data = (void *) value;
    if (ioctl (ic_socket, request, &r) < 0)
        ic_failed (what);
}

/* The words that switch a flag. */
static int
ic_switch (const char *name, const char *word)
{
    static const struct { const char *word; int on, off; int still; const char *mode; } flags[] = {
        { "arp", 0, IFF_NOARP, 0, NULL }, { "-arp", IFF_NOARP, 0, 0, NULL },
        { "trailers", 0, IFF_NOTRAILERS, 0, NULL }, { "-trailers", IFF_NOTRAILERS, 0, 0, NULL },
        { "promisc", IFF_PROMISC, 0, 0, NULL }, { "-promisc", 0, IFF_PROMISC, IFF_PROMISC, "" },
        { "multicast", IFF_MULTICAST, 0, 0, NULL },
        { "-multicast", 0, IFF_MULTICAST, IFF_MULTICAST, "MULTICAST" },
        { "allmulti", IFF_ALLMULTI, 0, 0, NULL },
        { "-allmulti", 0, IFF_ALLMULTI, IFF_ALLMULTI, "ALLMULTI" },
        { "dynamic", IC_DYNAMIC, 0, 0, NULL }, { "-dynamic", 0, IC_DYNAMIC, IC_DYNAMIC, "DYNAMIC" },
        { "up", IFF_UP | IFF_RUNNING, 0, 0, NULL }, { "down", 0, IFF_UP, 0, NULL },
        { "-broadcast", 0, IFF_BROADCAST, IFF_BROADCAST, "BROADCAST" },
        { "-pointopoint", 0, IFF_POINTOPOINT, IFF_POINTOPOINT, "POINTOPOINT" },
    };
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++)
        if (!strcmp (flags[i].word, word)) {
            ic_flags (name, flags[i].on, flags[i].off);
            if (flags[i].still)
                ic_still (name, flags[i].still, flags[i].mode);
            return 1;
        }
    return 0;
}

/* The address WORD for the interface; ends the command when it is none. */
static void
ic_set_address (const char *name, const char *word, int family, struct in_addr *mask, int *masked)
{
    struct in_addr a;
    long bits = -1;
    int sets = family == AF_INET || family == AF_AX25 || family == AF_NETROM || family == AF_X25
        || family == AF_INET6;
    if (family == AF_INET) {
        char *text = savestring (word), *slash = strchr (text, '/');
        if (slash) {
            char *end;
            *slash = '\0';
            bits = strtol (slash + 1, &end, 10);
            if (*end || bits < 0 || *masked)
                ic_usage ();
        }
        if (nt_inet (text, &a, 0) >= 0) {
            if (bits > 32)
                ic_usage ();
            if (slash) {
                mask->s_addr = bits ? htonl (UINT32_MAX << (32 - bits)) : 0;
                *masked = 2;
            }
            ic_set_in (name, SIOCSIFADDR, "SIOCSIFADDR", a);
            if (a.s_addr || !strchr (name, ':'))
                ic_flags (name, IFF_UP | IFF_RUNNING, 0);
            return;
        }
        nt_not_found (text);
    } else if (family == AF_INET6) {
        struct in6_addr six;
        if (nt_inet6 (word, &six) < 0) {
            nt_not_found (word);
            sets = 0;
        }
    }
    if (family == AF_INET || (family == AF_INET6 && !sets))
        fputs ("ifconfig: `--help' gives usage information.\n", stderr);
    else if (sets)
        fprintf (stderr, "Don't know how to set addresses for family %d.\n", family);
    else
        fputs ("ifconfig: Cannot set address for this protocol family.\n", stderr);
    nt_exit (1);
}

static void
ic_set (const char *name, char **args)
{
    const struct nt_family *family = nt_family_named (*args);
    struct in_addr mask = { 0 };
    int masked = 0, af = AF_INET;       /* masked: 1 set already, 2 at the end */
    if (family) {
        af = family->family;
        args++;
    }
    while (*args) {
        const char *word = *args++;
        struct in_addr a;
        if (ic_switch (name, word))
            continue;
        if (!strcmp (word, "broadcast")) {
            if (*args && ic_lookup (*args++, &a) < 0)
                continue;
            if (args[-1] != word)
                ic_set_in (name, SIOCSIFBRDADDR, "SIOCSIFBRDADDR", a);
            ic_flags (name, IFF_BROADCAST, 0);
        } else if (!strcmp (word, "pointopoint")) {
            if (*args && !strcmp (*args, "default")) {
                nt_resolver = 0;
                nt_not_found (*args++);
                ic_status = ic_status < 0 ? -1 : 1;
                continue;
            }
            if (*args && ic_lookup (*args++, &a) < 0)
                continue;
            if (args[-1] != word)
                ic_set_in (name, SIOCSIFDSTADDR, "SIOCSIFDSTADDR", a);
            ic_flags (name, IFF_POINTOPOINT, 0);
        } else if (!strcmp (word, "dstaddr")) {
            if (ic_lookup (ic_word (&args), &a) == 0)
                ic_set_in (name, SIOCSIFDSTADDR, "SIOCSIFDSTADDR", a);
        } else if (!strcmp (word, "netmask")) {
            if (ic_lookup (ic_word (&args), &a) == 0) {
                masked = masked ? masked : 1;
                ic_set_in (name, SIOCSIFNETMASK, "SIOCSIFNETMASK", a);
            }
        } else if (!strcmp (word, "mtu"))
            ic_set_number (name, SIOCSIFMTU, "SIOCSIFMTU", (unsigned long) atoi (ic_word (&args)));
        else if (!strcmp (word, "txqueuelen"))
            ic_set_number (name, SIOCSIFTXQLEN, "SIOCSIFTXQLEN", strtoul (ic_word (&args), NULL, 0));
        else if (!strcmp (word, "keepalive"))
            ic_set_number (name, SIOCSKEEPALIVE, "SIOCSKEEPALIVE", (unsigned long) atoi (ic_word (&args)));
        else if (!strcmp (word, "outfill"))
            ic_set_number (name, SIOCSOUTFILL, "SIOCSOUTFILL", (unsigned long) atoi (ic_word (&args)));
        else if (!strcmp (word, "irq") || !strcmp (word, "io_addr") || !strcmp (word, "mem_start"))
            ic_set_map (name, word, strtoul (ic_word (&args), NULL, 0));
        else if (!strcmp (word, "media"))
            ic_set_media (name, ic_word (&args));
        else if (!strcmp (word, "hw"))
            ic_set_hardware (name, &args);
        else if (!strcmp (word, "name")) {
            struct ifreq r;
            memset (&r, 0, sizeof r);
            nt_device (r.ifr_name, name);
            nt_device (r.ifr_newname, ic_word (&args));
            if (ioctl (ic_socket, SIOCSIFNAME, &r) < 0)
                ic_failed ("SIOCSIFNAME");
        } else if (!strcmp (word, "add") || !strcmp (word, "del")) {
            const char *address = ic_word (&args);
            (strchr (address, ':') ? ic_change6 : ic_change4) (name, address, *word == 'a');
        } else if (!strcmp (word, "tunnel"))
            ic_set_tunnel (name, ic_word (&args));
        else
            ic_set_address (name, word, af, &mask, &masked);
    }
    if (masked == 2)
        ic_set_in (name, SIOCSIFNETMASK, "SIOCSIFNETMASK", mask);
}

/* ---- the command ---- */

static void
ic_main (int argc, char **argv)
{
    (void) argc;
    signal (SIGPIPE, SIG_DFL);
    ic_list = NULL;
    ic_count = ic_all = ic_short = ic_verbose = ic_status = 0;
    for (argv++; *argv && **argv == '-'; argv++) {
        if (!strcmp (*argv, "-a"))
            ic_all = 1;
        else if (!strcmp (*argv, "-s"))
            ic_short = 1;
        else if (!strcmp (*argv, "-v"))
            ic_verbose = 1;
        else if (!strcmp (*argv, "-V") || !strcmp (*argv, "--version")) {
            nt_version (NULL, NULL);
            nt_exit (0);
        } else if (!strcmp (*argv, "-h") || !strcmp (*argv, "-?") || !strcmp (*argv, "--help")) {
            if (bos_gnu_help ("ifconfig"))
                nt_exit (0);
            ic_usage ();
        } else {
            fprintf (stderr, "ifconfig: option `%s' not recognised.\n"
                     "ifconfig: `--help' gives usage information.\n", *argv);
            nt_exit (1);
        }
    }
    static const int families[] = { AF_INET, AF_INET6, AF_UNIX };
    for (size_t i = 0; i < 3 && ic_socket < 0; i++)
        ic_socket = socket (families[i], SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ic_socket < 0) {
        fputs ("No usable address families found.\n", stderr);
        nt_exit (1);
    }
    if (!*argv || !argv[1])
        ic_show_what (*argv);
    char name[IFNAMSIZ];
    nt_device (name, *argv);
    ic_set (name, argv + 1);
    if (ic_status && ic_verbose)
        fprintf (stderr, "WARNING: at least one error occured. (%d)\n", ic_status);
    nt_exit (ic_status & 255);
}

int
ifconfig_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ic_main);
}

char *ifconfig_doc[] = {
    "Show or set network interfaces.",
    "",
    "Without INTERFACE it shows the interfaces that are up, with INTERFACE alone",
    "that one. The words after INTERFACE change it, from left to right.",
    "",
    "  -a             show the interfaces that are down too",
    "  -s             one line for each interface",
    "  -v             say it at the end when something failed",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "  ADDRESS[/N]            the IPv4 address, with a netmask of N bits; switches",
    "                         the interface on. INTERFACE:NUMBER is a further one",
    "  up, down               switch the interface on or off",
    "  netmask ADDRESS        the netmask",
    "  [-]broadcast [ADDRESS] the address for all",
    "  [-]pointopoint [ADDRESS], dstaddr ADDRESS",
    "                         the other end of the line",
    "  add, del ADDRESS[/N]   add or remove an IPv6 or a further IPv4 address",
    "  tunnel ADDRESS         a new tunnel from IPv6 to ADDRESS",
    "  hw HARDWARE ADDRESS    the hardware address, as in `hw ether 02:00:00:00:00:01'",
    "  mtu N, txqueuelen N    the largest packet, the length of the send queue",
    "  name NAME              rename the interface",
    "  [-]arp, [-]promisc, [-]multicast, [-]allmulti, [-]dynamic, [-]trailers",
    "                         switch the use of ARP, the receipt of every packet,",
    "                         multicast, every multicast packet and so on",
    "  irq N, io_addr N, mem_start N, media TYPE, keepalive N, outfill N",
    "                         settings of old hardware",
    "",
    "Exit Status:",
    "0 when all went well, 1 or 255 after an error, 3 after a wrong use.",
    (char *) NULL
};

struct builtin ifconfig_struct = {
    "ifconfig", ifconfig_builtin, BUILTIN_ENABLED, ifconfig_doc,
    "ifconfig [-asv] [INTERFACE [[FAMILY] ADDRESS] [SETTING]...]", 0
};
