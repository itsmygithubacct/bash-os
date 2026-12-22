/* SPDX-License-Identifier: MIT */
/* route: show and change the kernel's routing tables, as net-tools 2.10 does.
   Written from the manual page, the kernel's interface (/proc/net, rtentry
   and in6_rtmsg) and observed behaviour. The families and the look-up of
   names are in common/net-tools.h.

   Not here: the routes of ax25, netrom, rose, ipx, ddp and x25, which
   today's kernels no longer have; route says that they are not configured.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <net/route.h>
#include <stdarg.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "net-tools.h"
#include "run-apart.h"

enum { RT_UNKNOWN_NAME = 6, RT_REFUSED = 7 };   /* statuses */

/* The flag in /proc/net/ipv6_route for a route of the cache. */
#define RT_IPV6_CACHE 0x01000000u

static int rt_numeric, rt_extended;

/* ---- usage ---- */

static void
rt_usage (void)
{
    fputs ("Usage: route [-nNvee] [-FC] [<AF>]           List kernel routing tables\n"
           "       route [-v] [-FC] {add|del|flush} ...  Modify routing table for AF.\n\n"
           "       route {-h|--help} [<AF>]              Detailed usage syntax for specified AF.\n"
           "       route {-V|--version}                  Display version/author and exit.\n\n"
           "  -v, --verbose  say more; -n, --numeric  no names; -e, --extend  more columns\n"
           "  -F, --fib  the routing table (the default); -C, --cache  the routing cache\n\n"
           "  <AF>: -4, -6, '-A <af>' or '--<af>', inet when not given; one of\n", stderr);
    nt_list_families (1);
}

static void rt_usage_of (int, int) __attribute__ ((noreturn));

/* How to change the routes of FAMILY. */
static void
rt_usage_of (int family, int status)
{
    fputs (family == AF_INET6 ?
           "Usage: inet6_route [-vF] del Target\n"
           "       inet6_route [-vF] add Target [gw Gw] [metric M] [[dev] If]\n"
           "       inet6_route [-FC] flush      NOT supported\n"
           : family == AF_X25 ?
           "Usage: x25_route [-v] del Target[/mask] [dev] If\n"
           "       x25_route [-v] add Target[/mask] [dev] If\n"
           :
           "Usage: inet_route [-vF] del {-host|-net} Target[/prefix] [gw Gw] [metric M] [[dev] If]\n"
           "       inet_route [-vF] add {-host|-net} Target[/prefix] [gw Gw] [metric M]\n"
           "                              [netmask N] [mss Mss] [window W] [irtt I]\n"
           "                              [mod] [dyn] [reinstate] [[dev] If]\n"
           "       inet_route [-vF] add {-host|-net} Target[/prefix] [metric M] reject\n"
           "       inet_route [-FC] flush      NOT supported\n",
           status ? stderr : stdout);
    nt_exit (status);
}

/* ---- showing ---- */

struct rt_letter { unsigned bit; char letter; };

static void
rt_letters (char *out, unsigned flags, const struct rt_letter *letters, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (flags & letters[i].bit)
            *out++ = letters[i].letter;
    *out = '\0';
}

/* The name of an address in the table, cut to its column. */
static const char *
rt_show_in (char out[16], uint32_t address, uint32_t mask, int gateway)
{
    struct in_addr a = { address };
    const char *name = NULL;
    uint32_t net = ntohl (address);
    if (!address)
        name = rt_numeric || gateway || mask ? "0.0.0.0" : "default";
    else if (!rt_numeric && !gateway && mask != UINT32_MAX && !(address & ~mask))
        name = nt_network (NULL, &net);
    else if (!rt_numeric)
        name = nt_name (AF_INET, &a, 0);
    snprintf (out, 16, "%s", name ? name : inet_ntoa (a));
    return out;
}

/* A table that the kernel does not have. */
static int
rt_missing (const char *what, const char *path)
{
    int e = errno;
    if (what)
        printf ("%s not configured in this system.\n", what);
    fflush (stdout);
    if (path)
        fprintf (stderr, "%s: %s\n", path, strerror (e));
    return 1;
}

static int
rt_show_inet (void)
{
    static const struct rt_letter letters[] = {
        { 0x4, 'H' }, { 0x8, 'R' }, { 0x10, 'D' }, { 0x20, 'M' }, { 0x40, 'u' }, { 0x80, 'w' },
        { 0x100, 'i' }, { 0x400, 'n' }, { 0x10000, 'd' }, { 0x20000, 'a' }, { 0x40000, 'c' },
        { 0x200000, 'o' }, { 0x400000, 'e' }, { 0x1000000, 'c' }, { 0x2000000, 'f' },
        { 0x4000000, 'p' }, { 0x80000000, 'l' },
    };
    FILE *f = fopen ("/proc/net/route", "re");
    if (!f)
        return rt_missing ("INET (IPv4)", "/proc/net/route");
    puts ("Kernel IP routing table");
    puts (rt_extended == 1 ?
          "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface"
          : rt_extended ?
          "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface    MSS   Window irtt"
          : "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface");
    char *line = NULL;
    size_t room = 0;
    int status = getline (&line, &room, f) < 0;         /* its heading */
    while (getline (&line, &room, f) > 0) {
        char device[17], to[16], through[16], mask[INET_ADDRSTRLEN], flag[24];
        unsigned address, gateway, flags, genmask;
        int references, use, metric, mtu, window, irtt;
        if (sscanf (line, "%16s %x %x %x %d %d %d %x %d %d %d", device, &address, &gateway, &flags,
                    &references, &use, &metric, &genmask, &mtu, &window, &irtt) != 11
            || strlen (device) >= IFNAMSIZ || !(flags & RTF_UP))
            continue;
        rt_show_in (to, address, genmask, 0);
        inet_ntop (AF_INET, &(struct in_addr) { genmask }, mask, sizeof mask);
        int reject = (flags & RTF_REJECT) != 0;
        flag[0] = reject ? '!' : 'U';
        flag[1] = 'G';
        rt_letters (flag + 1 + (!reject && (flags & RTF_GATEWAY)), flags, letters,
                    sizeof letters / sizeof *letters);
        if (!reject)
            rt_show_in (through, gateway, UINT32_MAX, 1);
        if (rt_extended == 1) {
            if (reject)
                printf ("%-15s -               %-15s %-5s     - -          - -\n", to, mask, flag);
            else
                printf ("%-15s %-15s %-15s %-5s %5d %-5d %6d %s\n", to, through, mask, flag,
                        mtu, window, irtt, device);
        } else if (reject)
            printf ("%-15s -               %-15s %-5s %-6d -  %7d -%s\n", to, mask, flag, metric, use,
                    rt_extended ? "        -     -      -" : "");
        else if (rt_extended)
            printf ("%-15s %-15s %-15s %-5s %-6d %-3d %6d %-6.6s   %-5d %-6d %d\n", to, through, mask,
                    flag, metric, references, use, device, mtu, window, irtt);
        else
            printf ("%-15s %-15s %-15s %-5s %-6d %-2d %7d %s\n", to, through, mask, flag, metric,
                    references, use, device);
    }
    free (line);
    fclose (f);
    return status;
}

/* The routing cache for IPv4 went away with Linux 3.6: only its heading. */
static int
rt_show_inet_cache (void)
{
    if (access ("/proc/net/rt_cache", R_OK) < 0)
        return rt_missing ("INET (IPv4)", "/proc/net/rt_cache");
    puts ("Kernel IP routing cache");
    puts (rt_extended == 1 ?
          "Source          Destination     Gateway         Flags   MSS Window  irtt Iface"
          : rt_extended ?
          "Source          Destination     Gateway         Flags Metric Ref    Use Iface    "
          "MSS   Window irtt  TOS HHRef HHUptod     SpecDst"
          : "Source          Destination     Gateway         Flags Metric Ref    Use Iface");
    return 0;
}

static const char *
rt_show_in6 (const char *hex, char *out, size_t size)
{
    struct in6_addr a;
    for (int i = 0; i < 16; i++)
        a.s6_addr[i] = (uint8_t) (nt_digit (hex[2 * i]) << 4 | nt_digit (hex[2 * i + 1]));
    snprintf (out, size, "%s", !rt_numeric && IN6_IS_ADDR_UNSPECIFIED (&a) ? "[::]"
              : nt_name (AF_INET6, &a, rt_numeric));
    return out;
}

static int
rt_show_inet6 (int cache)
{
    static const struct rt_letter letters[] = {
        { 0x1, 'U' }, { 0x200, '!' }, { 0x2, 'G' }, { 0x4, 'H' }, { 0x10000, 'D' }, { 0x40000, 'A' },
        { RT_IPV6_CACHE, 'C' }, { 0x20000, 'a' }, { 0x400000, 'e' }, { 0x20, 'm' }, { 0x200000, 'n' },
        { 0x2000000, 'f' },
    };
    FILE *f = fopen ("/proc/net/ipv6_route", "re");
    if (!f)
        return rt_missing ("INET6 (IPv6)", "/proc/net/ipv6_route");
    printf ("Kernel IPv6 routing %s\n"
            "Destination                    Next Hop                   Flag Met Ref  Use If\n",
            cache ? "cache" : "table");
    char *line = NULL;
    size_t room = 0;
    while (getline (&line, &room, f) > 0) {
        char to[33], through[33], device[17], name[NI_MAXHOST + 8], hop[NI_MAXHOST], flag[16];
        unsigned length, metric, references, use, flags;
        if (sscanf (line, "%32[0-9a-fA-F] %x %*x %*x %32[0-9a-fA-F] %x %x %x %x %16s", to, &length,
                    through, &metric, &references, &use, &flags, device) != 8
            || strlen (to) != 32 || strlen (through) != 32
            || !(flags & RT_IPV6_CACHE) != !cache)
            continue;
        rt_show_in6 (to, name, sizeof name - 8);
        sprintf (name + strlen (name), "/%d", (int) (length & 0xfff));
        rt_show_in6 (through, hop, sizeof hop);
        rt_letters (flag, flags, letters, sizeof letters / sizeof *letters);
        printf ("%-30s %-26s %-4s %-3d %-1d %6d %s\n", name, hop, flag, (int) metric, (int) references,
                (int) use, device);
    }
    free (line);
    fclose (f);
    return 0;
}

static int
rt_show (int family, int table, int cache)
{
    int status = 0;
    switch (family) {
    case AF_INET:
    case AF_INET6:
        if (table)
            status = family == AF_INET ? rt_show_inet () : rt_show_inet6 (0);
        if (!status && cache)
            status = family == AF_INET ? rt_show_inet_cache () : rt_show_inet6 (1);
        return status;
    case AF_IPX:
        puts ("IPX routing not in file /proc/net/ipx/route or /proc/net/ipx_route found.");
        fflush (stdout);
        fputs ("No such file or directory\n", stderr);
        return 1;
    case AF_X25:
        return rt_missing ("X.25", NULL);
    case AF_AX25:
        errno = ENOENT;
        return rt_missing ("AX.25", "/proc/net/ax25_route");
    case AF_NETROM:
        errno = ENOENT;
        return rt_missing ("NET/ROM", "/proc/net/nr_nodes");
    case AF_ROSE:
        fputs ("/proc/net/rose_nodes: No such file or directory\n"
               "ROSE not configured in this system.\n", stderr);
        return 1;
    default:
        fputs ("Error opening /proc/net/atalk_route: No such file or directory\n"
               "DDP (AppleTalk) not configured on this system.\n", stderr);
        return 1;
    }
}

/* ---- changing ---- */

static int
rt_do (int family, int adding, void *route)
{
    int s = socket (family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        fprintf (stderr, "socket: %s\n", strerror (errno));
        return RT_REFUSED;
    }
    if (ioctl (s, adding ? SIOCADDRT : SIOCDELRT, route) == 0) {
        close (s);
        return 0;
    }
    fprintf (stderr, "%s: %s\n", adding ? "SIOCADDRT" : "SIOCDELRT", strerror (errno));
    close (s);
    return RT_REFUSED;
}

/* The word after an option that needs one. */
static const char *
rt_word (char ***args, int family)
{
    if (!**args)
        rt_usage_of (family, NT_USAGE);
    return *(*args)++;
}

static void
rt_put_in (struct sockaddr *to, struct in_addr a)
{
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr = a };
    memcpy (to, &s, sizeof s);
}

static struct in_addr
rt_look_up (const char *name, int host_first, int *kind)
{
    struct in_addr a;
    *kind = nt_inet (name, &a, host_first);
    if (*kind < 0) {
        nt_not_found (name);
        nt_exit (RT_UNKNOWN_NAME);
    }
    return a;
}

static void rt_wrong (const char *, ...) __attribute__ ((noreturn, format (printf, 1, 2)));
static void
rt_wrong (const char *format, ...)
{
    va_list a;
    va_start (a, format);
    fputs ("route: ", stderr);
    vfprintf (stderr, format, a);
    va_end (a);
    fputc ('\n', stderr);
    rt_usage_of (AF_INET, NT_USAGE);
}

static int
rt_set_inet (int adding, char **args)
{
    struct rtentry r;
    char device[IFNAMSIZ];
    int as = -1, kind, masked = 0;
    struct in_addr mask = { 0 };
    memset (&r, 0, sizeof r);
    r.rt_flags = RTF_UP;

    const char *word = rt_word (&args, AF_INET);
    if (!strcmp (word, "#net") || !strcmp (word, "#host")) {
        as = word[1] == 'n' ? NT_IS_NET : NT_IS_HOST;
        word = rt_word (&args, AF_INET);
    }
    char *target = savestring (word), *slash = strchr (target, '/');
    if (slash) {
        char *end;
        *slash = '\0';
        long bits = strtol (slash + 1, &end, 10);
        if (*end || bits < 0)
            rt_usage_of (AF_INET, NT_USAGE);
        if (bits > 32)
            rt_wrong ("netmask doesn't match route address");
        mask.s_addr = bits ? htonl (UINT32_MAX << (32 - bits)) : 0;
        masked = bits != 0;
    }
    struct in_addr to = rt_look_up (target, as == NT_IS_HOST, &kind);
    if (as >= 0)
        kind = as;
    if (kind == NT_IS_HOST)
        r.rt_flags |= RTF_HOST;

    while (*args) {
        word = *args++;
        if (!strcmp (word, "metric")) {
            word = rt_word (&args, AF_INET);
            if (!isdigit ((unsigned char) *word))
                rt_usage_of (AF_INET, NT_USAGE);
            r.rt_metric = (short) (atoi (word) + 1);
        } else if (!strcmp (word, "netmask")) {
            word = rt_word (&args, AF_INET);
            if (masked)
                rt_usage_of (AF_INET, NT_USAGE);
            int ignored;
            mask = rt_look_up (word, 0, &ignored);
            masked = 1;
        } else if (!strcmp (word, "gw") || !strcmp (word, "gateway")) {
            word = rt_word (&args, AF_INET);
            if (r.rt_flags & RTF_GATEWAY)
                rt_usage_of (AF_INET, NT_USAGE);
            int is;
            struct in_addr through = rt_look_up (word, 1, &is);
            if (is == NT_IS_NET)
                rt_wrong ("%s: cannot use a NETWORK as gateway!", word);
            rt_put_in (&r.rt_gateway, through);
            r.rt_flags |= RTF_GATEWAY;
        } else if (!strcmp (word, "mss")) {
            r.rt_mss = (unsigned long) atoi (rt_word (&args, AF_INET));
            r.rt_flags |= RTF_MSS;
            if (r.rt_mss < 64 || r.rt_mss > 65536)
                rt_wrong ("Invalid MSS/MTU.");
        } else if (!strcmp (word, "window")) {
            r.rt_window = (unsigned long) atoi (rt_word (&args, AF_INET));
            r.rt_flags |= RTF_WINDOW;
            if (r.rt_window < 128)
                rt_wrong ("Invalid window.");
        } else if (!strcmp (word, "irtt")) {
            r.rt_irtt = (unsigned short) atoi (rt_word (&args, AF_INET));
            r.rt_flags |= RTF_IRTT;
        } else if (!strcmp (word, "reject"))
            r.rt_flags |= RTF_REJECT;
        else if (!strcmp (word, "mod"))
            r.rt_flags |= RTF_MODIFIED;
        else if (!strcmp (word, "dyn"))
            r.rt_flags |= RTF_DYNAMIC;
        else if (!strcmp (word, "reinstate"))
            r.rt_flags |= RTF_REINSTATE;
        else {
            int named = !strcmp (word, "dev") || !strcmp (word, "device");
            if (named)
                word = rt_word (&args, AF_INET);
            if (r.rt_dev || (!named && *args))
                rt_usage_of (AF_INET, NT_USAGE);
            nt_device (device, word);
            r.rt_dev = device;
        }
    }

    if (masked) {
        uint32_t m = ntohl (mask.s_addr);
        if (~m & (~m + 1)) {
            rt_wrong ("bogus netmask %s", inet_ntoa (mask));
        } else if (kind == NT_IS_HOST && m != UINT32_MAX)
            rt_wrong ("netmask %.8x doesn't make sense with host route", (unsigned) ~m);
        else if (ntohl (to.s_addr) & ~m)
            rt_wrong ("netmask doesn't match route address");
    }
    rt_put_in (&r.rt_dst, to);
    rt_put_in (&r.rt_genmask, mask);
    return rt_do (AF_INET, adding, &r);
}

static int
rt_set_inet6 (int adding, char **args)
{
    struct in6_rtmsg r;
    const char *device = NULL;
    memset (&r, 0, sizeof r);
    r.rtmsg_flags = RTF_UP;
    r.rtmsg_metric = 1;

    const char *first = rt_word (&args, AF_INET6);
    char *target = savestring (first);
    if (strcmp (target, "default")) {
        char *slash = strchr (target, '/');
        long bits = 128;
        if (slash) {
            *slash = '\0';
            bits = atol (slash + 1);
            if (bits < 0 || bits > 128)
                rt_usage_of (AF_INET6, NT_USAGE);
        }
        if (nt_inet6 (target, &r.rtmsg_dst) < 0) {
            nt_not_found (target);
            return 1;
        }
        r.rtmsg_dst_len = (uint16_t) bits;
        if (bits == 128)
            r.rtmsg_flags |= RTF_HOST;
    }
    while (*args) {
        const char *word = *args++;
        if (!strcmp (word, "metric")) {
            word = rt_word (&args, AF_INET6);
            if (!isdigit ((unsigned char) *word))
                rt_usage_of (AF_INET6, NT_USAGE);
            r.rtmsg_metric = (uint32_t) atoi (word);
        } else if (!strcmp (word, "gw") || !strcmp (word, "gateway")) {
            word = rt_word (&args, AF_INET6);
            if (r.rtmsg_flags & RTF_GATEWAY)
                rt_usage_of (AF_INET6, NT_USAGE);
            if (inet_pton (AF_INET6, word, &r.rtmsg_gateway) != 1) {
                nt_resolver = 0;
                nt_not_found (word);
                return RT_UNKNOWN_NAME;
            }
            r.rtmsg_flags |= RTF_GATEWAY;
        } else if (!strcmp (word, "mod"))
            r.rtmsg_flags |= RTF_MODIFIED;
        else if (!strcmp (word, "dyn"))
            r.rtmsg_flags |= RTF_DYNAMIC;
        else {
            int named = !strcmp (word, "dev") || !strcmp (word, "device");
            if (named)
                word = rt_word (&args, AF_INET6);
            if (device || (!named && *args))
                rt_usage_of (AF_INET6, NT_USAGE);
            device = word;
        }
    }
    if (device) {
        struct ifreq i;
        int s = socket (AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        memset (&i, 0, sizeof i);
        nt_device (i.ifr_name, device);
        int e = s < 0 ? -1 : ioctl (s, SIOCGIFINDEX, &i);
        if (e < 0) {
            fprintf (stderr, "SIOGIFINDEX: %s\n", strerror (errno));
            return RT_REFUSED;
        }
        close (s);
        r.rtmsg_ifindex = i.ifr_ifindex;
    }
    return rt_do (AF_INET6, adding, &r);
}

/* ---- the command ---- */

enum rt_action { RT_SHOW, RT_ADD, RT_DELETE, RT_FLUSH };

static int
rt_change (enum rt_action action, const char *names, int several, int cache, char **args)
{
    const struct nt_family *family = nt_family_named (names);
    if (several) {
        fprintf (stderr, "Please don't supply more than one address family.\n"
                 "Address family `%s' not supported.\n", names);
        return NT_USAGE;
    }
    int f = family->family;
    if (f == AF_IPX || f == AF_NETROM) {
        fprintf (stderr, "%s: this needs to be written\n", f == AF_IPX ? "IPX" : "NET/ROM");
        return 1;
    }
    if (f != AF_INET && f != AF_INET6 && f != AF_X25) {
        fprintf (stderr, "No routing for address family `%s'.\n", names);
        return NT_USAGE;
    }
    if (action == RT_SHOW)              /* route -h with a family */
        rt_usage_of (f, 0);
    if (action == RT_FLUSH) {
        fprintf (stderr, "Flushing `%s' routing table not supported\n", names);
        rt_usage_of (f, NT_USAGE);
    }
    if (f == AF_X25 || (!*args && f == AF_INET6))
        rt_usage_of (f, NT_USAGE);
    if (!*args)
        rt_usage_of (f, 0);
    if (f == AF_INET && cache) {
        fputs ("Modifying `inet' routing cache not supported\n", stderr);
        rt_usage_of (f, NT_USAGE);
    }
    return (f == AF_INET ? rt_set_inet : rt_set_inet6) (action == RT_ADD, args);
}

static void
rt_main (int argc, char **argv)
{
    enum { RT_FAMILY = 0x200 };
    static struct bos_longopt longs[NT_FAMILIES + 10] = {
        { "extend", BOS_NO_ARG, 'e' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "numeric", BOS_NO_ARG, 'n' },
        { "protocol", BOS_REQ_ARG, 'A' }, { "cache", BOS_NO_ARG, 'C' },
        { "fib", BOS_NO_ARG, 'F' }, { "help", BOS_NO_ARG, 'h' },
    };
    int n = 8;
    for (int i = 0; i < NT_FAMILIES; i++)
        if (nt_families[i].routes)
            longs[n++] = (struct bos_longopt) { nt_families[i].name, BOS_NO_ARG, RT_FAMILY + i };
    longs[n].name = NULL;
    signal (SIGPIPE, SIG_DFL);
    rt_numeric = rt_extended = 0;

    /* -net and -host are words, not options. */
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (!strcmp (argv[i], "-net") ? "#net"
                                           : !strcmp (argv[i], "-host") ? "#host" : argv[i]), words);

    char names[1024] = "";
    int several = 0, table = 0, cache = 0, help = 0, c;
    bos_getopt g;
    bos_getopt_init (&g, "route", "A:eCFhnN64Vv?", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *more = NULL;
        switch (c) {
        case 'e': rt_extended++; break;
        case 'n': case 'N': rt_numeric = 1; break;
        case 'v': break;
        case 'C': cache = 1; break;
        case 'F': table = 1; break;
        case '4': more = "inet"; break;
        case '6': more = "inet6"; break;
        case 'A': more = g.optarg; break;
        case 'V':
            nt_version ("+NEW_ADDRT +RTF_IRTT +RTF_REJECT +I18N +SELINUX", "");
            nt_exit (0);
        case 'h':
            help = 1;
            break;
        default:
            if (c >= RT_FAMILY)
                more = nt_families[c - RT_FAMILY].name;
            else
                help = 2;
        }
        if (more) {
            size_t used = strlen (names);
            char *list = savestring (more), *rest = list, *name;
            while ((name = strsep (&rest, ","))) {
                const struct nt_family *f = nt_family_named (name);
                if (!f || f->family == AF_ECONET) {
                    fprintf (stderr, "Unknown address family `%s'.\n", name);
                    nt_exit (1);
                }
            }
            if (used + strlen (more) + 2 > sizeof names) {
                fputs ("Too much address family arguments.\n", stderr);
                nt_exit (1);
            }
            sprintf (names + used, "%s%s", used ? "," : "", more);
            free (list);
        }
    }
    several = strchr (names, ',') != NULL;

    enum rt_action action = RT_SHOW;
    char **args = g.operands;
    int given = g.noperands;
    static char *nothing[] = { NULL };
    if (!given)
        args = nothing;
    if (given && !help) {
        if (!strcmp (*args, "add"))
            action = RT_ADD;
        else if (!strcmp (*args, "del") || !strcmp (*args, "delete"))
            action = RT_DELETE;
        else if (!strcmp (*args, "flush"))
            action = RT_FLUSH;
        else {
            rt_usage ();
            nt_exit (NT_USAGE);
        }
        args++;
    }
    if (help) {
        int change = given && (!strcmp (*args, "add") || !strcmp (*args, "del")
                               || !strcmp (*args, "delete") || !strcmp (*args, "flush"));
        if (*names || change)
            nt_exit (rt_change (RT_SHOW, *names ? names : "inet", several, 0, nothing));
        if (!bos_gnu_help ("route"))
            rt_usage ();
        nt_exit (0);
    }
    if (!*names)
        strcpy (names, "inet");
    if (action != RT_SHOW)
        nt_exit (rt_change (action, names, several, cache, args));

    char *rest = names, *name;
    while ((name = strsep (&rest, ","))) {
        const struct nt_family *f = nt_family_named (name);
        if (!f->routes) {
            fprintf (stderr, "No routing for address family `%s'.\n", name);
            nt_exit (NT_USAGE);
        }
        int status = rt_show (f->family, table || !cache, cache);
        if (status)
            nt_exit (status);
    }
    nt_exit (0);
}

int
route_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, rt_main);
}

char *route_doc[] = {
    "Show or change the kernel's routing table.",
    "",
    "Without words it shows the table. `add' makes a route to the network or the",
    "host TARGET, `del' removes one. TARGET is an address, a name or `default',",
    "with /N or `netmask' for a network.",
    "",
    "  -n, -N, --numeric  show numbers, do not look for names",
    "  -e, --extend       show other columns; -ee shows all of them",
    "  -F, --fib          show the routing table (as without options)",
    "  -C, --cache        show the routing cache",
    "  -4, --inet, -6, --inet6, -A, --protocol FAMILY",
    "                     the family of addresses, inet when not given",
    "  -v, --verbose      taken and ignored",
    "  -h, --help         show this help",
    "  -V, --version      show the version",
    "",
    "  -net, -host        TARGET is a network or a host",
    "  gw ADDRESS         send the packets to this gateway",
    "  [dev] INTERFACE    send them out there; without `dev' it is the last word",
    "  metric N           the distance: a route with a smaller one goes first",
    "  mss N, window N, irtt N",
    "                     settings of TCP: segment size, window, first round trip",
    "  reject             refuse packets to TARGET",
    "  mod, dyn, reinstate",
    "                     flags for routing daemons",
    "",
    "Exit Status:",
    "0 when all went well, 1 without such a table, 3 after a wrong use, 6 for an",
    "unknown name, 7 when the kernel refuses.",
    (char *) NULL
};

struct builtin route_struct = {
    "route", route_builtin, BUILTIN_ENABLED, route_doc,
    "route [-CFenv] [-A FAMILY] [{add|del} [-net|-host] TARGET [gw ADDRESS] [[dev] INTERFACE]]", 0
};
