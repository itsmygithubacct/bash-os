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
#include "net-routes.h"
#include "net-tools.h"
#include "run-apart.h"

enum { RT_UNKNOWN_NAME = 6, RT_REFUSED = 7 };   /* statuses */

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
    const char *mask_word = "";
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
            mask_word = word;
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
            rt_wrong ("bogus netmask %s", mask_word);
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
    static struct bos_longopt longs[NT_FAMILIES + 11] = {
        { "extend", BOS_NO_ARG, 'e' }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { "numeric", BOS_NO_ARG, 'n' },
        { "protocol", BOS_REQ_ARG, 'A' }, { "cache", BOS_NO_ARG, 'C' },
        { "fib", BOS_NO_ARG, 'F' }, { "help", BOS_NO_ARG, 'h' },
        { "symbolic", BOS_NO_ARG, 'N' },
    };
    int n = 9;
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
