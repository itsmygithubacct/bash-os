/* SPDX-License-Identifier: MIT */
/* arp: show and change the kernel's table of neighbours in IPv4, as net-tools
   2.10 does. Written from the manual page, arp(7) and observed behaviour.
   The kinds of hardware and the look-up of names are in common/net-tools.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <net/if_arp.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "net-tools.h"
#include "run-apart.h"

/* What <net/if_arp.h> may not have. */
#ifndef ATF_NETMASK
#  define ATF_NETMASK 0x20
#endif
#ifndef ATF_DONTPUB
#  define ATF_DONTPUB 0x40
#endif
#ifndef ATF_MAGIC
#  define ATF_MAGIC 0x80
#endif

static const struct nt_hardware *ap_hardware;
static int ap_hardware_set;     /* with -H */
static int ap_numeric, ap_verbose, ap_from_device;
static char ap_device[IFNAMSIZ];
static int ap_socket;

static void ap_usage (void) __attribute__ ((noreturn));
static void
ap_usage (void)
{
    fputs ("Usage:\n"
           "  arp [-vn]  [<HW>] [-i <if>] [-a] [<hostname>]\n"
           "  arp [-v]          [-i <if>] -d  <host> [pub]\n"
           "  arp [-vnD] [<HW>] [-i <if>] -f  [<filename>]\n"
           "  arp [-v]   [<HW>] [-i <if>] -s  <host> <hwaddr> [temp]\n"
           "  arp [-v]   [<HW>] [-i <if>] -Ds <host> <if> [netmask <nm>] pub\n\n"
           "  <HW>: '-H <hw>', ether when not given; one of\n", stderr);
    nt_list_hardware (1);
    nt_exit (NT_USAGE);
}

/* ---- showing ---- */

static void
ap_show_line (const char *ip, unsigned type, unsigned flags, const char *address, const char *mask,
              const char *device)
{
    static const struct { unsigned bit; char letter; } letters[] = {
        { ATF_COM, 'C' }, { ATF_PERM, 'M' }, { ATF_PUBL, 'P' }, { ATF_MAGIC, 'A' },
        { ATF_DONTPUB, '!' }, { ATF_USETRAILERS, 'T' },
    };
    const struct nt_hardware *hw = nt_hardware_of ((int) type);
    char flag[16], *p = flag;
    struct in_addr a;
    const char *name = ip;
    if (!ap_numeric && inet_aton (ip, &a))
        name = nt_name (AF_INET, &a, 0);
    for (size_t i = 0; i < sizeof letters / sizeof *letters; i++)
        if (flags & letters[i].bit)
            *p++ = letters[i].letter;
    *p = '\0';
    printf ("%-23.23s  ", name);
    if (!(flags & ATF_COM))
        printf ("%-8.8s%-20.20s", flags & ATF_PUBL ? "*" : "",
                flags & ATF_PUBL ? "<from_interface>" : "(incomplete)");
    else
        printf ("%-8.8s%-20.20s", hw ? hw->name : "ether", address);
    printf ("%-6.6s%-15.15s %s\n", flag, flags & ATF_NETMASK ? mask : "", device);
}

static void
ap_show_bsd (const char *ip, unsigned type, unsigned flags, const char *address, const char *mask,
             const char *device)
{
    const struct nt_hardware *hw = nt_hardware_of ((int) type);
    struct in_addr a;
    const char *name = "?";
    if (!ap_numeric && inet_aton (ip, &a) && !strcmp (name = nt_name (AF_INET, &a, 0), ip))
        name = "?";
    printf ("%s (%s) at ", name, ip);
    if (!(flags & ATF_COM))
        fputs (flags & ATF_PUBL ? "<from_interface> " : "<incomplete> ", stdout);
    else
        printf ("%s [%s] ", address, hw ? hw->name : "ether");
    if (flags & ATF_NETMASK)
        printf ("netmask %s ", mask);
    if (flags & ATF_PERM)
        fputs ("PERM ", stdout);
    if (flags & ATF_PUBL)
        fputs ("PUB ", stdout);
    if (flags & ATF_MAGIC)
        fputs ("AUTO ", stdout);
    if (flags & ATF_DONTPUB)
        fputs ("DONTPUB ", stdout);
    if (flags & ATF_USETRAILERS)
        fputs ("TRAIL ", stdout);
    printf ("on %s\n", device);
}

static struct in_addr
ap_look_up (const char *name)
{
    struct in_addr a;
    if (nt_inet (name, &a, 0) < 0) {
        nt_not_found (name);
        nt_exit (255);
    }
    return a;
}

static int
ap_show (const char *host, int bsd)
{
    char wanted[INET_ADDRSTRLEN] = "";
    if (host)
        inet_ntop (AF_INET, &(struct in_addr) { ap_look_up (host).s_addr }, wanted, sizeof wanted);
    FILE *f = fopen ("/proc/net/arp", "re");
    if (!f) {
        fprintf (stderr, "/proc/net/arp: %s\n", strerror (errno));
        return 255;
    }
    char *line = NULL;
    size_t room = 0;
    int entries = 0, shown = 0;
    if (getline (&line, &room, f) > 0)  /* the heading */
        while (getline (&line, &room, f) > 0) {
            char ip[101], address[101], mask[101], device[101];
            unsigned type, flags;
            if (sscanf (line, "%100s 0x%x 0x%x %100s %100s %100s", ip, &type, &flags, address, mask,
                        device) != 6)
                continue;
            entries++;
            if ((ap_hardware_set && (int) type != ap_hardware->type)
                || (host && strcmp (ip, wanted)) || (*ap_device && strcmp (ap_device, device)))
                continue;
            if (!shown++ && !bsd)
                puts ("Address                  HWtype  HWaddress           Flags Mask            Iface");
            (bsd ? ap_show_bsd : ap_show_line) (ip, type, flags, address, mask, device);
        }
    free (line);
    fclose (f);
    if (ap_verbose)
        printf ("Entries: %d\tSkipped: %d\tFound: %d\n", entries, entries - shown, shown);
    if (!shown) {
        if (host && !bsd)
            printf ("%s (%s) -- no entry\n", host, wanted);
        else if (host || *ap_device || ap_hardware_set)
            printf ("arp: in %d entries no match found.\n", entries);
    }
    return 0;
}

/* ---- changing ---- */

static void
ap_put (struct sockaddr *to, struct in_addr a)
{
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr = a };
    memcpy (to, &s, sizeof s);
}

/* The words after the addresses of -s and -d; 0 when all of them are known.
   PUBLIC: 1 with `pub', 0 with `priv', -1 without both. */
static int
ap_words (char **args, struct arpreq *r, int *public, int deleting)
{
    *public = -1;
    while (*args) {
        const char *word = *args++;
        if (deleting && ap_verbose)
            fprintf (stderr, "args=%s\n", word);
        if (!strcmp (word, "pub")) {
            r->arp_flags |= ATF_PUBL;
            *public = 1;
        } else if (!strcmp (word, "priv")) {
            r->arp_flags &= ~ATF_PUBL;
            *public = 0;
        } else if (!strcmp (word, "temp"))
            r->arp_flags &= ~ATF_PERM;
        else if (!strcmp (word, "trail"))
            r->arp_flags |= ATF_USETRAILERS;
        else if (!strcmp (word, "dontpub"))
            r->arp_flags |= ATF_DONTPUB;
        else if (!strcmp (word, "auto"))
            r->arp_flags |= ATF_MAGIC;
        else if (!strcmp (word, "dev")) {
            if (!*args)
                return -1;
            nt_device (r->arp_dev, *args++);
        } else if (!strcmp (word, "netmask")) {
            if (!*args)
                return -1;
            struct in_addr mask;
            const char *text = *args++;
            if (!strcmp (text, "255.255.255.255")) {
                r->arp_flags &= ~ATF_NETMASK;
                continue;
            }
            if (nt_inet (text, &mask, 0) < 0) {
                nt_not_found (text);
                return 255;
            }
            ap_put (&r->arp_netmask, mask);
            r->arp_flags |= ATF_NETMASK;
        } else
            return -1;
    }
    return 0;
}

static int
ap_delete (char **args)
{
    struct arpreq r;
    int public;
    memset (&r, 0, sizeof r);
    if (!*args) {
        fputs ("arp: need host name\n", stderr);
        return 255;
    }
    const char *host = *args++;
    ap_put (&r.arp_pa, ap_look_up (host));
    r.arp_ha.sa_family = (sa_family_t) ap_hardware->type;
    r.arp_flags = ATF_PERM;
    nt_device (r.arp_dev, ap_device);
    int bad = ap_words (args, &r, &public, 1);
    if (bad < 0)
        ap_usage ();
    if (bad)
        return bad;
    /* Without `pub' or `priv' it is the entry of the host, and when there is
       none the one that is given out for others. */
    for (int pub = public == 1; pub <= (public != 0); pub++) {
        r.arp_flags = pub ? r.arp_flags | ATF_PUBL : r.arp_flags & ~ATF_PUBL;
        const char *kind = pub ? "pub" : "dontpub";
        if (ap_verbose)
            fprintf (stderr, "arp: SIOCDARP(%s)\n", kind);
        if (ioctl (ap_socket, SIOCDARP, &r) == 0)
            return 0;
        if (errno != ENXIO && errno != ENOENT) {
            fprintf (stderr, "SIOCDARP(%s): %s\n", kind, strerror (errno));
            return 255;
        }
    }
    printf ("No ARP entry for %s\n", host);
    return 255;
}

/* Take the hardware address of the interface NAME. */
static int
ap_address_of (const char *name, struct sockaddr *a)
{
    struct ifreq i;
    memset (&i, 0, sizeof i);
    nt_device (i.ifr_name, name);
    if (ioctl (ap_socket, SIOCGIFHWADDR, &i) < 0) {
        fprintf (stderr, "arp: cant get HW-Address for `%s': %s.\n", name, strerror (errno));
        return -1;
    }
    if (ap_hardware_set && i.ifr_hwaddr.sa_family != ap_hardware->type) {
        fputs ("arp: protocol type mismatch.\n", stderr);
        return -1;
    }
    *a = i.ifr_hwaddr;
    if (ap_verbose) {
        const struct nt_hardware *hw = nt_hardware_of (a->sa_family);
        fprintf (stderr, "arp: device `%s' has HW address %s `%s'.\n", name, hw ? hw->name : "unspec",
                 nt_show_hardware (hw, a));
    }
    return 0;
}

static int
ap_set (char **args)
{
    struct arpreq r;
    struct in_addr a;
    int public;
    memset (&r, 0, sizeof r);
    if (!*args) {
        fputs ("arp: need host name\n", stderr);
        return 255;
    }
    const char *host = *args++;
    if (nt_inet (host, &a, 0) < 0) {
        nt_not_found (host);
        return 255;
    }
    ap_put (&r.arp_pa, a);
    if (!*args) {
        fputs ("arp: need hardware address\n", stderr);
        return 255;
    }
    const char *address = *args++;
    nt_device (r.arp_dev, ap_device);
    if (ap_from_device) {
        if (ap_address_of (address, &r.arp_ha) < 0)
            return 255;
    } else if (nt_read_hardware (ap_hardware, address, &r.arp_ha) < 0) {
        fputs ("arp: invalid hardware address\n", stderr);
        return 255;
    }
    r.arp_flags = ATF_PERM | ATF_COM;
    int bad = ap_words (args, &r, &public, 0);
    if (bad < 0)
        ap_usage ();
    if (bad)
        return bad;
    /* A published address belongs to the device whose address was taken; for
       any other the kernel looks up where it is. */
    if (ap_from_device && public == 1 && !*r.arp_dev)
        nt_device (r.arp_dev, address);
    if (ap_verbose)
        fputs ("arp: SIOCSARP()\n", stderr);
    if (ioctl (ap_socket, SIOCSARP, &r) < 0) {
        fprintf (stderr, "SIOCSARP: %s\n", strerror (errno));
        return 255;
    }
    return 0;
}

static int
ap_file (const char *name)
{
    enum { WORDS = 100 };
    FILE *f = fopen (name, "re");
    if (!f) {
        fprintf (stderr, "arp: cannot open etherfile %s !\n", name);
        return 255;
    }
    char *line = NULL;
    size_t room = 0;
    for (unsigned number = 1; getline (&line, &room, f) > 0; number++) {
        char *args[WORDS + 1], *rest = NULL;
        int n = 0;
        line[strcspn (line, "\n")] = '\0';
        if (ap_verbose)
            fprintf (stderr, ">> %s\n", line);
        for (char *w = strtok_r (line, " \t", &rest); w && n < WORDS; w = strtok_r (NULL, " \t", &rest))
            args[n++] = w;
        args[n] = NULL;
        if (n ? *args[0] == '#' : !*line)
            continue;
        /* A line of blanks only is none of these. */
        if (n >= 2 && strchr (args[0], ':')) {  /* as in ethers(5): the address first */
            char *address = args[0];
            args[0] = args[1];
            args[1] = address;
        }
        if (n < 2)
            fprintf (stderr, "arp: format error on line %u of etherfile %s !\n", number, name);
        else if (ap_set (args))
            fprintf (stderr, "arp: cannot set entry on line %u of etherfile %s !\n", number, name);
    }
    free (line);
    fclose (f);
    return 0;
}

/* ---- the command ---- */

static void
ap_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { "all", BOS_NO_ARG, 'a' },
        { "delete", BOS_NO_ARG, 'd' }, { "file", BOS_NO_ARG, 'f' }, { "numeric", BOS_NO_ARG, 'n' },
        { "set", BOS_NO_ARG, 's' }, { "protocol", BOS_REQ_ARG, 'A' }, { "hw-type", BOS_REQ_ARG, 'H' },
        { "device", BOS_REQ_ARG, 'i' }, { "help", BOS_NO_ARG, 'h' }, { "use-device", BOS_NO_ARG, 'D' },
        { "symbolic", BOS_NO_ARG, 'N' },
        { NULL, 0, 0 }
    };
    signal (SIGPIPE, SIG_DFL);
    ap_hardware = nt_hardware_named ("ether");
    ap_hardware_set = ap_numeric = ap_verbose = ap_from_device = 0;
    *ap_device = '\0';

    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    int action = 0, bsd = 0, linux_style = 0, c;
    const char *hardware = NULL, *family = NULL;
    bos_getopt g;
    bos_getopt_init (&g, "arp", "A:H:adfp:nsei:t:vh?DNV", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': bsd = 1; action = 0; break;
        case 'e': linux_style = 1; break;
        case 'd': case 's': case 'f': action = c; break;
        case 'v': ap_verbose = 1; break;
        case 'n': ap_numeric = 1; break;
        case 'D': ap_from_device = 1; break;
        case 'N': fputs ("arp: -N not yet supported.\n", stderr); break;
        case 'A': case 'p': family = g.optarg; break;
        case 'H': case 't': hardware = g.optarg; break;
        case 'i': nt_device (ap_device, g.optarg); break;
        case 'V':
            nt_version ("+I18N +SELINUX", "(ether)");
            nt_exit (0);
        case 'h':
            if (bos_gnu_help ("arp"))
                nt_exit (0);
            ap_usage ();
        default:
            ap_usage ();
        }
    if (family) {
        const struct nt_family *f = nt_family_named (family);
        if (!f || f->family != AF_INET) {
            fprintf (stderr, f ? "arp: %s: kernel only supports 'inet'.\n"
                     : "arp: %s: unknown address family.\n", family);
            nt_exit (255);
        }
    }
    if (hardware) {
        ap_hardware = nt_hardware_named (hardware);
        ap_hardware_set = 1;
        if (!ap_hardware || !ap_hardware->arp) {
            fprintf (stderr, ap_hardware ? "arp: %s: hardware type without ARP support.\n"
                     : "arp: %s: unknown hardware type.\n", hardware);
            nt_exit (255);
        }
    }
    ap_socket = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ap_socket < 0) {
        fprintf (stderr, "socket: %s\n", strerror (errno));
        nt_exit (255);
    }
    static char *nothing[] = { NULL };
    char **args = g.noperands ? g.operands : nothing;
    switch (action) {
    case 'd':
        nt_exit (ap_delete (args));
    case 's':
        nt_exit (ap_set (args));
    case 'f':
        nt_exit (ap_file (*args ? *args : "/etc/ethers"));
    default:
        nt_exit (ap_show (*args, bsd && !linux_style));
    }
}

int
arp_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ap_main);
}

char *arp_doc[] = {
    "Show or change the table of neighbours: which hardware address belongs to",
    "an IPv4 address in the local network.",
    "",
    "Without options it shows the table, or the entry of HOST.",
    "",
    "  -a, --all               show one sentence for an entry",
    "  -e                      show columns (as without options)",
    "  -s, --set HOST HARDWARE-ADDRESS",
    "                          make an entry for HOST",
    "  -d, --delete HOST       remove the entry of HOST",
    "  -f, --file [FILE]       make the entries in FILE, or in /etc/ethers",
    "  -D, --use-device        with -s: the second word is an interface, whose",
    "                          address is taken",
    "  -i, --device INTERFACE  only entries of this interface",
    "  -H, -t, --hw-type TYPE  the kind of hardware, ether when not given",
    "  -A, -p, --protocol FAMILY",
    "                          the family of addresses: only inet",
    "  -n, --numeric           show numbers, do not look for names",
    "  -v, --verbose           say more",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "After -s and -d can follow: `pub' (answer for HOST to others), `priv', `temp'",
    "(let the entry grow old), `dev INTERFACE', `netmask MASK', `trail', `dontpub'",
    "and `auto'.",
    "",
    "Exit Status:",
    "0 when all went well, 255 after an error, 3 after a wrong use.",
    (char *) NULL
};

struct builtin arp_struct = {
    "arp", arp_builtin, BUILTIN_ENABLED, arp_doc,
    "arp [-aenvD] [-H TYPE] [-i INTERFACE] [HOST | -d HOST | -s HOST ADDRESS | -f [FILE]] [WORD]...", 0
};
