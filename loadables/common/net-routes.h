/* SPDX-License-Identifier: MIT */
/* net-routes.h: the routing tables as the net-tools print them, for route and
   netstat -r.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_NET_ROUTES_H
#define BOS_NET_ROUTES_H

#include <net/route.h>
#include <stdlib.h>

#include "net-tools.h"

/* The flag in /proc/net/ipv6_route for a route of the cache. */
#define RT_IPV6_CACHE 0x01000000u

static int rt_numeric, rt_extended;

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

#endif
