/* SPDX-License-Identifier: MIT */
/* net-interfaces.h: the list of network interfaces as the net-tools print
   it, for ifconfig and netstat -i.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_NET_INTERFACES_H
#define BOS_NET_INTERFACES_H

#include <stdlib.h>

#include "net-tools.h"

/* <linux/if.h> and <net/if.h> do not go together. */
#define IC_AUTOMEDIA 0x4000
#define IC_DYNAMIC 0x8000

struct ic_in6 { struct in6_addr address; uint32_t prefix; int index; };

struct ic_counters { unsigned long long v[16]; int known; };

struct ic_interface { char name[IFNAMSIZ]; struct ic_counters n; };

static struct ic_interface *ic_list;
static int ic_count;
static int ic_socket = -1;      /* AF_INET, or another when there is none */
static int ic_all, ic_short;

/* ---- the list of interfaces ---- */

/* The parts of a name that sort: "eth10:2" is "eth", 10 and 2. */
static void
ic_split (const char *name, size_t *letters, long *number, long *alias)
{
    size_t n = strlen (name), digits = n;
    *number = *alias = -1;
    while (digits && isdigit ((unsigned char) name[digits - 1]))
        digits--;
    if (digits < n && digits && name[digits - 1] == ':') {
        *alias = atol (name + digits);
        n = digits = digits - 1;
        while (digits && isdigit ((unsigned char) name[digits - 1]))
            digits--;
    }
    if (digits < n) {
        *number = atol (name + digits);
        n = digits;
    }
    *letters = n;
}

static int
ic_order (const void *a, const void *b)
{
    const char *x = ((const struct ic_interface *) a)->name;
    const char *y = ((const struct ic_interface *) b)->name;
    size_t nx, ny;
    long number[2], alias[2];
    ic_split (x, &nx, &number[0], &alias[0]);
    ic_split (y, &ny, &number[1], &alias[1]);
    int c = strncmp (x, y, nx < ny ? nx : ny);
    if (!c && nx != ny)
        c = nx < ny ? -1 : 1;
    if (!c)
        c = (number[0] > number[1]) - (number[0] < number[1]);
    if (!c)
        c = (alias[0] > alias[1]) - (alias[0] < alias[1]);
    return c ? c : strcmp (x, y);
}

static struct ic_interface *
ic_find (const char *name)
{
    for (int i = 0; i < ic_count; i++)
        if (!strcmp (ic_list[i].name, name))
            return &ic_list[i];
    return NULL;
}

static struct ic_interface *
ic_add (const char *name)
{
    struct ic_interface *i = ic_find (name);
    if (i)
        return i;
    if (ic_count % 64 == 0)
        ic_list = xrealloc (ic_list, (size_t) (ic_count + 64) * sizeof *ic_list);
    i = &ic_list[ic_count++];
    memset (i, 0, sizeof *i);
    nt_device (i->name, name);
    return i;
}

/* The interfaces with an IPv4 address, aliases with them. */
static void
ic_read_addresses (void)
{
    struct ifconf c = { 0 };
    int room = 0;
    do {
        room += 64;
        c.ifc_len = room * (int) sizeof (struct ifreq);
        c.ifc_buf = xrealloc (c.ifc_buf, (size_t) c.ifc_len);
        if (ioctl (ic_socket, SIOCGIFCONF, &c) < 0) {
            free (c.ifc_buf);
            return;
        }
    } while (c.ifc_len == room * (int) sizeof (struct ifreq));
    for (int i = 0; i < c.ifc_len / (int) sizeof (struct ifreq); i++) {
        c.ifc_req[i].ifr_name[IFNAMSIZ - 1] = '\0';
        ic_add (c.ifc_req[i].ifr_name);
    }
    free (c.ifc_buf);
}

/* Every interface with its counters; -1 when the kernel does not tell. */
static int
ic_read_counters (void)
{
    FILE *f = fopen ("/proc/net/dev", "re");
    if (!f) {
        fflush (stdout);
        fprintf (stderr, "Warning: cannot open /proc/net/dev (%s). Limited output.\n", strerror (errno));
        return -1;
    }
    char *line = NULL;
    size_t room = 0;
    for (int n = 0; getline (&line, &room, f) > 0; n++) {
        char *name = line + strspn (line, " \t"), *p = strrchr (name, ':');
        if (n < 2 || !p)
            continue;
        *p++ = '\0';
        struct ic_interface *i = ic_add (name);
        for (int k = 0; k < 16; k++) {
            char *end;
            i->n.v[k] = strtoull (p, &end, 10);
            if (end == p)
                break;
            p = end;
        }
        i->n.known = 1;
    }
    free (line);
    fclose (f);
    return 0;
}

/* ---- showing ---- */

static int
ic_ask (int request, struct ifreq *r, const char *name)
{
    memset (r, 0, sizeof *r);
    nt_device (r->ifr_name, name);
    return ioctl (ic_socket, request, r);
}

static struct in_addr
ic_in (const struct sockaddr *a)
{
    struct sockaddr_in s;
    memcpy (&s, a, sizeof s);
    return s.sin_addr;
}

static void
ic_show_flags (int flags)
{
    static const struct { int bit; const char *name; } names[] = {
        { IFF_UP, "UP" }, { IFF_BROADCAST, "BROADCAST" }, { IFF_DEBUG, "DEBUG" },
        { IFF_LOOPBACK, "LOOPBACK" }, { IFF_POINTOPOINT, "POINTOPOINT" },
        { IFF_NOTRAILERS, "NOTRAILERS" }, { IFF_RUNNING, "RUNNING" }, { IFF_NOARP, "NOARP" },
        { IFF_PROMISC, "PROMISC" }, { IFF_ALLMULTI, "ALLMULTI" }, { IFF_SLAVE, "SLAVE" },
        { IFF_MASTER, "MASTER" }, { IFF_MULTICAST, "MULTICAST" }, { IC_DYNAMIC, "DYNAMIC" },
    };
    int any = 0;
    printf ("flags=%d<", flags);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (flags & names[i].bit)
            printf ("%s%s", any++ ? "," : "", names[i].name);
    if (any)
        putchar ('>');
}

/* The line of ifconfig -s. */
static void
ic_show_short (const struct ic_interface *i, int flags, int mtu)
{
    static const struct { int bit; char letter; } letters[] = {
        { IFF_ALLMULTI, 'A' }, { IFF_BROADCAST, 'B' }, { IFF_DEBUG, 'D' }, { IFF_LOOPBACK, 'L' },
        { IFF_MULTICAST, 'M' }, { IC_DYNAMIC, 'd' }, { IFF_PROMISC, 'P' },
        { IFF_NOTRAILERS, 'N' }, { IFF_NOARP, 'O' }, { IFF_POINTOPOINT, 'P' },
        { IFF_SLAVE, 's' }, { IFF_MASTER, 'm' }, { IFF_RUNNING, 'R' }, { IFF_UP, 'U' },
    };
    const unsigned long long *v = i->n.v;
    printf ("%-15.15s %5d ", i->name, mtu);
    if (i->n.known)
        printf ("%8llu %6llu %6llu %-6llu %8llu %6llu %6llu %6llu ",
                v[1], v[2], v[3], v[4], v[9], v[10], v[11], v[12]);
    else
        printf ("%-56s", "     - no statistics available -");
    int any = 0;
    for (size_t k = 0; k < sizeof letters / sizeof *letters; k++)
        if (flags & letters[k].bit) {
            putchar (letters[k].letter);
            any = 1;
        }
    puts (any ? "" : "[NO FLAGS]");
}

static void
ic_show_inet6 (const char *name)
{
    static const struct { unsigned bit; const char *name; } scopes[] = {
        { 0x20, "link" }, { 0x40, "site" }, { 0x10, "host" },
    };
    FILE *f = fopen ("/proc/net/if_inet6", "re");
    if (!f)
        return;
    char line[256], hex[33], device[64];
    while (fgets (line, sizeof line, f)) {
        unsigned prefix, scope;
        struct in6_addr a;
        if (sscanf (line, "%32[0-9a-fA-F] %*x %x %x %*x %63s", hex, &prefix, &scope, device) != 4
            || strlen (hex) != 32 || strcmp (device, name))
            continue;
        for (int i = 0; i < 16; i++)
            a.s6_addr[i] = (uint8_t) (nt_digit (hex[2 * i]) << 4 | nt_digit (hex[2 * i + 1]));
        printf ("        inet6 %s  prefixlen %u  scopeid 0x%x", nt_show6 (&a), prefix, scope);
        const char *before = "<";
        if (scope & 0x80) {
            fputs ("<compat", stdout);
            before = ",";
        }
        if (!(scope & ~0x80u)) {
            printf ("%sglobal", before);
            before = ",";
        }
        for (size_t i = 0; i < sizeof scopes / sizeof *scopes; i++)
            if (scope & scopes[i].bit) {
                printf ("%s%s", before, scopes[i].name);
                before = ",";
            }
        puts (*before == ',' ? ">" : "");
    }
    fclose (f);
}

static void
ic_show_bytes (const char *what, unsigned long long packets, unsigned long long bytes)
{
    static const char *const units[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
    int unit = 0;
    unsigned long long one = 1;
    while (unit < 6 && bytes > one << 10) {
        one <<= 10;
        unit++;
    }
    printf ("        %s packets %llu  bytes %llu (%llu.%u %s)\n", what, packets, bytes, bytes / one,
            (unsigned) ((long double) (bytes % one) * 10 / one), units[unit]);
}

/* Show the interface; -1 with errno when it is not there. */
static int
ic_show (const struct ic_interface *i)
{
    static const char *const media[] = {
        "unknown", "10base2", "10baseT", "AUI", "100baseT", "100baseTX", "100baseFX"
    };
    struct ifreq r;
    if (ic_ask (SIOCGIFFLAGS, &r, i->name) < 0)
        return -1;
    int flags = r.ifr_flags;
    int mtu = ic_ask (SIOCGIFMTU, &r, i->name) < 0 ? 0 : r.ifr_mtu;
    if (ic_short) {
        ic_show_short (i, flags, mtu);
        return 0;
    }
    printf ("%s: ", i->name);
    ic_show_flags (flags);
    printf ("  mtu %d\n", mtu);

    if (ic_ask (SIOCGIFADDR, &r, i->name) == 0 && r.ifr_addr.sa_family == AF_INET) {
        printf ("        inet %s", inet_ntoa (ic_in (&r.ifr_addr)));
        struct in_addr mask = { 0 };
        if (ic_ask (SIOCGIFNETMASK, &r, i->name) == 0)
            mask = ic_in (&r.ifr_netmask);
        printf ("  netmask %s", inet_ntoa (mask));
        if (flags & IFF_BROADCAST) {
            struct in_addr all = { 0 };
            if (ic_ask (SIOCGIFBRDADDR, &r, i->name) == 0)
                all = ic_in (&r.ifr_broadaddr);
            printf ("  broadcast %s", inet_ntoa (all));
        }
        if (flags & IFF_POINTOPOINT) {
            struct in_addr other = { 0 };
            if (ic_ask (SIOCGIFDSTADDR, &r, i->name) == 0)
                other = ic_in (&r.ifr_dstaddr);
            printf ("  destination %s", inet_ntoa (other));
        }
        putchar ('\n');
    }
    ic_show_inet6 (i->name);

    int queue = ic_ask (SIOCGIFTXQLEN, &r, i->name) < 0 ? -1 : r.ifr_qlen;
    if (ic_ask (SIOCGIFHWADDR, &r, i->name) == 0) {
        const struct nt_hardware *hw = nt_hardware_of (r.ifr_hwaddr.sa_family);
        printf ("        %s", hw ? hw->name : "unspec");
        if (hw && hw->type == 768)
            putchar (' ');      /* a tunnel shows an empty address */
        else if (!hw || hw->bytes)
            printf (" %s", nt_show_hardware (hw, &r.ifr_hwaddr));
        if (queue >= 0)
            printf ("  txqueuelen %d", queue);
        printf ("  (%s)\n", hw ? hw->title : "UNSPEC");
    }
    int mapped = ic_ask (SIOCGIFMAP, &r, i->name) == 0;
    struct ifmap map = r.ifr_map;
    if (mapped && map.port && map.port < sizeof media / sizeof *media)
        printf ("        media %s\n", media[map.port]);

    if (i->n.known) {
        const unsigned long long *v = i->n.v;
        ic_show_bytes ("RX", v[1], v[0]);
        printf ("        RX errors %llu  dropped %llu  overruns %llu  frame %llu\n", v[2], v[3], v[4], v[5]);
        ic_show_bytes ("TX", v[9], v[8]);
        printf ("        TX errors %llu  dropped %llu overruns %llu  carrier %llu  collisions %llu\n",
                v[10], v[11], v[12], v[14], v[13]);
    }
    if (mapped && (map.irq || map.mem_start || map.dma || map.base_addr >= 0x100)) {
        fputs ("        device ", stdout);
        if (map.irq)
            printf ("interrupt %d  ", map.irq);
        if (map.base_addr >= 0x100)
            printf ("base 0x%x  ", map.base_addr);
        if (map.mem_start)
            printf ("memory 0x%lx-%lx  ", map.mem_start, map.mem_end);
        if (map.dma)
            printf ("  dma 0x%x", map.dma);
        putchar ('\n');
    }
    putchar ('\n');
    return 0;
}

static int
ic_show_named (const char *name)
{
    const char *why = NULL;
    if (ic_show (ic_add (name)) < 0)
        why = errno == ENODEV ? "Device not found" : strerror (errno);
    if (!why)
        return 0;
    fflush (stdout);
    fprintf (stderr, "%s: error fetching interface information: %s\n", name, why);
    return 1;
}

#endif
