/* SPDX-License-Identifier: MIT */
/* net-tools.h: what ifconfig, route and arp share: the kinds of hardware and
   the families of addresses with their names, the look-up of hosts and
   networks with the messages of the resolver, and the usage lists. Written
   from the manual pages, the kernel's interface and observed behaviour.
   The commands run apart (run-apart.h), so memory is given back at the end.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_NET_TOOLS_H
#define BOS_NET_TOOLS_H

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

enum { NT_USAGE = 3 };          /* the status after a usage text */

static void nt_exit (int) __attribute__ ((noreturn));
static void
nt_exit (int status)
{
    fflush (stdout);
    _exit (status);
}

/* ---- hardware ---- */

enum nt_address { NT_NO_ADDRESS, NT_BYTES, NT_PAIRS, NT_CALL, NT_DIGITS, NT_NEVER };

struct nt_hardware
{
    const char *name, *title;
    int type;                   /* ARPHRD_... */
    int bytes;                  /* of an address */
    enum nt_address reads;      /* how an address is written */
    int arp;                    /* the ARP table knows it */
};

static const struct nt_hardware nt_hardware[] = {
    { "loop", "Local Loopback", 772, 0, NT_NO_ADDRESS, 0 },
    { "slip", "Serial Line IP", 256, 0, NT_NO_ADDRESS, 0 },
    { "cslip", "VJ Serial Line IP", 257, 0, NT_NO_ADDRESS, 0 },
    { "slip6", "6-bit Serial Line IP", 258, 0, NT_NO_ADDRESS, 0 },
    { "cslip6", "VJ 6-bit Serial Line IP", 259, 0, NT_NO_ADDRESS, 0 },
    { "adaptive", "Adaptive Serial Line IP", 264, 0, NT_NO_ADDRESS, 0 },
    { "ash", "Ash", 517, 64, NT_NEVER, 1 },
    { "ether", "Ethernet", 1, 6, NT_BYTES, 1 },
    { "ax25", "AMPR AX.25", 3, 7, NT_CALL, 1 },
    { "netrom", "AMPR NET/ROM", 0, 7, NT_CALL, 1 },
    { "rose", "AMPR ROSE", 270, 5, NT_DIGITS, 1 },
    { "tunnel", "IPIP Tunnel", 768, 4, NT_NEVER, 0 },
    { "ppp", "Point-to-Point Protocol", 512, 0, NT_NO_ADDRESS, 0 },
    { "hdlc", "(Cisco)-HDLC", 513, 0, NT_NO_ADDRESS, 0 },
    { "lapb", "LAPB", 516, 0, NT_NO_ADDRESS, 0 },
    { "arcnet", "ARCnet", 7, 1, NT_PAIRS, 1 },
    { "dlci", "Frame Relay DLCI", 15, 3, NT_NO_ADDRESS, 1 },
    { "frad", "Frame Relay Access Device", 770, 0, NT_NO_ADDRESS, 0 },
    { "sit", "IPv6-in-IPv4", 776, 0, NT_NO_ADDRESS, 0 },
    { "fddi", "Fiber Distributed Data Interface", 774, 6, NT_PAIRS, 1 },
    { "hippi", "HIPPI", 780, 6, NT_PAIRS, 1 },
    { "irda", "IrLAP", 783, 4, NT_NO_ADDRESS, 1 },
    { "ec", "Econet", 782, 0, NT_NO_ADDRESS, 0 },
    { "x25", "generic X.25", 271, 8, NT_DIGITS, 1 },
    { "eui64", "Generic EUI-64", 27, 8, NT_BYTES, 1 },
};
enum { NT_HARDWARE = sizeof nt_hardware / sizeof *nt_hardware };

static inline const struct nt_hardware *
nt_hardware_named (const char *name)
{
    static const struct nt_hardware unspec = { "unspec", "UNSPEC", -1, 0, NT_NO_ADDRESS, 0 };
    for (int i = 0; i < NT_HARDWARE; i++)
        if (!strcmp (nt_hardware[i].name, name))
            return &nt_hardware[i];
    return strcmp (name, "unspec") ? NULL : &unspec;
}

static inline const struct nt_hardware *
nt_hardware_of (int type)
{
    for (int i = 0; i < NT_HARDWARE; i++)
        if (nt_hardware[i].type == type)
            return &nt_hardware[i];
    return NULL;
}

/* The next hexadecimal digit, or -1. */
static int
nt_digit (int c)
{
    return isdigit (c) ? c - '0' : isxdigit (c) ? tolower (c) - 'a' + 10 : -1;
}

/* Bytes with or without colons; a byte may have one digit, and what is
   missing at the end is 0. PAIRS wants every byte with two digits. */
static int
nt_read_bytes (const char *text, unsigned char *out, int n, int pairs)
{
    for (int i = 0; i < n; i++) {
        if (!*text && !pairs)
            break;
        int high = nt_digit ((unsigned char) *text);
        if (high < 0)
            return -1;
        int low = nt_digit ((unsigned char) *++text);
        if (low >= 0) {
            high = high << 4 | low;
            text++;
        } else if (pairs || (*text && *text != ':' && !isspace ((unsigned char) *text)))
            return -1;
        out[i] = (unsigned char) high;
        if (*text == ':')
            text++;
    }
    return 0;
}

/* A call sign of up to six letters and digits, and "-N". */
static int
nt_read_call (const char *text, unsigned char *out)
{
    int n = 0;
    for (; *text && *text != '-'; text++, n++) {
        if (n == 6 || !isalnum ((unsigned char) *text))
            return -1;
        out[n] = (unsigned char) (toupper ((unsigned char) *text) << 1);
    }
    for (; n < 6; n++)
        out[n] = ' ' << 1;
    if (*text) {
        int id = atoi (text + 1);
        if (id < 0 || id > 15)
            return -1;
        out[6] = (unsigned char) (id << 1);
    }
    return 0;
}

/* Read the hardware address TEXT into A; -1 when it is none. */
static inline int
nt_read_hardware (const struct nt_hardware *hw, const char *text, struct sockaddr *a)
{
    unsigned char *out = (unsigned char *) a->sa_data;
    memset (a, 0, sizeof *a);
    a->sa_family = (sa_family_t) hw->type;
    switch (hw->reads) {
    case NT_BYTES:
        return nt_read_bytes (text, out, hw->bytes, 0);
    case NT_PAIRS:
        return nt_read_bytes (text, out, hw->bytes, 1);
    case NT_CALL:
        return nt_read_call (text, out);
    case NT_DIGITS: {
        size_t n = strspn (text, "0123456789");
        if (text[n] || (hw->bytes == 5 ? n != 10 : !n || n > 18))
            return -1;
        for (size_t i = 0; i < n && i < 2 * sizeof a->sa_data; i++)
            out[i / 2] |= (unsigned char) ((text[i] - '0') << (i % 2 ? 0 : 4));
        return 0;
    }
    default:
        return -1;
    }
}

/* The address in A as text; "" when this hardware has none. */
static inline const char *
nt_show_hardware (const struct nt_hardware *hw, const struct sockaddr *a)
{
    static char text[3 * 16 + 1];
    const unsigned char *b = (const unsigned char *) a->sa_data;
    char *p = text;
    *p = '\0';
    int n = hw ? hw->bytes : 16;
    for (int i = 0; i < n && i < 16; i++)
        p += sprintf (p, hw ? "%s%02x" : "%s%02X", i ? hw ? ":" : "-" : "",
                      i < (int) sizeof a->sa_data ? b[i] : 0);
    return text;
}

/* ---- families ---- */

struct nt_family
{
    const char *name, *title;
    int family;
    int routes;                 /* route knows it */
};

static const struct nt_family nt_families[] = {
    { "unix", "UNIX Domain", AF_UNIX, 0 },
    { "inet", "DARPA Internet", AF_INET, 1 },
    { "inet6", "IPv6", AF_INET6, 1 },
    { "ax25", "AMPR AX.25", AF_AX25, 1 },
    { "netrom", "AMPR NET/ROM", AF_NETROM, 1 },
    { "rose", "AMPR ROSE", AF_ROSE, 1 },
    { "ipx", "Novell IPX", AF_IPX, 1 },
    { "ddp", "Appletalk DDP", AF_APPLETALK, 1 },
    { "ec", "Econet", AF_ECONET, 0 },
    { "ash", "Ash", AF_ASH, 0 },
    { "x25", "CCITT X.25", AF_X25, 1 },
};
enum { NT_FAMILIES = sizeof nt_families / sizeof *nt_families };

static const struct nt_family *
nt_family_named (const char *name)
{
    for (int i = 0; i < NT_FAMILIES; i++)
        if (!strcmp (nt_families[i].name, name))
            return &nt_families[i];
    return NULL;
}

/* The lists that end the usage texts: three in a line, on stderr, as Debian
   prints them also for --help. */
static void
nt_list_item (int *n, const char *name, const char *title)
{
    if (*n % 3 == 0)
        fputs (*n ? "\n    " : "    ", stderr);
    fprintf (stderr, "%s (%s) ", name, title);
    ++*n;
}

static inline void
nt_list_hardware (int arp)
{
    int n = 0;
    for (int i = 0; i < NT_HARDWARE; i++)
        if (!arp || nt_hardware[i].arp)
            nt_list_item (&n, nt_hardware[i].name, nt_hardware[i].title);
    fputc ('\n', stderr);
}

static inline void
nt_list_families (int routes)
{
    int n = 0;
    for (int i = 0; i < NT_FAMILIES; i++)
        if (!routes || nt_families[i].routes)
            nt_list_item (&n, nt_families[i].name, nt_families[i].title);
    fputc ('\n', stderr);
}

/* ---- names and addresses ---- */

static int nt_resolver;         /* the h_errno of the last look-up */

/* "NAME: why" for a name that was not found. */
static void
nt_not_found (const char *name)
{
    static const char *const why[] = {
        "Resolver Error 0 (no error)", "Unknown host", "Host name lookup failure",
        "Unknown server error", "No address associated with name"
    };
    if (*name)
        fprintf (stderr, "%s: ", name);
    if (nt_resolver >= 0 && nt_resolver < 5)
        fprintf (stderr, "%s\n", why[nt_resolver]);
    else
        fputs ("Resolver internal error\n", stderr);
}

/* A number of /etc/networks, up to four parts, moved to the left. */
static int
nt_network_number (const char *text, uint32_t *net)
{
    uint32_t n = 0;
    for (int parts = 0; parts < 4; parts++) {
        char *end;
        if (!isdigit ((unsigned char) *text))
            return -1;
        unsigned long part = strtoul (text, &end, 0);
        if (part > 255 || (*end && *end != '.'))
            return -1;
        n = n << 8 | (uint32_t) part;
        if (!*end || !end[1]) {
            while (n && !(n >> 24))
                n <<= 8;
            *net = n;
            return 0;
        }
        text = end + 1;
    }
    return -1;
}

/* Look into /etc/networks for the name NAME, or without it for the number
   *NET. Returns the name in the file, or NULL. */
static const char *
nt_network (const char *name, uint32_t *net)
{
    static char line[1024];
    FILE *f = fopen ("/etc/networks", "re");
    if (!f)
        return NULL;
    const char *found = NULL;
    while (!found && fgets (line, sizeof line, f)) {
        char *rest = NULL;
        line[strcspn (line, "#\n")] = '\0';
        const char *first = strtok_r (line, " \t", &rest);
        const char *number = strtok_r (NULL, " \t", &rest);
        uint32_t n;
        if (!first || !number || nt_network_number (number, &n) < 0)
            continue;
        if (!name) {
            if (n == *net)
                found = first;
            continue;
        }
        for (const char *also = first; also && !found; also = strtok_r (NULL, " \t", &rest))
            if (!strcasecmp (also, name))
                found = first;
        if (found)
            *net = n;
    }
    fclose (f);
    return found;
}

static int
nt_host (const char *name, struct in_addr *a)
{
    if (!*name) {
        nt_resolver = NO_RECOVERY;
        return -1;
    }
    if (!name[strspn (name, "0123456789.")]) {
        nt_resolver = HOST_NOT_FOUND;
        return -1;
    }
    const struct hostent *h = gethostbyname (name);
    if (!h || h->h_addrtype != AF_INET || !h->h_addr_list[0]) {
        nt_resolver = h ? NO_DATA : h_errno;
        return -1;
    }
    memcpy (a, h->h_addr_list[0], sizeof *a);
    return 0;
}

static int
nt_net (const char *name, struct in_addr *a)
{
    uint32_t n;
    if (!nt_network (name, &n)) {
        nt_resolver = HOST_NOT_FOUND;
        return -1;
    }
    a->s_addr = htonl (n);
    return 0;
}

enum { NT_IS_HOST, NT_IS_NET };

/* The IPv4 address of NAME: a number, "default", a network or a host, with
   HOST_FIRST a host before a network. Returns which it is, or -1. */
static int
nt_inet (const char *name, struct in_addr *a, int host_first)
{
    a->s_addr = 0;
    if (!strcmp (name, "default"))
        return NT_IS_NET;
    if (*name && inet_aton (name, a))
        return NT_IS_HOST;
    if (host_first && nt_host (name, a) == 0)
        return NT_IS_HOST;
    if (nt_net (name, a) == 0)
        return NT_IS_NET;
    return host_first || nt_host (name, a) < 0 ? -1 : NT_IS_HOST;
}

/* The IPv6 address of NAME; says why not on stderr. */
static inline int
nt_inet6 (const char *name, struct in6_addr *a)
{
    struct addrinfo want = { .ai_family = AF_INET6 }, *got = NULL;
    struct in_addr four;
    int e;
    if (inet_pton (AF_INET6, name, a) == 1)
        return 0;
    if (*name && inet_aton (name, &four))
        e = -9;
    else if (!*name || name[strcspn (name, "/+#: ")] || *name == '-')
        e = -2;
    else
        e = getaddrinfo (name, NULL, &want, &got);
    if (!e) {
        memcpy (a, &((const struct sockaddr_in6 *) (const void *) got->ai_addr)->sin6_addr, sizeof *a);
        freeaddrinfo (got);
        return 0;
    }
    fprintf (stderr, "getaddrinfo: %s: %d\n", name, e);
    nt_resolver = !*name ? NO_RECOVERY : e == -9 ? 0 : e == EAI_AGAIN ? TRY_AGAIN
        : e == EAI_NONAME ? HOST_NOT_FOUND : e == EAI_FAIL ? NO_RECOVERY : NO_DATA;
    return -1;
}

/* An IPv6 address as text: a mapped one as the IPv4 address in it. */
static const char *
nt_show6 (const struct in6_addr *a)
{
    static char text[INET6_ADDRSTRLEN];
    if (IN6_IS_ADDR_V4MAPPED (a))
        return inet_ntop (AF_INET, a->s6_addr + 12, text, sizeof text);
    return inet_ntop (AF_INET6, a, text, sizeof text);
}

/* The name of an address, or its numbers; the last ones are remembered. */
static inline const char *
nt_name (int family, const void *address, int numeric)
{
    enum { KEPT = 64 };
    static struct { int family; unsigned char address[16]; char name[NI_MAXHOST]; } kept[KEPT];
    static int next;
    static char text[INET_ADDRSTRLEN];
    size_t n = family == AF_INET ? 4 : 16;
    struct sockaddr_storage s;
    const char *number = family == AF_INET ? inet_ntop (AF_INET, address, text, sizeof text)
        : nt_show6 (address);
    if (numeric)
        return number;
    for (int i = 0; i < KEPT; i++)
        if (kept[i].family == family && !memcmp (kept[i].address, address, n))
            return kept[i].name;
    memset (&s, 0, sizeof s);
    s.ss_family = (sa_family_t) family;
    if (family == AF_INET)
        memcpy (&((struct sockaddr_in *) &s)->sin_addr, address, n);
    else
        memcpy (&((struct sockaddr_in6 *) &s)->sin6_addr, address, n);
    int i = next++ % KEPT;
    kept[i].family = family;
    memcpy (kept[i].address, address, n);
    if (getnameinfo ((struct sockaddr *) &s, family == AF_INET ? sizeof (struct sockaddr_in)
                     : sizeof (struct sockaddr_in6), kept[i].name, sizeof kept[i].name,
                     NULL, 0, NI_NAMEREQD))
        snprintf (kept[i].name, sizeof kept[i].name, "%s", number);
    return kept[i].name;
}

/* Copy a device name, cut to what the kernel takes. */
static inline void
nt_device (char out[IFNAMSIZ], const char *name)
{
    snprintf (out, IFNAMSIZ, "%s", name);
}

static inline void
nt_version (const char *features, const char *hardware)
{
    puts ("net-tools 2.10");
    if (features) {
        puts (features);
        puts ("AF: (inet) +UNIX +INET +INET6 +IPX +AX25 +NETROM +X25 +ATALK +ECONET +ROSE -BLUETOOTH");
        printf ("HW: %s +ETHER +ARC +SLIP +PPP +TUNNEL -TR +AX25 +NETROM +X25 +FR +ROSE +ASH +SIT "
                "+FDDI +HIPPI +HDLC/LAPB +EUI64 \n", hardware);
    }
}

#endif
