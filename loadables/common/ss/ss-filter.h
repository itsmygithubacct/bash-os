/* SPDX-License-Identifier: MIT */
/* ss: the filter on the command line, "state X" and an expression over
   addresses, ports, the interface, the mark and the cgroup. The expression is
   applied here to the records that the kernel sent, so that the rows from
   /proc/net are filtered alike. Written from ss(8) and observed behaviour. */
#ifndef BASHOS_SS_FILTER_H
#define BASHOS_SS_FILTER_H

#include <fnmatch.h>
#include <netdb.h>
#include <sys/stat.h>
#include "ss/ss-records.h"

static void ss_usage (int status) __attribute__ ((noreturn));

/* ---- names of ports and protocols ---- */

struct ss_name { char *name, *protocol; int number; int alias; struct ss_name *next; };

/* The names of /etc/services or /etc/protocols, in the order of the file. */
static struct ss_name *
ss_names (const char *path, int with_protocol)
{
    struct ss_name *first = NULL, **end = &first;
    FILE *fp = fopen (path, "r");
    char *line = NULL;
    size_t cap = 0;
    while (fp && getline (&line, &cap, fp) > 0) {
        line[strcspn (line, "#\n")] = 0;
        char *save, *name = strtok_r (line, " \t", &save), *number = strtok_r (NULL, " \t", &save);
        if (!number)
            continue;
        char *slash = strchr (number, '/');
        if (with_protocol && !slash)
            continue;
        if (slash)
            *slash++ = 0;
        char *protocol = savestring (slash ? slash : "");
        int n = atoi (number);
        for (int alias = 0; name; alias = 1, name = strtok_r (NULL, " \t", &save)) {
            struct ss_name *new = xmalloc (sizeof *new);
            *new = (struct ss_name) { savestring (name), protocol, n, alias, NULL };
            *end = new;
            end = &new->next;
        }
    }
    free (line);
    if (fp)
        fclose (fp);
    return first;
}

static struct ss_name *
ss_services (void)
{
    static struct ss_name *list;
    static int read;
    if (!read++)
        list = ss_names ("/etc/services", 1);
    return list;
}

static struct ss_name *
ss_protocols (void)
{
    static struct ss_name *list;
    static int read;
    if (!read++)
        list = ss_names ("/etc/protocols", 0);
    return list;
}

/* The numbers of netlink protocols, "4 tcpdiag". The usual ones are known
   when the system has no such file. */
static const char *
ss_netlink_names (int number, const char *name, int *found)
{
    static char *names[256];
    static int read;
    static const char *const usual[] = { "rtnl", "unused", "usersock", "fw", "tcpdiag", "nflog",
        "xfrm", "selinux", "iscsi", "audit", "fiblookup", "connector", "nft", "ip6fw", "dec-rt",
        "uevent", "genl", NULL, "scsi-trans", "ecryptfs", "rdma", "crypto" };
    if (!read++) {
        FILE *fp = fopen ("/etc/iproute2/nl_protos", "r");
        if (!fp)
            fp = fopen ("/usr/share/iproute2/nl_protos", "r");
        char line[256], word[128];
        int n;
        while (fp && fgets (line, sizeof line, fp))
            if ((sscanf (line, " 0x%x %127s", (unsigned *) &n, word) == 2
                 || sscanf (line, " %d %127s", &n, word) == 2) && n >= 0 && n < 256)
                names[n] = savestring (word);
        for (int i = 0; !fp && i < (int) (sizeof usual / sizeof *usual); i++)
            if (usual[i])
                names[i] = savestring (usual[i]);
        if (fp)
            fclose (fp);
    }
    if (!name)
        return number >= 0 && number < 256 ? names[number] : NULL;
    for (int i = 0; i < 256; i++)
        if (names[i] && strcasecmp (names[i], name) == 0) {
            *found = i;
            return names[i];
        }
    return NULL;
}

/* The names of the protocols of packet sockets, "2048 ip". */
static const struct { int number; const char *name; } ss_link_names[] = {
    { 1, "802_3" }, { 2, "ax25" }, { 3, "*" }, { 4, "802_2" }, { 5, "snap" }, { 6, "ddcmp" },
    { 7, "wan_ppp" }, { 8, "ppp_mp" }, { 9, "localtalk" }, { 12, "can" }, { 16, "ppptalk" },
    { 17, "tr_802_2" }, { 21, "mobitex" }, { 22, "control" }, { 23, "irda" }, { 24, "econet" },
    { 0x60, "loop" }, { 0x200, "pup" }, { 0x201, "pupat" }, { 0x800, "ip" }, { 0x805, "x25" },
    { 0x806, "arp" }, { 0x8ff, "bpq" }, { 0xa00, "ieeepup" }, { 0xa01, "ieeepupat" },
    { 0x6000, "dec" }, { 0x6001, "dna_dl" }, { 0x6002, "dna_rc" }, { 0x6003, "dna_rt" },
    { 0x6004, "lat" }, { 0x6005, "diag" }, { 0x6006, "cust" }, { 0x6007, "sca" },
    { 0x6558, "teb" }, { 0x8035, "rarp" }, { 0x809b, "atalk" }, { 0x80f3, "aarp" },
    { 0x8100, "802.1Q" }, { 0x8137, "ipx" }, { 0x86dd, "ipv6" }, { 0x8847, "mpls_uc" },
    { 0x8848, "mpls_mc" }, { 0x884c, "atmmpoa" }, { 0x8863, "ppp_disc" }, { 0x8864, "ppp_ses" },
    { 0x8884, "atmfate" }, { 0x8892, "profinet" }, { 0x88a2, "aoe" }, { 0x88a4, "ethercat" },
    { 0x88a8, "802.1ad" }, { 0x88ca, "tipc" }, { 0x88cc, "LLDP" }, { 0x8902, "cfm" } };

static const char *
ss_link_name (int number)
{
    for (size_t i = 0; i < sizeof ss_link_names / sizeof *ss_link_names; i++)
        if (ss_link_names[i].number == number)
            return ss_link_names[i].name;
    return NULL;
}

/* The number for a name or a number; all ones when it is neither. */
static unsigned long long
ss_link_protocol (const char *text)
{
    for (size_t i = 0; i < sizeof ss_link_names / sizeof *ss_link_names; i++)
        if (strcasecmp (ss_link_names[i].name, text) == 0)
            return ss_link_names[i].number;
    char *end;
    unsigned long v = strtoul (text, &end, 0);
    return end == text || *end ? ~0ull : v & 0xffff;
}

/* ---- the tree ---- */

enum ss_test { SSF_AND, SSF_OR, SSF_NOT, SSF_SRC, SSF_DST, SSF_SPORT_GE, SSF_SPORT_LE,
               SSF_DPORT_GE, SSF_DPORT_LE, SSF_DEV, SSF_MARK, SSF_CGROUP, SSF_AUTO };

struct ss_filter {
    enum ss_test test;
    struct ss_filter *a, *b;
    int family;                         /* AF_UNSPEC: a port alone */
    unsigned char address[16];
    int bits;                           /* 0: any address */
    long long port;                     /* -1: any port */
    char *pattern;
    unsigned long long value, mask;
};

struct ss_parse {
    char **word;
    int n, at;
    int prefer;                         /* the family that the options or the filter name */
    int narrowed;                       /* a "unix:" and the like named it */
    int autobound;
};

static void
ss_syntax (void)
{
    fflush (stdout);
    fprintf (stderr, "ss: bison bellows (while parsing filter): \"syntax error!\" Sorry.\n");
    ss_usage (255);
}

static struct ss_filter *
ss_node (enum ss_test test, struct ss_filter *a, struct ss_filter *b)
{
    struct ss_filter *f = xmalloc (sizeof *f);
    memset (f, 0, sizeof *f);
    f->test = test;
    f->a = a;
    f->b = b;
    return f;
}

static void
ss_bad_address (void)
{
    fprintf (stderr, "Cannot parse dst/src address.\n");
    exit (1);
}

static void
ss_bad_prefix (const char *text)
{
    fprintf (stderr, "Error: an inet prefix is expected rather than \"%s\".\n", text);
    ss_bad_address ();
}

static long long
ss_port_of (const char *text)
{
    if (!*text || strcmp (text, "*") == 0)
        return -1;
    char *end;
    errno = 0;
    unsigned long v = strtoul (text, &end, 0);
    if (!*end && errno == 0)
        return (int) v;
    for (struct ss_name *s = ss_services (); s; s = s->next)
        if (strcmp (s->name, text) == 0)
            return s->number;
    fprintf (stderr, "Error: \"%s\" does not look like a port.\n", text);
    ss_bad_address ();
    return 0;
}

/* An IPv4 address of one to four parts; the parts that are left out are 0. */
static int
ss_ipv4 (const char *text, unsigned char *out)
{
    memset (out, 0, 4);
    for (int i = 0; i < 4; i++) {
        char *end;
        if (!ISDIGIT (*text))
            return -1;
        unsigned long v = strtoul (text, &end, 0);
        if (v > 255)
            return -1;
        out[i] = v;
        if (!*end)
            return 0;
        if (*end != '.')
            return -1;
        text = end + 1;
    }
    return -1;
}

/* The length of a prefix, "24" or "255.255.255.0"; -1 when it is wrong. */
static int
ss_prefix_bits (const char *text, int family)
{
    char *end;
    unsigned long v = strtoul (text, &end, 0);
    if (ISDIGIT (*text) && !*end)
        return v <= (family == AF_INET ? 32 : 128) ? (int) v : -1;
    unsigned char mask[4];
    if (family != AF_INET || inet_pton (AF_INET, text, mask) != 1)
        return -1;
    unsigned m = (unsigned) mask[0] << 24 | mask[1] << 16 | mask[2] << 8 | mask[3];
    if (~m & (~m + 1))
        return -1;
    return m ? 32 - __builtin_ctz (m) : 0;
}

static void
ss_inet_address (struct ss_filter *f, const char *text, int family)
{
    if (!*text || strcmp (text, "*") == 0 || strcmp (text, "any") == 0
        || strcmp (text, "all") == 0 || strcmp (text, "default") == 0)
        return;
    char *copy = savestring (text), *slash = strchr (copy, '/');
    if (slash)
        *slash++ = 0;
    f->family = 0;
    if (family != AF_INET6 && ss_ipv4 (copy, f->address) == 0)
        f->family = AF_INET;
    else if (family != AF_INET && inet_pton (AF_INET6, copy, f->address) == 1)
        f->family = AF_INET6;
    if (f->family) {
        f->bits = slash ? ss_prefix_bits (slash, f->family) : f->family == AF_INET ? 32 : 128;
        if (f->bits < 0)
            ss_bad_prefix (text);
        free (copy);
        return;
    }
    /* A host name, unless it holds what a name cannot. */
    for (int try = 0; try < 2 && !slash && copy[strspn (copy, "0123456789.:")]; try++) {
        int kind = try ? AF_INET6 : AF_INET;
        if (family == (try ? AF_INET : AF_INET6))
            continue;
        struct addrinfo hint = { .ai_family = kind, .ai_socktype = SOCK_STREAM }, *list;
        if (getaddrinfo (copy, NULL, &hint, &list) != 0)
            continue;
        f->family = kind;
        f->bits = kind == AF_INET ? 32 : 128;
        if (kind == AF_INET)
            memcpy (f->address, &((struct sockaddr_in *) list->ai_addr)->sin_addr, 4);
        else
            memcpy (f->address, &((struct sockaddr_in6 *) list->ai_addr)->sin6_addr, 16);
        freeaddrinfo (list);
        free (copy);
        return;
    }
    ss_bad_prefix (text);
}

/* A number, "*" or nothing for any; -2 when it is something else. */
static long long
ss_number_or_any (const char *text)
{
    char *end;
    if (!*text || strcmp (text, "*") == 0)
        return -1;
    unsigned long v = strtoul (text, &end, 0);
    return *end ? -2 : (long long) (v & 0xffffffff);
}

/* One end of a socket: [FAMILY:]ADDRESS[:PORT], with only a port allowed after
   "sport" and "dport". */
static struct ss_filter *
ss_end (struct ss_parse *p, const char *text, int is_source, int is_port)
{
    static const struct { const char *prefix; int family; } families[] = {
        { "unix:", AF_UNIX }, { "link:", AF_PACKET }, { "netlink:", AF_NETLINK },
        { "vsock:", AF_VSOCK }, { "inet:", AF_INET }, { "inet6:", AF_INET6 } };
    struct ss_filter *f = ss_node (is_source ? SSF_SRC : SSF_DST, NULL, NULL);
    for (size_t i = 0; i < sizeof families / sizeof *families; i++)
        if (strncasecmp (text, families[i].prefix, strlen (families[i].prefix)) == 0) {
            text += strlen (families[i].prefix);
            p->prefer = families[i].family;
            p->narrowed = 1;
            break;
        }
    int family = p->prefer;
    f->port = -1;
    if (family == AF_UNIX) {
        f->family = AF_UNIX;
        f->pattern = savestring (text);
        for (char *c = f->pattern; *c; c++)
            *c = TOLOWER (*c);
        return f;
    }
    char *copy = savestring (text), *port = NULL;
    if (family == AF_PACKET || family == AF_NETLINK) {
        f->family = family;
        port = strchr (copy, ':');
        if (port)
            *port++ = 0;
        f->mask = !(!*copy || strcmp (copy, "*") == 0 || is_port);
        if (is_port && !port)
            port = copy;
        if (family == AF_PACKET) {
            f->value = ss_link_protocol (copy);
            if (f->mask && f->value == ~0ull)
                ss_bad_address ();
            if (port && *port && strcmp (port, "*") != 0) {
                f->port = all_digits (port) ? atoi (port) : (int) if_nametoindex (port);
                if (!f->port && !all_digits (port))
                    ss_bad_address ();
            }
        } else {
            int n = 0;
            if (f->mask && !ss_netlink_names (0, copy, &n) && !all_digits (copy))
                ss_bad_address ();
            f->value = all_digits (copy) ? strtoul (copy, NULL, 10) : (unsigned long) n;
            if (port && strcmp (port, "kernel") == 0)
                f->port = 0;
            else if (port && (f->port = ss_number_or_any (port)) == -2)
                ss_bad_address ();
        }
        return f;
    }
    if (family == AF_VSOCK) {
        f->family = family;
        port = strchr (copy, ':');
        if (port)
            *port++ = 0;
        else if (is_port)
            port = copy;
        long long cid = port == copy ? -1 : ss_number_or_any (copy);
        f->port = port ? ss_number_or_any (port) : -1;
        if (cid == -2 || f->port == -2)
            ss_bad_address ();
        f->mask = cid >= 0;
        f->value = cid;
        return f;
    }
    if (is_port) {
        f->port = ss_port_of (copy[0] == ':' ? copy + 1 : copy);
        return f;
    }
    char *address = copy;
    if (copy[0] == '[') {
        char *close = strchr (copy, ']');
        if (!close)
            ss_bad_address ();
        address++;
        *close = 0;
        port = close[1] == ':' ? close + 2 : close + 1;
    } else if ((port = strrchr (copy, ':')))
        *port++ = 0;
    if (port)
        f->port = ss_port_of (port);
    ss_inet_address (f, address, family);
    free (copy);
    return f;
}

static const char *
ss_peek (struct ss_parse *p)
{
    return p->at < p->n ? p->word[p->at] : NULL;
}

enum { SSO_NONE, SSO_EQ, SSO_NE, SSO_LT, SSO_GT, SSO_LE, SSO_GE };

static int
ss_operator (struct ss_parse *p)
{
    static const struct { const char *text; int op; } ops[] = {
        { "=", SSO_EQ }, { "==", SSO_EQ }, { "eq", SSO_EQ }, { "!=", SSO_NE }, { "ne", SSO_NE },
        { "neq", SSO_NE }, { "<", SSO_LT }, { "lt", SSO_LT }, { ">", SSO_GT }, { "gt", SSO_GT },
        { "<=", SSO_LE }, { "le", SSO_LE }, { "leq", SSO_LE }, { ">=", SSO_GE },
        { "ge", SSO_GE }, { "geq", SSO_GE } };
    const char *w = ss_peek (p);
    for (size_t i = 0; w && i < sizeof ops / sizeof *ops; i++)
        if (strcmp (w, ops[i].text) == 0) {
            p->at++;
            return ops[i].op;
        }
    return SSO_NONE;
}

static int
ss_is (const char *w, const char *a, const char *b, const char *c)
{
    return w && (strcmp (w, a) == 0 || strcmp (w, b) == 0 || strcmp (w, c) == 0);
}

/* A word that has a meaning of its own cannot be an address or a port. */
static const char *
ss_value (struct ss_parse *p)
{
    static const char *const own[] = { "(", ")", "!", "not", "|", "||", "or", "&", "&&", "and",
        "src", "dst", "sport", "dport", "dev", "fwmark", "cgroup", "autobound", "=", "==", "eq",
        "!=", "ne", "neq", "<", "lt", ">", "gt", "<=", "le", "leq", ">=", "ge", "geq" };
    const char *w = ss_peek (p);
    if (!w)
        ss_syntax ();
    for (size_t i = 0; i < sizeof own / sizeof *own; i++)
        if (strcmp (w, own[i]) == 0)
            ss_syntax ();
    p->at++;
    return w;
}

static struct ss_filter *ss_expression (struct ss_parse *p);

static struct ss_filter *
ss_negate (struct ss_filter *f, int yes)
{
    return yes ? ss_node (SSF_NOT, f, NULL) : f;
}

/* The operator before a value that can only be equal or not. */
static int
ss_equality (struct ss_parse *p, int may_differ)
{
    int op = ss_operator (p);
    if (op > SSO_NE || (op == SSO_NE && !may_differ))
        ss_syntax ();
    return op == SSO_NE;
}

/* The number of the cgroup of the second hierarchy at PATH: its inode. */
static unsigned long long
ss_cgroup_number (const char *path)
{
    char *full = xmalloc (strlen (path) + 32);
    struct stat st;
    sprintf (full, "/sys/fs/cgroup/%s", path);
    if (stat (full, &st) < 0) {
        fprintf (stderr, "Failed to get cgroup2 ID: %s\nCannot parse cgroup %s.\n",
                 strerror (errno), path);
        exit (1);
    }
    free (full);
    return st.st_ino;
}

static struct ss_filter *
ss_primary (struct ss_parse *p)
{
    const char *w = ss_peek (p);
    if (!w)
        ss_syntax ();
    if (ss_is (w, "!", "not", "not")) {
        p->at++;
        return ss_node (SSF_NOT, ss_primary (p), NULL);
    }
    if (strcmp (w, "(") == 0) {
        p->at++;
        struct ss_filter *f = ss_expression (p);
        if (!ss_peek (p) || strcmp (ss_peek (p), ")") != 0)
            ss_syntax ();
        p->at++;
        return f;
    }
    if (strcmp (w, "src") == 0 || strcmp (w, "dst") == 0) {
        int source = *w == 's';
        p->at++;
        ss_equality (p, 0);
        return ss_end (p, ss_value (p), source, 0);
    }
    if (strcmp (w, "sport") == 0 || strcmp (w, "dport") == 0) {
        int source = *w == 's';
        p->at++;
        int op = ss_operator (p);
        struct ss_filter *f = ss_end (p, ss_value (p), source, 1);
        if (op <= SSO_NE)
            return ss_negate (f, op == SSO_NE);
        /* "<" is "not >=", and ">" is "not <=". */
        int least = op == SSO_GE || op == SSO_LT;
        f->test = source ? (least ? SSF_SPORT_GE : SSF_SPORT_LE)
            : least ? SSF_DPORT_GE : SSF_DPORT_LE;
        return ss_negate (f, op == SSO_LT || op == SSO_GT);
    }
    if (strcmp (w, "dev") == 0) {
        p->at++;
        int not = ss_equality (p, 1);
        struct ss_filter *f = ss_node (SSF_DEV, NULL, NULL);
        w = ss_value (p);
        f->value = all_digits (w) ? strtoul (w, NULL, 10) : if_nametoindex (w);
        if (!f->value && !all_digits (w)) {
            fprintf (stderr, "Cannot parse device.\n");
            exit (1);
        }
        return ss_negate (f, not);
    }
    if (strcmp (w, "fwmark") == 0) {
        p->at++;
        int not = ss_equality (p, 1);
        struct ss_filter *f = ss_node (SSF_MARK, NULL, NULL);
        w = ss_value (p);
        const char *slash = strchr (w, '/');
        char *end;
        f->mask = 0xffffffff;
        f->value = (unsigned) strtoul (w, &end, 0);
        if (end != w && slash) {
            w = slash + 1;
            f->mask = (unsigned) strtoul (w, &end, 0);
        }
        if (end == w) {
            fprintf (stderr, "Cannot parse mark %s.\n", p->word[p->at - 1]);
            exit (1);
        }
        return ss_negate (f, not);
    }
    if (strcmp (w, "cgroup") == 0) {
        p->at++;
        int not = ss_equality (p, 1);
        struct ss_filter *f = ss_node (SSF_CGROUP, NULL, NULL);
        f->value = ss_cgroup_number (ss_value (p));
        return ss_negate (f, not);
    }
    if (strcmp (w, "autobound") == 0) {
        p->at++;
        p->autobound = 1;
        return ss_node (SSF_AUTO, NULL, NULL);
    }
    /* Anything else is read as an address, which cannot stand alone. */
    ss_end (p, ss_value (p), 0, 0);
    ss_syntax ();
    return NULL;
}

/* "and" and "or" bind alike, from the left. */
static struct ss_filter *
ss_expression (struct ss_parse *p)
{
    struct ss_filter *f = ss_primary (p);
    const char *w;
    while ((w = ss_peek (p)) && strcmp (w, ")") != 0) {
        int either = ss_is (w, "or", "|", "||");
        if (either || ss_is (w, "and", "&", "&&"))
            p->at++;
        f = ss_node (either ? SSF_OR : SSF_AND, f, ss_primary (p));
    }
    return f;
}

/* Read the whole expression; NULL when there is none. */
static struct ss_filter *
ss_parse_filter (struct ss_parse *p)
{
    if (!p->n)
        return NULL;
    struct ss_filter *f = ss_expression (p);
    if (p->at < p->n)
        ss_syntax ();
    return f;
}

/* The set of states with this name. */
static unsigned
ss_state_set (const char *name)
{
    static const struct { const char *name; unsigned set; } sets[] = {
        { "established", 1 << SSS_ESTABLISHED }, { "syn-sent", 1 << SSS_SYN_SENT },
        { "syn-recv", 1 << SSS_SYN_RECV }, { "fin-wait-1", 1 << SSS_FIN_WAIT1 },
        { "fin-wait-2", 1 << SSS_FIN_WAIT2 }, { "time-wait", 1 << SSS_TIME_WAIT },
        { "unconnected", 1 << SSS_CLOSE }, { "closed", 1 << SSS_CLOSE },
        { "close", 1 << SSS_CLOSE }, { "close-wait", 1 << SSS_CLOSE_WAIT },
        { "last-ack", 1 << SSS_LAST_ACK }, { "listening", 1 << SSS_LISTEN },
        { "closing", 1 << SSS_CLOSING }, { "bound-inactive", 1 << SSS_BOUND },
        { "all", SSS_ALL }, { "connected", SSS_ALL & ~(1 << SSS_CLOSE | 1 << SSS_LISTEN) },
        { "synchronized", SSS_ALL & ~(1 << SSS_CLOSE | 1 << SSS_LISTEN | 1 << SSS_SYN_SENT) },
        { "bucket", 1 << SSS_SYN_RECV | 1 << SSS_TIME_WAIT },
        { "big", SSS_ALL & ~(1 << SSS_SYN_RECV | 1 << SSS_TIME_WAIT) } };
    for (size_t i = 0; i < sizeof sets / sizeof *sets; i++)
        if (strcasecmp (name, sets[i].name) == 0)
            return sets[i].set;
    fprintf (stderr, "ss: wrong state name: %s\n", name);
    exit (255);
}

/* ---- the test of one record ---- */

static int
ss_same_bits (const unsigned char *a, const unsigned char *b, int bits)
{
    if (memcmp (a, b, bits / 8) != 0)
        return 0;
    return bits % 8 == 0 || !((a[bits / 8] ^ b[bits / 8]) >> (8 - bits % 8));
}

static int
ss_end_matches (const struct ss_filter *f, const struct ss_record *s, int source)
{
    long long port = source ? s->lport : s->rport;
    int inet = f->family == AF_INET || f->family == AF_INET6;
    if (s->family == AF_UNIX && !inet) {
        if (f->family != AF_UNIX)
            return 0;
        /* The kernel tells the peer's inode, not its name. */
        const char *name = source && s->name ? s->name : "";
        return fnmatch (f->pattern, name, FNM_CASEFOLD) == 0;
    }
    if (f->port != -1 && f->port != port)
        return 0;
    if (inet && s->family != AF_INET && s->family != AF_INET6) {
        /* As in Debian, what the socket has instead of an address is compared:
           a protocol number or nothing, and never anything when it has a name. */
        if (s->family == AF_UNIX && source && s->name)
            return f->bits == 0;
        unsigned char instead[16] = { 0 };
        if (s->family == AF_VSOCK)
            memcpy (instead, source ? &s->src_cid : &s->dst_cid, 4);
        else if (source && s->family != AF_UNIX)
            memcpy (instead, &s->number, 4);
        return ss_same_bits (instead, f->address, f->bits);
    }
    if (s->family == AF_PACKET || s->family == AF_NETLINK)
        return !f->mask || (source && f->value == (unsigned) s->number);
    if (s->family == AF_VSOCK)
        return !f->mask || f->value == (source ? s->src_cid : s->dst_cid);
    if (!inet)
        return 1;
    static const unsigned char mapped[12] = { [10] = 255, [11] = 255 };
    const unsigned char *a = source ? s->src : s->dst;
    if (s->family == f->family)
        return ss_same_bits (a, f->address, f->bits);
    return s->family == AF_INET6 && memcmp (a, mapped, 12) == 0
        && ss_same_bits (a + 12, f->address, f->bits);
}

/* Whether the kernel hands out this port. */
static int
ss_port_is_local (int port)
{
    static int low = -1, high;
    if (low < 0) {
        FILE *fp = fopen ("/proc/sys/net/ipv4/ip_local_port_range", "r");
        if (!fp || fscanf (fp, "%d %d", &low, &high) != 2)
            low = high = 0;
        if (fp)
            fclose (fp);
    }
    return low && port >= low && port <= high;
}

/* The kernel also calls the port chosen on the socket of an accepted connection. */
static int
ss_was_chosen (const struct ss_dump *d, const struct ss_record *s)
{
    if (s->family == AF_UNIX)
        return ss_name_chosen (s->name);
    if (s->family == AF_PACKET)
        return s->number == 0 && s->ifindex == 0;
    if ((s->family == AF_INET || s->family == AF_INET6) && ss_port_is_local (s->lport))
        for (size_t i = 0; i < d->chosen_n; i++)
            if (d->chosen[i] == s->cookie)
                return 1;
    return 0;
}

static int
ss_passes (const struct ss_filter *f, const struct ss_dump *d, const struct ss_record *s)
{
    if (!f)
        return 1;
    switch (f->test) {
    case SSF_AND: return ss_passes (f->a, d, s) && ss_passes (f->b, d, s);
    case SSF_OR: return ss_passes (f->a, d, s) || ss_passes (f->b, d, s);
    case SSF_NOT: return !ss_passes (f->a, d, s);
    case SSF_SRC: return ss_end_matches (f, s, 1);
    case SSF_DST: return ss_end_matches (f, s, 0);
    case SSF_SPORT_GE: return s->lport >= f->port;
    case SSF_SPORT_LE: return s->lport <= f->port;
    case SSF_DPORT_GE: return s->rport >= f->port;
    case SSF_DPORT_LE: return s->rport <= f->port;
    case SSF_DEV: return (unsigned long long) s->ifindex == f->value;
    case SSF_MARK: return ((s->family == AF_INET || s->family == AF_INET6
                            ? ss_word (s, INET_DIAG_MARK, 0) : 0) & f->mask) == f->value;
    case SSF_CGROUP: return (s->family == AF_INET || s->family == AF_INET6)
            && s->attr[INET_DIAG_CGROUP_ID].len >= 8
            && ss_u64 (s->attr[INET_DIAG_CGROUP_ID].data) == f->value;
    case SSF_AUTO: return ss_was_chosen (d, s);
    }
    return 0;
}

#endif
