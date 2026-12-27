/* SPDX-License-Identifier: MIT */
/* mtr-tiny compatible path statistics. Each outstanding request owns its
   socket, so Linux's extended error queue also identifies the hop. */
#include <config.h>
#include "loadables.h"
#include <limits.h>
#include <ctype.h>
#include <math.h>
#include <locale.h>
#include <net/if.h>
#include <poll.h>
#include <resolv.h>
#include <stdarg.h>
#include <stdint.h>
#include <termios.h>
#include <sys/ioctl.h>
#include "gnu-longopt.h"
#include "run-apart.h"
#include "trace-net.h"

enum { DISPLAY_MODE = 300, MAX_HOP = 255, MTR_HISTORY = 200 };
static const struct bos_longopt options[] = {
    {"filename",1,'F'}, {"udp",0,'u'}, {"tcp",0,'T'}, {"sctp",0,'S'},
    {"interface",1,'I'}, {"address",1,'a'}, {"first-ttl",1,'f'}, {"max-ttl",1,'m'},
    {"max-unknown",1,'U'}, {"port",1,'P'}, {"localport",1,'L'}, {"psize",1,'s'},
    {"bitpattern",1,'B'}, {"interval",1,'i'}, {"gracetime",1,'G'}, {"tos",1,'Q'},
    {"mpls",0,'e'}, {"timeout",1,'Z'}, {"mark",1,'M'}, {"report",0,'r'},
    {"report-wide",0,'w'}, {"report-cycles",1,'c'}, {"json",0,'j'}, {"xml",0,'x'},
    {"csv",0,'C'}, {"raw",0,'l'}, {"split",0,'p'}, {"curses",0,'t'},
    {"displaymode",1,DISPLAY_MODE}, {"no-dns",0,'n'}, {"show-ips",0,'b'},
    {"order",1,'o'}, {"ipinfo",1,'y'}, {"aslookup",0,'z'}, {"help",0,'h'},
    {"version",0,'v'}, {0}
};
static const char usage[] =
    "\nUsage:\n mtr [options] hostname\n\n"
    " -4, -6                  Restrict the address family\n"
    " -F, --filename FILE     Take destinations from FILE or - for stdin\n"
    " -u, --udp               Probe with UDP datagrams\n"
    " -T, --tcp               Try TCP connections\n"
    " -S, --sctp              Try SCTP associations\n"
    " -I, --interface NAME    Send through NAME\n"
    " -a, --address ADDRESS   Choose a source address\n"
    " -f, --first-ttl N       Begin at hop N\n"
    " -m, --max-ttl N         Stop at hop N\n"
    " -U, --max-unknown N     Limit unanswered hops\n"
    " -P, --port N            Set destination port\n"
    " -L, --localport N       Bind UDP port N\n"
    " -s, --psize BYTES       Request this packet length\n"
    " -B, --bitpattern N      Fill data with byte N\n"
    " -i, --interval SEC      Time between rounds\n"
    " -G, --gracetime SEC     Allow late replies for SEC seconds\n"
    " -Q, --tos N             Set traffic class\n"
    " -e, --mpls              Enable label display\n"
    " -Z, --timeout SEC       Limit probe lifetime\n"
    " -M, --mark N            Apply socket mark N\n"
    " -r, --report            Print final statistics\n"
    " -w, --report-wide       Fit report to names\n"
    " -c, --report-cycles N   Run N rounds\n"
    " -j, --json              Write a JSON document\n"
    " -x, --xml               Write an XML document\n"
    " -C, --csv               Write CSV records\n"
    " -l, --raw               Log individual probes\n"
    " -p, --split             Print incremental rows\n"
    " -t, --curses            Refresh a terminal screen\n"
    "     --displaymode N     Start in table (0) or history (1, 2) view\n"
    " -n, --no-dns            Use numeric addresses\n"
    " -b, --show-ips          Include addresses with names\n"
    " -o, --order FIELDS      Arrange statistics by letter\n"
    " -y, --ipinfo N          Choose address detail 0 through 4\n"
    " -z, --aslookup          Include autonomous systems\n"
    " -h, --help              List options\n"
    " -v, --version           Print release number\n";

static struct {
    int mode, family, proto, first, max, unknown, port, local, size, pattern, tos, mark;
    int count, limited, numeric, both, info, display, mpls, wide, timeout;
    double interval, grace;
    const char *device, *address, *order, *dst;
    char **hosts;
    size_t nhost;
    char src[256], local_ip[128], stamp[64];
    union tn_address to, from;
} cfg = { .mode='t', .first=1, .max=30, .unknown=5, .size=64, .count=10,
          .interval=1, .grace=5, .timeout=10, .info=-1, .order="LS NABWV" };

static void __attribute__((noreturn,format(printf,1,2)))
fail (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    fputs ("mtr: ", stderr);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
    _exit (1);
}

static void
add_host (const char *s)
{
    if (cfg.nhost == 65536) fail ("too many hosts");
    if (cfg.nhost % 64 == 0)
        cfg.hosts = xrealloc (cfg.hosts, (cfg.nhost + 64) * sizeof *cfg.hosts);
    cfg.hosts[cfg.nhost++] = savestring (s);
}

static void
read_hosts (const char *path)
{
    FILE *f = strcmp (path, "-") ? fopen (path, "r") : stdin;
    if (!f) fail ("open %s: %s", path, strerror (errno));
    char line[4096];
    while (fgets (line, sizeof line, f)) {
        line[strcspn (line, "\r\n")] = 0;
        char *s = line;
        while (isspace ((unsigned char)*s)) ++s;
        size_t n = strlen (s);
        while (n && isspace ((unsigned char)s[n-1])) s[--n] = 0;
        add_host (s);
    }
    if (f != stdin) fclose (f);
}

static const char codes[] = " LDRSNBAWVGJMXI";
static const char *const titles[] = {
    " ", "Loss%", "Drop", "Rcv", "Snt", "Last", "Best", "Avg", "Wrst",
    "StDev", "Gmean", "Jttr", "Javg", "Jmax", "Jint"
};

static int
valid_order (const char *s, int complain)
{
    if (strlen (s) > 20) {
        if (complain) fail ("Too many fields: %s", s);
        return 0;
    }
    for (; *s; ++s)
        if (!strchr (codes, *s)) {
            if (complain) fail ("Unknown field identifier: %c", *s);
            return 0;
        }
    return 1;
}

static int
number (const char *s)
{
    char *end;
    errno = 0;
    long n = strtol (s, &end, 10);
    if (errno || end == s || *end || n < 0 || n > INT_MAX)
        fail ("invalid argument: '%s'", s);
    return n;
}

static void
parse (int argc, char **argv)
{
    WORD_LIST *words = NULL;
    while (argc) words = make_word_list (make_bare_word (argv[--argc]), words);
    bos_getopt g;
    bos_getopt_init (&g, "mtr", "F:46uTSI:a:f:m:U:P:L:s:B:i:G:Q:eZ:M:rwc:jxClptnbo:y:zhv", options, words);
    g.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *s = g.optarg;
        int n = 0;
        if (c == DISPLAY_MODE || (c < 256 && strchr ("fmUPLsBQZMcy", c)))
            n = number (s);
        switch (c) {
        case 'h': case '?':
            fputs (usage, c == 'h' ? stdout : stderr);
            fflush (stdout);
            _exit (c == '?');
        case 'v': puts ("mtr 0.95"); fflush (stdout); _exit (0);
        case 'F': read_hosts (s); break;
        case '4': case '6': cfg.family = c == '4' ? AF_INET : AF_INET6; break;
        case 'u': case 'S': case 'T':
            if (cfg.proto) fail ("-u , -T and -S are mutually exclusive");
            cfg.proto = c;
            break;
        case 'I': cfg.device = s; break;
        case 'a': cfg.address = s; break;
        case 'm': case 'f':
            if (c == 'm') cfg.max = n < 1 ? 1 : n > MAX_HOP ? MAX_HOP : n;
            else cfg.first = n < 1 ? 1 : n;
            if (cfg.first > cfg.max) cfg.first = cfg.max;
            break;
        case 'U': cfg.unknown = n; break;
        case 'P': case 'L':
            if (n < (c == 'L' ? 1024 : 1) || n > 65535) fail ("Illegal port number: %d", n);
            if (c == 'P') cfg.port = n;
            else cfg.local = n;
            break;
        case 's': cfg.size = n; break;
        case 'B': cfg.pattern = n; break;
        case 'Q': cfg.tos = n > 255 ? 0 : n; break;
        case 'Z': cfg.timeout = n; break;
        case 'M': cfg.mark = n; break;
        case 'e': cfg.mpls = 1; break;
        case 'i': case 'G': {
            char *end;
            double v = strtod (s, &end);
            if (*end || end == s || !isfinite (v)) fail ("invalid argument: '%s'", s);
            if (v <= 0) fail ("wait time must be positive");
            if (c == 'i' && getuid () && v < 1)
                fail ("non-root users cannot request an interval < 1.0 seconds");
            if (c == 'i') cfg.interval = v;
            else cfg.grace = v;
            break;
        }
        case 'w': cfg.wide = 1; cfg.mode = 'r'; break;
        case 'r': case 'j': case 'x': case 'C': case 'l': case 'p': case 't':
            cfg.mode = c; break;
        case 'c': cfg.count = n; cfg.limited = 1; break;
        case DISPLAY_MODE:
            if (n > 2) fail ("value out of range (0 - 2): %d", n);
            cfg.display = n; break;
        case 'n': cfg.numeric = 1; break;
        case 'b': cfg.both = 1; break;
        case 'o': valid_order (s, 1); cfg.order = s; break;
        case 'z': case 'y':
            if (n > 4) fail ("value %d out of range (0 - 4)", n);
            cfg.info = n; break;
        }
    }
    for (int i = 0; i < g.noperands; ++i) add_host (g.operands[i]);
    bos_getopt_free (&g);
    /* Option strings live in the command child's word list. */
}

struct hop {
    union tn_address peer;
    char ip[128], name[NI_MAXHOST], label[NI_MAXHOST+140];
    int sent, got, last, best, worst, jitter, peak;
    double mean, variance, logsum, jsum, inter;
    int history[MTR_HISTORY], labels;
    uint32_t stack[8];
    char detail[64];
    int detail_type;
};
static struct hop *hops;
static int last_hop, reached;
static time_t started;

/* The address detail service returns a pipe-separated DNS TXT record.
   IPv6 lookups use the high 64 bits, in reverse nibble order. */
static void
ip_detail (struct hop *h)
{
    if (cfg.info < 0 || h->detail_type == cfg.info+1) return;
    h->detail_type = cfg.info+1;
    strcpy (h->detail, cfg.info ? "???" : "AS???");
    if (!h->got) return;
    char query[128];
    if (h->peer.sa.sa_family == AF_INET6) {
        const unsigned char *ip = h->peer.in6.sin6_addr.s6_addr;
        for (int i = 0; i < 8; ++i)
            snprintf (query+i*4, 5, "%x.%x.", ip[7-i]&15, ip[7-i]>>4);
        strcpy (query+32, "origin6.asn.cymru.com");
    } else {
        const unsigned char *ip = (const unsigned char *)&h->peer.in.sin_addr;
        snprintf (query, sizeof query, "%u.%u.%u.%u.origin.asn.cymru.com", ip[3],ip[2],ip[1],ip[0]);
    }
    unsigned char reply[2048];
    int n = res_query (query, 1, 16, reply, sizeof reply);
    if (n < 12 || n > (int)sizeof reply || reply[4] || reply[5] != 1) return;
    int pos = 12;
    for (int record = 0; pos < n; ++record) {
        while (pos < n && reply[pos] && reply[pos] < 64) pos += 1 + reply[pos];
        if (pos >= n || (reply[pos] && reply[pos] < 192)) return;
        pos += reply[pos] ? 2 : 1;
        if (!record) { pos += 4; continue; }
        if (pos+10 > n) return;
        int type = reply[pos]*256 + reply[pos+1], len = reply[pos+8]*256 + reply[pos+9];
        pos += 10;
        if (pos+len > n) return;
        if (type != 16) { pos += len; continue; }
        if (!len || reply[pos] >= len) return;
        char txt[256];
        memcpy (txt, reply+pos+1, reply[pos]);
        txt[reply[pos]] = 0;
        char *part = txt;
        for (int k = 0; k < cfg.info; k++) {
            part = strchr (part, '|');
            if (!part) return;
            part++;
        }
        while (*part == ' ') part++;
        size_t size = strcspn (part, "|");
        while (size && part[size-1] == ' ') size--;
        for (size_t j = 0; j < size; j++)
            if ((unsigned char)part[j] < 32 || (unsigned char)part[j] > 126) return;
        if (size) snprintf (h->detail, sizeof h->detail, "%s%.*s", cfg.info ? "" : "AS",
                            (int)(size > 60 ? 60 : size), part);
        return;
    }
}

static void
label (struct hop *h)
{
    if (!h->got) strcpy (h->label, "???");
    else if (cfg.numeric || !*h->name) strcpy (h->label, h->ip);
    else if (cfg.both) snprintf (h->label, sizeof h->label, "%s (%s)", h->name, h->ip);
    else strcpy (h->label, h->name);
}

static double
value (const struct hop *h, char c)
{
    switch (c) {
    case 'L': return h->sent ? 100.0 * (h->sent - h->got) / h->sent : 0;
    case 'D': return h->sent - h->got;
    case 'R': return h->got;
    case 'S': return h->sent;
    case 'N': return h->last / 1000.;
    case 'B': return h->best / 1000.;
    case 'A': return floor (h->mean) / 1000.;
    case 'W': return h->worst / 1000.;
    case 'V': return h->got < 2 ? 0 : floor (sqrt (h->variance / (h->got-1))) / 1000.;
    case 'G': return h->got ? floor (exp (h->logsum / h->got) + 1e-6) / 1000. : 0;
    case 'J': return h->jitter / 1000.;
    case 'M': return h->got ? floor (h->jsum / h->got) / 1000. : 0;
    case 'X': return h->peak / 1000.;
    case 'I': return floor (h->inter) / 1000.;
    default: return 0;
    }
}

static int
field_width (char c)
{
    return c == ' ' ? 1 : strchr ("DJMXI", c) ? 5 : 6;
}

static void
fields (const struct hop *h, int mode)
{
    for (const char *p = cfg.order; *p; p++) {
        char c = *p;
        const char *title = titles[strchr (codes, c) - codes];
        int w = field_width (c);
        if (!h) {
            if (mode == 'C') printf ("%s,", title);
            else printf ("%*s", w, title);
            continue;
        }
        double v = value (h, c);
        int integer = strchr (" DRS", c) != NULL;
        if (mode == 'C') {
            printf (integer ? ",%.0f" : ",%.2f", v);
            continue;
        }
        if (c == ' ') {
            if (mode != 'j' && mode != 'x') putchar (' ');
            continue;
        }
        if (mode == 'j') {
            if (memchr (cfg.order, c, p - cfg.order)) continue;
            printf (",\n                \"%s\": ", title);
            if (integer) printf ("%.0f", v);
            else {
                char buf[64];
                snprintf (buf, sizeof buf, "%.3f", v);
                size_t n = strlen (buf);
                while (n > 2 && buf[n-1] == '0' && buf[n-2] != '.') buf[--n] = 0;
                fputs (buf, stdout);
            }
            continue;
        }
        if (c == 'L') title = "Loss";
        if (mode == 'x') printf ("        <%s>", title);
        if (c == 'L' && v >= 100 && mode != 'x') printf ("%6.1f", v);
        else if (c == 'L') printf ("%5.1f%%", v);
        else printf (integer ? "%*.0f" : "%*.1f", w, v);
        if (mode == 'x') printf ("</%s>\n", title);
    }
}

static void
quoted (const char *s, int xml)
{
    putchar ('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (xml && *p == '&') fputs ("&amp;", stdout);
        else if (xml && *p == '<') fputs ("&lt;", stdout);
        else if (xml && *p == '"') fputs ("&quot;", stdout);
        else if (*p < 32) {
            if (!xml) printf ("\\u%04x", *p);
        } else {
            if (!xml && (*p == '"' || *p == '\\')) putchar ('\\');
            putchar (*p);
        }
    }
    putchar ('"');
}

static void
print_labels (const struct hop *h)
{
    for (int j = 0; j < h->labels; j++) {
        uint32_t word = h->stack[j];
        printf ("     [MPLS: Lbl %u TC %u S %u TTL %u]\n", word>>12, (word>>9)&7,
                (word>>8)&1, word&255);
    }
}

static void
report (void)
{
    char pattern[32];
    if (cfg.pattern > 255) strcpy (pattern, "rand(0x00-FF)");
    else snprintf (pattern, sizeof pattern, "0x%02X", cfg.pattern);
    int mode = cfg.mode, end = reached ? reached : last_hop;
    static const int widths[] = {9, 19, 4, 8, 11};
    int extra = cfg.info < 0 ? 0 : widths[cfg.info];
    int width = cfg.wide ? 6 + extra + strlen (cfg.src) : 33;
    for (int i = cfg.first; i <= end; ++i) {
        label (&hops[i]);
        int len = 6 + extra + strlen (hops[i].label);
        if (cfg.wide && len > width) width = len;
    }
    if (mode == 'C' && end < cfg.first) return;
    if (mode == 'C' && cfg.info != 0) extra = 0;
    switch (mode) {
    case 'r':
        printf ("HOST: %-*s", width-6, cfg.src);
        fields (NULL, mode);
        putchar ('\n');
        break;
    case 'j':
        printf ("{\n    \"report\": {\n        \"mtr\": {\n            \"src\": ");
        quoted (cfg.src, 0);
        printf (",\n            \"dst\": ");
        quoted (cfg.dst, 0);
        printf (",\n            \"tos\": %d,\n            \"tests\": %d,\n"
                "            \"psize\": \"%d\",\n            \"bitpattern\": \"%s\"\n"
                "        },\n        \"hubs\": [", cfg.tos, cfg.count, cfg.size, pattern);
        break;
    case 'x':
        printf ("<?xml version=\"1.0\"?>\n<MTR SRC=");
        quoted (cfg.src, 1);
        printf (" DST=");
        quoted (cfg.dst, 1);
        printf (" TOS=\"0x%X\" PSIZE=\"%d\" BITPATTERN=\"%s\" TESTS=\"%d\">\n",
                cfg.tos, cfg.size, pattern, cfg.count);
        break;
    case 'C':
        printf ("Mtr_Version,Start_Time,Status,Host,Hop,Ip,%s", extra ? "Asn," : "");
        fields (NULL, mode);
        putchar ('\n');
        break;
    default: return;
    }
    for (int i = cfg.first; i <= end; i++) {
        struct hop *h = &hops[i];
        if (mode == 'r' || ((mode == 'j' || mode == 'C') && !cfg.info)) ip_detail (h);
        if (mode == 'r') {
            char row[NI_MAXHOST+300];
            if (extra) snprintf (row, sizeof row, " %2d. %-*s%s", i, extra, h->detail, h->label);
            else snprintf (row, sizeof row, " %2d.|-- %s", i, h->label);
            printf ("%-*.*s", width, cfg.wide ? (int)sizeof row : width, row);
        } else if (mode == 'C') {
            printf ("MTR.0.95,%lld,OK,%s,%d,%s", (long long)started, cfg.dst, i, h->label);
            if (extra) printf (",%s", h->detail);
        } else if (mode == 'x') {
            printf ("    <HUB COUNT=\"%d\" HOST=", i);
            quoted (h->label, 1);
            puts (">");
        } else {
            if (i > cfg.first) putchar (',');
            printf ("\n            {\n                \"count\": %d,\n                \"host\": ", i);
            quoted (h->label, 0);
            if (cfg.info == 0) {
                printf (",\n                \"ASN\": ");
                quoted (h->detail, 0);
            }
        }
        fields (h, mode);
        if (mode == 'j') printf ("\n            }");
        else if (mode == 'x') puts ("    </HUB>");
        else putchar ('\n');
        if (mode == 'r' && cfg.mpls) print_labels (h);
    }
    if (mode == 'j') {
        if (end >= cfg.first) printf ("\n        ");
        puts ("]\n    }\n}");
    } else if (mode == 'x') puts ("</MTR>");
    fflush (stdout);
}

static int
destination (void)
{
    struct addrinfo hints = { .ai_family = cfg.family, .ai_socktype = SOCK_DGRAM }, *list;
    int err = getaddrinfo (cfg.dst, NULL, &hints, &list);
    if (err) {
        unsigned char buf[16];
        int mismatch = (cfg.family == AF_INET && inet_pton (AF_INET6, cfg.dst, buf) == 1)
            || (cfg.family == AF_INET6 && inet_pton (AF_INET, cfg.dst, buf) == 1);
        fprintf (stderr, "mtr: Failed to resolve host: %s: %s\n", cfg.dst,
                 mismatch ? "Address family for hostname not supported" : bos_gai_text (err));
        return 0;
    }
    memset (&cfg.to, 0, sizeof cfg.to);
    memcpy (&cfg.to, list->ai_addr, list->ai_addrlen);
    freeaddrinfo (list);
    int af = cfg.to.sa.sa_family;
    if (cfg.device && !if_nametoindex (cfg.device)) fail ("no such interface");
    int fd = socket (af, SOCK_DGRAM, 0);
    if (fd < 0) fail ("udp socket: %s", strerror (errno));
    if (cfg.address) {
        hints.ai_family = af;
        hints.ai_flags = AI_NUMERICHOST;
        if (getaddrinfo (cfg.address, NULL, &hints, &list)) fail ("invalid local address");
        if (bind (fd, list->ai_addr, list->ai_addrlen)) fail ("invalid local address");
        freeaddrinfo (list);
    }
    tn_set_port (&cfg.to, cfg.port ? cfg.port : 80);
    if (connect (fd, &cfg.to.sa, tn_size (&cfg.to)))
        fail ("udp socket connect failed: %s", strerror (errno));
    socklen_t len = sizeof cfg.from;
    if (getsockname (fd, &cfg.from.sa, &len)) fail ("getsockname: %s", strerror (errno));
    close (fd);
    tn_set_port (&cfg.from, 0);
    tn_text (&cfg.from, cfg.local_ip, sizeof cfg.local_ip);
    return 1;
}

struct probe {
    int fd, ttl, seq, stream, slot;
    double when;
    int protocol, target, raw;
    unsigned source;
};
enum { WINDOW = 512 };
static struct probe pending[WINDOW];
static int active, serial;

static void
split_row (int i, const char *name)
{
    struct hop *h = &hops[i];
    printf ("%d %s", i, name);
    if (cfg.both) printf (" %s", h->ip);
    printf (" %d %d %d %d %d %d\n", (int)value (h,'L'), h->got, h->sent,
            h->best/1000, (int)value (h,'A'), h->worst/1000);
    fflush (stdout);
}

static void
answer (struct probe *p, const union tn_address *peer, double when)
{
    int i = p->ttl;
    struct hop *h = &hops[i];
    int us = (int)fmin (INT_MAX, fmax (1, (when - p->when)*1e6));
    if (i > last_hop) last_hop = i;
    if (tn_same_host (peer, &cfg.to) && (!reached || i < reached)) reached = i;
    int fresh = !h->got || !tn_same_host (&h->peer, peer);
    if (fresh) {
        h->detail_type = 0;
        h->peer = *peer;
        tn_text (peer, h->ip, sizeof h->ip);
        *h->name = 0;
        if (!cfg.numeric) tn_name (peer, h->name, sizeof h->name);
    }
    if (cfg.mode == 'l') {
        if (fresh) printf ("h %d %s\nh %d %s\n", i-1,h->ip,i-1,h->ip);
        if (fresh && *h->name && i > cfg.first) printf ("d %d %s\n", i-1,h->name);
        printf ("p %d %d %d\n", i-1, us, p->seq);
        fflush (stdout);
    }
    h->jitter = h->got ? abs (us - h->last) : 0;
    h->jsum += h->jitter;
    h->inter += h->jitter - h->inter/16;
    if (h->jitter > h->peak) h->peak = h->jitter;
    if (!h->got || us < h->best) h->best = us;
    if (us > h->worst) h->worst = us;
    h->history[p->slot] = h->last = us;
    double delta = us - h->mean;
    h->mean += delta / ++h->got;
    h->variance += delta * (us - h->mean);
    h->logsum += log (us);
    if (cfg.mode == 'p' && (!reached || i <= reached)) {
        if (fresh && *h->name) split_row (i, h->ip);
        split_row (i, *h->name ? h->name : h->ip);
    }
}

/* SCTP does not deliver TTL errors through IP_RECVERR on every kernel.
   Match the quoted IP destination, transport protocol and socket port.
   The full ICMP message also carries the optional RFC 4950 label stack. */
static int
icmp_notice (int fd)
{
    unsigned char buf[4096];
    union tn_address peer;
    socklen_t len = sizeof peer;
    ssize_t n = recvfrom (fd, buf, sizeof buf, MSG_DONTWAIT, &peer.sa, &len);
    if (n < 8) return -1;
    int v6 = cfg.to.sa.sa_family == AF_INET6;
    int off = v6 ? 0 : (buf[0] & 15)*4;
    if (n < off + 8 + (v6 ? 48 : 28)) return -1;
    const unsigned char *icmp = buf+off, *ip = icmp+8;
    if (icmp[0] != (v6 ? 3 : 11) && icmp[0] != (v6 ? 1 : 3)) return -1;
    if ((ip[0] >> 4) != (v6 ? 6 : 4)) return -1;
    if (v6 ? memcmp (ip+24, &cfg.to.in6.sin6_addr, 16) :
             memcmp (ip+16, &cfg.to.in.sin_addr, 4)) return -1;
    int ihl = v6 ? 40 : (ip[0]&15)*4;
    if (ihl < 20 || n < off+8+ihl+8) return -1;
    const unsigned char *transport = ip+ihl;
    int protocol = ip[v6 ? 6 : 9];
    int echo = protocol == (v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    unsigned port = echo ? transport[4]*256 + transport[5] : transport[0]*256 + transport[1];
    for (int k = 0; k < active; ++k) {
        struct probe *p = &pending[k];
        if (protocol != p->protocol || port != p->source) continue;
        if (echo && p->seq != transport[6]*256+transport[7]) continue;
        if (!echo && p->target != transport[2]*256+transport[3]) continue;
        struct hop *h = &hops[p->ttl];
        int quoted_size = v6 ? icmp[4]*8 : icmp[5]*4;
        int ext = off + 8 + (quoted_size ? quoted_size : 128);
        if (cfg.mpls && n >= ext+12 && (buf[ext] >> 4) == 2) {
            for (int pos = ext+4; pos+4 <= n; ) {
                int size = buf[pos]*256 + buf[pos+1];
                if (size < 4 || pos+size > n) break;
                if (buf[pos+2] == 1 && buf[pos+3] == 1) {
                    h->labels = 0;
                    for (int j = pos+4; j+4 <= pos+size && h->labels < 8; j += 4) {
                        uint32_t word;
                        memcpy (&word, buf+j, 4);
                        h->stack[h->labels++] = ntohl (word);
                    }
                }
                pos += size;
            }
        }
        answer (p, &peer, tn_now ());
        return k;
    }
    return -1;
}

static void
discard (int k)
{
    close (pending[k].fd);
    pending[k] = pending[--active];
}

static int
send_probe (int ttl)
{
    int af = cfg.to.sa.sa_family, v6 = af == AF_INET6;
    int stream = cfg.proto == 'T' || cfg.proto == 'S';
    int proto = cfg.proto == 'u' ? IPPROTO_UDP : cfg.proto == 'T' ? IPPROTO_TCP :
        cfg.proto == 'S' ? IPPROTO_SCTP : v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    int fd = socket (af, (stream ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK, proto);
    /* A new network namespace may disable datagram ping sockets. */
    int raw = fd < 0 && !cfg.proto && (errno == EACCES || errno == EPROTONOSUPPORT);
    if (raw) fd = socket (af, SOCK_RAW | SOCK_NONBLOCK, proto);
    if (fd < 0) return -1;
    tn_want_details (fd, af);
    tn_set_ttl (fd, af, ttl);
    if (cfg.tos) setsockopt (fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS,
                             &cfg.tos, sizeof cfg.tos);
    if (cfg.mark) setsockopt (fd, SOL_SOCKET, SO_MARK, &cfg.mark, sizeof cfg.mark);
    if (cfg.device && setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, cfg.device, strlen (cfg.device)+1))
        goto bad;
    union tn_address from = cfg.from, to = cfg.to;
    if (cfg.proto == 'u') {
        tn_set_port (&to, cfg.port ? cfg.port : serial);
        if (cfg.local) {
            int on = 1;
            setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
            tn_set_port (&from, cfg.local);
        }
    }
    if ((cfg.address || (cfg.proto == 'u' && cfg.local)) && bind (fd, &from.sa, tn_size (&from)))
        goto bad;
    if (active == WINDOW) discard (0);
    struct probe *p = &pending[active];
    struct hop *h = &hops[ttl];
    *p = (struct probe){fd, ttl, serial, stream, h->sent % MTR_HISTORY, tn_now (), proto, tn_port (&to), raw, 0};
    if (++serial > 65535) serial = 33000;
    if (cfg.mode == 'l') {
        printf ("x %d %d\n", ttl-1, p->seq);
        fflush (stdout);
    }
    if (raw) tn_set_port (&to, 0);
    if (connect (fd, &to.sa, tn_size (&to)) && errno != EINPROGRESS) goto bad;
    if (!stream) {
        unsigned char packet[9044];
        int size = cfg.size - (v6 ? 40 : 20) - (cfg.proto ? 8 : 0);
        if (size < 8) size = 8;
        memset (packet, cfg.pattern > 255 ? rand () & 255 : cfg.pattern, size);
        if (!cfg.proto) {
            memset (packet, 0, 8);
            packet[0] = v6 ? 128 : 8;
            packet[6] = p->seq >> 8;
            packet[7] = p->seq & 255;
            if (raw) {
                p->source = getpid () & 65535;
                packet[4] = p->source >> 8;
                packet[5] = p->source & 255;
                if (!v6) {
                    unsigned sum = 0;
                    for (int i = 0; i < size; i += 2)
                        sum += packet[i]*256 + (i+1 < size ? packet[i+1] : 0);
                    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
                    packet[2] = (~sum >> 8) & 255;
                    packet[3] = ~sum & 255;
                }
            }
        }
        if (send (fd, packet, size, 0) < 0) goto bad;
    }
    socklen_t len = sizeof from;
    if (!raw && !getsockname (fd, &from.sa, &len)) p->source = tn_port (&from);
    h->history[p->slot] = -1;
    h->sent++;
    active++;
    return 0;
bad:
    close (fd);
    return -1;
}

static void
receive_probe (int k)
{
    struct probe *p = &pending[k];
    struct tn_message m;
    if (p->raw) {
        int v6 = cfg.to.sa.sa_family == AF_INET6;
        int error = tn_receive (p->fd, 1, &m) >= 0;
        if (!error && tn_receive (p->fd, 0, &m) < 0) return;
        if (m.size < 8 || (error && !tn_is_icmp (&m))) return;
        int off = !v6 && (m.data[0] >> 4) == 4 ? (m.data[0]&15)*4 : 0;
        if (m.size < off+8) return;
        unsigned char *echo = m.data + off;
        if (echo[0] != (v6 ? (error ? 128 : 129) : (error ? 8 : 0)) ||
            echo[4]*256u + echo[5] != p->source || echo[6]*256 + echo[7] != p->seq) return;
        answer (p, error ? &m.from : &m.peer, m.when);
    } else if (tn_receive (p->fd, 1, &m) >= 0 && tn_is_icmp (&m))
        answer (p, &m.from, m.when);
    else if (p->stream) {
        int err = 0;
        socklen_t len = sizeof err;
        if (!getsockopt (p->fd, SOL_SOCKET, SO_ERROR, &err, &len) && (!err || err == ECONNREFUSED))
            answer (p, &cfg.to, tn_now ());
    } else if (tn_receive (p->fd, 0, &m) >= 0)
        answer (p, &m.peer, m.when);
    discard (k);
}

static volatile sig_atomic_t stopped;
static struct termios saved;
static int raw_input, plain, paused, offset, help_screen, editing, keylen;
static char entry[64], custom[21];

static void
on_signal (int sig)
{
    stopped = sig;
}

static void
terminal_start (void)
{
    const char *term = getenv ("TERM");
    char path[512];
    int known = 0;
    if (term && *term && !strchr (term, '/') && strlen (term) < 256) {
        const char *dirs[] = {"/etc/terminfo", "/lib/terminfo", "/usr/share/terminfo", NULL};
        for (int i = 0; dirs[i]; ++i) {
            snprintf (path, sizeof path, "%s/%c/%s", dirs[i], *term, term);
            if (!access (path, R_OK)) known = 1;
        }
        /* Standalone images need not contain the terminfo database. */
        if (!strncmp (term, "xterm", 5) || !strncmp (term, "screen", 6) ||
            !strncmp (term, "tmux", 4) || !strcmp (term, "linux") ||
            !strcmp (term, "vt100") || !strcmp (term, "dumb")) known = 1;
    }
    if (!known) {
        fprintf (stderr, "Error opening terminal: %s.\n", term && *term ? term : "unknown");
        _exit (1);
    }
    plain = !strcmp (term, "dumb");
    if (tcgetattr (0, &saved) == 0) {
        struct termios t = saved;
        t.c_lflag &= ~(ICANON | ECHO);
        t.c_cc[VMIN] = 1;
        t.c_cc[VTIME] = 0;
        raw_input = !tcsetattr (0, TCSANOW, &t);
    }
    if (!plain) fputs ("\033[?1049h\033[?25l", stdout);
}

static void
terminal_end (void)
{
    if (raw_input) tcsetattr (0, TCSANOW, &saved);
    if (!plain) fputs ("\033[0m\033[?25h\033[?1049l", stdout);
    fflush (stdout);
}

static void
timestamp (time_t t)
{
    struct tm local;
    localtime_r (&t, &local);
    strftime (cfg.stamp, sizeof cfg.stamp, "%Y-%m-%dT%H:%M:%S%z", &local);
}

static void
draw (void)
{
    struct winsize ws = {0};
    ioctl (1, TIOCGWINSZ, &ws);
    int cols = ws.ws_col ? ws.ws_col : 80, lines = ws.ws_row ? ws.ws_row : 24;
    if (!plain) fputs ("\033[H\033[2J", stdout);
    if (help_screen) {
        puts ("mtr keys\n q  quit     p  pause     space  resume     r  reset\n"
              " d  change view     j  jitter     n  DNS     u  UDP     e  MPLS\n"
              " o  columns     i  interval     c  cycles     f/m  first/last hop\n"
              " s  size     b  payload     Q  traffic class     +/-  scroll\n"
              " y  address detail     z  AS number\n\nPress a key to return.");
        fflush (stdout);
        return;
    }
    char addr[128], line[2048];
    timestamp (time (NULL));
    printf ("%*sMy traceroute  [v0.95]\n", cols > 22 ? (cols-22)/2 : 0, "");
    snprintf (line, sizeof line, "%s (%s) -> %s (%s)", cfg.src, cfg.local_ip, cfg.dst,
              tn_text (&cfg.to, addr, sizeof addr));
    int room = cols > 25 ? cols-25 : 0;
    printf ("%-*.*s%s\n", room, room, line, cfg.stamp);
    if (editing) printf ("%c > %s\n", editing, entry);
    else printf ("Keys:  Help   Display mode   Restart statistics   Order of fields   quit%s\n",
                 paused ? "  PAUSED" : "");
    int w = cols-1;
    for (const char *p = cfg.order; *p; ++p) w -= field_width (*p);
    if (w < 8) w = 8;
    int history = cols > 30 ? cols-30 : 1;
    if (history > MTR_HISTORY) history = MTR_HISTORY;
    if (cfg.display) printf ("\n%29sLast %3d pings\n", "", history);
    else {
        printf ("%*sPackets               Pings\n%-*s", w+3, "", w, " Host");
        fields (NULL, 't');
        putchar ('\n');
    }
    int end = reached ? reached : last_hop;
    for (int i = cfg.first + offset, row = 6; i <= end && row < lines-1; ++i,++row) {
        struct hop *h = &hops[i];
        label (h);
        ip_detail (h);
        snprintf (line, sizeof line, "%2d. %s%s%s", i, cfg.info < 0 ? "" : h->detail,
                  cfg.info < 0 ? "" : " ", h->label);
        int width = cfg.display ? 29 : w;
        printf ("%-*.*s", width, width, line);
        if (cfg.display) {
            for (int k = history; k > 0; --k) {
                int t = h->history[(h->sent + MTR_HISTORY - k) % MTR_HISTORY];
                int bin = 0;
                while (bin < 7 && t > (1000 << bin)) ++bin;
                putchar (!t ? ' ' : t < 0 ? '?' : cfg.display == 1 ? '.' : ".123abc>"[bin]);
            }
        } else fields (h, 't');
        putchar ('\n');
        if (cfg.mpls) print_labels (h);
    }
    if (cfg.display) puts ("Scale:  .:1 ms  1:2 ms  2:4 ms  3:8 ms  a:16 ms  b:32 ms  c:64 ms  >");
    fflush (stdout);
}

static void
reset_path (void)
{
    while (active) discard (active-1);
    memset (hops, 0, (MAX_HOP+1) * sizeof *hops);
    reached = last_hop = offset = 0;
}

static void
apply_input (void)
{
    char *end;
    double v = strtod (entry, &end);
    if (editing == 'o') {
        if (*entry && valid_order (entry, 0)) {
            strcpy (custom, entry);
            cfg.order = custom;
        }
    } else if (!*end && *entry && isfinite (v) && v >= 0 && v <= INT_MAX) {
        switch (editing) {
        case 'i': if (v > 0 && (!getuid () || v >= 1)) cfg.interval = v; break;
        case 'c': cfg.limited = 1; cfg.count = v; break;
        case 'b': cfg.pattern = v; break;
        case 's': if (v <= 9000) cfg.size = v; break;
        case 'Q': if (v <= 255) cfg.tos = v; break;
        case 'f': if (v >= 1 && v <= cfg.max) cfg.first = v; break;
        case 'm': if (v >= cfg.first && v <= MAX_HOP) cfg.max = v; break;
        }
    }
    editing = 0;
}

static int
key (unsigned char c)
{
    if (help_screen) { help_screen = 0; return 0; }
    if (editing) {
        if (c == '\r' || c == '\n') apply_input ();
        else if (c == 27) editing = 0;
        else if ((c == 127 || c == 8) && keylen) entry[--keylen] = 0;
        else if (c >= 32 && c < 127 && keylen < (int)sizeof entry-1) {
            entry[keylen++] = c;
            entry[keylen] = 0;
        }
        return 0;
    }
    switch (c) {
    case 'q': case 3: return 1;
    case '?': case 'h': help_screen = 1; break;
    case 'p': paused = 1; break;
    case ' ': paused = 0; break;
    case 'd': cfg.display = (cfg.display + 1) % 3; break;
    case 'r': reset_path (); break;
    case 'j': cfg.order = !strcmp (cfg.order, "DR AGJMXI") ? "LS NABWV" : "DR AGJMXI"; break;
    case 'n':
        cfg.numeric = !cfg.numeric;
        if (!cfg.numeric)
            for (int i = cfg.first; i <= last_hop; i++)
                if (hops[i].got) tn_name (&hops[i].peer, hops[i].name, sizeof hops[i].name);
        break;
    case 'e': cfg.mpls = !cfg.mpls; break;
    case 'u': cfg.proto = cfg.proto == 'u' ? 0 : 'u'; break;
    case 'y': cfg.info = cfg.info == 4 ? -1 : cfg.info+1; break;
    case 'z': cfg.info = cfg.info == 0 ? -1 : 0; break;
    case '+': if (offset+cfg.first+10 <= last_hop) offset += 10; break;
    case '-': if (offset >= 10) offset -= 10; break;
    case 'o': case 'c': case 'i': case 'f': case 'm': case 's': case 'b': case 'Q':
        editing = c; entry[0] = keylen = 0; break;
    }
    return 0;
}
/* Pace the probes across each cycle, continuing to drain replies during
   the final grace interval. A first pass can have one probe in flight
   beyond the eventual destination. */
static void
mtr_trace (void)
{
    reset_path ();
    serial = 33000;
    started = time (NULL);
    timestamp (started);
    int screen = cfg.mode == 't', input = screen || cfg.mode == 'p';
    int finite = !input || cfg.limited;
    if (screen) terminal_start ();
    if (cfg.mode == 'r') {
        printf ("Start: %s\n", cfg.stamp);
        fflush (stdout);
    }
    int listener = -1;
    int cycle = 0, ttl = cfg.first, error = 0;
    double next = tn_now (), start = next, refresh = 0, finish = 0;
    paused = editing = help_screen = 0;
    while (!stopped) {
        double now = tn_now ();
        if (screen && now >= refresh) {
            draw ();
            refresh = now + .2;
        }
        if (listener == -1 && (cfg.proto == 'S' || cfg.mpls)) {
            int af = cfg.to.sa.sa_family;
            listener = socket (af, SOCK_RAW | SOCK_NONBLOCK, af == AF_INET6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
            if (listener < 0) listener = -2;
        }
        if (finish && now >= finish) break;
        if (!paused && !finish && now >= next) {
            if ((finite || cfg.limited) && cycle >= cfg.count) {
                finish = now + cfg.grace;
            } else {
                if (ttl < cfg.first || ttl > cfg.max) ttl = cfg.first;
                if (ttl == cfg.first) start = now;
                if (cfg.size > (cfg.to.sa.sa_family == AF_INET6 ? 9040 : 9000)) {
                    error = EINVAL;
                    break;
                }
                if (send_probe (ttl)) {
                    error = errno;
                    break;
                }
                int unknown = ttl - (last_hop ? last_hop : cfg.first-1);
                if (ttl >= cfg.max || (reached && ttl >= reached) ||
                    (unknown > 1 && unknown-2 >= cfg.unknown)) {
                    ttl = cfg.first;
                    if (cycle < INT_MAX) cycle++;
                    next = start + cfg.interval;
                } else {
                    ttl++;
                    int length = last_hop >= cfg.first ? last_hop-cfg.first+2 : 10;
                    next = now + cfg.interval/length;
                }
            }
        }
        struct pollfd fds[WINDOW+2];
        double until = finish ? finish : paused ? now+1 : next;
        if (screen && refresh < until) until = refresh;
        for (int k = 0; k < active; k++) {
            struct probe *p = &pending[k];
            fds[k] = (struct pollfd){p->fd, p->stream ? POLLOUT : POLLIN, 0};
            if (p->when + cfg.timeout < until) until = p->when + cfg.timeout;
        }
        fds[active] = (struct pollfd){input ? 0 : -1, POLLIN, 0};
        fds[active+1] = (struct pollfd){listener, POLLIN, 0};
        int ms = (int)fmin (1000, fmax (0, ceil ((until-tn_now ())*1000)));
        if (poll (fds, active+2, ms) < 0) {
            if (errno == EINTR) continue;
            error = errno;
            break;
        }
        int ready = fds[active].revents;
        int match = fds[active+1].revents & POLLIN ? icmp_notice (listener) : -1;
        now = tn_now ();
        for (int k = active-1; k >= 0; --k) {
            if (k == match) discard (k);
            else if (fds[k].revents) receive_probe (k);
            else if (now >= pending[k].when + cfg.timeout) discard (k);
        }
        if (ready) {
            unsigned char c;
            if (read (0, &c, 1) != 1) input = 0;
            else if (key (c)) break;
            refresh = 0;
        }
    }
    while (active) discard (active-1);
    if (listener >= 0) close (listener);
    if (screen) terminal_end ();
    else report ();
    if (stopped) _exit (128+stopped);
    if (error == EINVAL) fail ("mtr-packet reported invalid argument");
    if (error) fail ("Failure to start probe: %s", strerror (error));
}

static void
mtr_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    setlocale (LC_NUMERIC, "C");
    const char *env = getenv ("MTR_OPTIONS");
    if (env && *env) {
        char *copy = savestring (env), *save, *args[128];
        int n = 0;
        for (char *s = strtok_r (copy, " \t\n", &save); s; s = strtok_r (NULL, " \t\n", &save)) {
            if (n == 128) fail ("too many options");
            args[n++] = s;
        }
        parse (n, args);
        free (copy);
    }
    parse (argc-1, argv+1);
    if (!cfg.nhost) add_host ("localhost");
    hops = xmalloc ((MAX_HOP+1) * sizeof *hops);
    gethostname (cfg.src, sizeof cfg.src-1);
    struct sigaction act = {.sa_handler = on_signal};
    sigemptyset (&act.sa_mask);
    sigaction (SIGINT, &act, NULL);
    sigaction (SIGTERM, &act, NULL);
    sigaction (SIGHUP, &act, NULL);
    if (cfg.mode == 't') sigaction (SIGPIPE, &act, NULL);
    for (size_t i = 0; i < cfg.nhost && !stopped; i++) {
        cfg.dst = cfg.hosts[i];
        if (destination ()) mtr_trace ();
    }
}

int
mtr_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, mtr_main);
}

char *mtr_doc[] = { "Measure packet loss and round-trip times along a route.", NULL };
struct builtin mtr_struct = { "mtr", mtr_builtin, BUILTIN_ENABLED, mtr_doc, "mtr [options] hostname", 0 };
