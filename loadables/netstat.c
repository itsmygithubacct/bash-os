/* SPDX-License-Identifier: MIT */
/* netstat: show sockets, routes, interfaces, multicast groups and counters,
   as net-tools 2.10 does. Written from the manual page, proc(5) and observed
   behaviour. The routing tables are those of route (common/net-routes.h), the
   interfaces those of ifconfig (common/net-interfaces.h).

   Not here: the sockets of ax25, ipx, netrom, rose, x25 and bluetooth and the
   masqueraded connections, which today's kernels do not list; netstat says
   that there is no support for them, as Debian's does.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <dirent.h>
#include <pwd.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "net-interfaces.h"
#include "net-routes.h"
#include "net-tools.h"
#include "run-apart.h"

/* The kinds of sockets, one bit each. */
enum { NS_TCP = 1, NS_SCTP = 2, NS_UDP = 4, NS_UDPLITE = 8, NS_RAW = 16, NS_UNIX = 32, NS_GROUPS = 64,
       NS_INTERNET = NS_TCP | NS_SCTP | NS_UDP | NS_UDPLITE | NS_RAW };

static int ns_kinds, ns_named;          /* what to show; whether an option named it */
static int ns_four, ns_six;             /* the families */
static int ns_all, ns_listening, ns_extended, ns_timers, ns_programs, ns_wide, ns_verbose;
static int ns_number_hosts, ns_number_ports, ns_number_users;

static void
ns_usage (void)
{
    fputs ("usage: netstat [-vWeenNcCF] [<Af>] -r         netstat {-V|--version|-h|--help}\n"
           "       netstat [-vWnNcaeol] [<Socket> ...]\n"
           "       netstat { [-vWeenNac] -i | [-cnNe] -M | -s [-6tuw] }\n\n"
           "  -r, -i, -g, -s, -M  routes, interfaces, multicast groups, counters, masquerading\n"
           "  -a, -l  all sockets or the listening ones; -e, -o, -p  user, timers, program\n"
           "  -n  numbers; -W  whole addresses; -c  again every second; -F, -C  table or cache\n\n"
           "  <Socket>={-t|--tcp} {-u|--udp} {-U|--udplite} {-S|--sctp} {-w|--raw} {-x|--unix}\n"
           "  <AF>: -4, -6, '-A <af>' or '--<af>', inet when not given; one of\n", stderr);
    nt_list_families (1);
}

/* End, with an error when the output could not be written. */
static void ns_exit (int) __attribute__ ((noreturn));
static void
ns_exit (int status)
{
    if ((fflush (stdout) || ferror (stdout)) && !status) {
        fprintf (stderr, "netstat: write error: %s\n", strerror (errno));
        status = 1;
    }
    nt_exit (status);
}

/* ---- names ---- */

static const char *
ns_user (unsigned uid)
{
    static unsigned last;
    static char name[64];
    struct passwd *p;
    if (*name && uid == last)
        return name;
    last = uid;
    if (!ns_number_users && (p = getpwuid (uid)))
        snprintf (name, sizeof name, "%s", p->pw_name);
    else
        snprintf (name, sizeof name, "%d", (int) uid);
    return name;
}

/* The names of SCTP sockets go with any of the options. */
static int
ns_number_some (void)
{
    return ns_number_hosts || ns_number_ports || ns_number_users;
}

/* The name of a port, or of a protocol for raw sockets. */
static const char *
ns_port (int kind, unsigned port)
{
    static char **kept[3], text[16];
    static const char *protocols[] = { "tcp", "udp", "sctp" };
    if (!port)
        return "*";
    snprintf (text, sizeof text, "%u", port);
    if (ns_number_ports || (kind == NS_SCTP && ns_number_some ()))
        return text;
    if (kind == NS_RAW) {
        struct protoent *p = getprotobynumber ((int) port);
        return p ? p->p_name : text;
    }
    if (port > 0xffff)
        return text;
    int k = kind == NS_SCTP ? 2 : kind == NS_UDP || kind == NS_UDPLITE;
    if (!kept[k]) {
        kept[k] = xmalloc (0x10000 * sizeof (char *));
        memset (kept[k], 0, 0x10000 * sizeof (char *));
    }
    if (!kept[k][port]) {
        struct servent *s = getservbyport (htons ((uint16_t) port), protocols[k]);
        kept[k][port] = savestring (s ? s->s_name : text);
    }
    return kept[k][port];
}

static const char *
ns_host (int family, const void *address)
{
    const struct in6_addr *six = address;
    if (family == AF_INET6) {
        if (IN6_IS_ADDR_V4MAPPED (six))
            return nt_name (AF_INET, six->s6_addr + 12, ns_number_hosts);
        if (IN6_IS_ADDR_UNSPECIFIED (six) && !ns_number_hosts)
            return "[::]";
    } else if (!((const struct in_addr *) address)->s_addr)
        return "0.0.0.0";
    return nt_name (family, address, ns_number_hosts);
}

/* One end of a connection in its column; the host is cut to it without -W. */
static void
ns_show_end (int kind, int family, const void *address, unsigned port)
{
    const char *service = ns_port (kind, port), *host = ns_host (family, address);
    int room = 22 - (int) strlen (service);
    char text[NI_MAXHOST + 64];
    if (ns_wide || room < 0)
        room = NI_MAXHOST;
    snprintf (text, sizeof text, "%.*s:%s", room, host, service);
    printf ("%-23s ", text);
}

/* ---- the programs of the sockets ---- */

struct ns_owner { unsigned long inode; int number; char name[20]; };

static struct ns_owner *ns_owners;
static size_t ns_owner_count, ns_owner_room;

static int
ns_owner_order (const void *a, const void *b)
{
    const struct ns_owner *x = a, *y = b;
    if (x->inode != y->inode)
        return x->inode < y->inode ? -1 : 1;
    return x->number - y->number;
}

/* "PID/NAME", the name from the first word of the command line. */
static void
ns_owner_name (char out[20], const char *pid)
{
    char path[64], words[512], *name = words;
    snprintf (path, sizeof path, "/proc/%.20s/cmdline", pid);
    FILE *f = fopen (path, "re");
    size_t n = f ? fread (words, 1, sizeof words - 1, f) : 0;
    if (f)
        fclose (f);
    words[n] = '\0';
    if (*words == '/')
        name = strrchr (words, '/') + 1;
    int used = snprintf (out, 12, "%.10s/", pid);
    snprintf (out + used, (size_t) (20 - used), "%.*s", 19 - used, name);
}

static void
ns_read_owners (void)
{
    int refused = 0;
    ns_owner_count = 0;
    DIR *proc = opendir ("/proc");
    struct dirent *p, *f;
    while (proc && (p = readdir (proc))) {
        char path[64], name[20] = "";
        if (!isdigit ((unsigned char) *p->d_name))
            continue;
        snprintf (path, sizeof path, "/proc/%.20s/fd", p->d_name);
        DIR *files = opendir (path);
        if (!files) {
            refused |= errno == EACCES;
            continue;
        }
        while ((f = readdir (files))) {
            char target[64];
            unsigned long inode;
            ssize_t n = readlinkat (dirfd (files), f->d_name, target, sizeof target - 1);
            if (n <= 0)
                continue;
            target[n] = '\0';
            if (sscanf (target, "socket:[%lu", &inode) != 1 && sscanf (target, "[0000]:%lu", &inode) != 1)
                continue;
            if (!*name)
                ns_owner_name (name, p->d_name);
            if (ns_owner_count == ns_owner_room)
                ns_owners = xrealloc (ns_owners, (ns_owner_room = ns_owner_room * 2 + 256)
                                      * sizeof *ns_owners);
            struct ns_owner *o = &ns_owners[ns_owner_count];
            o->inode = inode;
            o->number = (int) ns_owner_count++;
            strcpy (o->name, name);
        }
        closedir (files);
    }
    if (proc)
        closedir (proc);
    qsort (ns_owners, ns_owner_count, sizeof *ns_owners, ns_owner_order);
    if (!refused)
        return;
    fflush (stdout);
    if (ns_owner_count)
        fputs ("(Not all processes could be identified, non-owned process info\n"
               " will not be shown, you would have to be root to see it all.)\n", stderr);
    else
        fprintf (stderr, "(No info could be read for \"-p\": geteuid()=%d but you should be root.)\n",
                 (int) geteuid ());
}

static const char *
ns_owner (unsigned long inode)
{
    size_t low = 0, high = ns_owner_count;
    while (low < high) {
        size_t middle = (low + high) / 2;
        if (ns_owners[middle].inode < inode)
            low = middle + 1;
        else
            high = middle;
    }
    return low < ns_owner_count && ns_owners[low].inode == inode ? ns_owners[low].name : "-";
}

/* ---- the sockets ---- */

/* The state of a connection; UDP and raw sockets use few of them. */
static const char *
ns_state (int kind, unsigned state)
{
    static const char *names[] = {
        "", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE",
        "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING",
    };
    static char text[24];
    if (kind == NS_RAW)
        snprintf (text, sizeof text, "%u", state);
    else if (kind == NS_UDP || kind == NS_UDPLITE)
        return state == 1 ? names[1] : state == 7 ? "" : "UNKNOWN";
    else if (state < sizeof names / sizeof *names)
        return names[state];
    else if (kind == NS_SCTP)
        snprintf (text, sizeof text, "UNKNOWN(%u)", state);
    else if (state == 12)
        return "LISTENING";
    else
        return state == 13 ? "CONN SENT" : "UNKNOWN";
    return text;
}

/* What -e, -p and -o add. */
static void
ns_show_more (unsigned uid, unsigned long inode, const char *timer)
{
    if (ns_extended)
        printf (" %-10s %-10lu", ns_user (uid), inode);
    if (ns_programs)
        printf (" %-20s", ns_owner (inode));
    if (ns_timers)
        printf (" %s", timer);
    putchar ('\n');
}

static int
ns_read_address (const char *hex, struct in6_addr *a)
{
    size_t digits = strlen (hex);
    if (digits > 8 && digits != 32)
        return -1;
    for (size_t i = 0; i < (digits + 7) / 8; i++) {
        char word[9];
        snprintf (word, sizeof word, "%s", hex + 8 * i);
        a->s6_addr32[i] = (uint32_t) strtoul (word, NULL, 16);
    }
    return digits <= 8 ? AF_INET : AF_INET6;
}

/* A line of /proc/net/tcp, udp, udplite or raw. */
static void
ns_show_line (int kind, const char *name, const char *title, const char *line)
{
    static const char *timers[] = { "off", "on", "keepalive", "timewait", "probe" };
    char here[33], there[33], timer[80];
    struct in6_addr local, remote;
    unsigned port, far, state, active, uid;
    unsigned long sent, received, when, again, inode = 0;
    int timeout;
    if (sscanf (line, "%*u: %32[0-9A-Fa-f]:%x %32[0-9A-Fa-f]:%x %x %lx:%lx %x:%lx %lx %u %d %lu",
                here, &port, there, &far, &state, &sent, &received, &active, &when, &again, &uid,
                &timeout, &inode) < 12) {
        fflush (stdout);
        fprintf (stderr, "warning, got bogus %s line.\n", name);
        return;
    }
    int family = ns_read_address (here, &local);
    if (family < 0 || ns_read_address (there, &remote) != family)
        return;
    int connected = far != 0;
    if (kind != NS_TCP) {
        static const struct in6_addr nobody;
        connected = memcmp (&remote, &nobody, family == AF_INET ? 4 : 16) != 0;
    }
    if (!ns_all && connected == ns_listening)
        return;
    printf ("%-5s %6lu %6lu ", title, received, sent);
    ns_show_end (kind, family, &local, port);
    ns_show_end (kind, family, &remote, far);
    printf ("%-11s", ns_state (kind, state));
    if (active < sizeof timers / sizeof *timers)
        snprintf (timer, sizeof timer, "%s (%2.2f/%ld/%d)", timers[active],
                  active ? (double) when / 100 : 0.0, (long) again, timeout);
    else
        snprintf (timer, sizeof timer, "unkn-%u (%2.2f/%ld/%d)", active, (double) when / 100,
                  (long) again, timeout);
    ns_show_more (uid, inode, timer);
}

static FILE *
ns_open (const char *path, const char *what, int *status)
{
    FILE *f = fopen (path, "re");
    if (f || !what)
        return f;
    if (ns_named || ns_verbose) {
        fflush (stdout);
        fprintf (stderr, "netstat: no support for `%s' on this system.\n", what);
    }
    *status |= ns_named;
    return NULL;
}

static int
ns_show_kind (int kind, const char *name, const char *title)
{
    int status = 0;
    for (int six = 0; six < 2 && !status; six++) {
        char path[40], what[32], shown[12], *line = NULL;
        size_t room = 0;
        if (!(six ? ns_six : ns_four))
            continue;
        snprintf (path, sizeof path, "/proc/net/%s%s", name, six ? "6" : "");
        snprintf (what, sizeof what, "AF INET (%s)", name);
        snprintf (shown, sizeof shown, "%s%s", title, six ? "6" : "");
        FILE *f = ns_open (path, six ? NULL : what, &status);
        if (!f)
            continue;
        for (int n = 0; getline (&line, &room, f) > 0; n++)
            if (n)
                ns_show_line (kind, name, shown, line);
        free (line);
        fclose (f);
    }
    return status;
}

/* One address of an SCTP socket in its column, without its "*"; those after
   the first have no port in an association. */
static void
ns_show_sctp_end (const char *address, unsigned port, int with_port, int width)
{
    struct in6_addr a;
    char text[NI_MAXHOST + 64] = "";
    if (address) {
        address += *address == '*';
        int family = strchr (address, ':') ? AF_INET6 : AF_INET;
        const char *host = ns_number_some () || inet_pton (family, address, &a) != 1 ? address
            : ns_host (family, &a);
        if (with_port)
            snprintf (text, sizeof text, "%s:%s", host, ns_port (NS_SCTP, port));
        else
            snprintf (text, sizeof text, "%s", host);
    }
    printf ("%-*s ", width, text);
}

enum { NS_SCTP_WORDS = 256 };

static void
ns_show_sctp (char *line, int associations)
{
    char *word[NS_SCTP_WORDS], *rest = line, *w;
    int n = 0, first = associations ? 13 : 8, middle, end;
    while (n < NS_SCTP_WORDS && (w = strsep (&rest, " \t\n")))
        if (*w)
            word[n++] = w;
    for (middle = first; middle < n && strcmp (word[middle], "<->"); middle++)
        ;
    if (n <= first || (associations && middle == n)) {
        fflush (stdout);
        fprintf (stderr, "warning, got bogus sctp %s line.\n", associations ? "assoc" : "ep");
        return;
    }
    end = n;
    if (associations)           /* the heartbeat's number follows the addresses */
        for (end = middle + 1; end < n && strpbrk (word[end], ".:"); end++)
            ;
    int here = middle - first, there = associations ? end - middle - 1 : 0;
    unsigned uid = (unsigned) strtoul (word[associations ? 9 : 6], NULL, 10);
    unsigned long inode = strtoul (word[associations ? 10 : 7], NULL, 10);
    unsigned port = (unsigned) strtoul (word[associations ? 11 : 5], NULL, 10);
    unsigned far = associations ? (unsigned) strtoul (word[12], NULL, 10) : 0;
    for (int i = 0; i < here || i < there; i++) {
        if (i)
            printf ("%20s", "");
        else if (associations)
            printf ("sctp  %6lu %6lu ", strtoul (word[8], NULL, 10), strtoul (word[7], NULL, 10));
        else
            printf ("%-20s", "sctp");
        ns_show_sctp_end (i < here ? word[first + i] : NULL, port, !i || !associations,
                          associations ? 23 : 47);
        if (associations)
            ns_show_sctp_end (i < there ? word[middle + 1 + i] : NULL, far, !i, 23);
        printf ("%-11s", i ? "" : ns_state (NS_SCTP, (unsigned) strtoul (word[3], NULL, 10)));
        if (i + 1 < here || i + 1 < there)
            putchar ('\n');
    }
    ns_show_more (uid, inode, "");
}

static int
ns_show_sctp_table (int associations)
{
    int status = 0;
    char *line = NULL;
    size_t room = 0;
    FILE *f = ns_open (associations ? "/proc/net/sctp/assocs" : "/proc/net/sctp/eps", "AF INET (sctp)",
                       &status);
    if (!f)
        return status;
    for (int n = 0; getline (&line, &room, f) > 0; n++)
        if (n)
            ns_show_sctp (line, associations);
    free (line);
    fclose (f);
    return 0;
}

static void
ns_heading (const char *what)
{
    printf ("Active %s %s\n", what, ns_all ? "(servers and established)"
            : ns_listening ? "(only servers)" : "(w/o servers)");
}

static int
ns_show_internet (void)
{
    ns_heading ("Internet connections");
    printf ("Proto Recv-Q Send-Q Local Address           Foreign Address         State      ");
    if (ns_extended)
        printf (" User       Inode     ");
    if (ns_programs)
        printf (" PID/Program name    ");
    puts (ns_timers ? " Timer" : "");
    int status = 0;
    if (ns_kinds & NS_TCP)
        status = ns_show_kind (NS_TCP, "tcp", "tcp");
    if (!status && ns_kinds & NS_SCTP && ns_four) {
        if (ns_all || ns_listening)
            status = ns_show_sctp_table (0);
        if (!status && (ns_all || !ns_listening))
            status = ns_show_sctp_table (1);
    }
    if (!status && ns_kinds & NS_UDP)
        status = ns_show_kind (NS_UDP, "udp", "udp");
    if (!status && ns_kinds & NS_UDPLITE)
        status = ns_show_kind (NS_UDPLITE, "udplite", "udpl");
    if (!status && ns_kinds & NS_RAW)
        status = ns_show_kind (NS_RAW, "raw", "raw");
    return status;
}

/* A line of /proc/net/unix. */
static void
ns_show_unix_line (const char *line)
{
    static const char *types[] = { "UNKNOWN", "STREAM", "DGRAM", "RAW", "RDM", "SEQPACKET" };
    static const char *states[] = { "FREE", "", "CONNECTING", "CONNECTED", "DISCONNECTING" };
    enum { ACCEPTS = 0x10000, WAITS = 0x20000, NO_SPACE = 0x40000 };
    unsigned long references, flags, inode = 0;
    unsigned protocol, type, state;
    int path = 0;
    char number[32];
    if (sscanf (line, "%*[^:]: %lx %x %lx %x %x %lu %n", &references, &protocol, &flags, &type, &state,
                &inode, &path) < 5) {
        fflush (stdout);
        fputs ("warning, got bogus unix line.\n", stderr);
        return;
    }
    int listens = (flags & ACCEPTS) && state == 1;
    if (!ns_all && !(flags & ACCEPTS) != !ns_listening)
        return;
    snprintf (number, sizeof number, "[ %s%s%s]", flags & ACCEPTS ? "ACC " : "", flags & WAITS ? "W " : "",
              flags & NO_SPACE ? "N " : "");
    printf ("unix  %-6lu %-11s %-10s %-13s %-8lu ", references, number,
            types[type < sizeof types / sizeof *types ? type : 0],
            listens ? "LISTENING" : state < sizeof states / sizeof *states ? states[state] : "UNKNOWN",
            inode);
    if (ns_programs)
        printf ("%-20s ", ns_owner (inode));
    if (path)
        printf ("%.*s", (int) strcspn (line + path, " \t\n"), line + path);
    putchar ('\n');
}

static int
ns_show_unix (void)
{
    int status = 0;
    char *line = NULL;
    size_t room = 0;
    ns_heading ("UNIX domain sockets");
    printf ("Proto RefCnt Flags       Type       State         I-Node   %sPath\n",
            ns_programs ? "PID/Program name     " : "");
    FILE *f = ns_open ("/proc/net/unix", "AF UNIX", &status);
    if (!f)
        return status;
    for (int n = 0; getline (&line, &room, f) > 0; n++)
        if (n)
            ns_show_unix_line (line);
    free (line);
    fclose (f);
    return 0;
}

/* ---- multicast groups ---- */

static void
ns_show_group (const char *device, int users, int family, const void *address)
{
    printf ("%-15s %-6d %s\n", device, users, nt_name (family, address, ns_number_hosts));
}

static int
ns_show_groups (void)
{
    int status = 0, n;
    char *line = NULL, device[33] = "";
    size_t room = 0;
    FILE *f;
    puts ("IPv6/IPv4 Group Memberships\n"
          "Interface       RefCnt Group\n"
          "--------------- ------ ---------------------");
    if (ns_four && (f = ns_open ("/proc/net/igmp", "AF INET (igmp)", &status))) {
        for (n = 0; getline (&line, &room, f) > 0; n++) {
            unsigned group;
            int users;
            if (!n)
                continue;
            if (*line != '\t') {
                if (sscanf (line, "%*d %32[^: \t\n]", device) == 1)
                    continue;
            } else if (sscanf (line, " %8x %d", &group, &users) == 2) {
                ns_show_group (device, users, AF_INET, &group);
                continue;
            }
            fflush (stdout);
            fprintf (stderr, "warning, got bogus igmp line %d.\n", n);
        }
        fclose (f);
    }
    if (!status && ns_six && (f = fopen ("/proc/net/igmp6", "re"))) {
        for (n = 0; getline (&line, &room, f) > 0; n++) {
            char hex[33];
            struct in6_addr group;
            int users;
            if (sscanf (line, "%*d %32s %32[0-9A-Fa-f] %d", device, hex, &users) != 3
                || strlen (hex) != 32) {
                fflush (stdout);
                fprintf (stderr, "warning, got bogus igmp6 line %d.\n", n);
                continue;
            }
            for (int i = 0; i < 16; i++)
                group.s6_addr[i] = (uint8_t) (nt_digit (hex[2 * i]) << 4 | nt_digit (hex[2 * i + 1]));
            ns_show_group (device, users, AF_INET6, &group);
        }
        fclose (f);
    }
    free (line);
    return status;
}

/* ---- interfaces ---- */

static int
ns_show_interfaces (void)
{
    puts ("Kernel Interface table");
    if (ns_extended)
        ic_short = 0;
    else {
        ic_short = 1;
        puts ("Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg");
    }
    free (ic_list);
    ic_list = NULL;
    ic_count = 0;
    ic_read_addresses ();
    ic_read_counters ();
    qsort (ic_list, (size_t) ic_count, sizeof *ic_list, ic_order);
    for (int i = 0; i < ic_count; i++) {
        struct ifreq r;
        if (!ns_all && ic_ask (SIOCGIFFLAGS, &r, ic_list[i].name) == 0 && !(r.ifr_flags & IFF_UP))
            continue;
        if (ic_show_named (ic_list[i].name)) {
            fputs ("missing interface information: No such device\n", stderr);
            return 1;
        }
    }
    return 0;
}

/* ---- counters ---- */

/* A line of the table of counters, or one of the two lists of ICMP. */
enum ns_place { NS_LINE, NS_IN, NS_OUT };

struct ns_counter { const char *name, *text; enum ns_place place; int zero; /* shown when 0 */ };

/* The counters that have a line of their own: "@" stands for the number. */
static const struct ns_counter ns_ip[] = {
    { "InReceives", "@ total packets received", NS_LINE, 1 },
    { "InHdrErrors", "@ with invalid headers", NS_LINE, 0 },
    { "InAddrErrors", "@ with invalid addresses", NS_LINE, 0 },
    { "ForwDatagrams", "@ forwarded", NS_LINE, 1 },
    { "InUnknownProtos", "@ with unknown protocol", NS_LINE, 0 },
    { "InDiscards", "@ incoming packets discarded", NS_LINE, 1 },
    { "InDelivers", "@ incoming packets delivered", NS_LINE, 1 },
    { "OutRequests", "@ requests sent out", NS_LINE, 1 },
    { "OutDiscards", "@ outgoing packets dropped", NS_LINE, 0 },
    { "OutNoRoutes", "@ dropped because of missing route", NS_LINE, 0 },
    { "ReasmTimeout", "@ fragments dropped after timeout", NS_LINE, 0 },
    { "ReasmReqds", "@ reassemblies required", NS_LINE, 0 },
    { "ReasmOKs", "@ packets reassembled ok", NS_LINE, 0 },
    { "ReasmFails", "@ packet reassemblies failed", NS_LINE, 0 },
    { "FragOKs", "@ outgoing packets fragmented ok", NS_LINE, 0 },
    { "FragFails", "@ outgoing packets failed fragmentation", NS_LINE, 0 },
    { "FragCreates", "@ fragments created", NS_LINE, 0 },
};

static const struct ns_counter ns_icmp[] = {
    { "InMsgs", "@ ICMP messages received", NS_LINE, 1 },
    { "InErrors", "@ input ICMP message failed", NS_LINE, 1 },
    { "InDestUnreachs", "destination unreachable: @", NS_IN, 0 },
    { "InTimeExcds", "timeout in transit: @", NS_IN, 0 },
    { "InParmProbs", "wrong parameters: @", NS_IN, 0 },
    { "InSrcQuenchs", "source quenches: @", NS_IN, 0 },
    { "InRedirects", "redirects: @", NS_IN, 0 },
    { "InEchos", "echo requests: @", NS_IN, 0 },
    { "InEchoReps", "echo replies: @", NS_IN, 0 },
    { "InTimestamps", "timestamp request: @", NS_IN, 0 },
    { "InTimestampReps", "timestamp reply: @", NS_IN, 0 },
    { "InAddrMasks", "address mask request: @", NS_IN, 0 },
    { "InAddrMaskReps", "address mask replies: @", NS_IN, 0 },
    { "OutMsgs", "@ ICMP messages sent", NS_LINE, 1 },
    { "OutErrors", "@ ICMP messages failed", NS_LINE, 1 },
    { "OutDestUnreachs", "destination unreachable: @", NS_OUT, 0 },
    { "OutTimeExcds", "time exceeded: @", NS_OUT, 0 },
    { "OutParmProbs", "wrong parameters: @", NS_OUT, 0 },
    { "OutSrcQuenchs", "source quench: @", NS_OUT, 0 },
    { "OutRedirects", "redirect: @", NS_OUT, 0 },
    { "OutEchos", "echo requests: @", NS_OUT, 0 },
    { "OutEchoReps", "echo replies: @", NS_OUT, 0 },
    { "OutTimestamps", "timestamp requests: @", NS_OUT, 0 },
    { "OutTimestampReps", "timestamp replies: @", NS_OUT, 0 },
    { "OutAddrMasks", "address mask requests: @", NS_OUT, 0 },
    { "OutAddrMaskReps", "address mask replies: @", NS_OUT, 0 },
};

static const struct ns_counter ns_tcp[] = {
    { "ActiveOpens", "@ active connection openings", NS_LINE, 1 },
    { "PassiveOpens", "@ passive connection openings", NS_LINE, 1 },
    { "AttemptFails", "@ failed connection attempts", NS_LINE, 1 },
    { "EstabResets", "@ connection resets received", NS_LINE, 1 },
    { "CurrEstab", "@ connections established", NS_LINE, 1 },
    { "InSegs", "@ segments received", NS_LINE, 1 },
    { "OutSegs", "@ segments sent out", NS_LINE, 1 },
    { "RetransSegs", "@ segments retransmitted", NS_LINE, 1 },
    { "InErrs", "@ bad segments received", NS_LINE, 1 },
    { "OutRsts", "@ resets sent", NS_LINE, 1 },
};

static const struct ns_counter ns_udp[] = {
    { "InDatagrams", "@ packets received", NS_LINE, 1 },
    { "NoPorts", "@ packets to unknown port received", NS_LINE, 1 },
    { "InErrors", "@ packet receive errors", NS_LINE, 1 },
    { "OutDatagrams", "@ packets sent", NS_LINE, 1 },
    { "RcvbufErrors", "@ receive buffer errors", NS_LINE, 1 },
    { "SndbufErrors", "@ send buffer errors", NS_LINE, 1 },
};

static const struct ns_counter ns_tcp_ext[] = {
    { "SyncookiesSent", "@ SYN cookies sent", NS_LINE, 0 },
    { "SyncookiesRecv", "@ SYN cookies received", NS_LINE, 0 },
    { "SyncookiesFailed", "@ invalid SYN cookies received", NS_LINE, 0 },
    { "EmbryonicRsts", "@ resets received for embryonic SYN_RECV sockets", NS_LINE, 0 },
    { "PruneCalled",
      "@ packets pruned from receive queue because of socket buffer overrun", NS_LINE, 0 },
    { "RcvPruned", "@ packets pruned from receive queue", NS_LINE, 0 },
    { "OfoPruned",
      "@ packets dropped from out-of-order queue because of socket buffer overrun", NS_LINE, 0 },
    { "OutOfWindowIcmps", "@ ICMP packets dropped because they were out-of-window", NS_LINE, 0 },
    { "LockDroppedIcmps", "@ ICMP packets dropped because socket was locked", NS_LINE, 0 },
    { "TW", "@ TCP sockets finished time wait in fast timer", NS_LINE, 0 },
    { "TWRecycled", "@ time wait sockets recycled by time stamp", NS_LINE, 0 },
    { "PAWSActive", "@ active connections rejected because of time stamp", NS_LINE, 0 },
    { "PAWSEstab",
      "@ packets rejected in established connections because of timestamp", NS_LINE, 0 },
    { "DelayedACKs", "@ delayed acks sent", NS_LINE, 0 },
    { "DelayedACKLocked", "@ delayed acks further delayed because of locked socket", NS_LINE, 0 },
    { "DelayedACKLost", "Quick ack mode was activated @ times", NS_LINE, 0 },
    { "ListenOverflows", "@ times the listen queue of a socket overflowed", NS_LINE, 0 },
    { "ListenDrops", "@ SYNs to LISTEN sockets dropped", NS_LINE, 0 },
    { "TCPHPHits", "@ packet headers predicted", NS_LINE, 1 },
    { "TCPPureAcks", "@ acknowledgments not containing data payload received", NS_LINE, 0 },
    { "TCPHPAcks", "@ predicted acknowledgments", NS_LINE, 0 },
    { "TCPRenoRecovery", "@ times recovered from packet loss due to fast retransmit", NS_LINE, 0 },
    { "TCPSACKReorder", "Detected reordering @ times using SACK", NS_LINE, 0 },
    { "TCPRenoReorder", "Detected reordering @ times using reno fast retransmit", NS_LINE, 0 },
    { "TCPTSReorder", "Detected reordering @ times using time stamp", NS_LINE, 0 },
    { "TCPFullUndo", "@ congestion windows fully recovered without slow start", NS_LINE, 0 },
    { "TCPPartialUndo",
      "@ congestion windows partially recovered using Hoe heuristic", NS_LINE, 0 },
    { "TCPLossUndo",
      "@ congestion windows recovered without slow start after partial ack", NS_LINE, 0 },
    { "TCPRenoFailures", "@ timeouts after reno fast retransmit", NS_LINE, 0 },
    { "TCPLossFailures", "@ timeouts in loss state", NS_LINE, 0 },
    { "TCPFastRetrans", "@ fast retransmits", NS_LINE, 0 },
    { "TCPSlowStartRetrans", "@ retransmits in slow start", NS_LINE, 0 },
    { "TCPRcvCollapsed",
      "@ packets collapsed in receive queue due to low socket buffer", NS_LINE, 0 },
    { "TCPAbortOnData", "@ connections reset due to unexpected data", NS_LINE, 0 },
    { "TCPAbortOnClose", "@ connections reset due to early user close", NS_LINE, 0 },
    { "TCPAbortOnMemory", "@ connections aborted due to memory pressure", NS_LINE, 0 },
    { "TCPAbortOnTimeout", "@ connections aborted due to timeout", NS_LINE, 0 },
    { "TCPAbortOnLinger", "@ connections aborted after user close in linger timeout", NS_LINE, 0 },
    { "TCPAbortFailed", "@ times unable to send RST due to no memory", NS_LINE, 0 },
    { "TCPMemoryPressures", "TCP ran low on memory @ times", NS_LINE, 0 },
    { "PAWSPassive", "@ passive connections rejected because of time stamp", NS_LINE, 0 },
    { "SockMallocOOM", "Ran @ times out of system memory during packet sending", NS_LINE, 0 },
    { "TCPAbortOnSyn", "@ connections reset due to unexpected SYN", NS_LINE, 0 },
    { "TCPDirectCopyFromBacklog", "@ bytes directly in process context from backlog", NS_LINE, 0 },
    { "TCPFACKReorder", "Detected reordering @ times using FACK", NS_LINE, 0 },
    { "TCPForwardRetrans", "@ forward retransmits", NS_LINE, 0 },
    { "TCPHPHitsToUser", "@ packet headers predicted and directly queued to user", NS_LINE, 0 },
    { "TCPLostRetransmits", "@ retransmits lost", NS_LINE, 0 },
    { "TCPPrequeued", "@ packets directly queued to recvmsg prequeue", NS_LINE, 0 },
    { "TCPSchedulerFailed",
      "@ times receiver scheduled too late for direct processing", NS_LINE, 0 },
};

static const struct ns_counter ns_sctp[] = {
    { "Aborteds", "@ Number of Aborteds ", NS_LINE, 1 },
    { "ActiveEstabs", "@ Active Associations", NS_LINE, 1 },
    { "ChecksumErrors", "@ Number of Packets with invalid Checksum", NS_LINE, 1 },
    { "CurrEstab", "@ Current Associations", NS_LINE, 1 },
    { "FragUsrMsgs", "@ Number of messages fragmented", NS_LINE, 1 },
    { "InCtrlChunks", "@ Number of control chunks received", NS_LINE, 1 },
    { "InOrderChunks", "@ Number of ordered chunks received", NS_LINE, 1 },
    { "InSCTPPacks", "@ Number of SCTP packets received", NS_LINE, 1 },
    { "InUnorderChunks", "@ Number of Unordered chunks received", NS_LINE, 1 },
    { "OutCtrlChunks", "@ Number of control chunks sent", NS_LINE, 1 },
    { "OutOfBlues", "@ Number of Out of Blue packets", NS_LINE, 1 },
    { "OutOrderChunks", "@ Number of ordered chunks sent", NS_LINE, 1 },
    { "OutSCTPPacks", "@ Number of SCTP packets sent", NS_LINE, 1 },
    { "OutUnorderChunks", "@ Number of Unordered chunks sent", NS_LINE, 1 },
    { "PassiveEstabs", "@ Passive Associations", NS_LINE, 1 },
    { "ReasmUsrMsgs", "@ Number of messages reassembled ", NS_LINE, 1 },
    { "Shutdowns", "@ Number of Graceful Terminations", NS_LINE, 1 },
};

static const struct ns_counter ns_ip6[] = {
    { "InReceives", "@ total packets received", NS_LINE, 1 },
    { "InHdrErrors", "@ with invalid headers", NS_LINE, 0 },
    { "InTooBigErrors", "@ with packets too big", NS_LINE, 0 },
    { "InNoRoutes", "@ incoming packets with no route", NS_LINE, 0 },
    { "InAddrErrors", "@ with invalid addresses", NS_LINE, 0 },
    { "InUnknownProtos", "@ with unknown protocol", NS_LINE, 0 },
    { "InTruncatedPkts", "@ with truncated packets", NS_LINE, 0 },
    { "InDiscards", "@ incoming packets discarded", NS_LINE, 1 },
    { "InDelivers", "@ incoming packets delivered", NS_LINE, 1 },
    { "OutForwDatagrams", "@ forwarded", NS_LINE, 1 },
    { "OutRequests", "@ requests sent out", NS_LINE, 1 },
    { "OutDiscards", "@ outgoing packets dropped", NS_LINE, 0 },
    { "OutNoRoutes", "@ dropped because of missing route", NS_LINE, 0 },
    { "ReasmTimeout", "@ fragments dropped after timeout", NS_LINE, 0 },
    { "ReasmReqds", "@ reassemblies required", NS_LINE, 0 },
    { "ReasmOKs", "@ packets reassembled ok", NS_LINE, 0 },
    { "ReasmFails", "@ packet reassemblies failed", NS_LINE, 0 },
    { "FragOKs", "@ outgoing packets fragmented ok", NS_LINE, 0 },
    { "FragFails", "@ outgoing packets failed fragmentation", NS_LINE, 0 },
    { "FragCreates", "@ fragments created", NS_LINE, 0 },
    { "InMcastPkts", "@ incoming multicast packets", NS_LINE, 0 },
    { "OutMcastPkts", "@ outgoing multicast packets", NS_LINE, 0 },
};

static const struct ns_counter ns_icmp6[] = {
    { "InMsgs", "@ ICMP messages received", NS_LINE, 1 },
    { "InErrors", "@ input ICMP message failed", NS_LINE, 1 },
    { "OutMsgs", "@ ICMP messages sent", NS_LINE, 1 },
    { "InDestUnreachs", "destination unreachable: @", NS_IN, 0 },
    { "InPktTooBigs", "packets too big: @", NS_IN, 0 },
    { "InTimeExcds", "received ICMPv6 time exceeded: @", NS_IN, 0 },
    { "InParmProblems", "parameter problem: @", NS_IN, 0 },
    { "InEchos", "echo requests: @", NS_IN, 0 },
    { "InEchoReplies", "echo replies: @", NS_IN, 0 },
    { "InGroupMembQueries", "group member queries: @", NS_IN, 0 },
    { "InGroupMembResponses", "group member responses: @", NS_IN, 0 },
    { "InGroupMembReductions", "group member reductions: @", NS_IN, 0 },
    { "InRouterSolicits", "router solicits: @", NS_IN, 0 },
    { "InRouterAdvertisements", "router advertisement: @", NS_IN, 0 },
    { "InNeighborSolicits", "neighbour solicits: @", NS_IN, 0 },
    { "InNeighborAdvertisements", "neighbour advertisement: @", NS_IN, 0 },
    { "InRedirects", "redirects: @", NS_IN, 0 },
    { "OutDestUnreachs", "destination unreachable: @", NS_OUT, 0 },
    { "OutPktTooBigs", "packets too big: @", NS_OUT, 0 },
    { "OutTimeExcds", "sent ICMPv6 time exceeded: @", NS_OUT, 0 },
    { "OutParmProblems", "parameter problem: @", NS_OUT, 0 },
    { "OutEchos", "echo requests: @", NS_OUT, 0 },
    { "OutEchoReplies", "echo replies: @", NS_OUT, 0 },
    { "OutGroupMembQueries", "group member queries: @", NS_OUT, 0 },
    { "OutGroupMembResponses", "group member responses: @", NS_OUT, 0 },
    { "OutGroupMembReductions", "group member reductions: @", NS_OUT, 0 },
    { "OutRouterSolicits", "router solicits: @", NS_OUT, 0 },
    { "OutNeighborSolicits", "neighbor solicits: @", NS_OUT, 0 },
    { "OutNeighborAdvertisements", "neighbor advertisements: @", NS_OUT, 0 },
    { "OutRedirects", "redirects: @", NS_OUT, 0 },
};

static const struct ns_counter ns_udp6[] = {
    { "InDatagrams", "@ packets received", NS_LINE, 1 },
    { "NoPorts", "@ packets to unknown port received", NS_LINE, 1 },
    { "InErrors", "@ packet receive errors", NS_LINE, 1 },
    { "OutDatagrams", "@ packets sent", NS_LINE, 1 },
};

#define NS_TABLE(name) name, sizeof name / sizeof *name

static const struct ns_group {
    const char *name;
    const struct ns_counter *counters;
    size_t count;
    int kind;                   /* of the sockets that it belongs to */
} ns_groups[] = {
    { "Ip", NS_TABLE (ns_ip), NS_RAW }, { "Icmp", NS_TABLE (ns_icmp), NS_RAW },
    { "Tcp", NS_TABLE (ns_tcp), NS_TCP }, { "TcpExt", NS_TABLE (ns_tcp_ext), NS_TCP },
    { "Udp", NS_TABLE (ns_udp), NS_UDP }, { "Sctp", NS_TABLE (ns_sctp), NS_SCTP },
    { "Ip6", NS_TABLE (ns_ip6), NS_RAW }, { "Icmp6", NS_TABLE (ns_icmp6), NS_RAW },
    { "Udp6", NS_TABLE (ns_udp6), NS_UDP },
};

static enum ns_place ns_place;

/* The group of counters NAME, or NULL; *SHOWN says whether to show it. */
static const struct ns_group *
ns_begin_group (const char *name, int *shown)
{
    const struct ns_group *g = NULL;
    for (size_t i = 0; i < sizeof ns_groups / sizeof *ns_groups; i++)
        if (!strcmp (ns_groups[i].name, name))
            g = &ns_groups[i];
    if (strcmp (name, "IcmpMsg"))       /* this one goes on with the list of Icmp */
        ns_place = NS_LINE;
    *shown = !g || ns_kinds & g->kind;
    if (*shown)
        printf ("%s:\n", name);
    return g;
}

/* Print a counter; WHOLE is its name when it has no text of its own. */
static void
ns_show_counter (const struct ns_group *g, const char *name, const char *whole, unsigned long long value)
{
    const struct ns_counter *c = NULL;
    for (size_t i = 0; g && i < g->count && !c; i++)
        if (!strcmp (g->counters[i].name, name))
            c = &g->counters[i];
    if (c && c->place != ns_place) {
        if (c->place != NS_LINE)
            printf ("%sICMP %s histogram:\n", ns_place == NS_LINE ? "    " : "        ",
                    c->place == NS_IN ? "input" : "output");
        ns_place = c->place;
    }
    if (!value && !(c && c->zero))
        return;
    fputs (ns_place == NS_LINE ? "    " : "        ", stdout);
    if (c) {
        const char *at = strchr (c->text, '@');
        printf ("%.*s%llu%s\n", (int) (at - c->text), c->text, value, at + 1);
    } else
        printf ("%s: %llu\n", whole, value);
}

/* Tables of two lines, "GROUP: NAMES" and "GROUP: VALUES"; ONLY one of them. */
static int
ns_show_pairs (const char *path, const char *only)
{
    FILE *f = fopen (path, "re");
    if (!f) {
        fflush (stdout);
        fprintf (stderr, "cannot open %s: %s\n", path, strerror (errno));
        return -1;
    }
    char *names = NULL, *values = NULL;
    size_t names_room = 0, values_room = 0;
    while (getline (&names, &names_room, f) > 0 && getline (&values, &values_room, f) > 0) {
        char *rest = names, *numbers = values, *title = strsep (&rest, ":"), *name, *value;
        int shown;
        strsep (&numbers, ":");
        if (!rest || !numbers) {
            fflush (stdout);
            fprintf (stderr, "error parsing %s: %s\n", path, strerror (EINVAL));
            break;
        }
        if (only && strcmp (title, only))
            continue;
        const struct ns_group *g = ns_begin_group (title, &shown);
        /* Names and numbers can have different amounts of padding. */
        char *keys, *counts;
        for (name = strtok_r (rest, " \t\r\n", &keys),
             value = strtok_r (numbers, " \t\r\n", &counts);
             shown && name;
             name = strtok_r (NULL, " \t\r\n", &keys),
             value = strtok_r (NULL, " \t\r\n", &counts))
            if (strcmp (name, "RtoAlgorithm") && strcmp (name, "RtoMin") && strcmp (name, "RtoMax")
                && strcmp (name, "MaxConn") && strcmp (name, "DefaultTTL"))
                ns_show_counter (g, name, name, value ? strtoull (value, NULL, 10) : 0);
    }
    free (names);
    free (values);
    fclose (f);
    return 0;
}

/* Tables with one counter in a line; its name begins with the group: up to
   the first "6", or SCTP. */
static void
ns_show_list (const char *path, const char *group)
{
    FILE *f = fopen (path, "re");
    if (!f) {
        if (!group) {
            fflush (stdout);
            fprintf (stderr, "cannot open %s: %s\n", path, strerror (errno));
        }
        return;
    }
    const struct ns_group *g = NULL;
    char *line = NULL, before[80] = "", title[80], name[80];
    size_t room = 0;
    int shown = 1;
    if (group)
        g = ns_begin_group (group, &shown);
    while (shown >= 0 && getline (&line, &room, f) > 0) {
        unsigned long long value;
        if (sscanf (line, "%79s %llu", name, &value) != 2)
            continue;
        if (!group) {
            size_t n = strcspn (name, "6");
            snprintf (title, sizeof title, "%.*s", (int) n + (name[n] == '6'), name);
            if (strcmp (title, before))
                g = ns_begin_group (strcpy (before, title), &shown);
        }
        size_t n = strlen (group ? group : before);
        if (shown)
            ns_show_counter (g, name + (strlen (name) > n ? n : 0), name, value);
    }
    free (line);
    fclose (f);
}

static int
ns_show_counters (const char *families)
{
    if ((ns_four && ns_six && families) || strstr (families ? families : "", "unix")) {
        printf ("netstat: No statistics support for specified address family: %s\n", families);
        return 1;
    }
    ns_place = NS_LINE;
    if (families && ns_six) {
        ns_show_list ("/proc/net/snmp6", NULL);
        if (ns_kinds & NS_TCP && !access ("/proc/net/snmp6", R_OK))
            ns_show_pairs ("/proc/net/snmp", "Tcp");
        return 0;
    }
    if (ns_show_pairs ("/proc/net/snmp", NULL) == 0) {
        ns_show_pairs ("/proc/net/netstat", NULL);
        if (ns_kinds & NS_SCTP)
            ns_show_list ("/proc/net/sctp/snmp", "Sctp");
    }
    return 0;
}

/* ---- the command ---- */

static void
ns_no_support (const char *what, int bluetooth)
{
    fflush (stdout);
    if (bluetooth)
        fprintf (stderr, "netstat: feature `%s' not supported.\n"
                 "Please recompile `net-tools' with newer kernel source or full configuration.\n", what);
    else
        fprintf (stderr, "netstat: no support for `%s' on this system.\n", what);
}

/* The families that kernels no longer have. */
static const struct { const char *name, *what; } ns_gone[] = {
    { "ipx", "AF IPX" }, { "ax25", "AF AX25" }, { "x25", "AF X25" }, { "netrom", "AF NETROM" },
    { "rose", "AF ROSE" },
};

static void
ns_main (int argc, char **argv)
{
    enum { NS_FAMILY = 0x200, NS_HOSTS = 0x300, NS_PORTS, NS_USERS, NS_DDP };
    static struct bos_longopt longs[NT_FAMILIES + 40] = {
        { "version", BOS_NO_ARG, 'V' }, { "interfaces", BOS_NO_ARG, 'i' },
        { "help", BOS_NO_ARG, 'h' }, { "route", BOS_NO_ARG, 'r' },
        { "statistics", BOS_NO_ARG, 's' }, { "groups", BOS_NO_ARG, 'g' },
        { "masquerade", BOS_NO_ARG, 'M' }, { "protocol", BOS_REQ_ARG, 'A' },
        { "tcp", BOS_NO_ARG, 't' }, { "sctp", BOS_NO_ARG, 'S' }, { "udp", BOS_NO_ARG, 'u' },
        { "udplite", BOS_NO_ARG, 'U' }, { "raw", BOS_NO_ARG, 'w' }, { "unix", BOS_NO_ARG, 'x' },
        { "l2cap", BOS_NO_ARG, '2' }, { "rfcomm", BOS_NO_ARG, 'f' },
        { "listening", BOS_NO_ARG, 'l' }, { "all", BOS_NO_ARG, 'a' },
        { "timers", BOS_NO_ARG, 'o' }, { "continuous", BOS_NO_ARG, 'c' },
        { "extend", BOS_NO_ARG, 'e' }, { "programs", BOS_NO_ARG, 'p' },
        { "verbose", BOS_NO_ARG, 'v' }, { "numeric", BOS_NO_ARG, 'n' },
        { "numeric-hosts", BOS_NO_ARG, NS_HOSTS }, { "numeric-ports", BOS_NO_ARG, NS_PORTS },
        { "numeric-users", BOS_NO_ARG, NS_USERS }, { "symbolic", BOS_NO_ARG, 'N' },
        { "cache", BOS_NO_ARG, 'C' }, { "fib", BOS_NO_ARG, 'F' }, { "context", BOS_NO_ARG, 'Z' },
        { "wide", BOS_NO_ARG, 'W' }, { "ip", BOS_NO_ARG, '4' }, { "tcpip", BOS_NO_ARG, '4' },
        { "bluetooth", BOS_NO_ARG, 'f' }, { "appletalk", BOS_NO_ARG, NS_DDP },
    };
    enum { NS_LONGS = 36 };
    int count = NS_LONGS, c;
    for (int i = 0; i < NT_FAMILIES; i++) {
        int known = 0;
        for (int k = 0; k < NS_LONGS; k++)
            known |= !strcmp (longs[k].name, nt_families[i].name);
        if (!known && nt_families[i].family != AF_ECONET && strcmp (nt_families[i].name, "ash"))
            longs[count++] = (struct bos_longopt) { nt_families[i].name, BOS_NO_ARG, NS_FAMILY + i };
    }
    longs[count].name = NULL;
    bos_pipe_as_given ();

    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt g;
    bos_getopt_init (&g, "netstat", "A:CFMacdeghilnNoprsStuUvVWw2fx64?Z", longs, words);
    g.no_hint = 1;

    char names[1024] = "";
    int routes = 0, interfaces = 0, counters = 0, masquerade = 0, context = 0, bluetooth = 0;
    int again = 0, table = 0, cache = 0, symbolic = 0;
    unsigned gone = 0;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *more = NULL;
        switch (c) {
        case 'M': masquerade = 1; break;
        case 'a': ns_all = 1; break;
        case 'l': ns_listening = 1; break;
        case 'c': again = 1; break;
        case 'd': break;
        case 'e': ns_extended++; break;
        case 'g': ns_kinds |= NS_GROUPS; break;
        case 'i': interfaces = 1; break;
        case 'n': ns_number_hosts = ns_number_ports = ns_number_users = 1; break;
        case NS_HOSTS: ns_number_hosts = 1; break;
        case NS_PORTS: ns_number_ports = 1; break;
        case NS_USERS: ns_number_users = 1; break;
        case 'N': symbolic = 1; break;
        case 'C': cache = 1; break;
        case 'F': table = 1; break;
        case 'o': ns_timers = 1; break;
        case 'p': ns_programs = 1; break;
        case 'r': routes = 1; break;
        case 's': counters = 1; break;
        case 't': ns_kinds |= NS_TCP; break;
        case 'S': ns_kinds |= NS_SCTP; break;
        case 'u': ns_kinds |= NS_UDP; break;
        case 'U': ns_kinds |= NS_UDPLITE; break;
        case 'w': ns_kinds |= NS_RAW; break;
        case '2': case 'f': bluetooth = 1; break;
        case 'v': ns_verbose = 1; break;
        case 'W': ns_wide = 1; break;
        case 'Z': context = 1; break;
        case 'x': more = "unix"; break;
        case '4': more = "inet"; break;
        case '6': more = "inet6"; break;
        case NS_DDP: more = "ddp"; break;
        case 'A': more = g.optarg; break;
        case 'V':
            nt_version ("+NEW_ADDRT +RTF_IRTT +RTF_REJECT +FW_MASQUERADE +I18N +SELINUX", "");
            ns_exit (0);
        case 'h':
            if (!bos_gnu_help ("netstat"))
                ns_usage ();
            ns_exit (0);
        default:
            if (c < NS_FAMILY) {
                ns_usage ();
                ns_exit (NT_USAGE);
            }
            more = nt_families[c - NS_FAMILY].name;
        }
        if (!more)
            continue;
        size_t used = strlen (names);
        char *list = savestring (more), *rest = list, *name;
        while ((name = strsep (&rest, ","))) {
            const struct nt_family *f = nt_family_named (name);
            if (!f || f->family == AF_ECONET) {
                fprintf (stderr, "Unknown address family `%s'.\n", name);
                ns_exit (1);
            }
            ns_four |= f->family == AF_INET;
            ns_six |= f->family == AF_INET6;
            if (f->family == AF_UNIX)
                ns_kinds |= NS_UNIX;
            for (size_t i = 0; i < sizeof ns_gone / sizeof *ns_gone; i++)
                if (!strcmp (name, ns_gone[i].name))
                    gone |= 1u << i;
        }
        free (list);
        if (used + strlen (more) + 2 > sizeof names) {
            fputs ("Too much address family arguments.\n", stderr);
            ns_exit (1);
        }
        sprintf (names + used, "%s%s", used ? "," : "", more);
    }
    if (routes + interfaces + counters + masquerade > 1) {
        ns_usage ();
        ns_exit (NT_USAGE);
    }
    if (context) {
        fputs ("SELinux is not enabled on this machine.\n", stderr);
        ns_exit (1);
    }
    int families = ns_four || ns_six;
    if ((families || counters) && !(ns_kinds & NS_INTERNET))
        ns_kinds |= NS_INTERNET;
    if (ns_kinds & (NS_INTERNET | NS_GROUPS) && !families)
        ns_four = ns_six = 1;
    ns_named = ns_kinds || gone || bluetooth;
    if (!ns_named) {
        ns_kinds = NS_INTERNET | NS_UNIX;
        ns_four = ns_six = 1;
    }
    if (masquerade) {
        ns_no_support ("ip_masquerade", 0);
        ns_exit (1);
    }
    if (interfaces) {
        static const int kinds[] = { AF_INET, AF_INET6, AF_UNIX };
        ic_all = 1;
        for (size_t i = 0; i < 3 && ic_socket < 0; i++)
            ic_socket = socket (kinds[i], SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (ic_socket < 0) {
            perror ("socket");
            ns_exit (1);
        }
    }
    rt_numeric = ns_number_hosts || symbolic;
    rt_extended = ns_extended == 0 ? 1 : ns_extended == 1 ? 0 : 2;

    do {
        int status = 0;
        if (counters)
            status = ns_show_counters (*names ? names : NULL);
        else if (routes) {
            char *list = savestring (*names ? names : "inet"), *rest = list, *name;
            while (!status && (name = strsep (&rest, ","))) {
                const struct nt_family *f = nt_family_named (name);
                if (f->routes)
                    status = rt_show (f->family, table || !cache, cache);
                else {
                    fflush (stdout);
                    fprintf (stderr, "No routing for address family `%s'.\n", name);
                    status = NT_USAGE;
                }
            }
            free (list);
        } else if (interfaces)
            status = ns_show_interfaces ();
        else {
            if (ns_programs)
                ns_read_owners ();
            if (ns_kinds & NS_INTERNET)
                status = ns_show_internet ();
            if (!status && ns_kinds & NS_GROUPS)
                status = ns_show_groups ();
            if (!status && ns_kinds & NS_UNIX)
                status = ns_show_unix ();
            for (size_t i = 0; i < sizeof ns_gone / sizeof *ns_gone && !status; i++)
                if (gone & 1u << i || (!ns_named && ns_verbose)) {
                    ns_no_support (ns_gone[i].what, 0);
                    status = ns_named;
                }
            if (!status && bluetooth) {
                ns_no_support ("AF BLUETOOTH", 1);
                status = 1;
            }
        }
        if (status)
            ns_exit (status);
        fflush (stdout);
    } while (again && (sleep (1), 1));
    ns_exit (0);
}

int
netstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ns_main);
}

char *netstat_doc[] = {
    "Show sockets, routes, interfaces, multicast groups and network counters.",
    "",
    "Without -r, -i, -g, -s or -M it shows the sockets that have a connection.",
    "",
    "  -r, --route        show the routing table",
    "  -i, --interfaces   show the interfaces",
    "  -g, --groups       show the multicast groups",
    "  -s, --statistics   show the counters of the protocols",
    "  -M, --masquerade   show masqueraded connections (no kernel lists them now)",
    "",
    "  -a, --all          show sockets that wait for connections too",
    "  -l, --listening    show only those",
    "  -t, --tcp, -u, --udp, -U, --udplite, -S, --sctp, -w, --raw, -x, --unix",
    "                     show the sockets of these kinds",
    "  -4, --inet, -6, --inet6, -A, --protocol FAMILY[,FAMILY]...",
    "                     show the sockets or routes of these families",
    "",
    "  -n, --numeric      show numbers, do not look for names",
    "  --numeric-hosts, --numeric-ports, --numeric-users",
    "                     the same for addresses, ports or users only",
    "  -N, --symbolic     names of hardware; with -r the same as -n",
    "  -e, --extend       show the user and the inode; with -r other columns, all",
    "                     of them with -ee; with -i as ifconfig does",
    "  -o, --timers       show the timer of each socket",
    "  -p, --programs     show the process of each socket",
    "  -W, --wide         do not cut long addresses",
    "  -c, --continuous   show it again every second",
    "  -F, --fib          with -r the routing table (as without it)",
    "  -C, --cache        with -r the routing cache",
    "  -v, --verbose      name the families that the kernel does not have",
    "  -Z, --context      show SELinux contexts; an error without SELinux",
    "  -h, --help         show this help",
    "  -V, --version      show the version",
    "",
    "Exit Status:",
    "0 when all went well, 1 after an error, 3 after a wrong use.",
    (char *) NULL
};

struct builtin bashnetstat_struct = {
    "bashnetstat", netstat_builtin, BUILTIN_ENABLED, netstat_doc,
    "netstat [-acelnopvW46] [-A FAMILY] [-t] [-u] [-w] [-x] | {-r|-i|-g|-s} [OPTION]...", 0
};
