/* SPDX-License-Identifier: MIT */
/* ip - show and change links, addresses, routes, rules, neighbours and
   network namespaces, over rtnetlink.

   The words, the output in text and JSON, the messages and the statuses are
   those of the ip of Debian (iproute2); the code was written from the manual
   pages, the headers of the kernel and what that program does. The parts are
   in common/ip-*.h. */

#include <config.h>
#include "loadables.h"
#include "run-apart.h"

#include "ip-core.h"
#include "ip-netns.h"
#include "ip-kinds.h"
#include "ip-link.h"
#include "ip-route.h"
#include "ip-more.h"

static const char ip_usage[] =
    "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
    "       ip [ -force ] -batch FILE\n"
    "OBJECT := address | link | maddress | monitor | neighbour | netconf | netns | route | rule |\n"
    "       tuntap | vrf\n"
    "OPTIONS := -4 | -6 | -0 | -f[amily] { inet | inet6 | link }  only this family\n"
    "       -s[tatistics]    counters; twice for more of them\n"
    "       -d[etails]       everything that is known\n"
    "       -h[uman], -iec   counters with units, of 1000 or of 1024\n"
    "       -br[ief]         a short table\n"
    "       -o[neline]       one line each\n"
    "       -j[son], -p[retty]\n"
    "       -r[esolve]       names of hosts\n"
    "       -N[umeric]       numbers of tables, protocols and scopes\n"
    "       -c[olor][={ always | auto | never }]\n"
    "       -t[imestamp], -ts[hort]    the time, with monitor\n"
    "       -n[etns] NAME    in this network namespace\n"
    "       -a[ll]           all namespaces, with netns\n"
    "       -l[oops] COUNT   how often flush repeats\n"
    "       -b[atch] FILE    commands from a file, or from - for the input\n"
    "       -force           go on after an error in it\n"
    "       -V[ersion]\n";

/* Objects that Debian's ip has and this one does not. */
static int
ip_unsupported (void)
{
    ip_fail (1, "ip %s: this object is not supported here.", ip.object);
}

static int
ip_help_object (void)
{
    return -2;
}

static const struct ip_object { const char *name; int (*run) (void); const char *usage; } ip_objects[] = {
    { "address", il_address, il_address_usage }, { "addrlabel", ip_unsupported, 0 }, { "maddress", im_maddr, im_maddr_usage },
    { "route", ir_route, ir_usage }, { "rule", im_rules, im_rule_usage }, { "neighbor", im_neigh, im_neigh_usage },
    { "neighbour", im_neigh, im_neigh_usage }, { "ntable", ip_unsupported, 0 }, { "ntbl", ip_unsupported, 0 },
    { "link", il_link, il_link_usage }, { "l2tp", ip_unsupported, 0 }, { "fou", ip_unsupported, 0 }, { "ila", ip_unsupported, 0 },
    { "macsec", ip_unsupported, 0 }, { "tunnel", ip_unsupported, 0 }, { "tunl", ip_unsupported, 0 },
    { "tuntap", im_tuntap, im_tuntap_usage }, { "tap", im_tuntap, im_tuntap_usage }, { "token", ip_unsupported, 0 },
    { "tcpmetrics", ip_unsupported, 0 }, { "tcp_metrics", ip_unsupported, 0 }, { "monitor", im_monitor, im_monitor_usage },
    { "xfrm", ip_unsupported, 0 }, { "mroute", ip_unsupported, 0 }, { "mrule", ip_unsupported, 0 },
    { "netns", in_netns, in_usage }, { "netconf", im_netconf, im_netconf_usage }, { "vrf", im_vrf, im_vrf_usage },
    { "sr", ip_unsupported, 0 }, { "nexthop", ip_unsupported, 0 }, { "mptcp", ip_unsupported, 0 }, { "ioam", ip_unsupported, 0 },
    { "help", ip_help_object, ip_usage }, { "stats", ip_unsupported, 0 }, { NULL, 0, NULL, 0 } };

static WORD_LIST *ip_all_words;

/* One command: an object and what follows. A mistake ends it by a jump. */
static int
ip_command (void)
{
    int status = setjmp (ip.stop);
    const struct ip_object *volatile object = NULL;
    if (!status) {
        const char *word = ip_need ();
        const struct ip_object *o = ip_objects;
        while (o->name && !ip_is (word, o->name))
            o++;
        ip.depth = 0;
        if (!o->name) {
            fflush (stdout);
            fprintf (stderr, "Object \"%s\" is unknown, try \"ip help\".\n", word);
            return 1;
        }
        object = o;
        ip.object = o->name;
        status = o->run ();
    } else
        status--;
    if (status == -2) {
        fflush (stdout);
        fputs (object ? object->usage : ip_usage, stderr);
        ip.hard = 1;
        return 255;
    }
    return status;
}

/* ---- batch ---- */

/* The next command of F without its comment, over several lines when they end
   in a backslash. NULL at the end. */
static char *
ip_batch_line (FILE *f, int *number)
{
    char *line = NULL, *all = NULL;
    size_t room = 0, n = 0;
    ssize_t got;
    while ((got = getline (&line, &room, f)) >= 0) {
        ++*number;
        char *note = strchr (line, '#');
        if (note)
            *note = '\0', got = note - line;
        char *more = realloc (all, n + (size_t) got + 1);
        if (!more)
            break;
        all = more;
        memcpy (all + n, line, (size_t) got + 1);
        n += (size_t) got;
        if (n < 2 || all[n - 1] != '\n' || all[n - 2] != '\\')
            break;
        n -= 2;
        all[n] = '\0';
    }
    free (line);
    return all;
}

/* LINE as words; a word may stand in quotes. */
static WORD_LIST *
ip_batch_words (char *line)
{
    WORD_LIST *first = NULL, **end = &first;
    for (char *s = line;;) {
        s += strspn (s, " \t\r\n");
        if (!*s)
            return first;
        char *from = s;
        if (*s == '"' || *s == '\'') {
            from++;
            s = strchr (from, *s);
            if (!s) {
                fflush (stdout);
                fputs ("Unterminated quoted string\n", stderr);
                ip.hard = 1;
                return first;
            }
        } else
            s += strcspn (s, " \t\r\n");
        if (*s)
            *s++ = '\0';
        *end = calloc (1, sizeof **end);
        (*end)->word = calloc (1, sizeof (WORD_DESC));
        (*end)->word->word = from;
        end = &(*end)->next;
    }
}

static int
ip_batch (const char *name)
{
    int failed = 0, number = 0, family = ip.family;
    FILE *f = ip_same (name, "-") ? fdopen (dup (0), "r") : fopen (name, "re");
    if (!f) {
        fprintf (stderr, "Cannot open file \"%s\" for reading: %s\n", name, strerror (errno));
        return 1;
    }
    for (char *line; (line = ip_batch_line (f, &number));) {
        WORD_LIST *words = ip_batch_words (line);
        int status = 0;
        if (ip.hard) {
            failed = 1;
            break;
        }
        if (words) {
            ip.w = words;
            ip.family = family;
            status = ip_command ();
            if (ip.hard) {
                failed = status;
                break;
            }
        }
        while (words) {
            WORD_LIST *next = words->next;
            free (words->word);
            free (words);
            words = next;
        }
        free (line);
        if (status) {
            fflush (stdout);
            fprintf (stderr, "Command failed %s:%d\n", name, number);
            failed = 1;
            if (!ip.force)
                break;
        }
    }
    fclose (f);
    return failed;
}

/* ---- options ---- */

static void
ip_reset (void)
{
    ip_free_until (NULL);
    if (ip.fd > 0)
        close (ip.fd);
    memset (&ip, 0, sizeof ip);
    memset (ip_names, 0, sizeof ip_names);
    memset (&ip_doomed, 0, sizeof ip_doomed);
    ip_names_quiet ();
    ip_seen_list = NULL;
    ip.fd = -1;
    ip.netns_fd = -1;
    ip.loops = 10;
}

static int
ip_family_option (const char *word)
{
    if (ip_same (word, "inet"))
        return AF_INET;
    if (ip_same (word, "inet6"))
        return AF_INET6;
    if (ip_same (word, "link"))
        return AF_PACKET;
    if (ip_same (word, "bridge"))
        return AF_BRIDGE;
    if (ip_same (word, "mpls"))
        return AF_MPLS;
    ip_bad (word, "invalid protocol family");
}

/* A terminal with a dark background, by the variable of some terminals. */
static int
ip_dark (void)
{
    const char *s = getenv ("COLORFGBG");
    s = s ? strrchr (s, ';') : NULL;
    return s && ((s[1] >= '0' && s[1] <= '6') || s[1] == '8') && !s[2];
}

static int ip_run (WORD_LIST *, int);

static void
ip_apart_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    int status = ip_run (ip_all_words, 1);
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

/* All of it. APART: this process is only for that. */
static int
ip_run (WORD_LIST *list, int apart)
{
    const char *volatile batch = NULL, *volatile netns = NULL;
    int status;
    ip_reset ();
    ip.w = list;
    if ((status = setjmp (ip.stop))) {
        fflush (stdout);
        if (status - 1 == -2)
            fputs (ip_usage, stderr);
        return status - 1 == -2 ? 255 : status - 1;
    }
    while (ip.w && *ip_word () == '-') {
        const char *given = ip_need (), *o = given;
        const char *after = strchr (o, '=');
        static const char *const words[] = { "loop count", "family type", "batch file", "rcvbuf size" };
        if (ip_same (o, "--"))
            break;
        if (o[1] == '-')
            o++;
        if (ip_same (o, "-4"))
            ip.family = AF_INET;
        else if (ip_same (o, "-6"))
            ip.family = AF_INET6;
        else if (ip_same (o, "-0"))
            ip.family = AF_PACKET;
        else if (ip_same (o, "-M"))
            ip.family = AF_MPLS;
        else if (ip_same (o, "-B"))
            ip.family = AF_BRIDGE;
        else if (ip_is (o, "-loops") || ip_is (o, "-family") || ip_is (o, "-batch") || (ip_is (o, "-rcvbuf") && o[2])) {
            int k = o[1] == 'l' ? 0 : o[1] == 'f' ? 1 : o[1] == 'b' ? 2 : 3;
            if (!ip.w)
                ip_fail (255, "Error: argument \"%s\" is required", words[k]);
            const char *word = ip_need ();
            if (k == 0)
                ip.loops = atoi (word);
            else if (k == 1)
                ip.family = ip_family_option (word);
            else if (k == 2)
                batch = word;
            else {
                unsigned long long v;
                if (ip_number (word, INT_MAX, &v) < 0)
                    ip_fail (255, "Invalid rcvbuf size '%s'", word);
            }
        } else if (ip_is (o, "-human") || ip_is (o, "-human-readable"))
            ip.human = 1;
        else if (ip_is (o, "-iec"))
            ip.iec = 1;
        else if (ip_is (o, "-stats") || ip_is (o, "-statistics"))
            ip.stats++;
        else if (ip_is (o, "-details"))
            ip.details++;
        else if (ip_is (o, "-resolve"))
            ip.resolve = 1;
        else if (ip_is (o, "-oneline"))
            ip.oneline = 1;
        else if (ip_is (o, "-timestamp"))
            ip.stamp = 1;
        else if (ip_is (o, "-tshort"))
            ip.stamp = 2;
        else if (ip_is (o, "-Version")) {
            puts ("ip utility, iproute2-6.15.0, bash-os");
            return 0;
        } else if (ip_is (o, "-force"))
            ip.force = 1;
        else if (ip_is (o, "-brief"))
            ip.brief = 1;
        else if (ip_is (o, "-json"))
            ip.json = 1;
        else if (ip_is (o, "-pretty"))
            ip.pretty = 1;
        else if (ip_is (o, "-color") || (after && after - o >= 2 && !strncmp (o, "-color", (size_t) (after - o)))) {
            if (!after || ip_same (after, "=always"))
                ip.color = 1;
            else if (ip_same (after, "=auto"))
                ip.color = isatty (1);
            else if (ip_same (after, "=never"))
                ip.color = 0;
            else
                ip_fail (255, "Option \"%s\" is unknown, try \"ip -help\".", o);
        } else if (ip_is (o, "-help"))
            ip_die (-2);
        else if (ip_is (o, "-netns")) {
            netns = ip.w ? ip_need () : NULL;
            if (!netns)
                ip_fail (255, "Cannot open network namespace \"(null)\": %s", strerror (ENOENT));
        } else if (ip_is (o, "-Numeric"))
            ip.numeric = 1;
        else if (ip_is (o, "-all"))
            ip.all = 1;
        else if (ip_is (o, "-echo"))
            ip.echo = 1;
        else
            ip_fail (255, "Option \"%s\" is unknown, try \"ip -help\".", o);
    }
    if (ip.color && ip_dark ())
        ip.color = 2;
    if (ip.json)
        ip.color = 0;

    /* What changes this process, or does not end by itself, gets its own. */
    int own = netns || batch, n = ip.w ? (int) strlen (ip_word ()) : 0;
    if (n > 2 && ip_is (ip_word (), "netns") && ip.w->next)
        own |= ip_same (ip.w->next->word->word, "add") || ip_same (ip.w->next->word->word, "exec");
    if (n > 1 && ip_is (ip_word (), "monitor"))
        own = 1;
    if (own && !apart) {
        ip_all_words = list;
        return bos_run_apart (list, ip_apart_main);
    }
    if (netns && in_enter (netns) < 0)
        return 255;
    if (batch)
        return ip_batch (batch);
    if (!ip.w)
        ip_die (-2);
    return ip_command ();
}

int
ip_builtin (WORD_LIST *list)
{
    int status = ip_run (list, 0);
    if (fflush (stdout) || ferror (stdout)) {
        clearerr (stdout);
        if (!status)
            status = 1;
    }
    ip_reset ();
    return status;
}

char *ip_doc[] = {
    "Show and change links, addresses, routes, rules and neighbours.",
    "",
    "Works over rtnetlink with the words, the output and the statuses of the ip",
    "of Debian. Objects: address, link, maddress, monitor, neighbour, netconf,",
    "netns, route, rule, tuntap and vrf.",
    "Unique prefixes are accepted for implemented objects, verbs, and selectors.",
    "`ip help' lists the options and `ip OBJECT help' the commands of an object.",
    "",
    "Changes need CAP_NET_ADMIN.",
    (char *) NULL
};

struct builtin baship_struct = {
    "baship",
    ip_builtin,
    BUILTIN_ENABLED,
    ip_doc,
    "baship [-46sdhjpobrcN] [-n NETNS] [-b FILE] OBJECT { COMMAND | help }",
    0
};
