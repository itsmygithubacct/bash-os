/* SPDX-License-Identifier: MIT */
/* ip - show and change links, addresses, routes, rules, neighbours and
   network namespaces, over rtnetlink.

   The words, the output in text and JSON, the messages and the statuses are
   those of the ip of Debian (iproute2); the code was written from the manual
   pages, the headers of the kernel and what that program does. The parts are
   in common/ip/, those that bridge.c uses too in common/ip-*.h. */

#include <config.h>
#include "loadables.h"
#include "run-apart.h"

#include "ip-core.h"
#include "ip-batch.h"
#include "ip-netns.h"
#include "ip-kinds.h"
#include "ip-link.h"
#include "ip/ip-encap.h"
#include "ip/ip-route.h"
#include "ip/ip-nexthop.h"
#include "ip/ip-token.h"
#include "ip/ip-tunnel.h"
#include "ip/ip-more.h"
#include "ip/ip-dump.h"
#include "ip/ip-tables.h"
#include "ip/ip-stats.h"
#include "ip/ip-xfrm.h"
#include "ip/ip-macsec.h"
#include "ip/ip-l2tp.h"
#include "ip/ip-genl.h"
#include "ip/ip-events.h"

static const char ip_usage[] =
    "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
    "       ip [ -force ] -batch FILE\n"
    "OBJECT := address | addrlabel | fou | help | ila | ioam | l2tp | link | macsec | maddress |\n"
    "       monitor | mptcp | mroute | mrule | neighbor | neighbour | netconf | netns | nexthop |\n"
    "       ntable | ntbl | route | rule | sr | stats | tap | tcpmetrics | token | tunnel | tuntap | vrf | xfrm\n"
    "OPTIONS := -4 | -6 | -0 | -M | -B | -f[amily] { inet | inet6 | link | mpls | bridge }\n"
    "       -echo            print kernel replies for changes\n"
    "       -rc[vbuf] BYTES  netlink receive buffer size\n"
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

static int
ip_help_object (void)
{
    return -2;
}

static const struct ip_object { const char *name; int (*run) (void); const char *usage; } ip_objects[] = {
    { "address", il_address, il_address_usage }, { "addrlabel", it_label, it_label_usage }, { "maddress", im_maddr, im_maddr_usage },
    { "route", ir_route, ir_usage }, { "rule", im_rules, im_rule_usage }, { "neighbor", im_neigh, im_neigh_usage },
    { "neighbour", im_neigh, im_neigh_usage }, { "ntable", it_nt, it_nt_usage }, { "ntbl", it_nt, it_nt_usage },
    { "link", il_link, il_link_usage }, { "l2tp", i2_l2tp, i2_usage }, { "fou", ig_fou, ig_fou_usage }, { "ila", ig_ila, ig_ila_usage },
    { "macsec", ic_macsec, ic_usage }, { "tunnel", iw_run, iw_usage }, { "tunl", iw_run, iw_usage },
    { "tuntap", im_tuntap, im_tuntap_usage }, { "tap", im_tuntap, im_tuntap_usage }, { "token", io_token, io_usage },
    { "tcpmetrics", it_tcp, it_tcp_usage }, { "tcp_metrics", it_tcp, it_tcp_usage }, { "monitor", im_monitor, im_monitor_usage },
    { "xfrm", iz_xfrm, iz_usage }, { "mroute", is_mroute, is_mroute_usage }, { "mrule", is_mrule, im_rule_usage },
    { "netns", in_netns, in_usage }, { "netconf", im_netconf, im_netconf_usage }, { "vrf", im_vrf, im_vrf_usage },
    { "sr", ig_sr, ig_sr_usage }, { "nexthop", ih_nexthop, ih_usage }, { "mptcp", it_mp, it_mp_usage }, { "ioam", ig_ioam, ig_ioam_usage },
    { "help", ip_help_object, ip_usage }, { "stats", is_stats, is_usage }, { NULL, 0, NULL } };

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

/* ---- options ---- */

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
    ip.apart = apart;
    /* On a terminal there is colour from the start, unless NO_COLOR is set. */
    const char *plain = getenv ("NO_COLOR");
    ip.color = isatty (1) && !(plain && *plain);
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
                ip.rcvbuf = (int) v;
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
            puts ("ip utility, iproute2-6.15.0, libbpf 1.5.0");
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
        own |= ip_is (ip.w->next->word->word, "exec");
    if (n && ip_is (ip_word (), "vrf") && ip.w->next)
        own |= ip_is (ip.w->next->word->word, "exec");
    if (n > 1 && ip_is (ip_word (), "monitor"))
        own = 1;
    /* These read the input, and ^C has to end that. */
    if (n && ip.w->next) {
        const char *word = ip.w->next->word->word;
        if ((ip_is (ip_word (), "xfrm") || ip_is (ip_word (), "mptcp") || ip_is (ip_word (), "ioam")) && ip_is (word, "monitor"))
            own = 1;
        if (ip_is (ip_word (), "route"))
            own |= (strlen (word) > 2 && ip_is (word, "restore")) || (strlen (word) > 4 && ip_is (word, "showdump"));
        else if (ip_is (ip_word (), "rule"))
            own |= ip_is (word, "restore");
    }
    if (n == 2 && ip_same (ip_word (), "sr") && ip.w->next && ip_is (ip.w->next->word->word, "hmac"))
        own = 1;
    if (own && !apart) {
        ip_all_words = list;
        return bos_run_apart (list, ip_apart_main);
    }
    if (netns && in_enter (netns) < 0)
        return 255;
    if (batch) {
        ip.apart = 0;
        return ip_batch (batch);
    }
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
    "Uses rtnetlink, generic netlink and XFRM sockets in the selected network namespace.",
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
