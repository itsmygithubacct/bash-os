/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "ip-core.h"
#include "ip-batch.h"
#include <linux/pkt_sched.h>
#include <linux/pkt_cls.h>
#include <linux/gen_stats.h>
#include <linux/tc_act/tc_gact.h>
#include <sched.h>
#include <linux/tc_act/tc_mirred.h>

static void tc_main (int argc, char **argv);
int tc_builtin (WORD_LIST *list) { return bos_run_apart (list, tc_main); }
char *tc_doc[] = { "Display and configure Linux traffic control. Use tc help for syntax.", NULL };
struct builtin tc_struct = { "tc", tc_builtin, BUILTIN_ENABLED, tc_doc, "tc [OPTIONS] OBJECT [COMMAND]", 0 };

/* All requests use the same tcmsg envelope. The kernel chooses the
   representation of TCA_OPTIONS by kind and by object. */
enum object { QDISC, CLASS, FILTER, CHAIN };
static const char *const objects[] = { "qdisc", "class", "filter", "chain" };
static const int types[] = { RTM_NEWQDISC, RTM_NEWTCLASS, RTM_NEWTFILTER, RTM_NEWCHAIN };
struct selection {
    enum object obj;
    unsigned dev, parent, handle, pref, proto, chain;
    int have_chain, graph, minor, block;
    const char *prefix, *indent;
};
static int graph, raw;
static double ticks = 15.625;
#define eq ip_same
#define next_arg ip_need
#define num ip_put_u
#define txt ip_put

static void
object_help (const char *obj, int status)
{
    if (eq (obj, "monitor"))
        ip_fail (255, "Usage: tc [-timestamp [-tshort] monitor");
    if (eq (obj, "qdisc"))
        fputs ("Usage: tc qdisc [ add | del | replace | change | show ] dev STRING\n"
               "Select root, parent CLASSID, ingress or clsact. Use handle ID to name a queue.\n"
               "Queues include pfifo, bfifo, prio, sfq, fq, fq_codel, codel, cake, netem, tbf and htb.\n"
               "Use tc qdisc show with an optional device and parent or handle.\n", stderr);
    else if (eq (obj, "class"))
        fputs ("Usage: tc class [ add | del | change | replace | show ] dev STRING\n"
               "Select parent ID or root, then classid ID. HTB classes take rate and optionally\n"
               "ceil, burst, cburst, quantum and prio. Use -g to display the hierarchy.\n", stderr);
    else if (eq (obj, "filter"))
        fputs ("Usage: tc filter [ add | del | change | replace | show ] [ dev STRING ]\n"
               "Select a device or block, then ingress, egress, root or parent ID.\n"
               "Use protocol, pref, handle and chain to identify a rule. Classifiers include\n"
               "flower, matchall, fw and u32. Use action to drop, pass, mirror or redirect.\n", stderr);
    else fputs ("Usage: tc chain [ add | del | show ] dev STRING [ chain INDEX ]\n", stderr);
    ip_die (status);
}

static void
usage (void)
{
    fputs ("Usage:\ttc [ OPTIONS ] OBJECT { COMMAND | help }\n"
           "Objects: qdisc, class, filter, chain, monitor\n"
           "Display: -statistics -details -raw -pretty -json -oneline -iec -graph -Numeric -brief\n"
           "Other options: -Version -help -timestamp -tshort -netns NAME -force -batch FILE\n"
           "Use tc OBJECT help for the commands and selectors of each object.\n", stderr);
    ip_die (0);
}

static void
kind_help (const char *kind)
{
    const char *syntax = "[ OPTIONS ]";
    if (eq (kind, "netem"))
        syntax = "[ limit PACKETS ]\nTime options include delay TIME [ JITTER [ CORRELATION ] ] and distribution NAME.\n"
                 "Use loss, reorder, corrupt or duplicate with a percentage. Optional rate and seed.";
    else if (eq (kind, "htb")) syntax = "[ default ID ] [ r2q DIVISOR ]\nFor a class supply rate RATE and optionally ceil RATE.";
    else if (eq (kind, "tbf")) syntax = "rate RATE burst SIZE { latency TIME | limit SIZE }";
    else if (eq (kind, "fq_codel")) syntax = "[ limit PACKETS ] [ flows NUMBER ] [ target TIME ] [ interval TIME ] [ ecn | noecn ]";
    else if (eq (kind, "prio")) syntax = "[ bands COUNT ] [ priomap BAND ... ]";
    else if (eq (kind, "sfq")) syntax = "[ perturb SECONDS ] [ limit PACKETS ] [ quantum SIZE ]";
    else if (eq (kind, "pfifo") || eq (kind, "bfifo")) syntax = "[ limit NUMBER ]";
    else if (eq (kind, "flower")) syntax = "[ ip_proto PROTOCOL ] [ dst_ip PREFIX ] [ dst_port PORT ] [ action ACTION ]";
    else if (eq (kind, "matchall")) syntax = "[ classid ID ] [ action ACTION ]";
    else if (eq (kind, "u32")) syntax = "match SELECTOR [ flowid ID ] [ action ACTION ]";
    ip_fail (1, "Usage: ... %s %s", kind, syntax);
}

static unsigned
id_value (const char *s, int major, const char *why)
{
    char *end;
    if (eq (s, "root")) return TC_H_ROOT;
    if (eq (s, "none")) return 0;
    if (*s == '-') ip_bad (s, why);
    unsigned long a = strtoul (s, &end, 16);
    if ((!*s || (*end && *end != ':')) || a > (major || *end ? 65535UL : UINT32_MAX))
        ip_bad (s, why);
    if (major) return a << 16;
    if (!*end) return a;
    unsigned long b = strtoul (end + 1, &end, 16);
    if (*end || b > 65535) ip_bad (s, why);
    return a << 16 | b;
}

static const char *
id_text (unsigned v)
{
    if (v == TC_H_ROOT) return "root";
    if (!TC_H_MIN (v)) return ip_text ("%x:", v >> 16);
    if (!TC_H_MAJ (v)) return ip_text (":%x", v);
    return ip_text ("%x:%x", v >> 16, v & 65535);
}

static unsigned
number (const char *s, unsigned most, const char *why)
{
    unsigned long long value;
    if (ip_number (s, most, &value)) ip_bad (s, why);
    return value;
}

static int
numeric_arg (void)
{
    return ip.w && (isdigit ((unsigned char)*ip_word ()) || *ip_word () == '.');
}

/* Rates are bytes per second, sizes are binary and times are microseconds. */
enum unit { COUNT, SIZE, TIME_US, RATE, PERCENT };
static unsigned
quantity (enum unit unit, const char *name)
{
    const char *s = next_arg ();
    char *end;
    double n = strtod (s, &end);
    if (end == s || !(n >= 0)) goto invalid;
    if (unit == PERCENT) {
        if ((*end && strcmp (end, "%")) || n > 100) goto invalid;
        n = n / 100 * UINT32_MAX + 0.5;
    } else if (unit == TIME_US) {
        if (!strcasecmp (end, "ms") || !strcasecmp (end, "msec")) n *= 1000;
        else if (!strcasecmp (end, "s") || !strcasecmp (end, "sec")) n *= 1000000;
        else if (*end && strcasecmp (end, "us") && strcasecmp (end, "usec")) goto invalid;
    } else if (unit == SIZE || unit == RATE) {
        const char *prefix = "kmgt";
        const char *p = *end ? strchr (prefix, tolower ((unsigned char)*end)) : NULL;
        if (p) {
            end++;
            int binary = tolower ((unsigned char)*end) == 'i';
            if (binary) end++;
            for (; p >= prefix; ++prefix) n *= binary || unit == SIZE ? 1024 : 1000;
        }
        if (!strcasecmp (end, "bit") || (!*end && unit == RATE)) n /= 8;
        else if (*end && strcasecmp (end, unit == RATE ? "bps" : "b")) goto invalid;
    } else if (*end || n > UINT32_MAX || n != (unsigned)n) goto invalid;
    if (n < 4294967296.) return (unsigned)n;
invalid:
    if (ip.object && eq (ip.object, "tbf"))
        ip_fail (1, "tbf: illegal value for \"%s\": \"%s\"", name, s);
    if (ip.object && (eq (ip.object, "pfifo") || eq (ip.object, "bfifo")))
        ip_fail (1, "%s: Illegal value for \"%s\": \"%s\"", ip.object, name, s);
    if (ip.object && eq (ip.object, "htb")) {
        fprintf (stderr, "Illegal \"%s\"\n", name);
        kind_help ("htb");
    }
    ip_fail (1, "Illegal \"%s\"", name);
}

static const char *
size_text (unsigned n)
{
    if (n >= 1048576 && (n % 1048576 < 1024 || n % 1048576 > 1048576 - 1024))
        return ip_text ("%lluMb", (n + 524288ULL) / 1048576);
    if (n >= 1024 && (n % 1024 < 16 || n % 1024 > 1008))
        return ip_text ("%lluKb", (n + 512ULL) / 1024);
    return ip_text ("%ub", n);
}

static const char *
time_text (double us)
{
    return us >= 1000000 ? ip_text ("%.3gs", us / 1000000) :
           us >= 1000 ? ip_text ("%.3gms", us / 1000) : ip_text ("%.3gus", us);
}

static const char *
rate_text (unsigned long long rate)
{
    unsigned long long bits = rate * 8;
    unsigned base = ip.iec ? 1024 : 1000, level = 0;
    while (bits && level < 4 && (!(bits % base) || bits >= base * 1000)) {
        bits /= base;
        level++;
    }
    return ip_text ("%llu%s%sbit", bits, level ? ip_text ("%c", " KMGT"[level]) : "",
                    ip.iec && level ? "i" : "");
}

static void
rate_out (const char *key, unsigned long long rate)
{
    num (key, NULL, rate);
    ip_only ("%s %s ", key, rate_text (rate));
}

static void
copy_attr (void *out, size_t length, ip_attrs a)
{
    memset (out, 0, length);
    if (a) memcpy (out, RTA_DATA (a), ip_size (a) < length ? ip_size (a) : length);
}
#define read_attr(v,a) copy_attr (&(v), sizeof (v), (a))

/* A distribution is a table of signed samples, not a file to execute. */
static void
distribution (struct ip_request *r, const char *name)
{
    if (!*name || strspn (name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen (name))
        ip_bad (name, "invalid distribution name");
    const char *paths[] = { getenv ("TC_LIB_DIR"), "/usr/lib/x86_64-linux-gnu/tc",
                            "/usr/lib/aarch64-linux-gnu/tc", "/usr/lib/tc" };
    FILE *in = NULL;
    for (unsigned i = 0; !in && i < sizeof paths / sizeof paths[0]; i++)
        if (paths[i]) in = fopen (ip_text ("%s/%s.dist", paths[i], name), "r");
    if (!in) ip_fail (1, "No distribution data for %s (%s//%s.dist: %s)", name,
                      paths[0] ? paths[0] : paths[1], name, strerror (errno));
    short values[NETEM_DIST_MAX];
    unsigned count = 0;
    char line[2048];
    while (fgets (line, sizeof line, in)) {
        char *at = line;
        while (*at) {
            char *end;
            long v = strtol (at, &end, 0);
            if (end == at) break;
            if (v < SHRT_MIN || v > SHRT_MAX || count == NETEM_DIST_MAX) {
                fclose (in);
                ip_fail (1, "Invalid distribution data");
            }
            values[count++] = v;
            at = end;
        }
    }
    fclose (in);
    ip_add (r, TCA_NETEM_DELAY_DIST, values, count * sizeof *values);
}

static void
netem_set (struct ip_request *r)
{
    struct tc_netem_qopt opt = { .limit = 1000 };
    struct tc_netem_corr corr = {0};
    struct tc_netem_reorder reorder = {0};
    struct tc_netem_corrupt corrupt = {0};
    struct tc_netem_rate rate = {0};
    unsigned long long seed = 0, delay = 0, jitter = 0;
    int ecn = 0, have_seed = 0;
    const char *dist = NULL;
    while (ip.w) {
        const char *key = next_arg ();
        if (eq (key, "limit")) opt.limit = quantity (COUNT, key);
        else if (eq (key, "distribution")) dist = next_arg ();
        else if (eq (key, "gap")) opt.gap = quantity (COUNT, key);
        else if (eq (key, "delay") || eq (key, "latency")) {
            delay = quantity (TIME_US, "latency") * 1000ULL;
            if (numeric_arg ()) jitter = quantity (TIME_US, "jitter") * 1000ULL;
            if (numeric_arg ()) corr.delay_corr = quantity (PERCENT, "delay correlation");
        } else if (eq (key, "loss") || eq (key, "drop")) {
            if (ip.w && eq (ip_word (), "random")) next_arg ();
            opt.loss = quantity (PERCENT, "loss percent");
            if (numeric_arg ()) corr.loss_corr = quantity (PERCENT, "loss correlation");
        } else if (eq (key, "duplicate")) {
            opt.duplicate = quantity (PERCENT, "duplicate percent");
            if (numeric_arg ()) corr.dup_corr = quantity (PERCENT, "duplicate correlation");
        } else if (eq (key, "reorder")) {
            reorder.probability = quantity (PERCENT, "reorder percent");
            if (numeric_arg ()) reorder.correlation = quantity (PERCENT, "reorder correlation");
        } else if (eq (key, "corrupt")) {
            corrupt.probability = quantity (PERCENT, "corrupt percent");
            if (numeric_arg ()) corrupt.correlation = quantity (PERCENT, "corrupt correlation");
        } else if (eq (key, "rate")) {
            rate.rate = quantity (RATE, "rate");
            if (numeric_arg ()) rate.packet_overhead = quantity (COUNT, "packet overhead");
            if (numeric_arg ()) rate.cell_size = quantity (COUNT, "cell size");
            if (numeric_arg ()) rate.cell_overhead = quantity (COUNT, "cell overhead");
        } else if (eq (key, "seed")) {
            if (ip_number (next_arg (), ULLONG_MAX, &seed)) ip_fail (1, "Illegal \"seed\"");
            have_seed = 1;
        } else if (eq (key, "ecn")) ecn = 1;
        else ip_fail (1, "What is \"%s\"?\nUsage: ... netem [ limit PACKETS ] [ delay TIME ] [ loss PERCENT ]", key);
    }
    if (reorder.probability && !delay) ip_fail (1, "reordering not possible without specifying some delay");
    if (reorder.probability && !opt.gap) opt.gap = 1;
    if (ecn && !opt.loss) ip_fail (1, "ecn requested without loss model");
    struct rtattr *nest = ip_add (r, TCA_OPTIONS, &opt, sizeof opt);
    if (dist) {
        distribution (r, dist);
        if (!delay || !jitter) ip_fail (1, "distribution specified but no latency and jitter values");
    }
    if (delay) ip_add (r, TCA_NETEM_LATENCY64, &delay, sizeof delay);
    if (jitter) ip_add (r, TCA_NETEM_JITTER64, &jitter, sizeof jitter);
    ip_add (r, TCA_NETEM_CORR, &corr, sizeof corr);
    ip_add (r, TCA_NETEM_REORDER, &reorder, sizeof reorder);
    ip_add (r, TCA_NETEM_CORRUPT, &corrupt, sizeof corrupt);
    if (rate.rate) ip_add (r, TCA_NETEM_RATE, &rate, sizeof rate);
    if (ecn) ip_add_u32 (r, TCA_NETEM_ECN, 1);
    if (have_seed) ip_add (r, TCA_NETEM_PRNG_SEED, &seed, sizeof seed);
    ip_nest_end (r, nest);
}

static void
decimal_out (const char *key, double value)
{
    if (ip.json) {
        ip_json_next (key);
        printf ("%.6g", value);
    }
}

static void
probability (const char *key, unsigned value, unsigned corr)
{
    if (!value) return;
    ip_open (eq (key, "loss") ? "loss-random" : key, '{');
    decimal_out (key, (double)value / UINT32_MAX);
    decimal_out ("correlation", (double)corr / UINT32_MAX);
    ip_only (" %s %g%%", key, value * 100. / UINT32_MAX);
    if (corr) ip_only (" %g%%", corr * 100. / UINT32_MAX);
    ip_close ();
}

static void
netem_out (ip_attrs options)
{
    struct tc_netem_qopt opt;
    struct tc_netem_corr corr;
    struct tc_netem_reorder reorder;
    struct tc_netem_corrupt corrupt;
    struct tc_netem_rate rate;
    ip_attrs a[TCA_NETEM_MAX + 1];
    if (ip_size (options) < sizeof opt) return;
    read_attr (opt, options);
    ip_attrs_of (a, TCA_NETEM_MAX, (char *)RTA_DATA (options) + sizeof opt, ip_size (options) - sizeof opt);
    read_attr (corr, a[TCA_NETEM_CORR]);
    read_attr (reorder, a[TCA_NETEM_REORDER]);
    read_attr (corrupt, a[TCA_NETEM_CORRUPT]);
    read_attr (rate, a[TCA_NETEM_RATE]);
    num ("limit", "limit %llu", opt.limit);
    double delay = ip_value (a[TCA_NETEM_LATENCY64]) / 1000.;
    double jitter = ip_value (a[TCA_NETEM_JITTER64]) / 1000.;
    if (delay) {
        ip_open ("delay", '{');
        decimal_out ("delay", delay / 1e6);
        decimal_out ("jitter", jitter / 1e6);
        decimal_out ("correlation", (double)corr.delay_corr / UINT32_MAX);
        ip_only (" delay %s", time_text (delay));
        if (jitter) ip_only ("  %s", time_text (jitter));
        if (corr.delay_corr) ip_only (" %g%%", corr.delay_corr * 100. / UINT32_MAX);
        ip_close ();
    }
    probability ("loss", opt.loss, corr.loss_corr);
    probability ("duplicate", opt.duplicate, corr.dup_corr);
    probability ("reorder", reorder.probability, reorder.correlation);
    probability ("corrupt", corrupt.probability, corrupt.correlation);
    if (rate.rate) {
        ip_open ("rate", '{');
        ip_only (" ");
        rate_out ("rate", rate.rate);
        num ("packetoverhead", rate.packet_overhead ? "packetoverhead %llu " : NULL, rate.packet_overhead);
        num ("cellsize", rate.cell_size ? "cellsize %llu " : NULL, rate.cell_size);
        num ("celloverhead", rate.cell_overhead ? "celloverhead %llu " : NULL, rate.cell_overhead);
        ip_close ();
    }
    if (a[TCA_NETEM_PRNG_SEED])
        num ("seed", rate.rate ? "seed %llu" : " seed %llu", ip_value (a[TCA_NETEM_PRNG_SEED]));
    ip_put_true ("ecn", " ecn ", ip_value (a[TCA_NETEM_ECN]));
    num ("gap", opt.gap ? " gap %llu" : NULL, opt.gap);
}

static unsigned
buffer_ticks (unsigned bytes, unsigned rate)
{
    double v = bytes * 1e6 * ticks / rate;
    if (v > UINT32_MAX) ip_fail (1, "burst is too large");
    return (unsigned)v;
}

static void
shaper_set (struct ip_request *r, int htb)
{
    unsigned rate = 0, ceil = 0, burst = 0, cburst = 0, limit = 0, latency = 0, mtu = 1600;
    struct tc_htb_opt h = {0};
    while (ip.w) {
        const char *s = next_arg ();
        if (eq (s, "rate")) rate = quantity (RATE, s);
        else if (eq (s, "burst") || eq (s, "buffer") || eq (s, "maxburst")) burst = quantity (SIZE, s);
        else if (htb && eq (s, "ceil")) ceil = quantity (RATE, s);
        else if (htb && (eq (s, "cburst") || eq (s, "cbuffer"))) cburst = quantity (SIZE, s);
        else if (htb && eq (s, "prio")) h.prio = quantity (COUNT, s);
        else if (htb && eq (s, "mtu")) mtu = quantity (SIZE, s);
        else if (htb && eq (s, "quantum")) h.quantum = quantity (SIZE, s);
        else if (!htb && eq (s, "limit")) {
            if (latency) ip_fail (1, "tbf: specifying both \"latency\" and \"limit\" is not allowed");
            limit = quantity (SIZE, s);
        } else if (!htb && ip_is (s, "latency")) {
            if (limit) ip_fail (1, "tbf: specifying both \"limit\" and \"/latency\" is not allowed");
            latency = quantity (TIME_US, s);
        }
        else ip_fail (1, "What is \"%s\"?", s);
    }
    struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
    if (htb) {
        if (!rate) ip_fail (1, "\"rate\" is required.");
        h.rate.rate = rate;
        h.ceil.rate = ceil ? ceil : rate;
        h.rate.linklayer = h.ceil.linklayer = TC_LINKLAYER_ETHERNET;
        h.buffer = buffer_ticks (burst ? burst : mtu, rate);
        h.cbuffer = buffer_ticks (cburst ? cburst : mtu, h.ceil.rate);
        ip_add (r, TCA_HTB_PARMS, &h, sizeof h);
    } else {
        if (!rate) fputs ("tbf: the \"rate\" parameter is mandatory.\n", stderr);
        if (!burst) fputs ("tbf: the \"burst\" parameter is mandatory.\n", stderr);
        if (!limit && !latency) fputs ("tbf: either \"limit\" or \"latency\" is required.\n", stderr);
        if (!rate || !burst || (!limit && !latency)) ip_die (1);
        struct tc_tbf_qopt t = {0};
        t.rate.rate = rate;
        t.rate.linklayer = TC_LINKLAYER_ETHERNET;
        t.buffer = buffer_ticks (burst, rate);
        unsigned long long cap = (unsigned long long)rate * latency / 1000000 + burst;
        if (!limit && cap > UINT32_MAX) ip_fail (1, "Illegal \"latency\"");
        t.limit = limit ? limit : cap;
        ip_add (r, TCA_TBF_PARMS, &t, sizeof t);
        ip_add_u32 (r, TCA_TBF_BURST, burst);
    }
    ip_nest_end (r, nest);
}

static void
burst_out (const char *key, unsigned bytes, struct tc_ratespec rate, int tbf)
{
    num (key, NULL, bytes);
    ip_only ("%s %s", key, size_text (bytes));
    if (ip.details) {
        num (ip_text ("%s_cell", key), "/%llu", 1U << (rate.cell_log & 31));
        if (tbf) ip_only (" ");
        num (eq (key, "burst") ? "mpu_rate" : "mpu_ceil", "mpu %llub", rate.mpu);
    }
}

static unsigned
buffer_bytes (unsigned buffer, unsigned rate)
{
    double v = buffer * (double)rate / (ticks * 1e6);
    return v > UINT32_MAX ? UINT32_MAX : (unsigned)v;
}

static void
htb_out (ip_attrs options, int is_class)
{
    ip_attrs a[TCA_HTB_MAX + 1];
    ip_nested (a, TCA_HTB_MAX, options);
    if (is_class) {
        struct tc_htb_opt h;
        if (!a[TCA_HTB_PARMS]) return;
        read_attr (h, a[TCA_HTB_PARMS]);
        if (!h.level) num ("prio", "prio %llu ", h.prio);
        if (ip.details && !h.level) num ("quantum", "quantum %llu ", h.quantum);
        rate_out ("rate", h.rate.rate);
        rate_out ("ceil", h.ceil.rate);
        if (ip.details) txt ("linklayer", "linklayer %s ", "ethernet");
        burst_out ("burst", buffer_bytes (h.buffer, h.rate.rate), h.rate, 0);
        ip_only (" ");
        burst_out ("cburst", buffer_bytes (h.cbuffer, h.ceil.rate), h.ceil, 0);
        if (ip.details) num ("level", " level %llu ", h.level);
        if (raw) ip_only ("buffer [%08x] cbuffer [%08x] ", h.buffer, h.cbuffer);
    } else {
        struct tc_htb_glob g;
        read_attr (g, a[TCA_HTB_INIT]);
        num ("r2q", "r2q %llu ", g.rate2quantum);
        ip_put_x ("default", "default %#llx ", g.defcls);
        num ("direct_packets_stat", "direct_packets_stat %llu", g.direct_pkts);
        if (ip.details) txt ("ver", " ver %s", ip_text ("%u.%u", g.version >> 16, g.version & 65535));
        if (a[TCA_HTB_DIRECT_QLEN]) num ("direct_qlen", " direct_qlen %llu", ip_value (a[TCA_HTB_DIRECT_QLEN]));
    }
}

struct codel_field { const char *key; int attr; enum unit unit; };
static const struct codel_field codel_fields[] = {
    { "limit", TCA_FQ_CODEL_LIMIT, COUNT }, { "flows", TCA_FQ_CODEL_FLOWS, COUNT },
    { "quantum", TCA_FQ_CODEL_QUANTUM, SIZE }, { "target", TCA_FQ_CODEL_TARGET, TIME_US },
    { "interval", TCA_FQ_CODEL_INTERVAL, TIME_US }, { "memory_limit", TCA_FQ_CODEL_MEMORY_LIMIT, SIZE },
    { "ecn", TCA_FQ_CODEL_ECN, COUNT }, { "ce_threshold", TCA_FQ_CODEL_CE_THRESHOLD, TIME_US },
    { "drop_batch", TCA_FQ_CODEL_DROP_BATCH_SIZE, COUNT }, {NULL, 0, 0}
};

static int
codel_id (const struct codel_field *f, int fq)
{
    if (fq || f->attr <= TCA_FQ_CODEL_ECN) return f->attr;
    return f->attr == TCA_FQ_CODEL_CE_THRESHOLD ? TCA_CODEL_CE_THRESHOLD : 0;
}

static const struct codel_field fq_fields[] = {
    {"limit", TCA_FQ_PLIMIT, COUNT}, {"flow_limit", TCA_FQ_FLOW_PLIMIT, COUNT},
    {"buckets", TCA_FQ_BUCKETS_LOG, COUNT}, {"orphan_mask", TCA_FQ_ORPHAN_MASK, COUNT},
    {"quantum", TCA_FQ_QUANTUM, SIZE}, {"initial_quantum", TCA_FQ_INITIAL_QUANTUM, SIZE},
    {"maxrate", TCA_FQ_FLOW_MAX_RATE, RATE}, {"low_rate_threshold", TCA_FQ_LOW_RATE_THRESHOLD, RATE},
    {"refill_delay", TCA_FQ_FLOW_REFILL_DELAY, TIME_US}, {"ce_threshold", TCA_FQ_CE_THRESHOLD, TIME_US},
    {"timer_slack", TCA_FQ_TIMER_SLACK, TIME_US}, {"horizon", TCA_FQ_HORIZON, TIME_US},
    {NULL, 0, 0}
};

static void
fq_set (struct ip_request *r)
{
    struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
    while (ip.w) {
        const char *s = next_arg ();
        if (eq (s, "pacing") || eq (s, "nopacing"))
            ip_add_u32 (r, TCA_FQ_RATE_ENABLE, *s == 'p');
        else if (eq (s, "horizon_drop") || eq (s, "horizon_cap"))
            ip_add_u8 (r, TCA_FQ_HORIZON_DROP, eq (s, "horizon_drop"));
        else {
            const struct codel_field *f = fq_fields;
            while (f->key && !eq (s, f->key)) f++;
            if (!f->key) ip_fail (1, "What is \"%s\"?", s);
            unsigned v = quantity (f->unit, s);
            if (eq (s, "buckets")) v = v <= 1 ? 0 : 32 - __builtin_clz (v-1);
            if (eq (s, "timer_slack")) {
                if (v > UINT32_MAX/1000) ip_fail (1, "Illegal \"timer_slack\"");
                v *= 1000;
            }
            ip_add_u32 (r, f->attr, v);
        }
    }
    ip_nest_end (r, nest);
}

static void
fq_out (ip_attrs opt)
{
    ip_attrs a[TCA_FQ_MAX+1];
    ip_nested (a, TCA_FQ_MAX, opt);
    for (const struct codel_field *f = fq_fields; f->key; f++) {
        unsigned v = ip_value (a[f->attr]);
        if (!a[f->attr] || v == UINT32_MAX) continue;
        if (f->attr == TCA_FQ_BUCKETS_LOG) v = 1U << (v & 31);
        if (f->attr == TCA_FQ_QUANTUM) {
            if (!ip_value (a[TCA_FQ_RATE_ENABLE])) {
                ip_put_true ("pacing", NULL, 0);
                ip_only ("nopacing ");
            }
#ifdef FQ_BANDS
            if (a[TCA_FQ_PRIOMAP]) {
                struct tc_prio_qopt p;
                read_attr (p, a[TCA_FQ_PRIOMAP]);
                num ("bands", "bands %llu priomap ", p.bands);
                ip_open ("priomap ", '[');
                for (int i = 0; i < 16; i++) num ("", "%llu ", p.priomap[i]);
                ip_close ();
            }
            if (a[TCA_FQ_WEIGHTS]) {
                unsigned weights[FQ_BANDS];
                read_attr (weights, a[TCA_FQ_WEIGHTS]);
                ip_open ("weights ", '[');
                ip_only ("weights ");
                for (int i = 0; i < FQ_BANDS; i++) num ("", "%llu ", weights[i]);
                ip_close ();
            }
#endif
        }
        if (f->unit == RATE) rate_out (f->key, v);
        else {
            num (f->key, NULL, v);
            ip_only ("%s ", f->key);
            if (f->unit == TIME_US) ip_only ("%s ", time_text (f->attr == TCA_FQ_TIMER_SLACK ? v/1000. : v));
            else if (f->unit == SIZE) ip_only ("%s ", size_text (v));
            else ip_only ("%u%s ", v, f->attr <= TCA_FQ_FLOW_PLIMIT ? "p" : "");
        }
    }
    if (ip_value (a[TCA_FQ_HORIZON_DROP])) ip_put_null ("horizon_drop", "horizon_drop ");
    else if (a[TCA_FQ_HORIZON_DROP]) ip_put_null ("horizon_cap", "horizon_cap ");
}

static const char *const diffserv[] = {"diffserv3", "diffserv4", "diffserv8", "besteffort", "precedence", NULL};
static const char *const flows[] = {"flowblind", "srchost", "dsthost", "hosts", "flows", "dual-srchost", "dual-dsthost", "triple-isolate", NULL};
static const char *const ack_modes[] = {"no-ack-filter", "ack-filter", "ack-filter-aggressive", NULL};
static const char *const atm_modes[] = {"noatm", "atm", "ptm", NULL};

static void
cake_set (struct ip_request *r)
{
    struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
    while (ip.w) {
        const char *s = next_arg ();
        if (eq (s, "bandwidth") || eq (s, "unlimited")) {
            uint64_t rate = *s == 'u' ? 0 : quantity (RATE, s);
            ip_add (r, TCA_CAKE_BASE_RATE64, &rate, sizeof rate);
        } else if (eq (s, "nat") || eq (s, "nonat")) ip_add_u32 (r, TCA_CAKE_NAT, eq (s, "nat"));
        else if (eq (s, "wash") || eq (s, "nowash")) ip_add_u32 (r, TCA_CAKE_WASH, *s == 'w');
        else if (eq (s, "ingress") || eq (s, "egress")) ip_add_u32 (r, TCA_CAKE_INGRESS, *s == 'i');
        else if (eq (s, "split-gso") || eq (s, "no-split-gso")) ip_add_u32 (r, TCA_CAKE_SPLIT_GSO, *s == 's');
        else if (eq (s, "rtt")) {
            unsigned us = quantity (TIME_US, s);
            ip_add_u32 (r, TCA_CAKE_RTT, us);
            ip_add_u32 (r, TCA_CAKE_TARGET, us/20);
        } else if (eq (s, "overhead")) ip_add_u32 (r, TCA_CAKE_OVERHEAD, quantity (COUNT, s));
        else if (eq (s, "mpu")) ip_add_u32 (r, TCA_CAKE_MPU, quantity (COUNT, s));
        else if (eq (s, "raw")) ip_add_u32 (r, TCA_CAKE_RAW, 1);
        else {
            const char *const *tables[] = {diffserv, flows, ack_modes, atm_modes};
            int ids[] = {TCA_CAKE_DIFFSERV_MODE, TCA_CAKE_FLOW_MODE, TCA_CAKE_ACK_FILTER, TCA_CAKE_ATM};
            int found = 0;
            for (int i = 0; i < 4; i++)
                for (int j = 0; tables[i][j]; j++)
                    if (eq (s, tables[i][j])) {
                        ip_add_u32 (r, ids[i], j);
                        found = 1;
                    }
            if (!found) ip_fail (1, "What is \"%s\"?", s);
        }
    }
    ip_nest_end (r, nest);
}

static void
cake_out (ip_attrs opt)
{
    ip_attrs a[TCA_CAKE_MAX+1];
    ip_nested (a, TCA_CAKE_MAX, opt);
    uint64_t rate = ip_value (a[TCA_CAKE_BASE_RATE64]);
    unsigned mode = ip_value (a[TCA_CAKE_DIFFSERV_MODE]), flow = ip_value (a[TCA_CAKE_FLOW_MODE]);
    unsigned ack = ip_value (a[TCA_CAKE_ACK_FILTER]), atm = ip_value (a[TCA_CAKE_ATM]);
    if (rate) rate_out ("bandwidth", rate);
    else txt ("bandwidth", "bandwidth %s ", "unlimited");
    if (mode < 5) txt ("diffserv", "%s ", diffserv[mode]);
    if (flow < 8) txt ("flowmode", "%s ", flows[flow]);
    int nat = !!ip_value (a[TCA_CAKE_NAT]), wash = !!ip_value (a[TCA_CAKE_WASH]);
    ip_put_true ("nat", NULL, nat);
    ip_put_true ("wash", NULL, wash);
    ip_only ("%snat %swash ", nat ? "" : "no", wash ? "" : "no");
    ip_put_true ("ingress", "ingress ", ip_value (a[TCA_CAKE_INGRESS]));
    if (ack < 3) {
        txt ("ack-filter", NULL, ack == 0 ? "disabled" : ack == 1 ? "enabled" : "aggressive");
        ip_only ("%s ", ack_modes[ack]);
    }
    int split = !!ip_value (a[TCA_CAKE_SPLIT_GSO]);
    ip_put_true ("split_gso", NULL, split);
    ip_only ("%ssplit-gso ", split ? "" : "no-");
    unsigned rtt = ip_value (a[TCA_CAKE_RTT]);
    num ("rtt", NULL, rtt);
    ip_only ("rtt %s ", time_text (rtt));
    ip_put_true ("raw", "raw ", (a[TCA_CAKE_RAW] != NULL));
    if (!(a[TCA_CAKE_RAW] != NULL) && atm < 3) txt ("atm", "%s ", atm_modes[atm]);
    num ("overhead", "overhead %llu ", ip_value (a[TCA_CAKE_OVERHEAD]));
    if (ip_value (a[TCA_CAKE_MPU])) num ("mpu", "mpu %llu ", ip_value (a[TCA_CAKE_MPU]));
    ip_put_x ("fwmark", NULL, ip_value (a[TCA_CAKE_FWMARK]));
}

static void
qdisc_set (struct ip_request *r, const char *kind, int is_class)
{
    if (eq (kind, "fq")) fq_set (r);
    else if (eq (kind, "cake")) cake_set (r);
    else if (eq (kind, "drr") && is_class) {
        struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
        if (ip.w && eq (ip_word (), "quantum")) {
            next_arg ();
            ip_add_u32 (r, TCA_DRR_QUANTUM, quantity (SIZE, "quantum"));
        }
        ip_nest_end (r, nest);
    } else if (eq (kind, "netem")) netem_set (r);
    else if (eq (kind, "tbf") || (is_class && eq (kind, "htb"))) shaper_set (r, is_class);
    else if (eq (kind, "htb")) {
        struct tc_htb_glob g = { .version = TC_HTB_PROTOVER, .rate2quantum = 10 };
        struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
        while (ip.w) {
            const char *s = next_arg ();
            if (eq (s, "default")) g.defcls = id_value (next_arg (), 0, "invalid default class");
            else if (eq (s, "r2q")) g.rate2quantum = quantity (COUNT, s);
            else if (eq (s, "direct_qlen")) ip_add_u32 (r, TCA_HTB_DIRECT_QLEN, quantity (COUNT, s));
            else if (eq (s, "offload")) ip_add (r, TCA_HTB_OFFLOAD, NULL, 0);
            else ip_fail (1, "What is \"%s\"?", s);
        }
        ip_add (r, TCA_HTB_INIT, &g, sizeof g);
        ip_nest_end (r, nest);
    } else if (eq (kind, "prio") || eq (kind, "pfifo_fast")) {
        struct tc_prio_qopt p = { 3, {1,2,2,2,1,2,0,0,1,1,1,1,1,1,1,1} };
        while (ip.w) {
            const char *s = next_arg ();
            if (eq (s, "bands")) p.bands = quantity (COUNT, s);
            else if (eq (s, "priomap")) {
                for (int i = 0; i < 16 && numeric_arg (); i++)
                    p.priomap[i] = number (next_arg (), 15, "invalid priority");
            } else ip_fail (1, "What is \"%s\"?", s);
        }
        ip_add (r, TCA_OPTIONS, &p, sizeof p);
    } else if (eq (kind, "sfq")) {
        struct tc_sfq_qopt_v1 p = {0};
        while (ip.w) {
            const char *s = next_arg ();
            if (eq (s, "perturb")) p.v0.perturb_period = quantity (COUNT, s);
            else if (eq (s, "quantum")) p.v0.quantum = quantity (SIZE, s);
            else if (eq (s, "limit")) p.v0.limit = quantity (COUNT, s);
            else if (eq (s, "divisor")) p.v0.divisor = quantity (COUNT, s);
            else if (eq (s, "flows")) p.v0.flows = quantity (COUNT, s);
            else if (eq (s, "depth")) p.depth = quantity (COUNT, s);
            else ip_fail (1, "What is \"%s\"?", s);
        }
        ip_add (r, TCA_OPTIONS, &p, sizeof p);
    } else if (eq (kind, "fq_codel") || eq (kind, "codel")) {
        struct rtattr *nest = ip_nest (r, TCA_OPTIONS);
        while (ip.w) {
            const char *s = next_arg ();
            const struct codel_field *f = codel_fields;
            if (eq (s, "noecn")) { ip_add_u32 (r, TCA_FQ_CODEL_ECN, 0); continue; }
            while (f->key && !eq (s, f->key)) f++;
            int id = codel_id (f, eq (kind, "fq_codel"));
            if (!id) ip_fail (1, "What is \"%s\"?", s);
            ip_add_u32 (r, id, eq (s, "ecn") ? 1 : quantity (f->unit, s));
        }
        ip_nest_end (r, nest);
    } else if (ip.w && (eq (kind, "pfifo") || eq (kind, "bfifo") || eq (kind, "pfifo_head_drop"))) {
        if (!eq (next_arg (), "limit")) ip_fail (1, "What is \"%s\"?", ip.last);
        ip_add_u32 (r, TCA_OPTIONS, quantity (SIZE, "limit"));
    }
    if (ip.w) ip_fail (1, "Unknown qdisc \"%s\", hence option \"%s\" is unparsable", kind, ip_word ());
}

static void
qdisc_out (const char *kind, ip_attrs opt)
{
    if (eq (kind, "ingress")) ip_only ("---------------- ");
    else if (!opt) return;
    else if (eq (kind, "fq")) fq_out (opt);
    else if (eq (kind, "cake")) cake_out (opt);
    else if (eq (kind, "htb")) htb_out (opt, 0);
    else if (eq (kind, "netem")) netem_out (opt);
    else if (eq (kind, "tbf")) {
        ip_attrs a[TCA_TBF_MAX + 1];
        struct tc_tbf_qopt t;
        ip_nested (a, TCA_TBF_MAX, opt);
        read_attr (t, a[TCA_TBF_PARMS]);
        if (!t.rate.rate) return;
        unsigned burst = buffer_bytes (t.buffer, t.rate.rate);
        rate_out ("rate", t.rate.rate);
        burst_out ("burst", burst, t.rate, 1);
        double lat = ((double)t.limit - burst) * 1e6 / t.rate.rate;
        if (lat >= 0) {
            num ("lat", NULL, (unsigned long long)lat);
            ip_only (" lat %s ", time_text (lat));
        } else num ("limit", " limit %llub ", t.limit);
        if (ip.details) txt ("linklayer", "linklayer %s ", "ethernet");
    } else if (eq (kind, "prio") || eq (kind, "pfifo_fast")) {
        struct tc_prio_qopt p;
        read_attr (p, opt);
        num ("bands", "bands %llu priomap", p.bands);
        ip_open ("priomap", '[');
        for (int i = 0; i < 16; i++) num ("", " %llu", p.priomap[i]);
        ip_close ();
        ip_put_true ("multiqueue", NULL, 0);
    } else if (eq (kind, "sfq")) {
        struct tc_sfq_qopt_v1 p;
        read_attr (p, opt);
        num ("limit", "limit %llup ", p.v0.limit);
        num ("quantum", NULL, p.v0.quantum);
        ip_only ("quantum %s ", size_text (p.v0.quantum));
        num ("depth", "depth %llu ", p.depth);
        if (ip.details) num ("flows", "flows %llu ", p.v0.flows);
        num ("divisor", "divisor %llu ", p.v0.divisor);
        if (p.v0.perturb_period) num ("perturb", "perturb %llusec ", p.v0.perturb_period);
    } else if (eq (kind, "fq_codel") || eq (kind, "codel")) {
        ip_attrs a[TCA_FQ_CODEL_MAX + 1];
        ip_nested (a, TCA_FQ_CODEL_MAX, opt);
        for (const struct codel_field *f = codel_fields; f->key; f++) {
            int id = codel_id (f, eq (kind, "fq_codel"));
            unsigned v = ip_value (a[id]);
            if (!id || !a[id] || !v) continue;
            if (eq (f->key, "ecn")) { ip_put_true ("ecn", "ecn ", 1); continue; }
            num (f->key, NULL, v);
            ip_only ("%s %s ", f->key, f->unit == TIME_US ? time_text (v) :
                     eq (f->key, "memory_limit") ? size_text (v) :
                     ip_text (eq (f->key, "limit") ? "%up" : "%u", v));
        }
    } else if (eq (kind, "bfifo")) {
        num ("limit", NULL, ip_value (opt));
        ip_only ("limit %s", size_text (ip_value (opt)));
    } else if (eq (kind, "pfifo") || eq (kind, "pfifo_head_drop"))
        num ("limit", "limit %llup", ip_value (opt));
}

/* The JSON order follows the counters for a single tin. The terminal
   table transposes those counters and groups the delay measurements. */
static void
cake_stats (ip_attrs app)
{
    ip_attrs a[TCA_CAKE_STATS_MAX+1], tins[TC_CAKE_MAX_TINS+1];
    ip_attrs fields[TC_CAKE_MAX_TINS][TCA_CAKE_TIN_STATS_MAX+1];
    ip_nested (a, TCA_CAKE_STATS_MAX, app);
    ip_nested (tins, TC_CAKE_MAX_TINS, a[TCA_CAKE_STATS_TIN_STATS]);
    int n = 0;
    while (n < TC_CAKE_MAX_TINS && tins[n+1]) {
        ip_nested (fields[n], TCA_CAKE_TIN_STATS_MAX, tins[n+1]);
        n++;
    }
    unsigned used = ip_value (a[TCA_CAKE_STATS_MEMORY_USED]);
    unsigned limit = ip_value (a[TCA_CAKE_STATS_MEMORY_LIMIT]);
    uint64_t capacity = ip_value (a[TCA_CAKE_STATS_CAPACITY_ESTIMATE64]);
    ip_line ();
    num ("memory_used", NULL, used);
    num ("memory_limit", NULL, limit);
    num ("capacity_estimate", NULL, capacity);
    ip_only (" memory used: %s of %s", size_text (used), size_text (limit));
    ip_line ();
    ip_only (" capacity estimate: %s", rate_text (capacity));
    ip_line ();
    num ("min_network_size", " min/max network layer size:     %8llu", ip_value (a[TCA_CAKE_STATS_MIN_NETLEN]));
    num ("max_network_size", " /%8llu", ip_value (a[TCA_CAKE_STATS_MAX_NETLEN]));
    ip_line ();
    num ("min_adj_size", " min/max overhead-adjusted size: %8llu", ip_value (a[TCA_CAKE_STATS_MIN_ADJLEN]));
    num ("max_adj_size", " /%8llu", ip_value (a[TCA_CAKE_STATS_MAX_ADJLEN]));
    ip_line ();
    num ("avg_hdr_offset", " average network hdr offset:     %8llu", ip_value (a[TCA_CAKE_STATS_AVG_NETOFF]));
    ip_line ();
    static const struct { int attr; const char *key, *label; enum unit unit; } rows[] = {
#define TIN(attr,key,label,unit) { TCA_CAKE_TIN_STATS_##attr, key, label, unit }
        TIN (THRESHOLD_RATE64, "threshold_rate", "thresh", RATE),
        TIN (SENT_BYTES64, "sent_bytes", "bytes", COUNT),
        TIN (BACKLOG_BYTES, "backlog_bytes", "backlog", SIZE),
        TIN (TARGET_US, "target_us", "target", TIME_US),
        TIN (INTERVAL_US, "interval_us", "interval", TIME_US),
        TIN (PEAK_DELAY_US, "peak_delay_us", "pk_delay", TIME_US),
        TIN (AVG_DELAY_US, "avg_delay_us", "av_delay", TIME_US),
        TIN (BASE_DELAY_US, "base_delay_us", "sp_delay", TIME_US),
        TIN (SENT_PACKETS, "sent_packets", "pkts", COUNT),
        TIN (WAY_INDIRECT_HITS, "way_indirect_hits", "way_inds", COUNT),
        TIN (WAY_MISSES, "way_misses", "way_miss", COUNT),
        TIN (WAY_COLLISIONS, "way_collisions", "way_cols", COUNT),
        TIN (DROPPED_PACKETS, "drops", "drops", COUNT),
        TIN (ECN_MARKED_PACKETS, "ecn_mark", "marks", COUNT),
        TIN (ACKS_DROPPED_PACKETS, "ack_drops", "ack_drop", COUNT),
        TIN (SPARSE_FLOWS, "sparse_flows", "sp_flows", COUNT),
        TIN (BULK_FLOWS, "bulk_flows", "bk_flows", COUNT),
        TIN (UNRESPONSIVE_FLOWS, "unresponsive_flows", "un_flows", COUNT),
        TIN (MAX_SKBLEN, "max_pkt_len", "max_len", COUNT),
        TIN (FLOW_QUANTUM, "flow_quantum", "quantum", COUNT)
#undef TIN
    };
    if (ip.json) {
        ip_open ("tins", '[');
        for (int i = 0; i < n; i++) {
            ip_open (NULL, '{');
            for (unsigned j = 0; j < sizeof rows / sizeof rows[0]; j++)
                num (rows[j].key, NULL, ip_value (fields[i][rows[j].attr]));
            ip_close ();
        }
        ip_close ();
        return;
    }
    ip_line ();
    ip_only ("%10s", "");
    for (int i = 0; i < n; i++) {
        const char *label = ip_text ("Tin %d", i);
        if (n == 3 || n == 4)
            label = i == 0 ? "Bulk" : i == 1 ? "Best Effort" : i == n-1 ? "Voice" : "Video";
        ip_only ("%13s", label);
    }
    ip_line ();
    static const int order[] = {0,3,4,5,6,7,2,8,1,9,10,11,12,13,14,15,16,17,18,19};
    for (unsigned j = 0; j < sizeof order / sizeof order[0]; j++) {
        int k = order[j];
        ip_only ("  %-8s", rows[k].label);
        for (int i = 0; i < n; i++) {
            unsigned long long v = ip_value (fields[i][rows[k].attr]);
            ip_only ("%13s", rows[k].unit == RATE ? rate_text (v) :
                     rows[k].unit == SIZE ? size_text (v) :
                     rows[k].unit == TIME_US ? time_text (v) : ip_text ("%llu", v));
        }
        ip_line ();
    }
}

static void
statistics (ip_attrs stats, const char *kind, int is_class, const char *indent)
{
    ip_attrs a[TCA_STATS_MAX + 1];
    struct gnet_stats_basic b;
    struct gnet_stats_queue q;
    ip_nested (a, TCA_STATS_MAX, stats);
    read_attr (b, a[TCA_STATS_BASIC]);
    read_attr (q, a[TCA_STATS_QUEUE]);
    if (is_class) ip_open ("stats", '{');
    ip_line ();
    ip_only ("%s", indent);
    num ("bytes", "Sent %llu bytes ", b.bytes);
    num ("packets", "%llu pkt ", a[TCA_STATS_PKT64] ? ip_value (a[TCA_STATS_PKT64]) : b.packets);
    num ("drops", "(dropped %llu, ", q.drops);
    num ("overlimits", "overlimits %llu ", q.overlimits);
    num ("requeues", "requeues %llu) ", q.requeues);
    ip_line ();
    ip_only ("%sbacklog %s ", indent, size_text (q.backlog));
    num ("backlog", NULL, q.backlog);
    num ("qlen", "%llup ", q.qlen);
    ip_only ("requeues %u", q.requeues);
    if (a[TCA_STATS_APP] && eq (kind, "fq_codel") && !is_class) {
        struct tc_fq_codel_xstats x;
        read_attr (x, a[TCA_STATS_APP]);
        ip_line ();
        num ("maxpacket", "  maxpacket %llu", x.qdisc_stats.maxpacket);
        num ("drop_overlimit", " drop_overlimit %llu", x.qdisc_stats.drop_overlimit);
        num ("new_flow_count", " new_flow_count %llu", x.qdisc_stats.new_flow_count);
        num ("ecn_mark", " ecn_mark %llu", x.qdisc_stats.ecn_mark);
        ip_line ();
        num ("new_flows_len", "  new_flows_len %llu", x.qdisc_stats.new_flows_len);
        num ("old_flows_len", " old_flows_len %llu", x.qdisc_stats.old_flows_len);
    } else if (a[TCA_STATS_APP] && eq (kind, "codel")) {
        struct tc_codel_xstats x;
        read_attr (x, a[TCA_STATS_APP]);
        ip_line ();
        num ("count", "  count %llu", x.count);
        num ("lastcount", " lastcount %llu", x.lastcount);
        num ("ldelay", NULL, x.ldelay);
        ip_only (" ldelay %s", time_text (x.ldelay));
        if (x.dropping) ip_put_true ("dropping", " dropping", 1);
        if (ip.json) {
            ip_json_next ("drop_next");
            printf ("%d", x.drop_next);
        } else ip_only (" drop_next %s", time_text (x.drop_next));
        ip_line ();
        num ("maxpacket", "  maxpacket %llu", x.maxpacket);
        num ("ecn_mark", " ecn_mark %llu", x.ecn_mark);
        num ("drop_overlimit", " drop_overlimit %llu", x.drop_overlimit);
    } else if (a[TCA_STATS_APP] && is_class && eq (kind, "htb")) {
        struct tc_htb_xstats x;
        read_attr (x, a[TCA_STATS_APP]);
        ip_line ();
        num ("lended", " lended: %llu", x.lends);
        num ("borrowed", " borrowed: %llu", x.borrows);
        num ("giants", " giants: %llu", x.giants);
        ip_line ();
        ip_only (" tokens: %d ctokens: %d", x.tokens, x.ctokens);
        if (ip.json) {
            ip_json_next ("tokens"); printf ("%d", x.tokens);
            ip_json_next ("ctokens"); printf ("%d", x.ctokens);
        }
        ip_line ();
    }
    if (eq (kind, "cake") && a[TCA_STATS_APP]) cake_stats (a[TCA_STATS_APP]);
    if (eq (kind, "fq") && a[TCA_STATS_APP]) {
        struct tc_fq_qd_stats x;
        read_attr (x, a[TCA_STATS_APP]);
        ip_line ();
        num ("flows", "  flows %llu", x.flows);
        num ("inactive", " (inactive %llu", x.inactive_flows);
        num ("throttled", " throttled %llu)", x.throttled_flows);
#ifdef FQ_BANDS
        for (int i = 0; i < FQ_BANDS; i++) {
            const char *key = ip_text ("band%d_pkts", i);
            ip_only (" %s ", key);
            num (key, "%llu", x.band_pkt_count[i]);
        }
#endif
        ip_line ();
        num ("gc", "  gc %llu", x.gc_flows);
        num ("highprio", " highprio %llu", x.highprio_packets);
        num ("throttled", " throttled %llu", x.throttled);
    }
    if (eq (kind, "drr") && a[TCA_STATS_APP]) {
        ip_line ();
        ip_only (" deficit %s ", size_text (ip_value (a[TCA_STATS_APP])));
    }
    if (is_class) ip_close ();
}

struct mapping { const char *name; unsigned value; };
static const struct mapping protocols[] = {
    {"ip", 0x800}, {"ipv6", 0x86dd}, {"all", 3}, {"arp", 0x806},
    {"802.1Q", 0x8100}, {"802.1ad", 0x88a8}, {"mpls_uc", 0x8847}, {NULL, 0}
};
static const struct mapping transports[] = {
    {"tcp", 6}, {"udp", 17}, {"icmp", 1}, {"icmpv6", 58}, {"sctp", 132}, {NULL, 0}
};
static const struct mapping actions[] = {
    {"pass", TC_ACT_OK}, {"drop", TC_ACT_SHOT}, {"pipe", TC_ACT_PIPE},
    {"reclassify", TC_ACT_RECLASSIFY}, {"continue", TC_ACT_UNSPEC},
    {"stolen", TC_ACT_STOLEN}, {"ok", TC_ACT_OK}, {"shot", TC_ACT_SHOT}, {NULL, 0}
};

static const char *
mapped (const struct mapping *map, unsigned v)
{
    for (; map->name; map++) if (v == map->value) return map->name;
    return ip_text ("[%u]", v);
}

static unsigned
lookup (const struct mapping *map, const char *s, unsigned max)
{
    for (; map->name; map++) if (!strcasecmp (s, map->name)) return map->value;
    return number (s, max, "invalid protocol");
}

struct classifier { const char *name; int classid, flags, act; };
static const struct classifier classifiers[] = {
    {"matchall", TCA_MATCHALL_CLASSID, TCA_MATCHALL_FLAGS, TCA_MATCHALL_ACT},
    {"flower", TCA_FLOWER_CLASSID, TCA_FLOWER_FLAGS, TCA_FLOWER_ACT},
    {"u32", TCA_U32_CLASSID, TCA_U32_FLAGS, TCA_U32_ACT},
    {"fw", TCA_FW_CLASSID, 0, TCA_FW_ACT},
    {"basic", TCA_BASIC_CLASSID, 0, TCA_BASIC_ACT}, {NULL, 0, 0, 0}
};

static const struct classifier *
classifier (const char *kind)
{
    const struct classifier *c = classifiers;
    while (c->name && !eq (kind, c->name)) c++;
    return c;
}

static void
ipv4_key (const char *word, uint32_t *addr, uint32_t *mask)
{
    char *s = ip_copy (word), *slash = strchr (s, '/');
    unsigned bits = 32;
    if (slash) {
        *slash++ = 0;
        bits = number (slash, 32, "invalid prefix length");
    }
    if (inet_pton (AF_INET, s, addr) != 1) ip_bad (word, "invalid address");
    *mask = bits ? htonl (UINT32_MAX << (32 - bits)) : 0;
    *addr &= *mask;
}

static const char *
ipv4_text (uint32_t addr, uint32_t mask)
{
    char buf[INET_ADDRSTRLEN];
    unsigned bits = __builtin_popcount (mask);
    inet_ntop (AF_INET, &addr, buf, sizeof buf);
    return bits == 32 ? ip_copy (buf) : ip_text ("%s/%u", buf, bits);
}

static void
action_set (struct ip_request *r, int type)
{
    struct rtattr *outer = ip_nest (r, type);
    for (int i = 1;; i++) {
        const char *s = next_arg ();
        if (eq (s, "gact")) s = next_arg ();
        struct rtattr *one = ip_nest (r, i);
        if (eq (s, "mirred")) {
            const char *dir = next_arg (), *how = next_arg ();
            if (!eq (dir, "ingress") && !eq (dir, "egress")) ip_bad (dir, "invalid direction");
            if (!eq (how, "redirect") && !eq (how, "mirror")) ip_bad (how, "invalid mirred action");
            if (!eq (next_arg (), "dev")) ip_bad (ip.last, "expected dev");
            const char *dev = next_arg ();
            struct tc_mirred act = { .ifindex = if_nametoindex (dev) };
            if (!act.ifindex) ip_no_device (dev);
            act.eaction = eq (dir, "ingress") ? TCA_INGRESS_REDIR : TCA_EGRESS_REDIR;
            if (eq (how, "mirror")) act.eaction++;
            act.action = eq (how, "mirror") ? TC_ACT_PIPE : TC_ACT_STOLEN;
            ip_add_text (r, TCA_ACT_KIND, "mirred");
            struct rtattr *opt = ip_nest (r, TCA_ACT_OPTIONS);
            ip_add (r, TCA_MIRRED_PARMS, &act, sizeof act);
            ip_nest_end (r, opt);
        } else {
            const struct mapping *entry = actions;
            while (entry->name && !eq (entry->name, s)) entry++;
            if (!entry->name) ip_fail (1, "Bad action type %s", s);
            struct tc_gact act = { .action = entry->value };
            if (ip.w && eq (ip_word (), "index")) {
                next_arg ();
                act.index = quantity (COUNT, "index");
            }
            ip_add_text (r, TCA_ACT_KIND, "gact");
            struct rtattr *opt = ip_nest (r, TCA_ACT_OPTIONS);
            ip_add (r, TCA_GACT_PARMS, &act, sizeof act);
            ip_nest_end (r, opt);
        }
        ip_nest_end (r, one);
        if (!ip.w || !eq (ip_word (), "action")) break;
        next_arg ();
    }
    ip_nest_end (r, outer);
}

static void
flower_address (struct ip_request *r, int dst, const char *word)
{
    if (!strchr (word, ':')) {
        int id = dst ? TCA_FLOWER_KEY_IPV4_DST : TCA_FLOWER_KEY_IPV4_SRC;
        uint32_t addr, mask;
        ipv4_key (word, &addr, &mask);
        ip_add_u32 (r, id, addr);
        ip_add_u32 (r, id + 1, mask);
        return;
    }
    int id = dst ? TCA_FLOWER_KEY_IPV6_DST : TCA_FLOWER_KEY_IPV6_SRC;
    char *s = ip_copy (word), *slash = strchr (s, '/');
    unsigned bits = 128;
    if (slash) {
        *slash++ = 0;
        bits = number (slash, 128, "invalid prefix length");
    }
    uint8_t addr[16], mask[16];
    if (inet_pton (AF_INET6, s, addr) != 1) ip_bad (word, "invalid address");
    for (int i = 0; i < 16; i++) {
        unsigned n = bits > 8 ? 8 : bits;
        mask[i] = 255U << (8-n);
        addr[i] &= mask[i];
        bits -= n;
    }
    ip_add (r, id, addr, 16);
    ip_add (r, id+1, mask, 16);
}

static unsigned
filter_handle (const char *s, const char *kind)
{
    if (!kind || !eq (kind, "u32") || !strchr (s, ':'))
        return number (s, UINT32_MAX, "invalid handle");
    char *end;
    unsigned long table = strtoul (s, &end, 16);
    if (table > 4095 || *end != ':') ip_bad (s, "invalid handle");
    unsigned long bucket = strtoul (end+1, &end, 16);
    if (bucket > 255 || (*end && *end != ':')) ip_bad (s, "invalid handle");
    unsigned long order = *end ? strtoul (end+1, &end, 16) : 0;
    if (*end || order > 4095) ip_bad (s, "invalid handle");
    return table << 20 | bucket << 12 | order;
}

static void
filter_set (struct ip_request *r, const char *kind, unsigned proto)
{
    const struct classifier *c = classifier (kind);
    int flower = eq (kind, "flower"), u32 = eq (kind, "u32");
    unsigned transport = 0, flags = 0;
    struct tc_u32_sel *sel = ip_alloc (sizeof *sel + 32 * sizeof (struct tc_u32_key));
    struct rtattr *opt = ip_nest (r, TCA_OPTIONS);
    if (flower && proto && proto != 3) ip_add_u16 (r, TCA_FLOWER_KEY_ETH_TYPE, htons (proto));
    while (ip.w) {
        const char *s = next_arg ();
        if (!c->name) ip_fail (1, "Unknown filter \"%s\", hence option \"%s\" is unparsable", kind, s);
        if (eq (s, "flowid") || eq (s, "classid"))
            ip_add_u32 (r, c->classid, id_value (next_arg (), 0, "invalid class ID"));
        else if (eq (s, "action")) action_set (r, c->act);
        else if (c->flags && eq (s, "skip_hw")) flags |= TCA_CLS_FLAGS_SKIP_HW;
        else if (c->flags && eq (s, "skip_sw")) flags |= TCA_CLS_FLAGS_SKIP_SW;
        else if (flower && eq (s, "ip_proto")) {
            transport = lookup (transports, next_arg (), 255);
            ip_add_u8 (r, TCA_FLOWER_KEY_IP_PROTO, transport);
        } else if (flower && (eq (s, "dst_ip") || eq (s, "src_ip"))) {
            flower_address (r, *s == 'd', next_arg ());
        } else if (flower && (eq (s, "dst_port") || eq (s, "src_port"))) {
            if (transport != 6 && transport != 17) ip_bad (s, "illegal port");
            int id = transport == 6 ? TCA_FLOWER_KEY_TCP_SRC : TCA_FLOWER_KEY_UDP_SRC;
            ip_add_u16 (r, id + (*s == 'd'), htons (number (next_arg (), 65535, "invalid port")));
        } else if (u32 && eq (s, "match")) {
            if (sel->nkeys == 32) ip_fail (1, "Too many keys");
            struct tc_u32_key *k = &sel->keys[sel->nkeys++];
            s = next_arg ();
            if (eq (s, "ip")) {
                s = next_arg ();
                if (eq (s, "src") || eq (s, "dst")) {
                    k->off = *s == 's' ? 12 : 16;
                    ipv4_key (next_arg (), &k->val, &k->mask);
                } else if (eq (s, "protocol") || eq (s, "sport") || eq (s, "dport")) {
                    int shift = *s == 'd' ? 0 : 16;
                    k->off = *s == 'p' ? 8 : 20;
                    k->val = htonl (number (next_arg (), 65535, "invalid match") << shift);
                    k->mask = htonl (number (next_arg (), 65535, "invalid mask") << shift);
                } else ip_bad (s, "invalid IP match");
            } else if (eq (s, "u32")) {
                k->val = htonl (number (next_arg (), UINT32_MAX, "invalid match"));
                k->mask = htonl (number (next_arg (), UINT32_MAX, "invalid mask"));
                if (ip.w && eq (ip_word (), "at")) {
                    next_arg ();
                    k->off = quantity (COUNT, "offset");
                }
            } else ip_bad (s, "invalid match");
            k->val &= k->mask;
        } else ip_fail (1, "What is \"%s\"?", s);
    }
    if (u32) {
        sel->flags = TC_U32_TERMINAL;
        ip_add (r, TCA_U32_SEL, sel, sizeof *sel + sel->nkeys * sizeof (struct tc_u32_key));
    }
    if (flags) ip_add_u32 (r, c->flags, flags);
    ip_nest_end (r, opt);
}

static void
action_out (ip_attrs list)
{
    ip_attrs entries[TCA_ACT_MAX_PRIO + 1];
    ip_nested (entries, TCA_ACT_MAX_PRIO, list);
    ip_open ("actions", '[');
    for (int i = 1; i <= TCA_ACT_MAX_PRIO && entries[i]; i++) {
        ip_attrs a[TCA_ACT_MAX + 1], g[TCA_GACT_MAX + 1];
        ip_nested (a, TCA_ACT_MAX, entries[i]);
        const char *kind = ip_string (a[TCA_ACT_KIND]);
        ip_open (NULL, '{');
        ip_line ();
        num ("order", "\taction order %llu: ", i);
        txt ("kind", "%s ", kind);
        if (eq (kind, "gact")) {
            struct tc_gact act;
            ip_nested (g, TCA_GACT_MAX, a[TCA_ACT_OPTIONS]);
            read_attr (act, g[TCA_GACT_PARMS]);
            ip_open ("control_action", '{');
            txt ("type", "action %s", mapped (actions, act.action));
            ip_close ();
            ip_line ();
            ip_open ("prob", '{');
            txt ("random_type", "\t random type %s ", "none");
            ip_open ("control_action", '{');
            txt ("type", "%s ", "pass");
            ip_close ();
            num ("val", "val %llu", 0);
            ip_close ();
            ip_line ();
            num ("index", "\t index %llu", act.index);
            num ("ref", " ref %llu", act.refcnt);
            num ("bind", " bind %llu", act.bindcnt);
            if (ip.stats && g[TCA_GACT_TM]) {
                struct tcf_t tm;
                read_attr (tm, g[TCA_GACT_TM]);
                num ("installed", " installed %llu sec", tm.install / 100);
                num ("last_used", " used %llu sec", tm.lastuse / 100);
            }
        }
        if (eq (kind, "mirred")) {
            ip_attrs ma[TCA_MIRRED_MAX+1];
            struct tc_mirred act;
            ip_nested (ma, TCA_MIRRED_MAX, a[TCA_ACT_OPTIONS]);
            read_attr (act, ma[TCA_MIRRED_PARMS]);
            int ingress = act.eaction >= TCA_INGRESS_REDIR;
            int redirect = act.eaction == TCA_INGRESS_REDIR || act.eaction == TCA_EGRESS_REDIR;
            txt ("mirred_action", NULL, redirect ? "redirect" : "mirror");
            txt ("direction", NULL, ingress ? "ingress" : "egress");
            ip_only ("(%s %s to device ", ingress ? "Ingress" : "Egress", redirect ? "Redirect" : "Mirror");
            txt ("to_dev", "%s) ", ip_device (act.ifindex));
            ip_open ("control_action", '{');
            txt ("type", "%s", mapped (actions, act.action));
            ip_close ();
            ip_line ();
            num ("index", "\tindex %llu", act.index);
            num ("ref", " ref %llu", act.refcnt);
            num ("bind", " bind %llu", act.bindcnt);
            if (ip.stats && ma[TCA_MIRRED_TM]) {
                struct tcf_t tm;
                read_attr (tm, ma[TCA_MIRRED_TM]);
                num ("installed", " installed %llu sec", tm.install / 100);
                num ("last_used", " used %llu sec", tm.lastuse / 100);
            }
        }
        if (ip.stats && a[TCA_ACT_STATS]) {
            ip_line ();
            ip_only ("\tAction statistics:");
            statistics (a[TCA_ACT_STATS], kind, 1, "\t");
        }
        ip_line ();
        ip_close ();
    }
    ip_close ();
}

static void
flower_keys (ip_attrs *a)
{
    unsigned eth = ntohs (ip_value (a[TCA_FLOWER_KEY_ETH_TYPE]));
    unsigned proto = ip_value (a[TCA_FLOWER_KEY_IP_PROTO]);
    ip_open ("keys", '{');
    if (eth) txt ("eth_type", "\n  eth_type %s", eth == 0x800 ? "ipv4" : mapped (protocols, eth));
    if (proto) txt ("ip_proto", "\n  ip_proto %s", mapped (transports, proto));
    for (int i = 0; i < 2; i++) {
        int id6 = i ? TCA_FLOWER_KEY_IPV6_SRC : TCA_FLOWER_KEY_IPV6_DST;
        if (ip_size (a[id6]) == 16 && ip_size (a[id6+1]) == 16) {
            char addr[INET6_ADDRSTRLEN];
            unsigned bits = 0;
            const unsigned char *mask = RTA_DATA (a[id6+1]);
            for (int j = 0; j < 16; j++) bits += __builtin_popcount (mask[j]);
            inet_ntop (AF_INET6, RTA_DATA (a[id6]), addr, sizeof addr);
            txt (i ? "src_ip" : "dst_ip", i ? "\n  src_ip %s" : "\n  dst_ip %s",
                 bits == 128 ? addr : ip_text ("%s/%u", addr, bits));
        }
        int id = i ? TCA_FLOWER_KEY_IPV4_SRC : TCA_FLOWER_KEY_IPV4_DST;
        if (a[id]) txt (i ? "src_ip" : "dst_ip", i ? "\n  src_ip %s" : "\n  dst_ip %s",
                        ipv4_text (ip_value (a[id]), ip_value (a[id+1])));
    }
    int id = proto == 6 ? TCA_FLOWER_KEY_TCP_SRC : TCA_FLOWER_KEY_UDP_SRC;
    if (a[id]) num ("src_port", "\n  src_port %llu", ntohs (ip_value (a[id])));
    if (a[id+1]) num ("dst_port", "\n  dst_port %llu", ntohs (ip_value (a[id+1])));
    ip_close ();
}

static void
u32_keys (ip_attrs *a)
{
    ip_attrs sel = a[TCA_U32_SEL], counts = a[TCA_U32_PCNT];
    if (ip_size (sel) < sizeof (struct tc_u32_sel)) return;
    struct tc_u32_sel *s = RTA_DATA (sel);
    struct tc_u32_pcnt pc;
    read_attr (pc, counts);
    if (ip.stats && counts) {
        num ("rule_hit", "(rule hit %llu", pc.rcnt);
        num ("success", " success %llu)", pc.rhit);
    }
    for (unsigned i = 0; i < s->nkeys && sizeof *s + (i+1)*sizeof *s->keys <= ip_size (sel); i++) {
        struct tc_u32_key k = s->keys[i];
        uint32_t v = ntohl (k.val), mask = ntohl (k.mask);
        int ports = k.off == 20 && (mask == 65535 || mask == 0xffff0000);
        if (!ip.pretty || (mask && !ports)) ip_line ();
        if (ip.pretty && !mask) {
            ip_open ("match", '{');
            ip_close ();
        } else if (ip.pretty && ports) {
            ip_open ("match", '{');
            if (mask == 65535) num ("dport", "match dport %llu", v);
            else num ("sport", "match sport %llu", v >> 16);
            ip_close ();
        } else if (ip.pretty && k.off == 8 && mask == 0xff0000) {
            ip_open ("match", '{');
            num ("ip_protocol", "  match IP protocol %llu", v >> 16);
            ip_close ();
        } else if (ip.pretty && (k.off == 12 || k.off == 16)) {
            const char *dir = k.off == 12 ? "src" : "dst";
            ip_only ("  match IP %s %s/%d", dir, ipv4_text (k.val, UINT32_MAX), __builtin_popcount (k.mask));
            ip_open ("match", '{');
            ip_open (dir, '{');
            txt ("address", NULL, ipv4_text (k.val, UINT32_MAX));
            num ("prefixlen", NULL, __builtin_popcount (k.mask));
            ip_close ();
            ip_close ();
        } else {
            ip_open ("match", '{');
            txt ("value", "  match %s", ip_text (ip.json ? "%x" : "%08x", v));
            txt ("mask", "/%s", ip_text (ip.json ? "%x" : "%08x", mask));
            txt ("offmask", NULL, "");
            num ("off", " at %llu", (unsigned)k.off);
            ip_close ();
        }
        if (ip.stats && ip_size (counts) >= sizeof pc + (i+1)*8) {
            uint64_t success;
            memcpy (&success, (char *)RTA_DATA (counts) + sizeof pc + i*8, 8);
            num ("success", " (success %llu ) ", success);
        }
    }
}

static void
filter_out (const char *kind, unsigned handle, ip_attrs opt)
{
    const struct classifier *c = classifier (kind);
    if (!c->name) return;
    ip_attrs a[TCA_FLOWER_MAX + 1];
    ip_nested (a, TCA_FLOWER_MAX, opt);
    unsigned flags = ip_value (a[c->flags]);
    int u32 = eq (kind, "u32");
    if (u32) {
        unsigned ht = handle >> 20, bucket = (handle >> 12) & 255, order = handle & 4095;
        const char *fh = order ? ip_text ("%x:%s:%x", ht, bucket ? ip_text ("%x", bucket) : "", order)
                               : ip_text ("%x:", ht);
        txt ("fh", "fh %s", raw ? ip_text ("%s[%08x]", fh, handle) : fh);
        ip_only (" ");
        if (a[TCA_U32_DIVISOR]) num ("ht_divisor", "ht divisor %llu ", ip_value (a[TCA_U32_DIVISOR]));
        if (order) {
            num ("order", "order %llu ", order);
            txt ("key_ht", "key ht %s ", ip_text ("%x", ht));
            txt ("bkt", "bkt %s ", ip_text ("%x", bucket));
        }
    } else if (eq (kind, "fw")) {
        ip_open ("fw", '{');
        ip_put_x ("mark", "handle %#llx ", handle);
        ip_put_x ("mask", NULL, a[TCA_FW_MASK] ? ip_value (a[TCA_FW_MASK]) : UINT32_MAX);
        ip_close ();
    } else num ("handle", "handle 0x%llx ", handle);
    if (a[c->classid]) txt (u32 ? "flowid" : "classid", u32 ? "flowid %s " : "classid %s ",
                            id_text (ip_value (a[c->classid])));
    if (u32 && !a[c->classid] && ip_size (a[TCA_U32_SEL]) >= sizeof (struct tc_u32_sel) &&
        (((struct tc_u32_sel *)RTA_DATA (a[TCA_U32_SEL]))->flags & TC_U32_TERMINAL))
        ip_only ("terminal flowid ");
    if (eq (kind, "flower")) flower_keys (a);
    if (flags & TCA_CLS_FLAGS_SKIP_HW) ip_put_true ("skip_hw", u32 ? "skip_hw " : "\n  skip_hw", 1);
    if (flags & TCA_CLS_FLAGS_SKIP_SW) ip_put_true ("skip_sw", u32 ? "skip_sw " : "\n  skip_sw", 1);
    if (flags & TCA_CLS_FLAGS_NOT_IN_HW) ip_put_true ("not_in_hw", u32 ? "not_in_hw " : "\n  not_in_hw", 1);
    if (flags & TCA_CLS_FLAGS_IN_HW) ip_put_true ("in_hw", u32 ? "in_hw " : "\n  in_hw", 1);
    if (ip.stats && eq (kind, "matchall") && a[TCA_MATCHALL_PCNT])
        num ("rule_hit", " (rule hit %llu)", ip_value (a[TCA_MATCHALL_PCNT]));
    if (u32) u32_keys (a);
    if (a[c->act]) action_out (a[c->act]);
}

static void
record (struct nlmsghdr *h, const struct selection *sel)
{
    ip_attrs a[TCA_MAX + 1];
    struct tcmsg *m = ip_message_attrs (h, sizeof *m, a, TCA_MAX);
    if (!m) return;
    int obj = sel->obj, deleted = h->nlmsg_type == types[obj]+1;
    unsigned parent = m->tcm_parent, handle = m->tcm_handle;
    unsigned proto = ntohs (m->tcm_info), pref = m->tcm_info >> 16;
    if (sel->dev && sel->dev != (unsigned)m->tcm_ifindex) return;
    if (obj == QDISC && sel->parent && parent != sel->parent) return;
    if (obj <= CLASS && sel->handle && handle != sel->handle) return;
    if (obj == FILTER && ((sel->proto && proto != sel->proto) || (sel->pref && pref != sel->pref))) return;
    if (obj == FILTER && ip.brief && handle) return;
    const char *kind = ip_string (a[TCA_KIND]);
    int tree = obj == CLASS && sel->graph && !ip.json;
    ip_open (NULL, '{');
    if (deleted) ip_put_true ("deleted", "deleted ", 1);
    else if (obj >= FILTER && h->nlmsg_flags & NLM_F_CREATE) ip_only ("added ");
    if (!tree) ip_only ("%s ", objects[obj]);
    if (obj <= CLASS) {
        if (tree) ip_only ("%s+---(%s) %s ", sel->prefix, id_text (handle), kind);
        else {
            txt (obj == QDISC ? "kind" : "class", "%s ", kind);
            txt ("handle", "%s", id_text (sel->minor ? TC_H_MIN (handle) : handle));
            if (raw && obj == QDISC) ip_only ("[%08x]", handle);
            ip_only (" ");
        }
    }
    if (!sel->dev && !sel->block && m->tcm_ifindex && !tree) {
        ip_only ("dev ");
        ip_put_in (IP_CYAN, "dev", "%s ", ip_device (m->tcm_ifindex));
    }
    if (obj == CHAIN && parent != TC_H_ROOT) parent = TC_H_MAJ (parent);
    if (!tree && !sel->block && (obj <= CLASS || parent != sel->parent)) {
        if (parent == TC_H_ROOT) ip_put_true ("root", "root ", 1);
        else if (obj == FILTER && parent == 0xfffffff2U) ip_put_true ("ingress", "ingress ", 1);
        else if (obj == FILTER && parent == 0xfffffff3U) ip_put_true ("egress", "egress ", 1);
        else if (parent) txt ("parent", "parent %s ", id_text (sel->minor ? TC_H_MIN (parent) : parent));
    }
    if (obj == QDISC) {
        if (m->tcm_info != 1) num ("refcnt", "refcnt %llu ", m->tcm_info);
        if (a[TCA_INGRESS_BLOCK]) num ("ingress_block", "ingress_block %llu ", ip_value (a[TCA_INGRESS_BLOCK]));
        if (a[TCA_EGRESS_BLOCK]) num ("egress_block", "egress_block %llu ", ip_value (a[TCA_EGRESS_BLOCK]));
        ip_open ("options", '{');
        qdisc_out (kind, a[TCA_OPTIONS]);
        ip_close ();
    } else if (obj == CLASS) {
        if (!tree && m->tcm_info) {
            ip_put_x ("leaf", NULL, m->tcm_info >> 16);
            ip_only ("leaf %s ", id_text (m->tcm_info));
        }
        if (eq (kind, "htb")) htb_out (a[TCA_OPTIONS], 1);
        else if (eq (kind, "drr")) {
            ip_attrs d[TCA_DRR_MAX+1];
            ip_nested (d, TCA_DRR_MAX, a[TCA_OPTIONS]);
            if (d[TCA_DRR_QUANTUM]) ip_only ("quantum %s ", size_text (ip_value (d[TCA_DRR_QUANTUM])));
        }
    } else {
        if (obj == FILTER) {
            if (!sel->proto && proto) txt ("protocol", "protocol %s ", ip.numeric ? ip_text ("[%u]", proto) : mapped (protocols, proto));
            if (!sel->pref && pref) num ("pref", "pref %llu ", pref);
            if (*kind) txt ("kind", "%s ", kind);
        }
        if (!sel->have_chain && a[TCA_CHAIN]) num ("chain", "chain %llu ", ip_value (a[TCA_CHAIN]));
        if (obj == FILTER && a[TCA_OPTIONS]) {
            ip_open ("options", '{');
            filter_out (kind, handle, a[TCA_OPTIONS]);
            ip_close ();
        }
    }
    if (obj <= CLASS && ip.stats && a[TCA_STATS2]) {
        const char *indent = tree ? ip_text ("%s%*s", sel->indent, (int)strlen (id_text (handle)) + 1, "") : " ";
        statistics (a[TCA_STATS2], tree ? "" : kind, obj == CLASS, indent);
    }
    ip_close ();
    ip_line ();
}

/* Class dumps are in kernel hash order. Collect the child lists before
   printing so that a child can precede its parent in the dump. */
struct class_node {
    struct nlmsghdr *message;
    struct class_node *hash_next, *next, *child, **tail;
};

static void
class_tree (struct class_node *node, struct selection *sel, const char *prefix, unsigned depth)
{
    if (!node || depth > 64) return;
    const char *last = prefix;
    for (; node; node = node->next) {
        const char *sub = ip_text ("%s%s", prefix, node->next ? "|    " : "     ");
        sel->prefix = prefix;
        sel->indent = ip_text ("%s%c", sub, node->child ? '|' : ' ');
        record (node->message, sel);
        if (ip.stats && (node->child || node->next)) {
            ip_only ("%s", sel->indent);
            ip_line ();
        }
        if (node->child) {
            class_tree (node->child, sel, sub, depth+1);
            last = sub;
        } else last = prefix;
    }
    ip_only ("%s", last);
    ip_line ();
}

static void
graph_out (struct ip_answer *answer, struct selection *sel)
{
    struct class_node *table[256] = {0}, *head = NULL;
    for (struct ip_message *p = answer->first; p; p = p->next) {
        if (p->h.nlmsg_len < NLMSG_LENGTH (sizeof (struct tcmsg))) continue;
        struct tcmsg *m = NLMSG_DATA (&p->h);
        struct class_node *node = ip_alloc (sizeof *node);
        node->message = &p->h;
        node->tail = &node->child;
        unsigned index = m->tcm_handle & 255;
        node->hash_next = table[index];
        table[index] = node;
        if (m->tcm_parent == TC_H_ROOT) {
            node->next = head;
            head = node;
        }
    }
    for (struct ip_message *p = answer->first; p; p = p->next) {
        if (p->h.nlmsg_len < NLMSG_LENGTH (sizeof (struct tcmsg))) continue;
        struct tcmsg *m = NLMSG_DATA (&p->h);
        if (m->tcm_parent == TC_H_ROOT) continue;
        struct class_node *node = table[m->tcm_handle & 255];
        while (node && node->message != &p->h) node = node->hash_next;
        if (!node) continue;
        for (struct class_node *parent = table[m->tcm_parent & 255]; parent; parent = parent->hash_next) {
            struct tcmsg *pm = NLMSG_DATA (parent->message);
            if (pm->tcm_handle == m->tcm_parent && pm->tcm_ifindex == m->tcm_ifindex) {
                *parent->tail = node;
                parent->tail = &node->next;
                break;
            }
        }
    }
    int json = ip.json;
    ip.json = 0;
    class_tree (head, sel, "", 0);
    ip.json = json;
}

static void
event (struct nlmsghdr *h)
{
    for (int i = QDISC; i <= CHAIN; i++) {
        if (h->nlmsg_type != types[i] && h->nlmsg_type != types[i]+1) continue;
        ip_attrs attrs[TCA_MAX+1];
        if (!ip_message_attrs (h, sizeof (struct tcmsg), attrs, TCA_MAX)) {
            fprintf (stderr, "Wrong len %d\n", (int)h->nlmsg_len - (int)NLMSG_LENGTH (sizeof (struct tcmsg)));
            return;
        }
        if (i != CHAIN && !attrs[TCA_KIND]) {
            fprintf (stderr, "print_%s: NULL kind\n", objects[i]);
            return;
        }
        if (ip.stamp) {
            struct timeval now;
            struct tm tm;
            char buf[80];
            gettimeofday (&now, NULL);
            localtime_r (&now.tv_sec, &tm);
            strftime (buf, sizeof buf, ip.stamp == 2 ? "%Y-%m-%dT%H:%M:%S" : "%a %b %e %T %Y", &tm);
            if (ip.stamp == 2) printf ("[%s.%06ld] ", buf, (long)now.tv_usec);
            else printf ("Timestamp: %s %ld usec\n", buf, (long)now.tv_usec);
        }
        struct ip_piece *mark = ip.pieces;
        struct selection sel = { .obj = i };
        int json = ip.json;
        ip.json = 0;
        record (h, &sel);
        ip.json = json;
        ip_free_until (mark);
        fflush (stdout);
        return;
    }
    if (h->nlmsg_type != NLMSG_DONE && h->nlmsg_type != NLMSG_NOOP)
        fprintf (stderr, "Unknown message: length %08u type %08x flags %08x\n",
                 h->nlmsg_len, h->nlmsg_type, h->nlmsg_flags);
}

static int
monitor (void)
{
    enum { room = 65536 };
    struct nlmsghdr *h = ip_alloc (room);
    const char *file = NULL;
    while (ip.w) {
        const char *s = next_arg ();
        if (ip_is (s, "file")) file = next_arg ();
        else if (ip_is (s, "help")) object_help ("monitor", 255);
        else ip_fail (255, "Argument \"%s\" is unknown, try \"tc monitor help\".", s);
    }
    if (file) {
        FILE *in = fopen (file, "rb");
        if (!in) ip_fail (255, "Cannot fopen: %s", strerror (errno));
        size_t n;
        while ((n = fread (h, 1, sizeof *h, in))) {
            if (n != sizeof *h) goto invalid;
            if (h->nlmsg_len < sizeof *h || h->nlmsg_len > 16384) {
                long at = ftell (in);
                fclose (in);
                ip_fail (255, "!!!malformed message: len=%d @%ld", (int)h->nlmsg_len, at);
            }
            size_t rest = NLMSG_ALIGN (h->nlmsg_len) - sizeof *h;
            if (fread (h + 1, 1, rest, in) != rest) goto invalid;
            event (h);
        }
        fclose (in);
        return 0;
invalid:
        fclose (in);
        ip_fail (255, "rtnl-from_file: truncated message");
    }
    ip_socket_protocol (NETLINK_ROUTE);
    int group = RTNLGRP_TC;
    if (setsockopt (ip.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group, sizeof group))
        ip_fail (1, "Cannot bind netlink socket: %s", strerror (errno));
    for (;;) {
        struct sockaddr_nl from;
        socklen_t len = sizeof from;
        int n = recvfrom (ip.fd, h, room, 0, (struct sockaddr *)&from, &len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) ip_fail (2, "netlink receive error %s (%d)", strerror (errno), errno);
        if (len != sizeof from || from.nl_pid) continue;
        for (struct nlmsghdr *p = h; NLMSG_OK (p, n); p = NLMSG_NEXT (p, n)) event (p);
    }
}

static int
request (enum object obj)
{
    const char *verb = ip.w ? ip_full (next_arg (), "add delete change replace link show list ls get help") : "show";
    int show = eq (verb, "show") || eq (verb, "list") || eq (verb, "ls");
    int get = eq (verb, "get") && obj == FILTER;
    int del = eq (verb, "delete");
    int flags = 0;
    if (eq (verb, "help")) object_help (objects[obj], 0);
    if (show) flags = NLM_F_DUMP;
    else if (eq (verb, "add")) flags = NLM_F_CREATE | NLM_F_EXCL;
    else if (eq (verb, "replace")) flags = NLM_F_CREATE | (obj == QDISC ? NLM_F_REPLACE : 0);
    else if (eq (verb, "link") && obj == QDISC) flags = NLM_F_REPLACE;
    else if (!del && !get && !eq (verb, "change"))
        ip_fail (255, "Command \"%s\" is unknown, try \"tc %s help\".", verb, objects[obj]);
    ip.object = NULL;
    struct ip_request r;
    struct tcmsg *m = ip_request_of (&r, types[obj] + (show || get ? 2 : del), flags, sizeof *m);
    struct selection sel = { .obj = obj, .graph = graph };
    const char *dev = NULL, *kind = NULL, *fh = NULL;
    unsigned block = 0;
    while (ip.w) {
        const char *s = next_arg ();
        if (eq (s, "dev")) {
            const char *v = next_arg ();
            if (dev && (!show || obj >= FILTER)) ip_second ("dev", v);
            dev = ip_text ("%.*s", IFNAMSIZ - 1, v);
        } else if (eq (s, "help")) object_help (objects[obj], !show && obj <= CLASS ? 2 : 0);
        else if (eq (s, "root") || eq (s, "parent") ||
                 (obj != CLASS && eq (s, "ingress")) || (obj == QDISC && eq (s, "clsact")) ||
                 (obj >= FILTER && eq (s, "egress"))) {
            if (show && obj == QDISC && sel.handle) ip_bad (s, "handle is already specified");
            if (sel.parent) {
                if (show && obj == QDISC) ip_bad (s, "parent is already specified");
                if (eq (s, "parent")) ip_second (s, next_arg ());
                ip_fail (255, "Error: \"%s\" is duplicate parent ID", s);
            }
            if (eq (s, "parent")) sel.parent = id_value (next_arg (), 0, "invalid parent ID");
            else if (eq (s, "root")) sel.parent = TC_H_ROOT;
            else if (obj == QDISC) {
                sel.parent = TC_H_INGRESS;
                if (!show) {
                    sel.handle = TC_H_MAJ (TC_H_INGRESS);
                    kind = s;
                }
            } else sel.parent = eq (s, "ingress") ? 0xfffffff2U : 0xfffffff3U;
        } else if (obj == QDISC && eq (s, "handle")) {
            if (sel.handle) {
                if (show) ip_bad (s, "handle is already specified");
                ip_second (s, s);
            }
            if (show && sel.parent) ip_bad (s, "parent is already specified");
            sel.handle = id_value (next_arg (), 1, show ? "invalid handle ID" : "invalid qdisc ID");
        } else if (obj == QDISC && show && eq (s, "invisible"))
            ip_add (&r, TCA_DUMP_INVISIBLE, NULL, 0);
        else if (obj == QDISC && !show && (eq (s, "ingress_block") || eq (s, "egress_block")))
            ip_add_u32 (&r, *s == 'i' ? TCA_INGRESS_BLOCK : TCA_EGRESS_BLOCK, quantity (COUNT, s));
        else if (obj == CLASS && eq (s, "classid"))
            sel.handle = id_value (next_arg (), 0, "invalid class ID");
        else if (obj == CLASS && show && eq (s, "qdisc")) {
            sel.parent = id_value (next_arg (), 1, "invalid qdisc ID");
            sel.minor = 1;
        } else if (obj >= FILTER && eq (s, "block")) {
            const char *v = next_arg ();
            block = number (v, UINT32_MAX, "invalid block index value");
            if (!block) ip_bad (v, "invalid block index value");
            sel.block = 1;
        } else if (obj >= FILTER && (eq (s, "prio") || eq (s, "pref") || eq (s, "priority"))) {
            if (sel.pref) ip_second ("priority", next_arg ());
            sel.pref = number (next_arg (), UINT32_MAX, "invalid preference") & 65535;
        } else if (obj >= FILTER && ip_is (s, "protocol")) {
            if (sel.proto) ip_second ("protocol", next_arg ());
            sel.proto = lookup (protocols, next_arg (), 65535);
        } else if (obj >= FILTER && eq (s, "chain")) {
            if (sel.have_chain) ip_second ("chain", next_arg ());
            sel.chain = number (next_arg (), UINT32_MAX, "invalid chain index value");
            sel.have_chain = 1;
            ip_add_u32 (&r, TCA_CHAIN, sel.chain);
        } else if (obj == FILTER && eq (s, "handle")) fh = next_arg ();
        else if (!show && obj != CHAIN) { kind = s; break; }
        else if (obj >= FILTER) ip_fail (255, " What is \"%s\"? Try \"tc filter help\"", s);
        else ip_fail (255, "What is \"%s\"? Try \"tc %s help\".", s, objects[obj]);
    }
    if (get) {
        if (!sel.proto) ip_fail (255, "Must specify filter protocol");
        if (!sel.pref) ip_fail (255, "Must specify filter priority");
        if (!sel.parent && !block) ip_fail (255, "Must specify filter parent");
        if (!kind) ip_fail (255, "Must specify filter type");
        if (!fh) ip_fail (255, "Must specify filter \"handle\"");
    }
    if (block && dev) ip_fail (255, "Error: \"block\" cannot be used in the same time as \"dev\"");
    if (block) {
        struct ip_request query;
        struct ip_answer result;
        ip_request_of (&query, RTM_GETQDISC, NLM_F_DUMP, sizeof (struct tcmsg));
        if (ip_ask (&query, &result, 0)) return 2;
        struct ip_message *p;
        for (p = result.first; p; p = p->next) {
            ip_attrs a[TCA_MAX+1];
            if (!ip_message_attrs (&p->h, sizeof (struct tcmsg), a, TCA_MAX)) continue;
            if (ip_value (a[TCA_INGRESS_BLOCK]) == block || ip_value (a[TCA_EGRESS_BLOCK]) == block) break;
        }
        if (!p) ip_fail (1, "Cannot find block \"%u\"", block);
    }
    if (obj == FILTER && !sel.proto && !show && !del) sel.proto = 3;
    m->tcm_parent = block ? block : sel.parent;
    m->tcm_handle = sel.handle;
    if (obj == FILTER) {
        m->tcm_info = (sel.pref << 16) | htons (sel.proto);
        if (!show && fh) m->tcm_handle = filter_handle (fh, kind);
    }
    if (dev && obj >= FILTER && !(sel.dev = if_nametoindex (dev))) ip_no_device (dev);
    if (kind) {
        ip.object = kind;
        if (ip.w && eq (ip_word (), "help")) kind_help (kind);
        ip_add_text (&r, TCA_KIND, kind);
        if (!get && obj == FILTER && (!del || ip.w)) filter_set (&r, kind, sel.proto);
        else if (obj <= CLASS && (!del || ip.w)) qdisc_set (&r, kind, obj == CLASS);
    }
    if (dev && obj < FILTER && !(sel.dev = if_nametoindex (dev))) ip_no_device (dev);
    m->tcm_ifindex = block ? TCM_IFINDEX_MAGIC_BLOCK : sel.dev;
    struct ip_answer answer;
    if (ip_ask (&r, show || get ? &answer : NULL, 0)) {
        if (obj >= FILTER && !show) fputs ("We have an error talking to the kernel\n", stderr);
        return 2;
    }
    if (show || get) {
        if (get) sel.proto = sel.pref = sel.parent = sel.have_chain = 0;
        ip_begin ();
        if (!graph || obj != CLASS)
            for (struct ip_message *p = answer.first; p; p = p->next)
                record (&p->h, &sel);
        ip_end ();
        if (graph && obj == CLASS) graph_out (&answer, &sel);
    }
    return 0;
}

static int
ip_command (void)
{
    struct ip_piece *mark = ip.pieces;
    int status = setjmp (ip.stop);
    if (!status) {
        const char *s = next_arg ();
        int i;
        for (i = QDISC; i <= CHAIN; i++) if (ip_is (s, objects[i])) break;
        if (i <= CHAIN) status = request (i);
        else if (ip_is (s, "monitor")) status = monitor ();
        else if (ip_is (s, "help")) usage ();
        else ip_fail (255, "Object \"%s\" is unknown, try \"tc help\".", s);
    } else status--;
    ip.hard = 0;
    ip_free_until (mark);
    return status;
}

static int
run (int argc, char **argv)
{
    ip_reset ();
    int status = setjmp (ip.stop);
    if (status) return status - 1;
    const char *batch = NULL, *conf = NULL;
    int names = 0;
    for (int i = 1; i < argc; i++) {
        const char *s = argv[i];
        if (*s != '-') {
            for (int j = argc - 1; j >= i; j--) {
                WORD_LIST *w = ip_alloc (sizeof *w);
                w->word = ip_alloc (sizeof *w->word);
                w->word->word = argv[j];
                w->next = ip.w;
                ip.w = w;
            }
            break;
        }
        if (ip_is (s, "-Version")) {
            puts ("tc utility, iproute2-6.15.0, libbpf 1.5.0");
            return 0;
        }
        if (ip_is (s, "-help")) usage ();
        else if (ip_is (s, "-statistics") || ip_is (s, "-stats")) ip.stats++;
        else if (ip_is (s, "-details")) ip.details++;
        else if (ip_is (s, "-raw")) raw++;
        else if (ip_is (s, "-oneline")) ip.oneline++;
        else if (ip_is (s, "-json")) ip.json++;
        else if (ip_is (s, "-pretty")) ip.pretty++;
        else if (ip_is (s, "-iec")) ip.iec++;
        else if (ip_is (s, "-graph")) graph++;
        else if (ip_is (s, "-Numeric")) ip.numeric++;
        else if (ip_is (s, "-timestamp")) ip.stamp = 1;
        else if (ip_is (s, "-tshort")) ip.stamp = 2;
        else if (ip_is (s, "-force")) ip.force++;
        else if (ip_is (s, "-echo")) ip.echo++;
        else if (ip_is (s, "-batch")) {
            if (++i == argc) ip_fail (255, "Error: argument \"batch file\" is required");
            batch = argv[i];
        } else if (ip_is (s, "-brief")) ip.brief++;
        else if (ip_is (s, "-netns")) {
            const char *ns = ++i == argc ? "(null)" : argv[i];
            int fd = open (ip_text ("/var/run/netns/%s", ns), O_RDONLY | O_CLOEXEC);
            if (fd < 0) ip_fail (255, "Cannot open network namespace \"%s\": %s", ns, strerror (errno));
            if (setns (fd, CLONE_NEWNET)) ip_fail (255, "setting the network namespace \"%s\" failed: %s", ns, strerror (errno));
            close (fd);
        } else if (eq (s, "-nm") || ip_is (s, "-names")) names++;
        else if (eq (s, "-cf") || ip_is (s, "-conf")) conf = argv[++i];
        else if (ip_is (s, "-color") || eq (s, "-color=always") || eq (s, "-c=always")) ip.color = 1;
        else if (eq (s, "-color=auto") || eq (s, "-c=auto")) ip.color = isatty (1);
        else if (eq (s, "-color=never") || eq (s, "-c=never")) ip.color = 0;
        else ip_fail (255, "Option \"%s\" is unknown, try \"tc -help\".", s);
    }
    if (names && conf && access (conf, R_OK)) ip_fail (255, "Can't open class names file: %s", conf);
    if (!batch && !ip.w) usage ();
    if (ip.color && ip_dark ()) ip.color = 2;
    FILE *ps = fopen ("/proc/net/psched", "r");
    if (ps) {
        unsigned a, b, resolution;
        if (fscanf (ps, "%x%x%x", &a, &b, &resolution) == 3 && a && b && resolution)
            ticks = resolution == 1000000000 ? 1000 : (double)a / b * resolution / 1e6;
        fclose (ps);
    }
    return batch ? ip_batch (batch) : ip_command ();
}

static void
tc_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    int status = run (argc, argv);
    if (fflush (stdout) && !status) status = 1;
    fflush (stderr);
    _exit (status);
}
