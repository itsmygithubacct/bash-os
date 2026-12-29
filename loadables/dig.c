/* SPDX-License-Identifier: MIT AND ISC */
/* Question suffix check, batch argument handling and reverse query defaults.
 * Adapted from BIND 9.10.8, bin/dig/dig.c.
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES WITH
 * REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR ANY SPECIAL, DIRECT,
 * INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
 * LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE
 * OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
 * PERFORMANCE OF THIS SOFTWARE.
 */
/* dig - ask name servers and show the whole answer.
 *
 * Takes the options of the dig of BIND 9.20 and prints what it prints. What
 * is asked and how an answer is taken apart is in common/dns-lookup.h and
 * common/dns-records.h; this file has the options, the layout of an answer
 * and the walks along name servers (+trace, +nssearch).
 *
 * Left out, with an error that says so: the encrypted transports (+tls,
 * +https), plain HTTP and PROXYv2 headers.
 */
#include <config.h>

#include "loadables.h"
#include "run-apart.h"
#include "bos-gnu-help.h"
#include "shim-prog-name.h"
#include "dns-lookup.h"
#include "dns-key.h"
#include "byte-order.h"

/* What is shown of an answer (struct dn_lookup.task). */
enum {
    DG_COMMENTS = 1, DG_QUESTION = 2, DG_ANSWER = 4, DG_AUTHORITY = 8, DG_MORE = 16, DG_STATS = 32,
    DG_QUERY = 64, DG_IDENTIFY = 128, DG_ONESOA = 256, DG_TRACE = 512, DG_ROOT = 1024, DG_NSSEARCH = 2048,
    DG_DNS64 = 4096, DG_PLUS_COMMENTS = 8192, DG_PLUS_QUESTION = 16384, DG_TYPE = 32768, DG_CLASS = 65536
};
#define DG_ALL (DG_COMMENTS | DG_QUESTION | DG_ANSWER | DG_AUTHORITY | DG_MORE | DG_STATS)

static struct {
    int brief, cmd, usec;               /* +short, +cmd and -u hold for everything */
    int rrcomments;                     /* -1: as +multiline says */
    char *greeting;                     /* not printed yet */
    int greeted;                        /* the first one was made */
    int first;                          /* it is the one not printed yet */
    int found;                          /* how many addresses the last @SERVER has */
    const char *unsupported;
    int soas;                           /* of a transfer, for +onesoa */
} dg;

static const char dg_usage[] =
    "Usage:  dig [@global-server] [domain] [q-type] [q-class] {q-opt}\n"
    "            {global-d-opt} host [@local-server] {local-d-opt}\n"
    "            [ host [@local-server] {local-d-opt} [...]]\n";

static void __attribute__ ((noreturn))
dg_misuse (void)
{
    fflush (stdout);
    fprintf (stderr, "%s\nUse \"dig -h\" (or \"dig -h | more\") for complete list of options\n", dg_usage);
    fflush (stderr);
    _exit (1);
}

static void __attribute__ ((noreturn))
dg_invalid (const char *option)
{
    fflush (stdout);
    fprintf (stderr, "Invalid option: %s\n", option);
    dg_misuse ();
}

/* ---- printing ---- */

static void
dg_greet (int keep)
{
    if (dg.greeting && dg.cmd && !dg.brief) {
        fputs (dg.greeting, stdout);
        if (dg.first && dg.found)
            printf ("; (%d server%s found)\n", dg.found, dg.found == 1 ? "" : "s");
        if (dg.first)
            puts (";; global options: +cmd");
    }
    if (keep)
        return;
    dg.first = 0;
    free (dg.greeting);
    dg.greeting = NULL;
}

static void
dg_line (const struct dn_text *t, const char *before, const char *after)
{
    fputs (before, stdout);
    if (t->n)
        fwrite (t->s, 1, t->n, stdout);
    fputs (after, stdout);
}

/* Bytes in hex and, with TEXT, in parentheses as they are. */
static void
dg_bytes (const uint8_t *p, size_t n, int text)
{
    for (size_t i = 0; i < n; i++)
        printf ("%02x ", p[i]);
    if (!text)
        return;
    fputs ("(\"", stdout);
    for (size_t i = 0; i < n; i++)
        putchar (p[i] >= 32 && p[i] < 127 ? p[i] : '.');
    fputs ("\")", stdout);
}

static const char *const dg_ede[] = {
    "Other", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type", "Stale Answer", "Forged Answer",
    "DNSSEC Indeterminate", "DNSSEC Bogus", "Signature Expired", "Signature Not Yet Valid", "DNSKEY Missing",
    "RRSIGs Missing", "No Zone Key Bit Set", "NSEC Missing", "Cached Error", "Not Ready", "Blocked", "Censored",
    "Filtered", "Prohibited", "Stale NXDOMAIN Answer", "Not Authoritative", "Not Supported",
    "No Reachable Authority", "Network Error", "Invalid Data"
};

static const char *
dg_option_name (int code)
{
    switch (code) {
    case 1: return "LLQ";
    case 2: return "UPDATE-LEASE";
    case 3: return "NSID";
    case 5: return "DAU";
    case 6: return "DHU";
    case 7: return "N3U";
    case 8: return "CLIENT-SUBNET";
    case 9: return "EXPIRE";
    case 10: return "COOKIE";
    case 11: return "TCP-KEEPALIVE";
    case 12: return "PADDING";
    case 13: return "CHAIN";
    case 14: return "KEY-TAG";
    case 15: return "EDE";
    case 16: return "CLIENT-TAG";
    case 17: return "SERVER-TAG";
    case 18: return "Report-Channel";
    case 19: return "ZONEVERSION";
    }
    return NULL;
}

static void
dg_seconds (const char *before, uint32_t v, const char *after)
{
    struct dn_text t = { 0 };
    dn_seconds (&t, v, 1);
    dg_line (&t, before, after);
    free (t.s);
}

/* One option of OPT, after its name and a colon. The result is 0 when it is
   shown as bytes. */
static int
dg_option_value (int code, const uint8_t *p, int n, int yaml, int state)
{
    static const char in[] = "            ";
    switch (code) {
    case 1:
        if (n != 18)
            return 0;
        if (yaml)
            printf ("\n%sLLQ-VERSION: %d\n%sLLQ-OPCODE: %d\n%sLLQ-ERROR: %d\n%sLLQ-ID: %llu\n%sLLQ-LEASE: %u\n",
                    in, p[0] << 8 | p[1], in, p[2] << 8 | p[3], in, p[4] << 8 | p[5],
                    in, (unsigned long long) bos_be32 (p + 6) << 32 | bos_be32 (p + 10), in, bos_be32 (p + 14));
        else
            printf (" Version: %d, Opcode: %d, Error: %d, Identifier: %llu, Lifetime: %u\n", p[0] << 8 | p[1],
                    p[2] << 8 | p[3], p[4] << 8 | p[5],
                    (unsigned long long) bos_be32 (p + 6) << 32 | bos_be32 (p + 10), bos_be32 (p + 14));
        return 1;
    case 2:
        if (n != 4 && n != 8)
            return 0;
        if (yaml) {
            printf ("\n%sLEASE: %u", in, bos_be32 (p));
            dg_seconds (" # ", bos_be32 (p), "\n");
            if (n == 8) {
                printf ("%sKEY-LEASE: %u", in, bos_be32 (p + 4));
                dg_seconds (" # ", bos_be32 (p + 4), "\n");
            }
        } else if (n == 4) {
            printf (" %u", bos_be32 (p));
            dg_seconds (" (", bos_be32 (p), ")\n");
        } else {
            printf (" %u/%u", bos_be32 (p), bos_be32 (p + 4));
            dg_seconds (" (", bos_be32 (p), "/");
            dg_seconds ("", bos_be32 (p + 4), ")\n");
        }
        return 1;
    case 8: {
        uint8_t raw[16] = { 0 };
        char text[INET6_ADDRSTRLEN];
        if (n < 4)
            return 0;
        memcpy (raw, p + 4, n - 4 > 16 ? 16 : n - 4);
        if (p[1])
            inet_ntop (p[1] == 1 ? AF_INET : AF_INET6, raw, text, sizeof text);
        printf (" %s/%d/%d\n", p[1] ? text : "0", p[2], p[3]);
        return 1;
    }
    case 9:
        if (n != 4)
            return 0;
        printf (" %u", bos_be32 (p));
        dg_seconds (yaml ? " # " : " (", bos_be32 (p), yaml ? "\n" : ")\n");
        return 1;
    case 10:
        fputs (yaml ? "\n            CLIENT: " : " ", stdout);
        for (int i = 0; i < n; i++) {
            if (yaml && i == 8)
                fputs ("\n            SERVER: ", stdout);
            printf ("%02x", p[i]);
        }
        if (state)
            printf (yaml ? "\n            STATUS: %s" : " (%s)", state == 2 ? "bad" : n == 8 ? "echoed" : "good");
        putchar ('\n');
        return 1;
    case 11:
        if (n != 2)
            return 0;
        printf (" %d.%d secs\n", (p[0] << 8 | p[1]) / 10, (p[0] << 8 | p[1]) % 10);
        return 1;
    case 12:
        if (yaml || !n)
            return 0;
        printf (" (%d bytes)\n", n);
        return 1;
    case 13:
    case 18: {
        uint8_t name[DN_NAME];
        size_t at = 0;
        struct dn_text t = { 0 };
        if (dn_name_take (p, n, &at, name, 0) || at != (size_t) n)
            return 0;
        dn_name_text (&t, name, 0);
        dg_line (&t, " \"", "\"\n");
        free (t.s);
        return 1;
    }
    case 14:
        if (n % 2)
            return 0;
        fputs (yaml ? " [ " : " ", stdout);
        for (int i = 0; i < n; i += 2)
            printf ("%s%d", i ? ", " : "", p[i] << 8 | p[i + 1]);
        fputs (yaml ? " ]\n" : "\n", stdout);
        return 1;
    case 15: {
        if (n < 2)
            return 0;
        int info = p[0] << 8 | p[1];
        printf (yaml ? "\n            INFO-CODE: %d" : " %d", info);
        if (info < (int) DN_COUNT (dg_ede))
            printf (" (%s)", dg_ede[info]);
        if (n > 2) {
            fputs (yaml ? "\n            EXTRA-TEXT: \"" : ": (", stdout);
            for (int i = 2; i < n; i++) {
                if (yaml && (p[i] == '"' || p[i] == '\\'))
                    putchar ('\\');
                putchar (p[i] >= 32 && p[i] != 127 ? p[i] : '.');
            }
            fputs (yaml ? "\"" : ")", stdout);
        }
        fputs (yaml && n == 2 ? "\n\n" : "\n", stdout);
        return 1;
    }
    case 16:
    case 17:
        if (n != 2)
            return 0;
        printf (" %d\n", p[0] << 8 | p[1]);
        return 1;
    }
    return 0;
}

static void
dg_opt (const struct dn_record *r, int yaml, int hide, int state)
{
    static const char in[] = "          ";
    int flags = r->ttl & 65535, version = r->ttl >> 16 & 255;
    if (yaml)
        printf ("      OPT_PSEUDOSECTION:\n        EDNS:\n%sversion: %d\n%sflags:%s%s\n", in, version, in,
                flags & 0x8000 ? " do" : "", flags & 0x4000 ? " co" : "");
    else
        printf ("\n;; OPT PSEUDOSECTION:\n; EDNS: version: %d, flags:%s%s;", version, flags & 0x8000 ? " do" : "",
                flags & 0x4000 ? " co" : "");
    if (flags & 0x3fff)
        printf (yaml ? "          MBZ: 0x%.4x\n" : " MBZ: 0x%.4x,", flags & 0x3fff);
    printf (yaml ? "          udp: %d\n" : " udp: %d\n", r->class);
    const uint8_t *p = r->data;
    for (size_t n = r->data ? r->size : 0; n >= 4;) {
        int code = p[0] << 8 | p[1], size = p[2] << 8 | p[3];
        const char *name = dg_option_name (code);
        fputs (yaml ? in : "; ", stdout);
        if (name)
            printf ("%s:", name);
        else
            printf ("OPT=%d:", code);
        /* The padding of a question is only added after it was shown. */
        if ((!size && code != 10) || (code == 12 && hide) || !dg_option_value (code, p + 4, size, yaml, state)) {
            if (size && (code != 12 || !hide)) {
                if (yaml ? code == 8 : code == 13 || code == 18)
                    putchar ('\n');
                putchar (' ');
                dg_bytes (p + 4, size, code != 8);
            }
            putchar ('\n');
        }
        p += size + 4;
        n -= size + 4;
    }
}

/* The part of a message that is called SECTION. */
static void
dg_section (struct dn_lookup *l, struct dn_message *m, int section, const char *title, int always)
{
    struct dn_style *style = &l->style;
    int titles = l->task & DG_COMMENTS, any = 0;
    if (section == DN_QUESTION && m->only_name)
        always = 1;
    for (int i = 0; i < m->n; i++) {
        struct dn_record *r = &m->records[i];
        struct dn_text t = { 0 };
        if (r->section != section || i == m->opt || i == m->tsig)
            continue;
        if (l->task & DG_ONESOA && m->tsig != i && r->type == DN_SOA && l->type == DN_AXFR && section == DN_ANSWER
            && dg.soas++)
            continue;
        if (!any++ && (titles || style->yaml))
            printf (style->yaml ? "      %s_SECTION:\n" : ";; %s SECTION:\n", title);
        dn_record_text (&t, style, r, !section);
        if (style->yaml) {
            fputs ("        - '", stdout);
            for (size_t k = 0; k < t.n; k++) {
                if (t.s[k] == '\'')
                    putchar ('\'');
                putchar (t.s[k]);
            }
            fputs ("'\n", stdout);
        } else
            dg_line (&t, section ? "" : ";", "\n");
        free (t.s);
    }
    if (!any && always && (titles || (style->yaml && m->only_name)))
        printf (style->yaml ? "      %s_SECTION:\n" : ";; %s SECTION:\n", title);
    if ((any || always) && titles && !style->yaml)
        putchar ('\n');
}

static void
dg_yaml_time (const char *what, const struct timeval *when)
{
    char text[64];
    struct tm tm;
    gmtime_r (&when->tv_sec, &tm);
    strftime (text, sizeof text, "%Y-%m-%dT%H:%M:%S", &tm);
    printf ("    %s: !!timestamp %s.%03ldZ\n", what, text, (long) when->tv_usec / 1000);
}

/* The start of an answer (or of a query) as YAML. */
static void
dg_yaml_start (struct dn_query *q, int answer, int rd)
{
    char host[INET6_ADDRSTRLEN + 16];
    int six = q->server->at.ss_family == AF_INET6, port = dn_port_of (&q->server->at);
    printf ("- type: MESSAGE\n  message:\n    type: %s_%s\n", rd ? "RECURSIVE" : "AUTH", answer ? "RESPONSE" : "QUERY");
    dg_yaml_time ("query_time", &q->sent);
    if (answer)
        dg_yaml_time ("response_time", &q->got);
    printf ("    message_size: %zub\n    socket_family: %s\n    socket_protocol: %s\n", answer ? q->in_n : q->out_n,
            six ? "INET6" : "INET", q->tcp ? "TCP" : "UDP");
    printf ("    response_address: \"%s\"\n    response_port: %d\n", dn_host_of (&q->server->at, host), port ? port : dn.port);
    printf ("    query_address: \"%s\"\n    query_port: %d\n", dn.from_size ? dn_host_of (&dn.from, host) : six ? "::" : "0.0.0.0",
            dn.from_size ? dn_port_of (&dn.from) : 0);
    printf ("    %s_message_data:\n", answer ? "response" : "query");
}

/* Match a whole final label, even in a question with quoted dots. */
static int
dg_local (const struct dn_message *m)
{
    static const uint8_t local[] = "\005local";
    for (int i = 0; i < m->n && m->records[i].section == DN_QUESTION; i++) {
        const uint8_t *p = m->records[i].name;
        while (*p && p[1 + *p])
            p += 1 + *p;
        if (dn_name_same (p, local))
            return 1;
    }
    return 0;
}

/* Everything in a message but the statistics. */
static void
dg_message (struct dn_lookup *l, struct dn_query *q, struct dn_message *m, int answer)
{
    static const char *const titles[] = { "QUESTION", "ANSWER", "AUTHORITY", "ADDITIONAL" },
        *const update[] = { "ZONE", "PREREQUISITE", "UPDATE", "ADDITIONAL" };
    const char *const *title = (m->flags >> 11 & 15) == 5 ? update : titles;
    int show = l->task, yaml = l->style.yaml;
    char room[16], hint[120];
    int edns = 0;
    if (yaml)
        dg_yaml_start (q, answer, m->flags & 0x100 && (!answer || m->flags & 0x80));
    else if (show & DG_COMMENTS)
        puts (answer ? ";; Got answer:" : ";; Sending:");
    if (yaml) {
        printf ("      opcode: %s\n      status: %s\n      id: %d\n      flags:", dn_opcodes[m->flags >> 11 & 15],
                dn_status_name (m->rcode, room), m->id);
        dn_flags_text (stdout, m->flags);
        putchar ('\n');
        if (m->flags & 0x40)
            puts ("      MBZ: 0x4");
        for (int i = 0; i < 4; i++)
            printf ("      %s: %d\n", title[i], m->count[i]);
    } else if (show & DG_COMMENTS) {
        if (dg_local (m))
            puts (";; WARNING: .local is reserved for Multicast DNS\n"
                  ";; You are currently testing what happens when an mDNS query is leaked to DNS");
        printf (";; ->>HEADER<<- opcode: %s, status: %s, id: %d\n;; flags:", dn_opcodes[m->flags >> 11 & 15],
                dn_status_name (m->rcode, room), m->id);
        dn_flags_text (stdout, m->flags);
        if (m->flags & 0x40)
            fputs ("; MBZ: 0x4", stdout);
        printf ("; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
                m->count[0], m->count[1], m->count[2], m->count[3]);
        if (answer && (m->flags & 0x180) == 0x100 && l->rd)
            puts (";; WARNING: recursion requested but not available");
        edns = answer && l->edns >= 0 && m->opt < 0 && (m->rcode == 1 || m->rcode == 4);
        if (edns)
            snprintf (hint, sizeof hint, ";; WARNING: EDNS query returned status %s - retry with '%s+noedns'\n", dn_status_name (m->rcode, room),
                    l->dnssec ? "+nodnssec " : "");
        if (answer && m->extra)
            printf (";; WARNING: Message has %zu extra bytes at end\n", m->extra);
    }
    if (m->opt >= 0 && show & DG_COMMENTS)
        dg_opt (&m->records[m->opt], yaml, !answer && l->padding, answer ? q->cookie_state : 0);
    if (show & DG_COMMENTS && !yaml && m->opt < 0)
        printf (edns ? "\n%s\n" : "\n", hint);
    for (int i = 0; i < 4; i++)
        if (show & (DG_QUESTION << i))
            dg_section (l, m, i, title[i], !i && !answer);
    if (m->tsig >= 0 && show & DG_MORE) {
        struct dn_text t = { 0 };
        if (show & DG_COMMENTS || yaml)
            puts (yaml ? "      TSIG_PSEUDOSECTION:" : ";; TSIG PSEUDOSECTION:");
        dn_record_text (&t, &l->style, &m->records[m->tsig], 0);
        dg_line (&t, yaml ? "      - '" : "", yaml ? "'\n" : "\n");
        free (t.s);
        if (show & DG_COMMENTS || yaml)
            putchar ('\n');
    }
}

/* Only the data of the answer, for +short. */
static void
dg_brief (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    struct dn_style style = l->style;
    int walk = l->task & (DG_TRACE | DG_NSSEARCH);
    char room[16], host[INET6_ADDRSTRLEN + 16];
    style.multi = style.yaml = 0;
    style.comments = dg.rrcomments > 0;
    for (int i = 0; i < m->n; i++) {
        struct dn_record *r = &m->records[i];
        struct dn_text t = { 0 };
        if (r->section != DN_ANSWER || !r->data)
            continue;
        if (walk)
            printf ("%s ", dn_type_name (r->type, room));
        dn_data_text (&t, &style, r->type, r->class, r->data, r->size);
        dg_line (&t, "", "");
        free (t.s);
        if (walk || l->task & DG_IDENTIFY) {
            long us = (q->got.tv_sec - q->sent.tv_sec) * 1000000L + q->got.tv_usec - q->sent.tv_usec;
            printf (" from server %s in %ld %s.", dn_host_of (&q->server->at, host), dg.usec ? us : us / 1000,
                    dg.usec ? "us" : "ms");
        }
        putchar ('\n');
    }
}

static void
dg_silent (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    (void) l;
    (void) q;
    (void) m;
}

/* What is said after an answer. */
static void
dg_received (struct dn_lookup *l, struct dn_query *q)
{
    char host[INET6_ADDRSTRLEN + 16], when[80];
    long us = (q->got.tv_sec - q->sent.tv_sec) * 1000000L + q->got.tv_usec - q->sent.tv_usec;
    int port = dn_port_of (&q->server->at) ? dn_port_of (&q->server->at) : dn.port, transfer = q->messages > 0;
    if (l->style.yaml || dg.brief)
        return;
    dn_host_of (&q->server->at, host);
    if (l->task & DG_STATS) {
        time_t now = time (NULL);
        struct tm tm;
        localtime_r (&now, &tm);
        strftime (when, sizeof when, "%a %b %d %H:%M:%S %Z %Y", &tm);
        printf (";; Query time: %ld %s\n;; SERVER: %s#%d(%s) (%s)\n;; WHEN: %s\n", dg.usec ? us : us / 1000,
                dg.usec ? "usec" : "msec", host, port, q->server->label, q->tcp ? "TCP" : "UDP", when);
        if (transfer)
            printf (";; XFR size: %d records (messages %d, bytes %zu)\n", q->records, q->messages, q->bytes);
        else
            printf (";; MSG SIZE  rcvd: %zu\n", q->in_n);
        if (dk.bad)
            puts (";; WARNING -- Some TSIG could not be validated");
        putchar ('\n');
    } else if (l->task & DG_IDENTIFY)
        printf (";; Received %zu bytes from %s#%d(%s) in %ld %s\n\n", transfer ? q->bytes : q->in_n, host, port,
                q->server->label, dg.usec ? us : us / 1000, dg.usec ? "us" : "ms");
}

/* ---- walking along the servers ---- */

/* Is NAME below ZONE or the same? */
static int
dg_below (const uint8_t *name, const uint8_t *zone)
{
    for (;; name += *name + 1) {
        if (dn_name_same (name, zone))
            return 1;
        if (!*name)
            return 0;
    }
}

/* The next step of +trace after the answer M. */
static void
dg_follow (struct dn_lookup *l, struct dn_message *m)
{
    int root = l->task & DG_ROOT, answers = 0;
    const uint8_t *zone = NULL;
    for (int i = 0; i < m->n; i++)
        answers += m->records[i].section == DN_ANSWER;
    if (m->rcode || (!root && answers))
        return;
    struct dn_server *servers = dn_servers_of (m, root ? DN_ANSWER : DN_AUTHORITY, &zone);
    if (!servers)
        return;
    /* A server that sends us sideways or up would do so for ever. */
    const uint8_t *before = l->own;
    int bad = before && (dn_name_same (zone, before) || !dg_below (zone, before));
    if (bad) {
        printf (";; BAD%s REFERRAL\n", dn_name_same (zone, before) ? " (HORIZONTAL)" : "");
        dn_servers_free (&servers);
        return;
    }
    struct dn_lookup *next = dn_lookup_copy (l);
    dn_servers_free (&next->servers);
    next->servers = servers;
    next->task &= ~DG_ROOT;
    next->type = l->given_type;
    next->class = l->given_class;
    next->rd = 0;
    next->cookie_size = 0;
    next->root = next->search = 0;
    uint8_t *kept = dn_alloc (DN_NAME);
    memcpy (kept, zone, dn_name_size (zone));
    next->own = kept;
    dn_enqueue (next);
}

/* The prefixes of DNS64 that the addresses of ipv4only.arpa show. */
static void
dg_dns64 (struct dn_message *m)
{
    static const uint8_t lengths[] = { 32, 40, 48, 56, 64, 96 };
    for (size_t k = 0; k < DN_COUNT (lengths); k++)
        for (int i = 0; i < m->n; i++) {
            struct dn_record *r = &m->records[i];
            int at = lengths[k] / 8, found = 0;
            uint8_t want[2][4] = { { 192, 0, 0, 170 }, { 192, 0, 0, 171 } };
            if (r->section != DN_ANSWER || r->type != DN_AAAA || r->size != 16)
                continue;
            for (int w = 0; w < 2; w++) {
                int same = 1;
                for (int b = 0, p = at; b < 4; b++, p++) {
                    if (p == 8)         /* a byte that is always zero */
                        p++;
                    same &= r->data[p] == want[w][b];
                }
                found |= same << w;
            }
            if (!(found & 1))
                continue;
            /* The second address has to be there with the same prefix. */
            for (int j = 0; j < m->n; j++) {
                struct dn_record *o = &m->records[j];
                uint8_t prefix[16] = { 0 };
                char text[INET6_ADDRSTRLEN];
                if (o->section != DN_ANSWER || o->type != DN_AAAA || o->size != 16 || memcmp (o->data, r->data, at))
                    continue;
                int same = 1;
                for (int b = 0, p = at; b < 4; b++, p++) {
                    if (p == 8)
                        p++;
                    same &= o->data[p] == want[1][b];
                }
                if (!same)
                    continue;
                memcpy (prefix, r->data, at);
                inet_ntop (AF_INET6, prefix, text, sizeof text);
                printf ("%s/%d\n", text, lengths[k]);
                break;
            }
        }
}

/* ---- what the lookups call ---- */

static void
dg_sent (struct dn_lookup *l, struct dn_query *q)
{
    struct dn_message m = { 0 };
    if (!(l->task & DG_QUERY) || dg.brief || dn_message_read (&m, q->out, q->out_n, 2)) {
        dn_message_free (&m);
        return;
    }
    dg_greet (0);
    dg_message (l, q, &m, 0);
    if (l->task & DG_STATS && !l->style.yaml)
        printf (";; QUERY SIZE: %zu\n\n", q->out_n);
    dn_message_free (&m);
}

static void
dg_answer (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    int transfer = q->messages > 0;
    dk_check (l, q, m);
    if (q->messages == 1)
        dg.soas = 0;
    if (l->task & DG_NSSEARCH) {
        free (dg.greeting);
        dg.greeting = NULL;
        if (!dn_ask_all (l, m, l->task & DG_ANSWER ? dg_brief : dg_silent)) {
            puts (";; NS servers could not be reached");
            dn.status = 9;
        }
        return;
    }
    if (l->task & DG_DNS64 && !(l->task & DG_ALL))
        ;
    else if (dg.brief) {
        if (l->style.yaml) {
            int show = l->task;
            l->task &= ~DG_ALL;
            dg_message (l, q, m, 1);
            l->task = show;
        }
        if (l->task & DG_ANSWER)
            dg_brief (l, q, m);
    } else {
        dg_greet (l->more_names && m->rcode == 3 && l->showsearch);
        dg_message (l, q, m, 1);
    }
    if (l->task & DG_DNS64)
        dg_dns64 (m);
    /* With more names to try, an error is shown but not this. */
    if ((!transfer || q->last) && !(l->more_names && m->rcode && m->rcode != 3))
        dg_received (l, q);
    if (l->task & DG_TRACE)
        dg_follow (l, m);
}

static void
dg_note (struct dn_lookup *l, const char *text)
{
    if (l->task & DG_COMMENTS && !dg.brief && !l->style.yaml)
        printf (";; %s\n", text);
}

static void
dg_warn (struct dn_lookup *l, const char *text)
{
    if (!l->style.yaml)
        printf (";; %s\n", text);
}

static void
dg_no_server (struct dn_lookup *l)
{
    if (l->style.yaml) {
        puts ("- type: DIG_ERROR\n  message: |\n    no servers could be reached");
        return;
    }
    if (!dn.unconnected)
        dg_greet (0);
    puts (";; no servers could be reached");
}

static void
dg_bad_packet (struct dn_lookup *l, struct dn_query *q, const char *why)
{
    if (l->style.yaml)
        return;
    printf (";; Got bad packet: %s\n", why);
    dn_hexdump (stdout, q->in, q->in_n);
}

static void
dg_transfer_failed (struct dn_lookup *l, struct dn_query *q, struct dn_message *m, const char *why)
{
    dk_check (l, q, m);
    dg_greet (0);
    dg_message (l, q, m, 1);
    printf ("; Transfer failed.%s\n", why);
}

static const struct dn_front dg_front = {
    .sent = dg_sent, .answer = dg_answer, .note = dg_note, .warn = dg_warn, .no_server = dg_no_server,
    .bad_packet = dg_bad_packet, .transfer_failed = dg_transfer_failed, .no_server_status = 9
};

/* ---- options ---- */

enum {
    PL_AA, PL_AD, PL_ADDITIONAL, PL_ALL, PL_ANSWER, PL_AUTHORITY, PL_BADCOOKIE, PL_BESTEFFORT, PL_BUFSIZE, PL_CD, PL_CLASS,
    PL_CMD, PL_CO, PL_COMMENTS, PL_COOKIE, PL_CRYPTO, PL_DEFNAME, PL_DNS64, PL_DNSSEC, PL_DOMAIN, PL_EDNS, PL_EDNSFLAGS,
    PL_EDNSNEG, PL_EDNSOPT, PL_EXPANDAAAA, PL_EXPIRE, PL_FAIL, PL_BARE, PL_IDENTIFY, PL_IDN, PL_IDNIN, PL_IDNOUT, PL_IGNORE, PL_KEEPALIVE,
    PL_KEEPOPEN, PL_MULTILINE, PL_NDOTS, PL_NSID, PL_NSSEARCH, PL_ONESOA, PL_OPCODE, PL_PADDING, PL_QID, PL_QR, PL_QUESTION,
    PL_RA, PL_RD, PL_RETRY, PL_RRCOMMENTS, PL_SEARCH, PL_SHORT, PL_SHOWBADCOOKIE, PL_SHOWBADVERS, PL_SHOWSEARCH, PL_SPLIT,
    PL_STATS, PL_SUBNET, PL_TC, PL_TCP, PL_TIMEOUT, PL_TRACE, PL_TRIES, PL_TTLID, PL_TTLUNITS, PL_UNKNOWN, PL_YAML, PL_Z,
    PL_GONE, PL_ABSENT
};
enum { V_YES = 1, V_NO = 2 };           /* a value is needed; there is no +no form */

/* Every option with the shortest form of it that is understood; the first
   one that fits is taken. */
static const struct dg_plus {
    const char *name;
    int least, what, how;
} dg_plus[] = {
    { "aaflag", 2, PL_AA, 0 }, { "aaonly", 3, PL_AA, 0 }, { "adflag", 2, PL_AD, 0 },
    { "additional", 3, PL_ADDITIONAL, 0 }, { "all", 2, PL_ALL, 0 }, { "answer", 2, PL_ANSWER, 0 },
    { "authority", 2, PL_AUTHORITY, 0 }, { "badcookie", 2, PL_BADCOOKIE, 0 }, { "besteffort", 2, PL_BESTEFFORT, 0 },
    { "bufsize", 2, PL_BUFSIZE, V_NO }, { "cdflag", 2, PL_CD, 0 }, { "class", 2, PL_CLASS, 0 }, { "cmd", 2, PL_CMD, 0 },
    { "coflag", 2, PL_CO, 0 }, { "comments", 3, PL_COMMENTS, 0 }, { "cookie", 3, PL_COOKIE, 0 },
    { "crypto", 2, PL_CRYPTO, 0 }, { "defname", 2, PL_DEFNAME, 0 }, { "dns64prefix", 4, PL_DNS64, 0 },
    { "dnssec", 4, PL_DNSSEC, 0 }, { "do", 2, PL_DNSSEC, 0 }, { "domain", 3, PL_DOMAIN, V_YES | V_NO },
    { "edns", 4, PL_EDNS, 0 }, { "ednsflags", 5, PL_EDNSFLAGS, 0 }, { "ednsnegotiation", 5, PL_EDNSNEG, 0 },
    { "ednsopt", 5, PL_EDNSOPT, 0 }, { "expandaaaa", 4, PL_EXPANDAAAA, 0 }, { "expire", 4, PL_EXPIRE, 0 },
    { "fail", 2, PL_FAIL, 0 }, { "header-only", 2, PL_BARE, 0 }, { "https", 2, PL_ABSENT, 0 },
    { "https-get", 6, PL_ABSENT, 0 }, { "https-post", 7, PL_ABSENT, 0 }, { "http-plain", 5, PL_ABSENT, 0 },
    { "http-plain-get", 11, PL_ABSENT, 0 }, { "http-plain-post", 12, PL_ABSENT, 0 }, { "identify", 3, PL_IDENTIFY, 0 },
    { "idn", 3, PL_IDN, 0 }, { "idnin", 4, PL_IDNIN, 0 }, { "idnout", 4, PL_IDNOUT, 0 },
    { "ignore", 1, PL_IGNORE, 0 }, { "keepalive", 5, PL_KEEPALIVE, 0 },
    { "keepopen", 5, PL_KEEPOPEN, 0 }, { "mapped", 2, PL_GONE, 0 }, { "multiline", 2, PL_MULTILINE, 0 },
    { "ndots", 2, PL_NDOTS, V_YES | V_NO }, { "nsid", 3, PL_NSID, 0 }, { "nssearch", 3, PL_NSSEARCH, 0 },
    { "onesoa", 2, PL_ONESOA, 0 }, { "opcode", 2, PL_OPCODE, V_YES }, { "padding", 2, PL_PADDING, V_YES | V_NO },
    { "proxy", 4, PL_ABSENT, 0 }, { "proxy-plain", 6, PL_ABSENT, 0 }, { "qid", 2, PL_QID, V_YES }, { "qr", 2, PL_QR, 0 },
    { "question", 2, PL_QUESTION, 0 }, { "raflag", 2, PL_RA, 0 }, { "rdflag", 2, PL_RD, 0 }, { "recurse", 3, PL_RD, 0 },
    { "retry", 3, PL_RETRY, V_YES | V_NO }, { "rrcomments", 2, PL_RRCOMMENTS, 0 }, { "search", 2, PL_SEARCH, 0 },
    { "short", 4, PL_SHORT, 0 }, { "showbadcookie", 8, PL_SHOWBADCOOKIE, 0 }, { "showbadvers", 8, PL_SHOWBADVERS, 0 },
    { "showsearch", 5, PL_SHOWSEARCH, 0 }, { "sigchase", 2, PL_GONE, 0 }, { "split", 2, PL_SPLIT, 0 },
    { "stats", 2, PL_STATS, 0 }, { "subnet", 2, PL_SUBNET, V_YES }, { "tcflag", 3, PL_TC, 0 }, { "tcp", 3, PL_TCP, 0 },
    { "timeout", 2, PL_TIMEOUT, V_YES | V_NO }, { "tls", 3, PL_ABSENT, 0 }, { "tls-ca", 6, PL_ABSENT, 0 },
    { "tls-hostname", 5, PL_ABSENT, 0 }, { "tls-certfile", 6, PL_ABSENT, 0 }, { "tls-keyfile", 5, PL_ABSENT, 0 },
    { "topdown", 2, PL_GONE, 0 }, { "trace", 3, PL_TRACE, 0 }, { "tries", 3, PL_TRIES, V_YES | V_NO },
    { "trusted-key", 3, PL_GONE, 0 }, { "ttlid", 3, PL_TTLID, 0 }, { "ttlunits", 4, PL_TTLUNITS, 0 },
    { "unexpected", 3, PL_GONE, 0 }, { "unknownformat", 3, PL_UNKNOWN, 0 }, { "vc", 1, PL_TCP, 0 },
    { "yaml", 1, PL_YAML, 0 }, { "zflag", 1, PL_Z, 0 }
};

static unsigned long
dg_number (const char *s, unsigned long most, const char *what, int status)
{
    unsigned long value;
    if (!dn_read_number (s, most, what, &value))
        dn_die (status, "Couldn't parse %s", what);
    return value;
}

/* Hex digits as bytes. */
static uint8_t *
dg_hex (const char *s, int *size)
{
    size_t n = strlen (s);
    uint8_t *raw = dn_alloc (n / 2 + 1);
    for (size_t i = 0; i < n; i++) {
        const char *digits = "0123456789abcdef", *at = strchr (digits, tolower ((unsigned char) s[i]));
        if (!at || n % 2)
            dn_die (1, "isc_hex_decodestring: bad hex encoding");
        raw[i / 2] = (uint8_t) (i % 2 ? raw[i / 2] | (at - digits) : (at - digits) << 4);
    }
    *size = (int) (n / 2);
    return raw;
}

static void
dg_subnet (struct dn_lookup *l, const char *value)
{
    char *copy = dn_copy (value), *slash = strchr (copy, '/');
    socklen_t size;
    int bits = -1, most;
    if (slash)
        *slash++ = 0;
    if (!strcmp (copy, "0") && (!slash || !strcmp (slash, "0"))) {
        memset (&l->subnet_at, 0, sizeof l->subnet_at);
        l->subnet_at.ss_family = AF_INET;
        l->subnet = 0;
        free (copy);
        return;
    }
    if (slash)
        bits = (int) dg_number (slash, 128, "prefix length in", 1);
    /* 10.1/16 is short for 10.1.0.0/16. */
    struct dn_text t = { 0 };
    dn_puts (&t, copy);
    if (slash && !strchr (copy, ':'))
        for (int dots = dn_dots (copy); dots < 3; dots++)
            dn_puts (&t, ".0");
    if (!dn_address_read (t.s, &l->subnet_at, &size))
        dn_die (1, "invalid address '%s'", value);
    most = l->subnet_at.ss_family == AF_INET ? 32 : 128;
    l->subnet = bits < 0 || bits > most ? most : bits;
    free (t.s);
    free (copy);
}

static void
dg_ednsopt (struct dn_lookup *l, const char *value)
{
    static const struct { const char *name; int code; } names[] = {
        { "LLQ", 1 }, { "UL", 2 }, { "NSID", 3 }, { "DAU", 5 }, { "DHU", 6 }, { "N3U", 7 }, { "ECS", 8 }, { "EXPIRE", 9 },
        { "COOKIE", 10 }, { "KEEPALIVE", 11 }, { "PADDING", 12 }, { "PAD", 12 }, { "CHAIN", 13 }, { "KEY-TAG", 14 },
        { "EDE", 15 }, { "CLIENT-TAG", 16 }, { "SERVER-TAG", 17 }, { "RC", 18 }, { "ZONEVERSION", 19 }, { "DEVICEID", 26946 }
    };
    char *copy = dn_copy (value), *data = strchr (copy, ':');
    unsigned long code = 0;
    size_t i;
    if (data)
        *data++ = 0;
    for (i = 0; i < DN_COUNT (names); i++)
        if (!strcasecmp (names[i].name, copy)) {
            code = names[i].code;
            break;
        }
    if (i == DN_COUNT (names) && !dn_read_number (copy, 65535, "ednsopt", &code))
        dn_die (1, "bad edns code point: %s", copy);
    struct dn_option *o = dn_alloc (sizeof *o), **end = &l->options;
    o->code = (int) code;
    o->next = NULL;
    o->value = dg_hex (data ? data : "", &o->size);
    while (*end)
        end = &(*end)->next;
    *end = o;
    free (copy);
}

static void
dg_flag (struct dn_lookup *l, int bits, int on)
{
    l->task = on ? l->task | bits : l->task & ~bits;
}

/* +OPTION: WORD is what comes after the plus. */
static void
dg_plus_option (struct dn_lookup *l, const char *word)
{
    char *copy = dn_copy (word), *value = strchr (copy, '='), *name = copy;
    const struct dg_plus *o = NULL;
    char *full = dn_alloc (strlen (word) + 2);
    int on = 1;
    sprintf (full, "+%s", word);
    if (!*word) {
        free (full);
        puts (";; Invalid option ");
        free (copy);
        return;
    }
    if (value) {
        *value++ = 0;
        full[value - copy] = 0;
        if (!*value)
            value = NULL;
    }
    if (!strncasecmp (name, "no", 2)) {
        on = 0;
        name += 2;
    }
    size_t n = strlen (name);
    for (size_t i = 0; i < DN_COUNT (dg_plus) && !o; i++)
        if (n >= (size_t) dg_plus[i].least && !strncmp (name, dg_plus[i].name, n) && n <= strlen (dg_plus[i].name))
            o = &dg_plus[i];
    if (!o || (!on && o->how & V_NO) || (on && o->how & V_YES && !value))
        dg_invalid (full);
    switch (o->what) {
    case PL_AA: l->aa = on; break;
    case PL_AD: l->ad = on; break;
    case PL_CD: l->cd = on; break;
    case PL_RD: l->rd = on; break;
    case PL_RA: l->ra = on; break;
    case PL_TC: l->tc = on; break;
    case PL_Z: l->z = on; break;
    case PL_CO: l->compact = on; break;
    case PL_ADDITIONAL: dg_flag (l, DG_MORE, on); break;
    case PL_ANSWER: dg_flag (l, DG_ANSWER, on); break;
    case PL_AUTHORITY: dg_flag (l, DG_AUTHORITY, on); break;
    case PL_STATS: dg_flag (l, DG_STATS, on); break;
    case PL_QR: dg_flag (l, DG_QUERY, on); break;
    case PL_IDENTIFY: dg_flag (l, DG_IDENTIFY, on); break;
    case PL_ONESOA: dg_flag (l, DG_ONESOA, on); break;
    case PL_COMMENTS:
        dg_flag (l, DG_COMMENTS | DG_PLUS_COMMENTS, on);
        break;
    case PL_QUESTION:
        dg_flag (l, DG_QUESTION | DG_PLUS_QUESTION, on);
        break;
    case PL_ALL:
        dg_flag (l, DG_ALL, on);
        dg.cmd = on;
        break;
    case PL_CMD: dg.cmd = on; break;
    case PL_SHORT:
        dg.brief = on;
        if (on) {
            dg.cmd = 0;
            dg.rrcomments = 0;
            dg_flag (l, DG_ALL, 0);
            l->task |= DG_ANSWER;
        }
        break;
    case PL_RRCOMMENTS: dg.rrcomments = on; break;
    case PL_BADCOOKIE: l->badcookie = on; break;
    case PL_SHOWBADCOOKIE: l->show_badcookie = on; break;
    case PL_SHOWBADVERS: l->show_badvers = on; break;
    case PL_BESTEFFORT: l->lenient = on; break;
    case PL_BUFSIZE:
        l->bufsize = value ? (int) dg_number (value, 65535, "buffer size", 10) : 1232;
        break;
    case PL_CLASS: l->style.noclass = !on; break;
    case PL_TTLID: l->style.nottl = !on; break;
    case PL_TTLUNITS:
        l->style.units = on;
        if (on)
            l->style.nottl = 0;
        break;
    case PL_COOKIE:
        if (on && l->edns < 0)
            l->edns = 0;
        l->cookie = on;
        l->cookie_size = 0;
        free (l->cookie_text);
        l->cookie_text = on && value ? dn_copy (value) : NULL;
        break;
    case PL_CRYPTO: l->style.nocrypto = !on; break;
    case PL_DEFNAME:
        fflush (stdout);
        fputs (";; +[no]defname option is deprecated; use +[no]search\n", stderr);
        l->search = on;
        break;
    case PL_SEARCH: l->search = on; break;
    case PL_SHOWSEARCH:
        l->search |= on;
        l->showsearch = on;
        break;
    case PL_DOMAIN:
        dn_domains_clear ();
        dn.domains[dn.domains_n++] = dn_copy (value);
        l->search = 1;
        break;
    case PL_NDOTS: dn.ndots = (int) dg_number (value, 65535, "ndots", 10); break;
    case PL_DNS64:
        dg_flag (l, DG_DNS64, on);
        if (on) {
            if (l->text)
                dg_flag (l, DG_ALL, 0);
            dg.cmd = 0;
        }
        break;
    case PL_DNSSEC:
        l->dnssec = on;
        if (on && l->edns < 0)
            l->edns = 0;
        break;
    case PL_EDNS:
        l->edns = on ? value ? (int) dg_number (value, 255, "edns", 10) : 0 : -1;
        break;
    case PL_EDNSFLAGS: l->edns_flags = on && value ? (int) dg_number (value, 65535, "ednsflags", 10) : 0; break;
    case PL_EDNSNEG: l->negotiate = on; break;
    case PL_EDNSOPT:
        if (!on)
            dn_options_free (l);
        else if (!value)
            dn_die (10, "ednsopt no code point specified");
        else {
            if (l->edns < 0)
                l->edns = 0;
            dg_ednsopt (l, value);
        }
        break;
    case PL_NSID:
        l->nsid = on;
        if (on && l->edns < 0)
            l->edns = 0;
        break;
    case PL_EXPIRE: l->expire = on; break;
    case PL_KEEPALIVE: l->keepalive = on; break;
    case PL_PADDING:
        if (l->edns < 0)
            l->edns = 0;
        l->padding = (int) dg_number (value, 512, "padding", 10);
        break;
    case PL_SUBNET:
        if (!on) {
            l->subnet = -1;
            break;
        }
        if (l->edns < 0)
            l->edns = 0;
        dg_subnet (l, value);
        break;
    case PL_EXPANDAAAA: l->style.wide6 = on; break;
    case PL_FAIL: l->fail_stops = on; break;
    case PL_BARE: l->bare = on; break;
    case PL_IGNORE: l->ignore = on; break;
    case PL_MULTILINE: l->style.multi = on; break;
    case PL_UNKNOWN: l->style.unknown = on; break;
    case PL_YAML:
        l->style.yaml = on;
        if (on)
            dg.cmd = 0;
        break;
    case PL_NSSEARCH:
        dg_flag (l, DG_NSSEARCH, on);
        if (on) {
            dg_flag (l, DG_TRACE | DG_ROOT | DG_IDENTIFY | DG_STATS | DG_COMMENTS | DG_MORE | DG_AUTHORITY | DG_QUESTION, 0);
            l->task |= DG_IDENTIFY;
            l->rd = 1;
            dg.brief = 1;
        }
        break;
    case PL_TRACE:
        dg_flag (l, DG_TRACE, on);
        if (on) {
            dg_flag (l, DG_COMMENTS | DG_STATS | DG_MORE | DG_QUESTION, 0);
            l->task |= DG_IDENTIFY | DG_AUTHORITY;
            l->rd = 0;
            l->dnssec = l->cookie = 1;
            l->search = 0;
            if (l->edns < 0)
                l->edns = 0;
        }
        break;
    case PL_OPCODE:
        if (!on) {
            l->opcode = 0;
            break;
        }
        for (l->opcode = 0; l->opcode < 16 && strcasecmp (dn_opcodes[l->opcode], value); l->opcode++)
            ;
        if (l->opcode == 16)
            l->opcode = (int) dg_number (value, 15, "opcode", 10);
        break;
    case PL_QID: l->id = on ? (int) dg_number (value, 65535, "qid", 10) : -1; break;
    case PL_RETRY:
    case PL_TRIES: {
        int retry = o->what == PL_RETRY;
        unsigned long count = dg_number (value, UINT32_MAX, retry ? "retries" : "tries", 10);
        l->tries = count >= INT_MAX ? INT_MAX : (int) count + retry;
        if (!l->tries)
            l->tries = 1;
        break;
    }
    case PL_TIMEOUT:
        l->wait = (int) dg_number (value, 65535, "timeout", 10);
        if (!l->wait)
            l->wait = 1;
        break;
    case PL_SPLIT:
        if (!on) {
            if (value)
                dg_invalid (full);
            l->style.split = 0;
        } else if (!value)
            l->style.split = -1;
        else {
            unsigned long size;
            int good = dn_read_number (value, 1024, "split", &size);
            if (!good)
                size = 0;
            if (size % 4 || !good) {
                size = good ? (size + 3) / 4 * 4 : 0;
                fflush (stdout);
                fprintf (stderr, ";; Warning, split must be a multiple of 4; adjusting to %lu\n", size);
            }
            if (!good)
                dn_die (10, "Couldn't parse split");
            l->style.split = (int) size;
        }
        break;
    case PL_TCP:
        l->tcp = on;
        l->tcp_given = 1;
        break;
    case PL_KEEPOPEN: dn.keep_open = on; break;
    case PL_IDN:
    case PL_IDNIN:
    case PL_IDNOUT:
        if (o->what != PL_IDNOUT)
            l->noidnin = !on;
        if (o->what != PL_IDNIN)
            l->style.idnout = on && MB_CUR_MAX > 1;
        break;
    case PL_GONE:
        dn_die (1, "+%s option no longer supported", o->name);
    case PL_ABSENT:
        if (on) {
            const char *need = !strcmp (o->name, "tls-hostname") ? "hostname" :
                !strcmp (o->name, "tls-certfile") ? "certificate file" :
                !strcmp (o->name, "tls-keyfile") ? "private key file" : NULL;
            if (need && !value) {
                fprintf (stderr, ";; TLS %s is not specified\n", need);
                dg_invalid (full);
            }
            dg.unsupported = o->name;
        }
        break;
    }
    free (full);
    free (copy);
}

static struct dn_lookup *
dg_default (void)
{
    struct dn_lookup *l = dn_alloc (sizeof *l);
    memset (l, 0, sizeof *l);
    l->type = DN_A;
    l->class = 1;
    l->rd = l->ad = 1;
    l->id = l->subnet = -1;
    l->cookie = l->negotiate = l->badcookie = l->lenient = l->fail_stops = l->stay = l->any_tcp = 1;
    l->bufsize = -1;
    l->style.split = -1;
    l->style.idnout = isatty (STDOUT_FILENO) && MB_CUR_MAX > 1;
    l->task = DG_ALL;
    return l;
}

/* A type with what belongs to it; WHAT is for messages. The result is 0 when
   it is none. */
static int
dg_set_type (struct dn_lookup *l, const char *word)
{
    int ixfr = !strncasecmp (word, "ixfr=", 5), type = ixfr ? DN_IXFR : dn_type_read (word);
    if (type < 0 || (type == DN_IXFR && !ixfr))
        return 0;
    if (ixfr) {
        unsigned long serial;
        if (!dn_read_number (word + 5, 0xffffffffUL, "serial number", &serial))
            dn_die (1, "Couldn't parse serial number");
        l->serial = (uint32_t) serial;
    }
    l->type = type;
    l->task |= DG_TYPE;
    if (type == DN_AXFR || type == DN_IXFR) {
        dg_flag (l, DG_QUESTION, l->task & DG_PLUS_QUESTION);
        dg_flag (l, DG_COMMENTS, l->task & DG_PLUS_COMMENTS);
    }
    return 1;
}

static void
dg_complain (const char *format, const char *word)
{
    fflush (stdout);
    fprintf (stderr, format, word);
    fputc ('\n', stderr);
}

/* The first name was given: say what the command line was. */
static void
dg_make_greeting (int argc, char **argv)
{
    struct dn_text t = { 0 };
    if (!dg.greeted)
        dn_puts (&t, "\n");
    dn_puts (&t, "; <<>> DiG " DN_VERSION " <<>>");
    for (int i = 1; i < argc; i++) {
        dn_puts (&t, " ");
        dn_puts (&t, argv[i]);
    }
    dn_puts (&t, "\n");
    dg.first = !dg.greeted++;
    free (dg.greeting);
    dg.greeting = t.s;
}

struct dg_line {
    struct dn_lookup *global, *now;     /* now: the one that options go to */
    struct dn_lookup *made;             /* the lookups of this line */
    int types;                          /* a word may still be a type or class */
    char *batch;
    int only_options, in_batch, skip, argc;
    char **argv;
};

static struct dn_lookup *
dg_new_name (struct dg_line *w, const char *name)
{
    struct dn_lookup *l = dn_lookup_copy (w->global), **end = &w->made;
    free (l->text);
    l->text = dn_copy (name);
    l->task &= ~DG_DNS64;
    if (!w->made)
        dg_make_greeting (w->argc, w->argv);
    while (*end)
        end = &(*end)->next;
    *end = l;
    return w->now = l;
}

/* -OPTION in WORD; the result says whether NEXT was used too. */
static int
dg_dash_option (struct dg_line *w, const char *word, const char *next)
{
    struct dn_lookup *l = w->now;
    const char *o = word + 1;
    if (!*o)
        dg_invalid (word);
    for (; *o; o++) {
        switch (*o) {
        case '4':
        case '6':
            if (*o == '4' ? !dn.v4 : !dn.v6)
                dn_die (1, "only one of -4 and -6 allowed");
            if (*o == '4')
                dn.v6 = 0;
            else
                dn.v4 = 0;
            continue;
        case 'd':
        case 'm':
        case 'r':
            continue;
        case 'u':
            dg.usec = 1;
            continue;
        case 'v':
            puts ("DiG " DN_VERSION);
            dn_finish (0);
        case 'h':
            if (!bos_gnu_help ("dig"))
                fputs (dg_usage, stdout);
            dn_finish (0);
        case 'i':
        case 'n':
            dn_die (1, "-%c removed", *o);
        }
        break;
    }
    if (!*o)
        return 0;
    if (!strchr ("bcfkpqtxy", *o) || (!o[1] && !next)) {
        fprintf (stderr, "Invalid option: -%s\n", o);
        dg_misuse ();
    }
    const char *value = o[1] ? o + 1 : next;
    int used = !o[1];
    switch (*o) {
    case 'b': {
        char *copy = dn_copy (value), *port = strchr (copy, '#');
        unsigned long number = 0;
        if (port) {
            *port++ = 0;
            number = dg_number (port, 65535, "port number", 1);
        }
        if (!dn_address_read (copy, &dn.from, &dn.from_size))
            dn_die (1, "invalid address %s", copy);
        dn_port_set (&dn.from, (int) number);
        free (copy);
        break;
    }
    case 'c': {
        int class = dn_class_read (value);
        w->types = 0;
        if (class < 0)
            dg_complain (";; Warning, ignoring invalid class %s", value);
        else {
            l->class = class;
            l->task |= DG_CLASS;
        }
        break;
    }
    case 'f':
        free (w->batch);
        w->batch = dn_copy (value);
        break;
    case 'k':
        dk_file (value);
        break;
    case 'p':
        dn.port = (int) dg_number (value, 65535, "port number", 1);
        break;
    case 'q':
        if (!w->only_options)
            dg_new_name (w, value);
        break;
    case 't':
        w->types = 0;
        if (l->task & DG_TYPE && dn_type_read (value) >= 0)
            dg_complain (";; Warning, extra type option%s", "");
        if (!strcasecmp (value, "ixfr") || !dg_set_type (l, value))
            dg_complain (";; Warning, ignoring invalid type %s", value);
        break;
    case 'x': {
        char *name = dn_reverse (value);
        if (!name) {
            struct dn_text t = { 0 };
            /* Reverse arbitrary labels too, as used for classless delegations. */
            const char *end = value + strlen (value);
            for (const char *p = end; p != value;) {
                if (*--p != '.')
                    continue;
                dn_put (&t, p + 1, (size_t) (end - p - 1));
                dn_puts (&t, ".");
                end = p;
            }
            dn_put (&t, value, (size_t) (end - value));
            dn_puts (&t, ".in-addr.arpa.");
            name = t.s;
        }
        if (!w->only_options) {
            l = dg_new_name (w, name);
            if (!(l->task & DG_TYPE))
                l->type = DN_PTR;
            if (!(l->task & DG_CLASS))
                l->class = 1;
        }
        free (name);
        break;
    }
    case 'y':
        if (!dk_given (value))
            dg_misuse ();
        break;
    }
    return used;
}

static void
dg_words (struct dg_line *w)
{
    w->types = 1;
    w->now = w->global;
    for (int i = 1; i < w->argc; i++) {
        const char *word = w->argv[i];
        if (*word == '%')
            break;
        if (*word == '@') {
            struct dn_server *found = NULL;
            const char *why = dn_server_find (&found, word + 1);
            if (why) {
                if (!w->in_batch)
                    dn_die (1, "couldn't get address for '%s': %s", word + 1, why);
                fprintf (stderr, "couldn't get address for '%s': %s: skipping lookup\n", word + 1, why);
                if (w->made) {
                    struct dn_lookup **last = &w->made;
                    while ((*last)->next)
                        last = &(*last)->next;
                    dn_lookup_free (*last);
                    *last = NULL;
                }
                w->skip = !w->made;
                return;
            }
            struct dn_server **end = &w->now->servers;
            while (*end)
                end = &(*end)->next;
            *end = found;
            for (dg.found = 0; found; found = found->next)
                dg.found++;
        } else if (*word == '+')
            dg_plus_option (w->now, word + 1);
        else if (*word == '-')
            i += dg_dash_option (w, word, w->argv[i + 1]);
        else {
            if (w->types) {
                int class;
                if (dn_type_read (word) == DN_IXFR) {
                    dg_complain (";; Warning, ixfr requires a serial number%s", "");
                    continue;
                }
                if (!strncasecmp (word, "ixfr=", 5) || dn_type_read (word) >= 0) {
                    if (w->now->task & DG_TYPE)
                        dg_complain (";; Warning, extra type option%s", "");
                    if (dg_set_type (w->now, word))
                        continue;
                }
                if ((class = dn_class_read (word)) >= 0) {
                    if (w->now->task & DG_CLASS)
                        dg_complain (";; Warning, extra class option%s", "");
                    w->now->class = class;
                    w->now->task |= DG_CLASS;
                    continue;
                }
            }
            if (!w->only_options)
                dg_new_name (w, word);
        }
    }
}

/* Do what a command line, or a line of a file, asks for. */
static void
dg_run_line (struct dg_line *w)
{
    if (dg.unsupported)
        dn_die (1, "+%s is not supported", dg.unsupported);
    if (!w->made && !w->batch) {
        /* Without a name: the servers of the root. */
        int prefixes = w->global->task & DG_DNS64;
        struct dn_lookup *l = dg_new_name (w, prefixes ? "ipv4only.arpa." : ".");
        l->type = prefixes ? DN_AAAA : DN_NS;
        if (prefixes)
            l->task = (l->task & ~DG_ALL) | DG_DNS64;
    }
    while (w->made) {
        struct dn_lookup *l = w->made;
        w->made = l->next;
        l->next = NULL;
        l->style.comments = !l->style.yaml && (dg.rrcomments < 0 ? l->style.multi : dg.rrcomments);
        if (l->edns < 0 && (l->bufsize >= 0 || l->dnssec || l->subnet >= 0 || l->options))
            l->edns = 0;
        if (l->edns >= 0 && l->cookie && l->cookie_text) {
            uint8_t *raw = dg_hex (l->cookie_text, &l->cookie_size);
            if (l->cookie_size > (int) sizeof l->cookie_value)
                dn_die (1, "COOKIE data too large");
            memcpy (l->cookie_value, raw, l->cookie_size);
            free (raw);
        }
        if (l->bufsize < 0)
            l->bufsize = 1232;
        if (l->style.yaml)
            l->style.multi = 0;
        l->given_type = l->type;
        l->given_class = l->class;
        if (l->type == DN_AXFR || l->type == DN_IXFR)
            l->rd = 0;
        if (l->type == DN_IXFR)
            l->ad = 0;
        if (l->task & (DG_TRACE | DG_NSSEARCH))
            l->task |= DG_ROOT;
        if (l->task & DG_NSSEARCH)
            l->type = DN_NS;
        else if (l->task & DG_TRACE) {
            /* The servers of the root come first. */
            l->type = DN_NS;
            l->class = l->rd = l->root = 1;
        }
        dn_enqueue (l);
    }
    dk_prepare ();
    dn_run (10);
}

/* BIND reads up to thirteen arguments per line, including options. */
static void
dg_split (struct dg_line *w, char *line, char **words)
{
    char *rest;
    w->argv = words;
    w->argc = 1;
    words[0] = "dig";
    for (char *p = strtok_r (line, " \t\r\n", &rest); p && w->argc < 14; p = strtok_r (NULL, " \t\r\n", &rest))
        words[w->argc++] = p;
    words[w->argc] = NULL;
    dg_words (w);
}

static void
dg_batch (const char *path, struct dn_lookup *global)
{
    FILE *f = !strcmp (path, "-") ? stdin : fopen (path, "r");
    char line[DN_NAME_TEXT], *words[15];
    int asked = 0;
    if (!f) {
        int error = errno;
        fflush (stdout);
        fprintf (stderr, "%s: %s\n", path, strerror (error));
        dn_die (8, "couldn't open specified batch file");
    }
    while (fgets (line, sizeof line, f)) {
        struct dg_line w = { .in_batch = 1 };
        /* Before the first question, more lines are passed over. */
        if (!asked && strchr ("\r\n#;", *line))
            continue;
        asked = 1;
        w.global = dn_lookup_copy (global);
        dg_split (&w, line, words);
        free (w.batch);
        w.batch = NULL;
        if (!w.skip)
            dg_run_line (&w);
        dn_lookup_free (w.global);
    }
    if (f != stdin)
        fclose (f);
}

static void
dg_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    struct dg_line w = { .global = dg_default (), .argc = argc, .argv = argv };
    const char *home = getenv ("HOME");
    int startup = 1;
    memset (&dg, 0, sizeof dg);
    dg.cmd = 1;
    dg.rrcomments = -1;
    dn.program = "dig";
    dn_front = &dg_front;
    /* -r has to be known before ~/.digrc is read, -4 and -6 before servers
       are looked for. */
    for (int i = 1; i < argc; i++)
        if (*argv[i] == '-') {
            size_t n = strspn (argv[i] + 1, "46dhimnruv");
            startup &= !memchr (argv[i] + 1, 'r', n);
        } else if (*argv[i] != '+' && *argv[i] != '@')
            continue;
    if (!dn_config_read ())
        dn_die (1, "parse of /etc/resolv.conf failed");
    if (startup && home) {
        struct dn_text path = { 0 };
        dn_printf (&path, "%s/.digrc", home);
        FILE *f = fopen (path.s, "r");
        char line[DN_NAME_TEXT], *words[15];
        while (f && fgets (line, sizeof line, f)) {
            struct dg_line rc = { .global = w.global, .only_options = 1 };
            if (*line == ';' || *line == '#')
                continue;
            dg_split (&rc, line, words);
            free (rc.batch);
        }
        if (f)
            fclose (f);
        free (path.s);
    }
    w.global->task &= ~(DG_TYPE | DG_CLASS);
    dg_words (&w);
    dn_config_done ();
    if (w.made || !w.batch)
        dg_run_line (&w);
    if (w.batch)
        dg_batch (w.batch, w.global);
    if (dn.saved_fd >= 0)
        close (dn.saved_fd);
    dn_finish (dn.status);
}

int
dig_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, dg_main);
}

char *dig_doc[] = {
    "Ask name servers and show the answer with everything in it.",
    "",
    "Look up NAME in the DNS, with the TYPE of record that is wanted (A when",
    "none is given) and its CLASS (IN). Without a name the servers of the root",
    "are asked for. @SERVER is the server to ask instead of those in",
    "/etc/resolv.conf. More names may follow, each with its own servers and",
    "options; what comes before the first name holds for all. Options in",
    "~/.digrc are used first.",
    "",
    "  -4, -6           use only IPv4 or IPv6",
    "  -b ADDR[#PORT]   send from this address",
    "  -c CLASS         the class: IN, CH, HS or CLASSn",
    "  -f FILE          do what the lines of FILE say, - is the standard input",
    "  -k FILE          sign with the key in FILE (TSIG)",
    "  -p PORT          the port of the servers (53)",
    "  -q NAME          the name, also when it looks like a type",
    "  -r               do not read ~/.digrc",
    "  -t TYPE          the type: A, MX, ANY, AXFR, IXFR=SERIAL, TYPEn...",
    "  -u               print times in microseconds",
    "  -v               print the version",
    "  -x ADDRESS       ask for the name of an address",
    "  -y [HMAC:]NAME:KEY",
    "                   sign with this key",
    "",
    "What is shown, each of these also as +noWORD:",
    "  +all             everything below, or nothing",
    "  +answer +authority +additional +question",
    "                   the parts of the answer",
    "  +cmd +comments +stats",
    "                   the first lines, the headings, the last lines",
    "  +class +ttlid +ttlunits",
    "                   the class, the time to live, that time with units",
    "  +crypto +split=N keys and signatures, in groups of N characters",
    "  +expandaaaa      IPv6 addresses in full",
    "  +idnin +idnout   convert UTF-8 names on input or output, +idn for both",
    "  +identify        which server answered",
    "  +multiline +rrcomments",
    "                   long records on several lines, with comments",
    "  +onesoa          the SOA of a transfer only once",
    "  +qr              the question as it is sent",
    "  +short           only the data of the answer",
    "  +unknownformat   the data in the form for unknown types",
    "  +yaml            everything as YAML",
    "",
    "How to ask:",
    "  +keepopen        reuse a TCP connection for further queries",
    "  +tcp +ignore     use TCP; do not turn to it for a cut answer",
    "  +timeout=N +tries=N +retry=N",
    "                   seconds to wait, how often to ask, or to ask again",
    "  +nofail          do not stop at a server that answers SERVFAIL",
    "  +search +domain=NAME +ndots=N +showsearch",
    "                   use the search list, or only NAME",
    "  +nssearch        ask all servers of the zone for its SOA record",
    "  +trace           go from the root down to the answer",
    "  +dns64prefix     find the prefixes of DNS64",
    "  +aaflag +adflag +cdflag +raflag +recurse +tcflag +zflag",
    "                   set these flags in the question",
    "  +header-only +opcode=N +qid=N",
    "                   no question, another operation, a given number",
    "",
    "With EDNS:",
    "  +edns=N +noedns +bufsize=N +ednsflags=N +ednsopt=CODE[:HEX]",
    "  +dnssec +coflag +cookie[=HEX] +nsid +expire +keepalive +padding=N",
    "  +subnet=ADDR/BITS +ednsnegotiation +badcookie +besteffort",
    "  +showbadcookie +showbadvers",
    "",
    "The encrypted transports (+tls, +https), +http-plain and +proxy are not",
    "supported.",
    "",
    "Exit Status:",
    "0 when an answer came, also one that says that there is no such name;",
    "1 for wrong usage, 8 when FILE cannot be read, 9 when no server",
    "answered, 10 for another error.",
    (char *) NULL
};

struct builtin dig_struct = {
    "dig", dig_builtin, BUILTIN_ENABLED, dig_doc,
    "dig [@SERVER] [NAME] [TYPE] [CLASS] [OPTION]... [NAME ...]", 0
};
