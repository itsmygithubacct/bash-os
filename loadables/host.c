/* SPDX-License-Identifier: MIT AND ISC */
/* Usage lines taken from BIND 9.10.8, bin/dig/host.c.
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
/* host - look up a name or an address in the DNS.
 *
 * Takes the options of the host of BIND 9.20 and prints what it prints. How
 * servers are asked is in common/dns-lookup.h.
 */
#include <config.h>

#include "loadables.h"
#include "run-apart.h"
#include "bos-gnu-help.h"
#include "shim-prog-name.h"
#include "dns-lookup.h"

/* What a lookup is for (struct dn_lookup.task). */
enum {
    HO_VERBOSE = 1, HO_USUAL = 2,       /* addresses first, then the rest */
    HO_LIST = 4, HO_EVERY = 8,          /* -C */
    HO_NO_DNSSEC = 16
};

static struct {
    int server_shown, server_given;
    int list_type;                      /* -l: only this, 0 for the usual ones, ANY for all */
    int seen;                           /* 0: a good answer came, 1: a bad one, -1: none */
} ho;

static const char ho_usage_text[] =
    "Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n"
    "            [-R number] [-m flag] [-p port] hostname [server]\n";

static void __attribute__ ((noreturn))
ho_usage (void)
{
    static const char *const options[][2] = {
        { "-a", "is equivalent to -v -t ANY" },
        { "-A", "as -a, but without RRSIG, NSEC and NSEC3" },
        { "-c", "specifies query class for non-IN data" },
        { "-C", "compares SOA records on authoritative nameservers" },
        { "-d", "is equivalent to -v" },
        { "-l", "lists all hosts in a domain, using AXFR" },
        { "-m", "set memory debugging flag (trace|record|usage)" },
        { "-N", "changes the number of dots allowed before root lookup is done" },
        { "-p", "the port of the server" },
        { "-r", "disables recursive processing" },
        { "-R", "specifies number of retries for UDP packets" },
        { "-s", "a SERVFAIL response should stop query" },
        { "-t", "specifies the query type" },
        { "-T", "enables TCP/IP mode" },
        { "-U", "use UDP" },
        { "-v", "enables verbose output" },
        { "-V", "print version number and exit" },
        { "-w", "specifies to wait forever for a reply" },
        { "-W", "specifies how long to wait for a reply" },
        { "-4", "use IPv4 query transport only" },
        { "-6", "use IPv6 query transport only" }
    };
    fflush (stdout);
    fputs (ho_usage_text, stderr);
    for (size_t i = 0; i < DN_COUNT (options); i++)
        fprintf (stderr, "       %s %s\n", options[i][0], options[i][1]);
    fflush (stderr);
    _exit (1);
}

/* ---- answers ---- */

static void
ho_name (const uint8_t *name)
{
    struct dn_text t = { 0 };
    dn_name_text (&t, name, 0);
    fputs (t.s, stdout);
    free (t.s);
}

/* What stands between a name and the data of its record. */
static void
ho_says (int type)
{
    static const struct { int type; const char *says; } known[] = {
        { DN_A, "has address" }, { DN_NS, "name server" }, { DN_CNAME, "is an alias for" },
        { 11, "has well known services" }, { DN_PTR, "domain name pointer" }, { 13, "host information" },
        { DN_MX, "mail is handled by" }, { 16, "descriptive text" }, { 19, "x25 address" }, { 20, "ISDN address" },
        { 24, "has signature" }, { 25, "has key" }, { DN_AAAA, "has IPv6 address" }, { 29, "location" },
        { 65, "has HTTP service bindings" }
    };
    char room[16];
    for (size_t i = 0; i < DN_COUNT (known); i++)
        if (known[i].type == type) {
            printf (" %s ", known[i].says);
            return;
        }
    printf (" has %s record ", dn_type_name (type, room));
}

static int
ho_dnssec (int type)
{
    return type == 46 || type == 47 || type == 50;
}

/* Is a record of TYPE to be shown? Only a list leaves some out. */
static int
ho_wanted (const struct dn_lookup *l, int type)
{
    if (l->task & HO_NO_DNSSEC && ho_dnssec (type))
        return 0;
    if (!(l->task & HO_LIST) || ho.list_type == DN_ANY)
        return 1;
    return ho.list_type ? type == ho.list_type : type == DN_A || type == DN_AAAA || type == DN_NS || type == DN_PTR;
}

/* The records of an answer in sentences. */
static void
ho_short (struct dn_lookup *l, struct dn_message *m)
{
    for (int i = 0; i < m->n; i++) {
        struct dn_record *r = &m->records[i];
        struct dn_text t = { 0 };
        if (r->section != DN_ANSWER || !r->data || !ho_wanted (l, r->type))
            continue;
        ho_name (r->name);
        ho_says (r->type);
        dn_data_text (&t, &l->style, r->type, r->class, r->data, r->size);
        dn_put (&t, "\n", 1);
        if (t.n)
            fwrite (t.s, 1, t.n, stdout);
        free (t.s);
    }
}

/* The whole message, as dig shows it. */
static void
ho_whole (struct dn_lookup *l, struct dn_message *m)
{
    static const char *const titles[] = { "QUESTION", "ANSWER", "AUTHORITY", "ADDITIONAL" };
    char room[16];
    printf (";; ->>HEADER<<- opcode: %s, status: %s, id: %d\n;; flags:",
            dn_opcodes[m->flags >> 11 & 15], dn_status_name (m->rcode, room), m->id);
    dn_flags_text (stdout, m->flags);
    printf ("; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n", m->count[0], m->count[1], m->count[2], m->count[3]);
    for (int section = 0; section < 4; section++) {
        int shown = 0;
        for (int i = 0; i < m->n; i++) {
            struct dn_record *r = &m->records[i];
            struct dn_text t = { 0 };
            if (r->section != section || i == m->opt || i == m->tsig)
                continue;
            if (!shown++)
                printf ("\n;; %s SECTION:\n", titles[section]);
            if (!section)
                putchar (';');
            if (!ho_wanted (l, r->type))
                continue;
            dn_record_text (&t, &l->style, r, !section);
            dn_put (&t, "\n", 1);
            if (t.n)
                fwrite (t.s, 1, t.n, stdout);
            free (t.s);
        }
    }
    putchar ('\n');
}

static void
ho_received (struct dn_lookup *l, struct dn_query *q)
{
    char host[INET6_ADDRSTRLEN + 16];
    long us = (q->got.tv_sec - q->sent.tv_sec) * 1000000L + q->got.tv_usec - q->sent.tv_usec;
    if (l->task & HO_VERBOSE)
        printf ("Received %zu bytes from %s#%d in %ld ms\n", q->in_n,
                dn_host_of (&q->server->at, host), dn_port_of (&q->server->at) ? dn_port_of (&q->server->at) : dn.port,
                us / 1000);
}

/* Queue a lookup of NAME, which is absolute, for another type. */
static void
ho_also (struct dn_lookup *l, const char *name, int type)
{
    struct dn_lookup *more = dn_lookup_copy (l);
    free (more->text);
    more->text = dn_copy (name);
    more->type = type;
    more->search = 0;
    more->task &= ~HO_USUAL;
    dn_enqueue (more);
}

/* After the addresses: ask for the rest, of the name that aliases lead to. */
static void
ho_go_on (struct dn_lookup *l, struct dn_message *m)
{
    struct dn_text t = { 0 };
    dn_name_text (&t, dn_canonical (l, m), 0);
    ho_also (l, t.s, DN_AAAA);
    ho_also (l, t.s, DN_MX);
    ho_also (l, t.s, 65);
    free (t.s);
}

static void
ho_show_server (struct dn_query *q)
{
    char host[INET6_ADDRSTRLEN + 16];
    if (!ho.server_given || ho.server_shown)
        return;
    ho.server_shown = 1;
    printf ("Using domain server:\nName: %s\nAddress: %s#%d\nAliases: \n\n", q->server->label,
            dn_host_of (&q->server->at, host), dn_port_of (&q->server->at) ? dn_port_of (&q->server->at) : dn.port);
}

/* The SOA record that one server has, for -C. */
static void
ho_one_server (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    char host[INET6_ADDRSTRLEN + 16];
    ho.seen = 0;
    ho_show_server (q);
    if (l->task & HO_VERBOSE)
        ho_whole (l, m);
    else {
        printf ("Nameserver %s:\n\t", dn_host_of (&q->server->at, host));
        ho_short (l, m);
    }
    ho_received (l, q);
}

static void
ho_answer (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    char host[INET6_ADDRSTRLEN + 16], room[16];
    int transfer = l->type == DN_AXFR || l->type == DN_IXFR;
    if (l->task & HO_EVERY && m->rcode != 3) {
        int names = 0;
        for (int i = 0; i < m->n; i++)
            names += m->records[i].section == DN_ANSWER && m->records[i].type == DN_NS;
        ho_received (l, q);
        if (!names || m->rcode)
            return;
        if (l->task & HO_VERBOSE)
            printf ("Trying \"%s\"\n", l->text);
        if (!dn_ask_all (l, m, ho_one_server))
            puts (";; NS servers could not be reached");
        return;
    }
    ho_show_server (q);
    if (m->rcode) {
        /* What was asked for, or what was typed when it does not exist. */
        struct dn_text t = { 0 };
        dn_name_text (&t, l->name, 0);
        if (l->task & HO_EVERY)
            printf ("Nameserver %s:\n\t", dn_host_of (&q->server->at, host));
        else
            fputs ("Host ", stdout);
        printf ("%s not found: %d(%s)\n", m->rcode == 3 ? l->text : t.s, m->rcode, dn_status_name (m->rcode, room));
        free (t.s);
        ho.seen = 1;
    } else {
        if (ho.seen < 0)
            ho.seen = 0;
        if (l->task & HO_VERBOSE)
            ho_whole (l, m);
        else {
            if (!m->count[DN_ANSWER] && !(l->task & HO_USUAL) && l->given_type &&
                (!transfer || ((l->task & HO_LIST) && ho.list_type && q->messages < 2))) {
                ho_name (l->name);
                printf (" has no %s record\n", dn_type_name (l->type, room));
            }
            ho_short (l, m);
        }
        if (l->task & HO_USUAL)
            ho_go_on (l, m);
    }
    if (!(transfer && (m->rcode || !m->count[DN_ANSWER])) && (!q->messages || q->last) && !(l->more_names && m->rcode && m->rcode != 3))
        ho_received (l, q);
}

static void
ho_trying (struct dn_lookup *l)
{
    if (l->task & HO_VERBOSE) {
        fputs ("Trying \"", stdout);
        ho_name (l->name);
        fputs ("\"\n", stdout);
    }
}

static void
ho_note (struct dn_lookup *l, const char *text)
{
    (void) l;
    (void) text;
}

static void
ho_warn (struct dn_lookup *l, const char *text)
{
    (void) l;
    printf (";; %s\n", text);
}

static void
ho_no_server (struct dn_lookup *l)
{
    (void) l;
    puts (";; no servers could be reached");
}

static void
ho_bad_packet (struct dn_lookup *l, struct dn_query *q, const char *why)
{
    (void) l;
    printf (";; Got bad packet: %s\n", why);
    dn_hexdump (stdout, q->in, q->in_n);
}

static void
ho_transfer_failed (struct dn_lookup *l, struct dn_query *q, struct dn_message *m, const char *why)
{
    ho_answer (l, q, m);
    printf ("; Transfer failed.%s\n", why);
}

static const struct dn_front ho_front = {
    .trying = ho_trying, .answer = ho_answer, .note = ho_note, .warn = ho_warn, .no_server = ho_no_server,
    .bad_packet = ho_bad_packet, .transfer_failed = ho_transfer_failed, .no_server_status = 1
};

/* ---- the command line ---- */

static void
ho_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    struct dn_lookup *l = dn_alloc (sizeof *l);
    int at = 1, list = 0, every = 0, ndots = -1, class_given = 0, four = 0, six = 0;
    memset (l, 0, sizeof *l);
    memset (&ho, 0, sizeof ho);
    l->type = DN_A;
    l->class = 1;
    l->rd = l->search = 1;
    l->id = l->edns = l->subnet = -1;
    l->bufsize = -1;
    l->style.split = -1;
    l->tries = 2;
    ho.seen = -1;
    dn.program = "host";
    dn_front = &ho_front;

    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        if (!strcmp (argv[at], "--")) {
            at++;
            break;
        }
        for (const char *p = argv[at] + 1; *p; p++) {
            const char *value = NULL;
            int n;
            if (strchr ("cmNpRtW", *p)) {
                value = p[1] ? p + 1 : argv[at + 1];
                if (!value) {
                    fflush (stdout);
                    fprintf (stderr, "host: option requires an argument -- %c\n", *p);
                    ho_usage ();
                }
                at += !p[1];
            }
            switch (*p) {
            case '4':
            case '6':
                *(*p == '4' ? &four : &six) = 1;
                if (four && six)
                    dn_die (1, "only one of -4 and -6 allowed");
                break;
            case 'a':
            case 'A':
                l->type = l->given_type = ho.list_type = DN_ANY;
                l->task |= HO_VERBOSE | (*p == 'A' ? HO_NO_DNSSEC : 0);
                break;
            case 'c':
                if ((l->class = dn_class_read (value)) < 0)
                    dn_die (2, "invalid class: %s\n", value);
                class_given = 1;
                break;
            case 'C':
                every = 1;
                break;
            case 'd':
            case 'v':
                l->task |= HO_VERBOSE;
                break;
            case 'n':
            case 'i':
            case 'm':
                break;
            case 'l':
                list = 1;
                break;
            case 'N':
                ndots = atoi (value);
                break;
            case 'p':
                dn.port = (uint16_t) atoi (value);
                break;
            case 'r':
                l->rd = 0;
                break;
            case 'R':
                n = atoi (value);
                l->tries = n < 1 ? 2 : n == INT_MAX ? n : n + 1;
                break;
            case 's':
                l->fail_stops = 1;
                break;
            case 't':
                if (!strncasecmp (value, "ixfr=", 5)) {
                    l->type = DN_IXFR;
                    l->serial = (uint32_t) strtoul (value + 5, NULL, 10);
                } else if ((l->type = dn_type_read (value)) < 0)
                    dn_die (2, "invalid type: %s\n", value);
                l->given_type = l->type;
                l->any_tcp = l->type == DN_ANY;
                if (l->type != DN_ANY)
                    ho.list_type = l->type;
                else if (!ho.list_type)
                    ho.list_type = DN_A;
                if (l->type == DN_AXFR)
                    l->task |= HO_VERBOSE;
                break;
            case 'T':
            case 'U':
                l->tcp = *p == 'T';
                l->tcp_given = 1;
                break;
            case 'V':
                puts ("host " DN_VERSION);
                dn_finish (0);
            case 'w':
                l->wait = -1;
                break;
            case 'W':
                n = atoi (value);
                l->wait = n < 1 ? 1 : n;
                break;
            default:
                fflush (stdout);
                fprintf (stderr, "host: illegal option -- %c\n", *p);
                ho_usage ();
            }
            if (value)
                break;
        }
    }
    if (at >= argc)
        ho_usage ();
    dn.v4 = !six;
    dn.v6 = !four;
    if (!dn_config_read ())
        dn_die (1, "parse of /etc/resolv.conf failed");
    dn_config_done ();
    if (ndots >= 0)
        dn.ndots = ndots;

    if (argv[at + 1]) {
        const char *why = dn_server_find (&l->servers, argv[at + 1]);
        if (why)
            dn_die (1, "couldn't get address for '%s': %s", argv[at + 1], why);
        ho.server_given = 1;
    }
    struct in_addr four_bytes;
    char *reversed = dn_reverse (argv[at]);
    if (!reversed && inet_pton (AF_INET, argv[at], &four_bytes) == 1) {
        const uint8_t *b = (const uint8_t *) &four_bytes;
        struct dn_text t = { 0 };
        dn_printf (&t, "%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]);
        reversed = t.s;
    } else if (reversed)
        reversed[strlen (reversed) - 1] = 0;
    if (reversed) {
        l->text = reversed;
        l->type = l->given_type = DN_PTR;
        l->search = 0;
    } else {
        l->text = dn_copy (argv[at]);
        if (list) {
            l->type = l->given_type = DN_AXFR;
            l->task |= HO_LIST;
        } else if (!l->given_type && !class_given)
            l->task |= HO_USUAL;
    }
    if (class_given && !l->given_type)
        l->given_type = l->type;
    if (every) {
        l->type = DN_NS;
        l->task = (l->task & ~(HO_USUAL | HO_LIST)) | HO_EVERY;
    }
    if (l->type == DN_AXFR || l->type == DN_IXFR)
        l->rd = 0;
    dn_enqueue (l);
    dn_run (1);
    dn_finish (ho.seen != 0);
}

int
host_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ho_main);
}

char *host_doc[] = {
    "Look up a name or an address in the DNS.",
    "",
    "Print the addresses of HOSTNAME and the servers that take its mail, or",
    "the name that belongs to an address. SERVER is asked instead of those in",
    "/etc/resolv.conf.",
    "",
    "  -4, -6       use only IPv4 or IPv6",
    "  -a           show everything there is (-v -t ANY)",
    "  -A           as -a, without the records RRSIG, NSEC and NSEC3",
    "  -c CLASS     the class: IN, CH, HS or CLASSn",
    "  -C           show the SOA record of every server of the domain",
    "  -d, -v       show the whole answer",
    "  -i, -n, -m FLAG  taken and ignored",
    "  -l           list the whole domain by a transfer; with -t one type",
    "  -N NDOTS     look for names with fewer dots in the search list",
    "  -p PORT      the port of the server (53)",
    "  -r           do not ask for recursion",
    "  -R NUMBER    how often to ask again",
    "  -s           stop at a server that answers SERVFAIL",
    "  -t TYPE      the type of record: MX, NS, SOA, TXT, ANY...",
    "  -T, -U       use TCP or UDP",
    "  -V           print the version",
    "  -w           wait for an answer without end",
    "  -W SECONDS   how long to wait for an answer",
    "",
    "Exit Status:",
    "0 when the name was found, 1 when not or when no server answered, 2 for",
    "an unknown type or class.",
    (char *) NULL
};

struct builtin host_struct = {
    "host", host_builtin, BUILTIN_ENABLED, host_doc,
    "host [OPTION]... HOSTNAME [SERVER]", 0
};
