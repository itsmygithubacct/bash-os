/* SPDX-License-Identifier: MIT AND ISC */
/* Bounded input for nonterminal commands and SERVFAIL handling.
 * Adapted from BIND 9.10.8, bin/dig/nslookup.c.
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
/* nslookup - ask name servers, also in a small shell of its own.
 *
 * Takes the options and commands of the nslookup of BIND 9.20 and prints what
 * it prints. How servers are asked is in common/dns-lookup.h.
 */
#include <config.h>

#include "loadables.h"
#include "run-apart.h"
#include "bos-gnu-help.h"
#include "shim-prog-name.h"
#include "dns-lookup.h"
#include "byte-order.h"
#include <readline/readline.h>
#include <readline/history.h>

/* What a lookup is for (struct dn_lookup.task). */
enum {
    NS_FIRST = 1,                       /* addresses of a name: IPv6 comes next */
    NS_EMPTY = 2                        /* there was no IPv4 address */
};

static struct {
    int seen;                           /* 0: a good answer came, 1: a bad one, -1: none */
    int type, class, type_given;
    char *type_word, *class_word;       /* as they were given */
    int debug, d2, search, recurse, fail;
    int vc;                             /* -1: as the type says */
    int own_server;                     /* one was named, those of resolv.conf are not used */
    unsigned long timeout, tries;
} ns;

/* ---- answers ---- */

/* What stands before the data of a record; "" for a SOA record. */
static const char *
ns_label (int type, char room[16])
{
    static const struct { int type; const char *label; } known[] = {
        { DN_A, "internet address = " }, { DN_NS, "nameserver = " }, { 3, "md = " }, { 4, "mf = " },
        { DN_CNAME, "canonical name = " }, { DN_SOA, "" }, { 7, "mb = " }, { 8, "mg = " }, { 9, "mr = " },
        { 11, "protocol = " }, { DN_PTR, "name = " }, { 13, "hinfo = " }, { 14, "minfo = " },
        { DN_MX, "mail exchanger = " }, { 16, "text = " }, { 17, "rp = " }, { 18, "afsdb = " },
        { 19, "x25 address = " }, { 20, "isdn address = " }, { 21, "rt = " }, { 22, "nsap = " },
        { 23, "nsap_ptr = " }, { DN_SIG, "signature = " }, { 25, "key = " }, { 26, "px = " }, { 27, "gpos = " },
        { DN_AAAA, "has AAAA address " }, { 29, "loc = " }, { 30, "next = " }, { 33, "service = " },
        { 35, "naptr = " }, { 36, "kx = " }, { 37, "cert = " }, { 38, "v6 address = " }, { 39, "dname = " }
    };
    for (size_t i = 0; i < DN_COUNT (known); i++)
        if (known[i].type == type)
            return known[i].label;
    /* These have a number only, the newer ones another word before it. */
    int old = type == 10 || type == 31 || type == 32 || type == 34 || type == 40;
    snprintf (room, 16, "%s_%d = ", old ? "rtype" : "rdata", type);
    return room;
}

static void
ns_name (const uint8_t *name)
{
    struct dn_text t = { 0 };
    dn_name_text (&t, name, 0);
    fputs (t.s, stdout);
    free (t.s);
}

/* The data of a record, with what it is. */
static void
ns_data (struct dn_lookup *l, const struct dn_record *r)
{
    static const char *const numbers[] = { "serial", "refresh", "retry", "expire", "minimum" };
    struct dn_text t = { 0 };
    char room[16];
    if (r->type == DN_SOA) {
        const uint8_t *mail = r->data + dn_name_size (r->data), *p = mail + dn_name_size (mail);
        fputs ("\n\torigin = ", stdout);
        ns_name (r->data);
        fputs ("\n\tmail addr = ", stdout);
        ns_name (mail);
        putchar ('\n');
        for (int i = 0; i < 5; i++, p += 4)
            printf ("\t%s = %u\n", numbers[i], bos_be32 (p));
        return;
    }
    dn_data_text (&t, &l->style, r->type, r->class, r->data, r->size);
    dn_put (&t, "\n", 1);
    printf ("\t%s", ns_label (r->type, room));
    if (t.n)
        fwrite (t.s, 1, t.n, stdout);
    free (t.s);
}

/* The records of one section, one after the other. */
static void
ns_section (struct dn_lookup *l, struct dn_message *m, int section)
{
    for (int i = 0; i < m->n; i++) {
        struct dn_record *r = &m->records[i];
        if (r->section != section || !r->data || i == m->opt || i == m->tsig)
            continue;
        if (section == DN_ANSWER && (r->type == DN_A || r->type == DN_AAAA)) {
            struct dn_text t = { 0 };
            fputs ("Name:\t", stdout);
            ns_name (r->name);
            dn_data_text (&t, &l->style, r->type, r->class, r->data, r->size);
            dn_put (&t, "", 1);
            printf ("\nAddress: %s\n", t.s);
            free (t.s);
            continue;
        }
        ns_name (r->name);
        ns_data (l, r);
    }
}

/* Everything in the message, for "set debug". */
static void
ns_whole (struct dn_lookup *l, struct dn_message *m)
{
    static const char *const titles[] = { "QUESTIONS", "ANSWERS", "AUTHORITY RECORDS", "ADDITIONAL RECORDS" };
    puts ("------------");
    for (int section = 0; section < 4; section++) {
        printf ("    %s:\n", titles[section]);
        for (int i = 0; i < m->n; i++) {
            struct dn_record *r = &m->records[i];
            char a[16], b[16];
            if (r->section != section || i == m->opt || i == m->tsig)
                continue;
            fputs (section ? "    ->  " : "\t", stdout);
            ns_name (r->name);
            if (!section) {
                printf (", type = %s, class = %s\n", dn_type_name (r->type, a), dn_class_name (r->class, b));
                continue;
            }
            if (r->type != DN_SOA)
                putchar ('\n');
            if (r->data)
                ns_data (l, r);
            printf ("\tttl = %u\n", r->ttl);
        }
    }
    puts ("------------");
}

static void
ns_answer (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    char host[INET6_ADDRSTRLEN + 16], room[16];
    int plain = l->type != DN_AAAA && l->type != DN_PTR, known = m->flags & 0x400;
    if (ns.type_given || plain)
        printf ("Server:\t\t%s\nAddress:\t%s#%d\n\n", q->server->label, dn_host_of (&q->server->at, host),
                dn_port_of (&q->server->at) ? dn_port_of (&q->server->at) : dn.port);
    if (l->showsearch)
        ns_whole (l, m);
    if (m->rcode) {
        struct dn_text t = { 0 };
        dn_name_text (&t, l->name, 0);
        printf ("** server can't find %s: %s\n", t.s, dn_status_name (m->rcode, room));
        free (t.s);
        ns.seen = 1;
        return;
    }
    if (ns.seen < 0)
        ns.seen = 0;
    if (!known && (ns.type_given || plain))
        puts ("Non-authoritative answer:");
    if (m->count[DN_ANSWER])
        ns_section (l, m, DN_ANSWER);
    else if (l->task & NS_FIRST)
        l->task |= NS_EMPTY;
    else if (ns.type_given || (l->task & NS_EMPTY))
        printf ("*** Can't find %s: No answer\n", l->text);
    if (!known && l->type != DN_A && l->type != DN_AAAA) {
        puts ("\nAuthoritative answers can be found from:");
        ns_section (l, m, DN_AUTHORITY);
        ns_section (l, m, DN_MORE);
    }
    if (l->task & NS_FIRST) {
        /* The same for IPv6, of the name that aliases lead to. */
        struct dn_lookup *more = dn_lookup_copy (l);
        struct dn_text t = { 0 };
        dn_name_text (&t, dn_canonical (l, m), 0);
        free (more->text);
        more->text = t.s;
        more->type = DN_AAAA;
        more->search = 0;
        more->task = l->task & NS_EMPTY;
        dn_enqueue (more);
    }
}

static void
ns_say (struct dn_lookup *l, const char *text)
{
    (void) l;
    printf (";; %s\n", text);
}

static void
ns_no_server (struct dn_lookup *l)
{
    (void) l;
    puts (";; no servers could be reached");
}

static void
ns_bad_packet (struct dn_lookup *l, struct dn_query *q, const char *why)
{
    (void) l;
    printf (";; Got bad packet: %s\n", why);
    dn_hexdump (stdout, q->in, q->in_n);
}

static void
ns_transfer_failed (struct dn_lookup *l, struct dn_query *q, struct dn_message *m, const char *why)
{
    ns_answer (l, q, m);
    printf ("; Transfer failed.%s\n", why);
}

static const struct dn_front ns_front = {
    .answer = ns_answer, .note = ns_say, .warn = ns_say, .no_server = ns_no_server,
    .bad_packet = ns_bad_packet, .transfer_failed = ns_transfer_failed
};

/* ---- commands and options ---- */

static void
ns_show_servers (void)
{
    char host[INET6_ADDRSTRLEN + 16];
    for (struct dn_server *s = dn.servers; s; s = s->next)
        printf ("Default server: %s\nAddress: %s#%d\n", s->label, dn_host_of (&s->at, host),
                dn_port_of (&s->at) ? dn_port_of (&s->at) : dn.port);
}

static void
ns_show_all (void)
{
    ns_show_servers ();
    printf ("\nSet options:\n  %s\t\t\t%s\t\t%s\n", ns.vc > 0 ? "vc" : "novc", ns.debug ? "debug" : "nodebug",
            ns.d2 ? "d2" : "nod2");
    printf ("  %s\t\t%s\n", ns.search ? "search" : "nosearch", ns.recurse ? "recurse" : "norecurse");
    printf ("  timeout = %lu\t\tretry = %lu\tport = %d\tndots = %d\n", ns.timeout, ns.tries, dn.port, dn.ndots);
    printf ("  querytype = %-8s\tclass = %s\n  srchlist = ", ns.type_word, ns.class_word);
    for (int i = 0; i < dn.domains_n; i++)
        printf ("%s%s", i ? "/" : "", dn.domains[i]);
    putchar ('\n');
}

/* A new default server. */
static void
ns_server (const char *name)
{
    struct dn_server *found = NULL;
    const char *why = dn_server_find (&found, name);
    if (why)
        dn_die (1, "couldn't get address for '%s': %s", name, why);
    dn_servers_free (&dn.servers);
    dn.servers = found;
    ns.own_server = 1;
}

/* A decimal number up to MOST into TO, or a message. */
static int
ns_number (const char *s, unsigned long most, const char *what, unsigned long *to)
{
    unsigned long value;
    if (!dn_read_number (s, most, what, &value))
        return 0;
    *to = value;
    return 1;
}

/* An option, after "set" or a dash. */
static void
ns_option (const char *word)
{
    /* With a value: every way to write it. Without: from how many letters on. */
    static const struct { const char *word; char does; } values[] = {
        { "class=", 'c' }, { "cl=", 'c' }, { "type=", 't' }, { "ty=", 't' }, { "querytype=", 't' },
        { "query=", 't' }, { "qu=", 't' }, { "q=", 't' }, { "domain=", 'd' }, { "do=", 'd' }, { "port=", 'p' },
        { "po=", 'p' }, { "timeout=", 'w' }, { "t=", 'w' }, { "retry=", 'r' }, { "ret=", 'r' }, { "ndots=", 'n' }
    };
    static const struct { const char *word; size_t least; int *what; int on; } flags[] = {
        { "recurse", 3, &ns.recurse, 1 }, { "norecurse", 5, &ns.recurse, 0 }, { "search", 3, &ns.search, 1 },
        { "nosearch", 5, &ns.search, 0 }, { "defname", 3, &ns.search, 1 }, { "nodefname", 5, &ns.search, 0 },
        { "vc", 2, &ns.vc, 1 }, { "novc", 4, &ns.vc, 0 }, { "debug", 3, &ns.debug, 1 },
        { "nodebug", 5, &ns.debug, 0 }, { "d2", 2, &ns.d2, 1 }, { "nod2", 4, &ns.d2, 0 },
        { "fail", 3, &ns.fail, 1 }, { "nofail", 5, &ns.fail, 0 }, { "sil", 3, NULL, 0 }
    };
    size_t n = strlen (word);
    unsigned long number;
    for (size_t i = 0; i < DN_COUNT (values); i++) {
        size_t size = strlen (values[i].word);
        int found;
        if (strncasecmp (word, values[i].word, size))
            continue;
        const char *value = word + size;
        switch (values[i].does) {
        case 'c':
            if ((found = dn_class_read (value)) < 0) {
                printf ("unknown query class: %s\n", value);
                return;
            }
            ns.class = found;
            free (ns.class_word);
            ns.class_word = dn_copy (value);
            break;
        case 't':
            if ((found = dn_type_read (value)) < 0) {
                printf ("unknown query type: %s\n", value);
                return;
            }
            ns.type = found;
            free (ns.type_word);
            ns.type_word = dn_copy (value);
            ns.type_given = 1;
            break;
        case 'd':
            dn_domains_clear ();
            dn.domains[dn.domains_n++] = dn_copy (value);
            ns.search = 1;
            break;
        case 'p':
            if (ns_number (value, 65535, "port", &number))
                dn.port = (int) number;
            break;
        case 'w':
            ns_number (value, UINT32_MAX, "timeout", &ns.timeout);
            break;
        case 'r':
            ns_number (value, INT_MAX, "tries", &ns.tries);
            break;
        case 'n':
            if (ns_number (value, 128, "ndots", &number))
                dn.ndots = (int) number;
            break;
        }
        return;
    }
    for (size_t i = 0; i < DN_COUNT (flags); i++)
        if (n >= flags[i].least && !strncasecmp (word, flags[i].word, n)) {
            if (flags[i].what)
                *flags[i].what = flags[i].on;
            return;
        }
    if (!strcasecmp (word, "all"))
        ns_show_all ();
    else
        printf ("*** Invalid option: %s\n", word);
}

/* A lookup of NAME with the type that is set now. */
static struct dn_lookup *
ns_new (const char *name)
{
    struct dn_lookup *l = dn_alloc (sizeof *l);
    struct in_addr four;
    memset (l, 0, sizeof *l);
    l->type = ns.type;
    l->class = ns.class;
    l->id = l->edns = l->subnet = -1;
    l->bufsize = -1;
    l->style.split = -1;
    l->text = dn_reverse (name);
    if (!l->text && inet_pton (AF_INET, name, &four) == 1) {
        const uint8_t *b = (const uint8_t *) &four;
        struct dn_text t = { 0 };
        dn_printf (&t, "%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0]);
        l->text = t.s;
    }
    if (l->text) {
        l->type = DN_PTR;
    } else {
        l->text = dn_copy (name);
        l->search = 1;
    }
    return l;
}

/* Do lookup L with the other options as they are now. */
static void
ns_do (struct dn_lookup *l)
{
    l->need_ra = !ns.own_server;
    l->fail_stops = ns.fail;
    l->rd = ns.recurse && l->type != DN_AXFR && l->type != DN_IXFR;
    l->search = l->search && ns.search;
    l->showsearch = ns.debug;
    l->tcp = ns.vc < 0 ? l->type == DN_ANY : ns.vc;
    l->tcp_given = 1;
    l->wait = ns.timeout > INT_MAX / 1000 ? INT_MAX / 1000 : (int) ns.timeout;
    l->tries = ns.tries < 1 ? 1 : (int) ns.tries;
    if (!ns.type_given && l->type == DN_A)
        l->task = NS_FIRST;
    dn_enqueue (l);
    dn_run (10);
}

/* One line of the small shell; 0 ends it. */
static int
ns_command (char *line)
{
    static const char *const never[] = { "finger", "ls", "root", "view" };
    static const char space[] = " \t\r\n";
    char *rest, *word = strtok_r (line, space, &rest), *value;
    if (!word)
        return 1;
    value = strtok_r (NULL, space, &rest);
    if (!strcasecmp (word, "set") && value)
        ns_option (value);
    else if (!strcasecmp (word, "server") || !strcasecmp (word, "lserver")) {
        if (value)
            ns_server (value);
        ns_show_servers ();
    } else if (!strcasecmp (word, "exit"))
        return 0;
    else if (!strcasecmp (word, "help") || !strcmp (word, "?"))
        printf ("The '%s' command is not yet implemented.\n", word);
    else {
        for (size_t i = 0; i < DN_COUNT (never); i++)
            if (!strcasecmp (word, never[i])) {
                printf ("The '%s' command is not implemented.\n", word);
                return 1;
            }
        ns_do (ns_new (word));
    }
    return 1;
}

static void
ns_shell (void)
{
    char *line = NULL;
    if (isatty (0)) {
        while ((line = readline ("> "))) {
            if (*line)
                add_history (line);
            int more = ns_command (line);
            free (line);
            fflush (stdout);
            if (!more)
                return;
        }
        return;
    }
    line = dn_alloc (DN_MESSAGE);
    while (fgets (line, DN_MESSAGE, stdin) && ns_command (line))
        fflush (stdout);
    free (line);
}

static void __attribute__ ((noreturn))
ns_usage (void)
{
    fflush (stdout);
    fputs ("Usage:\n"
           "   nslookup [-opt ...]             # interactive mode using default server\n"
           "   nslookup [-opt ...] - server    # interactive mode using 'server'\n"
           "   nslookup [-opt ...] host        # just look up 'host' using default server\n"
           "   nslookup [-opt ...] host server # just look up 'host' using 'server'\n", stderr);
    fflush (stderr);
    _exit (1);
}

static void
ns_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    struct dn_lookup *l = NULL;
    int named = 0;
    memset (&ns, 0, sizeof ns);
    ns.seen = ns.vc = -1;
    ns.type = DN_A;
    ns.class = 1;
    ns.type_word = dn_copy ("A");
    ns.class_word = dn_copy ("IN");
    ns.search = ns.recurse = 1;
    dn.program = "nslookup";
    dn_front = &ns_front;
    if (!dn_config_read ())
        dn_die (1, "parse of /etc/resolv.conf failed");
    dn_config_done ();
    ns.timeout = (unsigned long) dn.timeout;
    ns.tries = dn.attempts ? (unsigned long) dn.attempts : 3;
    for (int i = 1; i < argc; i++) {
        const char *word = argv[i];
        if (*word == '-' && word[1]) {
            if (!strncasecmp (word + 1, "ver", 3)) {
                puts ("nslookup " DN_VERSION);
                dn_finish (0);
            }
            ns_option (word + 1);
        } else if (!strcmp (word, "-"))
            named = 1;
        else if (!named) {
            named = 1;
            l = ns_new (word);
        } else {
            /* Only the last word can be the server. */
            if (i + 1 < argc)
                ns_usage ();
            ns_server (word);
        }
    }
    if (!l)
        ns_shell ();
    else
        ns_do (l);
    putchar ('\n');
    dn_finish (ns.seen != 0);
}

int
nslookup_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ns_main);
}

char *nslookup_doc[] = {
    "Ask name servers, once or in a small shell.",
    "",
    "Look up HOST, a name or an address, at SERVER or at the servers in",
    "/etc/resolv.conf. Without HOST, or with \"-\", commands are read from the",
    "standard input:",
    "",
    "  HOST              look it up",
    "  server [NAME]     use this server from now on, or show which is used",
    "  lserver [NAME]    the same",
    "  set OPTION        change one of the options below",
    "  exit              end",
    "",
    "Options, on the command line with a dash before them (-type=mx):",
    "  all               show them all (as a command)",
    "  class=CLASS       IN, CH, HS or ANY",
    "  type=TYPE, querytype=TYPE",
    "                    the type of record: A, MX, NS, SOA, TXT, ANY...",
    "  domain=NAME       look for short names in this domain only",
    "  [no]search        use the search list",
    "  ndots=N           names with fewer dots are looked for in it",
    "  port=N            the port of the server (53)",
    "  timeout=N, retry=N",
    "                    seconds to wait and how often to ask",
    "  [no]recurse       let the server ask others",
    "  [no]vc            use TCP",
    "  [no]debug         show everything in an answer",
    "  [no]fail          stop at a server that answers SERVFAIL",
    "  [no]d2            keep the debugging setting",
    "  version           print the version (on the command line)",
    "",
    "Exit Status:",
    "0 when everything was found, 1 when not or when no server answered, 10",
    "for a name that cannot be one.",
    (char *) NULL
};

struct builtin nslookup_struct = {
    "nslookup", nslookup_builtin, BUILTIN_ENABLED, nslookup_doc,
    "nslookup [-OPTION]... [HOST | -] [SERVER]", 0
};
