/* SPDX-License-Identifier: MIT AND ISC */
/* TCP connection reuse and bounded CNAME traversal adapted from
 * BIND 9.10.8, bin/dig/dighost.c and bin/dig/host.c.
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
/* dns-lookup.h - ask name servers, for dig, host and nslookup.
 *
 * A lookup is a question together with everything that says how to ask it.
 * The lookups stand in a queue and are done one after the other; the command
 * gets every answer through its functions in struct dn_front, and may put
 * more lookups into the queue. As for dns-records.h, the command runs in a
 * process of its own.
 */
#ifndef BASHOS_DNS_LOOKUP_H
#define BASHOS_DNS_LOOKUP_H

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "dns-records.h"

#define DN_VERSION "9.20.30-1~deb13u1-Debian"
#define DN_MESSAGE 65535

/* ---- servers ---- */

struct dn_server {
    char *label;                        /* as it was given */
    struct sockaddr_storage at;
    socklen_t size;
    struct dn_server *next;
};

static struct {
    const char *program;                /* for messages */
    int v4, v6, port;                   /* which addresses to use */
    struct sockaddr_storage from;       /* -b */
    socklen_t from_size;
    struct dn_server *servers;          /* of resolv.conf */
    char *domains[32];                  /* its search list */
    int domains_n, ndots, timeout, attempts;
    int status;                         /* of the command in the end */
    int keep_open, saved_fd;
    struct sockaddr_storage peer, source;
    int unconnected;                    /* the last server could not even be sent to */
} dn = { .saved_fd = -1, .v4 = 1, .v6 = 1, .port = 53, .ndots = 1 };

static void __attribute__ ((noreturn))
dn_finish (int status)
{
    if ((fflush (stdout) == EOF || ferror (stdout)) && !status)
        status = 1;
    _exit (status);
}

/* An error that ends the command. */
static void __attribute__ ((noreturn, format (printf, 2, 3)))
dn_die (int status, const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    fprintf (stderr, "%s: ", dn.program);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    fflush (stderr);
    _exit (status);
}

static char *
dn_copy (const char *s)
{
    char *copy = strdup (s);
    if (!copy)
        dn_no_memory ();
    return copy;
}

static void
dn_server_add (struct dn_server **list, const char *label, const struct sockaddr *at, socklen_t size)
{
    struct dn_server *s = calloc (1, sizeof *s);
    if (!s)
        dn_no_memory ();
    s->label = dn_copy (label);
    memcpy (&s->at, at, size);
    s->size = size;
    while (*list)
        list = &(*list)->next;
    *list = s;
}

static void
dn_servers_free (struct dn_server **list)
{
    while (*list) {
        struct dn_server *s = *list;
        *list = s->next;
        free (s->label);
        free (s);
    }
}

static int
dn_port_of (const struct sockaddr_storage *at)
{
    return ntohs (at->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *) at)->sin6_port
                                            : ((const struct sockaddr_in *) at)->sin_port);
}

static void
dn_port_set (struct sockaddr_storage *at, int port)
{
    if (at->ss_family == AF_INET6)
        ((struct sockaddr_in6 *) at)->sin6_port = htons (port);
    else
        ((struct sockaddr_in *) at)->sin_port = htons (port);
}

/* The address of a server without its port. */
static const char *
dn_host_of (const struct sockaddr_storage *at, char *room)
{
    if (at->ss_family != AF_INET6)
        inet_ntop (AF_INET, &((const struct sockaddr_in *) at)->sin_addr, room, INET6_ADDRSTRLEN);
    else {
        const struct sockaddr_in6 *six = (const void *) at;
        inet_ntop (AF_INET6, &six->sin6_addr, room, INET6_ADDRSTRLEN);
        if (six->sin6_scope_id)
            sprintf (room + strlen (room), "%%%u", six->sin6_scope_id);
    }
    return room;
}

/* An address as text into AT; 0 when it is none. */
static int
dn_address_read (const char *s, struct sockaddr_storage *at, socklen_t *size)
{
    struct sockaddr_in *four = (void *) at;
    struct sockaddr_in6 *six = (void *) at;
    char plain[INET6_ADDRSTRLEN];
    const char *zone = strchr (s, '%');
    memset (at, 0, sizeof *at);
    if (inet_pton (AF_INET, s, &four->sin_addr) == 1) {
        four->sin_family = AF_INET;
        *size = sizeof *four;
        return 1;
    }
    if (zone && (size_t) (zone - s) >= sizeof plain)
        return 0;
    snprintf (plain, sizeof plain, "%.*s", zone ? (int) (zone - s) : (int) sizeof plain - 1, s);
    if (strlen (s) >= sizeof plain && !zone)
        return 0;
    if (inet_pton (AF_INET6, plain, &six->sin6_addr) != 1)
        return 0;
    if (zone && !(six->sin6_scope_id = if_nametoindex (zone + 1))
        && (!isdigit ((unsigned char) zone[1]) || !(six->sin6_scope_id = (uint32_t) atoi (zone + 1))))
        return 0;
    six->sin6_family = AF_INET6;
    *size = sizeof *six;
    return 1;
}

/* Put every address of HOST into LIST. The result is why there is none. */
static const char *
dn_server_find (struct dn_server **list, const char *host)
{
    struct sockaddr_storage at;
    socklen_t size;
    if (dn_address_read (host, &at, &size)) {
        if (at.ss_family == AF_INET ? !dn.v4 : !dn.v6)
            return "address family not supported";
        dn_server_add (list, host, (void *) &at, size);
        return NULL;
    }
    struct addrinfo want = { .ai_socktype = SOCK_DGRAM, .ai_family = dn.v4 && dn.v6 ? AF_UNSPEC : dn.v4 ? AF_INET : AF_INET6 };
    struct addrinfo *found = NULL;
    int bad = *host ? getaddrinfo (host, NULL, &want, &found) : EAI_NONAME;
    if (bad == EAI_NONAME || bad == EAI_NODATA || bad == EAI_ADDRFAMILY)
        return "not found";
    if (bad)
        return "failure";
    for (struct addrinfo *a = found; a; a = a->ai_next)
        if (a->ai_family == AF_INET || a->ai_family == AF_INET6)
            dn_server_add (list, host, a->ai_addr, a->ai_addrlen);
    freeaddrinfo (found);
    return *list ? NULL : "not found";
}

static void
dn_domains_clear (void)
{
    while (dn.domains_n)
        free (dn.domains[--dn.domains_n]);
}

/* The next word of a line in resolv.conf, or NULL at its end. */
static char *
dn_config_word (char **rest)
{
    char *word = *rest + strspn (*rest, " \t\r\n");
    if (!*word || *word == '#' || *word == ';')
        return NULL;
    *rest = word + strcspn (word, " \t\r\n;#");
    if (**rest && strchr (" \t\r\n", **rest))
        *(*rest)++ = 0;
    else if (**rest)
        *rest += strcspn (*rest, " \t\r\n");    /* a sign in the middle makes the word a wrong one */
    return word;
}

/* What an option of resolv.conf is set to, or -1. */
static int
dn_config_number (const char *s, int most)
{
    char *end;
    unsigned long v = strtoul (s, &end, 10);
    return !isdigit ((unsigned char) *s) || *end || v > (unsigned long) most ? -1 : (int) v;
}

/* Read resolv.conf; 0 when something in it is wrong. */
static int
dn_config_read (void)
{
    FILE *f = fopen ("/etc/resolv.conf", "r");
    char *line = NULL;
    size_t room = 0;
    int good = 1;
    while (f && good && getline (&line, &room, f) >= 0) {
        char *rest = line, *what = dn_config_word (&rest), *word;
        struct sockaddr_storage at;
        socklen_t size;
        if (!what)
            continue;
        if (!strcmp (what, "nameserver")) {
            int n = 0;
            word = dn_config_word (&rest);
            for (struct dn_server *s = dn.servers; s; s = s->next)
                n++;
            if (!word || dn_config_word (&rest) || !dn_address_read (word, &at, &size))
                good = 0;
            else if (n < 3) {
                struct sockaddr_in *four = (void *) &at;
                struct sockaddr_in6 *six = (void *) &at;
                /* No address in particular is this machine. */
                if (at.ss_family == AF_INET && !four->sin_addr.s_addr) {
                    four->sin_addr.s_addr = htonl (INADDR_LOOPBACK);
                    word = "127.0.0.1";
                } else if (at.ss_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED (&six->sin6_addr)) {
                    six->sin6_addr = in6addr_loopback;
                    word = "::1";
                }
                dn_server_add (&dn.servers, word, (void *) &at, size);
            }
        } else if (!strcmp (what, "domain") || !strcmp (what, "search")) {
            int most = *what == 'd' ? 1 : (int) DN_COUNT (dn.domains);
            dn_domains_clear ();
            while (dn.domains_n < most && (word = dn_config_word (&rest)))
                dn.domains[dn.domains_n++] = dn_copy (word);
            good = dn.domains_n && (*what == 's' || !dn_config_word (&rest));
        } else if (!strcmp (what, "options")) {
            good = 0;
            for (int n = 0; (word = dn_config_word (&rest)); good = n >= 0) {
                n = 0;
                if (!strncmp (word, "ndots:", 6))
                    dn.ndots = n = dn_config_number (word + 6, 255);
                else if (!strncmp (word, "timeout:", 8))
                    dn.timeout = n = dn_config_number (word + 8, 255);
                else if (!strncmp (word, "attempts:", 9))
                    dn.attempts = n = dn_config_number (word + 9, 255);
                if (n < 0)
                    break;
            }
        } else if (!strcmp (what, "sortlist")) {
            good = 0;
            while ((word = dn_config_word (&rest))) {
                word[strcspn (word, "/")] = 0;
                if (!(good = dn_address_read (word, &at, &size)))
                    break;
            }
        }
    }
    free (line);
    if (f)
        fclose (f);
    return good;
}

/* The servers of resolv.conf that can be used; without any, this machine. */
static void
dn_config_done (void)
{
    for (struct dn_server **s = &dn.servers; *s;)
        if ((*s)->at.ss_family == AF_INET ? dn.v4 : dn.v6)
            s = &(*s)->next;
        else {
            struct dn_server *gone = *s;
            *s = gone->next;
            free (gone->label);
            free (gone);
        }
    if (!dn.servers && dn.v6)
        dn_server_find (&dn.servers, "::1");
    if (dn.servers && dn.servers->next)
        return;
    if (dn.v4 && (!dn.servers || (dn.servers->at.ss_family == AF_INET6 && !strcmp (dn.servers->label, "::1"))))
        dn_server_find (&dn.servers, "127.0.0.1");
}

/* ---- lookups ---- */

struct dn_option {
    int code, size;
    uint8_t *value;
    struct dn_option *next;
};

struct dn_lookup {
    char *text;                         /* the name as it was given */
    int type, class;
    int given_type, given_class;
    uint32_t serial;                    /* for ixfr */
    struct dn_server *servers;          /* empty: the ones of resolv.conf */
    struct dn_style style;

    int rd, ad, cd, aa, z, tc, ra, opcode, id;          /* id -1: any */
    int edns, dnssec, compact, edns_flags, bufsize;     /* edns -1: without */
    int cookie, nsid, expire, keepalive, padding;
    uint8_t cookie_value[40];
    char *cookie_text;
    int cookie_size;
    int subnet;                         /* its bits, or -1 */
    struct sockaddr_storage subnet_at;
    struct dn_option *options;

    int any_tcp;                        /* ask for ANY over TCP */
    int tcp, tcp_given, ignore, fail_stops, need_ra, negotiate, badcookie, lenient, bare;
    int tries, wait;                    /* in seconds; 0: as usual */
    int search, showsearch, noidnin;
    int notes;                          /* say why something is asked again */
    int show_badcookie, show_badvers, seen_badcookie;

    int task;                           /* what the command wants this for */
    void *own;                          /* and what belongs to that */
    int more_names;                     /* the search list has not come to its end */
    int stay;                           /* ask no other server after SERVFAIL */
    int root;                           /* ask for the root, TEXT is for later */
    uint8_t name[DN_NAME];              /* what is asked for */
    int name_size;
    struct dn_lookup *next;
};

/* One question to one server, with what came back. */
struct dn_query {
    struct dn_server *server;
    int tcp, id;
    uint8_t out[1500 + 65535];
    size_t out_n;
    uint8_t in[DN_MESSAGE];
    size_t in_n;
    uint8_t cookie[8];
    int cookie_state;                   /* of the answer: 0 none, 1 good, 2 bad, 3 only ours */
    struct timeval sent, got;
    size_t bytes;                       /* of a whole transfer */
    int records, messages;
    int last;                           /* nothing more follows this message */
};

struct dn_front {
    void (*trying) (struct dn_lookup *);        /* L->name is about to be asked for */
    void (*sent) (struct dn_lookup *, struct dn_query *);
    void (*answer) (struct dn_lookup *, struct dn_query *, struct dn_message *);
    void (*note) (struct dn_lookup *, const char *text);        /* why it is asked again */
    void (*warn) (struct dn_lookup *, const char *text);
    void (*no_server) (struct dn_lookup *);
    void (*bad_packet) (struct dn_lookup *, struct dn_query *, const char *why);
    void (*transfer_failed) (struct dn_lookup *, struct dn_query *, struct dn_message *, const char *why);
    int bad_packet_status, no_server_status;
};

static const struct dn_front *dn_front;

/* The lookups that are still to be done. */
static struct dn_lookup *dn_queue;

static struct dn_lookup *
dn_lookup_copy (const struct dn_lookup *from)
{
    struct dn_lookup *l = dn_alloc (sizeof *l);
    *l = *from;
    l->next = NULL;
    l->own = NULL;
    l->cookie_text = from->cookie_text ? dn_copy (from->cookie_text) : NULL;
    l->text = from->text ? dn_copy (from->text) : NULL;
    l->servers = NULL;
    l->options = NULL;
    for (struct dn_server *s = from->servers; s; s = s->next)
        dn_server_add (&l->servers, s->label, (void *) &s->at, s->size);
    for (struct dn_option *o = from->options, **end = &l->options; o; o = o->next, end = &(*end)->next) {
        *end = dn_alloc (sizeof **end);
        **end = *o;
        (*end)->next = NULL;
        (*end)->value = dn_alloc (o->size);
        memcpy ((*end)->value, o->value, o->size);
    }
    return l;
}

static void
dn_options_free (struct dn_lookup *l)
{
    while (l->options) {
        struct dn_option *o = l->options;
        l->options = o->next;
        free (o->value);
        free (o);
    }
}

static void
dn_lookup_free (struct dn_lookup *l)
{
    free (l->own);
    free (l->cookie_text);
    dn_options_free (l);
    dn_servers_free (&l->servers);
    free (l->text);
    free (l);
}

/* Follow the first matching CNAME independently of record order. A loop
   cannot take more steps than there are answers in this message. */
static inline const uint8_t *
dn_canonical (const struct dn_lookup *l, const struct dn_message *m)
{
    const uint8_t *name = l->name;
    for (int left = m->count[DN_ANSWER] < m->n ? m->count[DN_ANSWER] : m->n; left > 0; left--) {
        const uint8_t *next = NULL;
        for (int i = 0; i < m->n; i++) {
            const struct dn_record *r = &m->records[i];
            if (r->section == DN_ANSWER && r->type == DN_CNAME && r->data && dn_name_same (r->name, name)) {
                next = r->data;
                break;
            }
        }
        if (!next)
            break;
        if (dn_name_same (next, l->name))
            return l->name;
        name = next;
    }
    return name;
}

static void
dn_enqueue (struct dn_lookup *l)
{
    struct dn_lookup **end = &dn_queue;
    while (*end)
        end = &(*end)->next;
    *end = l;
}

/* What an address is asked for: 1.2.0.192.in-addr.arpa. */
static char *
dn_reverse (const char *s)
{
    struct in6_addr six;
    struct dn_text t = { 0 };
    if (inet_pton (AF_INET6, s, &six) == 1) {
        for (int i = 15; i >= 0; i--)
            dn_printf (&t, "%x.%x.", six.s6_addr[i] & 15, six.s6_addr[i] >> 4);
        dn_puts (&t, "ip6.arpa.");
    }
    return t.s;
}

/* ---- the message that is sent ---- */

static size_t
dn_w (uint8_t *p, int v)
{
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
    return 2;
}

static size_t
dn_option_put (uint8_t *p, int code, const void *value, int size)
{
    dn_w (p, code);
    dn_w (p + 2, size);
    if (size)
        memcpy (p + 4, value, size);
    return size + 4u;
}

/* Sign the message in Q, for dig with a key; NULL when there is no key. */
static void (*dn_sign) (struct dn_query *q);

static void
dn_build (struct dn_lookup *l, struct dn_query *q)
{
    uint8_t *m = q->out, *p = m + 12;
    uint16_t id;
    memset (m, 0, 12);
    if (getrandom (&id, sizeof id, 0) != sizeof id)
        id = (uint16_t) (time (NULL) ^ getpid ());
    q->id = l->id >= 0 ? l->id : id;
    dn_w (m, q->id);
    dn_w (m + 2, l->opcode << 11 | l->aa << 10 | l->tc << 9 | l->rd << 8 | l->ra << 7 | l->z << 6 | l->ad << 5 | l->cd << 4);
    if (!l->bare) {
        dn_w (m + 4, 1);
        memcpy (p, l->name, l->name_size);
        p += l->name_size;
        p += dn_w (p, l->type);
        p += dn_w (p, l->class);
    }
    if (l->type == DN_IXFR && !l->bare) {
        /* The version that is here already, as a SOA record without more. */
        dn_w (m + 8, 1);
        if (*l->name)
            p += dn_w (p, 0xc00c);      /* the name of the question */
        else
            *p++ = 0;
        p += dn_w (p, DN_SOA);
        p += dn_w (p, l->class);
        memset (p, 0, 4 + 2 + 2 + 20);
        dn_w (p + 4, 22);
        dn_w (p + 8, l->serial >> 16);
        dn_w (p + 10, l->serial & 65535);
        p += 4 + 2 + 2 + 20;
    }
    if (l->edns >= 0) {
        dn_w (m + 10, 1);
        *p++ = 0;
        p += dn_w (p, DN_OPT);
        p += dn_w (p, l->bufsize);
        *p++ = 0;
        *p++ = (uint8_t) l->edns;
        p += dn_w (p, (l->edns_flags & 0x3fff) | l->dnssec << 15 | l->compact << 14);
        uint8_t *size = p;
        p += 2;
        if (l->nsid)
            p += dn_option_put (p, 3, NULL, 0);
        if (l->subnet >= 0) {
            uint8_t value[20] = { 0 };
            int bytes = (l->subnet + 7) / 8, six = l->subnet_at.ss_family == AF_INET6;
            const uint8_t *raw = six ? (void *) &((struct sockaddr_in6 *) &l->subnet_at)->sin6_addr
                                     : (void *) &((struct sockaddr_in *) &l->subnet_at)->sin_addr;
            value[1] = six ? 2 : 1;
            if (l->subnet_at.ss_family == AF_UNSPEC)
                value[1] = 0;
            value[2] = (uint8_t) l->subnet;
            memcpy (value + 4, raw, bytes);
            if (l->subnet % 8)
                value[3 + bytes] &= 0xff00 >> l->subnet % 8;
            p += dn_option_put (p, 8, value, 4 + bytes);
        }
        if (l->cookie) {
            if (!l->cookie_size) {
                if (getrandom (q->cookie, 8, 0) != 8)
                    memset (q->cookie, q->id, 8);
                p += dn_option_put (p, 10, q->cookie, 8);
            } else {
                memset (q->cookie, 0, 8);
                memcpy (q->cookie, l->cookie_value, l->cookie_size < 8 ? l->cookie_size : 8);
                p += dn_option_put (p, 10, l->cookie_value, l->cookie_size);
            }
        }
        if (l->expire)
            p += dn_option_put (p, 9, NULL, 0);
        if (l->keepalive)
            p += dn_option_put (p, 11, NULL, 0);
        for (struct dn_option *o = l->options; o; o = o->next)
            if ((size_t) (p - m) + o->size + 4 + 512 < sizeof q->out)
                p += dn_option_put (p, o->code, o->value, o->size);
        if (l->padding) {
            int over = (int) (p + 4 - m) % l->padding;
            uint8_t none[512] = { 0 };
            p += dn_option_put (p, 12, none, over ? l->padding - over : 0);
        }
        dn_w (size, (int) (p - size - 2));
    }
    q->out_n = p - m;
    if (dn_sign)
        dn_sign (q);
}

/* ---- sending and waiting ---- */

static long
dn_ms_since (const struct timeval *from)
{
    struct timeval now;
    gettimeofday (&now, NULL);
    return (now.tv_sec - from->tv_sec) * 1000 + (now.tv_usec - from->tv_usec) / 1000;
}

/* Wait until something can be done with FD; 0 when the time is over. */
static int
dn_ready (int fd, int events, const struct timeval *from, long ms)
{
    for (;;) {
        long left = ms < 0 ? -1 : ms - dn_ms_since (from);
        struct pollfd p = { .fd = fd, .events = (short) events };
        if (ms >= 0 && left <= 0)
            return 0;
        int n = poll (&p, 1, (int) left);
        if (n > 0)
            return 1;
        if (n < 0 && errno != EINTR)
            return 0;
    }
}

static const char *
dn_reason (int error)
{
    switch (error) {
    case ECONNREFUSED: return "connection refused";
    case ENETUNREACH: return "network unreachable";
    case EHOSTUNREACH: case EHOSTDOWN: case ENETDOWN: return "host unreachable";
    case EADDRNOTAVAIL: return "address not available";
    case EADDRINUSE: return "address in use";
    case ECONNRESET: case EPIPE: return "connection reset";
    case ETIMEDOUT: return "timed out";
    case EACCES: case EPERM: return "permission denied";
    case EINVAL: return "invalid file";
    case EAFNOSUPPORT: return "address family not supported";
    }
    return "unexpected error";
}

/* A socket for SERVER, or -1 with errno. */
static int
dn_socket (const struct dn_server *server, int tcp, const struct timeval *from, long ms)
{
    int family = server->at.ss_family, one = 1, error = 0;
    int fd = socket (family, (tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    socklen_t size = sizeof error;
    if (fd < 0)
        return -1;
    /* A closed standard stream must never write to the server. */
    if (fd <= STDERR_FILENO) {
        int copy = fcntl (fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (copy < 0) {
            error = errno;
            goto bad;
        }
        close (fd);
        fd = copy;
    }
    if (dn.from_size) {
        setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (dn.from.ss_family != family || bind (fd, (void *) &dn.from, dn.from_size) < 0) {
            error = dn.from.ss_family != family ? EAFNOSUPPORT : errno;
            goto bad;
        }
    }
    struct sockaddr_storage to = server->at;
    if (!dn_port_of (&to))
        dn_port_set (&to, dn.port);
    if (connect (fd, (void *) &to, server->size) < 0) {
        if (errno != EINPROGRESS) {
            error = errno;
            goto bad;
        }
        if (!dn_ready (fd, POLLOUT, from, ms))
            error = ETIMEDOUT;
        else
            getsockopt (fd, SOL_SOCKET, SO_ERROR, &error, &size);
        if (error)
            goto bad;
    }
    return fd;
bad:
    close (fd);
    errno = error;
    return -1;
}

/* Read exactly N bytes; 0, or what went wrong. */
static const char *
dn_take (int fd, uint8_t *to, size_t n, const struct timeval *from, long ms)
{
    while (n) {
        ssize_t got = recv (fd, to, n, 0);
        if (!got)
            return "end of file";
        if (got > 0) {
            to += got;
            n -= (size_t) got;
        } else if (errno == EAGAIN) {
            if (!dn_ready (fd, POLLIN, from, ms))
                return "timed out";
        } else if (errno != EINTR)
            return dn_reason (errno);
    }
    return NULL;
}

/* Send what is in Q over TCP, with its length before it. */
static const char *
dn_give (int fd, const struct dn_query *q, const struct timeval *from, long ms)
{
    size_t n = q->out_n + 2, done = 0;
    uint8_t *all = dn_alloc (n);
    const char *why = NULL;
    dn_w (all, (int) q->out_n);
    memcpy (all + 2, q->out, q->out_n);
    while (!why && done < n) {
        ssize_t sent = send (fd, all + done, n - done, MSG_NOSIGNAL);
        if (sent > 0)
            done += (size_t) sent;
        else if (errno == EAGAIN) {
            if (!dn_ready (fd, POLLOUT, from, ms))
                why = "timed out";
        } else if (errno != EINTR)
            why = dn_reason (errno);
    }
    free (all);
    return why;
}

static void __attribute__ ((format (printf, 3, 4)))
dn_say (void (*how) (struct dn_lookup *, const char *), struct dn_lookup *l, const char *format, ...)
{
    char *text;
    va_list ap;
    va_start (ap, format);
    int n = vasprintf (&text, format, ap);
    va_end (ap);
    if (n < 0)
        dn_no_memory ();
    if (how)
        how (l, text);
    free (text);
}

/* ---- one lookup ---- */

/* Is this an answer to what was asked? Otherwise a warning says why not. */
static int
dn_fits (struct dn_lookup *l, struct dn_query *q)
{
    if (q->in_n < 12) {
        dn_say (dn_front->warn, l, "Warning: short (< header size) message received");
        return 0;
    }
    int id = q->in[0] << 8 | q->in[1];
    if (id != q->id) {
        dn_say (dn_front->warn, l, "Warning: ID mismatch: expected ID %d, got %d", q->id, id);
        return 0;
    }
    return 1;
}

static int
dn_same_question (struct dn_lookup *l, struct dn_message *m)
{
    if (m->rcode == 1 && !m->count[0])
        return 1;
    for (int i = 0; i < m->n && !m->records[i].section; i++) {
        struct dn_record *r = &m->records[i];
        if (l->type == r->type && l->class == r->class && !l->bare && dn_name_same (r->name, l->name))
            continue;
        struct dn_text t = { 0 };
        char a[16], b[16];
        dn_name_text (&t, r->name, 0);
        dn_say (dn_front->warn, l, ";; Question section mismatch: got %s/%s/%s", t.s,
                dn_type_name (r->type, a), dn_class_name (r->class, b));
        free (t.s);
        return 0;
    }
    return 1;
}

/* Compare the cookie of an answer with ours. A whole one is kept in L. */
static void
dn_cookie_check (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    q->cookie_state = 0;
    if (!l->cookie || m->opt < 0)
        return;
    const uint8_t *p = m->records[m->opt].data;
    size_t n = m->records[m->opt].size;
    while (n >= 4) {
        int code = p[0] << 8 | p[1], size = p[2] << 8 | p[3];
        if (code == 10) {
            if (size < 8 || memcmp (p + 4, q->cookie, 8)) {
                q->cookie_state = 2;
                dn_say (dn_front->warn, l, "Warning: Client COOKIE mismatch");
            } else if (size >= 16 && size <= 40) {
                q->cookie_state = 1;
                memcpy (l->cookie_value, p + 4, size);
                l->cookie_size = size;
            } else
                q->cookie_state = 3;
            return;
        }
        p += size + 4;
        n -= size + 4;
    }
}

static uint32_t
dn_soa_serial (const struct dn_record *r)
{
    const uint8_t *p = r->data;
    size_t skip = dn_name_size (p);
    skip += dn_name_size (p + skip);
    p += skip;
    return (uint32_t) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

/* What one attempt came to. */
enum { DN_DONE, DN_AGAIN, DN_NEXT, DN_OVER_TCP };

/* Follow a transfer through its messages on FD, the first of which is in Q
   already. Zero: it came to its end or failed, and that has been said. */
static const char *
dn_transfer (struct dn_lookup *l, struct dn_query *q, int fd, struct timeval *from, long ms)
{
    struct dn_message m = { 0 };
    uint32_t first = 0;
    int again = 0, changes = 0, rows = 0;
    q->bytes = 0;
    q->records = q->messages = 0;
    for (;;) {
        const char *why = dn_message_read (&m, q->in, q->in_n, l->lenient);
        if (why) {
            dn_front->bad_packet (l, q, why);
            break;
        }
        gettimeofday (&q->got, NULL);
        q->bytes += q->in_n;
        q->messages++;
        dn_cookie_check (l, q, &m);
        if (m.rcode == 2 && !l->fail_stops) {
            char host[INET6_ADDRSTRLEN + 16];
            dn_say (dn_front->note, l, "Got SERVFAIL reply from %s", dn_host_of (&q->server->at, host));
        }
        if (m.rcode || (!m.count[1] && !rows)) {
            dn_front->transfer_failed (l, q, &m, "");
            break;
        }
        int end = 0;
        for (int i = 0; i < m.n && !end; i++) {
            struct dn_record *r = &m.records[i];
            if (r->section != DN_ANSWER)
                continue;
            q->records++;
            if (++rows == 1) {
                if (r->type != DN_SOA || !r->data) {
                    dn_front->transfer_failed (l, q, &m, "  Didn't start with SOA answer.");
                    dn_message_free (&m);
                    return NULL;
                }
                first = dn_soa_serial (r);
                if (l->type == DN_IXFR && (int32_t) (first - l->serial) <= 0)
                    end = 1;            /* there is nothing newer */
                continue;
            }
            if (r->type != DN_SOA || !r->data)
                continue;
            uint32_t serial = dn_soa_serial (r);
            if (l->type == DN_IXFR && rows == 2 && serial != first)
                changes = 1;            /* differences follow, not the zone */
            /* Among differences the new version is named once more. */
            else if (!changes || (serial == first && again++))
                end = 1;
        }
        q->last = end;
        dn_front->answer (l, q, &m);
        if (end)
            break;
        uint8_t size[2];
        gettimeofday (from, NULL);
        if ((why = dn_take (fd, size, 2, from, ms)) || (why = dn_take (fd, q->in, q->in_n = size[0] << 8 | size[1], from, ms))) {
            dn_message_free (&m);
            return why;
        }
        if (!dn_fits (l, q))
            break;
    }
    dn_message_free (&m);
    return NULL;
}

/* Reuse only an idle stream. Pending bytes may be a late answer or EOF. */
static int
dn_connection (const struct dn_server *server, int tcp, const struct timeval *from, long ms)
{
    if (tcp && dn.saved_fd >= 0) {
        struct sockaddr_storage peer = server->at;
        struct pollfd p = { .fd = dn.saved_fd, .events = POLLIN };
        dn.saved_fd = -1;
        if (!dn_port_of (&peer))
            dn_port_set (&peer, dn.port);
        if (dn.keep_open && !memcmp (&peer, &dn.peer, sizeof peer) &&
            !memcmp (&dn.from, &dn.source, sizeof dn.from) && poll (&p, 1, 0) == 0)
            return p.fd;
        close (p.fd);
    }
    return dn_socket (server, tcp, from, ms);
}

/* Ask SERVER once. */
static int
dn_attempt (struct dn_lookup *l, struct dn_query *q, struct dn_server *server, int *tries)
{
    char host[INET6_ADDRSTRLEN + 16];
    int wait = l->wait ? l->wait : dn.timeout ? dn.timeout : q->tcp ? 10 : 5, transfer = l->type == DN_AXFR || l->type == DN_IXFR;
    long ms = wait < 0 ? -1 : wait * 1000L;
    int port = dn_port_of (&server->at) ? dn_port_of (&server->at) : dn.port, result = DN_DONE;
    const char *why = NULL;
    struct timeval from;
    struct dn_message m = { 0 };

    q->server = server;
    dn.unconnected = 0;
    dn_host_of (&server->at, host);
    gettimeofday (&from, NULL);
    int fd = dn_connection (server, q->tcp, &from, ms);
    if (fd < 0) {
        int error = errno;
        if (error == ETIMEDOUT) {
            why = "timed out";
            goto comm;
        }
        struct dn_text name = { 0 };
        dn_name_text (&name, l->name, 0);
        dn_say (dn_front->warn, l, q->tcp ? "Connection to %s#%d(%s) for %s failed: %s." : "UDP setup with %s#%d(%s) for %s failed: %s.",
                host, port, host, name.s, dn_reason (error));
        free (name.s);
        dn.unconnected = 1;
        if (*tries > 1) {
            --*tries;
            dn_front->no_server (l);
            return DN_AGAIN;
        }
        return DN_NEXT;
    }
    gettimeofday (&q->sent, NULL);
    from = q->sent;
    if (q->tcp)
        why = dn_give (fd, q, &from, ms);
    else if (send (fd, q->out, q->out_n, MSG_NOSIGNAL) < 0)
        why = dn_reason (errno);
    if (!why && dn_front->sent)
        dn_front->sent (l, q);
    while (!why) {
        if (q->tcp) {
            uint8_t size[2];
            if ((why = dn_take (fd, size, 2, &from, ms)))
                break;
            q->in_n = size[0] << 8 | size[1];
            if ((why = dn_take (fd, q->in, q->in_n, &from, ms)))
                break;
        } else {
            ssize_t n;
            if (!dn_ready (fd, POLLIN, &from, ms)) {
                why = "timed out";
                break;
            }
            if ((n = recv (fd, q->in, sizeof q->in, 0)) < 0) {
                if (errno != EAGAIN && errno != EINTR)
                    why = dn_reason (errno);
                continue;
            }
            q->in_n = (size_t) n;
        }
        gettimeofday (&q->got, NULL);
        q->last = 1;
        if (!dn_fits (l, q))
            continue;
        if (transfer && q->tcp) {
            if (!(why = dn_transfer (l, q, fd, &from, ms)))
                goto out;
            break;
        }
        if (!(q->in[2] & 0x80))
            dn_say (dn_front->warn, l, "Warning: query response not set");
        const char *bad = dn_message_read (&m, q->in, q->in_n, l->lenient);
        if (bad) {
            dn_front->bad_packet (l, q, bad);
            goto out;
        }
        if (m.damaged)
            dn_say (dn_front->warn, l, "Warning: Message parser reports malformed message packet.");
        if (!m.count[0] && !m.rcode && !l->opcode && !l->bare)
            dn_say (dn_front->warn, l, "missing question section");
        if (l->opcode != 5 && l->opcode != 4 && !dn_same_question (l, &m)) {
            if (q->tcp)
                goto out;
            continue;
        }
        if (m.rcode == 16 && l->edns > 0 && l->negotiate && m.opt >= 0) {
            int version = m.records[m.opt].ttl >> 16 & 255;
            if (version < l->edns) {
                if (l->show_badvers)
                    dn_front->answer (l, q, &m);
                dn_say (dn_front->note, l, "BADVERS, retrying with EDNS version %d.", version);
                l->edns = version;
                result = DN_AGAIN;
                goto out;
            }
        }
        if (m.flags & 0x200 && !l->ignore && !q->tcp) {
            dn_say (dn_front->note, l, "Truncated, retrying in TCP mode.");
            result = DN_OVER_TCP;
            goto out;
        }
        dn_cookie_check (l, q, &m);
        if (m.rcode == 23 && l->badcookie && !q->tcp && q->cookie_state == 1) {
            if (l->show_badcookie)
                dn_front->answer (l, q, &m);
            dn_say (dn_front->note, l, "BADCOOKIE, retrying%s.", l->seen_badcookie ? " in TCP mode" : "");
            result = l->seen_badcookie ? DN_OVER_TCP : DN_AGAIN;
            l->seen_badcookie = 1;
            goto out;
        }
        int refused = m.rcode == 2 && !l->fail_stops, no_ra = l->need_ra && l->rd && !(m.flags & 0x80);
        if (refused || no_ra) {
            int more = server->next && !l->stay;
            dn_say (dn_front->note, l, "Got %s from %s%s", refused ? "SERVFAIL reply" : "recursion not available",
                    host, more ? ", trying next server" : "");
            if (more) {
                result = DN_NEXT;
                goto out;
            }
        }
        if (l->cookie && l->cookie_size && l->edns >= 0 && m.opt < 0)
            dn_say (dn_front->warn, l, "expected opt record in response");
        /* With more names to try, only the last failure is shown. */
        if (m.rcode != 3 || !l->more_names || l->showsearch)
            dn_front->answer (l, q, &m);
        if (m.rcode == 3 && l->more_names)
            result = -1;
        if (dn.keep_open && q->tcp && !m.damaged && !m.extra) {
            dn.peer = server->at;
            dn_port_set (&dn.peer, port);
            dn.source = dn.from;
            dn.saved_fd = fd;
            fd = -1;
        }
        goto out;
    }
comm:
    dn_say (dn_front->warn, l, "communications error to %s#%d: %s", host, port, why);
    result = *tries > 1 ? DN_AGAIN : DN_NEXT;
    if (*tries > 1)
        --*tries;
out:
    dn_message_free (&m);
    if (fd >= 0)
        close (fd);
    return result;
}

/* Ask all servers for L->name; 0 when the next name is to be tried. */
static int
dn_ask (struct dn_lookup *l, struct dn_query *q, int *tries)
{
    struct dn_server *server = l->servers ? l->servers : dn.servers;
    int tcp = l->tcp || l->type == DN_AXFR || ((l->type == DN_IXFR || (l->type == DN_ANY && l->any_tcp)) && !l->tcp_given);
    q->tcp = tcp;
    dn_build (l, q);
    if (dn_front->trying)
        dn_front->trying (l);
    while (server) {
        int cookie = l->cookie_size, edns = l->edns;
        int result = dn_attempt (l, q, server, tries);
        if (result == -1)
            return 0;
        if (result == DN_DONE)
            return 1;
        if (result == DN_OVER_TCP)
            l->tcp = q->tcp = 1;
        if (result == DN_OVER_TCP || cookie != l->cookie_size || edns != l->edns)
            dn_build (l, q);
        if (dn_front->trying && (result == DN_OVER_TCP || (result == DN_AGAIN && q->tcp)))
            dn_front->trying (l);
        if (result == DN_NEXT) {
            server = server->next;
            q->tcp = tcp;
        }
    }
    dn_front->no_server (l);
    dn.status = dn_front->no_server_status;
    return 1;
}

static int
dn_dots (const char *s)
{
    int n = 0;
    for (; *s; s++)
        if (*s == '\\' && s[1])
            s++;
        else
            n += *s == '.';
    return n;
}

/* Do one lookup, for every name that the search list makes of it. */
static void
dn_do (struct dn_lookup *l, int name_status)
{
    static struct dn_query q;
    const char *why;
    int absolute, tries = l->tries ? l->tries : dn.attempts ? dn.attempts : 3;
    if (tries < 1)
        tries = 1;
    /* A UTF-8 label can be longer than its wire form. Determine whether
       the name is absolute only after conversion. */
    int size = dn_idn_read (l->root ? "." : l->text, l->name, &absolute, &why, !l->noidnin);
    if (!size)
        dn_die (name_status, "'%s' is not a legal name (%s)", l->text, why);
    memset (&q, 0, offsetof (struct dn_query, out));
    q.bytes = q.records = q.messages = 0;
    if (l->search && !absolute && dn_dots (l->text) < dn.ndots)
        for (int i = 0; i < dn.domains_n; i++) {
            const char *domain = dn.domains[i];
            uint8_t more[DN_NAME];
            int n = dn_idn_read (domain, more, &absolute, &why, !l->noidnin);
            if (!n || size - 1 + n > DN_NAME)
                dn_die (name_status, "'%s' is not a legal name (%s)", n ? l->text : domain, n ? "ran out of space" : why);
            memcpy (l->name + size - 1, more, n);
            l->name_size = size - 1 + n;
            l->more_names = 1;
            int found = dn_ask (l, &q, &tries);
            l->more_names = 0;
            if (found)
                return;
        }
    l->name[size - 1] = 0;
    l->name_size = size;
    dn_ask (l, &q, &tries);
}

/* Do everything that is in the queue. */
static void
dn_run (int name_status)
{
    while (dn_queue) {
        struct dn_lookup *l = dn_queue;
        dn_queue = l->next;
        l->next = NULL;
        dn_do (l, name_status);
        dn_lookup_free (l);
        if (fflush (stdout) == EOF || ferror (stdout))
            dn_finish (dn.status);
    }
}

/* ---- all servers of a zone ---- */

/* The servers that the NS records in SECTION of M name, in any order. */
static struct dn_server *
dn_servers_of (struct dn_message *m, int section, const uint8_t **zone)
{
    struct dn_server *all = NULL;
    int names = 0, start;
    uint16_t random = 0;
    for (int i = 0; i < m->n; i++)
        if (m->records[i].section == section && m->records[i].type == DN_NS && m->records[i].data) {
            *zone = m->records[i].name;
            names++;
        }
    if (!names)
        return NULL;
    if (getrandom (&random, sizeof random, 0) < 0)
        random = (uint16_t) time (NULL);
    start = random % names;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0, k = 0; i < m->n; i++) {
            struct dn_record *r = &m->records[i];
            struct dn_text t = { 0 };
            if (r->section != section || r->type != DN_NS || !r->data || (k++ >= start) == pass)
                continue;
            dn_name_text (&t, r->data, 0);
            const char *why = dn_server_find (&all, t.s);
            if (why)
                printf (section == DN_ANSWER ? "couldn't get address for '%s': %s\n"
                        : ";; couldn't get address for: %s: %s\n", t.s, why);
            free (t.s);
        }
    return all;
}

/* Ask every server of the zone for its SOA, all at the same time. The result
   is how many of them answered, or -1 when M names none. */
static inline int
dn_ask_all (struct dn_lookup *l, struct dn_message *m,
            void (*show) (struct dn_lookup *, struct dn_query *, struct dn_message *))
{
    const uint8_t *zone = NULL;
    struct dn_server *servers = dn_servers_of (m, DN_ANSWER, &zone);
    int n = 0, open = 0, heard = 0;
    for (struct dn_server *s = servers; s; s = s->next)
        n++;
    if (!n)
        return zone ? 0 : -1;
    struct dn_query *q = dn_alloc (n * sizeof *q);
    struct pollfd *wait = dn_alloc (n * sizeof *wait);
    struct dn_server *s = servers;
    struct timeval start;
    l->type = DN_SOA;
    l->rd = 0;
    gettimeofday (&start, NULL);
    for (int i = 0; i < n; i++, s = s->next) {
        memset (&q[i], 0, offsetof (struct dn_query, out));
        q[i].messages = 0;
        q[i].server = s;
        dn_build (l, &q[i]);
        wait[i].events = POLLIN;
        wait[i].fd = dn_socket (s, 0, &start, 1000);
        gettimeofday (&q[i].sent, NULL);
        if (wait[i].fd >= 0 && send (wait[i].fd, q[i].out, q[i].out_n, MSG_NOSIGNAL) < 0) {
            close (wait[i].fd);
            wait[i].fd = -1;
        }
        open += wait[i].fd >= 0;
    }
    int tries = l->tries ? l->tries : 3, seconds = l->wait ? l->wait : 5;
    while (open && tries > 0) {
        long left = seconds * 1000L - dn_ms_since (&start);
        if (left <= 0) {
            gettimeofday (&start, NULL);
            if (--tries > 0)
                for (int i = 0; i < n; i++)
                    if (wait[i].fd >= 0 && send (wait[i].fd, q[i].out, q[i].out_n, MSG_NOSIGNAL) < 0)
                        continue;
            continue;
        }
        if (poll (wait, n, (int) left) <= 0)
            continue;
        for (int i = 0; i < n; i++) {
            struct dn_message answer = { 0 };
            if (wait[i].fd < 0 || !wait[i].revents)
                continue;
            ssize_t got = recv (wait[i].fd, q[i].in, sizeof q[i].in, 0);
            if (got < 0 && errno == EAGAIN)
                continue;
            q[i].in_n = got < 0 ? 0 : (size_t) got;
            gettimeofday (&q[i].got, NULL);
            if (got >= 0 && !dn_fits (l, &q[i]))
                continue;
            if (got >= 0 && !dn_message_read (&answer, q[i].in, q[i].in_n, 1)) {
                heard++;
                show (l, &q[i], &answer);
            }
            dn_message_free (&answer);
            close (wait[i].fd);
            wait[i].fd = -1;
            open--;
        }
    }
    for (int i = 0; i < n; i++)
        if (wait[i].fd >= 0)
            close (wait[i].fd);
    free (wait);
    free (q);
    dn_servers_free (&servers);
    return heard;
}

/* ---- output that all three share ---- */

static void
dn_hexdump (FILE *out, const uint8_t *p, size_t n)
{
    fprintf (out, "%zu bytes\n", n);
    for (size_t i = 0; i < n; i += 16) {
        for (size_t k = i; k < i + 16; k++)
            if (k < n)
                fprintf (out, "%02x ", p[k]);
            else
                fputs ("   ", out);
        fputs ("         ", out);
        for (size_t k = i; k < i + 16 && k < n; k++)
            fputc (p[k] > 32 && p[k] < 126 ? p[k] : '.', out);
        fputc ('\n', out);
    }
}

/* The flags in the header, each after a space. */
static inline void
dn_flags_text (FILE *out, int flags)
{
    static const struct { int bit; const char *name; } names[] = {
        { 0x8000, "qr" }, { 0x400, "aa" }, { 0x200, "tc" }, { 0x100, "rd" }, { 0x80, "ra" }, { 0x20, "ad" }, { 0x10, "cd" }
    };
    for (size_t i = 0; i < DN_COUNT (names); i++)
        if (flags & names[i].bit)
            fprintf (out, " %s", names[i].name);
}

/* "invalid timeout 'x': not a valid number" on the standard output; the
   result is then 0. */
static inline int
dn_read_number (const char *s, unsigned long most, const char *what, unsigned long *value)
{
    char *end;
    int hex = !strcmp (what, "ednsflags") && !strncasecmp (s, "0x", 2);
    errno = 0;
    *value = isdigit ((unsigned char) *s) ? strtoul (s, &end, hex ? 16 : 10) : 0;
    if (!isdigit ((unsigned char) *s) || *end) {
        printf ("invalid %s '%s': not a valid number\n", what, s);
        return 0;
    }
    if (errno || *value > most) {
        printf ("invalid %s '%s': out of range\n", what, s);
        return 0;
    }
    return 1;
}

#endif
