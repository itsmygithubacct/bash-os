/* SPDX-License-Identifier: MIT */
/* The name servers of the connections, in /etc/resolv.conf and on D-Bus. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct nq_dns { const struct nd_dev *v; int six, priority, routed; const struct nm_value *server, *search, *domain, *option, *wins; };

static void
nq_words (struct nb_out *o, const struct nm_value *v)
{
    size_t mark = nb_array (o, 's');
    for (size_t i = 0; v && i < v->n; i++) nb_text (o, v->item[i]);
    nb_end (o, mark);
}

/* The address alone: a server may be written with a port and with the name on its certificate. */
static int
nq_server (const char *item, int six, char text[64], unsigned char a[16])
{
    snprintf (text, 64, "%.*s", (int) strcspn (item, "#"), item);
    memset (a, 0, 16);
    return inet_pton (six ? AF_INET6 : AF_INET, text, a) == 1;
}

/* What the object of the addresses of this family says; X: NULL when the device has no connection of ours. */
static void
nq_show (struct no_obj *ip, const struct nq_dns *x, int six)
{
    struct nb_out data = { 0 }, old = { 0 }, words = { 0 };
    size_t a = nb_array (&data, 'a'), b = nb_array (&old, six ? 'a' : 'u'), k;
    for (size_t i = 0; x && x->server && i < x->server->n; i++) {
        unsigned char bytes[16];
        char text[64];
        uint32_t n;
        if (!nq_server (x->server->item[i], six, text, bytes)) continue;
        k = nb_array (&data, '{');
        nd_key (&data, "address", "s"); nb_text (&data, text);
        nd_key (&data, "uri", "s"); nb_text (&data, x->server->item[i]);
        nb_end (&data, k);
        if (six) { k = nb_array (&old, 'y'); for (int j = 0; j < 16; j++) nb_u8 (&old, bytes[j]); nb_end (&old, k); }
        else { memcpy (&n, bytes, 4); nb_u32 (&old, n); }
    }
    nb_end (&data, a); nb_end (&old, b);
    if (!six) no_put (ip, "NameserverData", &data);
    no_put (ip, "Nameservers", &old);
    nq_words (&words, x ? x->search : NULL); no_put (ip, "Searches", &words);
    nq_words (&words, x ? x->domain : NULL); no_put (ip, "Domains", &words);
    nq_words (&words, x ? x->option : NULL); no_put (ip, "DnsOptions", &words);
    no_number (ip, "DnsPriority", x ? x->priority : 0);
    if (!six) {
        nq_words (&words, x ? x->wins : NULL); no_put (ip, "WinsServerData", &words);
        a = nb_array (&old, 'u');
        for (size_t i = 0; x && x->wins && i < x->wins->n; i++) { uint32_t n; if (inet_pton (AF_INET, x->wins->item[i], &n) == 1) nb_u32 (&old, n); }
        nb_end (&old, a);
        no_put (ip, "WinsServers", &old);
    }
    free (data.d); free (old.d); free (words.d);
}

static int
nq_order (const void *a, const void *b)
{
    const struct nq_dns *x = a, *y = b;
    if (x->priority != y->priority) return x->priority < y->priority ? -1 : 1;
    if (x->routed != y->routed) return y->routed - x->routed;
    if (x->v != y->v) return x->v->metric != y->v->metric ? x->v->metric < y->v->metric ? -1 : 1 : x->v->index - y->v->index;
    return x->six - y->six;
}

static void
nq_write (struct nd *d, const char *text)
{
    static const char temporary[] = "/etc/.resolv.conf.nm";
    struct stat s;
    FILE *f;
    if (d->resolv ? !strcmp (d->resolv, text) : !strchr (text, '\n') || !strchr (text, '\n')[1]) return;     /* nothing to say and nothing said yet */
    nb_set (&d->resolv, text);
    mkdir ("/run/NetworkManager", 0755);
    if ((f = fopen ("/run/NetworkManager/resolv.conf", "we"))) { fputs (text, f); fclose (f); }
    if ((f = fopen ("/run/NetworkManager/no-stub-resolv.conf", "we"))) { fputs (text, f); fclose (f); }
    if (!lstat ("/etc/resolv.conf", &s) && S_ISLNK (s.st_mode)) return;      /* somebody else says where it is */
    unlink (temporary);
    if (!(f = fopen (temporary, "wxe"))) return;
    fputs (text, f);
    fchmod (fileno (f), 0644);
    if (fclose (f) || rename (temporary, "/etc/resolv.conf")) unlink (temporary);
}

static void
nq_once (struct nm_buf *b, const char *word)
{
    size_t k = strlen (word);
    for (const char *p = b->s; p && (p = strstr (p, word)); p += k) if (p > b->s && p[-1] == ' ' && (p[k] == ' ' || !p[k])) return;
    nm_buf_printf (b, " %s", word);
}

void
nd_dns (struct nd *d)
{
    struct nq_dns *all = calloc (2 * d->devs + 1, sizeof *all);
    struct nb_out o = { 0 };
    struct nm_buf text = { 0 }, search = { 0 }, options = { 0 };
    size_t n = 0, mark, k;

    if (!all) abort ();
    for (size_t i = 0; i < d->devs; i++)
        for (int six = 0; six < 2 && d->dev[i]->index > 0; six++) {
            struct nd_dev *v = d->dev[i];
            const char *s = six ? "ipv6" : "ipv4", *method = v->ours && v->conf && v->live ? nm_text (v->applied, s, "method") : NULL;
            struct nq_dns x = { .v = v, .six = six };
            if (!method || nm_word_in ("disabled,ignore", method)) { nq_show (v->ip[six], NULL, six); continue; }
            x.priority = nm_number (v->applied, s, "dns-priority");
            if (!x.priority) x.priority = 100;
            x.routed = v->conf->gateway[six];
            x.server = nu_names (v, six, 0); x.search = nu_names (v, six, 1); x.domain = nu_names (v, six, 2); x.wins = nu_names (v, six, 3); x.option = nm_value_get (v->applied, s, "dns-options");
            nq_show (v->ip[six], &x, six);
            if (!x.search->n) x.search = x.domain;
            if ((x.server && x.server->n) || (x.search && x.search->n)) all[n++] = x;
        }
    qsort (all, n, sizeof *all, nq_order);
    /* The first one with a negative number is the only one that counts. */
    for (size_t i = 1; i < n; i++) if (all[0].priority < 0 && all[i].priority > all[0].priority) n = i;
    mark = nb_array (&o, 'a');
    nm_buf_puts (&text, "# Generated by NetworkManager\n");
    for (size_t i = 0; i < n; i++) {
        struct nn_link *l = nn_find (&d->net, all[i].v->index);
        size_t inner;
        if (all[i].server && all[i].server->n) {
            k = nb_array (&o, '{');
            nd_key (&o, "nameservers", "as");
            inner = nb_array (&o, 's');
            for (size_t j = 0; j < all[i].server->n; j++) { char a[64]; unsigned char b[16]; if (nq_server (all[i].server->item[j], all[i].six, a, b)) nb_text (&o, a); }
            nb_end (&o, inner);
            if (all[i].search && all[i].search->n) { nd_key (&o, "domains", "as"); nq_words (&o, all[i].search); }
            nd_key (&o, "interface", "s"); nb_text (&o, l ? l->name : "");
            nd_key (&o, "priority", "i"); nb_u32 (&o, all[i].priority);
            nd_key (&o, "vpn", "b"); nb_u32 (&o, 0);
            nb_end (&o, k);
        }
        for (size_t j = 0; all[i].search && j < all[i].search->n; j++) if (*all[i].search->item[j] != '~') nq_once (&search, all[i].search->item[j]);
        for (size_t j = 0; all[i].option && j < all[i].option->n; j++) nq_once (&options, all[i].option->item[j]);
    }
    nb_end (&o, mark);
    no_put (d->dns, "Configuration", &o);
    if (search.n) nm_buf_printf (&text, "search%s\n", search.s);
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; all[i].server && j < all[i].server->n; j++) {
            char a[64], line[96];
            unsigned char b[16];
            if (!nq_server (all[i].server->item[j], all[i].six, a, b)) continue;
            snprintf (line, sizeof line, "\nnameserver %s\n", a);
            if (!strstr (text.s, line)) nm_buf_puts (&text, line + 1);
        }
    if (options.n) nm_buf_printf (&text, "options%s\n", options.s);
    nq_write (d, text.s);
    free (text.s); free (search.s); free (options.s); free (o.d); free (all);
}
