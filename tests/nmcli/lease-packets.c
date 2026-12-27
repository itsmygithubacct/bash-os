/* SPDX-License-Identifier: MIT */
/* lease-packets.c [SECONDS]: what DHCP servers and routers say, whole and damaged. A damaged packet is refused or read,
   and no control character of it gets into a name or a value. */
#include "nm-lease.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int bad;
static const unsigned char mac[6] = { 2, 0, 0, 0, 0, 1 };

static void
is (const char *what, const char *got, const char *wanted)
{
    if (got && !strcmp (got, wanted)) { printf ("ok   %s\n", what); return; }
    printf ("FAIL %s\n  is     %s\n  wanted %s\n", what, got ? got : "nothing", wanted);
    bad = 1;
}

static const char *
said (const struct nl_said *s, const char *name)
{
    for (size_t i = 0; i < s->n; i++) if (!strcmp (s->p[i].name, name)) return s->p[i].value;
    return NULL;
}

static void
clean (const struct nl_said *s, const struct nm_value *names)
{
    for (size_t i = 0; i < s->n; i++) if (strpbrk (s->p[i].value, "\n\r\033")) { printf ("FAIL control character in %s\n", s->p[i].name); exit (1); }
    for (size_t i = 0; i < names->n; i++) if (strpbrk (names->item[i], "\n\r\033 ")) { printf ("FAIL control character in a domain\n"); exit (1); }
}

int
main (int argc, char **argv)
{
    static const unsigned char options[] = {
        99, 130, 83, 99, 53, 1, 5, 54, 4, 10, 7, 0, 1, 51, 4, 0, 0, 0, 120, 1, 4, 255, 255, 255, 0, 3, 4, 10, 7, 0, 1, 6, 8, 10, 7, 0, 1, 10, 7, 0, 2,
        15, 9, 'l', 'a', 'n', '.', 't', 'e', 's', 't', 0, 121, 7, 16, 10, 50, 10, 7, 0, 9, 119, 9, 3, 'o', 'n', 'e', 3, 't', 'w', 'o', 0, 255 };
    static const unsigned char six[] = {
        7, 1, 2, 3, 0, 1, 0, 4, 0, 4, 9, 9, 0, 2, 0, 4, 0, 4, 8, 8, 0, 3, 0, 40, 0, 0, 0, 7, 0, 0, 0, 60, 0, 0, 0, 90,
        0, 5, 0, 24, 0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42, 0, 0, 0, 100, 0, 0, 0, 120, 0, 23, 0, 16, 0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const unsigned char router[] = {
        134, 0, 0, 0, 64, 0xc0, 0, 180, 0, 0, 0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 5, 0xdc, 3, 4, 64, 0xc0, 0, 0, 0, 200, 0, 0, 0, 100, 0, 0, 0, 0,
        0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 3, 0, 0, 0, 0, 0, 90, 0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    unsigned char four[236 + sizeof options] = { 2, 1, 6, 0, 0, 0, 0, 9 };
    struct nl_lease4 a = { 0 };
    struct nl_lease6 b = { 0 };
    struct nl_router r = { 0 };
    const struct { const unsigned char *d; size_t n; } all[3] = { { four, sizeof four }, { six, sizeof six }, { router, sizeof router } };
    unsigned char out[1500];
    char text[128];
    long runs = 0;
    time_t end = time (NULL) + (argc > 1 ? atoi (argv[1]) : 2);

    memcpy (four + 16, "\12\7\0\71", 4);
    memcpy (four + 28, mac, 6);
    memcpy (four + 236, options, sizeof options);
    if (nl_read4 (four, sizeof four, 9, mac, &a)) { printf ("FAIL an answer is refused\n"); return 1; }
    nl_said4 (&a, 1000);
    is ("address", said (&a.said, "ip_address"), "10.7.0.57");
    is ("name servers", said (&a.said, "domain_name_servers"), "10.7.0.1 10.7.0.2");
    is ("lease time", said (&a.said, "dhcp_lease_time"), "120");
    is ("search list", said (&a.said, "domain_search"), "one.two");
    snprintf (text, sizeof text, "%d %d %d", a.type, a.prefix, a.way_n);
    is ("kind, prefix, routes", text, "5 24 1");
    nl_free4 (&a);
    memset (&a, 0, sizeof a);
    is ("the answer to somebody else", nl_read4 (four, sizeof four, 8, mac, &a) ? "refused" : "read", "refused");
    nl_free4 (&a);

    if (nl_read6 (six, sizeof six, 0x010203, 7, &b)) { printf ("FAIL a DHCPv6 answer is refused\n"); return 1; }
    snprintf (text, sizeof text, "%d %d %u %u %d", b.type, b.has, b.life, b.preferred, b.dns_n);
    is ("DHCPv6", text, "7 1 120 100 1");
    nl_free6 (&b);
    if (nl_read_router (router, sizeof router, &r)) { printf ("FAIL a router is refused\n"); return 1; }
    snprintf (text, sizeof text, "%d %d %u %d %d %u %d", r.managed, r.other, r.life, r.mtu, r.nets, r.net[0].life, r.dns_n);
    is ("router", text, "1 1 180 1500 1 200 1");

    struct nl_ask4 q = { .type = N4_DISCOVER, .xid = 1, .mac = mac, .name = "host", .size = 576 };
    size_t n = nl_write4 (&q, out, sizeof out);
    is ("a question", n > 240 && out[0] == 1 && !memcmp (out + 28, mac, 6) ? "written" : "not written", "written");
    is ("no room for one", nl_write4 (&q, out, 100) ? "written" : "refused", "refused");

    srandom (1);
    while (time (NULL) < end) for (int k = 0; k < 500; k++, runs++) {
        int which = random () % 3;
        size_t len = all[which].n;
        unsigned char *d = malloc (len), *t;
        if (!d) return 1;
        memcpy (d, all[which].d, len);
        for (int m = random () % 6; m; m--) {
            size_t at = which || len <= 240 || random () % 4 == 0 ? random () % len : 240 + random () % (len - 240);
            switch (random () % 5) {
            case 0: d[at] = random (); break;
            case 1: d[at] ^= 1 << random () % 8; break;
            case 2: d[at] = random () % 2 ? 0 : 255; break;
            case 3: { size_t from = random () % len, z = random () % 40; if (from + z < len && at + z < len) memmove (d + at, d + from, z); break; }
            case 4: if (random () % 4 == 0) len = at + 1;
            }
        }
        if (!(t = malloc (len))) return 1;         /* its own size, so that a read behind the end is seen */
        memcpy (t, d, len);
        free (d);
        memset (&a, 0, sizeof a); memset (&b, 0, sizeof b); memset (&r, 0, sizeof r);
        if (which == 0) { if (!nl_read4 (t, len, 9, mac, &a)) { nl_said4 (&a, 1000); clean (&a.said, &a.search); clean (&a.said, &a.domain); } nl_free4 (&a); }
        if (which == 1) { if (!nl_read6 (t, len, 0x010203, 7, &b)) clean (&b.said, &b.search); nl_free6 (&b); }
        if (which == 2 && !nl_read_router (t, len, &r)) for (int i = 0; i < r.searches; i++) if (strpbrk (r.search[i].name, "\n\r\033 ")) { printf ("FAIL control character in a router's domain\n"); return 1; }
        free (t);
    }
    printf ("%s damaged packets (%s)\n", bad ? "    " : "ok  ", runs ? "read or refused" : "none");
    return bad;
}
