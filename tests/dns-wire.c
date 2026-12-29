/* SPDX-License-Identifier: MIT */
/* Offline names and records. Build with cc -Iloadables/common tests/dns-wire.c */
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#define xrealloc realloc
#include "dns-records.h"

static void
names (void)
{
    const char *why;
    int absolute;
    uint8_t wire[DN_NAME], copy[DN_NAME];
    struct dn_text text = { 0 };
    int n = dn_name_read ("MiX\\.ed.\\000\\092.test.", wire, &absolute, &why);
    assert (n == 16 && absolute);
    dn_name_text (&text, wire, 1);
    assert (!strcmp (text.s, "MiX\\.ed.\\000\\\\.test."));
    free (text.s);
    assert (dn_name_read ("mix\\.ed.\\000\\092.TEST", copy, &absolute, &why) == n);
    assert (!absolute && dn_name_same (wire, copy));
    assert (dn_name_read (".", wire, &absolute, &why) == 1 && absolute && !wire[0]);
    assert (dn_name_read ("@", wire, &absolute, &why) == 1 && !absolute && !wire[0]);
    assert (!dn_name_read ("a..test", wire, &absolute, &why) && !strcmp (why, "empty label"));
    assert (!dn_name_read ("a\\256", wire, &absolute, &why) && !strcmp (why, "bad escape"));

    char labels[256];
    memset (labels, 'x', sizeof labels);
    labels[63] = labels[127] = labels[191] = '.';
    labels[253] = 0;
    assert (dn_name_read (labels, wire, &absolute, &why) == DN_NAME);
    size_t at = 0;
    assert (!dn_name_take (wire, sizeof wire, &at, copy, 0));
    assert (at == DN_NAME && !memcmp (wire, copy, DN_NAME));
    labels[253] = 'x';
    labels[254] = 0;
    assert (!dn_name_read (labels, wire, &absolute, &why) && !strcmp (why, "ran out of space"));
    labels[63] = 'x';
    assert (!dn_name_read (labels, wire, &absolute, &why) && !strcmp (why, "label too long"));
}

static void
compression (void)
{
    /* A literal prefix followed by a pointer ends at the pointer, even
       when the suffix itself is compressed. */
    static const uint8_t msg[] = {
        4,'T','e','S','t',0, 1,'A',0xc0,0, 1,'B',0xc0,6
    };
    uint8_t name[DN_NAME];
    size_t at = 10;
    assert (!bos_dns_unpack (msg, sizeof msg, &at, name, 9, BOS_DNS_DOTTED, 2));
    assert (at == sizeof msg && !strcmp ((char *) name, "B.A.TeSt"));
    at = 10;
    assert (bos_dns_unpack (msg, sizeof msg, &at, NULL, 8, BOS_DNS_DOTTED, 2));
    at = 10;
    assert (bos_dns_unpack (msg, sizeof msg, &at, NULL, 9, BOS_DNS_DOTTED, 1));
    at = 10;
    assert (!bos_dns_unpack (msg, sizeof msg, &at, NULL, 9, BOS_DNS_DOTTED, 2));
    assert (at == sizeof msg);

    /* Only the dotted reader accepts a pointer to a later label. */
    static const uint8_t later[] = { 0xc0,2, 1,'X',0 };
    at = 0;
    const char *why = dn_name_take (later, sizeof later, &at, name, 1);
    assert (why && !strcmp (why, "bad compression pointer") && at == 2);
    at = 0;
    assert (!bos_dns_unpack (later, sizeof later, &at, name, sizeof name, BOS_DNS_DOTTED, 1));
    assert (at == 2 && !strcmp ((char *) name, "X"));
}

static void
records (void)
{
    /* The owner points to the question. The exchange has a literal label
       followed by a pointer to the same suffix. */
    static const uint8_t msg[] = {
        0,1, 0x81,0x80, 0,1, 0,1, 0,0, 0,0,
        4,'T','e','S','t',0, 0,15, 0,1,
        0xc0,12, 0,15, 0,1, 0,0,0,60, 0,9,
        0,10, 4,'M','a','i','l', 0xc0,12
    };
    struct dn_message m = { 0 };
    struct dn_text text = { 0 };
    struct dn_style style = { .yaml = 1 };
    assert (!dn_message_read (&m, msg, sizeof msg, 0));
    assert (m.n == 2 && !m.extra && !m.damaged);
    dn_record_text (&text, &style, &m.records[1], 0);
    assert (!strcmp (text.s, "TeSt. 60 IN MX 10 Mail.TeSt."));
    free (text.s);
    dn_message_free (&m);

    uint8_t wire[DN_NAME];
    size_t at = 36;
    const char *why = dn_name_take (msg, sizeof msg, &at, wire, 0);
    assert (why && !strcmp (why, "disallowed (by application policy)") && at == 41);
    at = 36;
    why = dn_name_take (msg, sizeof msg - 1, &at, wire, 1);
    assert (why && !strcmp (why, "unexpected end of input") && at == 41);
    assert (!dn_message_read (&m, msg, sizeof msg - 1, 1));
    assert (m.damaged && m.n == 1);
    dn_message_free (&m);
}

int
main (void)
{
    names ();
    compression ();
    records ();
    puts ("dns-wire: passed");
    return 0;
}
