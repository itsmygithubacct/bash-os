/* SPDX-License-Identifier: MIT */
/* dns-records.h - names, record types and messages of the DNS, read from the
 * wire and written as text.
 *
 * For dig, host and nslookup, which each run in a process of their own: when
 * there is no memory left, the process ends. Text is laid out as those three
 * commands of BIND 9.20 do, on one line or on several with +multiline.
 * Written for bash-os from the RFCs (1035, 1876, 3123, 4034, 5155, 6891, 9460
 * and the ones of the single types) and what the commands print.
 */
#ifndef BASHOS_DNS_RECORDS_H
#define BASHOS_DNS_RECORDS_H

#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "runtime.h"
#include "dns-wire.h"

#define DN_NAME_TEXT 1025               /* name as text, with the NUL */

struct dn_text {
    char *s;
    size_t n, room;
};

enum {
    DN_A = 1, DN_NS = 2, DN_CNAME = 5, DN_SOA = 6, DN_WKS = 11, DN_PTR = 12, DN_MX = 15, DN_TXT = 16, DN_X25 = 19,
    DN_NSAP = 22, DN_SIG = 24, DN_KEY = 25, DN_AAAA = 28, DN_LOC = 29, DN_NXT = 30, DN_ATMA = 34,
    DN_CERT = 37, DN_A6 = 38, DN_SINK = 40, DN_OPT = 41, DN_APL = 42, DN_DS = 43, DN_SSHFP = 44, DN_IPSECKEY = 45, DN_RRSIG = 46,
    DN_NSEC = 47, DN_DNSKEY = 48, DN_DHCID = 49, DN_NSEC3 = 50, DN_NSEC3PARAM = 51, DN_HIP = 55,
    DN_RKEY = 57, DN_CDS = 59, DN_CDNSKEY = 60, DN_ZONEMD = 63, DN_SVCB = 64, DN_HTTPS = 65, DN_DSYNC = 66, DN_HHIT = 67, DN_BRID = 68,
    DN_NID = 104, DN_L32 = 105, DN_L64 = 106, DN_EUI48 = 108, DN_EUI64 = 109, DN_TKEY = 249, DN_TSIG = 250,
    DN_IXFR = 251, DN_AXFR = 252, DN_ANY = 255, DN_CAA = 257, DN_DOA = 259, DN_AMTRELAY = 260
};

#define DN_COUNT(a) (sizeof (a) / sizeof *(a))

struct dn_style {
    int idnout;
    int multi;                          /* on several lines */
    int comments;                       /* about single records */
    int nocrypto, unknown, wide6, yaml;
    int noclass, nottl, units;
    int split;                          /* the groups of hex and base64; -1: as usual, 0: none */
};

struct dn_record {
    uint8_t *name, *data;
    int type, class, section;
    uint32_t ttl;
    size_t size;
};

struct dn_message {
    int id, flags, rcode, class;
    int count[4];                       /* as the header says */
    struct dn_record *records;          /* the question too, without data */
    int n, room;
    int opt, tsig;                      /* their places in RECORDS, or -1 */
    size_t size, extra;                 /* how long it is, and what was not understood */
    int damaged, only_name;             /* the question ended after its name */
};

enum { DN_QUESTION, DN_ANSWER, DN_AUTHORITY, DN_MORE };

BOS_STATE const char *const dn_opcodes[16];
BOS_SHARED void dn_no_memory (void);
BOS_SHARED void *dn_alloc (size_t n);
BOS_SHARED void dn_put (struct dn_text *t, const char *s, size_t n);
BOS_SHARED void dn_puts (struct dn_text *t, const char *s);
BOS_SHARED void dn_printf (struct dn_text *t, const char *format, ...) __attribute__ ((format (printf, 2, 3)));
BOS_SHARED int dn_name_read (const char *s, uint8_t *wire, int *absolute, const char **why);
BOS_SHARED int dn_idn_read (const char *s, uint8_t *wire, int *absolute, const char **why, int convert);
BOS_SHARED void dn_show_name (struct dn_text *t, const uint8_t *name, int dot, int idnout);
BOS_SHARED void dn_name_text (struct dn_text *t, const uint8_t *name, int dot);
BOS_SHARED int dn_name_size (const uint8_t *name);
BOS_SHARED int dn_name_same (const uint8_t *a, const uint8_t *b);
BOS_SHARED const char *dn_name_take (const uint8_t *msg, size_t limit, size_t *at, uint8_t *name, int pointers);
BOS_SHARED const char *dn_type_name (int number, char *room);
BOS_SHARED int dn_type_read (const char *s);
BOS_SHARED const char *dn_class_name (int number, char *room);
BOS_SHARED int dn_class_read (const char *s);
BOS_SHARED const char *dn_status_name (int rcode, char *room);
BOS_SHARED void dn_seconds (struct dn_text *t, uint32_t seconds, int words);
BOS_SHARED const char *dn_data_text (struct dn_text *t, const struct dn_style *style, int type, int class, const uint8_t *data, size_t n);
BOS_SHARED void dn_message_free (struct dn_message *m);
BOS_SHARED const char *dn_message_read (struct dn_message *m, const uint8_t *msg, size_t n, int lenient);
BOS_SHARED void dn_record_text (struct dn_text *t, const struct dn_style *style, const struct dn_record *r, int question);

#ifdef BOS_BODIES

/* ---- text that grows ---- */

BOS_SHARED void
dn_no_memory (void)
{
    fputs ("out of memory\n", stderr);
    _exit (1);
}

BOS_SHARED void *
dn_alloc (size_t n)
{
    void *p = malloc (n ? n : 1);
    if (!p)
        dn_no_memory ();
    return p;
}

BOS_SHARED void
dn_put (struct dn_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->room) {
        size_t room = (t->n + n + 1) * 2;
        char *more = realloc (t->s, room);
        if (!more)
            dn_no_memory ();
        t->s = more;
        t->room = room;
    }
    memcpy (t->s + t->n, s, n);
    t->s[t->n += n] = 0;
}

BOS_SHARED void
dn_puts (struct dn_text *t, const char *s)
{
    dn_put (t, s, strlen (s));
}

BOS_SHARED void __attribute__ ((format (printf, 2, 3)))
dn_printf (struct dn_text *t, const char *format, ...)
{
    char line[1200];
    va_list ap;
    va_start (ap, format);
    int n = vsnprintf (line, sizeof line, format, ap);
    va_end (ap);
    if (n > 0)
        dn_put (t, line, (size_t) n < sizeof line ? (size_t) n : sizeof line - 1);
}

/* ---- names ---- */

/* Read the text of a name into WIRE (DN_NAME bytes). The result is its
   length, or 0 with the reason in WHY. A name without a dot at its end is
   taken as complete too; ABSOLUTE tells the difference. */
BOS_SHARED int
dn_name_read (const char *s, uint8_t *wire, int *absolute, const char **why)
{
    int n = 0, start = 0, dot = 0;
    *why = dn_short;
    if (!*s)
        return 0;
    if (!strcmp (s, ".") || !strcmp (s, "@")) {
        wire[0] = 0;
        *absolute = *s == '.';
        return 1;
    }
    wire[n++] = 0;
    for (; *s; s++) {
        int c = (unsigned char) *s;
        dot = 0;
        if (c == '.') {
            *why = "empty label";
            if (n - start == 1)
                return 0;
            dot = 1;
            start = n;
            if (!s[1])
                break;
            if (n >= DN_NAME)
                goto full;
            wire[n++] = 0;
            continue;
        }
        if (c == '\\') {
            c = (unsigned char) *++s;
            if (isdigit (c)) {
                int value = 0;
                for (int i = 0; i < 3; i++, s++) {
                    *why = *s ? "bad escape" : dn_short;
                    if (!isdigit ((unsigned char) *s))
                        return 0;
                    value = value * 10 + *s - '0';
                }
                s--;
                *why = "bad escape";
                if ((c = value) > 255)
                    return 0;
            }
            *why = dn_short;
            if (!c && !isdigit ((unsigned char) *s))
                return 0;
        }
        *why = "label too long";
        if (wire[start] == DN_LABEL)
            return 0;
        if (n >= DN_NAME)
            goto full;
        wire[n++] = (uint8_t) c;
        wire[start]++;
    }
    if (n >= DN_NAME)
        goto full;
    wire[n++] = 0;
    *absolute = dot;
    return n;
full:
    *why = "ran out of space";
    return 0;
}

#include "dig-idn.h"

/* Write a name; with DOT = 0 without the dot at its end. */
BOS_SHARED void
dn_show_name (struct dn_text *t, const uint8_t *name, int dot, int idnout)
{
    if (!*name)
        dn_puts (t, ".");
    while (*name) {
        int n = *name++;
        if (idnout && dn_idn_label (t, name, n)) {
            name += n;
            n = 0;
        }
        for (; n--; name++) {
            int c = *name;
            if (c <= ' ' || c >= 127)
                dn_printf (t, "\\%03d", c);
            else {
                if (strchr ("\"().;\\@$", c))
                    dn_puts (t, "\\");
                char one = (char) c;
                dn_put (t, &one, 1);
            }
        }
        if (dot || *name)
            dn_puts (t, ".");
    }
}

BOS_SHARED void
dn_name_text (struct dn_text *t, const uint8_t *name, int dot)
{
    dn_show_name (t, name, dot, 0);
}

BOS_SHARED int
dn_name_size (const uint8_t *name)
{
    int n = 0;
    while (name[n])
        n += name[n] + 1;
    return n + 1;
}

BOS_SHARED int
dn_name_same (const uint8_t *a, const uint8_t *b)
{
    int n = dn_name_size (a);
    if (n != dn_name_size (b))
        return 0;
    for (int i = 0; i < n; i++)
        if (tolower (a[i]) != tolower (b[i]))
            return 0;
    return 1;
}

/* Take a name into DN_NAME bytes, expanding only backwards pointers. */
BOS_SHARED const char *
dn_name_take (const uint8_t *msg, size_t limit, size_t *at, uint8_t *name, int pointers)
{
    return bos_dns_unpack (msg, limit, at, name, DN_NAME,
                           pointers ? BOS_DNS_EXPAND : BOS_DNS_LITERAL, 0);
}

/* ---- types, classes and other words ---- */

/* How the data of a type is laid out, a letter for a field:
   o w l   a number of 1, 2 or 4 bytes      t   a type, 2 bytes
   A Q     an IPv4 or IPv6 address          d   a time, 4 bytes
   N       a name                           T   a type, as a number when it is unknown
   s z     a string; z: one that may be missing
   r       a string that is empty or a pattern and its replacement
   S       strings to the end, at least one
   q       the rest as one string           m   the rest as a list of types
   H B     the rest in hex or base64        C   what follows is left out with +nocrypto
   ( )     what is on lines of its own with +multiline; < starts that in this line
   /       a new line there                 K k the comment about a key
   X       something else: see dn_special. */
static const struct dn_type {
    int number;
    const char *name, *fields;
} dn_types[] = {
    { 1, "A", "A" }, { 2, "NS", "N" }, { 3, "MD", "N" }, { 4, "MF", "N" }, { 5, "CNAME", "N" },
    { 6, "SOA", "NNX" }, { 7, "MB", "N" }, { 8, "MG", "N" }, { 9, "MR", "N" }, { 10, "NULL", NULL },
    { 11, "WKS", "AX" }, { 12, "PTR", "N" }, { 13, "HINFO", "ss" }, { 14, "MINFO", "NN" },
    { 15, "MX", "wN" }, { 16, "TXT", "S" }, { 17, "RP", "NN" }, { 18, "AFSDB", "wN" }, { 19, "X25", "X" },
    { 20, "ISDN", "sz" }, { 21, "RT", "wN" }, { 22, "NSAP", "X" }, { 23, "NSAP-PTR", "N" },
    { 24, "SIG", "Toold(dwN/B)" }, { 25, "KEY", "wooX" }, { 26, "PX", "wNN" }, { 27, "GPOS", "sss" },
    { 28, "AAAA", "Q" }, { 29, "LOC", "X" }, { 30, "NXT", "NX" }, { 31, "EID", "<H)" },
    { 32, "NIMLOC", "<H)" }, { 33, "SRV", "wwwN" }, { 34, "ATMA", "X" }, { 35, "NAPTR", "wwssrN" },
    { 36, "KX", "wN" }, { 37, "CERT", "X" }, { 38, "A6", "X" }, { 39, "DNAME", "N" },
    { 40, "SINK", "oooX" }, { 41, "OPT", NULL }, { 42, "APL", "X" }, { 43, "DS", "woo(CX)" },
    { 44, "SSHFP", "ooX" }, { 45, "IPSECKEY", "X" }, { 46, "RRSIG", "tool(ddwN/CB)" },
    { 47, "NSEC", "NX" }, { 48, "DNSKEY", "wooX" }, { 49, "DHCID", "X" }, { 50, "NSEC3", "X" },
    { 51, "NSEC3PARAM", "X" }, { 52, "TLSA", "ooo(H)" }, { 53, "SMIMEA", "ooo(H)" }, { 55, "HIP", "X" },
    { 56, "NINFO", "S" }, { 57, "RKEY", "wooX" }, { 58, "TALINK", "NN" }, { 59, "CDS", "woo(CX)" },
    { 60, "CDNSKEY", "wooX" }, { 61, "OPENPGPKEY", "<CB)" }, { 62, "CSYNC", "lwm" }, { 63, "ZONEMD", "loo(CX)" },
    { 64, "SVCB", "wNX" }, { 65, "HTTPS", "wNX" }, { 66, "DSYNC", "tX" },
    { 67, "HHIT", "X" }, { 68, "BRID", "X" }, { 99, "SPF", "S" }, { 100, "UINFO", NULL },
    { 101, "UID", NULL }, { 102, "GID", NULL }, { 103, "UNSPEC", NULL }, { 104, "NID", "X" },
    { 105, "L32", "X" }, { 106, "L64", "X" }, { 107, "LP", "wN" }, { 108, "EUI48", "X" },
    { 109, "EUI64", "X" }, { 249, "TKEY", "NllwX" }, { 250, "TSIG", NULL }, { 251, "IXFR", NULL },
    { 252, "AXFR", NULL }, { 253, "MAILB", NULL }, { 254, "MAILA", NULL }, { 255, "ANY", NULL },
    { 256, "URI", "wwq" }, { 257, "CAA", "oX" }, { 258, "AVC", "S" }, { 259, "DOA", "llosX" },
    { 260, "AMTRELAY", "X" }, { 261, "RESINFO", "S" }, { 262, "WALLET", "S" }, { 32768, "TA", "woo(CX)" }, { 32769, "DLV", "woo(CX)" }
};

static const struct dn_type *
dn_type_find (int number)
{
    for (size_t i = 0; i < DN_COUNT (dn_types); i++)
        if (dn_types[i].number == number)
            return &dn_types[i];
    return NULL;
}

BOS_SHARED const char *
dn_type_name (int number, char *room)
{
    const struct dn_type *t = dn_type_find (number);
    if (t)
        return t->name;
    sprintf (room, "TYPE%d", number & 65535);
    return room;
}

/* A number after a word, as in TYPE65280. */
static int
dn_word_number (const char *s, const char *word)
{
    size_t n = strlen (word);
    char *end;
    if (strncasecmp (s, word, n) || !isdigit ((unsigned char) s[n]) || strlen (s) > n + 5)
        return -1;
    long value = strtol (s + n, &end, 10);
    return *end || value > 65535 ? -1 : (int) value;
}

BOS_SHARED int
dn_type_read (const char *s)
{
    for (size_t i = 0; i < DN_COUNT (dn_types); i++)
        if (!strcasecmp (dn_types[i].name, s))
            return dn_types[i].number;
    return dn_word_number (s, "TYPE");
}

BOS_SHARED const char *
dn_class_name (int number, char *room)
{
    switch (number) {
    case 0: return "RESERVED0";
    case 1: return "IN";
    case 3: return "CH";
    case 4: return "HS";
    case 254: return "NONE";
    case 255: return "ANY";
    }
    sprintf (room, "CLASS%d", number & 65535);
    return room;
}

BOS_SHARED int
dn_class_read (const char *s)
{
    static const struct { const char *name; int number; } known[] = {
        { "IN", 1 }, { "CH", 3 }, { "CHAOS", 3 }, { "HS", 4 }, { "HESIOD", 4 }, { "NONE", 254 },
        { "ANY", 255 }, { "RESERVED0", 0 }
    };
    for (size_t i = 0; i < DN_COUNT (known); i++)
        if (!strcasecmp (known[i].name, s))
            return known[i].number;
    return dn_word_number (s, "CLASS");
}

BOS_STATE const char *const dn_opcodes[16] = {
    "QUERY", "IQUERY", "STATUS", "RESERVED3", "NOTIFY", "UPDATE", "RESERVED6", "RESERVED7", "RESERVED8",
    "RESERVED9", "RESERVED10", "RESERVED11", "RESERVED12", "RESERVED13", "RESERVED14", "RESERVED15"
};

static const char *const dn_statuses[] = {
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET",
    "NOTAUTH", "NOTZONE", "RESERVED11", "RESERVED12", "RESERVED13", "RESERVED14", "RESERVED15", "BADVERS"
};

BOS_SHARED const char *
dn_status_name (int rcode, char *room)
{
    if (rcode < (int) DN_COUNT (dn_statuses))
        return dn_statuses[rcode];
    if (rcode == 23)
        return "BADCOOKIE";
    sprintf (room, "?%d", rcode);
    return room;
}

/* The error field of TSIG and TKEY has its own names from 16 on. */
static const char *
dn_tsig_error (int code, char *room)
{
    static const char *const names[] = { "BADSIG", "BADKEY", "BADTIME", "BADMODE", "BADNAME", "BADALG", "BADTRUNC" };
    if (code < 16)
        return dn_statuses[code];
    if (code < 23)
        return names[code - 16];
    sprintf (room, "%d", code);
    return room;
}

static const struct { int number; const char *name; } dn_algorithms[] = {
    { 1, "RSAMD5" }, { 2, "DH" }, { 3, "DSA" }, { 5, "RSASHA1" }, { 6, "NSEC3DSA" }, { 7, "NSEC3RSASHA1" },
    { 8, "RSASHA256" }, { 10, "RSASHA512" }, { 12, "ECCGOST" }, { 13, "ECDSAP256SHA256" },
    { 14, "ECDSAP384SHA384" }, { 15, "ED25519" }, { 16, "ED448" }, { 252, "INDIRECT" }, { 253, "PRIVATEDNS" },
    { 254, "PRIVATEOID" }
};

static const char *
dn_algorithm (int number, char *room)
{
    for (size_t i = 0; i < DN_COUNT (dn_algorithms); i++)
        if (dn_algorithms[i].number == number)
            return dn_algorithms[i].name;
    sprintf (room, "%d", number);
    return room;
}

/* Seconds as 1h30m, or in words. */
BOS_SHARED void
dn_seconds (struct dn_text *t, uint32_t seconds, int words)
{
    static const struct { uint32_t size; const char *word; } units[] = {
        { 604800, "week" }, { 86400, "day" }, { 3600, "hour" }, { 60, "minute" }, { 1, "second" }
    };
    int any = 0;
    for (int i = 0; i < 5; i++) {
        uint32_t n = seconds / units[i].size;
        seconds %= units[i].size;
        if (!n && (i < 4 || any))
            continue;
        if (words)
            dn_printf (t, "%s%u %s%s", any ? " " : "", n, units[i].word, n == 1 ? "" : "s");
        else
            dn_printf (t, "%u%c", n, units[i].word[0]);
        any = 1;
    }
}

/* ---- the data of a record as text ---- */

struct dn_data {
    struct dn_text *t;
    const struct dn_style *style;
    const uint8_t *all, *p, *end;
    int fresh;                          /* no space is needed here */
    int type;
    size_t from;                        /* where the text of the data starts in T */
};

static void
dn_line (struct dn_data *d)
{
    if (d->style->multi) {
        dn_puts (d->t, "\n\t\t\t\t");
        d->fresh = 1;
    }
}

static void
dn_gap (struct dn_data *d)
{
    if (!d->fresh)
        dn_puts (d->t, " ");
    d->fresh = 0;
}

static void
dn_address (struct dn_data *d, int family, const uint8_t *raw)
{
    char text[64];
    if (family == AF_INET6 && d->style->wide6 && d->type == DN_AAAA) {
        for (int i = 0; i < 16; i += 2)
            dn_printf (d->t, "%s%02x%02x", i ? ":" : "", raw[i], raw[i + 1]);
        return;
    }
    inet_ntop (family, raw, text, sizeof text);
    dn_puts (d->t, text);
    /* A value of YAML does not end in a colon. */
    if (d->style->yaml && text[strlen (text) - 1] == ':')
        dn_puts (d->t, "0");
}

/* BYTES in hex or base64, in groups that a space or a new line separates. */
static void
dn_groups (struct dn_data *d, const uint8_t *p, size_t n, int base64)
{
    static const char hex[] = "0123456789ABCDEF",
        letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int width = d->style->split >= 0 ? d->style->split : d->style->multi ? 44 : 56, used = 0;
    size_t step = base64 ? 3 : 1;
    for (size_t i = 0; i < n; i += step) {
        char out[4];
        int size = base64 ? 4 : 2;
        if (base64) {
            size_t left = n - i;
            uint32_t v = (uint32_t) p[i] << 16 | (left > 1 ? p[i + 1] << 8 : 0) | (left > 2 ? p[i + 2] : 0);
            out[0] = letters[v >> 18];
            out[1] = letters[v >> 12 & 63];
            out[2] = left > 1 ? letters[v >> 6 & 63] : '=';
            out[3] = left > 2 ? letters[v & 63] : '=';
        } else {
            out[0] = hex[p[i] >> 4];
            out[1] = hex[p[i] & 15];
        }
        if (width && used + size > width) {
            dn_puts (d->t, d->style->multi ? "\n\t\t\t\t" : " ");
            used = 0;
        }
        dn_put (d->t, out, size);
        used += size;
    }
}

static void
dn_quoted (struct dn_text *t, const uint8_t *p, size_t n, int quote)
{
    if (quote)
        dn_puts (t, "\"");
    for (; n--; p++) {
        char one = (char) *p;
        if (*p < ' ' || *p >= 127)
            dn_printf (t, "\\%03d", *p);
        else {
            if (*p == '"' || *p == '\\' || (!quote && strchr (" ;()", *p)))
                dn_puts (t, "\\");
            dn_put (t, &one, 1);
        }
    }
    if (quote)
        dn_puts (t, "\"");
}

static int
dn_left (const struct dn_data *d, size_t n)
{
    return (size_t) (d->end - d->p) >= n;
}

static uint32_t
dn_number (struct dn_data *d, int bytes)
{
    uint32_t v = 0;
    while (bytes--)
        v = v << 8 | *d->p++;
    return v;
}

static const char *
dn_string (struct dn_data *d)
{
    if (!dn_left (d, 1) || !dn_left (d, *d->p + 1u))
        return dn_short;
    dn_gap (d);
    dn_quoted (d->t, d->p + 1, *d->p, 1);
    d->p += *d->p + 1;
    return NULL;
}

/* A name inside of data, where nothing is compressed any more. */
static const char *
dn_inner_name (struct dn_data *d)
{
    uint8_t name[DN_NAME];
    size_t at = 0;
    const char *why = dn_name_take (d->p, d->end - d->p, &at, name, 0);
    if (why)
        return why;
    d->p += at;
    dn_gap (d);
    dn_show_name (d->t, name, 1, d->style->idnout);
    return NULL;
}

/* Old types name the types they know, and the others are plain numbers. */
static const char *
dn_old_type (int type, char room[16])
{
    if (!dn_type_find (type))
        snprintf (room, 16, "%d", type);
    else
        return dn_type_name (type, room);
    return room;
}

/* Is there an object identifier at P, as keys of private algorithms start with:
   how long it is, and then its DER form? */
static int
dn_oid (const uint8_t *p, size_t n)
{
    if (n < 4 || p[0] > n - 1 || p[0] < 3 || p[1] != 6 || p[2] != p[0] - 2 || p[p[0]] & 0x80)
        return 0;
    for (int i = 3; i <= p[0]; i++)
        if (p[i] == 0x80 && (i == 3 || !(p[i - 1] & 0x80)))
            return 0;
    return 1;
}

/* What a key or signature of a private ALGORITHM starts with. */
static const char *
dn_private (const struct dn_data *d, int algorithm)
{
    uint8_t name[DN_NAME];
    size_t at = 0;
    if (algorithm == 253)
        return dn_name_take (d->p, d->end - d->p, &at, name, 0);
    return algorithm == 254 && !dn_oid (d->p, d->end - d->p) ? dn_form : NULL;
}

/* One [...] of a pattern, from after its bracket: where it ends, or NULL. */
static const char *
dn_pattern_set (const char *p)
{
    static const char *const kinds[] = {
        "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"
    };
    int before = -1, dash = 0;          /* the last single character; was "-" after it? */
    if (*p == '^')
        p++;
    for (int first = 1;; first = 0) {
        int c = (unsigned char) *p++;
        if (!c)
            return NULL;
        if (c == ']' && !first)
            return p;
        if (c == '-' && !first && !dash && before != -2) {
            if (before < 0)
                return NULL;
            if (*p != ']') {
                dash = 1;
                continue;
            }
        }
        if (c == '[' && *p && strchr (".:=", *p)) {
            char mark = *p++;
            const char *end = strchr (p, mark);
            if (!end || end == p || end[1] != ']')
                return NULL;
            c = end - p == 1 ? (unsigned char) *p : 256;
            if (mark == ':') {
                size_t i = 0;
                while (i < DN_COUNT (kinds) && (strlen (kinds[i]) != (size_t) (end - p) || strncmp (kinds[i], p, end - p)))
                    i++;
                if (dash || i == DN_COUNT (kinds))
                    return NULL;
                c = -2;
            }
            p = end + 2;
        }
        if (dash && c < before)
            return NULL;
        before = dash ? -1 : c;
        dash = 0;
    }
}

/* How many groups the extended regular expression P has, or -1 when it is none. */
static int
dn_pattern (const char *p)
{
    int groups = 0, depth = 0, some = 0, repeat = 0;    /* is there something in this branch; can it be repeated? */
    if (!*p)
        return -1;
    for (int c; (c = *p++);) {
        int was = repeat;
        repeat = 1;
        if (c == '\\') {
            if (!*p || (isdigit ((unsigned char) *p) && *p - '0' > groups))
                return -1;
            p++;
        } else if (c == '[') {
            if (!(p = dn_pattern_set (p)))
                return -1;
        } else if (c == '(') {
            groups++;
            if (*p == ')')
                p++;
            else {
                depth++;
                some = repeat = 0;
                continue;
            }
        } else if (c == ')' && depth) {
            if (!some)
                return -1;
            depth--;
        } else if (c == '|') {
            if (!some)
                return -1;
            some = repeat = 0;
            continue;
        } else if (c == '^' || c == '$')
            repeat = 0;
        else if (strchr ("*+?", c)) {
            if (!was)
                return -1;
            repeat = 0;
        } else if (c == '{' && isdigit ((unsigned char) *p)) {
            char *end;
            long least = strtol (p, &end, 10), most = least;
            if (*end == ',' && isdigit ((unsigned char) *++end))
                most = strtol (end, &end, 10);
            if (!was || *end != '}' || least > 255 || most > 255 || most < least)
                return -1;
            p = end + 1;
            repeat = 0;
        }
        some = 1;
    }
    return depth || !some ? -1 : groups;
}

/* The string of NAPTR that rewrites a name: DELIMITER PATTERN DELIMITER
   REPLACEMENT DELIMITER, and perhaps "i". */
static const char *
dn_rewrite_wrong (const uint8_t *p, int n)
{
    static const char wrong[] = "syntax error";
    const uint8_t *end = p + n;
    char pattern[256];
    int used = 0, groups;
    if (!n)
        return NULL;
    int mark = *p++;
    if (!mark || isdigit (mark) || mark == '\\' || mark == 'i')
        return wrong;
    for (;; p++) {
        if (p == end || !*p)
            return wrong;
        if (*p == mark)
            break;
        if (*p == '\\') {
            if (++p == end || !*p)
                return wrong;
            if (*p != mark)
                pattern[used++] = '\\';
        }
        pattern[used++] = (char) *p;
    }
    pattern[used] = '\0';
    if ((groups = dn_pattern (pattern)) < 0)
        return wrong;
    for (p++;; p++) {
        if (p == end || !*p)
            return wrong;
        if (*p == mark)
            break;
        if (*p == '\\' && (++p == end || !*p || (isdigit (*p) && (*p == '0' || *p - '0' > groups))))
            return wrong;
    }
    while (++p < end)
        if (*p != 'i')
            return wrong;
    return NULL;
}

static const char *
dn_type_list (struct dn_data *d)
{
    char room[16];
    int before = -1;
    while (d->p < d->end) {
        if (!dn_left (d, 2))
            return dn_form;
        int window = d->p[0], size = d->p[1];
        d->p += 2;
        if (window <= before || !size || size > 32 || !dn_left (d, size) || !d->p[size - 1])
            return dn_form;
        before = window;
        for (int i = 0; i < size * 8; i++)
            if (d->p[i / 8] & 0x80 >> i % 8) {
                dn_gap (d);
                dn_puts (d->t, dn_type_name (window * 256 + i, room));
            }
        d->p += size;
    }
    return NULL;
}

/* RFC 4034, appendix B. */
static int
dn_key_tag (const uint8_t *data, size_t n)
{
    uint32_t sum = 0;
    for (size_t i = 0; i < n; i++)
        sum += i & 1 ? data[i] : (uint32_t) data[i] << 8;
    return (sum + (sum >> 16)) & 65535;
}

static void
dn_open (struct dn_data *d)
{
    if (d->style->multi) {
        dn_puts (d->t, " (");
        dn_line (d);
    }
}

static void
dn_close (struct dn_data *d)
{
    if (d->style->multi)
        dn_puts (d->t, " )");
}

static const char *
dn_key (struct dn_data *d, int type)
{
    size_t size = d->end - d->all;
    int flags = d->all[0] << 8 | d->all[1], algorithm = d->all[3], dnssec = type == DN_DNSKEY || type == DN_CDNSKEY;
    int tag = dn_key_tag (d->all, size);
    char room[16];
    /* "No key" in the flags of KEY. */
    if (!dnssec && (flags & 0xc000) == 0xc000)
        return NULL;
    if (d->p == d->end)
        return dn_short;
    const char *why = dn_private (d, algorithm);
    if (why)
        return why;
    dn_open (d);
    dn_gap (d);
    if (d->style->nocrypto)
        dn_printf (d->t, "[key id = %d]", tag);
    else
        dn_groups (d, d->p, d->end - d->p, 1);
    d->p = d->end;
    if (d->style->comments && d->style->multi) {
        dn_line (d);
        dn_puts (d->t, ")");
    } else
        dn_close (d);
    if (!d->style->comments)
        return NULL;
    if (dnssec)
        dn_printf (d->t, " %s; %s", d->style->multi ? "" : " ",
                   !(flags & 1) ? "ZSK" : flags & 0x80 ? "revoked KSK" : "KSK");
    dn_printf (d->t, "%s; alg = %s ; key id = %d", dnssec || d->style->multi ? "" : " ",
               dn_algorithm (algorithm, room), tag);
    return NULL;
}

/* Data of a type that nothing is known about. */
static void
dn_unknown_text (struct dn_data *d)
{
    size_t n = d->end - d->p;
    dn_printf (d->t, "\\# %zu", n);
    if (n) {
        dn_puts (d->t, d->style->multi ? " ( " : " ");
        dn_groups (d, d->p, n, 0);
        dn_close (d);
    }
}

/* The same for data of a kind that its type does not have yet. */
static const char *
dn_as_unknown (struct dn_data *d)
{
    d->t->n = d->from;
    if (d->t->s)
        d->t->s[d->from] = '\0';
    d->p = d->all;
    dn_unknown_text (d);
    d->p = d->end;
    return NULL;
}

/* A size in LOC: a digit and a power of ten, in centimetres. */
static int
dn_loc_size (struct dn_text *t, int v)
{
    int digit = v >> 4, power = v & 15;
    if (digit > 9 || power > 9 || (!digit && power))
        return 0;
    unsigned long cm = digit;
    while (power--)
        cm *= 10;
    dn_printf (t, cm < 100 ? " %lu.%02lum" : " %lum", cm / 100, cm % 100);
    return 1;
}

static const char *
dn_loc (struct dn_data *d)
{
    if (!dn_left (d, 1))
        return dn_short;
    if (*d->p)
        return dn_as_unknown (d);
    if (!dn_left (d, 16))
        return dn_short;
    const uint8_t *sizes = d->p + 1;
    d->p += 4;
    dn_gap (d);
    for (int i = 0; i < 2; i++) {
        long v = (long) dn_number (d, 4) - 0x80000000L;
        char mark = i ? v < 0 ? 'W' : 'E' : v < 0 ? 'S' : 'N';
        if (v < 0)
            v = -v;
        if (v > (i ? 180 : 90) * 3600000L)
            return "out of range";
        dn_printf (d->t, "%ld %ld %ld.%03ld %c ", v / 3600000, v / 60000 % 60, v / 1000 % 60, v % 1000, mark);
    }
    long high = (long) dn_number (d, 4) - 10000000L;
    dn_printf (d->t, "%s%ld.%02ldm", high < 0 ? "-" : "", labs (high) / 100, labs (high) % 100);
    for (int i = 0; i < 3; i++)
        if (!dn_loc_size (d->t, sizes[i]))
            return "out of range";
    return NULL;
}

static const char *
dn_apl (struct dn_data *d)
{
    int odd = 0;                        /* another family makes all of it unknown */
    while (d->p < d->end) {
        if (!dn_left (d, 4))
            return dn_short;
        int family = (int) dn_number (d, 2), prefix = *d->p++, size = *d->p & 127, not = *d->p++ & 128;
        int most = family == 1 ? 4 : family == 2 ? 16 : 0;
        uint8_t raw[16] = { 0 };
        if (!dn_left (d, size))
            return dn_short;
        if (most && (prefix > most * 8 || size > most))
            return "out of range";
        if (size && !d->p[size - 1])
            return dn_form;
        if (!most) {
            odd = 1;
            d->p += size;
            continue;
        }
        memcpy (raw, d->p, size);
        d->p += size;
        dn_gap (d);
        dn_printf (d->t, "%s%d:", not ? "!" : "", family);
        dn_address (d, family == 1 ? AF_INET : AF_INET6, raw);
        dn_printf (d->t, "/%d", prefix);
    }
    return odd ? dn_as_unknown (d) : NULL;
}

/* The gateway of IPSECKEY and AMTRELAY: nothing, an address or a name. */
static const char *
dn_gateway (struct dn_data *d, int kind)
{
    int size = kind == 1 ? 4 : kind == 2 ? 16 : 0;
    if (kind == 3)
        return dn_inner_name (d);
    if (kind > 3)
        return "not implemented";
    if (!dn_left (d, size))
        return dn_short;
    dn_gap (d);
    if (!kind)
        dn_puts (d->t, ".");
    else
        dn_address (d, kind == 1 ? AF_INET : AF_INET6, d->p);
    d->p += size;
    return NULL;
}

static const char *const dn_svc_keys[] = {
    "mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint"
};

static void
dn_svc_key (struct dn_text *t, int key)
{
    if (key < (int) DN_COUNT (dn_svc_keys))
        dn_puts (t, dn_svc_keys[key]);
    else
        dn_printf (t, "key%d", key);
}

/* Is there "%" and two hex digits at P? */
static int
dn_hex_pair (const char *p, const char *end)
{
    return end - p > 2 && *p == '%' && isxdigit ((unsigned char) p[1]) && isxdigit ((unsigned char) p[2]);
}

static int
dn_utf8 (const uint8_t *p, size_t n)
{
    for (const uint8_t *end = p + n; p < end;) {
        int c = *p++, more = c < 0x80 ? 0 : c < 0xc2 ? -1 : c < 0xe0 ? 1 : c < 0xf0 ? 2 : c < 0xf5 ? 3 : -1;
        if (more < 0 || end - p < more || (c == 0xe0 && *p < 0xa0) || (c == 0xf0 && *p < 0x90) || (c == 0xf4 && *p > 0x8f))
            return 0;
        while (more--)
            if ((*p++ & 0xc0) != 0x80)
                return 0;
    }
    return 1;
}

/* A path for DNS over HTTPS: a template of a URI with the variable "dns". */
static int
dn_doh_path (const char *p, size_t n)
{
    const char *end = p + n;
    int found = 0;
    if (*p != '/' || !dn_utf8 ((const uint8_t *) p, n))
        return 0;
    while (p < end) {
        if (*p == '%' && !dn_hex_pair (p, end))
            return 0;
        if (*p++ != '{')
            continue;
        if (p < end && *p && strchr ("+#./;?&", *p))
            p++;
        do {
            const char *start = p;
            for (int dot = 1; p < end; p++) {   /* a dot stands between other characters */
                if (*p == '.' && !dot)
                    dot = 1;
                else if (dn_hex_pair (p, end))
                    dot = 0, p += 2;
                else if (isalnum ((unsigned char) *p) || *p == '_')
                    dot = 0;
                else
                    break;
            }
            if (p == start || p[-1] == '.')
                return 0;
            found |= p - start == 3 && !strncmp (start, "dns", 3);
            if (p < end && *p == '*')
                p++;
            else if (p < end && *p == ':') {
                int digits = 0;
                while (++p < end && isdigit ((unsigned char) *p))
                    if (!digits++ && *p == '0')
                        return 0;
                if (!digits || digits > 4)
                    return 0;
            }
        } while (p < end && *p++ == ',');
        if (p[-1] != '}')
            return 0;
    }
    return found;
}

static const char *
dn_svc_value (struct dn_data *d, int key, const uint8_t *p, size_t n)
{
    struct dn_text *t = d->t;
    dn_svc_key (t, key);
    if (key == 2)
        return n ? dn_form : NULL;
    if (!n)
        return key != 5 && key <= 7 ? dn_form : NULL;
    dn_puts (t, "=");
    switch (key) {
    case 0:
        for (size_t i = 0, before = 0; i < n; i += 2) {
            if (n % 2)
                return dn_form;
            int one = p[i] << 8 | p[i + 1];
            if (!one || (i && one <= (int) before))
                return dn_form;
            before = one;
            dn_puts (t, i ? "," : "");
            dn_svc_key (t, one);
        }
        break;
    case 1:
        dn_puts (t, "\"");
        for (size_t i = 0; i < n; i += p[i] + 1) {
            if (!p[i] || i + p[i] >= n)
                return dn_form;
            dn_puts (t, i ? "," : "");
            for (int k = 1; k <= p[i]; k++) {
                int c = p[i + k];
                if (c == ',' || c == '\\')
                    dn_puts (t, "\\\\");
                dn_quoted (t, p + i + k, 1, 0);
                if (strchr (" ;()", c) && c) {
                    /* In quotes these stand for themselves, but not a space. */
                    t->n -= 2;
                    dn_puts (t, c == ' ' ? "\\032" : (char[]) { (char) c, 0 });
                }
            }
        }
        dn_puts (t, "\"");
        break;
    case 3:
        if (n != 2)
            return dn_form;
        dn_printf (t, "%d", p[0] << 8 | p[1]);
        break;
    case 4:
    case 6: {
        size_t size = key == 4 ? 4 : 16;
        if (n % size)
            return dn_form;
        for (size_t i = 0; i < n; i += size) {
            dn_puts (t, i ? "," : "");
            dn_address (d, key == 4 ? AF_INET : AF_INET6, p + i);
        }
        break;
    }
    case 5: {
        struct dn_style plain = { .split = 0 };
        struct dn_data copy = { t, &plain, p, p, p + n, 1, 0, 0 };
        dn_groups (&copy, p, n, 1);
        break;
    }
    case 7:
        if (!dn_doh_path ((const char *) p, n))
            return dn_form;
        /* fall through */
    default:
        dn_quoted (t, p, n, 1);
    }
    return NULL;
}

static const char *
dn_svcb (struct dn_data *d)
{
    int before = -1, alpn = 0, bare = 0;
    uint8_t seen[8192] = { 0 };
    const uint8_t *must = NULL;
    size_t must_n = 0;
    while (d->p < d->end) {
        if (!dn_left (d, 4))
            return dn_short;
        int key = (int) dn_number (d, 2);
        size_t n = dn_number (d, 2);
        if (key <= before)
            return dn_form;
        if (!dn_left (d, n))
            return dn_short;
        before = key;
        seen[key / 8] |= 1 << key % 8;
        alpn |= key == 1;
        bare |= key == 2;
        if (!key)
            must = d->p, must_n = n;
        dn_gap (d);
        const char *why = dn_svc_value (d, key, d->p, n);
        if (why)
            return why;
        d->p += n;
    }
    for (size_t i = 0; i + 1 < must_n; i += 2)
        if (!(seen[must[i]] & 1 << must[i + 1] % 8) && !(seen[(must[i] << 8 | must[i + 1]) / 8] & 1 << must[i + 1] % 8))
            return dn_form;
    return bare && !alpn ? dn_form : NULL;
}

static const char *
dn_soa (struct dn_data *d)
{
    static const char *const words[] = { "serial", "refresh", "retry", "expire", "minimum" };
    if (!dn_left (d, 20))
        return dn_short;
    dn_open (d);
    for (int i = 0; i < 5; i++) {
        uint32_t v = dn_number (d, 4);
        dn_gap (d);
        if (d->style->multi && d->style->comments) {
            dn_printf (d->t, "%-10u ; %s", v, words[i]);
            if (i) {
                dn_puts (d->t, " (");
                dn_seconds (d->t, v, 1);
                dn_puts (d->t, ")");
            }
            dn_line (d);
        } else {
            dn_printf (d->t, "%u", v);
            if (i < 4)
                dn_line (d);
        }
    }
    if (d->style->multi)
        dn_puts (d->t, ")");
    return NULL;
}

/* A digest whose size is known has just that size. */
static const char *
dn_digest (struct dn_data *d, int type)
{
    static const uint8_t ds[] = { 0, 20, 32, 0, 48 }, zone[] = { 0, 48, 64 };
    int kind = d->p[-1];
    size_t want = type == DN_ZONEMD ? kind < 3 ? zone[kind] : 0 : kind < 5 ? ds[kind] : 0, n = d->end - d->p;
    if (type == DN_ZONEMD ? n < 12 : !n)
        return dn_short;
    if (want && n < want)
        return dn_short;
    if (want)
        n = want;
    if (d->style->nocrypto)
        dn_puts (d->t, "[omitted]");
    else
        dn_groups (d, d->p, n, 0);
    d->p += n;
    return NULL;
}

/* N bytes in base64 that are never divided. */
static void
dn_whole (struct dn_data *d, size_t n)
{
    struct dn_style whole = *d->style;
    struct dn_data copy = *d;
    whole.split = 0;
    copy.style = &whole;
    dn_groups (&copy, d->p, n, 1);
    d->p += n;
}

/* The fields for which there is no letter. */
static const char *
dn_special (struct dn_data *d, int type)
{
    static const char *const certificates[] = { "0", "PKIX", "SPKI", "PGP", "IPKIX", "ISPKI", "IPGP", "ACPKIX", "IACPKIX" };
    struct dn_text *t = d->t;
    const char *why;
    char room[16];
    size_t n = d->end - d->p;
    switch (type) {
    case DN_SOA:
        return dn_soa (d);
    case DN_WKS:
        if (!n)
            return dn_short;
        dn_gap (d);
        dn_printf (t, "%d", *d->p++);
        n--;
        if (n > 8192 || (n && !d->end[-1]))
            return dn_form;
        for (size_t i = 0; i < n * 8; i++)
            if (d->p[i / 8] & 0x80 >> i % 8)
                dn_printf (t, " %zu", i);
        d->p = d->end;
        return NULL;
    case DN_NSAP:
        if (!n)
            return dn_short;
        dn_gap (d);
        dn_puts (t, "0x");
        for (; d->p < d->end; d->p++)
            dn_printf (t, "%02x", *d->p);
        return NULL;
    case DN_ATMA: {
        if (n < 2)
            return dn_short;
        int form = *d->p++;
        if (form > 1)
            return dn_as_unknown (d);
        dn_gap (d);
        if (form == 1)
            for (const uint8_t *p = d->p; p < d->end; p++)
                if (!isdigit (*p))
                    return dn_form;
        if (form == 1)
            dn_puts (t, "+");
        for (; d->p < d->end; d->p++)
            dn_printf (t, form == 1 ? "%c" : "%02x", *d->p);
        return NULL;
    }
    case DN_RKEY:
        if (d->all[0] || d->all[1])
            return dn_form;
        /* fall through */
    case DN_KEY:
    case DN_DNSKEY:
    case DN_CDNSKEY:
        return dn_key (d, type);
    case DN_LOC:
        return dn_loc (d);
    case DN_NXT:
        if (n > 16 || (n && (*d->p & 128 || !d->end[-1])))
            return "bad bitmap";
        for (size_t i = 0; i < n * 8; i++)
            if (d->p[i / 8] & 0x80 >> i % 8) {
                dn_gap (d);
                dn_puts (t, dn_old_type ((int) i, room));
            }
        d->p = d->end;
        return NULL;
    case DN_CERT: {
        if (n < 5)
            return dn_short;
        int kind = (int) dn_number (d, 2), tag = (int) dn_number (d, 2);
        dn_gap (d);
        if (kind == 253 || kind == 254)
            dn_puts (t, kind == 253 ? "URI" : "OID");
        else if (kind && kind < (int) DN_COUNT (certificates))
            dn_puts (t, certificates[kind]);
        else
            dn_printf (t, "%d", kind);
        dn_printf (t, " %d %s", tag, dn_algorithm (*d->p, room));
        if (++d->p == d->end)
            return dn_short;
        dn_open (d);
        dn_gap (d);
        dn_groups (d, d->p, d->end - d->p, 1);
        d->p = d->end;
        dn_close (d);
        return NULL;
    }
    case DN_A6: {
        uint8_t raw[16] = { 0 };
        if (!n)
            return dn_short;
        int prefix = *d->p++, skip = prefix / 8;
        if (prefix > 128)
            return "out of range";
        dn_gap (d);
        dn_printf (t, "%d", prefix);
        if (prefix == 128)
            dn_puts (t, " ");
        else {
            if (!dn_left (d, 16 - skip))
                return dn_short;
            memcpy (raw + skip, d->p, 16 - skip);
            raw[skip] &= 0xff >> prefix % 8;
            d->p += 16 - skip;
            dn_gap (d);
            dn_address (d, AF_INET6, raw);
        }
        return prefix ? dn_inner_name (d) : NULL;
    }
    case DN_APL:
        return dn_apl (d);
    case DN_DS:
    case DN_CDS:
    case 32768:
    case 32769:
    case DN_ZONEMD:
        return dn_digest (d, type);
    case DN_IPSECKEY: {
        if (n < 3)
            return dn_short;
        int kind = d->p[1];
        if (kind > 3)
            return "not implemented";
        dn_gap (d);
        dn_printf (t, "%s%d %d %d", d->style->multi ? "( " : "", d->p[0], kind, d->p[2]);
        d->p += 3;
        if ((why = dn_gateway (d, kind)))
            return why;
        if (d->p == d->end)
            return dn_short;
        dn_line (d);
        dn_gap (d);
        dn_groups (d, d->p, d->end - d->p, 1);
        d->p = d->end;
        dn_close (d);
        return NULL;
    }
    case DN_AMTRELAY: {
        if (n < 2)
            return dn_short;
        int direct = d->p[1] >> 7, kind = d->p[1] & 127;
        if (kind > 3)
            return dn_as_unknown (d);
        if ((!kind && n != 2) || (kind == 1 && n != 6) || (kind == 2 && n != 18))
            return dn_form;
        dn_gap (d);
        dn_printf (t, "%d %d %d", d->p[0], direct, kind);
        d->p += 2;
        return dn_gateway (d, kind);
    }
    case DN_DHCID:
        if (!n)
            return dn_short;
        dn_gap (d);
        if (d->style->multi)
            dn_puts (t, "( ");
        dn_groups (d, d->p, n, 1);
        if (d->style->multi) {
            dn_puts (t, " )");
            if (n >= 3)
                dn_printf (t, " ; %d %d %zu", d->p[0] << 8 | d->p[1], d->p[2], n - 3);
        }
        d->p = d->end;
        return NULL;
    case DN_NSEC3:
    case DN_NSEC3PARAM: {
        if (n < 5 || n < d->p[4] + 5u)
            return dn_form;
        int digest = d->p[0];
        dn_gap (d);
        dn_printf (t, "%d %d %d", digest, d->p[1], d->p[2] << 8 | d->p[3]);
        d->p += 4;
        dn_gap (d);
        if (!*d->p)
            dn_puts (t, "-");
        for (int i = 1; i <= *d->p; i++)
            dn_printf (t, "%02X", d->p[i]);
        d->p += *d->p + 1;
        if (type == DN_NSEC3PARAM)
            return d->p < d->end ? dn_form : NULL;
        if (!dn_left (d, 1) || !*d->p || !dn_left (d, *d->p + 1u) || (digest == 1 && *d->p != 20))
            return dn_form;
        dn_open (d);
        dn_gap (d);
        int size = *d->p++, bits = 0;
        uint32_t held = 0;
        for (int i = 0; i < size; i++) {
            held = held << 8 | *d->p++;
            for (bits += 8; bits >= 5; bits -= 5)
                dn_printf (t, "%c", "0123456789ABCDEFGHIJKLMNOPQRSTUV"[held >> (bits - 5) & 31]);
        }
        if (bits)
            dn_printf (t, "%c", "0123456789ABCDEFGHIJKLMNOPQRSTUV"[held << (5 - bits) & 31]);
        if (d->p < d->end)
            dn_line (d);
        if ((why = dn_type_list (d)))
            return why;
        dn_close (d);
        return NULL;
    }
    case DN_HIP: {
        if (n < 4)
            return dn_form;
        int tag = d->p[0], method = d->p[1], key = d->p[2] << 8 | d->p[3];
        d->p += 4;
        if (!tag || !key || !dn_left (d, tag + key))
            return dn_form;
        dn_gap (d);
        dn_printf (t, "%s%d ", d->style->multi ? "( " : "", method);
        while (tag--)
            dn_printf (t, "%02X", *d->p++);
        dn_line (d);
        dn_gap (d);
        dn_whole (d, key);
        while (d->p < d->end) {
            dn_line (d);
            if ((why = dn_inner_name (d)))
                return why;
        }
        dn_close (d);
        return NULL;
    }
    case DN_SVCB:
    case DN_HTTPS:
        return dn_svcb (d);
    case DN_NID:
    case DN_L32:
    case DN_L64:
        if (n != (type == DN_L32 ? 6 : 10))
            return dn_form;
        dn_gap (d);
        dn_printf (t, "%d ", dn_number (d, 2));
        if (type == DN_L32) {
            dn_address (d, AF_INET, d->p);
            d->p += 4;
        }
        for (int i = 0; d->p < d->end; i++)
            dn_printf (t, "%s%x", i ? ":" : "", dn_number (d, 2));
        return NULL;
    case DN_X25:
        if (n < 5 || *d->p != n - 1)
            return dn_form;
        for (size_t i = 1; i < n; i++)
            if (!isdigit (d->p[i]))
                return dn_form;
        return dn_string (d);
    case DN_NSEC:
        return n ? dn_type_list (d) : dn_form;
    case DN_DSYNC:
        /* How to tell, the port and the name of the target. */
        if (n < 3)
            return dn_short;
        dn_printf (t, *d->p == 1 ? " NOTIFY" : " %d", *d->p);
        d->p++;
        dn_printf (t, " %d", dn_number (d, 2));
        return dn_inner_name (d);
    case DN_SSHFP:
    case DN_SINK:
        if (type == DN_SSHFP && ((d->p[-1] == 1 && n != 20) || (d->p[-1] == 2 && n != 32)))
            return dn_form;
        if (n) {
            dn_open (d);
            dn_gap (d);
            dn_groups (d, d->p, n, type == DN_SINK);
            dn_close (d);
            d->p = d->end;
        }
        return NULL;
    case DN_HHIT:
    case DN_BRID:
        if (!n)
            return dn_short;
        dn_puts (t, d->style->multi ? " (" : "");
        dn_groups (d, d->p, n, 1);
        dn_close (d);
        d->p = d->end;
        return NULL;
    case DN_TKEY:
        /* An error, and the sizes and bytes of a key and of other data. */
        if (n < 4)
            return dn_short;
        dn_printf (t, " %s", dn_tsig_error ((int) dn_number (d, 2), room));
        for (int i = 0; i < 2; i++) {
            if (!dn_left (d, 2) || !dn_left (d, (d->p[0] << 8 | d->p[1]) + 2u))
                return dn_short;
            size_t size = dn_number (d, 2);
            dn_printf (t, " %zu", size);
            if (!i || size) {
                dn_open (d);
                dn_gap (d);
                dn_groups (d, d->p, size, 1);
                dn_close (d);
                d->p += size;
            }
        }
        return NULL;
    case DN_EUI48:
    case DN_EUI64: {
        size_t want = type == DN_EUI48 ? 6 : 8;
        if (n != want)
            return dn_form;
        dn_gap (d);
        for (size_t i = 0; i < want; i++)
            dn_printf (t, "%s%02x", i ? "-" : "", *d->p++);
        return NULL;
    }
    case DN_CAA: {
        if (!n || !*d->p || !dn_left (d, *d->p + 1u))
            return n ? dn_form : dn_short;
        for (int i = 1; i <= *d->p; i++)
            if (!isalnum (d->p[i]))
                return dn_form;
        dn_gap (d);
        dn_put (t, (const char *) d->p + 1, *d->p);
        d->p += *d->p + 1;
        dn_puts (t, " ");
        dn_quoted (t, d->p, d->end - d->p, 1);
        d->p = d->end;
        return NULL;
    }
    case DN_DOA:
        dn_gap (d);
        if (d->p == d->end)
            dn_puts (t, "-");
        dn_whole (d, n);
        return NULL;
    }
    return dn_form;
}

/* TSIG: who signs, when, and the signature. */
static const char *
dn_tsig (struct dn_data *d)
{
    char room[16];
    const char *why = dn_inner_name (d);
    if (why)
        return why;
    if (!dn_left (d, 10))
        return dn_short;
    uint64_t when = (uint64_t) dn_number (d, 2) << 32;
    when |= dn_number (d, 4);
    unsigned fudge = dn_number (d, 2), n = dn_number (d, 2);
    if (!dn_left (d, n + 6u))
        return dn_short;
    dn_printf (d->t, " %llu %u %u", (unsigned long long) when, fudge, n);
    if (n) {
        dn_open (d);
        dn_gap (d);
        dn_groups (d, d->p, n, 1);
        dn_close (d);
        d->p += n;
    }
    unsigned id = dn_number (d, 2);
    int error = (int) dn_number (d, 2);
    n = dn_number (d, 2);
    dn_printf (d->t, " %u %s %u ", id, dn_tsig_error (error, room), n);
    if (!dn_left (d, n))
        return dn_short;
    dn_groups (d, d->p, n, 1);
    d->p += n;
    return d->p < d->end ? dn_form : NULL;
}

/* The signature of RRSIG, after the name of who signed. */
static const char *
dn_signature_wrong (const struct dn_data *d)
{
    int labels = 0;
    for (const uint8_t *p = d->all + 18; *p; p += *p + 1)
        labels++;
    return d->all[3] < labels ? dn_form : dn_private (d, d->all[2]);
}

/* Write the N bytes at DATA of a record. The result is what is wrong with
   them, or NULL. */
BOS_SHARED const char *
dn_data_text (struct dn_text *t, const struct dn_style *style, int type, int class, const uint8_t *data, size_t n)
{
    const struct dn_type *known = dn_type_find (type);
    const char *fields = known ? known->fields : NULL, *why = NULL;
    struct dn_data d = { t, style, data, data, data + n, 1, type, t->n };
    int crypto = 0;
    char room[16];
    /* Some types only mean something in the class of the internet. */
    static const uint8_t internet[] = { 1, 11, 22, 23, 26, 28, 31, 32, 33, 34, 36, 38, 42, 49, 64, 65 };
    if (class != 1 && type < 256 && memchr (internet, type, sizeof internet))
        fields = NULL;
    if (type == DN_TSIG && class == 255 && !style->unknown)
        return dn_tsig (&d);
    if (type == DN_OPT && !style->unknown) {
        /* Only for one in the wrong place: a number, a size and the data for each option. */
        while (dn_left (&d, 4)) {
            unsigned number = dn_number (&d, 2), size = dn_number (&d, 2);
            if (!dn_left (&d, size))
                return dn_short;
            dn_printf (t, "%s%u %u", d.fresh ? "" : " ", number, size);
            d.fresh = 0;
            if (size) {
                dn_open (&d);
                dn_gap (&d);
                dn_groups (&d, d.p, size, 1);
                dn_close (&d);
                d.p += size;
            }
        }
        return d.p < d.end ? dn_short : NULL;
    }
    if (!fields || style->unknown) {
        dn_unknown_text (&d);
        return NULL;
    }
    for (; *fields && !why; fields++) {
        int c = *fields, size = c == 'o' ? 1 : c == 'w' || c == 't' || c == 'T' ? 2 : c == 'l' || c == 'd' || c == 'A' ? 4 : c == 'Q' ? 16 : 0;
        if (!dn_left (&d, size))
            return dn_short;
        if (size)
            dn_gap (&d);
        switch (c) {
        case 'o':
        case 'w':
        case 'l':
            dn_printf (t, "%u", dn_number (&d, size));
            break;
        case 't':
            dn_puts (t, dn_type_name ((int) dn_number (&d, 2), room));
            break;
        case 'T':
            dn_puts (t, dn_old_type ((int) dn_number (&d, 2), room));
            break;
        case 'd': {
            char when[32];
            time_t now = time (NULL);
            struct tm tm;
            /* The time in 32 bits that is nearest to now. */
            time_t at = now + (int32_t) (dn_number (&d, 4) - (uint32_t) now);
            gmtime_r (&at, &tm);
            strftime (when, sizeof when, "%Y%m%d%H%M%S", &tm);
            dn_puts (t, when);
            break;
        }
        case 'A':
        case 'Q':
            dn_address (&d, c == 'A' ? AF_INET : AF_INET6, d.p);
            d.p += size;
            break;
        case 'N':
            why = dn_inner_name (&d);
            break;
        case 'z':
            if (d.p == d.end)
                break;
            /* fall through */
        case 'r':
        case 's':
            why = dn_string (&d);
            break;
        case 'S':
            do
                why = dn_string (&d);
            while (!why && d.p < d.end);
            break;
        case 'q':
            if (d.p == d.end)
                return dn_short;
            dn_gap (&d);
            dn_quoted (t, d.p, d.end - d.p, 1);
            d.p = d.end;
            break;
        case 'm':
            why = dn_type_list (&d);
            break;
        case 'C':
            crypto = 1;
            break;
        case 'H':
        case 'B':
            if (d.p == d.end)
                return type == DN_RRSIG ? dn_form : dn_short;
            dn_gap (&d);
            if (type == DN_RRSIG && (why = dn_signature_wrong (&d)))
                return why;
            if (crypto && style->nocrypto)
                dn_puts (t, "[omitted]");
            else
                dn_groups (&d, d.p, d.end - d.p, c == 'B');
            d.p = d.end;
            break;
        case '(':
            dn_open (&d);
            break;
        case '<':
            if (style->multi)
                dn_puts (t, "( ");
            break;
        case ')':
            dn_close (&d);
            break;
        case '/':
            dn_line (&d);
            break;
        case 'X':
            if (known->fields != fields && fields[-1] == 'C')
                dn_gap (&d);
            why = dn_special (&d, type);
            break;
        }
    }
    return why ? why : d.p < d.end ? "extra input data" : NULL;
}

/* ---- messages ---- */

BOS_SHARED void
dn_message_free (struct dn_message *m)
{
    for (int i = 0; i < m->n; i++) {
        free (m->records[i].name);
        free (m->records[i].data);
    }
    free (m->records);
    memset (m, 0, sizeof *m);
    m->opt = m->tsig = -1;
}

static struct dn_record *
dn_record_add (struct dn_message *m, const uint8_t *name, int section)
{
    if (m->n == m->room) {
        m->room = m->room ? m->room * 2 : 16;
        m->records = realloc (m->records, m->room * sizeof *m->records);
        if (!m->records)
            dn_no_memory ();
    }
    struct dn_record *r = &m->records[m->n++];
    memset (r, 0, sizeof *r);
    int size = dn_name_size (name);
    r->name = dn_alloc (size);
    memcpy (r->name, name, size);
    r->section = section;
    return r;
}

/* Copy the data of a record and undo the compression of the names in it. */
static const char *
dn_expand (struct dn_record *r, const uint8_t *msg, size_t at, size_t n)
{
    const struct dn_type *known = dn_type_find (r->type);
    const char *f = known && known->fields ? known->fields : "";
    const uint8_t *data = msg + at;
    size_t end = at + n, room = n + DN_NAME, used = 0;
    int names = 2;
    const char *why;
    /* Where the names are in data that has no simple layout. */
    size_t skip = 0;
    if (r->type == DN_A6) {
        if (!n || !*data || *data > 128)
            names = 0;
        else {
            skip = 17 - *data / 8;
            if (*data % 8 && n >= skip && data[1] >> (8 - *data % 8))
                return dn_form;
        }
        f = "N";
    } else if (r->type == DN_AMTRELAY) {
        skip = 2;
        names = n > 1 && (data[1] & 127) == 3;
        f = "N";
    } else if (r->type == DN_IPSECKEY) {
        skip = 3;
        names = n > 2 && data[1] == 3;
        f = "N";
    } else if (r->type == DN_HIP) {
        if (n > 3 && (!data[0] || !(data[2] | data[3])))
            return dn_form;
        skip = n < 4 ? n : 4u + data[0] + (data[2] << 8 | data[3]);
        names = 65535;
        f = "N";
    } else if (r->type == DN_DSYNC)
        f = "wowN";
    r->data = dn_alloc (room);
    if (!names || skip > n)
        f = "";
    else {
        memcpy (r->data, data, skip);
        used = skip;
        at += skip;
    }
    for (; *f; f++) {
        size_t size = strchr ("o", *f) ? 1 : strchr ("wtT", *f) ? 2 : strchr ("ldA", *f) ? 4 : 0;
        if (strchr ("srz", *f))
            size = at < end ? msg[at] + 1u : *f != 'z';
        if (*f == '(' || *f == '<')
            continue;
        if (*f == 'r' && at < end && size <= end - at && (why = dn_rewrite_wrong (msg + at + 1, (int) size - 1)))
            return why;
        if (*f == 'N') {
            /* The names of HIP go to the end; there may be none. */
            while (names-- > 0 && !(r->type == DN_HIP && at == end)) {
                uint8_t name[DN_NAME];
                if ((why = dn_name_take (msg, end, &at, name, 1)))
                    return why;
                size_t length = dn_name_size (name);
                if (used + length + (end - at) > room) {
                    room = (used + length + (end - at)) * 2;
                    r->data = xrealloc (r->data, room);
                }
                memcpy (r->data + used, name, length);
                used += length;
                if (r->type != DN_HIP)
                    break;
            }
        } else if (size) {
            if (size > end - at)
                return dn_short;
            memcpy (r->data + used, msg + at, size);
            used += size;
            at += size;
        } else
            break;
    }
    memcpy (r->data + used, msg + at, end - at);
    r->size = used + (end - at);
    return NULL;
}

static const char dn_bad_option[] = "malformed OPT option";

/* What is wrong with the options in OPT, or NULL. */
static const char *
dn_options_wrong (const uint8_t *p, size_t n)
{
    while (n) {
        if (n < 4)
            return dn_short;
        size_t code = p[0] << 8 | p[1], size = p[2] << 8 | p[3];
        if (size > n - 4)
            return dn_short;
        const uint8_t *v = p + 4;
        if (code == 1 && size != 18)
            return dn_bad_option;
        if (code == 2 && size != 4 && size != 8)
            return dn_bad_option;
        if (code == 8) {
            int family = size >= 4 ? v[0] << 8 | v[1] : 0, most = family == 1 ? 32 : family == 2 ? 128 : 0;
            if (size < 4 || family > 2 || v[2] > most || v[3] > most || size - 4 != (v[2] + 7u) / 8)
                return dn_bad_option;
            if (v[2] % 8 && v[size - 1] & 0xff >> v[2] % 8)
                return dn_bad_option;
        }
        if (code == 9 && size && size != 4)
            return dn_bad_option;
        if (code == 10 && size != 8 && (size < 16 || size > 40))
            return dn_bad_option;
        if (code == 14 && (!size || size % 2))
            return dn_bad_option;
        if (code == 15 && (size < 2 || !dn_utf8 (v + 2, size - 2)))
            return dn_bad_option;
        if ((code == 16 || code == 17) && size != 2)
            return dn_bad_option;
        p += size + 4;
        n -= size + 4;
    }
    return NULL;
}

/* Is the first label of NAME a hash in base32 (with 0-9 and a-v) without any
   bits left over, as before an NSEC3 record? */
static int
dn_hash_label (const uint8_t *name)
{
    int n = *name, last = 0, spare = n * 5 % 8;
    for (int i = 1; i <= n; i++) {
        int c = tolower (name[i]);
        if (!isdigit (c) && !(c >= 'a' && c <= 'v'))
            return 0;
        last = isdigit (c) ? c - '0' : c - 'a' + 10;
    }
    return spare < 5 && !(last & ((1 << spare) - 1));
}

/* Take a message apart. With LENIENT, what can be read of a damaged one is
   kept, and it is marked as damaged; when it is 2, any option may stand in
   OPT. The result is why it was refused. */
BOS_SHARED const char *
dn_message_read (struct dn_message *m, const uint8_t *msg, size_t n, int lenient)
{
    const char *bad = NULL, *why = NULL;
    size_t at = 12;
    dn_message_free (m);
    m->size = n;
    m->class = -1;
    if (n < 12)
        return dn_short;
    m->id = msg[0] << 8 | msg[1];
    m->flags = msg[2] << 8 | msg[3];
    m->rcode = msg[3] & 15;
    for (int i = 0; i < 4; i++)
        m->count[i] = msg[4 + 2 * i] << 8 | msg[5 + 2 * i];
    int update = (m->flags >> 11 & 15) == 5;
    for (int section = 0; section < 4 && !why; section++)
        for (int i = 0; i < m->count[section]; i++) {
            uint8_t name[DN_NAME];
            size_t need = section ? 10 : 4;
            size_t start = at;
            if ((why = dn_name_take (msg, n, &at, name, 1))) {
                at = start;
                break;
            }
            if (n - at < need) {
                m->only_name = !section;
                why = dn_short;
                break;
            }
            int type = msg[at] << 8 | msg[at + 1], class = msg[at + 2] << 8 | msg[at + 3];
            if (!section) {
                at += 4;
                if (m->class < 0)
                    m->class = class;
                else if (m->class != class) {
                    bad = dn_form;
                    if (!lenient)
                        return bad;
                }
                struct dn_record *r = dn_record_add (m, name, section);
                r->type = type;
                r->class = class;
                continue;
            }
            size_t size = msg[at + 8] << 8 | msg[at + 9];
            uint32_t ttl = (uint32_t) msg[at + 4] << 24 | msg[at + 5] << 16 | msg[at + 6] << 8 | msg[at + 7];
            at += 10;
            const char *odd = NULL;
            if (m->class < 0 && type != DN_OPT && type != DN_TSIG)
                m->class = class;
            if (type != DN_OPT && type != DN_TSIG && type != DN_TKEY && type != DN_SIG && !update
                && m->class != 255 && class != m->class)
                odd = dn_form;
            if (type == DN_OPT && (*name || section != DN_MORE || m->opt >= 0))
                odd = dn_form;
            if (type == DN_TSIG && (section != DN_MORE || m->tsig >= 0 || class != 255 || i != m->count[3] - 1))
                odd = "TSIG in wrong location";
            if (odd) {
                bad = odd;
                if (!lenient)
                    return bad;
            }
            if (n - at < size) {
                why = dn_short;
                break;
            }
            if (!type)
                return dn_form;
            struct dn_record *r = dn_record_add (m, name, section);
            r->type = type;
            r->class = class;
            r->ttl = ttl;
            if (type == DN_OPT && odd) {
                why = dn_options_wrong (msg + at, size);
                if (why && why != dn_short)
                    return why;
            }
            if (type == DN_OPT && !odd) {
                m->opt = m->n - 1;
                why = lenient > 1 ? NULL : dn_options_wrong (msg + at, size);
                if (why == dn_short) {
                    /* It ends too early: as if it was not there. */
                    m->opt = -1;
                    free (m->records[--m->n].name);
                    break;
                }
                if (why)
                    return why;
                m->rcode |= (int) (ttl >> 24) << 4;
            }
            if (type == DN_TSIG && !odd)
                m->tsig = m->n - 1;
            if (!(size == 0 && (update || class == 254 || class == 255))) {
                struct dn_text t = { 0 };
                static const struct dn_style plain = { .split = -1 };
                why = dn_expand (r, msg, at, size);
                if (!why)
                    why = dn_data_text (&t, &plain, type, class, r->data, r->size);
                free (t.s);
                if (why == dn_short && lenient) {
                    /* What comes after this is not looked at. */
                    m->n--;
                    if (m->opt == m->n)
                        m->opt = -1;
                    if (m->tsig == m->n)
                        m->tsig = -1;
                    free (r->name);
                    free (r->data);
                    break;
                }
                if (why)
                    return why;
            }
            if (type == DN_NSEC3 && !dn_hash_label (name))
                return "bad owner name (check-names)";
            if ((type == DN_RRSIG || type == DN_SIG) && r->size > 1) {
                /* Nobody signs a type that only questions have; SIG without a
                   type is for a whole message. */
                int covered = r->data[0] << 8 | r->data[1];
                if (type == DN_SIG ? !covered && section != DN_MORE
                    : !covered || covered == DN_OPT || (covered > 127 && covered < 256)) {
                    bad = dn_form;
                    if (!lenient)
                        return bad;
                }
            }
            at += size;
        }
    m->extra = n - at;
    if (why && (why != dn_short || !lenient))
        return why;
    m->damaged = bad || why;
    return NULL;
}

/* ---- records in columns ---- */

/* Go from column AT to column TO, with tabs where they fit. */
static int
dn_column (struct dn_text *t, int at, int to)
{
    if (to <= at)
        to = at + 1;
    while (at / 8 < to / 8) {
        dn_puts (t, "\t");
        at = (at / 8 + 1) * 8;
    }
    for (; at < to; at++)
        dn_puts (t, " ");
    return to;
}

/* A question (without data) or a record, as one line or more. */
BOS_SHARED void
dn_record_text (struct dn_text *t, const struct dn_style *style, const struct dn_record *r, int question)
{
    int at;
    int columns[4] = { 24, 32, 40, 48 };
    char room[16];
    size_t start = t->n;
    if (style->multi)
        columns[1] = columns[2] = 24, columns[3] = 32;
    else {
        if (style->nottl || style->noclass)
            columns[1] = 24, columns[2] = 32, columns[3] = 40;
        if (style->nottl && style->noclass)
            columns[2] = 24, columns[3] = 32;
    }
    dn_show_name (t, r->name, 1, style->idnout);
    at = (int) (t->n - start);
    if (!question && !style->nottl) {
        if (style->yaml)
            dn_puts (t, " ");
        else
            at = dn_column (t, at, columns[0]);
        start = t->n;
        if (style->units)
            dn_seconds (t, r->ttl, 0);
        else
            dn_printf (t, "%u", r->ttl);
        at += (int) (t->n - start);
    }
    if (question || !style->noclass) {
        if (style->yaml)
            dn_puts (t, " ");
        else
            at = dn_column (t, at, columns[1]);
        start = t->n;
        if (style->unknown)
            dn_printf (t, "CLASS%d", r->class);
        else
            dn_puts (t, dn_class_name (r->class, room));
        at += (int) (t->n - start);
    }
    if (style->yaml)
        dn_puts (t, " ");
    else
        at = dn_column (t, at, columns[2]);
    start = t->n;
    if (style->unknown)
        dn_printf (t, "TYPE%d", r->type);
    else
        dn_puts (t, dn_type_name (r->type, room));
    at += (int) (t->n - start);
    if (question || !r->data)
        return;
    if (style->yaml)
        dn_puts (t, " ");
    else
        dn_column (t, at, columns[3]);
    dn_data_text (t, style, r->type, r->class, r->data, r->size);
}

#endif /* BOS_BODIES */
#endif
