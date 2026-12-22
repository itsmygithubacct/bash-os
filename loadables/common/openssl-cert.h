/* SPDX-License-Identifier: MIT */
/* X.509 certificates of the openssl builtin, RFC 5280: reading them, and
   showing their names, extensions and other parts. */
#ifndef OPENSSL_CERT_H
#define OPENSSL_CERT_H

#include <arpa/inet.h>

/* ---- names ---- */

enum {
    OX_E2253 = 1, OX_E2254 = 2, OX_ECTRL = 4, OX_EMSB = 8, OX_QUOTE = 0x10, OX_UTF8 = 0x20, OX_IGNORE = 0x40, OX_TYPE = 0x80,
    OX_DUMP_ALL = 0x100, OX_DUMP_ODD = 0x200, OX_DUMP_DER = 0x400,
    OX_SEP = 0x7000, OX_COMMA = 0x1000, OX_COMMA_SPACE = 0x2000, OX_SEMICOLON = 0x3000, OX_LINES = 0x4000,
    OX_REVERSE = 0x8000, OX_FIELD = 0x30000, OX_LONG = 0x10000, OX_OID = 0x20000, OX_NO_FIELD = 0x30000,
    OX_SPACE_EQ = 0x40000, OX_DUMP_FIELD = 0x80000, OX_ALIGN = 0x100000,
    OX_RFC2253 = OX_E2253 | OX_ECTRL | OX_EMSB | OX_UTF8 | OX_DUMP_ODD | OX_DUMP_DER | OX_COMMA | OX_REVERSE | OX_DUMP_FIELD,
    OX_ONELINE = OX_E2253 | OX_ECTRL | OX_EMSB | OX_UTF8 | OX_DUMP_ODD | OX_DUMP_DER | OX_QUOTE | OX_COMMA_SPACE | OX_SPACE_EQ,
    OX_MULTILINE = OX_ECTRL | OX_EMSB | OX_LINES | OX_SPACE_EQ | OX_LONG | OX_ALIGN,
    OX_DEFAULT = OX_ECTRL | OX_UTF8 | OX_DUMP_ODD | OX_DUMP_DER | OX_COMMA_SPACE,
    OX_ESCAPES = OX_E2253 | OX_E2254 | OX_ECTRL | OX_EMSB | OX_QUOTE
};

struct ox_word { const char *name; unsigned long set, clear; };

/* Change FLAGS by the words in TEXT, which commas divide; a minus sign takes
   one away. */
static int
ox_flags (const char *text, const struct ox_word *words, unsigned long *flags)
{
    while (1) {
        text += strspn (text, " \t");
        size_t n = strcspn (text, ","), word = n;
        while (word && isspace ((unsigned char) text[word - 1]))
            word--;
        if (!word)
            return 1;
        int minus = *text == '-', found = 0;
        for (const struct ox_word *w = words; w->name && !found; w++)
            if (strlen (w->name) == word - minus && !strncasecmp (w->name, text + minus, word - minus)) {
                *flags &= ~w->clear;
                *flags = minus ? *flags & ~w->set : *flags | w->set;
                found = 1;
            }
        if (!found)
            return -1;
        text += n;
        if (!*text++)
            return 0;
    }
}

static int
ox_name_flags (const char *text, unsigned long *flags)
{
    static const struct ox_word words[] = {
        { "esc_2253", OX_E2253, 0 }, { "esc_2254", OX_E2254, 0 }, { "esc_ctrl", OX_ECTRL, 0 }, { "esc_msb", OX_EMSB, 0 },
        { "use_quote", OX_QUOTE, 0 }, { "utf8", OX_UTF8, 0 }, { "ignore_type", OX_IGNORE, 0 }, { "show_type", OX_TYPE, 0 },
        { "dump_all", OX_DUMP_ALL, 0 }, { "dump_nostr", OX_DUMP_ODD, 0 }, { "dump_der", OX_DUMP_DER, 0 }, { "compat", 0, ~0ul },
        { "sep_comma_plus", OX_COMMA, OX_SEP }, { "sep_comma_plus_space", OX_COMMA_SPACE, OX_SEP },
        { "sep_semi_plus_space", OX_SEMICOLON, OX_SEP }, { "sep_multiline", OX_LINES, OX_SEP }, { "dn_rev", OX_REVERSE, 0 },
        { "nofname", OX_NO_FIELD, OX_FIELD }, { "sname", 0, OX_FIELD }, { "lname", OX_LONG, OX_FIELD },
        { "align", OX_ALIGN, 0 }, { "oid", OX_OID, OX_FIELD }, { "space_eq", OX_SPACE_EQ, 0 },
        { "dump_unknown", OX_DUMP_FIELD, 0 }, { "RFC2253", OX_RFC2253, ~0ul }, { "oneline", OX_ONELINE, ~0ul },
        { "multiline", OX_MULTILINE, ~0ul }, { "ca_default", OX_MULTILINE, ~0ul }, { NULL, 0, 0 }
    };
    *flags = 0;
    int status = ox_flags (text, words, flags);
    if (status > 0)
        *flags = 0;
    if (*flags && !(*flags & OX_SEP))
        *flags |= OX_COMMA_SPACE;
    return status < 0 ? -1 : 0;
}

/* The bytes of one character for each type of string: 0 for UTF-8, -1 for a
   type that is no string. */
static int
ox_width (int tag)
{
    switch (tag) {
    case OA_UTF8: return 0;
    case OA_BMP: return 2;
    case OA_UNIVERSAL: return 4;
    case OA_NUMERIC: case OA_PRINTABLE: case OA_T61: case OA_IA5: case OA_VISIBLE: case OA_UTCTIME: case OA_GENTIME: return 1;
    default: return -1;
    }
}

/* The next character of a string whose characters have WIDTH, or -1. */
static long
ox_char (const uint8_t **p, const uint8_t *end, int width)
{
    if (!width)
        return oa_utf8 (p, end);
    if (end - *p < width)
        return -1;
    unsigned long c = 0;
    for (int i = 0; i < width; i++)
        c = c << 8 | *(*p)++;
    return c > 0x7fffffff ? -1 : (long) c;
}

static const char *
ox_type_name (int tag)
{
    static const char *const names[] = { "EOC", "BOOLEAN", "INTEGER", "BIT STRING", "OCTET STRING", "NULL", "OBJECT",
        "OBJECT DESCRIPTOR", "EXTERNAL", "REAL", "ENUMERATED", "<ASN1 11>", "UTF8STRING", "<ASN1 13>", "<ASN1 14>", "<ASN1 15>",
        "SEQUENCE", "SET", "NUMERICSTRING", "PRINTABLESTRING", "T61STRING", "VIDEOTEXSTRING", "IA5STRING", "UTCTIME",
        "GENERALIZEDTIME", "GRAPHICSTRING", "VISIBLESTRING", "GENERALSTRING", "UNIVERSALSTRING", "<ASN1 29>", "BMPSTRING", "(unknown)" };
    return names[tag & 0x1f];
}

/* Show a string of type TAG as FLAGS say. ALL is the element with its header. */
static void
ox_show_string (int tag, struct ok_der body, struct ok_der all, unsigned long flags)
{
    int width = ox_width (tag), quoted = 0;
    if (tag & 0x20)
        body = all;                     /* there the content counts with its header */
    if (flags & OX_TYPE)
        fprintf (os_out, "%s:", ox_type_name (tag));
    if (flags & OX_DUMP_ALL || (width < 0 && flags & OX_DUMP_ODD && !(flags & OX_IGNORE))) {
        fputc ('#', os_out);
        oa_show_hex (flags & OX_DUMP_DER ? all.p : body.p, flags & OX_DUMP_DER ? all.n : body.n);
        return;
    }
    if (width < 0 || flags & OX_IGNORE)
        width = 1;
    const uint8_t *end = body.p + body.n;
    for (int pass = flags & OX_QUOTE && flags & OX_E2253 ? 0 : 1; pass < 2; pass++) {
        if (pass && quoted)
            fputc ('"', os_out);
        for (const uint8_t *p = body.p; p < end;) {
            int first = p == body.p;
            long c = ox_char (&p, end, width);
            if (c < 0)
                break;
            int special = flags & OX_E2253 && c && c < 128 &&
                          (strchr (",+\"\\<>;", (int) c) || (c == '#' && first) || (c == ' ' && (first || p == end)));
            if (!pass) {
                quoted |= special && c != '"' && c != '\\';
                quoted |= special;
                continue;
            }
            uint8_t bytes[8];
            int n = 1;
            if (flags & OX_UTF8) {
                struct ok_buf b = { 0 };
                oa_put_utf8 (&b, c);
                memcpy (bytes, b.p, n = b.n);
                ok_free (&b);
            } else if (c > 0xffff) {
                fprintf (os_out, "\\W%08lX", c);
                continue;
            } else if (c > 0xff) {
                fprintf (os_out, "\\U%04lX", c);
                continue;
            } else
                bytes[0] = c;
            for (int i = 0; i < n; i++) {
                int byte = bytes[i];
                if ((byte > 127 && flags & OX_EMSB) || ((byte < 32 || byte == 127) && flags & OX_ECTRL) ||
                    (flags & OX_E2254 && (!byte || strchr ("*()", byte) || (byte == '\\' && !(flags & OX_E2253)))))
                    fprintf (os_out, "\\%02X", byte);
                else if ((byte == '\\' && flags & OX_ESCAPES) || (special && (!quoted || byte == '"')))
                    fprintf (os_out, "\\%c", byte);
                else
                    fputc (byte, os_out);
            }
        }
        if (pass && quoted)
            fputc ('"', os_out);
    }
}

/* One field of a name; SET counts the sets. */
struct ox_field { struct ok_der oid, body, all; int tag, set; };

/* Take a name apart. Returns the number of fields, or -1 when it is wrong. */
static int
ox_name_fields (struct ok_der name, struct ox_field **out)
{
    struct ox_field *f = NULL;
    int n = 0;
    for (int set = 0; name.n; set++) {
        struct ok_der rdn, pair;
        if (ok_take (&name, OA_SET, &rdn) < 0)
            goto bad;
        while (rdn.n) {
            f = xrealloc (f, (n + 1) * sizeof *f);
            f[n].set = set;
            if (ok_take (&rdn, OK_SEQUENCE, &pair) < 0 || ok_take (&pair, OK_OID, &f[n].oid) < 0)
                goto bad;
            int tag = f[n].tag = ok_next (&pair, &f[n].body, &f[n].all), width = ox_width (tag);
            char number[300];
            if (pair.n || oa_oid_number (f[n].oid, number, sizeof number) < 0 || tag == OA_UTCTIME || tag == OA_GENTIME ||
                (width < 0 && tag != OK_SEQUENCE && tag != OK_BITS))
                goto bad;
            for (const uint8_t *p = f[n].body.p, *end = p + f[n].body.n; width >= 0 && width != 1 && p < end;)
                if (ox_char (&p, end, width) < 0)
                    goto bad;
            n++;
        }
    }
    *out = f;
    return n;
bad:
    free (f);
    *out = NULL;
    return -1;
}

/* The form with a slash before each field. */
static void
ox_show_compat (const struct ox_field *f, int n)
{
    for (int i = 0; i < n; i++) {
        char number[300];
        fprintf (os_out, "%c%s=", i && f[i].set == f[i - 1].set ? '+' : '/', oa_object (f[i].oid, OA_BRIEF, number, sizeof number));
        struct ok_der text = f[i].tag & 0x20 ? f[i].all : f[i].body;
        for (size_t j = 0; j < text.n; j++)
            if (text.p[j] < ' ' || text.p[j] > '~')
                fprintf (os_out, "\\x%02X", text.p[j]);
            else
                fprintf (os_out, "%s%c", text.p[j] == '/' || text.p[j] == '+' ? "\\" : "", text.p[j]);
    }
}

/* The oldest form, but with commas before the short fields, as the text of a
   certificate has it. */
static void
ox_show_spaced (const struct ox_field *f, int n)
{
    FILE *before = os_out;
    char *text = NULL;
    size_t size = 0;
    if (!(os_out = open_memstream (&text, &size))) {
        os_out = before;
        return;
    }
    ox_show_compat (f, n);
    fclose (os_out);
    os_out = before;
    for (const char *p = text + (size > 0); *p; p++) {
        int letters = isupper ((unsigned char) p[1]) ? isupper ((unsigned char) p[2]) ? 2 : 1 : 0;
        if (*p == '/' && letters && p[1 + letters] == '=')
            fputs (", ", os_out);
        else
            fputc (*p, os_out);
    }
    free (text);
}

/* Show a name; INDENT is for the form with one field on a line. */
static void
ox_show_name (struct ok_der name, unsigned long flags, int indent)
{
    struct ox_field *f;
    int n = ox_name_fields (name, &f), set = -1;
    if (n < 0)
        return;
    if (!flags) {
        ox_show_compat (f, n);
        free (f);
        return;
    }
    int form = flags & OX_SEP, shown = flags & OX_FIELD;
    if (form == OX_LINES)
        fprintf (os_out, "%*s", indent, "");
    for (int i = 0; i < n; i++) {
        const struct ox_field *one = &f[flags & OX_REVERSE ? n - 1 - i : i];
        if (i) {
            if (one->set == set)
                fputs (form == OX_COMMA ? "+" : " + ", os_out);
            else if (form == OX_LINES)
                fprintf (os_out, "\n%*s", indent, "");
            else
                fputs (form == OX_COMMA ? "," : form == OX_COMMA_SPACE ? ", " : "; ", os_out);
        }
        set = one->set;
        char number[300];
        oa_oid_number (one->oid, number, sizeof number);
        const struct on_name *known = oa_find_number (number);
        if (shown != OX_NO_FIELD) {
            const char *title = !known || shown == OX_OID ? number : shown == OX_LONG && known->full ? known->full : known->brief;
            int width = !(flags & OX_ALIGN) || !known || shown == OX_OID ? 0 : shown == OX_LONG ? 25 : 10;
            fprintf (os_out, "%-*s%s", width, title, flags & OX_SPACE_EQ ? " = " : "=");
        }
        ox_show_string (one->tag, one->body, one->all, flags | (!known && flags & OX_DUMP_FIELD ? OX_DUMP_ALL : 0));
    }
    free (f);
}

/* The form of a name in which case and extra space do not count. */
static void
ox_canon (struct ok_der name, struct ok_buf *out)
{
    struct ox_field *f;
    int n = ox_name_fields (name, &f);
    for (int i = 0; i < n;) {
        size_t start = out->n;
        int set = f[i].set;
        for (; i < n && f[i].set == set; i++) {
            size_t pair = out->n;
            ok_put_tlv (out, OK_OID, f[i].oid.p, f[i].oid.n);
            int width = ox_width (f[i].tag);
            if (width < 0 || f[i].tag == OA_NUMERIC)
                ok_put (out, f[i].all.p, f[i].all.n);
            else {
                struct ok_buf text = { 0 }, plain = { 0 };
                for (const uint8_t *p = f[i].body.p, *end = p + f[i].body.n; p < end;) {
                    long c = ox_char (&p, end, width);
                    if (c < 0)
                        break;
                    oa_put_utf8 (&text, c);
                }
                for (size_t j = 0; j < text.n; j++) {
                    int c = text.p[j], space = c == ' ' || (c >= '\t' && c <= '\r');
                    if (space) {
                        size_t k = j;
                        while (k < text.n && (text.p[k] == ' ' || (text.p[k] >= '\t' && text.p[k] <= '\r')))
                            k++;
                        if (plain.n && k < text.n)
                            ok_put (&plain, " ", 1);
                        j = k - 1;
                    } else {
                        uint8_t low = c >= 'A' && c <= 'Z' ? c + 32 : c;
                        ok_put (&plain, &low, 1);
                    }
                }
                ok_put_tlv (out, OA_UTF8, plain.p, plain.n);
                ok_free (&text);
                ok_free (&plain);
            }
            ok_wrap (out, pair, OK_SEQUENCE);
        }
        oa_sort_set (out, start);
        ok_wrap (out, start, OA_SET);
    }
    free (f);
}

static int
ox_same_name (struct ok_der a, struct ok_der b)
{
    struct ok_buf x = { 0 }, y = { 0 };
    ox_canon (a, &x);
    ox_canon (b, &y);
    int same = x.n == y.n && (!x.n || !memcmp (x.p, y.p, x.n));
    ok_free (&x);
    ok_free (&y);
    return same;
}

static void
ox_digest (const char *name, struct ok_der data, uint8_t *out)
{
    const struct od_digest *d = od_find (name);
    struct od_ctx c;
    od_init (&c, d);
    od_update (&c, data.p, data.n);
    od_final (&c, out, d->size);
}

/* The number that names a file in a folder of certificates. */
static unsigned long
ox_name_hash (struct ok_der name, struct ok_der whole, int old)
{
    uint8_t sum[20];
    struct ok_buf b = { 0 };
    if (old)
        ox_digest ("md5", whole, sum);
    else {
        ox_canon (name, &b);
        ox_digest ("sha1", (struct ok_der) { b.p, b.n }, sum);
        ok_free (&b);
    }
    return sum[0] | sum[1] << 8 | sum[2] << 16 | (unsigned long) sum[3] << 24;
}

/* ---- the parts of a certificate ---- */

struct ox_time { int tag; struct ok_der body; };
struct ox_ext { struct ok_der oid, value; int critical; char number[80]; };

/* A certificate, and also a request, which has no issuer and times. */
struct ox_cert {
    struct ok_buf der;                  /* the bytes the rest points into */
    struct ok_der tbs, serial, algorithm, issuer, issuer_all, subject, subject_all, spki, signature, attributes;
    struct ok_der inner;                /* the algorithm in the signed part, which has to be the same */
    struct ox_time from, until;
    long version;
    struct ox_ext *ext;
    int n_ext, has_ext, has_key;
    struct ok_key key;
    struct ok_buf aux;                  /* what a TRUSTED CERTIFICATE says of its use */
};

static void
ox_free (struct ox_cert *c)
{
    ok_free (&c->aux);
    ok_free (&c->der);
    free (c->ext);
    if (c->has_key)
        ok_key_free (&c->key);
    memset (c, 0, sizeof *c);
}

/* A time in the forms that certificates have. */
static int
ox_time_parse (const struct ox_time *t, struct tm *tm, struct ok_der *fraction)
{
    struct ok_der in = t->body, part = { NULL, 0 };
    if (t->tag == OA_GENTIME && in.n > 16 && in.p[14] == '.' && in.n < 40) {
        uint8_t plain[15];
        part = (struct ok_der) { in.p + 14, in.n - 15 };
        for (size_t i = 1; i < part.n; i++)
            if (part.p[i] < '0' || part.p[i] > '9')
                return -1;
        memcpy (plain, in.p, 14);
        plain[14] = in.p[in.n - 1];
        if (part.n < 2 || oa_time_parse (plain, 15, 1, tm) < 0)
            return -1;
    } else if ((t->tag != OA_UTCTIME && t->tag != OA_GENTIME) || oa_time_parse (in.p, in.n, t->tag == OA_GENTIME, tm) < 0)
        return -1;
    if (fraction)
        *fraction = part;
    return 0;
}

static void
ox_show_time (const struct ox_time *t, int iso)
{
    struct tm tm;
    struct ok_der part;
    if (ox_time_parse (t, &tm, &part) < 0) {
        fputs ("Bad time value", os_out);
        return;
    }
    if (iso)
        fprintf (os_out, "%4d-%02d-%02d %02d:%02d:%02d%.*sZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
                 tm.tm_sec, (int) part.n, part.n ? (const char *) part.p : "");
    else
        fprintf (os_out, "%.3s %2d %02d:%02d:%02d%.*s %d GMT", &"JanFebMarAprMayJunJulAugSepOctNovDec"[3 * tm.tm_mon], tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec, (int) part.n, part.n ? (const char *) part.p : "", tm.tm_year + 1900);
}

static int
ox_take_time (struct ok_der *in, struct ox_time *t)
{
    struct tm tm;
    t->tag = ok_next (in, &t->body, NULL);
    return ox_time_parse (t, &tm, NULL);
}

static int
ox_good_integer (struct ok_der x)
{
    return x.n && !(x.n > 1 && ((!x.p[0] && !(x.p[1] & 0x80)) || (x.p[0] == 0xff && x.p[1] & 0x80)));
}

/* AlgorithmIdentifier: an object, and parameters of any kind. */
static int
ox_take_algorithm (struct ok_der *in, struct ok_der *all)
{
    struct ok_der body, oid, rest;
    char number[300];
    if (in->n && in->p[0] == OK_SEQUENCE && ok_next (in, &body, all) == OK_SEQUENCE && !ok_take (&body, OK_OID, &oid) &&
        !oa_oid_number (oid, number, sizeof number) && (!body.n || (ok_next (&body, &rest, NULL) >= 0 && !body.n)))
        return 0;
    return -1;
}

static int
ox_take_extensions (struct ok_der list, struct ox_cert *c)
{
    c->has_ext = 1;
    while (list.n) {
        struct ok_der one, critical;
        c->ext = xrealloc (c->ext, (c->n_ext + 1) * sizeof *c->ext);
        struct ox_ext *e = &c->ext[c->n_ext];
        memset (e, 0, sizeof *e);
        if (ok_take (&list, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &e->oid) < 0 ||
            oa_oid_number (e->oid, e->number, sizeof e->number) < 0)
            return -1;
        if (one.n && one.p[0] == OA_BOOLEAN) {
            if (ok_take (&one, OA_BOOLEAN, &critical) < 0 || critical.n != 1)
                return -1;
            e->critical = !!critical.p[0];
        }
        if (ok_take (&one, OK_OCTETS, &e->value) < 0 || one.n)
            return -1;
        c->n_ext++;
    }
    return 0;
}

/* SubjectPublicKeyInfo. A key of a kind that is not known is no error. */
static int
ox_take_spki (struct ok_der *in, struct ox_cert *c)
{
    struct ok_der body, look, all, bits;
    if (ok_next (in, &body, &c->spki) != OK_SEQUENCE)
        return -1;
    look = body;
    if (ox_take_algorithm (&look, &all) < 0 || ok_take (&look, OK_BITS, &bits) < 0 || !bits.n || look.n)
        return -1;
    ok_key_init (&c->key);
    if (ok_take_public (body, &c->key) < 0)
        ok_key_free (&c->key);
    else
        c->has_key = 1;
    return 0;
}

/* The algorithm and the bits at the end. */
static int
ox_take_signature (struct ok_der *in, struct ox_cert *c)
{
    struct ok_der bits;
    if (ox_take_algorithm (in, &c->algorithm) < 0 || ok_take (in, OK_BITS, &bits) < 0 || !bits.n || bits.p[0] > 7 || in->n)
        return -1;
    c->signature = (struct ok_der) { bits.p + 1, bits.n - 1 };
    return 0;
}

static int
ox_take_name (struct ok_der *in, struct ok_der *body, struct ok_der *all)
{
    struct ox_field *f;
    if (!in->n || in->p[0] != OK_SEQUENCE || ok_next (in, body, all) != OK_SEQUENCE)
        return -1;
    int n = ox_name_fields (*body, &f);
    free (f);
    return n < 0 ? -1 : 0;
}

/* The trust settings after a certificate: for what it may and may not be
   used, an alias and a key identifier. */
struct ox_aux { struct ok_der trust, reject, alias, id, other; int has_trust, has_reject, has_alias, has_id; };

static int
ox_good_uses (struct ok_der list)
{
    struct ok_der oid;
    while (list.n)
        if (ok_take (&list, OK_OID, &oid) < 0)
            return 0;
    return 1;
}

static int
ox_aux_read (struct ok_der in, struct ox_aux *a)
{
    struct ok_der body;
    memset (a, 0, sizeof *a);
    if (!in.n)
        return 0;
    if (ok_take (&in, OK_SEQUENCE, &body) < 0 || in.n)
        return -1;
    a->has_trust = body.n && body.p[0] == OK_SEQUENCE;
    if (a->has_trust && (ok_take (&body, OK_SEQUENCE, &a->trust) < 0 || !ox_good_uses (a->trust)))
        return -1;
    a->has_reject = body.n && body.p[0] == 0xa0;
    if (a->has_reject && (ok_take (&body, 0xa0, &a->reject) < 0 || !ox_good_uses (a->reject)))
        return -1;
    a->has_alias = body.n && body.p[0] == 0x0c;
    if (a->has_alias && ok_take (&body, 0x0c, &a->alias) < 0)
        return -1;
    a->has_id = body.n && body.p[0] == OK_OCTETS;
    if (a->has_id && ok_take (&body, OK_OCTETS, &a->id) < 0)
        return -1;
    a->other = body;
    struct ok_der x;
    return body.n && (ok_take (&body, 0xa1, &x) < 0 || body.n) ? -1 : 0;
}

static void
ox_aux_write (struct ok_buf *b, const struct ox_aux *a)
{
    size_t start = b->n;
    if (a->has_trust)
        ok_put_tlv (b, OK_SEQUENCE, a->trust.p, a->trust.n);
    if (a->has_reject)
        ok_put_tlv (b, 0xa0, a->reject.p, a->reject.n);
    if (a->has_alias)
        ok_put_tlv (b, 0x0c, a->alias.p, a->alias.n);
    if (a->has_id)
        ok_put_tlv (b, OK_OCTETS, a->id.p, a->id.n);
    if (a->other.n)
        ok_put (b, a->other.p, a->other.n);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* Read a certificate from the start of N bytes. REST, when given, may stay. */
static int
ox_cert_parse (struct ox_cert *c, const uint8_t *data, size_t n, int rest)
{
    memset (c, 0, sizeof *c);
    ok_put (&c->der, data, n);
    struct ok_der in = { c->der.p, n }, all, body, tbs, x, inner;
    if (ok_next (&in, &body, &all) != OK_SEQUENCE || (in.n && !rest))
        goto bad;
    c->der.n = all.n;
    if (rest == 2 && in.n) {
        struct ox_aux aux;
        if (ok_next (&in, &x, &inner) != OK_SEQUENCE || in.n || ox_aux_read (inner, &aux) < 0)
            goto bad;
        ok_put (&c->aux, inner.p, inner.n);
    }
    if (!body.n || body.p[0] != OK_SEQUENCE || ok_next (&body, &tbs, &c->tbs) != OK_SEQUENCE || ox_take_signature (&body, c) < 0)
        goto bad;
    if (tbs.n && tbs.p[0] == 0xa0 && (ok_take (&tbs, 0xa0, &x) < 0 || ok_take_small (&x, &c->version) < 0 || x.n))
        goto bad;
    if (ok_take (&tbs, OK_INTEGER, &c->serial) < 0 || !ox_good_integer (c->serial) || ox_take_algorithm (&tbs, &c->inner) < 0 ||
        ox_take_name (&tbs, &c->issuer, &c->issuer_all) < 0 || ok_take (&tbs, OK_SEQUENCE, &x) < 0 ||
        ox_take_time (&x, &c->from) < 0 || ox_take_time (&x, &c->until) < 0 || x.n ||
        ox_take_name (&tbs, &c->subject, &c->subject_all) < 0 || ox_take_spki (&tbs, c) < 0)
        goto bad;
    for (int tag = 0x81; tag <= 0x82; tag++)
        if (tbs.n && tbs.p[0] == tag && ok_take (&tbs, tag, &x) < 0)
            goto bad;
    if (tbs.n && (ok_take (&tbs, 0xa3, &x) < 0 || ok_take (&x, OK_SEQUENCE, &inner) < 0 || x.n || ox_take_extensions (inner, c) < 0))
        goto bad;
    if (!tbs.n)
        return 0;
bad:
    ox_free (c);
    return -1;
}

static const struct ox_ext *
ox_find_ext (const struct ox_cert *c, const char *number)
{
    for (int i = 0; i < c->n_ext; i++)
        if (!strcmp (c->ext[i].number, number))
            return &c->ext[i];
    return NULL;
}

/* ---- what extensions say ---- */

static void
ox_hex_list (const uint8_t *p, size_t n, const char *form)
{
    for (size_t i = 0; i < n; i++) {
        if (i)
            fputc (':', os_out);
        fprintf (os_out, form, p[i]);
    }
}

/* Text where a character that cannot be shown is a dot. */
static void
ox_show_plain (struct ok_der text)
{
    for (size_t i = 0; i < text.n; i++) {
        int c = text.p[i];
        fputc ((c >= ' ' && c <= '~') || c == '\n' || c == '\r' ? c : '.', os_out);
    }
}

/* Text from a certificate, up to a zero. */
static void
ox_show_text (struct ok_der text)
{
    const uint8_t *end = memchr (text.p, 0, text.n);
    fwrite (text.p, 1, end ? (size_t) (end - text.p) : text.n, os_out);
}

static void
ox_show_ip (struct ok_der ip)
{
    if (ip.n == 4)
        fprintf (os_out, "%d.%d.%d.%d", ip.p[0], ip.p[1], ip.p[2], ip.p[3]);
    else if (ip.n == 16)
        for (int i = 0; i < 16; i += 2)
            fprintf (os_out, "%s%X", i ? ":" : "", ip.p[i] << 8 | ip.p[i + 1]);
    else
        fprintf (os_out, "<invalid length=%zu>", ip.n);
}

/* Is this a GeneralName of good form? */
static int
ox_good_general (int tag, struct ok_der body)
{
    struct ok_der x, y;
    struct ox_field *f;
    char number[300];
    int n;
    switch (tag) {
    case 0x81: case 0x82: case 0x86: case 0x87: return 1;
    case 0x88: return !oa_oid_number (body, number, sizeof number);
    case 0xa0:
        return !ok_take (&body, OK_OID, &x) && !oa_oid_number (x, number, sizeof number) && !ok_take (&body, 0xa0, &y) && !body.n &&
               ok_next (&y, &x, NULL) >= 0 && !y.n;
    case 0xa4:
        if (ok_take (&body, OK_SEQUENCE, &x) < 0 || body.n || (n = ox_name_fields (x, &f)) < 0)
            return 0;
        free (f);
        return 1;
    case 0xa3: case 0xa5: return ok_next (&body, &x, NULL) >= 0;
    default: return 0;
    }
}

static int
ox_good_generals (struct ok_der list)
{
    struct ok_der body;
    while (list.n) {
        int tag = ok_next (&list, &body, NULL);
        if (tag < 0 || !ox_good_general (tag, body))
            return 0;
    }
    return 1;
}

/* A GeneralName. IN_LIST is the form for lists of alternative names. */
static void
ox_show_general (int tag, struct ok_der body, int in_list)
{
    struct ok_der x, y;
    char number[300];
    switch (tag) {
    case 0x81: fputs ("email:", os_out); ox_show_text (body); break;
    case 0x82: fputs ("DNS:", os_out); ox_show_text (body); break;
    case 0x86: fputs ("URI:", os_out); ox_show_text (body); break;
    case 0x87: fputs ("IP Address:", os_out); ox_show_ip (body); break;
    case 0x88:
        fprintf (os_out, "Registered ID:%s", oa_object (body, OA_FULL, number, sizeof number));
        break;
    case 0xa4:
        fputs ("DirName:", os_out);
        ok_take (&body, OK_SEQUENCE, &x);
        ox_show_name (x, in_list ? 0 : OX_ONELINE, 0);
        break;
    case 0xa0: {
        ok_take (&body, OK_OID, &x);
        ok_take (&body, 0xa0, &y);
        oa_oid_number (x, number, sizeof number);
        static const struct { const char *number, *name; } known[] = {
            { "1.3.6.1.5.5.7.8.9", "SmtpUTF8Mailbox" }, { "1.3.6.1.5.5.7.8.5", "XmppAddr" }, { "1.3.6.1.5.5.7.8.7", "SRVName" },
            { "1.3.6.1.4.1.311.20.2.3", "UPN" }, { "1.3.6.1.5.5.7.8.8", "NAIRealm" } };
        const char *name = NULL;
        for (int i = 0; i < 5; i++)
            if (!strcmp (known[i].number, number))
                name = known[i].name;
        struct ok_der text;
        int kind = ok_next (&y, &text, NULL);
        if (kind != OA_UTF8 && kind != OA_IA5) {
            fputs (in_list ? "othername: " : "othername:", os_out);
            if (in_list)
                fprintf (os_out, "%s:", name ? name : oa_object (x, OA_FULL, number, sizeof number));
            fputs ("<unsupported>", os_out);
            break;
        }
        fprintf (os_out, "othername: %s:", name ? name : oa_object (x, OA_FULL, number, sizeof number));
        ox_show_text (text);
        break;
    }
    case 0xa3: fputs (in_list ? "X400Name:<unsupported>" : "X400Name:<unsupported>", os_out); break;
    default: fputs (in_list ? "EdiPartyName:<unsupported>" : "EdiPartyName:<unsupported>", os_out); break;
    }
}

/* Bits that are set, by name. */
static int
ox_show_bits (struct ok_der value, const char *const *names, int n, const char *between)
{
    int shown = 0;
    for (int i = 0; i < n; i++)
        if ((size_t) i / 8 + 1 < value.n && value.p[1 + i / 8] & 0x80 >> i % 8 && names[i])
            fprintf (os_out, "%s%s", shown++ ? between : "", names[i]);
    return shown;
}

static const char *const ox_reasons[] = { "Unused", "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded",
                                          "Cessation Of Operation", "Certificate Hold", "Privilege Withdrawn", "AA Compromise" };

static int
ox_good_bits (struct ok_der b)
{
    return b.n && b.p[0] < 8 && !(b.n == 1 && b.p[0]);
}

/* Each kind of extension has a function. With SHOW 0 it only looks whether
   the form is good, and says so with 0; the output comes after that. */
typedef int ox_shower (struct ok_der in, int indent, int show);

static int
ox_do_names (struct ok_der in, int indent, int show)
{
    struct ok_der list, body;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n || !ox_good_generals (list))
        return -1;
    for (struct ok_der rest = list; rest.n && !show;) {
        int tag = ok_next (&rest, &body, NULL);
        if (tag >= 0x81 && tag <= 0x86 && memchr (body.p, 0, body.n) && (tag != 0x83 && tag != 0x85))
            return -2;                  /* a zero byte only serves to deceive */
    }
    if (!show)
        return 0;
    fprintf (os_out, "%*s", indent, "");
    if (!list.n)
        fputs ("<EMPTY>\n", os_out);
    for (int first = 1; list.n; first = 0) {
        int tag = ok_next (&list, &body, NULL);
        fputs (first ? "" : ", ", os_out);
        ox_show_general (tag, body, 1);
    }
    return 0;
}

static int
ox_basic (struct ok_der in, int *ca, long *length)
{
    struct ok_der list, body;
    *ca = 0;
    *length = -1;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (list.n && list.p[0] == OA_BOOLEAN) {
        if (ok_take (&list, OA_BOOLEAN, &body) < 0 || body.n != 1)
            return -1;
        *ca = !!body.p[0];
    }
    if (list.n && ok_take_small (&list, length) < 0)
        return -1;
    return list.n ? -1 : 0;
}

static int
ox_do_basic (struct ok_der in, int indent, int show)
{
    int ca;
    long length;
    if (ox_basic (in, &ca, &length) < 0)
        return -1;
    if (show) {
        fprintf (os_out, "%*sCA:%s", indent, "", ca ? "TRUE" : "FALSE");
        if (length >= 0)
            fprintf (os_out, ", pathlen:%ld", length);
    }
    return 0;
}

static int
ox_do_flags (struct ok_der in, int indent, int show, const char *const *names, int n)
{
    struct ok_der bits;
    int any = 0;
    if (ok_take (&in, OK_BITS, &bits) < 0 || in.n || !ox_good_bits (bits))
        return -1;
    for (int i = 0; i < n; i++)
        any |= (size_t) i / 8 + 1 < bits.n && bits.p[1 + i / 8] & 0x80 >> i % 8;
    if (!any)
        return -2;
    if (show) {
        fprintf (os_out, "%*s", indent, "");
        ox_show_bits (bits, names, n, ", ");
    }
    return 0;
}

static int
ox_do_usage (struct ok_der in, int indent, int show)
{
    static const char *const names[] = { "Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
                                         "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only" };
    return ox_do_flags (in, indent, show, names, 9);
}

static int
ox_do_ns_type (struct ok_der in, int indent, int show)
{
    static const char *const names[] = { "SSL Client", "SSL Server", "S/MIME", "Object Signing", "Unused", "SSL CA", "S/MIME CA",
                                         "Object Signing CA" };
    return ox_do_flags (in, indent, show, names, 8);
}

static int
ox_do_purposes (struct ok_der in, int indent, int show)
{
    struct ok_der list, oid;
    char number[300];
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (!list.n)
        return -2;
    if (show)
        fprintf (os_out, "%*s", indent, "");
    for (int first = 1; list.n; first = 0) {
        if (ok_take (&list, OK_OID, &oid) < 0 || oa_oid_number (oid, number, sizeof number) < 0)
            return -1;
        if (show)
            fprintf (os_out, "%s%s", first ? "" : ", ", oa_object (oid, OA_FULL, number, sizeof number));
    }
    return 0;
}

static int
ox_do_key_id (struct ok_der in, int indent, int show)
{
    struct ok_der id;
    if (ok_take (&in, OK_OCTETS, &id) < 0 || in.n)
        return -1;
    if (show) {
        fprintf (os_out, "%*s", indent, "");
        ox_hex_list (id.p, id.n, "%02X");
    }
    return 0;
}

struct ox_authority { struct ok_der id, issuer, serial; int has_id, has_issuer, has_serial; };

static int
ox_authority (struct ok_der in, struct ox_authority *a)
{
    struct ok_der list;
    memset (a, 0, sizeof *a);
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (list.n && list.p[0] == 0x80)
        a->has_id = !ok_take (&list, 0x80, &a->id);
    if (list.n && list.p[0] == 0xa1)
        a->has_issuer = !ok_take (&list, 0xa1, &a->issuer);
    if (list.n && list.p[0] == 0x82)
        a->has_serial = !ok_take (&list, 0x82, &a->serial);
    return list.n || (a->has_issuer && !ox_good_generals (a->issuer)) ? -1 : 0;
}

static int
ox_do_authority (struct ok_der in, int indent, int show)
{
    struct ox_authority a;
    struct ok_der body;
    if (ox_authority (in, &a) < 0)
        return -1;
    if (!a.has_id && !a.has_issuer && !a.has_serial)
        return -2;
    if (!show)
        return 0;
    int lines = 0, alone = !a.has_issuer && !a.has_serial;
    if (a.has_id) {
        fprintf (os_out, "%*s%s", indent, "", alone ? "" : "keyid:");
        ox_hex_list (a.id.p, a.id.n, "%02X");
        lines++;
    }
    while (a.has_issuer && a.issuer.n) {
        int tag = ok_next (&a.issuer, &body, NULL);
        fprintf (os_out, "%s%*s", lines++ ? "\n" : "", indent, "");
        ox_show_general (tag, body, 1);
    }
    if (a.has_serial) {
        fprintf (os_out, "%s%*sserial:", lines++ ? "\n" : "", indent, "");
        int zero = a.serial.n > 1 && !a.serial.p[0];
        ox_hex_list (a.serial.p + zero, a.serial.n - zero, "%02X");
    }
    return 0;
}

static int
ox_do_access (struct ok_der in, int indent, int show)
{
    struct ok_der list, one, oid, body;
    char number[300];
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (show && !list.n)
        fprintf (os_out, "%*s<EMPTY>\n", indent, "");
    for (int first = 1; list.n; first = 0) {
        if (ok_take (&list, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || oa_oid_number (oid, number, sizeof number) < 0)
            return -1;
        int tag = ok_next (&one, &body, NULL);
        if (tag < 0 || one.n || !ox_good_general (tag, body))
            return -1;
        if (show) {
            fprintf (os_out, "%s%*s%s - ", first ? "" : "\n", indent, "", oa_object (oid, OA_FULL, number, sizeof number));
            ox_show_general (tag, body, 1);
        }
    }
    return 0;
}

static void
ox_show_generals (struct ok_der list, int indent)
{
    struct ok_der body;
    for (int first = 1; list.n; first = 0) {
        int tag = ok_next (&list, &body, NULL);
        fprintf (os_out, "%s%*s", first ? "" : "\n", indent, "");
        ox_show_general (tag, body, 0);
    }
}

/* A DistributionPointName, NAME. */
static int
ox_do_point_name (struct ok_der name, int indent, int show)
{
    struct ok_der full;
    int tag = ok_next (&name, &full, NULL);
    if (name.n || (tag == 0xa0 ? !ox_good_generals (full) : tag != 0xa1))
        return -1;
    if (tag == 0xa1) {
        /* One set of a name, without its header. */
        struct ok_buf b = { 0 };
        struct ox_field *f;
        ok_put_tlv (&b, OA_SET, full.p, full.n);
        struct ok_der whole = { b.p, b.n };
        int n = ox_name_fields (whole, &f);
        free (f);
        if (n >= 0 && show) {
            fprintf (os_out, "%*sRelative Name:\n%*s", indent, "", indent + 2, "");
            ox_show_name (whole, OX_ONELINE, 0);
            fputc ('\n', os_out);
        }
        ok_free (&b);
        if (n < 0)
            return -1;
    } else if (show) {
        fprintf (os_out, "%*sFull Name:\n", indent, "");
        ox_show_generals (full, indent + 2);
        fputc ('\n', os_out);
    }
    return 0;
}

static int
ox_do_points (struct ok_der in, int indent, int show)
{
    struct ok_der list, one, name, reasons, issuer;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    for (int first = 1; list.n; first = 0) {
        if (ok_take (&list, OK_SEQUENCE, &one) < 0)
            return -1;
        if (show && !first)
            fputc ('\n', os_out);
        if (one.n && one.p[0] == 0xa0) {
            if (ok_take (&one, 0xa0, &name) < 0 || ox_do_point_name (name, indent, show) < 0)
                return -1;
        }
        if (one.n && one.p[0] == 0x81) {
            if (ok_take (&one, 0x81, &reasons) < 0 || !ox_good_bits (reasons))
                return -1;
            if (show) {
                fprintf (os_out, "%*sReasons:\n%*s", indent, "", indent + 2, "");
                if (!ox_show_bits (reasons, ox_reasons, 9, ", "))
                    fputs ("<EMPTY>", os_out);
                fputc ('\n', os_out);
            }
        }
        if (one.n && one.p[0] == 0xa2) {
            if (ok_take (&one, 0xa2, &issuer) < 0 || !ox_good_generals (issuer))
                return -1;
            if (show) {
                fprintf (os_out, "%*sCRL Issuer:\n", indent, "");
                ox_show_generals (issuer, indent + 2);
            }
        }
        if (one.n)
            return -1;
    }
    return 0;
}

/* Which certificates a revocation list is about. */
static int
ox_do_scope (struct ok_der in, int indent, int show)
{
    static const char *const only[] = { "Only User Certificates", "Only CA Certificates", NULL, "Indirect CRL", "Only Attribute Certificates" };
    struct ok_der list, x;
    int before = 0x9f, any = 0;
    struct ok_der some = { NULL, 0 };
    int yes[5] = { 0 };
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    while (list.n) {
        int tag = ok_next (&list, &x, NULL);
        if (tag == 0xa0 && before == 0x9f) {
            if (ox_do_point_name (x, indent, show) < 0)
                return -1;
            any = 1;
        } else if (tag < 0x81 || tag > 0x85 || (before != 0x9f && tag <= before) || (tag == 0x83 ? !ox_good_bits (x) : x.n != 1))
            return -1;
        else if (tag == 0x83)
            some = x;
        else
            any |= yes[tag - 0x81] = x.p[0] != 0;
        before = tag == 0xa0 ? 0x80 : tag;
    }
    if (!show)
        return 0;
    static const int order[] = { 0, 1, 3, 2, 4 };
    for (int i = 0; i < 5; i++) {
        if (order[i] == 2 && some.p) {
            fprintf (os_out, "%*sOnly Some Reasons:\n%*s", indent, "", indent + 2, "");
            if (!ox_show_bits (some, ox_reasons, 9, ", "))
                fputs ("<EMPTY>", os_out);
            fputc ('\n', os_out);
            any = 1;
        } else if (yes[order[i]])
            fprintf (os_out, "%*s%s\n", indent, "", only[order[i]]);
    }
    if (!any)
        fprintf (os_out, "%*s<EMPTY>\n", indent, "");
    return 0;
}

static int
ox_do_notice (struct ok_der in, int indent, int show)
{
    struct ok_der notice, reference, text, numbers, number;
    if (ok_take (&in, OK_SEQUENCE, &notice) < 0 || in.n)
        return -1;
    if (show)
        fprintf (os_out, "%*sUser Notice:\n", indent, "");
    if (notice.n && notice.p[0] == OK_SEQUENCE) {
        ok_take (&notice, OK_SEQUENCE, &reference);
        if (ox_width (ok_next (&reference, &text, NULL)) < 0 || ok_take (&reference, OK_SEQUENCE, &numbers) < 0 || reference.n)
            return -1;
        if (show) {
            fprintf (os_out, "%*sOrganization: ", indent + 2, "");
            fprintf (os_out, "%.*s", (int) text.n, text.p);
            struct ok_der look = numbers;
            fprintf (os_out, "\n%*sNumber%s: ", indent + 2, "", ok_next (&look, &number, NULL) >= 0 && look.n ? "s" : "");
        }
        for (int first = 1; numbers.n; first = 0) {
            long value;
            if (ok_take_small (&numbers, &value) < 0)
                return -1;
            if (show)
                fprintf (os_out, "%s%ld", first ? "" : ", ", value);
        }
        if (show)
            fputs (notice.n ? "\n" : "", os_out);
    }
    if (notice.n) {
        if (ox_width (ok_next (&notice, &text, NULL)) < 0 || notice.n)
            return -1;
        if (show) {
            fprintf (os_out, "%*sExplicit Text: ", indent + 2, "");
            fprintf (os_out, "%.*s", (int) text.n, text.p);
        }
    }
    return 0;
}

static int
ox_do_policies (struct ok_der in, int indent, int show)
{
    struct ok_der list, one, oid, qualifiers, q, kind, body;
    char number[300];
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    for (int first = 1; list.n; first = 0) {
        if (ok_take (&list, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || oa_oid_number (oid, number, sizeof number) < 0)
            return -1;
        if (show)
            fprintf (os_out, "%s%*sPolicy: %s", first ? "" : "\n", indent, "", oa_object (oid, OA_FULL, number, sizeof number));
        if (!one.n)
            continue;
        if (ok_take (&one, OK_SEQUENCE, &qualifiers) < 0 || one.n)
            return -1;
        while (qualifiers.n) {
            if (ok_take (&qualifiers, OK_SEQUENCE, &q) < 0 || ok_take (&q, OK_OID, &kind) < 0 ||
                oa_oid_number (kind, number, sizeof number) < 0)
                return -1;
            if (show)
                fputc ('\n', os_out);
            if (!strcmp (number, "1.3.6.1.5.5.7.2.1")) {
                if (ok_take (&q, OA_IA5, &body) < 0 || q.n)
                    return -1;
                if (show) {
                    fprintf (os_out, "%*sCPS: ", indent + 2, "");
                    fwrite (body.p, 1, body.n, os_out);
                }
            } else if (!strcmp (number, "1.3.6.1.5.5.7.2.2")) {
                if (ox_do_notice (q, indent + 2, show) < 0)
                    return -1;
            } else {
                if (ok_next (&q, &body, NULL) < 0 || q.n)
                    return -1;
                if (show)
                    fprintf (os_out, "%*sUnknown Qualifier: %s", indent + 4, "", oa_object (kind, OA_FULL, number, sizeof number));
            }
        }
    }
    return 0;
}

static int
ox_do_constraints (struct ok_der in, int indent, int show)
{
    struct ok_der list, tree, one, body;
    int lines = 0;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    for (int kind = 0; kind < 2; kind++) {
        if (!list.n || list.p[0] != 0xa0 + kind)
            continue;
        if (ok_take (&list, 0xa0 + kind, &tree) < 0)
            return -1;
        if (show && tree.n)
            fprintf (os_out, "%s%*s%s:", lines++ ? "\n" : "", indent, "", kind ? "Excluded" : "Permitted");
        while (tree.n) {
            if (ok_take (&tree, OK_SEQUENCE, &one) < 0)
                return -1;
            int tag = ok_next (&one, &body, NULL);
            if (tag < 0 || !ox_good_general (tag, body))
                return -1;
            if (!show)
                continue;
            fprintf (os_out, "\n%*s", indent + 2, "");
            if (tag != 0x87)
                ox_show_general (tag, body, 0);
            else if (body.n != 8 && body.n != 32)
                fputs ("IP Address:<invalid>", os_out);
            else {
                fputs ("IP:", os_out);
                ox_show_ip ((struct ok_der) { body.p, body.n / 2 });
                fputc ('/', os_out);
                ox_show_ip ((struct ok_der) { body.p + body.n / 2, body.n / 2 });
            }
        }
    }
    return list.n ? -1 : 0;
}

/* A whole number: decimal, or hexadecimal when it is long. */
static void
ox_show_decimal (struct ok_der x)
{
    mbedtls_mpi value;
    int minus = x.n && x.p[0] & 0x80;
    struct ok_buf b = { 0 };
    ok_put (&b, x.p, x.n);
    for (size_t i = x.n, carry = 1; minus && i-- > 0; carry >>= 8)
        b.p[i] = carry += (uint8_t) ~b.p[i];
    mbedtls_mpi_init (&value);
    if (!mbedtls_mpi_read_binary (&value, b.p, b.n)) {
        fputs (minus ? "-" : "", os_out);
        size_t bits = mbedtls_mpi_bitlen (&value);
        if (bits >= 128)
            fputs ((bits + 3) / 4 % 2 ? "0x0" : "0x", os_out);
        os_number_print (&value, bits < 128 ? 10 : 16, os_out);
    }
    mbedtls_mpi_free (&value);
    ok_free (&b);
}

static int
ox_do_number (struct ok_der in, int indent, int show)
{
    struct ok_der x;
    if (ok_take (&in, OK_INTEGER, &x) < 0 || in.n || !ox_good_integer (x))
        return -1;
    if (show) {
        fprintf (os_out, "%*s", indent, "");
        ox_show_decimal (x);
    }
    return 0;
}

static int
ox_do_policy_limits (struct ok_der in, int indent, int show)
{
    static const char *const names[] = { "Require Explicit Policy", "Inhibit Policy Mapping" };
    struct ok_der list, x;
    int shown = 0;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    for (int i = 0; i < 2; i++) {
        if (!list.n || list.p[0] != 0x80 + i)
            continue;
        if (ok_take (&list, 0x80 + i, &x) < 0 || !ox_good_integer (x))
            return -1;
        if (show) {
            fprintf (os_out, "%*s%s%s:", shown ? 0 : indent, "", shown ? ", " : "", names[i]);
            ox_show_decimal (x);
        }
        shown++;
    }
    return list.n || !shown ? -1 : 0;
}

static int
ox_do_mappings (struct ok_der in, int indent, int show)
{
    struct ok_der list, one, a, b;
    char x[300], y[300];
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (show)
        fprintf (os_out, "%*s%s", indent, "", list.n ? "" : "<EMPTY>\n");
    for (int first = 1; list.n; first = 0) {
        if (ok_take (&list, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &a) < 0 || ok_take (&one, OK_OID, &b) < 0 || one.n ||
            oa_oid_number (a, x, sizeof x) < 0 || oa_oid_number (b, y, sizeof y) < 0)
            return -1;
        if (show)
            fprintf (os_out, "%s%s:%s", first ? "" : ", ", oa_object (a, OA_FULL, x, sizeof x), oa_object (b, OA_FULL, y, sizeof y));
    }
    return 0;
}

static int
ox_do_features (struct ok_der in, int indent, int show)
{
    struct ok_der list;
    long value;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (show)
        fprintf (os_out, "%*s%s", indent, "", list.n ? "" : "<EMPTY>\n");
    for (int first = 1; list.n; first = 0) {
        if (ok_take_small (&list, &value) < 0)
            return -1;
        if (!show)
            continue;
        fputs (first ? "" : ", ", os_out);
        if (value == 5 || value == 17)
            fputs (value == 5 ? "status_request" : "status_request_v2", os_out);
        else
            fprintf (os_out, "%ld", value);
    }
    return 0;
}

static int
ox_do_ia5 (struct ok_der in, int indent, int show)
{
    struct ok_der text;
    if (ok_take (&in, OA_IA5, &text) < 0 || in.n)
        return -1;
    if (show) {
        fprintf (os_out, "%*s", indent, "");
        ox_show_text (text);
    }
    return 0;
}

/* Of an entry of a revocation list. */
static int
ox_do_hold (struct ok_der in, int indent, int show)
{
    struct ok_der oid;
    char number[300];
    if (ok_take (&in, OK_OID, &oid) < 0 || in.n || !oid.n)
        return -1;
    if (show)
        fprintf (os_out, "%*s%s", indent, "", oa_object (oid, OA_FULL, number, sizeof number));
    return 0;
}

static int
ox_do_since (struct ok_der in, int indent, int show)
{
    struct ox_time t;
    if (!in.n || in.p[0] != OA_GENTIME || ox_take_time (&in, &t) < 0 || in.n)
        return -1;
    if (show) {
        fprintf (os_out, "%*s", indent, "");
        ox_show_time (&t, 0);
    }
    return 0;
}

static int
ox_do_nothing (struct ok_der in, int indent, int show)
{
    struct ok_der body;
    (void) indent, (void) show;
    return ok_take (&in, OK_NULL, &body) < 0 || in.n || body.n ? -1 : 0;
}

static int
ox_do_poison (struct ok_der in, int indent, int show)
{
    if (show)
        fprintf (os_out, "%*sNULL", indent, "");
    return ox_do_nothing (in, indent, show);
}

static int
ox_do_period (struct ok_der in, int indent, int show)
{
    struct ok_der list;
    struct ox_time t = { .tag = OA_GENTIME };
    struct tm tm;
    if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n)
        return -1;
    if (show)
        fprintf (os_out, "%*s", indent, "");
    for (int i = 0, shown = 0; i < 2; i++) {
        if (!list.n || list.p[0] != 0x80 + i)
            continue;
        if (ok_take (&list, 0x80 + i, &t.body) < 0 || ox_time_parse (&t, &tm, NULL) < 0)
            return -1;
        if (show) {
            fprintf (os_out, "%s%s: ", shown++ ? ", " : "", i ? "Not After" : "Not Before");
            ox_show_time (&t, 0);
        }
    }
    return list.n ? -1 : 0;
}

/* Bytes over several lines of 16. */
static void
ox_hex_lines (struct ok_der data, int indent)
{
    for (size_t i = 0; i < data.n; i++) {
        if (i)
            fputc (':', os_out);
        if (i && i % 16 == 0)
            fprintf (os_out, "\n%*s", indent, "");
        fprintf (os_out, "%02X", data.p[i]);
    }
}

/* Signed certificate timestamps, RFC 6962. */
static int
ox_do_timestamps (struct ok_der in, int indent, int show)
{
    struct ok_der list;
    if (ok_take (&in, OK_OCTETS, &list) < 0 || in.n || list.n < 2 || (size_t) (list.p[0] << 8 | list.p[1]) != list.n - 2)
        return -1;
    list.p += 2, list.n -= 2;
    for (int first = 1; list.n; first = 0) {
        size_t n = list.n < 2 ? 0 : list.p[0] << 8 | list.p[1];
        if (!n || n > list.n - 2)
            return -1;
        struct ok_der one = { list.p + 2, n };
        list.p += 2 + n, list.n -= 2 + n;
        if (one.p[0]) {
            if (show)
                fprintf (os_out, "%s%*sSigned Certificate Timestamp:\n%*sVersion   : unknown", first ? "" : "\n", indent, "", indent + 4, "");
            continue;
        }
        if (one.n < 47)
            return -1;
        size_t n_ext = one.p[41] << 8 | one.p[42];
        if (n_ext > one.n - 47)
            return -1;
        const uint8_t *sig = one.p + 43 + n_ext;
        size_t n_sig = sig[2] << 8 | sig[3];
        if (43 + n_ext + 4 + n_sig != one.n)
            return -1;
        if (!show)
            continue;
        uint64_t when = 0;
        for (int i = 0; i < 8; i++)
            when = when << 8 | one.p[33 + i];
        time_t seconds = when / 1000;
        struct tm tm;
        int in4 = indent + 4, in16 = indent + 16;
        fprintf (os_out, "%s%*sSigned Certificate Timestamp:\n%*sVersion   : v1 (0x0)\n%*sLog ID    : ", first ? "" : "\n", indent, "",
                 in4, "", in4, "");
        ox_hex_lines ((struct ok_der) { one.p + 1, 32 }, in16);
        fprintf (os_out, "\n%*sTimestamp : ", in4, "");
        if (when >> 53 || !gmtime_r (&seconds, &tm) || tm.tm_year > 8099)
            fputs ("Bad time value", os_out);
        else
            fprintf (os_out, "%.3s %2d %02d:%02d:%02d.%03d %d GMT", &"JanFebMarAprMayJunJulAugSepOctNovDec"[3 * tm.tm_mon], tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec, (int) (when % 1000), tm.tm_year + 1900);
        fprintf (os_out, "\n%*sExtensions: ", in4, "");
        if (n_ext)
            ox_hex_lines ((struct ok_der) { one.p + 43, n_ext }, in16);
        else
            fputs ("none", os_out);
        fprintf (os_out, "\n%*sSignature : ", in4, "");
        if (sig[0] == 4 && (sig[1] == 3 || sig[1] == 1))
            fputs (sig[1] == 3 ? "ecdsa-with-SHA256" : "sha256WithRSAEncryption", os_out);
        else
            fprintf (os_out, "%02X%02X", sig[0], sig[1]);
        fprintf (os_out, "\n%*s", in16, "");
        ox_hex_lines ((struct ok_der) { sig + 4, n_sig }, in16);
    }
    return 0;
}

static const struct { const char *number; ox_shower *run; } ox_showers[] = {
    { "2.5.29.14", ox_do_key_id }, { "2.5.29.15", ox_do_usage }, { "2.5.29.16", ox_do_period }, { "2.5.29.17", ox_do_names },
    { "2.5.29.18", ox_do_names }, { "2.5.29.19", ox_do_basic }, { "2.5.29.20", ox_do_number },
    { "2.5.29.23", ox_do_hold }, { "2.5.29.24", ox_do_since }, { "2.5.29.27", ox_do_number },
    { "2.5.29.28", ox_do_scope }, { "2.5.29.29", ox_do_names }, { "2.5.29.30", ox_do_constraints }, { "2.5.29.31", ox_do_points }, { "2.5.29.32", ox_do_policies }, { "2.5.29.33", ox_do_mappings },
    { "2.5.29.35", ox_do_authority }, { "2.5.29.36", ox_do_policy_limits }, { "2.5.29.37", ox_do_purposes }, { "2.5.29.46", ox_do_points },
    { "2.5.29.54", ox_do_number }, { "1.3.6.1.5.5.7.1.1", ox_do_access }, { "1.3.6.1.5.5.7.1.11", ox_do_access },
    { "1.3.6.1.5.5.7.1.24", ox_do_features }, { "1.3.6.1.5.5.7.48.1.5", ox_do_nothing }, { "1.3.6.1.4.1.11129.2.4.2", ox_do_timestamps },
    { "1.3.6.1.4.1.11129.2.4.3", ox_do_poison },
    { "2.16.840.1.113730.1.1", ox_do_ns_type }, { "2.16.840.1.113730.1.2", ox_do_ia5 }, { "2.16.840.1.113730.1.3", ox_do_ia5 },
    { "2.16.840.1.113730.1.4", ox_do_ia5 }, { "2.16.840.1.113730.1.7", ox_do_ia5 }, { "2.16.840.1.113730.1.8", ox_do_ia5 },
    { "2.16.840.1.113730.1.12", ox_do_ia5 }, { "2.16.840.1.113730.1.13", ox_do_ia5 }, { NULL, NULL }
};

enum { OX_EXT_RAW, OX_EXT_ERROR, OX_EXT_PARSE, OX_EXT_DUMP };

/* One extension: its name and what it says. */
static void
ox_show_ext (const struct ox_ext *e, int indent, int odd)
{
    char number[300];
    ox_shower *run = NULL;
    fprintf (os_out, "%*s%s: %s\n", indent, "", oa_object (e->oid, OA_FULL, number, sizeof number), e->critical ? "critical" : "");
    for (int i = 0; ox_showers[i].number && !run; i++)
        if (!strcmp (ox_showers[i].number, e->number))
            run = ox_showers[i].run;
    indent += 4;
    int wrong = run ? run (e->value, indent, 0) : -1;
    if (wrong == -2)                    /* good, but with nothing to show */
        odd = 0;
    if (!wrong) {
        run (e->value, indent, 1);
        fputc ('\n', os_out);
        return;
    }
    if (odd == OX_EXT_ERROR)
        fprintf (os_out, "%*s%s", indent, "", run ? "<Parse Error>" : "<Not Supported>");
    else if (odd == OX_EXT_DUMP)
        ok_dump (e->value.p, e->value.n, indent);
    else {
        struct oa_view view = { e->value.p, 1, -1 };
        if (odd != OX_EXT_PARSE || !oa_parse (&view, e->value.p, e->value.p + e->value.n, 0, 0)) {
            fprintf (os_out, "%*s", indent, "");
            ox_show_plain (e->value);
        }
    }
    fputc ('\n', os_out);
}

/* ---- the text form ---- */

enum { OX_NO_HEADER = 1, OX_NO_VERSION = 2, OX_NO_SERIAL = 4, OX_NO_SIGNAME = 8, OX_NO_ISSUER = 0x10, OX_NO_VALIDITY = 0x20,
       OX_NO_SUBJECT = 0x40, OX_NO_PUBKEY = 0x80, OX_NO_EXTENSIONS = 0x100, OX_NO_SIGDUMP = 0x200, OX_NO_AUX = 0x400,
       OX_NO_ATTRIBUTES = 0x800, OX_ODD = 0x3000, OX_ODD_SHIFT = 12 };

static int
ox_cert_flags (const char *text, unsigned long *flags)
{
    static const struct ox_word words[] = {
        { "compatible", 0, ~0ul }, { "ca_default", OX_NO_ISSUER | OX_NO_PUBKEY | OX_NO_HEADER | OX_NO_VERSION, ~0ul },
        { "no_header", OX_NO_HEADER, 0 }, { "no_version", OX_NO_VERSION, 0 }, { "no_serial", OX_NO_SERIAL, 0 },
        { "no_signame", OX_NO_SIGNAME, 0 }, { "no_validity", OX_NO_VALIDITY, 0 }, { "no_subject", OX_NO_SUBJECT, 0 },
        { "no_issuer", OX_NO_ISSUER, 0 }, { "no_pubkey", OX_NO_PUBKEY, 0 }, { "no_extensions", OX_NO_EXTENSIONS, 0 },
        { "no_sigdump", OX_NO_SIGDUMP, 0 }, { "no_aux", OX_NO_AUX, 0 }, { "no_attributes", OX_NO_ATTRIBUTES, 0 },
        { "ext_default", 0, OX_ODD }, { "ext_error", OX_EXT_ERROR << OX_ODD_SHIFT, OX_ODD },
        { "ext_parse", OX_EXT_PARSE << OX_ODD_SHIFT, OX_ODD }, { "ext_dump", OX_EXT_DUMP << OX_ODD_SHIFT, OX_ODD }, { NULL, 0, 0 }
    };
    return ox_flags (text, words, flags) < 0 ? -1 : 0;
}

#define OX_OID_PSS "1.2.840.113549.1.1.10"

/* The parameters of RSA-PSS. */
struct ox_pss { const struct on_name *hash, *mask, *mask_hash; char hash_oid[80], mask_oid[80], mask_hash_oid[80];
                long salt, trailer; int has_salt, has_trailer, has_hash, has_mask; };

static int
ox_pss_hash (struct ok_der list, char *number, size_t size)
{
    struct ok_der body, oid;
    return ok_take (&list, OK_SEQUENCE, &body) < 0 || list.n || ok_take (&body, OK_OID, &oid) < 0 ? -1 : oa_oid_number (oid, number, size);
}

static int
ox_pss_read (struct ok_der parameters, struct ox_pss *p)
{
    struct ok_der list, x, body, oid;
    memset (p, 0, sizeof *p);
    p->salt = 20;
    p->trailer = 1;
    strcpy (p->hash_oid, "1.3.14.3.2.26");
    strcpy (p->mask_hash_oid, "1.3.14.3.2.26");
    strcpy (p->mask_oid, "1.2.840.113549.1.1.8");
    if (ok_take (&parameters, OK_SEQUENCE, &list) < 0 || parameters.n)
        return -1;
    if (list.n && list.p[0] == 0xa0) {
        if (ok_take (&list, 0xa0, &x) < 0 || ox_pss_hash (x, p->hash_oid, sizeof p->hash_oid) < 0)
            return -1;
        p->has_hash = 1;
    }
    if (list.n && list.p[0] == 0xa1) {
        if (ok_take (&list, 0xa1, &x) < 0 || ok_take (&x, OK_SEQUENCE, &body) < 0 || x.n || ok_take (&body, OK_OID, &oid) < 0 ||
            oa_oid_number (oid, p->mask_oid, sizeof p->mask_oid) < 0 || ox_pss_hash (body, p->mask_hash_oid, sizeof p->mask_hash_oid) < 0)
            return -1;
        p->has_mask = 1;
    }
    if (list.n && list.p[0] == 0xa2) {
        if (ok_take (&list, 0xa2, &x) < 0 || ok_take_small (&x, &p->salt) < 0 || x.n)
            return -1;
        p->has_salt = 1;
    }
    if (list.n && list.p[0] == 0xa3) {
        if (ok_take (&list, 0xa3, &x) < 0 || ok_take_small (&x, &p->trailer) < 0 || x.n)
            return -1;
        p->has_trailer = 1;
    }
    return list.n ? -1 : 0;
}

static const char *
ox_full_name (const char *number)
{
    const struct on_name *o = oa_find_number (number);
    return !o ? number : o->full ? o->full : o->brief;
}

/* What a signature algorithm is, and its parameters when they matter. */
static int
ox_algorithm (struct ok_der algorithm, char *number, size_t size, struct ok_der *parameters)
{
    struct ok_der body, oid;
    ok_take (&algorithm, OK_SEQUENCE, &body);
    ok_take (&body, OK_OID, &oid);
    *parameters = body;
    return oa_oid_number (oid, number, size);
}

static void
ox_show_pss (struct ok_der parameters)
{
    struct ox_pss p;
    if (ox_pss_read (parameters, &p) < 0) {
        fprintf (os_out, "%s (INVALID PSS PARAMETERS)\n", parameters.n ? "" : "");
        return;
    }
    fprintf (os_out, "        \n        Hash Algorithm: %s%s\n", ox_full_name (p.hash_oid), p.has_hash ? "" : " (default)");
    fprintf (os_out, "        Mask Algorithm: %s with %s%s\n", ox_full_name (p.mask_oid), ox_full_name (p.mask_hash_oid),
             p.has_mask ? "" : " (default)");
    fprintf (os_out, "         Salt Length: 0x%02lX%s\n", p.salt, p.has_salt ? "" : " (default)");
    fprintf (os_out, "        Trailer Field: 0x%02lX%s\n", p.trailer, p.has_trailer ? "" : " (default)");
}

/* The signature with its algorithm, as at the end of a certificate. */
static void
ox_show_signature (const struct ox_cert *c)
{
    char number[300];
    struct ok_der parameters;
    ox_algorithm (c->algorithm, number, sizeof number, &parameters);
    fprintf (os_out, "    Signature Algorithm: %s\n    Signature Value:", ox_full_name (number));
    if (!strcmp (number, OX_OID_PSS))
        ox_show_pss (parameters);
    else
        fputc ('\n', os_out);
    for (size_t i = 0; i < c->signature.n; i++)
        fprintf (os_out, "%*s%02x%s", i % 18 ? 0 : 8, "", c->signature.p[i], i + 1 == c->signature.n ? "" : i % 18 == 17 ? ":\n" : ":");
    fputc ('\n', os_out);
}

static void
ox_show_key (const struct ox_cert *c)
{
    struct ok_der body = c->spki, inner, algorithm, oid;
    char number[300];
    ok_next (&body, &inner, NULL);
    ok_take (&inner, OK_SEQUENCE, &algorithm);
    ok_take (&algorithm, OK_OID, &oid);
    fprintf (os_out, "        Subject Public Key Info:\n            Public Key Algorithm: %s\n",
             oa_object (oid, OA_FULL, number, sizeof number));
    if (c->has_key)
        ok_show (&c->key, 0, 16);
    else
        fputs ("            Unable to load Public Key\n", os_out);
}

static void
ox_show_titled (const char *title, struct ok_der name, unsigned long flags)
{
    int lines = (flags & OX_SEP) == OX_LINES;
    fprintf (os_out, "        %s:%s", title, lines ? "\n" : " ");
    if (flags)
        ox_show_name (name, flags, lines ? 12 : 0);
    else {
        struct ox_field *f;
        int n = ox_name_fields (name, &f);
        ox_show_spaced (f, n);
        free (f);
    }
    fputc ('\n', os_out);
}

/* Is E one of the extensions that LIST names? */
static int
ox_in_names (const struct ox_ext *e, const char *list)
{
    for (const char *p = list; *p;) {
        size_t n = strcspn (p, ",");
        char name[200];
        snprintf (name, sizeof name, "%.*s", (int) (n < 199 ? n : 199), p);
        const struct on_name *o = oa_find_name (name);
        if (o && !strcmp (o->brief, name) && !strcmp (o->oid, e->number))
            return 1;
        p += n + (p[n] == ',');
    }
    return 0;
}

static const char *ox_wanted;           /* the names of -ext of x509: only these are shown */

static void
ox_show_extensions (const struct ox_cert *c, const char *title, int indent, unsigned long flags)
{
    int n = 0;
    for (int i = 0; i < c->n_ext; i++)
        n += !ox_wanted || ox_in_names (&c->ext[i], ox_wanted);
    if (!n)
        return;
    if (title)
        fprintf (os_out, "%*s%s:\n", indent, "", title);
    for (int i = 0; i < c->n_ext; i++)
        if (!ox_wanted || ox_in_names (&c->ext[i], ox_wanted))
            ox_show_ext (&c->ext[i], indent + (title ? 4 : 0), (flags & OX_ODD) >> OX_ODD_SHIFT);
}

static void
ox_show_uses (const char *title, int has, struct ok_der list)
{
    struct ok_der oid;
    char number[300];
    if (!has) {
        fprintf (os_out, "No %s Uses.\n", title);
        return;
    }
    fprintf (os_out, "%s Uses:\n  ", title);
    for (int i = 0; list.n && !ok_take (&list, OK_OID, &oid); i++) {
        oa_oid_number (oid, number, sizeof number);
        fprintf (os_out, "%s%s", i ? ", " : "", ox_full_name (number));
    }
    fputc ('\n', os_out);
}

static void
ox_show_aux (const struct ox_cert *c)
{
    struct ox_aux a;
    if (!c->aux.n || ox_aux_read ((struct ok_der) { c->aux.p, c->aux.n }, &a) < 0)
        return;
    ox_show_uses ("Trusted", a.has_trust, a.trust);
    ox_show_uses ("Rejected", a.has_reject, a.reject);
    if (a.has_alias)
        fprintf (os_out, "Alias: %.*s\n", (int) a.alias.n, (const char *) a.alias.p);
    if (a.has_id) {
        fputs ("Key Id: ", os_out);
        ox_hex_list (a.id.p, a.id.n, "%02X");
        fputc ('\n', os_out);
    }
}

static void
ox_show_cert (const struct ox_cert *c, unsigned long names, unsigned long flags)
{
    char number[300];
    struct ok_der parameters;
    if (!(flags & OX_NO_HEADER))
        fputs ("Certificate:\n    Data:\n", os_out);
    if (!(flags & OX_NO_VERSION)) {
        if (c->version >= 0 && c->version <= 2)
            fprintf (os_out, "        Version: %ld (0x%lx)\n", c->version + 1, c->version);
        else
            fprintf (os_out, "        Version: Unknown (%ld)\n", c->version);
    }
    if (!(flags & OX_NO_SERIAL)) {
        fputs ("        Serial Number:", os_out);
        int minus = c->serial.p[0] >> 7;
        struct ok_buf b = { 0 };
        ok_put (&b, c->serial.p, c->serial.n);
        for (size_t i = b.n, carry = 1; minus && i-- > 0; carry >>= 8)
            b.p[i] = carry += (uint8_t) ~b.p[i];
        size_t skip = 0;
        while (skip + 1 < b.n && !b.p[skip])
            skip++;
        if (b.n - skip < 8 || (b.n - skip == 8 && b.p[skip] < 0x80)) {
            unsigned long long value = 0;
            for (size_t i = skip; i < b.n; i++)
                value = value << 8 | b.p[i];
            fprintf (os_out, " %s%llu (%s0x%llx)\n", minus ? "-" : "", value, minus ? "-" : "", value);
        } else {
            fprintf (os_out, "\n            %s", minus ? " (Negative)" : "");
            ox_hex_list (b.p + skip, b.n - skip, "%02x");
            fputc ('\n', os_out);
        }
        ok_free (&b);
    }
    if (!(flags & OX_NO_SIGNAME)) {
        ox_algorithm (c->inner, number, sizeof number, &parameters);
        fprintf (os_out, "        Signature Algorithm: %s", ox_full_name (number));
        if (!strcmp (number, OX_OID_PSS))
            ox_show_pss (parameters);
        else
            fputc ('\n', os_out);
    }
    if (!(flags & OX_NO_ISSUER))
        ox_show_titled ("Issuer", c->issuer, names);
    if (!(flags & OX_NO_VALIDITY)) {
        fputs ("        Validity\n            Not Before: ", os_out);
        ox_show_time (&c->from, 0);
        fputs ("\n            Not After : ", os_out);
        ox_show_time (&c->until, 0);
        fputc ('\n', os_out);
    }
    if (!(flags & OX_NO_SUBJECT))
        ox_show_titled ("Subject", c->subject, names);
    if (!(flags & OX_NO_PUBKEY))
        ox_show_key (c);
    if (!(flags & OX_NO_EXTENSIONS))
        ox_show_extensions (c, "X509v3 extensions", 8, flags);
    if (!(flags & OX_NO_SIGDUMP))
        ox_show_signature (c);
    if (!(flags & OX_NO_AUX))
        ox_show_aux (c);
}

/* ---- files of certificates ---- */

static int
ox_is_cert_label (const char *label)
{
    return !strcmp (label, "CERTIFICATE") || !strcmp (label, "X509 CERTIFICATE") || !strcmp (label, "TRUSTED CERTIFICATE");
}

struct ox_list { struct ox_cert *c; int n; };

static void
ox_list_free (struct ox_list *l)
{
    for (int i = 0; i < l->n; i++)
        ox_free (&l->c[i]);
    free (l->c);
    memset (l, 0, sizeof *l);
}

/* Where x509 has the password from, for a PKCS#12 file. */
static const char *ox_password;

/* Add the certificates in F to L, at most MOST of them. -1 after a failure to
   read. */
static int
ox_read_certs (FILE *f, int form, int most, struct ox_list *l)
{
    struct ok_buf all = { 0 };
    struct ox_cert c;
    int before = l->n;
    if (ok_read_all (f, &all) < 0) {
        ok_free (&all);
        return -1;
    }
    if (form != OF_DER) {
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int found;
        while (l->n - before < most && (found = ok_next_pem (&at, end, &block)) != 0) {
            if (found > 0 && ox_is_cert_label (block.label) &&
                !ox_cert_parse (&c, block.der.p, block.der.n, *block.label == 'T' ? 2 : 0)) {
                l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
                l->c[l->n++] = c;
            }
            ok_free (&block.der);
        }
    }
    if (l->n == before && form != OF_PEM && !ox_cert_parse (&c, all.p, all.n, 1)) {
        l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
        l->c[l->n++] = c;
    }
    if (l->n == before && form != OF_PEM && all.n) {
        struct ox_list found = { 0 };
        char *password = ox_password ? savestring (ox_password) : NULL;
        if (op_unpack (&all, &password, NULL, &found) > 0)
            for (int i = 0; i < found.n && i < most; i++) {
                l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
                l->c[l->n++] = found.c[i];
                memset (&found.c[i], 0, sizeof found.c[i]);
            }
        ox_list_free (&found);
        free (password);
    }
    ok_free (&all);
    return l->n - before;
}

/* Read one certificate, or as many as there are. WHAT is for the messages.
   "-" is the name of a file here. */
static int
ox_load (const char *name, int form, int most, const char *what, struct ox_list *l)
{
    int standard = !name;
    const char *shown = standard ? "<stdin>" : name;
    if (!standard && !strncmp (name, "file:", 5))
        name += 5;
    FILE *f = standard ? stdin : fopen (name, "rb");
    if (!f) {
        fprintf (stderr, "Could not open file or uri for loading %s from %s: %s\n", what, shown, strerror (errno));
        return -1;
    }
    int n = ox_read_certs (f, form, most, l);
    if (!standard)
        fclose (f);
    if (n > 0)
        return 0;
    fprintf (stderr, "Could not find %s from %s\n", what, shown);
    return -1;
}

#endif
