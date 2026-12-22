/* SPDX-License-Identifier: MIT */
/* Certificate revocation lists of the openssl builtin, RFC 5280. Read with
   the ASN.1 reader already in this program. The CRL parser of mbed TLS is
   not used. An option this program does not implement is an error, including
   one that would change how a signature is checked. */
#ifndef OPENSSL_CRL_H
#define OPENSSL_CRL_H

enum { OL_MAX_FILE = 8 * 1024 * 1024, OL_MAX_REVOKED = 100000, OL_MAX_EXT = 64, OL_MAX_CERTS = 4096 };

enum { OCL_IN = 10, OCL_INFORM, OCL_OUT, OCL_OUTFORM, OCL_NAMEOPT, OCL_DATEOPT, OCL_CAFILE, OCL_VERIFY, OCL_NOOUT, OCL_TEXT,
       OCL_ISSUER, OCL_NUMBER, OCL_HASH, OCL_HASH_OLD, OCL_LAST, OCL_NEXT, OCL_FINGER };

struct ol_revoked {
    struct ok_der serial;
    struct ox_time when;
    struct ox_ext *ext;
    int n_ext;
};

struct ol_crl {
    struct ok_buf der;
    struct ok_der tbs, tbs_alg, algorithm, issuer, issuer_all, signature;
    struct ox_time last, next;
    long version;
    int has_next;
    struct ox_ext *ext;
    int n_ext;
    struct ol_revoked *revoked;
    int n_revoked;
};

static void
ol_free (struct ol_crl *c)
{
    for (int i = 0; i < c->n_revoked; i++)
        free (c->revoked[i].ext);
    free (c->revoked);
    free (c->ext);
    ok_free (&c->der);
    memset (c, 0, sizeof *c);
}

/* Bytes of an integer as OpenSSL prints them: two hex digits each, and a
   break before every 35th byte. A negative value is a minus and its
   magnitude, without a leading zero unless that leaves nothing. */
static void
ol_hex_bytes (const uint8_t *p, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    if (!n) {
        fputs ("00", os_out);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (i && i % 35 == 0)
            fputs ("\\\n", os_out);
        fputc (hex[p[i] >> 4], os_out);
        fputc (hex[p[i] & 0x0f], os_out);
    }
}

static void
ol_show_integer (struct ok_der x)
{
    int minus = x.n && x.p[0] & 0x80;
    struct ok_buf b = { 0 };
    if (!minus) {
        int zero = x.n > 1 && !x.p[0];      /* only there to keep the sign */
        ol_hex_bytes (x.p + zero, x.n - zero);
        return;
    }
    ok_put (&b, x.p, x.n);
    size_t carry = 1;
    for (size_t i = b.n; i-- > 0; carry >>= 8)
        b.p[i] = carry += (uint8_t) ~b.p[i];
    size_t skip = 0;
    while (skip + 1 < b.n && !b.p[skip])
        skip++;
    fputc ('-', os_out);
    ol_hex_bytes (b.p + skip, b.n - skip);
    ok_free (&b);
}

/* Extensions, at most OL_MAX_EXT of them. The caller frees C->ext on failure. */
static int
ol_take_exts (struct ok_der list, struct ox_cert *c)
{
    struct ok_der look = list;
    int n = 0;
    while (look.n) {
        struct ok_der one;
        if (ok_take (&look, OK_SEQUENCE, &one) < 0 || ++n > OL_MAX_EXT)
            return -1;
    }
    return ox_take_extensions (list, c);
}

/* Read one list from the start of N bytes. Bytes after that list may stay,
   and are not kept: a fingerprint is of the list alone. */
static int
ol_parse (struct ol_crl *c, const uint8_t *data, size_t n)
{
    memset (c, 0, sizeof *c);
    ok_put (&c->der, data, n);
    struct ok_der in = { c->der.p, c->der.n }, body, all, tbs;
    struct ox_cert signed_by = { 0 };
    if (ok_next (&in, &body, &all) != OK_SEQUENCE)
        goto bad;
    c->der.n = all.n;
    if (!body.n || body.p[0] != OK_SEQUENCE || ok_next (&body, &tbs, &c->tbs) != OK_SEQUENCE ||
        ox_take_signature (&body, &signed_by) < 0)
        goto bad;
    c->algorithm = signed_by.algorithm;
    c->signature = signed_by.signature;
    if (tbs.n && tbs.p[0] == OK_INTEGER) {
        struct ok_der ver;
        if (ok_take (&tbs, OK_INTEGER, &ver) < 0 || !ox_good_integer (ver))
            goto bad;
        if (ver.p[0] & 0x80 || ver.n > sizeof (long))
            c->version = -1;
        else
            for (size_t i = 0; i < ver.n; i++)
                c->version = c->version << 8 | ver.p[i];
    }
    if (ox_take_algorithm (&tbs, &c->tbs_alg) < 0 || ox_take_name (&tbs, &c->issuer, &c->issuer_all) < 0 ||
        ox_take_time (&tbs, &c->last) < 0)
        goto bad;
    if (tbs.n && (tbs.p[0] == OA_UTCTIME || tbs.p[0] == OA_GENTIME)) {
        if (ox_take_time (&tbs, &c->next) < 0)
            goto bad;
        c->has_next = 1;
    }
    if (tbs.n && tbs.p[0] == OK_SEQUENCE) {
        struct ok_der list;
        if (ok_take (&tbs, OK_SEQUENCE, &list) < 0)
            goto bad;
        while (list.n) {
            struct ok_der one;
            struct ox_cert held = { 0 };
            if (c->n_revoked >= OL_MAX_REVOKED || ok_take (&list, OK_SEQUENCE, &one) < 0)
                goto bad;
            c->revoked = xrealloc (c->revoked, (c->n_revoked + 1) * sizeof *c->revoked);
            struct ol_revoked *e = &c->revoked[c->n_revoked];
            memset (e, 0, sizeof *e);
            if (ok_take (&one, OK_INTEGER, &e->serial) < 0 || !ox_good_integer (e->serial) || ox_take_time (&one, &e->when) < 0)
                goto bad;
            if (one.n) {
                struct ok_der exts;
                if (one.p[0] != OK_SEQUENCE || ok_take (&one, OK_SEQUENCE, &exts) < 0 || one.n || ol_take_exts (exts, &held) < 0) {
                    free (held.ext);
                    goto bad;
                }
                e->ext = held.ext;
                e->n_ext = held.n_ext;
            }
            c->n_revoked++;
        }
    }
    if (tbs.n && tbs.p[0] == 0xa0) {
        struct ok_der x, inner;
        struct ox_cert held = { 0 };
        if (ok_take (&tbs, 0xa0, &x) < 0 || ok_take (&x, OK_SEQUENCE, &inner) < 0 || x.n || ol_take_exts (inner, &held) < 0 ||
            tbs.n) {
            free (held.ext);
            goto bad;
        }
        c->ext = held.ext;
        c->n_ext = held.n_ext;
    } else if (tbs.n)
        goto bad;
    return 0;
bad:
    ol_free (c);
    return -1;
}

/* Read at most one byte past the limit, so a huge file stops there. */
static int
ol_read_capped (FILE *f, struct ok_buf *b)
{
    while (b->n <= OL_MAX_FILE) {
        size_t room = OL_MAX_FILE + 1 - b->n;
        if (room > 65536)
            room = 65536;
        ok_room (b, room);
        size_t got = fread (b->p + b->n, 1, room, f);
        b->n += got;
        if (got < room)
            break;
    }
    if (ferror (f))
        return -1;
    if (b->n > OL_MAX_FILE) {
        fputs ("crl: file is too large\n", stderr);
        return -2;
    }
    return 0;
}

/* 0 when a list was read. -in with the name "-" is that file, not standard
   input; standard input is the default when no name is given. */
static int
ol_load (const char *name, int form, struct ol_crl *c)
{
    int standard = !name;
    const char *shown = standard ? "<stdin>" : name;
    FILE *f = standard ? stdin : fopen (name, "rb");
    if (!f) {
        fprintf (stderr, "Could not open file or uri for loading CRL from %s: %s\n", shown, strerror (errno));
        return -1;
    }
    struct ok_buf all = { 0 };
    int status = ol_read_capped (f, &all);
    if (!standard)
        fclose (f);
    if (status < 0) {
        ok_free (&all);
        if (status == -1)
            fprintf (stderr, "Could not find CRL from %s\n", shown);
        return -1;
    }
    int found = 0, bad = 0;
    if (form != OF_DER) {
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int got;
        while (!found && !bad && (got = ok_next_pem (&at, end, &block)) != 0) {
            if (got < 0)
                bad = 1;
            else if (!strcmp (block.label, "X509 CRL") && ol_parse (c, block.der.p, block.der.n) < 0)
                bad = 1;
            else if (!strcmp (block.label, "X509 CRL"))
                found = 1;
            ok_free (&block.der);
        }
    }
    if (!found && !bad && form != OF_PEM && !ol_parse (c, all.p, all.n))
        found = 1;
    ok_free (&all);
    if (found)
        return 0;
    fprintf (stderr, "Could not find CRL from %s\n", shown);
    return -1;
}

/* Certificates from FILE. Empty, missing and unreadable are the same message:
   there is then no issuer to check, and the check does not become a pass. */
static int
ol_load_ca (const char *name, struct ox_list *l)
{
    FILE *f = fopen (name, "rb");
    struct ok_buf all = { 0 };
    if (!f) {
        fprintf (stderr, "Error loading file %s\n", name);
        return -1;
    }
    int status = ol_read_capped (f, &all);
    fclose (f);
    if (status < 0) {
        ok_free (&all);
        if (status == -1)
            fprintf (stderr, "Error loading file %s\n", name);
        return -1;
    }
    FILE *mem = all.n ? fmemopen (all.p, all.n, "rb") : NULL;
    int n = mem ? ox_read_certs (mem, OF_ANY, OL_MAX_CERTS, l) : 0;
    if (mem)
        fclose (mem);
    ok_free (&all);
    if (n <= 0) {
        fprintf (stderr, "Error loading file %s\n", name);
        return -1;
    }
    return 0;
}

/* Check the signature before anything is written. 1 to stop. */
static int
ol_verify (struct ol_crl *c, const char *cafile)
{
    struct ox_list certs = { 0 };
    if (!cafile) {
        fputs ("Error getting CRL issuer certificate\n", stderr);
        return 1;
    }
    if (ol_load_ca (cafile, &certs) < 0)
        return 1;
    struct ox_cert *match = NULL;
    for (int i = 0; i < certs.n && !match; i++)
        if (ox_same_name (c->issuer, certs.c[i].subject))
            match = &certs.c[i];
    if (!match)
        fputs ("Error getting CRL issuer certificate\n", stderr);
    else if (!match->has_key)
        fputs ("Error getting CRL issuer public key\n", stderr);
    else {
        struct ox_cert signed_by = { 0 };
        signed_by.algorithm = c->algorithm;
        signed_by.tbs = c->tbs;
        signed_by.signature = c->signature;
        int good = ov_signed_by (&signed_by, &match->key);
        ox_list_free (&certs);
        if (!good) {
            fputs ("verify failure\n", stderr);
            return 1;
        }
        fputs ("verify OK\n", stderr);
        return 0;
    }
    ox_list_free (&certs);
    return 1;
}

static void
ol_show_number (const struct ol_crl *c)
{
    struct ok_der value = { 0 };
    int count = 0, good = 0;
    for (int i = 0; i < c->n_ext; i++)
        if (!strcmp (c->ext[i].number, "2.5.29.20")) {
            count++;
            value = c->ext[i].value;
        }
    struct ok_der in = value, number;
    if (count == 1 && !ok_take (&in, OK_INTEGER, &number) && !in.n && ox_good_integer (number))
        good = 1;
    fputs ("crlNumber=", os_out);
    if (!good)
        fputs ("<NONE>", os_out);
    else {
        fputs ("0x", os_out);
        ol_show_integer (number);
    }
    fputc ('\n', os_out);
}

static void
ol_show_hash (const struct ol_crl *c, int old, int prefixed)
{
    unsigned long hash = ox_name_hash (c->issuer, c->issuer_all, old);
    if (prefixed)
        fprintf (os_out, "issuer name %shash=%08lx\n", old ? "old " : "", hash);
    else
        fprintf (os_out, "%08lx\n", hash);
}

static void
ol_show_fingerprint (const struct ol_crl *c, const struct od_digest *digest)
{
    const struct od_digest *d = digest ? digest : od_find ("sha1");
    uint8_t sum[64];
    size_t n = d->size ? d->size : d->block == 168 ? 16 : 32;
    struct od_ctx ctx;
    od_init (&ctx, d);
    od_update (&ctx, c->der.p, c->der.n);
    od_final (&ctx, sum, n);
    fprintf (os_out, "%s Fingerprint=", d->shown);
    ox_hex_list (sum, n, "%02X");
    fputc ('\n', os_out);
}

/* Reason codes use their long names. 7 and the other unnamed values stay
   decimal. A value that is not a small ENUMERATED is shown as raw bytes. */
static void
ol_show_reason (const struct ox_ext *e, int indent)
{
    static const char *const names[] = { "Unspecified", "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded",
                                         "Cessation Of Operation", "Certificate Hold" };
    struct ok_der in = e->value, body;
    unsigned long value = 0;
    int plain = !ok_take (&in, OA_ENUMERATED, &body) && !in.n && ox_good_integer (body) && !(body.p[0] & 0x80) && body.n <= sizeof value;
    if (plain)
        for (size_t i = 0; i < body.n; i++)
            value = value << 8 | body.p[i];
    if (!plain) {
        ox_show_ext (e, indent, 0);
        return;
    }
    char number[300];
    fprintf (os_out, "%*s%s: %s\n%*s", indent, "", oa_object (e->oid, OA_FULL, number, sizeof number), e->critical ? "critical" : "",
             indent + 4, "");
    if (value <= 6)
        fputs (names[value], os_out);
    else if (value == 8)
        fputs ("Remove From CRL", os_out);
    else if (value == 9)
        fputs ("Privilege Withdrawn", os_out);
    else if (value == 10)
        fputs ("AA Compromise", os_out);
    else
        fprintf (os_out, "%lu", value);
    fputc ('\n', os_out);
}

static void
ol_show_exts (const struct ox_ext *ext, int n, const char *title, int indent)
{
    if (!n)
        return;
    fprintf (os_out, "%*s%s:\n", indent, "", title);
    for (int i = 0; i < n; i++)
        if (!strcmp (ext[i].number, "2.5.29.21"))
            ol_show_reason (&ext[i], indent + 4);
        else
            ox_show_ext (&ext[i], indent + 4, 0);
}

/* The text form. Its dates stay in the old form; -dateopt changes only the
   one-line dates. */
static void
ol_show_text (const struct ol_crl *c, unsigned long names)
{
    char number[300];
    struct ok_der parameters;
    fputs ("Certificate Revocation List (CRL):\n", os_out);
    if (c->version >= 0 && c->version <= 1)
        fprintf (os_out, "        Version %ld (0x%lx)\n", c->version + 1, (unsigned long) c->version);
    else
        fprintf (os_out, "        Version unknown (%ld)\n", c->version);
    ox_algorithm (c->tbs_alg, number, sizeof number, &parameters);
    fprintf (os_out, "        Signature Algorithm: %s", ox_full_name (number));
    if (!strcmp (number, OX_OID_PSS))
        ox_show_pss (parameters);
    else
        fputc ('\n', os_out);
    ox_show_titled ("Issuer", c->issuer, names);
    fputs ("        Last Update: ", os_out);
    ox_show_time (&c->last, 0);
    fputs ("\n        Next Update: ", os_out);
    if (c->has_next)
        ox_show_time (&c->next, 0);
    else
        fputs ("NONE", os_out);
    fputc ('\n', os_out);
    ol_show_exts (c->ext, c->n_ext, "CRL extensions", 8);
    if (!c->n_revoked)
        fputs ("No Revoked Certificates.\n", os_out);
    else {
        fputs ("Revoked Certificates:\n", os_out);
        for (int i = 0; i < c->n_revoked; i++) {
            const struct ol_revoked *e = &c->revoked[i];
            fputs ("    Serial Number: ", os_out);
            ol_show_integer (e->serial);
            fputs ("\n        Revocation Date: ", os_out);
            ox_show_time (&e->when, 0);
            fputc ('\n', os_out);
            ol_show_exts (e->ext, e->n_ext, "CRL entry extensions", 8);
        }
    }
    struct ox_cert signed_by = { 0 };
    signed_by.algorithm = c->algorithm;
    signed_by.signature = c->signature;
    ox_show_signature (&signed_by);
}

static void
ol_show_one (const struct ol_crl *c, int what, int iso, int prefixed, unsigned long names, const struct od_digest *digest)
{
    switch (what) {
    case OCL_ISSUER: oz_show_name ("issuer", c->issuer, names); break;
    case OCL_NUMBER: ol_show_number (c); break;
    case OCL_HASH: ol_show_hash (c, 0, prefixed); break;
    case OCL_HASH_OLD: ol_show_hash (c, 1, prefixed); break;
    case OCL_LAST:
        fputs ("lastUpdate=", os_out);
        ox_show_time (&c->last, iso);
        fputc ('\n', os_out);
        break;
    case OCL_NEXT:
        fputs ("nextUpdate=", os_out);
        if (c->has_next)
            ox_show_time (&c->next, iso);
        else
            fputs ("NONE", os_out);
        fputc ('\n', os_out);
        break;
    case OCL_FINGER: ol_show_fingerprint (c, digest); break;
    default: break;
    }
}

static const struct os_option ol_options[] = {
    { "in", OCL_IN, 's', "The revocation list to read" }, { "inform", OCL_INFORM, 'F', "Input is PEM or DER" },
    { "out", OCL_OUT, 's', "Where to write the list" }, { "outform", OCL_OUTFORM, 'F', "Output is PEM or DER" },
    { "text", OCL_TEXT, 0, "Show the list as text" }, { "noout", OCL_NOOUT, 0, "Do not write the list itself" },
    { "issuer", OCL_ISSUER, 0, "Show who signed the list" }, { "lastupdate", OCL_LAST, 0, "Show the first date" },
    { "nextupdate", OCL_NEXT, 0, "Show the next date" }, { "hash", OCL_HASH, 0, "Show a hash of the issuer" },
    { "hash_old", OCL_HASH_OLD, 0, "Show the older hash of the issuer" },
    { "fingerprint", OCL_FINGER, 0, "Show a digest of the list" }, { "crlnumber", OCL_NUMBER, 0, "Show the CRL number" },
    { "nameopt", OCL_NAMEOPT, 's', "How to show names" },
    { "dateopt", OCL_DATEOPT, 's', "How to show the one-line dates: rfc_822 or iso_8601" },
    { "verify", OCL_VERIFY, 0, "Check the signature with -CAfile" },
    { "CAfile", OCL_CAFILE, 's', "Certificates that may have signed the list" }, { NULL, 0, 0, NULL }
};

static int
os_crl (void)
{
    const char *in = NULL, *out = NULL, *cafile = NULL, *digest_name = NULL;
    const struct od_digest *digest = NULL;
    unsigned long names = OX_DEFAULT;
    int slot[OCL_FINGER + 1] = { 0 };
    int option, in_form = OF_ANY, out_form = OF_PEM, noout = 0, text = 0, verify = 0, iso = 0, num = 0;
    while ((option = os_next (ol_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP:
            return os_help (ol_options, "", "Show a certificate revocation list, or check its signature. -DIGEST is for the fingerprint, as -sha256.");
        case OS_OTHER:
            if (ov_digest_option (&digest, &digest_name) < 0)
                return 1;
            break;
        case OCL_IN: in = os_opt.arg; break;
        case OCL_INFORM: in_form = os_opt.number; break;
        case OCL_OUT: out = os_opt.arg; break;
        case OCL_OUTFORM: out_form = os_opt.number; break;
        case OCL_NOOUT: noout = 1; break;
        case OCL_TEXT: text = 1; break;
        case OCL_VERIFY: verify = 1; break;
        case OCL_CAFILE: cafile = os_opt.arg; verify = 1; break;
        case OCL_NAMEOPT:
            if (ox_name_flags (os_opt.arg, &names) < 0)
                return os_usage ();
            break;
        case OCL_DATEOPT:
            if (!strcasecmp (os_opt.arg, "iso_8601"))
                iso = 1;
            else if (!strcasecmp (os_opt.arg, "rfc_822"))
                iso = 0;
            else
                return os_usage ();
            break;
        default:
            if (option >= OCL_ISSUER && option <= OCL_FINGER)
                slot[option] = ++num;
            break;
        }
    if (os_no_extra ())
        return 1;
    struct ol_crl crl;
    if (ol_load (in, in_form, &crl) < 0)
        return 1;
    if (verify && ol_verify (&crl, cafile)) {
        ol_free (&crl);
        return 1;
    }
    /* One line for each field, on standard output, before -out is opened.
       Giving one field twice keeps its last place, and the prefix still
       counts both. */
    os_out = stdout;
    int prefixed = num > 1;
    for (int i = 1; i <= num; i++)
        for (int what = OCL_ISSUER; what <= OCL_FINGER; what++)
            if (slot[what] == i)
                ol_show_one (&crl, what, iso, prefixed, names, digest);
    if (os_open_out (out) < 0) {
        ol_free (&crl);
        return 1;
    }
    if (text)
        ol_show_text (&crl, names);
    if (!noout) {
        if (out_form == OF_DER) {
            if (crl.der.n && fwrite (crl.der.p, crl.der.n, 1, os_out) != 1) {
                ol_free (&crl);
                return 1;
            }
        } else {
            struct ok_buf b = { 0 };
            ok_put (&b, crl.der.p, crl.der.n);
            ok_write_pem ("X509 CRL", NULL, &b);
            ok_free (&b);
        }
    }
    ol_free (&crl);
    return 0;
}

#endif
